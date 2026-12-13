// Platform Hygiene & Boundary Static Analyzer.
//
// Pure TypeScript AST checks (zero regex scanning of raw source text):
//   1. forbidden-global           Configurable dot-path global/boundary access (`process.platform`,
//                                 `window.localStorage`, etc.) via property access, element access,
//                                 or object destructuring, skipping type-only positions.
//   2. forbidden-call             Configurable forbidden function/member calls (`fileURLToPath`,
//                                 `app.focus`, etc.) with prefix/file exemptions and optional `allowInTry`.
//   3. posix-tmp-hardcode         Hardcoded `/tmp` or `/tmp/...` string/template-head literals outside
//                                 URL contexts and exempt platform prefixes (suggests `os.tmpdir()`).
//   4. unsafe-shell-spawn         `spawn`/`execFile`/`spawnSync`/`execFileSync` with `{ shell: true }`
//                                 and dynamic command/arg interpolation (`TemplateExpression` or `+`).
//   5. unguarded-stdin-write      `*.stdin.write(...)` or `*.stdin.end(data)` on a child process
//                                 without a matching `*.stdin.on('error', ...)` listener in scope.
//   6. unvalidated-open-external  Electron `shell.openExternal(url)` without URL scheme validation.
//   7. unguarded-webcontents-send Electron `*.webContents.send(...)` without a destroyed-window guard
//                                 or enclosing `try { ... } catch`.
//   8. Optional ratchet rules (opt-in, default false):
//      - empty-catch              Empty `catch {}` block.
//      - sentinel-catch           `.catch(() => null/false/''/[]/{}/undefined/0)` silent fallback.
//      - unreasoned-interval      `setInterval(...)` without an adjacent reason comment (`poll-ok:`).
import ts from 'typescript'

export interface ForbiddenGlobalRule {
    /** Dot-path expression like 'process.platform', 'process.arch', 'window.localStorage'. */
    symbol: string
    /** Repo-relative path prefixes where this global IS allowed (e.g. ['electron/platform/']). */
    allowedPrefixes?: readonly string[]
    /** Optional file prefixes this rule applies to (defaults to all non-test files, or includeTests: true). */
    scopePrefixes?: readonly string[]
    /** Whether to also check test files (default false). */
    includeTests?: boolean
    detail?: string
    fix?: string
}

export interface ForbiddenCallRule {
    /** Function name or member expression, e.g. 'fileURLToPath' or 'app.focus'. */
    call: string
    /** Only enforce under these repo-relative path prefixes (empty = all files). */
    enforceInPrefixes?: readonly string[]
    /** Allow inside these repo-relative path prefixes (e.g. ['electron/platform/']). */
    allowInPrefixes?: readonly string[]
    /** Allow specific files. */
    allowFiles?: readonly string[]
    /** Optional: if true, skip when call is directly inside a try { ... } block. */
    allowInTry?: boolean
    /** Whether to also check test files (default false). */
    includeTests?: boolean
    detail: string
    fix: string
}

export interface PlatformHygieneConfig {
    enabled?: boolean
    /** Prefixes exempt from POSIX path / shell checks (e.g. ['electron/platform/', 'scripts/', 'site/']). */
    platformPrefixes?: readonly string[]
    forbiddenGlobals?: readonly ForbiddenGlobalRule[]
    forbiddenCalls?: readonly ForbiddenCallRule[]
    /** Enable default cross-platform checks (posix-tmp-hardcode, unsafe-shell-spawn, unguarded-stdin-write). Default: true. */
    checkCrossPlatform?: boolean
    /** Check Electron shell.openExternal calls for URL validation. Default: true. */
    checkOpenExternal?: boolean
    /** Helper function names treated as validating external URLs for shell.openExternal. */
    safeExternalUrlHelpers?: readonly string[]
    /** Check Electron *.webContents.send calls for destroyed-window guards. Default: true. */
    checkWebContentsSend?: boolean
    /** Guard identifier/method names treated as protecting webContents.send calls. */
    safeWindowGuards?: readonly string[]
    /** Optional ratchet-style checks (default: false). */
    checkEmptyCatch?: boolean
    checkSentinelCatch?: boolean
    checkUnreasonedInterval?: boolean
    intervalReasonMarker?: string
    ignoreFiles?: readonly string[]
}

export type PlatformHygieneKind =
    | 'forbidden-global'
    | 'forbidden-call'
    | 'posix-tmp-hardcode'
    | 'unsafe-shell-spawn'
    | 'unguarded-stdin-write'
    | 'unvalidated-open-external'
    | 'unguarded-webcontents-send'
    | 'empty-catch'
    | 'sentinel-catch'
    | 'unreasoned-interval'

export interface PlatformHygieneFinding {
    kind: PlatformHygieneKind
    file: string
    line: number
    symbol: string
    detail: string
    fix: string
}

export interface PlatformHygieneReport {
    findings: PlatformHygieneFinding[]
    counts: Record<PlatformHygieneKind, number>
}

export const EMPTY_PLATFORM_HYGIENE_REPORT: PlatformHygieneReport = {
    findings: [],
    counts: {
        'forbidden-global': 0,
        'forbidden-call': 0,
        'posix-tmp-hardcode': 0,
        'unsafe-shell-spawn': 0,
        'unguarded-stdin-write': 0,
        'unvalidated-open-external': 0,
        'unguarded-webcontents-send': 0,
        'empty-catch': 0,
        'sentinel-catch': 0,
        'unreasoned-interval': 0,
    },
}

const DEFAULT_SAFE_EXTERNAL_URL_HELPERS: readonly string[] = [
    'isSafeExternalUrl',
    'isSafeUrl',
    'isHttpUrl',
    'bugReportUrl',
]

const DEFAULT_SAFE_WINDOW_GUARDS: readonly string[] = [
    'isDestroyed',
    'canReceive',
]

const REMELT_OK_MARKER = 'remelt-ok:'

const SPAWN_CALLEES: ReadonlySet<string> = new Set([
    'spawn',
    'execFile',
    'spawnSync',
    'execFileSync',
])

const ERROR_LISTENER_METHODS: ReadonlySet<string> = new Set([
    'on',
    'once',
    'addListener',
    'prependListener',
    'prependOnceListener',
])

const SOURCE_EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'] as const
const DECLARATION_EXTENSIONS = ['.d.ts', '.d.mts', '.d.cts'] as const
const TEST_DIR_SEGMENTS: ReadonlySet<string> = new Set(['test', 'tests', '__tests__', '__mocks__', 'e2e'])

function createEmptyCounts(): Record<PlatformHygieneKind, number> {
    return {
        'forbidden-global': 0,
        'forbidden-call': 0,
        'posix-tmp-hardcode': 0,
        'unsafe-shell-spawn': 0,
        'unguarded-stdin-write': 0,
        'unvalidated-open-external': 0,
        'unguarded-webcontents-send': 0,
        'empty-catch': 0,
        'sentinel-catch': 0,
        'unreasoned-interval': 0,
    }
}

function normalizePath(filePath: string): string {
    let p = filePath.replace(/\\/g, '/')
    while (p.startsWith('./')) p = p.slice(2)
    return p
}

function isAnalyzableSourceFile(filePath: string): boolean {
    const lower = filePath.toLowerCase()
    for (const ext of DECLARATION_EXTENSIONS) {
        if (lower.endsWith(ext)) return false
    }
    for (const ext of SOURCE_EXTENSIONS) {
        if (lower.endsWith(ext)) return true
    }
    return false
}

function isTestFile(normPath: string): boolean {
    const parts = normPath.split('/')
    for (let i = 0; i < parts.length - 1; i++) {
        if (TEST_DIR_SEGMENTS.has(parts[i]!.toLowerCase())) return true
    }
    const base = parts[parts.length - 1]!.toLowerCase()
    const stripped = stripSourceExtension(base)
    return (
        stripped.endsWith('.test')
        || stripped.endsWith('.spec')
        || stripped.endsWith('.e2e')
        || stripped.endsWith('-e2e')
        || stripped === 'e2e'
    )
}

function stripSourceExtension(fileName: string): string {
    for (const ext of SOURCE_EXTENSIONS) {
        if (fileName.endsWith(ext)) return fileName.slice(0, -ext.length)
    }
    return fileName
}

function matchesAnyExactFile(normFile: string, files?: readonly string[]): boolean {
    if (!files || files.length === 0) return false
    for (const raw of files) {
        const target = normalizePath(raw.trim())
        if (target && normFile === target) return true
    }
    return false
}

function isInsideTryCatchBlock(node: ts.Node): boolean {
    let prev: ts.Node = node
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isFunctionLike(cur) || ts.isClassLike(cur)) return false
        if (ts.isTryStatement(cur) && cur.tryBlock === prev && Boolean(cur.catchClause)) {
            return true
        }
        prev = cur
        cur = cur.parent
    }
    return false
}

function extractTrailingAccessSegments(expr: ts.Expression): string[] {
    const parts: string[] = []
    let cur: ts.Expression = unwrapExpr(expr)
    while (true) {
        if (ts.isPropertyAccessExpression(cur)) {
            parts.push(cur.name.text)
            cur = unwrapExpr(cur.expression)
            continue
        }
        if (ts.isElementAccessExpression(cur)) {
            const key = getStringLiteralValue(unwrapExpr(cur.argumentExpression))
            if (key === null) break
            parts.push(key)
            cur = unwrapExpr(cur.expression)
            continue
        }
        if (ts.isIdentifier(cur)) {
            parts.push(cur.text)
            break
        }
        if (cur.kind === ts.SyntaxKind.ThisKeyword) {
            parts.push('this')
            break
        }
        break
    }
    parts.reverse()
    return parts
}

function matchesAnyPrefix(normFile: string, prefixes?: readonly string[]): boolean {
    if (!prefixes || prefixes.length === 0) return false
    for (const raw of prefixes) {
        const prefix = normalizePath(raw.trim())
        if (!prefix) continue
        if (prefix.endsWith('/')) {
            if (normFile.startsWith(prefix)) return true
        }
        else if (normFile === prefix || normFile.startsWith(`${prefix}/`)) {
            return true
        }
    }
    return false
}

function getScriptKind(filePath: string): ts.ScriptKind {
    const lower = filePath.toLowerCase()
    if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX
    if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX
    if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) {
        return ts.ScriptKind.JS
    }
    return ts.ScriptKind.TS
}

function unwrapExpr(expr: ts.Expression): ts.Expression {
    let cur = expr
    while (
        ts.isParenthesizedExpression(cur)
        || ts.isAsExpression(cur)
        || ts.isTypeAssertionExpression(cur)
        || ts.isNonNullExpression(cur)
        || ts.isSatisfiesExpression(cur)
    ) {
        cur = cur.expression
    }
    return cur
}

function getStringLiteralValue(node: ts.Node): string | null {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        return node.text
    }
    return null
}

function getPropertyNameText(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name)) return name.text
    if (ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) return name.text
    if (ts.isNumericLiteral(name)) return name.text
    if (ts.isComputedPropertyName(name)) {
        return getStringLiteralValue(unwrapExpr(name.expression))
    }
    return null
}

/**
 * Extract a static dot-path chain from an expression, e.g.:
 *   `process.platform` -> `['process', 'platform']`
 *   `process?.['platform']` -> `['process', 'platform']`
 *   `this.proc?.stdin` -> `['this', 'proc', 'stdin']`
 * Returns `null` if the chain contains non-static segments (calls, dynamic indices, etc.).
 */
function extractAccessChain(expr: ts.Expression): string[] | null {
    const parts: string[] = []
    let cur: ts.Expression = unwrapExpr(expr)
    while (true) {
        if (ts.isPropertyAccessExpression(cur)) {
            parts.push(cur.name.text)
            cur = unwrapExpr(cur.expression)
            continue
        }
        if (ts.isElementAccessExpression(cur)) {
            const key = getStringLiteralValue(unwrapExpr(cur.argumentExpression))
            if (key === null) return null
            parts.push(key)
            cur = unwrapExpr(cur.expression)
            continue
        }
        if (ts.isIdentifier(cur)) {
            parts.push(cur.text)
            break
        }
        if (cur.kind === ts.SyntaxKind.ThisKeyword) {
            parts.push('this')
            break
        }
        return null
    }
    parts.reverse()
    return parts
}

function isAmbientDeclaration(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.DeclareKeyword))
}

function collectBindingNames(name: ts.BindingName, out: Set<string>): void {
    if (ts.isIdentifier(name)) {
        out.add(name.text)
        return
    }
    for (const el of name.elements) {
        if (ts.isOmittedExpression(el)) continue
        collectBindingNames(el.name, out)
    }
}

function isGlobalReimport(stmt: ts.ImportDeclaration, name: string): boolean {
    if (!ts.isStringLiteral(stmt.moduleSpecifier)) return false
    const spec = stmt.moduleSpecifier.text
    return spec === name || spec === `node:${name}`
}

function collectScopeDeclarations(scopeNode: ts.Node): Set<string> {
    const names = new Set<string>()
    const addVarDeclList = (list: ts.VariableDeclarationList) => {
        for (const d of list.declarations) {
            collectBindingNames(d.name, names)
        }
    }

    if (ts.isFunctionLike(scopeNode)) {
        for (const p of scopeNode.parameters) {
            collectBindingNames(p.name, names)
        }
        if (
            (ts.isFunctionExpression(scopeNode) || ts.isFunctionDeclaration(scopeNode))
            && scopeNode.name
        ) {
            names.add(scopeNode.name.text)
        }
        return names
    }

    if (ts.isCatchClause(scopeNode) && scopeNode.variableDeclaration) {
        collectBindingNames(scopeNode.variableDeclaration.name, names)
        return names
    }

    if (
        (ts.isForStatement(scopeNode) || ts.isForInStatement(scopeNode) || ts.isForOfStatement(scopeNode))
        && scopeNode.initializer
        && ts.isVariableDeclarationList(scopeNode.initializer)
    ) {
        addVarDeclList(scopeNode.initializer)
        return names
    }

    if (ts.isBlock(scopeNode) || ts.isSourceFile(scopeNode) || ts.isModuleBlock(scopeNode)) {
        for (const stmt of scopeNode.statements) {
            if (ts.isVariableStatement(stmt)) {
                addVarDeclList(stmt.declarationList)
            }
            else if (ts.isFunctionDeclaration(stmt) && stmt.name) {
                names.add(stmt.name.text)
            }
            else if (ts.isClassDeclaration(stmt) && stmt.name) {
                names.add(stmt.name.text)
            }
            else if (ts.isImportDeclaration(stmt) && stmt.importClause) {
                const ic = stmt.importClause
                if (ic.name && !isGlobalReimport(stmt, ic.name.text)) {
                    names.add(ic.name.text)
                }
                if (ic.namedBindings) {
                    if (ts.isNamespaceImport(ic.namedBindings)) {
                        if (!isGlobalReimport(stmt, ic.namedBindings.name.text)) {
                            names.add(ic.namedBindings.name.text)
                        }
                    }
                    else if (ts.isNamedImports(ic.namedBindings)) {
                        for (const el of ic.namedBindings.elements) {
                            if (!el.isTypeOnly) names.add(el.name.text)
                        }
                    }
                }
            }
        }
    }

    return names
}

function isScopeNode(node: ts.Node): boolean {
    return (
        ts.isSourceFile(node)
        || ts.isBlock(node)
        || ts.isModuleBlock(node)
        || ts.isFunctionLike(node)
        || ts.isCatchClause(node)
        || ts.isForStatement(node)
        || ts.isForInStatement(node)
        || ts.isForOfStatement(node)
    )
}

// --- Rule 1: Forbidden Globals ---

interface CompiledForbiddenRule {
    rule: ForbiddenGlobalRule
    parts: string[]
    joined: string
    startsWithGlobalThis: boolean
}

function compileForbiddenRules(
    normFile: string,
    isTest: boolean,
    rules?: readonly ForbiddenGlobalRule[],
): CompiledForbiddenRule[] {
    if (!rules || rules.length === 0) return []
    const active: CompiledForbiddenRule[] = []
    for (const rule of rules) {
        const trimmed = rule.symbol.trim()
        if (!trimmed) continue
        if (isTest && !rule.includeTests) continue
        if (rule.scopePrefixes && rule.scopePrefixes.length > 0 && !matchesAnyPrefix(normFile, rule.scopePrefixes)) {
            continue
        }
        if (matchesAnyPrefix(normFile, rule.allowedPrefixes)) continue
        const parts = trimmed.split('.').map(s => s.trim()).filter(Boolean)
        if (parts.length === 0) continue
        active.push({
            rule,
            parts,
            joined: parts.join('.'),
            startsWithGlobalThis: parts[0] === 'globalThis',
        })
    }
    return active
}

function isStandaloneValueIdentifier(node: ts.Identifier): boolean {
    const p = node.parent
    if (!p) return true
    if (ts.isPropertyAccessExpression(p) && p.name === node) return false
    if (ts.isPropertyAssignment(p) && p.name === node) return false
    if (ts.isShorthandPropertyAssignment(p) && p.name === node) {
        // `{ localStorage }` reads value unless it's an object assignment target
        return !isAssignmentTargetObject(p.parent)
    }
    if (ts.isBindingElement(p) && (p.name === node || p.propertyName === node)) return false
    if (ts.isVariableDeclaration(p) && p.name === node) return false
    if (ts.isParameter(p) && p.name === node) return false
    if (ts.isFunctionDeclaration(p) && p.name === node) return false
    if (ts.isFunctionExpression(p) && p.name === node) return false
    if (ts.isClassDeclaration(p) && p.name === node) return false
    if (ts.isClassExpression(p) && p.name === node) return false
    if (ts.isMethodDeclaration(p) && p.name === node) return false
    if (ts.isPropertyDeclaration(p) && p.name === node) return false
    if (ts.isGetAccessorDeclaration(p) && p.name === node) return false
    if (ts.isSetAccessorDeclaration(p) && p.name === node) return false
    if (ts.isEnumDeclaration(p) && p.name === node) return false
    if (ts.isEnumMember(p) && p.name === node) return false
    if (ts.isLabeledStatement(p) && p.label === node) return false
    if (ts.isBreakOrContinueStatement(p) && p.label === node) return false
    if (ts.isImportClause(p) || ts.isImportSpecifier(p) || ts.isNamespaceImport(p)) return false
    if (ts.isExportSpecifier(p)) return false
    if (ts.isJsxAttribute(p) && p.name === node) return false
    return true
}

function isAssignmentTargetObject(node: ts.Node): boolean {
    let cur: ts.Node = node
    while (cur.parent && ts.isParenthesizedExpression(cur.parent)) {
        cur = cur.parent
    }
    const p = cur.parent
    if (!p) return false
    if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.left === cur) {
        return true
    }
    if ((ts.isForInStatement(p) || ts.isForOfStatement(p)) && p.initializer === cur) {
        return true
    }
    return false
}

function matchForbiddenRule(
    chain: readonly string[],
    rules: readonly CompiledForbiddenRule[],
    isShadowed: (ident: string) => boolean,
): CompiledForbiddenRule | null {
    if (chain.length === 0) return null
    const root = chain[0]!
    if (root === 'this') return null
    if (root !== 'globalThis' && isShadowed(root)) return null

    const joined = chain.join('.')
    const strippedJoined = root === 'globalThis' && chain.length > 1
        ? chain.slice(1).join('.')
        : null

    for (const compiled of rules) {
        if (compiled.joined === joined) return compiled
        if (!compiled.startsWithGlobalThis && strippedJoined !== null && compiled.joined === strippedJoined) {
            return compiled
        }
    }
    return null
}

function makeForbiddenFinding(
    file: string,
    line: number,
    rule: ForbiddenGlobalRule,
): PlatformHygieneFinding {
    const defaultFix = rule.allowedPrefixes && rule.allowedPrefixes.length > 0
        ? `Route '${rule.symbol}' access through ${rule.allowedPrefixes.join(' or ')}`
        : `Encapsulate or remove direct access to '${rule.symbol}'`
    return {
        kind: 'forbidden-global',
        file,
        line,
        symbol: rule.symbol,
        detail: rule.detail ?? `Direct access to forbidden global '${rule.symbol}' outside allowed boundary`,
        fix: rule.fix ?? defaultFix,
    }
}

// --- Rule 2: POSIX /tmp Hardcode ---

const UI_COPY_PROPERTY_NAMES: ReadonlySet<string> = new Set([
    'example',
    'placeholder',
    'label',
    'hint',
    'description',
    'title',
    'tooltip',
    'zh',
    'en',
])

const UI_COPY_JSX_ATTR_NAMES: ReadonlySet<string> = new Set([
    'placeholder',
    'title',
    'label',
    'hint',
    'description',
    'tooltip',
    'example',
    'aria-label',
    'aria-placeholder',
])

function isPosixTmpPath(text: string): boolean {
    return text === '/tmp' || text.startsWith('/tmp/')
}

function isUiCopyOrExampleLiteral(node: ts.Node): boolean {
    let cur: ts.Node = node
    if (ts.isTemplateHead(cur) && cur.parent && ts.isTemplateExpression(cur.parent)) {
        cur = cur.parent
    }
    while (
        cur.parent
        && (
            ts.isParenthesizedExpression(cur.parent)
            || ts.isAsExpression(cur.parent)
            || ts.isTypeAssertionExpression(cur.parent)
            || ts.isNonNullExpression(cur.parent)
            || ts.isSatisfiesExpression(cur.parent)
        )
    ) {
        cur = cur.parent
    }
    if (cur.parent && ts.isJsxExpression(cur.parent) && cur.parent.expression === cur) {
        cur = cur.parent
    }

    const parent = cur.parent
    if (!parent) return false

    if (ts.isPropertyAssignment(parent) && parent.initializer === cur) {
        const propName = getPropertyNameText(parent.name)
        return propName !== null && UI_COPY_PROPERTY_NAMES.has(propName)
    }

    if (ts.isJsxAttribute(parent) && parent.initializer === cur) {
        const attrName = ts.isIdentifier(parent.name) ? parent.name.text : null
        return attrName !== null && UI_COPY_JSX_ATTR_NAMES.has(attrName)
    }

    return false
}

function isInsideTmpdirArrayLiteral(node: ts.Node): boolean {
    const parent = node.parent
    if (!parent || !ts.isArrayLiteralExpression(parent)) return false
    for (const el of parent.elements) {
        const u = unwrapExpr(el)
        if (!ts.isCallExpression(u)) continue
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee) && callee.text === 'tmpdir') return true
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'tmpdir') return true
    }
    return false
}

function isInsideUrlContext(node: ts.Node): boolean {
    // `new URL('/tmp/foo', base)` -> URL pathname, not filesystem temp path
    let cur: ts.Node = node
    while (cur.parent && (ts.isParenthesizedExpression(cur.parent) || ts.isTemplateExpression(cur.parent))) {
        cur = cur.parent
    }
    const parent = cur.parent
    if (!parent) return false

    if (
        ts.isNewExpression(parent)
        && ts.isIdentifier(unwrapExpr(parent.expression))
        && (unwrapExpr(parent.expression) as ts.Identifier).text === 'URL'
        && parent.arguments
        && parent.arguments[0] === cur
    ) {
        return true
    }

    // `'https://example.com' + '/tmp/foo'`
    if (
        ts.isBinaryExpression(parent)
        && parent.operatorToken.kind === ts.SyntaxKind.PlusToken
        && parent.right === cur
    ) {
        if (exprContainsUrlScheme(parent.left)) return true
    }

    return false
}

function exprContainsUrlScheme(expr: ts.Expression): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n)) {
            if (n.text.includes('://')) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function isModuleSpecifierLiteral(node: ts.Node): boolean {
    const p = node.parent
    if (!p) return false
    if ((ts.isImportDeclaration(p) || ts.isExportDeclaration(p)) && p.moduleSpecifier === node) return true
    if (ts.isExternalModuleReference(p) && p.expression === node) return true
    return false
}

function truncatePreview(text: string, max = 56): string {
    return text.length <= max ? text : `${text.slice(0, max - 3)}...`
}

// --- Rule 3: Unsafe Shell Spawn ---

function getSpawnCalleeName(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u) && SPAWN_CALLEES.has(u.text)) return u.text
    if (ts.isPropertyAccessExpression(u) && SPAWN_CALLEES.has(u.name.text)) return u.name.text
    return null
}

function hasShellTrueProperty(obj: ts.ObjectLiteralExpression): boolean {
    for (const prop of obj.properties) {
        if (!ts.isPropertyAssignment(prop)) continue
        const key = getPropertyNameText(prop.name)
        if (key === 'shell' && unwrapExpr(prop.initializer).kind === ts.SyntaxKind.TrueKeyword) {
            return true
        }
    }
    return false
}

function findShellTrueOptionIndex(args: ts.NodeArray<ts.Expression>): number {
    // Options object for spawn/execFile/spawnSync/execFileSync is at index 1 or 2.
    const maxIdx = Math.min(args.length - 1, 2)
    for (let i = 1; i <= maxIdx; i++) {
        const arg = unwrapExpr(args[i]!)
        if (ts.isObjectLiteralExpression(arg) && hasShellTrueProperty(arg)) {
            return i
        }
    }
    return -1
}

function findLocalConstInitializer(node: ts.Node, identName: string): ts.Expression | null {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isBlock(cur) || ts.isSourceFile(cur) || ts.isModuleBlock(cur)) {
            for (const stmt of cur.statements) {
                if (stmt.pos >= node.pos) break
                if (!ts.isVariableStatement(stmt)) continue
                if ((stmt.declarationList.flags & ts.NodeFlags.Const) === 0) continue
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && decl.name.text === identName && decl.initializer) {
                        return decl.initializer
                    }
                }
            }
        }
        if (ts.isFunctionLike(cur)) {
            // Stop if parameter shadows this name
            if (cur.parameters.some(p => ts.isIdentifier(p.name) && p.name.text === identName)) {
                return null
            }
        }
        cur = cur.parent
    }
    return null
}

function containsDynamicInterpolation(
    expr: ts.Expression,
    anchorNode: ts.Node,
    depth = 0,
): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isTypeNode(n) || ts.isFunctionLike(n) || ts.isClassLike(n)) return

        if (ts.isTemplateExpression(n)) {
            found = true
            return
        }
        if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken) {
            const left = unwrapExpr(n.left)
            const right = unwrapExpr(n.right)
            // Ignore pure numeric arithmetic like `1 + 2`
            if (!(ts.isNumericLiteral(left) && ts.isNumericLiteral(right))) {
                found = true
                return
            }
        }
        if (depth === 0 && ts.isIdentifier(n)) {
            const p = n.parent
            const isValueRef = !p || !(ts.isPropertyAccessExpression(p) && p.name === n)
            if (isValueRef) {
                const init = findLocalConstInitializer(anchorNode, n.text)
                if (init && containsDynamicInterpolation(init, init, depth + 1)) {
                    found = true
                    return
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

// --- Rule 4: Unguarded Stdin Write ---

function isNonDataEndCall(call: ts.CallExpression): boolean {
    if (call.arguments.length === 0) return true
    if (call.arguments.length === 1) {
        const first = unwrapExpr(call.arguments[0]!)
        if (ts.isArrowFunction(first) || ts.isFunctionExpression(first)) return true
        if (ts.isIdentifier(first) && first.text === 'undefined') return true
    }
    return false
}

function scopeDeclaresIdentifier(scope: ts.Node, ident: string): boolean {
    if (ts.isFunctionLike(scope)) {
        for (const p of scope.parameters) {
            const names = new Set<string>()
            collectBindingNames(p.name, names)
            if (names.has(ident)) return true
        }
        return false
    }
    if (ts.isCatchClause(scope) && scope.variableDeclaration) {
        const names = new Set<string>()
        collectBindingNames(scope.variableDeclaration.name, names)
        return names.has(ident)
    }
    if (
        (ts.isForStatement(scope) || ts.isForInStatement(scope) || ts.isForOfStatement(scope))
        && scope.initializer
        && ts.isVariableDeclarationList(scope.initializer)
    ) {
        const names = new Set<string>()
        for (const d of scope.initializer.declarations) collectBindingNames(d.name, names)
        return names.has(ident)
    }
    if (ts.isBlock(scope) || ts.isSourceFile(scope) || ts.isModuleBlock(scope)) {
        for (const stmt of scope.statements) {
            if (!ts.isVariableStatement(stmt)) continue
            for (const d of stmt.declarationList.declarations) {
                const names = new Set<string>()
                collectBindingNames(d.name, names)
                if (names.has(ident)) return true
            }
        }
    }
    return false
}

function findStdinGuardSearchScope(anchorNode: ts.Node, rootSegment: string): ts.Node {
    if (rootSegment === 'this') {
        let cur: ts.Node | undefined = anchorNode.parent
        while (cur) {
            if (ts.isClassLike(cur) || ts.isObjectLiteralExpression(cur)) return cur
            cur = cur.parent
        }
    }
    else {
        // Walk up to the nearest enclosing scope that declares `rootSegment`
        let cur: ts.Node | undefined = anchorNode.parent
        while (cur) {
            if (isScopeNode(cur) && scopeDeclaresIdentifier(cur, rootSegment)) {
                return cur
            }
            cur = cur.parent
        }
    }

    // Fallback: nearest enclosing function/block, or SourceFile
    let cur: ts.Node | undefined = anchorNode.parent
    while (cur) {
        if (ts.isFunctionLike(cur) || ts.isBlock(cur) || ts.isSourceFile(cur)) return cur
        cur = cur.parent
    }
    return anchorNode.getSourceFile()
}

function isErrorListenerCall(n: ts.CallExpression, targetKeys: ReadonlySet<string>): boolean {
    const callee = unwrapExpr(n.expression)
    if (!ts.isPropertyAccessExpression(callee) || !ERROR_LISTENER_METHODS.has(callee.name.text)) {
        return false
    }
    const firstArg = n.arguments[0] ? getStringLiteralValue(unwrapExpr(n.arguments[0])) : null
    if (firstArg !== 'error') return false
    const receiverChain = extractAccessChain(callee.expression)
    return Boolean(receiverChain && targetKeys.has(receiverChain.join('.')))
}

function collectStdinAliasesInScope(
    searchRoot: ts.Node,
    targetKey: string,
    rootSegment: string,
): Set<string> {
    const aliasTargets = new Set<string>([targetKey])
    const basePrefixKey = targetKey.endsWith('.stdin') ? targetKey.slice(0, -'.stdin'.length) : null

    const collectAliases = (n: ts.Node, isRoot: boolean) => {
        if (!isRoot && rootSegment !== 'this' && isScopeNode(n) && scopeDeclaresIdentifier(n, rootSegment)) {
            return
        }
        if (ts.isVariableDeclaration(n) && n.initializer) {
            const initChain = extractAccessChain(n.initializer)
            if (initChain) {
                const initKey = initChain.join('.')
                if (ts.isIdentifier(n.name) && initKey === targetKey) {
                    aliasTargets.add(n.name.text)
                }
                else if (ts.isObjectBindingPattern(n.name) && basePrefixKey && initKey === basePrefixKey) {
                    for (const el of n.name.elements) {
                        const propName = el.propertyName
                            ? getPropertyNameText(el.propertyName)
                            : (ts.isIdentifier(el.name) ? el.name.text : null)
                        if (propName === 'stdin' && ts.isIdentifier(el.name)) {
                            aliasTargets.add(el.name.text)
                        }
                    }
                }
            }
        }
        ts.forEachChild(n, child => collectAliases(child, false))
    }
    collectAliases(searchRoot, true)
    return aliasTargets
}

function hasStdinErrorListenerInScope(
    searchRoot: ts.Node,
    targetKey: string,
    rootSegment: string,
): boolean {
    const aliasTargets = collectStdinAliasesInScope(searchRoot, targetKey, rootSegment)
    let found = false
    const search = (n: ts.Node, isRoot: boolean) => {
        if (found) return
        if (ts.isTypeNode(n)) return
        if (!isRoot && rootSegment !== 'this' && isScopeNode(n) && scopeDeclaresIdentifier(n, rootSegment)) {
            return
        }
        if (ts.isCallExpression(n) && isErrorListenerCall(n, aliasTargets)) {
            found = true
            return
        }
        ts.forEachChild(n, child => search(child, false))
    }
    search(searchRoot, true)
    return found
}

function findLocalFunctionByName(sf: ts.SourceFile, fnName: string): ts.FunctionLikeDeclaration | null {
    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name?.text === fnName && stmt.body) {
            return stmt
        }
        if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (ts.isIdentifier(decl.name) && decl.name.text === fnName && decl.initializer) {
                    const init = unwrapExpr(decl.initializer)
                    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                        return init
                    }
                }
            }
        }
    }
    return null
}

function factoryGuardsReturnedStdin(fn: ts.FunctionLikeDeclaration): boolean {
    if (!fn.body || !ts.isBlock(fn.body)) return false
    const returnedVars = new Set<string>()
    const collectReturns = (n: ts.Node) => {
        if (n !== fn && ts.isFunctionLike(n)) return
        if (ts.isReturnStatement(n) && n.expression) {
            const chain = extractAccessChain(n.expression)
            if (chain && chain.length === 1) returnedVars.add(chain[0]!)
        }
        ts.forEachChild(n, collectReturns)
    }
    collectReturns(fn.body)
    if (returnedVars.size === 0) return false
    for (const v of returnedVars) {
        if (!hasStdinErrorListenerInScope(fn.body, `${v}.stdin`, v)) return false
    }
    return true
}

const ASSIGN_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
    ts.SyntaxKind.EqualsToken,
    ts.SyntaxKind.QuestionQuestionEqualsToken,
    ts.SyntaxKind.BarBarEqualsToken,
])

function isNullishLiteral(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    return u.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(u) && u.text === 'undefined')
}

function isFactoryOrPropAssignmentGuarded(
    sf: ts.SourceFile,
    searchRoot: ts.Node,
    receiverChain: readonly string[],
): boolean {
    // receiverChain is e.g. ['helper', 'stdin'] or ['server', 'child', 'stdin'] or ['this', 'proc', 'stdin']
    const baseParts = receiverChain.slice(0, -1)
    if (baseParts.length === 0) return false

    // Case 1: Single identifier variable assigned from a local factory function (`helper ??= start()`, `const c = makeChild()`)
    if (baseParts.length === 1) {
        const varName = baseParts[0]!
        const factoryNames = new Set<string>()
        let sawNonFactoryAssign = false
        const inspect = (n: ts.Node, isRoot: boolean) => {
            if (!isRoot && isScopeNode(n) && scopeDeclaresIdentifier(n, varName)) return
            if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === varName && n.initializer) {
                const init = unwrapExpr(n.initializer)
                if (isNullishLiteral(init)) {
                    // ignore reset / initial null
                }
                else if (ts.isCallExpression(init) && ts.isIdentifier(unwrapExpr(init.expression))) {
                    factoryNames.add((unwrapExpr(init.expression) as ts.Identifier).text)
                }
                else {
                    sawNonFactoryAssign = true
                }
            }
            else if (
                ts.isBinaryExpression(n)
                && ASSIGN_OPERATORS.has(n.operatorToken.kind)
                && ts.isIdentifier(unwrapExpr(n.left))
                && (unwrapExpr(n.left) as ts.Identifier).text === varName
            ) {
                const rhs = unwrapExpr(n.right)
                if (isNullishLiteral(rhs)) {
                    // ignore reset to undefined/null
                }
                else if (ts.isCallExpression(rhs) && ts.isIdentifier(unwrapExpr(rhs.expression))) {
                    factoryNames.add((unwrapExpr(rhs.expression) as ts.Identifier).text)
                }
                else {
                    sawNonFactoryAssign = true
                }
            }
            ts.forEachChild(n, child => inspect(child, false))
        }
        inspect(searchRoot, true)
        if (factoryNames.size > 0 && !sawNonFactoryAssign) {
            for (const fnName of factoryNames) {
                const fn = findLocalFunctionByName(sf, fnName)
                if (!fn || !factoryGuardsReturnedStdin(fn)) return false
            }
            return true
        }
        return false
    }

    // Case 2: Property holder like `this.proc.stdin` or `server.child.stdin`
    // Check all assignments `<obj>.<prop> = <rhs>` in the enclosing class (for `this.*`) or file (for `server.child`).
    const propName = baseParts[baseParts.length - 1]!
    const isThisProp = baseParts[0] === 'this'
    const scanContainer: ts.Node = isThisProp ? searchRoot : sf
    let matchedAssignments = 0
    let allGuarded = true

    const inspectAssign = (n: ts.Node) => {
        if (!allGuarded) return
        if (ts.isBinaryExpression(n) && ASSIGN_OPERATORS.has(n.operatorToken.kind)) {
            const left = unwrapExpr(n.left)
            if (ts.isPropertyAccessExpression(left) && left.name.text === propName) {
                const leftRoot = extractAccessChain(left.expression)
                const matchesHolder = isThisProp
                    ? (leftRoot !== null && leftRoot[0] === 'this')
                    : (leftRoot !== null && leftRoot[0] !== 'this')
                if (matchesHolder) {
                    const rhs = unwrapExpr(n.right)
                    if (!isNullishLiteral(rhs)) {
                        matchedAssignments++
                        const rhsChain = extractAccessChain(rhs)
                        if (rhsChain && rhsChain.length >= 1) {
                            const assignScope = findStdinGuardSearchScope(n, rhsChain[0]!)
                            const rhsTarget = `${rhsChain.join('.')}.stdin`
                            if (!hasStdinErrorListenerInScope(assignScope, rhsTarget, rhsChain[0]!)) {
                                allGuarded = false
                            }
                        }
                        else if (ts.isCallExpression(rhs) && ts.isIdentifier(unwrapExpr(rhs.expression))) {
                            const fn = findLocalFunctionByName(sf, (unwrapExpr(rhs.expression) as ts.Identifier).text)
                            if (!fn || !factoryGuardsReturnedStdin(fn)) {
                                allGuarded = false
                            }
                        }
                        else {
                            allGuarded = false
                        }
                    }
                }
            }
        }
        ts.forEachChild(n, inspectAssign)
    }
    inspectAssign(scanContainer)
    return matchedAssignments > 0 && allGuarded
}

// --- Rule 1b: Forbidden Calls ---

interface CompiledForbiddenCallRule {
    rule: ForbiddenCallRule
    parts: string[]
    trimmed: string
}

function compileForbiddenCallRules(
    normFile: string,
    isTest: boolean,
    rules?: readonly ForbiddenCallRule[],
): CompiledForbiddenCallRule[] {
    if (!rules || rules.length === 0) return []
    const active: CompiledForbiddenCallRule[] = []
    for (const rule of rules) {
        const trimmed = rule.call.trim()
        if (!trimmed) continue
        if (isTest && !rule.includeTests) continue
        if (
            rule.enforceInPrefixes
            && rule.enforceInPrefixes.length > 0
            && !matchesAnyPrefix(normFile, rule.enforceInPrefixes)
        ) {
            continue
        }
        if (matchesAnyPrefix(normFile, rule.allowInPrefixes)) continue
        if (matchesAnyExactFile(normFile, rule.allowFiles)) continue
        const parts = trimmed.split('.').map(s => s.trim()).filter(Boolean)
        if (parts.length === 0) continue
        active.push({ rule, parts, trimmed })
    }
    return active
}

function matchForbiddenCallRule(
    callee: ts.Expression,
    rules: readonly CompiledForbiddenCallRule[],
): CompiledForbiddenCallRule | null {
    const segs = extractTrailingAccessSegments(callee)
    if (segs.length === 0) return null
    for (const compiled of rules) {
        if (compiled.parts.length === 1) {
            if (segs[segs.length - 1] === compiled.parts[0]) return compiled
        }
        else if (segs.length >= compiled.parts.length) {
            const offset = segs.length - compiled.parts.length
            let allMatch = true
            for (let i = 0; i < compiled.parts.length; i++) {
                if (segs[offset + i] !== compiled.parts[i]) {
                    allMatch = false
                    break
                }
            }
            if (allMatch) return compiled
        }
    }
    return null
}

// --- Rule 6: Unvalidated shell.openExternal ---

interface ElectronShellBindings {
    shellIds: Set<string>
    electronNsIds: Set<string>
}

function isElectronModuleExpr(expr: ts.Expression): boolean {
    let u = unwrapExpr(expr)
    if (ts.isAwaitExpression(u)) u = unwrapExpr(u.expression)
    if (!ts.isCallExpression(u) || u.arguments.length === 0) return false
    const firstArg = getStringLiteralValue(unwrapExpr(u.arguments[0]!))
    if (firstArg !== 'electron') return false
    const callee = unwrapExpr(u.expression)
    if (callee.kind === ts.SyntaxKind.ImportKeyword) return true
    return ts.isIdentifier(callee) && callee.text === 'require'
}

function collectElectronShellBindings(sf: ts.SourceFile): ElectronShellBindings {
    const shellIds = new Set<string>()
    const electronNsIds = new Set<string>()

    const walk = (node: ts.Node) => {
        if (
            ts.isTypeNode(node)
            || ts.isInterfaceDeclaration(node)
            || ts.isTypeAliasDeclaration(node)
            || isAmbientDeclaration(node)
        ) {
            return
        }

        if (
            ts.isImportDeclaration(node)
            && ts.isStringLiteral(node.moduleSpecifier)
            && node.moduleSpecifier.text === 'electron'
            && node.importClause
            && !node.importClause.isTypeOnly
        ) {
            const ic = node.importClause
            if (ic.name) electronNsIds.add(ic.name.text)
            if (ic.namedBindings) {
                if (ts.isNamespaceImport(ic.namedBindings)) {
                    electronNsIds.add(ic.namedBindings.name.text)
                }
                else if (ts.isNamedImports(ic.namedBindings)) {
                    for (const el of ic.namedBindings.elements) {
                        if (el.isTypeOnly) continue
                        const orig = el.propertyName ? el.propertyName.text : el.name.text
                        if (orig === 'shell') shellIds.add(el.name.text)
                    }
                }
            }
            return
        }

        if (ts.isVariableDeclaration(node) && node.initializer) {
            const init = unwrapExpr(node.initializer)
            if (isElectronModuleExpr(init)) {
                if (ts.isIdentifier(node.name)) {
                    electronNsIds.add(node.name.text)
                }
                else if (ts.isObjectBindingPattern(node.name)) {
                    for (const el of node.name.elements) {
                        const propName = el.propertyName
                            ? getPropertyNameText(el.propertyName)
                            : (ts.isIdentifier(el.name) ? el.name.text : null)
                        if (propName === 'shell' && ts.isIdentifier(el.name)) {
                            shellIds.add(el.name.text)
                        }
                    }
                }
            }
            else if (ts.isPropertyAccessExpression(init) && init.name.text === 'shell' && ts.isIdentifier(node.name)) {
                const base = unwrapExpr(init.expression)
                if (
                    isElectronModuleExpr(base)
                    || (ts.isIdentifier(base) && (electronNsIds.has(base.text) || base.text === 'electron'))
                ) {
                    shellIds.add(node.name.text)
                }
            }
        }

        ts.forEachChild(node, walk)
    }

    walk(sf)
    return { shellIds, electronNsIds }
}

function matchElectronOpenExternalCall(
    call: ts.CallExpression,
    bindings: ElectronShellBindings,
): string | null {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'openExternal') return null
    const recv = unwrapExpr(callee.expression)
    if (ts.isIdentifier(recv) && bindings.shellIds.has(recv.text)) {
        return `${recv.text}.openExternal(...)`
    }
    if (ts.isPropertyAccessExpression(recv) && recv.name.text === 'shell') {
        const ns = unwrapExpr(recv.expression)
        if (ts.isIdentifier(ns) && (bindings.electronNsIds.has(ns.text) || ns.text === 'electron')) {
            return `${ns.text}.shell.openExternal(...)`
        }
        if (isElectronModuleExpr(ns)) {
            return 'electron.shell.openExternal(...)'
        }
    }
    return null
}

function isSafeStaticExternalUrl(text: string): boolean {
    const lower = text.trim().toLowerCase()
    return lower.startsWith('https://') || lower.startsWith('http://') || lower.startsWith('mailto:')
}

function isSafeUrlSchemePrefix(text: string): boolean {
    const lower = text.trim().toLowerCase()
    return (
        lower === 'https://'
        || lower === 'http://'
        || lower === 'mailto:'
        || lower === 'https:'
        || lower === 'http:'
    )
}

function isSafeUrlRegexPattern(pattern: string): boolean {
    return /^\^(?:\(\?:?)?(?:https?\??(?::|\|)|mailto:)/i.test(pattern)
}

function isCallToSafeHelper(call: ts.CallExpression, safeHelpers: ReadonlySet<string>): boolean {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return safeHelpers.has(callee.text)
    if (ts.isPropertyAccessExpression(callee)) return safeHelpers.has(callee.name.text)
    return false
}

function isSafeNewUrlExpr(expr: ts.Expression, safeHelpers: ReadonlySet<string>): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isNewExpression(u) || !u.arguments || u.arguments.length === 0) return false
    const ctor = unwrapExpr(u.expression)
    if (!ts.isIdentifier(ctor) || ctor.text !== 'URL') return false
    const first = unwrapExpr(u.arguments[0]!)
    const lit = getStringLiteralValue(first)
    if (lit !== null) {
        if (isSafeStaticExternalUrl(lit)) return true
        if (!lit.includes(':') && u.arguments[1]) {
            const baseLit = getStringLiteralValue(unwrapExpr(u.arguments[1]))
            if (baseLit !== null && isSafeStaticExternalUrl(baseLit)) return true
        }
        return false
    }
    if (ts.isCallExpression(first) && isCallToSafeHelper(first, safeHelpers)) return true
    return false
}

function isSafeOpenExternalArg(
    arg: ts.Expression,
    anchorNode: ts.Node,
    safeHelpers: ReadonlySet<string>,
): boolean {
    const u = unwrapExpr(arg)
    const lit = getStringLiteralValue(u)
    if (lit !== null) return isSafeStaticExternalUrl(lit)

    if (ts.isCallExpression(u)) {
        if (isCallToSafeHelper(u, safeHelpers)) return true
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'toString' && u.arguments.length === 0) {
            const recv = unwrapExpr(callee.expression)
            if (isSafeNewUrlExpr(recv, safeHelpers)) return true
            if (ts.isCallExpression(recv) && isCallToSafeHelper(recv, safeHelpers)) return true
        }
    }

    if (ts.isPropertyAccessExpression(u) && u.name.text === 'href') {
        const recv = unwrapExpr(u.expression)
        if (isSafeNewUrlExpr(recv, safeHelpers)) return true
        if (ts.isCallExpression(recv) && isCallToSafeHelper(recv, safeHelpers)) return true
    }

    if (isSafeNewUrlExpr(u, safeHelpers)) return true

    if (ts.isIdentifier(u)) {
        const init = findLocalConstInitializer(anchorNode, u.text)
        if (init) {
            const initU = unwrapExpr(init)
            const initLit = getStringLiteralValue(initU)
            if (initLit !== null && isSafeStaticExternalUrl(initLit)) return true
            if (ts.isCallExpression(initU) && isCallToSafeHelper(initU, safeHelpers)) return true
            if (isSafeNewUrlExpr(initU, safeHelpers)) return true
        }
    }

    return false
}

const GUARD_FILTER_CALLBACK_METHODS: ReadonlySet<string> = new Set([
    'filter',
    'find',
    'some',
    'every',
    'flatMap',
])

const ITERATION_CALLBACK_METHODS: ReadonlySet<string> = new Set([
    'forEach',
    'map',
    'flatMap',
])

function isCallbackOfMethods(fn: ts.Node, methods: ReadonlySet<string>): boolean {
    if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return false
    const p = fn.parent
    if (!p || !ts.isCallExpression(p)) return false
    const callee = unwrapExpr(p.expression)
    return ts.isPropertyAccessExpression(callee) && methods.has(callee.name.text)
}

function scopeValidatesExternalUrl(scope: ts.Node, safeHelpers: ReadonlySet<string>): boolean {
    let found = false
    const walk = (n: ts.Node, isRoot: boolean) => {
        if (found) return
        if (ts.isTypeNode(n)) return
        if (!isRoot && ts.isFunctionLike(n) && !isCallbackOfMethods(n, GUARD_FILTER_CALLBACK_METHODS)) {
            return
        }

        if (ts.isCallExpression(n)) {
            if (isCallToSafeHelper(n, safeHelpers)) {
                found = true
                return
            }
            const callee = unwrapExpr(n.expression)
            if (
                ts.isPropertyAccessExpression(callee)
                && callee.name.text === 'startsWith'
                && n.arguments[0]
            ) {
                const lit = getStringLiteralValue(unwrapExpr(n.arguments[0]))
                if (lit !== null && isSafeUrlSchemePrefix(lit)) {
                    found = true
                    return
                }
            }
        }
        else if (ts.isPropertyAccessExpression(n) && n.name.text === 'protocol') {
            found = true
            return
        }
        else if (ts.isBindingElement(n)) {
            const propName = n.propertyName
                ? getPropertyNameText(n.propertyName)
                : (ts.isIdentifier(n.name) ? n.name.text : null)
            if (propName === 'protocol') {
                found = true
                return
            }
        }
        else if (ts.isRegularExpressionLiteral(n)) {
            const lastSlash = n.text.lastIndexOf('/')
            if (lastSlash > 1 && isSafeUrlRegexPattern(n.text.slice(1, lastSlash))) {
                found = true
                return
            }
        }
        else if (
            ts.isNewExpression(n)
            && ts.isIdentifier(unwrapExpr(n.expression))
            && (unwrapExpr(n.expression) as ts.Identifier).text === 'RegExp'
            && n.arguments?.[0]
        ) {
            const lit = getStringLiteralValue(unwrapExpr(n.arguments[0]))
            if (lit !== null && isSafeUrlRegexPattern(lit)) {
                found = true
                return
            }
        }

        ts.forEachChild(n, child => walk(child, false))
    }
    walk(scope, true)
    return found
}

function getRootIdentifierOfExpr(expr: ts.Expression): string | null {
    const chain = extractAccessChain(expr)
    if (chain && chain.length >= 1 && chain[0] !== 'this') return chain[0]!
    const u = unwrapExpr(expr)
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            const recvChain = extractAccessChain(callee.expression)
            if (recvChain && recvChain.length >= 1 && recvChain[0] !== 'this') return recvChain[0]!
        }
    }
    return null
}

function hasOpenExternalValidationInScope(
    callNode: ts.CallExpression,
    arg: ts.Expression,
    safeHelpers: ReadonlySet<string>,
): boolean {
    const argRootIdent = getRootIdentifierOfExpr(arg)
    let cur: ts.Node | undefined = callNode.parent
    let checkedFunction = false

    while (cur) {
        if (ts.isFunctionLike(cur)) {
            const body = 'body' in cur && cur.body ? cur.body : cur
            if (scopeValidatesExternalUrl(body, safeHelpers)) return true
            checkedFunction = true
            // Stop walking up if this function declares the argument root identifier (or if arg has no captured identifier)
            if (!argRootIdent || scopeDeclaresIdentifier(cur, argRootIdent)) return false
            if (ts.isBlock(body) && scopeDeclaresIdentifier(body, argRootIdent)) return false
        }
        else if (!checkedFunction && (ts.isBlock(cur) || ts.isSourceFile(cur))) {
            if (scopeValidatesExternalUrl(cur, safeHelpers)) return true
            if (ts.isSourceFile(cur)) return false
        }
        cur = cur.parent
    }
    return false
}

// --- Rule 7: Unguarded *.webContents.send ---

function matchWebContentsSendCall(call: ts.CallExpression): string | null {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'send') return null
    const recv = unwrapExpr(callee.expression)
    if (!ts.isPropertyAccessExpression(recv) || recv.name.text !== 'webContents') return null
    const chain = extractAccessChain(callee)
    return chain ? `${chain.join('.')}(...)` : '*.webContents.send(...)'
}

function findEnclosingClass(node: ts.Node): ts.ClassLikeDeclaration | null {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isClassLike(cur)) return cur
        cur = cur.parent
    }
    return null
}

function findClassMemberFunction(
    cls: ts.ClassLikeDeclaration,
    memberName: string,
    gettersOnly = false,
): ts.FunctionLikeDeclaration | null {
    for (const member of cls.members) {
        if (!member.name) continue
        const name = getPropertyNameText(member.name)
        if (name !== memberName) continue
        if (ts.isGetAccessorDeclaration(member) && member.body) return member
        if (gettersOnly) continue
        if (ts.isMethodDeclaration(member) && member.body) return member
        if (ts.isPropertyDeclaration(member) && member.initializer) {
            const init = unwrapExpr(member.initializer)
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) return init
        }
    }
    return null
}

function findScopedHelperFunction(
    anchorNode: ts.Node,
    sf: ts.SourceFile,
    fnName: string,
): ts.FunctionLikeDeclaration | null {
    let cur: ts.Node | undefined = anchorNode.parent
    while (cur) {
        if (ts.isBlock(cur) || ts.isModuleBlock(cur) || ts.isSourceFile(cur)) {
            for (const stmt of cur.statements) {
                if (ts.isFunctionDeclaration(stmt) && stmt.name?.text === fnName && stmt.body) {
                    return stmt
                }
                if (ts.isVariableStatement(stmt)) {
                    for (const decl of stmt.declarationList.declarations) {
                        if (ts.isIdentifier(decl.name) && decl.name.text === fnName && decl.initializer) {
                            const init = unwrapExpr(decl.initializer)
                            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                                return init
                            }
                        }
                    }
                }
            }
        }
        cur = cur.parent
    }
    return findLocalFunctionByName(sf, fnName)
}

function nodeHasWindowGuard(
    root: ts.Node,
    safeGuards: ReadonlySet<string>,
    sf: ts.SourceFile,
    enclosingClass: ts.ClassLikeDeclaration | null,
    visited: Set<ts.Node>,
    depth = 0,
): boolean {
    if (visited.has(root)) return false
    visited.add(root)

    let found = false
    const walk = (n: ts.Node, isRoot: boolean) => {
        if (found) return
        if (ts.isTypeNode(n)) return
        if (!isRoot && ts.isFunctionLike(n) && !isCallbackOfMethods(n, GUARD_FILTER_CALLBACK_METHODS)) {
            return
        }

        if (ts.isPropertyAccessExpression(n) && safeGuards.has(n.name.text)) {
            found = true
            return
        }
        if (ts.isIdentifier(n) && safeGuards.has(n.text) && isStandaloneValueIdentifier(n)) {
            found = true
            return
        }

        if (depth < 4) {
            if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                if (ts.isIdentifier(callee)) {
                    const helper = findScopedHelperFunction(n, sf, callee.text)
                    if (helper?.body && nodeHasWindowGuard(helper.body, safeGuards, sf, enclosingClass, visited, depth + 1)) {
                        found = true
                        return
                    }
                }
                else if (
                    ts.isPropertyAccessExpression(callee)
                    && unwrapExpr(callee.expression).kind === ts.SyntaxKind.ThisKeyword
                    && enclosingClass
                ) {
                    const member = findClassMemberFunction(enclosingClass, callee.name.text)
                    if (member?.body && nodeHasWindowGuard(member.body, safeGuards, sf, enclosingClass, visited, depth + 1)) {
                        found = true
                        return
                    }
                }
            }
            else if (
                ts.isPropertyAccessExpression(n)
                && unwrapExpr(n.expression).kind === ts.SyntaxKind.ThisKeyword
                && enclosingClass
                && !(n.parent && ts.isCallExpression(n.parent) && n.parent.expression === n)
            ) {
                const getter = findClassMemberFunction(enclosingClass, n.name.text, true)
                if (getter?.body && nodeHasWindowGuard(getter.body, safeGuards, sf, enclosingClass, visited, depth + 1)) {
                    found = true
                    return
                }
            }
        }

        ts.forEachChild(n, child => walk(child, false))
    }

    walk(root, true)
    return found
}

function isWebContentsSendGuarded(
    callNode: ts.CallExpression,
    safeGuards: ReadonlySet<string>,
    sf: ts.SourceFile,
): boolean {
    if (isInsideTryCatchBlock(callNode)) return true

    const enclosingClass = findEnclosingClass(callNode)
    const visited = new Set<ts.Node>()
    let cur: ts.Node | undefined = callNode.parent

    while (cur) {
        if (ts.isFunctionLike(cur)) {
            const body = 'body' in cur && cur.body ? cur.body : cur
            if (nodeHasWindowGuard(body, safeGuards, sf, enclosingClass, visited)) return true
            // If this send is inside a synchronous `.forEach`/`.map` callback, also check the enclosing function/chain
            if (!isCallbackOfMethods(cur, ITERATION_CALLBACK_METHODS)) {
                return false
            }
        }
        else if (ts.isSourceFile(cur)) {
            return nodeHasWindowGuard(cur, safeGuards, sf, enclosingClass, visited)
        }
        cur = cur.parent
    }
    return false
}

// --- Rule 8: Optional Ratchet Rules ---

function isSentinelExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isArrayLiteralExpression(u)) return u.elements.length === 0
    if (ts.isObjectLiteralExpression(u)) return u.properties.length === 0
    if (ts.isPrefixUnaryExpression(u)) return ts.isNumericLiteral(unwrapExpr(u.operand))
    if (ts.isVoidExpression(u)) return ts.isNumericLiteral(unwrapExpr(u.expression))
    if (ts.isIdentifier(u)) return u.text === 'undefined'
    return (
        ts.isStringLiteral(u)
        || ts.isNoSubstitutionTemplateLiteral(u)
        || ts.isNumericLiteral(u)
        || u.kind === ts.SyntaxKind.TrueKeyword
        || u.kind === ts.SyntaxKind.FalseKeyword
        || u.kind === ts.SyntaxKind.NullKeyword
    )
}

function isSentinelCatchCallback(arg: ts.Expression): boolean {
    const fn = unwrapExpr(arg)
    if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return false
    if (ts.isBlock(fn.body)) {
        if (fn.body.statements.length === 0) return true
        if (fn.body.statements.length === 1) {
            const only = fn.body.statements[0]!
            if (ts.isReturnStatement(only)) {
                return !only.expression || isSentinelExpr(only.expression)
            }
        }
        return false
    }
    return isSentinelExpr(fn.body)
}

function hasAdjacentCommentMarker(
    sf: ts.SourceFile,
    text: string,
    callNode: ts.CallExpression,
    marker: string,
): boolean {
    const line0 = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line
    const callStartLine = line0(callNode.getStart(sf))
    const callEndLine = line0(callNode.end)

    const comments: ts.CommentRange[] = []
    for (let p: ts.Node | undefined = callNode; p; p = p.parent) {
        const leading = ts.getLeadingCommentRanges(text, p.getFullStart())
        if (leading) comments.push(...leading)
        const trailing = ts.getTrailingCommentRanges(text, p.end)
        if (trailing) comments.push(...trailing)
        if (ts.isStatement(p) || ts.isClassElement(p) || ts.isObjectLiteralElementLike(p)) {
            break
        }
    }
    for (const arg of callNode.arguments) {
        const leading = ts.getLeadingCommentRanges(text, arg.getFullStart())
        if (leading) comments.push(...leading)
        const trailing = ts.getTrailingCommentRanges(text, arg.end)
        if (trailing) comments.push(...trailing)
    }

    return comments.some(
        c =>
            text.slice(c.pos, c.end).includes(marker)
            && line0(c.end) >= callStartLine - 1
            && line0(c.pos) <= callEndLine,
    )
}

// --- Per-File AST Analyzer ---

interface FileCheckOptions {
    normFile: string
    forbiddenRules: readonly CompiledForbiddenRule[]
    forbiddenCallRules: readonly CompiledForbiddenCallRule[]
    checkPosixAndShell: boolean
    checkStdinWrite: boolean
    checkOpenExternal: boolean
    safeExternalUrlHelpers: ReadonlySet<string>
    checkWebContentsSend: boolean
    safeWindowGuards: ReadonlySet<string>
    checkEmptyCatch: boolean
    checkSentinelCatch: boolean
    checkUnreasonedInterval: boolean
    intervalReasonMarker: string
}

function analyzeFile(
    file: string,
    text: string,
    opts: FileCheckOptions,
    out: PlatformHygieneFinding[],
): void {
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, getScriptKind(file))
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1

    const hasOneSegmentForbidden = opts.forbiddenRules.some(r => r.parts.length === 1)
    const electronBindings = opts.checkOpenExternal ? collectElectronShellBindings(sf) : null
    const scopeStack: Set<string>[] = []

    const isShadowed = (ident: string): boolean => {
        for (let i = scopeStack.length - 1; i >= 0; i--) {
            if (scopeStack[i]!.has(ident)) return true
        }
        return false
    }

    const inspectObjectBindingPattern = (
        pattern: ts.ObjectBindingPattern,
        baseChain: readonly string[],
    ): void => {
        for (const el of pattern.elements) {
            if (el.dotDotDotToken) continue
            const propName = el.propertyName
                ? getPropertyNameText(el.propertyName)
                : (ts.isIdentifier(el.name) ? el.name.text : null)
            if (!propName) continue
            const nextChain = [...baseChain, propName]
            const matched = matchForbiddenRule(nextChain, opts.forbiddenRules, isShadowed)
            if (matched) {
                out.push(makeForbiddenFinding(file, lineOf(el.getStart(sf)), matched.rule))
            }
            if (ts.isObjectBindingPattern(el.name)) {
                inspectObjectBindingPattern(el.name, nextChain)
            }
        }
    }

    const inspectObjectAssignmentPattern = (
        objLit: ts.ObjectLiteralExpression,
        baseChain: readonly string[],
    ): void => {
        for (const prop of objLit.properties) {
            if (ts.isShorthandPropertyAssignment(prop)) {
                const nextChain = [...baseChain, prop.name.text]
                const matched = matchForbiddenRule(nextChain, opts.forbiddenRules, isShadowed)
                if (matched) {
                    out.push(makeForbiddenFinding(file, lineOf(prop.getStart(sf)), matched.rule))
                }
            }
            else if (ts.isPropertyAssignment(prop)) {
                const propName = getPropertyNameText(prop.name)
                if (!propName) continue
                const nextChain = [...baseChain, propName]
                const matched = matchForbiddenRule(nextChain, opts.forbiddenRules, isShadowed)
                if (matched) {
                    out.push(makeForbiddenFinding(file, lineOf(prop.getStart(sf)), matched.rule))
                }
                const init = unwrapExpr(prop.initializer)
                if (ts.isObjectLiteralExpression(init)) {
                    inspectObjectAssignmentPattern(init, nextChain)
                }
            }
        }
    }

    const walk = (node: ts.Node): void => {
        // Skip all type-only AST subtrees and ambient declarations
        if (
            ts.isTypeNode(node)
            || ts.isInterfaceDeclaration(node)
            || ts.isTypeAliasDeclaration(node)
            || ts.isTypeParameterDeclaration(node)
            || isAmbientDeclaration(node)
        ) {
            return
        }

        const pushedScope = isScopeNode(node)
        if (pushedScope) {
            scopeStack.push(collectScopeDeclarations(node))
        }

        try {
            // 1. Forbidden global / boundary access
            if (opts.forbiddenRules.length > 0) {
                if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
                    const chain = extractAccessChain(node)
                    if (chain) {
                        const matched = matchForbiddenRule(chain, opts.forbiddenRules, isShadowed)
                        if (matched) {
                            out.push(makeForbiddenFinding(file, lineOf(node.getStart(sf)), matched.rule))
                        }
                    }
                }
                else if (hasOneSegmentForbidden && ts.isIdentifier(node) && isStandaloneValueIdentifier(node)) {
                    const matched = matchForbiddenRule([node.text], opts.forbiddenRules, isShadowed)
                    if (matched) {
                        out.push(makeForbiddenFinding(file, lineOf(node.getStart(sf)), matched.rule))
                    }
                }
                else if (ts.isVariableDeclaration(node) && ts.isObjectBindingPattern(node.name) && node.initializer) {
                    const baseChain = extractAccessChain(node.initializer)
                    if (baseChain) {
                        inspectObjectBindingPattern(node.name, baseChain)
                    }
                }
                else if (ts.isParameter(node) && ts.isObjectBindingPattern(node.name) && node.initializer) {
                    const baseChain = extractAccessChain(node.initializer)
                    if (baseChain) {
                        inspectObjectBindingPattern(node.name, baseChain)
                    }
                }
                else if (
                    ts.isBinaryExpression(node)
                    && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
                ) {
                    const left = unwrapExpr(node.left)
                    if (ts.isObjectLiteralExpression(left)) {
                        const baseChain = extractAccessChain(node.right)
                        if (baseChain) {
                            inspectObjectAssignmentPattern(left, baseChain)
                        }
                    }
                }
            }

            // 2. Hardcoded POSIX /tmp paths
            if (opts.checkPosixAndShell) {
                if (
                    (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node))
                    && isPosixTmpPath(node.text)
                    && !isModuleSpecifierLiteral(node)
                    && !isInsideUrlContext(node)
                    && !isInsideTmpdirArrayLiteral(node)
                    && !isUiCopyOrExampleLiteral(node)
                ) {
                    const preview = truncatePreview(ts.isTemplateHead(node) ? `${node.text}\${...}` : node.text)
                    out.push({
                        kind: 'posix-tmp-hardcode',
                        file,
                        line: lineOf(node.getStart(sf)),
                        symbol: preview,
                        detail: `Hardcoded POSIX temp path ${JSON.stringify(preview)} breaks on Windows and ignores OS temp dir overrides`,
                        fix: `Use path.join(os.tmpdir(), ...) instead of hardcoding '/tmp'`,
                    })
                }
            }

            // CallExpression-based checks
            if (ts.isCallExpression(node)) {
                // 1b. Forbidden calls
                if (opts.forbiddenCallRules.length > 0) {
                    const matchedCall = matchForbiddenCallRule(node.expression, opts.forbiddenCallRules)
                    if (
                        matchedCall
                        && !(matchedCall.rule.allowInTry && isInsideTryCatchBlock(node))
                        && !hasAdjacentCommentMarker(sf, text, node, REMELT_OK_MARKER)
                    ) {
                        out.push({
                            kind: 'forbidden-call',
                            file,
                            line: lineOf(node.getStart(sf)),
                            symbol: matchedCall.trimmed,
                            detail: matchedCall.rule.detail,
                            fix: matchedCall.rule.fix,
                        })
                    }
                }

                // 3. Unsafe shell spawn
                if (opts.checkPosixAndShell) {
                    const spawnName = getSpawnCalleeName(node.expression)
                    if (spawnName) {
                        const optIdx = findShellTrueOptionIndex(node.arguments)
                        if (optIdx >= 1) {
                            let hasDynamic = false
                            for (let i = 0; i < optIdx; i++) {
                                if (containsDynamicInterpolation(node.arguments[i]!, node)) {
                                    hasDynamic = true
                                    break
                                }
                            }
                            if (hasDynamic) {
                                out.push({
                                    kind: 'unsafe-shell-spawn',
                                    file,
                                    line: lineOf(node.getStart(sf)),
                                    symbol: `${spawnName}(..., { shell: true })`,
                                    detail: `Calling ${spawnName} with { shell: true } and dynamic interpolation is prone to Windows cmd.exe quoting bugs and shell injection`,
                                    fix: `Pass command arguments as an array without { shell: true } (resolve executable directly)`,
                                })
                            }
                        }
                    }
                }

                // 4. Unguarded child process stdin write/end
                if (opts.checkStdinWrite) {
                    const callee = unwrapExpr(node.expression)
                    if (ts.isPropertyAccessExpression(callee)) {
                        const method = callee.name.text
                        if (method === 'write' || (method === 'end' && !isNonDataEndCall(node))) {
                            const receiverChain = extractAccessChain(callee.expression)
                            if (
                                receiverChain
                                && receiverChain.length >= 2
                                && receiverChain[receiverChain.length - 1] === 'stdin'
                                && receiverChain[0] !== 'process'
                            ) {
                                const targetKey = receiverChain.join('.')
                                const rootSegment = receiverChain[0]!
                                const searchScope = findStdinGuardSearchScope(node, rootSegment)
                                if (
                                    !hasStdinErrorListenerInScope(searchScope, targetKey, rootSegment)
                                    && !isFactoryOrPropAssignmentGuarded(sf, searchScope, receiverChain)
                                ) {
                                    out.push({
                                        kind: 'unguarded-stdin-write',
                                        file,
                                        line: lineOf(node.getStart(sf)),
                                        symbol: `${targetKey}.${method}(...)`,
                                        detail: `Writing to ${targetKey} without an '${targetKey}.on("error", ...)' listener crashes the process with unhandled EPIPE if the child exits early`,
                                        fix: `Register ${targetKey}.on('error', ...) (e.g. handle EPIPE) before calling ${targetKey}.${method}(...)`,
                                    })
                                }
                            }
                        }
                    }
                }

                // 5. Unvalidated Electron shell.openExternal
                if (opts.checkOpenExternal && electronBindings && node.arguments.length > 0) {
                    const openExternalSymbol = matchElectronOpenExternalCall(node, electronBindings)
                    if (openExternalSymbol) {
                        const firstArg = node.arguments[0]!
                        if (
                            !isSafeOpenExternalArg(firstArg, node, opts.safeExternalUrlHelpers)
                            && !hasOpenExternalValidationInScope(node, firstArg, opts.safeExternalUrlHelpers)
                            && !hasAdjacentCommentMarker(sf, text, node, REMELT_OK_MARKER)
                        ) {
                            out.push({
                                kind: 'unvalidated-open-external',
                                file,
                                line: lineOf(node.getStart(sf)),
                                symbol: openExternalSymbol,
                                detail: 'Calling Electron shell.openExternal() without validating the URL scheme can launch arbitrary OS protocol handlers or local executables',
                                fix: 'Validate the URL scheme (e.g. isSafeExternalUrl(url) or checking new URL(url).protocol against https:/http:/mailto:) before calling shell.openExternal()',
                            })
                        }
                    }
                }

                // 6. Unguarded Electron *.webContents.send
                if (opts.checkWebContentsSend) {
                    const sendSymbol = matchWebContentsSendCall(node)
                    if (
                        sendSymbol
                        && !isWebContentsSendGuarded(node, opts.safeWindowGuards, sf)
                        && !hasAdjacentCommentMarker(sf, text, node, REMELT_OK_MARKER)
                    ) {
                        out.push({
                            kind: 'unguarded-webcontents-send',
                            file,
                            line: lineOf(node.getStart(sf)),
                            symbol: sendSymbol,
                            detail: `Calling ${sendSymbol} without checking window/webContents destruction or wrapping in try/catch throws if the window closed during an async turn`,
                            fix: 'Guard with !win.isDestroyed() / canReceive(win) (or a helper that checks it) or wrap in try { ... } catch before sending',
                        })
                    }
                }

                // 7. Optional ratchet: sentinel catch
                if (opts.checkSentinelCatch) {
                    const callee = unwrapExpr(node.expression)
                    if (
                        ts.isPropertyAccessExpression(callee)
                        && callee.name.text === 'catch'
                        && node.arguments[0]
                        && isSentinelCatchCallback(node.arguments[0])
                    ) {
                        out.push({
                            kind: 'sentinel-catch',
                            file,
                            line: lineOf(callee.name.getStart(sf)),
                            symbol: '.catch(...)',
                            detail: 'Promise .catch() silently swallows rejections by returning a sentinel fallback value',
                            fix: 'Log or propagate the error instead of silently returning a sentinel literal',
                        })
                    }
                }

                // 8. Optional ratchet: unreasoned setInterval
                if (opts.checkUnreasonedInterval) {
                    const callee = unwrapExpr(node.expression)
                    const isSetInterval = (ts.isIdentifier(callee) && callee.text === 'setInterval')
                        || (ts.isPropertyAccessExpression(callee) && callee.name.text === 'setInterval')
                    if (isSetInterval && !hasAdjacentCommentMarker(sf, text, node, opts.intervalReasonMarker)) {
                        out.push({
                            kind: 'unreasoned-interval',
                            file,
                            line: lineOf(node.getStart(sf)),
                            symbol: 'setInterval',
                            detail: `setInterval() without an adjacent '${opts.intervalReasonMarker}' justification comment`,
                            fix: `Prefer event-driven updates or add '// ${opts.intervalReasonMarker} <reason>' adjacent to setInterval()`,
                        })
                    }
                }
            }

            // 5. Optional ratchet: empty catch
            if (opts.checkEmptyCatch && ts.isCatchClause(node) && node.block.statements.length === 0) {
                out.push({
                    kind: 'empty-catch',
                    file,
                    line: lineOf(node.getStart(sf)),
                    symbol: 'catch {}',
                    detail: 'Empty catch block silently swallows thrown errors',
                    fix: 'Handle, log, or rethrow the caught error instead of leaving catch {} empty',
                })
            }

            ts.forEachChild(node, walk)
        }
        finally {
            if (pushedScope) scopeStack.pop()
        }
    }

    walk(sf)
}

export function analyzePlatformHygiene(
    fileContents: ReadonlyMap<string, string>,
    config?: PlatformHygieneConfig,
): PlatformHygieneReport {
    if (config?.enabled === false) {
        return {
            findings: [],
            counts: createEmptyCounts(),
        }
    }

    const checkCrossPlatform = config?.checkCrossPlatform ?? true
    const checkOpenExternal = config?.checkOpenExternal ?? true
    const safeExternalUrlHelpers = new Set(config?.safeExternalUrlHelpers ?? DEFAULT_SAFE_EXTERNAL_URL_HELPERS)
    const checkWebContentsSend = config?.checkWebContentsSend ?? true
    const safeWindowGuards = new Set(config?.safeWindowGuards ?? DEFAULT_SAFE_WINDOW_GUARDS)
    const checkEmptyCatch = config?.checkEmptyCatch ?? false
    const checkSentinelCatch = config?.checkSentinelCatch ?? false
    const checkUnreasonedInterval = config?.checkUnreasonedInterval ?? false
    const intervalReasonMarker = config?.intervalReasonMarker ?? 'poll-ok:'
    const platformPrefixes = config?.platformPrefixes
    const ignoreFiles = config?.ignoreFiles
    const forbiddenGlobals = config?.forbiddenGlobals
    const forbiddenCalls = config?.forbiddenCalls

    const findings: PlatformHygieneFinding[] = []

    for (const [rawFile, text] of fileContents) {
        const normFile = normalizePath(rawFile)
        if (!isAnalyzableSourceFile(normFile)) continue
        if (matchesAnyPrefix(normFile, ignoreFiles)) continue

        const isTest = isTestFile(normFile)
        const forbiddenRules = compileForbiddenRules(normFile, isTest, forbiddenGlobals)
        const forbiddenCallRules = compileForbiddenCallRules(normFile, isTest, forbiddenCalls)
        const inPlatformExempt = matchesAnyPrefix(normFile, platformPrefixes)

        const checkPosixAndShell = checkCrossPlatform && !isTest && !inPlatformExempt
        const checkStdinWrite = checkCrossPlatform && !isTest
        const runOpenExternal = checkOpenExternal && !isTest
        const runWebContentsSend = checkWebContentsSend && !isTest
        const runEmptyCatch = checkEmptyCatch && !isTest
        const runSentinelCatch = checkSentinelCatch && !isTest
        const runInterval = checkUnreasonedInterval && !isTest

        if (
            forbiddenRules.length === 0
            && forbiddenCallRules.length === 0
            && !checkPosixAndShell
            && !checkStdinWrite
            && !runOpenExternal
            && !runWebContentsSend
            && !runEmptyCatch
            && !runSentinelCatch
            && !runInterval
        ) {
            continue
        }

        analyzeFile(
            rawFile,
            text,
            {
                normFile,
                forbiddenRules,
                forbiddenCallRules,
                checkPosixAndShell,
                checkStdinWrite,
                checkOpenExternal: runOpenExternal,
                safeExternalUrlHelpers,
                checkWebContentsSend: runWebContentsSend,
                safeWindowGuards,
                checkEmptyCatch: runEmptyCatch,
                checkSentinelCatch: runSentinelCatch,
                checkUnreasonedInterval: runInterval,
                intervalReasonMarker,
            },
            findings,
        )
    }

    findings.sort(
        (a, b) =>
            a.file.localeCompare(b.file)
            || a.line - b.line
            || a.kind.localeCompare(b.kind)
            || a.symbol.localeCompare(b.symbol),
    )

    const counts = createEmptyCounts()
    for (const f of findings) {
        counts[f.kind]++
    }

    return { findings, counts }
}
