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
//   8. unsafe-basename-join       `path.basename(x)` passed to `path.join`/`path.resolve` without
//                                 validating against `.` / `..` or containment (`path.basename('..') === '..'`).
//   9. non-ascii-header-json      `headers.set(..., JSON.stringify(...))` where Fetch ByteString throws
//                                 on non-Latin1 characters (CJK, emoji).
//  10. hardcoded-secret-fallback  `env.<SECRET> ?? 'literal'` / `|| 'literal'` hardcoded fallback key.
//  11. windows-env-path-spread    `{ ...process.env, PATH: ... }` causes Path/PATH duplicate collision on Windows.
//  12. unsafe-home-path           Cross-platform home-dir traps: bare `process.env.HOME`, unguarded
//                                 `expr.startsWith(homedir())`, and `expr.replace(/^~/, dynamicHome)`.
//  13. Optional ratchet rules (opt-in, default false):
//      - empty-catch              Empty `catch {}` block.
//      - sentinel-catch           `.catch(() => null/false/''/[]/{}/undefined/0)` silent fallback.
//      - unreasoned-interval      `setInterval(...)` without an adjacent reason comment (`poll-ok:`).
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'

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
    /** Check unvalidated path.basename() passed into path.join()/path.resolve(). Default: true. */
    checkUnsafeBasenameJoin?: boolean
    /** Check Fetch Headers.set(..., JSON.stringify(...)) ByteString crashes. Default: true. */
    checkNonAsciiHeaderJson?: boolean
    /** Check hardcoded fallback literals for secret env vars. Default: true. */
    checkHardcodedSecretFallback?: boolean
    /** Check { ...process.env, PATH: ... } Windows Path/PATH collision. Default: checkCrossPlatform (true). */
    checkWindowsEnvPathSpread?: boolean
    /** Check cross-platform home-directory traps. Default: checkCrossPlatform (true). */
    checkUnsafeHomePath?: boolean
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
    | 'unsafe-basename-join'
    | 'non-ascii-header-json'
    | 'hardcoded-secret-fallback'
    | 'windows-env-path-spread'
    | 'unsafe-home-path'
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
        'unsafe-basename-join': 0,
        'non-ascii-header-json': 0,
        'hardcoded-secret-fallback': 0,
        'windows-env-path-spread': 0,
        'unsafe-home-path': 0,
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

const ARCHRAY_OK_MARKER = 'archray-ok:'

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
        'unsafe-basename-join': 0,
        'non-ascii-header-json': 0,
        'hardcoded-secret-fallback': 0,
        'windows-env-path-spread': 0,
        'unsafe-home-path': 0,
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

const STRING_INSPECTION_METHODS: ReadonlySet<string> = new Set([
    'startsWith',
    'endsWith',
    'includes',
    'indexOf',
    'lastIndexOf',
    'replace',
    'replaceAll',
    'split',
])

const EQUALITY_OPERATOR_KINDS: ReadonlySet<ts.SyntaxKind> = new Set([
    ts.SyntaxKind.EqualsEqualsEqualsToken,
    ts.SyntaxKind.ExclamationEqualsEqualsToken,
    ts.SyntaxKind.EqualsEqualsToken,
    ts.SyntaxKind.ExclamationEqualsToken,
])

function isPosixTmpPath(text: string): boolean {
    return text === '/tmp' || text.startsWith('/tmp/')
}

function unwrapLiteralContext(node: ts.Node): ts.Node {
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
    return cur
}

function isStringComparisonOrInspectionLiteral(node: ts.Node): boolean {
    const cur = unwrapLiteralContext(node)
    const parent = cur.parent
    if (!parent) return false

    if (
        ts.isBinaryExpression(parent)
        && EQUALITY_OPERATOR_KINDS.has(parent.operatorToken.kind)
        && (parent.left === cur || parent.right === cur)
    ) {
        return true
    }

    if (ts.isCaseClause(parent) && parent.expression === cur) {
        return true
    }

    if (ts.isCallExpression(parent) && parent.arguments.some(arg => arg === cur)) {
        const callee = unwrapExpr(parent.expression)
        let methodName: string | null = null
        if (ts.isPropertyAccessExpression(callee)) {
            methodName = callee.name.text
        }
        else if (ts.isElementAccessExpression(callee)) {
            methodName = getStringLiteralValue(unwrapExpr(callee.argumentExpression))
        }
        if (methodName !== null && STRING_INSPECTION_METHODS.has(methodName)) {
            return true
        }
    }

    return false
}

function isUiCopyOrExampleLiteral(node: ts.Node): boolean {
    let cur = unwrapLiteralContext(node)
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
                const isConst = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && decl.name.text === identName) {
                        return isConst && decl.initializer ? decl.initializer : null
                    }
                    if (!ts.isIdentifier(decl.name)) {
                        const names = new Set<string>()
                        collectBindingNames(decl.name, names)
                        if (names.has(identName)) return null
                    }
                }
            }
        }
        if (ts.isFunctionLike(cur)) {
            // Stop if parameter shadows this name
            const pNames = new Set<string>()
            for (const p of cur.parameters) collectBindingNames(p.name, pNames)
            if (pNames.has(identName)) {
                return null
            }
        }
        else if (ts.isCatchClause(cur) && cur.variableDeclaration) {
            const cNames = new Set<string>()
            collectBindingNames(cur.variableDeclaration.name, cNames)
            if (cNames.has(identName)) return null
        }
        else if (
            (ts.isForStatement(cur) || ts.isForInStatement(cur) || ts.isForOfStatement(cur))
            && cur.initializer
            && ts.isVariableDeclarationList(cur.initializer)
        ) {
            const fNames = new Set<string>()
            for (const d of cur.initializer.declarations) collectBindingNames(d.name, fNames)
            if (fNames.has(identName)) return null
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

function isSafeUrlLiteralOrTemplate(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    const lit = getStringLiteralValue(u)
    if (lit !== null) return isSafeStaticExternalUrl(lit)
    if (ts.isTemplateExpression(u)) {
        return isSafeStaticExternalUrl(u.head.text)
    }
    return false
}

function isSafeNewUrlExpr(
    expr: ts.Expression,
    anchorNode: ts.Node,
    safeHelpers: ReadonlySet<string>,
    depth = 0,
): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isNewExpression(u) || !u.arguments || u.arguments.length === 0) return false
    const ctor = unwrapExpr(u.expression)
    if (!ts.isIdentifier(ctor) || ctor.text !== 'URL') return false
    const first = unwrapExpr(u.arguments[0]!)
    if (isSafeUrlLiteralOrTemplate(first)) return true
    if (depth <= 3 && ts.isIdentifier(first)) {
        const init = findLocalConstInitializer(anchorNode, first.text)
        if (init && isSafeUrlLiteralOrTemplate(init)) return true
    }
    const firstLit = getStringLiteralValue(first)
    const isSafeRelativeFirst = (firstLit !== null && !firstLit.includes(':'))
        || (ts.isTemplateExpression(first) && first.head.text.startsWith('/') && !first.head.text.includes(':'))
    if (isSafeRelativeFirst && u.arguments[1]) {
        const base = unwrapExpr(u.arguments[1])
        if (isSafeUrlLiteralOrTemplate(base)) return true
        if (depth <= 3 && ts.isIdentifier(base)) {
            const baseInit = findLocalConstInitializer(anchorNode, base.text)
            if (baseInit && isSafeUrlLiteralOrTemplate(baseInit)) return true
        }
        return false
    }
    if (ts.isCallExpression(first) && isCallToSafeHelper(first, safeHelpers)) return true
    return false
}

function isConstUrlMutatedInScope(initExpr: ts.Expression, identName: string): boolean {
    const decl = initExpr.parent
    const declList = decl?.parent
    const varStmt = declList?.parent
    const scope = varStmt?.parent
    if (!scope || (!ts.isBlock(scope) && !ts.isSourceFile(scope) && !ts.isModuleBlock(scope))) {
        return false
    }
    let mutated = false
    const walk = (n: ts.Node, isRoot: boolean) => {
        if (mutated) return
        if (!isRoot && isScopeNode(n) && scopeDeclaresIdentifier(n, identName)) return
        if (ts.isBinaryExpression(n) && ASSIGN_OPERATORS.has(n.operatorToken.kind)) {
            const left = unwrapExpr(n.left)
            if (ts.isPropertyAccessExpression(left) && (left.name.text === 'href' || left.name.text === 'protocol')) {
                const recv = unwrapExpr(left.expression)
                if (ts.isIdentifier(recv) && recv.text === identName) {
                    mutated = true
                    return
                }
            }
        }
        ts.forEachChild(n, child => walk(child, false))
    }
    walk(scope, true)
    return mutated
}

function isSafeOpenExternalArg(
    arg: ts.Expression,
    anchorNode: ts.Node,
    safeHelpers: ReadonlySet<string>,
    depth = 0,
): boolean {
    if (depth > 3) return false
    const u = unwrapExpr(arg)
    if (isSafeUrlLiteralOrTemplate(u)) return true

    if (ts.isCallExpression(u)) {
        if (isCallToSafeHelper(u, safeHelpers)) return true
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'toString' && u.arguments.length === 0) {
            return isSafeOpenExternalArg(callee.expression, anchorNode, safeHelpers, depth + 1)
        }
        if (ts.isIdentifier(callee) && callee.text === 'String' && u.arguments.length === 1) {
            return isSafeOpenExternalArg(u.arguments[0]!, anchorNode, safeHelpers, depth + 1)
        }
    }

    if (ts.isPropertyAccessExpression(u) && u.name.text === 'href') {
        return isSafeOpenExternalArg(u.expression, anchorNode, safeHelpers, depth + 1)
    }

    if (isSafeNewUrlExpr(u, anchorNode, safeHelpers, depth)) return true

    if (ts.isIdentifier(u)) {
        const init = findLocalConstInitializer(anchorNode, u.text)
        if (init && !isConstUrlMutatedInScope(init, u.text)) {
            return isSafeOpenExternalArg(init, init, safeHelpers, depth + 1)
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
    node: ts.Node,
    marker: string,
): boolean {
    const line0 = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line
    const nodeStartLine = line0(node.getStart(sf))
    const nodeEndLine = line0(node.end)

    const comments: ts.CommentRange[] = []
    for (let p: ts.Node | undefined = node; p; p = p.parent) {
        const leading = ts.getLeadingCommentRanges(text, p.getFullStart())
        if (leading) comments.push(...leading)
        const trailing = ts.getTrailingCommentRanges(text, p.end)
        if (trailing) comments.push(...trailing)
        if (text[p.end] === ',' || text[p.end] === ';') {
            const afterPunct = ts.getTrailingCommentRanges(text, p.end + 1)
            if (afterPunct) comments.push(...afterPunct)
        }
        if (ts.isStatement(p) || ts.isClassElement(p) || ts.isObjectLiteralElementLike(p)) {
            break
        }
    }
    if (ts.isCallExpression(node)) {
        for (const arg of node.arguments) {
            const leading = ts.getLeadingCommentRanges(text, arg.getFullStart())
            if (leading) comments.push(...leading)
            const trailing = ts.getTrailingCommentRanges(text, arg.end)
            if (trailing) comments.push(...trailing)
        }
    }

    return comments.some(
        c =>
            text.slice(c.pos, c.end).includes(marker)
            && line0(c.end) >= nodeStartLine - 1
            && line0(c.pos) <= nodeEndLine,
    )
}

// --- Rule 9: Unsafe path.basename() Join ---

interface PathModuleBindings {
    pathNsIds: Set<string>
    basenameIds: Set<string>
    dirnameIds: Set<string>
    joinIds: Set<string>
    relativeIds: Set<string>
}

const NODE_PATH_MODULES: ReadonlySet<string> = new Set([
    'path',
    'node:path',
    'path/posix',
    'node:path/posix',
    'path/win32',
    'node:path/win32',
])

function isNodePathModuleExpr(expr: ts.Expression): boolean {
    let u = unwrapExpr(expr)
    if (ts.isAwaitExpression(u)) u = unwrapExpr(u.expression)
    if (!ts.isCallExpression(u) || u.arguments.length === 0) return false
    const firstArg = getStringLiteralValue(unwrapExpr(u.arguments[0]!))
    if (!firstArg || !NODE_PATH_MODULES.has(firstArg)) return false
    const callee = unwrapExpr(u.expression)
    if (callee.kind === ts.SyntaxKind.ImportKeyword) return true
    return ts.isIdentifier(callee) && callee.text === 'require'
}

function collectPathBindings(sf: ts.SourceFile): PathModuleBindings {
    const pathNsIds = new Set<string>(['path'])
    const basenameIds = new Set<string>()
    const dirnameIds = new Set<string>()
    const joinIds = new Set<string>()
    const relativeIds = new Set<string>()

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
            && NODE_PATH_MODULES.has(node.moduleSpecifier.text)
            && node.importClause
            && !node.importClause.isTypeOnly
        ) {
            const ic = node.importClause
            if (ic.name) pathNsIds.add(ic.name.text)
            if (ic.namedBindings) {
                if (ts.isNamespaceImport(ic.namedBindings)) {
                    pathNsIds.add(ic.namedBindings.name.text)
                }
                else if (ts.isNamedImports(ic.namedBindings)) {
                    for (const el of ic.namedBindings.elements) {
                        if (el.isTypeOnly) continue
                        const orig = el.propertyName ? el.propertyName.text : el.name.text
                        if (orig === 'basename') basenameIds.add(el.name.text)
                        else if (orig === 'dirname') dirnameIds.add(el.name.text)
                        else if (orig === 'join' || orig === 'resolve') joinIds.add(el.name.text)
                        else if (orig === 'relative') relativeIds.add(el.name.text)
                    }
                }
            }
            return
        }

        if (ts.isVariableDeclaration(node) && node.initializer) {
            const init = unwrapExpr(node.initializer)
            if (isNodePathModuleExpr(init)) {
                if (ts.isIdentifier(node.name)) {
                    pathNsIds.add(node.name.text)
                }
                else if (ts.isObjectBindingPattern(node.name)) {
                    for (const el of node.name.elements) {
                        const propName = el.propertyName
                            ? getPropertyNameText(el.propertyName)
                            : (ts.isIdentifier(el.name) ? el.name.text : null)
                        if (ts.isIdentifier(el.name)) {
                            if (propName === 'basename') basenameIds.add(el.name.text)
                            else if (propName === 'dirname') dirnameIds.add(el.name.text)
                            else if (propName === 'join' || propName === 'resolve') joinIds.add(el.name.text)
                            else if (propName === 'relative') relativeIds.add(el.name.text)
                        }
                    }
                }
            }
        }

        ts.forEachChild(node, walk)
    }

    walk(sf)
    return { pathNsIds, basenameIds, dirnameIds, joinIds, relativeIds }
}

function matchPathMemberCall(
    call: ts.CallExpression,
    bindings: PathModuleBindings,
    memberNames: ReadonlySet<string>,
    bareIds: ReadonlySet<string>,
): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee) && bareIds.has(callee.text)) {
        return callee.text
    }
    if (ts.isPropertyAccessExpression(callee) && memberNames.has(callee.name.text)) {
        const recv = unwrapExpr(callee.expression)
        if (ts.isIdentifier(recv) && bindings.pathNsIds.has(recv.text)) {
            return `${recv.text}.${callee.name.text}`
        }
        if (
            ts.isPropertyAccessExpression(recv)
            && (recv.name.text === 'posix' || recv.name.text === 'win32')
        ) {
            const root = unwrapExpr(recv.expression)
            if (ts.isIdentifier(root) && bindings.pathNsIds.has(root.text)) {
                return `${root.text}.${recv.name.text}.${callee.name.text}`
            }
        }
    }
    return null
}

const BASENAME_MEMBERS: ReadonlySet<string> = new Set(['basename'])
const DIRNAME_MEMBERS: ReadonlySet<string> = new Set(['dirname'])
const JOIN_RESOLVE_MEMBERS: ReadonlySet<string> = new Set(['join', 'resolve'])
const RELATIVE_MEMBERS: ReadonlySet<string> = new Set(['relative'])

function isPathBasenameCall(call: ts.CallExpression, bindings: PathModuleBindings): string | null {
    if (call.arguments.length === 0) return null
    return matchPathMemberCall(call, bindings, BASENAME_MEMBERS, bindings.basenameIds)
}

function isPathDirnameCall(call: ts.CallExpression, bindings: PathModuleBindings): boolean {
    if (call.arguments.length === 0) return false
    return matchPathMemberCall(call, bindings, DIRNAME_MEMBERS, bindings.dirnameIds) !== null
}

function isPathJoinOrResolveCall(call: ts.CallExpression, bindings: PathModuleBindings): string | null {
    if (call.arguments.length < 2) return null
    return matchPathMemberCall(call, bindings, JOIN_RESOLVE_MEMBERS, bindings.joinIds)
}

function isPathRelativeCall(call: ts.CallExpression, bindings: PathModuleBindings): boolean {
    return matchPathMemberCall(call, bindings, RELATIVE_MEMBERS, bindings.relativeIds) !== null
}

function isSafeStaticBasenameArg(arg: ts.Expression): boolean {
    const lit = getStringLiteralValue(unwrapExpr(arg))
    if (lit === null) return false
    const trimmed = lit.replace(/[/\\]+$/, '')
    const lastSep = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'))
    const base = lastSep >= 0 ? trimmed.slice(lastSep + 1) : trimmed
    return base !== '.' && base !== '..'
}

/**
 * WHATWG `new URL(...).pathname` always normalizes dot-segments (`.` and `..`),
 * so `path.basename(new URL(...).pathname)` can never return `.` or `..`.
 */
function isNormalizedUrlPathname(expr: ts.Expression, anchorNode: ts.Node): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isPropertyAccessExpression(u) || u.name.text !== 'pathname') return false
    const recv = unwrapExpr(u.expression)
    if (isNewCtorExpr(recv, 'URL')) return true
    if (ts.isIdentifier(recv)) {
        const init = findLocalVarInitializer(anchorNode, recv.text)
        if (init && isNewCtorExpr(init, 'URL')) return true
    }
    return false
}

/**
 * `basename(file, '.ext')` (with a literal extension suffix) or `basename(dirname(file))`
 * decomposes an existing file path rather than sanitizing an untrusted path segment.
 */
function isFileStemOrParentDirBasename(call: ts.CallExpression, bindings: PathModuleBindings): boolean {
    if (call.arguments.length >= 2) {
        const extLit = getStringLiteralValue(unwrapExpr(call.arguments[1]!))
        if (extLit !== null && extLit.startsWith('.') && extLit.length > 1) return true
    }
    const first = unwrapExpr(call.arguments[0]!)
    if (ts.isCallExpression(first) && isPathDirnameCall(first, bindings)) return true
    return false
}

function exprContainsDirnameOf(
    expr: ts.Node,
    rawArgChain: string,
    bindings: PathModuleBindings,
): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n) && isPathDirnameCall(n, bindings)) {
            const chain = extractAccessChain(n.arguments[0]!)
            if (chain && chain.join('.') === rawArgChain) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

/**
 * Detects the safe path-reconstruction idiom `path.join(resolvedDirnameOf(x), path.basename(x))`
 * (e.g. resolving symlinks on `path.dirname(file)` then re-attaching `path.basename(file)`).
 */
function isDirnameRejoinPattern(
    joinCall: ts.CallExpression,
    rawArgChain: string | null,
    bindings: PathModuleBindings,
): boolean {
    if (!rawArgChain || joinCall.arguments.length !== 2) return false
    const baseArg = unwrapExpr(joinCall.arguments[0]!)

    // Direct: `path.join(await real(path.dirname(x)), path.basename(x))`
    if (exprContainsDirnameOf(baseArg, rawArgChain, bindings)) return true

    // Local var: `const folder = await realpath(path.dirname(x)); path.join(folder, path.basename(x))`
    if (ts.isIdentifier(baseArg)) {
        const init = findLocalVarInitializer(joinCall, baseArg.text)
        if (init && exprContainsDirnameOf(init, rawArgChain, bindings)) return true

        // Promise `.then(r => path.join(r, path.basename(x)))` chained on `real(path.dirname(x))`
        let cur: ts.Node | undefined = joinCall.parent
        while (cur) {
            if (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) {
                const isFirstParam = cur.parameters[0]
                    && ts.isIdentifier(cur.parameters[0].name)
                    && cur.parameters[0].name.text === baseArg.text
                if (isFirstParam && cur.parent && ts.isCallExpression(cur.parent)) {
                    const parentCallee = unwrapExpr(cur.parent.expression)
                    if (
                        ts.isPropertyAccessExpression(parentCallee)
                        && parentCallee.name.text === 'then'
                        && exprContainsDirnameOf(parentCallee.expression, rawArgChain, bindings)
                    ) {
                        return true
                    }
                }
                break
            }
            cur = cur.parent
        }
    }

    return false
}

function functionPerformsPathContainment(
    fn: ts.FunctionLikeDeclaration,
    bindings: PathModuleBindings,
): boolean {
    if (!fn.body) return false
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            if (isPathRelativeCall(n, bindings)) {
                found = true
                return
            }
            const callee = unwrapExpr(n.expression)
            if (
                ts.isPropertyAccessExpression(callee)
                && callee.name.text === 'startsWith'
                && n.arguments[0]
                && ts.isBinaryExpression(unwrapExpr(n.arguments[0]))
            ) {
                const bin = unwrapExpr(n.arguments[0]) as ts.BinaryExpression
                if (
                    bin.operatorToken.kind === ts.SyntaxKind.PlusToken
                    && isSeparatorLiteralOrPathSep(bin.right)
                ) {
                    found = true
                    return
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(fn.body)
    return found
}

function isFromContainmentValidatedHelper(
    expr: ts.Expression,
    anchorNode: ts.Node,
    sf: ts.SourceFile,
    bindings: PathModuleBindings,
    depth = 0,
): boolean {
    if (depth > 4) return false
    const u = unwrapExpr(expr)
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee)) {
            const helper = findScopedHelperFunction(anchorNode, sf, callee.text)
            if (helper && functionPerformsPathContainment(helper, bindings)) return true
        }
        return false
    }
    if (ts.isConditionalExpression(u)) {
        return (
            isFromContainmentValidatedHelper(u.whenTrue, anchorNode, sf, bindings, depth + 1)
            && isFromContainmentValidatedHelper(u.whenFalse, anchorNode, sf, bindings, depth + 1)
        )
    }
    if (ts.isIdentifier(u)) {
        const init = findLocalVarInitializer(anchorNode, u.text)
        if (init) {
            return isFromContainmentValidatedHelper(init, init, sf, bindings, depth + 1)
        }
    }
    return false
}

function findEnclosingFunctionOrScope(node: ts.Node): ts.Node {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isFunctionLike(cur)) return ('body' in cur && cur.body) ? cur.body : cur
        if (ts.isSourceFile(cur)) return cur
        cur = cur.parent
    }
    return node.getSourceFile()
}

function findEnclosingJoinOrResolveCall(
    basenameCall: ts.CallExpression,
    bindings: PathModuleBindings,
): ts.CallExpression | null {
    let cur: ts.Node = basenameCall
    while (cur.parent) {
        const p = cur.parent
        if (
            ts.isParenthesizedExpression(p)
            || ts.isAsExpression(p)
            || ts.isTypeAssertionExpression(p)
            || ts.isNonNullExpression(p)
            || ts.isSatisfiesExpression(p)
        ) {
            cur = p
            continue
        }
        if (
            ts.isBinaryExpression(p)
            && (p.operatorToken.kind === ts.SyntaxKind.BarBarToken || p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
            && p.left === cur
        ) {
            cur = p
            continue
        }
        if (ts.isConditionalExpression(p) && (p.whenTrue === cur || p.whenFalse === cur)) {
            cur = p
            continue
        }
        if (ts.isCallExpression(p) && isPathJoinOrResolveCall(p, bindings)) {
            const idx = p.arguments.indexOf(cur as ts.Expression)
            if (idx >= 1) return p
        }
        break
    }
    return null
}

function exprEvaluatesToTaintedIdent(expr: ts.Expression, tainted: ReadonlySet<string>): boolean {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) return tainted.has(u.text)
    if (
        ts.isBinaryExpression(u)
        && (u.operatorToken.kind === ts.SyntaxKind.BarBarToken || u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
    ) {
        return exprEvaluatesToTaintedIdent(u.left, tainted) || exprEvaluatesToTaintedIdent(u.right, tainted)
    }
    if (ts.isConditionalExpression(u)) {
        return exprEvaluatesToTaintedIdent(u.whenTrue, tainted) || exprEvaluatesToTaintedIdent(u.whenFalse, tainted)
    }
    return false
}

function exprContainsTaintedArray(expr: ts.Expression, tainted: ReadonlySet<string>): boolean {
    const u = unwrapExpr(expr)
    if (ts.isArrayLiteralExpression(u)) {
        return u.elements.some(el => {
            if (ts.isSpreadElement(el)) return exprContainsTaintedArray(el.expression, tainted)
            return exprEvaluatesToTaintedIdent(el, tainted)
        })
    }
    if (ts.isConditionalExpression(u)) {
        return exprContainsTaintedArray(u.whenTrue, tainted) || exprContainsTaintedArray(u.whenFalse, tainted)
    }
    if (
        ts.isBinaryExpression(u)
        && (u.operatorToken.kind === ts.SyntaxKind.BarBarToken || u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
    ) {
        return exprContainsTaintedArray(u.left, tainted) || exprContainsTaintedArray(u.right, tainted)
    }
    return false
}

function findAssignedBasenameIdent(basenameCall: ts.CallExpression): string | null {
    let cur: ts.Node = basenameCall
    while (cur.parent) {
        const p = cur.parent
        if (
            ts.isParenthesizedExpression(p)
            || ts.isAsExpression(p)
            || ts.isTypeAssertionExpression(p)
            || ts.isNonNullExpression(p)
            || ts.isSatisfiesExpression(p)
        ) {
            cur = p
            continue
        }
        if (
            ts.isBinaryExpression(p)
            && (p.operatorToken.kind === ts.SyntaxKind.BarBarToken || p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
            && p.left === cur
        ) {
            cur = p
            continue
        }
        if (ts.isVariableDeclaration(p) && p.initializer === cur && ts.isIdentifier(p.name)) {
            return p.name.text
        }
        if (
            ts.isBinaryExpression(p)
            && p.operatorToken.kind === ts.SyntaxKind.EqualsToken
            && p.right === cur
            && ts.isIdentifier(unwrapExpr(p.left))
        ) {
            return (unwrapExpr(p.left) as ts.Identifier).text
        }
        break
    }
    return null
}

function collectTaintedBasenameFlow(
    scope: ts.Node,
    initialVar: string,
    bindings: PathModuleBindings,
): { tainted: Set<string>, joinCalls: ts.CallExpression[] } {
    const tainted = new Set<string>([initialVar])
    const taintedArrays = new Set<string>()

    // Fixed-point taint propagation within the enclosing function/scope (max 3 passes).
    for (let pass = 0; pass < 3; pass++) {
        const prevSize = tainted.size + taintedArrays.size
        const walkProp = (n: ts.Node) => {
            if (ts.isTypeNode(n)) return
            if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name)) {
                if (exprEvaluatesToTaintedIdent(n.initializer, tainted)) {
                    tainted.add(n.name.text)
                }
                else if (exprContainsTaintedArray(n.initializer, tainted)) {
                    taintedArrays.add(n.name.text)
                }
            }
            else if (ts.isForOfStatement(n)) {
                const iter = unwrapExpr(n.expression)
                const isTaintedIter = (ts.isIdentifier(iter) && taintedArrays.has(iter.text))
                    || exprContainsTaintedArray(iter, tainted)
                if (isTaintedIter) {
                    if (ts.isVariableDeclarationList(n.initializer)) {
                        for (const d of n.initializer.declarations) {
                            if (ts.isIdentifier(d.name)) tainted.add(d.name.text)
                        }
                    }
                    else if (ts.isIdentifier(n.initializer)) {
                        tainted.add(n.initializer.text)
                    }
                }
            }
            else if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                if (
                    ts.isPropertyAccessExpression(callee)
                    && ITERATION_CALLBACK_METHODS.has(callee.name.text)
                    && n.arguments[0]
                ) {
                    const recv = unwrapExpr(callee.expression)
                    const isTaintedRecv = (ts.isIdentifier(recv) && taintedArrays.has(recv.text))
                        || exprContainsTaintedArray(recv, tainted)
                    if (isTaintedRecv) {
                        const cb = unwrapExpr(n.arguments[0])
                        if ((ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) && cb.parameters[0]) {
                            const p0 = cb.parameters[0].name
                            if (ts.isIdentifier(p0)) tainted.add(p0.text)
                        }
                    }
                }
            }
            ts.forEachChild(n, walkProp)
        }
        walkProp(scope)
        if (tainted.size + taintedArrays.size === prevSize) break
    }

    const joinCalls: ts.CallExpression[] = []
    const walkJoins = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n) && isPathJoinOrResolveCall(n, bindings)) {
            for (let i = 1; i < n.arguments.length; i++) {
                if (exprEvaluatesToTaintedIdent(n.arguments[i]!, tainted)) {
                    joinCalls.push(n)
                    break
                }
            }
        }
        ts.forEachChild(n, walkJoins)
    }
    walkJoins(scope)

    return { tainted, joinCalls }
}

function isDotOrDotDotLiteral(node: ts.Expression): boolean {
    const lit = getStringLiteralValue(unwrapExpr(node))
    return lit === '.' || lit === '..'
}

function isDotOrAllowlistRegex(pattern: string): boolean {
    // Explicit dot / dotdot check like /^\.\.?$/ or /\.\./ or /(^|[\\/])\.\.($|[\\/])/
    if (pattern.includes('\\.\\.')) return true
    // Anchored allowlist regex like /^[a-zA-Z0-9_-]+$/ or /^[\w-]+$/ (must be anchored at both ends)
    if (pattern.startsWith('^') && pattern.endsWith('$') && pattern.length > 2) return true
    return false
}

function scopeValidatesBasenameTarget(
    scope: ts.Node,
    taintedNames: ReadonlySet<string>,
    rawArgChain: string | null,
    bindings: PathModuleBindings,
): boolean {
    const matchesTarget = (expr: ts.Expression): boolean => {
        const u = unwrapExpr(expr)
        if (ts.isIdentifier(u) && taintedNames.has(u.text)) return true
        if (rawArgChain) {
            const chain = extractAccessChain(u)
            if (chain && chain.join('.') === rawArgChain) return true
        }
        return false
    }

    let validated = false
    const walk = (n: ts.Node) => {
        if (validated) return
        if (ts.isTypeNode(n)) return

        // 1. Direct equality/inequality against '.' or '..' (e.g. name === '..', name === '.')
        if (
            ts.isBinaryExpression(n)
            && (
                n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
                || n.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken
                || n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken
                || n.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken
            )
        ) {
            if (
                (isDotOrDotDotLiteral(n.left) && (taintedNames.size === 0 || matchesTarget(n.right)))
                || (isDotOrDotDotLiteral(n.right) && (taintedNames.size === 0 || matchesTarget(n.left)))
            ) {
                validated = true
                return
            }
        }

        // 2. Call-based checks: path.relative(...), name.includes('..'), ['.', '..'].includes(name), /regex/.test(name), name.match(/regex/)
        if (ts.isCallExpression(n)) {
            if (isPathRelativeCall(n, bindings)) {
                validated = true
                return
            }

            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const method = callee.name.text
                const recv = unwrapExpr(callee.expression)

                // name.includes('..') / name.startsWith('..') / name.endsWith('..')
                if (
                    (method === 'includes' || method === 'startsWith' || method === 'endsWith')
                    && n.arguments[0]
                    && (taintedNames.size === 0 || matchesTarget(recv))
                ) {
                    const lit = getStringLiteralValue(unwrapExpr(n.arguments[0]))
                    if (lit === '..' || lit === '.') {
                        validated = true
                        return
                    }
                }

                // ['.', '..'].includes(name) or new Set(['.', '..']).has(name)
                if ((method === 'includes' || method === 'has') && n.arguments[0] && (taintedNames.size === 0 || matchesTarget(n.arguments[0]))) {
                    if (ts.isArrayLiteralExpression(recv) && recv.elements.some(e => isDotOrDotDotLiteral(e))) {
                        validated = true
                        return
                    }
                    if (
                        ts.isNewExpression(recv)
                        && ts.isIdentifier(unwrapExpr(recv.expression))
                        && (unwrapExpr(recv.expression) as ts.Identifier).text === 'Set'
                        && recv.arguments?.[0]
                        && ts.isArrayLiteralExpression(unwrapExpr(recv.arguments[0]))
                        && (unwrapExpr(recv.arguments[0]) as ts.ArrayLiteralExpression).elements.some(e => isDotOrDotDotLiteral(e))
                    ) {
                        validated = true
                        return
                    }
                }

                // /regex/.test(name)
                if (method === 'test' && n.arguments[0] && (taintedNames.size === 0 || matchesTarget(n.arguments[0]))) {
                    if (ts.isRegularExpressionLiteral(recv)) {
                        const lastSlash = recv.text.lastIndexOf('/')
                        if (lastSlash > 1 && isDotOrAllowlistRegex(recv.text.slice(1, lastSlash))) {
                            validated = true
                            return
                        }
                    }
                    else if (ts.isIdentifier(recv)) {
                        const init = findLocalConstInitializer(n, recv.text)
                        if (init && ts.isRegularExpressionLiteral(unwrapExpr(init))) {
                            const re = unwrapExpr(init) as ts.RegularExpressionLiteral
                            const lastSlash = re.text.lastIndexOf('/')
                            if (lastSlash > 1 && isDotOrAllowlistRegex(re.text.slice(1, lastSlash))) {
                                validated = true
                                return
                            }
                        }
                    }
                }

                // name.match(/regex/)
                if (method === 'match' && n.arguments[0] && (taintedNames.size === 0 || matchesTarget(recv))) {
                    const arg = unwrapExpr(n.arguments[0])
                    if (ts.isRegularExpressionLiteral(arg)) {
                        const lastSlash = arg.text.lastIndexOf('/')
                        if (lastSlash > 1 && isDotOrAllowlistRegex(arg.text.slice(1, lastSlash))) {
                            validated = true
                            return
                        }
                    }
                }
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(scope)
    return validated
}

// --- Rule 10: Non-ASCII Header JSON ---

const HEADERS_NAME_RE = /(?:^|[a-z0-9_])headers$|^hdrs$/i

function findLocalVarInitializer(node: ts.Node, identName: string): ts.Expression | null {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isBlock(cur) || ts.isSourceFile(cur) || ts.isModuleBlock(cur)) {
            for (const stmt of cur.statements) {
                if (stmt.pos >= node.pos) break
                if (!ts.isVariableStatement(stmt)) continue
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && decl.name.text === identName && decl.initializer) {
                        return decl.initializer
                    }
                }
            }
        }
        if (ts.isFunctionLike(cur)) {
            if (cur.parameters.some(p => ts.isIdentifier(p.name) && p.name.text === identName)) {
                return null
            }
        }
        cur = cur.parent
    }
    return null
}

function isNewCtorExpr(expr: ts.Expression, ctorName: string): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isNewExpression(u)) return false
    const ctor = unwrapExpr(u.expression)
    return ts.isIdentifier(ctor) && ctor.text === ctorName
}

function isHttpHeadersReceiver(expr: ts.Expression, anchorNode: ts.Node): boolean {
    const u = unwrapExpr(expr)
    if (isNewCtorExpr(u, 'Headers')) return true

    if (ts.isIdentifier(u)) {
        const init = findLocalVarInitializer(anchorNode, u.text)
        if (init) {
            if (isNewCtorExpr(init, 'Headers')) return true
            if (isNewCtorExpr(init, 'Map') || isNewCtorExpr(init, 'WeakMap') || isNewCtorExpr(init, 'Set')) {
                return false
            }
        }
        return HEADERS_NAME_RE.test(u.text)
    }

    const segs = extractTrailingAccessSegments(u)
    if (segs.length === 0) return false
    return HEADERS_NAME_RE.test(segs[segs.length - 1]!)
}

function isJsonStringifyCall(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'stringify') return false
    const recv = unwrapExpr(callee.expression)
    return ts.isIdentifier(recv) && recv.text === 'JSON'
}

function isDirectJsonStringifyExpr(expr: ts.Expression, anchorNode: ts.Node): boolean {
    const u = unwrapExpr(expr)
    if (isJsonStringifyCall(u)) return true
    if (ts.isIdentifier(u)) {
        const init = findLocalConstInitializer(anchorNode, u.text)
        if (init && isJsonStringifyCall(init)) return true
    }
    return false
}

// --- Rule 11: Hardcoded Secret Fallback ---

const SECRET_ENV_PROP_RE = /SECRET|SIGNING_KEY|HMAC_KEY|JWT_KEY|CAP_KEY|PRIVATE_KEY|AUTH_SECRET/i

function extractSecretEnvChain(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)

    // Unwrap `.trim()` on env var
    if (ts.isCallExpression(u) && u.arguments.length === 0) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'trim') {
            return extractSecretEnvChain(callee.expression)
        }
    }

    // Handle chained `env.A || env.B || 'literal'`
    if (
        ts.isBinaryExpression(u)
        && (u.operatorToken.kind === ts.SyntaxKind.BarBarToken || u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
    ) {
        return extractSecretEnvChain(u.left) ?? extractSecretEnvChain(u.right)
    }

    const chain = extractAccessChain(u)
    if (!chain || chain.length < 2) return null
    const envSeg = chain[chain.length - 2]!
    const propSeg = chain[chain.length - 1]!
    if (envSeg !== 'env') return null
    if (!SECRET_ENV_PROP_RE.test(propSeg)) return null
    return chain.join('.')
}

// --- Rule 12: Windows Env PATH Spread ---

function findWindowsEnvPathSpreadProp(
    obj: ts.ObjectLiteralExpression,
): { pathProp: ts.ObjectLiteralElementLike, pathKey: string } | null {
    let hasProcessEnvSpread = false
    let pathProp: ts.ObjectLiteralElementLike | null = null
    let pathKey = ''

    for (const prop of obj.properties) {
        if (ts.isSpreadAssignment(prop)) {
            const chain = extractAccessChain(prop.expression)
            if (
                chain
                && (
                    (chain.length === 2 && chain[0] === 'process' && chain[1] === 'env')
                    || (chain.length === 3 && chain[0] === 'globalThis' && chain[1] === 'process' && chain[2] === 'env')
                )
            ) {
                hasProcessEnvSpread = true
            }
        }
        else if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) {
            const key = getPropertyNameText(prop.name)
            if (key && key.toLowerCase() === 'path') {
                pathProp = prop
                pathKey = key
            }
        }
    }

    return hasProcessEnvSpread && pathProp ? { pathProp, pathKey } : null
}

// --- Rule 13: Unsafe Home Path ---

function isHomedirCallExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    if (ts.isIdentifier(callee) && callee.text === 'homedir') return true
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'homedir') return true
    return false
}

function exprContainsHomeFallback(expr: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isTypeNode(n)) return
        if (ts.isPropertyAccessExpression(n) && n.name.text === 'USERPROFILE') {
            found = true
            return
        }
        if (ts.isElementAccessExpression(n)) {
            const key = getStringLiteralValue(unwrapExpr(n.argumentExpression))
            if (key === 'USERPROFILE') {
                found = true
                return
            }
        }
        if (ts.isCallExpression(n) && isHomedirCallExpr(n)) {
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function isProcessEnvHomeWithFallback(node: ts.Node): boolean {
    let cur: ts.Node = node
    while (cur.parent) {
        const p = cur.parent
        if (
            ts.isParenthesizedExpression(p)
            || ts.isAsExpression(p)
            || ts.isTypeAssertionExpression(p)
            || ts.isNonNullExpression(p)
            || ts.isSatisfiesExpression(p)
        ) {
            cur = p
            continue
        }
        if (
            ts.isBinaryExpression(p)
            && (p.operatorToken.kind === ts.SyntaxKind.BarBarToken || p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
        ) {
            const sibling = p.left === cur ? p.right : p.left
            if (exprContainsHomeFallback(sibling)) return true
            cur = p
            continue
        }
        if (ts.isConditionalExpression(p)) {
            if (p.condition === cur && (exprContainsHomeFallback(p.whenTrue) || exprContainsHomeFallback(p.whenFalse))) {
                return true
            }
            if (p.whenTrue === cur && exprContainsHomeFallback(p.whenFalse)) return true
            if (p.whenFalse === cur && exprContainsHomeFallback(p.whenTrue)) return true
            cur = p
            continue
        }
        break
    }
    return false
}

function isWriteOrDeleteTarget(node: ts.Node): boolean {
    let cur: ts.Node = node
    while (cur.parent && ts.isParenthesizedExpression(cur.parent)) {
        cur = cur.parent
    }
    const p = cur.parent
    if (!p) return false
    if (ts.isDeleteExpression(p) && p.expression === cur) return true
    if (ts.isBinaryExpression(p) && ASSIGN_OPERATORS.has(p.operatorToken.kind) && p.left === cur) return true
    return false
}

function isBareHomedirInitializer(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (isHomedirCallExpr(u)) return true
    if (ts.isCallExpression(u) && u.arguments.length === 1) {
        const callee = unwrapExpr(u.expression)
        const isResolve = (ts.isIdentifier(callee) && callee.text === 'resolve')
            || (ts.isPropertyAccessExpression(callee) && callee.name.text === 'resolve')
        if (isResolve && isHomedirCallExpr(u.arguments[0]!)) return true
    }
    if (
        ts.isBinaryExpression(u)
        && (u.operatorToken.kind === ts.SyntaxKind.BarBarToken || u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken)
    ) {
        return isBareHomedirInitializer(u.left) || isBareHomedirInitializer(u.right)
    }
    return false
}

function isBareHomedirStartsWithArg(arg: ts.Expression, anchorNode: ts.Node): { matched: boolean, homeIdent: string | null } {
    const u = unwrapExpr(arg)
    if (isHomedirCallExpr(u)) return { matched: true, homeIdent: null }
    if (ts.isIdentifier(u)) {
        const init = findLocalVarInitializer(anchorNode, u.text)
        if (init && isBareHomedirInitializer(init)) {
            return { matched: true, homeIdent: u.text }
        }
    }
    return { matched: false, homeIdent: null }
}

function isSeparatorLiteralOrPathSep(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    const lit = getStringLiteralValue(u)
    if (lit === '/' || lit === '\\') return true
    if (ts.isPropertyAccessExpression(u) && u.name.text === 'sep') return true
    return false
}

function nodeHasHomeBoundaryCheck(
    root: ts.Node,
    targetKey: string | null,
    homeIdent: string | null,
    bindings: PathModuleBindings,
): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isTypeNode(n)) return

        // path.relative(...) check in same scope
        if (ts.isCallExpression(n) && isPathRelativeCall(n, bindings)) {
            found = true
            return
        }

        // target[home.length] === '/' or target[home.length] === path.sep or target.charAt(home.length)
        if (ts.isElementAccessExpression(n)) {
            const idx = unwrapExpr(n.argumentExpression)
            if (ts.isPropertyAccessExpression(idx) && idx.name.text === 'length') {
                const lenRecv = unwrapExpr(idx.expression)
                const matchesHomeLen = isHomedirCallExpr(lenRecv)
                    || (homeIdent !== null && ts.isIdentifier(lenRecv) && lenRecv.text === homeIdent)
                if (matchesHomeLen) {
                    const recvChain = extractAccessChain(n.expression)
                    if (!targetKey || (recvChain && recvChain.join('.') === targetKey)) {
                        found = true
                        return
                    }
                }
            }
        }

        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const method = callee.name.text
                // target.charAt(home.length) / target.at(home.length)
                if ((method === 'charAt' || method === 'at') && n.arguments[0]) {
                    const idx = unwrapExpr(n.arguments[0])
                    if (ts.isPropertyAccessExpression(idx) && idx.name.text === 'length') {
                        found = true
                        return
                    }
                }
                // rest.startsWith('/') / rest.startsWith(path.sep) on sliced remainder
                if (method === 'startsWith' && n.arguments[0] && isSeparatorLiteralOrPathSep(n.arguments[0])) {
                    found = true
                    return
                }
            }
        }

        ts.forEachChild(n, walk)
    }
    walk(root)
    return found
}

function hasHomeStartsWithBoundaryGuard(
    callNode: ts.CallExpression,
    targetExpr: ts.Expression,
    homeIdent: string | null,
    bindings: PathModuleBindings,
): boolean {
    const targetChain = extractAccessChain(targetExpr)
    const targetKey = targetChain ? targetChain.join('.') : null
    const scope = findEnclosingFunctionOrScope(callNode)
    return nodeHasHomeBoundaryCheck(scope, targetKey, homeIdent, bindings)
}

function isTildeAnchorRegex(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isRegularExpressionLiteral(u)) {
        const lastSlash = u.text.lastIndexOf('/')
        if (lastSlash > 1) {
            return u.text.slice(1, lastSlash).startsWith('^~')
        }
    }
    if (
        ts.isNewExpression(u)
        && ts.isIdentifier(unwrapExpr(u.expression))
        && (unwrapExpr(u.expression) as ts.Identifier).text === 'RegExp'
        && u.arguments?.[0]
    ) {
        const lit = getStringLiteralValue(unwrapExpr(u.arguments[0]))
        if (lit !== null && lit.startsWith('^~')) return true
    }
    return false
}

function isSafeReplaceReplacement(expr: ts.Expression, anchorNode: ts.Node): boolean {
    const u = unwrapExpr(expr)
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) return true
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) return true
    if (ts.isIdentifier(u)) {
        const init = findLocalConstInitializer(anchorNode, u.text)
        if (init) {
            const initU = unwrapExpr(init)
            if (ts.isArrowFunction(initU) || ts.isFunctionExpression(initU)) return true
        }
    }
    return false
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
    checkUnsafeBasenameJoin: boolean
    checkNonAsciiHeaderJson: boolean
    checkHardcodedSecretFallback: boolean
    checkWindowsEnvPathSpread: boolean
    checkUnsafeHomePath: boolean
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
    const sf = getParsedSourceFile(file, text)
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1

    const hasOneSegmentForbidden = opts.forbiddenRules.some(r => r.parts.length === 1)
    const electronBindings = opts.checkOpenExternal ? collectElectronShellBindings(sf) : null
    const pathBindings = (opts.checkUnsafeBasenameJoin || opts.checkUnsafeHomePath) ? collectPathBindings(sf) : null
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
                    && !isStringComparisonOrInspectionLiteral(node)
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
                        && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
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
                            && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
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
                        && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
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

                // 9. Unsafe path.basename() passed to path.join()/path.resolve()
                if (opts.checkUnsafeBasenameJoin && pathBindings) {
                    const basenameCallee = isPathBasenameCall(node, pathBindings)
                    if (
                        basenameCallee
                        && !isSafeStaticBasenameArg(node.arguments[0]!)
                        && !isNormalizedUrlPathname(node.arguments[0]!, node)
                        && !isFileStemOrParentDirBasename(node, pathBindings)
                        && !isFromContainmentValidatedHelper(node.arguments[0]!, node, sf, pathBindings)
                    ) {
                        const rawArgChainArr = extractAccessChain(node.arguments[0]!)
                        const rawArgChain = rawArgChainArr ? rawArgChainArr.join('.') : null
                        const inlineJoin = findEnclosingJoinOrResolveCall(node, pathBindings)
                        if (inlineJoin) {
                            const scope = findEnclosingFunctionOrScope(inlineJoin)
                            if (
                                !isDirnameRejoinPattern(inlineJoin, rawArgChain, pathBindings)
                                && !scopeValidatesBasenameTarget(scope, new Set(), rawArgChain, pathBindings)
                                && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
                                && !hasAdjacentCommentMarker(sf, text, inlineJoin, ARCHRAY_OK_MARKER)
                            ) {
                                out.push({
                                    kind: 'unsafe-basename-join',
                                    file,
                                    line: lineOf(node.getStart(sf)),
                                    symbol: `${basenameCallee}(...) -> path.join/resolve`,
                                    detail: `${basenameCallee}('..') returns '..' and ${basenameCallee}('.') returns '.'; joining an unvalidated basename allows parent-directory traversal`,
                                    fix: `Reject '.' / '..' (e.g. if (!name || name === '.' || name === '..') throw ...) or validate against an allowlist / path.relative() containment check before joining`,
                                })
                            }
                        }
                        else {
                            const assignedIdent = findAssignedBasenameIdent(node)
                            if (assignedIdent) {
                                const scope = findEnclosingFunctionOrScope(node)
                                const { tainted, joinCalls } = collectTaintedBasenameFlow(scope, assignedIdent, pathBindings)
                                const nonRejoinCalls = joinCalls.filter(jc => !isDirnameRejoinPattern(jc, rawArgChain, pathBindings))
                                if (nonRejoinCalls.length > 0) {
                                    const allJoinsSuppressed = nonRejoinCalls.every(jc =>
                                        hasAdjacentCommentMarker(sf, text, jc, ARCHRAY_OK_MARKER),
                                    )
                                    if (
                                        !allJoinsSuppressed
                                        && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
                                        && !scopeValidatesBasenameTarget(scope, tainted, rawArgChain, pathBindings)
                                    ) {
                                        out.push({
                                            kind: 'unsafe-basename-join',
                                            file,
                                            line: lineOf(node.getStart(sf)),
                                            symbol: `${assignedIdent} = ${basenameCallee}(...)`,
                                            detail: `${basenameCallee}('..') returns '..' and ${basenameCallee}('.') returns '.'; passing '${assignedIdent}' to path.join/resolve without rejecting '.'/'..' allows directory traversal`,
                                            fix: `Validate '${assignedIdent}' against '.' / '..' (e.g. if (!${assignedIdent} || ${assignedIdent} === '.' || ${assignedIdent} === '..') throw ...) or check path.relative() containment before joining`,
                                        })
                                    }
                                }
                            }
                        }
                    }
                }

                // 10. Non-ASCII JSON in Fetch Headers.set()
                if (opts.checkNonAsciiHeaderJson && node.arguments.length >= 2) {
                    const callee = unwrapExpr(node.expression)
                    if (
                        ts.isPropertyAccessExpression(callee)
                        && callee.name.text === 'set'
                        && isHttpHeadersReceiver(callee.expression, node)
                        && isDirectJsonStringifyExpr(node.arguments[1]!, node)
                        && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
                    ) {
                        const headerKey = getStringLiteralValue(unwrapExpr(node.arguments[0]!))
                        const recvChain = extractAccessChain(callee.expression)
                        const recvLabel = recvChain ? recvChain.join('.') : 'headers'
                        out.push({
                            kind: 'non-ascii-header-json',
                            file,
                            line: lineOf(node.getStart(sf)),
                            symbol: headerKey
                                ? `${recvLabel}.set(${JSON.stringify(headerKey)}, JSON.stringify(...))`
                                : `${recvLabel}.set(..., JSON.stringify(...))`,
                            detail: 'Fetch Headers.set() enforces ByteString (<= 0xFF) and throws TypeError if JSON.stringify() contains CJK, emoji, or any non-Latin1 character',
                            fix: 'Encode the JSON payload to ASCII before setting the header (e.g. encodeURIComponent(JSON.stringify(...)) or Base64/UTF-8)',
                        })
                    }
                }

                // 13b & 13c. Unsafe home-path string operations
                if (opts.checkUnsafeHomePath && pathBindings) {
                    const callee = unwrapExpr(node.expression)
                    if (ts.isPropertyAccessExpression(callee)) {
                        // 13b: expr.startsWith(homedir()) / expr.startsWith(home) without separator boundary check
                        if (callee.name.text === 'startsWith' && node.arguments.length >= 1) {
                            const homeArg = isBareHomedirStartsWithArg(node.arguments[0]!, node)
                            if (
                                homeArg.matched
                                && !hasHomeStartsWithBoundaryGuard(node, callee.expression, homeArg.homeIdent, pathBindings)
                                && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
                            ) {
                                out.push({
                                    kind: 'unsafe-home-path',
                                    file,
                                    line: lineOf(node.getStart(sf)),
                                    symbol: homeArg.homeIdent ? `.startsWith(${homeArg.homeIdent})` : `.startsWith(homedir())`,
                                    detail: `Checking path prefix with .startsWith(${homeArg.homeIdent ?? 'homedir()'}) without a path separator boundary matches sibling directories (e.g. '/Users/alice2' matches '/Users/alice')`,
                                    fix: `Check exact match or separator boundary (e.g. p === home || p.startsWith(home + path.sep), or use path.relative(home, p))`,
                                })
                            }
                        }

                        // 13c: expr.replace(/^~.../, dynamicHome) breaks if home contains '$'
                        if (
                            callee.name.text === 'replace'
                            && node.arguments.length >= 2
                            && isTildeAnchorRegex(node.arguments[0]!)
                            && !isSafeReplaceReplacement(node.arguments[1]!, node)
                            && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
                        ) {
                            out.push({
                                kind: 'unsafe-home-path',
                                file,
                                line: lineOf(node.getStart(sf)),
                                symbol: `.replace(/^~/, <expr>)`,
                                detail: `Passing a dynamic home path directly as the second argument to .replace(/^~/, home) interprets '$' replacement patterns ($&, $', $$) and corrupts paths containing '$'`,
                                fix: `Pass a replacer callback .replace(/^~(?=\/|$)/, () => home) or slice/join with path.join(home, p.slice(2))`,
                            })
                        }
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

            // 11. Hardcoded secret fallback (`env.SECRET ?? 'literal'` / `|| 'literal'`)
            if (
                opts.checkHardcodedSecretFallback
                && ts.isBinaryExpression(node)
                && (
                    node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
                    || node.operatorToken.kind === ts.SyntaxKind.BarBarToken
                )
            ) {
                const rhsLit = getStringLiteralValue(unwrapExpr(node.right))
                if (rhsLit !== null && rhsLit.length > 0) {
                    const secretChain = extractSecretEnvChain(node.left)
                    if (secretChain && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)) {
                        const opText = node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ? '??' : '||'
                        out.push({
                            kind: 'hardcoded-secret-fallback',
                            file,
                            line: lineOf(node.getStart(sf)),
                            symbol: `${secretChain} ${opText} ${JSON.stringify(truncatePreview(rhsLit, 32))}`,
                            detail: `Secret environment variable '${secretChain}' falls back to a hardcoded string literal instead of failing closed when unset`,
                            fix: `Require '${secretChain}' to be configured at startup/runtime and throw an error if missing rather than falling back to a hardcoded key`,
                        })
                    }
                }
            }

            // 12. Windows `{ ...process.env, PATH: ... }` case-insensitive key collision
            if (opts.checkWindowsEnvPathSpread && ts.isObjectLiteralExpression(node)) {
                const spreadHit = findWindowsEnvPathSpreadProp(node)
                if (
                    spreadHit
                    && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
                    && !hasAdjacentCommentMarker(sf, text, spreadHit.pathProp, ARCHRAY_OK_MARKER)
                ) {
                    out.push({
                        kind: 'windows-env-path-spread',
                        file,
                        line: lineOf(node.getStart(sf)),
                        symbol: `{ ...process.env, ${spreadHit.pathKey}: ... }`,
                        detail: `Spreading process.env with a literal '${spreadHit.pathKey}' key creates duplicate 'Path' and 'PATH' entries on Windows, causing spawned processes to ignore the updated PATH`,
                        fix: `Use a platform helper (e.g. platform.withPath({ ...process.env }, nextPath)) that updates the existing case-insensitive PATH key instead of adding a duplicate`,
                    })
                }
            }

            // 13a. Bare `process.env.HOME` without Windows fallback (`USERPROFILE` / `os.homedir()`)
            if (
                opts.checkUnsafeHomePath
                && (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node))
            ) {
                const chain = extractAccessChain(node)
                if (
                    chain
                    && (
                        (chain.length === 3 && chain[0] === 'process' && chain[1] === 'env' && chain[2] === 'HOME')
                        || (chain.length === 4 && chain[0] === 'globalThis' && chain[1] === 'process' && chain[2] === 'env' && chain[3] === 'HOME')
                    )
                    && !isShadowed('process')
                    && !isWriteOrDeleteTarget(node)
                    && !isProcessEnvHomeWithFallback(node)
                    && !hasAdjacentCommentMarker(sf, text, node, ARCHRAY_OK_MARKER)
                ) {
                    out.push({
                        kind: 'unsafe-home-path',
                        file,
                        line: lineOf(node.getStart(sf)),
                        symbol: 'process.env.HOME',
                        detail: `process.env.HOME is undefined on Windows unless running under MSYS/Git Bash; falling back to '' produces broken relative paths`,
                        fix: `Use os.homedir() (or process.env.HOME || process.env.USERPROFILE) instead of bare process.env.HOME`,
                    })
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
    const checkUnsafeBasenameJoin = config?.checkUnsafeBasenameJoin ?? true
    const checkNonAsciiHeaderJson = config?.checkNonAsciiHeaderJson ?? true
    const checkHardcodedSecretFallback = config?.checkHardcodedSecretFallback ?? true
    const checkWindowsEnvPathSpread = config?.checkWindowsEnvPathSpread ?? checkCrossPlatform
    const checkUnsafeHomePath = config?.checkUnsafeHomePath ?? checkCrossPlatform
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
        const runUnsafeBasenameJoin = checkUnsafeBasenameJoin && !isTest
        const runNonAsciiHeaderJson = checkNonAsciiHeaderJson && !isTest
        const runHardcodedSecretFallback = checkHardcodedSecretFallback && !isTest
        const runWindowsEnvPathSpread = checkWindowsEnvPathSpread && !isTest && !inPlatformExempt
        const runUnsafeHomePath = checkUnsafeHomePath && !isTest && !inPlatformExempt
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
            && !runUnsafeBasenameJoin
            && !runNonAsciiHeaderJson
            && !runHardcodedSecretFallback
            && !runWindowsEnvPathSpread
            && !runUnsafeHomePath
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
                checkUnsafeBasenameJoin: runUnsafeBasenameJoin,
                checkNonAsciiHeaderJson: runNonAsciiHeaderJson,
                checkHardcodedSecretFallback: runHardcodedSecretFallback,
                checkWindowsEnvPathSpread: runWindowsEnvPathSpread,
                checkUnsafeHomePath: runUnsafeHomePath,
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
