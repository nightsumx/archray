// I/O Resilience & Resource-Safety Static Analyzer.
//
// Pure TypeScript AST static analyzer detecting five high-impact I/O & memory
// resilience hazards with strict false-positive suppression:
//   1. fetch-without-timeout       Unbounded `fetch()` / `globalThis.fetch()` / `window.fetch()`
//                                  calls with no `signal` property (and no spread/dynamic init).
//   2. spawn-without-error-handler `child_process.spawn()` calls whose ChildProcess never attaches
//                                  an `'error'` listener and is never returned or handed to a helper.
//   3. non-atomic-json-write       Direct `writeFile` / `writeFileSync` of JSON payloads without
//                                  tmp+rename, exclusive `'wx'`/`'ax'` flags, or save-dialog path.
//   4. unbounded-stream-buffer     `stdout`/`stderr` `'data'` listeners accumulating into outer
//                                  strings/arrays/Buffers without any size/length guard or drain.
//   5. unbounded-module-cache      Private module-level `Map`/`Set` mutated inside functions
//                                  without `.delete()`, `.clear()`, `.size` checks, or registry role.
//
// Any finding can be suppressed with an inline comment `// remelt-ok: <reason>`
// on the same line or the immediately preceding line.

import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'

export type IoResilienceKind =
    | 'fetch-without-timeout'
    | 'spawn-without-error-handler'
    | 'non-atomic-json-write'
    | 'unbounded-stream-buffer'
    | 'unbounded-module-cache'

export interface IoResilienceFinding {
    kind: IoResilienceKind
    severity: 'error' | 'advisory'
    file: string
    line: number
    symbol: string
    detail: string
    fix: string
}

export interface IoResilienceConfig {
    enabled?: boolean
    ignorePrefixes?: readonly string[]
    ignoreFiles?: readonly string[]
    checkFetchTimeout?: boolean
    checkSpawnError?: boolean
    checkAtomicJsonWrite?: boolean
    atomicWriteIgnoreFiles?: readonly string[]
    atomicWriteIgnorePrefixes?: readonly string[]
    checkStreamBuffer?: boolean
    checkModuleCache?: boolean
    cacheSeverity?: 'error' | 'advisory'
    allowedCacheNames?: readonly string[]
}

export interface IoResilienceReport {
    filesScanned: number
    findings: IoResilienceFinding[]
    errorCount: number
    advisoryCount: number
    byKind: Record<IoResilienceKind, number>
}

function createEmptyByKind(): Record<IoResilienceKind, number> {
    return {
        'fetch-without-timeout': 0,
        'spawn-without-error-handler': 0,
        'non-atomic-json-write': 0,
        'unbounded-stream-buffer': 0,
        'unbounded-module-cache': 0,
    }
}

export const EMPTY_IO_RESILIENCE_REPORT: IoResilienceReport = {
    filesScanned: 0,
    findings: [],
    errorCount: 0,
    advisoryCount: 0,
    byKind: createEmptyByKind(),
}

// ─── Constants & Matchers ────────────────────────────────────────────────────

const SOURCE_EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'] as const
const DECLARATION_EXTENSIONS = ['.d.ts', '.d.mts', '.d.cts'] as const
const TEST_DIR_SEGMENTS: ReadonlySet<string> = new Set(['test', 'tests', '__tests__', '__mocks__', 'e2e'])

const SUPPRESSION_COMMENT_RE = /\bremelt-ok:/i

const FETCH_HTTP_MODULES: ReadonlySet<string> = new Set(['undici', 'node-fetch'])
const CHILD_PROCESS_MODULES: ReadonlySet<string> = new Set(['child_process', 'node:child_process'])
const FS_MODULES: ReadonlySet<string> = new Set(['fs', 'node:fs'])
const FS_PROMISES_MODULES: ReadonlySet<string> = new Set(['fs/promises', 'node:fs/promises'])

const ERROR_LISTENER_METHODS: ReadonlySet<string> = new Set([
    'on',
    'once',
    'addListener',
    'prependListener',
    'prependOnceListener',
])

const DATA_LISTENER_METHODS: ReadonlySet<string> = new Set([
    'on',
    'addListener',
    'prependListener',
])

const STREAM_PROP_NAMES: ReadonlySet<string> = new Set(['stdout', 'stderr'])

const RENAME_METHODS: ReadonlySet<string> = new Set(['rename', 'renameSync'])
const EXCLUSIVE_WRITE_FLAGS: ReadonlySet<string> = new Set(['wx', 'ax', 'wx+', 'ax+'])
const ATOMIC_HELPER_FN_RE = /^(?:writeAtomic|atomicWrite|writeJsonAtomic|writeFileAtomic|saveAtomic|atomicSave)/i
const SAVE_DIALOG_METHODS: ReadonlySet<string> = new Set(['showSaveDialog', 'showSaveDialogSync'])
const TEMP_LITERAL_RE = /tmp|\.(?:temp|part|new)\b|(?:^|[^a-z])temp(?:$|[^a-z])/i
const TEMP_CAMEL_RE = /(?<![a-zA-Z])temp(?=[A-Z0-9_.-]|$)|Temp(?=[A-Z0-9_.-]|$)|(?<![a-zA-Z])TEMP(?=[_.-]|$)/

function isTempToken(text: string): boolean {
    return TEMP_LITERAL_RE.test(text) || TEMP_CAMEL_RE.test(text)
}
const NON_JSON_EXT_RE = /\.(?:jsonl|ndjson|txt|md|markdown|log|csv|tsv|html|htm|xml|yaml|yml|toml|ini|conf|cfg|env|sh|bash|zsh|bat|cmd|ps1|ts|tsx|mts|cts|js|jsx|mjs|cjs|css|scss|less|svg|sql)$/i

const STREAM_GUARD_PROPS: ReadonlySet<string> = new Set([
    'length',
    'byteLength',
    'slice',
    'subarray',
    'substring',
    'truncate',
    'shift',
    'splice',
])
const STREAM_GUARD_IDENT_RE = /(?:max|cap|limit|truncate|byteLength)/i
const STREAM_DRAIN_METHODS: ReadonlySet<string> = new Set(['split', 'indexOf', 'lastIndexOf', 'pop', 'splice'])
const STREAM_PUSH_RECEIVER_RE = /(?:splitter|reader|parser|decoder|stream|sink|framer|scanner|writable|readable|passthrough|transform)$/i

const CACHE_REGISTRATION_FN_RE = /^(?:register|define|add(?:Plugin|Route|Handler|Command|Provider|Rule))/i
const ALLOWED_CACHE_NAME_RE = /registry|plugins|handlers|routes|commands|adapters|schemas|builtin|defaults|static|icons|decos|decorations|listeners|subscribers/i

const NON_OWNERSHIP_CALL_ROOTS: ReadonlySet<string> = new Set(['console'])

// ─── Path & File Filtering Utilities ─────────────────────────────────────────

function normalizePath(filePath: string): string {
    let p = filePath.replace(/\\/g, '/')
    while (p.startsWith('./')) p = p.slice(2)
    return p
}

function stripSourceExtension(fileName: string): string {
    for (const ext of SOURCE_EXTENSIONS) {
        if (fileName.endsWith(ext)) return fileName.slice(0, -ext.length)
    }
    return fileName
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

function matchesAnyFilePattern(normFile: string, patterns?: readonly string[]): boolean {
    if (!patterns || patterns.length === 0) return false
    for (const raw of patterns) {
        const pat = normalizePath(raw.trim())
        if (!pat) continue
        if (pat.endsWith('/')) {
            if (normFile.startsWith(pat)) return true
            continue
        }
        if (normFile === pat || normFile.endsWith(`/${pat}`) || normFile.startsWith(`${pat}/`)) {
            return true
        }
        if (pat.includes('*')) {
            const escaped = pat
                .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
                .replace(/\*\*/g, '.*')
                .replace(/\*/g, '[^/]*')
            if (new RegExp(`(?:^|/)${escaped}$`).test(normFile)) return true
        }
    }
    return false
}

function shouldSkipFile(normFile: string, config?: IoResilienceConfig): boolean {
    if (!isAnalyzableSourceFile(normFile)) return true
    if (isTestFile(normFile)) return true
    if (matchesAnyPrefix(normFile, config?.ignorePrefixes)) return true
    if (matchesAnyFilePattern(normFile, config?.ignoreFiles)) return true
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

// ─── AST Utilities ───────────────────────────────────────────────────────────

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

function unwrapUp(node: ts.Node): ts.Node {
    let cur = node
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

function lineOfPos(sf: ts.SourceFile, pos: number): number {
    return sf.getLineAndCharacterOfPosition(pos).line + 1
}

function lineOfNode(sf: ts.SourceFile, node: ts.Node): number {
    return lineOfPos(sf, node.getStart(sf))
}

function getStringLiteralValue(node: ts.Node): string | null {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        return node.text
    }
    return null
}

function getPropertyNameText(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name) || ts.isPrivateIdentifier(name)) return name.text
    if (ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) return name.text
    if (ts.isNumericLiteral(name)) return name.text
    if (ts.isComputedPropertyName(name)) {
        return getStringLiteralValue(unwrapExpr(name.expression))
    }
    return null
}

function isFunctionLikeNode(node: ts.Node): node is ts.FunctionLikeDeclaration {
    return (
        ts.isFunctionDeclaration(node)
        || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node)
        || ts.isMethodDeclaration(node)
        || ts.isConstructorDeclaration(node)
        || ts.isGetAccessorDeclaration(node)
        || ts.isSetAccessorDeclaration(node)
    )
}

function isScopeNode(node: ts.Node): boolean {
    return (
        ts.isSourceFile(node)
        || ts.isBlock(node)
        || ts.isModuleBlock(node)
        || isFunctionLikeNode(node)
        || ts.isCatchClause(node)
        || ts.isForStatement(node)
        || ts.isForInStatement(node)
        || ts.isForOfStatement(node)
    )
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

function isFetchHttpModule(spec: string): boolean {
    if (FETCH_HTTP_MODULES.has(spec)) return true
    return spec.startsWith('undici/') || spec.startsWith('node-fetch/')
}

function collectScopeDeclarations(scopeNode: ts.Node, ignoreGlobalImports = false): Set<string> {
    const names = new Set<string>()
    const addVarDeclList = (list: ts.VariableDeclarationList) => {
        for (const d of list.declarations) {
            collectBindingNames(d.name, names)
        }
    }

    if (isFunctionLikeNode(scopeNode)) {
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
            else if (ts.isImportDeclaration(stmt) && stmt.importClause && !stmt.importClause.isTypeOnly) {
                const spec = ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : ''
                const ic = stmt.importClause
                if (ic.name) {
                    if (!(ignoreGlobalImports && ic.name.text === 'fetch' && isFetchHttpModule(spec))) {
                        names.add(ic.name.text)
                    }
                }
                if (ic.namedBindings) {
                    if (ts.isNamespaceImport(ic.namedBindings)) {
                        names.add(ic.namedBindings.name.text)
                    }
                    else if (ts.isNamedImports(ic.namedBindings)) {
                        for (const el of ic.namedBindings.elements) {
                            if (el.isTypeOnly) continue
                            const origName = el.propertyName ? el.propertyName.text : el.name.text
                            if (ignoreGlobalImports && origName === 'fetch' && isFetchHttpModule(spec)) {
                                continue
                            }
                            names.add(el.name.text)
                        }
                    }
                }
            }
        }
    }

    return names
}

function isIdentifierShadowedAt(node: ts.Node, ident: string, ignoreFetchHttpImports = false): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (isScopeNode(cur)) {
            const decls = collectScopeDeclarations(cur, ignoreFetchHttpImports)
            if (decls.has(ident)) return true
        }
        cur = cur.parent
    }
    return false
}

function isIdentifierShadowedBelowTopLevel(node: ts.Node, ident: string): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur && !ts.isSourceFile(cur)) {
        if (isScopeNode(cur)) {
            const decls = collectScopeDeclarations(cur, false)
            if (decls.has(ident)) return true
        }
        cur = cur.parent
    }
    return false
}

function isValueReferenceIdentifier(node: ts.Identifier): boolean {
    const p = node.parent
    if (!p) return true
    if (ts.isPropertyAccessExpression(p) && p.name === node) return false
    if (ts.isPropertyAssignment(p) && p.name === node) return false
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
    if (ts.isLabeledStatement(p) && p.label === node) return false
    if (ts.isBreakOrContinueStatement(p) && p.label === node) return false
    if (ts.isImportClause(p) || ts.isImportSpecifier(p) || ts.isNamespaceImport(p)) return false
    if (ts.isExportSpecifier(p)) return false
    if (ts.isTypeNode(p) || ts.isTypeReferenceNode(p) || ts.isTypeQueryNode(p)) return false
    return true
}

function inferFunctionName(node: ts.FunctionLikeDeclaration): string {
    if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) && node.name) {
        return node.name.text
    }
    if (ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node)) {
        const prop = getPropertyNameText(node.name)
        if (prop) return prop
    }
    if (ts.isConstructorDeclaration(node)) return 'constructor'
    const parent = node.parent
    if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text
    if (ts.isPropertyAssignment(parent)) {
        const prop = getPropertyNameText(parent.name)
        if (prop) return prop
    }
    if (ts.isPropertyDeclaration(parent)) {
        const prop = getPropertyNameText(parent.name)
        if (prop) return prop
    }
    if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = unwrapExpr(parent.left)
        if (ts.isIdentifier(left)) return left.text
        if (ts.isPropertyAccessExpression(left)) return left.name.text
    }
    return '<anonymous>'
}

function findEnclosingFunction(node: ts.Node): ts.FunctionLikeDeclaration | null {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (isFunctionLikeNode(cur)) return cur
        cur = cur.parent
    }
    return null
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
        if (isFunctionLikeNode(cur)) {
            const pNames = new Set<string>()
            for (const p of cur.parameters) collectBindingNames(p.name, pNames)
            if (pNames.has(identName)) return null
        }
        cur = cur.parent
    }
    return null
}

function findLocalFunctionDecl(
    sf: ts.SourceFile,
    anchor: ts.Node,
    fnName: string,
): ts.FunctionLikeDeclaration | null {
    const searchStatements = (stmts: ts.NodeArray<ts.Statement>): ts.FunctionLikeDeclaration | null => {
        for (const stmt of stmts) {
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

    let cur: ts.Node | undefined = anchor.parent
    while (cur) {
        if (ts.isBlock(cur) || ts.isModuleBlock(cur)) {
            const found = searchStatements(cur.statements)
            if (found) return found
        }
        if (ts.isClassLike(cur)) {
            for (const member of cur.members) {
                if (ts.isMethodDeclaration(member) && member.body && getPropertyNameText(member.name) === fnName) {
                    return member
                }
                if (ts.isPropertyDeclaration(member) && member.initializer && getPropertyNameText(member.name) === fnName) {
                    const init = unwrapExpr(member.initializer)
                    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) return init
                }
            }
        }
        cur = cur.parent
    }
    return searchStatements(sf.statements)
}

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

function hasExportModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
}

// ─── Inline Suppression (`// remelt-ok: <reason>`) ───────────────────────────

function collectSuppressedLines(sf: ts.SourceFile, text: string): Set<number> {
    const suppressed = new Set<number>()
    const seenRangePos = new Set<number>()

    const recordRanges = (ranges: readonly ts.CommentRange[] | undefined) => {
        if (!ranges) return
        for (const r of ranges) {
            if (seenRangePos.has(r.pos)) continue
            seenRangePos.add(r.pos)
            const raw = text.slice(r.pos, r.end)
            if (!SUPPRESSION_COMMENT_RE.test(raw)) continue
            const startLine = lineOfPos(sf, r.pos)
            const endLine = lineOfPos(sf, r.end)
            for (let ln = startLine; ln <= endLine; ln++) {
                suppressed.add(ln)
            }
        }
    }

    const walk = (node: ts.Node) => {
        recordRanges(ts.getLeadingCommentRanges(text, node.getFullStart()))
        recordRanges(ts.getTrailingCommentRanges(text, node.end))
        ts.forEachChild(node, walk)
    }
    walk(sf)
    recordRanges(ts.getLeadingCommentRanges(text, sf.endOfFileToken.getFullStart()))
    return suppressed
}

function isSuppressedAtNode(sf: ts.SourceFile, node: ts.Node, suppressedLines: ReadonlySet<number>): boolean {
    if (suppressedLines.size === 0) return false
    const nodeLine = lineOfNode(sf, node)
    if (suppressedLines.has(nodeLine) || suppressedLines.has(nodeLine - 1)) {
        return true
    }
    // Also honor `// remelt-ok:` immediately above a multi-line simple statement
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (
            ts.isVariableStatement(cur)
            || ts.isExpressionStatement(cur)
            || ts.isReturnStatement(cur)
            || ts.isThrowStatement(cur)
        ) {
            const stmtLine = lineOfNode(sf, cur)
            if (suppressedLines.has(stmtLine) || suppressedLines.has(stmtLine - 1)) {
                return true
            }
            break
        }
        if (
            ts.isBlock(cur)
            || isFunctionLikeNode(cur)
            || ts.isClassLike(cur)
            || ts.isIfStatement(cur)
            || ts.isTryStatement(cur)
            || ts.isSwitchStatement(cur)
            || ts.isForStatement(cur)
            || ts.isForInStatement(cur)
            || ts.isForOfStatement(cur)
            || ts.isWhileStatement(cur)
        ) {
            break
        }
        cur = cur.parent
    }
    return false
}

// ─── Module Import Collector ─────────────────────────────────────────────────

interface ModuleImports {
    /** Local identifiers directly referring to child_process.spawn */
    spawnDirectIds: Set<string>
    /** Local identifiers referring to child_process namespace/default */
    spawnNamespaces: Set<string>
    /** Local identifiers directly referring to fs writeFile / writeFileSync */
    fsWriteDirectIds: Set<string>
    /** Local identifiers referring to fs namespace/default (supports .writeFile, .writeFileSync, .promises.writeFile) */
    fsNamespaces: Set<string>
    /** Local identifiers referring to fs/promises namespace/default (supports .writeFile) */
    fsPromisesNamespaces: Set<string>
}

function collectModuleImports(sf: ts.SourceFile): ModuleImports {
    const imports: ModuleImports = {
        spawnDirectIds: new Set(),
        spawnNamespaces: new Set(),
        fsWriteDirectIds: new Set(),
        fsNamespaces: new Set(),
        fsPromisesNamespaces: new Set(),
    }

    const handleRequireCall = (declName: ts.BindingName, modSpec: string) => {
        if (CHILD_PROCESS_MODULES.has(modSpec)) {
            if (ts.isIdentifier(declName)) {
                imports.spawnNamespaces.add(declName.text)
            }
            else if (ts.isObjectBindingPattern(declName)) {
                for (const el of declName.elements) {
                    const propName = el.propertyName ? getPropertyNameText(el.propertyName) : (ts.isIdentifier(el.name) ? el.name.text : null)
                    if (propName === 'spawn' && ts.isIdentifier(el.name)) {
                        imports.spawnDirectIds.add(el.name.text)
                    }
                }
            }
        }
        else if (FS_MODULES.has(modSpec)) {
            if (ts.isIdentifier(declName)) {
                imports.fsNamespaces.add(declName.text)
            }
            else if (ts.isObjectBindingPattern(declName)) {
                for (const el of declName.elements) {
                    const propName = el.propertyName ? getPropertyNameText(el.propertyName) : (ts.isIdentifier(el.name) ? el.name.text : null)
                    if (!ts.isIdentifier(el.name)) continue
                    if (propName === 'writeFile' || propName === 'writeFileSync') {
                        imports.fsWriteDirectIds.add(el.name.text)
                    }
                    else if (propName === 'promises') {
                        imports.fsPromisesNamespaces.add(el.name.text)
                    }
                }
            }
        }
        else if (FS_PROMISES_MODULES.has(modSpec)) {
            if (ts.isIdentifier(declName)) {
                imports.fsPromisesNamespaces.add(declName.text)
            }
            else if (ts.isObjectBindingPattern(declName)) {
                for (const el of declName.elements) {
                    const propName = el.propertyName ? getPropertyNameText(el.propertyName) : (ts.isIdentifier(el.name) ? el.name.text : null)
                    if (propName === 'writeFile' && ts.isIdentifier(el.name)) {
                        imports.fsWriteDirectIds.add(el.name.text)
                    }
                }
            }
        }
    }

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && stmt.importClause && !stmt.importClause.isTypeOnly && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const spec = stmt.moduleSpecifier.text
            const ic = stmt.importClause

            if (CHILD_PROCESS_MODULES.has(spec)) {
                if (ic.name) imports.spawnNamespaces.add(ic.name.text)
                if (ic.namedBindings) {
                    if (ts.isNamespaceImport(ic.namedBindings)) {
                        imports.spawnNamespaces.add(ic.namedBindings.name.text)
                    }
                    else if (ts.isNamedImports(ic.namedBindings)) {
                        for (const el of ic.namedBindings.elements) {
                            if (el.isTypeOnly) continue
                            const orig = el.propertyName ? el.propertyName.text : el.name.text
                            if (orig === 'spawn') imports.spawnDirectIds.add(el.name.text)
                        }
                    }
                }
            }
            else if (FS_MODULES.has(spec)) {
                if (ic.name) imports.fsNamespaces.add(ic.name.text)
                if (ic.namedBindings) {
                    if (ts.isNamespaceImport(ic.namedBindings)) {
                        imports.fsNamespaces.add(ic.namedBindings.name.text)
                    }
                    else if (ts.isNamedImports(ic.namedBindings)) {
                        for (const el of ic.namedBindings.elements) {
                            if (el.isTypeOnly) continue
                            const orig = el.propertyName ? el.propertyName.text : el.name.text
                            if (orig === 'writeFile' || orig === 'writeFileSync') {
                                imports.fsWriteDirectIds.add(el.name.text)
                            }
                            else if (orig === 'promises') {
                                imports.fsPromisesNamespaces.add(el.name.text)
                            }
                        }
                    }
                }
            }
            else if (FS_PROMISES_MODULES.has(spec)) {
                if (ic.name) imports.fsPromisesNamespaces.add(ic.name.text)
                if (ic.namedBindings) {
                    if (ts.isNamespaceImport(ic.namedBindings)) {
                        imports.fsPromisesNamespaces.add(ic.namedBindings.name.text)
                    }
                    else if (ts.isNamedImports(ic.namedBindings)) {
                        for (const el of ic.namedBindings.elements) {
                            if (el.isTypeOnly) continue
                            const orig = el.propertyName ? el.propertyName.text : el.name.text
                            if (orig === 'writeFile') imports.fsWriteDirectIds.add(el.name.text)
                        }
                    }
                }
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (
                    ts.isCallExpression(init)
                    && ts.isIdentifier(unwrapExpr(init.expression))
                    && (unwrapExpr(init.expression) as ts.Identifier).text === 'require'
                    && init.arguments.length >= 1
                ) {
                    const spec = getStringLiteralValue(unwrapExpr(init.arguments[0]!))
                    if (spec) handleRequireCall(decl.name, spec)
                }
            }
        }
    }

    return imports
}

// ─── Detector 1: fetch-without-timeout ───────────────────────────────────────

function getGlobalFetchCalleeLabel(call: ts.CallExpression): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee) && callee.text === 'fetch') {
        if (isIdentifierShadowedAt(call, 'fetch', /* ignoreFetchHttpImports */ true)) {
            return null
        }
        return 'fetch(...)'
    }
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'fetch') {
        const obj = unwrapExpr(callee.expression)
        if (ts.isIdentifier(obj)) {
            if (obj.text === 'globalThis') return 'globalThis.fetch(...)'
            if (obj.text === 'window' && !isIdentifierShadowedAt(call, 'window', false)) {
                return 'window.fetch(...)'
            }
        }
    }
    if (ts.isElementAccessExpression(callee)) {
        const key = getStringLiteralValue(unwrapExpr(callee.argumentExpression))
        if (key === 'fetch') {
            const obj = unwrapExpr(callee.expression)
            if (ts.isIdentifier(obj)) {
                if (obj.text === 'globalThis') return 'globalThis.fetch(...)'
                if (obj.text === 'window' && !isIdentifierShadowedAt(call, 'window', false)) {
                    return 'window.fetch(...)'
                }
            }
        }
    }
    return null
}

function objectLiteralHasSignalOrSpread(obj: ts.ObjectLiteralExpression): boolean {
    for (const prop of obj.properties) {
        if (ts.isSpreadAssignment(prop)) return true
        if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === 'signal') return true
        if (ts.isPropertyAssignment(prop) || ts.isGetAccessorDeclaration(prop)) {
            if (getPropertyNameText(prop.name) === 'signal') return true
        }
    }
    return false
}

function isNullishLiteralExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (u.kind === ts.SyntaxKind.NullKeyword) return true
    if (ts.isIdentifier(u) && u.text === 'undefined') return true
    if (ts.isVoidExpression(u)) return true
    return false
}

function isRequestWithSignalArg(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isNewExpression(u)) return false
    const ctor = unwrapExpr(u.expression)
    if (!ts.isIdentifier(ctor) || ctor.text !== 'Request') return false
    if (!u.arguments || u.arguments.length < 2) return false
    const init = unwrapExpr(u.arguments[1]!)
    if (isNullishLiteralExpr(init)) return false
    if (!ts.isObjectLiteralExpression(init)) return true
    return objectLiteralHasSignalOrSpread(init)
}

function checkFetchWithoutTimeout(
    sf: ts.SourceFile,
    file: string,
    call: ts.CallExpression,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const label = getGlobalFetchCalleeLabel(call)
    if (!label) return
    if (call.arguments.length === 0) return

    let hasTimeoutSignal = false
    if (call.arguments.length === 1) {
        const first = call.arguments[0]!
        if (isRequestWithSignalArg(first)) {
            hasTimeoutSignal = true
        }
    }
    else {
        const second = unwrapExpr(call.arguments[1]!)
        if (isNullishLiteralExpr(second)) {
            hasTimeoutSignal = false
        }
        else if (ts.isObjectLiteralExpression(second)) {
            hasTimeoutSignal = objectLiteralHasSignalOrSpread(second)
        }
        else {
            // Non-object expression (e.g. `init`, `opts`, `buildInit(...)`): caller may supply signal
            hasTimeoutSignal = true
        }
    }

    if (hasTimeoutSignal) return
    if (isSuppressedAtNode(sf, call, suppressedLines)) return

    out.push({
        kind: 'fetch-without-timeout',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: label,
        detail: `${label} called without an AbortSignal timeout; stalled requests can hang indefinitely`,
        fix: 'Pass { signal: AbortSignal.timeout(ms) } or an AbortController signal in fetch init options',
    })
}

// ─── Detector 2: spawn-without-error-handler ─────────────────────────────────

function getChildProcessSpawnLabel(call: ts.CallExpression, imports: ModuleImports): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee) && imports.spawnDirectIds.has(callee.text)) {
        if (isIdentifierShadowedBelowTopLevel(call, callee.text)) return null
        return `${callee.text}(...)`
    }
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'spawn') {
        const obj = unwrapExpr(callee.expression)
        if (ts.isIdentifier(obj) && imports.spawnNamespaces.has(obj.text)) {
            if (isIdentifierShadowedBelowTopLevel(call, obj.text)) return null
            return `${obj.text}.spawn(...)`
        }
    }
    return null
}

function isErrorListenerCallNode(call: ts.CallExpression): boolean {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee)) return false
    if (!ERROR_LISTENER_METHODS.has(callee.name.text)) return false
    const evArg = call.arguments[0] ? getStringLiteralValue(unwrapExpr(call.arguments[0])) : null
    return evArg === 'error'
}

/**
 * Walk up a fluent call chain starting from `spawn(...)`, e.g. `spawn(...).on('error', fn).unref()`.
 * Returns `{ hasErrorListener, chainRoot }` where `chainRoot` is the outermost chained expression
 * before a void-returning terminal like `.unref()`.
 */
function inspectChainedSpawnCall(call: ts.CallExpression): { hasErrorListener: boolean, topExpr: ts.Node } {
    let cur: ts.Node = unwrapUp(call)
    let hasErrorListener = false
    let topExpr: ts.Node = cur

    while (cur.parent) {
        const parent = cur.parent
        if (ts.isPropertyAccessExpression(parent) && parent.expression === cur) {
            const propUp = unwrapUp(parent)
            if (propUp.parent && ts.isCallExpression(propUp.parent) && propUp.parent.expression === propUp) {
                const outerCall = propUp.parent
                if (isErrorListenerCallNode(outerCall)) {
                    hasErrorListener = true
                }
                const method = parent.name.text
                cur = unwrapUp(outerCall)
                // Fluent EventEmitter methods return `this`; `.unref()` / `.ref()` do not preserve child return
                if (ERROR_LISTENER_METHODS.has(method) || method === 'off' || method === 'removeListener') {
                    topExpr = cur
                }
                continue
            }
        }
        break
    }

    return { hasErrorListener, topExpr }
}

function isExpressionReturnedOrPassedOut(expr: ts.Node): boolean {
    let cur: ts.Node = unwrapUp(expr)
    while (cur.parent) {
        const p = cur.parent
        if (ts.isReturnStatement(p) && p.expression === cur) return true
        if (ts.isArrowFunction(p) && p.body === cur) return true
        if (ts.isConditionalExpression(p) && (p.whenTrue === cur || p.whenFalse === cur)) {
            cur = unwrapUp(p)
            continue
        }
        if (ts.isBinaryExpression(p) && (
            p.operatorToken.kind === ts.SyntaxKind.BarBarToken
            || p.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
            || p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
        )) {
            cur = unwrapUp(p)
            continue
        }
        if (ts.isCallExpression(p) && p.arguments.includes(cur as ts.Expression)) {
            const callee = unwrapExpr(p.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const root = unwrapExpr(callee.expression)
                if (ts.isIdentifier(root) && NON_OWNERSHIP_CALL_ROOTS.has(root.text)) {
                    return false
                }
            }
            return true
        }
        if (ts.isNewExpression(p) && p.arguments?.includes(cur as ts.Expression)) {
            return true
        }
        if (ts.isPropertyAssignment(p) && p.initializer === cur) {
            cur = unwrapUp(p.parent)
            continue
        }
        if (ts.isShorthandPropertyAssignment(p) && p.name === cur) {
            cur = unwrapUp(p.parent)
            continue
        }
        if (ts.isArrayLiteralExpression(p)) {
            cur = unwrapUp(p)
            continue
        }
        break
    }
    return false
}

function findDeclaringScope(anchor: ts.Node, ident: string): ts.Node {
    let cur: ts.Node | undefined = anchor.parent
    while (cur) {
        if (isScopeNode(cur)) {
            const decls = collectScopeDeclarations(cur, false)
            if (decls.has(ident)) return cur
        }
        cur = cur.parent
    }
    return anchor.getSourceFile()
}

function isChildVarHandledOrEscaped(
    scopeRoot: ts.Node,
    varName: string,
    declOrAssignNode: ts.Node,
): boolean {
    let safe = false

    const walk = (node: ts.Node): void => {
        if (safe) return
        if (node !== scopeRoot && isScopeNode(node)) {
            const decls = collectScopeDeclarations(node, false)
            if (decls.has(varName)) return // shadowed in inner scope
        }

        if (ts.isCallExpression(node) && isErrorListenerCallNode(node)) {
            const callee = unwrapExpr(node.expression) as ts.PropertyAccessExpression
            const receiver = unwrapExpr(callee.expression)
            if (ts.isIdentifier(receiver) && receiver.text === varName) {
                safe = true
                return
            }
        }

        if (ts.isIdentifier(node) && node.text === varName && node !== declOrAssignNode && isValueReferenceIdentifier(node)) {
            // Check if `varName` is returned or passed to another function/helper
            if (isExpressionReturnedOrPassedOut(node)) {
                safe = true
                return
            }
            // Check if `varName` is assigned to a property (`this.proc = child`, `state.proc = child`)
            const up = unwrapUp(node)
            if (
                up.parent
                && ts.isBinaryExpression(up.parent)
                && up.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
                && up.parent.right === up
            ) {
                const lhs = unwrapExpr(up.parent.left)
                if (ts.isPropertyAccessExpression(lhs)) {
                    const chain = extractAccessChain(lhs)
                    if (chain && isPropChildHandledOrEscaped(up.parent, chain)) {
                        safe = true
                        return
                    }
                }
            }
        }

        ts.forEachChild(node, walk)
    }

    walk(scopeRoot)
    return safe
}

function isPropChildHandledOrEscaped(anchor: ts.Node, targetChain: readonly string[]): boolean {
    const joined = targetChain.join('.')
    let searchRoot: ts.Node = anchor.getSourceFile()

    if (targetChain[0] === 'this') {
        let cur: ts.Node | undefined = anchor.parent
        while (cur) {
            if (ts.isClassLike(cur) || ts.isObjectLiteralExpression(cur)) {
                searchRoot = cur
                break
            }
            cur = cur.parent
        }
    }
    else {
        searchRoot = findDeclaringScope(anchor, targetChain[0]!)
    }

    let safe = false
    const walk = (node: ts.Node): void => {
        if (safe) return
        if (ts.isCallExpression(node) && isErrorListenerCallNode(node)) {
            const callee = unwrapExpr(node.expression) as ts.PropertyAccessExpression
            const recvChain = extractAccessChain(callee.expression)
            if (recvChain && recvChain.join('.') === joined) {
                safe = true
                return
            }
        }
        if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
            const chain = extractAccessChain(node)
            if (chain && chain.join('.') === joined) {
                // Ignore the LHS of the assignment itself
                const up = unwrapUp(node)
                const isAssignLhs = up.parent
                    && ts.isBinaryExpression(up.parent)
                    && up.parent.left === up
                if (!isAssignLhs && isExpressionReturnedOrPassedOut(node)) {
                    safe = true
                    return
                }
            }
        }
        ts.forEachChild(node, walk)
    }

    walk(searchRoot)
    return safe
}

function checkSpawnWithoutErrorHandler(
    sf: ts.SourceFile,
    file: string,
    call: ts.CallExpression,
    imports: ModuleImports,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const label = getChildProcessSpawnLabel(call, imports)
    if (!label) return

    const { hasErrorListener, topExpr } = inspectChainedSpawnCall(call)
    if (hasErrorListener) return

    // Direct return or passed directly to another helper: `return spawn(...)`, `watchChild(spawn(...))`
    if (isExpressionReturnedOrPassedOut(topExpr)) return

    const parent = topExpr.parent
    // Stored in a variable declaration: `const child = spawn(...)`
    if (parent && ts.isVariableDeclaration(parent) && parent.initializer === topExpr) {
        if (ts.isIdentifier(parent.name)) {
            const scope = findDeclaringScope(parent, parent.name.text)
            if (isChildVarHandledOrEscaped(scope, parent.name.text, parent.name)) return
        }
    }
    // Assigned via binary expression: `child = spawn(...)` or `this.child = spawn(...)`
    else if (
        parent
        && ts.isBinaryExpression(parent)
        && (
            parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
            || parent.operatorToken.kind === ts.SyntaxKind.QuestionQuestionEqualsToken
            || parent.operatorToken.kind === ts.SyntaxKind.BarBarEqualsToken
        )
        && parent.right === topExpr
    ) {
        const lhs = unwrapExpr(parent.left)
        if (ts.isIdentifier(lhs)) {
            const scope = findDeclaringScope(parent, lhs.text)
            if (isChildVarHandledOrEscaped(scope, lhs.text, lhs)) return
        }
        else if (ts.isPropertyAccessExpression(lhs)) {
            const chain = extractAccessChain(lhs)
            if (chain && isPropChildHandledOrEscaped(parent, chain)) return
        }
    }

    if (isSuppressedAtNode(sf, call, suppressedLines)) return

    out.push({
        kind: 'spawn-without-error-handler',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: label,
        detail: `${label} ChildProcess has no 'error' listener; ENOENT/EACCES emits an uncaught error event and crashes the process`,
        fix: `Attach child.on('error', handler) immediately after ${label}`,
    })
}

// ─── Detector 3: non-atomic-json-write ───────────────────────────────────────

function getFsWriteCallLabel(call: ts.CallExpression, imports: ModuleImports): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee) && imports.fsWriteDirectIds.has(callee.text)) {
        if (isIdentifierShadowedBelowTopLevel(call, callee.text)) return null
        return `${callee.text}(...)`
    }
    if (ts.isPropertyAccessExpression(callee)) {
        const method = callee.name.text
        const obj = unwrapExpr(callee.expression)
        if (ts.isIdentifier(obj)) {
            if (
                imports.fsNamespaces.has(obj.text)
                && (method === 'writeFileSync' || method === 'writeFile')
                && !isIdentifierShadowedBelowTopLevel(call, obj.text)
            ) {
                return `${obj.text}.${method}(...)`
            }
            if (
                imports.fsPromisesNamespaces.has(obj.text)
                && method === 'writeFile'
                && !isIdentifierShadowedBelowTopLevel(call, obj.text)
            ) {
                return `${obj.text}.${method}(...)`
            }
        }
        else if (
            method === 'writeFile'
            && ts.isPropertyAccessExpression(obj)
            && obj.name.text === 'promises'
        ) {
            const root = unwrapExpr(obj.expression)
            if (
                ts.isIdentifier(root)
                && imports.fsNamespaces.has(root.text)
                && !isIdentifierShadowedBelowTopLevel(call, root.text)
            ) {
                return `${root.text}.promises.writeFile(...)`
            }
        }
    }
    return null
}

function extractTrailingPathString(expr: ts.Expression, anchor: ts.Node, depth = 0): string | null {
    const u = unwrapExpr(expr)
    const lit = getStringLiteralValue(u)
    if (lit !== null) return lit

    if (ts.isTemplateExpression(u)) {
        const last = u.templateSpans[u.templateSpans.length - 1]
        if (last && last.literal.text) return last.literal.text
        return null
    }
    if (ts.isBinaryExpression(u) && u.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        return extractTrailingPathString(u.right, anchor, depth)
    }
    if (ts.isCallExpression(u) && u.arguments.length > 0) {
        const callee = unwrapExpr(u.expression)
        const fnName = ts.isIdentifier(callee)
            ? callee.text
            : (ts.isPropertyAccessExpression(callee) ? callee.name.text : null)
        if (fnName === 'join' || fnName === 'resolve') {
            return extractTrailingPathString(u.arguments[u.arguments.length - 1]!, anchor, depth)
        }
    }
    if (depth === 0 && ts.isIdentifier(u)) {
        const init = findLocalConstInitializer(anchor, u.text)
        if (init) return extractTrailingPathString(init, init, depth + 1)
    }
    return null
}

function exprContainsJsonStringify(expr: ts.Expression, anchor: ts.Node, depth = 0): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n) || isFunctionLikeNode(n) || ts.isClassLike(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'stringify') {
                const obj = unwrapExpr(callee.expression)
                if (ts.isIdentifier(obj) && obj.text === 'JSON') {
                    found = true
                    return
                }
            }
        }
        if (depth === 0 && ts.isIdentifier(n) && isValueReferenceIdentifier(n)) {
            const init = findLocalConstInitializer(anchor, n.text)
            if (init && exprContainsJsonStringify(init, init, depth + 1)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function pathExprLooksTemporary(expr: ts.Expression, anchor: ts.Node, depth = 0): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n) || isFunctionLikeNode(n) || ts.isClassLike(n)) return
        if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) {
            if (isTempToken(n.text)) {
                found = true
                return
            }
        }
        if (ts.isIdentifier(n)) {
            if (isTempToken(n.text)) {
                found = true
                return
            }
            if (depth === 0 && isValueReferenceIdentifier(n)) {
                const init = findLocalConstInitializer(anchor, n.text)
                if (init && pathExprLooksTemporary(init, init, depth + 1)) {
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

function pathExprIsSaveDialogResult(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isPropertyAccessExpression(u) && u.name.text === 'filePath') {
        return true
    }
    return false
}

function writeOptionsHasExclusiveFlag(optsExpr: ts.Expression | undefined): boolean {
    if (!optsExpr) return false
    const u = unwrapExpr(optsExpr)
    if (!ts.isObjectLiteralExpression(u)) return false
    for (const prop of u.properties) {
        if (!ts.isPropertyAssignment(prop)) continue
        if (getPropertyNameText(prop.name) !== 'flag') continue
        const val = getStringLiteralValue(unwrapExpr(prop.initializer))
        if (val && EXCLUSIVE_WRITE_FLAGS.has(val)) return true
    }
    return false
}

function enclosingScopeHasRenameOrSaveDialog(container: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (n !== container && (ts.isFunctionDeclaration(n) || ts.isClassLike(n))) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            const name = ts.isIdentifier(callee)
                ? callee.text
                : (ts.isPropertyAccessExpression(callee) ? callee.name.text : null)
            if (name && (RENAME_METHODS.has(name) || SAVE_DIALOG_METHODS.has(name))) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(container)
    return found
}

function checkNonAtomicJsonWrite(
    sf: ts.SourceFile,
    file: string,
    call: ts.CallExpression,
    imports: ModuleImports,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const label = getFsWriteCallLabel(call, imports)
    if (!label) return
    if (call.arguments.length < 2) return

    const pathExpr = call.arguments[0]!
    const dataExpr = call.arguments[1]!
    const optsExpr = call.arguments[2]

    // Check explicit path extension
    const trailing = extractTrailingPathString(pathExpr, call)
    if (trailing && NON_JSON_EXT_RE.test(trailing)) return

    const isJsonPath = Boolean(trailing && /\.json$/i.test(trailing))
    const hasJsonStringify = exprContainsJsonStringify(dataExpr, call)
    if (!isJsonPath && !hasJsonStringify) return

    // Safe patterns
    if (pathExprLooksTemporary(pathExpr, call)) return
    if (pathExprIsSaveDialogResult(pathExpr)) return
    if (writeOptionsHasExclusiveFlag(optsExpr)) return

    const enclosingFn = findEnclosingFunction(call)
    if (enclosingFn && ATOMIC_HELPER_FN_RE.test(inferFunctionName(enclosingFn))) return

    const scopeContainer: ts.Node = enclosingFn ?? sf
    if (enclosingScopeHasRenameOrSaveDialog(scopeContainer)) return

    if (isSuppressedAtNode(sf, call, suppressedLines)) return

    out.push({
        kind: 'non-atomic-json-write',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: label,
        detail: `Direct non-atomic JSON write via ${label} can corrupt persistent state if interrupted mid-write`,
        fix: 'Write to a temporary sibling file (e.g. `${file}.tmp`) and atomically rename() it into place',
    })
}

// ─── Detector 4: unbounded-stream-buffer ─────────────────────────────────────

function getStreamDataListenerLabel(call: ts.CallExpression): string | null {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee)) return null
    if (!DATA_LISTENER_METHODS.has(callee.name.text)) return null
    const evArg = call.arguments[0] ? getStringLiteralValue(unwrapExpr(call.arguments[0])) : null
    if (evArg !== 'data') return null
    if (!call.arguments[1]) return null

    const receiver = unwrapExpr(callee.expression)
    if (ts.isPropertyAccessExpression(receiver) && STREAM_PROP_NAMES.has(receiver.name.text)) {
        const chain = extractAccessChain(receiver)
        const base = chain ? chain.join('.') : `*.${receiver.name.text}`
        return `${base}.${callee.name.text}('data', ...)`
    }
    if (ts.isIdentifier(receiver) && STREAM_PROP_NAMES.has(receiver.text)) {
        return `${receiver.text}.${callee.name.text}('data', ...)`
    }
    return null
}

function collectFunctionLocalVars(fn: ts.FunctionLikeDeclaration): Set<string> {
    const locals = new Set<string>()
    for (const p of fn.parameters) collectBindingNames(p.name, locals)
    if (!fn.body) return locals

    const walk = (n: ts.Node): void => {
        if (n !== fn && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isVariableDeclaration(n)) collectBindingNames(n.name, locals)
        else if (ts.isFunctionDeclaration(n) && n.name) locals.add(n.name.text)
        else if (ts.isCatchClause(n) && n.variableDeclaration) collectBindingNames(n.variableDeclaration.name, locals)
        ts.forEachChild(n, walk)
    }
    walk(fn.body)
    return locals
}

function extractOuterTargetKey(expr: ts.Expression, cbLocals: ReadonlySet<string>): string | null {
    const chain = extractAccessChain(expr)
    if (!chain || chain.length === 0) return null
    const root = chain[0]!
    if (root === 'this') return chain.length >= 2 ? chain.join('.') : null
    if (cbLocals.has(root)) return null
    return chain.join('.')
}

function exprReferencesKey(expr: ts.Expression, targetKey: string): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isIdentifier(n) || ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
            const chain = extractAccessChain(n)
            if (chain && chain.join('.') === targetKey) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function nodeHasSizeOrLengthGuard(root: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n) || ts.isClassLike(n)) return
        if (ts.isPropertyAccessExpression(n)) {
            const prop = n.name.text
            if (STREAM_GUARD_PROPS.has(prop) || STREAM_GUARD_IDENT_RE.test(prop)) {
                found = true
                return
            }
        }
        if (ts.isIdentifier(n) && isValueReferenceIdentifier(n)) {
            if (STREAM_GUARD_IDENT_RE.test(n.text)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(root)
    return found
}

function findLocalVarDecl(node: ts.Node, identName: string): ts.VariableDeclaration | null {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isBlock(cur) || ts.isSourceFile(cur) || ts.isModuleBlock(cur)) {
            for (const stmt of cur.statements) {
                if (stmt.pos >= node.pos) break
                if (!ts.isVariableStatement(stmt)) continue
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && decl.name.text === identName) {
                        return decl
                    }
                }
            }
        }
        if (isFunctionLikeNode(cur)) {
            const pNames = new Set<string>()
            for (const p of cur.parameters) collectBindingNames(p.name, pNames)
            if (pNames.has(identName)) return null
        }
        cur = cur.parent
    }
    return null
}

function isArrayTypeNode(typeNode: ts.TypeNode | undefined): boolean {
    if (!typeNode) return false
    if (ts.isArrayTypeNode(typeNode)) return true
    if (ts.isTypeReferenceNode(typeNode) && ts.isIdentifier(typeNode.typeName)) {
        return typeNode.typeName.text === 'Array' || typeNode.typeName.text === 'ReadonlyArray'
    }
    return false
}

function isNonArrayPushReceiver(expr: ts.Expression, anchor: ts.Node): boolean {
    const u = unwrapExpr(expr)
    const chain = extractAccessChain(u)
    if (chain && chain.length > 0 && STREAM_PUSH_RECEIVER_RE.test(chain[chain.length - 1]!)) {
        return true
    }
    if (ts.isIdentifier(u)) {
        const decl = findLocalVarDecl(anchor, u.text)
        if (decl) {
            if (isArrayTypeNode(decl.type)) return false
            if (decl.initializer) {
                const init = unwrapExpr(decl.initializer)
                if (ts.isArrayLiteralExpression(init)) return false
                if (ts.isNewExpression(init)) {
                    const ctor = unwrapExpr(init.expression)
                    if (ts.isIdentifier(ctor) && ctor.text === 'Array') return false
                    return true
                }
                if (ts.isCallExpression(init)) {
                    const callee = unwrapExpr(init.expression)
                    if (ts.isIdentifier(callee) && callee.text === 'Array') return false
                    if (
                        ts.isPropertyAccessExpression(callee)
                        && ts.isIdentifier(unwrapExpr(callee.expression))
                        && (unwrapExpr(callee.expression) as ts.Identifier).text === 'Array'
                    ) {
                        return false
                    }
                    return true
                }
            }
        }
    }
    return false
}

function inspectStreamCallback(
    sf: ts.SourceFile,
    cb: ts.FunctionLikeDeclaration,
): boolean {
    if (!cb.body) return false
    const cbLocals = collectFunctionLocalVars(cb)

    const accumulatedTargets = new Set<string>()
    const drainedTargets = new Set<string>()
    let hasDrainOp = false
    const calledHelperNames = new Set<string>()

    const walk = (n: ts.Node): void => {
        if (n !== cb && ts.isClassLike(n)) return

        // Accumulation via `+=` or `x = x + ...` or `x = Buffer.concat([x, ...])` or drain via `x = ...`
        if (ts.isBinaryExpression(n)) {
            const op = n.operatorToken.kind
            if (op === ts.SyntaxKind.PlusEqualsToken) {
                const key = extractOuterTargetKey(n.left, cbLocals)
                if (key) accumulatedTargets.add(key)
            }
            else if (op === ts.SyntaxKind.EqualsToken) {
                const key = extractOuterTargetKey(n.left, cbLocals)
                if (key) {
                    const rhs = unwrapExpr(n.right)
                    const isSelfConcat = (
                        (ts.isBinaryExpression(rhs) && rhs.operatorToken.kind === ts.SyntaxKind.PlusToken && exprReferencesKey(rhs, key))
                        || (ts.isTemplateExpression(rhs) && exprReferencesKey(rhs, key))
                        || (
                            ts.isCallExpression(rhs)
                            && ts.isPropertyAccessExpression(unwrapExpr(rhs.expression))
                            && (unwrapExpr(rhs.expression) as ts.PropertyAccessExpression).name.text === 'concat'
                            && exprReferencesKey(rhs, key)
                        )
                    )
                    if (isSelfConcat) {
                        accumulatedTargets.add(key)
                    }
                    else {
                        drainedTargets.add(key)
                    }
                }
            }
        }

        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const method = callee.name.text
                if (method === 'push' && n.arguments.length > 0) {
                    if (!isNonArrayPushReceiver(callee.expression, cb)) {
                        const key = extractOuterTargetKey(callee.expression, cbLocals)
                        if (key) accumulatedTargets.add(key)
                    }
                }
                if (STREAM_DRAIN_METHODS.has(method)) {
                    hasDrainOp = true
                }
                // `this.helper(...)`
                if (unwrapExpr(callee.expression).kind === ts.SyntaxKind.ThisKeyword) {
                    calledHelperNames.add(callee.name.text)
                }
            }
            else if (ts.isIdentifier(callee)) {
                calledHelperNames.add(callee.text)
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(cb.body)

    if (accumulatedTargets.size === 0) return false

    // Filter out targets that are drained in a line/NDJSON splitter (e.g. `buf += chunk; lines = buf.split('\n'); buf = lines.pop() ?? ''`)
    const undrainedTargets: string[] = []
    for (const target of accumulatedTargets) {
        if (hasDrainOp && drainedTargets.has(target)) continue
        undrainedTargets.push(target)
    }
    if (undrainedTargets.length === 0) return false

    // Check size/length guard inside callback body
    if (nodeHasSizeOrLengthGuard(cb.body)) return false

    // Check size/length guard inside any 1-hop same-file helper immediately called by the callback
    for (const helperName of calledHelperNames) {
        const helper = findLocalFunctionDecl(sf, cb, helperName)
        if (helper?.body && nodeHasSizeOrLengthGuard(helper.body)) {
            return false
        }
    }

    return true
}

function checkUnboundedStreamBuffer(
    sf: ts.SourceFile,
    file: string,
    call: ts.CallExpression,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const label = getStreamDataListenerLabel(call)
    if (!label) return

    const cbArg = unwrapExpr(call.arguments[1]!)
    let cbFn: ts.FunctionLikeDeclaration | null = null
    if (ts.isArrowFunction(cbArg) || ts.isFunctionExpression(cbArg)) {
        cbFn = cbArg
    }
    else if (ts.isIdentifier(cbArg)) {
        cbFn = findLocalFunctionDecl(sf, call, cbArg.text)
    }
    if (!cbFn) return

    if (!inspectStreamCallback(sf, cbFn)) return
    if (isSuppressedAtNode(sf, call, suppressedLines)) return

    out.push({
        kind: 'unbounded-stream-buffer',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: label,
        detail: `${label} accumulates stream output into an outer buffer without any size or length bound`,
        fix: 'Cap accumulated bytes/length (e.g. check .length or .byteLength against a MAX_* constant and truncate/slice)',
    })
}

// ─── Detector 5: unbounded-module-cache ──────────────────────────────────────

interface ModuleCacheCandidate {
    name: string
    ctor: 'Map' | 'Set'
    line: number
    declNode: ts.Node
}

function collectExportedIdentifiers(sf: ts.SourceFile): Set<string> {
    const exported = new Set<string>()
    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                exported.add(el.propertyName ? el.propertyName.text : el.name.text)
            }
        }
        else if (ts.isExportAssignment(stmt)) {
            const expr = unwrapExpr(stmt.expression)
            if (ts.isIdentifier(expr)) exported.add(expr.text)
        }
    }
    return exported
}

function isTopLevelStaticInitCallback(node: ts.Node): boolean {
    // True when `node` is only inside a top-level synchronous array iteration like `ITEMS.forEach(x => map.set(...))`
    let cur: ts.Node | undefined = node.parent
    let fnDepth = 0
    while (cur && !ts.isSourceFile(cur)) {
        if (isFunctionLikeNode(cur)) {
            fnDepth++
            if (fnDepth > 1) return false
            const up = unwrapUp(cur)
            if (
                up.parent
                && ts.isCallExpression(up.parent)
                && up.parent.arguments.includes(up as ts.Expression)
                && ts.isPropertyAccessExpression(unwrapExpr(up.parent.expression))
            ) {
                const method = (unwrapExpr(up.parent.expression) as ts.PropertyAccessExpression).name.text
                if (method === 'forEach' || method === 'map' || method === 'reduce') {
                    // Continue walking up to confirm no enclosing function above this top-level call
                    cur = up.parent.parent
                    continue
                }
            }
            return false
        }
        cur = cur.parent
    }
    return fnDepth === 1
}

function findEnclosingNamedFunctionName(node: ts.Node): string | null {
    let cur: ts.Node | undefined = node.parent
    let fallbackAnon = false
    while (cur && !ts.isSourceFile(cur)) {
        if (isFunctionLikeNode(cur)) {
            const name = inferFunctionName(cur)
            if (name !== '<anonymous>') return name
            fallbackAnon = true
        }
        cur = cur.parent
    }
    return fallbackAnon ? '<anonymous>' : null
}

function helperEvictsOrCapsParam(fn: ts.FunctionLikeDeclaration, paramIndex: number): boolean {
    const param = fn.parameters[paramIndex]
    if (!param || !ts.isIdentifier(param.name) || !fn.body) return false
    const pName = param.name.text
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (n !== fn && isScopeNode(n)) {
            if (collectScopeDeclarations(n, false).has(pName)) return
        }
        if (ts.isPropertyAccessExpression(n)) {
            const obj = unwrapExpr(n.expression)
            if (ts.isIdentifier(obj) && obj.text === pName) {
                const prop = n.name.text
                if (prop === 'size' || prop === 'delete' || prop === 'clear') {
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

function analyzeModuleCaches(
    sf: ts.SourceFile,
    file: string,
    config: IoResilienceConfig | undefined,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const exportedNames = collectExportedIdentifiers(sf)
    const allowedSet = new Set(config?.allowedCacheNames ?? [])
    const candidates = new Map<string, ModuleCacheCandidate>()

    for (const stmt of sf.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        if (hasExportModifier(stmt)) continue
        if ((stmt.declarationList.flags & ts.NodeFlags.Const) === 0) continue

        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
            const name = decl.name.text
            if (exportedNames.has(name)) continue
            if (ALLOWED_CACHE_NAME_RE.test(name) || allowedSet.has(name)) continue

            const init = unwrapExpr(decl.initializer)
            if (!ts.isNewExpression(init)) continue
            const ctorExpr = unwrapExpr(init.expression)
            if (!ts.isIdentifier(ctorExpr)) continue
            if (ctorExpr.text !== 'Map' && ctorExpr.text !== 'Set') continue

            candidates.set(name, {
                name,
                ctor: ctorExpr.text,
                line: lineOfNode(sf, decl),
                declNode: decl,
            })
        }
    }

    if (candidates.size === 0) return

    interface UsageState {
        hasRuntimeMutation: boolean
        mutatingFnNames: Set<string>
        hasEvictionOrCap: boolean
    }
    const usage = new Map<string, UsageState>()
    for (const name of candidates.keys()) {
        usage.set(name, {
            hasRuntimeMutation: false,
            mutatingFnNames: new Set(),
            hasEvictionOrCap: false,
        })
    }

    const walk = (node: ts.Node): void => {
        if (ts.isPropertyAccessExpression(node)) {
            const obj = unwrapExpr(node.expression)
            if (ts.isIdentifier(obj) && candidates.has(obj.text) && !isIdentifierShadowedBelowTopLevel(node, obj.text)) {
                const cand = candidates.get(obj.text)!
                const st = usage.get(obj.text)!
                const prop = node.name.text

                if (prop === 'size') {
                    st.hasEvictionOrCap = true
                }
                else if (
                    (prop === 'delete' || prop === 'clear')
                    && node.parent
                    && ts.isCallExpression(node.parent)
                    && node.parent.expression === node
                ) {
                    st.hasEvictionOrCap = true
                }
                else if (
                    ((cand.ctor === 'Map' && prop === 'set') || (cand.ctor === 'Set' && prop === 'add'))
                    && node.parent
                    && ts.isCallExpression(node.parent)
                    && node.parent.expression === node
                ) {
                    const enclosingFn = findEnclosingFunction(node)
                    if (enclosingFn && !isTopLevelStaticInitCallback(node)) {
                        st.hasRuntimeMutation = true
                        const fnName = findEnclosingNamedFunctionName(node) ?? '<anonymous>'
                        st.mutatingFnNames.add(fnName)
                    }
                }
            }
        }
        // Check if cache is passed to a local helper that evicts/caps it
        else if (ts.isCallExpression(node) && node.arguments.length > 0) {
            const callee = unwrapExpr(node.expression)
            const helperName = ts.isIdentifier(callee) ? callee.text : null
            if (helperName) {
                for (let i = 0; i < node.arguments.length; i++) {
                    const arg = unwrapExpr(node.arguments[i]!)
                    if (ts.isIdentifier(arg) && candidates.has(arg.text) && !isIdentifierShadowedBelowTopLevel(arg, arg.text)) {
                        const st = usage.get(arg.text)!
                        if (!st.hasEvictionOrCap) {
                            const helper = findLocalFunctionDecl(sf, node, helperName)
                            if (helper && helperEvictsOrCapsParam(helper, i)) {
                                st.hasEvictionOrCap = true
                            }
                        }
                    }
                }
            }
        }

        ts.forEachChild(node, walk)
    }

    walk(sf)

    const severity = config?.cacheSeverity ?? 'error'
    for (const [name, cand] of candidates) {
        const st = usage.get(name)!
        if (!st.hasRuntimeMutation) continue
        if (st.hasEvictionOrCap) continue

        // Exempt if every mutating function is a registration/definition API
        if (
            st.mutatingFnNames.size > 0
            && [...st.mutatingFnNames].every(fn => CACHE_REGISTRATION_FN_RE.test(fn))
        ) {
            continue
        }

        if (isSuppressedAtNode(sf, cand.declNode, suppressedLines)) continue

        const mutOp = cand.ctor === 'Map' ? '.set()' : '.add()'
        out.push({
            kind: 'unbounded-module-cache',
            severity,
            file,
            line: cand.line,
            symbol: name,
            detail: `Module-level ${cand.ctor} '${name}' grows via ${mutOp} without .delete(), .clear(), or .size eviction`,
            fix: `Add an eviction/size cap (check ${name}.size and call .delete()/.clear()) or use a Weak${cand.ctor}`,
        })
    }
}

// ─── Per-File & Multi-File Public Entrypoints ────────────────────────────────

function analyzeSourceInternal(
    rel: string,
    normFile: string,
    text: string,
    config?: IoResilienceConfig,
): IoResilienceFinding[] {
    const checkFetch = config?.checkFetchTimeout ?? true
    const checkSpawn = config?.checkSpawnError ?? true
    const checkAtomic = (config?.checkAtomicJsonWrite ?? true)
        && !matchesAnyFilePattern(normFile, config?.atomicWriteIgnoreFiles)
        && !matchesAnyPrefix(normFile, config?.atomicWriteIgnorePrefixes)
    const checkStream = config?.checkStreamBuffer ?? true
    const checkCache = config?.checkModuleCache ?? true

    if (!checkFetch && !checkSpawn && !checkAtomic && !checkStream && !checkCache) {
        return []
    }

    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, getScriptKind(normFile))
    const suppressedLines = collectSuppressedLines(sf, text)
    const imports = collectModuleImports(sf)

    const hasSpawnImport = imports.spawnDirectIds.size > 0 || imports.spawnNamespaces.size > 0
    const hasFsImport = imports.fsWriteDirectIds.size > 0 || imports.fsNamespaces.size > 0 || imports.fsPromisesNamespaces.size > 0

    const findings: IoResilienceFinding[] = []

    const walk = (node: ts.Node): void => {
        if (ts.isTypeNode(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)) {
            return
        }

        if (ts.isCallExpression(node)) {
            if (checkFetch) {
                checkFetchWithoutTimeout(sf, rel, node, suppressedLines, findings)
            }
            if (checkSpawn && hasSpawnImport) {
                checkSpawnWithoutErrorHandler(sf, rel, node, imports, suppressedLines, findings)
            }
            if (checkAtomic && hasFsImport) {
                checkNonAtomicJsonWrite(sf, rel, node, imports, suppressedLines, findings)
            }
            if (checkStream) {
                checkUnboundedStreamBuffer(sf, rel, node, suppressedLines, findings)
            }
        }

        ts.forEachChild(node, walk)
    }

    walk(sf)

    if (checkCache) {
        analyzeModuleCaches(sf, rel, config, suppressedLines, findings)
    }

    findings.sort(
        (a, b) =>
            a.line - b.line
            || a.kind.localeCompare(b.kind)
            || a.symbol.localeCompare(b.symbol),
    )

    return findings
}

export function analyzeIoResilienceSource(
    rel: string,
    text: string,
    config?: IoResilienceConfig,
): IoResilienceFinding[] {
    if (config?.enabled === false) return []
    const normFile = normalizePath(rel)
    if (shouldSkipFile(normFile, config)) return []
    return analyzeSourceInternal(rel, normFile, text, config)
}

export function analyzeIoResilience(
    repoRoot: string,
    prodFiles: readonly string[],
    config?: IoResilienceConfig,
): IoResilienceReport {
    if (config?.enabled === false) {
        return {
            filesScanned: 0,
            findings: [],
            errorCount: 0,
            advisoryCount: 0,
            byKind: createEmptyByKind(),
        }
    }

    let filesScanned = 0
    const findings: IoResilienceFinding[] = []

    for (const rel of prodFiles) {
        const normFile = normalizePath(rel)
        if (shouldSkipFile(normFile, config)) continue

        const abs = path.isAbsolute(rel) ? rel : path.join(repoRoot, rel)
        let text: string
        try {
            text = fs.readFileSync(abs, 'utf8')
        }
        catch {
            continue
        }

        filesScanned++
        const fileFindings = analyzeSourceInternal(rel, normFile, text, config)
        for (const f of fileFindings) findings.push(f)
    }

    findings.sort(
        (a, b) =>
            a.file.localeCompare(b.file)
            || a.line - b.line
            || a.kind.localeCompare(b.kind)
            || a.symbol.localeCompare(b.symbol),
    )

    const byKind = createEmptyByKind()
    let errorCount = 0
    let advisoryCount = 0
    for (const f of findings) {
        byKind[f.kind]++
        if (f.severity === 'error') errorCount++
        else advisoryCount++
    }

    return {
        filesScanned,
        findings,
        errorCount,
        advisoryCount,
        byKind,
    }
}

export function analyzeIoResilienceSources(
    sources: ReadonlyMap<string, string>,
    config?: IoResilienceConfig,
): IoResilienceReport {
    if (config?.enabled === false) {
        return {
            filesScanned: 0,
            findings: [],
            errorCount: 0,
            advisoryCount: 0,
            byKind: createEmptyByKind(),
        }
    }

    let filesScanned = 0
    const findings: IoResilienceFinding[] = []

    for (const [rel, text] of sources) {
        const normFile = normalizePath(rel)
        if (shouldSkipFile(normFile, config)) continue
        filesScanned++
        const fileFindings = analyzeSourceInternal(rel, normFile, text, config)
        for (const f of fileFindings) findings.push(f)
    }

    findings.sort(
        (a, b) =>
            a.file.localeCompare(b.file)
            || a.line - b.line
            || a.kind.localeCompare(b.kind)
            || a.symbol.localeCompare(b.symbol),
    )

    const byKind = createEmptyByKind()
    let errorCount = 0
    let advisoryCount = 0
    for (const f of findings) {
        byKind[f.kind]++
        if (f.severity === 'error') errorCount++
        else advisoryCount++
    }

    return {
        filesScanned,
        findings,
        errorCount,
        advisoryCount,
        byKind,
    }
}
