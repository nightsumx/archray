// I/O Resilience & Resource-Safety Static Analyzer.
//
// Pure TypeScript AST static analyzer detecting high-impact I/O, stream,
// parsing, and memory resilience hazards with strict false-positive suppression:
//   1. fetch-without-timeout       Unbounded `fetch()` / `globalThis.fetch()` / `window.fetch()`
//                                  calls with no `signal` property (and no spread/dynamic init).
//   2. spawn-without-error-handler `child_process.spawn()` calls whose ChildProcess never attaches
//                                  an `'error'` listener and is never returned or handed to a helper.
//   3. non-atomic-json-write       Direct `writeFile` / `writeFileSync` of JSON payloads without
//                                  tmp+rename, exclusive `'wx'`/`'ax'` flags, or save-dialog path.
//   4. non-unique-atomic-tmp       Atomic tmp+rename writes whose `.tmp` path lacks a per-call
//                                  unique nonce (fixed, PID-only, or PID+timestamp).
//   5. unbounded-stream-buffer     Stream `'data'` listeners accumulating into outer strings or
//                                  local Buffer/Uint8Array arrays without any size/length guard or drain.
//   6. unbounded-module-cache      Private module-level `Map`/`Set` mutated inside functions
//                                  without `.delete()`, `.clear()`, `.size` checks, or registry role.
//   7. utf8-chunk-split            Raw Buffer `.on('data')` or Writable `write`/`_write` calling
//                                  `chunk.toString('utf8')` without `.setEncoding()` or StringDecoder.
//   8. post-listen-dropped-error   Server `once('error', fn)` removed via `off`/`removeListener`
//                                  after listen without registering a persistent `.on('error')`.
//   9. unguarded-stream            `createWriteStream()` without error listener/pipeline/return,
//                                  or `new Promise` awaiting `'drain'` without `'error'`/`'close'`.
//  10. boundary-unchecked-parse    Unguarded `JSON.parse`, `request.json()`, `decodeURI*`,
//                                  `fileURLToPath`, or `new URL` at untrusted I/O boundaries.
//  11. unguarded-ws-send           `*.send(...)` inside a `*.getWebSockets()` loop without a
//                                  per-iteration `try/catch` inside the loop body.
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
    | 'non-unique-atomic-tmp'
    | 'unbounded-stream-buffer'
    | 'unbounded-module-cache'
    | 'utf8-chunk-split'
    | 'post-listen-dropped-error'
    | 'unguarded-stream'
    | 'boundary-unchecked-parse'
    | 'unguarded-ws-send'

export type IoResilienceFindingKind = IoResilienceKind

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
    checkNonUniqueAtomicTmp?: boolean
    atomicWriteIgnoreFiles?: readonly string[]
    atomicWriteIgnorePrefixes?: readonly string[]
    checkStreamBuffer?: boolean
    checkModuleCache?: boolean
    checkUtf8ChunkSplit?: boolean
    checkPostListenDroppedError?: boolean
    checkUnguardedStream?: boolean
    checkBoundaryUncheckedParse?: boolean
    checkUnguardedWsSend?: boolean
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
        'non-unique-atomic-tmp': 0,
        'unbounded-stream-buffer': 0,
        'unbounded-module-cache': 0,
        'utf8-chunk-split': 0,
        'post-listen-dropped-error': 0,
        'unguarded-stream': 0,
        'boundary-unchecked-parse': 0,
        'unguarded-ws-send': 0,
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
const STREAM_MODULES: ReadonlySet<string> = new Set(['stream', 'node:stream'])
const URL_MODULES: ReadonlySet<string> = new Set(['url', 'node:url'])

const ERROR_LISTENER_METHODS: ReadonlySet<string> = new Set([
    'on',
    'once',
    'addListener',
    'prependListener',
    'prependOnceListener',
])

const PERSISTENT_LISTENER_METHODS: ReadonlySet<string> = new Set([
    'on',
    'addListener',
    'prependListener',
])

const ONCE_LISTENER_METHODS: ReadonlySet<string> = new Set([
    'once',
    'prependOnceListener',
])

const REMOVE_LISTENER_METHODS: ReadonlySet<string> = new Set([
    'off',
    'removeListener',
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
const ATOMIC_TMP_TOKEN_RE = /(?:\.tmp\b|\.tmp-|-tmp\b)/i
const UNIQUE_NONCE_CALL_NAMES: ReadonlySet<string> = new Set([
    'randomUUID',
    'randomBytes',
    'randomInt',
    'randomFillSync',
    'getRandomValues',
    'nanoid',
    'ulid',
    'cuid',
    'hrtime',
    'mkdtemp',
    'mkdtempSync',
])

const STREAM_SLICING_GUARD_METHODS: ReadonlySet<string> = new Set([
    'slice',
    'subarray',
    'substring',
    'truncate',
    'shift',
    'splice',
])
const STREAM_CAP_IDENT_RE = /(?:max|cap|limit|truncate)/i
const STREAM_DRAIN_METHODS: ReadonlySet<string> = new Set(['split', 'indexOf', 'lastIndexOf', 'pop', 'splice'])
const STREAM_PUSH_RECEIVER_RE = /(?:splitter|reader|parser|decoder|stream|sink|framer|scanner|writable|readable|passthrough|transform)$/i
const STREAM_PIPELINE_FN_NAMES: ReadonlySet<string> = new Set(['pipeline', 'finished'])
const STREAM_WRITABLE_CLASSES: ReadonlySet<string> = new Set(['Writable', 'Transform', 'Duplex'])
const STORAGE_ROOT_NAMES: ReadonlySet<string> = new Set(['localStorage', 'sessionStorage'])
const ROUTE_HANDLER_FN_RE = /^handle\w*Routes?$/i
const MODULE_INIT_CALL_NAMES: ReadonlySet<string> = new Set([
    'createStore',
    'create',
    'subscribeWithSelector',
    'persist',
    'devtools',
    'immer',
    'defineStore',
])
const READ_FILE_METHODS: ReadonlySet<string> = new Set(['readFile', 'readFileSync'])

function isTempToken(text: string): boolean {
    return TEMP_LITERAL_RE.test(text) || TEMP_CAMEL_RE.test(text)
}
const NON_JSON_EXT_RE = /\.(?:jsonl|ndjson|txt|md|markdown|log|csv|tsv|html|htm|xml|yaml|yml|toml|ini|conf|cfg|env|sh|bash|zsh|bat|cmd|ps1|ts|tsx|mts|cts|js|jsx|mjs|cjs|css|scss|less|svg|sql)$/i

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
    /** Local identifiers directly referring to fs createWriteStream */
    fsCreateWriteStreamDirectIds: Set<string>
    /** Local identifiers referring to fs namespace/default (supports .writeFile, .writeFileSync, .promises.writeFile, .createWriteStream) */
    fsNamespaces: Set<string>
    /** Local identifiers referring to fs/promises namespace/default (supports .writeFile) */
    fsPromisesNamespaces: Set<string>
    /** Local identifiers referring to url namespace/default */
    urlNamespaces: Set<string>
    /** Local identifiers directly referring to url.fileURLToPath */
    urlFileURLToPathDirectIds: Set<string>
    /** Local identifiers referring to stream namespace/default */
    streamNamespaces: Set<string>
    /** Local identifiers directly referring to stream Writable/Transform/Duplex */
    streamWritableDirectIds: Set<string>
}

function collectModuleImports(sf: ts.SourceFile): ModuleImports {
    const imports: ModuleImports = {
        spawnDirectIds: new Set(),
        spawnNamespaces: new Set(),
        fsWriteDirectIds: new Set(),
        fsCreateWriteStreamDirectIds: new Set(),
        fsNamespaces: new Set(),
        fsPromisesNamespaces: new Set(),
        urlNamespaces: new Set(),
        urlFileURLToPathDirectIds: new Set(),
        streamNamespaces: new Set(),
        streamWritableDirectIds: new Set(),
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
                    else if (propName === 'createWriteStream') {
                        imports.fsCreateWriteStreamDirectIds.add(el.name.text)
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
        else if (URL_MODULES.has(modSpec)) {
            if (ts.isIdentifier(declName)) {
                imports.urlNamespaces.add(declName.text)
            }
            else if (ts.isObjectBindingPattern(declName)) {
                for (const el of declName.elements) {
                    const propName = el.propertyName ? getPropertyNameText(el.propertyName) : (ts.isIdentifier(el.name) ? el.name.text : null)
                    if (propName === 'fileURLToPath' && ts.isIdentifier(el.name)) {
                        imports.urlFileURLToPathDirectIds.add(el.name.text)
                    }
                }
            }
        }
        else if (STREAM_MODULES.has(modSpec)) {
            if (ts.isIdentifier(declName)) {
                imports.streamNamespaces.add(declName.text)
            }
            else if (ts.isObjectBindingPattern(declName)) {
                for (const el of declName.elements) {
                    const propName = el.propertyName ? getPropertyNameText(el.propertyName) : (ts.isIdentifier(el.name) ? el.name.text : null)
                    if (propName && STREAM_WRITABLE_CLASSES.has(propName) && ts.isIdentifier(el.name)) {
                        imports.streamWritableDirectIds.add(el.name.text)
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
                            else if (orig === 'createWriteStream') {
                                imports.fsCreateWriteStreamDirectIds.add(el.name.text)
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
            else if (URL_MODULES.has(spec)) {
                if (ic.name) imports.urlNamespaces.add(ic.name.text)
                if (ic.namedBindings) {
                    if (ts.isNamespaceImport(ic.namedBindings)) {
                        imports.urlNamespaces.add(ic.namedBindings.name.text)
                    }
                    else if (ts.isNamedImports(ic.namedBindings)) {
                        for (const el of ic.namedBindings.elements) {
                            if (el.isTypeOnly) continue
                            const orig = el.propertyName ? el.propertyName.text : el.name.text
                            if (orig === 'fileURLToPath') imports.urlFileURLToPathDirectIds.add(el.name.text)
                        }
                    }
                }
            }
            else if (STREAM_MODULES.has(spec)) {
                if (ic.name) imports.streamNamespaces.add(ic.name.text)
                if (ic.namedBindings) {
                    if (ts.isNamespaceImport(ic.namedBindings)) {
                        imports.streamNamespaces.add(ic.namedBindings.name.text)
                    }
                    else if (ts.isNamedImports(ic.namedBindings)) {
                        for (const el of ic.namedBindings.elements) {
                            if (el.isTypeOnly) continue
                            const orig = el.propertyName ? el.propertyName.text : el.name.text
                            if (STREAM_WRITABLE_CLASSES.has(orig)) imports.streamWritableDirectIds.add(el.name.text)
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

function isInsideTryCatchWithin(node: ts.Node, boundary: ts.Node | null): boolean {
    let cur: ts.Node = node
    while (cur.parent) {
        const parent = cur.parent
        if (ts.isTryStatement(parent) && parent.tryBlock === cur && parent.catchClause) {
            return true
        }
        if (boundary && parent === boundary) {
            return false
        }
        if (isFunctionLikeNode(parent)) {
            return false
        }
        cur = parent
    }
    return false
}

function isInsideTryCatchInSameFunction(node: ts.Node): boolean {
    return isInsideTryCatchWithin(node, null)
}

function findLatestLocalExpr(
    anchor: ts.Node,
    identName: string,
): { expr: ts.Expression, node: ts.Node } | null {
    const enclosingFn = findEnclosingFunction(anchor)
    const searchRoot: ts.Node = enclosingFn ?? anchor.getSourceFile()
    let best: { expr: ts.Expression, node: ts.Node, pos: number } | null = null

    const walk = (n: ts.Node): void => {
        if (n.pos >= anchor.pos) return
        if (n !== searchRoot && (isFunctionLikeNode(n) || ts.isClassLike(n))) return

        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === identName && n.initializer) {
            const init = unwrapExpr(n.initializer)
            if (!isNullishLiteralExpr(init)) {
                if (!best || n.pos >= best.pos) {
                    best = { expr: n.initializer, node: n, pos: n.pos }
                }
            }
        }
        else if (
            ts.isBinaryExpression(n)
            && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
            && ts.isIdentifier(unwrapExpr(n.left))
            && (unwrapExpr(n.left) as ts.Identifier).text === identName
        ) {
            const rhs = unwrapExpr(n.right)
            if (!isNullishLiteralExpr(rhs)) {
                if (!best || n.pos >= best.pos) {
                    best = { expr: n.right, node: n, pos: n.pos }
                }
            }
        }
        ts.forEachChild(n, walk)
    }

    walk(searchRoot)
    if (best) return { expr: (best as { expr: ts.Expression, node: ts.Node, pos: number }).expr, node: (best as { expr: ts.Expression, node: ts.Node, pos: number }).node }

    const outer = findLocalConstInitializer(anchor, identName)
    if (outer) return { expr: outer, node: outer }
    return null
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

// ─── Detector 3b: non-unique-atomic-tmp ──────────────────────────────────────

function exprHasAtomicTmpToken(expr: ts.Expression): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n) || isFunctionLikeNode(n) || ts.isClassLike(n)) return
        if (
            ts.isStringLiteral(n)
            || ts.isNoSubstitutionTemplateLiteral(n)
            || ts.isTemplateHead(n)
            || ts.isTemplateMiddle(n)
            || ts.isTemplateTail(n)
        ) {
            if (ATOMIC_TMP_TOKEN_RE.test(n.text)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function scopeHasMatchingRename(
    container: ts.Node,
    sf: ts.SourceFile,
    pathArg: ts.Expression,
    varName: string | null,
): boolean {
    const normalizedPathText = unwrapExpr(pathArg).getText(sf).trim()
    let found = false

    const walk = (n: ts.Node): void => {
        if (found) return
        if (n !== container && (ts.isFunctionDeclaration(n) || ts.isClassLike(n))) return
        if (ts.isCallExpression(n) && n.arguments.length >= 2) {
            const callee = unwrapExpr(n.expression)
            const fnName = ts.isIdentifier(callee)
                ? callee.text
                : (ts.isPropertyAccessExpression(callee) ? callee.name.text : null)
            if (fnName && RENAME_METHODS.has(fnName)) {
                const firstArg = unwrapExpr(n.arguments[0]!)
                if (varName && ts.isIdentifier(firstArg) && firstArg.text === varName) {
                    found = true
                    return
                }
                if (firstArg.getText(sf).trim() === normalizedPathText) {
                    found = true
                    return
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(container)
    return found
}

function identIncrementedBefore(
    scopeRoot: ts.Node,
    enclosingFn: ts.FunctionLikeDeclaration | null,
    identName: string,
    beforePos: number,
): boolean {
    // A variable declared inside the current function (e.g. `let n = 1; while (...) n++`)
    // resets on every call and is NOT a cross-call unique counter.
    if (enclosingFn) {
        const fnLocals = collectFunctionLocalVars(enclosingFn)
        if (fnLocals.has(identName)) return false
    }

    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (n.pos >= beforePos) return
        if (n !== scopeRoot && (isFunctionLikeNode(n) || ts.isClassLike(n))) return

        if (
            (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
            && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
        ) {
            const operand = unwrapExpr(n.operand)
            if (ts.isIdentifier(operand) && operand.text === identName) {
                found = true
                return
            }
        }
        else if (
            ts.isBinaryExpression(n)
            && n.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken
        ) {
            const lhs = unwrapExpr(n.left)
            if (ts.isIdentifier(lhs) && lhs.text === identName) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(scopeRoot)
    return found
}

function exprHasUniqueNonce(
    expr: ts.Expression,
    anchor: ts.Node,
    scopeRoot: ts.Node,
    enclosingFn: ts.FunctionLikeDeclaration | null,
    depth = 0,
): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n) || isFunctionLikeNode(n) || ts.isClassLike(n)) return

        if (
            (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
            && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
        ) {
            const operand = unwrapExpr(n.operand)
            // Ignore local loop counter increments like `let n = 0; ... n++`; accept outer/module/property counters.
            if (ts.isIdentifier(operand) && enclosingFn) {
                const fnLocals = collectFunctionLocalVars(enclosingFn)
                if (!fnLocals.has(operand.text)) {
                    found = true
                    return
                }
            }
            else {
                found = true
                return
            }
        }

        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && UNIQUE_NONCE_CALL_NAMES.has(callee.text)) {
                found = true
                return
            }
            if (ts.isPropertyAccessExpression(callee)) {
                const method = callee.name.text
                if (UNIQUE_NONCE_CALL_NAMES.has(method)) {
                    found = true
                    return
                }
                const obj = unwrapExpr(callee.expression)
                if (ts.isIdentifier(obj)) {
                    if (obj.text === 'Math' && method === 'random') {
                        found = true
                        return
                    }
                    if (obj.text === 'crypto') {
                        found = true
                        return
                    }
                }
                else if (
                    ts.isPropertyAccessExpression(obj)
                    && obj.name.text === 'hrtime'
                ) {
                    found = true
                    return
                }
            }
        }

        if (ts.isPropertyAccessExpression(n) && n.name.text === 'hrtime') {
            found = true
            return
        }

        if (depth < 2 && ts.isIdentifier(n) && isValueReferenceIdentifier(n)) {
            if (identIncrementedBefore(scopeRoot, enclosingFn, n.text, anchor.pos)) {
                found = true
                return
            }
            const resolved = findLatestLocalExpr(anchor, n.text)
            if (resolved && exprHasUniqueNonce(resolved.expr, resolved.node, scopeRoot, enclosingFn, depth + 1)) {
                found = true
                return
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(expr)
    return found
}

function checkNonUniqueAtomicTmp(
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

    const pathArg = unwrapExpr(call.arguments[0]!)
    let resolvedExpr: ts.Expression = pathArg
    let varName: string | null = null
    let varDeclNode: ts.Node | null = null

    if (ts.isIdentifier(pathArg)) {
        varName = pathArg.text
        const resolved = findLatestLocalExpr(call, varName)
        if (!resolved) return
        resolvedExpr = resolved.expr
        varDeclNode = resolved.node
    }

    if (!exprHasAtomicTmpToken(resolvedExpr)) return

    const enclosingFn = findEnclosingFunction(call)
    const scopeContainer: ts.Node = enclosingFn ?? sf
    if (!scopeHasMatchingRename(scopeContainer, sf, pathArg, varName)) return

    const nonceAnchor = varDeclNode ?? call
    if (exprHasUniqueNonce(resolvedExpr, nonceAnchor, scopeContainer, enclosingFn)) return

    if (isSuppressedAtNode(sf, call, suppressedLines)) return
    if (varDeclNode && isSuppressedAtNode(sf, varDeclNode, suppressedLines)) return

    out.push({
        kind: 'non-unique-atomic-tmp',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: label,
        detail: `Atomic write temp path via ${label} lacks a per-call unique nonce; concurrent writes can collide on the same .tmp file`,
        fix: 'Include a per-call unique nonce in the temp path (e.g. `${file}.${process.pid}.${randomUUID().slice(0, 8)}.tmp` or a monotonic counter)',
    })
}

// ─── Detector 4: unbounded-stream-buffer ─────────────────────────────────────

function getStreamDataListenerInfo(
    call: ts.CallExpression,
): { label: string, isStdStream: boolean } | null {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee)) return null
    if (!DATA_LISTENER_METHODS.has(callee.name.text)) return null
    const evArg = call.arguments[0] ? getStringLiteralValue(unwrapExpr(call.arguments[0])) : null
    if (evArg !== 'data') return null
    if (!call.arguments[1]) return null

    const receiver = unwrapExpr(callee.expression)
    const chain = extractAccessChain(receiver)
    if (ts.isPropertyAccessExpression(receiver) && STREAM_PROP_NAMES.has(receiver.name.text)) {
        const base = chain ? chain.join('.') : `*.${receiver.name.text}`
        return { label: `${base}.${callee.name.text}('data', ...)`, isStdStream: true }
    }
    if (ts.isIdentifier(receiver) && STREAM_PROP_NAMES.has(receiver.text)) {
        return { label: `${receiver.text}.${callee.name.text}('data', ...)`, isStdStream: true }
    }
    if (chain && chain.length > 0) {
        return { label: `${chain.join('.')}.${callee.name.text}('data', ...)`, isStdStream: false }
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

        // Comparison operators (`>`, `<`, `>=`, `<=`) indicate a cap/limit check
        if (ts.isBinaryExpression(n)) {
            const op = n.operatorToken.kind
            if (
                op === ts.SyntaxKind.GreaterThanToken
                || op === ts.SyntaxKind.GreaterThanEqualsToken
                || op === ts.SyntaxKind.LessThanToken
                || op === ts.SyntaxKind.LessThanEqualsToken
            ) {
                found = true
                return
            }
        }

        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const method = callee.name.text
                if (STREAM_SLICING_GUARD_METHODS.has(method)) {
                    found = true
                    return
                }
                const obj = unwrapExpr(callee.expression)
                if (ts.isIdentifier(obj) && obj.text === 'Math' && method === 'min') {
                    found = true
                    return
                }
            }
        }

        if (ts.isPropertyAccessExpression(n)) {
            const prop = n.name.text
            if (STREAM_CAP_IDENT_RE.test(prop)) {
                found = true
                return
            }
        }
        if (ts.isIdentifier(n) && isValueReferenceIdentifier(n)) {
            if (STREAM_CAP_IDENT_RE.test(n.text)) {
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

function isLocalArrayVariable(expr: ts.Expression, anchor: ts.Node): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isIdentifier(u)) return false
    if (STREAM_PUSH_RECEIVER_RE.test(u.text)) return false
    const decl = findLocalVarDecl(anchor, u.text)
    if (!decl) return false
    if (isArrayTypeNode(decl.type)) return true
    if (decl.initializer) {
        const init = unwrapExpr(decl.initializer)
        if (ts.isArrayLiteralExpression(init)) return true
        if (ts.isNewExpression(init)) {
            const ctor = unwrapExpr(init.expression)
            if (ts.isIdentifier(ctor) && ctor.text === 'Array') return true
        }
        if (ts.isCallExpression(init)) {
            const callee = unwrapExpr(init.expression)
            if (ts.isIdentifier(callee) && callee.text === 'Array') return true
            if (
                ts.isPropertyAccessExpression(callee)
                && ts.isIdentifier(unwrapExpr(callee.expression))
                && (unwrapExpr(callee.expression) as ts.Identifier).text === 'Array'
            ) {
                return true
            }
        }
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
    isStdStream: boolean,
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
        if (isStdStream && ts.isBinaryExpression(n)) {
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
                    const recv = unwrapExpr(callee.expression)
                    if (recv.kind !== ts.SyntaxKind.ThisKeyword) {
                        const isArrayPush = isStdStream
                            ? !isNonArrayPushReceiver(recv, cb)
                            : isLocalArrayVariable(recv, cb)
                        if (isArrayPush) {
                            const key = extractOuterTargetKey(recv, cbLocals)
                            if (key) accumulatedTargets.add(key)
                        }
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
    const info = getStreamDataListenerInfo(call)
    if (!info) return

    const cbArg = unwrapExpr(call.arguments[1]!)
    let cbFn: ts.FunctionLikeDeclaration | null = null
    if (ts.isArrowFunction(cbArg) || ts.isFunctionExpression(cbArg)) {
        cbFn = cbArg
    }
    else if (ts.isIdentifier(cbArg)) {
        cbFn = findLocalFunctionDecl(sf, call, cbArg.text)
    }
    if (!cbFn) return

    if (!inspectStreamCallback(sf, cbFn, info.isStdStream)) return
    if (isSuppressedAtNode(sf, call, suppressedLines)) return

    out.push({
        kind: 'unbounded-stream-buffer',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: info.label,
        detail: `${info.label} accumulates stream output into an outer buffer without any size or length bound`,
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

// ─── Detector 6: utf8-chunk-split ────────────────────────────────────────────

function paramTypeAllowsBuffer(param: ts.ParameterDeclaration): boolean {
    if (!param.type) return true
    const checkType = (t: ts.TypeNode): boolean => {
        if (t.kind === ts.SyntaxKind.AnyKeyword || t.kind === ts.SyntaxKind.UnknownKeyword) {
            return true
        }
        if (ts.isParenthesizedTypeNode(t)) {
            return checkType(t.type)
        }
        if (ts.isUnionTypeNode(t) || ts.isIntersectionTypeNode(t)) {
            return t.types.some(checkType)
        }
        if (ts.isTypeReferenceNode(t)) {
            const name = ts.isIdentifier(t.typeName)
                ? t.typeName.text
                : (ts.isQualifiedName(t.typeName) ? t.typeName.right.text : null)
            if (name === 'Buffer' || name === 'Uint8Array' || name === 'ArrayBufferView') {
                return true
            }
        }
        return false
    }
    return checkType(param.type)
}

function isUtf8ToStringCallOnParam(call: ts.CallExpression, paramName: string): boolean {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'toString') return false
    const obj = unwrapExpr(callee.expression)
    if (!ts.isIdentifier(obj) || obj.text !== paramName) return false

    if (call.arguments.length === 0) return true
    const arg0 = unwrapExpr(call.arguments[0]!)
    if (isNullishLiteralExpr(arg0)) return true
    const enc = getStringLiteralValue(arg0)
    if (enc !== null) {
        const lower = enc.toLowerCase()
        return lower === 'utf8' || lower === 'utf-8'
    }
    return false
}

function findUtf8ToStringInCallback(fn: ts.FunctionLikeDeclaration, paramName: string): ts.CallExpression | null {
    if (!fn.body) return null
    let found: ts.CallExpression | null = null

    const walk = (n: ts.Node): void => {
        if (found) return
        if (n !== fn && isScopeNode(n)) {
            if (collectScopeDeclarations(n, false).has(paramName)) return
        }
        if (ts.isCallExpression(n) && isUtf8ToStringCallOnParam(n, paramName)) {
            found = n
            return
        }
        ts.forEachChild(n, walk)
    }

    walk(fn.body)
    return found
}

function receiverHasChainedSetEncoding(receiverExpr: ts.Expression): boolean {
    let cur = unwrapExpr(receiverExpr)
    while (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            if (callee.name.text === 'setEncoding') return true
            cur = unwrapExpr(callee.expression)
            continue
        }
        break
    }
    return false
}

function scopeHasSetEncodingForChain(searchRoot: ts.Node, targetChain: readonly string[]): boolean {
    const joined = targetChain.join('.')
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'setEncoding') {
                const chain = extractAccessChain(callee.expression)
                if (chain && chain.join('.') === joined) {
                    found = true
                    return
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(searchRoot)
    return found
}

function objectLiteralHasBooleanTrueProp(obj: ts.ObjectLiteralExpression, propName: string): boolean {
    for (const prop of obj.properties) {
        if (ts.isPropertyAssignment(prop) && getPropertyNameText(prop.name) === propName) {
            if (unwrapExpr(prop.initializer).kind === ts.SyntaxKind.TrueKeyword) return true
        }
    }
    return false
}

function objectLiteralHasBooleanFalseProp(obj: ts.ObjectLiteralExpression, propName: string): boolean {
    for (const prop of obj.properties) {
        if (ts.isPropertyAssignment(prop) && getPropertyNameText(prop.name) === propName) {
            if (unwrapExpr(prop.initializer).kind === ts.SyntaxKind.FalseKeyword) return true
        }
    }
    return false
}

function scopeUsesStreamingDecoder(searchRoot: ts.Node): boolean {
    let hasStringDecoder = false
    let hasTextDecoder = false
    let hasStreamTrue = false

    const walk = (n: ts.Node): void => {
        if (hasStringDecoder || (hasTextDecoder && hasStreamTrue)) return
        if (ts.isTypeNode(n)) return
        if (ts.isIdentifier(n) && isValueReferenceIdentifier(n)) {
            if (n.text === 'StringDecoder') {
                hasStringDecoder = true
                return
            }
            if (n.text === 'TextDecoder') {
                hasTextDecoder = true
            }
        }
        if (ts.isObjectLiteralExpression(n) && objectLiteralHasBooleanTrueProp(n, 'stream')) {
            hasStreamTrue = true
        }
        ts.forEachChild(n, walk)
    }
    walk(searchRoot)
    return hasStringDecoder || (hasTextDecoder && hasStreamTrue)
}

function findEnclosingClass(node: ts.Node): ts.ClassLikeDeclaration | null {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isClassLike(cur)) return cur
        cur = cur.parent
    }
    return null
}

function checkUtf8ChunkSplitOnData(
    sf: ts.SourceFile,
    file: string,
    call: ts.CallExpression,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee)) return
    if (!DATA_LISTENER_METHODS.has(callee.name.text)) return
    const evArg = call.arguments[0] ? getStringLiteralValue(unwrapExpr(call.arguments[0])) : null
    if (evArg !== 'data') return
    if (!call.arguments[1]) return

    const cbArg = unwrapExpr(call.arguments[1]!)
    let cbFn: ts.FunctionLikeDeclaration | null = null
    if (ts.isArrowFunction(cbArg) || ts.isFunctionExpression(cbArg)) {
        cbFn = cbArg
    }
    else if (ts.isIdentifier(cbArg)) {
        cbFn = findLocalFunctionDecl(sf, call, cbArg.text)
    }
    if (!cbFn || cbFn.parameters.length === 0) return

    const firstParam = cbFn.parameters[0]!
    if (!ts.isIdentifier(firstParam.name)) return
    if (!paramTypeAllowsBuffer(firstParam)) return

    const toStringCall = findUtf8ToStringInCallback(cbFn, firstParam.name.text)
    if (!toStringCall) return

    const receiver = unwrapExpr(callee.expression)
    if (receiverHasChainedSetEncoding(receiver)) return

    const enclosingClass = findEnclosingClass(call)
    const enclosingFn = findEnclosingFunction(call)
    const scopeRoot: ts.Node = enclosingClass ?? enclosingFn ?? sf

    const recvChain = extractAccessChain(receiver)
    if (recvChain && scopeHasSetEncodingForChain(scopeRoot, recvChain)) return

    if (scopeUsesStreamingDecoder(cbFn)) return
    if (enclosingFn && scopeUsesStreamingDecoder(enclosingFn)) return
    if (enclosingClass && scopeUsesStreamingDecoder(enclosingClass)) return

    if (isSuppressedAtNode(sf, call, suppressedLines) || isSuppressedAtNode(sf, toStringCall, suppressedLines)) {
        return
    }

    const base = recvChain ? recvChain.join('.') : 'stream'
    out.push({
        kind: 'utf8-chunk-split',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: `${base}.${callee.name.text}('data', ...)`,
        detail: `Calling ${firstParam.name.text}.toString() on raw Buffer chunks can corrupt multi-byte UTF-8 characters split across chunk boundaries`,
        fix: `Call ${base}.setEncoding('utf8') or decode chunks with StringDecoder('utf8') / TextDecoder(..., { stream: true })`,
    })
}

function isWritableCtorExpr(expr: ts.Expression, imports: ModuleImports, node: ts.Node): boolean {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        if (imports.streamWritableDirectIds.has(u.text)) return true
        if (STREAM_WRITABLE_CLASSES.has(u.text) && !isIdentifierShadowedAt(node, u.text, false)) {
            return true
        }
    }
    if (ts.isPropertyAccessExpression(u) && STREAM_WRITABLE_CLASSES.has(u.name.text)) {
        const obj = unwrapExpr(u.expression)
        if (ts.isIdentifier(obj) && (imports.streamNamespaces.has(obj.text) || obj.text === 'stream')) {
            return true
        }
    }
    return false
}

function checkUtf8ChunkSplitOnWritableNew(
    sf: ts.SourceFile,
    file: string,
    newExpr: ts.NewExpression,
    imports: ModuleImports,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    if (!isWritableCtorExpr(newExpr.expression, imports, newExpr)) return
    if (!newExpr.arguments || newExpr.arguments.length === 0) return
    const opts = unwrapExpr(newExpr.arguments[0]!)
    if (!ts.isObjectLiteralExpression(opts)) return
    if (objectLiteralHasBooleanTrueProp(opts, 'objectMode')) return
    if (objectLiteralHasBooleanFalseProp(opts, 'decodeStrings')) return

    const enclosingClass = findEnclosingClass(newExpr)
    const enclosingFn = findEnclosingFunction(newExpr)

    for (const prop of opts.properties) {
        let fn: ts.FunctionLikeDeclaration | null = null
        let propName: string | null = null
        if (ts.isMethodDeclaration(prop)) {
            propName = getPropertyNameText(prop.name)
            fn = prop
        }
        else if (ts.isPropertyAssignment(prop)) {
            propName = getPropertyNameText(prop.name)
            const init = unwrapExpr(prop.initializer)
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                fn = init
            }
        }
        if (!fn || (propName !== 'write' && propName !== 'transform')) continue
        if (fn.parameters.length === 0) continue

        const firstParam = fn.parameters[0]!
        if (!ts.isIdentifier(firstParam.name)) continue
        if (!paramTypeAllowsBuffer(firstParam)) continue

        const toStringCall = findUtf8ToStringInCallback(fn, firstParam.name.text)
        if (!toStringCall) continue

        if (scopeUsesStreamingDecoder(fn)) continue
        if (enclosingFn && scopeUsesStreamingDecoder(enclosingFn)) continue
        if (enclosingClass && scopeUsesStreamingDecoder(enclosingClass)) continue

        if (
            isSuppressedAtNode(sf, prop, suppressedLines)
            || isSuppressedAtNode(sf, toStringCall, suppressedLines)
            || isSuppressedAtNode(sf, newExpr, suppressedLines)
        ) {
            continue
        }

        out.push({
            kind: 'utf8-chunk-split',
            severity: 'error',
            file,
            line: lineOfNode(sf, toStringCall),
            symbol: `Writable.${propName}(${firstParam.name.text}, ...)`,
            detail: `Calling ${firstParam.name.text}.toString() in Writable ${propName}() can corrupt multi-byte UTF-8 characters split across chunk boundaries`,
            fix: 'Decode chunks with StringDecoder(\'utf8\') or TextDecoder(..., { stream: true }) across writes',
        })
    }
}

function checkUtf8ChunkSplitOnWritableClass(
    sf: ts.SourceFile,
    file: string,
    cls: ts.ClassLikeDeclaration,
    imports: ModuleImports,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    if (!cls.heritageClauses) return
    let extendsWritable = false
    for (const clause of cls.heritageClauses) {
        if (clause.token !== ts.SyntaxKind.ExtendsKeyword) continue
        for (const exprWithType of clause.types) {
            if (isWritableCtorExpr(exprWithType.expression, imports, cls)) {
                extendsWritable = true
                break
            }
        }
    }
    if (!extendsWritable) return
    if (scopeUsesStreamingDecoder(cls)) return

    for (const member of cls.members) {
        if (!ts.isMethodDeclaration(member)) continue
        const methodName = getPropertyNameText(member.name)
        if (methodName !== '_write' && methodName !== '_transform') continue
        if (member.parameters.length === 0) continue

        const firstParam = member.parameters[0]!
        if (!ts.isIdentifier(firstParam.name)) continue
        if (!paramTypeAllowsBuffer(firstParam)) continue

        const toStringCall = findUtf8ToStringInCallback(member, firstParam.name.text)
        if (!toStringCall) continue

        if (isSuppressedAtNode(sf, member, suppressedLines) || isSuppressedAtNode(sf, toStringCall, suppressedLines)) {
            continue
        }

        out.push({
            kind: 'utf8-chunk-split',
            severity: 'error',
            file,
            line: lineOfNode(sf, toStringCall),
            symbol: `${cls.name?.text ?? 'Writable'}.${methodName}(...)`,
            detail: `Calling ${firstParam.name.text}.toString() in ${methodName}() can corrupt multi-byte UTF-8 characters split across chunk boundaries`,
            fix: 'Decode chunks with StringDecoder(\'utf8\') or TextDecoder(..., { stream: true }) across writes',
        })
    }
}

// ─── Detector 7: post-listen-dropped-error ───────────────────────────────────

function callbackCallsCloseOnReceiver(fn: ts.FunctionLikeDeclaration, recvKeys: ReadonlySet<string>): boolean {
    if (!fn.body) return false
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'close') {
                const chain = extractAccessChain(callee.expression)
                if (chain && recvKeys.has(chain.join('.'))) {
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

function checkPostListenDroppedError(
    sf: ts.SourceFile,
    file: string,
    call: ts.CallExpression,
    suppressedLines: ReadonlySet<number>,
    seenDropped: Set<string>,
    out: IoResilienceFinding[],
): void {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee)) return
    const method = callee.name.text
    if (!REMOVE_LISTENER_METHODS.has(method)) return
    const evArg = call.arguments[0] ? getStringLiteralValue(unwrapExpr(call.arguments[0])) : null
    if (evArg !== 'error') return

    const recvChain = extractAccessChain(callee.expression)
    if (!recvChain || recvChain.length === 0) return
    const recvKey = recvChain.join('.')

    const enclosingClass = findEnclosingClass(call)
    const enclosingFn = findEnclosingFunction(call)
    // Walk up past nested arrow functions (like listen callback / Promise executor) to the outer function/method
    let outerFn: ts.FunctionLikeDeclaration | null = enclosingFn
    while (outerFn && (ts.isArrowFunction(outerFn) || ts.isFunctionExpression(outerFn))) {
        const up = findEnclosingFunction(outerFn)
        if (!up) break
        outerFn = up
    }

    const searchRoot: ts.Node = recvChain[0] === 'this'
        ? (enclosingClass ?? outerFn ?? sf)
        : (outerFn ?? enclosingClass ?? sf)

    const dedupKey = `${recvKey}@${searchRoot.pos}`
    if (seenDropped.has(dedupKey)) return

    // Also collect property aliases like `this.server = server` within searchRoot
    const aliasKeys = new Set<string>([recvKey])
    if (recvChain.length === 1 && enclosingClass) {
        const findAliases = (n: ts.Node): void => {
            if (
                ts.isBinaryExpression(n)
                && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
                && ts.isIdentifier(unwrapExpr(n.right))
                && (unwrapExpr(n.right) as ts.Identifier).text === recvKey
            ) {
                const lhsChain = extractAccessChain(n.left)
                if (lhsChain && lhsChain[0] === 'this') {
                    aliasKeys.add(lhsChain.join('.'))
                }
            }
            ts.forEachChild(n, findAliases)
        }
        findAliases(searchRoot)
    }

    let hasOnceError = false
    let hasListen = false
    let hasPersistentError = false
    let closesInListenCb = false

    const inspectScope = (root: ts.Node, matchKeys: ReadonlySet<string>, checkListenAndOnce: boolean): void => {
        const walk = (n: ts.Node): void => {
            if (ts.isCallExpression(n)) {
                const c = unwrapExpr(n.expression)
                if (ts.isPropertyAccessExpression(c)) {
                    const m = c.name.text
                    const chain = extractAccessChain(c.expression)
                    const key = chain ? chain.join('.') : null
                    if (key && matchKeys.has(key)) {
                        const firstEv = n.arguments[0] ? getStringLiteralValue(unwrapExpr(n.arguments[0])) : null
                        if (PERSISTENT_LISTENER_METHODS.has(m) && firstEv === 'error') {
                            hasPersistentError = true
                        }
                        if (checkListenAndOnce) {
                            if (ONCE_LISTENER_METHODS.has(m) && firstEv === 'error') {
                                hasOnceError = true
                            }
                            if (m === 'listen') {
                                hasListen = true
                                const lastArg = n.arguments[n.arguments.length - 1]
                                if (lastArg) {
                                    const u = unwrapExpr(lastArg)
                                    const cb = (ts.isArrowFunction(u) || ts.isFunctionExpression(u))
                                        ? u
                                        : (ts.isIdentifier(u) ? findLocalFunctionDecl(sf, n, u.text) : null)
                                    if (cb && callbackCallsCloseOnReceiver(cb, matchKeys)) {
                                        closesInListenCb = true
                                    }
                                }
                            }
                            if ((m === 'once' || m === 'on') && firstEv === 'listening' && n.arguments[1]) {
                                const u = unwrapExpr(n.arguments[1]!)
                                const cb = (ts.isArrowFunction(u) || ts.isFunctionExpression(u))
                                    ? u
                                    : (ts.isIdentifier(u) ? findLocalFunctionDecl(sf, n, u.text) : null)
                                if (cb && callbackCallsCloseOnReceiver(cb, matchKeys)) {
                                    closesInListenCb = true
                                }
                            }
                        }
                    }
                }
            }
            ts.forEachChild(n, walk)
        }
        walk(root)
    }

    inspectScope(searchRoot, aliasKeys, true)
    if (!hasPersistentError && enclosingClass && enclosingClass !== searchRoot && aliasKeys.size > 1) {
        const propAliases = new Set([...aliasKeys].filter(k => k.startsWith('this.')))
        if (propAliases.size > 0) {
            inspectScope(enclosingClass, propAliases, false)
        }
    }

    if (!hasOnceError || !hasListen || hasPersistentError || closesInListenCb) return
    if (isSuppressedAtNode(sf, call, suppressedLines)) return

    seenDropped.add(dedupKey)
    out.push({
        kind: 'post-listen-dropped-error',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: `${recvKey}.${method}('error', ...)`,
        detail: `${recvKey} removes its startup once('error') listener after listen() without registering a persistent on('error') handler`,
        fix: `Register a persistent ${recvKey}.on('error', handler) after removing the startup error listener`,
    })
}

// ─── Detector 8: unguarded-stream ────────────────────────────────────────────

function getCreateWriteStreamLabel(call: ts.CallExpression, imports: ModuleImports): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee) && imports.fsCreateWriteStreamDirectIds.has(callee.text)) {
        if (isIdentifierShadowedBelowTopLevel(call, callee.text)) return null
        return `${callee.text}(...)`
    }
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'createWriteStream') {
        const obj = unwrapExpr(callee.expression)
        if (ts.isIdentifier(obj) && imports.fsNamespaces.has(obj.text)) {
            if (isIdentifierShadowedBelowTopLevel(call, obj.text)) return null
            return `${obj.text}.createWriteStream(...)`
        }
    }
    return null
}

function isStreamReturnedOrPipelined(expr: ts.Node): boolean {
    let cur: ts.Node = unwrapUp(expr)
    while (cur.parent) {
        const p = cur.parent
        if (ts.isReturnStatement(p) && p.expression === cur) return true
        if (ts.isArrowFunction(p) && p.body === cur) return true
        if (ts.isConditionalExpression(p) && (p.whenTrue === cur || p.whenFalse === cur)) {
            cur = unwrapUp(p)
            continue
        }
        if (ts.isCallExpression(p) && p.arguments.includes(cur as ts.Expression)) {
            const callee = unwrapExpr(p.expression)
            const fnName = ts.isIdentifier(callee)
                ? callee.text
                : (ts.isPropertyAccessExpression(callee) ? callee.name.text : null)
            if (fnName && STREAM_PIPELINE_FN_NAMES.has(fnName)) {
                return true
            }
            return false
        }
        break
    }
    return false
}

function isWriteStreamPropHandled(anchor: ts.Node, targetChain: readonly string[]): boolean {
    const joined = targetChain.join('.')
    let searchRoot: ts.Node = anchor.getSourceFile()
    if (targetChain[0] === 'this') {
        searchRoot = findEnclosingClass(anchor) ?? searchRoot
    }
    else {
        searchRoot = findDeclaringScope(anchor, targetChain[0]!)
    }

    let safe = false
    const walk = (n: ts.Node): void => {
        if (safe) return
        if (ts.isCallExpression(n) && isErrorListenerCallNode(n)) {
            const callee = unwrapExpr(n.expression) as ts.PropertyAccessExpression
            const recvChain = extractAccessChain(callee.expression)
            if (recvChain && recvChain.join('.') === joined) {
                safe = true
                return
            }
        }
        if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
            const chain = extractAccessChain(n)
            if (chain && chain.join('.') === joined) {
                const up = unwrapUp(n)
                const isAssignLhs = up.parent && ts.isBinaryExpression(up.parent) && up.parent.left === up
                if (!isAssignLhs && isStreamReturnedOrPipelined(n)) {
                    safe = true
                    return
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(searchRoot)
    return safe
}

function isWriteStreamVarHandled(scopeRoot: ts.Node, varName: string, declNode: ts.Node): boolean {
    let safe = false
    const walk = (n: ts.Node): void => {
        if (safe) return
        if (n !== scopeRoot && isScopeNode(n)) {
            if (collectScopeDeclarations(n, false).has(varName)) return
        }
        if (ts.isCallExpression(n) && isErrorListenerCallNode(n)) {
            const callee = unwrapExpr(n.expression) as ts.PropertyAccessExpression
            const recv = unwrapExpr(callee.expression)
            if (ts.isIdentifier(recv) && recv.text === varName) {
                safe = true
                return
            }
        }
        if (ts.isIdentifier(n) && n.text === varName && n !== declNode && isValueReferenceIdentifier(n)) {
            if (isStreamReturnedOrPipelined(n)) {
                safe = true
                return
            }
            const up = unwrapUp(n)
            if (
                up.parent
                && ts.isBinaryExpression(up.parent)
                && up.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
                && up.parent.right === up
            ) {
                const lhs = unwrapExpr(up.parent.left)
                if (ts.isPropertyAccessExpression(lhs)) {
                    const chain = extractAccessChain(lhs)
                    if (chain && isWriteStreamPropHandled(up.parent, chain)) {
                        safe = true
                        return
                    }
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(scopeRoot)
    return safe
}

function checkUnguardedCreateWriteStream(
    sf: ts.SourceFile,
    file: string,
    call: ts.CallExpression,
    imports: ModuleImports,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const label = getCreateWriteStreamLabel(call, imports)
    if (!label) return

    const { hasErrorListener, topExpr } = inspectChainedSpawnCall(call)
    if (hasErrorListener) return
    if (isStreamReturnedOrPipelined(topExpr)) return

    const parent = topExpr.parent
    if (parent && ts.isVariableDeclaration(parent) && parent.initializer === topExpr) {
        if (ts.isIdentifier(parent.name)) {
            const scope = findDeclaringScope(parent, parent.name.text)
            if (isWriteStreamVarHandled(scope, parent.name.text, parent.name)) return
        }
    }
    else if (
        parent
        && ts.isBinaryExpression(parent)
        && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && parent.right === topExpr
    ) {
        const lhs = unwrapExpr(parent.left)
        if (ts.isIdentifier(lhs)) {
            const scope = findDeclaringScope(parent, lhs.text)
            if (isWriteStreamVarHandled(scope, lhs.text, lhs)) return
        }
        else if (ts.isPropertyAccessExpression(lhs)) {
            const chain = extractAccessChain(lhs)
            if (chain && isWriteStreamPropHandled(parent, chain)) return
        }
    }

    if (isSuppressedAtNode(sf, call, suppressedLines)) return

    out.push({
        kind: 'unguarded-stream',
        severity: 'error',
        file,
        line: lineOfNode(sf, call),
        symbol: label,
        detail: `${label} WriteStream has no 'error' listener and is not passed to pipeline() or returned; I/O errors will emit an uncaught error event`,
        fix: `Attach stream.on('error', handler) / stream.once('error', reject) or use stream/promises pipeline()`,
    })
}

function checkUnguardedDrainPromise(
    sf: ts.SourceFile,
    file: string,
    newExpr: ts.NewExpression,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const ctor = unwrapExpr(newExpr.expression)
    if (!ts.isIdentifier(ctor) || ctor.text !== 'Promise') return
    if (isIdentifierShadowedAt(newExpr, 'Promise', false)) return
    if (!newExpr.arguments || newExpr.arguments.length === 0) return

    const executor = unwrapExpr(newExpr.arguments[0]!)
    if (!ts.isArrowFunction(executor) && !ts.isFunctionExpression(executor)) return
    if (!executor.body) return

    let drainLabel: string | null = null
    let hasErrorOrClose = false

    const walk = (n: ts.Node): void => {
        if (n !== executor && ts.isNewExpression(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && ERROR_LISTENER_METHODS.has(callee.name.text)) {
                const ev = n.arguments[0] ? getStringLiteralValue(unwrapExpr(n.arguments[0])) : null
                if (ev === 'drain') {
                    const chain = extractAccessChain(callee.expression)
                    drainLabel = `${chain ? chain.join('.') : 'stream'}.${callee.name.text}('drain', ...)`
                }
                else if (ev === 'error' || ev === 'close') {
                    hasErrorOrClose = true
                }
            }
        }
        ts.forEachChild(n, walk)
    }

    walk(executor.body)
    if (!drainLabel || hasErrorOrClose) return
    if (isSuppressedAtNode(sf, newExpr, suppressedLines)) return

    out.push({
        kind: 'unguarded-stream',
        severity: 'error',
        file,
        line: lineOfNode(sf, newExpr),
        symbol: drainLabel,
        detail: `Promise awaiting ${drainLabel} without an 'error' or 'close' listener will hang forever if the stream errors or closes`,
        fix: `Pair the 'drain' listener with 'error' and/or 'close' listeners that clean up and settle the Promise`,
    })
}

// ─── Detector 9: boundary-unchecked-parse ────────────────────────────────────

function hasAsyncModifier(fn: ts.FunctionLikeDeclaration): boolean {
    const mods = ts.canHaveModifiers(fn) ? ts.getModifiers(fn) : undefined
    return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword))
}

function isServerRequestCallbackFn(fn: ts.FunctionLikeDeclaration): boolean {
    const up = unwrapUp(fn)
    if (!up.parent || !ts.isCallExpression(up.parent)) return false
    const call = up.parent
    const callee = unwrapExpr(call.expression)

    // `createServer(fn)` / `http.createServer(fn)` / `https.createServer(opts, fn)`
    const fnName = ts.isIdentifier(callee)
        ? callee.text
        : (ts.isPropertyAccessExpression(callee) ? callee.name.text : null)
    if (fnName === 'createServer' && call.arguments.includes(up as ts.Expression)) {
        return true
    }
    // `server.on('request', fn)` / `server.once('request', fn)` / `server.addListener('request', fn)`
    if (
        ts.isPropertyAccessExpression(callee)
        && ERROR_LISTENER_METHODS.has(callee.name.text)
        && call.arguments.length >= 2
        && call.arguments[1] === up
    ) {
        const ev = getStringLiteralValue(unwrapExpr(call.arguments[0]!))
        if (ev === 'request') return true
    }
    return false
}

function isMessageOrDataListenerFn(fn: ts.FunctionLikeDeclaration): boolean {
    const name = inferFunctionName(fn)
    if (name === 'webSocketMessage' || name === 'onmessage') return true

    const up = unwrapUp(fn)
    const p = up.parent
    if (!p) return false
    if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.right === up) {
        const lhs = unwrapExpr(p.left)
        if (ts.isPropertyAccessExpression(lhs) && lhs.name.text === 'onmessage') return true
    }
    if (ts.isPropertyAssignment(p) && p.initializer === up && getPropertyNameText(p.name) === 'onmessage') {
        return true
    }
    if (ts.isCallExpression(p) && p.arguments.length >= 2 && p.arguments[1] === up) {
        const callee = unwrapExpr(p.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            const method = callee.name.text
            const ev = getStringLiteralValue(unwrapExpr(p.arguments[0]!))
            if (
                (ERROR_LISTENER_METHODS.has(method) && (ev === 'message' || ev === 'data'))
                || (method === 'addEventListener' && ev === 'message')
            ) {
                return true
            }
        }
    }
    return false
}

function isRequestHandlerFn(fn: ts.FunctionLikeDeclaration): boolean {
    if (isServerRequestCallbackFn(fn)) return true
    const name = inferFunctionName(fn)
    if (ROUTE_HANDLER_FN_RE.test(name)) return true
    if (name === 'fetch' && fn.parameters.length >= 1) {
        const p0 = fn.parameters[0]!
        if (ts.isIdentifier(p0.name) && (p0.name.text === 'request' || p0.name.text === 'req')) {
            return true
        }
        if (p0.type && ts.isTypeReferenceNode(p0.type) && ts.isIdentifier(p0.type.typeName) && p0.type.typeName.text === 'Request') {
            return true
        }
    }
    return false
}

function isModuleTopLevelOrInitializer(node: ts.Node): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isSourceFile(cur)) return true
        if (isFunctionLikeNode(cur)) {
            const up = unwrapUp(cur)
            const p = up.parent
            // IIFE: `(() => ...)()`
            if (p && ts.isCallExpression(p) && unwrapExpr(p.expression) === up) {
                cur = p.parent
                continue
            }
            // Argument to a module-level store/initializer call: `createStore(() => ({ ... }))`
            if (p && ts.isCallExpression(p) && p.arguments.includes(up as ts.Expression)) {
                let outerCall: ts.CallExpression = p
                let matchedInitCall = false
                while (true) {
                    const c = unwrapExpr(outerCall.expression)
                    const fnName = ts.isIdentifier(c)
                        ? c.text
                        : (ts.isPropertyAccessExpression(c) ? c.name.text : null)
                    if (fnName && MODULE_INIT_CALL_NAMES.has(fnName)) {
                        matchedInitCall = true
                        break
                    }
                    // Handle curried `createStore<T>()(subscribeWithSelector(...))`
                    if (ts.isCallExpression(c)) {
                        outerCall = c
                        continue
                    }
                    break
                }
                if (matchedInitCall) {
                    cur = p.parent
                    continue
                }
            }
            return false
        }
        cur = cur.parent
    }
    return false
}

function exprContainsStorageGetItem(expr: ts.Expression, anchor: ts.Node, depth = 0): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n) || isFunctionLikeNode(n) || ts.isClassLike(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'getItem') {
                const recv = unwrapExpr(callee.expression)
                if (ts.isIdentifier(recv) && STORAGE_ROOT_NAMES.has(recv.text)) {
                    found = true
                    return
                }
                if (ts.isPropertyAccessExpression(recv) && STORAGE_ROOT_NAMES.has(recv.name.text)) {
                    found = true
                    return
                }
            }
        }
        if (depth === 0 && ts.isIdentifier(n) && isValueReferenceIdentifier(n)) {
            const resolved = findLatestLocalExpr(anchor, n.text)
            if (resolved && exprContainsStorageGetItem(resolved.expr, resolved.node, depth + 1)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

const SAFE_WRAPPER_FN_RE = /^(?:safe|try)[A-Z_]/

function localWrapperCatchesCallbackParam(fn: ts.FunctionLikeDeclaration, paramIndex: number): boolean {
    const param = fn.parameters[paramIndex]
    if (!param || !ts.isIdentifier(param.name) || !fn.body) return false
    const pName = param.name.text
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && callee.text === pName && isInsideTryCatchInSameFunction(n)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(fn.body)
    return found
}

function isGuardedByTryOrSafeWrapper(sf: ts.SourceFile, node: ts.Node): boolean {
    if (isInsideTryCatchInSameFunction(node)) return true

    let fn = findEnclosingFunction(node)
    while (fn) {
        const up = unwrapUp(fn)
        if (up.parent && ts.isCallExpression(up.parent)) {
            const wrapperCall = up.parent
            const argIdx = wrapperCall.arguments.indexOf(up as ts.Expression)
            if (argIdx >= 0) {
                const callee = unwrapExpr(wrapperCall.expression)
                const fnName = ts.isIdentifier(callee)
                    ? callee.text
                    : (ts.isPropertyAccessExpression(callee) ? callee.name.text : null)
                if (fnName) {
                    if (SAFE_WRAPPER_FN_RE.test(fnName)) return true
                    const helper = findLocalFunctionDecl(sf, wrapperCall, fnName)
                    if (helper && localWrapperCatchesCallbackParam(helper, argIdx)) {
                        return true
                    }
                }
            }
        }
        if (isInsideTryCatchInSameFunction(fn)) {
            // Only counts if fn is an IIFE or synchronous wrapper callback already checked above
            break
        }
        fn = findEnclosingFunction(fn)
    }
    return false
}

function isPrivateHelperOnlyCalledInTryCatch(sf: ts.SourceFile, node: ts.Node): boolean {
    const fn = findEnclosingFunction(node)
    if (!fn || !ts.isFunctionDeclaration(fn) || !fn.name || hasExportModifier(fn)) return false
    const fnName = fn.name.text
    const exported = collectExportedIdentifiers(sf)
    if (exported.has(fnName)) return false

    let callCount = 0
    let unguarded = false
    const walk = (n: ts.Node): void => {
        if (unguarded) return
        if (n === fn) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && callee.text === fnName) {
                callCount++
                if (!isInsideTryCatchInSameFunction(n)) {
                    unguarded = true
                    return
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)
    return callCount > 0 && !unguarded
}

function exprReferencesAnyParam(
    expr: ts.Expression,
    anchor: ts.Node,
    paramNames: ReadonlySet<string>,
    depth = 0,
): boolean {
    if (paramNames.size === 0) return false
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n) || isFunctionLikeNode(n) || ts.isClassLike(n)) return
        if (ts.isIdentifier(n) && isValueReferenceIdentifier(n)) {
            if (paramNames.has(n.text)) {
                found = true
                return
            }
            if (depth === 0) {
                const resolved = findLatestLocalExpr(anchor, n.text)
                if (resolved && exprReferencesAnyParam(resolved.expr, resolved.node, paramNames, depth + 1)) {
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

function exprContainsCliOrPackageJsonRead(expr: ts.Expression): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n)) return
        if (ts.isPropertyAccessExpression(n) && n.name.text === 'argv') {
            const obj = unwrapExpr(n.expression)
            if (ts.isIdentifier(obj) && obj.text === 'process') {
                found = true
                return
            }
        }
        const lit = getStringLiteralValue(n)
        if (lit && (lit === 'package.json' || lit.endsWith('/package.json'))) {
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function catchCallbackRethrows(catchCall: ts.CallExpression): boolean {
    const cb = catchCall.arguments[0] ? unwrapExpr(catchCall.arguments[0]!) : null
    if (!cb || (!ts.isArrowFunction(cb) && !ts.isFunctionExpression(cb)) || !cb.body) return false
    let hasThrow = false
    const walk = (n: ts.Node): void => {
        if (hasThrow) return
        if (n !== cb && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isThrowStatement(n)) {
            hasThrow = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(cb.body)
    return hasThrow
}

function exprIsReadFileWithCatch(expr: ts.Expression): boolean {
    let cur: ts.Expression = unwrapExpr(expr)
    if (ts.isAwaitExpression(cur)) {
        cur = unwrapExpr(cur.expression)
    }
    if (!ts.isCallExpression(cur)) return false
    const callee = unwrapExpr(cur.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'catch') return false
    if (catchCallbackRethrows(cur)) return false

    const base = unwrapExpr(callee.expression)
    if (!ts.isCallExpression(base)) return false
    const baseCallee = unwrapExpr(base.expression)
    const fnName = ts.isIdentifier(baseCallee)
        ? baseCallee.text
        : (ts.isPropertyAccessExpression(baseCallee) ? baseCallee.name.text : null)
    return Boolean(fnName && READ_FILE_METHODS.has(fnName))
}

function exprParsesReadFileCatchFallback(expr: ts.Expression, anchor: ts.Node, depth = 0): boolean {
    if (exprIsReadFileWithCatch(expr)) return true
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n) || isFunctionLikeNode(n) || ts.isClassLike(n)) return
        if (ts.isCallExpression(n) && exprIsReadFileWithCatch(n)) {
            found = true
            return
        }
        if (depth === 0 && ts.isIdentifier(n) && isValueReferenceIdentifier(n)) {
            const resolved = findLatestLocalExpr(anchor, n.text)
            if (resolved && exprIsReadFileWithCatch(resolved.expr)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function isCallChainedWithCatch(call: ts.CallExpression): boolean {
    let cur: ts.Node = unwrapUp(call)
    while (cur.parent) {
        const p = cur.parent
        if (ts.isPropertyAccessExpression(p) && p.expression === cur) {
            const propUp = unwrapUp(p)
            if (propUp.parent && ts.isCallExpression(propUp.parent) && propUp.parent.expression === propUp) {
                const method = p.name.text
                if (method === 'catch') return true
                if (method === 'then' && propUp.parent.arguments.length >= 2) return true
                cur = unwrapUp(propUp.parent)
                continue
            }
        }
        break
    }
    return false
}

function isJsonStringifyCall(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'stringify') return false
    const obj = unwrapExpr(callee.expression)
    return ts.isIdentifier(obj) && obj.text === 'JSON'
}

function isImportMetaUrlExpr(expr: ts.Expression, anchor: ts.Node, depth = 0): boolean {
    const u = unwrapExpr(expr)
    // `import.meta.url`
    if (
        ts.isPropertyAccessExpression(u)
        && u.name.text === 'url'
        && ts.isMetaProperty(unwrapExpr(u.expression))
        && (unwrapExpr(u.expression) as ts.MetaProperty).keywordToken === ts.SyntaxKind.ImportKeyword
    ) {
        return true
    }
    // `new URL(..., import.meta.url)`
    if (ts.isNewExpression(u) && u.arguments && u.arguments.length >= 2) {
        const ctor = unwrapExpr(u.expression)
        if (ts.isIdentifier(ctor) && ctor.text === 'URL') {
            if (isImportMetaUrlExpr(u.arguments[1]!, anchor, depth)) return true
        }
    }
    if (depth === 0 && ts.isIdentifier(u)) {
        const resolved = findLatestLocalExpr(anchor, u.text)
        if (resolved && isImportMetaUrlExpr(resolved.expr, resolved.node, depth + 1)) {
            return true
        }
    }
    return false
}

function exprContainsUrlCanParse(node: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'canParse') {
                const obj = unwrapExpr(callee.expression)
                if (ts.isIdentifier(obj) && obj.text === 'URL') {
                    found = true
                    return
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    return found
}

function isUrlCanParseGuarded(newExpr: ts.NewExpression): boolean {
    let cur: ts.Node = newExpr
    while (cur.parent) {
        const p = cur.parent
        if (ts.isConditionalExpression(p) && (p.whenTrue === cur || p.whenFalse === cur)) {
            if (exprContainsUrlCanParse(p.condition)) return true
        }
        else if (
            ts.isBinaryExpression(p)
            && (p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || p.operatorToken.kind === ts.SyntaxKind.BarBarToken)
            && p.right === cur
        ) {
            if (exprContainsUrlCanParse(p.left)) return true
        }
        else if (ts.isIfStatement(p) && (p.thenStatement === cur || p.elseStatement === cur)) {
            if (exprContainsUrlCanParse(p.expression)) return true
        }
        else if (ts.isBlock(p)) {
            for (const stmt of p.statements) {
                if (stmt.pos >= cur.pos) break
                if (ts.isIfStatement(stmt) && exprContainsUrlCanParse(stmt.expression)) {
                    return true
                }
            }
        }
        if (isFunctionLikeNode(p) || ts.isSourceFile(p)) break
        cur = p
    }
    return false
}

function checkBoundaryUncheckedParseCall(
    sf: ts.SourceFile,
    file: string,
    normFile: string,
    call: ts.CallExpression,
    imports: ModuleImports,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const callee = unwrapExpr(call.expression)
    const isScriptFile = normFile.startsWith('scripts/') || normFile.includes('/scripts/')

    // (a1) `JSON.parse(...)`
    if (
        ts.isPropertyAccessExpression(callee)
        && callee.name.text === 'parse'
        && ts.isIdentifier(unwrapExpr(callee.expression))
        && (unwrapExpr(callee.expression) as ts.Identifier).text === 'JSON'
        && call.arguments.length >= 1
    ) {
        if (isGuardedByTryOrSafeWrapper(sf, call)) return
        const arg0 = call.arguments[0]!
        if (isJsonStringifyCall(arg0)) return

        const enclosingFn = findEnclosingFunction(call)
        let reason: string | null = null
        if (
            isModuleTopLevelOrInitializer(call)
            && !isScriptFile
            && !exprContainsCliOrPackageJsonRead(arg0)
        ) {
            reason = 'module top-level / initializer'
        }
        else if (exprContainsStorageGetItem(arg0, call)) {
            reason = 'localStorage/sessionStorage value'
        }
        else if (enclosingFn && isMessageOrDataListenerFn(enclosingFn)) {
            const pNames = new Set<string>()
            for (const p of enclosingFn.parameters) collectBindingNames(p.name, pNames)
            if (exprReferencesAnyParam(arg0, call, pNames)) {
                reason = 'message/data event handler'
            }
        }
        else if (exprParsesReadFileCatchFallback(arg0, call)) {
            reason = 'readFile().catch() fallback'
        }
        else if (enclosingFn && isRequestHandlerFn(enclosingFn)) {
            reason = 'HTTP request handler'
        }

        if (!reason) return
        if (isSuppressedAtNode(sf, call, suppressedLines)) return

        out.push({
            kind: 'boundary-unchecked-parse',
            severity: 'error',
            file,
            line: lineOfNode(sf, call),
            symbol: 'JSON.parse(...)',
            detail: `Unguarded JSON.parse() at ${reason} without try/catch can crash on malformed data`,
            fix: 'Wrap JSON.parse() in try/catch and handle invalid JSON gracefully',
        })
        return
    }

    // (a2) `request.json()` / `req.json()` inside route/fetch/server handler
    if (
        ts.isPropertyAccessExpression(callee)
        && callee.name.text === 'json'
        && call.arguments.length === 0
    ) {
        const recv = unwrapExpr(callee.expression)
        if (ts.isIdentifier(recv) && (recv.text === 'request' || recv.text === 'req')) {
            const enclosingFn = findEnclosingFunction(call)
            if (enclosingFn && isRequestHandlerFn(enclosingFn)) {
                if (isGuardedByTryOrSafeWrapper(sf, call)) return
                if (isCallChainedWithCatch(call)) return
                if (isSuppressedAtNode(sf, call, suppressedLines)) return

                out.push({
                    kind: 'boundary-unchecked-parse',
                    severity: 'error',
                    file,
                    line: lineOfNode(sf, call),
                    symbol: `${recv.text}.json()`,
                    detail: `Unguarded ${recv.text}.json() in HTTP handler without try/catch turns malformed client JSON into an unhandled 500 error`,
                    fix: `Wrap ${recv.text}.json() in try/catch (or .catch()) and return a 400 Bad Request response`,
                })
                return
            }
        }
    }

    // (b) `decodeURIComponent(...)` / `decodeURI(...)`
    const decodeName = ts.isIdentifier(callee)
        ? ((callee.text === 'decodeURIComponent' || callee.text === 'decodeURI') && !isIdentifierShadowedAt(call, callee.text, false) ? callee.text : null)
        : (
            ts.isPropertyAccessExpression(callee)
            && (callee.name.text === 'decodeURIComponent' || callee.name.text === 'decodeURI')
            && ts.isIdentifier(unwrapExpr(callee.expression))
            && ((unwrapExpr(callee.expression) as ts.Identifier).text === 'globalThis' || (unwrapExpr(callee.expression) as ts.Identifier).text === 'window')
                ? callee.name.text
                : null
        )
    if (decodeName && call.arguments.length >= 1) {
        const arg0 = unwrapExpr(call.arguments[0]!)
        if (getStringLiteralValue(arg0) !== null) return
        if (isGuardedByTryOrSafeWrapper(sf, call)) return
        if (isPrivateHelperOnlyCalledInTryCatch(sf, call)) return
        if (isSuppressedAtNode(sf, call, suppressedLines)) return

        out.push({
            kind: 'boundary-unchecked-parse',
            severity: 'error',
            file,
            line: lineOfNode(sf, call),
            symbol: `${decodeName}(...)`,
            detail: `Unguarded ${decodeName}() throws URIError on malformed percent-encoding (e.g. stray '%' sequences)`,
            fix: `Wrap ${decodeName}() in try/catch and fall back safely on URIError`,
        })
        return
    }

    // (c) `fileURLToPath(...)`
    let fileUrlSymbol: string | null = null
    if (ts.isIdentifier(callee)) {
        if (
            imports.urlFileURLToPathDirectIds.has(callee.text)
            && !isIdentifierShadowedBelowTopLevel(call, callee.text)
        ) {
            fileUrlSymbol = `${callee.text}(...)`
        }
        else if (callee.text === 'fileURLToPath' && !isIdentifierShadowedAt(call, 'fileURLToPath', false)) {
            fileUrlSymbol = 'fileURLToPath(...)'
        }
    }
    else if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'fileURLToPath') {
        const obj = unwrapExpr(callee.expression)
        if (ts.isIdentifier(obj) && imports.urlNamespaces.has(obj.text) && !isIdentifierShadowedBelowTopLevel(call, obj.text)) {
            fileUrlSymbol = `${obj.text}.fileURLToPath(...)`
        }
    }

    if (fileUrlSymbol && call.arguments.length >= 1) {
        if (isImportMetaUrlExpr(call.arguments[0]!, call)) return
        if (isGuardedByTryOrSafeWrapper(sf, call)) return
        if (isPrivateHelperOnlyCalledInTryCatch(sf, call)) return
        if (isSuppressedAtNode(sf, call, suppressedLines)) return

        out.push({
            kind: 'boundary-unchecked-parse',
            severity: 'error',
            file,
            line: lineOfNode(sf, call),
            symbol: fileUrlSymbol,
            detail: `Unguarded ${fileUrlSymbol} throws TypeError on invalid file:// URLs or cross-platform paths`,
            fix: `Wrap ${fileUrlSymbol} in try/catch and handle invalid URLs`,
        })
    }
}

function checkBoundaryUncheckedNewUrl(
    sf: ts.SourceFile,
    file: string,
    newExpr: ts.NewExpression,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const ctor = unwrapExpr(newExpr.expression)
    const isUrlCtor = (ts.isIdentifier(ctor) && ctor.text === 'URL' && !isIdentifierShadowedAt(newExpr, 'URL', false))
        || (
            ts.isPropertyAccessExpression(ctor)
            && ctor.name.text === 'URL'
            && ts.isIdentifier(unwrapExpr(ctor.expression))
            && ((unwrapExpr(ctor.expression) as ts.Identifier).text === 'globalThis' || (unwrapExpr(ctor.expression) as ts.Identifier).text === 'window')
        )
    if (!isUrlCtor) return
    if (!newExpr.arguments || newExpr.arguments.length === 0) return

    const arg0 = unwrapExpr(newExpr.arguments[0]!)
    if (getStringLiteralValue(arg0) !== null) return
    if (isGuardedByTryOrSafeWrapper(sf, newExpr)) return
    if (isUrlCanParseGuarded(newExpr)) return

    const isPathnameArg = ts.isPropertyAccessExpression(arg0) && arg0.name.text === 'pathname'
    const enclosingFn = findEnclosingFunction(newExpr)
    const isSyncServerHandler = Boolean(
        enclosingFn
        && isServerRequestCallbackFn(enclosingFn)
        && !hasAsyncModifier(enclosingFn),
    )

    if (!isPathnameArg && !isSyncServerHandler) return
    if (isSuppressedAtNode(sf, newExpr, suppressedLines)) return

    const reason = isPathnameArg
        ? 'nested *.pathname argument'
        : 'synchronous HTTP server request handler'

    out.push({
        kind: 'boundary-unchecked-parse',
        severity: 'error',
        file,
        line: lineOfNode(sf, newExpr),
        symbol: 'new URL(...)',
        detail: `Unguarded new URL() on ${reason} throws TypeError on malformed URLs`,
        fix: 'Wrap new URL() in try/catch or guard with URL.canParse()',
    })
}

// ─── Detector 10: unguarded-ws-send ──────────────────────────────────────────

function isGetWebSocketsExpr(expr: ts.Expression, anchor: ts.Node, depth = 0): boolean {
    const u = unwrapExpr(expr)
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            if (callee.name.text === 'getWebSockets') return true
            if (callee.name.text === 'filter' || callee.name.text === 'slice') {
                return isGetWebSocketsExpr(callee.expression, anchor, depth)
            }
        }
    }
    if (depth === 0 && ts.isIdentifier(u)) {
        const resolved = findLatestLocalExpr(anchor, u.text)
        if (resolved && isGetWebSocketsExpr(resolved.expr, resolved.node, depth + 1)) {
            return true
        }
    }
    return false
}

function scanWsSendLoopBody(
    sf: ts.SourceFile,
    file: string,
    body: ts.Node,
    loopAnchor: ts.Node,
    loopVarName: string | null,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const walk = (n: ts.Node): void => {
        if (n !== body && (isFunctionLikeNode(n) || ts.isClassLike(n))) return

        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'send') {
                const recv = unwrapExpr(callee.expression)
                const matchesLoopVar = loopVarName === null
                    || (ts.isIdentifier(recv) && recv.text === loopVarName)
                if (matchesLoopVar) {
                    if (
                        !isInsideTryCatchWithin(n, body)
                        && !isSuppressedAtNode(sf, n, suppressedLines)
                        && !isSuppressedAtNode(sf, loopAnchor, suppressedLines)
                    ) {
                        const recvName = ts.isIdentifier(recv) ? recv.text : 'ws'
                        out.push({
                            kind: 'unguarded-ws-send',
                            severity: 'error',
                            file,
                            line: lineOfNode(sf, n),
                            symbol: `${recvName}.send(...)`,
                            detail: `${recvName}.send() inside getWebSockets() loop lacks a per-iteration try/catch; one closed socket aborts broadcast to remaining peers`,
                            fix: `Wrap ${recvName}.send() in try/catch inside the loop body and close/skip failed sockets`,
                        })
                    }
                }
            }
        }

        ts.forEachChild(n, walk)
    }
    walk(body)
}

function checkUnguardedWsSendForOf(
    sf: ts.SourceFile,
    file: string,
    stmt: ts.ForOfStatement,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    if (!isGetWebSocketsExpr(stmt.expression, stmt)) return

    let loopVarName: string | null = null
    if (ts.isVariableDeclarationList(stmt.initializer) && stmt.initializer.declarations.length === 1) {
        const decl = stmt.initializer.declarations[0]!
        if (ts.isIdentifier(decl.name)) loopVarName = decl.name.text
    }
    else if (ts.isIdentifier(stmt.initializer)) {
        loopVarName = stmt.initializer.text
    }

    scanWsSendLoopBody(sf, file, stmt.statement, stmt, loopVarName, suppressedLines, out)
}

function checkUnguardedWsSendForEach(
    sf: ts.SourceFile,
    file: string,
    call: ts.CallExpression,
    suppressedLines: ReadonlySet<number>,
    out: IoResilienceFinding[],
): void {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'forEach') return
    if (call.arguments.length === 0) return
    if (!isGetWebSocketsExpr(callee.expression, call)) return

    const cb = unwrapExpr(call.arguments[0]!)
    if (!ts.isArrowFunction(cb) && !ts.isFunctionExpression(cb)) return
    if (!cb.body) return

    const p0 = cb.parameters[0]
    const loopVarName = p0 && ts.isIdentifier(p0.name) ? p0.name.text : null
    scanWsSendLoopBody(sf, file, cb.body, call, loopVarName, suppressedLines, out)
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
    const checkNonUniqueTmp = config?.checkNonUniqueAtomicTmp ?? true
    const checkStream = config?.checkStreamBuffer ?? true
    const checkCache = config?.checkModuleCache ?? true
    const checkUtf8Split = config?.checkUtf8ChunkSplit ?? true
    const checkPostListen = config?.checkPostListenDroppedError ?? true
    const checkUnguardedStream = config?.checkUnguardedStream ?? true
    const checkBoundaryParse = config?.checkBoundaryUncheckedParse ?? true
    const checkWsSend = config?.checkUnguardedWsSend ?? true

    if (
        !checkFetch
        && !checkSpawn
        && !checkAtomic
        && !checkNonUniqueTmp
        && !checkStream
        && !checkCache
        && !checkUtf8Split
        && !checkPostListen
        && !checkUnguardedStream
        && !checkBoundaryParse
        && !checkWsSend
    ) {
        return []
    }

    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, getScriptKind(normFile))
    const suppressedLines = collectSuppressedLines(sf, text)
    const imports = collectModuleImports(sf)

    const hasSpawnImport = imports.spawnDirectIds.size > 0 || imports.spawnNamespaces.size > 0
    const hasFsImport = imports.fsWriteDirectIds.size > 0
        || imports.fsCreateWriteStreamDirectIds.size > 0
        || imports.fsNamespaces.size > 0
        || imports.fsPromisesNamespaces.size > 0

    const findings: IoResilienceFinding[] = []
    const seenPostListenDropped = new Set<string>()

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
            if (checkNonUniqueTmp && hasFsImport) {
                checkNonUniqueAtomicTmp(sf, rel, node, imports, suppressedLines, findings)
            }
            if (checkStream) {
                checkUnboundedStreamBuffer(sf, rel, node, suppressedLines, findings)
            }
            if (checkUtf8Split) {
                checkUtf8ChunkSplitOnData(sf, rel, node, suppressedLines, findings)
            }
            if (checkPostListen) {
                checkPostListenDroppedError(sf, rel, node, suppressedLines, seenPostListenDropped, findings)
            }
            if (checkUnguardedStream && hasFsImport) {
                checkUnguardedCreateWriteStream(sf, rel, node, imports, suppressedLines, findings)
            }
            if (checkBoundaryParse) {
                checkBoundaryUncheckedParseCall(sf, rel, normFile, node, imports, suppressedLines, findings)
            }
            if (checkWsSend) {
                checkUnguardedWsSendForEach(sf, rel, node, suppressedLines, findings)
            }
        }
        else if (ts.isNewExpression(node)) {
            if (checkUtf8Split) {
                checkUtf8ChunkSplitOnWritableNew(sf, rel, node, imports, suppressedLines, findings)
            }
            if (checkUnguardedStream) {
                checkUnguardedDrainPromise(sf, rel, node, suppressedLines, findings)
            }
            if (checkBoundaryParse) {
                checkBoundaryUncheckedNewUrl(sf, rel, node, suppressedLines, findings)
            }
        }
        else if (ts.isClassLike(node)) {
            if (checkUtf8Split) {
                checkUtf8ChunkSplitOnWritableClass(sf, rel, node, imports, suppressedLines, findings)
            }
        }
        else if (ts.isForOfStatement(node)) {
            if (checkWsSend) {
                checkUnguardedWsSendForOf(sf, rel, node, suppressedLines, findings)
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
