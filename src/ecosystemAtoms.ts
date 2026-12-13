// Atom State Ecosystem Analyzer (Jotai, Recoil, Valtio).
//
// Zero-FP static diagnostics across four architectural families:
//   1. renderBugs:    atom-in-render, atom-derived-cycle, recoil-duplicate-key,
//                     valtio-raw-proxy-in-render, valtio-snapshot-mutation
//   2. memoLeaks:     atom-write-only-use-atom, recoil-write-only-state
//   3. effectHazards: valtio-subscribe-no-cleanup
//   4. perfBugs:      atom-family-unbounded
//
// Strictly import-gated: files that do not mention jotai/recoil/valtio (and do
// not import exported proxies or evict exported atomFamilies) are fast-path skipped
// without parsing. All AST parsing goes through `getParsedSourceFile`.
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'

export type AtomRenderBugKind =
    | 'atom-in-render'
    | 'atom-derived-cycle'
    | 'recoil-duplicate-key'
    | 'valtio-raw-proxy-in-render'
    | 'valtio-snapshot-mutation'

export type AtomMemoLeakKind =
    | 'atom-write-only-use-atom'
    | 'recoil-write-only-state'

export type AtomEffectHazardKind =
    | 'valtio-subscribe-no-cleanup'

export type AtomPerfBugKind =
    | 'atom-family-unbounded'

export interface AtomRenderBug {
    kind: AtomRenderBugKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export interface AtomMemoLeak {
    kind: AtomMemoLeakKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export interface AtomEffectHazard {
    kind: AtomEffectHazardKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export interface AtomPerfBug {
    kind: AtomPerfBugKind
    file: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export interface EcosystemAtomFindings {
    renderBugs: AtomRenderBug[]
    memoLeaks: AtomMemoLeak[]
    effectHazards: AtomEffectHazard[]
    perfBugs: AtomPerfBug[]
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const CODE_FILE_RE = /\.[cm]?[jt]sx?$/i
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__)\/|\.(?:test|spec)\.[cm]?[jt]sx?$|\.d\.[cm]?ts$/i
const ATOM_LIB_MENTION_RE = /\b(?:jotai|recoil|valtio)\b/
const FAMILY_EVICTION_MENTION_RE = /\.(?:setShouldRemove|remove)\s*(?:\?\.|\()/
const IMPORT_SPEC_RE = /(?:from|import)\s*['"]([^'"]+)['"]/g
const SUPPRESSION_COMMENT_RE = /\barchray-ok:/i
const PASCAL_CASE_RE = /^[A-Z][A-Za-z0-9_$]*$/
const HOOK_NAME_RE = /^use[A-Z][A-Za-z0-9_$]*$/
const EVENT_PROP_RE = /^on[A-Z]/

const JOTAI_RENDER_CREATORS = new Set([
    'atom',
    'atomWithStorage',
    'atomWithReducer',
    'atomWithDefault',
    'atomWithReset',
    'selectAtom',
    'splitAtom',
    'focusAtom',
    'atomFamily',
])

const JOTAI_DERIVED_ATOM_CREATORS = new Set([
    'atom',
    'atomWithDefault',
])

const RECOIL_CREATORS = new Set([
    'atom',
    'selector',
    'atomFamily',
    'selectorFamily',
])

const VALTIO_PROXY_CREATORS = new Set([
    'proxy',
    'proxyMap',
    'proxySet',
])

const VALTIO_SUBSCRIBE_APIS = new Set([
    'subscribe',
    'subscribeKey',
])

const VALTIO_PASSTHROUGH_APIS = new Set([
    'useSnapshot',
    'subscribe',
    'subscribeKey',
    'snapshot',
    'ref',
    'devtools',
])

const VALTIO_MUTATING_METHODS = new Set([
    'push',
    'pop',
    'splice',
    'shift',
    'unshift',
    'sort',
    'reverse',
    'set',
    'delete',
    'clear',
    'add',
])

const RESOLVE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs']

// ---------------------------------------------------------------------------
// Path & Module Resolution
// ---------------------------------------------------------------------------

function normalizePath(filePath: string): string {
    let normalized = filePath.replace(/\\/g, '/')
    while (normalized.startsWith('./')) normalized = normalized.slice(2)
    return normalized
}

function isCodeFile(normPath: string): boolean {
    return CODE_FILE_RE.test(normPath)
}

function isTestFile(normPath: string): boolean {
    return TEST_FILE_RE.test(normPath)
}

function dirnamePosix(normPath: string): string {
    const idx = normPath.lastIndexOf('/')
    return idx < 0 ? '' : normPath.slice(0, idx)
}

function joinPosix(dir: string, rel: string): string {
    const combined = dir ? `${dir}/${rel}` : rel
    const parts = combined.split('/')
    const out: string[] = []
    for (const part of parts) {
        if (!part || part === '.') continue
        if (part === '..') {
            if (out.length > 0 && out[out.length - 1] !== '..') out.pop()
            else out.push('..')
        }
        else {
            out.push(part)
        }
    }
    return out.join('/')
}

function resolveCandidate(base: string, allNormFiles: ReadonlySet<string>): string | null {
    if (allNormFiles.has(base)) return base

    // ESM TS imports often end in .js/.jsx/.mjs/.cjs pointing to .ts/.tsx/.mts/.cts
    const jsSwapPairs: Array<[string, string[]]> = [
        ['.js', ['.ts', '.tsx', '.js', '.jsx']],
        ['.jsx', ['.tsx', '.jsx']],
        ['.mjs', ['.mts', '.mjs']],
        ['.cjs', ['.cts', '.cjs']],
    ]
    for (const [ext, replacements] of jsSwapPairs) {
        if (base.endsWith(ext)) {
            const stem = base.slice(0, -ext.length)
            for (const rep of replacements) {
                const cand = stem + rep
                if (allNormFiles.has(cand)) return cand
            }
        }
    }

    for (const ext of RESOLVE_EXTS) {
        const cand = base + ext
        if (allNormFiles.has(cand)) return cand
    }
    for (const ext of RESOLVE_EXTS) {
        const cand = `${base}/index${ext}`
        if (allNormFiles.has(cand)) return cand
    }
    return null
}

function resolveSpecifier(
    fromNormFile: string,
    specifier: string,
    allNormFiles: ReadonlySet<string>,
): string | null {
    if (specifier.startsWith('.')) {
        const base = joinPosix(dirnamePosix(fromNormFile), specifier)
        return resolveCandidate(base, allNormFiles)
    }
    if (specifier.startsWith('@/') || specifier.startsWith('~/')) {
        const rest = specifier.slice(2)
        return resolveCandidate(`src/${rest}`, allNormFiles) ?? resolveCandidate(rest, allNormFiles)
    }
    return null
}

function isJotaiModule(spec: string): boolean {
    return spec === 'jotai' || spec.startsWith('jotai/')
}

function isRecoilModule(spec: string): boolean {
    return spec === 'recoil' || spec.startsWith('recoil/')
}

function isValtioModule(spec: string): boolean {
    return spec === 'valtio' || spec.startsWith('valtio/')
}

// ---------------------------------------------------------------------------
// AST Helpers & Suppression
// ---------------------------------------------------------------------------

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

interface SuppressionInfo {
    inlineLines: Set<number>
    commentOnlyLines: Set<number>
}

function collectSuppressionInfo(sf: ts.SourceFile): SuppressionInfo {
    const inlineLines = new Set<number>()
    const commentOnlyLines = new Set<number>()
    if (!SUPPRESSION_COMMENT_RE.test(sf.text)) {
        return { inlineLines, commentOnlyLines }
    }
    const lines = sf.text.split(/\r?\n/)
    const variant = sf.languageVariant
    const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, variant, sf.text)
    while (true) {
        const tok = scanner.scan()
        if (tok === ts.SyntaxKind.EndOfFileToken) break
        if (tok === ts.SyntaxKind.SingleLineCommentTrivia || tok === ts.SyntaxKind.MultiLineCommentTrivia) {
            if (!SUPPRESSION_COMMENT_RE.test(scanner.getTokenText())) continue
            const startLine = sf.getLineAndCharacterOfPosition(scanner.getTokenPos()).line + 1
            const endLine = sf.getLineAndCharacterOfPosition(scanner.getTextPos()).line + 1
            for (let ln = startLine; ln <= endLine; ln++) {
                inlineLines.add(ln)
                const rawLine = (lines[ln - 1] ?? '').trim()
                if (
                    rawLine.startsWith('//')
                    || rawLine.startsWith('/*')
                    || rawLine.startsWith('*')
                    || rawLine.startsWith('{/*')
                ) {
                    commentOnlyLines.add(ln)
                }
            }
        }
    }
    return { inlineLines, commentOnlyLines }
}

function isLineSuppressed(line: number, info: SuppressionInfo): boolean {
    return info.inlineLines.has(line) || info.commentOnlyLines.has(line - 1)
}

function isSuppressedAtNode(
    sf: ts.SourceFile,
    node: ts.Node,
    info: SuppressionInfo,
    lineOf: (pos: number) => number,
): boolean {
    if (info.inlineLines.size === 0) return false
    const nodeLine = lineOf(node.getStart(sf))
    if (isLineSuppressed(nodeLine, info)) return true
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (
            ts.isVariableStatement(cur)
            || ts.isExpressionStatement(cur)
            || ts.isReturnStatement(cur)
            || ts.isThrowStatement(cur)
            || ts.isExportAssignment(cur)
            || ts.isJsxAttribute(cur)
            || ts.isJsxExpression(cur)
        ) {
            const stmtLine = lineOf(cur.getStart(sf))
            if (isLineSuppressed(stmtLine, info)) return true
            if (
                ts.isVariableStatement(cur)
                || ts.isExpressionStatement(cur)
                || ts.isReturnStatement(cur)
                || ts.isThrowStatement(cur)
                || ts.isExportAssignment(cur)
            ) {
                break
            }
        }
        if (ts.isBlock(cur) || ts.isFunctionLike(cur) || ts.isClassLike(cur)) {
            break
        }
        cur = cur.parent
    }
    return false
}

function makeLineOf(sf: ts.SourceFile): (pos: number) => number {
    return (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
}

function getHookCallName(call: ts.CallExpression): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return callee.text
    if (
        ts.isPropertyAccessExpression(callee)
        && ts.isIdentifier(callee.expression)
        && callee.expression.text === 'React'
    ) {
        return callee.name.text
    }
    return null
}

function isAssignmentOperator(kind: ts.SyntaxKind): boolean {
    return (
        kind === ts.SyntaxKind.EqualsToken
        || kind === ts.SyntaxKind.PlusEqualsToken
        || kind === ts.SyntaxKind.MinusEqualsToken
        || kind === ts.SyntaxKind.AsteriskEqualsToken
        || kind === ts.SyntaxKind.AsteriskAsteriskEqualsToken
        || kind === ts.SyntaxKind.SlashEqualsToken
        || kind === ts.SyntaxKind.PercentEqualsToken
        || kind === ts.SyntaxKind.LessThanLessThanEqualsToken
        || kind === ts.SyntaxKind.GreaterThanGreaterThanEqualsToken
        || kind === ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken
        || kind === ts.SyntaxKind.AmpersandEqualsToken
        || kind === ts.SyntaxKind.BarEqualsToken
        || kind === ts.SyntaxKind.CaretEqualsToken
        || kind === ts.SyntaxKind.AmpersandAmpersandEqualsToken
        || kind === ts.SyntaxKind.BarBarEqualsToken
        || kind === ts.SyntaxKind.QuestionQuestionEqualsToken
    )
}

type FunctionNode =
    | ts.FunctionDeclaration
    | ts.FunctionExpression
    | ts.ArrowFunction
    | ts.MethodDeclaration

function getFnOwnerName(node: FunctionNode): string | null {
    if (ts.isFunctionDeclaration(node)) {
        if (node.name) return node.name.text
        const isDefault = node.modifiers?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword)
        return isDefault ? 'default' : null
    }
    if (ts.isMethodDeclaration(node)) {
        if (ts.isIdentifier(node.name) && node.name.text === 'render') {
            if (ts.isClassLike(node.parent) && node.parent.name) {
                return node.parent.name.text
            }
            return 'AnonymousComponent'
        }
        return ts.isIdentifier(node.name) ? node.name.text : null
    }
    if (ts.isFunctionExpression(node) && node.name) return node.name.text

    let cur: ts.Node | undefined = node.parent
    while (
        cur
        && (ts.isParenthesizedExpression(cur)
            || ts.isAsExpression(cur)
            || ts.isSatisfiesExpression(cur)
            || ts.isCallExpression(cur))
    ) {
        if (ts.isCallExpression(cur)) {
            const cname = getHookCallName(cur)
                ?? (ts.isPropertyAccessExpression(unwrapExpr(cur.expression))
                    ? (unwrapExpr(cur.expression) as ts.PropertyAccessExpression).name.text
                    : null)
            if (cname !== 'memo' && cname !== 'forwardRef' && cname !== 'observer') break
        }
        cur = cur.parent
    }
    if (cur && ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) {
        return cur.name.text
    }
    if (cur && ts.isExportAssignment(cur)) {
        return 'default'
    }
    return null
}

function isWrappedInMemoOrForwardRef(node: FunctionNode): boolean {
    if (!ts.isArrowFunction(node) && !ts.isFunctionExpression(node)) return false
    let cur: ts.Node | undefined = node.parent
    while (cur && (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur))) {
        cur = cur.parent
    }
    if (cur && ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        const name = ts.isIdentifier(callee)
            ? callee.text
            : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
        return name === 'memo' || name === 'forwardRef'
    }
    return false
}

function analyzeFnBodySignals(body: ts.ConciseBody): { hasJsx: boolean, hasHookCall: boolean } {
    let hasJsx = false
    let hasHookCall = false

    const walk = (n: ts.Node, inNestedFn: boolean) => {
        if (hasJsx && hasHookCall) return
        if (ts.isTypeNode(n)) return
        if (n !== body && (ts.isFunctionLike(n) || ts.isClassLike(n))) {
            // Still check for JSX inside callbacks (e.g. items.map(() => <li />))
            if (!hasJsx) {
                ts.forEachChild(n, ch => walk(ch, true))
            }
            return
        }
        if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n) || ts.isJsxFragment(n)) {
            hasJsx = true
        }
        if (!inNestedFn && ts.isCallExpression(n)) {
            const cname = getHookCallName(n)
            if (cname && HOOK_NAME_RE.test(cname)) {
                hasHookCall = true
            }
            else if (
                ts.isPropertyAccessExpression(unwrapExpr(n.expression))
                && (unwrapExpr(n.expression) as ts.PropertyAccessExpression).name.text === 'createElement'
            ) {
                hasJsx = true
            }
        }
        ts.forEachChild(n, ch => walk(ch, inNestedFn))
    }

    walk(body, false)
    return { hasJsx, hasHookCall }
}

function isReactComponentFn(node: FunctionNode, sf: ts.SourceFile): boolean {
    if (!node.body) return false
    if (ts.isMethodDeclaration(node)) {
        return ts.isIdentifier(node.name) && node.name.text === 'render' && ts.isClassLike(node.parent)
    }
    const name = getFnOwnerName(node)
    if (!name) return false
    const signals = analyzeFnBodySignals(node.body)
    if (isWrappedInMemoOrForwardRef(node)) {
        return signals.hasJsx || signals.hasHookCall
    }
    if (name === 'default') {
        const isJsxFile = sf.languageVariant === ts.LanguageVariant.JSX
        return isJsxFile && (signals.hasJsx || signals.hasHookCall)
    }
    if (!PASCAL_CASE_RE.test(name)) return false
    return signals.hasJsx || signals.hasHookCall
}

function isCustomHookFn(node: FunctionNode): boolean {
    if (!node.body || ts.isMethodDeclaration(node)) return false
    const name = getFnOwnerName(node)
    if (!name || !HOOK_NAME_RE.test(name)) return false
    const signals = analyzeFnBodySignals(node.body)
    return signals.hasHookCall
}

function collectBindingIdentifiers(name: ts.BindingName, out: Set<string>): void {
    if (ts.isIdentifier(name)) {
        out.add(name.text)
    }
    else if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
        for (const el of name.elements) {
            if (ts.isBindingElement(el)) {
                collectBindingIdentifiers(el.name, out)
            }
        }
    }
}

function collectFnDeclaredNames(fn: ts.SignatureDeclaration): Set<string> {
    const names = new Set<string>()
    for (const p of fn.parameters) {
        collectBindingIdentifiers(p.name, names)
    }
    return names
}

function isIdentifierReferencePosition(id: ts.Identifier): boolean {
    const parent = id.parent
    if (!parent) return false
    if (ts.isTypeNode(parent) || ts.isTypeParameterDeclaration(parent) || ts.isImportClause(parent)
        || ts.isImportSpecifier(parent) || ts.isNamespaceImport(parent) || ts.isExportSpecifier(parent)) {
        return false
    }
    if (ts.isPropertyAccessExpression(parent) && parent.name === id) return false
    if (ts.isPropertyAssignment(parent) && parent.name === id) return false
    if (ts.isMethodDeclaration(parent) && parent.name === id) return false
    if (ts.isGetAccessorDeclaration(parent) && parent.name === id) return false
    if (ts.isSetAccessorDeclaration(parent) && parent.name === id) return false
    if (ts.isPropertyDeclaration(parent) && parent.name === id) return false
    if (ts.isPropertySignature(parent) && parent.name === id) return false
    if (ts.isBindingElement(parent) && (parent.name === id || parent.propertyName === id)) return false
    if (ts.isVariableDeclaration(parent) && parent.name === id) return false
    if (ts.isParameter(parent) && parent.name === id) return false
    if (ts.isFunctionDeclaration(parent) && parent.name === id) return false
    if (ts.isFunctionExpression(parent) && parent.name === id) return false
    if (ts.isClassDeclaration(parent) && parent.name === id) return false
    if (ts.isClassExpression(parent) && parent.name === id) return false
    if (ts.isLabeledStatement(parent) && parent.label === id) return false
    if ((ts.isBreakStatement(parent) || ts.isContinueStatement(parent)) && parent.label === id) return false
    if (ts.isJsxAttribute(parent) && parent.name === id) return false
    if (ts.isEnumMember(parent) && parent.name === id) return false
    if (ts.isInterfaceDeclaration(parent) && parent.name === id) return false
    if (ts.isTypeAliasDeclaration(parent) && parent.name === id) return false
    if (ts.isEnumDeclaration(parent) && parent.name === id) return false
    return true
}

function isIdentifierReferencedInScope(
    scopeNode: ts.Node,
    targetName: string,
    declNode: ts.Identifier,
): boolean {
    let found = false

    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isTypeNode(n)) return

        // Respect shadowing inside nested functions
        if (n !== scopeNode && ts.isFunctionLike(n)) {
            const shadowed = collectFnDeclaredNames(n)
            if (shadowed.has(targetName)) return
            if ((ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n)) && n.name?.text === targetName) return
        }

        // Respect shadowing inside nested blocks (only if a block declares its own variable)
        if (n !== scopeNode && ts.isBlock(n)) {
            for (const stmt of n.statements) {
                if (ts.isVariableStatement(stmt)) {
                    for (const d of stmt.declarationList.declarations) {
                        const names = new Set<string>()
                        collectBindingIdentifiers(d.name, names)
                        if (names.has(targetName)) {
                            // Check initializers of statements BEFORE this redeclaration? Simple conservative: if redeclared in block, skip rest of block
                            return
                        }
                    }
                }
            }
        }

        if (ts.isIdentifier(n) && n !== declNode && n.text === targetName) {
            if (isIdentifierReferencePosition(n)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }

    walk(scopeNode)
    return found
}

// ---------------------------------------------------------------------------
// Per-File Import & Export Fact Extraction
// ---------------------------------------------------------------------------

interface ImportedBinding {
    sourceSpec: string
    resolvedFile: string | null
    importedName: string // 'default', '*', or exported symbol name
}

interface ReExportEntry {
    sourceSpec: string
    resolvedFile: string | null
    exportedName: string // '*' for `export * from '...'`
    importedName: string // '*' for `export * from '...'`, or original name
}

interface FileBindings {
    normFile: string
    origFile: string
    sf: ts.SourceFile
    lineOf: (pos: number) => number
    suppressions: SuppressionInfo
    // External library imports (localName -> canonical exported name, or namespace localName -> lib)
    jotaiNamed: Map<string, string>
    jotaiNamespaces: Set<string>
    recoilNamed: Map<string, string>
    recoilNamespaces: Set<string>
    valtioNamed: Map<string, string>
    valtioNamespaces: Set<string>
    // Local project relative/alias imports
    localImports: Map<string, ImportedBinding>
    // Local exports: localName -> exportedNames[]
    localExports: Map<string, string[]>
    // Reverse map: exportedName -> localName (for local definitions)
    exportedToLocal: Map<string, string>
    // Re-exports (`export { a as b } from './x'`, `export * from './x'`)
    reExports: ReExportEntry[]
}

function extractFileBindings(
    normFile: string,
    origFile: string,
    sf: ts.SourceFile,
    allNormFiles: ReadonlySet<string>,
): FileBindings {
    const jotaiNamed = new Map<string, string>()
    const jotaiNamespaces = new Set<string>()
    const recoilNamed = new Map<string, string>()
    const recoilNamespaces = new Set<string>()
    const valtioNamed = new Map<string, string>()
    const valtioNamespaces = new Set<string>()
    const localImports = new Map<string, ImportedBinding>()
    const localExports = new Map<string, string[]>()
    const exportedToLocal = new Map<string, string>()
    const reExports: ReExportEntry[] = []

    const addExport = (localName: string, exportName: string) => {
        const list = localExports.get(localName) ?? []
        if (!list.includes(exportName)) list.push(exportName)
        localExports.set(localName, list)
        exportedToLocal.set(exportName, localName)
    }

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const clause = stmt.importClause
            if (!clause || clause.isTypeOnly) continue
            const spec = stmt.moduleSpecifier.text

            if (isJotaiModule(spec) || isRecoilModule(spec) || isValtioModule(spec)) {
                const namedMap = isJotaiModule(spec)
                    ? jotaiNamed
                    : isRecoilModule(spec)
                        ? recoilNamed
                        : valtioNamed
                const nsSet = isJotaiModule(spec)
                    ? jotaiNamespaces
                    : isRecoilModule(spec)
                        ? recoilNamespaces
                        : valtioNamespaces
                if (clause.namedBindings) {
                    if (ts.isNamespaceImport(clause.namedBindings)) {
                        nsSet.add(clause.namedBindings.name.text)
                    }
                    else if (ts.isNamedImports(clause.namedBindings)) {
                        for (const el of clause.namedBindings.elements) {
                            if (el.isTypeOnly) continue
                            const origName = el.propertyName ? el.propertyName.text : el.name.text
                            namedMap.set(el.name.text, origName)
                        }
                    }
                }
            }
            else {
                const resolvedFile = resolveSpecifier(normFile, spec, allNormFiles)
                if (resolvedFile) {
                    if (clause.name) {
                        localImports.set(clause.name.text, {
                            sourceSpec: spec,
                            resolvedFile,
                            importedName: 'default',
                        })
                    }
                    if (clause.namedBindings) {
                        if (ts.isNamespaceImport(clause.namedBindings)) {
                            localImports.set(clause.namedBindings.name.text, {
                                sourceSpec: spec,
                                resolvedFile,
                                importedName: '*',
                            })
                        }
                        else if (ts.isNamedImports(clause.namedBindings)) {
                            for (const el of clause.namedBindings.elements) {
                                if (el.isTypeOnly) continue
                                const origName = el.propertyName ? el.propertyName.text : el.name.text
                                localImports.set(el.name.text, {
                                    sourceSpec: spec,
                                    resolvedFile,
                                    importedName: origName,
                                })
                            }
                        }
                    }
                }
            }
        }
        else if (ts.isExportDeclaration(stmt)) {
            if (stmt.isTypeOnly) continue
            if (stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
                const spec = stmt.moduleSpecifier.text
                const resolvedFile = resolveSpecifier(normFile, spec, allNormFiles)
                if (!resolvedFile) continue
                if (!stmt.exportClause) {
                    reExports.push({
                        sourceSpec: spec,
                        resolvedFile,
                        exportedName: '*',
                        importedName: '*',
                    })
                }
                else if (ts.isNamedExports(stmt.exportClause)) {
                    for (const el of stmt.exportClause.elements) {
                        if (el.isTypeOnly) continue
                        const origName = el.propertyName ? el.propertyName.text : el.name.text
                        reExports.push({
                            sourceSpec: spec,
                            resolvedFile,
                            exportedName: el.name.text,
                            importedName: origName,
                        })
                    }
                }
                else if (ts.isNamespaceExport(stmt.exportClause)) {
                    reExports.push({
                        sourceSpec: spec,
                        resolvedFile,
                        exportedName: stmt.exportClause.name.text,
                        importedName: '*',
                    })
                }
            }
            else if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
                for (const el of stmt.exportClause.elements) {
                    if (el.isTypeOnly) continue
                    const localName = el.propertyName ? el.propertyName.text : el.name.text
                    addExport(localName, el.name.text)
                }
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const expr = unwrapExpr(stmt.expression)
            if (ts.isIdentifier(expr)) {
                addExport(expr.text, 'default')
            }
            else {
                addExport('__default__', 'default')
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            const hasExport = stmt.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
            if (hasExport) {
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name)) {
                        addExport(decl.name.text, decl.name.text)
                    }
                }
            }
        }
        else if (ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) {
            const hasExport = stmt.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
            const hasDefault = stmt.modifiers?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword)
            if (hasExport && stmt.name) {
                addExport(stmt.name.text, hasDefault ? 'default' : stmt.name.text)
            }
        }
    }

    return {
        normFile,
        origFile,
        sf,
        lineOf: makeLineOf(sf),
        suppressions: collectSuppressionInfo(sf),
        jotaiNamed,
        jotaiNamespaces,
        recoilNamed,
        recoilNamespaces,
        valtioNamed,
        valtioNamespaces,
        localImports,
        localExports,
        exportedToLocal,
        reExports,
    }
}

function matchLibCall(
    call: ts.CallExpression,
    namedMap: ReadonlyMap<string, string>,
    namespaces: ReadonlySet<string>,
    allowedApiNames: ReadonlySet<string>,
): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) {
        const canonical = namedMap.get(callee.text)
        if (canonical && allowedApiNames.has(canonical)) return canonical
    }
    else if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
        if (namespaces.has(callee.expression.text) && allowedApiNames.has(callee.name.text)) {
            return callee.name.text
        }
    }
    return null
}

// ---------------------------------------------------------------------------
// Cross-File Target Resolver (follows barrel re-exports)
// ---------------------------------------------------------------------------

interface ResolvedSymbol {
    normFile: string
    localName: string
}

function resolveExportedSymbol(
    normFile: string,
    exportName: string,
    getBindings: (nf: string) => FileBindings | null,
    visited: Set<string> = new Set(),
): ResolvedSymbol | null {
    const visitKey = `${normFile}::${exportName}`
    if (visited.has(visitKey)) return null
    visited.add(visitKey)

    const b = getBindings(normFile)
    if (!b) return null

    const local = b.exportedToLocal.get(exportName)
    if (local) {
        // What if `export { foo }` re-exported a local import `import { foo } from './other'`?
        const imp = b.localImports.get(local)
        if (imp && imp.resolvedFile && imp.importedName !== '*') {
            return resolveExportedSymbol(imp.resolvedFile, imp.importedName, getBindings, visited)
        }
        return { normFile, localName: local }
    }

    // Named re-exports
    for (const re of b.reExports) {
        if (re.exportedName === exportName && re.resolvedFile && re.importedName !== '*') {
            const res = resolveExportedSymbol(re.resolvedFile, re.importedName, getBindings, visited)
            if (res) return res
        }
    }

    // Wildcard `export * from '...'`
    if (exportName !== 'default') {
        for (const re of b.reExports) {
            if (re.exportedName === '*' && re.resolvedFile) {
                const res = resolveExportedSymbol(re.resolvedFile, exportName, getBindings, visited)
                if (res) return res
            }
        }
    }

    return null
}

function resolveExprToModuleSymbol(
    expr: ts.Expression,
    bindings: FileBindings,
    getBindings: (nf: string) => FileBindings | null,
): ResolvedSymbol | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        const imp = bindings.localImports.get(u.text)
        if (imp && imp.resolvedFile && imp.importedName !== '*') {
            return resolveExportedSymbol(imp.resolvedFile, imp.importedName, getBindings)
        }
        return { normFile: bindings.normFile, localName: u.text }
    }
    if (ts.isPropertyAccessExpression(u) && ts.isIdentifier(u.expression)) {
        const imp = bindings.localImports.get(u.expression.text)
        if (imp && imp.resolvedFile && imp.importedName === '*') {
            return resolveExportedSymbol(imp.resolvedFile, u.name.text, getBindings)
        }
    }
    return null
}

// ---------------------------------------------------------------------------
// Jotai: Derived Atom Cycle Detection
// ---------------------------------------------------------------------------

interface DerivedAtomDef {
    id: string
    normFile: string
    origFile: string
    name: string
    line: number
    suppressed: boolean
    readFn: ts.ArrowFunction | ts.FunctionExpression
    getParamName: string
    bindings: FileBindings
}

function collectDerivedAtomsInFile(bindings: FileBindings, out: Map<string, DerivedAtomDef>): void {
    if (bindings.jotaiNamed.size === 0 && bindings.jotaiNamespaces.size === 0) return

    const registerAtomCall = (localName: string, call: ts.CallExpression) => {
        const api = matchLibCall(call, bindings.jotaiNamed, bindings.jotaiNamespaces, JOTAI_DERIVED_ATOM_CREATORS)
        if (!api) return
        if (call.arguments.length === 0) return
        const readArg = unwrapExpr(call.arguments[0])
        if (!ts.isArrowFunction(readArg) && !ts.isFunctionExpression(readArg)) return
        if (readArg.parameters.length === 0) return
        const firstParam = readArg.parameters[0].name
        if (!ts.isIdentifier(firstParam)) return

        const id = `${bindings.normFile}::${localName}`
        out.set(id, {
            id,
            normFile: bindings.normFile,
            origFile: bindings.origFile,
            name: localName === '__default__' ? 'default' : localName,
            line: bindings.lineOf(call.getStart(bindings.sf)),
            suppressed: isSuppressedAtNode(bindings.sf, call, bindings.suppressions, bindings.lineOf),
            readFn: readArg,
            getParamName: firstParam.text,
            bindings,
        })
    }

    for (const stmt of bindings.sf.statements) {
        if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (ts.isCallExpression(init)) {
                    registerAtomCall(decl.name.text, init)
                }
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const init = unwrapExpr(stmt.expression)
            if (ts.isCallExpression(init)) {
                registerAtomCall('__default__', init)
            }
        }
    }
}

function collectReadDepsOfDerivedAtom(
    def: DerivedAtomDef,
    allAtomIds: ReadonlySet<string>,
    getBindings: (nf: string) => FileBindings | null,
): Set<string> {
    const deps = new Set<string>()
    const getParam = def.getParamName

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return

        // Stop if a nested function shadows `get`
        if (n !== def.readFn && ts.isFunctionLike(n)) {
            const shadowed = collectFnDeclaredNames(n)
            if (shadowed.has(getParam)) return
        }

        // Stop if a nested block declares a local variable shadowing `get`
        if (n !== def.readFn.body && ts.isBlock(n)) {
            for (const stmt of n.statements) {
                if (ts.isVariableStatement(stmt)) {
                    for (const d of stmt.declarationList.declarations) {
                        const names = new Set<string>()
                        collectBindingIdentifiers(d.name, names)
                        if (names.has(getParam)) return
                    }
                }
            }
        }

        // Do not descend into nested `atom(...)` write functions if any exist inside read
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && callee.text === getParam && n.arguments.length >= 1) {
                const resolved = resolveExprToModuleSymbol(n.arguments[0], def.bindings, getBindings)
                if (resolved) {
                    const targetId = `${resolved.normFile}::${resolved.localName}`
                    if (allAtomIds.has(targetId)) {
                        deps.add(targetId)
                    }
                }
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(def.readFn.body)
    return deps
}

function tarjanSCC(
    nodes: readonly string[],
    edges: ReadonlyMap<string, ReadonlySet<string>>,
): string[][] {
    let index = 0
    const indices = new Map<string, number>()
    const lowlink = new Map<string, number>()
    const onStack = new Set<string>()
    const stack: string[] = []
    const sccs: string[][] = []

    const strongConnect = (v: string) => {
        indices.set(v, index)
        lowlink.set(v, index)
        index++
        stack.push(v)
        onStack.add(v)

        const neighbors = edges.get(v)
        if (neighbors) {
            for (const w of neighbors) {
                if (!indices.has(w)) {
                    strongConnect(w)
                    lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!))
                }
                else if (onStack.has(w)) {
                    lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!))
                }
            }
        }

        if (lowlink.get(v) === indices.get(v)) {
            const scc: string[] = []
            while (true) {
                const w = stack.pop()!
                onStack.delete(w)
                scc.push(w)
                if (w === v) break
            }
            sccs.push(scc)
        }
    }

    for (const v of nodes) {
        if (!indices.has(v)) strongConnect(v)
    }
    return sccs
}

function detectDerivedAtomCycles(
    atomDefs: ReadonlyMap<string, DerivedAtomDef>,
    getBindings: (nf: string) => FileBindings | null,
): AtomRenderBug[] {
    if (atomDefs.size === 0) return []

    const allIds = new Set(atomDefs.keys())
    const edges = new Map<string, Set<string>>()
    for (const [id, def] of atomDefs) {
        edges.set(id, collectReadDepsOfDerivedAtom(def, allIds, getBindings))
    }

    const sortedNodes = [...allIds].sort()
    const sccs = tarjanSCC(sortedNodes, edges)
    const findings: AtomRenderBug[] = []
    const reportedCanonicalCycles = new Set<string>()

    const recordCycle = (cycle: string[]) => {
        // Rotate so lexicographically smallest node ID is first for deterministic deduplication
        let minIdx = 0
        for (let i = 1; i < cycle.length; i++) {
            if (cycle[i] < cycle[minIdx]) minIdx = i
        }
        const canonical = [...cycle.slice(minIdx), ...cycle.slice(0, minIdx)]
        const key = canonical.join('->')
        if (reportedCanonicalCycles.has(key)) return
        reportedCanonicalCycles.add(key)

        // Suppress if any atom in the cycle carries `// archray-ok:`
        if (canonical.some(id => atomDefs.get(id)?.suppressed)) return

        const head = atomDefs.get(canonical[0])!
        const allSameFile = canonical.every(id => atomDefs.get(id)!.origFile === head.origFile)
        const chainLabels = [...canonical, canonical[0]].map(id => {
            const d = atomDefs.get(id)!
            return allSameFile ? d.name : `${d.name} (${d.origFile}:${d.line})`
        })
        const symbolChain = [...canonical, canonical[0]].map(id => atomDefs.get(id)!.name).join(' -> ')

        findings.push({
            kind: 'atom-derived-cycle',
            file: head.origFile,
            component: '<module>',
            symbol: symbolChain,
            line: head.line,
            detail: `Circular Jotai derived atom read dependency: ${chainLabels.join(' -> ')}. Reading these atoms will stack-overflow or deadlock.`,
            fix: 'Break the read cycle by extracting shared base state into a separate primitive atom or moving the cyclic read into a write action.',
        })
    }

    for (const scc of sccs) {
        if (scc.length === 1) {
            const u = scc[0]
            if (edges.get(u)?.has(u)) {
                recordCycle([u])
            }
            continue
        }

        // Enumerate elementary cycles within the SCC (bounded to avoid exponential blowup on pathological graphs)
        const sccSet = new Set(scc)
        const ordered = [...scc].sort()
        let cyclesFoundInScc = 0
        const MAX_CYCLES_PER_SCC = 16

        for (const start of ordered) {
            if (cyclesFoundInScc >= MAX_CYCLES_PER_SCC) break
            const path: string[] = [start]
            const inPath = new Set<string>([start])

            const dfs = (cur: string) => {
                if (cyclesFoundInScc >= MAX_CYCLES_PER_SCC) return
                const nexts = [...(edges.get(cur) ?? [])].filter(w => sccSet.has(w) && w >= start).sort()
                for (const nxt of nexts) {
                    if (nxt === start) {
                        recordCycle([...path])
                        cyclesFoundInScc++
                        if (cyclesFoundInScc >= MAX_CYCLES_PER_SCC) return
                    }
                    else if (!inPath.has(nxt)) {
                        inPath.add(nxt)
                        path.push(nxt)
                        dfs(nxt)
                        path.pop()
                        inPath.delete(nxt)
                    }
                }
            }
            dfs(start)
        }
    }

    return findings
}

// ---------------------------------------------------------------------------
// Jotai: Unbounded atomFamily Detection
// ---------------------------------------------------------------------------

interface AtomFamilyDef {
    id: string
    normFile: string
    origFile: string
    localName: string
    displayName: string
    line: number
    suppressed: boolean
    exported: boolean
    hasEviction: boolean
}

function collectAtomFamiliesInFile(
    bindings: FileBindings,
    out: Map<string, AtomFamilyDef>,
): void {
    if (bindings.jotaiNamed.size === 0 && bindings.jotaiNamespaces.size === 0) return

    const familySet = new Set(['atomFamily'])
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const api = matchLibCall(n, bindings.jotaiNamed, bindings.jotaiNamespaces, familySet)
            if (api) {
                let localName = ''
                let displayName = 'atomFamily'
                let exported = false

                // Walk up through type assertions / parens to find enclosing VariableDeclaration or ExportAssignment
                let parent: ts.Node | undefined = n.parent
                while (
                    parent
                    && (ts.isParenthesizedExpression(parent)
                        || ts.isAsExpression(parent)
                        || ts.isSatisfiesExpression(parent)
                        || ts.isNonNullExpression(parent))
                ) {
                    parent = parent.parent
                }

                // Immediate chained `.setShouldRemove(...)` or `.remove(...)`
                let immediatelyEvicted = false
                if (
                    parent
                    && ts.isPropertyAccessExpression(parent)
                    && (parent.name.text === 'setShouldRemove' || parent.name.text === 'remove')
                ) {
                    immediatelyEvicted = true
                }

                if (parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) {
                    localName = parent.name.text
                    displayName = localName
                    exported = bindings.localExports.has(localName)
                }
                else if (parent && ts.isExportAssignment(parent)) {
                    localName = '__default__'
                    displayName = 'default'
                    exported = true
                }

                const line = bindings.lineOf(n.getStart(bindings.sf))
                const id = localName
                    ? `${bindings.normFile}::${localName}`
                    : `${bindings.normFile}::@line:${line}`
                out.set(id, {
                    id,
                    normFile: bindings.normFile,
                    origFile: bindings.origFile,
                    localName,
                    displayName,
                    line,
                    suppressed: isSuppressedAtNode(bindings.sf, n, bindings.suppressions, bindings.lineOf),
                    exported,
                    hasEviction: immediatelyEvicted,
                })
            }
        }
        ts.forEachChild(n, walk)
    }

    walk(bindings.sf)
}

function scanFileForFamilyEvictions(
    bindings: FileBindings,
    families: ReadonlyMap<string, AtomFamilyDef>,
    getBindings: (nf: string) => FileBindings | null,
): void {
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (
                ts.isPropertyAccessExpression(callee)
                && (callee.name.text === 'setShouldRemove' || callee.name.text === 'remove')
            ) {
                const resolved = resolveExprToModuleSymbol(callee.expression, bindings, getBindings)
                if (resolved) {
                    const id = `${resolved.normFile}::${resolved.localName}`
                    const fam = families.get(id)
                    if (fam) {
                        fam.hasEviction = true
                    }
                }
            }
        }
        ts.forEachChild(n, walk)
    }

    walk(bindings.sf)
}

// ---------------------------------------------------------------------------
// Recoil: Duplicate Key Detection
// ---------------------------------------------------------------------------

interface RecoilKeySite {
    key: string
    creator: string
    origFile: string
    component: string
    line: number
    suppressed: boolean
}

function extractStaticStringLiteral(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) {
        return u.text
    }
    return null
}

function collectRecoilKeySitesInFile(bindings: FileBindings, out: RecoilKeySite[]): void {
    if (bindings.recoilNamed.size === 0 && bindings.recoilNamespaces.size === 0) return

    const walk = (n: ts.Node, owner: string) => {
        if (ts.isTypeNode(n)) return
        let nextOwner = owner
        if (
            ts.isFunctionDeclaration(n)
            || ts.isFunctionExpression(n)
            || ts.isArrowFunction(n)
            || ts.isMethodDeclaration(n)
        ) {
            nextOwner = getFnOwnerName(n) ?? owner
        }

        if (ts.isCallExpression(n) && n.arguments.length >= 1) {
            const api = matchLibCall(n, bindings.recoilNamed, bindings.recoilNamespaces, RECOIL_CREATORS)
            if (api) {
                const arg0 = unwrapExpr(n.arguments[0])
                if (ts.isObjectLiteralExpression(arg0)) {
                    for (const prop of arg0.properties) {
                        if (!ts.isPropertyAssignment(prop)) continue
                        const propName = ts.isIdentifier(prop.name)
                            ? prop.name.text
                            : ts.isStringLiteral(prop.name)
                                ? prop.name.text
                                : null
                        if (propName !== 'key') continue
                        const lit = extractStaticStringLiteral(prop.initializer)
                        if (lit !== null) {
                            out.push({
                                key: lit,
                                creator: api,
                                origFile: bindings.origFile,
                                component: nextOwner,
                                line: bindings.lineOf(n.getStart(bindings.sf)),
                                suppressed: isSuppressedAtNode(bindings.sf, n, bindings.suppressions, bindings.lineOf)
                                    || isSuppressedAtNode(bindings.sf, prop, bindings.suppressions, bindings.lineOf),
                            })
                        }
                    }
                }
            }
        }
        ts.forEachChild(n, ch => walk(ch, nextOwner))
    }

    walk(bindings.sf, '<module>')
}

function detectDuplicateRecoilKeys(sites: readonly RecoilKeySite[]): AtomRenderBug[] {
    const byKey = new Map<string, RecoilKeySite[]>()
    for (const site of sites) {
        if (site.suppressed) continue
        const list = byKey.get(site.key) ?? []
        list.push(site)
        byKey.set(site.key, list)
    }

    const out: AtomRenderBug[] = []
    for (const [key, list] of byKey) {
        if (list.length < 2) continue
        list.sort((a, b) => a.origFile.localeCompare(b.origFile) || a.line - b.line)
        const first = list[0]
        for (let i = 1; i < list.length; i++) {
            const dup = list[i]
            out.push({
                kind: 'recoil-duplicate-key',
                file: dup.origFile,
                component: dup.component,
                symbol: key,
                line: dup.line,
                detail: `Duplicate Recoil key "${key}" in ${dup.creator}() (already defined at ${first.origFile}:${first.line} in ${first.creator}()).`,
                fix: `Use a unique key string for each Recoil atom/selector (e.g. prefix "${key}" with its feature or module name).`,
            })
        }
    }
    return out
}

// ---------------------------------------------------------------------------
// Valtio: Proxy Registry
// ---------------------------------------------------------------------------

interface ValtioProxyDef {
    id: string
    normFile: string
    localName: string
    exported: boolean
}

function collectValtioProxiesInFile(bindings: FileBindings, out: Map<string, ValtioProxyDef>): void {
    if (bindings.valtioNamed.size === 0 && bindings.valtioNamespaces.size === 0) return

    for (const stmt of bindings.sf.statements) {
        if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (
                    ts.isCallExpression(init)
                    && matchLibCall(init, bindings.valtioNamed, bindings.valtioNamespaces, VALTIO_PROXY_CREATORS)
                ) {
                    const id = `${bindings.normFile}::${decl.name.text}`
                    out.set(id, {
                        id,
                        normFile: bindings.normFile,
                        localName: decl.name.text,
                        exported: bindings.localExports.has(decl.name.text),
                    })
                }
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const init = unwrapExpr(stmt.expression)
            if (
                ts.isCallExpression(init)
                && matchLibCall(init, bindings.valtioNamed, bindings.valtioNamespaces, VALTIO_PROXY_CREATORS)
            ) {
                const id = `${bindings.normFile}::__default__`
                out.set(id, {
                    id,
                    normFile: bindings.normFile,
                    localName: '__default__',
                    exported: true,
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Component & Hook Scoped Checks
// ---------------------------------------------------------------------------

function checkAtomInRender(
    fn: FunctionNode,
    componentName: string,
    bindings: FileBindings,
    renderBugs: AtomRenderBug[],
): void {
    if (!fn.body) return
    const hasJotai = bindings.jotaiNamed.size > 0 || bindings.jotaiNamespaces.size > 0
    const hasRecoil = bindings.recoilNamed.size > 0 || bindings.recoilNamespaces.size > 0
    if (!hasJotai && !hasRecoil) return

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        // Do not enter nested functions (useMemo, useCallback, useEffect, event handlers, helpers)
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

        if (ts.isCallExpression(n)) {
            // Exempt `useRef(atom(...))` and `React.useRef(atom(...))`
            const hookName = getHookCallName(n)
            if (hookName === 'useRef') return

            let lib: 'Jotai' | 'Recoil' | null = null
            let api: string | null = null
            if (hasJotai) {
                const jApi = matchLibCall(n, bindings.jotaiNamed, bindings.jotaiNamespaces, JOTAI_RENDER_CREATORS)
                if (jApi) {
                    lib = 'Jotai'
                    api = jApi
                }
            }
            if (!api && hasRecoil) {
                const rApi = matchLibCall(n, bindings.recoilNamed, bindings.recoilNamespaces, RECOIL_CREATORS)
                if (rApi) {
                    lib = 'Recoil'
                    api = rApi
                }
            }

            if (lib && api && !isSuppressedAtNode(bindings.sf, n, bindings.suppressions, bindings.lineOf)) {
                renderBugs.push({
                    kind: 'atom-in-render',
                    file: bindings.origFile,
                    component: componentName,
                    symbol: api,
                    line: bindings.lineOf(n.getStart(bindings.sf)),
                    detail: `${lib} ${api}() called directly during render of ${componentName}, recreating a new atom reference on every render and causing state resets or render loops.`,
                    fix: `Move ${api}() to module scope, or wrap it in useMemo(() => ${api}(...), [...]) or useRef(${api}(...)).`,
                })
                return
            }
        }
        ts.forEachChild(n, walk)
    }

    walk(fn.body)
}

function checkWriteOnlyStateHooks(
    fn: FunctionNode,
    componentName: string,
    bindings: FileBindings,
    memoLeaks: AtomMemoLeak[],
): void {
    if (!fn.body) return
    const jotaiUseAtomSet = new Set(['useAtom'])
    const recoilUseStateSet = new Set(['useRecoilState'])
    const hasJotai = bindings.jotaiNamed.size > 0 || bindings.jotaiNamespaces.size > 0
    const hasRecoil = bindings.recoilNamed.size > 0 || bindings.recoilNamespaces.size > 0
    if (!hasJotai && !hasRecoil) return

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

        if (ts.isVariableDeclaration(n) && ts.isArrayBindingPattern(n.name) && n.initializer) {
            const init = unwrapExpr(n.initializer)
            if (ts.isCallExpression(init)) {
                const isJotai = hasJotai
                    && matchLibCall(init, bindings.jotaiNamed, bindings.jotaiNamespaces, jotaiUseAtomSet) !== null
                const isRecoil = !isJotai
                    && hasRecoil
                    && matchLibCall(init, bindings.recoilNamed, bindings.recoilNamespaces, recoilUseStateSet) !== null

                if ((isJotai || isRecoil) && n.name.elements.length >= 2) {
                    const el0 = n.name.elements[0]
                    const el1 = n.name.elements[1]
                    // Element 1 must be bound (not omitted)
                    if (!ts.isOmittedExpression(el1)) {
                        let firstIgnored = false
                        if (ts.isOmittedExpression(el0)) {
                            firstIgnored = true
                        }
                        else if (ts.isBindingElement(el0) && ts.isIdentifier(el0.name)) {
                            const referenced = isIdentifierReferencedInScope(fn.body!, el0.name.text, el0.name)
                            if (!referenced) {
                                firstIgnored = true
                            }
                        }

                        if (firstIgnored && !isSuppressedAtNode(bindings.sf, n, bindings.suppressions, bindings.lineOf)) {
                            const argText = init.arguments[0] ? init.arguments[0].getText(bindings.sf).trim() : 'atom'
                            if (isJotai) {
                                memoLeaks.push({
                                    kind: 'atom-write-only-use-atom',
                                    file: bindings.origFile,
                                    component: componentName,
                                    symbol: argText,
                                    line: bindings.lineOf(init.getStart(bindings.sf)),
                                    detail: `useAtom(${argText}) in ${componentName} discards the atom value and only binds the setter, causing unnecessary re-renders on every update.`,
                                    fix: `Use useSetAtom(${argText}) instead of useAtom(${argText}) so this component does not subscribe to value updates.`,
                                })
                            }
                            else {
                                memoLeaks.push({
                                    kind: 'recoil-write-only-state',
                                    file: bindings.origFile,
                                    component: componentName,
                                    symbol: argText,
                                    line: bindings.lineOf(init.getStart(bindings.sf)),
                                    detail: `useRecoilState(${argText}) in ${componentName} discards the state value and only binds the setter, causing unnecessary re-renders on every update.`,
                                    fix: `Use useSetRecoilState(${argText}) instead of useRecoilState(${argText}) so this component does not subscribe to state updates.`,
                                })
                            }
                        }
                    }
                }
            }
        }
        ts.forEachChild(n, walk)
    }

    walk(fn.body)
}

// --- Valtio: Raw Proxy Reads in Render ---

interface ValtioLocalProxyContext {
    directProxyNames: Set<string>
    namespaceProxyProps: Map<string, Set<string>> // nsLocalName -> Set<exportName>
}

function buildValtioProxyContextForComponent(
    fn: FunctionNode,
    bindings: FileBindings,
    allProxies: ReadonlyMap<string, ValtioProxyDef>,
    getBindings: (nf: string) => FileBindings | null,
): ValtioLocalProxyContext {
    const directProxyNames = new Set<string>()
    const namespaceProxyProps = new Map<string, Set<string>>()

    // 1. Module-level proxies defined in this file
    for (const def of allProxies.values()) {
        if (def.normFile === bindings.normFile && def.localName !== '__default__') {
            directProxyNames.add(def.localName)
        }
    }

    // 2. Imported proxies from other files
    for (const [localName, imp] of bindings.localImports) {
        if (!imp.resolvedFile) continue
        if (imp.importedName === '*') {
            // Check all exported proxies reachable from this namespace module
            const targetBindings = getBindings(imp.resolvedFile)
            if (targetBindings) {
                const proxyExports = new Set<string>()
                for (const expName of targetBindings.exportedToLocal.keys()) {
                    const resolved = resolveExportedSymbol(imp.resolvedFile, expName, getBindings)
                    if (resolved && allProxies.has(`${resolved.normFile}::${resolved.localName}`)) {
                        proxyExports.add(expName)
                    }
                }
                for (const re of targetBindings.reExports) {
                    if (re.exportedName !== '*') {
                        const resolved = resolveExportedSymbol(imp.resolvedFile, re.exportedName, getBindings)
                        if (resolved && allProxies.has(`${resolved.normFile}::${resolved.localName}`)) {
                            proxyExports.add(re.exportedName)
                        }
                    }
                }
                if (proxyExports.size > 0) {
                    namespaceProxyProps.set(localName, proxyExports)
                }
            }
        }
        else {
            const resolved = resolveExportedSymbol(imp.resolvedFile, imp.importedName, getBindings)
            if (resolved && allProxies.has(`${resolved.normFile}::${resolved.localName}`)) {
                directProxyNames.add(localName)
            }
        }
    }

    // 3. Respect shadowing by component parameters or non-proxy local variable declarations
    const shadowed = collectFnDeclaredNames(fn)
    for (const s of shadowed) {
        directProxyNames.delete(s)
        namespaceProxyProps.delete(s)
    }

    const useSnapshotSet = new Set(['useSnapshot'])
    const hasValtio = bindings.valtioNamed.size > 0 || bindings.valtioNamespaces.size > 0

    // Scan component top-level synchronous statements for:
    // (a) local variable shadowing a module proxy (unless initialized with proxy(...))
    // (b) `useSnapshot(arg)` — confirms `arg` is a Valtio proxy even if passed as prop
    if (fn.body) {
        const walkTop = (n: ts.Node) => {
            if (ts.isTypeNode(n)) return
            if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

            if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
                const init = n.initializer ? unwrapExpr(n.initializer) : null
                const isLocalProxy = Boolean(
                    hasValtio
                    && init
                    && ts.isCallExpression(init)
                    && matchLibCall(init, bindings.valtioNamed, bindings.valtioNamespaces, VALTIO_PROXY_CREATORS),
                )
                if (isLocalProxy) {
                    directProxyNames.add(n.name.text)
                }
                else if (init && ts.isIdentifier(init) && directProxyNames.has(init.text)) {
                    directProxyNames.add(n.name.text)
                }
                else {
                    directProxyNames.delete(n.name.text)
                    namespaceProxyProps.delete(n.name.text)
                }
            }

            if (hasValtio && ts.isCallExpression(n) && n.arguments.length >= 1) {
                if (matchLibCall(n, bindings.valtioNamed, bindings.valtioNamespaces, useSnapshotSet)) {
                    const arg0 = unwrapExpr(n.arguments[0])
                    if (ts.isIdentifier(arg0)) {
                        directProxyNames.add(arg0.text)
                    }
                    else if (ts.isPropertyAccessExpression(arg0) && ts.isIdentifier(arg0.expression)) {
                        // `useSnapshot(state.sub)` -> `state` is also a proxy (unless it's a namespace or props)
                        const rootName = arg0.expression.text
                        if (rootName !== 'props' && !namespaceProxyProps.has(rootName)) {
                            // Only infer root if not a parameter named props
                            if (bindings.localImports.has(rootName) || allProxies.has(`${bindings.normFile}::${rootName}`)) {
                                directProxyNames.add(rootName)
                            }
                        }
                    }
                }
            }
            ts.forEachChild(n, walkTop)
        }
        walkTop(fn.body)
    }

    return { directProxyNames, namespaceProxyProps }
}

function isPureAssignmentLhs(node: ts.Node): boolean {
    const parent = node.parent
    return Boolean(
        parent
        && ts.isBinaryExpression(parent)
        && parent.left === node
        && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken,
    )
}

function isDirectJsxEventHandlerPropValue(node: ts.Node): boolean {
    let cur: ts.Node = node
    while (
        cur.parent
        && (ts.isParenthesizedExpression(cur.parent)
            || ts.isAsExpression(cur.parent)
            || ts.isNonNullExpression(cur.parent))
    ) {
        cur = cur.parent
    }
    if (cur.parent && ts.isJsxExpression(cur.parent) && cur.parent.parent && ts.isJsxAttribute(cur.parent.parent)) {
        const attrName = cur.parent.parent.name
        if (ts.isIdentifier(attrName) && EVENT_PROP_RE.test(attrName.text)) {
            return true
        }
    }
    return false
}

function checkValtioRawProxyInRender(
    fn: FunctionNode,
    componentName: string,
    bindings: FileBindings,
    ctx: ValtioLocalProxyContext,
    renderBugs: AtomRenderBug[],
): void {
    if (!fn.body) return
    if (ctx.directProxyNames.size === 0 && ctx.namespaceProxyProps.size === 0) return

    const hasValtio = bindings.valtioNamed.size > 0 || bindings.valtioNamespaces.size > 0
    const reportedNodes = new Set<ts.Node>()

    const getOutermostAccess = (n: ts.PropertyAccessExpression | ts.ElementAccessExpression): ts.Expression => {
        let cur: ts.Expression = n
        while (
            cur.parent
            && ((ts.isPropertyAccessExpression(cur.parent) && cur.parent.expression === cur)
                || (ts.isElementAccessExpression(cur.parent) && cur.parent.expression === cur))
        ) {
            cur = cur.parent
        }
        return cur
    }

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        // CRITICAL Zero-FP: never enter nested functions (event handlers, useEffect, useCallback, helpers)
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

        // Exempt arguments of `useSnapshot(state.sub)`, `subscribe(state, ...)`, `snapshot(state)`, `ref(...)`
        if (ts.isCallExpression(n) && hasValtio) {
            if (matchLibCall(n, bindings.valtioNamed, bindings.valtioNamespaces, VALTIO_PASSTHROUGH_APIS)) {
                return
            }
        }

        // Case 1: Destructuring raw proxy in render: `const { count } = state`
        if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer) {
            const init = unwrapExpr(n.initializer)
            let matchedProxyText: string | null = null
            if (ts.isIdentifier(init) && ctx.directProxyNames.has(init.text)) {
                matchedProxyText = init.text
            }
            else if (
                ts.isPropertyAccessExpression(init)
                && ts.isIdentifier(init.expression)
                && ctx.namespaceProxyProps.get(init.expression.text)?.has(init.name.text)
            ) {
                matchedProxyText = init.getText(bindings.sf).trim()
            }

            if (matchedProxyText && !isSuppressedAtNode(bindings.sf, n, bindings.suppressions, bindings.lineOf)) {
                renderBugs.push({
                    kind: 'valtio-raw-proxy-in-render',
                    file: bindings.origFile,
                    component: componentName,
                    symbol: matchedProxyText,
                    line: bindings.lineOf(n.getStart(bindings.sf)),
                    detail: `Destructuring raw Valtio proxy "${matchedProxyText}" directly in ${componentName}'s render body bypasses reactive subscriptions and causes stale renders.`,
                    fix: `Read state from \`const snap = useSnapshot(${matchedProxyText})\` during render instead of accessing the raw proxy.`,
                })
                return
            }
        }

        // Case 2: Property / element read on direct proxy: `state.count` or `state['count']`
        if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
            const recv = unwrapExpr(n.expression)
            let isProxyRead = false
            let proxyRootName = ''

            if (ts.isIdentifier(recv) && ctx.directProxyNames.has(recv.text)) {
                isProxyRead = true
                proxyRootName = recv.text
            }
            else if (
                ts.isPropertyAccessExpression(recv)
                && ts.isIdentifier(recv.expression)
                && ctx.namespaceProxyProps.get(recv.expression.text)?.has(recv.name.text)
            ) {
                isProxyRead = true
                proxyRootName = recv.getText(bindings.sf).trim()
            }

            if (isProxyRead) {
                const outer = getOutermostAccess(n)
                if (reportedNodes.has(outer)) return
                reportedNodes.add(outer)

                // Exempt pure assignment LHS and event handler method refs (`onClick={state.inc}`)
                if (isPureAssignmentLhs(outer)) return
                if (isDirectJsxEventHandlerPropValue(outer)) return
                if (isSuppressedAtNode(bindings.sf, outer, bindings.suppressions, bindings.lineOf)) return

                const accessText = outer.getText(bindings.sf).trim()
                renderBugs.push({
                    kind: 'valtio-raw-proxy-in-render',
                    file: bindings.origFile,
                    component: componentName,
                    symbol: accessText,
                    line: bindings.lineOf(outer.getStart(bindings.sf)),
                    detail: `Reading raw Valtio proxy property "${accessText}" directly in ${componentName}'s render body does not subscribe the component to updates.`,
                    fix: `Read from \`const snap = useSnapshot(${proxyRootName})\` in render/JSX; reserve raw proxy access for event handlers and effects.`,
                })
                // Still walk element access index expression if any (e.g. `state[otherProxy.idx]`)
                if (ts.isElementAccessExpression(n)) {
                    walk(n.argumentExpression)
                }
                return
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(fn.body)
}

// --- Valtio: Snapshot Mutation Detection ---

function isDirectChainRootedAt(
    expr: ts.Expression,
    roots: ReadonlySet<string>,
): { root: string, hasMemberAccess: boolean } | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        return roots.has(u.text) ? { root: u.text, hasMemberAccess: false } : null
    }
    if (ts.isPropertyAccessExpression(u) || ts.isElementAccessExpression(u)) {
        const inner = isDirectChainRootedAt(u.expression, roots)
        return inner ? { root: inner.root, hasMemberAccess: true } : null
    }
    return null
}

function checkValtioSnapshotMutation(
    fn: FunctionNode,
    componentName: string,
    bindings: FileBindings,
    renderBugs: AtomRenderBug[],
): void {
    if (!fn.body) return
    if (bindings.valtioNamed.size === 0 && bindings.valtioNamespaces.size === 0) return

    const useSnapshotSet = new Set(['useSnapshot'])
    // Snapshot root bindings: direct `const snap = useSnapshot(...)` or destructured `const { items } = useSnapshot(...)`
    const snapshotRoots = new Set<string>()

    // Pass 1: collect snapshot bindings within the component's top-level body (not nested functions)
    const collectSnapshots = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

        if (ts.isVariableDeclaration(n) && n.initializer) {
            const init = unwrapExpr(n.initializer)
            if (
                ts.isCallExpression(init)
                && matchLibCall(init, bindings.valtioNamed, bindings.valtioNamespaces, useSnapshotSet)
            ) {
                collectBindingIdentifiers(n.name, snapshotRoots)
            }
            else if (snapshotRoots.size > 0) {
                // Local alias or destructuring of a snapshot or snapshot property:
                // `const items = snap.items`, `const { items } = snap`, `const s = snap`
                const chain = isDirectChainRootedAt(init, snapshotRoots)
                if (chain) {
                    collectBindingIdentifiers(n.name, snapshotRoots)
                }
            }
        }
        ts.forEachChild(n, collectSnapshots)
    }
    collectSnapshots(fn.body)

    if (snapshotRoots.size === 0) return

    // Pass 2: walk ENTIRE function body INCLUDING nested event handlers, effects, callbacks!
    const walkMutations = (n: ts.Node, activeRoots: ReadonlySet<string>) => {
        if (ts.isTypeNode(n)) return

        let nextRoots = activeRoots
        if (n !== fn.body && ts.isFunctionLike(n)) {
            const shadowed = collectFnDeclaredNames(n)
            if (shadowed.size > 0) {
                const filtered = new Set<string>()
                for (const r of activeRoots) {
                    if (!shadowed.has(r)) filtered.add(r)
                }
                if (filtered.size === 0) return
                nextRoots = filtered
            }
        }

        const reportMutation = (node: ts.Node, symbolText: string, opDesc: string) => {
            if (isSuppressedAtNode(bindings.sf, node, bindings.suppressions, bindings.lineOf)) return
            renderBugs.push({
                kind: 'valtio-snapshot-mutation',
                file: bindings.origFile,
                component: componentName,
                symbol: symbolText,
                line: bindings.lineOf(node.getStart(bindings.sf)),
                detail: `${opDesc} on frozen Valtio snapshot "${symbolText}" in ${componentName}. Snapshots returned by useSnapshot() are deeply frozen and read-only.`,
                fix: 'Mutate the source Valtio proxy directly instead of the frozen snapshot returned by useSnapshot().',
            })
        }

        // 1. Assignment to snapshot property/element: `snap.count = 1`, `snap.user.name += '!'`
        if (ts.isBinaryExpression(n) && isAssignmentOperator(n.operatorToken.kind)) {
            const chain = isDirectChainRootedAt(n.left, nextRoots)
            if (chain && chain.hasMemberAccess) {
                reportMutation(n, unwrapExpr(n.left).getText(bindings.sf).trim(), 'Direct property assignment')
            }
        }
        // 2. Prefix/postfix ++ / -- on snapshot property/element: `snap.count++`, `--snap.x`
        else if (
            (ts.isPrefixUnaryExpression(n)
                && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken))
            || (ts.isPostfixUnaryExpression(n)
                && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken))
        ) {
            const chain = isDirectChainRootedAt(n.operand, nextRoots)
            if (chain && chain.hasMemberAccess) {
                reportMutation(n, unwrapExpr(n.operand).getText(bindings.sf).trim(), 'In-place increment/decrement')
            }
        }
        // 3. `delete snap.foo`
        else if (ts.isDeleteExpression(n)) {
            const chain = isDirectChainRootedAt(n.expression, nextRoots)
            if (chain && chain.hasMemberAccess) {
                reportMutation(n, unwrapExpr(n.expression).getText(bindings.sf).trim(), 'Property deletion')
            }
        }
        // 4. Mutating Array/Set/Map methods on snapshot or nested snapshot property: `snap.items.push(...)`
        else if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && VALTIO_MUTATING_METHODS.has(callee.name.text)) {
                const chain = isDirectChainRootedAt(callee.expression, nextRoots)
                if (chain) {
                    const targetText = `${unwrapExpr(callee.expression).getText(bindings.sf).trim()}.${callee.name.text}`
                    reportMutation(n, targetText, `Mutating method .${callee.name.text}()`)
                }
            }
            // Also `Object.assign(snap, ...)` or `Object.assign(snap.user, ...)`
            else if (
                ts.isPropertyAccessExpression(callee)
                && ts.isIdentifier(callee.expression)
                && callee.expression.text === 'Object'
                && callee.name.text === 'assign'
                && n.arguments.length >= 2
            ) {
                const chain = isDirectChainRootedAt(n.arguments[0], nextRoots)
                if (chain) {
                    const targetText = unwrapExpr(n.arguments[0]).getText(bindings.sf).trim()
                    reportMutation(n, targetText, 'Object.assign() mutation')
                }
            }
        }

        ts.forEachChild(n, ch => walkMutations(ch, nextRoots))
    }

    walkMutations(fn.body, snapshotRoots)
}

// --- Valtio: subscribe / subscribeKey Inside useEffect Without Cleanup ---

function exprDirectlyReturnsNode(expr: ts.Expression, target: ts.Node): boolean {
    const u = unwrapExpr(expr)
    if (u === target) return true
    if (ts.isConditionalExpression(u)) {
        return exprDirectlyReturnsNode(u.whenTrue, target) || exprDirectlyReturnsNode(u.whenFalse, target)
    }
    if (ts.isBinaryExpression(u)) {
        const op = u.operatorToken.kind
        if (
            op === ts.SyntaxKind.AmpersandAmpersandToken
            || op === ts.SyntaxKind.BarBarToken
            || op === ts.SyntaxKind.QuestionQuestionToken
        ) {
            return exprDirectlyReturnsNode(u.left, target) || exprDirectlyReturnsNode(u.right, target)
        }
    }
    return false
}

function collectEffectReturnExpressions(effectCb: ts.ArrowFunction | ts.FunctionExpression): ts.Expression[] {
    if (!ts.isBlock(effectCb.body)) {
        return [effectCb.body]
    }
    const returns: ts.Expression[] = []
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== effectCb.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isReturnStatement(n) && n.expression) {
            returns.push(n.expression)
        }
        ts.forEachChild(n, walk)
    }
    walk(effectCb.body)
    return returns
}

function exprReferencesIdentifier(expr: ts.Expression, name: string): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found || ts.isTypeNode(n)) return
        if (ts.isIdentifier(n) && n.text === name && isIdentifierReferencePosition(n)) {
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function findCapturedUnsubTarget(subscribeCall: ts.CallExpression): string | null {
    let cur: ts.Node = subscribeCall
    while (
        cur.parent
        && (ts.isParenthesizedExpression(cur.parent)
            || ts.isAsExpression(cur.parent)
            || ts.isNonNullExpression(cur.parent))
    ) {
        cur = cur.parent
    }
    const parent = cur.parent
    if (!parent) return null

    // `const unsub = subscribe(...)`
    if (ts.isVariableDeclaration(parent) && parent.initializer === cur && ts.isIdentifier(parent.name)) {
        return parent.name.text
    }
    // `unsub = subscribe(...)`
    if (
        ts.isBinaryExpression(parent)
        && parent.right === cur
        && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && ts.isIdentifier(unwrapExpr(parent.left))
    ) {
        return (unwrapExpr(parent.left) as ts.Identifier).text
    }
    // `unsubs.push(subscribe(...))`
    if (
        ts.isCallExpression(parent)
        && ts.isPropertyAccessExpression(unwrapExpr(parent.expression))
        && (unwrapExpr(parent.expression) as ts.PropertyAccessExpression).name.text === 'push'
        && ts.isIdentifier(unwrapExpr((unwrapExpr(parent.expression) as ts.PropertyAccessExpression).expression))
    ) {
        return (unwrapExpr((unwrapExpr(parent.expression) as ts.PropertyAccessExpression).expression) as ts.Identifier).text
    }
    // `const unsubs = [subscribe(...)]`
    if (
        ts.isArrayLiteralExpression(parent)
        && parent.parent
        && ts.isVariableDeclaration(parent.parent)
        && ts.isIdentifier(parent.parent.name)
    ) {
        return parent.parent.name.text
    }
    return null
}

function checkValtioSubscribeNoCleanup(
    fn: FunctionNode,
    componentName: string,
    bindings: FileBindings,
    effectHazards: AtomEffectHazard[],
): void {
    if (!fn.body) return
    if (bindings.valtioNamed.size === 0 && bindings.valtioNamespaces.size === 0) return

    const walkEffects = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

        if (ts.isCallExpression(n) && n.arguments.length >= 1) {
            const effectName = getHookCallName(n)
            if (effectName === 'useEffect' || effectName === 'useLayoutEffect') {
                const cb = unwrapExpr(n.arguments[0])
                if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
                    const returnExprs = collectEffectReturnExpressions(cb)

                    const walkEffectBody = (node: ts.Node) => {
                        if (ts.isTypeNode(node)) return
                        if (node !== cb.body && (ts.isFunctionLike(node) || ts.isClassLike(node))) return

                        if (ts.isCallExpression(node)) {
                            const api = matchLibCall(
                                node,
                                bindings.valtioNamed,
                                bindings.valtioNamespaces,
                                VALTIO_SUBSCRIBE_APIS,
                            )
                            if (api) {
                                // Check 1: directly returned from the effect
                                const isReturnedDirectly = returnExprs.some(r => exprDirectlyReturnsNode(r, node))
                                if (!isReturnedDirectly) {
                                    // Check 2: captured in a variable/array that is referenced in a returned cleanup
                                    const capturedName = findCapturedUnsubTarget(node)
                                    const isCleanedUp = Boolean(
                                        capturedName
                                        && returnExprs.some(r => exprReferencesIdentifier(r, capturedName)),
                                    )
                                    if (
                                        !isCleanedUp
                                        && !isSuppressedAtNode(bindings.sf, node, bindings.suppressions, bindings.lineOf)
                                        && !isSuppressedAtNode(bindings.sf, n, bindings.suppressions, bindings.lineOf)
                                    ) {
                                        effectHazards.push({
                                            kind: 'valtio-subscribe-no-cleanup',
                                            file: bindings.origFile,
                                            component: componentName,
                                            symbol: api,
                                            line: bindings.lineOf(node.getStart(bindings.sf)),
                                            detail: `${api}() called inside ${effectName} in ${componentName} without returning or invoking its unsubscribe function in a cleanup callback.`,
                                            fix: `Return the unsubscribe function from ${effectName}: \`return ${api}(...)\` or capture it and call \`unsubscribe()\` in the cleanup callback.`,
                                        })
                                    }
                                }
                            }
                        }
                        ts.forEachChild(node, walkEffectBody)
                    }

                    walkEffectBody(cb.body)
                }
            }
        }

        ts.forEachChild(n, walkEffects)
    }

    walkEffects(fn.body)
}

// ---------------------------------------------------------------------------
// Per-File Function Walker
// ---------------------------------------------------------------------------

function analyzeComponentsAndHooksInFile(
    bindings: FileBindings,
    allProxies: ReadonlyMap<string, ValtioProxyDef>,
    getBindings: (nf: string) => FileBindings | null,
    renderBugs: AtomRenderBug[],
    memoLeaks: AtomMemoLeak[],
    effectHazards: AtomEffectHazard[],
): void {
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (
            ts.isFunctionDeclaration(n)
            || ts.isFunctionExpression(n)
            || ts.isArrowFunction(n)
            || ts.isMethodDeclaration(n)
        ) {
            const isComp = isReactComponentFn(n, bindings.sf)
            const isHook = !isComp && isCustomHookFn(n)
            if (isComp || isHook) {
                const ownerName = getFnOwnerName(n) ?? '<anonymous>'
                checkAtomInRender(n, ownerName, bindings, renderBugs)
                checkWriteOnlyStateHooks(n, ownerName, bindings, memoLeaks)
                checkValtioSnapshotMutation(n, ownerName, bindings, renderBugs)
                checkValtioSubscribeNoCleanup(n, ownerName, bindings, effectHazards)

                if (isComp) {
                    const proxyCtx = buildValtioProxyContextForComponent(n, bindings, allProxies, getBindings)
                    checkValtioRawProxyInRender(n, ownerName, bindings, proxyCtx, renderBugs)
                }
            }
        }
        ts.forEachChild(n, walk)
    }

    walk(bindings.sf)
}

// ---------------------------------------------------------------------------
// Public Entrypoint
// ---------------------------------------------------------------------------

function extractRawImportTargets(
    normFile: string,
    source: string,
    allNormFiles: ReadonlySet<string>,
): string[] {
    const targets: string[] = []
    IMPORT_SPEC_RE.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = IMPORT_SPEC_RE.exec(source)) !== null) {
        const resolved = resolveSpecifier(normFile, match[1], allNormFiles)
        if (resolved) targets.push(resolved)
    }
    return targets
}

export function analyzeAtomEcosystem(
    sources: ReadonlyMap<string, string>,
): EcosystemAtomFindings {
    const renderBugs: AtomRenderBug[] = []
    const memoLeaks: AtomMemoLeak[] = []
    const effectHazards: AtomEffectHazard[] = []
    const perfBugs: AtomPerfBug[] = []

    // Build normalized path index (skipping non-code and test files)
    const normToOrig = new Map<string, string>()
    const normToSource = new Map<string, string>()
    for (const [origFile, content] of sources) {
        const norm = normalizePath(origFile)
        if (!isCodeFile(norm) || isTestFile(norm)) continue
        normToOrig.set(norm, origFile)
        normToSource.set(norm, content)
    }

    const allNormFiles = new Set(normToSource.keys())
    if (allNormFiles.size === 0) {
        return { renderBugs, memoLeaks, effectHazards, perfBugs }
    }

    const bindingsCache = new Map<string, FileBindings>()
    const getBindings = (normFile: string): FileBindings | null => {
        const cached = bindingsCache.get(normFile)
        if (cached) return cached
        const content = normToSource.get(normFile)
        const origFile = normToOrig.get(normFile)
        if (content === undefined || origFile === undefined) return null
        const sf = getParsedSourceFile(origFile, content)
        const b = extractFileBindings(normFile, origFile, sf, allNormFiles)
        bindingsCache.set(normFile, b)
        return b
    }

    // Pass 1: Fast-path scan only files mentioning jotai, recoil, or valtio
    const primaryFiles: FileBindings[] = []
    const derivedAtoms = new Map<string, DerivedAtomDef>()
    const atomFamilies = new Map<string, AtomFamilyDef>()
    const recoilKeySites: RecoilKeySite[] = []
    const valtioProxies = new Map<string, ValtioProxyDef>()

    for (const [normFile, content] of normToSource) {
        if (!ATOM_LIB_MENTION_RE.test(content)) continue
        const b = getBindings(normFile)
        if (!b) continue
        const hasAnyAtomLib =
            b.jotaiNamed.size > 0 || b.jotaiNamespaces.size > 0
            || b.recoilNamed.size > 0 || b.recoilNamespaces.size > 0
            || b.valtioNamed.size > 0 || b.valtioNamespaces.size > 0
        if (!hasAnyAtomLib) continue

        primaryFiles.push(b)
        collectDerivedAtomsInFile(b, derivedAtoms)
        collectAtomFamiliesInFile(b, atomFamilies)
        collectRecoilKeySitesInFile(b, recoilKeySites)
        collectValtioProxiesInFile(b, valtioProxies)
    }

    if (primaryFiles.length === 0) {
        return { renderBugs, memoLeaks, effectHazards, perfBugs }
    }

    // Pass 2: Cross-file Jotai derived atom cycle detection
    renderBugs.push(...detectDerivedAtomCycles(derivedAtoms, getBindings))

    // Pass 3: Cross-file Recoil duplicate key detection
    renderBugs.push(...detectDuplicateRecoilKeys(recoilKeySites))

    // Pass 4: Jotai atomFamily eviction tracking (same-file + cross-file importers calling .remove / .setShouldRemove)
    if (atomFamilies.size > 0) {
        const hasExportedFamily = [...atomFamilies.values()].some(f => f.exported)
        const scannedForEviction = new Set<string>()

        for (const b of primaryFiles) {
            scannedForEviction.add(b.normFile)
            scanFileForFamilyEvictions(b, atomFamilies, getBindings)
        }

        if (hasExportedFamily) {
            for (const [normFile, content] of normToSource) {
                if (scannedForEviction.has(normFile)) continue
                if (!FAMILY_EVICTION_MENTION_RE.test(content)) continue
                const b = getBindings(normFile)
                if (!b) continue
                scanFileForFamilyEvictions(b, atomFamilies, getBindings)
            }
        }

        for (const fam of atomFamilies.values()) {
            if (!fam.hasEviction && !fam.suppressed) {
                perfBugs.push({
                    kind: 'atom-family-unbounded',
                    file: fam.origFile,
                    symbol: fam.displayName,
                    line: fam.line,
                    detail: `Jotai atomFamily "${fam.displayName}" has no .setShouldRemove() eviction policy or .remove() cleanup call anywhere in the scanned sources.`,
                    fix: 'Configure family.setShouldRemove(...) or call family.remove(param) on cleanup to prevent unbounded atom cache growth.',
                })
            }
        }
    }

    // Pass 5: Discover additional files that import exported Valtio proxies (even without importing `valtio`)
    const componentCheckFiles = new Map<string, FileBindings>()
    for (const b of primaryFiles) {
        componentCheckFiles.set(b.normFile, b)
    }

    const exportedProxyFiles = new Set<string>()
    for (const p of valtioProxies.values()) {
        if (p.exported) exportedProxyFiles.add(p.normFile)
    }

    if (exportedProxyFiles.size > 0) {
        // Expand through barrel re-export files (up to 3 hops)
        const proxyReachableFiles = new Set<string>(exportedProxyFiles)
        for (let hop = 0; hop < 3; hop++) {
            let added = false
            for (const [normFile, content] of normToSource) {
                if (proxyReachableFiles.has(normFile)) continue
                if (!content.includes('export')) continue
                const targets = extractRawImportTargets(normFile, content, allNormFiles)
                if (targets.some(t => proxyReachableFiles.has(t))) {
                    proxyReachableFiles.add(normFile)
                    added = true
                }
            }
            if (!added) break
        }

        // Parse any component file importing from a proxy-exporting or barrel file
        for (const [normFile, content] of normToSource) {
            if (componentCheckFiles.has(normFile)) continue
            if (!content.includes('import')) continue
            const targets = extractRawImportTargets(normFile, content, allNormFiles)
            if (targets.some(t => proxyReachableFiles.has(t))) {
                const b = getBindings(normFile)
                if (b) componentCheckFiles.set(normFile, b)
            }
        }
    }

    // Pass 6: Run component & hook diagnostics
    for (const b of componentCheckFiles.values()) {
        analyzeComponentsAndHooksInFile(b, valtioProxies, getBindings, renderBugs, memoLeaks, effectHazards)
    }

    // Deterministic sorting
    renderBugs.sort((a, b) =>
        a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind) || a.symbol.localeCompare(b.symbol),
    )
    memoLeaks.sort((a, b) =>
        a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind) || a.symbol.localeCompare(b.symbol),
    )
    effectHazards.sort((a, b) =>
        a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind) || a.symbol.localeCompare(b.symbol),
    )
    perfBugs.sort((a, b) =>
        a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind) || a.symbol.localeCompare(b.symbol),
    )

    return { renderBugs, memoLeaks, effectHazards, perfBugs }
}
