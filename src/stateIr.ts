// Unified State IR (Intermediate Representation) Engine.
//
// Normalizes state entities, read sites, write sites, derived dependency edges,
// and cross-library effect bridges across all major React state libraries into
// one canonical cross-file graph:
//   - jotai
//   - recoil
//   - valtio
//   - mobx
//   - redux (Redux / Redux Toolkit / Reselect)
//   - zustand (Zustand + plainStore / custom stores)
//   - tanstack-query
//   - swr
//
// Strictly gated per library with repo-wide fast regex checks and reachable-file
// selection (~0ms overhead when no state libraries are present). All AST parsing
// goes through `getParsedSourceFile` from `./astPool`.
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'

// ---------------------------------------------------------------------------
// Exported Types
// ---------------------------------------------------------------------------

export type StateLibrary =
    | 'zustand'
    | 'jotai'
    | 'recoil'
    | 'valtio'
    | 'mobx'
    | 'redux'
    | 'tanstack-query'
    | 'swr'

export interface StateEntity {
    id: string
    library: StateLibrary
    name: string
    file: string
    line: number
    exported: boolean
    isServerState: boolean
    isDerived: boolean
}

export type StateReadKind = 'subscribe' | 'read' | 'selector' | 'derived'
export type StateWriteKind = 'setter' | 'mutation' | 'dispatch' | 'invalidate' | 'action'
export type StateDerivedVia =
    | 'derived-atom'
    | 'recoil-selector'
    | 'mobx-computed'
    | 'reselect'
    | 'effect'
    | 'query-invalidation'

export interface StateReadSite {
    entityId: string
    file: string
    symbol: string
    line: number
    kind: StateReadKind
    fields?: string[]
    isWide?: boolean
}

export interface StateWriteSite {
    entityId: string
    file: string
    symbol: string
    line: number
    kind: StateWriteKind
    batched?: boolean
}

export interface StateDerivedEdge {
    fromEntityId: string
    toEntityId: string
    file: string
    line: number
    via: StateDerivedVia
}

export interface CrossLibraryCycle {
    entities: string[]
    names: string[]
    libraries: StateLibrary[]
    files: string[]
    vias: StateDerivedVia[]
    line: number
    file: string
    detail: string
    fix: string
}

export interface ScatteredWriterEntity {
    entityId: string
    library: StateLibrary
    name: string
    file: string
    line: number
    externalWriterFiles: string[]
    totalExternalWrites: number
}

export interface FileStateSurface {
    owned: StateEntity[]
    reads: Array<{ entity: StateEntity, site: StateReadSite, totalReaders: number, totalWriters: number }>
    writes: Array<{ entity: StateEntity, site: StateWriteSite, totalReaders: number, totalWriters: number }>
}

export interface StateIrReport {
    entities: StateEntity[]
    reads: StateReadSite[]
    writes: StateWriteSite[]
    derivedEdges: StateDerivedEdge[]
    librariesDetected: StateLibrary[]
    crossLibraryCycles: CrossLibraryCycle[]
    scatteredWriters: ScatteredWriterEntity[]
    writeOnlyEntities: StateEntity[]
    readOnlyEntities: StateEntity[]
}

// ---------------------------------------------------------------------------
// Constants & Fast Regex Gates
// ---------------------------------------------------------------------------

const CODE_FILE_RE = /\.[cm]?[jt]sx?$/i
const DTS_FILE_RE = /\.d\.[cm]?ts$/i
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i
const SUPPRESSION_COMMENT_RE = /\barchray-ok:/i
const IMPORT_SPEC_RE = /(?:from|import)\s*['"]([^'"]+)['"]/g

const LIB_FAST_GATES: Record<StateLibrary, RegExp> = {
    jotai: /['"]jotai(?:\/[^'"]*)?['"]/,
    recoil: /['"]recoil(?:\/[^'"]*)?['"]/,
    valtio: /['"](?:valtio(?:\/[^'"]*)?|derive-valtio)['"]/,
    mobx: /['"](?:mobx|mobx-react|mobx-react-lite)['"]/,
    redux: /['"](?:react-redux|@reduxjs\/toolkit(?:\/[^'"]*)?|redux|reselect)['"]/,
    zustand: /['"]zustand(?:\/[^'"]*)?['"]|\bplainStore\s*(?:<[^>]*>)?\s*\(/,
    'tanstack-query': /['"](?:@tanstack\/react-query|react-query)['"]/,
    swr: /['"]swr(?:\/[^'"]*)?['"]/,
}

const ALL_LIBRARIES: readonly StateLibrary[] = [
    'zustand',
    'jotai',
    'recoil',
    'valtio',
    'mobx',
    'redux',
    'tanstack-query',
    'swr',
]

const REDUX_CONSUMER_FAST_RE = /\b(?:useSelector|useDispatch|useAppSelector|useAppDispatch|createSelector|dispatch)\b/
const QUERY_CONSUMER_FAST_RE = /\b(?:invalidateQueries|setQueryData|setQueriesData|refetchQueries|resetQueries|removeQueries)\b/
const SWR_CONSUMER_FAST_RE = /\b(?:useSWR|useSWRImmutable|useSWRInfinite|useSWRMutation|useSWRConfig|mutate)\b/

const RESOLVE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs']

const JOTAI_CREATORS = new Set([
    'atom',
    'atomWithStorage',
    'atomWithReducer',
    'atomWithDefault',
    'atomWithReset',
    'atomFamily',
    'selectAtom',
    'splitAtom',
    'loadable',
    'focusAtom',
])

const JOTAI_WRAPPER_DERIVED = new Set(['selectAtom', 'splitAtom', 'loadable', 'focusAtom'])

const RECOIL_CREATORS = new Set(['atom', 'atomFamily', 'selector', 'selectorFamily'])

const VALTIO_PROXY_CREATORS = new Set(['proxy', 'proxyMap', 'proxySet'])

const ZUSTAND_CREATORS = new Set(['create', 'createStore', 'createWithEqualityFn'])
const ZUSTAND_MIDDLEWARES = new Set([
    'devtools',
    'persist',
    'immer',
    'subscribeWithSelector',
    'redux',
    'combine',
])

const TANSTACK_QUERY_HOOKS = new Set([
    'useQuery',
    'useSuspenseQuery',
    'useInfiniteQuery',
    'useSuspenseInfiniteQuery',
])

const QUERY_INVALIDATE_METHODS = new Set([
    'invalidateQueries',
    'setQueryData',
    'setQueriesData',
    'refetchQueries',
    'resetQueries',
    'removeQueries',
])

const MUTATING_COLLECTION_METHODS = new Set([
    'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin',
    'set', 'add', 'delete', 'clear', 'replace', 'remove', 'merge',
])

const ASSIGNMENT_OPS = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.EqualsToken,
    ts.SyntaxKind.PlusEqualsToken,
    ts.SyntaxKind.MinusEqualsToken,
    ts.SyntaxKind.AsteriskEqualsToken,
    ts.SyntaxKind.AsteriskAsteriskEqualsToken,
    ts.SyntaxKind.SlashEqualsToken,
    ts.SyntaxKind.PercentEqualsToken,
    ts.SyntaxKind.LessThanLessThanEqualsToken,
    ts.SyntaxKind.GreaterThanGreaterThanEqualsToken,
    ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken,
    ts.SyntaxKind.AmpersandEqualsToken,
    ts.SyntaxKind.BarEqualsToken,
    ts.SyntaxKind.CaretEqualsToken,
    ts.SyntaxKind.AmpersandAmpersandEqualsToken,
    ts.SyntaxKind.BarBarEqualsToken,
    ts.SyntaxKind.QuestionQuestionEqualsToken,
])

const HOC_WRAPPERS = new Set(['memo', 'forwardRef', 'observer', 'lazy'])
const ACTION_READ_EXCLUDED_PREFIX_RE = /^(?:get|is|has|select|compute|find|read|to)[A-Z]/
const SCATTERED_WRITER_MIN_EXTERNAL_FILES = 5

// ---------------------------------------------------------------------------
// Path, Suppression & AST Helpers
// ---------------------------------------------------------------------------

function normalizePath(filePath: string): string {
    let normalized = filePath.replace(/\\/g, '/')
    while (normalized.startsWith('./')) normalized = normalized.slice(2)
    return normalized
}

function isAnalyzableFile(normPath: string): boolean {
    if (!CODE_FILE_RE.test(normPath)) return false
    if (DTS_FILE_RE.test(normPath)) return false
    if (TEST_FILE_RE.test(normPath)) return false
    return true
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
    const clean = normalizePath(base)
    if (allNormFiles.has(clean)) return clean

    const jsSwapPairs: Array<[string, string[]]> = [
        ['.js', ['.ts', '.tsx', '.js', '.jsx']],
        ['.jsx', ['.tsx', '.jsx']],
        ['.mjs', ['.mts', '.mjs']],
        ['.cjs', ['.cts', '.cjs']],
    ]
    for (const [ext, replacements] of jsSwapPairs) {
        if (clean.endsWith(ext)) {
            const stem = clean.slice(0, -ext.length)
            for (const rep of replacements) {
                const cand = stem + rep
                if (allNormFiles.has(cand)) return cand
            }
        }
    }

    for (const ext of RESOLVE_EXTS) {
        if (allNormFiles.has(clean + ext)) return clean + ext
    }
    for (const ext of RESOLVE_EXTS) {
        if (allNormFiles.has(`${clean}/index${ext}`)) return `${clean}/index${ext}`
    }
    return null
}

function resolveSpecifier(
    fromNormFile: string,
    specifier: string,
    allNormFiles: ReadonlySet<string>,
): string | null {
    if (specifier.startsWith('.')) {
        return resolveCandidate(joinPosix(dirnamePosix(fromNormFile), specifier), allNormFiles)
    }
    if (specifier.startsWith('@/') || specifier.startsWith('~/')) {
        const rest = specifier.slice(2)
        return resolveCandidate(`src/${rest}`, allNormFiles) ?? resolveCandidate(rest, allNormFiles)
    }
    return null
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

function makeLineOf(sf: ts.SourceFile): (pos: number) => number {
    return (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return mods ? mods.some(m => m.kind === kind) : false
}

function getPropertyKeyName(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) {
        return name.text
    }
    return null
}

function getStaticString(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) {
        return u.text
    }
    return null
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
    const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, sf.languageVariant, sf.text)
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
                const stripped = rawLine
                    .replace(/\/\*[\s\S]*?\*\//g, '')
                    .replace(/\/\/.*$/, '')
                    .replace(/^\{|\}$/g, '')
                    .trim()
                if (stripped.length === 0) {
                    commentOnlyLines.add(ln)
                }
            }
        }
    }
    return { inlineLines, commentOnlyLines }
}

function isLineSuppressed(line: number, info: SuppressionInfo): boolean {
    if (info.inlineLines.size === 0) return false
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
            || ts.isExportAssignment(cur)
            || ts.isClassDeclaration(cur)
            || ts.isPropertyAssignment(cur)
        ) {
            const stmtLine = lineOf(cur.getStart(sf))
            if (isLineSuppressed(stmtLine, info)) return true
            if (
                ts.isVariableStatement(cur)
                || ts.isExpressionStatement(cur)
                || ts.isReturnStatement(cur)
                || ts.isExportAssignment(cur)
                || ts.isClassDeclaration(cur)
            ) {
                break
            }
        }
        if (ts.isBlock(cur) || ts.isFunctionLike(cur) || ts.isClassLike(cur)) break
        cur = cur.parent
    }
    return false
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

function isIdentifierReferencePosition(id: ts.Identifier): boolean {
    const parent = id.parent
    if (!parent) return false
    if (
        ts.isTypeNode(parent)
        || ts.isTypeParameterDeclaration(parent)
        || ts.isImportClause(parent)
        || ts.isImportSpecifier(parent)
        || ts.isNamespaceImport(parent)
        || ts.isExportSpecifier(parent)
    ) {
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

function getFunctionBody(node: ts.Node): ts.ConciseBody | undefined {
    if (
        ts.isFunctionDeclaration(node)
        || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node)
        || ts.isMethodDeclaration(node)
        || ts.isGetAccessorDeclaration(node)
        || ts.isSetAccessorDeclaration(node)
        || ts.isConstructorDeclaration(node)
    ) {
        return node.body
    }
    return undefined
}

function getCalleeIdentifier(call: ts.CallExpression): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return callee.text
    return null
}

function getPropertyChain(expr: ts.Expression): { root: string, props: string[], isThis: boolean, hasElementAccess: boolean } | null {
    const props: string[] = []
    let hasElementAccess = false
    let cur = unwrapExpr(expr)
    while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) {
        if (ts.isPropertyAccessExpression(cur)) {
            props.unshift(cur.name.text)
            cur = unwrapExpr(cur.expression)
        }
        else {
            hasElementAccess = true
            const arg = unwrapExpr(cur.argumentExpression)
            if (ts.isStringLiteral(arg) || ts.isNumericLiteral(arg)) {
                props.unshift(arg.text)
            }
            cur = unwrapExpr(cur.expression)
        }
    }
    if (cur.kind === ts.SyntaxKind.ThisKeyword) {
        return { root: 'this', props, isThis: true, hasElementAccess }
    }
    if (ts.isIdentifier(cur)) {
        return { root: cur.text, props, isThis: false, hasElementAccess }
    }
    return null
}

function getNamedOwnerOfFn(node: ts.Node): string | null {
    if (ts.isFunctionDeclaration(node)) {
        if (node.name) return node.name.text
        if (hasModifier(node, ts.SyntaxKind.DefaultKeyword)) return 'default'
        return null
    }
    if (ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node)) {
        const mname = getPropertyKeyName(node.name)
        if (!mname) return null
        if (ts.isClassLike(node.parent) && node.parent.name) {
            return `${node.parent.name.text}.${mname}`
        }
        return mname
    }
    if (ts.isFunctionExpression(node) && node.name) return node.name.text
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
        let cur: ts.Node | undefined = node.parent
        while (
            cur
            && (ts.isParenthesizedExpression(cur)
                || ts.isAsExpression(cur)
                || ts.isSatisfiesExpression(cur)
                || ts.isCallExpression(cur))
        ) {
            if (ts.isCallExpression(cur)) {
                const c = unwrapExpr(cur.expression)
                const cname = ts.isIdentifier(c)
                    ? c.text
                    : ts.isPropertyAccessExpression(c) ? c.name.text : ''
                if (!HOC_WRAPPERS.has(cname)) break
            }
            cur = cur.parent
        }
        if (cur && ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) {
            return cur.name.text
        }
        if (cur && ts.isPropertyDeclaration(cur) && ts.isIdentifier(cur.name)) {
            if (ts.isClassLike(cur.parent) && cur.parent.name) {
                return `${cur.parent.name.text}.${cur.name.text}`
            }
            return cur.name.text
        }
        if (cur && ts.isExportAssignment(cur)) return 'default'
    }
    return null
}

function getEnclosingSymbol(node: ts.Node): string {
    let outermostTopFn: string | null = null
    let nearestClassMethod: string | null = null
    let cur: ts.Node | undefined = node.parent
    while (cur && !ts.isSourceFile(cur)) {
        if (ts.isMethodDeclaration(cur) || ts.isGetAccessorDeclaration(cur) || ts.isSetAccessorDeclaration(cur)) {
            if (!nearestClassMethod) {
                const owner = getNamedOwnerOfFn(cur)
                if (owner) nearestClassMethod = owner
            }
        }
        else if (ts.isConstructorDeclaration(cur)) {
            if (!nearestClassMethod && ts.isClassLike(cur.parent) && cur.parent.name) {
                nearestClassMethod = `${cur.parent.name.text}.constructor`
            }
        }
        else if (ts.isFunctionDeclaration(cur) || ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) {
            const owner = getNamedOwnerOfFn(cur)
            if (owner) {
                // Keep walking up so nested handlers/effects inside a component attribute to the component
                outermostTopFn = owner
            }
        }
        cur = cur.parent
    }
    return nearestClassMethod ?? outermostTopFn ?? '<module>'
}

// ---------------------------------------------------------------------------
// Module Classification & Import Extraction
// ---------------------------------------------------------------------------

function classifyLibModule(spec: string): StateLibrary | 'react' | null {
    if (spec === 'react') return 'react'
    if (spec === 'jotai' || spec.startsWith('jotai/')) return 'jotai'
    if (spec === 'recoil' || spec.startsWith('recoil/')) return 'recoil'
    if (spec === 'valtio' || spec.startsWith('valtio/') || spec === 'derive-valtio') return 'valtio'
    if (spec === 'mobx' || spec === 'mobx-react' || spec === 'mobx-react-lite') return 'mobx'
    if (
        spec === 'react-redux'
        || spec === 'redux'
        || spec === 'reselect'
        || spec === '@reduxjs/toolkit'
        || spec.startsWith('@reduxjs/toolkit/')
    ) {
        return 'redux'
    }
    if (spec === 'zustand' || spec.startsWith('zustand/')) return 'zustand'
    if (spec === '@tanstack/react-query' || spec === 'react-query') return 'tanstack-query'
    if (spec === 'swr' || spec.startsWith('swr/')) return 'swr'
    return null
}

interface LibImportBindings {
    // localName -> { lib, importedName, sourceSpec }
    named: Map<string, { lib: StateLibrary | 'react', imported: string, sourceSpec: string }>
    // localName -> { lib, sourceSpec }
    namespaces: Map<string, { lib: StateLibrary | 'react', sourceSpec: string }>
    // localName -> { lib, sourceSpec }
    defaults: Map<string, { lib: StateLibrary | 'react', sourceSpec: string }>
}

interface LocalImportBinding {
    resolvedFile: string
    importedName: string // 'default', '*', or named export
}

interface ReExportEntry {
    resolvedFile: string
    exportedName: string // '*' for export * from
    importedName: string // '*' for export * from or namespace
}

interface ParsedFileContext {
    normFile: string
    sf: ts.SourceFile
    lineOf: (pos: number) => number
    suppressions: SuppressionInfo
    libImports: LibImportBindings
    localImports: Map<string, LocalImportBinding>
    localExports: Map<string, string[]> // localName -> exportedNames[]
    exportedToLocal: Map<string, string> // exportedName -> localName
    reExports: ReExportEntry[]
}

function parseFileContext(
    normFile: string,
    content: string,
    allNormFiles: ReadonlySet<string>,
): ParsedFileContext {
    const sf = getParsedSourceFile(normFile, content)
    const lineOf = makeLineOf(sf)
    const suppressions = collectSuppressionInfo(sf)

    const libImports: LibImportBindings = {
        named: new Map(),
        namespaces: new Map(),
        defaults: new Map(),
    }
    const localImports = new Map<string, LocalImportBinding>()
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
            const lib = classifyLibModule(spec)

            if (lib) {
                if (clause.name) {
                    libImports.defaults.set(clause.name.text, { lib, sourceSpec: spec })
                }
                if (clause.namedBindings) {
                    if (ts.isNamespaceImport(clause.namedBindings)) {
                        libImports.namespaces.set(clause.namedBindings.name.text, { lib, sourceSpec: spec })
                    }
                    else if (ts.isNamedImports(clause.namedBindings)) {
                        for (const el of clause.namedBindings.elements) {
                            if (el.isTypeOnly) continue
                            const orig = el.propertyName ? el.propertyName.text : el.name.text
                            libImports.named.set(el.name.text, { lib, imported: orig, sourceSpec: spec })
                        }
                    }
                }
            }
            else {
                const resolvedFile = resolveSpecifier(normFile, spec, allNormFiles)
                if (resolvedFile) {
                    if (clause.name) {
                        localImports.set(clause.name.text, { resolvedFile, importedName: 'default' })
                    }
                    if (clause.namedBindings) {
                        if (ts.isNamespaceImport(clause.namedBindings)) {
                            localImports.set(clause.namedBindings.name.text, { resolvedFile, importedName: '*' })
                        }
                        else if (ts.isNamedImports(clause.namedBindings)) {
                            for (const el of clause.namedBindings.elements) {
                                if (el.isTypeOnly) continue
                                const orig = el.propertyName ? el.propertyName.text : el.name.text
                                localImports.set(el.name.text, { resolvedFile, importedName: orig })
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
                    reExports.push({ resolvedFile, exportedName: '*', importedName: '*' })
                }
                else if (ts.isNamedExports(stmt.exportClause)) {
                    for (const el of stmt.exportClause.elements) {
                        if (el.isTypeOnly) continue
                        const orig = el.propertyName ? el.propertyName.text : el.name.text
                        reExports.push({ resolvedFile, exportedName: el.name.text, importedName: orig })
                    }
                }
                else if (ts.isNamespaceExport(stmt.exportClause)) {
                    reExports.push({ resolvedFile, exportedName: stmt.exportClause.name.text, importedName: '*' })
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
        else if (ts.isVariableStatement(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
            for (const decl of stmt.declarationList.declarations) {
                const names = new Set<string>()
                collectBindingIdentifiers(decl.name, names)
                for (const n of names) addExport(n, n)
            }
        }
        else if (ts.isClassDeclaration(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
            const isDefault = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword)
            if (stmt.name) {
                addExport(stmt.name.text, isDefault ? 'default' : stmt.name.text)
                if (isDefault) addExport(stmt.name.text, stmt.name.text)
            }
            else if (isDefault) {
                addExport('__default__', 'default')
            }
        }
        else if (ts.isFunctionDeclaration(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
            const isDefault = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword)
            if (stmt.name) {
                addExport(stmt.name.text, isDefault ? 'default' : stmt.name.text)
                if (isDefault) addExport(stmt.name.text, stmt.name.text)
            }
            else if (isDefault) {
                addExport('__default__', 'default')
            }
        }
    }

    return {
        normFile,
        sf,
        lineOf,
        suppressions,
        libImports,
        localImports,
        localExports,
        exportedToLocal,
        reExports,
    }
}

function matchLibCallee(
    expr: ts.Expression,
    ctx: ParsedFileContext,
    targetLib: StateLibrary | 'react',
    shadowed: ReadonlySet<string>,
): { imported: string, sourceSpec: string } | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        if (shadowed.has(u.text)) return null
        const named = ctx.libImports.named.get(u.text)
        if (named && named.lib === targetLib) {
            return { imported: named.imported, sourceSpec: named.sourceSpec }
        }
        const def = ctx.libImports.defaults.get(u.text)
        if (def && def.lib === targetLib) {
            return { imported: 'default', sourceSpec: def.sourceSpec }
        }
        // React hooks can be called directly if imported via JSX/React or global React
        if (targetLib === 'react' && (u.text === 'useEffect' || u.text === 'useLayoutEffect')) {
            // Only accept unimported useEffect/useLayoutEffect if not shadowed by a local or non-react import
            if (!ctx.localImports.has(u.text) && !ctx.libImports.named.has(u.text)) {
                return { imported: u.text, sourceSpec: 'react' }
            }
        }
        return null
    }
    if (ts.isPropertyAccessExpression(u)) {
        const recv = unwrapExpr(u.expression)
        if (ts.isIdentifier(recv) && !shadowed.has(recv.text)) {
            const ns = ctx.libImports.namespaces.get(recv.text)
            if (ns && ns.lib === targetLib) {
                return { imported: u.name.text, sourceSpec: ns.sourceSpec }
            }
            const def = ctx.libImports.defaults.get(recv.text)
            if (def && def.lib === targetLib) {
                return { imported: u.name.text, sourceSpec: def.sourceSpec }
            }
            if (targetLib === 'react' && recv.text === 'React' && !ctx.localImports.has('React')) {
                return { imported: u.name.text, sourceSpec: 'react' }
            }
        }
    }
    return null
}

function isEffectCall(call: ts.CallExpression, ctx: ParsedFileContext, shadowed: ReadonlySet<string>): boolean {
    const m = matchLibCallee(call.expression, ctx, 'react', shadowed)
    return m !== null && (m.imported === 'useEffect' || m.imported === 'useLayoutEffect')
}

// ---------------------------------------------------------------------------
// Internal Metadata Types (Phase 1 -> Phase 2 -> Phase 3)
// ---------------------------------------------------------------------------

interface StoreMeta {
    entityId: string
    library: StateLibrary
    actionNames: Set<string>
    dataFields: Set<string>
    hasInternalMutators: boolean
    // MobX class specific
    mobxMutatingMethods?: Set<string>
    mobxReadOnlyMethods?: Set<string>
    mobxGetterNames?: Set<string>
    // Redux slice specific
    reduxSliceName?: string
    reduxSliceVarName?: string
    // Valtio proxy specific
    valtioMethodNames?: Set<string>
}

interface ReduxSelectorDef {
    sliceReads: Map<string, Set<string>> // sliceName -> fields
    entityId?: string // if created via createSelector
}

interface QueryKeyConst {
    rootKey: string
    isArray: boolean
}

interface InternalDerivedEdge extends StateDerivedEdge {
    suppressed: boolean
}

interface InternalWriteSite extends StateWriteSite {
    isDefinitionInternal?: boolean
    suppressed?: boolean
}

interface GlobalRegistry {
    files: Map<string, ParsedFileContext>
    activeLibs: Set<StateLibrary>
    // entityId -> StateEntity
    entities: Map<string, StateEntity>
    // entityId -> suppressed at declaration
    suppressedEntities: Set<string>
    // entityId -> StoreMeta
    storeMeta: Map<string, StoreMeta>
    // (normFile + '\0' + localName) -> StateLibrary (1-hop exported state factory wrappers)
    factoryWrappers: Map<string, StateLibrary>
    // (normFile + '\0' + localName) -> entityId (for entities, singleton instances, contexts, store hooks)
    symbolToEntity: Map<string, string>
    // (normFile + '\0' + localName) -> entityId (for Redux action creators & thunks)
    symbolToReduxActionEntity: Map<string, string>
    // (normFile + '\0' + localName) -> entityId (for Redux slice variable e.g. cartSlice)
    symbolToReduxSliceVar: Map<string, string>
    // (normFile + '\0' + localName) -> 'useSelector' | 'useDispatch' (custom typed RTK hooks)
    symbolToReduxHookAlias: Map<string, 'useSelector' | 'useDispatch'>
    // sliceName (or store key alias) -> entityId
    reduxSliceByName: Map<string, string>
    // (normFile + '\0' + localName) -> ReduxSelectorDef
    reduxSelectors: Map<string, ReduxSelectorDef>
    // (normFile + '\0' + localName) -> entityId (MobX store hook returning a store)
    symbolToMobxHookEntity: Map<string, string>
    // (normFile + '\0' + localName) -> entityId (MobX context holding a store)
    symbolToMobxContextEntity: Map<string, string>
    // (normFile + '\0' + localName) -> true (MobX class name -> entityId is in symbolToEntity)
    mobxClassEntities: Set<string>
    // (normFile + '\0' + localName) -> QueryKeyConst (static query/SWR key constants & queryOptions)
    staticKeyConsts: Map<string, QueryKeyConst>
    // (normFile + '\0' + localName) -> true (TanStack QueryClient instances)
    queryClientSymbols: Set<string>
    // (normFile + '\0' + localName) -> true (Jotai store instances from createStore/getDefaultStore)
    jotaiStoreSymbols: Set<string>
    // Server entities whose file/line already came from a real query/SWR read hook (not just invalidation)
    serverEntityHasDefSite: Set<string>
    // Collected facts
    reads: StateReadSite[]
    writes: InternalWriteSite[]
    derivedEdges: InternalDerivedEdge[]
}

function symKey(normFile: string, localName: string): string {
    return `${normFile}\0${localName}`
}

// ---------------------------------------------------------------------------
// Cross-File Symbol Resolution
// ---------------------------------------------------------------------------

function resolveExportTarget(
    normFile: string,
    exportName: string,
    files: ReadonlyMap<string, ParsedFileContext>,
    visited: Set<string> = new Set(),
): { file: string, localName: string } | null {
    const visitKey = `${normFile}\0${exportName}`
    if (visited.has(visitKey)) return null
    visited.add(visitKey)

    const ctx = files.get(normFile)
    if (!ctx) return null

    const localName = ctx.exportedToLocal.get(exportName)
    if (localName !== undefined) {
        // Check if this localName was itself imported from another file and re-exported
        const imp = ctx.localImports.get(localName)
        if (imp && imp.importedName !== '*') {
            const upstream = resolveExportTarget(imp.resolvedFile, imp.importedName, files, visited)
            if (upstream) return upstream
        }
        return { file: normFile, localName }
    }

    for (const re of ctx.reExports) {
        if (re.exportedName === exportName && re.importedName !== '*') {
            const res = resolveExportTarget(re.resolvedFile, re.importedName, files, visited)
            if (res) return res
        }
        else if (re.exportedName === '*' && re.importedName === '*') {
            const res = resolveExportTarget(re.resolvedFile, exportName, files, visited)
            if (res) return res
        }
    }
    return null
}

function resolveLocalOrImportedSymbol(
    ctx: ParsedFileContext,
    localName: string,
    files: ReadonlyMap<string, ParsedFileContext>,
    shadowed?: ReadonlySet<string>,
): { file: string, localName: string } | null {
    if (shadowed?.has(localName)) return null
    const imp = ctx.localImports.get(localName)
    if (imp) {
        if (imp.importedName === '*') return null
        return resolveExportTarget(imp.resolvedFile, imp.importedName, files)
    }
    return { file: ctx.normFile, localName }
}

function resolveExprToSymbol(
    expr: ts.Expression,
    ctx: ParsedFileContext,
    files: ReadonlyMap<string, ParsedFileContext>,
    shadowed?: ReadonlySet<string>,
): { file: string, localName: string } | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        return resolveLocalOrImportedSymbol(ctx, u.text, files, shadowed)
    }
    if (ts.isPropertyAccessExpression(u)) {
        const recv = unwrapExpr(u.expression)
        if (ts.isIdentifier(recv) && !shadowed?.has(recv.text)) {
            const imp = ctx.localImports.get(recv.text)
            if (imp && imp.importedName === '*') {
                return resolveExportTarget(imp.resolvedFile, u.name.text, files)
            }
        }
    }
    return null
}

function resolveAtomOrFamilyExpr(
    expr: ts.Expression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed?: ReadonlySet<string>,
): string | null {
    const u = unwrapExpr(expr)
    const direct = resolveExprToSymbol(u, ctx, reg.files, shadowed)
    if (direct) {
        const id = reg.symbolToEntity.get(symKey(direct.file, direct.localName))
        if (id) return id
    }
    // Unwrap atomFamily(param) / selectorFamily(param)
    if (ts.isCallExpression(u)) {
        const calleeSym = resolveExprToSymbol(u.expression, ctx, reg.files, shadowed)
        if (calleeSym) {
            const id = reg.symbolToEntity.get(symKey(calleeSym.file, calleeSym.localName))
            if (id) return id
        }
    }
    return null
}

// ---------------------------------------------------------------------------
// Query / SWR Key Extraction Helpers
// ---------------------------------------------------------------------------

function extractStaticKeyFromExpr(
    expr: ts.Expression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed?: ReadonlySet<string>,
): QueryKeyConst | null {
    const u = unwrapExpr(expr)

    const str = getStaticString(u)
    if (str !== null && str.length > 0) {
        return { rootKey: str, isArray: false }
    }

    if (ts.isArrayLiteralExpression(u) && u.elements.length > 0) {
        const first = u.elements[0]
        if (ts.isSpreadElement(first)) {
            const resolved = extractStaticKeyFromExpr(first.expression, ctx, reg, shadowed)
            if (resolved) return { rootKey: resolved.rootKey, isArray: true }
            return null
        }
        const firstStr = getStaticString(first)
        if (firstStr !== null && firstStr.length > 0) {
            return { rootKey: firstStr, isArray: true }
        }
        const resolvedFirst = extractStaticKeyFromExpr(first, ctx, reg, shadowed)
        if (resolvedFirst) return { rootKey: resolvedFirst.rootKey, isArray: true }
        return null
    }

    // Conditional SWR key: `ready ? '/api/users' : null` or `ready && '/api/users'`
    if (ts.isConditionalExpression(u)) {
        const whenTrue = unwrapExpr(u.whenTrue)
        const whenFalse = unwrapExpr(u.whenFalse)
        const isNullish = (e: ts.Expression) =>
            e.kind === ts.SyntaxKind.NullKeyword
            || e.kind === ts.SyntaxKind.FalseKeyword
            || (ts.isIdentifier(e) && e.text === 'undefined')
        if (isNullish(whenFalse)) return extractStaticKeyFromExpr(whenTrue, ctx, reg, shadowed)
        if (isNullish(whenTrue)) return extractStaticKeyFromExpr(whenFalse, ctx, reg, shadowed)
        return null
    }
    if (ts.isBinaryExpression(u) && u.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
        return extractStaticKeyFromExpr(u.right, ctx, reg, shadowed)
    }

    // Resolve constant identifier or key factory call
    const sym = resolveExprToSymbol(u, ctx, reg.files, shadowed)
    if (sym) {
        const found = reg.staticKeyConsts.get(symKey(sym.file, sym.localName))
        if (found) return found
    }
    if (ts.isCallExpression(u)) {
        const calleeSym = resolveExprToSymbol(u.expression, ctx, reg.files, shadowed)
        if (calleeSym) {
            const found = reg.staticKeyConsts.get(symKey(calleeSym.file, calleeSym.localName))
            if (found) return found
        }
        // e.g. userKeys.detail(id)
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            const objSym = resolveExprToSymbol(callee.expression, ctx, reg.files, shadowed)
            if (objSym) {
                const found = reg.staticKeyConsts.get(symKey(objSym.file, `${objSym.localName}.${callee.name.text}`))
                if (found) return found
            }
        }
    }
    if (ts.isPropertyAccessExpression(u)) {
        const objSym = resolveExprToSymbol(u.expression, ctx, reg.files, shadowed)
        if (objSym) {
            const found = reg.staticKeyConsts.get(symKey(objSym.file, `${objSym.localName}.${u.name.text}`))
            if (found) return found
        }
    }

    return null
}

function extractQueryKeyFromOptionsObj(
    obj: ts.ObjectLiteralExpression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed?: ReadonlySet<string>,
): QueryKeyConst | null {
    for (const prop of obj.properties) {
        if (ts.isPropertyAssignment(prop)) {
            const keyName = getPropertyKeyName(prop.name)
            if (keyName === 'queryKey') {
                return extractStaticKeyFromExpr(prop.initializer, ctx, reg, shadowed)
            }
        }
        else if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === 'queryKey') {
            return extractStaticKeyFromExpr(prop.name, ctx, reg, shadowed)
        }
    }
    return null
}

function getOrCreateServerEntity(
    reg: GlobalRegistry,
    library: 'tanstack-query' | 'swr',
    keyConst: QueryKeyConst,
    file: string,
    line: number,
    isQueryDefSite: boolean,
): StateEntity {
    const id = library === 'tanstack-query'
        ? `query:${keyConst.rootKey}`
        : `swr:${keyConst.rootKey}`
    const existing = reg.entities.get(id)
    if (existing) {
        if (isQueryDefSite && !reg.serverEntityHasDefSite.has(id)) {
            existing.file = file
            existing.line = line
            reg.serverEntityHasDefSite.add(id)
        }
        return existing
    }
    if (isQueryDefSite) {
        reg.serverEntityHasDefSite.add(id)
    }
    const name = library === 'tanstack-query' || keyConst.isArray
        ? `['${keyConst.rootKey}']`
        : keyConst.rootKey
    const entity: StateEntity = {
        id,
        library,
        name,
        file,
        line,
        exported: false,
        isServerState: true,
        isDerived: false,
    }
    reg.entities.set(id, entity)
    return entity
}

// ---------------------------------------------------------------------------
// Zustand Creator Inspection Helpers
// ---------------------------------------------------------------------------

function unwrapZustandCall(expr: ts.Expression, ctx: ParsedFileContext): {
    creatorKind: 'zustand' | 'plainStore'
    innerArg: ts.Expression | null
    callNode: ts.CallExpression
} | null {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return null

    // Handle curried `create<State>()(creator)` or `createStore<State>()(creator)`
    const callee = unwrapExpr(u.expression)
    if (ts.isCallExpression(callee)) {
        const m = matchLibCallee(callee.expression, ctx, 'zustand', new Set())
        if (m && ZUSTAND_CREATORS.has(m.imported)) {
            return { creatorKind: 'zustand', innerArg: u.arguments[0] ?? null, callNode: u }
        }
    }

    const m = matchLibCallee(u.expression, ctx, 'zustand', new Set())
    if (m && ZUSTAND_CREATORS.has(m.imported)) {
        return { creatorKind: 'zustand', innerArg: u.arguments[0] ?? null, callNode: u }
    }

    // plainStore(...)
    if (ts.isIdentifier(callee) && callee.text === 'plainStore') {
        return { creatorKind: 'plainStore', innerArg: u.arguments[0] ?? null, callNode: u }
    }
    return null
}

function extractZustandStoreFields(expr: ts.Expression | null): {
    actionNames: Set<string>
    dataFields: Set<string>
    hasInternalMutators: boolean
} {
    const actionNames = new Set<string>()
    const dataFields = new Set<string>()
    let hasInternalMutators = false
    if (!expr) return { actionNames, dataFields, hasInternalMutators }

    const inspectObject = (obj: ts.ObjectLiteralExpression, allActions = false) => {
        for (const prop of obj.properties) {
            if (ts.isMethodDeclaration(prop)) {
                const pname = getPropertyKeyName(prop.name)
                if (pname) {
                    actionNames.add(pname)
                    hasInternalMutators = true
                }
            }
            else if (ts.isPropertyAssignment(prop)) {
                const pname = getPropertyKeyName(prop.name)
                if (!pname) continue
                const init = unwrapExpr(prop.initializer)
                if (allActions || ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    actionNames.add(pname)
                    hasInternalMutators = true
                }
                else {
                    dataFields.add(pname)
                }
            }
            else if (ts.isShorthandPropertyAssignment(prop)) {
                if (allActions) {
                    actionNames.add(prop.name.text)
                    hasInternalMutators = true
                }
                else {
                    dataFields.add(prop.name.text)
                }
            }
        }
    }

    const unwrapMiddleware = (node: ts.Expression): void => {
        const u = unwrapExpr(node)
        if (ts.isCallExpression(u)) {
            const c = unwrapExpr(u.expression)
            const cname = ts.isIdentifier(c)
                ? c.text
                : ts.isPropertyAccessExpression(c) ? c.name.text : ''
            if (cname === 'combine' && u.arguments.length >= 2) {
                const initObj = unwrapExpr(u.arguments[0])
                if (ts.isObjectLiteralExpression(initObj)) inspectObject(initObj)
                unwrapMiddleware(u.arguments[1])
                return
            }
            if (ZUSTAND_MIDDLEWARES.has(cname) && u.arguments.length >= 1) {
                unwrapMiddleware(u.arguments[0])
                return
            }
        }
        if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
            if (!ts.isBlock(u.body)) {
                const bodyExpr = unwrapExpr(u.body)
                if (ts.isObjectLiteralExpression(bodyExpr)) inspectObject(bodyExpr)
            }
            else {
                for (const stmt of u.body.statements) {
                    if (ts.isReturnStatement(stmt) && stmt.expression) {
                        const ret = unwrapExpr(stmt.expression)
                        if (ts.isObjectLiteralExpression(ret)) inspectObject(ret)
                    }
                }
            }
        }
        else if (ts.isObjectLiteralExpression(u)) {
            inspectObject(u)
        }
    }

    unwrapMiddleware(expr)
    return { actionNames, dataFields, hasInternalMutators }
}

function extractSelectorFields(fnExpr: ts.Expression): { fields: string[], isIdentity: boolean } {
    const u = unwrapExpr(fnExpr)
    if (!ts.isArrowFunction(u) && !ts.isFunctionExpression(u)) {
        return { fields: [], isIdentity: false }
    }
    if (u.parameters.length === 0) return { fields: [], isIdentity: false }
    const firstParam = u.parameters[0].name
    const fields = new Set<string>()

    if (ts.isObjectBindingPattern(firstParam)) {
        for (const el of firstParam.elements) {
            const pname = el.propertyName
                ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : null)
                : (ts.isIdentifier(el.name) ? el.name.text : null)
            if (pname) fields.add(pname)
        }
        return { fields: [...fields], isIdentity: false }
    }
    if (!ts.isIdentifier(firstParam)) return { fields: [], isIdentity: false }

    const paramName = firstParam.text
    if (!ts.isBlock(u.body)) {
        const bodyU = unwrapExpr(u.body)
        if (ts.isIdentifier(bodyU) && bodyU.text === paramName) {
            return { fields: [], isIdentity: true }
        }
    }
    else {
        const stmts = u.body.statements
        if (stmts.length === 1 && ts.isReturnStatement(stmts[0]) && stmts[0].expression) {
            const retU = unwrapExpr(stmts[0].expression)
            if (ts.isIdentifier(retU) && retU.text === paramName) {
                return { fields: [], isIdentity: true }
            }
        }
    }

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== u.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isPropertyAccessExpression(n)) {
            const recv = unwrapExpr(n.expression)
            if (ts.isIdentifier(recv) && recv.text === paramName) {
                fields.add(n.name.text)
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(u.body)
    return { fields: [...fields], isIdentity: false }
}

function extractReduxSliceReadsFromSelectorFn(fnExpr: ts.Expression): Map<string, Set<string>> {
    const result = new Map<string, Set<string>>()
    const u = unwrapExpr(fnExpr)
    if (!ts.isArrowFunction(u) && !ts.isFunctionExpression(u)) return result
    if (u.parameters.length === 0) return result
    const firstParam = u.parameters[0].name

    if (ts.isObjectBindingPattern(firstParam)) {
        for (const el of firstParam.elements) {
            const pname = el.propertyName
                ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : null)
                : (ts.isIdentifier(el.name) ? el.name.text : null)
            if (pname) {
                if (!result.has(pname)) result.set(pname, new Set())
            }
        }
        return result
    }
    if (!ts.isIdentifier(firstParam)) return result
    const paramName = firstParam.text

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== u.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isPropertyAccessExpression(n)) {
            const chain = getPropertyChain(n)
            if (chain && !chain.isThis && chain.root === paramName && chain.props.length >= 1) {
                const sliceName = chain.props[0]
                let fields = result.get(sliceName)
                if (!fields) {
                    fields = new Set()
                    result.set(sliceName, fields)
                }
                if (chain.props.length >= 2) {
                    fields.add(chain.props[1])
                }
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(u.body)
    return result
}

// ---------------------------------------------------------------------------
// MobX Class Inspection Helper
// ---------------------------------------------------------------------------

function inspectMobxClass(
    cls: ts.ClassDeclaration | ts.ClassExpression,
    ctx: ParsedFileContext,
): {
    mutatingMethods: Set<string>
    readOnlyMethods: Set<string>
    getterNames: Set<string>
    hasInternalMutators: boolean
} | null {
    let isMobx = false
    const mutatingMethods = new Set<string>()
    const readOnlyMethods = new Set<string>()
    const getterNames = new Set<string>()

    for (const member of cls.members) {
        if (ts.canHaveDecorators(member)) {
            const decs = ts.getDecorators(member)
            if (decs) {
                for (const dec of decs) {
                    const expr = unwrapExpr(dec.expression)
                    const target = ts.isCallExpression(expr) ? unwrapExpr(expr.expression) : expr
                    const m = matchLibCallee(target, ctx, 'mobx', new Set())
                    if (m && (m.imported === 'observable' || m.imported === 'computed' || m.imported === 'action')) {
                        isMobx = true
                    }
                }
            }
        }

        if (ts.isConstructorDeclaration(member) && member.body) {
            const walkCtor = (n: ts.Node) => {
                if (n !== member.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
                if (ts.isCallExpression(n) && n.arguments.length >= 1) {
                    const m = matchLibCallee(n.expression, ctx, 'mobx', new Set())
                    if (m && (m.imported === 'makeAutoObservable' || m.imported === 'makeObservable')) {
                        const first = unwrapExpr(n.arguments[0])
                        if (first.kind === ts.SyntaxKind.ThisKeyword) {
                            isMobx = true
                        }
                    }
                }
                ts.forEachChild(n, walkCtor)
            }
            walkCtor(member.body)
        }
    }

    if (!isMobx) return null

    for (const member of cls.members) {
        if (ts.isGetAccessorDeclaration(member)) {
            const gname = getPropertyKeyName(member.name)
            if (gname) getterNames.add(gname)
        }
        else if (ts.isMethodDeclaration(member) && member.body) {
            const mname = getPropertyKeyName(member.name)
            if (!mname) continue
            let mutatesThis = false
            const walkMethod = (n: ts.Node) => {
                if (mutatesThis || ts.isTypeNode(n)) return
                if (ts.isBinaryExpression(n) && ASSIGNMENT_OPS.has(n.operatorToken.kind)) {
                    const ch = getPropertyChain(n.left)
                    if (ch && ch.isThis && ch.props.length > 0) mutatesThis = true
                }
                else if (
                    (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
                    && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
                ) {
                    const ch = getPropertyChain(n.operand)
                    if (ch && ch.isThis && ch.props.length > 0) mutatesThis = true
                }
                else if (ts.isDeleteExpression(n)) {
                    const ch = getPropertyChain(n.expression)
                    if (ch && ch.isThis && ch.props.length > 0) mutatesThis = true
                }
                else if (ts.isCallExpression(n)) {
                    const callee = unwrapExpr(n.expression)
                    if (ts.isPropertyAccessExpression(callee) && MUTATING_COLLECTION_METHODS.has(callee.name.text)) {
                        const ch = getPropertyChain(callee.expression)
                        if (ch && ch.isThis && ch.props.length > 0) mutatesThis = true
                    }
                }
                ts.forEachChild(n, walkMethod)
            }
            walkMethod(member.body)
            if (mutatesThis) mutatingMethods.add(mname)
            else readOnlyMethods.add(mname)
        }
        else if (ts.isPropertyDeclaration(member) && member.initializer) {
            const pname = getPropertyKeyName(member.name)
            const init = unwrapExpr(member.initializer)
            if (pname && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
                mutatingMethods.add(pname)
            }
        }
    }

    return {
        mutatingMethods,
        readOnlyMethods,
        getterNames,
        hasInternalMutators: mutatingMethods.size > 0,
    }
}

function resolveLocalObjectLiteral(
    sf: ts.SourceFile,
    expr: ts.Expression,
): { obj: ts.ObjectLiteralExpression, aliasName?: string } | null {
    const u = unwrapExpr(expr)
    if (ts.isObjectLiteralExpression(u)) {
        return { obj: u }
    }
    if (ts.isIdentifier(u)) {
        for (const stmt of sf.statements) {
            if (!ts.isVariableStatement(stmt)) continue
            for (const decl of stmt.declarationList.declarations) {
                if (ts.isIdentifier(decl.name) && decl.name.text === u.text && decl.initializer) {
                    const init = unwrapExpr(decl.initializer)
                    if (ts.isObjectLiteralExpression(init)) {
                        return { obj: init, aliasName: u.text }
                    }
                    return null
                }
            }
        }
    }
    return null
}

function inspectMobxObjectLiteral(
    obj: ts.ObjectLiteralExpression,
    selfNames?: ReadonlySet<string>,
): {
    mutatingMethods: Set<string>
    readOnlyMethods: Set<string>
    getterNames: Set<string>
    dataFields: Set<string>
    hasInternalMutators: boolean
    isPureDerived: boolean
} {
    const mutatingMethods = new Set<string>()
    const readOnlyMethods = new Set<string>()
    const getterNames = new Set<string>()
    const dataFields = new Set<string>()
    let hasSetters = false
    let hasSpread = false

    const isSelfTarget = (ch: { root: string, props: string[], isThis: boolean, hasElementAccess: boolean } | null): boolean => {
        if (!ch) return false
        if (ch.props.length === 0 && !ch.hasElementAccess) return false
        return ch.isThis || (selfNames ? selfNames.has(ch.root) : false)
    }

    const fnMutatesThis = (body: ts.ConciseBody): boolean => {
        let mutatesThis = false
        const walkMethod = (n: ts.Node) => {
            if (mutatesThis || ts.isTypeNode(n)) return
            if (ts.isBinaryExpression(n) && ASSIGNMENT_OPS.has(n.operatorToken.kind)) {
                if (isSelfTarget(getPropertyChain(n.left))) mutatesThis = true
            }
            else if (
                (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
                && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
            ) {
                if (isSelfTarget(getPropertyChain(n.operand))) mutatesThis = true
            }
            else if (ts.isDeleteExpression(n)) {
                if (isSelfTarget(getPropertyChain(n.expression))) mutatesThis = true
            }
            else if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                if (ts.isPropertyAccessExpression(callee)) {
                    if (MUTATING_COLLECTION_METHODS.has(callee.name.text)) {
                        if (isSelfTarget(getPropertyChain(callee.expression))) mutatesThis = true
                    }
                    else if (
                        callee.name.text === 'assign'
                        && ts.isIdentifier(unwrapExpr(callee.expression))
                        && (unwrapExpr(callee.expression) as ts.Identifier).text === 'Object'
                        && n.arguments.length >= 1
                    ) {
                        const ch = getPropertyChain(n.arguments[0])
                        if (ch && (ch.isThis || (selfNames ? selfNames.has(ch.root) : false))) {
                            mutatesThis = true
                        }
                    }
                }
            }
            ts.forEachChild(n, walkMethod)
        }
        walkMethod(body)
        return mutatesThis
    }

    for (const prop of obj.properties) {
        if (ts.isGetAccessorDeclaration(prop)) {
            const gname = getPropertyKeyName(prop.name)
            if (gname) getterNames.add(gname)
        }
        else if (ts.isSetAccessorDeclaration(prop)) {
            hasSetters = true
        }
        else if (ts.isSpreadAssignment(prop)) {
            hasSpread = true
        }
        else if (ts.isMethodDeclaration(prop) && prop.body) {
            const mname = getPropertyKeyName(prop.name)
            if (!mname) continue
            if (fnMutatesThis(prop.body)) mutatingMethods.add(mname)
            else readOnlyMethods.add(mname)
        }
        else if (ts.isPropertyAssignment(prop)) {
            const pname = getPropertyKeyName(prop.name)
            if (!pname) continue
            const init = unwrapExpr(prop.initializer)
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                if (fnMutatesThis(init.body)) mutatingMethods.add(pname)
                else readOnlyMethods.add(pname)
            }
            else {
                dataFields.add(pname)
            }
        }
        else if (ts.isShorthandPropertyAssignment(prop)) {
            dataFields.add(prop.name.text)
        }
    }

    return {
        mutatingMethods,
        readOnlyMethods,
        getterNames,
        dataFields,
        hasInternalMutators: mutatingMethods.size > 0 || hasSetters,
        isPureDerived: !hasSpread && !hasSetters && dataFields.size === 0 && mutatingMethods.size === 0 && getterNames.size > 0,
    }
}

function detectStateCreatorCallInFn(
    fn: ts.FunctionLikeDeclarationBase,
    ctx: ParsedFileContext,
): StateLibrary | null {
    if (!fn.body) return null

    const matchStateCreatorCall = (call: ts.CallExpression): StateLibrary | null => {
        // MobX: makeAutoObservable, makeObservable, observable, observable.*
        const mm = matchLibCallee(call.expression, ctx, 'mobx', new Set())
        if (mm && (mm.imported === 'makeAutoObservable' || mm.imported === 'makeObservable' || mm.imported === 'observable')) {
            return 'mobx'
        }
        const uCallee = unwrapExpr(call.expression)
        if (ts.isPropertyAccessExpression(uCallee)) {
            const innerM = matchLibCallee(uCallee.expression, ctx, 'mobx', new Set())
            if (innerM && innerM.imported === 'observable') return 'mobx'
        }

        // Zustand: create, createStore, createWithEqualityFn (direct or curried)
        const zm = matchLibCallee(call.expression, ctx, 'zustand', new Set())
        if (zm && ZUSTAND_CREATORS.has(zm.imported)) return 'zustand'

        // Jotai: atom, atomFamily, atomWithStorage, etc.
        const jm = matchLibCallee(call.expression, ctx, 'jotai', new Set())
        if (jm && JOTAI_CREATORS.has(jm.imported)) return 'jotai'

        // Recoil: atom, atomFamily, selector, selectorFamily
        const rm = matchLibCallee(call.expression, ctx, 'recoil', new Set())
        if (rm && RECOIL_CREATORS.has(rm.imported)) return 'recoil'

        // Valtio: proxy, proxyMap, proxySet
        const vm = matchLibCallee(call.expression, ctx, 'valtio', new Set())
        if (vm && VALTIO_PROXY_CREATORS.has(vm.imported)) return 'valtio'

        // Redux Toolkit: configureStore, createSlice
        const rdm = matchLibCallee(call.expression, ctx, 'redux', new Set())
        if (rdm && (rdm.imported === 'configureStore' || rdm.imported === 'createSlice')) return 'redux'

        return null
    }

    let matchedLib: StateLibrary | null = null
    let hasReturnValue = !ts.isBlock(fn.body)
    let hasJsx = false

    const walk = (n: ts.Node, allowReturnedFn: boolean) => {
        if (hasJsx) return
        if (ts.isTypeNode(n)) return
        if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n) || ts.isJsxFragment(n)) {
            hasJsx = true
            return
        }
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) {
            // Allow 1-level curried factory arrows like `() => (init) => create<T>()(init)`
            if (allowReturnedFn && (ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && n.body) {
                walk(n.body, false)
            }
            return
        }
        if (ts.isReturnStatement(n) && n.expression) {
            hasReturnValue = true
            const retU = unwrapExpr(n.expression)
            if (allowReturnedFn && (ts.isArrowFunction(retU) || ts.isFunctionExpression(retU)) && retU.body) {
                walk(retU.body, false)
                return
            }
        }
        if (ts.isCallExpression(n) && !matchedLib) {
            const lib = matchStateCreatorCall(n)
            if (lib) matchedLib = lib
        }
        ts.forEachChild(n, ch => walk(ch, allowReturnedFn))
    }

    // Concise arrow returning a curried arrow: `export const make = <T>() => (fn) => create<T>()(fn)`
    if (!ts.isBlock(fn.body)) {
        const bodyU = unwrapExpr(fn.body)
        if ((ts.isArrowFunction(bodyU) || ts.isFunctionExpression(bodyU)) && bodyU.body) {
            walk(bodyU.body, false)
        }
        else {
            walk(fn.body, true)
        }
    }
    else {
        walk(fn.body, true)
    }

    if (hasJsx || !hasReturnValue) return null
    return matchedLib
}

function discoverFactoryWrappers(reg: GlobalRegistry): void {
    const FACTORY_LIBS = new Set<StateLibrary>(['mobx', 'zustand', 'jotai', 'recoil', 'valtio', 'redux'])

    for (const ctx of reg.files.values()) {
        // Fast check: only scan files that directly import a supported state library
        let importsFactoryLib = false
        for (const item of ctx.libImports.named.values()) {
            if (item.lib !== 'react' && FACTORY_LIBS.has(item.lib)) {
                importsFactoryLib = true
                break
            }
        }
        if (!importsFactoryLib) {
            for (const item of ctx.libImports.namespaces.values()) {
                if (item.lib !== 'react' && FACTORY_LIBS.has(item.lib)) {
                    importsFactoryLib = true
                    break
                }
            }
        }
        if (!importsFactoryLib) {
            for (const item of ctx.libImports.defaults.values()) {
                if (item.lib !== 'react' && FACTORY_LIBS.has(item.lib)) {
                    importsFactoryLib = true
                    break
                }
            }
        }
        if (!importsFactoryLib) continue

        const isExportedLocal = (name: string) => (ctx.localExports.get(name)?.length ?? 0) > 0

        for (const stmt of ctx.sf.statements) {
            if (ts.isFunctionDeclaration(stmt)) {
                const localName = stmt.name?.text ?? (hasModifier(stmt, ts.SyntaxKind.DefaultKeyword) ? '__default__' : null)
                if (!localName) continue
                const exported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword) || isExportedLocal(localName)
                if (!exported) continue
                const lib = detectStateCreatorCallInFn(stmt, ctx)
                if (lib) {
                    reg.factoryWrappers.set(symKey(ctx.normFile, localName), lib)
                }
            }
            else if (ts.isVariableStatement(stmt)) {
                const stmtExported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword)
                for (const decl of stmt.declarationList.declarations) {
                    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                    const localName = decl.name.text
                    if (!stmtExported && !isExportedLocal(localName)) continue
                    const init = unwrapExpr(decl.initializer)
                    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                        const lib = detectStateCreatorCallInFn(init, ctx)
                        if (lib) {
                            reg.factoryWrappers.set(symKey(ctx.normFile, localName), lib)
                        }
                    }
                }
            }
            else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
                const expr = unwrapExpr(stmt.expression)
                if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
                    const lib = detectStateCreatorCallInFn(expr, ctx)
                    if (lib) {
                        reg.factoryWrappers.set(symKey(ctx.normFile, '__default__'), lib)
                    }
                }
            }
        }
    }
}

function classUsesPlainStore(cls: ts.ClassDeclaration): boolean {
    for (const member of cls.members) {
        if (ts.isConstructorDeclaration(member) && member.body) {
            let found = false
            const walk = (n: ts.Node) => {
                if (found || (n !== member.body && (ts.isFunctionLike(n) || ts.isClassLike(n)))) return
                if (ts.isCallExpression(n) && n.arguments.length >= 1) {
                    const c = unwrapExpr(n.expression)
                    if (ts.isIdentifier(c) && c.text === 'plainStore') {
                        const first = unwrapExpr(n.arguments[0])
                        if (first.kind === ts.SyntaxKind.ThisKeyword) found = true
                    }
                }
                ts.forEachChild(n, walk)
            }
            walk(member.body)
            if (found) return true
        }
    }
    return false
}

// ---------------------------------------------------------------------------
// Phase 0: Fast Repo-Wide Library Gating & Reachable File Selection
// ---------------------------------------------------------------------------

function selectFilesToParse(
    analyzableFiles: Map<string, string>,
): { activeLibs: Set<StateLibrary>, selectedFiles: Set<string> } {
    const activeLibs = new Set<StateLibrary>()
    const seedFiles = new Set<string>()

    for (const [normFile, content] of analyzableFiles) {
        let matched = false
        for (const lib of ALL_LIBRARIES) {
            if (LIB_FAST_GATES[lib].test(content)) {
                activeLibs.add(lib)
                matched = true
            }
        }
        if (matched) seedFiles.add(normFile)
    }

    if (activeLibs.size === 0) {
        return { activeLibs, selectedFiles: new Set() }
    }

    const allNormSet = new Set(analyzableFiles.keys())

    // Additional consumer seeds for libraries whose consumers might not directly import the package
    for (const [normFile, content] of analyzableFiles) {
        if (seedFiles.has(normFile)) continue
        if (activeLibs.has('redux') && REDUX_CONSUMER_FAST_RE.test(content)) {
            seedFiles.add(normFile)
        }
        else if (activeLibs.has('tanstack-query') && QUERY_CONSUMER_FAST_RE.test(content)) {
            seedFiles.add(normFile)
        }
        else if (activeLibs.has('swr') && SWR_CONSUMER_FAST_RE.test(content)) {
            seedFiles.add(normFile)
        }
    }

    // Build reverse local import graph via cheap regex scan to pull in cross-file consumers & re-export barrels
    const reverseImports = new Map<string, string[]>()
    for (const [normFile, content] of analyzableFiles) {
        IMPORT_SPEC_RE.lastIndex = 0
        let match: RegExpExecArray | null
        while ((match = IMPORT_SPEC_RE.exec(content)) !== null) {
            const spec = match[1]
            if (!spec.startsWith('.') && !spec.startsWith('@/') && !spec.startsWith('~/')) continue
            const target = resolveSpecifier(normFile, spec, allNormSet)
            if (!target) continue
            let importers = reverseImports.get(target)
            if (!importers) {
                importers = []
                reverseImports.set(target, importers)
            }
            importers.push(normFile)
        }
    }

    // BFS from seed files along reverse imports so consumers of exported stores/atoms/barrels are parsed
    const selectedFiles = new Set<string>(seedFiles)
    const queue = [...seedFiles]
    while (queue.length > 0) {
        const cur = queue.pop()!
        const importers = reverseImports.get(cur)
        if (!importers) continue
        for (const imp of importers) {
            if (!selectedFiles.has(imp)) {
                selectedFiles.add(imp)
                queue.push(imp)
            }
        }
    }

    return { activeLibs, selectedFiles }
}

// ---------------------------------------------------------------------------
// Phase 1: Entity & Export Discovery
// ---------------------------------------------------------------------------

function registerEntity(
    reg: GlobalRegistry,
    ctx: ParsedFileContext,
    localName: string,
    entity: StateEntity,
    declNode: ts.Node,
    meta?: StoreMeta,
): void {
    reg.entities.set(entity.id, entity)
    reg.symbolToEntity.set(symKey(ctx.normFile, localName), entity.id)
    if (isSuppressedAtNode(ctx.sf, declNode, ctx.suppressions, ctx.lineOf)) {
        reg.suppressedEntities.add(entity.id)
    }
    if (meta) {
        reg.storeMeta.set(entity.id, meta)
    }
}

function discoverFileEntities(ctx: ParsedFileContext, reg: GlobalRegistry): void {
    const { normFile, sf, lineOf } = ctx
    const isExportedLocal = (name: string) => (ctx.localExports.get(name)?.length ?? 0) > 0

    // Pass 1A: Top-level declarations (entities, slices, classes, selectors, key constants)
    for (const stmt of sf.statements) {
        // Class declarations (MobX / plainStore)
        if (ts.isClassDeclaration(stmt) && stmt.name) {
            const clsName = stmt.name.text
            const exported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword) || isExportedLocal(clsName)
            const line = lineOf(stmt.getStart(sf))

            if (reg.activeLibs.has('mobx')) {
                const mobxInfo = inspectMobxClass(stmt, ctx)
                if (mobxInfo) {
                    const id = `mobx:${normFile}::${clsName}`
                    reg.mobxClassEntities.add(id)
                    registerEntity(
                        reg,
                        ctx,
                        clsName,
                        {
                            id,
                            library: 'mobx',
                            name: clsName,
                            file: normFile,
                            line,
                            exported,
                            isServerState: false,
                            isDerived: false,
                        },
                        stmt,
                        {
                            entityId: id,
                            library: 'mobx',
                            actionNames: mobxInfo.mutatingMethods,
                            dataFields: new Set(),
                            hasInternalMutators: mobxInfo.hasInternalMutators,
                            mobxMutatingMethods: mobxInfo.mutatingMethods,
                            mobxReadOnlyMethods: mobxInfo.readOnlyMethods,
                            mobxGetterNames: mobxInfo.getterNames,
                        },
                    )
                    continue
                }
            }

            if (reg.activeLibs.has('zustand') && classUsesPlainStore(stmt)) {
                const id = `zustand:${normFile}::${clsName}`
                registerEntity(
                    reg,
                    ctx,
                    clsName,
                    {
                        id,
                        library: 'zustand',
                        name: clsName,
                        file: normFile,
                        line,
                        exported,
                        isServerState: false,
                        isDerived: false,
                    },
                    stmt,
                    {
                        entityId: id,
                        library: 'zustand',
                        actionNames: new Set(),
                        dataFields: new Set(),
                        hasInternalMutators: true,
                    },
                )
            }
            continue
        }

        if (!ts.isVariableStatement(stmt)) continue
        const stmtExported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword)

        for (const decl of stmt.declarationList.declarations) {
            if (!decl.initializer) continue
            const init = unwrapExpr(decl.initializer)
            const line = lineOf(decl.getStart(sf))

            // Handle Redux action destructuring: `export const { addItem } = cartSlice.actions`
            if (
                reg.activeLibs.has('redux')
                && ts.isObjectBindingPattern(decl.name)
                && ts.isPropertyAccessExpression(init)
                && init.name.text === 'actions'
            ) {
                const sliceRecv = unwrapExpr(init.expression)
                if (ts.isIdentifier(sliceRecv)) {
                    const sliceEntityId = reg.symbolToReduxSliceVar.get(symKey(normFile, sliceRecv.text))
                    if (sliceEntityId) {
                        const entity = reg.entities.get(sliceEntityId)
                        if (entity && stmtExported) entity.exported = true
                        for (const el of decl.name.elements) {
                            if (ts.isIdentifier(el.name)) {
                                reg.symbolToReduxActionEntity.set(symKey(normFile, el.name.text), sliceEntityId)
                            }
                        }
                    }
                }
                continue
            }

            if (!ts.isIdentifier(decl.name)) continue
            const varName = decl.name.text
            const exported = stmtExported || isExportedLocal(varName)

            // 1. Jotai entities
            if (reg.activeLibs.has('jotai') && ts.isCallExpression(init)) {
                const jm = matchLibCallee(init.expression, ctx, 'jotai', new Set())
                if (jm && JOTAI_CREATORS.has(jm.imported)) {
                    let isDerived = false
                    if (jm.imported === 'atom') {
                        const first = init.arguments[0] ? unwrapExpr(init.arguments[0]) : null
                        if (
                            first
                            && (ts.isArrowFunction(first)
                                || ts.isFunctionExpression(first)
                                || (first.kind === ts.SyntaxKind.NullKeyword && init.arguments.length >= 2))
                        ) {
                            isDerived = true
                        }
                    }
                    else if (jm.imported === 'atomWithDefault' || JOTAI_WRAPPER_DERIVED.has(jm.imported)) {
                        isDerived = true
                    }
                    else if (jm.imported === 'atomFamily' && init.arguments[0]) {
                        const fn = unwrapExpr(init.arguments[0])
                        if ((ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && !ts.isBlock(fn.body)) {
                            const ret = unwrapExpr(fn.body)
                            if (ts.isCallExpression(ret)) {
                                const rm = matchLibCallee(ret.expression, ctx, 'jotai', new Set())
                                const first = ret.arguments[0] ? unwrapExpr(ret.arguments[0]) : null
                                if (rm?.imported === 'atom' && first && (ts.isArrowFunction(first) || ts.isFunctionExpression(first))) {
                                    isDerived = true
                                }
                            }
                        }
                    }
                    const id = `jotai:${normFile}::${varName}`
                    registerEntity(reg, ctx, varName, {
                        id,
                        library: 'jotai',
                        name: varName,
                        file: normFile,
                        line,
                        exported,
                        isServerState: false,
                        isDerived,
                    }, decl)
                    continue
                }
                if (jm && (jm.imported === 'createStore' || jm.imported === 'getDefaultStore')) {
                    reg.jotaiStoreSymbols.add(symKey(normFile, varName))
                    continue
                }
            }

            // 2. Recoil entities
            if (reg.activeLibs.has('recoil') && ts.isCallExpression(init)) {
                const rm = matchLibCallee(init.expression, ctx, 'recoil', new Set())
                if (rm && RECOIL_CREATORS.has(rm.imported)) {
                    const isDerived = rm.imported === 'selector' || rm.imported === 'selectorFamily'
                    const id = `recoil:${normFile}::${varName}`
                    registerEntity(reg, ctx, varName, {
                        id,
                        library: 'recoil',
                        name: varName,
                        file: normFile,
                        line,
                        exported,
                        isServerState: false,
                        isDerived,
                    }, decl)
                    continue
                }
            }

            // 3. Valtio entities
            if (reg.activeLibs.has('valtio') && ts.isCallExpression(init)) {
                const vm = matchLibCallee(init.expression, ctx, 'valtio', new Set())
                if (vm && (VALTIO_PROXY_CREATORS.has(vm.imported) || vm.imported === 'derive')) {
                    const isDerived = vm.imported === 'derive'
                    const valtioMethodNames = new Set<string>()
                    if (!isDerived && init.arguments[0]) {
                        const resolvedObj = resolveLocalObjectLiteral(sf, init.arguments[0])
                        if (resolvedObj) {
                            for (const prop of resolvedObj.obj.properties) {
                                if (ts.isMethodDeclaration(prop)) {
                                    const pname = getPropertyKeyName(prop.name)
                                    if (pname) valtioMethodNames.add(pname)
                                }
                                else if (ts.isPropertyAssignment(prop)) {
                                    const pname = getPropertyKeyName(prop.name)
                                    const pinit = unwrapExpr(prop.initializer)
                                    if (pname && (ts.isArrowFunction(pinit) || ts.isFunctionExpression(pinit))) {
                                        valtioMethodNames.add(pname)
                                    }
                                }
                            }
                        }
                    }
                    const id = `valtio:${normFile}::${varName}`
                    registerEntity(
                        reg,
                        ctx,
                        varName,
                        {
                            id,
                            library: 'valtio',
                            name: varName,
                            file: normFile,
                            line,
                            exported,
                            isServerState: false,
                            isDerived,
                        },
                        decl,
                        {
                            entityId: id,
                            library: 'valtio',
                            actionNames: valtioMethodNames,
                            dataFields: new Set(),
                            hasInternalMutators: false,
                            valtioMethodNames,
                        },
                    )
                    continue
                }
            }

            // 4. MobX standalone observable(...) / makeAutoObservable(...) / makeObservable(...)
            if (reg.activeLibs.has('mobx') && ts.isCallExpression(init)) {
                let isObs = false
                const mm = matchLibCallee(init.expression, ctx, 'mobx', new Set())
                if (mm && (mm.imported === 'observable' || mm.imported === 'makeAutoObservable' || mm.imported === 'makeObservable')) {
                    isObs = true
                }
                if (!isObs && ts.isPropertyAccessExpression(unwrapExpr(init.expression))) {
                    const pa = unwrapExpr(init.expression) as ts.PropertyAccessExpression
                    const innerM = matchLibCallee(pa.expression, ctx, 'mobx', new Set())
                    if (innerM && innerM.imported === 'observable') isObs = true
                }
                if (isObs) {
                    const id = `mobx:${normFile}::${varName}`
                    const resolvedObj = init.arguments[0] ? resolveLocalObjectLiteral(sf, init.arguments[0]) : null
                    const selfNames = new Set<string>([varName, ...(resolvedObj?.aliasName ? [resolvedObj.aliasName] : [])])
                    const objInfo = resolvedObj ? inspectMobxObjectLiteral(resolvedObj.obj, selfNames) : null
                    registerEntity(
                        reg,
                        ctx,
                        varName,
                        {
                            id,
                            library: 'mobx',
                            name: varName,
                            file: normFile,
                            line,
                            exported,
                            isServerState: false,
                            isDerived: Boolean(objInfo?.isPureDerived),
                        },
                        decl,
                        {
                            entityId: id,
                            library: 'mobx',
                            actionNames: objInfo?.mutatingMethods ?? new Set(),
                            dataFields: objInfo?.dataFields ?? new Set(),
                            hasInternalMutators: objInfo?.hasInternalMutators ?? false,
                            ...(objInfo ? {
                                mobxMutatingMethods: objInfo.mutatingMethods,
                                mobxReadOnlyMethods: objInfo.readOnlyMethods,
                                mobxGetterNames: objInfo.getterNames,
                            } : {}),
                        },
                    )
                    if (resolvedObj?.aliasName && !reg.symbolToEntity.has(symKey(normFile, resolvedObj.aliasName))) {
                        reg.symbolToEntity.set(symKey(normFile, resolvedObj.aliasName), id)
                    }
                    continue
                }
            }

            // 5. Redux createSlice / createSelector / createAsyncThunk / typed hooks
            if (reg.activeLibs.has('redux')) {
                if (ts.isCallExpression(init)) {
                    const rdm = matchLibCallee(init.expression, ctx, 'redux', new Set())
                    if (rdm && rdm.imported === 'createSlice' && init.arguments[0]) {
                        const cfg = unwrapExpr(init.arguments[0])
                        if (ts.isObjectLiteralExpression(cfg)) {
                            let sliceName = varName
                            let hasReducers = false
                            for (const prop of cfg.properties) {
                                if (!ts.isPropertyAssignment(prop)) continue
                                const pname = getPropertyKeyName(prop.name)
                                if (pname === 'name') {
                                    const s = getStaticString(prop.initializer)
                                    if (s) sliceName = s
                                }
                                else if (pname === 'reducers') {
                                    const redObj = unwrapExpr(prop.initializer)
                                    if (ts.isObjectLiteralExpression(redObj) && redObj.properties.length > 0) {
                                        hasReducers = true
                                    }
                                    else if (ts.isArrowFunction(redObj) || ts.isFunctionExpression(redObj)) {
                                        hasReducers = true
                                    }
                                }
                                else if (pname === 'extraReducers') {
                                    hasReducers = true
                                }
                            }
                            const id = `redux:${normFile}::${sliceName}`
                            reg.reduxSliceByName.set(sliceName, id)
                            reg.symbolToReduxSliceVar.set(symKey(normFile, varName), id)
                            registerEntity(
                                reg,
                                ctx,
                                varName,
                                {
                                    id,
                                    library: 'redux',
                                    name: sliceName,
                                    file: normFile,
                                    line,
                                    exported,
                                    isServerState: false,
                                    isDerived: false,
                                },
                                decl,
                                {
                                    entityId: id,
                                    library: 'redux',
                                    actionNames: new Set(),
                                    dataFields: new Set(),
                                    hasInternalMutators: hasReducers,
                                    reduxSliceName: sliceName,
                                    reduxSliceVarName: varName,
                                },
                            )
                            continue
                        }
                    }

                    if (rdm && rdm.imported === 'createSelector') {
                        const id = `redux:${normFile}::${varName}`
                        registerEntity(reg, ctx, varName, {
                            id,
                            library: 'redux',
                            name: varName,
                            file: normFile,
                            line,
                            exported,
                            isServerState: false,
                            isDerived: true,
                        }, decl)
                        reg.reduxSelectors.set(symKey(normFile, varName), {
                            sliceReads: new Map(),
                            entityId: id,
                        })
                        continue
                    }

                    // useSelector.withTypes() / useDispatch.withTypes()
                    const callee = unwrapExpr(init.expression)
                    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'withTypes') {
                        const hookM = matchLibCallee(callee.expression, ctx, 'redux', new Set())
                        if (hookM && (hookM.imported === 'useSelector' || hookM.imported === 'useDispatch')) {
                            reg.symbolToReduxHookAlias.set(symKey(normFile, varName), hookM.imported)
                            continue
                        }
                    }
                }

                // `export const useAppSelector: TypedUseSelectorHook<RootState> = useSelector`
                if (ts.isIdentifier(init)) {
                    const hookM = matchLibCallee(init, ctx, 'redux', new Set())
                    if (hookM && (hookM.imported === 'useSelector' || hookM.imported === 'useDispatch')) {
                        reg.symbolToReduxHookAlias.set(symKey(normFile, varName), hookM.imported)
                        continue
                    }
                }

                // `export const useAppDispatch = () => useDispatch<AppDispatch>()`
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    if (!ts.isBlock(init.body)) {
                        const ret = unwrapExpr(init.body)
                        if (ts.isCallExpression(ret)) {
                            const hookM = matchLibCallee(ret.expression, ctx, 'redux', new Set())
                            if (hookM && hookM.imported === 'useDispatch') {
                                reg.symbolToReduxHookAlias.set(symKey(normFile, varName), 'useDispatch')
                                continue
                            }
                        }
                    }
                    // Plain Redux selector function: `export const selectCartItems = (s: RootState) => s.cart.items`
                    const sliceReads = extractReduxSliceReadsFromSelectorFn(init)
                    if (sliceReads.size > 0) {
                        reg.reduxSelectors.set(symKey(normFile, varName), { sliceReads })
                    }
                }

                // `export const addItem = cartSlice.actions.addItem`
                if (
                    ts.isPropertyAccessExpression(init)
                    && ts.isPropertyAccessExpression(unwrapExpr(init.expression))
                ) {
                    const inner = unwrapExpr(init.expression) as ts.PropertyAccessExpression
                    if (inner.name.text === 'actions' && ts.isIdentifier(unwrapExpr(inner.expression))) {
                        const sliceVar = (unwrapExpr(inner.expression) as ts.Identifier).text
                        const sliceEntityId = reg.symbolToReduxSliceVar.get(symKey(normFile, sliceVar))
                        if (sliceEntityId) {
                            const entity = reg.entities.get(sliceEntityId)
                            if (entity && exported) entity.exported = true
                            reg.symbolToReduxActionEntity.set(symKey(normFile, varName), sliceEntityId)
                            continue
                        }
                    }
                }
            }

            // 6. Zustand / plainStore entities
            if (reg.activeLibs.has('zustand')) {
                const zu = unwrapZustandCall(init, ctx)
                if (zu) {
                    const fields = extractZustandStoreFields(zu.innerArg)
                    const id = `zustand:${normFile}::${varName}`
                    registerEntity(
                        reg,
                        ctx,
                        varName,
                        {
                            id,
                            library: 'zustand',
                            name: varName,
                            file: normFile,
                            line,
                            exported,
                            isServerState: false,
                            isDerived: false,
                        },
                        decl,
                        {
                            entityId: id,
                            library: 'zustand',
                            actionNames: fields.actionNames,
                            dataFields: fields.dataFields,
                            hasInternalMutators: fields.hasInternalMutators,
                        },
                    )
                    continue
                }
            }

            // 6B. 1-hop state factory wrapper calls (e.g. `export const chatStore = create({ ... })` wrapping `makeAutoObservable`)
            if (reg.factoryWrappers.size > 0 && ts.isCallExpression(init)) {
                let factoryLib: StateLibrary | undefined
                const directSym = resolveExprToSymbol(init.expression, ctx, reg.files)
                if (directSym) {
                    factoryLib = reg.factoryWrappers.get(symKey(directSym.file, directSym.localName))
                }
                if (!factoryLib) {
                    const innerCallee = unwrapExpr(init.expression)
                    if (ts.isCallExpression(innerCallee)) {
                        const curriedSym = resolveExprToSymbol(innerCallee.expression, ctx, reg.files)
                        if (curriedSym) {
                            factoryLib = reg.factoryWrappers.get(symKey(curriedSym.file, curriedSym.localName))
                        }
                    }
                }
                if (factoryLib) {
                    const id = `${factoryLib}:${normFile}::${varName}`
                    const arg0 = init.arguments[0] ? unwrapExpr(init.arguments[0]) : null
                    let meta: StoreMeta | undefined
                    let isDerived = false
                    let mobxAliasName: string | undefined
                    if (factoryLib === 'mobx') {
                        const resolvedObj = arg0 ? resolveLocalObjectLiteral(sf, arg0) : null
                        mobxAliasName = resolvedObj?.aliasName
                        const selfNames = new Set<string>([varName, ...(mobxAliasName ? [mobxAliasName] : [])])
                        const objInfo = resolvedObj
                            ? inspectMobxObjectLiteral(resolvedObj.obj, selfNames)
                            : null
                        isDerived = Boolean(objInfo?.isPureDerived)
                        meta = {
                            entityId: id,
                            library: 'mobx',
                            actionNames: objInfo?.mutatingMethods ?? new Set(),
                            dataFields: objInfo?.dataFields ?? new Set(),
                            hasInternalMutators: objInfo?.hasInternalMutators ?? false,
                            ...(objInfo ? {
                                mobxMutatingMethods: objInfo.mutatingMethods,
                                mobxReadOnlyMethods: objInfo.readOnlyMethods,
                                mobxGetterNames: objInfo.getterNames,
                            } : {}),
                        }
                    }
                    else if (factoryLib === 'zustand') {
                        const fields = extractZustandStoreFields(arg0)
                        meta = {
                            entityId: id,
                            library: 'zustand',
                            actionNames: fields.actionNames,
                            dataFields: fields.dataFields,
                            hasInternalMutators: fields.hasInternalMutators,
                        }
                    }
                    else if (factoryLib === 'valtio') {
                        const valtioMethodNames = new Set<string>()
                        const resolvedObj = arg0 ? resolveLocalObjectLiteral(sf, arg0) : null
                        if (resolvedObj) {
                            for (const prop of resolvedObj.obj.properties) {
                                if (ts.isMethodDeclaration(prop)) {
                                    const pname = getPropertyKeyName(prop.name)
                                    if (pname) valtioMethodNames.add(pname)
                                }
                                else if (ts.isPropertyAssignment(prop)) {
                                    const pname = getPropertyKeyName(prop.name)
                                    const pinit = unwrapExpr(prop.initializer)
                                    if (pname && (ts.isArrowFunction(pinit) || ts.isFunctionExpression(pinit))) {
                                        valtioMethodNames.add(pname)
                                    }
                                }
                            }
                        }
                        meta = {
                            entityId: id,
                            library: 'valtio',
                            actionNames: valtioMethodNames,
                            dataFields: new Set(),
                            hasInternalMutators: false,
                            valtioMethodNames,
                        }
                    }
                    else if (factoryLib === 'redux') {
                        meta = {
                            entityId: id,
                            library: 'redux',
                            actionNames: new Set(),
                            dataFields: new Set(),
                            hasInternalMutators: true,
                            reduxSliceName: varName,
                            reduxSliceVarName: varName,
                        }
                    }
                    registerEntity(
                        reg,
                        ctx,
                        varName,
                        {
                            id,
                            library: factoryLib,
                            name: varName,
                            file: normFile,
                            line,
                            exported,
                            isServerState: false,
                            isDerived,
                        },
                        decl,
                        meta,
                    )
                    if (factoryLib === 'mobx' && mobxAliasName && !reg.symbolToEntity.has(symKey(normFile, mobxAliasName))) {
                        reg.symbolToEntity.set(symKey(normFile, mobxAliasName), id)
                    }
                    continue
                }
            }

            // 7. TanStack Query `new QueryClient()` & `queryOptions(...)` & static key constants
            if (reg.activeLibs.has('tanstack-query') || reg.activeLibs.has('swr')) {
                if (reg.activeLibs.has('tanstack-query') && ts.isNewExpression(init)) {
                    const qm = matchLibCallee(init.expression, ctx, 'tanstack-query', new Set())
                    if (qm && qm.imported === 'QueryClient') {
                        reg.queryClientSymbols.add(symKey(normFile, varName))
                        continue
                    }
                }
                if (reg.activeLibs.has('tanstack-query') && ts.isCallExpression(init)) {
                    const qm = matchLibCallee(init.expression, ctx, 'tanstack-query', new Set())
                    if (qm && (qm.imported === 'queryOptions' || qm.imported === 'infiniteQueryOptions') && init.arguments[0]) {
                        const arg0 = unwrapExpr(init.arguments[0])
                        if (ts.isObjectLiteralExpression(arg0)) {
                            const k = extractQueryKeyFromOptionsObj(arg0, ctx, reg)
                            if (k) {
                                reg.staticKeyConsts.set(symKey(normFile, varName), k)
                                continue
                            }
                        }
                    }
                }
                // Static key arrays / strings / key factory objects
                const staticStr = getStaticString(init)
                if (staticStr !== null && staticStr.length > 0) {
                    reg.staticKeyConsts.set(symKey(normFile, varName), { rootKey: staticStr, isArray: false })
                }
                else if (ts.isArrayLiteralExpression(init) && init.elements.length > 0) {
                    const firstStr = getStaticString(init.elements[0])
                    if (firstStr !== null && firstStr.length > 0) {
                        reg.staticKeyConsts.set(symKey(normFile, varName), { rootKey: firstStr, isArray: true })
                    }
                }
                else if (ts.isObjectLiteralExpression(init)) {
                    for (const prop of init.properties) {
                        if (!ts.isPropertyAssignment(prop)) continue
                        const pname = getPropertyKeyName(prop.name)
                        if (!pname) continue
                        const pinit = unwrapExpr(prop.initializer)
                        if (ts.isArrayLiteralExpression(pinit) && pinit.elements.length > 0) {
                            const fs = getStaticString(pinit.elements[0])
                            if (fs) reg.staticKeyConsts.set(symKey(normFile, `${varName}.${pname}`), { rootKey: fs, isArray: true })
                        }
                        else if (ts.isArrowFunction(pinit) && !ts.isBlock(pinit.body)) {
                            const bodyU = unwrapExpr(pinit.body)
                            if (ts.isArrayLiteralExpression(bodyU) && bodyU.elements.length > 0) {
                                const fs = getStaticString(bodyU.elements[0])
                                if (fs) reg.staticKeyConsts.set(symKey(normFile, `${varName}.${pname}`), { rootKey: fs, isArray: true })
                            }
                        }
                    }
                }
                else if (ts.isArrowFunction(init) && !ts.isBlock(init.body)) {
                    const bodyU = unwrapExpr(init.body)
                    if (ts.isCallExpression(bodyU)) {
                        const qm = matchLibCallee(bodyU.expression, ctx, 'tanstack-query', new Set())
                        if (qm && (qm.imported === 'queryOptions' || qm.imported === 'infiniteQueryOptions') && bodyU.arguments[0]) {
                            const arg0 = unwrapExpr(bodyU.arguments[0])
                            if (ts.isObjectLiteralExpression(arg0)) {
                                const k = extractQueryKeyFromOptionsObj(arg0, ctx, reg)
                                if (k) reg.staticKeyConsts.set(symKey(normFile, varName), k)
                            }
                        }
                    }
                    else if (ts.isArrayLiteralExpression(bodyU) && bodyU.elements.length > 0) {
                        const fs = getStaticString(bodyU.elements[0])
                        if (fs) reg.staticKeyConsts.set(symKey(normFile, varName), { rootKey: fs, isArray: true })
                    }
                }
            }
        }
    }

    // Export default of slice reducer marks slice as exported
    if (reg.activeLibs.has('redux')) {
        for (const stmt of sf.statements) {
            if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
                const expr = unwrapExpr(stmt.expression)
                if (ts.isPropertyAccessExpression(expr) && expr.name.text === 'reducer') {
                    const recv = unwrapExpr(expr.expression)
                    if (ts.isIdentifier(recv)) {
                        const sliceId = reg.symbolToReduxSliceVar.get(symKey(normFile, recv.text))
                        if (sliceId) {
                            const entity = reg.entities.get(sliceId)
                            if (entity) entity.exported = true
                        }
                    }
                }
            }
        }
    }
}

function isMobxFacadeObjectLiteral(
    obj: ts.ObjectLiteralExpression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): {
    getterNames: Set<string>
    mutatingMethods: Set<string>
    readOnlyMethods: Set<string>
    hasSettersOrMutators: boolean
    isPureDerived: boolean
} | null {
    const getterNames = new Set<string>()
    const mutatingMethods = new Set<string>()
    const readOnlyMethods = new Set<string>()
    let delegatesToMobx = false
    let hasSettersOrMutators = false
    let hasDataOrSpread = false

    const localFnNames = new Set<string>()
    for (const stmt of ctx.sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name) {
            localFnNames.add(stmt.name.text)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (ts.isIdentifier(decl.name) && decl.initializer) {
                    const u = unwrapExpr(decl.initializer)
                    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
                        localFnNames.add(decl.name.text)
                    }
                }
            }
        }
    }

    const bodyReferencesMobxStore = (body: ts.ConciseBody): boolean => {
        let found = false
        const walk = (n: ts.Node) => {
            if (found || ts.isTypeNode(n)) return
            if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
                const ch = getPropertyChain(n)
                if (ch && !ch.isThis) {
                    const sym = resolveLocalOrImportedSymbol(ctx, ch.root, reg.files)
                    if (sym) {
                        const eid = reg.symbolToEntity.get(symKey(sym.file, sym.localName))
                        if (eid && reg.entities.get(eid)?.library === 'mobx') {
                            found = true
                            return
                        }
                    }
                }
            }
            ts.forEachChild(n, walk)
        }
        walk(body)
        return found
    }

    const classifyFacadeMethod = (name: string) => {
        hasSettersOrMutators = true
        if (ACTION_READ_EXCLUDED_PREFIX_RE.test(name)) {
            readOnlyMethods.add(name)
        }
        else {
            mutatingMethods.add(name)
        }
    }

    for (const prop of obj.properties) {
        if (ts.isGetAccessorDeclaration(prop) && prop.body) {
            const gname = getPropertyKeyName(prop.name)
            if (gname) getterNames.add(gname)
            if (!delegatesToMobx && bodyReferencesMobxStore(prop.body)) {
                delegatesToMobx = true
            }
        }
        else if (ts.isSetAccessorDeclaration(prop)) {
            hasSettersOrMutators = true
        }
        else if (ts.isMethodDeclaration(prop)) {
            const mname = getPropertyKeyName(prop.name)
            if (mname) classifyFacadeMethod(mname)
            else hasSettersOrMutators = true
        }
        else if (
            ts.isPropertyAssignment(prop)
            && (ts.isArrowFunction(unwrapExpr(prop.initializer)) || ts.isFunctionExpression(unwrapExpr(prop.initializer)))
        ) {
            const pname = getPropertyKeyName(prop.name)
            if (pname) classifyFacadeMethod(pname)
            else hasSettersOrMutators = true
        }
        else if (ts.isShorthandPropertyAssignment(prop) && localFnNames.has(prop.name.text)) {
            classifyFacadeMethod(prop.name.text)
        }
        else {
            hasDataOrSpread = true
        }
    }

    if (!delegatesToMobx) return null
    return {
        getterNames,
        mutatingMethods,
        readOnlyMethods,
        hasSettersOrMutators,
        isPureDerived: !hasSettersOrMutators && !hasDataOrSpread && getterNames.size > 0,
    }
}

// Pass 1B: Link secondary declarations (MobX singletons, facades, contexts, store hooks, Redux configureStore & thunks)
function linkSecondaryDeclarations(reg: GlobalRegistry): void {
    // Sub-pass 1B-1: Link MobX class singletons & MobX facade object literals before contexts/hooks
    if (reg.activeLibs.has('mobx')) {
        for (const ctx of reg.files.values()) {
            const { normFile, sf, lineOf } = ctx
            const isExportedLocal = (name: string) => (ctx.localExports.get(name)?.length ?? 0) > 0
            for (const stmt of sf.statements) {
                if (!ts.isVariableStatement(stmt)) continue
                const stmtExported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword)
                for (const decl of stmt.declarationList.declarations) {
                    if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                    const varName = decl.name.text
                    if (reg.symbolToEntity.has(symKey(normFile, varName))) continue
                    const exported = stmtExported || isExportedLocal(varName)
                    const init = unwrapExpr(decl.initializer)

                    // MobX singleton: `export const cartStore = new CartStore()`
                    if (ts.isNewExpression(init)) {
                        const targetSym = resolveExprToSymbol(init.expression, ctx, reg.files)
                        if (targetSym) {
                            const entityId = reg.symbolToEntity.get(symKey(targetSym.file, targetSym.localName))
                            if (entityId && reg.mobxClassEntities.has(entityId)) {
                                reg.symbolToEntity.set(symKey(normFile, varName), entityId)
                                if (exported) {
                                    const entity = reg.entities.get(entityId)
                                    if (entity) entity.exported = true
                                }
                            }
                        }
                    }
                    // MobX facade object: `export const botStore = { get sortedChatBots() { return data.sortedChatBots }, ... }`
                    else if (ts.isObjectLiteralExpression(init)) {
                        const facade = isMobxFacadeObjectLiteral(init, ctx, reg)
                        if (facade) {
                            const id = `mobx:${normFile}::${varName}`
                            registerEntity(
                                reg,
                                ctx,
                                varName,
                                {
                                    id,
                                    library: 'mobx',
                                    name: varName,
                                    file: normFile,
                                    line: lineOf(decl.getStart(sf)),
                                    exported,
                                    isServerState: false,
                                    isDerived: facade.isPureDerived,
                                },
                                decl,
                                {
                                    entityId: id,
                                    library: 'mobx',
                                    actionNames: facade.mutatingMethods,
                                    dataFields: new Set(),
                                    hasInternalMutators: facade.hasSettersOrMutators,
                                    mobxMutatingMethods: facade.mutatingMethods,
                                    mobxReadOnlyMethods: facade.readOnlyMethods,
                                    mobxGetterNames: facade.getterNames,
                                },
                            )
                        }
                    }
                }
            }
        }
    }

    for (const ctx of reg.files.values()) {
        const { normFile, sf } = ctx

        for (const stmt of sf.statements) {
            // Redux createAsyncThunk('cart/fetchItems', ...) -> link to slice 'cart'
            if (ts.isVariableStatement(stmt)) {
                for (const decl of stmt.declarationList.declarations) {
                    if (!decl.initializer) continue
                    const init = unwrapExpr(decl.initializer)

                    // Cross-file Redux action destructuring: `export const { addItem } = cartSlice.actions`
                    if (
                        reg.activeLibs.has('redux')
                        && ts.isObjectBindingPattern(decl.name)
                        && ts.isPropertyAccessExpression(init)
                        && init.name.text === 'actions'
                    ) {
                        const sliceSym = resolveExprToSymbol(init.expression, ctx, reg.files)
                        if (sliceSym) {
                            const sliceEntityId = reg.symbolToReduxSliceVar.get(symKey(sliceSym.file, sliceSym.localName))
                            if (sliceEntityId) {
                                for (const el of decl.name.elements) {
                                    if (ts.isIdentifier(el.name)) {
                                        reg.symbolToReduxActionEntity.set(symKey(normFile, el.name.text), sliceEntityId)
                                    }
                                }
                            }
                        }
                        continue
                    }

                    if (!ts.isIdentifier(decl.name)) continue
                    const varName = decl.name.text

                    // MobX context: `const StoreContext = createContext(cartStore)`
                    if (reg.activeLibs.has('mobx') && ts.isCallExpression(init)) {
                        const rm = matchLibCallee(init.expression, ctx, 'react', new Set())
                        const isCreateCtx = (rm && rm.imported === 'createContext')
                            || (ts.isIdentifier(unwrapExpr(init.expression)) && (unwrapExpr(init.expression) as ts.Identifier).text === 'createContext')
                        if (isCreateCtx && init.arguments[0]) {
                            const argSym = resolveExprToSymbol(init.arguments[0], ctx, reg.files)
                            if (argSym) {
                                const entityId = reg.symbolToEntity.get(symKey(argSym.file, argSym.localName))
                                if (entityId && reg.entities.get(entityId)?.library === 'mobx') {
                                    reg.symbolToMobxContextEntity.set(symKey(normFile, varName), entityId)
                                }
                            }
                        }
                    }

                    // MobX hook: `export const useCartStore = () => useContext(StoreContext)` or `() => cartStore`
                    if (reg.activeLibs.has('mobx') && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
                        const hookEntity = extractReturnedMobxEntity(init, ctx, reg)
                        if (hookEntity) {
                            reg.symbolToMobxHookEntity.set(symKey(normFile, varName), hookEntity)
                        }
                    }

                    // Redux createAsyncThunk('cart/fetch', ...)
                    if (reg.activeLibs.has('redux') && ts.isCallExpression(init)) {
                        const rdm = matchLibCallee(init.expression, ctx, 'redux', new Set())
                        if (rdm && rdm.imported === 'createAsyncThunk' && init.arguments[0]) {
                            const typePrefix = getStaticString(init.arguments[0])
                            if (typePrefix) {
                                const slicePrefix = typePrefix.split('/')[0]
                                const sliceId = reg.reduxSliceByName.get(slicePrefix)
                                if (sliceId) {
                                    reg.symbolToReduxActionEntity.set(symKey(normFile, varName), sliceId)
                                }
                            }
                        }

                        // Redux configureStore({ reducer: { myCart: cartReducer } })
                        if (rdm && rdm.imported === 'configureStore' && init.arguments[0]) {
                            const cfg = unwrapExpr(init.arguments[0])
                            if (ts.isObjectLiteralExpression(cfg)) {
                                for (const prop of cfg.properties) {
                                    if (!ts.isPropertyAssignment(prop) || getPropertyKeyName(prop.name) !== 'reducer') continue
                                    const redObj = unwrapExpr(prop.initializer)
                                    if (!ts.isObjectLiteralExpression(redObj)) continue
                                    for (const rp of redObj.properties) {
                                        if (!ts.isPropertyAssignment(rp)) continue
                                        const storeKey = getPropertyKeyName(rp.name)
                                        if (!storeKey) continue
                                        const sliceId = resolveReducerExprToSliceEntity(rp.initializer, ctx, reg)
                                        if (sliceId && !reg.reduxSliceByName.has(storeKey)) {
                                            reg.reduxSliceByName.set(storeKey, sliceId)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            else if (ts.isFunctionDeclaration(stmt) && stmt.name && reg.activeLibs.has('mobx')) {
                const hookEntity = extractReturnedMobxEntity(stmt, ctx, reg)
                if (hookEntity) {
                    reg.symbolToMobxHookEntity.set(symKey(normFile, stmt.name.text), hookEntity)
                }
            }
        }
    }
}

function extractReturnedMobxEntity(
    fn: ts.FunctionLikeDeclarationBase,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): string | null {
    if (!fn.body) return null
    const checkReturnExpr = (expr: ts.Expression): string | null => {
        const u = unwrapExpr(expr)
        const sym = resolveExprToSymbol(u, ctx, reg.files)
        if (sym) {
            const id = reg.symbolToEntity.get(symKey(sym.file, sym.localName))
            if (id && reg.entities.get(id)?.library === 'mobx') return id
        }
        if (ts.isCallExpression(u) && u.arguments[0]) {
            const cname = getCalleeIdentifier(u)
            if (cname === 'useContext') {
                const argSym = resolveExprToSymbol(u.arguments[0], ctx, reg.files)
                if (argSym) {
                    return reg.symbolToMobxContextEntity.get(symKey(argSym.file, argSym.localName)) ?? null
                }
            }
        }
        return null
    }

    if (!ts.isBlock(fn.body)) {
        return checkReturnExpr(fn.body)
    }
    for (const stmt of fn.body.statements) {
        if (ts.isReturnStatement(stmt) && stmt.expression) {
            const hit = checkReturnExpr(stmt.expression)
            if (hit) return hit
        }
    }
    return null
}

function resolveReducerExprToSliceEntity(
    expr: ts.Expression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): string | null {
    const u = unwrapExpr(expr)
    // `cartSlice.reducer`
    if (ts.isPropertyAccessExpression(u) && u.name.text === 'reducer') {
        const sym = resolveExprToSymbol(u.expression, ctx, reg.files)
        if (sym) {
            return reg.symbolToReduxSliceVar.get(symKey(sym.file, sym.localName)) ?? null
        }
    }
    // Imported default reducer (`import cartReducer from './cartSlice'`)
    if (ts.isIdentifier(u)) {
        const imp = ctx.localImports.get(u.text)
        if (imp) {
            // Find any Redux slice declared in the target file if it default-exports `.reducer`
            for (const entity of reg.entities.values()) {
                if (entity.library === 'redux' && !entity.isDerived && entity.file === imp.resolvedFile) {
                    return entity.id
                }
            }
        }
    }
    return null
}

// ---------------------------------------------------------------------------
// Phase 2: Cross-File Read, Write, Derived-Edge & Effect-Bridge Analysis
// ---------------------------------------------------------------------------

interface WriteHandle {
    entityId: string
    kind: StateWriteKind
    batched?: boolean
    called: boolean
}

interface FunctionScopeBindings {
    // variable name -> Set of StateEntity IDs read by that variable
    readBindings: Map<string, Set<string>>
    // variable name -> WriteHandle (setter / action / bound mutate handle)
    writeHandles: Map<string, WriteHandle>
    // variable name -> entityId (MobX store instance bound via hook/context, or Valtio snapshot object)
    mobxLocalStores: Map<string, string>
    valtioSnapshots: Map<string, { entityId: string, readSite: StateReadSite, fields: Set<string> }>
    // Redux dispatch variable names
    dispatchVars: Set<string>
    // TanStack QueryClient variable names
    queryClientVars: Set<string>
    // SWR global mutate variable names from useSWRConfig()
    swrGlobalMutateVars: Set<string>
    // Local variables shadowing module-level names
    shadowed: Set<string>
}

function createEmptyScopeBindings(parent?: FunctionScopeBindings): FunctionScopeBindings {
    return {
        readBindings: new Map(parent ? [...parent.readBindings].map(([k, v]) => [k, new Set(v)]) : []),
        writeHandles: new Map(parent?.writeHandles),
        mobxLocalStores: new Map(parent?.mobxLocalStores),
        valtioSnapshots: new Map(parent?.valtioSnapshots),
        dispatchVars: new Set(parent?.dispatchVars),
        queryClientVars: new Set(parent?.queryClientVars),
        swrGlobalMutateVars: new Set(parent?.swrGlobalMutateVars),
        shadowed: new Set(parent?.shadowed),
    }
}

function addReadBinding(scope: FunctionScopeBindings, varName: string, entityId: string): void {
    let set = scope.readBindings.get(varName)
    if (!set) {
        set = new Set()
        scope.readBindings.set(varName, set)
    }
    set.add(entityId)
}

function isLhsOfPureAssignment(node: ts.Node): boolean {
    let cur: ts.Node = node
    while (cur.parent && (ts.isPropertyAccessExpression(cur.parent) || ts.isElementAccessExpression(cur.parent))) {
        if (cur.parent.expression === cur) cur = cur.parent
        else break
    }
    const parent = cur.parent
    if (!parent) return false
    if (ts.isBinaryExpression(parent) && parent.left === cur && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        return true
    }
    if (ts.isDeleteExpression(parent) && parent.expression === cur) {
        return true
    }
    return false
}

function isInsideActionOrRunInAction(node: ts.Node, ctx: ParsedFileContext, shadowed: ReadonlySet<string>): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur && !ts.isSourceFile(cur)) {
        if (ts.isMethodDeclaration(cur) && ts.isClassLike(cur.parent)) {
            return true
        }
        if (ts.isCallExpression(cur)) {
            const mm = matchLibCallee(cur.expression, ctx, 'mobx', shadowed)
            if (mm && (mm.imported === 'action' || mm.imported === 'runInAction' || mm.imported === 'flow')) {
                return true
            }
        }
        cur = cur.parent
    }
    return false
}

function isInsideMobxObserverOrReaction(node: ts.Node, ctx: ParsedFileContext, shadowed: ReadonlySet<string>): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur && !ts.isSourceFile(cur)) {
        if (ts.isCallExpression(cur)) {
            const mm = matchLibCallee(cur.expression, ctx, 'mobx', shadowed)
            if (
                mm
                && (mm.imported === 'observer'
                    || mm.imported === 'autorun'
                    || mm.imported === 'reaction'
                    || mm.imported === 'when')
            ) {
                return true
            }
        }
        cur = cur.parent
    }
    return false
}

function analyzeFileInteractions(ctx: ParsedFileContext, reg: GlobalRegistry): void {
    const { normFile, sf, lineOf, suppressions } = ctx

    // First extract intra-library derived edges for entities declared in this file
    extractIntraLibraryDerivedEdges(ctx, reg)

    // Pre-scan module-level variable names so we don't confuse them with local shadows
    const rootScope = createEmptyScopeBindings()

    // Track effects to analyze after scope bindings are populated
    interface EffectRecord {
        call: ts.CallExpression
        scope: FunctionScopeBindings
        symbol: string
        line: number
        suppressed: boolean
    }
    const effectsToAnalyze: EffectRecord[] = []

    const analyzeBody = (
        container: ts.Node,
        scope: FunctionScopeBindings,
        enclosingClassEntityId: string | null,
        insideDefinitionBody: boolean,
    ) => {
        // Pre-pass for this block/function: register local declarations that shadow outer symbols
        // AND process hook calls / state bindings in statement order so derived bindings resolve cleanly.
        const processStatementList = (
            stmts: ts.NodeArray<ts.Statement>,
            localScope: FunctionScopeBindings,
            classEntityId: string | null,
            inDefBody: boolean,
        ) => {
            // Register parameter/var shadowing first only for non-state declarations as we walk statements
            for (const stmt of stmts) {
                visitNode(stmt, localScope, classEntityId, inDefBody)
            }
        }

        const visitNode = (
            node: ts.Node,
            curScope: FunctionScopeBindings,
            classEntityId: string | null,
            inDefBody: boolean,
        ) => {
            if (ts.isTypeNode(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)) return
            if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return

            // Class declaration: propagate MobX class entity ID for `this.*`
            if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
                const clsEntityId = node.name
                    ? reg.symbolToEntity.get(symKey(normFile, node.name.text)) ?? null
                    : null
                const isMobxOrZustand = clsEntityId !== null
                    && (reg.entities.get(clsEntityId)?.library === 'mobx' || reg.entities.get(clsEntityId)?.library === 'zustand')
                for (const member of node.members) {
                    visitNode(member, createEmptyScopeBindings(curScope), isMobxOrZustand ? clsEntityId : classEntityId, isMobxOrZustand)
                }
                return
            }

            // Function-like node: create child scope with parameter shadowing
            if (
                node !== container
                && (ts.isFunctionDeclaration(node)
                    || ts.isFunctionExpression(node)
                    || ts.isArrowFunction(node)
                    || ts.isMethodDeclaration(node)
                    || ts.isGetAccessorDeclaration(node)
                    || ts.isSetAccessorDeclaration(node)
                    || ts.isConstructorDeclaration(node))
            ) {
                const fnScope = createEmptyScopeBindings(curScope)
                for (const param of node.parameters) {
                    const pnames = new Set<string>()
                    collectBindingIdentifiers(param.name, pnames)
                    for (const pn of pnames) {
                        fnScope.shadowed.add(pn)
                        fnScope.readBindings.delete(pn)
                        fnScope.writeHandles.delete(pn)
                        fnScope.mobxLocalStores.delete(pn)
                        fnScope.valtioSnapshots.delete(pn)
                    }
                }
                if (node.body) {
                    if (ts.isBlock(node.body)) {
                        processStatementList(node.body.statements, fnScope, classEntityId, inDefBody)
                    }
                    else {
                        visitNode(node.body, fnScope, classEntityId, inDefBody)
                    }
                }
                finalizeScopeReferences(node, fnScope, ctx, reg)
                return
            }

            // Block statement (nested block)
            if (node !== container && ts.isBlock(node)) {
                const blockScope = createEmptyScopeBindings(curScope)
                processStatementList(node.statements, blockScope, classEntityId, inDefBody)
                return
            }

            // Variable declaration: bind state hooks, derived values, or mark shadowed
            if (ts.isVariableDeclaration(node)) {
                const isTopLevel = node.parent?.parent && ts.isSourceFile(node.parent.parent.parent)
                const declNames = new Set<string>()
                collectBindingIdentifiers(node.name, declNames)

                if (node.initializer) {
                    const init = unwrapExpr(node.initializer)
                    // Skip walking inside Zustand/Jotai/Recoil/Redux creator definition bodies for write-only false positives,
                    // except we still walk MobX class & object store bodies (with classEntityId & inDefBody set).
                    let nextClassEntityId = classEntityId
                    let nextInDefBody = inDefBody
                    if (isTopLevel && ts.isIdentifier(node.name)) {
                        const selfEntity = reg.symbolToEntity.get(symKey(normFile, node.name.text))
                        if (selfEntity) {
                            const ent = reg.entities.get(selfEntity)
                            if (ent && (ent.library === 'jotai' || ent.library === 'recoil' || ent.library === 'redux' || ent.library === 'zustand' || ent.library === 'valtio')) {
                                // Entity initializer itself (derived edges & Jotai write-fn writes handled separately)
                                return
                            }
                            if (ent && ent.library === 'mobx') {
                                nextClassEntityId = selfEntity
                                nextInDefBody = true
                            }
                        }
                    }

                    const handled = handleStateBindingDeclaration(node, init, curScope, ctx, reg)
                    if (handled) {
                        // Also visit arguments of the call if needed (e.g. queryFn inside useQuery)
                        if (ts.isCallExpression(init)) {
                            for (const arg of init.arguments) {
                                // Don't double-visit selector arrows already handled, unless they have side effects
                                if (ts.isObjectLiteralExpression(unwrapExpr(arg))) {
                                    visitNode(arg, curScope, nextClassEntityId, nextInDefBody)
                                }
                            }
                        }
                        return
                    }

                    // Visit initializer first (before shadowing the declared var in this scope)
                    visitNode(node.initializer, curScope, nextClassEntityId, nextInDefBody)

                    // Propagate read bindings through local derived consts (e.g., `const hasItems = items.length > 0`)
                    const referencedEntities = collectReadEntitiesInExpr(node.initializer, curScope, ctx, reg)
                    if (!isTopLevel) {
                        for (const dn of declNames) {
                            curScope.shadowed.add(dn)
                            curScope.writeHandles.delete(dn)
                            curScope.mobxLocalStores.delete(dn)
                            curScope.valtioSnapshots.delete(dn)
                            if (referencedEntities.size > 0) {
                                curScope.readBindings.set(dn, new Set(referencedEntities))
                            }
                            else {
                                curScope.readBindings.delete(dn)
                            }
                        }
                    }
                }
                else if (!isTopLevel) {
                    for (const dn of declNames) {
                        curScope.shadowed.add(dn)
                        curScope.readBindings.delete(dn)
                        curScope.writeHandles.delete(dn)
                    }
                }
                return
            }

            // Effect call: record for cross-library effect bridge analysis AND walk body normally
            if (ts.isCallExpression(node) && isEffectCall(node, ctx, curScope.shadowed)) {
                effectsToAnalyze.push({
                    call: node,
                    scope: curScope,
                    symbol: getEnclosingSymbol(node),
                    line: lineOf(node.getStart(sf)),
                    suppressed: isSuppressedAtNode(sf, node, suppressions, lineOf),
                })
                // Continue walking arguments so all reads/writes inside the effect are also recorded normally
            }

            // Call expressions (hooks without assignment, setters, dispatch, invalidateQueries, mutate, store methods)
            if (ts.isCallExpression(node)) {
                handleCallExpression(node, curScope, classEntityId, inDefBody, ctx, reg)
            }

            // Direct mutation assignments (`proxy.x = 1`, `mobxStore.x = 1`, `this.x = 1`)
            if (ts.isBinaryExpression(node) && ASSIGNMENT_OPS.has(node.operatorToken.kind)) {
                handleMutationTarget(node.left, node, curScope, classEntityId, inDefBody, ctx, reg)
            }
            else if (
                (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node))
                && (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)
            ) {
                handleMutationTarget(node.operand, node, curScope, classEntityId, inDefBody, ctx, reg)
            }
            else if (ts.isDeleteExpression(node)) {
                handleMutationTarget(node.expression, node, curScope, classEntityId, inDefBody, ctx, reg)
            }

            // Direct property read on Valtio proxy, Valtio snapshot, or MobX store
            if (ts.isPropertyAccessExpression(node)) {
                handlePropertyRead(node, curScope, classEntityId, ctx, reg)
            }

            ts.forEachChild(node, ch => visitNode(ch, curScope, classEntityId, inDefBody))
        }

        if (ts.isSourceFile(container)) {
            processStatementList(container.statements, scope, enclosingClassEntityId, insideDefinitionBody)
        }
        else {
            visitNode(container, scope, enclosingClassEntityId, insideDefinitionBody)
        }
    }

    analyzeBody(sf, rootScope, null, false)

    // Process recorded useEffect / useLayoutEffect calls for cross-library / cross-file derived edges
    for (const eff of effectsToAnalyze) {
        analyzeEffectBridge(eff.call, eff.scope, eff.line, eff.suppressed, ctx, reg)
    }
}

function finalizeScopeReferences(
    fnNode: ts.Node,
    scope: FunctionScopeBindings,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): void {
    // For Valtio snapshots, populate `fields` collected from property accesses
    for (const snap of scope.valtioSnapshots.values()) {
        if (snap.fields.size > 0) {
            snap.readSite.fields = [...snap.fields].sort()
            snap.readSite.isWide = false
        }
        else if (snap.readSite.fields === undefined) {
            snap.readSite.isWide = true
        }
    }

    // For write handles that were never called directly (e.g., passed as `<Child onChange={setVal} />`),
    // emit a write site if referenced in a value position
    if (scope.writeHandles.size === 0) return
    const uncalled = new Map<string, WriteHandle>()
    for (const [name, info] of scope.writeHandles) {
        if (!info.called) {
            uncalled.set(name, info)
        }
    }
    if (uncalled.size === 0) return

    const recorded = new Set<string>()
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isIdentifier(n) && uncalled.has(n.text) && !recorded.has(n.text)) {
            if (isIdentifierReferencePosition(n)) {
                // Ignore references inside dependency arrays of useEffect/useCallback/useMemo (not actually invoking the setter)
                if (isInsideHookDepsArray(n)) return
                const info = uncalled.get(n.text)!
                recorded.add(n.text)
                reg.writes.push({
                    entityId: info.entityId,
                    file: ctx.normFile,
                    symbol: getEnclosingSymbol(n),
                    line: ctx.lineOf(n.getStart(ctx.sf)),
                    kind: info.kind,
                    ...(info.batched !== undefined ? { batched: info.batched } : {}),
                })
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(fnNode)
}

function isInsideHookDepsArray(node: ts.Node): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur && !ts.isArrayLiteralExpression(cur)) {
        if (ts.isBlock(cur) || ts.isFunctionLike(cur)) return false
        cur = cur.parent
    }
    if (!cur || !ts.isArrayLiteralExpression(cur)) return false
    const call = cur.parent
    if (!call || !ts.isCallExpression(call)) return false
    const argIndex = call.arguments.indexOf(cur)
    if (argIndex !== 1) return false
    const cname = getCalleeIdentifier(call)
    return cname === 'useEffect' || cname === 'useLayoutEffect' || cname === 'useCallback' || cname === 'useMemo'
}

// ---------------------------------------------------------------------------
// Handle Variable Declarations Binding State Hooks
// ---------------------------------------------------------------------------

function handleStateBindingDeclaration(
    decl: ts.VariableDeclaration,
    init: ts.Expression,
    scope: FunctionScopeBindings,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): boolean {
    // Handle non-call aliases like `const set = myStore.setState`, `const { prop } = mobxStore`, `const s = mobxStore`
    if (!ts.isCallExpression(init)) {
        if (reg.activeLibs.has('zustand')) {
            const resolveZustandStore = (expr: ts.Expression): string | undefined => {
                const sym = resolveExprToSymbol(expr, ctx, reg.files, scope.shadowed)
                if (!sym) return undefined
                const eid = reg.symbolToEntity.get(symKey(sym.file, sym.localName))
                return eid && reg.entities.get(eid)?.library === 'zustand' ? eid : undefined
            }
            if (ts.isIdentifier(decl.name) && ts.isPropertyAccessExpression(init) && init.name.text === 'setState') {
                const eid = resolveZustandStore(init.expression)
                if (eid) {
                    scope.shadowed.add(decl.name.text)
                    scope.writeHandles.set(decl.name.text, { entityId: eid, kind: 'setter', batched: true, called: false })
                    return true
                }
            }
            if (ts.isObjectBindingPattern(decl.name)) {
                const eid = resolveZustandStore(init)
                if (eid) {
                    let matched = false
                    for (const el of decl.name.elements) {
                        const prop = el.propertyName
                            ? (ts.isIdentifier(el.propertyName) ? el.propertyName.text : '')
                            : (ts.isIdentifier(el.name) ? el.name.text : '')
                        if (prop === 'setState' && ts.isIdentifier(el.name)) {
                            scope.shadowed.add(el.name.text)
                            scope.writeHandles.set(el.name.text, { entityId: eid, kind: 'setter', batched: true, called: false })
                            matched = true
                        }
                    }
                    if (matched) return true
                }
            }
        }
        if (reg.activeLibs.has('mobx') || reg.activeLibs.has('valtio')) {
            const targetEid = resolveMutableTargetEntity(init, scope, null, ctx, reg, true)
            if (targetEid) {
                const ent = reg.entities.get(targetEid)
                if (ent && (ent.library === 'mobx' || ent.library === 'valtio')) {
                    // Direct alias: `const s = chatStore` -> track `s.prop` reads & writes on the store
                    if (ts.isIdentifier(decl.name)) {
                        scope.shadowed.add(decl.name.text)
                        scope.mobxLocalStores.set(decl.name.text, targetEid)
                        return true
                    }
                    // Direct destructuring: `const { activeTopicId } = chatStore` -> record property reads
                    if (ts.isObjectBindingPattern(decl.name)) {
                        const meta = reg.storeMeta.get(targetEid)
                        const fields: string[] = []
                        for (const el of decl.name.elements) {
                            const pname = el.propertyName
                                ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : null)
                                : (ts.isIdentifier(el.name) ? el.name.text : null)
                            if (pname && !meta?.mobxMutatingMethods?.has(pname) && !meta?.valtioMethodNames?.has(pname)) {
                                fields.push(pname)
                            }
                            const bnames = new Set<string>()
                            collectBindingIdentifiers(el.name, bnames)
                            for (const bn of bnames) {
                                scope.shadowed.add(bn)
                                addReadBinding(scope, bn, targetEid)
                            }
                        }
                        if (fields.length > 0 || decl.name.elements.length > 0) {
                            const line = ctx.lineOf(decl.getStart(ctx.sf))
                            const symbol = getEnclosingSymbol(decl)
                            const kind: StateReadKind = ent.library === 'mobx' && isInsideMobxObserverOrReaction(decl, ctx, scope.shadowed)
                                ? 'subscribe'
                                : 'read'
                            reg.reads.push({
                                entityId: targetEid,
                                file: ctx.normFile,
                                symbol,
                                line,
                                kind,
                                ...(fields.length > 0 ? { fields: fields.sort() } : {}),
                            })
                        }
                        return true
                    }
                }
            }
        }
        return false
    }

    const line = ctx.lineOf(init.getStart(ctx.sf))
    const symbol = getEnclosingSymbol(init)
    const bindAllNamesAsRead = (entityId: string) => {
        const names = new Set<string>()
        collectBindingIdentifiers(decl.name, names)
        for (const n of names) {
            scope.shadowed.add(n)
            addReadBinding(scope, n, entityId)
        }
    }

    // 1. Jotai hooks: useAtom / useAtomValue / useSetAtom / useResetAtom
    if (reg.activeLibs.has('jotai')) {
        const jm = matchLibCallee(init.expression, ctx, 'jotai', scope.shadowed)
        if (jm && init.arguments.length >= 1) {
            const entityId = resolveAtomOrFamilyExpr(init.arguments[0], ctx, reg, scope.shadowed)
            if (entityId) {
                if (jm.imported === 'useAtomValue') {
                    reg.reads.push({ entityId, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                    bindAllNamesAsRead(entityId)
                    return true
                }
                if (jm.imported === 'useSetAtom' || jm.imported === 'useResetAtom') {
                    if (ts.isIdentifier(decl.name)) {
                        scope.shadowed.add(decl.name.text)
                        scope.writeHandles.set(decl.name.text, { entityId, kind: 'setter', called: false })
                    }
                    return true
                }
                if (jm.imported === 'useAtom') {
                    bindTupleHook(decl.name, entityId, scope, ctx, reg, symbol, line)
                    return true
                }
            }
        }
        // store.get(atom)
        if (ts.isPropertyAccessExpression(unwrapExpr(init.expression))) {
            const pa = unwrapExpr(init.expression) as ts.PropertyAccessExpression
            if (pa.name.text === 'get' && init.arguments.length >= 1) {
                const recvSym = resolveExprToSymbol(pa.expression, ctx, reg.files, scope.shadowed)
                if (recvSym && reg.jotaiStoreSymbols.has(symKey(recvSym.file, recvSym.localName))) {
                    const entityId = resolveAtomOrFamilyExpr(init.arguments[0], ctx, reg, scope.shadowed)
                    if (entityId) {
                        reg.reads.push({ entityId, file: ctx.normFile, symbol, line, kind: 'read' })
                        bindAllNamesAsRead(entityId)
                        return true
                    }
                }
            }
        }
    }

    // 2. Recoil hooks: useRecoilState / useRecoilValue / useSetRecoilState / useResetRecoilState
    if (reg.activeLibs.has('recoil')) {
        const rm = matchLibCallee(init.expression, ctx, 'recoil', scope.shadowed)
        if (rm && init.arguments.length >= 1) {
            const entityId = resolveAtomOrFamilyExpr(init.arguments[0], ctx, reg, scope.shadowed)
            if (entityId) {
                if (rm.imported === 'useRecoilValue' || rm.imported === 'useRecoilValueLoadable') {
                    reg.reads.push({ entityId, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                    bindAllNamesAsRead(entityId)
                    return true
                }
                if (rm.imported === 'useSetRecoilState' || rm.imported === 'useResetRecoilState') {
                    if (ts.isIdentifier(decl.name)) {
                        scope.shadowed.add(decl.name.text)
                        scope.writeHandles.set(decl.name.text, { entityId, kind: 'setter', called: false })
                    }
                    return true
                }
                if (rm.imported === 'useRecoilState' || rm.imported === 'useRecoilStateLoadable') {
                    bindTupleHook(decl.name, entityId, scope, ctx, reg, symbol, line)
                    return true
                }
            }
        }
    }

    // 3. Valtio: useSnapshot(proxy) / snapshot(proxy)
    if (reg.activeLibs.has('valtio')) {
        const vm = matchLibCallee(init.expression, ctx, 'valtio', scope.shadowed)
        if (vm && (vm.imported === 'useSnapshot' || vm.imported === 'snapshot') && init.arguments.length >= 1) {
            const entityId = resolveAtomOrFamilyExpr(init.arguments[0], ctx, reg, scope.shadowed)
            if (entityId) {
                const kind: StateReadKind = vm.imported === 'useSnapshot' ? 'subscribe' : 'read'
                if (ts.isObjectBindingPattern(decl.name)) {
                    const fields: string[] = []
                    for (const el of decl.name.elements) {
                        const pname = el.propertyName
                            ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : null)
                            : (ts.isIdentifier(el.name) ? el.name.text : null)
                        if (pname) fields.push(pname)
                        const bnames = new Set<string>()
                        collectBindingIdentifiers(el.name, bnames)
                        for (const bn of bnames) {
                            scope.shadowed.add(bn)
                            addReadBinding(scope, bn, entityId)
                        }
                    }
                    reg.reads.push({
                        entityId,
                        file: ctx.normFile,
                        symbol,
                        line,
                        kind,
                        ...(fields.length > 0 ? { fields: fields.sort(), isWide: false } : { isWide: true }),
                    })
                    return true
                }
                const site: StateReadSite = { entityId, file: ctx.normFile, symbol, line, kind }
                reg.reads.push(site)
                if (ts.isIdentifier(decl.name)) {
                    scope.shadowed.add(decl.name.text)
                    addReadBinding(scope, decl.name.text, entityId)
                    scope.valtioSnapshots.set(decl.name.text, { entityId, readSite: site, fields: new Set() })
                }
                return true
            }
        }
    }

    // 4. MobX store hook / useContext(StoreContext)
    if (reg.activeLibs.has('mobx')) {
        const calleeSym = resolveExprToSymbol(init.expression, ctx, reg.files, scope.shadowed)
        if (calleeSym) {
            const mobxEntityId = reg.symbolToMobxHookEntity.get(symKey(calleeSym.file, calleeSym.localName))
            if (mobxEntityId && ts.isIdentifier(decl.name)) {
                scope.shadowed.add(decl.name.text)
                scope.mobxLocalStores.set(decl.name.text, mobxEntityId)
                return true
            }
        }
        const cname = getCalleeIdentifier(init)
        if (cname === 'useContext' && init.arguments.length >= 1 && ts.isIdentifier(decl.name)) {
            const argSym = resolveExprToSymbol(init.arguments[0], ctx, reg.files, scope.shadowed)
            if (argSym) {
                const mobxEntityId = reg.symbolToMobxContextEntity.get(symKey(argSym.file, argSym.localName))
                if (mobxEntityId) {
                    scope.shadowed.add(decl.name.text)
                    scope.mobxLocalStores.set(decl.name.text, mobxEntityId)
                    return true
                }
            }
        }
    }

    // 5. Redux: useSelector / useAppSelector / useDispatch / useAppDispatch
    if (reg.activeLibs.has('redux')) {
        const reduxHook = matchReduxHookCall(init, ctx, reg, scope.shadowed)
        if (reduxHook === 'useDispatch') {
            if (ts.isIdentifier(decl.name)) {
                scope.shadowed.add(decl.name.text)
                scope.dispatchVars.add(decl.name.text)
            }
            return true
        }
        if (reduxHook === 'useSelector' && init.arguments.length >= 1) {
            const matchedEntities = recordReduxSelectorRead(init.arguments[0], symbol, line, ctx, reg, scope.shadowed)
            const names = new Set<string>()
            collectBindingIdentifiers(decl.name, names)
            for (const n of names) {
                scope.shadowed.add(n)
                for (const eid of matchedEntities) addReadBinding(scope, n, eid)
            }
            return true
        }
    }

    // 6. Zustand: useCart(...) / useCart.getState() / useStore(store, selector)
    if (reg.activeLibs.has('zustand')) {
        const zustandHit = matchZustandReadCall(init, ctx, reg, scope.shadowed)
        if (zustandHit) {
            bindZustandReadDeclaration(decl.name, zustandHit, scope, ctx, reg, symbol, line)
            return true
        }
    }

    // 7. TanStack Query: useQuery / useSuspenseQuery / useInfiniteQuery / useQueryClient
    if (reg.activeLibs.has('tanstack-query')) {
        const qm = matchLibCallee(init.expression, ctx, 'tanstack-query', scope.shadowed)
        if (qm) {
            if (qm.imported === 'useQueryClient') {
                if (ts.isIdentifier(decl.name)) {
                    scope.shadowed.add(decl.name.text)
                    scope.queryClientVars.add(decl.name.text)
                }
                return true
            }
            if (TANSTACK_QUERY_HOOKS.has(qm.imported) && init.arguments.length >= 1) {
                const keyConst = extractTanstackHookKey(init, ctx, reg, scope.shadowed)
                if (keyConst) {
                    const entity = getOrCreateServerEntity(reg, 'tanstack-query', keyConst, ctx.normFile, line, true)
                    reg.reads.push({ entityId: entity.id, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                    bindAllNamesAsRead(entity.id)
                    checkQueryFnInvalidations(init, entity.id, ctx, reg, scope)
                    return true
                }
            }
        }
    }

    // 8. SWR: useSWR / useSWRImmutable / useSWRInfinite / useSWRMutation / useSWRConfig
    if (reg.activeLibs.has('swr')) {
        const sm = matchLibCallee(init.expression, ctx, 'swr', scope.shadowed)
        if (sm) {
            if (sm.imported === 'useSWRConfig') {
                if (ts.isObjectBindingPattern(decl.name)) {
                    for (const el of decl.name.elements) {
                        const pname = el.propertyName
                            ? (ts.isIdentifier(el.propertyName) ? el.propertyName.text : null)
                            : (ts.isIdentifier(el.name) ? el.name.text : null)
                        if (pname === 'mutate' && ts.isIdentifier(el.name)) {
                            scope.shadowed.add(el.name.text)
                            scope.swrGlobalMutateVars.add(el.name.text)
                        }
                    }
                }
                return true
            }
            if (sm.imported === 'default' && init.arguments.length >= 1) {
                const isMutation = sm.sourceSpec === 'swr/mutation'
                const keyArg = sm.sourceSpec === 'swr/infinite'
                    ? extractSwrInfiniteKey(init.arguments[0], ctx, reg, scope.shadowed)
                    : extractStaticKeyFromExpr(init.arguments[0], ctx, reg, scope.shadowed)
                if (keyArg) {
                    const entity = getOrCreateServerEntity(reg, 'swr', keyArg, ctx.normFile, line, true)
                    if (isMutation) {
                        // `const { trigger } = useSWRMutation('/api/users', updater)`
                        if (ts.isObjectBindingPattern(decl.name)) {
                            for (const el of decl.name.elements) {
                                const pname = el.propertyName
                                    ? (ts.isIdentifier(el.propertyName) ? el.propertyName.text : null)
                                    : (ts.isIdentifier(el.name) ? el.name.text : null)
                                if (pname === 'trigger' && ts.isIdentifier(el.name)) {
                                    scope.shadowed.add(el.name.text)
                                    scope.writeHandles.set(el.name.text, { entityId: entity.id, kind: 'invalidate', called: false })
                                }
                            }
                        }
                        return true
                    }
                    reg.reads.push({ entityId: entity.id, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                    if (ts.isObjectBindingPattern(decl.name)) {
                        for (const el of decl.name.elements) {
                            const pname = el.propertyName
                                ? (ts.isIdentifier(el.propertyName) ? el.propertyName.text : null)
                                : (ts.isIdentifier(el.name) ? el.name.text : null)
                            if (pname === 'mutate' && ts.isIdentifier(el.name)) {
                                scope.shadowed.add(el.name.text)
                                scope.writeHandles.set(el.name.text, { entityId: entity.id, kind: 'invalidate', called: false })
                            }
                            else {
                                const bnames = new Set<string>()
                                collectBindingIdentifiers(el.name, bnames)
                                for (const bn of bnames) {
                                    scope.shadowed.add(bn)
                                    addReadBinding(scope, bn, entity.id)
                                }
                            }
                        }
                    }
                    else {
                        bindAllNamesAsRead(entity.id)
                    }
                    return true
                }
            }
        }
    }

    return false
}

function bindTupleHook(
    binding: ts.BindingName,
    entityId: string,
    scope: FunctionScopeBindings,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    symbol: string,
    line: number,
): void {
    if (ts.isArrayBindingPattern(binding)) {
        const el0 = binding.elements[0]
        const el1 = binding.elements[1]
        if (el0 && ts.isBindingElement(el0)) {
            reg.reads.push({ entityId, file: ctx.normFile, symbol, line, kind: 'subscribe' })
            const rnames = new Set<string>()
            collectBindingIdentifiers(el0.name, rnames)
            for (const rn of rnames) {
                scope.shadowed.add(rn)
                addReadBinding(scope, rn, entityId)
            }
        }
        if (el1 && ts.isBindingElement(el1) && ts.isIdentifier(el1.name)) {
            scope.shadowed.add(el1.name.text)
            scope.writeHandles.set(el1.name.text, { entityId, kind: 'setter', called: false })
        }
    }
    else {
        reg.reads.push({ entityId, file: ctx.normFile, symbol, line, kind: 'subscribe' })
        const names = new Set<string>()
        collectBindingIdentifiers(binding, names)
        for (const n of names) {
            scope.shadowed.add(n)
            addReadBinding(scope, n, entityId)
        }
    }
}

function matchReduxHookCall(
    call: ts.CallExpression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed: ReadonlySet<string>,
): 'useSelector' | 'useDispatch' | null {
    const rdm = matchLibCallee(call.expression, ctx, 'redux', shadowed)
    if (rdm && (rdm.imported === 'useSelector' || rdm.imported === 'useDispatch')) {
        return rdm.imported
    }
    const sym = resolveExprToSymbol(call.expression, ctx, reg.files, shadowed)
    if (sym) {
        const alias = reg.symbolToReduxHookAlias.get(symKey(sym.file, sym.localName))
        if (alias) return alias
    }
    return null
}

function recordReduxSelectorRead(
    selectorArg: ts.Expression,
    symbol: string,
    line: number,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed: ReadonlySet<string>,
): string[] {
    const u = unwrapExpr(selectorArg)
    const matchedIds: string[] = []

    // 1. Named selector or createSelector entity
    const sym = resolveExprToSymbol(u, ctx, reg.files, shadowed)
    if (sym) {
        const selDef = reg.reduxSelectors.get(symKey(sym.file, sym.localName))
        if (selDef) {
            if (selDef.entityId) {
                reg.reads.push({
                    entityId: selDef.entityId,
                    file: ctx.normFile,
                    symbol,
                    line,
                    kind: 'selector',
                })
                matchedIds.push(selDef.entityId)
                return matchedIds
            }
            for (const [sliceName, fields] of selDef.sliceReads) {
                const sliceId = reg.reduxSliceByName.get(sliceName)
                if (sliceId) {
                    reg.reads.push({
                        entityId: sliceId,
                        file: ctx.normFile,
                        symbol,
                        line,
                        kind: 'selector',
                        ...(fields.size > 0 ? { fields: [...fields].sort() } : {}),
                    })
                    matchedIds.push(sliceId)
                }
            }
            return matchedIds
        }
    }

    // 2. Inline selector `(s) => s.cart.items`
    const inlineReads = extractReduxSliceReadsFromSelectorFn(u)
    for (const [sliceName, fields] of inlineReads) {
        const sliceId = reg.reduxSliceByName.get(sliceName)
        if (sliceId) {
            reg.reads.push({
                entityId: sliceId,
                file: ctx.normFile,
                symbol,
                line,
                kind: 'selector',
                ...(fields.size > 0 ? { fields: [...fields].sort() } : {}),
            })
            matchedIds.push(sliceId)
        }
    }
    return matchedIds
}

interface ZustandReadMatch {
    entityId: string
    kind: StateReadKind
    fields: string[]
    isWide: boolean
    isSingleActionSelect: boolean
    selectedSingleField: string | null
}

function matchZustandReadCall(
    call: ts.CallExpression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed: ReadonlySet<string>,
): ZustandReadMatch | null {
    const callee = unwrapExpr(call.expression)

    // `useCart.getState()`
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'getState') {
        const recvSym = resolveExprToSymbol(callee.expression, ctx, reg.files, shadowed)
        if (recvSym) {
            const entityId = reg.symbolToEntity.get(symKey(recvSym.file, recvSym.localName))
            if (entityId && reg.entities.get(entityId)?.library === 'zustand') {
                return {
                    entityId,
                    kind: 'read',
                    fields: [],
                    isWide: true,
                    isSingleActionSelect: false,
                    selectedSingleField: null,
                }
            }
        }
        return null
    }

    // `useStore(vanillaStore, selector?)`
    const zm = matchLibCallee(callee, ctx, 'zustand', shadowed)
    if (zm && zm.imported === 'useStore' && call.arguments.length >= 1) {
        const storeSym = resolveExprToSymbol(call.arguments[0], ctx, reg.files, shadowed)
        if (storeSym) {
            const entityId = reg.symbolToEntity.get(symKey(storeSym.file, storeSym.localName))
            if (entityId && reg.entities.get(entityId)?.library === 'zustand') {
                return buildZustandReadMatch(entityId, call.arguments[1], ctx, reg, shadowed)
            }
        }
        return null
    }

    // `useCart(selector?)`
    const hookSym = resolveExprToSymbol(callee, ctx, reg.files, shadowed)
    if (hookSym) {
        const entityId = reg.symbolToEntity.get(symKey(hookSym.file, hookSym.localName))
        if (entityId && reg.entities.get(entityId)?.library === 'zustand') {
            return buildZustandReadMatch(entityId, call.arguments[0], ctx, reg, shadowed)
        }
    }
    return null
}

function buildZustandReadMatch(
    entityId: string,
    selectorArg: ts.Expression | undefined,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed: ReadonlySet<string>,
): ZustandReadMatch {
    if (!selectorArg) {
        return {
            entityId,
            kind: 'subscribe',
            fields: [],
            isWide: true,
            isSingleActionSelect: false,
            selectedSingleField: null,
        }
    }
    let selExpr = unwrapExpr(selectorArg)
    // Unwrap `useShallow(s => ...)`
    if (ts.isCallExpression(selExpr)) {
        const sm = matchLibCallee(selExpr.expression, ctx, 'zustand', shadowed)
        if (sm && (sm.imported === 'useShallow' || sm.imported === 'shallow') && selExpr.arguments[0]) {
            selExpr = unwrapExpr(selExpr.arguments[0])
        }
    }
    const { fields, isIdentity } = extractSelectorFields(selExpr)
    const meta = reg.storeMeta.get(entityId)
    const isSingleActionSelect = fields.length === 1 && Boolean(meta?.actionNames.has(fields[0]))
    if (isIdentity) {
        return {
            entityId,
            kind: 'subscribe',
            fields: [],
            isWide: true,
            isSingleActionSelect: false,
            selectedSingleField: null,
        }
    }
    return {
        entityId,
        kind: 'selector',
        fields,
        isWide: false,
        isSingleActionSelect,
        selectedSingleField: fields.length === 1 ? fields[0] : null,
    }
}

function bindZustandReadDeclaration(
    binding: ts.BindingName,
    match: ZustandReadMatch,
    scope: FunctionScopeBindings,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    symbol: string,
    line: number,
): void {
    const meta = reg.storeMeta.get(match.entityId)

    // Single action selector: `const addItem = useCart(s => s.addItem)` -> bind as write handle, NOT reactive read!
    if (match.isSingleActionSelect && ts.isIdentifier(binding)) {
        scope.shadowed.add(binding.text)
        scope.writeHandles.set(binding.text, {
            entityId: match.entityId,
            kind: 'action',
            batched: true,
            called: false,
        })
        return
    }

    // Object destructuring: separate actions from data fields
    if (ts.isObjectBindingPattern(binding)) {
        const readFields: string[] = []
        let hasNonAction = false
        for (const el of binding.elements) {
            const pname = el.propertyName
                ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : null)
                : (ts.isIdentifier(el.name) ? el.name.text : null)
            if (pname && meta?.actionNames.has(pname) && ts.isIdentifier(el.name)) {
                scope.shadowed.add(el.name.text)
                scope.writeHandles.set(el.name.text, {
                    entityId: match.entityId,
                    kind: 'action',
                    batched: true,
                    called: false,
                })
            }
            else {
                hasNonAction = true
                if (pname) readFields.push(pname)
                const bnames = new Set<string>()
                collectBindingIdentifiers(el.name, bnames)
                for (const bn of bnames) {
                    scope.shadowed.add(bn)
                    addReadBinding(scope, bn, match.entityId)
                }
            }
        }
        if (hasNonAction || match.isWide) {
            const finalFields = match.fields.length > 0
                ? match.fields.filter(f => !meta?.actionNames.has(f))
                : readFields
            reg.reads.push({
                entityId: match.entityId,
                file: ctx.normFile,
                symbol,
                line,
                kind: match.kind,
                ...(finalFields.length > 0 ? { fields: finalFields.sort() } : {}),
                ...(match.isWide ? { isWide: true } : { isWide: false }),
            })
        }
        return
    }

    // Single identifier binding
    const nonActionFields = match.fields.filter(f => !meta?.actionNames.has(f))
    reg.reads.push({
        entityId: match.entityId,
        file: ctx.normFile,
        symbol,
        line,
        kind: match.kind,
        ...(nonActionFields.length > 0 ? { fields: nonActionFields.sort() } : {}),
        ...(match.isWide ? { isWide: true } : { isWide: false }),
    })
    if (ts.isIdentifier(binding)) {
        scope.shadowed.add(binding.text)
        addReadBinding(scope, binding.text, match.entityId)
    }
}

function extractTanstackHookKey(
    call: ts.CallExpression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed: ReadonlySet<string>,
): QueryKeyConst | null {
    const arg0 = unwrapExpr(call.arguments[0])
    if (ts.isObjectLiteralExpression(arg0)) {
        return extractQueryKeyFromOptionsObj(arg0, ctx, reg, shadowed)
    }
    return extractStaticKeyFromExpr(arg0, ctx, reg, shadowed)
}

function extractSwrInfiniteKey(
    expr: ts.Expression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed: ReadonlySet<string>,
): QueryKeyConst | null {
    const u = unwrapExpr(expr)
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
        if (!ts.isBlock(u.body)) {
            return extractStaticKeyFromExpr(u.body, ctx, reg, shadowed)
        }
        for (const stmt of u.body.statements) {
            if (ts.isReturnStatement(stmt) && stmt.expression) {
                const k = extractStaticKeyFromExpr(stmt.expression, ctx, reg, shadowed)
                if (k) return k
            }
        }
    }
    return extractStaticKeyFromExpr(u, ctx, reg, shadowed)
}

function checkQueryFnInvalidations(
    queryCall: ts.CallExpression,
    fromEntityId: string,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    scope: FunctionScopeBindings,
): void {
    const arg0 = unwrapExpr(queryCall.arguments[0])
    if (!ts.isObjectLiteralExpression(arg0)) return
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const targetId = matchQueryOrSwrWriteCall(n, scope, ctx, reg)
            if (targetId && targetId !== fromEntityId) {
                reg.derivedEdges.push({
                    fromEntityId,
                    toEntityId: targetId,
                    file: ctx.normFile,
                    line: ctx.lineOf(n.getStart(ctx.sf)),
                    via: 'query-invalidation',
                    suppressed: isSuppressedAtNode(ctx.sf, n, ctx.suppressions, ctx.lineOf),
                })
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(arg0)
}

// ---------------------------------------------------------------------------
// Handle Call Expressions (Writes, Imperative Reads, Standalone Hooks)
// ---------------------------------------------------------------------------

function handleCallExpression(
    call: ts.CallExpression,
    scope: FunctionScopeBindings,
    classEntityId: string | null,
    inDefBody: boolean,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): void {
    const callee = unwrapExpr(call.expression)
    const line = ctx.lineOf(call.getStart(ctx.sf))
    const symbol = getEnclosingSymbol(call)

    // 1. Registered write handles (Jotai/Recoil setter, Zustand action, SWR bound mutate/trigger)
    if (ts.isIdentifier(callee)) {
        const handle = scope.writeHandles.get(callee.text)
        if (handle) {
            handle.called = true
            reg.writes.push({
                entityId: handle.entityId,
                file: ctx.normFile,
                symbol,
                line,
                kind: handle.kind,
                ...(handle.batched !== undefined ? { batched: handle.batched } : {}),
            })
            return
        }

        // Redux `dispatch(action(...))`
        if (reg.activeLibs.has('redux') && scope.dispatchVars.has(callee.text) && call.arguments.length >= 1) {
            const targetId = resolveReduxDispatchTarget(call.arguments[0], ctx, reg, scope.shadowed)
            if (targetId) {
                reg.writes.push({
                    entityId: targetId,
                    file: ctx.normFile,
                    symbol,
                    line,
                    kind: 'dispatch',
                    batched: true,
                })
            }
            return
        }
    }

    // 2. Standalone query/SWR hooks (not assigned to a variable, e.g. `useQuery({ queryKey: ['users'] })`)
    if (!ts.isVariableDeclaration(call.parent)) {
        if (reg.activeLibs.has('tanstack-query')) {
            const qm = matchLibCallee(callee, ctx, 'tanstack-query', scope.shadowed)
            if (qm && TANSTACK_QUERY_HOOKS.has(qm.imported) && call.arguments.length >= 1) {
                const keyConst = extractTanstackHookKey(call, ctx, reg, scope.shadowed)
                if (keyConst) {
                    const entity = getOrCreateServerEntity(reg, 'tanstack-query', keyConst, ctx.normFile, line, true)
                    reg.reads.push({ entityId: entity.id, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                    checkQueryFnInvalidations(call, entity.id, ctx, reg, scope)
                    return
                }
            }
        }
        if (reg.activeLibs.has('swr')) {
            const sm = matchLibCallee(callee, ctx, 'swr', scope.shadowed)
            if (sm && sm.imported === 'default' && sm.sourceSpec !== 'swr/mutation' && call.arguments.length >= 1) {
                const keyConst = sm.sourceSpec === 'swr/infinite'
                    ? extractSwrInfiniteKey(call.arguments[0], ctx, reg, scope.shadowed)
                    : extractStaticKeyFromExpr(call.arguments[0], ctx, reg, scope.shadowed)
                if (keyConst) {
                    const entity = getOrCreateServerEntity(reg, 'swr', keyConst, ctx.normFile, line, true)
                    reg.reads.push({ entityId: entity.id, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                    return
                }
            }
        }
        if (reg.activeLibs.has('jotai')) {
            const jm = matchLibCallee(callee, ctx, 'jotai', scope.shadowed)
            if (jm && (jm.imported === 'useAtom' || jm.imported === 'useAtomValue') && call.arguments.length >= 1) {
                const eid = resolveAtomOrFamilyExpr(call.arguments[0], ctx, reg, scope.shadowed)
                if (eid) {
                    reg.reads.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                    return
                }
            }
        }
        if (reg.activeLibs.has('recoil')) {
            const rm = matchLibCallee(callee, ctx, 'recoil', scope.shadowed)
            if (rm && (rm.imported === 'useRecoilState' || rm.imported === 'useRecoilValue') && call.arguments.length >= 1) {
                const eid = resolveAtomOrFamilyExpr(call.arguments[0], ctx, reg, scope.shadowed)
                if (eid) {
                    reg.reads.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                    return
                }
            }
        }
        if (reg.activeLibs.has('zustand')) {
            const zhit = matchZustandReadCall(call, ctx, reg, scope.shadowed)
            if (zhit) {
                // Check if this is `useCart.getState().addItem(...)` or `useCart.getState().items` — handled when outer call/prop runs
                if (!(zhit.kind === 'read' && ts.isPropertyAccessExpression(call.parent) && call.parent.expression === call)) {
                    reg.reads.push({
                        entityId: zhit.entityId,
                        file: ctx.normFile,
                        symbol,
                        line,
                        kind: zhit.kind,
                        ...(zhit.fields.length > 0 ? { fields: zhit.fields.sort() } : {}),
                        ...(zhit.isWide ? { isWide: true } : { isWide: false }),
                    })
                }
                return
            }
        }
    }

    // 3. TanStack Query invalidation / SWR global mutate
    if (reg.activeLibs.has('tanstack-query') || reg.activeLibs.has('swr')) {
        const queryTarget = matchQueryOrSwrWriteCall(call, scope, ctx, reg)
        if (queryTarget) {
            reg.writes.push({
                entityId: queryTarget,
                file: ctx.normFile,
                symbol,
                line,
                kind: 'invalidate',
            })
            return
        }
    }

    // 4. Direct calls like `useSetAtom(a)(val)`
    if (ts.isCallExpression(callee)) {
        if (reg.activeLibs.has('jotai')) {
            const jm = matchLibCallee(callee.expression, ctx, 'jotai', scope.shadowed)
            if (jm && (jm.imported === 'useSetAtom' || jm.imported === 'useResetAtom') && callee.arguments.length >= 1) {
                const eid = resolveAtomOrFamilyExpr(callee.arguments[0], ctx, reg, scope.shadowed)
                if (eid) {
                    reg.writes.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'setter' })
                    return
                }
            }
        }
        if (reg.activeLibs.has('recoil')) {
            const rm = matchLibCallee(callee.expression, ctx, 'recoil', scope.shadowed)
            if (rm && (rm.imported === 'useSetRecoilState' || rm.imported === 'useResetRecoilState') && callee.arguments.length >= 1) {
                const eid = resolveAtomOrFamilyExpr(callee.arguments[0], ctx, reg, scope.shadowed)
                if (eid) {
                    reg.writes.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'setter' })
                    return
                }
            }
        }
    }

    // 5. Valtio `subscribe(proxy, cb)` / `subscribeKey(proxy, 'k', cb)` / `Object.assign(proxy, ...)`
    if (reg.activeLibs.has('valtio')) {
        const vm = matchLibCallee(callee, ctx, 'valtio', scope.shadowed)
        if (vm && (vm.imported === 'subscribe' || vm.imported === 'subscribeKey') && call.arguments.length >= 1) {
            const eid = resolveAtomOrFamilyExpr(call.arguments[0], ctx, reg, scope.shadowed)
            if (eid) {
                const keyField = vm.imported === 'subscribeKey' && call.arguments[1] ? getStaticString(call.arguments[1]) : null
                reg.reads.push({
                    entityId: eid,
                    file: ctx.normFile,
                    symbol,
                    line,
                    kind: 'subscribe',
                    ...(keyField ? { fields: [keyField] } : {}),
                })
                return
            }
        }
    }

    // 6. Member calls: store.set(...), store.setState(...), store.dispatch(...), store.getState().action(...),
    //    mutating collection calls (`proxy.items.push(...)`, `mobxStore.items.push(...)`), MobX/Valtio store actions
    if (ts.isPropertyAccessExpression(callee)) {
        const methodName = callee.name.text
        const recv = unwrapExpr(callee.expression)

        // Object.assign(proxyOrMobxStore, ...)
        if (ts.isIdentifier(recv) && recv.text === 'Object' && methodName === 'assign' && call.arguments.length >= 1) {
            const targetEid = resolveMutableTargetEntity(call.arguments[0], scope, classEntityId, ctx, reg)
            if (targetEid) {
                const ent = reg.entities.get(targetEid)
                const batched = ent?.library === 'mobx' ? isInsideActionOrRunInAction(call, ctx, scope.shadowed) : undefined
                reg.writes.push({
                    entityId: targetEid,
                    file: ctx.normFile,
                    symbol,
                    line,
                    kind: 'mutation',
                    ...(batched !== undefined ? { batched } : {}),
                    isDefinitionInternal: inDefBody && targetEid === classEntityId,
                })
                return
            }
        }

        // Jotai `store.set(a, v)` / `store.get(a)` / `store.sub(a, cb)`
        if (reg.activeLibs.has('jotai') && call.arguments.length >= 1) {
            const recvSym = resolveExprToSymbol(recv, ctx, reg.files, scope.shadowed)
            if (recvSym && reg.jotaiStoreSymbols.has(symKey(recvSym.file, recvSym.localName))) {
                const eid = resolveAtomOrFamilyExpr(call.arguments[0], ctx, reg, scope.shadowed)
                if (eid) {
                    if (methodName === 'set') {
                        reg.writes.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'setter' })
                        return
                    }
                    if (methodName === 'get' && !ts.isVariableDeclaration(call.parent)) {
                        reg.reads.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'read' })
                        return
                    }
                    if (methodName === 'sub') {
                        reg.reads.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                        return
                    }
                }
            }
        }

        // Redux `store.dispatch(action(...))`
        if (reg.activeLibs.has('redux') && methodName === 'dispatch' && call.arguments.length >= 1) {
            const targetId = resolveReduxDispatchTarget(call.arguments[0], ctx, reg, scope.shadowed)
            if (targetId) {
                reg.writes.push({
                    entityId: targetId,
                    file: ctx.normFile,
                    symbol,
                    line,
                    kind: 'dispatch',
                    batched: true,
                })
                return
            }
        }

        // Zustand `useCart.setState(...)` / `useCart.subscribe(...)`
        if (reg.activeLibs.has('zustand')) {
            const recvSym = resolveExprToSymbol(recv, ctx, reg.files, scope.shadowed)
            if (recvSym) {
                const eid = reg.symbolToEntity.get(symKey(recvSym.file, recvSym.localName))
                if (eid && reg.entities.get(eid)?.library === 'zustand') {
                    if (methodName === 'setState') {
                        reg.writes.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'setter', batched: true })
                        return
                    }
                    if (methodName === 'subscribe') {
                        reg.reads.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'subscribe' })
                        return
                    }
                }
            }

            // `useCart.getState().addItem(...)`
            if (ts.isCallExpression(recv)) {
                const innerCallee = unwrapExpr(recv.expression)
                if (ts.isPropertyAccessExpression(innerCallee) && innerCallee.name.text === 'getState') {
                    const storeSym = resolveExprToSymbol(innerCallee.expression, ctx, reg.files, scope.shadowed)
                    if (storeSym) {
                        const eid = reg.symbolToEntity.get(symKey(storeSym.file, storeSym.localName))
                        if (eid && reg.entities.get(eid)?.library === 'zustand') {
                            const meta = reg.storeMeta.get(eid)
                            if (meta?.actionNames.has(methodName) || !ACTION_READ_EXCLUDED_PREFIX_RE.test(methodName)) {
                                reg.writes.push({ entityId: eid, file: ctx.normFile, symbol, line, kind: 'action', batched: true })
                                return
                            }
                        }
                    }
                }
            }
        }

        // Direct store action call on MobX store or Valtio proxy (`cartStore.addItem(...)`)
        const directStoreEid = resolveMutableTargetEntity(recv, scope, classEntityId, ctx, reg, true)
        if (directStoreEid) {
            const ent = reg.entities.get(directStoreEid)
            const meta = reg.storeMeta.get(directStoreEid)
            if (ent?.library === 'mobx' && meta) {
                if (meta.mobxMutatingMethods?.has(methodName)) {
                    reg.writes.push({
                        entityId: directStoreEid,
                        file: ctx.normFile,
                        symbol,
                        line,
                        kind: 'action',
                        batched: true,
                        isDefinitionInternal: inDefBody && directStoreEid === classEntityId,
                    })
                    return
                }
                if (meta.mobxReadOnlyMethods?.has(methodName)) {
                    if (directStoreEid === classEntityId) return
                    reg.reads.push({
                        entityId: directStoreEid,
                        file: ctx.normFile,
                        symbol,
                        line,
                        kind: isInsideMobxObserverOrReaction(call, ctx, scope.shadowed) ? 'subscribe' : 'read',
                        fields: [methodName],
                    })
                    return
                }
            }
            if (ent?.library === 'valtio' && meta?.valtioMethodNames?.has(methodName)) {
                reg.writes.push({
                    entityId: directStoreEid,
                    file: ctx.normFile,
                    symbol,
                    line,
                    kind: 'action',
                })
                return
            }
        }

        // Collection mutating method call on proxy / MobX observable: `appState.items.push(x)`, `this.items.push(x)`
        if (MUTATING_COLLECTION_METHODS.has(methodName)) {
            const mutTargetEid = resolveMutableTargetEntity(recv, scope, classEntityId, ctx, reg)
            if (mutTargetEid) {
                const ent = reg.entities.get(mutTargetEid)
                const batched = ent?.library === 'mobx'
                    ? isInsideActionOrRunInAction(call, ctx, scope.shadowed)
                    : undefined
                reg.writes.push({
                    entityId: mutTargetEid,
                    file: ctx.normFile,
                    symbol,
                    line,
                    kind: ent?.library === 'mobx' && batched ? 'action' : 'mutation',
                    ...(batched !== undefined ? { batched } : {}),
                    isDefinitionInternal: inDefBody && mutTargetEid === classEntityId,
                })
            }
        }
    }
}

function matchQueryOrSwrWriteCall(
    call: ts.CallExpression,
    scope: FunctionScopeBindings,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): string | null {
    const callee = unwrapExpr(call.expression)
    const line = ctx.lineOf(call.getStart(ctx.sf))

    // TanStack Query: `queryClient.invalidateQueries({ queryKey: ['users'] })`, `setQueryData(['users'], ...)`
    if (reg.activeLibs.has('tanstack-query') && ts.isPropertyAccessExpression(callee)) {
        const methodName = callee.name.text
        if (QUERY_INVALIDATE_METHODS.has(methodName) && call.arguments.length >= 1) {
            const recv = unwrapExpr(callee.expression)
            let isQc = false
            if (ts.isIdentifier(recv) && scope.queryClientVars.has(recv.text)) {
                isQc = true
            }
            else {
                const recvSym = resolveExprToSymbol(recv, ctx, reg.files, scope.shadowed)
                if (recvSym && reg.queryClientSymbols.has(symKey(recvSym.file, recvSym.localName))) {
                    isQc = true
                }
                // `queryClient.invalidateQueries` / `setQueryData` are highly distinctive TanStack Query APIs
                else if (methodName === 'invalidateQueries' || methodName === 'setQueryData' || methodName === 'setQueriesData') {
                    isQc = true
                }
            }
            if (isQc) {
                const arg0 = unwrapExpr(call.arguments[0])
                const keyConst = ts.isObjectLiteralExpression(arg0)
                    ? extractQueryKeyFromOptionsObj(arg0, ctx, reg, scope.shadowed)
                    : extractStaticKeyFromExpr(arg0, ctx, reg, scope.shadowed)
                if (keyConst) {
                    const entity = getOrCreateServerEntity(reg, 'tanstack-query', keyConst, ctx.normFile, line, false)
                    return entity.id
                }
            }
        }
    }

    // SWR global `mutate('/api/users', ...)`
    if (reg.activeLibs.has('swr') && call.arguments.length >= 1) {
        let isGlobalMutate = false
        if (ts.isIdentifier(callee) && scope.swrGlobalMutateVars.has(callee.text)) {
            isGlobalMutate = true
        }
        else {
            const sm = matchLibCallee(callee, ctx, 'swr', scope.shadowed)
            if (sm && sm.imported === 'mutate') isGlobalMutate = true
        }
        if (isGlobalMutate) {
            const keyConst = extractStaticKeyFromExpr(call.arguments[0], ctx, reg, scope.shadowed)
            if (keyConst) {
                const entity = getOrCreateServerEntity(reg, 'swr', keyConst, ctx.normFile, line, false)
                return entity.id
            }
        }
    }

    return null
}

function resolveReduxDispatchTarget(
    actionArg: ts.Expression,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    shadowed: ReadonlySet<string>,
): string | null {
    const u = unwrapExpr(actionArg)
    // `dispatch(addItem(payload))`
    if (ts.isCallExpression(u)) {
        const actionCallee = unwrapExpr(u.expression)
        // `cartSlice.actions.addItem(...)`
        if (
            ts.isPropertyAccessExpression(actionCallee)
            && ts.isPropertyAccessExpression(unwrapExpr(actionCallee.expression))
        ) {
            const inner = unwrapExpr(actionCallee.expression) as ts.PropertyAccessExpression
            if (inner.name.text === 'actions') {
                const sliceSym = resolveExprToSymbol(inner.expression, ctx, reg.files, shadowed)
                if (sliceSym) {
                    const eid = reg.symbolToReduxSliceVar.get(symKey(sliceSym.file, sliceSym.localName))
                    if (eid) return eid
                }
            }
        }
        // Named/imported action creator or thunk
        const actSym = resolveExprToSymbol(actionCallee, ctx, reg.files, shadowed)
        if (actSym) {
            const eid = reg.symbolToReduxActionEntity.get(symKey(actSym.file, actSym.localName))
            if (eid) return eid
        }
    }
    // `dispatch({ type: 'cart/addItem', payload })`
    if (ts.isObjectLiteralExpression(u)) {
        for (const prop of u.properties) {
            if (ts.isPropertyAssignment(prop) && getPropertyKeyName(prop.name) === 'type') {
                const t = getStaticString(prop.initializer)
                if (t) {
                    const prefix = t.split('/')[0]
                    const eid = reg.reduxSliceByName.get(prefix)
                    if (eid) return eid
                }
            }
        }
    }
    return null
}

// ---------------------------------------------------------------------------
// Handle Direct Mutations & Property Reads (Valtio, MobX, Zustand getState)
// ---------------------------------------------------------------------------

function resolveMutableTargetEntity(
    expr: ts.Expression,
    scope: FunctionScopeBindings,
    classEntityId: string | null,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
    exactRootOnly = false,
): string | null {
    const chain = getPropertyChain(expr)
    if (!chain) return null
    if (exactRootOnly && chain.props.length > 0) return null

    if (chain.isThis) {
        return classEntityId
    }

    const mobxLocal = scope.mobxLocalStores.get(chain.root)
    if (mobxLocal) return mobxLocal

    const sym = resolveLocalOrImportedSymbol(ctx, chain.root, reg.files, scope.shadowed)
    if (sym) {
        const eid = reg.symbolToEntity.get(symKey(sym.file, sym.localName))
        if (eid) {
            const lib = reg.entities.get(eid)?.library
            if (lib === 'valtio' || lib === 'mobx' || lib === 'zustand') return eid
        }
    }
    return null
}

function handleMutationTarget(
    targetExpr: ts.Expression,
    opNode: ts.Node,
    scope: FunctionScopeBindings,
    classEntityId: string | null,
    inDefBody: boolean,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): void {
    const chain = getPropertyChain(targetExpr)
    if (!chain || (chain.props.length === 0 && !chain.hasElementAccess)) return

    const eid = resolveMutableTargetEntity(targetExpr, scope, classEntityId, ctx, reg)
    if (!eid) return

    const ent = reg.entities.get(eid)
    if (!ent) return

    const line = ctx.lineOf(opNode.getStart(ctx.sf))
    const symbol = getEnclosingSymbol(opNode)
    const batched = ent.library === 'mobx'
        ? isInsideActionOrRunInAction(opNode, ctx, scope.shadowed)
        : undefined
    reg.writes.push({
        entityId: eid,
        file: ctx.normFile,
        symbol,
        line,
        kind: ent.library === 'mobx' && batched ? 'action' : 'mutation',
        ...(batched !== undefined ? { batched } : {}),
        isDefinitionInternal: inDefBody && eid === classEntityId,
    })
}

function isInsideGetAccessor(node: ts.Node): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur && !ts.isSourceFile(cur)) {
        if (ts.isGetAccessorDeclaration(cur)) return true
        if (ts.isMethodDeclaration(cur) || ts.isSetAccessorDeclaration(cur) || ts.isConstructorDeclaration(cur) || ts.isClassLike(cur)) {
            return false
        }
        cur = cur.parent
    }
    return false
}

function handlePropertyRead(
    pa: ts.PropertyAccessExpression,
    scope: FunctionScopeBindings,
    classEntityId: string | null,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): void {
    // Only process outermost property access chain so `store.a.b` doesn't fire twice
    if (ts.isPropertyAccessExpression(pa.parent) && pa.parent.expression === pa) return
    // Ignore if this is the callee of a method call (`store.addItem(...)` or `store.items.push(...)`)
    if (ts.isCallExpression(pa.parent) && pa.parent.expression === pa) return
    // Ignore if this is the LHS of a pure assignment (`store.count = 1`) or `delete store.count`
    if (isLhsOfPureAssignment(pa)) return

    const line = ctx.lineOf(pa.getStart(ctx.sf))
    const symbol = getEnclosingSymbol(pa)

    // 1. Valtio snapshot property access: `snap.count` -> enrich snapshot's `fields`
    const recv = unwrapExpr(pa.expression)
    if (ts.isIdentifier(recv)) {
        const snap = scope.valtioSnapshots.get(recv.text)
        if (snap) {
            snap.fields.add(pa.name.text)
            return
        }
    }

    // 2. `useCart.getState().items` or `useCart.getState().items.length` (Zustand imperative property read)
    if (reg.activeLibs.has('zustand')) {
        let cur: ts.Expression = pa
        let firstFieldAfterGetState: string | null = null
        while (ts.isPropertyAccessExpression(cur)) {
            firstFieldAfterGetState = cur.name.text
            cur = unwrapExpr(cur.expression)
        }
        if (ts.isCallExpression(cur)) {
            const innerCallee = unwrapExpr(cur.expression)
            if (ts.isPropertyAccessExpression(innerCallee) && innerCallee.name.text === 'getState') {
                const storeSym = resolveExprToSymbol(innerCallee.expression, ctx, reg.files, scope.shadowed)
                if (storeSym) {
                    const eid = reg.symbolToEntity.get(symKey(storeSym.file, storeSym.localName))
                    if (eid && reg.entities.get(eid)?.library === 'zustand') {
                        reg.reads.push({
                            entityId: eid,
                            file: ctx.normFile,
                            symbol,
                            line,
                            kind: 'read',
                            ...(firstFieldAfterGetState ? { fields: [firstFieldAfterGetState] } : {}),
                            isWide: false,
                        })
                        return
                    }
                }
            }
        }
    }

    // 3. Direct MobX store or Valtio proxy property read (`cartStore.items`, `appState.count`)
    const chain = getPropertyChain(pa)
    if (!chain || chain.props.length === 0) return

    // Skip `this.*` inside own MobX/Zustand class body (those are internal to the store, not external reads)
    if (chain.isThis && classEntityId) return

    const eid = resolveMutableTargetEntity(pa, scope, null, ctx, reg)
    if (!eid) return
    if (eid === classEntityId) return
    const ent = reg.entities.get(eid)
    if (!ent || (ent.library !== 'mobx' && ent.library !== 'valtio')) return
    // Already recorded as a `derived` read by extractIntraLibraryDerivedEdges
    if (classEntityId !== null && ent.library === 'mobx' && isInsideGetAccessor(pa)) return

    const meta = reg.storeMeta.get(eid)
    const topProp = chain.props[0]
    // Skip accessing a store method reference without calling it? Still okay if it's a getter/data field
    if (meta?.mobxMutatingMethods?.has(topProp) || meta?.valtioMethodNames?.has(topProp)) return

    const kind: StateReadKind = ent.library === 'mobx' && isInsideMobxObserverOrReaction(pa, ctx, scope.shadowed)
        ? 'subscribe'
        : 'read'

    reg.reads.push({
        entityId: eid,
        file: ctx.normFile,
        symbol,
        line,
        kind,
        fields: [topProp],
    })
}

// ---------------------------------------------------------------------------
// Intra-Library Derived Edge Extraction
// ---------------------------------------------------------------------------

function extractIntraLibraryDerivedEdges(ctx: ParsedFileContext, reg: GlobalRegistry): void {
    const { normFile, sf, lineOf, suppressions } = ctx

    for (const stmt of sf.statements) {
        // MobX class getters (`get computedProp() { return otherStore.x }`)
        if (reg.activeLibs.has('mobx') && ts.isClassDeclaration(stmt) && stmt.name) {
            const clsEntityId = reg.symbolToEntity.get(symKey(normFile, stmt.name.text))
            if (!clsEntityId || !reg.mobxClassEntities.has(clsEntityId)) continue
            for (const member of stmt.members) {
                if (!ts.isGetAccessorDeclaration(member) || !member.body) continue
                const gname = getPropertyKeyName(member.name) ?? '<getter>'
                const seen = new Set<string>()
                const walkGetter = (n: ts.Node) => {
                    if (ts.isTypeNode(n)) return
                    if (ts.isPropertyAccessExpression(n)) {
                        const ch = getPropertyChain(n)
                        if (ch && !ch.isThis && ch.props.length > 0) {
                            const sym = resolveLocalOrImportedSymbol(ctx, ch.root, reg.files)
                            if (sym) {
                                const otherId = reg.symbolToEntity.get(symKey(sym.file, sym.localName))
                                if (otherId && otherId !== clsEntityId && reg.entities.get(otherId)?.library === 'mobx' && !seen.has(otherId)) {
                                    seen.add(otherId)
                                    const ln = lineOf(n.getStart(sf))
                                    reg.derivedEdges.push({
                                        fromEntityId: otherId,
                                        toEntityId: clsEntityId,
                                        file: normFile,
                                        line: ln,
                                        via: 'mobx-computed',
                                        suppressed: isSuppressedAtNode(sf, n, suppressions, lineOf),
                                    })
                                    reg.reads.push({
                                        entityId: otherId,
                                        file: normFile,
                                        symbol: `${stmt.name!.text}.${gname}`,
                                        line: ln,
                                        kind: 'derived',
                                        fields: [ch.props[0]],
                                    })
                                }
                            }
                        }
                    }
                    ts.forEachChild(n, walkGetter)
                }
                walkGetter(member.body)
            }
            continue
        }

        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
            const varName = decl.name.text
            const entityId = reg.symbolToEntity.get(symKey(normFile, varName))
            if (!entityId) continue
            const ent = reg.entities.get(entityId)
            if (!ent) continue
            const init = unwrapExpr(decl.initializer)

            // 0. MobX object-literal / factory store / facade getters (`get derived() { return otherStore.x }`)
            if (ent.library === 'mobx') {
                let mobxObj: ts.ObjectLiteralExpression | null = null
                if (ts.isObjectLiteralExpression(init)) {
                    mobxObj = init
                }
                else if (ts.isCallExpression(init) && init.arguments[0]) {
                    mobxObj = resolveLocalObjectLiteral(sf, init.arguments[0])?.obj ?? null
                }
                if (mobxObj) {
                    for (const prop of mobxObj.properties) {
                        if (!ts.isGetAccessorDeclaration(prop) || !prop.body) continue
                        const gname = getPropertyKeyName(prop.name) ?? '<getter>'
                        const seen = new Set<string>()
                        const walkGetter = (n: ts.Node) => {
                            if (ts.isTypeNode(n)) return
                            if (ts.isPropertyAccessExpression(n)) {
                                const ch = getPropertyChain(n)
                                if (ch && !ch.isThis && ch.props.length > 0) {
                                    const sym = resolveLocalOrImportedSymbol(ctx, ch.root, reg.files)
                                    if (sym) {
                                        const otherId = reg.symbolToEntity.get(symKey(sym.file, sym.localName))
                                        if (otherId && otherId !== entityId && reg.entities.get(otherId)?.library === 'mobx' && !seen.has(otherId)) {
                                            seen.add(otherId)
                                            const ln = lineOf(n.getStart(sf))
                                            reg.derivedEdges.push({
                                                fromEntityId: otherId,
                                                toEntityId: entityId,
                                                file: normFile,
                                                line: ln,
                                                via: 'mobx-computed',
                                                suppressed: isSuppressedAtNode(sf, n, suppressions, lineOf),
                                            })
                                            reg.reads.push({
                                                entityId: otherId,
                                                file: normFile,
                                                symbol: `${varName}.${gname}`,
                                                line: ln,
                                                kind: 'derived',
                                                fields: [ch.props[0]],
                                            })
                                        }
                                    }
                                }
                            }
                            ts.forEachChild(n, walkGetter)
                        }
                        walkGetter(prop.body)
                    }
                }
                continue
            }

            if (!ts.isCallExpression(init)) continue

            // 1. Jotai derived atoms & write-only action atoms
            if (ent.library === 'jotai') {
                const jm = matchLibCallee(init.expression, ctx, 'jotai', new Set())
                if (!jm) continue

                if ((jm.imported === 'atom' || jm.imported === 'atomWithDefault') && init.arguments.length >= 1) {
                    const arg0 = unwrapExpr(init.arguments[0])
                    if (ts.isArrowFunction(arg0) || ts.isFunctionExpression(arg0)) {
                        extractGetParamDerivedEdges(arg0, entityId, varName, 'derived-atom', ctx, reg)
                    }
                    // Write function: `atom(readOrNull, (get, set, ...) => ...)`
                    if (jm.imported === 'atom' && init.arguments.length >= 2) {
                        const arg1 = unwrapExpr(init.arguments[1])
                        if (ts.isArrowFunction(arg1) || ts.isFunctionExpression(arg1)) {
                            extractJotaiWriteFnOps(arg1, varName, ctx, reg)
                        }
                    }
                }
                else if (JOTAI_WRAPPER_DERIVED.has(jm.imported) && init.arguments.length >= 1) {
                    const baseId = resolveAtomOrFamilyExpr(init.arguments[0], ctx, reg)
                    if (baseId && baseId !== entityId) {
                        const ln = lineOf(init.getStart(sf))
                        reg.derivedEdges.push({
                            fromEntityId: baseId,
                            toEntityId: entityId,
                            file: normFile,
                            line: ln,
                            via: 'derived-atom',
                            suppressed: isSuppressedAtNode(sf, init, suppressions, lineOf),
                        })
                        reg.reads.push({
                            entityId: baseId,
                            file: normFile,
                            symbol: varName,
                            line: ln,
                            kind: 'derived',
                        })
                    }
                }
                else if (jm.imported === 'atomFamily' && init.arguments.length >= 1) {
                    const fn = unwrapExpr(init.arguments[0])
                    if (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) {
                        const retCall = findReturnedAtomCall(fn, ctx)
                        if (retCall && retCall.arguments[0]) {
                            const rArg0 = unwrapExpr(retCall.arguments[0])
                            if (ts.isArrowFunction(rArg0) || ts.isFunctionExpression(rArg0)) {
                                extractGetParamDerivedEdges(rArg0, entityId, varName, 'derived-atom', ctx, reg)
                            }
                        }
                    }
                }
            }

            // 2. Recoil selectors
            else if (ent.library === 'recoil' && ent.isDerived && init.arguments.length >= 1) {
                const cfg = unwrapExpr(init.arguments[0])
                if (ts.isObjectLiteralExpression(cfg)) {
                    for (const prop of cfg.properties) {
                        const pname = ts.isPropertyAssignment(prop) || ts.isMethodDeclaration(prop)
                            ? getPropertyKeyName(prop.name)
                            : null
                        if (pname !== 'get') continue
                        const getFn = ts.isPropertyAssignment(prop) ? unwrapExpr(prop.initializer) : prop
                        if (ts.isArrowFunction(getFn) || ts.isFunctionExpression(getFn) || ts.isMethodDeclaration(getFn)) {
                            // selectorFamily has `(param) => ({ get }) => ...`
                            let innerFn: ts.FunctionLikeDeclarationBase = getFn
                            if (getFn.body && !ts.isBlock(getFn.body)) {
                                const b = unwrapExpr(getFn.body)
                                if (ts.isArrowFunction(b) || ts.isFunctionExpression(b)) innerFn = b
                            }
                            extractRecoilGetDerivedEdges(innerFn, entityId, varName, ctx, reg)
                        }
                    }
                }
            }

            // 3. Valtio `derive({ prop: (get) => get(otherProxy).x })`
            else if (ent.library === 'valtio' && ent.isDerived && init.arguments.length >= 1) {
                const cfg = unwrapExpr(init.arguments[0])
                if (ts.isObjectLiteralExpression(cfg)) {
                    for (const prop of cfg.properties) {
                        const fn = ts.isPropertyAssignment(prop)
                            ? unwrapExpr(prop.initializer)
                            : ts.isMethodDeclaration(prop) ? prop : null
                        if (fn && (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn) || ts.isMethodDeclaration(fn))) {
                            extractGetParamDerivedEdges(fn, entityId, varName, 'derived-atom', ctx, reg)
                        }
                    }
                }
            }

            // 4. Redux `createSelector([selA, selB], combiner)` or `createSelector(selA, selB, combiner)`
            else if (ent.library === 'redux' && ent.isDerived && init.arguments.length >= 2) {
                const inputs: ts.Expression[] = []
                const firstArg = unwrapExpr(init.arguments[0])
                if (ts.isArrayLiteralExpression(firstArg)) {
                    for (const el of firstArg.elements) {
                        if (!ts.isSpreadElement(el)) inputs.push(el)
                    }
                }
                else {
                    for (let i = 0; i < init.arguments.length - 1; i++) {
                        inputs.push(init.arguments[i])
                    }
                }
                const seenFrom = new Set<string>()
                for (const inp of inputs) {
                    const u = unwrapExpr(inp)
                    const ln = lineOf(u.getStart(sf))
                    const sym = resolveExprToSymbol(u, ctx, reg.files)
                    if (sym) {
                        const selDef = reg.reduxSelectors.get(symKey(sym.file, sym.localName))
                        if (selDef) {
                            if (selDef.entityId && selDef.entityId !== entityId && !seenFrom.has(selDef.entityId)) {
                                seenFrom.add(selDef.entityId)
                                reg.derivedEdges.push({
                                    fromEntityId: selDef.entityId,
                                    toEntityId: entityId,
                                    file: normFile,
                                    line: ln,
                                    via: 'reselect',
                                    suppressed: isSuppressedAtNode(sf, u, suppressions, lineOf),
                                })
                                reg.reads.push({
                                    entityId: selDef.entityId,
                                    file: normFile,
                                    symbol: varName,
                                    line: ln,
                                    kind: 'derived',
                                })
                            }
                            else {
                                for (const [sliceName, fields] of selDef.sliceReads) {
                                    const sliceId = reg.reduxSliceByName.get(sliceName)
                                    if (sliceId && sliceId !== entityId && !seenFrom.has(sliceId)) {
                                        seenFrom.add(sliceId)
                                        reg.derivedEdges.push({
                                            fromEntityId: sliceId,
                                            toEntityId: entityId,
                                            file: normFile,
                                            line: ln,
                                            via: 'reselect',
                                            suppressed: isSuppressedAtNode(sf, u, suppressions, lineOf),
                                        })
                                        reg.reads.push({
                                            entityId: sliceId,
                                            file: normFile,
                                            symbol: varName,
                                            line: ln,
                                            kind: 'derived',
                                            ...(fields.size > 0 ? { fields: [...fields].sort() } : {}),
                                        })
                                    }
                                }
                            }
                            continue
                        }
                    }
                    // Inline selector `(s) => s.cart.items`
                    const inlineReads = extractReduxSliceReadsFromSelectorFn(u)
                    for (const [sliceName, fields] of inlineReads) {
                        const sliceId = reg.reduxSliceByName.get(sliceName)
                        if (sliceId && sliceId !== entityId && !seenFrom.has(sliceId)) {
                            seenFrom.add(sliceId)
                            reg.derivedEdges.push({
                                fromEntityId: sliceId,
                                toEntityId: entityId,
                                file: normFile,
                                line: ln,
                                via: 'reselect',
                                suppressed: isSuppressedAtNode(sf, u, suppressions, lineOf),
                            })
                            reg.reads.push({
                                entityId: sliceId,
                                file: normFile,
                                symbol: varName,
                                line: ln,
                                kind: 'derived',
                                ...(fields.size > 0 ? { fields: [...fields].sort() } : {}),
                            })
                        }
                    }
                }
            }
        }
    }
}

function findReturnedAtomCall(fn: ts.ArrowFunction | ts.FunctionExpression, ctx: ParsedFileContext): ts.CallExpression | null {
    if (!ts.isBlock(fn.body)) {
        const b = unwrapExpr(fn.body)
        if (ts.isCallExpression(b)) {
            const jm = matchLibCallee(b.expression, ctx, 'jotai', new Set())
            if (jm?.imported === 'atom') return b
        }
        return null
    }
    for (const stmt of fn.body.statements) {
        if (ts.isReturnStatement(stmt) && stmt.expression) {
            const ret = unwrapExpr(stmt.expression)
            if (ts.isCallExpression(ret)) {
                const jm = matchLibCallee(ret.expression, ctx, 'jotai', new Set())
                if (jm?.imported === 'atom') return ret
            }
        }
    }
    return null
}

function extractGetParamDerivedEdges(
    fn: ts.FunctionLikeDeclarationBase,
    toEntityId: string,
    ownerName: string,
    via: StateDerivedVia,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): void {
    if (!fn.body || fn.parameters.length === 0) return
    const p0 = fn.parameters[0].name
    if (!ts.isIdentifier(p0)) return
    const getParam = p0.text
    const seen = new Set<string>()

    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (ts.isTypeNode(n)) return
        if (n !== fn && ts.isFunctionLike(n)) {
            const inner = new Set(shadowed)
            for (const p of n.parameters) collectBindingIdentifiers(p.name, inner)
            const body = getFunctionBody(n)
            if (body) walk(body, inner)
            return
        }
        if (ts.isCallExpression(n) && n.arguments.length >= 1) {
            const c = unwrapExpr(n.expression)
            if (ts.isIdentifier(c) && c.text === getParam && !shadowed.has(getParam)) {
                const fromId = resolveAtomOrFamilyExpr(n.arguments[0], ctx, reg, shadowed)
                if (fromId && fromId !== toEntityId && !seen.has(fromId)) {
                    seen.add(fromId)
                    const ln = ctx.lineOf(n.getStart(ctx.sf))
                    reg.derivedEdges.push({
                        fromEntityId: fromId,
                        toEntityId,
                        file: ctx.normFile,
                        line: ln,
                        via,
                        suppressed: isSuppressedAtNode(ctx.sf, n, ctx.suppressions, ctx.lineOf),
                    })
                    reg.reads.push({
                        entityId: fromId,
                        file: ctx.normFile,
                        symbol: ownerName,
                        line: ln,
                        kind: 'derived',
                    })
                }
            }
        }
        ts.forEachChild(n, ch => walk(ch, shadowed))
    }
    walk(fn.body, new Set())
}

function extractJotaiWriteFnOps(
    fn: ts.ArrowFunction | ts.FunctionExpression,
    ownerName: string,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): void {
    if (!fn.body) return
    const getParam = fn.parameters[0] && ts.isIdentifier(fn.parameters[0].name) ? fn.parameters[0].name.text : null
    const setParam = fn.parameters[1] && ts.isIdentifier(fn.parameters[1].name) ? fn.parameters[1].name.text : null

    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (ts.isTypeNode(n)) return
        if (n !== fn && ts.isFunctionLike(n)) {
            const inner = new Set(shadowed)
            for (const p of n.parameters) collectBindingIdentifiers(p.name, inner)
            const body = getFunctionBody(n)
            if (body) walk(body, inner)
            return
        }
        if (ts.isCallExpression(n) && n.arguments.length >= 1) {
            const c = unwrapExpr(n.expression)
            if (ts.isIdentifier(c) && !shadowed.has(c.text)) {
                if (getParam && c.text === getParam) {
                    const targetId = resolveAtomOrFamilyExpr(n.arguments[0], ctx, reg, shadowed)
                    if (targetId) {
                        reg.reads.push({
                            entityId: targetId,
                            file: ctx.normFile,
                            symbol: ownerName,
                            line: ctx.lineOf(n.getStart(ctx.sf)),
                            kind: 'read',
                        })
                    }
                }
                else if (setParam && c.text === setParam) {
                    const targetId = resolveAtomOrFamilyExpr(n.arguments[0], ctx, reg, shadowed)
                    if (targetId) {
                        reg.writes.push({
                            entityId: targetId,
                            file: ctx.normFile,
                            symbol: ownerName,
                            line: ctx.lineOf(n.getStart(ctx.sf)),
                            kind: 'setter',
                        })
                    }
                }
            }
        }
        ts.forEachChild(n, ch => walk(ch, shadowed))
    }
    walk(fn.body, new Set())
}

function extractRecoilGetDerivedEdges(
    fn: ts.FunctionLikeDeclarationBase,
    toEntityId: string,
    ownerName: string,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): void {
    if (!fn.body || fn.parameters.length === 0) return
    const p0 = fn.parameters[0].name
    let getIdent: string | null = null
    let optsIdent: string | null = null

    if (ts.isObjectBindingPattern(p0)) {
        for (const el of p0.elements) {
            const pname = el.propertyName
                ? (ts.isIdentifier(el.propertyName) ? el.propertyName.text : null)
                : (ts.isIdentifier(el.name) ? el.name.text : null)
            if (pname === 'get' && ts.isIdentifier(el.name)) {
                getIdent = el.name.text
            }
        }
    }
    else if (ts.isIdentifier(p0)) {
        optsIdent = p0.text
    }
    if (!getIdent && !optsIdent) return

    const seen = new Set<string>()
    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (ts.isTypeNode(n)) return
        if (n !== fn && ts.isFunctionLike(n)) {
            const inner = new Set(shadowed)
            for (const p of n.parameters) collectBindingIdentifiers(p.name, inner)
            const body = getFunctionBody(n)
            if (body) walk(body, inner)
            return
        }
        if (ts.isCallExpression(n) && n.arguments.length >= 1) {
            const c = unwrapExpr(n.expression)
            const isGetCall = (getIdent && ts.isIdentifier(c) && c.text === getIdent && !shadowed.has(getIdent))
                || (optsIdent
                    && ts.isPropertyAccessExpression(c)
                    && c.name.text === 'get'
                    && ts.isIdentifier(unwrapExpr(c.expression))
                    && (unwrapExpr(c.expression) as ts.Identifier).text === optsIdent
                    && !shadowed.has(optsIdent))
            if (isGetCall) {
                const fromId = resolveAtomOrFamilyExpr(n.arguments[0], ctx, reg, shadowed)
                if (fromId && fromId !== toEntityId && !seen.has(fromId)) {
                    seen.add(fromId)
                    const ln = ctx.lineOf(n.getStart(ctx.sf))
                    reg.derivedEdges.push({
                        fromEntityId: fromId,
                        toEntityId,
                        file: ctx.normFile,
                        line: ln,
                        via: 'recoil-selector',
                        suppressed: isSuppressedAtNode(ctx.sf, n, ctx.suppressions, ctx.lineOf),
                    })
                    reg.reads.push({
                        entityId: fromId,
                        file: ctx.normFile,
                        symbol: ownerName,
                        line: ln,
                        kind: 'derived',
                    })
                }
            }
        }
        ts.forEachChild(n, ch => walk(ch, shadowed))
    }
    walk(fn.body, new Set())
}

// ---------------------------------------------------------------------------
// Cross-Library Effect Bridge Analysis
// ---------------------------------------------------------------------------

function collectReadEntitiesInExpr(
    node: ts.Node,
    scope: FunctionScopeBindings,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): Set<string> {
    const readIds = new Set<string>()
    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (ts.isTypeNode(n)) return
        if (ts.isFunctionLike(n)) {
            const inner = new Set(shadowed)
            for (const p of n.parameters) collectBindingIdentifiers(p.name, inner)
            const body = getFunctionBody(n)
            if (body) walk(body, inner)
            return
        }
        // Check direct reads: `store.get(a)`, `useCart.getState()`, `appState.count`, `mobxStore.count`
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                if (callee.name.text === 'get' && n.arguments.length >= 1 && reg.activeLibs.has('jotai')) {
                    const recvSym = resolveExprToSymbol(callee.expression, ctx, reg.files, shadowed)
                    if (recvSym && reg.jotaiStoreSymbols.has(symKey(recvSym.file, recvSym.localName))) {
                        const eid = resolveAtomOrFamilyExpr(n.arguments[0], ctx, reg, shadowed)
                        if (eid) readIds.add(eid)
                    }
                }
                else if (callee.name.text === 'getState' && reg.activeLibs.has('zustand')) {
                    // Only treat `useCart.getState()` as a read if NOT calling an action `useCart.getState().setFoo(...)`
                    let isActionCall = false
                    if (ts.isPropertyAccessExpression(n.parent) && n.parent.expression === n && ts.isCallExpression(n.parent.parent)) {
                        const mname = n.parent.name.text
                        const storeSym = resolveExprToSymbol(callee.expression, ctx, reg.files, shadowed)
                        if (storeSym) {
                            const eid = reg.symbolToEntity.get(symKey(storeSym.file, storeSym.localName))
                            const meta = eid ? reg.storeMeta.get(eid) : undefined
                            if (meta?.actionNames.has(mname) || !ACTION_READ_EXCLUDED_PREFIX_RE.test(mname)) {
                                isActionCall = true
                            }
                        }
                    }
                    if (!isActionCall) {
                        const storeSym = resolveExprToSymbol(callee.expression, ctx, reg.files, shadowed)
                        if (storeSym) {
                            const eid = reg.symbolToEntity.get(symKey(storeSym.file, storeSym.localName))
                            if (eid && reg.entities.get(eid)?.library === 'zustand') readIds.add(eid)
                        }
                    }
                }
            }
        }
        if (ts.isPropertyAccessExpression(n)) {
            if (
                !(ts.isPropertyAccessExpression(n.parent) && n.parent.expression === n)
                && !(ts.isCallExpression(n.parent) && n.parent.expression === n)
                && !isLhsOfPureAssignment(n)
            ) {
                const eid = resolveMutableTargetEntity(n, scope, null, ctx, reg)
                if (eid) {
                    const lib = reg.entities.get(eid)?.library
                    if (lib === 'valtio' || lib === 'mobx') readIds.add(eid)
                }
            }
        }
        if (ts.isIdentifier(n) && isIdentifierReferencePosition(n) && !shadowed.has(n.text)) {
            const bound = scope.readBindings.get(n.text)
            if (bound) {
                for (const id of bound) readIds.add(id)
            }
        }
        ts.forEachChild(n, ch => walk(ch, shadowed))
    }
    walk(node, new Set())
    return readIds
}

function collectWrittenEntitiesInEffect(
    cbNode: ts.Node,
    scope: FunctionScopeBindings,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): Map<string, boolean> {
    // entityId -> allWritesSuppressed
    const written = new Map<string, boolean>()
    const recordWrite = (entityId: string, node: ts.Node) => {
        const supp = isSuppressedAtNode(ctx.sf, node, ctx.suppressions, ctx.lineOf)
        const prev = written.get(entityId)
        written.set(entityId, prev === undefined ? supp : (prev && supp))
    }

    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (ts.isTypeNode(n)) return
        if (n !== cbNode && ts.isFunctionLike(n)) {
            const inner = new Set(shadowed)
            for (const p of n.parameters) collectBindingIdentifiers(p.name, inner)
            const body = getFunctionBody(n)
            if (body) walk(body, inner)
            return
        }
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && !shadowed.has(callee.text)) {
                const handle = scope.writeHandles.get(callee.text)
                if (handle) {
                    recordWrite(handle.entityId, n)
                }
                else if (reg.activeLibs.has('redux') && scope.dispatchVars.has(callee.text) && n.arguments.length >= 1) {
                    const tid = resolveReduxDispatchTarget(n.arguments[0], ctx, reg, shadowed)
                    if (tid) recordWrite(tid, n)
                }
            }
            const qTarget = matchQueryOrSwrWriteCall(n, scope, ctx, reg)
            if (qTarget) recordWrite(qTarget, n)

            if (ts.isPropertyAccessExpression(callee)) {
                const mname = callee.name.text
                const recv = unwrapExpr(callee.expression)
                if (mname === 'set' && n.arguments.length >= 1 && reg.activeLibs.has('jotai')) {
                    const recvSym = resolveExprToSymbol(recv, ctx, reg.files, shadowed)
                    if (recvSym && reg.jotaiStoreSymbols.has(symKey(recvSym.file, recvSym.localName))) {
                        const eid = resolveAtomOrFamilyExpr(n.arguments[0], ctx, reg, shadowed)
                        if (eid) recordWrite(eid, n)
                    }
                }
                else if (mname === 'dispatch' && n.arguments.length >= 1 && reg.activeLibs.has('redux')) {
                    const tid = resolveReduxDispatchTarget(n.arguments[0], ctx, reg, shadowed)
                    if (tid) recordWrite(tid, n)
                }
                else if (mname === 'setState' && reg.activeLibs.has('zustand')) {
                    const recvSym = resolveExprToSymbol(recv, ctx, reg.files, shadowed)
                    if (recvSym) {
                        const eid = reg.symbolToEntity.get(symKey(recvSym.file, recvSym.localName))
                        if (eid && reg.entities.get(eid)?.library === 'zustand') recordWrite(eid, n)
                    }
                }
                else if (ts.isCallExpression(recv) && reg.activeLibs.has('zustand')) {
                    const ic = unwrapExpr(recv.expression)
                    if (ts.isPropertyAccessExpression(ic) && ic.name.text === 'getState') {
                        const storeSym = resolveExprToSymbol(ic.expression, ctx, reg.files, shadowed)
                        if (storeSym) {
                            const eid = reg.symbolToEntity.get(symKey(storeSym.file, storeSym.localName))
                            if (eid && reg.entities.get(eid)?.library === 'zustand') {
                                const meta = reg.storeMeta.get(eid)
                                if (meta?.actionNames.has(mname) || !ACTION_READ_EXCLUDED_PREFIX_RE.test(mname)) {
                                    recordWrite(eid, n)
                                }
                            }
                        }
                    }
                }
                else {
                    if (ts.isIdentifier(recv) && recv.text === 'Object' && mname === 'assign' && n.arguments.length >= 1) {
                        const targetEid = resolveMutableTargetEntity(n.arguments[0], scope, null, ctx, reg)
                        if (targetEid) recordWrite(targetEid, n)
                    }
                    const directEid = resolveMutableTargetEntity(recv, scope, null, ctx, reg, true)
                    if (directEid) {
                        const meta = reg.storeMeta.get(directEid)
                        if (meta?.mobxMutatingMethods?.has(mname) || meta?.valtioMethodNames?.has(mname)) {
                            recordWrite(directEid, n)
                        }
                    }
                    if (MUTATING_COLLECTION_METHODS.has(mname)) {
                        const mutEid = resolveMutableTargetEntity(recv, scope, null, ctx, reg)
                        if (mutEid) recordWrite(mutEid, n)
                    }
                }
            }
        }
        else if (ts.isBinaryExpression(n) && ASSIGNMENT_OPS.has(n.operatorToken.kind)) {
            const ch = getPropertyChain(n.left)
            if (ch && (ch.props.length > 0 || ch.hasElementAccess)) {
                const eid = resolveMutableTargetEntity(n.left, scope, null, ctx, reg)
                if (eid) recordWrite(eid, n)
            }
        }
        else if (
            (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
            && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
        ) {
            const ch = getPropertyChain(n.operand)
            if (ch && (ch.props.length > 0 || ch.hasElementAccess)) {
                const eid = resolveMutableTargetEntity(n.operand, scope, null, ctx, reg)
                if (eid) recordWrite(eid, n)
            }
        }
        else if (ts.isDeleteExpression(n)) {
            const ch = getPropertyChain(n.expression)
            if (ch && (ch.props.length > 0 || ch.hasElementAccess)) {
                const eid = resolveMutableTargetEntity(n.expression, scope, null, ctx, reg)
                if (eid) recordWrite(eid, n)
            }
        }
        ts.forEachChild(n, ch => walk(ch, shadowed))
    }
    walk(cbNode, new Set())
    return written
}

function analyzeEffectBridge(
    call: ts.CallExpression,
    scope: FunctionScopeBindings,
    effectLine: number,
    effectSuppressed: boolean,
    ctx: ParsedFileContext,
    reg: GlobalRegistry,
): void {
    if (call.arguments.length === 0) return
    const cb = call.arguments[0]
    const deps = call.arguments[1]

    const readIds = collectReadEntitiesInExpr(cb, scope, ctx, reg)
    if (deps) {
        const depReads = collectReadEntitiesInExpr(deps, scope, ctx, reg)
        for (const id of depReads) readIds.add(id)
    }
    if (readIds.size === 0) return

    const written = collectWrittenEntitiesInEffect(cb, scope, ctx, reg)
    if (written.size === 0) return

    for (const fromId of readIds) {
        for (const [toId, writeSuppressed] of written) {
            if (fromId === toId) continue
            reg.derivedEdges.push({
                fromEntityId: fromId,
                toEntityId: toId,
                file: ctx.normFile,
                line: effectLine,
                via: 'effect',
                suppressed: effectSuppressed || writeSuppressed,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Phase 3: Tarjan SCC Cycle Detection & Diagnostics
// ---------------------------------------------------------------------------

function detectCrossLibraryCycles(
    entities: ReadonlyMap<string, StateEntity>,
    derivedEdges: readonly InternalDerivedEdge[],
): CrossLibraryCycle[] {
    if (derivedEdges.length === 0) return []

    // Build adjacency list: from -> edges
    const adj = new Map<string, InternalDerivedEdge[]>()
    const nodes = new Set<string>()
    for (const edge of derivedEdges) {
        if (edge.fromEntityId === edge.toEntityId) continue
        nodes.add(edge.fromEntityId)
        nodes.add(edge.toEntityId)
        let list = adj.get(edge.fromEntityId)
        if (!list) {
            list = []
            adj.set(edge.fromEntityId, list)
        }
        list.push(edge)
    }

    // Tarjan's Strongly Connected Components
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

        const outgoing = adj.get(v) ?? []
        for (const edge of outgoing) {
            const w = edge.toEntityId
            if (!indices.has(w)) {
                strongConnect(w)
                lowlink.set(v, Math.min(lowlink.get(v)!, lowlink.get(w)!))
            }
            else if (onStack.has(w)) {
                lowlink.set(v, Math.min(lowlink.get(v)!, indices.get(w)!))
            }
        }

        if (lowlink.get(v) === indices.get(v)) {
            const comp: string[] = []
            while (true) {
                const w = stack.pop()!
                onStack.delete(w)
                comp.push(w)
                if (w === v) break
            }
            if (comp.length >= 2) {
                sccs.push(comp)
            }
        }
    }

    for (const v of [...nodes].sort()) {
        if (!indices.has(v)) strongConnect(v)
    }

    const cycles: CrossLibraryCycle[] = []

    for (const scc of sccs) {
        const sccSet = new Set(scc)
        const internalEdges = derivedEdges.filter(
            e => e.fromEntityId !== e.toEntityId && sccSet.has(e.fromEntityId) && sccSet.has(e.toEntityId),
        )
        if (internalEdges.length < 2) continue

        // Suppress if any edge in the cycle has `// archray-ok:`
        if (internalEdges.some(e => e.suppressed)) continue

        // Order entities along an actual directed cycle inside the SCC
        const orderedIds = orderSccCycle(scc, internalEdges)
        const orderedEntities = orderedIds
            .map(id => entities.get(id))
            .filter((e): e is StateEntity => e !== undefined)
        if (orderedEntities.length < 2) continue

        const uniqueLibs = new Set<StateLibrary>(orderedEntities.map(e => e.library))
        const uniqueFiles = new Set<string>(internalEdges.map(e => e.file))
        const hasEffectOrInvalidation = internalEdges.some(
            e => e.via === 'effect' || e.via === 'query-invalidation',
        )

        // Emit ONLY when:
        // - spans >= 2 distinct libraries, OR
        // - spans >= 2 distinct files via effect/query-invalidation edges
        // (Avoids duplicating pure intra-library Jotai/Recoil derived cycles already reported by ecosystemAtoms.ts)
        const qualifies = uniqueLibs.size >= 2 || (hasEffectOrInvalidation && uniqueFiles.size >= 2)
        if (!qualifies) continue

        // Deterministic anchor: earliest edge by (file, line)
        const sortedEdges = [...internalEdges].sort((a, b) =>
            a.file.localeCompare(b.file) || a.line - b.line || a.fromEntityId.localeCompare(b.fromEntityId),
        )
        const anchor = sortedEdges[0]
        const libraries = [...uniqueLibs].sort() as StateLibrary[]
        const files = [...uniqueFiles].sort()
        const vias = [...new Set(internalEdges.map(e => e.via))].sort() as StateDerivedVia[]
        const names = orderedEntities.map(e => e.name)
        const chainStr = [...names, names[0]].join(' → ')

        const detail = libraries.length >= 2
            ? `Cross-library state feedback cycle across ${libraries.join(' ↔ ')}: ${chainStr}`
            : `Cross-file reactive state feedback cycle across ${files.length} files (${libraries[0]}): ${chainStr}`
        const fix = libraries.length >= 2
            ? `Designate one state library as the single source of truth for ${names.join(' / ')} and derive dependent state synchronously instead of syncing bidirectionally via effects.`
            : `Break the cross-file effect feedback loop (${chainStr}) by deriving state synchronously or unifying ownership in one store.`

        cycles.push({
            entities: orderedEntities.map(e => e.id),
            names,
            libraries,
            files,
            vias,
            line: anchor.line,
            file: anchor.file,
            detail,
            fix,
        })
    }

    cycles.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.entities[0].localeCompare(b.entities[0]))
    return cycles
}

function orderSccCycle(scc: string[], internalEdges: readonly InternalDerivedEdge[]): string[] {
    const sortedNodes = [...scc].sort()
    const start = sortedNodes[0]
    const outMap = new Map<string, string[]>()
    for (const e of internalEdges) {
        let list = outMap.get(e.fromEntityId)
        if (!list) {
            list = []
            outMap.set(e.fromEntityId, list)
        }
        if (!list.includes(e.toEntityId)) list.push(e.toEntityId)
    }
    for (const list of outMap.values()) list.sort()

    // Simple BFS/DFS ordering starting from lexicographically smallest node
    const visited = new Set<string>([start])
    const order: string[] = [start]
    let cur = start
    while (order.length < scc.length) {
        const nexts = outMap.get(cur) ?? []
        const unvisited = nexts.find(n => !visited.has(n))
        if (unvisited) {
            visited.add(unvisited)
            order.push(unvisited)
            cur = unvisited
        }
        else {
            const remaining = sortedNodes.find(n => !visited.has(n))
            if (!remaining) break
            visited.add(remaining)
            order.push(remaining)
            cur = remaining
        }
    }
    return order
}

// ---------------------------------------------------------------------------
// Deduplication & Sorting Helpers
// ---------------------------------------------------------------------------

function dedupeReads(reads: StateReadSite[]): StateReadSite[] {
    const map = new Map<string, StateReadSite>()
    for (const r of reads) {
        const key = `${r.entityId}\0${r.file}\0${r.symbol}\0${r.line}\0${r.kind}`
        const existing = map.get(key)
        if (!existing) {
            map.set(key, {
                ...r,
                ...(r.fields && r.fields.length > 0 ? { fields: [...new Set(r.fields)].sort() } : {}),
            })
        }
        else if (r.fields && r.fields.length > 0) {
            const merged = new Set([...(existing.fields ?? []), ...r.fields])
            existing.fields = [...merged].sort()
        }
    }
    return [...map.values()].sort(
        (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.entityId.localeCompare(b.entityId) || a.kind.localeCompare(b.kind),
    )
}

function dedupeWrites(writes: InternalWriteSite[]): InternalWriteSite[] {
    const map = new Map<string, InternalWriteSite>()
    for (const w of writes) {
        const key = `${w.entityId}\0${w.file}\0${w.symbol}\0${w.line}\0${w.kind}`
        const existing = map.get(key)
        if (!existing) {
            map.set(key, w)
        }
        else {
            // Non-definition-internal takes precedence if same line has both
            if (existing.isDefinitionInternal && !w.isDefinitionInternal) {
                existing.isDefinitionInternal = false
            }
        }
    }
    return [...map.values()].sort(
        (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.entityId.localeCompare(b.entityId) || a.kind.localeCompare(b.kind),
    )
}

function dedupeDerivedEdges(edges: InternalDerivedEdge[]): InternalDerivedEdge[] {
    const map = new Map<string, InternalDerivedEdge>()
    for (const e of edges) {
        if (e.fromEntityId === e.toEntityId) continue
        const key = `${e.fromEntityId}\0${e.toEntityId}\0${e.file}\0${e.line}\0${e.via}`
        const existing = map.get(key)
        if (!existing) {
            map.set(key, e)
        }
        else {
            existing.suppressed = existing.suppressed || e.suppressed
        }
    }
    return [...map.values()].sort(
        (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.fromEntityId.localeCompare(b.fromEntityId) || a.toEntityId.localeCompare(b.toEntityId),
    )
}

// ---------------------------------------------------------------------------
// Main Entrypoint: analyzeStateIr
// ---------------------------------------------------------------------------

export function analyzeStateIr(sources: ReadonlyMap<string, string>): StateIrReport {
    // Filter out non-code, .d.ts, and test files
    const analyzableFiles = new Map<string, string>()
    for (const [rawFile, content] of sources) {
        const norm = normalizePath(rawFile)
        if (!isAnalyzableFile(norm)) continue
        analyzableFiles.set(norm, content)
    }

    // Fast repo-wide gate (~0ms when no state libraries are imported)
    const { activeLibs, selectedFiles } = selectFilesToParse(analyzableFiles)
    if (activeLibs.size === 0 || selectedFiles.size === 0) {
        return {
            entities: [],
            reads: [],
            writes: [],
            derivedEdges: [],
            librariesDetected: [],
            crossLibraryCycles: [],
            scatteredWriters: [],
            writeOnlyEntities: [],
            readOnlyEntities: [],
        }
    }

    const allNormSet = new Set(analyzableFiles.keys())
    const parsedFiles = new Map<string, ParsedFileContext>()
    for (const normFile of [...selectedFiles].sort()) {
        const content = analyzableFiles.get(normFile)!
        parsedFiles.set(normFile, parseFileContext(normFile, content, allNormSet))
    }

    // Refine activeLibs to only libraries that have actual runtime imports (or plainStore calls)
    const runtimeActiveLibs = new Set<StateLibrary>()
    for (const ctx of parsedFiles.values()) {
        for (const item of ctx.libImports.named.values()) {
            if (item.lib !== 'react') runtimeActiveLibs.add(item.lib)
        }
        for (const item of ctx.libImports.namespaces.values()) {
            if (item.lib !== 'react') runtimeActiveLibs.add(item.lib)
        }
        for (const item of ctx.libImports.defaults.values()) {
            if (item.lib !== 'react') runtimeActiveLibs.add(item.lib)
        }
    }
    if (activeLibs.has('zustand')) {
        for (const normFile of selectedFiles) {
            if (/\bplainStore\s*(?:<[^>]*>)?\s*\(/.test(analyzableFiles.get(normFile)!)) {
                runtimeActiveLibs.add('zustand')
                break
            }
        }
    }

    if (runtimeActiveLibs.size === 0) {
        return {
            entities: [],
            reads: [],
            writes: [],
            derivedEdges: [],
            librariesDetected: [],
            crossLibraryCycles: [],
            scatteredWriters: [],
            writeOnlyEntities: [],
            readOnlyEntities: [],
        }
    }

    const reg: GlobalRegistry = {
        files: parsedFiles,
        activeLibs: runtimeActiveLibs,
        entities: new Map(),
        suppressedEntities: new Set(),
        storeMeta: new Map(),
        factoryWrappers: new Map(),
        symbolToEntity: new Map(),
        symbolToReduxActionEntity: new Map(),
        symbolToReduxSliceVar: new Map(),
        symbolToReduxHookAlias: new Map(),
        reduxSliceByName: new Map(),
        reduxSelectors: new Map(),
        symbolToMobxHookEntity: new Map(),
        symbolToMobxContextEntity: new Map(),
        mobxClassEntities: new Set(),
        staticKeyConsts: new Map(),
        queryClientSymbols: new Set(),
        jotaiStoreSymbols: new Set(),
        serverEntityHasDefSite: new Set(),
        reads: [],
        writes: [],
        derivedEdges: [],
    }

    // Phase 0.5: Discover 1-hop state factory wrappers (e.g. `create()` wrapping `makeAutoObservable`)
    discoverFactoryWrappers(reg)

    // Phase 1A: Discover all entities across selected files
    for (const ctx of parsedFiles.values()) {
        discoverFileEntities(ctx, reg)
    }

    // Phase 1B: Link MobX singletons/contexts/hooks & Redux thunks/configureStore
    linkSecondaryDeclarations(reg)

    // Phase 2: Analyze reads, writes, intra-library derived edges, and cross-library effect bridges
    for (const ctx of parsedFiles.values()) {
        analyzeFileInteractions(ctx, reg)
    }

    // Phase 3: Deduplicate, sort, and compute diagnostics
    const entities = [...reg.entities.values()].sort(
        (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.id.localeCompare(b.id),
    )
    const reads = dedupeReads(reg.reads)
    const internalWrites = dedupeWrites(reg.writes)
    const writes: StateWriteSite[] = internalWrites.map(({ isDefinitionInternal: _d, suppressed: _s, ...w }) => w)
    const internalDerivedEdges = dedupeDerivedEdges(reg.derivedEdges)
    const derivedEdges: StateDerivedEdge[] = internalDerivedEdges.map(({ suppressed: _s, ...e }) => e)

    const crossLibraryCycles = detectCrossLibraryCycles(reg.entities, internalDerivedEdges)

    // Index reads, writes, derived outgoing per entity
    const readsByEntity = new Map<string, StateReadSite[]>()
    for (const r of reads) {
        let list = readsByEntity.get(r.entityId)
        if (!list) {
            list = []
            readsByEntity.set(r.entityId, list)
        }
        list.push(r)
    }

    const writesByEntity = new Map<string, InternalWriteSite[]>()
    for (const w of internalWrites) {
        let list = writesByEntity.get(w.entityId)
        if (!list) {
            list = []
            writesByEntity.set(w.entityId, list)
        }
        list.push(w)
    }

    const derivedOutCount = new Map<string, number>()
    for (const e of derivedEdges) {
        derivedOutCount.set(e.fromEntityId, (derivedOutCount.get(e.fromEntityId) ?? 0) + 1)
    }

    const scatteredWriters: ScatteredWriterEntity[] = []
    const writeOnlyEntities: StateEntity[] = []
    const readOnlyEntities: StateEntity[] = []

    for (const entity of entities) {
        if (entity.isServerState || entity.isDerived) continue
        if (reg.suppressedEntities.has(entity.id)) continue

        const entityReads = readsByEntity.get(entity.id) ?? []
        const entityWrites = writesByEntity.get(entity.id) ?? []
        const callSiteWrites = entityWrites.filter(w => !w.isDefinitionInternal)
        const outDerived = derivedOutCount.get(entity.id) ?? 0

        // Scattered writers: written from >= 5 distinct files other than entity.file
        const externalWrites = entityWrites.filter(w => w.file !== entity.file)
        if (externalWrites.length > 0) {
            const externalFiles = [...new Set(externalWrites.map(w => w.file))].sort()
            if (externalFiles.length >= SCATTERED_WRITER_MIN_EXTERNAL_FILES) {
                scatteredWriters.push({
                    entityId: entity.id,
                    library: entity.library,
                    name: entity.name,
                    file: entity.file,
                    line: entity.line,
                    externalWriterFiles: externalFiles,
                    totalExternalWrites: externalWrites.length,
                })
            }
        }

        // Write-only: written (via actual calls/mutations) with 0 reads and 0 outgoing derived edges
        if (callSiteWrites.length > 0 && entityReads.length === 0 && outDerived === 0) {
            writeOnlyEntities.push(entity)
        }

        // Read-only: read with 0 writes (skip Zustand/MobX/Redux stores that define internal methods/reducers)
        const meta = reg.storeMeta.get(entity.id)
        const skipReadOnlyStore = (entity.library === 'zustand' || entity.library === 'mobx' || entity.library === 'redux')
            && Boolean(meta?.hasInternalMutators)
        if (!skipReadOnlyStore && entityReads.length > 0 && entityWrites.length === 0) {
            readOnlyEntities.push(entity)
        }
    }

    scatteredWriters.sort(
        (a, b) => b.externalWriterFiles.length - a.externalWriterFiles.length || a.entityId.localeCompare(b.entityId),
    )

    // Libraries actually present in entities/reads/writes
    const detectedSet = new Set<StateLibrary>()
    for (const e of entities) detectedSet.add(e.library)
    const librariesDetected = ALL_LIBRARIES.filter(l => detectedSet.has(l))

    return {
        entities,
        reads,
        writes,
        derivedEdges,
        librariesDetected,
        crossLibraryCycles,
        scatteredWriters,
        writeOnlyEntities,
        readOnlyEntities,
    }
}

// ---------------------------------------------------------------------------
// Query Helpers (Pure, JSON-Serializable Report Compatible)
// ---------------------------------------------------------------------------

export function getFileStateSurface(ir: StateIrReport, file: string): FileStateSurface {
    const normFile = normalizePath(file)
    const entityMap = new Map<string, StateEntity>()
    for (const e of ir.entities) entityMap.set(e.id, e)

    const readerCounts = new Map<string, number>()
    for (const r of ir.reads) {
        readerCounts.set(r.entityId, (readerCounts.get(r.entityId) ?? 0) + 1)
    }
    const writerCounts = new Map<string, number>()
    for (const w of ir.writes) {
        writerCounts.set(w.entityId, (writerCounts.get(w.entityId) ?? 0) + 1)
    }

    const owned = ir.entities.filter(e => normalizePath(e.file) === normFile)

    const reads: FileStateSurface['reads'] = []
    for (const site of ir.reads) {
        if (normalizePath(site.file) !== normFile) continue
        const entity = entityMap.get(site.entityId)
        if (!entity) continue
        reads.push({
            entity,
            site,
            totalReaders: readerCounts.get(entity.id) ?? 0,
            totalWriters: writerCounts.get(entity.id) ?? 0,
        })
    }

    const writes: FileStateSurface['writes'] = []
    for (const site of ir.writes) {
        if (normalizePath(site.file) !== normFile) continue
        const entity = entityMap.get(site.entityId)
        if (!entity) continue
        writes.push({
            entity,
            site,
            totalReaders: readerCounts.get(entity.id) ?? 0,
            totalWriters: writerCounts.get(entity.id) ?? 0,
        })
    }

    return { owned, reads, writes }
}

export function getSymbolStateSurface(ir: StateIrReport, file: string, symbolName: string): {
    entity?: StateEntity
    readers: StateReadSite[]
    writers: StateWriteSite[]
    derivedFrom: StateDerivedEdge[]
    derivedTo: StateDerivedEdge[]
    readsEntities: Array<{ entity: StateEntity, site: StateReadSite }>
    writesEntities: Array<{ entity: StateEntity, site: StateWriteSite }>
} {
    const normFile = normalizePath(file)
    const entityMap = new Map<string, StateEntity>()
    for (const e of ir.entities) entityMap.set(e.id, e)

    const entity = ir.entities.find(
        e => normalizePath(e.file) === normFile && (e.name === symbolName || e.id.endsWith(`::${symbolName}`)),
    )

    const readers = entity ? ir.reads.filter(r => r.entityId === entity.id) : []
    const writers = entity ? ir.writes.filter(w => w.entityId === entity.id) : []
    const derivedFrom = entity ? ir.derivedEdges.filter(e => e.toEntityId === entity.id) : []
    const derivedTo = entity ? ir.derivedEdges.filter(e => e.fromEntityId === entity.id) : []

    const matchesSymbol = (siteSymbol: string) =>
        siteSymbol === symbolName || siteSymbol.startsWith(`${symbolName}.`)

    const readsEntities: Array<{ entity: StateEntity, site: StateReadSite }> = []
    for (const site of ir.reads) {
        if (normalizePath(site.file) !== normFile || !matchesSymbol(site.symbol)) continue
        const target = entityMap.get(site.entityId)
        if (target) readsEntities.push({ entity: target, site })
    }

    const writesEntities: Array<{ entity: StateEntity, site: StateWriteSite }> = []
    for (const site of ir.writes) {
        if (normalizePath(site.file) !== normFile || !matchesSymbol(site.symbol)) continue
        const target = entityMap.get(site.entityId)
        if (target) writesEntities.push({ entity: target, site })
    }

    return {
        ...(entity ? { entity } : {}),
        readers,
        writers,
        derivedFrom,
        derivedTo,
        readsEntities,
        writesEntities,
    }
}
