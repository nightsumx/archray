// Function–State Graph extractor (AST-based, single pass per file).
//
// Builds the whole-repo fine-grained graph G = (Functions ∪ SharedState, CALL ∪ READ ∪ WRITE):
//   - File/module dependency edges (value, type, dynamic, reexport)
//   - Top-level & cross-file symbol graph (CALL / READ / WRITE across imports & re-exports)
//   - Module-level mutable state (let bindings & mutable containers) with distinct writer tracking
//   - Stateful container (Class & Store) field-method bipartite graph (LCOM4 + field writers)
//   - Own-function Cognitive Complexity (nesting-weighted, independent of nested callbacks)
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import type { CallContractFileFacts, CallContractResolvedFile } from './apiHygiene'
import type { FunctionComplexity } from './complexity'
import type { SkipSpan } from './dupes'
import type { FrontendFileFacts, FrontendGrandmasterReport } from './frontendRules'
import type { ReactGraphFileFacts, ReactGraphFileInput, ReactGraphReport } from './reactGraph'
import type { ReactFileFacts, ReactHealthReport, ReactResolvedFileInput } from './reactHealth'
import { DEFAULT_PROD_SKIP_DIRS, DEFAULT_TEST_ROOTS, matchesExternalPackage } from './config'
import { extractCallContractFacts } from './apiHygiene'
import { enrichExpandedComplexity, isFnBoundary, measureOwnComplexity } from './complexity'
import { collectNonLogicSpans } from './dupes'
import { createResolver, EXTS, PROD_ROOTS, SKIP_DIRS } from './fileResolve'
import { analyzeFrontendRules, extractFrontendFileFacts } from './frontendRules'
import { hashContent, loadParseCache, saveParseCache } from './parseCache'
import { analyzeReactGraph, extractReactGraphFileFacts } from './reactGraph'
import { analyzeReactHealth, extractReactFileFacts } from './reactHealth'

export type {
    FunctionComplexity,
    HelperCouplingFact,
    HotLine,
    ReactMetrics,
    SingleUseHelperFact,
} from './complexity'
export { REACT_HOOK_WARN, REACT_PROP_FREE_BUDGET, REACT_PROP_WARN } from './complexity'
export { createResolver, EXTS, PROD_ROOTS, SKIP_DIRS } from './fileResolve'

export type EdgeKind = 'value' | 'type' | 'dynamic' | 'reexport'

export interface DepEdge {
    from: string
    to: string
    spec: string
    kind: EdgeKind
    line: number
    external?: boolean
}

export type SymbolKind = 'fn' | 'class' | 'state' | 'const' | 'default'

export interface SymbolNode {
    id: string // `${file}::${name}`
    file: string
    name: string
    kind: SymbolKind
    mutable: boolean
    exported: boolean
    line: number
    endLine: number
    paramCount?: number
}

export interface AccessSite {
    name: string
    lines: number[]
}

export interface SharedStateWriters {
    file: string
    scope: 'module' | 'class' | 'store'
    container?: string
    stateName: string
    line: number
    writers: string[]
    writerSites?: AccessSite[]
    readers?: AccessSite[]
}

export interface MemberSpan {
    name: string
    container: string
    kind: 'method' | 'getter' | 'setter' | 'field'
    line: number
    endLine: number
}

export interface StoreDomainCluster {
    fields: string[]
    methods: string[]
}

export interface StoreStateInsight {
    file: string
    name: string
    line: number
    totalFields: number
    totalMethods: number
    bridgeMethods: { name: string, fieldCount: number }[]
    clusters: StoreDomainCluster[]
    hotFields: { field: string, writers: AccessSite[], readers: AccessSite[] }[]
}

export interface ContainerCohesion {
    file: string
    name: string
    kind: 'class' | 'store'
    line: number
    fields: number
    methods: number
    lcom4: number
    clusters: { fields: string[], methods: string[] }[]
}

export interface ExportCallerCluster {
    file: string
    clusterCount: number
    clusters: { exports: string[], callers: string[] }[]
}

export interface MethodCallSite {
    file: string
    caller: string
    line: number
    via: 'this' | 'import' | 'prop'
}

export interface TestImpact {
    direct: string[]
    transitive: string[]
}

export interface FunctionStateGraph {
    files: string[]
    fileEdges: DepEdge[]
    fileImportSymbols: Map<string, Map<string, string[]>>
    symbols: Map<string, SymbolNode>
    symAdj: Map<string, Set<string>>
    symIn: Map<string, Set<string>>
    symCallSites: Map<string, Map<string, number[]>>
    methodCallSites: Map<string, MethodCallSite[]>
    memberFieldAccess: Map<string, { writes: AccessSite[], reads: AccessSite[] }>
    memberSpans: Map<string, MemberSpan[]>
    stateAccess: Map<string, { writers: AccessSite[], readers: AccessSite[] }>
    storeInsights: StoreStateInsight[]
    functionComplexities: FunctionComplexity[]
    sharedStateWriters: SharedStateWriters[]
    containers: ContainerCohesion[]
    exportCallerSplits: ExportCallerCluster[]
    nonLogicSpans: Map<string, SkipSpan[]>
    reactHealth: ReactHealthReport
    reactGraph: ReactGraphReport
    frontend: FrontendGrandmasterReport
    callContractFiles: CallContractResolvedFile[]
    resolveSymbolTarget: (file: string, symName: string) => { file: string, name: string } | null
}

const MUTATING_METHODS = new Set([
    'set', 'add', 'delete', 'clear',
    'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin',
])

const MUTATING_OPS = new Set([
    ts.SyntaxKind.EqualsToken,
    ts.SyntaxKind.PlusEqualsToken,
    ts.SyntaxKind.MinusEqualsToken,
    ts.SyntaxKind.AsteriskEqualsToken,
    ts.SyntaxKind.SlashEqualsToken,
    ts.SyntaxKind.PercentEqualsToken,
    ts.SyntaxKind.BarBarEqualsToken,
    ts.SyntaxKind.AmpersandAmpersandEqualsToken,
    ts.SyntaxKind.QuestionQuestionEqualsToken,
])

export const PROD_SKIP_DIRS: ReadonlySet<string> = new Set(DEFAULT_PROD_SKIP_DIRS)

export function listProdFiles(
    root: string,
    roots: readonly string[] = PROD_ROOTS,
    skipDirs: ReadonlySet<string> = SKIP_DIRS,
): string[] {
    const out: string[] = []
    const seen = new Set<string>()
    const walk = (dir: string) => {
        if (!fs.existsSync(dir)) return
        for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
            if (skipDirs.has(entry.name)) continue
            const full = path.join(dir, entry.name)
            if (entry.isDirectory()) {
                if (PROD_SKIP_DIRS.has(entry.name)) continue
                walk(full)
            }
            else if (
                EXTS.some(ext => entry.name.endsWith(ext))
                && !entry.name.includes('.test.')
                && !entry.name.includes('.spec.')
                && !entry.name.includes('.bench.')
                && !entry.name.includes('e2e')
                && !entry.name.endsWith('.d.ts')
            ) {
                const rel = path.relative(root, full).split(path.sep).join('/')
                if (!seen.has(rel)) {
                    seen.add(rel)
                    out.push(rel)
                }
            }
        }
    }
    for (const r of roots) walk(path.join(root, r))
    return out
}

export function findSCCs(nodes: readonly string[], adj: ReadonlyMap<string, ReadonlySet<string>>): string[][] {
    let idx = 0
    const index = new Map<string, number>()
    const low = new Map<string, number>()
    const onStack = new Set<string>()
    const stack: string[] = []
    const sccs: string[][] = []

    const visit = (v: string) => {
        index.set(v, idx)
        low.set(v, idx)
        idx++
        stack.push(v)
        onStack.add(v)
        const neighbors = [...(adj.get(v) ?? [])].sort()
        for (const w of neighbors) {
            if (!index.has(w)) {
                visit(w)
                low.set(v, Math.min(low.get(v)!, low.get(w)!))
            }
            else if (onStack.has(w)) {
                low.set(v, Math.min(low.get(v)!, index.get(w)!))
            }
        }
        if (low.get(v) === index.get(v)) {
            const comp: string[] = []
            let w: string
            do {
                w = stack.pop()!
                onStack.delete(w)
                comp.push(w)
            } while (w !== v)
            if (comp.length > 1) sccs.push(comp.sort())
        }
    }

    for (const n of [...nodes].sort()) {
        if (!index.has(n)) visit(n)
    }
    return sccs.sort((a, b) => b.length - a.length || a[0].localeCompare(b[0]))
}

const GENERIC_METHOD_NAMES = new Set([
    'get', 'set', 'has', 'add', 'delete', 'remove', 'clear', 'keys', 'values', 'entries',
    'push', 'pop', 'shift', 'unshift', 'splice', 'slice', 'map', 'filter', 'reduce', 'find', 'some', 'every', 'forEach',
    'run', 'start', 'stop', 'init', 'open', 'close', 'save', 'load', 'read', 'write', 'reset', 'update', 'render',
    'dispose', 'destroy', 'emit', 'on', 'off', 'once', 'send', 'call', 'apply', 'bind', 'then', 'catch', 'finally',
    'toString', 'valueOf', 'toJSON', 'focus', 'blur', 'click', 'select', 'toggle', 'show', 'hide', 'flush', 'sync',
    'list', 'create', 'check', 'parse', 'format', 'resolve', 'reject', 'next', 'done', 'abort', 'cancel', 'retry', 'handle',
])

const BUILTIN_RECEIVERS = new Set([
    'console', 'Math', 'Object', 'Array', 'Promise', 'JSON', 'Number', 'String', 'Boolean',
    'Date', 'RegExp', 'Error', 'Map', 'Set', 'WeakMap', 'WeakSet', 'Reflect', 'Symbol',
    'URL', 'URLSearchParams', 'process', 'window', 'document', 'globalThis', 'Buffer',
    'Intl', 'AbortSignal', 'AbortController', 'performance', 'crypto', 'navigator',
    'localStorage', 'sessionStorage', 'ipcMain', 'ipcRenderer',
])

const HOC_WRAPPERS = new Set([
    'observer', 'memo', 'forwardRef', 'lazy', 'createContext', 'defineComponent',
])

function calleeBaseName(expr: ts.Expression): string | null {
    if (ts.isIdentifier(expr)) return expr.text
    if (ts.isPropertyAccessExpression(expr)) return expr.name.text
    return null
}

function enclosingOwnerName(n: ts.Node): string | null {
    let cur = n.parent
    while (cur) {
        if (ts.isFunctionDeclaration(cur) && cur.name) return cur.name.text
        if ((ts.isMethodDeclaration(cur) || ts.isGetAccessorDeclaration(cur) || ts.isSetAccessorDeclaration(cur)) && ts.isIdentifier(cur.name)) {
            const cls = cur.parent && ts.isClassLike(cur.parent) && cur.parent.name ? `${cur.parent.name.text}.` : ''
            return `${cls}${cur.name.text}`
        }
        if (ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) return cur.name.text
        if (ts.isPropertyAssignment(cur) && ts.isIdentifier(cur.name)) return cur.name.text
        if (ts.isClassDeclaration(cur) && cur.name) return cur.name.text
        cur = cur.parent
    }
    return null
}

function nameOfFn(n: ts.Node): string {
    if (ts.isFunctionDeclaration(n) && n.name) return n.name.text
    if ((ts.isMethodDeclaration(n) || ts.isGetAccessorDeclaration(n) || ts.isSetAccessorDeclaration(n)) && ts.isIdentifier(n.name)) {
        const cls = n.parent && ts.isClassLike(n.parent) && n.parent.name ? `${n.parent.name.text}.` : ''
        return `${cls}${n.name.text}`
    }
    let p = n.parent
    while (p && (ts.isParenthesizedExpression(p) || ts.isAsExpression(p) || ts.isSatisfiesExpression(p))) {
        p = p.parent
    }
    if (p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) return p.name.text
    if (p && ts.isPropertyAssignment(p) && ts.isIdentifier(p.name)) return p.name.text
    if (p && ts.isBinaryExpression(p) && ts.isIdentifier(p.left)) return p.left.text

    // Unwrap HOC calls: `const Foo = observer((props) => ...)` / `memo(forwardRef(...))`
    if (p && ts.isCallExpression(p)) {
        let call: ts.Node = p
        let allHoc = true
        let firstCallee = calleeBaseName(p.expression)
        while (call && ts.isCallExpression(call)) {
            const cname = calleeBaseName(call.expression)
            if (!cname || !HOC_WRAPPERS.has(cname)) {
                allHoc = false
                break
            }
            call = call.parent
        }
        if (allHoc && call) {
            if (ts.isVariableDeclaration(call) && ts.isIdentifier(call.name)) return call.name.text
            if (ts.isExportAssignment(call)) return 'default'
        }
        // Hook / callback inside a named owner: `Editor > useEffect`, `FileTree > useMemo`
        const owner = enclosingOwnerName(p)
        if (firstCallee && owner) return `${owner} > ${firstCallee}`
        if (firstCallee) return `<${firstCallee}>`
    }

    // JSX event handler attribute: `TurnView > onClick`
    if (p && ts.isJsxExpression(p) && p.parent && ts.isJsxAttribute(p.parent) && ts.isIdentifier(p.parent.name)) {
        const owner = enclosingOwnerName(p.parent)
        return owner ? `${owner} > ${p.parent.name.text}` : p.parent.name.text
    }

    const owner = enclosingOwnerName(n)
    return owner ? `${owner} > <anon>` : '<anon>'
}

function isWriteToIdentifier(id: ts.Identifier): boolean {
    const p = id.parent
    if (!p) return false
    if (ts.isBinaryExpression(p) && p.left === id && MUTATING_OPS.has(p.operatorToken.kind)) return true
    if (
        (ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p))
        && (p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken)
    ) {
        return true
    }
    if (ts.isPropertyAccessExpression(p) && p.expression === id) {
        const gp = p.parent
        if (gp && ts.isCallExpression(gp) && gp.expression === p && MUTATING_METHODS.has(p.name.text)) return true
        if (gp && ts.isBinaryExpression(gp) && gp.left === p && MUTATING_OPS.has(gp.operatorToken.kind)) return true
        if (
            gp
            && (ts.isPrefixUnaryExpression(gp) || ts.isPostfixUnaryExpression(gp))
            && (gp.operator === ts.SyntaxKind.PlusPlusToken || gp.operator === ts.SyntaxKind.MinusMinusToken)
        ) {
            return true
        }
    }
    if (ts.isElementAccessExpression(p) && p.expression === id) {
        const gp = p.parent
        if (gp && ts.isBinaryExpression(gp) && gp.left === p && MUTATING_OPS.has(gp.operatorToken.kind)) return true
    }
    return false
}

function isMutableContainerInit(init: ts.Expression | undefined): boolean {
    if (!init) return false
    if (ts.isNewExpression(init) && ts.isIdentifier(init.expression)) {
        return init.expression.text === 'Map' || init.expression.text === 'Set' || init.expression.text === 'WeakMap' || init.expression.text === 'WeakSet'
    }
    return false
}

function isPropertyNameIdentifier(n: ts.Identifier): boolean {
    const p = n.parent
    if (!p) return false
    if (ts.isPropertyAccessExpression(p) && p.name === n) return true
    if (ts.isPropertyAssignment(p) && p.name === n) return true
    if (ts.isBindingElement(p) && p.propertyName === n) return true
    if (ts.isTypeReferenceNode(p) || ts.isImportSpecifier(p) || ts.isExportSpecifier(p)) return true
    return false
}

interface ImportBinding {
    target: string
    importedName: string
    isNamespace: boolean
}

interface RawEdge {
    spec: string
    kind: EdgeKind
    line: number
}

interface RawImportSpec {
    localName: string
    spec: string
    importedName: string
    isNamespace: boolean
}

interface RawReexportSpec {
    exportName: string
    spec: string
    origName: string
}

// Compact tuples for fast JSON cache serialization
type RawLocalRefTuple = [fromSym: string, targetSym: string, line: number, isWrite: 0 | 1]
type RawImportRefTuple = [fromSym: string, localIdent: string, line: number]
type RawNsRefTuple = [fromSym: string, nsIdent: string, propName: string, line: number]
type RawPropRefTuple = [callerLabel: string, propName: string, recvIdent: string | null, line: number, isCall: 0 | 1]

export interface SingleFileFacts {
    nonLogicSpans: SkipSpan[]
    rawEdges: RawEdge[]
    rawImports: RawImportSpec[]
    anyImportSpecs: string[]
    rawReexports: RawReexportSpec[]
    rawStarReexportSpecs: string[]
    syms: SymbolNode[]
    complexities: FunctionComplexity[]
    containers: ContainerCohesion[]
    containerWriters: SharedStateWriters[]
    memberSpans: MemberSpan[]
    thisMethodCallSites: [key: string, sites: MethodCallSite[]][]
    memberFieldAccess: [key: string, access: { writes: AccessSite[], reads: AccessSite[] }][]
    storeInsights: StoreStateInsight[]
    localRefs: RawLocalRefTuple[]
    importRefs: RawImportRefTuple[]
    nsRefs: RawNsRefTuple[]
    propRefs: RawPropRefTuple[]
    reactFacts: ReactFileFacts
    reactGraphFacts: ReactGraphFileFacts
    frontendFacts: FrontendFileFacts
    callContracts: CallContractFileFacts
}

export interface BuildGraphOptions {
    cacheRoot?: string
    aliases?: Readonly<Record<string, string>>
    trackedExternalPackages?: ReadonlySet<string>
    reactComponentLcom4Limit?: number
    reactStateWritersLimit?: number
}

function recordAccessLine(map: Map<string, Map<string, number[]>>, key: string, actor: string, line: number) {
    let byActor = map.get(key)
    if (!byActor) {
        byActor = new Map()
        map.set(key, byActor)
    }
    let lines = byActor.get(actor)
    if (!lines) {
        lines = []
        byActor.set(actor, lines)
    }
    if (lines[lines.length - 1] !== line) lines.push(line)
}

function toAccessSites(byActor: ReadonlyMap<string, number[]> | undefined): AccessSite[] {
    if (!byActor || byActor.size === 0) return []
    return [...byActor.entries()]
        .map(([name, lines]) => ({ name, lines: [...new Set(lines)].sort((a, b) => a - b) }))
        .sort((a, b) => a.name.localeCompare(b.name))
}

function isPropertyWrite(n: ts.PropertyAccessExpression): boolean {
    const p = n.parent
    if (!p) return false
    if (ts.isBinaryExpression(p) && p.left === n && MUTATING_OPS.has(p.operatorToken.kind)) return true
    if (ts.isPropertyAccessExpression(p) && p.parent && ts.isCallExpression(p.parent) && MUTATING_METHODS.has(p.name.text)) return true
    if (
        (ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p))
        && (p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken)
    ) {
        return true
    }
    if (ts.isElementAccessExpression(p) && p.expression === n && p.parent && ts.isBinaryExpression(p.parent) && p.parent.left === p && MUTATING_OPS.has(p.parent.operatorToken.kind)) {
        return true
    }
    return false
}

function analyzeObjectContainer(
    rel: string,
    sf: ts.SourceFile,
    name: string,
    line: number,
    obj: ts.ObjectLiteralExpression,
    containersOut: ContainerCohesion[],
    writersOut: SharedStateWriters[],
) {
    const fields = new Set<string>()
    const actions = new Map<string, ts.Node>()
    for (const prop of obj.properties) {
        if (ts.isMethodDeclaration(prop) && ts.isIdentifier(prop.name)) {
            actions.set(prop.name.text, prop)
        }
        else if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)) {
            const init = prop.initializer
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) actions.set(prop.name.text, init)
            else fields.add(prop.name.text)
        }
        else if (ts.isShorthandPropertyAssignment(prop)) {
            fields.add(prop.name.text)
        }
    }
    if (fields.size < 4 || actions.size < 4) return

    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    const adj = new Map<string, Set<string>>()
    for (const a of actions.keys()) adj.set(`fn:${a}`, new Set())
    for (const f of fields) adj.set(`st:${f}`, new Set())
    const fieldWriters = new Map<string, Set<string>>([...fields].map(f => [f, new Set()]))
    const fieldWriterLines = new Map<string, Map<string, number[]>>()
    const fieldReaderLines = new Map<string, Map<string, number[]>>()

    const markSetObject = (actName: string, o: ts.ObjectLiteralExpression) => {
        for (const p of o.properties) {
            const pname = (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && ts.isIdentifier(p.name) ? p.name.text : null
            if (pname && fields.has(pname)) {
                adj.get(`fn:${actName}`)!.add(`st:${pname}`)
                adj.get(`st:${pname}`)!.add(`fn:${actName}`)
                fieldWriters.get(pname)!.add(actName)
                recordAccessLine(fieldWriterLines, pname, actName, lineOf(p.getStart(sf)))
            }
        }
    }

    for (const [actName, node] of actions) {
        const walk = (n: ts.Node) => {
            if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && (n.expression.text === 'set' || n.expression.text === 'setState')) {
                const arg = n.arguments[0]
                if (arg) {
                    if (ts.isObjectLiteralExpression(arg)) {
                        markSetObject(actName, arg)
                    }
                    else if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) {
                        const w2 = (x: ts.Node) => {
                            if (ts.isObjectLiteralExpression(x)) markSetObject(actName, x)
                            ts.forEachChild(x, w2)
                        }
                        w2(arg.body)
                    }
                }
            }
            if (ts.isPropertyAccessExpression(n)) {
                const pname = n.name.text
                if (fields.has(pname)) {
                    adj.get(`fn:${actName}`)!.add(`st:${pname}`)
                    adj.get(`st:${pname}`)!.add(`fn:${actName}`)
                    recordAccessLine(fieldReaderLines, pname, actName, lineOf(n.getStart(sf)))
                }
                else if (actions.has(pname) && pname !== actName) {
                    adj.get(`fn:${actName}`)!.add(`fn:${pname}`)
                    adj.get(`fn:${pname}`)!.add(`fn:${actName}`)
                }
            }
            ts.forEachChild(n, walk)
        }
        walk(node)
    }

    finalizeContainer(
        rel, name, 'store', line, fields, actions.keys(), adj, fieldWriters,
        fieldWriterLines, fieldReaderLines, sf, obj, containersOut, writersOut,
    )
}

function unwrapExpression(expr: ts.Expression): ts.Expression {
    let cur: ts.Expression = expr
    while (
        ts.isParenthesizedExpression(cur)
        || ts.isSatisfiesExpression(cur)
        || ts.isAsExpression(cur)
        || ts.isTypeAssertionExpression(cur)
        || ts.isNonNullExpression(cur)
    ) {
        cur = cur.expression
    }
    return cur
}

function collectVarInitializers(root: ts.Node, out: Map<string, ts.Expression>) {
    const walk = (n: ts.Node) => {
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            out.set(n.name.text, n.initializer)
        }
        // Do not descend into nested function/class bodies when collecting enclosing scope vars
        if (n !== root && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        ts.forEachChild(n, walk)
    }
    walk(root)
}

function collectStoreFieldsFromExpr(
    expr: ts.Expression,
    varInits: ReadonlyMap<string, ts.Expression>,
    out: Set<string>,
    depth: number = 0,
) {
    if (depth > 4) return
    const cur = unwrapExpression(expr)
    if (ts.isObjectLiteralExpression(cur)) {
        for (const p of cur.properties) {
            if (ts.isPropertyAssignment(p) && ts.isIdentifier(p.name)) {
                if (!ts.isArrowFunction(p.initializer) && !ts.isFunctionExpression(p.initializer)) {
                    out.add(p.name.text)
                }
            }
            else if (ts.isShorthandPropertyAssignment(p)) {
                out.add(p.name.text)
            }
            else if (ts.isSpreadAssignment(p)) {
                collectStoreFieldsFromExpr(p.expression, varInits, out, depth + 1)
            }
        }
        return
    }
    if (ts.isIdentifier(cur)) {
        const init = varInits.get(cur.text)
        if (init) collectStoreFieldsFromExpr(init, varInits, out, depth + 1)
        return
    }
    if (ts.isConditionalExpression(cur)) {
        collectStoreFieldsFromExpr(cur.whenTrue, varInits, out, depth + 1)
        collectStoreFieldsFromExpr(cur.whenFalse, varInits, out, depth + 1)
        return
    }
    if (
        ts.isBinaryExpression(cur)
        && (cur.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
            || cur.operatorToken.kind === ts.SyntaxKind.BarBarToken)
    ) {
        collectStoreFieldsFromExpr(cur.left, varInits, out, depth + 1)
        collectStoreFieldsFromExpr(cur.right, varInits, out, depth + 1)
    }
}

function extractVirtualStoreFields(ctor: ts.ConstructorDeclaration, sf?: ts.SourceFile): Set<string> {
    const out = new Set<string>()
    const varInits = new Map<string, ts.Expression>()
    if (sf) {
        for (const stmt of sf.statements) {
            if (ts.isVariableStatement(stmt)) {
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && decl.initializer) {
                        varInits.set(decl.name.text, decl.initializer)
                    }
                }
            }
        }
    }
    if (ctor.body) collectVarInitializers(ctor.body, varInits)

    const walk = (n: ts.Node) => {
        if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
            const callee = n.expression.text
            if (callee === 'plainStore' || callee === 'createStore') {
                for (const arg of n.arguments) {
                    collectStoreFieldsFromExpr(arg, varInits, out)
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(ctor)
    return out
}

function analyzeVirtualStoreInsight(
    rel: string,
    sf: ts.SourceFile,
    name: string,
    line: number,
    virtualFields: ReadonlySet<string>,
    methods: ReadonlyMap<string, ts.Node>,
    insightsOut: StoreStateInsight[],
) {
    if (virtualFields.size < 8 || methods.size < 6) return
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1

    const methodFields = new Map<string, Set<string>>()
    const writerLines = new Map<string, Map<string, number[]>>()
    const readerLines = new Map<string, Map<string, number[]>>()

    for (const [mName, node] of methods) {
        const touched = new Set<string>()
        const w = (n: ts.Node) => {
            if (ts.isPropertyAccessExpression(n) && n.expression.kind === ts.SyntaxKind.ThisKeyword) {
                const pname = n.name.text
                if (virtualFields.has(pname)) {
                    touched.add(pname)
                    const ln = lineOf(n.getStart(sf))
                    if (isPropertyWrite(n)) recordAccessLine(writerLines, pname, mName, ln)
                    else recordAccessLine(readerLines, pname, mName, ln)
                }
            }
            ts.forEachChild(n, w)
        }
        w(node)
        if (touched.size > 0) methodFields.set(mName, touched)
    }

    // Bridge methods (touching >= 8 distinct virtual state keys, e.g. hydrate/reset/save)
    // glue unrelated sub-domains together; separate them so real cohesive sub-stores emerge.
    const BRIDGE_FIELD_THRESHOLD = 8
    const bridgeMethods: { name: string, fieldCount: number }[] = []
    const adj = new Map<string, Set<string>>()
    for (const f of virtualFields) adj.set(`st:${f}`, new Set())

    for (const [mName, touched] of methodFields) {
        if (touched.size >= BRIDGE_FIELD_THRESHOLD) {
            bridgeMethods.push({ name: mName, fieldCount: touched.size })
            continue
        }
        adj.set(`fn:${mName}`, new Set())
        for (const f of touched) {
            adj.get(`fn:${mName}`)!.add(`st:${f}`)
            adj.get(`st:${f}`)!.add(`fn:${mName}`)
        }
    }
    bridgeMethods.sort((a, b) => b.fieldCount - a.fieldCount || a.name.localeCompare(b.name))

    const seen = new Set<string>()
    const clusters: StoreDomainCluster[] = []
    for (const mName of [...methodFields.keys()].sort()) {
        const k = `fn:${mName}`
        if (!adj.has(k) || seen.has(k)) continue
        const compMethods: string[] = []
        const compFields: string[] = []
        const q = [k]
        seen.add(k)
        while (q.length) {
            const cur = q.shift()!
            if (cur.startsWith('fn:')) compMethods.push(cur.slice(3))
            else compFields.push(cur.slice(3))
            for (const nb of adj.get(cur) ?? []) {
                if (!seen.has(nb)) {
                    seen.add(nb)
                    q.push(nb)
                }
            }
        }
        if (compFields.length > 0) {
            clusters.push({ fields: compFields.sort(), methods: compMethods.sort() })
        }
    }
    clusters.sort((a, b) => (b.fields.length + b.methods.length) - (a.fields.length + a.methods.length))

    const hotFields = [...writerLines.entries()]
        .map(([field, byW]) => ({
            field,
            writers: toAccessSites(byW),
            readers: toAccessSites(readerLines.get(field)),
        }))
        .filter(h => h.writers.length >= 4)
        .sort((a, b) => b.writers.length - a.writers.length || a.field.localeCompare(b.field))
        .slice(0, 12)

    insightsOut.push({
        file: rel,
        name,
        line,
        totalFields: virtualFields.size,
        totalMethods: methods.size,
        bridgeMethods: bridgeMethods.slice(0, 8),
        clusters,
        hotFields,
    })
}

function analyzeClassContainer(
    rel: string,
    sf: ts.SourceFile,
    cls: ts.ClassDeclaration,
    containersOut: ContainerCohesion[],
    writersOut: SharedStateWriters[],
    spansOut: MemberSpan[],
    storeInsightsOut: StoreStateInsight[],
    methodCallSites: Map<string, MethodCallSite[]>,
    memberFieldAccess: Map<string, { writes: AccessSite[], reads: AccessSite[] }>,
) {
    const name = cls.name?.text ?? '<class>'
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    const line = lineOf(cls.getStart(sf))
    const fields = new Set<string>()
    const methods = new Map<string, ts.Node>()

    const pushMethodCall = (targetKey: string, site: MethodCallSite) => {
        let list = methodCallSites.get(targetKey)
        if (!list) {
            list = []
            methodCallSites.set(targetKey, list)
        }
        list.push(site)
    }

    for (const m of cls.members) {
        if (ts.isPropertyDeclaration(m) && ts.isIdentifier(m.name)) {
            fields.add(m.name.text)
            spansOut.push({
                name: `${name}.${m.name.text}`,
                container: name,
                kind: 'field',
                line: lineOf(m.getStart(sf)),
                endLine: lineOf(m.getEnd()),
            })
        }
        else if ((ts.isMethodDeclaration(m) || ts.isGetAccessorDeclaration(m) || ts.isSetAccessorDeclaration(m)) && ts.isIdentifier(m.name)) {
            methods.set(m.name.text, m)
            spansOut.push({
                name: `${name}.${m.name.text}`,
                container: name,
                kind: ts.isGetAccessorDeclaration(m) ? 'getter' : ts.isSetAccessorDeclaration(m) ? 'setter' : 'method',
                line: lineOf(m.getStart(sf)),
                endLine: lineOf(m.getEnd()),
            })
        }
    }
    const ctor = cls.members.find(ts.isConstructorDeclaration)
    let virtualFields = new Set<string>()
    if (ctor) {
        const w = (n: ts.Node) => {
            if (ts.isBinaryExpression(n) && ts.isPropertyAccessExpression(n.left) && n.left.expression.kind === ts.SyntaxKind.ThisKeyword) {
                fields.add(n.left.name.text)
            }
            if (ts.isPropertyAccessExpression(n) && n.expression.kind === ts.SyntaxKind.ThisKeyword) {
                const pname = n.name.text
                if (methods.has(pname)) {
                    pushMethodCall(`${rel}::${name}.${pname}`, {
                        file: rel,
                        caller: `${name}.constructor`,
                        line: lineOf(n.getStart(sf)),
                        via: 'this',
                    })
                }
            }
            ts.forEachChild(n, w)
        }
        w(ctor)
        virtualFields = extractVirtualStoreFields(ctor, sf)
        if (virtualFields.size > 0) {
            analyzeVirtualStoreInsight(rel, sf, name, line, virtualFields, methods, storeInsightsOut)
        }
    }

    // Track intra-class `this.<method>` calls and `this.<field>` reads/writes (incl. plainStore virtual fields)
    for (const [mName, node] of methods) {
        const fieldWrites = new Map<string, number[]>()
        const fieldReads = new Map<string, number[]>()
        const wCalls = (n: ts.Node) => {
            if (ts.isPropertyAccessExpression(n) && n.expression.kind === ts.SyntaxKind.ThisKeyword) {
                const pname = n.name.text
                const ln = lineOf(n.getStart(sf))
                if (methods.has(pname) && pname !== mName) {
                    pushMethodCall(`${rel}::${name}.${pname}`, {
                        file: rel,
                        caller: `${name}.${mName}`,
                        line: ln,
                        via: 'this',
                    })
                }
                else if (fields.has(pname) || virtualFields.has(pname)) {
                    const bucket = isPropertyWrite(n) ? fieldWrites : fieldReads
                    let lines = bucket.get(pname)
                    if (!lines) {
                        lines = []
                        bucket.set(pname, lines)
                    }
                    if (lines[lines.length - 1] !== ln) lines.push(ln)
                }
            }
            ts.forEachChild(n, wCalls)
        }
        wCalls(node)
        if (fieldWrites.size > 0 || fieldReads.size > 0) {
            memberFieldAccess.set(`${rel}::${name}.${mName}`, {
                writes: toAccessSites(fieldWrites),
                reads: toAccessSites(fieldReads),
            })
        }
    }

    if (fields.size < 4 || methods.size < 4) return

    const adj = new Map<string, Set<string>>()
    for (const m of methods.keys()) adj.set(`fn:${m}`, new Set())
    for (const f of fields) adj.set(`st:${f}`, new Set())
    const fieldWriters = new Map<string, Set<string>>([...fields].map(f => [f, new Set()]))
    const fieldWriterLines = new Map<string, Map<string, number[]>>()
    const fieldReaderLines = new Map<string, Map<string, number[]>>()

    for (const [mName, node] of methods) {
        const w = (n: ts.Node) => {
            if (ts.isPropertyAccessExpression(n) && n.expression.kind === ts.SyntaxKind.ThisKeyword) {
                const pname = n.name.text
                if (fields.has(pname)) {
                    adj.get(`fn:${mName}`)!.add(`st:${pname}`)
                    adj.get(`st:${pname}`)!.add(`fn:${mName}`)
                    const ln = lineOf(n.getStart(sf))
                    if (isPropertyWrite(n)) {
                        fieldWriters.get(pname)!.add(mName)
                        recordAccessLine(fieldWriterLines, pname, mName, ln)
                    }
                    else {
                        recordAccessLine(fieldReaderLines, pname, mName, ln)
                    }
                }
                else if (methods.has(pname) && pname !== mName) {
                    adj.get(`fn:${mName}`)!.add(`fn:${pname}`)
                    adj.get(`fn:${pname}`)!.add(`fn:${mName}`)
                }
            }
            ts.forEachChild(n, w)
        }
        w(node)
    }

    finalizeContainer(
        rel, name, 'class', line, fields, methods.keys(), adj, fieldWriters,
        fieldWriterLines, fieldReaderLines, sf, cls, containersOut, writersOut,
    )
}

function finalizeContainer(
    rel: string,
    name: string,
    kind: 'class' | 'store',
    line: number,
    fields: ReadonlySet<string>,
    methodNames: Iterable<string>,
    adj: ReadonlyMap<string, ReadonlySet<string>>,
    fieldWriters: ReadonlyMap<string, ReadonlySet<string>>,
    fieldWriterLines: ReadonlyMap<string, Map<string, number[]>>,
    fieldReaderLines: ReadonlyMap<string, Map<string, number[]>>,
    _sf: ts.SourceFile,
    _node: ts.Node,
    containersOut: ContainerCohesion[],
    writersOut: SharedStateWriters[],
) {
    const methodList = [...methodNames]
    const seen = new Set<string>()
    const clusters: { fields: string[], methods: string[] }[] = []

    for (const m of methodList) {
        const k = `fn:${m}`
        if (seen.has(k)) continue
        const compMethods: string[] = []
        const compFields: string[] = []
        const q = [k]
        seen.add(k)
        while (q.length) {
            const cur = q.shift()!
            if (cur.startsWith('fn:')) compMethods.push(cur.slice(3))
            else compFields.push(cur.slice(3))
            for (const nb of adj.get(cur) ?? []) {
                if (!seen.has(nb)) {
                    seen.add(nb)
                    q.push(nb)
                }
            }
        }
        // Only count non-trivial clusters (touching state OR >= 2 collaborating methods)
        if (compFields.length > 0 || compMethods.length >= 2) {
            clusters.push({ fields: compFields.sort(), methods: compMethods.sort() })
        }
    }

    clusters.sort((a, b) => (b.fields.length + b.methods.length) - (a.fields.length + a.methods.length))
    containersOut.push({
        file: rel,
        name,
        kind,
        line,
        fields: fields.size,
        methods: methodList.length,
        lcom4: clusters.length,
        clusters,
    })

    for (const [f, writers] of fieldWriters) {
        if (writers.size >= 2) {
            writersOut.push({
                file: rel,
                scope: kind,
                container: name,
                stateName: f,
                line,
                writers: [...writers].sort(),
                writerSites: toAccessSites(fieldWriterLines.get(f)),
                readers: toAccessSites(fieldReaderLines.get(f)),
            })
        }
    }
}

type RegisterSymFn = (
    name: string,
    kind: SymbolKind,
    mutable: boolean,
    exported: boolean,
    node: ts.Node,
    paramCount?: number,
) => void

function extractImportStatementFacts(
    s: ts.ImportDeclaration,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
    rawEdges: RawEdge[],
    rawImports: RawImportSpec[],
    rawImportsByLocal: Map<string, RawImportSpec>,
    anyImportSpecsSet: Set<string>,
): void {
    if (!ts.isStringLiteral(s.moduleSpecifier)) return
    const spec = s.moduleSpecifier.text
    const c = s.importClause
    const isType = Boolean(
        c?.isTypeOnly
        || (c && !c.name && c.namedBindings && ts.isNamedImports(c.namedBindings)
            && c.namedBindings.elements.length > 0
            && c.namedBindings.elements.every(e => e.isTypeOnly)),
    )
    rawEdges.push({ spec, kind: isType ? 'type' : 'value', line: lineOf(s.getStart(sf)) })
    anyImportSpecsSet.add(spec)
    if (!c || isType) return

    const addImp = (localName: string, importedName: string, isNamespace: boolean) => {
        const rec: RawImportSpec = { localName, spec, importedName, isNamespace }
        rawImports.push(rec)
        rawImportsByLocal.set(localName, rec)
    }
    if (c.name) addImp(c.name.text, 'default', false)
    if (!c.namedBindings) return
    if (ts.isNamespaceImport(c.namedBindings)) {
        addImp(c.namedBindings.name.text, '*', true)
    }
    else if (ts.isNamedImports(c.namedBindings)) {
        for (const el of c.namedBindings.elements) {
            if (!el.isTypeOnly) {
                addImp(el.name.text, (el.propertyName ?? el.name).text, false)
            }
        }
    }
}

function extractReexportStatementFacts(
    s: ts.ExportDeclaration,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
    rawEdges: RawEdge[],
    rawReexports: RawReexportSpec[],
    rawStarReexportSpecs: string[],
): void {
    if (!s.moduleSpecifier || !ts.isStringLiteral(s.moduleSpecifier)) return
    const spec = s.moduleSpecifier.text
    const isType = Boolean(
        s.isTypeOnly
        || (s.exportClause && ts.isNamedExports(s.exportClause)
            && s.exportClause.elements.length > 0
            && s.exportClause.elements.every(e => e.isTypeOnly)),
    )
    rawEdges.push({ spec, kind: isType ? 'type' : 'reexport', line: lineOf(s.getStart(sf)) })
    if (isType) return

    if (!s.exportClause) {
        rawStarReexportSpecs.push(spec)
    }
    else if (ts.isNamedExports(s.exportClause)) {
        for (const el of s.exportClause.elements) {
            if (!el.isTypeOnly) {
                rawReexports.push({
                    exportName: el.name.text,
                    spec,
                    origName: (el.propertyName ?? el.name).text,
                })
            }
        }
    }
}

function extractTopLevelSymbolDecl(s: ts.Statement, registerSym: RegisterSymFn): void {
    if (ts.isExportAssignment(s)) {
        registerSym('default', 'default', false, true, s.expression)
        return
    }
    const mods = ts.canHaveModifiers(s) ? ts.getModifiers(s) : undefined
    const exported = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
    const isDefault = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword))

    if (ts.isFunctionDeclaration(s)) {
        const pc = s.parameters.length
        if (s.name) registerSym(s.name.text, 'fn', false, exported, s, pc)
        if (isDefault) registerSym('default', 'fn', false, true, s, pc)
        return
    }
    if (ts.isClassDeclaration(s)) {
        if (s.name) registerSym(s.name.text, 'class', false, exported, s)
        if (isDefault) registerSym('default', 'class', false, true, s)
        return
    }
    if (!ts.isVariableStatement(s)) return

    const isLet = (s.declarationList.flags & ts.NodeFlags.Const) === 0
    for (const d of s.declarationList.declarations) {
        if (!ts.isIdentifier(d.name)) continue
        const init = d.initializer
        const isFn = Boolean(init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)))
        const mutable = isLet || isMutableContainerInit(init)
        const kind: SymbolKind = isFn ? 'fn' : mutable ? 'state' : 'const'
        const pc = init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
            ? init.parameters.length
            : undefined
        registerSym(d.name.text, kind, mutable, exported, d, pc)
    }
}

function extractReturnedObjectLiteral(
    fn: ts.ArrowFunction | ts.FunctionExpression,
): ts.ObjectLiteralExpression | null {
    let body: ts.ConciseBody = fn.body
    if (ts.isParenthesizedExpression(body)) body = body.expression
    if (ts.isObjectLiteralExpression(body)) return body
    if (!ts.isBlock(body)) return null

    for (const st of body.statements) {
        if (!ts.isReturnStatement(st) || !st.expression) continue
        let e = st.expression
        if (ts.isParenthesizedExpression(e)) e = e.expression
        if (ts.isObjectLiteralExpression(e)) return e
    }
    return null
}

function analyzeCallStoreVarDecl(
    n: ts.VariableDeclaration,
    rel: string,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
    containers: ContainerCohesion[],
    containerWriters: SharedStateWriters[],
): void {
    if (!ts.isIdentifier(n.name) || !n.initializer || !ts.isCallExpression(n.initializer)) return
    for (const arg of n.initializer.arguments) {
        if (!ts.isArrowFunction(arg) && !ts.isFunctionExpression(arg)) continue
        const obj = extractReturnedObjectLiteral(arg)
        if (obj) {
            analyzeObjectContainer(rel, sf, n.name.text, lineOf(n.getStart(sf)), obj, containers, containerWriters)
        }
    }
}

function collectFileAstFacts(
    rel: string,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
    rawEdges: RawEdge[],
    containers: ContainerCohesion[],
    containerWriters: SharedStateWriters[],
    fileSpans: MemberSpan[],
    storeInsights: StoreStateInsight[],
    localMethodCallSites: Map<string, MethodCallSite[]>,
    localMemberFieldAccess: Map<string, { writes: AccessSite[], reads: AccessSite[] }>,
): FunctionComplexity[] {
    const fileComplexities: FunctionComplexity[] = []
    const fnNodeToEntry = new Map<ts.Node, FunctionComplexity>()
    const controlSitesByKey = new Map<string, number>()

    const walkAll = (n: ts.Node) => {
        if (
            ts.isCallExpression(n)
            && n.expression.kind === ts.SyntaxKind.ImportKeyword
            && n.arguments.length > 0
            && ts.isStringLiteral(n.arguments[0])
        ) {
            rawEdges.push({ spec: n.arguments[0].text, kind: 'dynamic', line: lineOf(n.getStart(sf)) })
        }
        if (isFnBoundary(n)) {
            const fnName = nameOfFn(n)
            const { cognitive, cyclomatic, controlSites, hotLines, react } = measureOwnComplexity(
                n as ts.FunctionLikeDeclarationBase,
                sf,
                fnName,
            )
            const line = lineOf(n.getStart(sf))
            controlSitesByKey.set(`${fnName}@${line}`, controlSites)
            const entry: FunctionComplexity = {
                file: rel,
                name: fnName,
                line,
                endLine: lineOf(n.getEnd()),
                cognitive,
                cyclomatic,
                hotLines,
                ...(react ? { react } : {}),
            }
            fileComplexities.push(entry)
            fnNodeToEntry.set(n, entry)
        }
        if (ts.isClassDeclaration(n)) {
            analyzeClassContainer(
                rel,
                sf,
                n,
                containers,
                containerWriters,
                fileSpans,
                storeInsights,
                localMethodCallSites,
                localMemberFieldAccess,
            )
        }
        else if (ts.isVariableDeclaration(n)) {
            analyzeCallStoreVarDecl(n, rel, sf, lineOf, containers, containerWriters)
        }
        ts.forEachChild(n, walkAll)
    }
    walkAll(sf)
    enrichExpandedComplexity(sf, fnNodeToEntry, controlSitesByKey)

    const complexities: FunctionComplexity[] = []
    for (const fc of fileComplexities) {
        if (fc.cognitive > 0 || fc.react !== undefined || fc.expandedCognitive !== undefined) {
            complexities.push(fc)
        }
    }
    return complexities
}

function collectSymbolBodyRefs(
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
    symsMap: ReadonlyMap<string, { node: ts.Node, meta: SymbolNode }>,
    rawImportsByLocal: ReadonlyMap<string, RawImportSpec>,
): {
    localRefs: RawLocalRefTuple[]
    importRefs: RawImportRefTuple[]
    nsRefs: RawNsRefTuple[]
    propRefs: RawPropRefTuple[]
} {
    const localRefs: RawLocalRefTuple[] = []
    const importRefs: RawImportRefTuple[] = []
    const nsRefs: RawNsRefTuple[] = []
    const propRefs: RawPropRefTuple[] = []

    for (const [name, { node }] of symsMap) {
        const walkSym = (n: ts.Node, currentMember?: string) => {
            let activeMember = currentMember
            if (
                (ts.isMethodDeclaration(n) || ts.isGetAccessorDeclaration(n) || ts.isSetAccessorDeclaration(n))
                && ts.isIdentifier(n.name)
            ) {
                activeMember = `${name}.${n.name.text}`
            }
            if (ts.isPropertyAccessExpression(n)) {
                if (ts.isIdentifier(n.expression)) {
                    const imp = rawImportsByLocal.get(n.expression.text)
                    if (imp?.isNamespace) {
                        nsRefs.push([name, n.expression.text, n.name.text, lineOf(n.getStart(sf))])
                        return
                    }
                }
                if (n.expression.kind !== ts.SyntaxKind.ThisKeyword) {
                    const recvIdent = ts.isIdentifier(n.expression) ? n.expression.text : null
                    if (recvIdent === null || !BUILTIN_RECEIVERS.has(recvIdent)) {
                        const isCall = Boolean(n.parent && ts.isCallExpression(n.parent) && n.parent.expression === n)
                        propRefs.push([activeMember ?? name, n.name.text, recvIdent, lineOf(n.getStart(sf)), isCall ? 1 : 0])
                    }
                }
            }
            if (ts.isIdentifier(n) && !isPropertyNameIdentifier(n)) {
                if (symsMap.has(n.text) && n.text !== name) {
                    localRefs.push([name, n.text, lineOf(n.getStart(sf)), isWriteToIdentifier(n) ? 1 : 0])
                }
                else {
                    const imp = rawImportsByLocal.get(n.text)
                    if (imp && !imp.isNamespace) {
                        importRefs.push([name, n.text, lineOf(n.getStart(sf))])
                    }
                }
            }
            ts.forEachChild(n, c => walkSym(c, activeMember))
        }
        walkSym(node)
    }

    return { localRefs, importRefs, nsRefs, propRefs }
}

export function extractSingleFileFacts(rel: string, text: string): SingleFileFacts {
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
    const nonLogicSpans = collectNonLogicSpans(sf)
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1

    const rawEdges: RawEdge[] = []
    const rawImports: RawImportSpec[] = []
    const rawImportsByLocal = new Map<string, RawImportSpec>()
    const anyImportSpecsSet = new Set<string>()
    const rawReexports: RawReexportSpec[] = []
    const rawStarReexportSpecs: string[] = []
    const symsMap = new Map<string, { node: ts.Node, meta: SymbolNode }>()
    const fileSpans: MemberSpan[] = []
    const containers: ContainerCohesion[] = []
    const containerWriters: SharedStateWriters[] = []
    const localMethodCallSites = new Map<string, MethodCallSite[]>()
    const localMemberFieldAccess = new Map<string, { writes: AccessSite[], reads: AccessSite[] }>()
    const storeInsights: StoreStateInsight[] = []

    const registerSym: RegisterSymFn = (name, kind, mutable, exported, node, paramCount) => {
        const meta: SymbolNode = {
            id: `${rel}::${name}`,
            file: rel,
            name,
            kind,
            mutable,
            exported,
            line: lineOf(node.getStart(sf)),
            endLine: lineOf(node.getEnd()),
            ...(paramCount !== undefined ? { paramCount } : {}),
        }
        symsMap.set(name, { node, meta })
    }

    for (const s of sf.statements) {
        if (ts.isImportDeclaration(s)) {
            extractImportStatementFacts(s, sf, lineOf, rawEdges, rawImports, rawImportsByLocal, anyImportSpecsSet)
        }
        else if (ts.isExportDeclaration(s) && s.moduleSpecifier) {
            extractReexportStatementFacts(s, sf, lineOf, rawEdges, rawReexports, rawStarReexportSpecs)
        }
        else {
            extractTopLevelSymbolDecl(s, registerSym)
        }
    }

    // Walk full AST for dynamic imports, function cognitive complexity, and stateful containers
    const complexities = collectFileAstFacts(
        rel,
        sf,
        lineOf,
        rawEdges,
        containers,
        containerWriters,
        fileSpans,
        storeInsights,
        localMethodCallSites,
        localMemberFieldAccess,
    )

    // Extract symbol-body references purely within this file (no cross-file state needed)
    const { localRefs, importRefs, nsRefs, propRefs } = collectSymbolBodyRefs(sf, lineOf, symsMap, rawImportsByLocal)

    const reactFacts = extractReactFileFacts(rel, sf)
    const reactGraphFacts = extractReactGraphFileFacts(rel, sf)
    const frontendFacts = extractFrontendFileFacts(rel, sf)
    const callContracts = extractCallContractFacts(sf)

    return {
        nonLogicSpans,
        rawEdges,
        rawImports,
        anyImportSpecs: [...anyImportSpecsSet],
        rawReexports,
        rawStarReexportSpecs,
        syms: [...symsMap.values()].map(v => v.meta),
        complexities,
        containers,
        containerWriters,
        memberSpans: fileSpans,
        thisMethodCallSites: [...localMethodCallSites.entries()],
        memberFieldAccess: [...localMemberFieldAccess.entries()],
        storeInsights,
        localRefs,
        importRefs,
        nsRefs,
        propRefs,
        reactFacts,
        reactGraphFacts,
        frontendFacts,
        callContracts,
    }
}

interface ResolvedFileState {
    rel: string
    facts: SingleFileFacts
    symsByName: Map<string, SymbolNode>
    imports: Map<string, ImportBinding>
    externalImports: Set<string>
}

interface ClassMethodIndexEntry {
    file: string
    fullName: string
    key: string
}

interface GraphLocalFactsAccumulator {
    nonLogicSpans: Map<string, SkipSpan[]>
    functionComplexities: FunctionComplexity[]
    containers: ContainerCohesion[]
    sharedStateWriters: SharedStateWriters[]
    memberSpans: Map<string, MemberSpan[]>
    methodCallSites: Map<string, MethodCallSite[]>
    memberFieldAccess: Map<string, { writes: AccessSite[], reads: AccessSite[] }>
    storeInsights: StoreStateInsight[]
}

function loadOrExtractFileFacts(
    rel: string,
    text: string,
    diskCache: ReadonlyMap<string, { hash: string, facts: SingleFileFacts }> | null,
    nextCache: Map<string, { hash: string, facts: SingleFileFacts }> | null,
): { facts: SingleFileFacts, dirty: boolean } {
    if (!diskCache || !nextCache) {
        return { facts: extractSingleFileFacts(rel, text), dirty: false }
    }
    const hash = hashContent(text)
    const hit = diskCache.get(rel)
    if (hit && hit.hash === hash) {
        nextCache.set(rel, { hash, facts: hit.facts })
        return { facts: hit.facts, dirty: false }
    }
    const facts = extractSingleFileFacts(rel, text)
    nextCache.set(rel, { hash, facts })
    return { facts, dirty: true }
}

function mergeFileLocalFacts(rel: string, facts: SingleFileFacts, acc: GraphLocalFactsAccumulator): void {
    acc.nonLogicSpans.set(rel, facts.nonLogicSpans)
    for (const fc of facts.complexities) acc.functionComplexities.push(fc)
    for (const c of facts.containers) acc.containers.push(c)
    for (const cw of facts.containerWriters) acc.sharedStateWriters.push(cw)
    if (facts.memberSpans.length > 0) acc.memberSpans.set(rel, facts.memberSpans)
    for (const [k, sites] of facts.thisMethodCallSites) {
        const list = acc.methodCallSites.get(k) ?? []
        for (const s of sites) list.push(s)
        acc.methodCallSites.set(k, list)
    }
    for (const [k, access] of facts.memberFieldAccess) {
        acc.memberFieldAccess.set(k, access)
    }
    for (const si of facts.storeInsights) acc.storeInsights.push(si)
}

function resolveRawFileEdges(
    rel: string,
    rawEdges: readonly RawEdge[],
    resolve: (fromFile: string, spec: string) => string | null,
    trackedExternal: ReadonlySet<string> | undefined,
    fileEdges: DepEdge[],
): void {
    for (const e of rawEdges) {
        const resolved = resolve(rel, e.spec)
        if (resolved) {
            fileEdges.push({ from: rel, to: resolved, spec: e.spec, kind: e.kind, line: e.line })
            continue
        }
        if (!trackedExternal || trackedExternal.size === 0) continue
        for (const pkg of trackedExternal) {
            if (matchesExternalPackage(e.spec, pkg)) {
                fileEdges.push({ from: rel, to: e.spec, spec: e.spec, kind: e.kind, line: e.line, external: true })
                break
            }
        }
    }
}

function recordImportedTargetSymbols(
    rel: string,
    importedSymsByTarget: ReadonlyMap<string, Set<string>>,
    fileImportSymbols: Map<string, Map<string, string[]>>,
    callerImports: Map<string, Map<string, Set<string>>>,
): void {
    for (const [target, importedSyms] of importedSymsByTarget) {
        let byTarget = fileImportSymbols.get(rel)
        if (!byTarget) {
            byTarget = new Map()
            fileImportSymbols.set(rel, byTarget)
        }
        const merged = new Set([...(byTarget.get(target) ?? []), ...importedSyms])
        byTarget.set(target, [...merged].sort())

        let m = callerImports.get(target)
        if (!m) {
            m = new Map()
            callerImports.set(target, m)
        }
        const existing = m.get(rel)
        if (existing) {
            for (const sym of importedSyms) existing.add(sym)
        }
        else {
            m.set(rel, new Set(importedSyms))
        }
    }
}

function resolveFileImportsAndReexports(
    rel: string,
    facts: SingleFileFacts,
    resolve: (fromFile: string, spec: string) => string | null,
    fileImportsAny: Map<string, Set<string>>,
    fileImportSymbols: Map<string, Map<string, string[]>>,
    callerImports: Map<string, Map<string, Set<string>>>,
    reexports: Map<string, Map<string, { target: string, origName: string }>>,
    starReexports: Map<string, string[]>,
): { imports: Map<string, ImportBinding>, externalImports: Set<string> } {
    for (const spec of facts.anyImportSpecs) {
        const target = resolve(rel, spec)
        if (!target) continue
        let anySet = fileImportsAny.get(rel)
        if (!anySet) {
            anySet = new Set()
            fileImportsAny.set(rel, anySet)
        }
        anySet.add(target)
    }

    const imports = new Map<string, ImportBinding>()
    const externalImports = new Set<string>()
    const importedSymsByTarget = new Map<string, Set<string>>()
    for (const ri of facts.rawImports) {
        const target = resolve(rel, ri.spec)
        if (!target) {
            externalImports.add(ri.localName)
            continue
        }
        imports.set(ri.localName, {
            target,
            importedName: ri.importedName,
            isNamespace: ri.isNamespace,
        })
        if (target !== rel) {
            let set = importedSymsByTarget.get(target)
            if (!set) {
                set = new Set()
                importedSymsByTarget.set(target, set)
            }
            set.add(ri.importedName)
        }
    }
    recordImportedTargetSymbols(rel, importedSymsByTarget, fileImportSymbols, callerImports)

    const rex = new Map<string, { target: string, origName: string }>()
    for (const rr of facts.rawReexports) {
        const target = resolve(rel, rr.spec)
        if (target) rex.set(rr.exportName, { target, origName: rr.origName })
    }
    const stars: string[] = []
    for (const spec of facts.rawStarReexportSpecs) {
        const target = resolve(rel, spec)
        if (target) stars.push(target)
    }
    reexports.set(rel, rex)
    starReexports.set(rel, stars)

    return { imports, externalImports }
}

function createSymbolResolver(
    symbols: ReadonlyMap<string, SymbolNode>,
    reexports: ReadonlyMap<string, ReadonlyMap<string, { target: string, origName: string }>>,
    starReexports: ReadonlyMap<string, readonly string[]>,
): (file: string, symName: string, seen?: Set<string>) => string | null {
    const resolveSymbol = (file: string, symName: string, seen = new Set<string>()): string | null => {
        const key = `${file}::${symName}`
        if (seen.has(key)) return null
        seen.add(key)
        if (symbols.has(key)) return key
        const rex = reexports.get(file)?.get(symName)
        if (rex) return resolveSymbol(rex.target, rex.origName, seen)
        for (const st of starReexports.get(file) ?? []) {
            const hit = resolveSymbol(st, symName, seen)
            if (hit) return hit
        }
        return null
    }
    return resolveSymbol
}

function indexClassMethodsByName(
    memberSpans: ReadonlyMap<string, MemberSpan[]>,
): Map<string, ClassMethodIndexEntry[]> {
    const classMethodsByName = new Map<string, ClassMethodIndexEntry[]>()
    for (const [f, spans] of memberSpans) {
        for (const sp of spans) {
            if (sp.kind === 'field') continue
            const shortName = sp.name.slice(sp.container.length + 1)
            const list = classMethodsByName.get(shortName) ?? []
            list.push({ file: f, fullName: sp.name, key: `${f}::${sp.name}` })
            classMethodsByName.set(shortName, list)
        }
    }
    return classMethodsByName
}

function resolvePropMethodCalls(
    rel: string,
    propRefs: readonly RawPropRefTuple[],
    imports: ReadonlyMap<string, ImportBinding>,
    externalImports: ReadonlySet<string>,
    importedTargets: ReadonlySet<string>,
    classMethodsByName: ReadonlyMap<string, ClassMethodIndexEntry[]>,
    methodCallSites: Map<string, MethodCallSite[]>,
): void {
    const pushCall = (key: string, site: MethodCallSite) => {
        let list = methodCallSites.get(key)
        if (!list) {
            list = []
            methodCallSites.set(key, list)
        }
        list.push(site)
    }

    for (const [callerLabel, propName, recvIdent, ln, isCallNum] of propRefs) {
        if (recvIdent !== null && externalImports.has(recvIdent)) continue
        const candidates = classMethodsByName.get(propName)
        if (!candidates) continue
        const recvLocalImp = recvIdent !== null ? imports.get(recvIdent) : undefined
        const isCall = isCallNum === 1
        for (const cand of candidates) {
            if (cand.file === rel && cand.fullName === callerLabel) continue
            if (recvLocalImp && recvLocalImp.target !== cand.file) continue
            if (cand.file === rel || importedTargets.has(cand.file)) {
                pushCall(cand.key, { file: rel, caller: callerLabel, line: ln, via: 'import' })
            }
            else if (isCall && candidates.length === 1 && !GENERIC_METHOD_NAMES.has(propName)) {
                pushCall(cand.key, { file: rel, caller: callerLabel, line: ln, via: 'prop' })
            }
        }
    }
}

function linkResolvedFileSymbols(
    rf: ResolvedFileState,
    importedTargets: ReadonlySet<string>,
    resolveSymbol: (file: string, symName: string) => string | null,
    classMethodsByName: ReadonlyMap<string, ClassMethodIndexEntry[]>,
    methodCallSites: Map<string, MethodCallSite[]>,
    linkSym: (fromId: string, toId: string, line: number) => void,
    stateAccess: Map<string, { writers: AccessSite[], readers: AccessSite[] }>,
    sharedStateWriters: SharedStateWriters[],
): void {
    const { rel, facts, symsByName, imports, externalImports } = rf
    const moduleStateWriters = new Map<string, Set<string>>()
    const moduleWriterLines = new Map<string, Map<string, number[]>>()
    const moduleReaderLines = new Map<string, Map<string, number[]>>()
    for (const [name, meta] of symsByName) {
        if (meta.mutable) moduleStateWriters.set(name, new Set())
    }

    for (const [fromSym, nsIdent, propName, ln] of facts.nsRefs) {
        const imp = imports.get(nsIdent)
        if (imp?.isNamespace) {
            const toId = resolveSymbol(imp.target, propName)
            if (toId) linkSym(`${rel}::${fromSym}`, toId, ln)
        }
    }

    resolvePropMethodCalls(
        rel,
        facts.propRefs,
        imports,
        externalImports,
        importedTargets,
        classMethodsByName,
        methodCallSites,
    )

    for (const [fromSym, targetSym, ln, isWriteNum] of facts.localRefs) {
        linkSym(`${rel}::${fromSym}`, `${rel}::${targetSym}`, ln)
        if (!moduleStateWriters.has(targetSym)) continue
        if (isWriteNum === 1) {
            moduleStateWriters.get(targetSym)!.add(fromSym)
            recordAccessLine(moduleWriterLines, targetSym, fromSym, ln)
        }
        else {
            recordAccessLine(moduleReaderLines, targetSym, fromSym, ln)
        }
    }

    for (const [fromSym, localIdent, ln] of facts.importRefs) {
        const imp = imports.get(localIdent)
        if (imp && !imp.isNamespace) {
            const toId = resolveSymbol(imp.target, imp.importedName)
            if (toId) linkSym(`${rel}::${fromSym}`, toId, ln)
        }
    }

    for (const [stateName, writers] of moduleStateWriters) {
        const writerSites = toAccessSites(moduleWriterLines.get(stateName))
        const readers = toAccessSites(moduleReaderLines.get(stateName))
        stateAccess.set(`${rel}::${stateName}`, { writers: writerSites, readers })
        if (writers.size >= 2) {
            sharedStateWriters.push({
                file: rel,
                scope: 'module',
                stateName,
                line: symsByName.get(stateName)!.line,
                writers: [...writers].sort(),
                writerSites,
                readers,
            })
        }
    }
}

function buildExportCooccurrenceGraph(
    callers: ReadonlyMap<string, ReadonlySet<string>>,
): { expAdj: Map<string, Set<string>>, expCallers: Map<string, Set<string>> } {
    const expAdj = new Map<string, Set<string>>()
    const expCallers = new Map<string, Set<string>>()
    for (const [callerFile, syms] of callers) {
        if (syms.has('*')) continue
        const arr = [...syms]
        for (const s of arr) {
            if (!expAdj.has(s)) expAdj.set(s, new Set())
            if (!expCallers.has(s)) expCallers.set(s, new Set())
            expCallers.get(s)!.add(callerFile)
        }
        for (let i = 0; i < arr.length; i++) {
            for (let j = i + 1; j < arr.length; j++) {
                expAdj.get(arr[i])!.add(arr[j])
                expAdj.get(arr[j])!.add(arr[i])
            }
        }
    }
    return { expAdj, expCallers }
}

function findExportCallerClusters(
    expAdj: ReadonlyMap<string, ReadonlySet<string>>,
    expCallers: ReadonlyMap<string, ReadonlySet<string>>,
): { exports: string[], callers: string[] }[] {
    const seen = new Set<string>()
    const clusters: { exports: string[], callers: string[] }[] = []
    for (const exp of [...expAdj.keys()].sort()) {
        if (seen.has(exp)) continue
        const compExps: string[] = []
        const compCallers = new Set<string>()
        const q = [exp]
        seen.add(exp)
        while (q.length) {
            const cur = q.shift()!
            compExps.push(cur)
            for (const c of expCallers.get(cur) ?? []) compCallers.add(c)
            for (const nb of expAdj.get(cur) ?? []) {
                if (!seen.has(nb)) {
                    seen.add(nb)
                    q.push(nb)
                }
            }
        }
        clusters.push({ exports: compExps.sort(), callers: [...compCallers].sort() })
    }
    return clusters
}

function computeExportCallerSplits(
    callerImports: ReadonlyMap<string, ReadonlyMap<string, ReadonlySet<string>>>,
): ExportCallerCluster[] {
    const exportCallerSplits: ExportCallerCluster[] = []
    for (const [targetFile, callers] of callerImports) {
        if (callers.size < 2) continue
        const { expAdj, expCallers } = buildExportCooccurrenceGraph(callers)
        const clusters = findExportCallerClusters(expAdj, expCallers)
        if (clusters.length >= 2) {
            exportCallerSplits.push({
                file: targetFile,
                clusterCount: clusters.length,
                clusters: clusters.sort((a, b) => b.callers.length - a.callers.length || a.exports[0].localeCompare(b.exports[0])),
            })
        }
    }
    return exportCallerSplits
}

function collectImportTargetFlags(
    fileEdges: readonly DepEdge[],
    fileImportSymbols: ReadonlyMap<string, ReadonlyMap<string, readonly string[]>>,
): {
    dynamicTargets: Set<string>
    namespaceTargets: Set<string>
    reexportedTargets: Set<string>
    staticValueImports: Map<string, string[]>
} {
    const dynamicTargets = new Set<string>()
    const namespaceTargets = new Set<string>()
    const reexportedTargets = new Set<string>()
    const staticValueImports = new Map<string, string[]>()

    for (const e of fileEdges) {
        if (e.external) continue
        if (e.kind === 'dynamic') dynamicTargets.add(e.to)
        if (e.kind === 'reexport') reexportedTargets.add(e.to)
        if (e.kind === 'value' || e.kind === 'reexport') {
            let list = staticValueImports.get(e.from)
            if (!list) {
                list = []
                staticValueImports.set(e.from, list)
            }
            list.push(e.to)
        }
    }
    for (const [, byTarget] of fileImportSymbols) {
        for (const [target, syms] of byTarget) {
            if (syms.includes('*')) namespaceTargets.add(target)
        }
    }

    return { dynamicTargets, namespaceTargets, reexportedTargets, staticValueImports }
}

export function buildFunctionStateGraph(
    sources: ReadonlyMap<string, string>,
    opts: BuildGraphOptions = {},
): FunctionStateGraph {
    const files = [...sources.keys()].sort()
    const fileSet = new Set(files)
    const resolve = createResolver(fileSet, opts.aliases)
    const trackedExternal = opts.trackedExternalPackages

    const fileEdges: DepEdge[] = []
    const fileImportSymbols = new Map<string, Map<string, string[]>>()
    const fileImportsAny = new Map<string, Set<string>>()
    const reexports = new Map<string, Map<string, { target: string, origName: string }>>()
    const starReexports = new Map<string, string[]>()
    const symbols = new Map<string, SymbolNode>()
    const callerImports = new Map<string, Map<string, Set<string>>>()

    const localAcc: GraphLocalFactsAccumulator = {
        nonLogicSpans: new Map(),
        functionComplexities: [],
        containers: [],
        sharedStateWriters: [],
        memberSpans: new Map(),
        methodCallSites: new Map(),
        memberFieldAccess: new Map(),
        storeInsights: [],
    }

    const diskCache = opts.cacheRoot ? loadParseCache<SingleFileFacts>(opts.cacheRoot) : null
    const nextCache = opts.cacheRoot ? new Map<string, { hash: string, facts: SingleFileFacts }>() : null
    let cacheDirty = false

    const resolvedFiles: ResolvedFileState[] = []

    // Pass 1: obtain per-file facts (from content-hash cache or fresh TS AST parse) & resolve file-level edges
    for (const rel of files) {
        const { facts, dirty } = loadOrExtractFileFacts(rel, sources.get(rel)!, diskCache, nextCache)
        if (dirty) cacheDirty = true

        mergeFileLocalFacts(rel, facts, localAcc)
        resolveRawFileEdges(rel, facts.rawEdges, resolve, trackedExternal, fileEdges)
        const { imports, externalImports } = resolveFileImportsAndReexports(
            rel,
            facts,
            resolve,
            fileImportsAny,
            fileImportSymbols,
            callerImports,
            reexports,
            starReexports,
        )

        const symsByName = new Map<string, SymbolNode>()
        for (const meta of facts.syms) {
            symsByName.set(meta.name, meta)
            symbols.set(meta.id, meta)
        }

        resolvedFiles.push({ rel, facts, symsByName, imports, externalImports })
    }

    if (opts.cacheRoot && nextCache && diskCache && (cacheDirty || nextCache.size !== diskCache.size)) {
        saveParseCache(opts.cacheRoot, nextCache)
    }

    // Resolve re-export chains (file, symName) -> canonical `${targetFile}::${symName}`
    const resolveSymbol = createSymbolResolver(symbols, reexports, starReexports)
    const classMethodsByName = indexClassMethodsByName(localAcc.memberSpans)

    // Pass 2: build whole-repo directed symbol graph + module-level mutable state writers/readers + method callers
    const symAdj = new Map<string, Set<string>>()
    const symIn = new Map<string, Set<string>>()
    const symCallSites = new Map<string, Map<string, number[]>>()
    const stateAccess = new Map<string, { writers: AccessSite[], readers: AccessSite[] }>()
    for (const id of symbols.keys()) {
        symAdj.set(id, new Set())
        symIn.set(id, new Set())
    }

    const linkSym = (fromId: string, toId: string, line: number) => {
        if (fromId === toId || !symAdj.has(toId)) return
        symAdj.get(fromId)!.add(toId)
        symIn.get(toId)!.add(fromId)
        recordAccessLine(symCallSites, fromId, toId, line)
    }

    const emptyTargets: ReadonlySet<string> = new Set()
    for (const rf of resolvedFiles) {
        linkResolvedFileSymbols(
            rf,
            fileImportsAny.get(rf.rel) ?? emptyTargets,
            resolveSymbol,
            classMethodsByName,
            localAcc.methodCallSites,
            linkSym,
            stateAccess,
            localAcc.sharedStateWriters,
        )
    }

    // Pass 3: External Caller ↔ Export bipartite cohesion (detects multi-API junk drawer files)
    const exportCallerSplits = computeExportCallerSplits(callerImports)

    // Pass 4: React component health (prop-drilling, thin-wrapper, unused-prop, unrendered) & call-contract assembly
    const { dynamicTargets, namespaceTargets, reexportedTargets, staticValueImports } = collectImportTargetFlags(
        fileEdges,
        fileImportSymbols,
    )

    const resolveSymbolTarget = (file: string, symName: string): { file: string, name: string } | null => {
        const key = resolveSymbol(file, symName)
        if (!key) return null
        const idx = key.indexOf('::')
        if (idx < 0) return null
        return { file: key.slice(0, idx), name: key.slice(idx + 2) }
    }

    const reactInputs: ReactResolvedFileInput[] = resolvedFiles.map(rf => ({
        file: rf.rel,
        facts: rf.facts.reactFacts,
        imports: rf.imports,
        hasDynamicImportIn: dynamicTargets.has(rf.rel),
        hasNamespaceImportIn: namespaceTargets.has(rf.rel),
    }))
    const reactHealth = analyzeReactHealth(reactInputs, resolveSymbolTarget)
    const reactGraphInputs: ReactGraphFileInput[] = resolvedFiles.map(rf => ({
        file: rf.rel,
        facts: rf.facts.reactGraphFacts,
    }))
    const reactGraph = analyzeReactGraph(reactGraphInputs, {
        componentLcom4Limit: opts?.reactComponentLcom4Limit,
        stateWritersLimit: opts?.reactStateWritersLimit,
    })
    const frontend = analyzeFrontendRules({
        reactFiles: reactGraphInputs,
        frontendFiles: resolvedFiles.map(rf => ({ file: rf.rel, facts: rf.facts.frontendFacts })),
        storeShallowMap: reactGraph.storeShallowMap ?? {},
        staticValueImports,
        resolveDynamicSpecifier: (fromFile, spec) => resolve(fromFile, spec),
    })

    const callContractFiles: CallContractResolvedFile[] = resolvedFiles.map(rf => ({
        file: rf.rel,
        facts: rf.facts.callContracts,
        imports: rf.imports,
        hasDynamicImportIn: dynamicTargets.has(rf.rel),
        hasNamespaceImportIn: namespaceTargets.has(rf.rel),
        hasReexportOut: reexportedTargets.has(rf.rel),
    }))

    return {
        files,
        fileEdges,
        fileImportSymbols,
        symbols,
        symAdj,
        symIn,
        symCallSites,
        methodCallSites: localAcc.methodCallSites,
        memberFieldAccess: localAcc.memberFieldAccess,
        memberSpans: localAcc.memberSpans,
        stateAccess,
        storeInsights: localAcc.storeInsights,
        functionComplexities: localAcc.functionComplexities,
        sharedStateWriters: localAcc.sharedStateWriters,
        containers: localAcc.containers,
        exportCallerSplits,
        nonLogicSpans: localAcc.nonLogicSpans,
        reactHealth,
        reactGraph,
        frontend,
        callContractFiles,
        resolveSymbolTarget,
    }
}

const TEST_IMPORT_RE = /(?:from|import\s*\(|vi\.mock\s*\()\s*['"]([^'"]+)['"]/g

export interface ScanTestImpactOptions {
    roots?: readonly string[]
    testRoots?: readonly string[]
    skipDirs?: ReadonlySet<string>
    aliases?: Readonly<Record<string, string>>
}

export function scanTestImpact(
    root: string,
    prodFiles: readonly string[],
    fileEdges: readonly DepEdge[],
    opts: ScanTestImpactOptions = {},
): Map<string, TestImpact> {
    const fileSet = new Set(prodFiles)
    const resolve = createResolver(fileSet, opts.aliases)
    const testFiles: string[] = []
    const seenTests = new Set<string>()
    const skipDirs = opts.skipDirs ?? SKIP_DIRS
    const scanRoots = [...new Set([...(opts.testRoots ?? DEFAULT_TEST_ROOTS), ...(opts.roots ?? PROD_ROOTS)])]

    const walk = (dir: string) => {
        if (!fs.existsSync(dir)) return
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
            if (skipDirs.has(entry.name)) continue
            const full = path.join(dir, entry.name)
            if (entry.isDirectory()) {
                walk(full)
            }
            else if (
                EXTS.some(ext => entry.name.endsWith(ext))
                && (entry.name.includes('.test.') || entry.name.includes('.spec.'))
                && !entry.name.endsWith('.d.ts')
            ) {
                const rel = path.relative(root, full).split(path.sep).join('/')
                if (!seenTests.has(rel)) {
                    seenTests.add(rel)
                    testFiles.push(rel)
                }
            }
        }
    }
    for (const r of scanRoots) walk(path.join(root, r))

    const directTests = new Map<string, Set<string>>()
    for (const tf of testFiles.sort()) {
        let text: string
        try {
            text = fs.readFileSync(path.join(root, tf), 'utf8')
        }
        catch {
            continue
        }
        TEST_IMPORT_RE.lastIndex = 0
        let match: RegExpExecArray | null
        while ((match = TEST_IMPORT_RE.exec(text)) !== null) {
            const resolved = resolve(tf, match[1])
            if (!resolved) continue
            let set = directTests.get(resolved)
            if (!set) {
                set = new Set()
                directTests.set(resolved, set)
            }
            set.add(tf)
        }
    }

    // Build 1-hop reverse prod-file importers so modifying a low-level file also surfaces tests covering its callers
    const revImporters = new Map<string, Set<string>>()
    for (const e of fileEdges) {
        if (e.external || e.kind === 'type' || e.from === e.to) continue
        let set = revImporters.get(e.to)
        if (!set) {
            set = new Set()
            revImporters.set(e.to, set)
        }
        set.add(e.from)
    }

    const impact = new Map<string, TestImpact>()
    for (const pf of prodFiles) {
        const direct = [...(directTests.get(pf) ?? [])].sort()
        const directSet = new Set(direct)
        const transSet = new Set<string>()
        for (const imp of revImporters.get(pf) ?? []) {
            for (const tf of directTests.get(imp) ?? []) {
                if (!directSet.has(tf)) transSet.add(tf)
            }
        }
        if (direct.length > 0 || transSet.size > 0) {
            impact.set(pf, { direct, transitive: [...transSet].sort() })
        }
    }
    return impact
}
