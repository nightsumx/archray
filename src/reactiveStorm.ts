// Reactive Write Amplification, Broadcast-in-List Storm & Consumer-Driven Store Slicing Analyzer.
//
// General-purpose AST-based analyzer (TypeScript compiler API) covering four runtime
// reactive-performance hazards with strict zero-FP guards:
//   1. unbatched-multi-write:     >= 2 distinct reactive field writes (or consecutive .setState calls)
//                                 in the same synchronous execution segment without a batch wrapper.
//   2. broadcast-in-list:         a broadcast fan-in hook (subscribing to a collection of sub-stores
//                                 inside a loop/iteration) called inside a list-rendered component
//                                 (or its children up to 2 hops down).
//   3. selector-collection-alloc: selector hooks allocating fresh collections / nested objects on
//                                 every store tick in ways that defeat the hook's equality check
//                                 (shallow-aware: distinguishes flat arrays vs nested/object arrays).
//   4. storeSliceHints:           consumer-driven slicing hints on large reactive stores (>= 20 fields),
//                                 highlighting fields unused outside the store and feature-exclusive slices.

import * as path from 'node:path'
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'
import type { DepEdge } from './graph'

export interface ReactiveStormConfig {
    /** Names of custom reactive store factory functions like 'plainStore' (auto-detected if factory wraps setState + defineProperty, plus built-in defaults ['plainStore', 'makeObservable', 'makeAutoObservable']). */
    reactiveFactories?: readonly string[]
    /** Names of batch transaction wrappers (default: ['batch', 'unstable_batchedUpdates', 'runInAction', 'startTransition']). */
    batchWrappers?: readonly string[]
    /** Explicitly named broadcast hooks that fan-in across all sub-stores (also auto-detected!). */
    broadcastHooks?: readonly string[]
    /** Minimum state fields on a reactive store to run Consumer-Driven Store Slicing analysis (default: 20). */
    sliceMinFields?: number
}

export interface UnbatchedWriteIssue {
    kind: 'unbatched-multi-write'
    file: string
    container: string
    method: string
    line: number
    fields: string[]
    writeCount: number
    subscriberCount: number
    amplification: number // writeCount * Math.max(1, subscriberCount)
    detail: string
    fix: string
}

export interface BroadcastInListIssue {
    kind: 'broadcast-in-list'
    file: string
    component: string
    hookName: string
    line: number
    renderedInListBy: string[] // e.g. ['ProjectNode (src/features/Sidebar/ProjectNode.tsx:210)']
    detail: string
    fix: string
}

export interface SelectorCollectionLeak {
    kind: 'selector-collection-alloc'
    file: string
    component: string
    hookName: string
    line: number
    detail: string
    fix: string
}

export interface StoreSliceHint {
    file: string
    storeName: string
    totalFields: number
    subscriberCount: number
    unusedOutsideFields: string[]
    singleConsumerSlices: Array<{ consumerGroup: string, fields: string[] }>
    detail: string
}

export interface ReactiveStormReport {
    unbatchedWrites: UnbatchedWriteIssue[]
    broadcastInList: BroadcastInListIssue[]
    selectorCollectionLeaks: SelectorCollectionLeak[]
    storeSliceHints: StoreSliceHint[]
    detectedBroadcastHooks: string[]
    detectedReactiveStores: Array<{ file: string, name: string, fieldCount: number, subscriberCount: number }>
}

const DEFAULT_REACTIVE_FACTORIES = ['plainStore', 'makeObservable', 'makeAutoObservable'] as const
const DEFAULT_BATCH_WRAPPERS = ['batch', 'unstable_batchedUpdates', 'runInAction', 'startTransition'] as const
const DEFAULT_SLICE_MIN_FIELDS = 20

const HOOK_NAME_RE = /^use[A-Z]/
const COMPONENT_NAME_RE = /^[A-Z]/
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i

const REACT_WRAPPER_HOCS = new Set(['observer', 'memo', 'forwardRef', 'lazy'])
const BUILTIN_REACT_HOOKS = new Set([
    'useState', 'useReducer', 'useRef', 'useEffect', 'useLayoutEffect', 'useInsertionEffect',
    'useMemo', 'useCallback', 'useContext', 'useId', 'useTransition', 'useDeferredValue',
    'useImperativeHandle', 'useDebugValue', 'useSyncExternalStore', 'useActionState',
    'useOptimistic', 'useFormStatus', 'use',
])

const ASSIGN_OPS = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.EqualsToken,
    ts.SyntaxKind.PlusEqualsToken,
    ts.SyntaxKind.MinusEqualsToken,
    ts.SyntaxKind.AsteriskEqualsToken,
    ts.SyntaxKind.SlashEqualsToken,
    ts.SyntaxKind.PercentEqualsToken,
    ts.SyntaxKind.AsteriskAsteriskEqualsToken,
    ts.SyntaxKind.LessThanLessThanEqualsToken,
    ts.SyntaxKind.GreaterThanGreaterThanEqualsToken,
    ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken,
    ts.SyntaxKind.AmpersandEqualsToken,
    ts.SyntaxKind.BarEqualsToken,
    ts.SyntaxKind.CaretEqualsToken,
    ts.SyntaxKind.BarBarEqualsToken,
    ts.SyntaxKind.AmpersandAmpersandEqualsToken,
    ts.SyntaxKind.QuestionQuestionEqualsToken,
])

const ITERATION_METHODS = new Set(['map', 'flatMap', 'forEach', 'reduce', 'reduceRight', 'filter', 'some', 'every'])
const FRESH_ARRAY_METHODS = new Set([
    'filter', 'map', 'flatMap', 'slice', 'concat', 'flat', 'toSorted', 'toReversed', 'toSpliced',
])
const FRESH_OBJECT_STATIC_METHODS = new Set(['keys', 'values', 'entries', 'fromEntries', 'assign'])
const SHALLOW_HELPER_RE = /^(?:shallow|shallowEqual|useShallow|areShallowEqual|isShallowEqual)$/i
const MOBX_NON_STATE_ANNOTATIONS = new Set(['action', 'computed', 'flow', 'false'])
const MODULE_CONTAINER_DIRS = new Set([
    'features', 'modules', 'domains', 'pages', 'views', 'screens', 'components', 'panels', 'routes', 'widgets',
])
const SOURCE_ROOT_DIRS = new Set(['src', 'app', 'lib', 'client', 'web', 'renderer'])

// ─── AST & Path Utilities ─────────────────────────────────────────────────────

function parseSourceFile(file: string, content: string): ts.SourceFile {
    return getParsedSourceFile(file, content)
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
}

function isTestFile(file: string): boolean {
    return TEST_FILE_RE.test(file.replace(/\\/g, '/'))
}

function unwrapExpr(node: ts.Expression): ts.Expression {
    let cur = node
    while (true) {
        if (ts.isParenthesizedExpression(cur)) cur = cur.expression
        else if (ts.isAsExpression(cur)) cur = cur.expression
        else if (ts.isSatisfiesExpression(cur)) cur = cur.expression
        else if (ts.isTypeAssertionExpression(cur)) cur = cur.expression
        else if (ts.isNonNullExpression(cur)) cur = cur.expression
        else break
    }
    return cur
}

function getPropertyNameText(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) {
        return name.text
    }
    return null
}

function isFunctionLikeNode(node: ts.Node): node is ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration {
    return ts.isFunctionDeclaration(node)
        || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node)
        || ts.isMethodDeclaration(node)
}

function isLoopStatement(node: ts.Node): boolean {
    return ts.isForStatement(node)
        || ts.isForOfStatement(node)
        || ts.isForInStatement(node)
        || ts.isWhileStatement(node)
        || ts.isDoStatement(node)
}

function isIterationCall(node: ts.Node): node is ts.CallExpression {
    if (!ts.isCallExpression(node)) return false
    const callee = unwrapExpr(node.expression)
    if (ts.isPropertyAccessExpression(callee)) {
        if (ITERATION_METHODS.has(callee.name.text)) return true
        if (ts.isIdentifier(callee.expression) && callee.expression.text === 'Array' && callee.name.text === 'from' && node.arguments.length >= 2) {
            return true
        }
    }
    return false
}

function isCalleeNamed(expr: ts.Expression, names: ReadonlySet<string>, aliases?: ReadonlyMap<string, ImportBinding>): string | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        if (names.has(u.text)) return u.text
        const alias = aliases?.get(u.text)
        if (alias && names.has(alias.importedName)) return alias.importedName
        return null
    }
    if (ts.isPropertyAccessExpression(u)) {
        if (names.has(u.name.text)) return u.name.text
    }
    return null
}

function defaultClassifyModule(file: string): string {
    const norm = file.replace(/\\/g, '/').replace(/^\.\//, '')
    const parts = norm.split('/')
    parts.pop() // drop filename
    if (parts.length === 0) return 'root'
    if (SOURCE_ROOT_DIRS.has(parts[0])) {
        if (parts.length >= 3 && MODULE_CONTAINER_DIRS.has(parts[1])) {
            return parts.slice(0, 3).join('/')
        }
        if (parts.length >= 2) return parts.slice(0, 2).join('/')
        return parts[0]
    }
    if (parts.length >= 2) return parts.slice(0, 2).join('/')
    return parts[0]
}

// ─── File Indexing & Cross-File Resolution ───────────────────────────────────

interface ImportBinding {
    importedName: string // 'default' for default imports, '*' for namespace
    spec: string
    targetFile: string | null
    isTypeOnly: boolean
}

interface TopLevelFnInfo {
    file: string
    name: string
    node: ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression
    line: number
    exported: boolean
    isHook: boolean
    isComponent: boolean
}

interface FileIndex {
    file: string
    sf: ts.SourceFile
    imports: Map<string, ImportBinding>
    reExports: Array<{ exportedName: string, originalName: string, targetFile: string | null }>
    starReExports: Array<string>
    functions: Map<string, TopLevelFnInfo>
    variables: Map<string, ts.VariableDeclaration>
    interfaces: Map<string, ts.InterfaceDeclaration>
    typeAliases: Map<string, ts.TypeAliasDeclaration>
    classes: Map<string, ts.ClassDeclaration | ts.ClassExpression>
}

function resolveImportPath(
    fromFile: string,
    spec: string,
    edgeByFromSpec: ReadonlyMap<string, string>,
    fileSet: ReadonlySet<string>,
): string | null {
    const fromEdge = edgeByFromSpec.get(`${fromFile}\0${spec}`)
    if (fromEdge && fileSet.has(fromEdge)) return fromEdge

    if (!spec.startsWith('.')) return null
    const dir = path.posix.dirname(fromFile.replace(/\\/g, '/'))
    const base = path.posix.normalize(path.posix.join(dir, spec))
    const candidates = [
        base,
        `${base}.ts`,
        `${base}.tsx`,
        `${base}.js`,
        `${base}.jsx`,
        `${base}/index.ts`,
        `${base}/index.tsx`,
        `${base}/index.js`,
        `${base}/index.jsx`,
    ]
    for (const c of candidates) {
        if (fileSet.has(c)) return c
    }
    return null
}

function unwrapHocComponentFn(init: ts.Expression): ts.ArrowFunction | ts.FunctionExpression | null {
    let cur = unwrapExpr(init)
    for (let depth = 0; depth < 4; depth++) {
        if (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) return cur
        if (ts.isCallExpression(cur) && cur.arguments.length >= 1) {
            const callee = unwrapExpr(cur.expression)
            const calleeName = ts.isIdentifier(callee)
                ? callee.text
                : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
            if (REACT_WRAPPER_HOCS.has(calleeName)) {
                cur = unwrapExpr(cur.arguments[0])
                continue
            }
        }
        break
    }
    return null
}

function hasJsxInNode(root: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n) || ts.isJsxFragment(n)) {
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(root)
    return found
}

function isExportedStatement(stmt: ts.Statement): boolean {
    if (!ts.canHaveModifiers(stmt)) return false
    const mods = ts.getModifiers(stmt)
    return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
}

function indexFile(
    file: string,
    sf: ts.SourceFile,
    edgeByFromSpec: ReadonlyMap<string, string>,
    fileSet: ReadonlySet<string>,
): FileIndex {
    const imports = new Map<string, ImportBinding>()
    const reExports: Array<{ exportedName: string, originalName: string, targetFile: string | null }> = []
    const starReExports: Array<string> = []
    const functions = new Map<string, TopLevelFnInfo>()
    const variables = new Map<string, ts.VariableDeclaration>()
    const interfaces = new Map<string, ts.InterfaceDeclaration>()
    const typeAliases = new Map<string, ts.TypeAliasDeclaration>()
    const classes = new Map<string, ts.ClassDeclaration | ts.ClassExpression>()

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const spec = stmt.moduleSpecifier.text
            const targetFile = resolveImportPath(file, spec, edgeByFromSpec, fileSet)
            const clause = stmt.importClause
            if (clause) {
                const clauseTypeOnly = Boolean(clause.isTypeOnly)
                if (clause.name) {
                    imports.set(clause.name.text, { importedName: 'default', spec, targetFile, isTypeOnly: clauseTypeOnly })
                }
                const nb = clause.namedBindings
                if (nb) {
                    if (ts.isNamedImports(nb)) {
                        for (const el of nb.elements) {
                            imports.set(el.name.text, {
                                importedName: el.propertyName ? el.propertyName.text : el.name.text,
                                spec,
                                targetFile,
                                isTypeOnly: clauseTypeOnly || Boolean(el.isTypeOnly),
                            })
                        }
                    }
                    else if (ts.isNamespaceImport(nb)) {
                        imports.set(nb.name.text, { importedName: '*', spec, targetFile, isTypeOnly: clauseTypeOnly })
                    }
                }
            }
            continue
        }

        if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const spec = stmt.moduleSpecifier.text
            const targetFile = resolveImportPath(file, spec, edgeByFromSpec, fileSet)
            if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
                for (const el of stmt.exportClause.elements) {
                    reExports.push({
                        exportedName: el.name.text,
                        originalName: el.propertyName ? el.propertyName.text : el.name.text,
                        targetFile,
                    })
                }
            }
            else if (!stmt.exportClause && targetFile) {
                starReExports.push(targetFile)
            }
            continue
        }

        if (ts.isInterfaceDeclaration(stmt)) {
            interfaces.set(stmt.name.text, stmt)
            continue
        }

        if (ts.isTypeAliasDeclaration(stmt)) {
            typeAliases.set(stmt.name.text, stmt)
            continue
        }

        if (ts.isClassDeclaration(stmt) && stmt.name) {
            classes.set(stmt.name.text, stmt)
            continue
        }

        if (ts.isFunctionDeclaration(stmt) && stmt.name) {
            const name = stmt.name.text
            const isHook = HOOK_NAME_RE.test(name) && !BUILTIN_REACT_HOOKS.has(name)
            const isComponent = COMPONENT_NAME_RE.test(name) && (file.endsWith('.tsx') || file.endsWith('.jsx') || hasJsxInNode(stmt))
            functions.set(name, {
                file,
                name,
                node: stmt,
                line: lineOf(sf, stmt),
                exported: isExportedStatement(stmt),
                isHook,
                isComponent,
            })
            continue
        }

        if (ts.isVariableStatement(stmt)) {
            const exported = isExportedStatement(stmt)
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name)) continue
                const name = decl.name.text
                variables.set(name, decl)
                if (!decl.initializer) continue
                const unwrapped = unwrapExpr(decl.initializer)
                if (ts.isClassExpression(unwrapped)) {
                    classes.set(name, unwrapped)
                    continue
                }
                const fn = unwrapHocComponentFn(decl.initializer)
                if (fn) {
                    const isHook = HOOK_NAME_RE.test(name) && !BUILTIN_REACT_HOOKS.has(name)
                    const isComponent = COMPONENT_NAME_RE.test(name) && (
                        file.endsWith('.tsx') || file.endsWith('.jsx') || hasJsxInNode(fn)
                    )
                    functions.set(name, {
                        file,
                        name,
                        node: fn,
                        line: lineOf(sf, decl),
                        exported,
                        isHook,
                        isComponent,
                    })
                }
            }
        }
    }

    return {
        file,
        sf,
        imports,
        reExports,
        starReExports,
        functions,
        variables,
        interfaces,
        typeAliases,
        classes,
    }
}

function resolveSymbolLocation(
    fromFile: string,
    localName: string,
    indices: ReadonlyMap<string, FileIndex>,
    kind: 'function' | 'class' | 'type' | 'variable',
    visited = new Set<string>(),
): { file: string, name: string } | null {
    const key = `${fromFile}\0${localName}`
    if (visited.has(key)) return null
    visited.add(key)

    const idx = indices.get(fromFile)
    if (!idx) return null

    const hasLocal = (name: string): boolean => {
        if (kind === 'function') return idx.functions.has(name)
        if (kind === 'class') return idx.classes.has(name)
        if (kind === 'variable') return idx.variables.has(name)
        return idx.interfaces.has(name) || idx.typeAliases.has(name)
    }

    if (hasLocal(localName)) return { file: fromFile, name: localName }

    // Check direct import
    const imp = idx.imports.get(localName)
    if (imp?.targetFile) {
        const targetIdx = indices.get(imp.targetFile)
        if (targetIdx) {
            if (imp.importedName === 'default') {
                // Find default-exported symbol matching kind
                for (const stmt of targetIdx.sf.statements) {
                    const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined
                    const isDefault = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword))
                    if (!isDefault) continue
                    if (kind === 'function' && ts.isFunctionDeclaration(stmt) && stmt.name) {
                        return { file: imp.targetFile, name: stmt.name.text }
                    }
                    if (kind === 'class' && ts.isClassDeclaration(stmt) && stmt.name) {
                        return { file: imp.targetFile, name: stmt.name.text }
                    }
                }
                for (const stmt of targetIdx.sf.statements) {
                    if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
                        const expr = unwrapExpr(stmt.expression)
                        if (ts.isIdentifier(expr)) {
                            const res = resolveSymbolLocation(imp.targetFile, expr.text, indices, kind, visited)
                            if (res) return res
                        }
                    }
                }
            }
            else if (imp.importedName !== '*') {
                const res = resolveSymbolLocation(imp.targetFile, imp.importedName, indices, kind, visited)
                if (res) return res
            }
        }
    }

    // Follow re-exports in this file (useful when resolving through barrel files)
    for (const re of idx.reExports) {
        if (re.exportedName === localName && re.targetFile) {
            const res = resolveSymbolLocation(re.targetFile, re.originalName, indices, kind, visited)
            if (res) return res
        }
    }
    for (const starTarget of idx.starReExports) {
        const res = resolveSymbolLocation(starTarget, localName, indices, kind, visited)
        if (res) return res
    }

    return null
}

// ─── Pass 2: Auto-detect Reactive Factories & Broadcast Subscribe Helpers ─────

function detectCustomReactiveFactories(indices: ReadonlyMap<string, FileIndex>): Set<string> {
    const factories = new Set<string>()
    for (const idx of indices.values()) {
        for (const fn of idx.functions.values()) {
            let hasDefineProperty = false
            let hasSetState = false
            const walk = (n: ts.Node) => {
                if (hasDefineProperty && hasSetState) return
                if (ts.isCallExpression(n)) {
                    const callee = unwrapExpr(n.expression)
                    if (ts.isPropertyAccessExpression(callee)) {
                        const prop = callee.name.text
                        if ((prop === 'defineProperty' || prop === 'defineProperties')
                            && ts.isIdentifier(callee.expression)
                            && callee.expression.text === 'Object') {
                            hasDefineProperty = true
                        }
                        if (prop === 'setState') {
                            hasSetState = true
                        }
                    }
                }
                ts.forEachChild(n, walk)
            }
            walk(fn.node)
            if (hasDefineProperty && hasSetState) {
                factories.add(fn.name)
            }
        }
    }
    return factories
}

function nodeContainsSubscribeCall(root: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found || ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'subscribe') {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(root)
    return found
}

function nodeHasSubscribeInsideLoop(
    root: ts.Node,
    singleSubscribeHelpers: ReadonlySet<string>,
    fileAliases: ReadonlyMap<string, ImportBinding>,
): boolean {
    let found = false
    const walk = (n: ts.Node, inLoop: boolean) => {
        if (found || ts.isTypeNode(n)) return

        if (isLoopStatement(n)) {
            ts.forEachChild(n, child => walk(child, true))
            return
        }

        if (isIterationCall(n)) {
            // Walk receiver with current inLoop, callback arguments with inLoop = true
            walk(n.expression, inLoop)
            for (const arg of n.arguments) walk(arg, true)
            return
        }

        if (inLoop && ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'subscribe') {
                found = true
                return
            }
            if (ts.isIdentifier(callee)) {
                const imported = fileAliases.get(callee.text)?.importedName
                if (singleSubscribeHelpers.has(callee.text) || (imported && singleSubscribeHelpers.has(imported))) {
                    found = true
                    return
                }
            }
        }

        ts.forEachChild(n, child => walk(child, inLoop))
    }
    walk(root, false)
    return found
}

function detectBroadcastSubscribeFns(indices: ReadonlyMap<string, FileIndex>): Set<string> {
    // 1. Collect single-subscribe helper functions (functions that call .subscribe directly)
    const singleSubscribeFns = new Set<string>()
    for (const idx of indices.values()) {
        for (const fn of idx.functions.values()) {
            if (!fn.isComponent && nodeContainsSubscribeCall(fn.node)) {
                singleSubscribeFns.add(fn.name)
            }
        }
    }

    // 2. Collect functions whose body calls .subscribe (or a singleSubscribe helper) inside a loop/iteration
    const broadcastFns = new Set<string>()
    for (const idx of indices.values()) {
        for (const fn of idx.functions.values()) {
            if (nodeHasSubscribeInsideLoop(fn.node, singleSubscribeFns, idx.imports)) {
                broadcastFns.add(`${idx.file}::${fn.name}`)
            }
        }
    }
    return broadcastFns
}

// ─── Pass 3: Reactive Store Detection & Field Extraction ─────────────────────

interface MobxStoreMeta {
    isAutoObservable: boolean
    disabledAutoActions: Set<string>
    explicitActions: Set<string>
}

interface DetectedStoreInternal {
    id: string // `${file}::${name}`
    file: string
    name: string
    kind: 'class' | 'zustand'
    classNode?: ts.ClassDeclaration | ts.ClassExpression
    factoryName: string
    fields: string[]
    fieldSet: Set<string>
    instanceNames: Set<string> // e.g. 'appStore' for `const appStore = new AppStore()`
    batchMethodNames: Set<string>
    subscriberCount: number
    mobx?: MobxStoreMeta
}

function hasValueMobxImport(imports: ReadonlyMap<string, ImportBinding>): boolean {
    for (const imp of imports.values()) {
        if (imp.spec === 'mobx' && !imp.isTypeOnly) return true
    }
    return false
}

function resolveMobxImportedName(
    expr: ts.Expression,
    imports: ReadonlyMap<string, ImportBinding>,
): string | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        const imp = imports.get(u.text)
        if (imp && imp.spec === 'mobx' && !imp.isTypeOnly) {
            return imp.importedName
        }
        return null
    }
    if (ts.isPropertyAccessExpression(u)) {
        const base = resolveMobxImportedName(u.expression, imports)
        if (!base) return null
        if (base === '*' || base === 'default') return u.name.text
        return `${base}.${u.name.text}`
    }
    return null
}

function isMobxActionAnnotationName(mobxName: string | null): boolean {
    return mobxName === 'action'
        || mobxName === 'action.bound'
        || mobxName === 'autoAction'
        || mobxName === 'autoAction.bound'
        || mobxName === 'flow'
        || mobxName === 'flow.bound'
        || mobxName === 'override'
}

function isMobxActionAnnotation(expr: ts.Expression, imports: ReadonlyMap<string, ImportBinding>): boolean {
    const u = unwrapExpr(expr)
    const target = ts.isCallExpression(u) ? unwrapExpr(u.expression) : u
    return isMobxActionAnnotationName(resolveMobxImportedName(target, imports))
}

function getMobxDecoratorKind(
    member: ts.ClassElement,
    imports: ReadonlyMap<string, ImportBinding>,
): 'action' | 'observable' | null {
    if (!ts.canHaveDecorators(member)) return null
    const decorators = ts.getDecorators(member)
    if (!decorators) return null
    let kind: 'action' | 'observable' | null = null
    for (const dec of decorators) {
        const u = unwrapExpr(dec.expression)
        const target = ts.isCallExpression(u) ? unwrapExpr(u.expression) : u
        const mobxName = resolveMobxImportedName(target, imports)
        if (!mobxName) continue
        if (isMobxActionAnnotationName(mobxName)) return 'action'
        if (mobxName === 'observable' || mobxName.startsWith('observable.')) {
            kind = 'observable'
        }
    }
    return kind
}

function isMobxActionCall(
    call: ts.CallExpression,
    imports: ReadonlyMap<string, ImportBinding>,
): boolean {
    const mobxName = resolveMobxImportedName(call.expression, imports)
    return mobxName === 'action'
        || mobxName === 'action.bound'
        || mobxName === 'autoAction'
        || mobxName === 'autoAction.bound'
}

function isMobxBatchCall(
    call: ts.CallExpression,
    imports: ReadonlyMap<string, ImportBinding>,
): boolean {
    const mobxName = resolveMobxImportedName(call.expression, imports)
    return mobxName === 'runInAction'
        || mobxName === 'transaction'
        || mobxName === 'action'
        || mobxName === 'action.bound'
        || mobxName === 'autoAction'
        || mobxName === 'autoAction.bound'
        || mobxName === 'flow'
        || mobxName === 'flow.bound'
}

function isAsyncFunctionLike(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword))
}

function resolveObjectLiteralExpr(
    expr: ts.Expression,
    idx?: FileIndex,
    localVars?: ReadonlyMap<string, ts.VariableDeclaration>,
    depth = 0,
): ts.ObjectLiteralExpression | null {
    if (depth > 4) return null
    const u = unwrapExpr(expr)
    if (ts.isObjectLiteralExpression(u)) return u
    if (ts.isIdentifier(u)) {
        const decl = localVars?.get(u.text) ?? idx?.variables.get(u.text)
        if (decl?.initializer) {
            return resolveObjectLiteralExpr(decl.initializer, idx, localVars, depth + 1)
        }
    }
    return null
}

function extractMobxOverrideAnnotations(
    overrideArg: ts.Expression | undefined,
    idx: FileIndex,
    localVars?: ReadonlyMap<string, ts.VariableDeclaration>,
): { disabledActions: Set<string>, explicitActions: Set<string> } {
    const disabledActions = new Set<string>()
    const explicitActions = new Set<string>()
    if (!overrideArg) return { disabledActions, explicitActions }

    const visitObj = (obj: ts.ObjectLiteralExpression, depth: number) => {
        if (depth > 4) return
        for (const prop of obj.properties) {
            if (ts.isPropertyAssignment(prop)) {
                const name = getPropertyNameText(prop.name)
                if (!name) continue
                const init = unwrapExpr(prop.initializer)
                if (init.kind === ts.SyntaxKind.FalseKeyword) {
                    disabledActions.add(name)
                }
                else if (isMobxActionAnnotation(init, idx.imports)) {
                    explicitActions.add(name)
                }
            }
            else if (ts.isSpreadAssignment(prop)) {
                const spreadObj = resolveObjectLiteralExpr(prop.expression, idx, localVars, depth + 1)
                if (spreadObj) visitObj(spreadObj, depth + 1)
            }
        }
    }

    const obj = resolveObjectLiteralExpr(overrideArg, idx, localVars)
    if (obj) visitObj(obj, 0)
    return { disabledActions, explicitActions }
}

function extractFieldsFromTypeNode(
    typeNode: ts.TypeNode,
    file: string,
    indices: ReadonlyMap<string, FileIndex>,
    out: Set<string>,
    visitedTypes: Set<string>,
): void {
    if (ts.isTypeLiteralNode(typeNode)) {
        for (const member of typeNode.members) {
            if (ts.isPropertySignature(member) && member.name) {
                if (member.type && ts.isFunctionTypeNode(member.type)) continue
                const prop = getPropertyNameText(member.name)
                if (prop) out.add(prop)
            }
        }
        return
    }
    if (ts.isIntersectionTypeNode(typeNode)) {
        for (const t of typeNode.types) {
            extractFieldsFromTypeNode(t, file, indices, out, visitedTypes)
        }
        return
    }
    if (ts.isParenthesizedTypeNode(typeNode)) {
        extractFieldsFromTypeNode(typeNode.type, file, indices, out, visitedTypes)
        return
    }
    if (ts.isTypeReferenceNode(typeNode) && ts.isIdentifier(typeNode.typeName)) {
        extractFieldsFromTypeName(typeNode.typeName.text, file, indices, out, visitedTypes)
    }
}

function extractFieldsFromTypeName(
    typeName: string,
    file: string,
    indices: ReadonlyMap<string, FileIndex>,
    out: Set<string>,
    visitedTypes: Set<string>,
): void {
    const resolved = resolveSymbolLocation(file, typeName, indices, 'type')
    if (!resolved) return
    const visitKey = `${resolved.file}::${resolved.name}`
    if (visitedTypes.has(visitKey)) return
    visitedTypes.add(visitKey)

    const idx = indices.get(resolved.file)
    if (!idx) return

    const iface = idx.interfaces.get(resolved.name)
    if (iface) {
        if (iface.heritageClauses) {
            for (const hc of iface.heritageClauses) {
                for (const exprType of hc.types) {
                    if (ts.isIdentifier(exprType.expression)) {
                        extractFieldsFromTypeName(exprType.expression.text, resolved.file, indices, out, visitedTypes)
                    }
                }
            }
        }
        for (const member of iface.members) {
            if (ts.isPropertySignature(member) && member.name) {
                if (member.type && ts.isFunctionTypeNode(member.type)) continue
                const prop = getPropertyNameText(member.name)
                if (prop) out.add(prop)
            }
        }
        return
    }

    const alias = idx.typeAliases.get(resolved.name)
    if (alias) {
        extractFieldsFromTypeNode(alias.type, resolved.file, indices, out, visitedTypes)
    }
}

function extractFieldsFromObjectLiteral(
    obj: ts.ObjectLiteralExpression,
    file: string,
    indices: ReadonlyMap<string, FileIndex>,
    out: Set<string>,
    isMakeObservable: boolean,
    excludeFnValues: boolean,
    visitedVars: Set<string>,
    localVars?: ReadonlyMap<string, ts.VariableDeclaration>,
): void {
    for (const prop of obj.properties) {
        if (ts.isPropertyAssignment(prop)) {
            const name = getPropertyNameText(prop.name)
            if (!name) continue
            const init = unwrapExpr(prop.initializer)
            if (isMakeObservable) {
                if (ts.isIdentifier(init) && MOBX_NON_STATE_ANNOTATIONS.has(init.text)) continue
                if (ts.isPropertyAccessExpression(init) && ts.isIdentifier(init.expression) && MOBX_NON_STATE_ANNOTATIONS.has(init.expression.text)) continue
                if (init.kind === ts.SyntaxKind.FalseKeyword) continue
            }
            if (excludeFnValues && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) continue
            out.add(name)
        }
        else if (ts.isShorthandPropertyAssignment(prop)) {
            out.add(prop.name.text)
        }
        else if (ts.isSpreadAssignment(prop)) {
            const spreadExpr = unwrapExpr(prop.expression)
            if (ts.isIdentifier(spreadExpr)) {
                extractFieldsFromExpr(spreadExpr, file, indices, out, isMakeObservable, excludeFnValues, visitedVars, localVars)
            }
            else if (ts.isObjectLiteralExpression(spreadExpr)) {
                extractFieldsFromObjectLiteral(spreadExpr, file, indices, out, isMakeObservable, excludeFnValues, visitedVars, localVars)
            }
        }
    }
}

function extractFieldsFromExpr(
    expr: ts.Expression,
    file: string,
    indices: ReadonlyMap<string, FileIndex>,
    out: Set<string>,
    isMakeObservable: boolean,
    excludeFnValues: boolean,
    visitedVars = new Set<string>(),
    localVars?: ReadonlyMap<string, ts.VariableDeclaration>,
): void {
    // Preserve type assertion info before unwrapping
    if (ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr)) {
        extractFieldsFromTypeNode(expr.type, file, indices, out, new Set())
    }
    const u = unwrapExpr(expr)
    if (ts.isObjectLiteralExpression(u)) {
        extractFieldsFromObjectLiteral(u, file, indices, out, isMakeObservable, excludeFnValues, visitedVars, localVars)
        return
    }
    if (ts.isIdentifier(u)) {
        const localDecl = localVars?.get(u.text)
        if (localDecl) {
            const localKey = `local:${file}::${u.text}`
            if (visitedVars.has(localKey)) return
            visitedVars.add(localKey)
            if (localDecl.type) {
                extractFieldsFromTypeNode(localDecl.type, file, indices, out, new Set())
            }
            if (localDecl.initializer) {
                extractFieldsFromExpr(localDecl.initializer, file, indices, out, isMakeObservable, excludeFnValues, visitedVars, localVars)
            }
            return
        }
        const resolved = resolveSymbolLocation(file, u.text, indices, 'variable')
        if (!resolved) return
        const key = `${resolved.file}::${resolved.name}`
        if (visitedVars.has(key)) return
        visitedVars.add(key)
        const targetIdx = indices.get(resolved.file)
        const decl = targetIdx?.variables.get(resolved.name)
        if (!decl) return
        if (decl.type) {
            extractFieldsFromTypeNode(decl.type, resolved.file, indices, out, new Set())
        }
        if (decl.initializer) {
            extractFieldsFromExpr(decl.initializer, resolved.file, indices, out, isMakeObservable, excludeFnValues, visitedVars)
        }
        return
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee)) {
            const resolved = resolveSymbolLocation(file, callee.text, indices, 'function')
            if (!resolved) return
            const key = `fn:${resolved.file}::${resolved.name}`
            if (visitedVars.has(key)) return
            visitedVars.add(key)
            const fnInfo = indices.get(resolved.file)?.functions.get(resolved.name)
            if (!fnInfo) return
            if (fnInfo.node.type) {
                extractFieldsFromTypeNode(fnInfo.node.type, resolved.file, indices, out, new Set())
            }
            const body = fnInfo.node.body
            if (body) {
                if (!ts.isBlock(body)) {
                    extractFieldsFromExpr(body, resolved.file, indices, out, isMakeObservable, excludeFnValues, visitedVars)
                }
                else {
                    for (const stmt of body.statements) {
                        if (ts.isReturnStatement(stmt) && stmt.expression) {
                            extractFieldsFromExpr(stmt.expression, resolved.file, indices, out, isMakeObservable, excludeFnValues, visitedVars)
                        }
                    }
                }
            }
        }
    }
}

function extractClassBatchMethods(
    cls: ts.ClassDeclaration | ts.ClassExpression,
    batchWrappers: ReadonlySet<string>,
    fileAliases: ReadonlyMap<string, ImportBinding>,
): Set<string> {
    const out = new Set<string>(batchWrappers)
    for (const member of cls.members) {
        if (!ts.isMethodDeclaration(member) || !member.name) continue
        const name = getPropertyNameText(member.name)
        if (!name) continue
        if (batchWrappers.has(name) || name === 'batch' || name === 'transaction') {
            out.add(name)
            continue
        }
        if (!member.body || member.parameters.length === 0) continue
        // Check if method delegates to a known batch wrapper
        let delegatesToBatch = false
        const walk = (n: ts.Node) => {
            if (delegatesToBatch) return
            if (ts.isCallExpression(n)) {
                if (isCalleeNamed(n.expression, batchWrappers, fileAliases)) {
                    delegatesToBatch = true
                    return
                }
            }
            ts.forEachChild(n, walk)
        }
        walk(member.body)
        if (delegatesToBatch) out.add(name)
    }
    return out
}

function extractAutoObservableClassFields(
    cls: ts.ClassDeclaration | ts.ClassExpression,
    overrideArg?: ts.Expression,
    idx?: FileIndex,
    localVars?: ReadonlyMap<string, ts.VariableDeclaration>,
): Set<string> {
    const excluded = new Set<string>()
    if (overrideArg) {
        const u = resolveObjectLiteralExpr(overrideArg, idx, localVars)
        if (u) {
            for (const prop of u.properties) {
                if (ts.isPropertyAssignment(prop)) {
                    const name = getPropertyNameText(prop.name)
                    const init = unwrapExpr(prop.initializer)
                    if (name && (init.kind === ts.SyntaxKind.FalseKeyword
                        || (ts.isIdentifier(init) && MOBX_NON_STATE_ANNOTATIONS.has(init.text))
                        || (ts.isPropertyAccessExpression(init) && ts.isIdentifier(init.expression) && MOBX_NON_STATE_ANNOTATIONS.has(init.expression.text)))) {
                        excluded.add(name)
                    }
                }
            }
        }
    }
    const out = new Set<string>()
    for (const member of cls.members) {
        if (ts.isPropertyDeclaration(member) && member.name) {
            const mods = ts.canHaveModifiers(member) ? ts.getModifiers(member) : undefined
            if (mods?.some(m => m.kind === ts.SyntaxKind.StaticKeyword)) continue
            if (member.initializer) {
                const init = unwrapExpr(member.initializer)
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) continue
            }
            const name = getPropertyNameText(member.name)
            if (name && !excluded.has(name)) out.add(name)
        }
    }
    return out
}

function isZustandImport(localName: string, imports: ReadonlyMap<string, ImportBinding>): boolean {
    const imp = imports.get(localName)
    if (!imp) return false
    return (imp.spec === 'zustand' || imp.spec.startsWith('zustand/'))
        && (imp.importedName === 'create' || imp.importedName === 'createStore' || imp.importedName === 'default')
}

function detectReactiveStores(
    indices: ReadonlyMap<string, FileIndex>,
    reactiveFactories: ReadonlySet<string>,
    batchWrappers: ReadonlySet<string>,
): DetectedStoreInternal[] {
    const stores: DetectedStoreInternal[] = []

    for (const idx of indices.values()) {
        if (isTestFile(idx.file)) continue
        const fileHasMobx = hasValueMobxImport(idx.imports)

        // 1. Inspect classes calling a reactive factory (or using MobX decorators)
        for (const [className, cls] of idx.classes) {
            let matchedFactory: string | null = null
            const fields = new Set<string>()
            let mobxIsAutoObservable = false
            let mobxIsObservable = false
            let hasMobxDecorators = false
            const mobxDisabledActions = new Set<string>()
            const mobxExplicitActions = new Set<string>()

            const inspectCall = (call: ts.CallExpression, localVars?: ReadonlyMap<string, ts.VariableDeclaration>) => {
                const factoryName = isCalleeNamed(call.expression, reactiveFactories, idx.imports)
                if (!factoryName) return
                // Require `this` as first argument for class reactive factories (e.g. plainStore(this, ...))
                if (call.arguments.length === 0) return
                const firstArg = unwrapExpr(call.arguments[0])
                if (firstArg.kind !== ts.SyntaxKind.ThisKeyword) return

                matchedFactory = factoryName
                const isMobxAnnotations = factoryName === 'makeObservable' || factoryName === 'makeAutoObservable'

                if (call.typeArguments && call.typeArguments.length > 0) {
                    extractFieldsFromTypeNode(call.typeArguments[0], idx.file, indices, fields, new Set())
                }
                if (call.arguments.length >= 2) {
                    extractFieldsFromExpr(call.arguments[1], idx.file, indices, fields, isMobxAnnotations, false, new Set(), localVars)
                }
                if (factoryName === 'makeAutoObservable') {
                    for (const f of extractAutoObservableClassFields(cls, call.arguments[1], idx, localVars)) {
                        fields.add(f)
                    }
                }

                if (fileHasMobx) {
                    const mobxCallee = resolveMobxImportedName(call.expression, idx.imports)
                    if (mobxCallee === 'makeAutoObservable') {
                        mobxIsAutoObservable = true
                        const overrides = extractMobxOverrideAnnotations(call.arguments[1], idx, localVars)
                        for (const d of overrides.disabledActions) mobxDisabledActions.add(d)
                        for (const a of overrides.explicitActions) mobxExplicitActions.add(a)
                    }
                    else if (mobxCallee === 'makeObservable') {
                        mobxIsObservable = true
                        const annotations = extractMobxOverrideAnnotations(call.arguments[1], idx, localVars)
                        for (const a of annotations.explicitActions) mobxExplicitActions.add(a)
                    }
                }
            }

            // Scan class property initializers, decorators, and constructor for reactive factory calls
            for (const member of cls.members) {
                if (fileHasMobx && (ts.isPropertyDeclaration(member) || ts.isMethodDeclaration(member)) && member.name) {
                    const mods = ts.canHaveModifiers(member) ? ts.getModifiers(member) : undefined
                    if (!mods?.some(m => m.kind === ts.SyntaxKind.StaticKeyword)) {
                        const decKind = getMobxDecoratorKind(member, idx.imports)
                        const memberName = getPropertyNameText(member.name)
                        if (decKind && memberName) {
                            hasMobxDecorators = true
                            if (decKind === 'observable' && ts.isPropertyDeclaration(member)) {
                                fields.add(memberName)
                            }
                            else if (decKind === 'action') {
                                mobxExplicitActions.add(memberName)
                            }
                        }
                    }
                }

                if (ts.isConstructorDeclaration(member) && member.body) {
                    const ctorVars = new Map<string, ts.VariableDeclaration>()
                    const collectVars = (n: ts.Node) => {
                        if (n !== member.body && (isFunctionLikeNode(n) || ts.isClassExpression(n))) return
                        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
                            ctorVars.set(n.name.text, n)
                        }
                        ts.forEachChild(n, collectVars)
                    }
                    collectVars(member.body)

                    const walk = (n: ts.Node) => {
                        if (ts.isCallExpression(n)) inspectCall(n, ctorVars)
                        ts.forEachChild(n, walk)
                    }
                    walk(member.body)
                }
                else if (ts.isPropertyDeclaration(member) && member.initializer) {
                    const walk = (n: ts.Node) => {
                        if (ts.isCallExpression(n)) inspectCall(n)
                        ts.forEachChild(n, walk)
                    }
                    walk(member.initializer)
                }
            }

            if (!matchedFactory && hasMobxDecorators && fields.size > 0) {
                matchedFactory = '@observable'
            }
            if (!matchedFactory) continue

            // Fallback: if factory matched (e.g. plainStore(this, importedInit)) and no fields extracted yet,
            // inspect `declare prop` fields on the class itself
            if (fields.size === 0) {
                for (const member of cls.members) {
                    if (ts.isPropertyDeclaration(member) && member.name) {
                        const mods = ts.canHaveModifiers(member) ? ts.getModifiers(member) : undefined
                        if (mods?.some(m => m.kind === ts.SyntaxKind.DeclareKeyword)) {
                            const name = getPropertyNameText(member.name)
                            if (name) fields.add(name)
                        }
                    }
                }
            }

            // Find top-level singleton instances of this class in the same file (`const appStore = new AppStore()`)
            const instanceNames = new Set<string>()
            for (const [varName, decl] of idx.variables) {
                if (!decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (ts.isNewExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === className) {
                    instanceNames.add(varName)
                }
            }

            const mobx: MobxStoreMeta | undefined = (mobxIsAutoObservable || mobxIsObservable || hasMobxDecorators)
                ? {
                    isAutoObservable: mobxIsAutoObservable,
                    disabledAutoActions: mobxDisabledActions,
                    explicitActions: mobxExplicitActions,
                }
                : undefined

            const sortedFields = [...fields]
            stores.push({
                id: `${idx.file}::${className}`,
                file: idx.file,
                name: className,
                kind: 'class',
                classNode: cls,
                factoryName: matchedFactory,
                fields: sortedFields,
                fieldSet: new Set(sortedFields),
                instanceNames,
                batchMethodNames: extractClassBatchMethods(cls, batchWrappers, idx.imports),
                subscriberCount: 0,
                mobx,
            })
        }

        // 2. Inspect Zustand `create(...)` / `createStore(...)` top-level stores
        for (const [varName, decl] of idx.variables) {
            if (!decl.initializer) continue
            const init = unwrapExpr(decl.initializer)
            if (!ts.isCallExpression(init)) continue

            let outerCall: ts.CallExpression = init
            let typeArgNode: ts.TypeNode | undefined = init.typeArguments?.[0]
            let callee = unwrapExpr(init.expression)

            // Handle curried `create<State>()((set) => ({ ... }))`
            if (ts.isCallExpression(callee)) {
                typeArgNode = callee.typeArguments?.[0] ?? typeArgNode
                outerCall = init
                callee = unwrapExpr(callee.expression)
            }

            if (!ts.isIdentifier(callee)) continue
            const isZustand = isZustandImport(callee.text, idx.imports)
                || (reactiveFactories.has(callee.text) && (callee.text === 'create' || callee.text === 'createStore'))
            if (!isZustand) continue

            const fields = new Set<string>()
            if (typeArgNode) {
                extractFieldsFromTypeNode(typeArgNode, idx.file, indices, fields, new Set())
            }
            if (outerCall.arguments.length >= 1) {
                const arg0 = unwrapExpr(outerCall.arguments[0])
                if (ts.isArrowFunction(arg0) || ts.isFunctionExpression(arg0)) {
                    const body = arg0.body
                    if (!ts.isBlock(body)) {
                        extractFieldsFromExpr(body, idx.file, indices, fields, false, true)
                    }
                    else {
                        for (const stmt of body.statements) {
                            if (ts.isReturnStatement(stmt) && stmt.expression) {
                                extractFieldsFromExpr(stmt.expression, idx.file, indices, fields, false, true)
                            }
                        }
                    }
                }
            }
            if (fields.size === 0) continue

            const sortedFields = [...fields]
            stores.push({
                id: `${idx.file}::${varName}`,
                file: idx.file,
                name: varName,
                kind: 'zustand',
                factoryName: callee.text,
                fields: sortedFields,
                fieldSet: new Set(sortedFields),
                instanceNames: new Set([varName]),
                batchMethodNames: new Set(batchWrappers),
                subscriberCount: 0,
            })
        }
    }

    return stores
}

// ─── Pass 4: Store Hooks, Shallow & Broadcast Propagation ────────────────────

interface HookMeta {
    id: string // `${file}::${name}`
    file: string
    name: string
    isStoreHook: boolean
    usesShallow: boolean
    isBroadcast: boolean
    tiedStoreIds: Set<string>
}

function analyzeHooksAndSubscriptions(
    indices: ReadonlyMap<string, FileIndex>,
    stores: DetectedStoreInternal[],
    broadcastSubscribeFns: ReadonlySet<string>,
    explicitBroadcastHooks: ReadonlySet<string>,
): {
    hookMetaById: Map<string, HookMeta>
    hookMetaByName: Map<string, HookMeta[]>
} {
    const hookMetaById = new Map<string, HookMeta>()
    const hookMetaByName = new Map<string, HookMeta[]>()

    const storeByClassKey = new Map<string, DetectedStoreInternal>()
    const storeByInstanceKey = new Map<string, DetectedStoreInternal>()
    const storesByFile = new Map<string, DetectedStoreInternal[]>()

    for (const s of stores) {
        storeByClassKey.set(`${s.file}::${s.name}`, s)
        for (const inst of s.instanceNames) {
            storeByInstanceKey.set(`${s.file}::${inst}`, s)
        }
        const list = storesByFile.get(s.file) ?? []
        list.push(s)
        storesByFile.set(s.file, list)
    }

    // Register Zustand `use*` store variables directly as store hooks
    for (const s of stores) {
        if (s.kind === 'zustand' && HOOK_NAME_RE.test(s.name)) {
            const meta: HookMeta = {
                id: s.id,
                file: s.file,
                name: s.name,
                isStoreHook: true,
                usesShallow: false,
                isBroadcast: explicitBroadcastHooks.has(s.name),
                tiedStoreIds: new Set([s.id]),
            }
            hookMetaById.set(meta.id, meta)
            const list = hookMetaByName.get(s.name) ?? []
            list.push(meta)
            hookMetaByName.set(s.name, list)
        }
    }

    // Direct call edges between hooks/helpers for fixed-point propagation
    const hookCalls = new Map<string, Set<string>>() // hookId -> set of called local names
    const hookFileMap = new Map<string, FileIndex>()

    for (const idx of indices.values()) {
        for (const fn of idx.functions.values()) {
            if (!fn.isHook) continue
            const id = `${idx.file}::${fn.name}`
            let isStoreHook = false
            let usesShallow = false
            let isBroadcast = explicitBroadcastHooks.has(fn.name) || broadcastSubscribeFns.has(id)
            const tiedStoreIds = new Set<string>()
            const calledNames = new Set<string>()

            // Check parameter type annotations for reactive store class types (e.g. `useThread(t: ThreadStore, sel)`)
            for (const param of fn.node.parameters) {
                if (!param.type) continue
                const walkType = (tn: ts.Node) => {
                    if (ts.isTypeReferenceNode(tn) && ts.isIdentifier(tn.typeName)) {
                        const resolved = resolveSymbolLocation(idx.file, tn.typeName.text, indices, 'class')
                        if (resolved) {
                            const st = storeByClassKey.get(`${resolved.file}::${resolved.name}`)
                            if (st) tiedStoreIds.add(st.id)
                        }
                    }
                    ts.forEachChild(tn, walkType)
                }
                walkType(param.type)
            }

            // Walk hook body
            const walk = (n: ts.Node) => {
                if (ts.isTypeNode(n)) return

                if (ts.isIdentifier(n)) {
                    const txt = n.text
                    if (SHALLOW_HELPER_RE.test(txt)) {
                        usesShallow = true
                    }
                    // Check if identifier references a known broadcast subscribe helper or single-store helper
                    const resolvedFn = resolveSymbolLocation(idx.file, txt, indices, 'function')
                    if (resolvedFn) {
                        if (broadcastSubscribeFns.has(`${resolvedFn.file}::${resolvedFn.name}`)) {
                            isBroadcast = true
                            isStoreHook = true
                        }
                        const fnFileStores = storesByFile.get(resolvedFn.file)
                        if (fnFileStores && fnFileStores.length === 1 && !HOOK_NAME_RE.test(resolvedFn.name)) {
                            const fnInfo = indices.get(resolvedFn.file)?.functions.get(resolvedFn.name)
                            if (fnInfo && nodeContainsSubscribeCall(fnInfo.node)) {
                                tiedStoreIds.add(fnFileStores[0].id)
                                isStoreHook = true
                            }
                        }
                    }
                    // Check if identifier references a known store instance or class
                    const resolvedVar = resolveSymbolLocation(idx.file, txt, indices, 'variable')
                    if (resolvedVar) {
                        const st = storeByInstanceKey.get(`${resolvedVar.file}::${resolvedVar.name}`)
                        if (st) tiedStoreIds.add(st.id)
                    }
                    const resolvedCls = resolveSymbolLocation(idx.file, txt, indices, 'class')
                    if (resolvedCls) {
                        const st = storeByClassKey.get(`${resolvedCls.file}::${resolvedCls.name}`)
                        if (st) tiedStoreIds.add(st.id)
                    }
                }

                if (ts.isCallExpression(n)) {
                    const callee = unwrapExpr(n.expression)
                    if (ts.isIdentifier(callee)) {
                        const name = callee.text
                        calledNames.add(name)
                        if (name === 'useSyncExternalStore' || name === 'useStore' || name === 'useSelector') {
                            isStoreHook = true
                        }
                        if (SHALLOW_HELPER_RE.test(name)) {
                            usesShallow = true
                        }
                        // Check if 1st arg is a broadcast subscribe function
                        if (n.arguments.length >= 1) {
                            const arg0 = unwrapExpr(n.arguments[0])
                            if (ts.isIdentifier(arg0)) {
                                const resFn = resolveSymbolLocation(idx.file, arg0.text, indices, 'function')
                                if (resFn && broadcastSubscribeFns.has(`${resFn.file}::${resFn.name}`)) {
                                    isBroadcast = true
                                    isStoreHook = true
                                }
                            }
                        }
                    }
                    else if (ts.isPropertyAccessExpression(callee)) {
                        if (callee.name.text === 'useSyncExternalStore') {
                            isStoreHook = true
                        }
                        if (callee.name.text === 'subscribe') {
                            isStoreHook = true
                        }
                    }
                }

                ts.forEachChild(n, walk)
            }
            walk(fn.node)

            // If hook is in the same file as a single reactive store and calls a store subscription primitive
            const localStores = storesByFile.get(idx.file)
            if (isStoreHook && tiedStoreIds.size === 0 && localStores && localStores.length === 1) {
                tiedStoreIds.add(localStores[0].id)
            }

            const meta: HookMeta = {
                id,
                file: idx.file,
                name: fn.name,
                isStoreHook,
                usesShallow,
                isBroadcast,
                tiedStoreIds,
            }
            hookMetaById.set(id, meta)
            const list = hookMetaByName.get(fn.name) ?? []
            list.push(meta)
            hookMetaByName.set(fn.name, list)
            hookCalls.set(id, calledNames)
            hookFileMap.set(id, idx)
        }
    }

    // Fixed-point propagation across hook call chains
    let changed = true
    for (let iter = 0; iter < 12 && changed; iter++) {
        changed = false
        for (const [id, meta] of hookMetaById) {
            const called = hookCalls.get(id)
            const idx = hookFileMap.get(id)
            if (!called || !idx) continue

            for (const calleeName of called) {
                let targetMeta: HookMeta | undefined
                const resFn = resolveSymbolLocation(idx.file, calleeName, indices, 'function')
                if (resFn) {
                    targetMeta = hookMetaById.get(`${resFn.file}::${resFn.name}`)
                }
                if (!targetMeta) {
                    const resVar = resolveSymbolLocation(idx.file, calleeName, indices, 'variable')
                    if (resVar) targetMeta = hookMetaById.get(`${resVar.file}::${resVar.name}`)
                }
                if (!targetMeta) {
                    const byName = hookMetaByName.get(calleeName)
                    if (byName && byName.length === 1) targetMeta = byName[0]
                }
                if (!targetMeta) continue

                if (targetMeta.isStoreHook && !meta.isStoreHook) {
                    meta.isStoreHook = true
                    changed = true
                }
                if (targetMeta.usesShallow && !meta.usesShallow) {
                    meta.usesShallow = true
                    changed = true
                }
                if (targetMeta.isBroadcast && !meta.isBroadcast) {
                    meta.isBroadcast = true
                    changed = true
                }
                for (const sid of targetMeta.tiedStoreIds) {
                    if (!meta.tiedStoreIds.has(sid)) {
                        meta.tiedStoreIds.add(sid)
                        changed = true
                    }
                }
            }
        }
    }

    // Count whole-repo subscribers per reactive store
    const storeById = new Map(stores.map(s => [s.id, s]))
    const storeInstanceNames = new Map<string, string[]>() // instanceName -> storeIds
    for (const s of stores) {
        for (const inst of s.instanceNames) {
            const list = storeInstanceNames.get(inst) ?? []
            list.push(s.id)
            storeInstanceNames.set(inst, list)
        }
    }

    for (const idx of indices.values()) {
        if (isTestFile(idx.file)) continue
        const walk = (n: ts.Node, enclosingHookId: string | null) => {
            if (ts.isTypeNode(n)) return

            let nextHookId = enclosingHookId
            if (ts.isFunctionDeclaration(n) && n.name) {
                const candidate = `${idx.file}::${n.name.text}`
                if (hookMetaById.has(candidate)) nextHookId = candidate
            }
            else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
                const candidate = `${idx.file}::${n.name.text}`
                if (hookMetaById.has(candidate)) nextHookId = candidate
            }

            if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                if (ts.isIdentifier(callee)) {
                    // Resolve hook call
                    const targetMeta = resolveHookMetaForCall(idx.file, callee.text, indices, hookMetaById, hookMetaByName)
                    if (targetMeta && targetMeta.isStoreHook && targetMeta.id !== nextHookId) {
                        // Avoid counting a delegating store-hook wrapper's internal call if we also count callers
                        const enclosingIsStoreHook = nextHookId ? Boolean(hookMetaById.get(nextHookId)?.isStoreHook) : false
                        if (!enclosingIsStoreHook) {
                            for (const sid of targetMeta.tiedStoreIds) {
                                const st = storeById.get(sid)
                                if (st) st.subscriberCount++
                            }
                        }
                    }
                }
                else if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'subscribe') {
                    // Direct `appStore.subscribe(...)` or `appStore.store.subscribe(...)` outside store-hook definitions
                    const enclosingIsStoreHook = nextHookId ? Boolean(hookMetaById.get(nextHookId)?.isStoreHook) : false
                    if (!enclosingIsStoreHook) {
                        const rootIdent = rootIdentifierOf(callee.expression)
                        if (rootIdent) {
                            const resVar = resolveSymbolLocation(idx.file, rootIdent, indices, 'variable')
                            if (resVar) {
                                const st = storeByInstanceKey.get(`${resVar.file}::${resVar.name}`)
                                if (st) st.subscriberCount++
                            }
                        }
                    }
                }
            }

            ts.forEachChild(n, child => walk(child, nextHookId))
        }
        walk(idx.sf, null)
    }

    return { hookMetaById, hookMetaByName }
}

function rootIdentifierOf(expr: ts.Expression): string | null {
    let cur = unwrapExpr(expr)
    while (ts.isPropertyAccessExpression(cur)) {
        cur = unwrapExpr(cur.expression)
    }
    return ts.isIdentifier(cur) ? cur.text : null
}

function resolveHookMetaForCall(
    fromFile: string,
    localName: string,
    indices: ReadonlyMap<string, FileIndex>,
    hookMetaById: ReadonlyMap<string, HookMeta>,
    hookMetaByName: ReadonlyMap<string, HookMeta[]>,
): HookMeta | null {
    const resFn = resolveSymbolLocation(fromFile, localName, indices, 'function')
    if (resFn) {
        const hit = hookMetaById.get(`${resFn.file}::${resFn.name}`)
        if (hit) return hit
    }
    const resVar = resolveSymbolLocation(fromFile, localName, indices, 'variable')
    if (resVar) {
        const hit = hookMetaById.get(`${resVar.file}::${resVar.name}`)
        if (hit) return hit
    }
    const byName = hookMetaByName.get(localName)
    if (byName && byName.length === 1) return byName[0]
    return null
}

// ─── Pass 5: Unbatched Multi-Write Detection ─────────────────────────────────

interface SyncSegment {
    writes: Array<{ field: string, line: number }>
    uniqueFields: Set<string>
    terminated: boolean
    batched: boolean
}

function createSegment(batched = false): SyncSegment {
    return { writes: [], uniqueFields: new Set(), terminated: false, batched }
}

function cloneSegment(seg: SyncSegment): SyncSegment {
    return {
        writes: [...seg.writes],
        uniqueFields: new Set(seg.uniqueFields),
        terminated: seg.terminated,
        batched: seg.batched,
    }
}

interface BurstRecord {
    fields: string[]
    writeCount: number
    line: number
}

function recordBurstIfOffending(seg: SyncSegment, bursts: BurstRecord[], minUniqueFields: number, minWrites: number): void {
    if (seg.uniqueFields.size >= minUniqueFields && seg.writes.length >= minWrites) {
        bursts.push({
            fields: [...seg.uniqueFields],
            writeCount: seg.writes.length,
            line: seg.writes[0].line,
        })
    }
}

function flushSegment(seg: SyncSegment, bursts: BurstRecord[], minUniqueFields: number, minWrites: number): void {
    recordBurstIfOffending(seg, bursts, minUniqueFields, minWrites)
    seg.writes = []
    seg.uniqueFields = new Set()
}

function extractThisFieldTarget(node: ts.Expression, reactiveFields: ReadonlySet<string>): string[] {
    const u = unwrapExpr(node)
    if (ts.isPropertyAccessExpression(u) && u.expression.kind === ts.SyntaxKind.ThisKeyword) {
        const name = u.name.text
        return reactiveFields.has(name) ? [name] : []
    }
    if (ts.isArrayLiteralExpression(u)) {
        const out: string[] = []
        for (const el of u.elements) {
            out.push(...extractThisFieldTarget(el, reactiveFields))
        }
        return out
    }
    if (ts.isObjectLiteralExpression(u)) {
        const out: string[] = []
        for (const prop of u.properties) {
            if (ts.isPropertyAssignment(prop)) {
                out.push(...extractThisFieldTarget(prop.initializer, reactiveFields))
            }
        }
        return out
    }
    return []
}

function isBatchCall(
    call: ts.CallExpression,
    batchNames: ReadonlySet<string>,
    fileAliases: ReadonlyMap<string, ImportBinding>,
): boolean {
    if (isMobxBatchCall(call, fileAliases)) return true
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) {
        if (batchNames.has(callee.text)) return true
        const alias = fileAliases.get(callee.text)
        if (alias && batchNames.has(alias.importedName)) return true
        return false
    }
    if (ts.isPropertyAccessExpression(callee)) {
        if (batchNames.has(callee.name.text)) return true
    }
    return false
}

function analyzeThisWritesInBody(
    body: ts.Block | ts.Expression,
    sf: ts.SourceFile,
    reactiveFields: ReadonlySet<string>,
    batchNames: ReadonlySet<string>,
    fileAliases: ReadonlyMap<string, ImportBinding>,
    initialSegmentBatched = false,
): BurstRecord | null {
    const bursts: BurstRecord[] = []

    const analyzeNestedCallback = (fn: ts.ArrowFunction | ts.FunctionExpression, batched = false) => {
        const nestedSeg = createSegment(batched)
        if (ts.isBlock(fn.body)) {
            walkBlock(fn.body, nestedSeg)
        }
        else {
            walkExpr(fn.body, nestedSeg)
        }
        flushSegment(nestedSeg, bursts, 2, 2)
    }

    const walkExpr = (expr: ts.Expression, seg: SyncSegment): void => {
        if (seg.terminated) return

        // Nested functions run in their own execution context, NOT inline in the parent segment
        if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
            analyzeNestedCallback(expr)
            return
        }
        if (ts.isClassExpression(expr)) return

        if (ts.isAwaitExpression(expr)) {
            walkExpr(expr.expression, seg)
            flushSegment(seg, bursts, 2, 2)
            seg.batched = false
            return
        }

        if (ts.isCallExpression(expr)) {
            if (isMobxActionCall(expr, fileAliases)) {
                // Synchronous MobX action(...) callbacks are batched; async action callbacks
                // are batched only before their first await.
                for (const arg of expr.arguments) {
                    const u = unwrapExpr(arg)
                    if ((ts.isArrowFunction(u) || ts.isFunctionExpression(u)) && isAsyncFunctionLike(u)) {
                        analyzeNestedCallback(u, true)
                    }
                }
                return
            }
            if (isBatchCall(expr, batchNames, fileAliases)) {
                // Skip arguments of batch(...) wrapper — writes inside are batched!
                return
            }
            if (seg.batched && isIterationCall(expr)) {
                walkExpr(expr.expression, seg)
                for (const arg of expr.arguments) {
                    const u = unwrapExpr(arg)
                    if ((ts.isArrowFunction(u) || ts.isFunctionExpression(u)) && !isAsyncFunctionLike(u)) {
                        analyzeNestedCallback(u, true)
                    }
                    else {
                        walkExpr(arg, seg)
                    }
                }
                return
            }
            walkExpr(expr.expression, seg)
            for (const arg of expr.arguments) walkExpr(arg, seg)
            return
        }

        if (ts.isBinaryExpression(expr)) {
            if (ASSIGN_OPS.has(expr.operatorToken.kind)) {
                // Evaluate RHS first so `this.b = await foo()` flushes BEFORE recording write to `this.b`
                walkExpr(expr.right, seg)
                const targets = extractThisFieldTarget(expr.left, reactiveFields)
                if (targets.length > 0) {
                    if (!seg.batched) {
                        const line = lineOf(sf, expr)
                        for (const field of targets) {
                            seg.writes.push({ field, line })
                            seg.uniqueFields.add(field)
                        }
                    }
                }
                else {
                    walkExpr(expr.left, seg)
                }
                return
            }
            if (expr.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
                || expr.operatorToken.kind === ts.SyntaxKind.BarBarToken
                || expr.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) {
                walkExpr(expr.left, seg)
                // Right operand is conditional: evaluate on forked segment so it doesn't leak if not taken
                const branch = cloneSegment(seg)
                walkExpr(expr.right, branch)
                recordBurstIfOffending(branch, bursts, 2, 2)
                if (!branch.batched) seg.batched = false
                return
            }
            walkExpr(expr.left, seg)
            walkExpr(expr.right, seg)
            return
        }

        if (ts.isConditionalExpression(expr)) {
            walkExpr(expr.condition, seg)
            const whenTrue = cloneSegment(seg)
            const whenFalse = cloneSegment(seg)
            walkExpr(expr.whenTrue, whenTrue)
            walkExpr(expr.whenFalse, whenFalse)
            recordBurstIfOffending(whenTrue, bursts, 2, 2)
            recordBurstIfOffending(whenFalse, bursts, 2, 2)
            if (!whenTrue.batched || !whenFalse.batched) seg.batched = false
            return
        }

        if ((ts.isPrefixUnaryExpression(expr) || ts.isPostfixUnaryExpression(expr))
            && (expr.operator === ts.SyntaxKind.PlusPlusToken || expr.operator === ts.SyntaxKind.MinusMinusToken)) {
            const targets = extractThisFieldTarget(expr.operand, reactiveFields)
            if (targets.length > 0) {
                if (!seg.batched) {
                    const line = lineOf(sf, expr)
                    for (const field of targets) {
                        seg.writes.push({ field, line })
                        seg.uniqueFields.add(field)
                    }
                }
                return
            }
        }

        ts.forEachChild(expr, (child) => {
            if (ts.isExpression(child)) walkExpr(child, seg)
        })
    }

    const walkStmt = (stmt: ts.Statement, seg: SyncSegment): void => {
        if (seg.terminated) return

        if (ts.isBlock(stmt)) {
            walkBlock(stmt, seg)
            return
        }

        if (ts.isExpressionStatement(stmt)) {
            walkExpr(stmt.expression, seg)
            return
        }

        if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (decl.initializer) walkExpr(decl.initializer, seg)
            }
            return
        }

        if (ts.isReturnStatement(stmt)) {
            if (stmt.expression) walkExpr(stmt.expression, seg)
            flushSegment(seg, bursts, 2, 2)
            seg.terminated = true
            return
        }

        if (ts.isThrowStatement(stmt)) {
            if (stmt.expression) walkExpr(stmt.expression, seg)
            flushSegment(seg, bursts, 2, 2)
            seg.terminated = true
            return
        }

        if (ts.isBreakStatement(stmt) || ts.isContinueStatement(stmt)) {
            flushSegment(seg, bursts, 2, 2)
            seg.terminated = true
            return
        }

        if (ts.isIfStatement(stmt)) {
            walkExpr(stmt.expression, seg)
            const thenSeg = cloneSegment(seg)
            walkStmt(stmt.thenStatement, thenSeg)
            recordBurstIfOffending(thenSeg, bursts, 2, 2)

            if (stmt.elseStatement) {
                const elseSeg = cloneSegment(seg)
                walkStmt(stmt.elseStatement, elseSeg)
                recordBurstIfOffending(elseSeg, bursts, 2, 2)

                if (thenSeg.terminated && elseSeg.terminated) {
                    seg.writes = []
                    seg.uniqueFields = new Set()
                    seg.terminated = true
                }
                else if (thenSeg.terminated) {
                    seg.writes = elseSeg.writes
                    seg.uniqueFields = elseSeg.uniqueFields
                    seg.batched = elseSeg.batched
                }
                else if (elseSeg.terminated) {
                    seg.writes = thenSeg.writes
                    seg.uniqueFields = thenSeg.uniqueFields
                    seg.batched = thenSeg.batched
                }
                else if (thenSeg.writes.length > 0 && elseSeg.writes.length > 0) {
                    // Both mutually exclusive branches wrote at least once and survived; carry one feasible path
                    const chosen = thenSeg.uniqueFields.size <= elseSeg.uniqueFields.size ? thenSeg : elseSeg
                    seg.writes = chosen.writes
                    seg.uniqueFields = chosen.uniqueFields
                    seg.batched = thenSeg.batched && elseSeg.batched
                }
                else {
                    // At least one branch cleared (e.g. via await) — keep only writes that survived both
                    if (thenSeg.writes.length === 0 || elseSeg.writes.length === 0) {
                        seg.writes = []
                        seg.uniqueFields = new Set()
                    }
                    seg.batched = thenSeg.batched && elseSeg.batched
                }
            }
            else {
                // No else branch: if `then` terminated, fallthrough keeps pre-if `seg`.
                // If `then` did not terminate, keep pre-if `seg` (already checked inside `thenSeg`)
                // so unrelated sequential `if (a)` / `if (!a)` blocks never merge falsely.
                if (!thenSeg.terminated && !thenSeg.batched) {
                    seg.batched = false
                }
            }
            return
        }

        if (ts.isSwitchStatement(stmt)) {
            walkExpr(stmt.expression, seg)
            let hasDefault = false
            let allTerminated = true
            let anyClauseUnbatched = false
            let fallthrough: SyncSegment | null = null
            for (const clause of stmt.caseBlock.clauses) {
                if (ts.isDefaultClause(clause)) hasDefault = true
                const clauseSeg: SyncSegment = fallthrough ? fallthrough : cloneSegment(seg)
                for (const s of clause.statements) {
                    walkStmt(s, clauseSeg)
                }
                recordBurstIfOffending(clauseSeg, bursts, 2, 2)
                if (!clauseSeg.batched) anyClauseUnbatched = true
                if (clauseSeg.terminated) {
                    fallthrough = null
                }
                else {
                    fallthrough = clauseSeg
                    allTerminated = false
                }
            }
            if (hasDefault && allTerminated) {
                seg.writes = []
                seg.uniqueFields = new Set()
                seg.terminated = true
            }
            else if (anyClauseUnbatched) {
                seg.batched = false
            }
            return
        }

        if (ts.isTryStatement(stmt)) {
            const trySeg = cloneSegment(seg)
            walkBlock(stmt.tryBlock, trySeg)
            recordBurstIfOffending(trySeg, bursts, 2, 2)

            if (stmt.catchClause) {
                const catchSeg = createSegment(seg.batched && trySeg.batched)
                walkBlock(stmt.catchClause.block, catchSeg)
                recordBurstIfOffending(catchSeg, bursts, 2, 2)
            }

            if (stmt.finallyBlock) {
                const finSeg = trySeg.terminated
                    ? createSegment(seg.batched && trySeg.batched)
                    : cloneSegment(trySeg)
                walkBlock(stmt.finallyBlock, finSeg)
                recordBurstIfOffending(finSeg, bursts, 2, 2)
                if (!trySeg.terminated) {
                    seg.writes = finSeg.writes
                    seg.uniqueFields = finSeg.uniqueFields
                    seg.terminated = finSeg.terminated
                    seg.batched = finSeg.batched
                }
                else {
                    seg.terminated = true
                }
            }
            else if (!trySeg.terminated) {
                seg.writes = trySeg.writes
                seg.uniqueFields = trySeg.uniqueFields
                seg.batched = trySeg.batched
            }
            return
        }

        if (ts.isForStatement(stmt) || ts.isForOfStatement(stmt) || ts.isForInStatement(stmt)
            || ts.isWhileStatement(stmt) || ts.isDoStatement(stmt)) {
            if (ts.isForStatement(stmt)) {
                if (stmt.initializer) {
                    if (ts.isVariableDeclarationList(stmt.initializer)) {
                        for (const d of stmt.initializer.declarations) {
                            if (d.initializer) walkExpr(d.initializer, seg)
                        }
                    }
                    else {
                        walkExpr(stmt.initializer, seg)
                    }
                }
                if (stmt.condition) walkExpr(stmt.condition, seg)
            }
            else if (ts.isForOfStatement(stmt) || ts.isForInStatement(stmt)) {
                walkExpr(stmt.expression, seg)
            }
            else if (ts.isWhileStatement(stmt)) {
                walkExpr(stmt.expression, seg)
            }
            const bodySeg = cloneSegment(seg)
            walkStmt(stmt.statement, bodySeg)
            recordBurstIfOffending(bodySeg, bursts, 2, 2)
            if (ts.isDoStatement(stmt)) {
                walkExpr(stmt.expression, bodySeg)
                recordBurstIfOffending(bodySeg, bursts, 2, 2)
            }
            if (!bodySeg.terminated && !bodySeg.batched) {
                seg.batched = false
            }
            return
        }

        if (ts.isFunctionDeclaration(stmt) && stmt.body) {
            const nestedSeg = createSegment()
            walkBlock(stmt.body, nestedSeg)
            flushSegment(nestedSeg, bursts, 2, 2)
        }
    }

    const walkBlock = (block: ts.Block, seg: SyncSegment): void => {
        for (const stmt of block.statements) {
            walkStmt(stmt, seg)
            if (seg.terminated) break
        }
    }

    const rootSeg = createSegment(initialSegmentBatched)
    if (ts.isBlock(body)) walkBlock(body, rootSeg)
    else walkExpr(body, rootSeg)
    flushSegment(rootSeg, bursts, 2, 2)

    if (bursts.length === 0) return null
    bursts.sort((a, b) => b.writeCount - a.writeCount || b.fields.length - a.fields.length || a.line - b.line)
    return bursts[0]
}

interface SetStateBurst {
    storeTarget: string
    fields: string[]
    writeCount: number
    line: number
}

interface SetStateSegment {
    byTarget: Map<string, { fields: Set<string>, count: number, firstLine: number }>
    terminated: boolean
}

function createSetStateSeg(): SetStateSegment {
    return { byTarget: new Map(), terminated: false }
}

function cloneSetStateSeg(seg: SetStateSegment): SetStateSegment {
    const byTarget = new Map<string, { fields: Set<string>, count: number, firstLine: number }>()
    for (const [k, v] of seg.byTarget) {
        byTarget.set(k, { fields: new Set(v.fields), count: v.count, firstLine: v.firstLine })
    }
    return { byTarget, terminated: seg.terminated }
}

function recordSetStateOffending(seg: SetStateSegment, out: SetStateBurst[]): void {
    for (const [target, info] of seg.byTarget) {
        if (info.count >= 2) {
            out.push({
                storeTarget: target,
                fields: [...info.fields],
                writeCount: info.count,
                line: info.firstLine,
            })
        }
    }
}

function flushSetStateSeg(seg: SetStateSegment, out: SetStateBurst[]): void {
    recordSetStateOffending(seg, out)
    seg.byTarget.clear()
}

function extractSetStateArgFields(call: ts.CallExpression): string[] {
    if (call.arguments.length === 0) return []
    const arg0 = unwrapExpr(call.arguments[0])
    const extractObj = (obj: ts.ObjectLiteralExpression): string[] => {
        const keys: string[] = []
        for (const p of obj.properties) {
            if (ts.isPropertyAssignment(p)) {
                const name = getPropertyNameText(p.name)
                if (name) keys.push(name)
            }
            else if (ts.isShorthandPropertyAssignment(p)) {
                keys.push(p.name.text)
            }
        }
        return keys
    }
    if (ts.isObjectLiteralExpression(arg0)) return extractObj(arg0)
    if (ts.isArrowFunction(arg0) || ts.isFunctionExpression(arg0)) {
        const body = arg0.body
        if (!ts.isBlock(body)) {
            const ret = unwrapExpr(body)
            if (ts.isObjectLiteralExpression(ret)) return extractObj(ret)
        }
        else {
            for (const stmt of body.statements) {
                if (ts.isReturnStatement(stmt) && stmt.expression) {
                    const ret = unwrapExpr(stmt.expression)
                    if (ts.isObjectLiteralExpression(ret)) return extractObj(ret)
                }
            }
        }
    }
    return []
}

function analyzeSetStateCallsInBody(
    body: ts.Block | ts.Expression,
    sf: ts.SourceFile,
    batchNames: ReadonlySet<string>,
    fileAliases: ReadonlyMap<string, ImportBinding>,
): SetStateBurst[] {
    const bursts: SetStateBurst[] = []

    const walkNestedFn = (fn: ts.ArrowFunction | ts.FunctionExpression) => {
        const nested = createSetStateSeg()
        if (ts.isBlock(fn.body)) walkBlock(fn.body, nested)
        else walkExpr(fn.body, nested)
        flushSetStateSeg(nested, bursts)
    }

    const walkExpr = (expr: ts.Expression, seg: SetStateSegment): void => {
        if (seg.terminated) return
        if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
            walkNestedFn(expr)
            return
        }
        if (ts.isClassExpression(expr)) return

        if (ts.isAwaitExpression(expr)) {
            walkExpr(expr.expression, seg)
            flushSetStateSeg(seg, bursts)
            return
        }

        if (ts.isCallExpression(expr)) {
            if (isBatchCall(expr, batchNames, fileAliases)) return
            const callee = unwrapExpr(expr.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'setState') {
                // Evaluate args first (in case arg contains await)
                for (const arg of expr.arguments) walkExpr(arg, seg)
                const targetText = unwrapExpr(callee.expression).getText(sf).trim()
                if (targetText && targetText !== 'this') {
                    const entry = seg.byTarget.get(targetText) ?? {
                        fields: new Set<string>(),
                        count: 0,
                        firstLine: lineOf(sf, expr),
                    }
                    entry.count++
                    for (const f of extractSetStateArgFields(expr)) entry.fields.add(f)
                    seg.byTarget.set(targetText, entry)
                }
                return
            }
            walkExpr(expr.expression, seg)
            for (const arg of expr.arguments) walkExpr(arg, seg)
            return
        }

        if (ts.isConditionalExpression(expr)) {
            walkExpr(expr.condition, seg)
            const t = cloneSetStateSeg(seg)
            const f = cloneSetStateSeg(seg)
            walkExpr(expr.whenTrue, t)
            walkExpr(expr.whenFalse, f)
            recordSetStateOffending(t, bursts)
            recordSetStateOffending(f, bursts)
            return
        }

        ts.forEachChild(expr, (child) => {
            if (ts.isExpression(child)) walkExpr(child, seg)
        })
    }

    const walkStmt = (stmt: ts.Statement, seg: SetStateSegment): void => {
        if (seg.terminated) return
        if (ts.isBlock(stmt)) {
            walkBlock(stmt, seg)
            return
        }
        if (ts.isExpressionStatement(stmt)) {
            walkExpr(stmt.expression, seg)
            return
        }
        if (ts.isVariableStatement(stmt)) {
            for (const d of stmt.declarationList.declarations) {
                if (d.initializer) walkExpr(d.initializer, seg)
            }
            return
        }
        if (ts.isReturnStatement(stmt)) {
            if (stmt.expression) walkExpr(stmt.expression, seg)
            flushSetStateSeg(seg, bursts)
            seg.terminated = true
            return
        }
        if (ts.isThrowStatement(stmt)) {
            if (stmt.expression) walkExpr(stmt.expression, seg)
            flushSetStateSeg(seg, bursts)
            seg.terminated = true
            return
        }
        if (ts.isBreakStatement(stmt) || ts.isContinueStatement(stmt)) {
            flushSetStateSeg(seg, bursts)
            seg.terminated = true
            return
        }
        if (ts.isIfStatement(stmt)) {
            walkExpr(stmt.expression, seg)
            const t = cloneSetStateSeg(seg)
            walkStmt(stmt.thenStatement, t)
            recordSetStateOffending(t, bursts)
            if (stmt.elseStatement) {
                const e = cloneSetStateSeg(seg)
                walkStmt(stmt.elseStatement, e)
                recordSetStateOffending(e, bursts)
                if (t.terminated && e.terminated) {
                    seg.byTarget.clear()
                    seg.terminated = true
                }
                else if (t.terminated) {
                    seg.byTarget = e.byTarget
                }
                else if (e.terminated) {
                    seg.byTarget = t.byTarget
                }
                else if (t.byTarget.size === 0 || e.byTarget.size === 0) {
                    seg.byTarget.clear()
                }
            }
            return
        }
        if (ts.isTryStatement(stmt)) {
            const t = cloneSetStateSeg(seg)
            walkBlock(stmt.tryBlock, t)
            recordSetStateOffending(t, bursts)
            if (stmt.catchClause) {
                const c = createSetStateSeg()
                walkBlock(stmt.catchClause.block, c)
                recordSetStateOffending(c, bursts)
            }
            if (stmt.finallyBlock) {
                const fin = t.terminated ? createSetStateSeg() : cloneSetStateSeg(t)
                walkBlock(stmt.finallyBlock, fin)
                recordSetStateOffending(fin, bursts)
                if (!t.terminated) {
                    seg.byTarget = fin.byTarget
                    seg.terminated = fin.terminated
                }
                else {
                    seg.terminated = true
                }
            }
            else if (!t.terminated) {
                seg.byTarget = t.byTarget
            }
            return
        }
        if (ts.isForStatement(stmt) || ts.isForOfStatement(stmt) || ts.isForInStatement(stmt)
            || ts.isWhileStatement(stmt) || ts.isDoStatement(stmt)) {
            const b = cloneSetStateSeg(seg)
            walkStmt(stmt.statement, b)
            recordSetStateOffending(b, bursts)
            return
        }
        if (ts.isSwitchStatement(stmt)) {
            walkExpr(stmt.expression, seg)
            for (const clause of stmt.caseBlock.clauses) {
                const c = cloneSetStateSeg(seg)
                for (const s of clause.statements) walkStmt(s, c)
                recordSetStateOffending(c, bursts)
            }
            return
        }
    }

    const walkBlock = (block: ts.Block, seg: SetStateSegment): void => {
        for (const s of block.statements) {
            walkStmt(s, seg)
            if (seg.terminated) break
        }
    }

    const root = createSetStateSeg()
    if (ts.isBlock(body)) walkBlock(body, root)
    else walkExpr(body, root)
    flushSetStateSeg(root, bursts)

    // Deduplicate per storeTarget, keeping highest writeCount
    const bestByTarget = new Map<string, SetStateBurst>()
    for (const b of bursts) {
        const prev = bestByTarget.get(b.storeTarget)
        if (!prev || b.writeCount > prev.writeCount || (b.writeCount === prev.writeCount && b.line < prev.line)) {
            bestByTarget.set(b.storeTarget, b)
        }
    }
    return [...bestByTarget.values()]
}

function detectUnbatchedWrites(
    indices: ReadonlyMap<string, FileIndex>,
    stores: readonly DetectedStoreInternal[],
    reactiveFactories: ReadonlySet<string>,
    batchWrappers: ReadonlySet<string>,
): UnbatchedWriteIssue[] {
    const issues: UnbatchedWriteIssue[] = []
    const storeByInstanceName = new Map<string, DetectedStoreInternal>()
    for (const s of stores) {
        for (const inst of s.instanceNames) {
            storeByInstanceName.set(inst, s)
        }
    }

    // 1. Reactive class methods
    for (const store of stores) {
        if (store.kind !== 'class' || !store.classNode || store.fieldSet.size === 0) continue
        const idx = indices.get(store.file)
        if (!idx) continue

        for (const member of store.classNode.members) {
            if (ts.isConstructorDeclaration(member)) continue

            let methodName: string | null = null
            let body: ts.Block | ts.Expression | undefined
            let isAsync = false
            if (ts.isMethodDeclaration(member) && member.body && member.name) {
                const mods = ts.canHaveModifiers(member) ? ts.getModifiers(member) : undefined
                if (mods?.some(m => m.kind === ts.SyntaxKind.StaticKeyword)) continue
                methodName = getPropertyNameText(member.name)
                body = member.body
                isAsync = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword))
            }
            else if (ts.isPropertyDeclaration(member) && member.initializer && member.name) {
                const mods = ts.canHaveModifiers(member) ? ts.getModifiers(member) : undefined
                if (mods?.some(m => m.kind === ts.SyntaxKind.StaticKeyword)) continue
                const init = unwrapExpr(member.initializer)
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    methodName = getPropertyNameText(member.name)
                    body = init.body
                    isAsync = isAsyncFunctionLike(init)
                }
            }

            if (!methodName || !body) continue
            if (store.batchMethodNames.has(methodName)) continue

            // In MobX, synchronous methods on `makeAutoObservable` classes (unless overridden to `false`)
            // and methods marked `@action` / `action` / `action.bound` / `flow` are already wrapped in a
            // MobX transaction. Async MobX action methods are batched only before their first `await`.
            const isMobxActionMethod = Boolean(
                store.mobx
                && (store.mobx.explicitActions.has(methodName)
                    || (store.mobx.isAutoObservable && !store.mobx.disabledAutoActions.has(methodName))),
            )
            if (isMobxActionMethod && !isAsync) continue

            const burst = analyzeThisWritesInBody(
                body,
                idx.sf,
                store.fieldSet,
                store.batchMethodNames,
                idx.imports,
                isMobxActionMethod && isAsync,
            )
            if (!burst) continue

            const amplification = burst.writeCount * Math.max(1, store.subscriberCount)
            const fix = store.mobx
                ? (isMobxActionMethod && isAsync
                    ? `Wrap the post-await writes (${burst.fields.join(', ')}) in runInAction(() => { ... }) so MobX batches them into a single transaction.`
                    : `Wrap the synchronous writes (${burst.fields.join(', ')}) in runInAction(() => { ... }) or mark ${store.name}.${methodName} as a MobX action.`)
                : `Wrap the synchronous writes (${burst.fields.join(', ')}) in this.batch(() => { ... }) or a single batched transaction.`
            issues.push({
                kind: 'unbatched-multi-write',
                file: store.file,
                container: store.name,
                method: methodName,
                line: burst.line,
                fields: burst.fields,
                writeCount: burst.writeCount,
                subscriberCount: store.subscriberCount,
                amplification,
                detail: `${store.name}.${methodName} performs ${burst.writeCount} unbatched synchronous reactive writes (${burst.fields.join(', ')}), notifying ${store.subscriberCount} subscriber(s) ${burst.writeCount}x (amplification ${amplification}).`,
                fix,
            })
        }
    }

    // 2. Non-class functions calling `someStore.setState(...)` >= 2 times in the same sync segment
    for (const idx of indices.values()) {
        if (isTestFile(idx.file)) continue
        for (const fn of idx.functions.values()) {
            // Skip reactive factory definitions themselves
            if (reactiveFactories.has(fn.name)) continue
            if (!fn.node.body) continue

            const bursts = analyzeSetStateCallsInBody(fn.node.body, idx.sf, batchWrappers, idx.imports)
            for (const burst of bursts) {
                const rootId = burst.storeTarget.split('.')[0]
                const matchedStore = storeByInstanceName.get(rootId)
                const subscriberCount = matchedStore?.subscriberCount ?? 0
                const amplification = burst.writeCount * Math.max(1, subscriberCount)
                const fieldSummary = burst.fields.length > 0 ? ` (${burst.fields.join(', ')})` : ''
                const isMobxTarget = matchedStore ? Boolean(matchedStore.mobx) : hasValueMobxImport(idx.imports)
                const fix = isMobxTarget
                    ? `Merge the consecutive ${burst.storeTarget}.setState calls into a single update or wrap them in runInAction(() => { ... }).`
                    : `Merge the consecutive ${burst.storeTarget}.setState calls into a single setState update or wrap them in batch(() => { ... }).`
                issues.push({
                    kind: 'unbatched-multi-write',
                    file: idx.file,
                    container: burst.storeTarget,
                    method: fn.name,
                    line: burst.line,
                    fields: burst.fields,
                    writeCount: burst.writeCount,
                    subscriberCount,
                    amplification,
                    detail: `${fn.name} calls ${burst.storeTarget}.setState ${burst.writeCount} times synchronously without batching${fieldSummary} (amplification ${amplification}).`,
                    fix,
                })
            }
        }
    }

    issues.sort((a, b) =>
        b.amplification - a.amplification
        || b.writeCount - a.writeCount
        || a.file.localeCompare(b.file)
        || a.line - b.line,
    )
    return issues
}

// ─── Pass 6: Reverse JSX List-Render Graph & Broadcast-in-List ───────────────

interface JsxRenderEdge {
    parentId: string
    parentFile: string
    parentName: string
    targetId: string
    line: number
    inList: boolean
}

function detectBroadcastInList(
    indices: ReadonlyMap<string, FileIndex>,
    hookMetaById: ReadonlyMap<string, HookMeta>,
    hookMetaByName: ReadonlyMap<string, HookMeta[]>,
    explicitBroadcastHooks: ReadonlySet<string>,
): BroadcastInListIssue[] {
    // 1. Collect all React components across production files
    const componentsById = new Map<string, TopLevelFnInfo>()
    const componentsByName = new Map<string, TopLevelFnInfo[]>()
    for (const idx of indices.values()) {
        if (isTestFile(idx.file)) continue
        for (const fn of idx.functions.values()) {
            if (!fn.isComponent) continue
            const id = `${idx.file}::${fn.name}`
            componentsById.set(id, fn)
            const list = componentsByName.get(fn.name) ?? []
            list.push(fn)
            componentsByName.set(fn.name, list)
        }
    }

    const resolveTargetComponentId = (fromFile: string, tagName: string): string | null => {
        const resFn = resolveSymbolLocation(fromFile, tagName, indices, 'function')
        if (resFn) {
            const id = `${resFn.file}::${resFn.name}`
            if (componentsById.has(id)) return id
        }
        // Fallback: unique component name across repo (handles synthetic test inputs without edges)
        const byName = componentsByName.get(tagName)
        if (byName && byName.length === 1) {
            return `${byName[0].file}::${byName[0].name}`
        }
        return null
    }

    // 2. Extract JSX render edges from every component
    const outgoingEdges = new Map<string, JsxRenderEdge[]>()
    const directListSources = new Map<string, Set<string>>() // targetId -> set of 'Parent (file:line)'

    for (const [compId, comp] of componentsById) {
        const idx = indices.get(comp.file)
        if (!idx || !comp.node.body) continue

        const walk = (n: ts.Node, inList: boolean) => {
            if (ts.isTypeNode(n)) return

            if (isLoopStatement(n)) {
                ts.forEachChild(n, child => walk(child, true))
                return
            }

            if (isIterationCall(n)) {
                walk(n.expression, inList)
                for (const arg of n.arguments) walk(arg, true)
                return
            }

            if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
                const tagName = ts.isIdentifier(n.tagName) ? n.tagName.text : null
                if (tagName && COMPONENT_NAME_RE.test(tagName)) {
                    const targetId = resolveTargetComponentId(comp.file, tagName)
                    if (targetId && targetId !== compId) {
                        const line = lineOf(idx.sf, n)
                        const edge: JsxRenderEdge = {
                            parentId: compId,
                            parentFile: comp.file,
                            parentName: comp.name,
                            targetId,
                            line,
                            inList,
                        }
                        const list = outgoingEdges.get(compId) ?? []
                        list.push(edge)
                        outgoingEdges.set(compId, list)

                        if (inList) {
                            const sources = directListSources.get(targetId) ?? new Set<string>()
                            sources.add(`${comp.name} (${comp.file}:${line})`)
                            directListSources.set(targetId, sources)
                        }
                    }
                }
            }

            ts.forEachChild(n, child => walk(child, inList))
        }
        walk(comp.node.body, false)
    }

    // 3. BFS propagate list-rendered status up to 2 hops down
    // Hop 0: rendered directly inside .map() / loop
    // Hop 1: rendered by a Hop 0 component
    // Hop 2: rendered by a Hop 1 component
    const listHop = new Map<string, number>()
    const listRenderedBy = new Map<string, Set<string>>()
    const queue: Array<{ id: string, hop: number }> = []

    for (const [targetId, sources] of directListSources) {
        listHop.set(targetId, 0)
        listRenderedBy.set(targetId, new Set(sources))
        queue.push({ id: targetId, hop: 0 })
    }

    for (let head = 0; head < queue.length; head++) {
        const cur = queue[head]
        if (cur.hop >= 2) continue
        const edges = outgoingEdges.get(cur.id)
        if (!edges) continue

        for (const edge of edges) {
            const nextHop = cur.hop + 1
            const prevHop = listHop.get(edge.targetId)
            const siteLabel = `${edge.parentName} (${edge.parentFile}:${edge.line})`
            if (prevHop === undefined || nextHop < prevHop) {
                listHop.set(edge.targetId, nextHop)
                const set = listRenderedBy.get(edge.targetId) ?? new Set<string>()
                set.add(siteLabel)
                listRenderedBy.set(edge.targetId, set)
                queue.push({ id: edge.targetId, hop: nextHop })
            }
            else if (nextHop === prevHop) {
                const set = listRenderedBy.get(edge.targetId) ?? new Set<string>()
                set.add(siteLabel)
                listRenderedBy.set(edge.targetId, set)
            }
        }
    }

    // 4. Flag list-rendered components that call any broadcast hook
    const issues: BroadcastInListIssue[] = []
    const seen = new Set<string>()

    for (const [compId, sources] of listRenderedBy) {
        const comp = componentsById.get(compId)
        if (!comp || !comp.node.body) continue
        const idx = indices.get(comp.file)
        if (!idx) continue

        const walk = (n: ts.Node) => {
            if (ts.isTypeNode(n)) return
            // Skip nested arrow/function bodies (event handlers cannot call hooks)
            if (n !== comp.node && isFunctionLikeNode(n)) return

            if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                if (ts.isIdentifier(callee)) {
                    const localName = callee.text
                    const alias = idx.imports.get(localName)?.importedName
                    const meta = resolveHookMetaForCall(comp.file, localName, indices, hookMetaById, hookMetaByName)
                    const isBroadcast = Boolean(
                        meta?.isBroadcast
                        || explicitBroadcastHooks.has(localName)
                        || (alias && explicitBroadcastHooks.has(alias)),
                    )
                    if (isBroadcast) {
                        const line = lineOf(idx.sf, n)
                        const hookName = meta?.name ?? localName
                        const dedupeKey = `${comp.file}::${comp.name}::${hookName}::${line}`
                        if (!seen.has(dedupeKey)) {
                            seen.add(dedupeKey)
                            const renderedInListBy = [...sources].sort()
                            issues.push({
                                kind: 'broadcast-in-list',
                                file: comp.file,
                                component: comp.name,
                                hookName,
                                line,
                                renderedInListBy,
                                detail: `${comp.name} is rendered inside a list (${renderedInListBy.join(', ')}) and calls broadcast hook ${hookName}(), creating O(N×M) fan-in subscriptions across every item.`,
                                fix: `Lift the ${hookName}() subscription to the parent list container and pass derived scalar props down, or subscribe only to the single item store.`,
                            })
                        }
                    }
                }
            }

            ts.forEachChild(n, walk)
        }
        walk(comp.node.body)
    }

    issues.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    return issues
}

// ─── Pass 7: Shallow-Aware Selector Collection Allocation ────────────────────

type FreshAllocReason =
    | { kind: 'nested-in-object', propName: string, exprDesc: string }
    | { kind: 'array-of-fresh-objects', exprDesc: string }
    | { kind: 'nested-in-array', exprDesc: string }
    | { kind: 'direct-collection', exprDesc: string }

function collectLocalBindings(block: ts.Block): Map<string, ts.Expression> {
    const map = new Map<string, ts.Expression>()
    for (const stmt of block.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
            if (ts.isIdentifier(decl.name) && decl.initializer) {
                map.set(decl.name.text, decl.initializer)
            }
        }
    }
    return map
}

function collectSelectorReturnExprs(fn: ts.ArrowFunction | ts.FunctionExpression): {
    returns: ts.Expression[]
    locals: Map<string, ts.Expression>
} {
    if (!ts.isBlock(fn.body)) {
        return { returns: [fn.body], locals: new Map() }
    }
    const locals = collectLocalBindings(fn.body)
    const returns: ts.Expression[] = []
    const walk = (n: ts.Node) => {
        if (n !== fn.body && (isFunctionLikeNode(n) || ts.isClassExpression(n))) return
        if (ts.isReturnStatement(n) && n.expression) {
            returns.push(n.expression)
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(fn.body)
    return { returns, locals }
}

function resolveLocal(expr: ts.Expression, locals: ReadonlyMap<string, ts.Expression>, depth = 0): ts.Expression {
    const u = unwrapExpr(expr)
    if (depth < 4 && ts.isIdentifier(u)) {
        const bound = locals.get(u.text)
        if (bound) return resolveLocal(bound, locals, depth + 1)
    }
    return u
}

function isFreshCollectionCall(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            const method = callee.name.text
            if (FRESH_ARRAY_METHODS.has(method)) return `.${method}()`
            if (ts.isIdentifier(callee.expression) && callee.expression.text === 'Object' && FRESH_OBJECT_STATIC_METHODS.has(method)) {
                return `Object.${method}()`
            }
            if (ts.isIdentifier(callee.expression) && callee.expression.text === 'Array' && method === 'from') {
                return 'Array.from()'
            }
        }
    }
    if (ts.isNewExpression(u) && ts.isIdentifier(u.expression)) {
        if (u.expression.text === 'Map' || u.expression.text === 'Set') {
            return `new ${u.expression.text}()`
        }
    }
    return null
}

function callbackReturnsFreshObject(cb: ts.ArrowFunction | ts.FunctionExpression): boolean {
    const { returns, locals } = collectSelectorReturnExprs(cb)
    for (const raw of returns) {
        const ret = resolveLocal(raw, locals)
        if (ts.isObjectLiteralExpression(ret) || ts.isArrayLiteralExpression(ret)) return true
        if (ts.isNewExpression(ret)) return true
        if (isFreshCollectionCall(ret)) return true
        if (ts.isConditionalExpression(ret)) {
            const t = resolveLocal(ret.whenTrue, locals)
            const f = resolveLocal(ret.whenFalse, locals)
            if (ts.isObjectLiteralExpression(t) || ts.isObjectLiteralExpression(f)
                || ts.isArrayLiteralExpression(t) || ts.isArrayLiteralExpression(f)) {
                return true
            }
        }
    }
    return false
}

function isArrayOfFreshObjects(expr: ts.Expression, locals: ReadonlyMap<string, ts.Expression>, depth = 0): string | null {
    if (depth > 5) return null
    const u = resolveLocal(expr, locals)
    if (!ts.isCallExpression(u)) return null
    const callee = unwrapExpr(u.expression)
    if (!ts.isPropertyAccessExpression(callee)) return null
    const method = callee.name.text

    if ((method === 'map' || method === 'flatMap') && u.arguments.length >= 1) {
        const cb = unwrapExpr(u.arguments[0])
        if ((ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) && callbackReturnsFreshObject(cb)) {
            return `.${method}(x => ({ ... }))`
        }
    }
    if (ts.isIdentifier(callee.expression) && callee.expression.text === 'Array' && method === 'from' && u.arguments.length >= 2) {
        const cb = unwrapExpr(u.arguments[1])
        if ((ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) && callbackReturnsFreshObject(cb)) {
            return 'Array.from(..., x => ({ ... }))'
        }
    }
    // Preserve through chained array transforms like `.map(x => ({ ... })).filter(...)`
    if (FRESH_ARRAY_METHODS.has(method)) {
        return isArrayOfFreshObjects(callee.expression, locals, depth + 1)
    }
    return null
}

function classifyNestedFreshExpr(expr: ts.Expression, locals: ReadonlyMap<string, ts.Expression>, depth = 0): string | null {
    if (depth > 4) return null
    const u = resolveLocal(expr, locals)
    if (ts.isObjectLiteralExpression(u)) return '{ ... }'
    if (ts.isArrayLiteralExpression(u)) {
        return u.elements.some(el => ts.isSpreadElement(el)) ? '[...x]' : '[...]'
    }
    const freshCall = isFreshCollectionCall(u)
    if (freshCall) return freshCall
    if (ts.isConditionalExpression(u)) {
        return classifyNestedFreshExpr(u.whenTrue, locals, depth + 1)
            ?? classifyNestedFreshExpr(u.whenFalse, locals, depth + 1)
    }
    if (ts.isBinaryExpression(u) && (
        u.operatorToken.kind === ts.SyntaxKind.BarBarToken
        || u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
        || u.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
    )) {
        return classifyNestedFreshExpr(u.left, locals, depth + 1)
            ?? classifyNestedFreshExpr(u.right, locals, depth + 1)
    }
    return null
}

function checkSelectorForCollectionLeak(
    selectorFn: ts.ArrowFunction | ts.FunctionExpression,
    usesShallow: boolean,
): FreshAllocReason | null {
    const { returns, locals } = collectSelectorReturnExprs(selectorFn)

    for (const rawRet of returns) {
        const ret = resolveLocal(rawRet, locals)

        // 1. Object literal containing a fresh collection or nested object — breaks BOTH shallow and Object.is!
        if (ts.isObjectLiteralExpression(ret)) {
            for (const prop of ret.properties) {
                if (ts.isPropertyAssignment(prop)) {
                    const propName = getPropertyNameText(prop.name) ?? '<prop>'
                    const nested = classifyNestedFreshExpr(prop.initializer, locals)
                    if (nested) {
                        return { kind: 'nested-in-object', propName, exprDesc: nested }
                    }
                }
                else if (ts.isShorthandPropertyAssignment(prop)) {
                    const bound = locals.get(prop.name.text)
                    if (bound) {
                        const nested = classifyNestedFreshExpr(bound, locals)
                        if (nested) {
                            return { kind: 'nested-in-object', propName: prop.name.text, exprDesc: nested }
                        }
                    }
                }
            }
            continue
        }

        // 2. Array of freshly created objects (`.map(x => ({ ... }))`) — breaks BOTH shallow and Object.is!
        const freshObjArray = isArrayOfFreshObjects(ret, locals)
        if (freshObjArray) {
            return { kind: 'array-of-fresh-objects', exprDesc: freshObjArray }
        }

        // 3. Array literal with nested fresh elements (e.g. `[s.items.filter(...), s.count]` or `[{ a: s.a }]`)
        if (ts.isArrayLiteralExpression(ret)) {
            for (const el of ret.elements) {
                if (ts.isSpreadElement(el)) continue
                const nested = classifyNestedFreshExpr(el, locals)
                if (nested) {
                    return { kind: 'nested-in-array', exprDesc: nested }
                }
            }
            if (!usesShallow) {
                if (ret.elements.some(el => ts.isSpreadElement(el))) {
                    return { kind: 'direct-collection', exprDesc: '[...x]' }
                }
                if (ret.elements.length > 0) {
                    return { kind: 'direct-collection', exprDesc: '[...]' }
                }
            }
            continue
        }

        // 4. Non-shallow hook directly returning a fresh collection (`.filter()`, `.map()`, `.slice()`, `Object.keys()`, etc.)
        if (!usesShallow) {
            const directCall = isFreshCollectionCall(ret)
            if (directCall) {
                return { kind: 'direct-collection', exprDesc: directCall }
            }
            if (ts.isConditionalExpression(ret)) {
                const t = isFreshCollectionCall(resolveLocal(ret.whenTrue, locals))
                const f = isFreshCollectionCall(resolveLocal(ret.whenFalse, locals))
                if (t || f) return { kind: 'direct-collection', exprDesc: (t ?? f)! }
            }
        }
    }

    return null
}

function extractSelectorFromHookCall(
    call: ts.CallExpression,
    fileAliases: ReadonlyMap<string, ImportBinding>,
): { selectorFn: ts.ArrowFunction | ts.FunctionExpression, externalShallow: boolean } | null {
    const hasTrailingShallowArg = call.arguments.length >= 2 && (() => {
        const last = unwrapExpr(call.arguments[call.arguments.length - 1])
        if (ts.isIdentifier(last)) {
            const alias = fileAliases.get(last.text)?.importedName
            return SHALLOW_HELPER_RE.test(last.text) || Boolean(alias && SHALLOW_HELPER_RE.test(alias))
        }
        return false
    })()

    for (const rawArg of call.arguments) {
        const arg = unwrapExpr(rawArg)
        if ((ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) && arg.parameters.length >= 1) {
            return { selectorFn: arg, externalShallow: hasTrailingShallowArg }
        }
        if (ts.isCallExpression(arg) && arg.arguments.length >= 1) {
            const inner = unwrapExpr(arg.arguments[0])
            if ((ts.isArrowFunction(inner) || ts.isFunctionExpression(inner)) && inner.parameters.length >= 1) {
                const wrapper = unwrapExpr(arg.expression)
                const wrapperName = ts.isIdentifier(wrapper) ? wrapper.text : ''
                const alias = fileAliases.get(wrapperName)?.importedName
                const isShallowWrapper = SHALLOW_HELPER_RE.test(wrapperName) || Boolean(alias && SHALLOW_HELPER_RE.test(alias))
                return { selectorFn: inner, externalShallow: hasTrailingShallowArg || isShallowWrapper }
            }
        }
    }
    return null
}

function isKnownExternalSelectorHook(localName: string, imports: ReadonlyMap<string, ImportBinding>): boolean {
    if (BUILTIN_REACT_HOOKS.has(localName)) return false
    const imp = imports.get(localName)
    if (imp) {
        if ((imp.spec === 'zustand' || imp.spec.startsWith('zustand/')) && imp.importedName === 'useStore') return true
        if (imp.spec === 'react-redux' && imp.importedName === 'useSelector') return true
    }
    return false
}

function detectSelectorCollectionLeaks(
    indices: ReadonlyMap<string, FileIndex>,
    hookMetaById: ReadonlyMap<string, HookMeta>,
    hookMetaByName: ReadonlyMap<string, HookMeta[]>,
): SelectorCollectionLeak[] {
    const leaks: SelectorCollectionLeak[] = []

    for (const idx of indices.values()) {
        if (isTestFile(idx.file)) continue

        for (const fn of idx.functions.values()) {
            if (!fn.isComponent && !fn.isHook) continue
            if (!fn.node.body) continue

            // Skip store-hook implementation primitives themselves (like `useSelected`)
            const selfMeta = hookMetaById.get(`${idx.file}::${fn.name}`)
            if (selfMeta && fn.isHook && !fn.isComponent) {
                // Only inspect hooks that don't directly wrap useSyncExternalStore as a generic helper
                let callsUseSyncDirectly = false
                const check = (n: ts.Node) => {
                    if (callsUseSyncDirectly) return
                    if (ts.isCallExpression(n)) {
                        const c = unwrapExpr(n.expression)
                        if (ts.isIdentifier(c) && c.text === 'useSyncExternalStore') callsUseSyncDirectly = true
                    }
                    ts.forEachChild(n, check)
                }
                check(fn.node.body)
                if (callsUseSyncDirectly) continue
            }

            const walk = (n: ts.Node) => {
                if (ts.isTypeNode(n)) return
                if (n !== fn.node && isFunctionLikeNode(n)) return

                if (ts.isCallExpression(n)) {
                    const callee = unwrapExpr(n.expression)
                    if (ts.isIdentifier(callee)) {
                        const localName = callee.text
                        if (!BUILTIN_REACT_HOOKS.has(localName) && HOOK_NAME_RE.test(localName)) {
                            const meta = resolveHookMetaForCall(idx.file, localName, indices, hookMetaById, hookMetaByName)
                            const isSelectorHook = Boolean(meta?.isStoreHook) || isKnownExternalSelectorHook(localName, idx.imports)
                            if (isSelectorHook) {
                                const sel = extractSelectorFromHookCall(n, idx.imports)
                                if (sel) {
                                    const usesShallow = Boolean(meta?.usesShallow) || sel.externalShallow
                                    const reason = checkSelectorForCollectionLeak(sel.selectorFn, usesShallow)
                                    if (reason) {
                                        const line = lineOf(idx.sf, n)
                                        let detail: string
                                        let fix: string
                                        if (reason.kind === 'nested-in-object') {
                                            detail = `${fn.name} passes a selector to ${localName}() returning an object with fresh property "${reason.propName}" (${reason.exprDesc}), which defeats ${usesShallow ? 'shallow' : 'Object.is'} equality on every store update.`
                                            fix = `Select the raw stable field(s) inside ${localName}() and derive "${reason.propName}" outside in useMemo, or select the flat primitive/array directly.`
                                        }
                                        else if (reason.kind === 'array-of-fresh-objects') {
                                            detail = `${fn.name} passes a selector to ${localName}() returning an array of newly allocated objects (${reason.exprDesc}), which fails ${usesShallow ? 'shallow' : 'Object.is'} equality on every store tick.`
                                            fix = `Select stable IDs/raw fields in ${localName}() and map to display objects inside useMemo.`
                                        }
                                        else if (reason.kind === 'nested-in-array') {
                                            detail = `${fn.name} passes a selector to ${localName}() returning an array containing fresh allocations (${reason.exprDesc}), breaking ${usesShallow ? 'shallow' : 'Object.is'} equality.`
                                            fix = `Select raw store references in ${localName}() and compute derived collections with useMemo.`
                                        }
                                        else {
                                            detail = `${fn.name} passes a selector to non-shallow hook ${localName}() returning a fresh collection (${reason.exprDesc}) on every store tick.`
                                            fix = `Wrap the selector with useShallow(...) (if returning a flat primitive/ref array) or select the raw array and derive with useMemo.`
                                        }
                                        leaks.push({
                                            kind: 'selector-collection-alloc',
                                            file: idx.file,
                                            component: fn.name,
                                            hookName: meta?.name ?? localName,
                                            line,
                                            detail,
                                            fix,
                                        })
                                    }
                                }
                            }
                        }
                    }
                }

                ts.forEachChild(n, walk)
            }
            walk(fn.node.body)
        }
    }

    leaks.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    return leaks
}

// ─── Pass 8: Consumer-Driven Store Slicing ───────────────────────────────────

function detectStoreSliceHints(
    indices: ReadonlyMap<string, FileIndex>,
    stores: readonly DetectedStoreInternal[],
    sliceMinFields: number,
    classifyModule: (file: string) => string,
): StoreSliceHint[] {
    const eligibleStores = stores.filter(s => s.fields.length >= sliceMinFields)
    if (eligibleStores.length === 0) return []

    // Pre-collect per-file accessed property / destructured field names once across all production files
    const fileFieldReads = new Map<string, Set<string>>()
    const allTrackedFields = new Set<string>()
    for (const s of eligibleStores) {
        for (const f of s.fields) allTrackedFields.add(f)
    }

    for (const idx of indices.values()) {
        if (isTestFile(idx.file)) continue
        const reads = new Set<string>()
        const walk = (n: ts.Node) => {
            if (ts.isTypeNode(n) || ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) return

            if (ts.isPropertyAccessExpression(n)) {
                const name = n.name.text
                if (allTrackedFields.has(name)) reads.add(name)
            }
            else if (ts.isBindingElement(n) && n.parent && ts.isObjectBindingPattern(n.parent)) {
                const propName = n.propertyName
                    ? getPropertyNameText(n.propertyName)
                    : ts.isIdentifier(n.name) ? n.name.text : null
                if (propName && allTrackedFields.has(propName)) reads.add(propName)
            }
            else if (ts.isElementAccessExpression(n) && n.argumentExpression && ts.isStringLiteral(n.argumentExpression)) {
                const name = n.argumentExpression.text
                if (allTrackedFields.has(name)) reads.add(name)
            }

            ts.forEachChild(n, walk)
        }
        walk(idx.sf)
        fileFieldReads.set(idx.file, reads)
    }

    const hints: StoreSliceHint[] = []

    for (const store of eligibleStores) {
        const fieldConsumers = new Map<string, Set<string>>()
        for (const field of store.fields) {
            fieldConsumers.set(field, new Set())
        }

        for (const [file, reads] of fileFieldReads) {
            if (file === store.file) continue
            const group = classifyModule(file)
            for (const field of store.fields) {
                if (reads.has(field)) {
                    fieldConsumers.get(field)!.add(group)
                }
            }
        }

        const unusedOutsideFields: string[] = []
        const bySingleGroup = new Map<string, string[]>()

        for (const field of store.fields) {
            const groups = fieldConsumers.get(field)!
            if (groups.size === 0) {
                unusedOutsideFields.push(field)
            }
            else if (groups.size === 1) {
                const onlyGroup = [...groups][0]
                const list = bySingleGroup.get(onlyGroup) ?? []
                list.push(field)
                bySingleGroup.set(onlyGroup, list)
            }
        }

        unusedOutsideFields.sort()
        const singleConsumerSlices = [...bySingleGroup.entries()]
            .filter(([, fields]) => fields.length >= 2)
            .map(([consumerGroup, fields]) => ({ consumerGroup, fields: [...fields].sort() }))
            .sort((a, b) => b.fields.length - a.fields.length || a.consumerGroup.localeCompare(b.consumerGroup))

        if (unusedOutsideFields.length === 0 && singleConsumerSlices.length === 0) continue

        const parts: string[] = [
            `${store.name} holds ${store.fields.length} reactive fields (${store.subscriberCount} subscriber(s))`,
        ]
        if (unusedOutsideFields.length > 0) {
            parts.push(`${unusedOutsideFields.length} field(s) have 0 outside references`)
        }
        if (singleConsumerSlices.length > 0) {
            const top = singleConsumerSlices.slice(0, 3).map(s => `${s.consumerGroup} (${s.fields.length})`).join(', ')
            parts.push(`single-consumer slices: ${top}`)
        }

        hints.push({
            file: store.file,
            storeName: store.name,
            totalFields: store.fields.length,
            subscriberCount: store.subscriberCount,
            unusedOutsideFields,
            singleConsumerSlices,
            detail: `${parts.join('; ')}. Consider slicing feature-private state into dedicated stores or moving UI-unread fields out of reactive storage.`,
        })
    }

    hints.sort((a, b) => b.totalFields - a.totalFields || a.file.localeCompare(b.file))
    return hints
}

// ─── Main Entry Point ────────────────────────────────────────────────────────

export function analyzeReactiveStorm(params: {
    files: readonly string[]
    fileContents: ReadonlyMap<string, string>
    edges: readonly DepEdge[]
    classifyModule?: (file: string) => string
    config?: ReactiveStormConfig
}): ReactiveStormReport {
    const { files, fileContents, edges, config } = params
    const classifyModule = params.classifyModule ?? defaultClassifyModule
    const sliceMinFields = config?.sliceMinFields ?? DEFAULT_SLICE_MIN_FIELDS

    const fileSet = new Set(files)
    const edgeByFromSpec = new Map<string, string>()
    for (const e of edges) {
        if (!e.external && e.to) {
            edgeByFromSpec.set(`${e.from}\0${e.spec}`, e.to)
        }
    }

    // Pass 1: Parse & index all files once
    const indices = new Map<string, FileIndex>()
    for (const file of files) {
        const content = fileContents.get(file)
        if (content === undefined) continue
        const sf = parseSourceFile(file, content)
        indices.set(file, indexFile(file, sf, edgeByFromSpec, fileSet))
    }

    // Pass 2: Auto-detect reactive factories & broadcast subscribe helpers
    const reactiveFactories = new Set<string>([
        ...DEFAULT_REACTIVE_FACTORIES,
        ...(config?.reactiveFactories ?? []),
        ...detectCustomReactiveFactories(indices),
    ])
    const batchWrappers = new Set<string>([
        ...DEFAULT_BATCH_WRAPPERS,
        ...(config?.batchWrappers ?? []),
    ])
    const explicitBroadcastHooks = new Set<string>(config?.broadcastHooks ?? [])
    const broadcastSubscribeFns = detectBroadcastSubscribeFns(indices)

    // Pass 3: Detect reactive stores
    const stores = detectReactiveStores(indices, reactiveFactories, batchWrappers)

    // Pass 4: Analyze store hooks, shallow equality, broadcast hooks, and subscriber counts
    const { hookMetaById, hookMetaByName } = analyzeHooksAndSubscriptions(
        indices,
        stores,
        broadcastSubscribeFns,
        explicitBroadcastHooks,
    )

    // Pass 5: Unbatched multi-write amplification
    const unbatchedWrites = detectUnbatchedWrites(indices, stores, reactiveFactories, batchWrappers)

    // Pass 6: Broadcast-in-list storm
    const broadcastInList = detectBroadcastInList(indices, hookMetaById, hookMetaByName, explicitBroadcastHooks)

    // Pass 7: Shallow-aware selector collection allocations
    const selectorCollectionLeaks = detectSelectorCollectionLeaks(indices, hookMetaById, hookMetaByName)

    // Pass 8: Consumer-driven store slicing
    const storeSliceHints = detectStoreSliceHints(indices, stores, sliceMinFields, classifyModule)

    const detectedBroadcastHookSet = new Set<string>(explicitBroadcastHooks)
    for (const meta of hookMetaById.values()) {
        if (meta.isBroadcast) detectedBroadcastHookSet.add(meta.name)
    }

    const detectedReactiveStores = stores
        .map(s => ({
            file: s.file,
            name: s.name,
            fieldCount: s.fields.length,
            subscriberCount: s.subscriberCount,
        }))
        .sort((a, b) => b.fieldCount - a.fieldCount || a.file.localeCompare(b.file))

    return {
        unbatchedWrites,
        broadcastInList,
        selectorCollectionLeaks,
        storeSliceHints,
        detectedBroadcastHooks: [...detectedBroadcastHookSet].sort(),
        detectedReactiveStores,
    }
}
