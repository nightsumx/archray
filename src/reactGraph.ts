// First-class React Component Function–State Graph analyzer.
//
// Treats React components and custom hooks as stateful containers rather than opaque functions:
//   - StateNode:        useState / useReducer / useRef (distinguishing passive DOM refs from mutable state refs)
//   - SubscriptionNode: external store / context subscriptions (with static selector field extraction)
//   - BehaviorNode:     useEffect / useLayoutEffect / handlers / useMemo / derived hook bindings
//   - RenderEdge:       direct JSX child components rendered
//
// Diagnostics (all strictly zero-FP with conservative abstain guards):
//   1. componentSplit (React LCOM4):      >= 3 substantive disconnected state/effect/handler clusters inside one component
//   2. effectCycle:                       directed cycle across >= 2 effects via state writes -> dependency arrays
//   3. derivedStateEffect:                useEffect with deps that synchronously derives local state from local state with zero external I/O
//   4. stateMultiWriter:                  single component useState mutated from > 5 distinct behaviors/handlers
//   5. wideSubscription:                  store hook invoked without selector where the same hook uses selectors elsewhere
import ts from 'typescript'

export const REACT_COMPONENT_LCOM4_LIMIT = 2
export const REACT_STATE_WRITERS_LIMIT = 5

const REACT_WRAPPER_HOCS = new Set(['observer', 'memo', 'forwardRef', 'lazy'])
const HOOK_NAME_RE = /^use[A-Z]/
const BUILTIN_REACT_HOOKS = new Set([
    'useState', 'useReducer', 'useRef', 'useEffect', 'useLayoutEffect', 'useInsertionEffect',
    'useMemo', 'useCallback', 'useContext', 'useId', 'useTransition', 'useDeferredValue',
    'useImperativeHandle', 'useDebugValue', 'useSyncExternalStore', 'useActionState',
    'useOptimistic', 'useFormStatus', 'use',
])
const MUTATING_METHODS = new Set([
    'set', 'add', 'delete', 'clear',
    'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin',
])
const PURE_GLOBALS = new Set([
    'Set', 'Map', 'Array', 'Object', 'Math', 'Number', 'String', 'Boolean', 'Date', 'JSON', 'RegExp', 'Symbol', 'BigInt',
    'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'encodeURIComponent', 'decodeURIComponent',
])
const PURE_ARRAY_STRING_METHODS = new Set([
    'map', 'filter', 'reduce', 'reduceRight', 'find', 'findIndex', 'findLast', 'findLastIndex',
    'some', 'every', 'includes', 'indexOf', 'lastIndexOf', 'slice', 'concat', 'flat', 'flatMap', 'join', 'at',
    'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'startsWith', 'endsWith', 'split', 'replace', 'replaceAll', 'match', 'padStart', 'padEnd',
    'has', 'get', 'keys', 'values', 'entries', 'from', 'isArray', 'min', 'max', 'floor', 'ceil', 'round', 'abs', 'trunc', 'hypot',
    'toString', 'toFixed', 'valueOf',
])
const EXTERNAL_IO_GLOBALS = new Set([
    'window', 'document', 'globalThis', 'navigator', 'localStorage', 'sessionStorage', 'indexedDB',
    'fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'BroadcastChannel',
    'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'requestAnimationFrame', 'cancelAnimationFrame', 'queueMicrotask',
    'ResizeObserver', 'IntersectionObserver', 'MutationObserver', 'AbortController', 'Audio', 'Image', 'URL', 'console',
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

export type ReactStateKind = 'state' | 'reducer' | 'ref' | 'atom'
export type ReactExternalStateLibrary =
    | 'jotai'
    | 'recoil'
    | 'valtio'
    | 'tanstack-query'
    | 'swr'
    | 'redux'
    | 'mobx'

export interface ReactStateNode {
    name: string
    setter?: string
    kind: ReactStateKind
    isDomRef: boolean
    line: number
    initReads: string[]
    externalEntity?: string
    library?: ReactExternalStateLibrary
}

export type ReactMemoKind = 'none' | 'shallow' | 'custom'
export type ReactSelectorFreshKind = 'none' | 'object' | 'array' | 'derivedCall' | 'nestedFresh'
export type ReactUnstablePropKind = 'inlineFn' | 'inlineObj' | 'inlineArr' | 'derivedCall'

export interface ReactStoreHookDecl {
    name: string
    isStoreHook: boolean
    usesShallow: boolean
    delegatesTo: string[]
    line: number
}

export interface ReactJsxRenderSite {
    target: string
    line: number
    inLoop: boolean
    keyKind: 'none' | 'stable' | 'index' | 'random'
    keyExpr?: string
    unstableProps: { name: string, kind: ReactUnstablePropKind }[]
    stablePropCount: number
}

export interface ReactContextProviderSite {
    tag: string
    line: number
    unstableKind: 'object' | 'array'
}

export interface ReactNestedComponentDef {
    name: string
    line: number
}

export interface ReactUnguardedRenderSetState {
    setter: string
    state: string
    line: number
}

export interface ReactDirectStateMutation {
    state: string
    op: string
    line: number
}

export interface ReactEffectWaterfall {
    from: string
    to: string
    via: string
    fromLine: number
    toLine: number
}

export interface ReactSubscriptionNode {
    hookName: string
    binding: string
    bindingNames: string[]
    argCount: number
    hasSelector: boolean
    hasInlineSelector?: boolean
    isIdentitySelector?: boolean
    selectorFreshKind?: ReactSelectorFreshKind
    selectorFreshProp?: string
    usesExternalShallow?: boolean
    selectedFields: string[]
    line: number
    externalEntity?: string
    library?: ReactExternalStateLibrary
}

export type ReactBehaviorKind = 'effect' | 'layoutEffect' | 'handler' | 'memo' | 'hook'

export interface ReactBehaviorNode {
    name: string
    kind: ReactBehaviorKind
    line: number
    endLine: number
    bodyLines: number
    bindingNames: string[]
    reads: string[]
    writes: string[]
    syncWrites: string[]
    deps: string[] | null
    hasExternalIO: boolean
    isCleanupOnly: boolean
    hasCleanup?: boolean
    hasAsyncWork?: boolean
    hasCancelGuard?: boolean
    externalSubLeaks?: string[]
    calls: string[]
}

export interface ReactJsxWriteSite {
    state: string
    attr: string
    line: number
}

export interface ReactUnitFacts {
    name: string
    kind: 'component' | 'hook'
    exported: boolean
    memoKind?: ReactMemoKind
    line: number
    endLine: number
    props: string[]
    states: ReactStateNode[]
    subscriptions: ReactSubscriptionNode[]
    behaviors: ReactBehaviorNode[]
    jsxWrites: ReactJsxWriteSite[]
    renderedChildren: string[]
    renderSites?: ReactJsxRenderSite[]
    contextProviders?: ReactContextProviderSite[]
    nestedComponentDefs?: ReactNestedComponentDef[]
    unguardedRenderSetStates?: ReactUnguardedRenderSetState[]
    directStateMutations?: ReactDirectStateMutation[]
}

export interface ReactGraphFileFacts {
    units: ReactUnitFacts[]
    storeHooks?: ReactStoreHookDecl[]
}

export interface ReactClusterAnatomy {
    states: string[]
    behaviors: string[]
    substantive: boolean
}

export interface ReactComponentSplit {
    file: string
    component: string
    line: number
    lcom4: number
    totalStates: number
    clusters: ReactClusterAnatomy[]
    fix: string
}

export interface ReactEffectCycle {
    file: string
    component: string
    line: number
    effects: { name: string, line: number }[]
    states: string[]
    fix: string
}

export interface ReactDerivedStateEffect {
    file: string
    component: string
    effectName: string
    line: number
    deps: string[]
    writtenStates: string[]
    fix: string
}

export interface ReactStateMultiWriter {
    file: string
    component: string
    state: string
    setter?: string
    line: number
    writerCount: number
    writers: string[]
    fix: string
}

export interface ReactWideSubscription {
    file: string
    component: string
    hookName: string
    line: number
    selectorCallSites: number
    fix: string
}

export interface ReactComponentAnatomy {
    file: string
    name: string
    kind: 'component' | 'hook'
    memoKind?: ReactMemoKind
    line: number
    props: string[]
    states: ReactStateNode[]
    subscriptions: ReactSubscriptionNode[]
    behaviors: ReactBehaviorNode[]
    renderedChildren: string[]
    lcom4: number
    clusters: ReactClusterAnatomy[]
    inlinedHooks?: string[]
    effectWaterfalls?: ReactEffectWaterfall[]
    renderBlastRadius?: number
}

export interface ReactGraphReport {
    componentsAnalyzed: number
    hooksAnalyzed: number
    componentSplits: ReactComponentSplit[]
    effectCycles: ReactEffectCycle[]
    derivedStateEffects: ReactDerivedStateEffect[]
    stateMultiWriters: ReactStateMultiWriter[]
    wideSubscriptions: ReactWideSubscription[]
    anatomies: ReactComponentAnatomy[]
    storeShallowMap?: Record<string, boolean>
}

export const EMPTY_REACT_GRAPH_REPORT: ReactGraphReport = {
    componentsAnalyzed: 0,
    hooksAnalyzed: 0,
    componentSplits: [],
    effectCycles: [],
    derivedStateEffects: [],
    stateMultiWriters: [],
    wideSubscriptions: [],
    anatomies: [],
    storeShallowMap: {},
}

function isUpperIdent(name: string): boolean {
    return name.length > 0 && name[0] >= 'A' && name[0] <= 'Z'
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

function unwrapReactFnWithMeta(expr: ts.Expression): { fn: ts.ArrowFunction | ts.FunctionExpression, memoKind: ReactMemoKind } | null {
    let cur = unwrapExpr(expr)
    let memoKind: ReactMemoKind = 'none'
    while (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        const cname = ts.isIdentifier(callee)
            ? callee.text
            : ts.isPropertyAccessExpression(callee)
                ? callee.name.text
                : null
        if (!cname || !REACT_WRAPPER_HOCS.has(cname)) return null
        if (cname === 'memo') {
            memoKind = cur.arguments.length >= 2 ? 'custom' : 'shallow'
        }
        const firstArg = cur.arguments[0]
        if (!firstArg) return null
        cur = unwrapExpr(firstArg)
    }
    return ts.isArrowFunction(cur) || ts.isFunctionExpression(cur) ? { fn: cur, memoKind } : null
}

function containsJsx(node: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n) || ts.isJsxFragment(n)) {
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    return found
}

function callNameOf(call: ts.CallExpression): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return callee.text
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === 'React') {
        return callee.name.text
    }
    return null
}

function collectBindingNames(name: ts.BindingName, out: string[]): void {
    if (ts.isIdentifier(name)) {
        out.push(name.text)
        return
    }
    for (const el of name.elements) {
        if (!ts.isOmittedExpression(el)) collectBindingNames(el.name, out)
    }
}

function extractPropsList(fn: ts.FunctionLikeDeclarationBase): string[] {
    const first = fn.parameters[0]
    if (!first) return []
    if (ts.isIdentifier(first.name)) return [first.name.text]
    if (!ts.isObjectBindingPattern(first.name)) return []
    const out: string[] = []
    for (const el of first.name.elements) {
        if (el.dotDotDotToken) continue
        if (el.propertyName && ts.isIdentifier(el.propertyName)) out.push(el.propertyName.text)
        else if (ts.isIdentifier(el.name)) out.push(el.name.text)
    }
    return out
}

function isPropertyNamePosition(node: ts.Identifier): boolean {
    const parent = node.parent
    if (!parent) return false
    if (ts.isPropertyAccessExpression(parent) && parent.name === node) return true
    if (ts.isPropertyAssignment(parent) && parent.name === node) return true
    if (ts.isMethodDeclaration(parent) && parent.name === node) return true
    if (ts.isBindingElement(parent) && parent.propertyName === node) return true
    if (ts.isJsxAttribute(parent) && parent.name === node) return true
    return ts.isTypeReferenceNode(parent) || ts.isTypeQueryNode(parent)
}

function collectReferencedIdents(root: ts.Node, out: Set<string>): void {
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isIdentifier(n) && !isPropertyNamePosition(n)) out.add(n.text)
        ts.forEachChild(n, walk)
    }
    walk(root)
}

function extractSelectorFields(fnExpr: ts.Expression): string[] {
    const expr = unwrapExpr(fnExpr)
    if (!ts.isArrowFunction(expr) && !ts.isFunctionExpression(expr)) return []
    const param = expr.parameters[0]
    if (!param || !ts.isIdentifier(param.name)) return []
    const paramName = param.name.text
    const fields = new Set<string>()
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === paramName) {
            fields.add(n.name.text)
        }
        ts.forEachChild(n, walk)
    }
    walk(expr.body)
    return [...fields].sort()
}

const FRESH_ALLOC_METHODS = new Set([
    'filter', 'map', 'slice', 'concat', 'flatMap', 'keys', 'values', 'entries', 'from',
])
const CANCEL_GUARD_RE = /(?:cancel|abort|stale|alive|mounted|active|disposed|ignore|seq|reqId|requestId|version|token|latest)/i
const SUB_OBSERVER_CTORS = new Set(['ResizeObserver', 'IntersectionObserver', 'MutationObserver'])

function classifyFreshExpr(expr: ts.Expression): ReactSelectorFreshKind {
    const u = unwrapExpr(expr)
    if (ts.isObjectLiteralExpression(u)) return 'object'
    if (ts.isArrayLiteralExpression(u)) return 'array'
    if (ts.isNewExpression(u) && ts.isIdentifier(u.expression) && (u.expression.text === 'Set' || u.expression.text === 'Map')) {
        return 'derivedCall'
    }
    if (ts.isCallExpression(u) && ts.isPropertyAccessExpression(u.expression) && FRESH_ALLOC_METHODS.has(u.expression.name.text)) {
        return 'derivedCall'
    }
    return 'none'
}

function inspectSelectorReturn(fnExpr: ts.Expression): {
    isIdentity: boolean
    freshKind: ReactSelectorFreshKind
    freshProp?: string
} {
    const expr = unwrapExpr(fnExpr)
    if (!ts.isArrowFunction(expr) && !ts.isFunctionExpression(expr)) {
        return { isIdentity: false, freshKind: 'none' }
    }
    const param = expr.parameters[0]
    const paramName = param && ts.isIdentifier(param.name) ? param.name.text : null
    let retExpr: ts.Expression | null = null
    if (!ts.isBlock(expr.body)) {
        retExpr = unwrapExpr(expr.body)
    }
    else if (expr.body.statements.length === 1 && ts.isReturnStatement(expr.body.statements[0]) && expr.body.statements[0].expression) {
        retExpr = unwrapExpr(expr.body.statements[0].expression)
    }
    if (!retExpr) return { isIdentity: false, freshKind: 'none' }
    if (paramName && ts.isIdentifier(retExpr) && retExpr.text === paramName) {
        return { isIdentity: true, freshKind: 'none' }
    }
    if (ts.isObjectLiteralExpression(retExpr)) {
        for (const prop of retExpr.properties) {
            if (!ts.isPropertyAssignment(prop)) continue
            const innerKind = classifyFreshExpr(prop.initializer)
            if (innerKind !== 'none') {
                const propName = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : prop.name.getText()
                return { isIdentity: false, freshKind: 'nestedFresh', freshProp: propName }
            }
        }
        return { isIdentity: false, freshKind: 'object' }
    }
    return { isIdentity: false, freshKind: classifyFreshExpr(retExpr) }
}

interface SelectorArgInfo {
    index: number
    fields: string[]
    isIdentity: boolean
    freshKind: ReactSelectorFreshKind
    freshProp?: string
    usesExternalShallow: boolean
}

function findSelectorArg(args: readonly ts.Expression[]): SelectorArgInfo | null {
    const hasSecondEqArg = args.length >= 2 && (() => {
        const last = unwrapExpr(args[args.length - 1])
        return ts.isIdentifier(last) && /shallow|equal/i.test(last.text)
    })()
    for (let i = 0; i < args.length; i++) {
        const unwrapped = unwrapExpr(args[i])
        if (ts.isArrowFunction(unwrapped) || ts.isFunctionExpression(unwrapped)) {
            const ret = inspectSelectorReturn(unwrapped)
            return {
                index: i,
                fields: extractSelectorFields(unwrapped),
                isIdentity: ret.isIdentity,
                freshKind: ret.freshKind,
                freshProp: ret.freshProp,
                usesExternalShallow: hasSecondEqArg,
            }
        }
        if (ts.isCallExpression(unwrapped) && unwrapped.arguments.length >= 1) {
            const inner = unwrapExpr(unwrapped.arguments[0])
            if (ts.isArrowFunction(inner) || ts.isFunctionExpression(inner)) {
                const wrapperCallee = unwrapExpr(unwrapped.expression)
                const wrapperName = ts.isIdentifier(wrapperCallee) ? wrapperCallee.text : ''
                const ret = inspectSelectorReturn(inner)
                return {
                    index: i,
                    fields: extractSelectorFields(inner),
                    isIdentity: ret.isIdentity,
                    freshKind: ret.freshKind,
                    freshProp: ret.freshProp,
                    usesExternalShallow: hasSecondEqArg || /shallow/i.test(wrapperName),
                }
            }
        }
    }
    return null
}

function refTargetIdent(expr: ts.Expression, refNames: ReadonlySet<string>): string | null {
    const u = unwrapExpr(expr)
    if (ts.isPropertyAccessExpression(u) && ts.isIdentifier(u.expression) && u.name.text === 'current' && refNames.has(u.expression.text)) {
        return u.expression.text
    }
    return null
}

function collectDomRefAttachments(body: ts.Node, refNames: ReadonlySet<string>): Set<string> {
    const attached = new Set<string>()
    const walk = (n: ts.Node) => {
        if (ts.isJsxAttribute(n) && ts.isIdentifier(n.name) && (n.name.text === 'ref' || n.name.text.endsWith('Ref'))) {
            if (n.initializer && ts.isJsxExpression(n.initializer) && n.initializer.expression) {
                const expr = unwrapExpr(n.initializer.expression)
                if (ts.isIdentifier(expr) && refNames.has(expr.text)) attached.add(expr.text)
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(body)
    return attached
}

function isDomRefTypeArg(call: ts.CallExpression): boolean {
    const targs = call.typeArguments
    if (!targs || targs.length === 0) return false
    return /\b(?:HTML[A-Za-z]*Element|SVG[A-Za-z]*Element|Element|HTMLElement|Document|Window)\b/.test(targs[0].getText())
}

function hasAnyDirectRefWrite(body: ts.Node, refName: string): boolean {
    const single = new Set([refName])
    let written = false
    const walk = (n: ts.Node) => {
        if (written || ts.isTypeNode(n)) return
        if (ts.isBinaryExpression(n) && MUTATING_OPS.has(n.operatorToken.kind) && refTargetIdent(n.left, single)) {
            written = true
            return
        }
        if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
            && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
            && refTargetIdent(n.operand, single)) {
            written = true
            return
        }
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)
            && MUTATING_METHODS.has(n.expression.name.text)
            && refTargetIdent(n.expression.expression, single)) {
            written = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(body)
    return written
}

function isCleanupOnlyEffectBody(fn: ts.ArrowFunction | ts.FunctionExpression): boolean {
    const body = fn.body
    const returned = !ts.isBlock(body)
        ? unwrapExpr(body)
        : body.statements.length === 1 && ts.isReturnStatement(body.statements[0]) && body.statements[0].expression
            ? unwrapExpr(body.statements[0].expression)
            : null
    if (returned && (ts.isArrowFunction(returned) || ts.isFunctionExpression(returned))) return true

    if (!ts.isBlock(body) || body.statements.length !== 1) return false
    const first = body.statements[0]
    if (!ts.isIfStatement(first) || first.elseStatement) return false
    const innerStmts = ts.isBlock(first.thenStatement) ? first.thenStatement.statements : [first.thenStatement]
    if (innerStmts.length === 0) return false
    return innerStmts.every((stmt) => {
        if (!ts.isExpressionStatement(stmt)) return false
        const e = unwrapExpr(stmt.expression)
        if (!ts.isCallExpression(e) || e.arguments.length > 0) return false
        const callee = unwrapExpr(e.expression)
        return ts.isPropertyAccessExpression(callee) && callee.name.text === 'current'
    })
}

interface BehaviorScanCtx {
    setterToState: ReadonlyMap<string, string>
    readAliasToState: ReadonlyMap<string, string>
    refNames: ReadonlySet<string>
    trackedSymbols: ReadonlySet<string>
    behaviorNames: ReadonlySet<string>
    isEffectCallback: boolean
    reads: Set<string>
    writes: Set<string>
    syncWrites: Set<string>
    calls: Set<string>
    hasExternalIO: boolean
}

function scanCallExpr(call: ts.CallExpression, inNestedFn: boolean, ctx: BehaviorScanCtx): void {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) {
        const targetState = ctx.setterToState.get(callee.text)
        if (targetState) {
            ctx.writes.add(targetState)
            if (!inNestedFn) ctx.syncWrites.add(targetState)
            return
        }
        if (ctx.behaviorNames.has(callee.text)) ctx.calls.add(callee.text)
        if (!PURE_GLOBALS.has(callee.text) && (EXTERNAL_IO_GLOBALS.has(callee.text) || ctx.isEffectCallback)) {
            ctx.hasExternalIO = true
        }
        return
    }
    if (ts.isPropertyAccessExpression(callee)) {
        const method = callee.name.text
        const refMut = MUTATING_METHODS.has(method) ? refTargetIdent(callee.expression, ctx.refNames) : null
        if (refMut) {
            ctx.writes.add(refMut)
            if (!inNestedFn) ctx.syncWrites.add(refMut)
            return
        }
        if (ctx.isEffectCallback && (method === 'then' || method === 'catch' || method === 'finally' || !PURE_ARRAY_STRING_METHODS.has(method))) {
            ctx.hasExternalIO = true
        }
        return
    }
    if (ctx.isEffectCallback) ctx.hasExternalIO = true
}

function scanIdentRef(ident: ts.Identifier, ctx: BehaviorScanCtx): void {
    const txt = ident.text
    if (EXTERNAL_IO_GLOBALS.has(txt)) ctx.hasExternalIO = true
    if (ctx.isEffectCallback && ctx.refNames.has(txt)) ctx.hasExternalIO = true
    if (ctx.behaviorNames.has(txt)) ctx.calls.add(txt)
    if (!ctx.trackedSymbols.has(txt)) return

    const targetFromSetter = ctx.setterToState.get(txt)
    if (targetFromSetter) {
        const p = ident.parent
        const isDirectCall = Boolean(p && ts.isCallExpression(p) && unwrapExpr(p.expression) === ident)
        if (!isDirectCall) ctx.writes.add(targetFromSetter)
    }
    else {
        ctx.reads.add(ctx.readAliasToState.get(txt) ?? txt)
    }
}

function scanBehaviorNode(
    root: ts.Node,
    setterToState: ReadonlyMap<string, string>,
    readAliasToState: ReadonlyMap<string, string>,
    refNames: ReadonlySet<string>,
    trackedSymbols: ReadonlySet<string>,
    behaviorNames: ReadonlySet<string>,
    isEffectCallback: boolean,
) {
    const isAsyncEffect = isEffectCallback
        && (ts.isArrowFunction(root) || ts.isFunctionExpression(root))
        && Boolean(root.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword))
    const ctx: BehaviorScanCtx = {
        setterToState,
        readAliasToState,
        refNames,
        trackedSymbols,
        behaviorNames,
        isEffectCallback,
        reads: new Set(),
        writes: new Set(),
        syncWrites: new Set(),
        calls: new Set(),
        hasExternalIO: isAsyncEffect,
    }
    const scanStart = isEffectCallback && (ts.isArrowFunction(root) || ts.isFunctionExpression(root))
        ? root.body
        : root

    const walk = (n: ts.Node, inNestedFn: boolean) => {
        if (ts.isTypeNode(n)) return
        const enteringNested = n !== scanStart && (
            ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n)
        )
        const nextNested = inNestedFn || enteringNested

        if (isEffectCallback && !inNestedFn && ts.isReturnStatement(n) && n.expression) ctx.hasExternalIO = true
        if (ts.isAwaitExpression(n)) ctx.hasExternalIO = true
        else if (ts.isNewExpression(n) && ts.isIdentifier(n.expression) && !PURE_GLOBALS.has(n.expression.text)) {
            ctx.hasExternalIO = true
        }

        if (ts.isCallExpression(n)) {
            scanCallExpr(n, inNestedFn, ctx)
        }
        else if (ts.isBinaryExpression(n) && MUTATING_OPS.has(n.operatorToken.kind)) {
            const refHit = refTargetIdent(n.left, refNames)
            if (refHit) {
                ctx.writes.add(refHit)
                if (!inNestedFn) ctx.syncWrites.add(refHit)
                if (isEffectCallback) ctx.hasExternalIO = true
            }
            else if (isEffectCallback && ts.isPropertyAccessExpression(unwrapExpr(n.left))) {
                ctx.hasExternalIO = true
            }
        }
        else if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
            && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) {
            const refHit = refTargetIdent(n.operand, refNames)
            if (refHit) {
                ctx.writes.add(refHit)
                if (!inNestedFn) ctx.syncWrites.add(refHit)
                if (isEffectCallback) ctx.hasExternalIO = true
            }
        }
        else if (ts.isIdentifier(n) && !isPropertyNamePosition(n)) {
            scanIdentRef(n, ctx)
        }

        ts.forEachChild(n, child => walk(child, nextNested))
    }

    walk(scanStart, false)
    return {
        reads: [...ctx.reads].sort(),
        writes: [...ctx.writes].sort(),
        syncWrites: [...ctx.syncWrites].sort(),
        hasExternalIO: ctx.hasExternalIO,
        calls: [...ctx.calls].sort(),
    }
}

function collectJsxHandlerWrites(
    fnBody: ts.Node,
    setterToState: ReadonlyMap<string, string>,
    refNames: ReadonlySet<string>,
): Set<string> {
    const written = new Set<string>()
    const scan = (inner: ts.Node) => {
        if (ts.isCallExpression(inner)) {
            const callee = unwrapExpr(inner.expression)
            if (ts.isIdentifier(callee)) {
                const st = setterToState.get(callee.text)
                if (st) written.add(st)
            }
        }
        else if (ts.isBinaryExpression(inner) && MUTATING_OPS.has(inner.operatorToken.kind)) {
            const refHit = refTargetIdent(inner.left, refNames)
            if (refHit) written.add(refHit)
        }
        ts.forEachChild(inner, scan)
    }
    scan(fnBody)
    return written
}

interface EffectLifecycleMeta {
    hasCleanup: boolean
    hasAsyncWork: boolean
    hasCancelGuard: boolean
    externalSubLeaks: string[]
}

function inspectEffectLifecycle(root: ts.Node): EffectLifecycleMeta {
    if (!ts.isArrowFunction(root) && !ts.isFunctionExpression(root)) {
        return { hasCleanup: false, hasAsyncWork: false, hasCancelGuard: false, externalSubLeaks: [] }
    }
    const isAsyncFn = Boolean(root.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword))
    let hasCleanup = !ts.isBlock(root.body)
    let hasAsyncWork = isAsyncFn
    let hasCancelToken = false
    const subKinds = new Set<string>()
    let hasInlineRemoveListener = false

    const walk = (n: ts.Node, inNested: boolean) => {
        if (ts.isTypeNode(n)) return
        const enters = n !== root.body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))
        const nextNested = inNested || enters

        if (!inNested && ts.isReturnStatement(n) && n.expression) hasCleanup = true
        if (ts.isAwaitExpression(n)) hasAsyncWork = true
        if (enters && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))
            && n.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword)) {
            hasAsyncWork = true
        }
        if (ts.isNewExpression(n) && ts.isIdentifier(n.expression)) {
            if (n.expression.text === 'AbortController') hasCancelToken = true
            else if (SUB_OBSERVER_CTORS.has(n.expression.text)) subKinds.add(n.expression.text)
        }
        if (ts.isCallExpression(n)) {
            const c = unwrapExpr(n.expression)
            if (ts.isIdentifier(c) && c.text === 'setInterval') subKinds.add('setInterval')
            if (ts.isPropertyAccessExpression(c)) {
                const m = c.name.text
                if (m === 'then' || m === 'catch') hasAsyncWork = true
                else if (m === 'addEventListener') subKinds.add('addEventListener')
                else if (m === 'removeEventListener' && n.arguments[1]) {
                    const listenerArg = unwrapExpr(n.arguments[1])
                    if (ts.isArrowFunction(listenerArg) || ts.isFunctionExpression(listenerArg)) {
                        hasInlineRemoveListener = true
                    }
                }
            }
        }
        if (ts.isIdentifier(n) && !isPropertyNamePosition(n) && CANCEL_GUARD_RE.test(n.text)) {
            hasCancelToken = true
        }
        ts.forEachChild(n, ch => walk(ch, nextNested))
    }

    walk(root.body, false)
    const externalSubLeaks: string[] = []
    if (!hasCleanup) {
        for (const k of subKinds) externalSubLeaks.push(k)
    }
    if (hasInlineRemoveListener) externalSubLeaks.push('removeEventListener(inlineFn)')
    return {
        hasCleanup,
        hasAsyncWork,
        hasCancelGuard: hasCleanup || hasCancelToken,
        externalSubLeaks: externalSubLeaks.sort(),
    }
}

function isRenderPropFn(expr: ts.ArrowFunction | ts.FunctionExpression): boolean {
    if (containsJsx(expr.body)) return true
    if (!ts.isBlock(expr.body)) {
        const b = unwrapExpr(expr.body)
        if (b.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(b) && b.text === 'undefined')) return true
    }
    return false
}

function classifyJsxPropInstability(expr: ts.Expression): ReactUnstablePropKind | null {
    const u = unwrapExpr(expr)
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
        // Render-prop slots (`control={() => <Toggle />}` or `control={() => null}`) intentionally return JSX/slot content
        if (isRenderPropFn(u)) return null
        return 'inlineFn'
    }
    if (ts.isObjectLiteralExpression(u)) return 'inlineObj'
    if (ts.isArrayLiteralExpression(u)) return 'inlineArr'
    if (ts.isNewExpression(u) && ts.isIdentifier(u.expression) && (u.expression.text === 'Set' || u.expression.text === 'Map')) {
        return 'derivedCall'
    }
    if (ts.isCallExpression(u) && ts.isPropertyAccessExpression(u.expression) && FRESH_ALLOC_METHODS.has(u.expression.name.text)) {
        return 'derivedCall'
    }
    return null
}

function classifyJsxKey(expr: ts.Expression, loopIndexNames: ReadonlySet<string>): { keyKind: 'stable' | 'index' | 'random', keyExpr?: string } {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u) && loopIndexNames.has(u.text)) {
        return { keyKind: 'index', keyExpr: u.text }
    }
    if (ts.isCallExpression(u) && ts.isPropertyAccessExpression(u.expression)) {
        const obj = unwrapExpr(u.expression.expression)
        const m = u.expression.name.text
        if (ts.isIdentifier(obj) && ((obj.text === 'Math' && m === 'random') || (obj.text === 'Date' && m === 'now') || (obj.text === 'crypto' && m === 'randomUUID'))) {
            return { keyKind: 'random', keyExpr: `${obj.text}.${m}()` }
        }
    }
    return { keyKind: 'stable' }
}

function inspectJsxElementProps(
    el: ts.JsxOpeningElement | ts.JsxSelfClosingElement,
    inLoop: boolean,
    loopIndexNames: ReadonlySet<string>,
    setterToState: ReadonlyMap<string, string>,
    refNames: ReadonlySet<string>,
    lineOf: (pos: number) => number,
    jsxWrites: ReactJsxWriteSite[],
    renderSites: ReactJsxRenderSite[],
    contextProviders: ReactContextProviderSite[],
): void {
    const tag = el.tagName
    const targetName = ts.isIdentifier(tag) && isUpperIdent(tag.text) ? tag.text : null
    const isProvider = ts.isPropertyAccessExpression(tag) && tag.name.text === 'Provider'
    const unstableProps: { name: string, kind: ReactUnstablePropKind }[] = []
    let stablePropCount = 0
    let keyKind: ReactJsxRenderSite['keyKind'] = 'none'
    let keyExpr: string | undefined

    for (const prop of el.attributes.properties) {
        if (!ts.isJsxAttribute(prop) || !ts.isIdentifier(prop.name)) continue
        const attr = prop.name.text
        if (!prop.initializer) {
            if (attr !== 'key' && attr !== 'ref') stablePropCount++
            continue
        }
        if (ts.isStringLiteral(prop.initializer)) {
            if (attr === 'key') keyKind = 'stable'
            else if (attr !== 'ref') stablePropCount++
            continue
        }
        if (!ts.isJsxExpression(prop.initializer) || !prop.initializer.expression) continue
        const expr = unwrapExpr(prop.initializer.expression)
        if (attr === 'key') {
            const k = classifyJsxKey(expr, loopIndexNames)
            keyKind = k.keyKind
            keyExpr = k.keyExpr
            continue
        }
        if (isProvider && attr === 'value') {
            if (ts.isObjectLiteralExpression(expr)) {
                contextProviders.push({ tag: tag.getText(), line: lineOf(prop.getStart()), unstableKind: 'object' })
            }
            else if (ts.isArrayLiteralExpression(expr)) {
                contextProviders.push({ tag: tag.getText(), line: lineOf(prop.getStart()), unstableKind: 'array' })
            }
        }
        if (attr.startsWith('on') && (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr))) {
            const line = lineOf(prop.getStart())
            for (const state of collectJsxHandlerWrites(expr.body, setterToState, refNames)) {
                jsxWrites.push({ state, attr, line })
            }
        }
        if (attr === 'ref' || attr === 'children') continue
        const unstableKind = classifyJsxPropInstability(expr)
        if (unstableKind) unstableProps.push({ name: attr, kind: unstableKind })
        else stablePropCount++
    }

    if (targetName) {
        renderSites.push({
            target: targetName,
            line: lineOf(el.getStart()),
            inLoop,
            keyKind,
            keyExpr,
            unstableProps,
            stablePropCount,
        })
    }
}

function collectJsxRenderInfo(
    root: ts.Node,
    setterToState: ReadonlyMap<string, string>,
    refNames: ReadonlySet<string>,
    lineOf: (pos: number) => number,
): {
    children: string[]
    jsxWrites: ReactJsxWriteSite[]
    renderSites: ReactJsxRenderSite[]
    contextProviders: ReactContextProviderSite[]
} {
    const children = new Set<string>()
    const jsxWrites: ReactJsxWriteSite[] = []
    const renderSites: ReactJsxRenderSite[] = []
    const contextProviders: ReactContextProviderSite[] = []

    const walk = (n: ts.Node, inLoop: boolean, loopIndexNames: ReadonlySet<string>) => {
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)
            && (n.expression.name.text === 'map' || n.expression.name.text === 'flatMap')
            && n.arguments[0]) {
            const cb = unwrapExpr(n.arguments[0])
            if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
                const nextIdx = new Set(loopIndexNames)
                const p1 = cb.parameters[1]
                if (p1 && ts.isIdentifier(p1.name)) nextIdx.add(p1.name.text)
                walk(n.expression, inLoop, loopIndexNames)
                walk(cb.body, true, nextIdx)
                return
            }
        }
        if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
            const tag = n.tagName
            if (ts.isIdentifier(tag) && isUpperIdent(tag.text)) children.add(tag.text)
            else if (ts.isPropertyAccessExpression(tag) && isUpperIdent(tag.name.text)) children.add(tag.getText())
            inspectJsxElementProps(n, inLoop, loopIndexNames, setterToState, refNames, lineOf, jsxWrites, renderSites, contextProviders)
        }
        ts.forEachChild(n, ch => walk(ch, inLoop, loopIndexNames))
    }

    walk(root, false, new Set())
    return { children: [...children].sort(), jsxWrites, renderSites, contextProviders }
}

function findNestedComponentDefs(body: ts.Block, sf: ts.SourceFile, lineOf: (pos: number) => number): ReactNestedComponentDef[] {
    const localDefs = new Map<string, number>()
    const renderedTags = new Set<string>()
    const walk = (n: ts.Node) => {
        if (n !== body && ts.isFunctionDeclaration(n) && n.name && isUpperIdent(n.name.text) && n.body && containsJsx(n.body)) {
            localDefs.set(n.name.text, lineOf(n.getStart(sf)))
        }
        else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && isUpperIdent(n.name.text) && n.initializer) {
            const u = unwrapExpr(n.initializer)
            if ((ts.isArrowFunction(u) || ts.isFunctionExpression(u)) && containsJsx(u.body)) {
                localDefs.set(n.name.text, lineOf(n.getStart(sf)))
            }
        }
        if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
            if (ts.isIdentifier(n.tagName)) renderedTags.add(n.tagName.text)
        }
        ts.forEachChild(n, walk)
    }
    walk(body)
    const out: ReactNestedComponentDef[] = []
    for (const [name, line] of localDefs) {
        if (renderedTags.has(name)) out.push({ name, line })
    }
    return out
}

function findUnguardedRenderSetStates(
    body: ts.Block,
    setterToState: ReadonlyMap<string, string>,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
): ReactUnguardedRenderSetState[] {
    const out: ReactUnguardedRenderSetState[] = []
    for (const stmt of body.statements) {
        if (!ts.isExpressionStatement(stmt)) continue
        const expr = unwrapExpr(stmt.expression)
        if (!ts.isCallExpression(expr)) continue
        const callee = unwrapExpr(expr.expression)
        if (!ts.isIdentifier(callee)) continue
        const state = setterToState.get(callee.text)
        if (state) out.push({ setter: callee.text, state, line: lineOf(stmt.getStart(sf)) })
    }
    return out
}

function findDirectStateMutations(
    body: ts.Block,
    stateNames: ReadonlySet<string>,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
): ReactDirectStateMutation[] {
    if (stateNames.size === 0) return []
    const out: ReactDirectStateMutation[] = []
    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (ts.isTypeNode(n)) return
        if (n !== body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))) {
            const next = new Set(shadowed)
            for (const p of n.parameters) {
                const names: string[] = []
                collectBindingNames(p.name, names)
                for (const nm of names) next.add(nm)
            }
            ts.forEachChild(n, ch => walk(ch, next))
            return
        }
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression)) {
            const recv = n.expression.expression.text
            const m = n.expression.name.text
            if (stateNames.has(recv) && !shadowed.has(recv) && MUTATING_METHODS.has(m)) {
                out.push({ state: recv, op: `${recv}.${m}()`, line: lineOf(n.getStart(sf)) })
            }
        }
        else if (ts.isBinaryExpression(n) && MUTATING_OPS.has(n.operatorToken.kind)
            && ts.isPropertyAccessExpression(n.left) && ts.isIdentifier(n.left.expression)) {
            const recv = n.left.expression.text
            if (stateNames.has(recv) && !shadowed.has(recv)) {
                out.push({ state: recv, op: `${recv}.${n.left.name.text} =`, line: lineOf(n.getStart(sf)) })
            }
        }
        ts.forEachChild(n, ch => walk(ch, shadowed))
    }
    walk(body, new Set())
    return out
}

function inspectStoreHookDecl(name: string, node: ts.Node, line: number): ReactStoreHookDecl | null {
    let isStoreHook = false
    let usesShallow = false
    const delegatesTo = new Set<string>()
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            const cname = ts.isIdentifier(callee)
                ? callee.text
                : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
            if (cname === 'useSyncExternalStore' || cname === 'useStore' || cname === 'create' || cname === 'createWithEqualityFn') {
                isStoreHook = true
            }
            if (cname === 'useShallow' || cname === 'shallow' || cname === 'createWithEqualityFn') {
                usesShallow = true
            }
            if (HOOK_NAME_RE.test(cname) && !BUILTIN_REACT_HOOKS.has(cname) && cname !== name) {
                delegatesTo.add(cname)
            }
        }
        else if (ts.isIdentifier(n) && !isPropertyNamePosition(n) && (n.text === 'shallow' || n.text === 'useShallow')) {
            usesShallow = true
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    if (!isStoreHook && !usesShallow && delegatesTo.size === 0) return null
    return { name, isStoreHook, usesShallow, delegatesTo: [...delegatesTo].sort(), line }
}

function extractStoreHookDecls(sf: ts.SourceFile): ReactStoreHookDecl[] {
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    const out: ReactStoreHookDecl[] = []
    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && HOOK_NAME_RE.test(stmt.name.text) && stmt.body) {
            const info = inspectStoreHookDecl(stmt.name.text, stmt.body, lineOf(stmt.getStart(sf)))
            if (info) out.push(info)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const d of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(d.name) || !HOOK_NAME_RE.test(d.name.text) || !d.initializer) continue
                const info = inspectStoreHookDecl(d.name.text, d.initializer, lineOf(d.getStart(sf)))
                if (info) out.push(info)
            }
        }
    }
    return out
}

interface ExternalHookBinding {
    library: ReactExternalStateLibrary
    importedName: string
}

interface ExternalModuleSpec {
    library: ReactExternalStateLibrary
    namedHooks: ReadonlySet<string>
    defaultHook?: string
}

interface ExternalHookImportMap {
    byLocalName: Map<string, ExternalHookBinding>
    byNamespace: Map<string, { library: ReactExternalStateLibrary, hooks: ReadonlySet<string> }>
}

interface ResolvedExternalHookCall {
    hookName: string
    library: ReactExternalStateLibrary
    importedName: string
}

const JOTAI_HOOKS = new Set(['useAtom', 'useAtomValue', 'useSetAtom'])
const RECOIL_HOOKS = new Set(['useRecoilState', 'useRecoilValue', 'useSetRecoilState', 'useResetRecoilState'])
const VALTIO_HOOKS = new Set(['useSnapshot'])
const TANSTACK_QUERY_HOOKS = new Set(['useQuery', 'useSuspenseQuery', 'useInfiniteQuery', 'useMutation'])
const SWR_HOOKS = new Set(['useSWR', 'useSWRImmutable', 'useSWRInfinite'])
const REDUX_HOOKS = new Set(['useSelector', 'useDispatch'])

const ATOM_TUPLE_HOOKS = new Set(['useAtom', 'useRecoilState'])
const ATOM_READ_HOOKS = new Set(['useAtomValue', 'useRecoilValue'])
const ATOM_WRITE_HOOKS = new Set(['useSetAtom', 'useSetRecoilState', 'useResetRecoilState'])
const NON_STORE_SELECTOR_LIBRARIES = new Set<ReactExternalStateLibrary>([
    'jotai', 'recoil', 'valtio', 'tanstack-query', 'swr', 'mobx',
])

const EXTERNAL_HOOK_MODULES: ReadonlyMap<string, ExternalModuleSpec> = new Map([
    ['jotai', { library: 'jotai', namedHooks: JOTAI_HOOKS }],
    ['jotai/react', { library: 'jotai', namedHooks: JOTAI_HOOKS }],
    ['jotai/utils', { library: 'jotai', namedHooks: JOTAI_HOOKS }],
    ['recoil', { library: 'recoil', namedHooks: RECOIL_HOOKS }],
    ['valtio', { library: 'valtio', namedHooks: VALTIO_HOOKS }],
    ['valtio/react', { library: 'valtio', namedHooks: VALTIO_HOOKS }],
    ['@tanstack/react-query', { library: 'tanstack-query', namedHooks: TANSTACK_QUERY_HOOKS }],
    ['react-query', { library: 'tanstack-query', namedHooks: TANSTACK_QUERY_HOOKS }],
    ['swr', { library: 'swr', namedHooks: SWR_HOOKS, defaultHook: 'useSWR' }],
    ['swr/immutable', { library: 'swr', namedHooks: SWR_HOOKS, defaultHook: 'useSWRImmutable' }],
    ['swr/infinite', { library: 'swr', namedHooks: SWR_HOOKS, defaultHook: 'useSWRInfinite' }],
    ['react-redux', { library: 'redux', namedHooks: REDUX_HOOKS }],
])

function extractExternalHookImports(sf: ts.SourceFile): ExternalHookImportMap {
    const byLocalName = new Map<string, ExternalHookBinding>()
    const byNamespace = new Map<string, { library: ReactExternalStateLibrary, hooks: ReadonlySet<string> }>()
    for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt) || !stmt.importClause || stmt.importClause.isTypeOnly) continue
        if (!ts.isStringLiteral(stmt.moduleSpecifier)) continue
        const spec = EXTERNAL_HOOK_MODULES.get(stmt.moduleSpecifier.text)
        if (!spec) continue
        const clause = stmt.importClause
        if (clause.name && spec.defaultHook) {
            byLocalName.set(clause.name.text, { library: spec.library, importedName: spec.defaultHook })
        }
        if (clause.namedBindings) {
            if (ts.isNamespaceImport(clause.namedBindings)) {
                byNamespace.set(clause.namedBindings.name.text, { library: spec.library, hooks: spec.namedHooks })
            }
            else if (ts.isNamedImports(clause.namedBindings)) {
                for (const el of clause.namedBindings.elements) {
                    if (el.isTypeOnly) continue
                    const orig = (el.propertyName ?? el.name).text
                    if (spec.namedHooks.has(orig)) {
                        byLocalName.set(el.name.text, { library: spec.library, importedName: orig })
                    }
                }
            }
        }
    }
    return { byLocalName, byNamespace }
}

function resolveExternalHookCall(
    call: ts.CallExpression,
    extImports: ExternalHookImportMap,
): ResolvedExternalHookCall | null {
    if (extImports.byLocalName.size === 0 && extImports.byNamespace.size === 0) return null
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) {
        const hit = extImports.byLocalName.get(callee.text)
        if (!hit) return null
        return { hookName: callee.text, library: hit.library, importedName: hit.importedName }
    }
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
        const ns = extImports.byNamespace.get(callee.expression.text)
        if (!ns || !ns.hooks.has(callee.name.text)) return null
        return { hookName: callee.name.text, library: ns.library, importedName: callee.name.text }
    }
    return null
}

function normalizeEntityExpr(expr: ts.Expression, sf: ts.SourceFile): string | undefined {
    const text = unwrapExpr(expr).getText(sf).replace(/\s+/g, ' ').trim()
    return text.length > 0 && text.length <= 160 ? text : undefined
}

function extractExternalEntity(
    call: ts.CallExpression,
    library: ReactExternalStateLibrary,
    importedName: string,
    sf: ts.SourceFile,
): string | undefined {
    if (importedName === 'useMutation' || importedName === 'useDispatch') return undefined
    const arg0 = call.arguments[0]
    if (!arg0) return undefined
    const u = unwrapExpr(arg0)
    if (library === 'tanstack-query') {
        if (ts.isObjectLiteralExpression(u)) {
            for (const prop of u.properties) {
                if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name) && prop.name.text === 'queryKey') {
                    return normalizeEntityExpr(prop.initializer, sf)
                }
                if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === 'queryKey') {
                    return 'queryKey'
                }
            }
            return undefined
        }
        return normalizeEntityExpr(u, sf)
    }
    if (library === 'redux' && importedName === 'useSelector') {
        if (ts.isIdentifier(u) || ts.isPropertyAccessExpression(u)) return normalizeEntityExpr(u, sf)
        return undefined
    }
    return normalizeEntityExpr(u, sf)
}

interface RawDeclarationEntry {
    kind: ReactBehaviorKind
    name: string
    line: number
    endLine: number
    node: ts.Node
    bindingNames: string[]
    deps: string[] | null
    isEffectCallback: boolean
    isCleanupOnly: boolean
}

interface PendingAtomRead {
    library: 'jotai' | 'recoil'
    externalEntity?: string
    hookName: string
    bindings: string[]
    line: number
    endLine: number
    init: ts.CallExpression
    initReads: string[]
}

interface PendingAtomWrite {
    library: 'jotai' | 'recoil'
    externalEntity?: string
    setterName: string
    line: number
    initReads: string[]
}

interface UnitBuckets {
    states: ReactStateNode[]
    subscriptions: ReactSubscriptionNode[]
    rawBehaviors: RawDeclarationEntry[]
    returnStatements: ts.ReturnStatement[]
    pendingAtomReads: PendingAtomRead[]
    pendingAtomWrites: PendingAtomWrite[]
    extraSetters: { setter: string, node: ReactStateNode }[]
    readAliases: { alias: string, node: ReactStateNode }[]
}

function extractEffectOrRefSyncStmt(
    stmt: ts.ExpressionStatement,
    buckets: UnitBuckets,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
): void {
    const expr = unwrapExpr(stmt.expression)
    if (ts.isCallExpression(expr)) {
        const cname = callNameOf(expr)
        if (cname !== 'useEffect' && cname !== 'useLayoutEffect') return
        const cbArg = expr.arguments[0] ? unwrapExpr(expr.arguments[0]) : null
        if (!cbArg) return
        const depsArg = expr.arguments[1] ? unwrapExpr(expr.arguments[1]) : null
        let deps: string[] | null = null
        if (depsArg && ts.isArrayLiteralExpression(depsArg)) {
            const depSet = new Set<string>()
            collectReferencedIdents(depsArg, depSet)
            deps = [...depSet].sort()
        }
        const line = lineOf(stmt.getStart(sf))
        const isFnCb = ts.isArrowFunction(cbArg) || ts.isFunctionExpression(cbArg)
        buckets.rawBehaviors.push({
            kind: cname === 'useLayoutEffect' ? 'layoutEffect' : 'effect',
            name: `${cname}@${line}`,
            line,
            endLine: lineOf(stmt.end),
            node: cbArg,
            bindingNames: [],
            deps,
            isEffectCallback: isFnCb,
            isCleanupOnly: isFnCb ? isCleanupOnlyEffectBody(cbArg) : false,
        })
        return
    }
    if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const lhs = unwrapExpr(expr.left)
        if (!ts.isPropertyAccessExpression(lhs) || !ts.isIdentifier(lhs.expression) || lhs.name.text !== 'current') return
        const refIdent = lhs.expression.text
        const refNode = buckets.states.find(s => s.kind === 'ref' && s.name === refIdent)
        if (!refNode) return
        const refReads = new Set<string>()
        collectReferencedIdents(expr.right, refReads)
        for (const r of refReads) {
            if (!refNode.initReads.includes(r)) refNode.initReads.push(r)
        }
    }
}

function extractHookCallDecl(
    decl: ts.VariableDeclaration,
    init: ts.CallExpression,
    cname: string,
    line: number,
    end: number,
    buckets: UnitBuckets,
): boolean {
    if ((cname === 'useState' || cname === 'useReducer') && ts.isArrayBindingPattern(decl.name)) {
        const el0 = decl.name.elements[0]
        const el1 = decl.name.elements[1]
        const stateName = el0 && !ts.isOmittedExpression(el0) && ts.isIdentifier(el0.name) ? el0.name.text : undefined
        const setterName = el1 && !ts.isOmittedExpression(el1) && ts.isIdentifier(el1.name) ? el1.name.text : undefined
        const initReads = new Set<string>()
        if (init.arguments[0]) collectReferencedIdents(init.arguments[0], initReads)
        const primaryName = stateName ?? setterName
        if (primaryName) {
            buckets.states.push({
                name: primaryName,
                setter: setterName,
                kind: cname === 'useReducer' ? 'reducer' : 'state',
                isDomRef: false,
                line,
                initReads: [...initReads].sort(),
            })
        }
        return true
    }
    if (cname === 'useRef' && ts.isIdentifier(decl.name)) {
        const initReads = new Set<string>()
        if (init.arguments[0]) collectReferencedIdents(init.arguments[0], initReads)
        buckets.states.push({
            name: decl.name.text,
            kind: 'ref',
            isDomRef: isDomRefTypeArg(init),
            line,
            initReads: [...initReads].sort(),
        })
        return true
    }
    if (cname === 'useMemo' || cname === 'useCallback') {
        const bindings: string[] = []
        collectBindingNames(decl.name, bindings)
        buckets.rawBehaviors.push({
            kind: cname === 'useCallback' ? 'handler' : 'memo',
            name: bindings[0] ?? `${cname}@${line}`,
            line,
            endLine: end,
            node: init.arguments[0] ? unwrapExpr(init.arguments[0]) : init,
            bindingNames: bindings,
            deps: null,
            isEffectCallback: false,
            isCleanupOnly: false,
        })
        return true
    }
    if (!HOOK_NAME_RE.test(cname)) return false
    const bindings: string[] = []
    collectBindingNames(decl.name, bindings)
    const sel = findSelectorArg(init.arguments)
    const isContext = cname === 'useContext'
    const isBuiltin = BUILTIN_REACT_HOOKS.has(cname)
    if (isContext || !isBuiltin) {
        // Distinguish true selector-less wide subscriptions (`useApp()`, `useStore(store)`) from
        // named selector functions (`useObserve(sourcesOf)`):
        // - `useStore` takes `(store, selector?)`, so >= 2 args means a selector was provided
        // - custom store hooks take `(selector)` (or `(entity, selector)`), so 0 args is wide;
        //   if an inline selector is at index > 0 elsewhere, `argCount <= selectorIndex` is wide.
        const hasNamedOrInlineSelector = isContext || sel !== null || (cname === 'useStore' ? init.arguments.length >= 2 : init.arguments.length >= 1)
        buckets.subscriptions.push({
            hookName: cname,
            binding: bindings.join(', ') || cname,
            bindingNames: bindings,
            argCount: init.arguments.length,
            hasSelector: hasNamedOrInlineSelector && !(sel?.isIdentity ?? false),
            hasInlineSelector: sel !== null,
            isIdentitySelector: sel?.isIdentity ?? false,
            selectorFreshKind: sel?.freshKind ?? 'none',
            selectorFreshProp: sel?.freshProp,
            usesExternalShallow: sel?.usesExternalShallow ?? false,
            selectedFields: sel?.fields ?? [],
            line,
        })
    }
    if (!isBuiltin) {
        buckets.rawBehaviors.push({
            kind: 'hook',
            name: bindings[0] ? `${bindings[0]}(${cname})` : `${cname}@${line}`,
            line,
            endLine: end,
            node: init,
            bindingNames: bindings,
            deps: null,
            isEffectCallback: false,
            isCleanupOnly: false,
        })
    }
    return true
}

function mergeInitReads(target: string[], extra: readonly string[]): void {
    for (const r of extra) {
        if (!target.includes(r)) target.push(r)
    }
    target.sort()
}

function extractExternalHookCallDecl(
    decl: ts.VariableDeclaration,
    init: ts.CallExpression,
    ext: ResolvedExternalHookCall,
    line: number,
    end: number,
    buckets: UnitBuckets,
    sf: ts.SourceFile,
): boolean {
    const { library, importedName, hookName } = ext
    const externalEntity = extractExternalEntity(init, library, importedName, sf)
    const initReadsSet = new Set<string>()
    if (init.arguments[0]) collectReferencedIdents(init.arguments[0], initReadsSet)
    const initReads = [...initReadsSet].sort()

    if (ATOM_TUPLE_HOOKS.has(importedName) && (library === 'jotai' || library === 'recoil')) {
        let valName: string | undefined
        const extraReadBindings: string[] = []
        let setterName: string | undefined
        if (ts.isArrayBindingPattern(decl.name)) {
            const el0 = decl.name.elements[0]
            const el1 = decl.name.elements[1]
            if (el0 && !ts.isOmittedExpression(el0)) {
                if (ts.isIdentifier(el0.name)) {
                    valName = el0.name.text
                }
                else {
                    const b0: string[] = []
                    collectBindingNames(el0.name, b0)
                    valName = b0[0]
                    for (let i = 1; i < b0.length; i++) extraReadBindings.push(b0[i])
                }
            }
            if (el1 && !ts.isOmittedExpression(el1) && ts.isIdentifier(el1.name)) {
                setterName = el1.name.text
            }
        }
        else if (ts.isIdentifier(decl.name)) {
            valName = decl.name.text
        }
        const primaryName = valName ?? setterName
        if (primaryName) {
            const existing = externalEntity
                ? buckets.states.find(s => s.kind === 'atom' && s.library === library && s.externalEntity === externalEntity)
                : undefined
            if (existing) {
                if (valName && existing.name === existing.setter) existing.name = valName
                else if (valName && valName !== existing.name) buckets.readAliases.push({ alias: valName, node: existing })
                for (const b of extraReadBindings) buckets.readAliases.push({ alias: b, node: existing })
                if (setterName) {
                    if (!existing.setter) existing.setter = setterName
                    else if (existing.setter !== setterName) buckets.extraSetters.push({ setter: setterName, node: existing })
                }
                mergeInitReads(existing.initReads, initReads)
            }
            else {
                const node: ReactStateNode = {
                    name: primaryName,
                    setter: setterName,
                    kind: 'atom',
                    isDomRef: false,
                    line,
                    initReads,
                    externalEntity,
                    library,
                }
                buckets.states.push(node)
                for (const b of extraReadBindings) buckets.readAliases.push({ alias: b, node })
            }
        }
        return true
    }

    if (ATOM_READ_HOOKS.has(importedName) && (library === 'jotai' || library === 'recoil')) {
        const bindings: string[] = []
        collectBindingNames(decl.name, bindings)
        buckets.pendingAtomReads.push({
            library,
            externalEntity,
            hookName,
            bindings,
            line,
            endLine: end,
            init,
            initReads,
        })
        return true
    }

    if (ATOM_WRITE_HOOKS.has(importedName) && (library === 'jotai' || library === 'recoil')) {
        if (ts.isIdentifier(decl.name)) {
            buckets.pendingAtomWrites.push({
                library,
                externalEntity,
                setterName: decl.name.text,
                line,
                initReads,
            })
        }
        return true
    }

    const bindings: string[] = []
    collectBindingNames(decl.name, bindings)

    if (library === 'redux' && importedName === 'useSelector') {
        const sel = findSelectorArg(init.arguments)
        const hasNamedOrInlineSelector = sel !== null || init.arguments.length >= 1
        buckets.subscriptions.push({
            hookName,
            binding: bindings.join(', ') || hookName,
            bindingNames: bindings,
            argCount: init.arguments.length,
            hasSelector: hasNamedOrInlineSelector && !(sel?.isIdentity ?? false),
            hasInlineSelector: sel !== null,
            isIdentitySelector: sel?.isIdentity ?? false,
            selectorFreshKind: sel?.freshKind ?? 'none',
            selectorFreshProp: sel?.freshProp,
            usesExternalShallow: sel?.usesExternalShallow ?? false,
            selectedFields: sel?.fields ?? [],
            line,
            externalEntity,
            library,
        })
    }
    else {
        buckets.subscriptions.push({
            hookName,
            binding: bindings.join(', ') || hookName,
            bindingNames: bindings,
            argCount: init.arguments.length,
            hasSelector: true,
            hasInlineSelector: false,
            isIdentitySelector: false,
            selectorFreshKind: 'none',
            usesExternalShallow: false,
            selectedFields: [],
            line,
            externalEntity,
            library,
        })
    }

    buckets.rawBehaviors.push({
        kind: 'hook',
        name: bindings[0] ? `${bindings[0]}(${hookName})` : `${hookName}@${line}`,
        line,
        endLine: end,
        node: init,
        bindingNames: bindings,
        deps: null,
        isEffectCallback: false,
        isCleanupOnly: false,
    })
    return true
}

function reconcileAtomHooks(buckets: UnitBuckets): void {
    if (buckets.pendingAtomReads.length === 0 && buckets.pendingAtomWrites.length === 0) return

    const atomByKey = new Map<string, ReactStateNode>()
    for (const s of buckets.states) {
        if (s.kind === 'atom' && s.library && s.externalEntity) {
            atomByKey.set(`${s.library}:${s.externalEntity}`, s)
        }
    }

    const writesByKey = new Map<string, PendingAtomWrite[]>()
    for (const w of buckets.pendingAtomWrites) {
        if (!w.externalEntity) continue
        const key = `${w.library}:${w.externalEntity}`
        let list = writesByKey.get(key)
        if (!list) {
            list = []
            writesByKey.set(key, list)
        }
        list.push(w)
    }

    for (const r of buckets.pendingAtomReads) {
        const key = r.externalEntity ? `${r.library}:${r.externalEntity}` : null
        const existing = key ? atomByKey.get(key) : undefined
        const matchingWrites = key ? writesByKey.get(key) : undefined

        if (existing) {
            const primaryRead = r.bindings[0]
            if (primaryRead && existing.name === existing.setter) {
                existing.name = primaryRead
            }
            else if (primaryRead && primaryRead !== existing.name) {
                buckets.readAliases.push({ alias: primaryRead, node: existing })
            }
            for (let i = 1; i < r.bindings.length; i++) {
                buckets.readAliases.push({ alias: r.bindings[i], node: existing })
            }
            mergeInitReads(existing.initReads, r.initReads)
            continue
        }

        if (key && matchingWrites && matchingWrites.length > 0) {
            const firstWrite = matchingWrites[0]
            const primaryRead = r.bindings[0] ?? firstWrite.setterName
            const mergedInitReads = [...r.initReads]
            mergeInitReads(mergedInitReads, firstWrite.initReads)
            const node: ReactStateNode = {
                name: primaryRead,
                setter: firstWrite.setterName,
                kind: 'atom',
                isDomRef: false,
                line: Math.min(r.line, firstWrite.line),
                initReads: mergedInitReads,
                externalEntity: r.externalEntity,
                library: r.library,
            }
            buckets.states.push(node)
            atomByKey.set(key, node)
            for (let i = 1; i < r.bindings.length; i++) {
                buckets.readAliases.push({ alias: r.bindings[i], node })
            }
            continue
        }

        buckets.subscriptions.push({
            hookName: r.hookName,
            binding: r.bindings.join(', ') || r.hookName,
            bindingNames: r.bindings,
            argCount: r.init.arguments.length,
            hasSelector: true,
            hasInlineSelector: false,
            isIdentitySelector: false,
            selectorFreshKind: 'none',
            usesExternalShallow: false,
            selectedFields: [],
            line: r.line,
            externalEntity: r.externalEntity,
            library: r.library,
        })
        buckets.rawBehaviors.push({
            kind: 'hook',
            name: r.bindings[0] ? `${r.bindings[0]}(${r.hookName})` : `${r.hookName}@${r.line}`,
            line: r.line,
            endLine: r.endLine,
            node: r.init,
            bindingNames: r.bindings,
            deps: null,
            isEffectCallback: false,
            isCleanupOnly: false,
        })
    }

    for (const w of buckets.pendingAtomWrites) {
        const key = w.externalEntity ? `${w.library}:${w.externalEntity}` : null
        const existing = key ? atomByKey.get(key) : undefined
        if (existing) {
            if (!existing.setter) existing.setter = w.setterName
            else if (existing.setter !== w.setterName) buckets.extraSetters.push({ setter: w.setterName, node: existing })
            mergeInitReads(existing.initReads, w.initReads)
            continue
        }
        const node: ReactStateNode = {
            name: w.setterName,
            setter: w.setterName,
            kind: 'atom',
            isDomRef: false,
            line: w.line,
            initReads: [...w.initReads],
            externalEntity: w.externalEntity,
            library: w.library,
        }
        buckets.states.push(node)
        if (key) atomByKey.set(key, node)
    }
}

function extractVariableDecl(
    decl: ts.VariableDeclaration,
    buckets: UnitBuckets,
    extImports: ExternalHookImportMap,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
): void {
    if (!decl.initializer) return
    const init = unwrapExpr(decl.initializer)
    const line = lineOf(decl.getStart(sf))
    const end = lineOf(decl.end)

    if (ts.isCallExpression(init)) {
        const extCall = resolveExternalHookCall(init, extImports)
        if (extCall && extractExternalHookCallDecl(decl, init, extCall, line, end, buckets, sf)) return
        const cname = callNameOf(init)
        if (cname && extractHookCallDecl(decl, init, cname, line, end, buckets)) return
    }
    if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && ts.isIdentifier(decl.name)) {
        buckets.rawBehaviors.push({
            kind: 'handler',
            name: decl.name.text,
            line,
            endLine: end,
            node: init.body,
            bindingNames: [decl.name.text],
            deps: null,
            isEffectCallback: false,
            isCleanupOnly: false,
        })
        return
    }
    if (ts.isObjectLiteralExpression(init)) return
    const bindings: string[] = []
    collectBindingNames(decl.name, bindings)
    if (bindings.length > 0) {
        buckets.rawBehaviors.push({
            kind: 'memo',
            name: bindings[0],
            line,
            endLine: end,
            node: init,
            bindingNames: bindings,
            deps: null,
            isEffectCallback: false,
            isCleanupOnly: false,
        })
    }
}

function analyzeReactUnit(
    name: string,
    kind: 'component' | 'hook',
    exported: boolean,
    memoKind: ReactMemoKind,
    fn: ts.FunctionLikeDeclarationBase,
    extImports: ExternalHookImportMap,
    sf: ts.SourceFile,
): ReactUnitFacts | null {
    if (!fn.body) return null
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    if (!ts.isBlock(fn.body)) {
        if (kind !== 'component') return null
        const info = collectJsxRenderInfo(fn.body, new Map(), new Set(), lineOf)
        return {
            name,
            kind,
            exported,
            memoKind,
            line: lineOf(fn.getStart(sf)),
            endLine: lineOf(fn.end),
            props: extractPropsList(fn),
            states: [],
            subscriptions: [],
            behaviors: [],
            jsxWrites: info.jsxWrites,
            renderedChildren: info.children,
            renderSites: info.renderSites,
            contextProviders: info.contextProviders,
            nestedComponentDefs: [],
            unguardedRenderSetStates: [],
            directStateMutations: [],
        }
    }
    const buckets: UnitBuckets = {
        states: [],
        subscriptions: [],
        rawBehaviors: [],
        returnStatements: [],
        pendingAtomReads: [],
        pendingAtomWrites: [],
        extraSetters: [],
        readAliases: [],
    }

    for (const stmt of fn.body.statements) {
        if (ts.isReturnStatement(stmt)) {
            buckets.returnStatements.push(stmt)
        }
        else if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
            buckets.rawBehaviors.push({
                kind: 'handler',
                name: stmt.name.text,
                line: lineOf(stmt.getStart(sf)),
                endLine: lineOf(stmt.end),
                node: stmt.body,
                bindingNames: [stmt.name.text],
                deps: null,
                isEffectCallback: false,
                isCleanupOnly: false,
            })
        }
        else if (ts.isExpressionStatement(stmt)) {
            extractEffectOrRefSyncStmt(stmt, buckets, sf, lineOf)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                extractVariableDecl(decl, buckets, extImports, sf, lineOf)
            }
        }
    }

    reconcileAtomHooks(buckets)

    const refNames = new Set(buckets.states.filter(s => s.kind === 'ref').map(s => s.name))
    const domAttached = collectDomRefAttachments(fn.body, refNames)
    for (const s of buckets.states) {
        if (s.kind === 'ref') {
            s.isDomRef = !hasAnyDirectRefWrite(fn.body, s.name) && (s.isDomRef || domAttached.has(s.name))
        }
    }

    const setterToState = new Map<string, string>()
    const readAliasToState = new Map<string, string>()
    const stateOnlyNames = new Set<string>()
    const trackedSymbols = new Set<string>()
    for (const s of buckets.states) {
        trackedSymbols.add(s.name)
        if (s.kind === 'state') stateOnlyNames.add(s.name)
        if (s.setter) {
            setterToState.set(s.setter, s.name)
            trackedSymbols.add(s.setter)
        }
    }
    for (const es of buckets.extraSetters) {
        setterToState.set(es.setter, es.node.name)
        trackedSymbols.add(es.setter)
    }
    for (const ra of buckets.readAliases) {
        readAliasToState.set(ra.alias, ra.node.name)
        trackedSymbols.add(ra.alias)
    }
    for (const sub of buckets.subscriptions) {
        for (const b of sub.bindingNames) trackedSymbols.add(b)
    }
    const behaviorNames = new Set<string>()
    for (const rb of buckets.rawBehaviors) {
        for (const b of rb.bindingNames) {
            trackedSymbols.add(b)
            behaviorNames.add(b)
        }
    }

    const behaviors: ReactBehaviorNode[] = buckets.rawBehaviors.map((rb) => {
        const scan = scanBehaviorNode(rb.node, setterToState, readAliasToState, refNames, trackedSymbols, behaviorNames, rb.isEffectCallback)
        const lifecycle = rb.isEffectCallback ? inspectEffectLifecycle(rb.node) : null
        const normalizedDeps = rb.deps && readAliasToState.size > 0
            ? [...new Set(rb.deps.map(d => readAliasToState.get(d) ?? d))].sort()
            : rb.deps
        return {
            name: rb.name,
            kind: rb.kind,
            line: rb.line,
            endLine: rb.endLine,
            bodyLines: Math.max(1, rb.endLine - rb.line + 1),
            bindingNames: rb.bindingNames,
            reads: scan.reads,
            writes: scan.writes,
            syncWrites: scan.syncWrites,
            deps: normalizedDeps,
            hasExternalIO: scan.hasExternalIO,
            isCleanupOnly: rb.isCleanupOnly,
            hasCleanup: lifecycle?.hasCleanup,
            hasAsyncWork: lifecycle?.hasAsyncWork,
            hasCancelGuard: lifecycle?.hasCancelGuard,
            externalSubLeaks: lifecycle?.externalSubLeaks,
            calls: scan.calls.filter(c => !rb.bindingNames.includes(c)),
        }
    })

    const renderedChildrenSet = new Set<string>()
    const jsxWrites: ReactJsxWriteSite[] = []
    const renderSites: ReactJsxRenderSite[] = []
    const contextProviders: ReactContextProviderSite[] = []
    for (const ret of buckets.returnStatements) {
        const info = collectJsxRenderInfo(ret, setterToState, refNames, lineOf)
        for (const c of info.children) renderedChildrenSet.add(c)
        jsxWrites.push(...info.jsxWrites)
        renderSites.push(...info.renderSites)
        contextProviders.push(...info.contextProviders)
    }

    return {
        name,
        kind,
        exported,
        memoKind,
        line: lineOf(fn.getStart(sf)),
        endLine: lineOf(fn.end),
        props: extractPropsList(fn),
        states: buckets.states,
        subscriptions: buckets.subscriptions,
        behaviors,
        jsxWrites,
        renderedChildren: [...renderedChildrenSet].sort(),
        renderSites,
        contextProviders,
        nestedComponentDefs: kind === 'component' ? findNestedComponentDefs(fn.body, sf, lineOf) : [],
        unguardedRenderSetStates: findUnguardedRenderSetStates(fn.body, setterToState, sf, lineOf),
        directStateMutations: findDirectStateMutations(fn.body, stateOnlyNames, sf, lineOf),
    }
}

function collectFooterExports(sf: ts.SourceFile): Set<string> {
    const out = new Set<string>()
    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) out.add((el.propertyName ?? el.name).text)
        }
        else if (ts.isExportAssignment(stmt)) {
            const inner = unwrapExpr(stmt.expression)
            if (ts.isIdentifier(inner)) out.add(inner.text)
        }
    }
    return out
}

function classifyReactTopLevel(
    name: string,
    fn: ts.FunctionLikeDeclarationBase,
    isJsx: boolean,
): 'component' | 'hook' | null {
    if (isJsx && isUpperIdent(name) && fn.body && containsJsx(fn.body)) return 'component'
    if (HOOK_NAME_RE.test(name)) return 'hook'
    return null
}

export function extractReactGraphFileFacts(rel: string, sf: ts.SourceFile): ReactGraphFileFacts {
    const isJsx = rel.endsWith('.tsx') || rel.endsWith('.jsx')
    const isTs = rel.endsWith('.ts') || rel.endsWith('.mts') || rel.endsWith('.cts')
    if (!isJsx && !isTs) return { units: [], storeHooks: [] }

    const footerExports = collectFooterExports(sf)
    const extImports = extractExternalHookImports(sf)
    const units: ReactUnitFacts[] = []

    const pushIfUnit = (name: string, fn: ts.FunctionLikeDeclarationBase, hasExport: boolean, memoKind: ReactMemoKind) => {
        const kind = classifyReactTopLevel(name, fn, isJsx)
        if (!kind) return
        const u = analyzeReactUnit(name, kind, hasExport || footerExports.has(name), memoKind, fn, extImports, sf)
        if (u) units.push(u)
    }

    for (const stmt of sf.statements) {
        const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined
        const hasExport = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
            pushIfUnit(stmt.name.text, stmt, hasExport, 'none')
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const d of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(d.name) || !d.initializer) continue
                const wrapped = unwrapReactFnWithMeta(d.initializer)
                if (wrapped) pushIfUnit(d.name.text, wrapped.fn, hasExport, wrapped.memoKind)
            }
        }
    }
    return { units, storeHooks: extractStoreHookDecls(sf) }
}

// ---------------------------------------------------------------------------
// Graph analysis: Component LCOM4, Effect Cycles, Derived-State Effects,
// Component Multi-Writer State, and Wide Store Subscriptions
// ---------------------------------------------------------------------------

function propagateBehaviorStates(unit: ReactUnitFacts, stateSet: ReadonlySet<string>): Set<string>[] {
    const bindingToBehavior = new Map<string, number>()
    for (let i = 0; i < unit.behaviors.length; i++) {
        for (const b of unit.behaviors[i].bindingNames) bindingToBehavior.set(b, i)
    }

    const behaviorStates = unit.behaviors.map((b) => {
        const touched = new Set<string>()
        if (b.isCleanupOnly) return touched
        for (const r of b.reads) if (stateSet.has(r)) touched.add(r)
        for (const w of b.writes) if (stateSet.has(w)) touched.add(w)
        return touched
    })

    for (let iter = 0; iter < 8; iter++) {
        let changed = false
        for (let i = 0; i < unit.behaviors.length; i++) {
            const b = unit.behaviors[i]
            if (b.isCleanupOnly) continue
            const target = behaviorStates[i]
            for (const ref of [...b.reads, ...b.calls]) {
                const depIdx = bindingToBehavior.get(ref)
                if (depIdx === undefined || depIdx === i) continue
                for (const st of behaviorStates[depIdx]) {
                    if (!target.has(st)) {
                        target.add(st)
                        changed = true
                    }
                }
            }
        }
        if (!changed) break
    }
    return behaviorStates
}

function bfsComponentStates(start: string, adj: ReadonlyMap<string, Set<string>>, visited: Set<string>): string[] {
    const comp: string[] = []
    const queue = [start]
    visited.add(start)
    while (queue.length > 0) {
        const cur = queue.shift()!
        comp.push(cur)
        for (const nxt of adj.get(cur) ?? []) {
            if (!visited.has(nxt)) {
                visited.add(nxt)
                queue.push(nxt)
            }
        }
    }
    return comp.sort()
}

export function computeComponentClusters(unit: ReactUnitFacts): { lcom4: number, clusters: ReactClusterAnatomy[] } {
    const activeStates = unit.states.filter(s => !s.isDomRef)
    if (activeStates.length === 0) return { lcom4: 0, clusters: [] }

    const stateSet = new Set(activeStates.map(s => s.name))
    const adj = new Map<string, Set<string>>()
    for (const s of activeStates) adj.set(s.name, new Set())
    const link = (a: string, b: string) => {
        if (a === b || !stateSet.has(a) || !stateSet.has(b)) return
        adj.get(a)!.add(b)
        adj.get(b)!.add(a)
    }

    for (const s of activeStates) {
        for (const r of s.initReads) link(s.name, r)
    }

    const behaviorStates = propagateBehaviorStates(unit, stateSet)
    for (let i = 0; i < unit.behaviors.length; i++) {
        if (unit.behaviors[i].isCleanupOnly) continue
        const touched = [...behaviorStates[i]]
        for (let a = 0; a < touched.length; a++) {
            for (let b = a + 1; b < touched.length; b++) link(touched[a], touched[b])
        }
    }

    const visited = new Set<string>()
    const clusters: ReactClusterAnatomy[] = []
    for (const s of activeStates) {
        if (visited.has(s.name)) continue
        const compStates = bfsComponentStates(s.name, adj, visited)
        const compSet = new Set(compStates)
        const compBehaviors = unit.behaviors.filter(
            (b, i) => !b.isCleanupOnly && [...behaviorStates[i]].some(st => compSet.has(st)),
        )
        const hasSubstantialBehavior = compBehaviors.some(
            b => ((b.kind === 'effect' || b.kind === 'layoutEffect') && b.bodyLines >= 6)
                || (b.kind === 'handler' && b.bodyLines >= 8)
                || b.bodyLines >= 10,
        )
        const hasInlinedDomainHook = compStates.some(st => st.startsWith('hook:'))
        clusters.push({
            states: compStates,
            behaviors: compBehaviors
                .filter(b => b.kind === 'effect' || b.kind === 'layoutEffect' || b.kind === 'handler' || b.kind === 'hook')
                .map(b => b.name),
            substantive: compStates.length >= 2 || hasInlinedDomainHook || hasSubstantialBehavior,
        })
    }

    clusters.sort((a, b) => Number(b.substantive) - Number(a.substantive) || b.states.length - a.states.length || a.states[0].localeCompare(b.states[0]))
    return { lcom4: clusters.filter(c => c.substantive).length, clusters }
}

export function detectEffectCycles(file: string, unit: ReactUnitFacts): ReactEffectCycle[] {
    const effects = unit.behaviors.filter(b => b.kind === 'effect' || b.kind === 'layoutEffect')
    if (effects.length < 2) return []

    const stateNames = new Set(unit.states.filter(s => s.kind !== 'ref').map(s => s.name))
    const effAdj = new Map<number, { to: number, via: string }[]>()
    for (let i = 0; i < effects.length; i++) effAdj.set(i, [])

    for (let i = 0; i < effects.length; i++) {
        const written = effects[i].writes.filter(w => stateNames.has(w))
        if (written.length === 0) continue
        for (let j = 0; j < effects.length; j++) {
            if (i === j) continue
            const triggers = effects[j].deps ?? effects[j].reads
            for (const st of written) {
                if (triggers.includes(st)) effAdj.get(i)!.push({ to: j, via: st })
            }
        }
    }

    let idx = 0
    const indices = new Map<number, number>()
    const low = new Map<number, number>()
    const onStack = new Set<number>()
    const stack: number[] = []
    const out: ReactEffectCycle[] = []

    const strongConnect = (v: number) => {
        indices.set(v, idx)
        low.set(v, idx)
        idx++
        stack.push(v)
        onStack.add(v)
        for (const edge of effAdj.get(v) ?? []) {
            if (!indices.has(edge.to)) {
                strongConnect(edge.to)
                low.set(v, Math.min(low.get(v)!, low.get(edge.to)!))
            }
            else if (onStack.has(edge.to)) {
                low.set(v, Math.min(low.get(v)!, indices.get(edge.to)!))
            }
        }
        if (low.get(v) !== indices.get(v)) return
        const scc: number[] = []
        while (true) {
            const w = stack.pop()!
            onStack.delete(w)
            scc.push(w)
            if (w === v) break
        }
        if (scc.length < 2) return
        const sccSet = new Set(scc)
        const viaStates = new Set<string>()
        for (const u of scc) {
            for (const e of effAdj.get(u) ?? []) {
                if (sccSet.has(e.to)) viaStates.add(e.via)
            }
        }
        const effInfos = scc.map(i => ({ name: effects[i].name, line: effects[i].line })).sort((a, b) => a.line - b.line)
        out.push({
            file,
            component: unit.name,
            line: effInfos[0].line,
            effects: effInfos,
            states: [...viaStates].sort(),
            fix: `Break the effect feedback cycle (${effInfos.map(e => e.name).join(' <-> ')}) over [${[...viaStates].join(', ')}] by deriving state during render or consolidating transitions into an event handler/reducer.`,
        })
    }

    for (let i = 0; i < effects.length; i++) {
        if (!indices.has(i)) strongConnect(i)
    }
    return out
}

export function detectDerivedStateEffects(file: string, unit: ReactUnitFacts): ReactDerivedStateEffect[] {
    const stateSet = new Set(unit.states.filter(s => s.kind === 'state' || s.kind === 'reducer').map(s => s.name))
    const stateDerived = new Set(stateSet)
    for (let iter = 0; iter < 8; iter++) {
        let changed = false
        for (const b of unit.behaviors) {
            if (b.kind !== 'memo' || !b.reads.some(r => stateDerived.has(r))) continue
            for (const bn of b.bindingNames) {
                if (!stateDerived.has(bn)) {
                    stateDerived.add(bn)
                    changed = true
                }
            }
        }
        if (!changed) break
    }
    const out: ReactDerivedStateEffect[] = []
    for (const b of unit.behaviors) {
        if ((b.kind !== 'effect' && b.kind !== 'layoutEffect') || b.hasExternalIO || b.isCleanupOnly) continue
        if (!b.deps || b.deps.length === 0) continue
        const writtenStates = b.syncWrites.filter(w => stateSet.has(w))
        if (writtenStates.length === 0) continue
        const writtenSet = new Set(writtenStates)
        const hasLocalStateSource = b.deps.some(d => stateDerived.has(d) && !writtenSet.has(d))
            || b.reads.some(r => stateDerived.has(r) && !writtenSet.has(r))
        if (!hasLocalStateSource) continue
        out.push({
            file,
            component: unit.name,
            effectName: b.name,
            line: b.line,
            deps: b.deps,
            writtenStates,
            fix: `Replace synchronous setState [${writtenStates.join(', ')}] inside ${b.name} (deps: [${b.deps.join(', ')}]) with render-time derivation (useMemo) or event-driven update.`,
        })
    }
    return out
}

export function detectStateMultiWriters(
    file: string,
    unit: ReactUnitFacts,
    limit: number,
): ReactStateMultiWriter[] {
    const out: ReactStateMultiWriter[] = []
    for (const s of unit.states) {
        if (s.kind !== 'state' && s.kind !== 'atom') continue
        const writers = new Set<string>()
        for (const b of unit.behaviors) {
            if (b.writes.includes(s.name)) writers.add(`${b.name}@${b.line}`)
        }
        for (const jw of unit.jsxWrites) {
            if (jw.state === s.name) writers.add(`jsx:${jw.attr}@${jw.line}`)
        }
        if (writers.size > limit) {
            out.push({
                file,
                component: unit.name,
                state: s.name,
                setter: s.setter,
                line: s.line,
                writerCount: writers.size,
                writers: [...writers].sort(),
                fix: `Consolidate ${writers.size} scattered writers of '${s.name}' (${s.setter ?? s.name}) in ${unit.name} into useReducer or a single transition handler.`,
            })
        }
    }
    return out
}

export interface ReactGraphFileInput {
    file: string
    facts: ReactGraphFileFacts
}

export interface ReactGraphAnalyzeOptions {
    componentLcom4Limit?: number
    stateWritersLimit?: number
}

function buildStoreHookStats(files: readonly ReactGraphFileInput[]): Map<string, { withInlineSel: number, withSel: number, withoutSel: number }> {
    const hookStats = new Map<string, { withInlineSel: number, withSel: number, withoutSel: number }>()
    for (const { facts } of files) {
        for (const unit of facts.units) {
            for (const sub of unit.subscriptions) {
                if (sub.hookName === 'useContext' || (sub.library && NON_STORE_SELECTOR_LIBRARIES.has(sub.library))) continue
                let st = hookStats.get(sub.hookName)
                if (!st) {
                    st = { withInlineSel: 0, withSel: 0, withoutSel: 0 }
                    hookStats.set(sub.hookName, st)
                }
                if (sub.hasInlineSelector) st.withInlineSel++
                if (sub.hasSelector) st.withSel++
                else st.withoutSel++
            }
        }
    }
    return hookStats
}

interface DomainHookMeta {
    name: string
    activeStates: number
    effects: number
}

function resolveStoreShallowMap(files: readonly ReactGraphFileInput[]): {
    storeHooks: Set<string>
    shallowMap: Map<string, boolean>
} {
    const decls = new Map<string, ReactStoreHookDecl>()
    for (const { facts } of files) {
        for (const h of facts.storeHooks ?? []) decls.set(h.name, h)
    }
    const isStore = new Map<string, boolean>()
    const isShallow = new Map<string, boolean>()
    for (const [name, d] of decls) {
        isStore.set(name, d.isStoreHook)
        isShallow.set(name, d.usesShallow)
    }
    for (let iter = 0; iter < 6; iter++) {
        let changed = false
        for (const [name, d] of decls) {
            for (const target of d.delegatesTo) {
                if (isStore.get(target) && !isStore.get(name)) {
                    isStore.set(name, true)
                    changed = true
                }
                if (isShallow.get(target) && !isShallow.get(name)) {
                    isShallow.set(name, true)
                    changed = true
                }
            }
        }
        if (!changed) break
    }
    const storeHooks = new Set<string>()
    const shallowMap = new Map<string, boolean>()
    for (const [name, s] of isStore) {
        if (!s) continue
        storeHooks.add(name)
        shallowMap.set(name, Boolean(isShallow.get(name)))
    }
    return { storeHooks, shallowMap }
}

function buildDomainHooksMap(
    files: readonly ReactGraphFileInput[],
    storeHooks: ReadonlySet<string>,
): Map<string, DomainHookMeta> {
    const out = new Map<string, DomainHookMeta>()
    for (const { facts } of files) {
        for (const unit of facts.units) {
            if (unit.kind !== 'hook' || storeHooks.has(unit.name)) continue
            const activeStates = unit.states.filter(s => !s.isDomRef).length
            const effects = unit.behaviors.filter(b => (b.kind === 'effect' || b.kind === 'layoutEffect') && !b.isCleanupOnly).length
            if (activeStates >= 2 || (activeStates >= 1 && effects >= 1)) {
                out.set(unit.name, { name: unit.name, activeStates, effects })
            }
        }
    }
    return out
}

function buildEffectiveFiberUnit(
    unit: ReactUnitFacts,
    domainHooks: ReadonlyMap<string, DomainHookMeta>,
): { effectiveUnit: ReactUnitFacts, inlinedHooks: string[], extraStateCount: number } {
    if (unit.kind !== 'component' || domainHooks.size === 0) {
        return { effectiveUnit: unit, inlinedHooks: [], extraStateCount: 0 }
    }
    const addedStates: ReactStateNode[] = []
    const inlinedHooks: string[] = []
    const seen = new Set<string>()
    let extraStateCount = 0
    for (const sub of unit.subscriptions) {
        const meta = domainHooks.get(sub.hookName)
        if (!meta || seen.has(sub.hookName)) continue
        seen.add(sub.hookName)
        inlinedHooks.push(sub.hookName)
        extraStateCount += meta.activeStates
        addedStates.push({
            name: `hook:${sub.hookName}`,
            kind: 'state',
            isDomRef: false,
            line: sub.line,
            initReads: sub.bindingNames,
        })
    }
    if (addedStates.length === 0) return { effectiveUnit: unit, inlinedHooks: [], extraStateCount: 0 }
    // Link each inlined domain hook to behaviors referencing its bindings
    const hookBehaviors: ReactBehaviorNode[] = unit.behaviors.map((b) => {
        if (b.kind !== 'hook') return b
        const matched = inlinedHooks.find(h => b.name.includes(`(${h})`) || b.name.startsWith(`${h}@`))
        if (!matched) return b
        const synthetic = `hook:${matched}`
        return {
            ...b,
            reads: b.reads.includes(synthetic) ? b.reads : [...b.reads, synthetic],
            writes: b.writes.includes(synthetic) ? b.writes : [...b.writes, synthetic],
        }
    })
    return {
        effectiveUnit: {
            ...unit,
            states: [...unit.states, ...addedStates],
            behaviors: hookBehaviors,
        },
        inlinedHooks,
        extraStateCount,
    }
}

export function detectEffectWaterfalls(unit: ReactUnitFacts): ReactEffectWaterfall[] {
    const effects = unit.behaviors.filter(b => (b.kind === 'effect' || b.kind === 'layoutEffect') && !b.isCleanupOnly)
    if (effects.length < 2) return []
    const stateNames = new Set(unit.states.filter(s => s.kind !== 'ref').map(s => s.name))
    const out: ReactEffectWaterfall[] = []
    const seen = new Set<string>()
    for (let i = 0; i < effects.length; i++) {
        const a = effects[i]
        const written = a.writes.filter(w => stateNames.has(w))
        if (written.length === 0) continue
        for (let j = 0; j < effects.length; j++) {
            if (i === j) continue
            const b = effects[j]
            if (!b.deps || b.writes.filter(w => stateNames.has(w)).length === 0) continue
            for (const st of written) {
                if (!b.deps.includes(st)) continue
                // Skip self-reset timers like flash -> setTimeout(() => setFlash(null))
                if (b.writes.every(w => w === st)) continue
                const key = `${a.line}->${b.line}:${st}`
                if (seen.has(key)) continue
                seen.add(key)
                out.push({ from: a.name, to: b.name, via: st, fromLine: a.line, toLine: b.line })
            }
        }
    }
    return out
}

function buildComponentTopologyMaps(files: readonly ReactGraphFileInput[]): {
    memoMap: Map<string, ReactMemoKind>
    renderSitesMap: Map<string, ReactJsxRenderSite[]>
} {
    const memoMap = new Map<string, ReactMemoKind>()
    const renderSitesMap = new Map<string, ReactJsxRenderSite[]>()
    for (const { facts } of files) {
        for (const u of facts.units) {
            if (u.kind !== 'component') continue
            memoMap.set(u.name, u.memoKind ?? 'none')
            renderSitesMap.set(u.name, u.renderSites ?? [])
        }
    }
    return { memoMap, renderSitesMap }
}

function computeRenderBlastRadius(
    rootComp: string,
    memoMap: ReadonlyMap<string, ReactMemoKind>,
    renderSitesMap: ReadonlyMap<string, ReactJsxRenderSite[]>,
): number {
    const visited = new Set<string>([rootComp])
    const queue: string[] = [rootComp]
    let blast = 0
    while (queue.length > 0) {
        const cur = queue.shift()!
        const sites = renderSitesMap.get(cur) ?? []
        for (const site of sites) {
            const target = site.target
            if (visited.has(target) || !memoMap.has(target)) continue
            const targetMemo = memoMap.get(target)!
            // Intact React.memo stops re-render propagation unless unstable props break the barrier
            const memoIntact = targetMemo === 'custom' || (targetMemo === 'shallow' && site.unstableProps.length === 0)
            if (memoIntact) continue
            visited.add(target)
            blast++
            queue.push(target)
        }
    }
    return blast
}

function collectWideSubscriptionsForUnit(
    file: string,
    unit: ReactUnitFacts,
    storeHooks: ReadonlySet<string>,
    hookStats: ReadonlyMap<string, { withInlineSel: number, withSel: number, withoutSel: number }>,
    out: ReactWideSubscription[],
): void {
    for (const sub of unit.subscriptions) {
        if (sub.hookName === 'useContext' || (sub.library && NON_STORE_SELECTOR_LIBRARIES.has(sub.library))) continue
        if (sub.hasSelector && !sub.isIdentitySelector) continue
        const st = hookStats.get(sub.hookName)
        const isKnownStoreHook = sub.library === 'redux'
            || storeHooks.has(sub.hookName)
            || (sub.hookName === 'useStore' ? (st?.withInlineSel ?? 0) >= 1 : (st?.withInlineSel ?? 0) >= 3)
        if (sub.isIdentitySelector && isKnownStoreHook) {
            out.push({
                file,
                component: unit.name,
                hookName: sub.hookName,
                line: sub.line,
                selectorCallSites: st?.withSel ?? 0,
                fix: `Replace identity selector ${sub.hookName}(s => s) in ${unit.name} with narrow field selectors to avoid re-rendering on every store update.`,
            })
            continue
        }
        if (st && isKnownStoreHook && (st.withSel + st.withoutSel) > 0 && st.withSel / (st.withSel + st.withoutSel) >= 0.75) {
            out.push({
                file,
                component: unit.name,
                hookName: sub.hookName,
                line: sub.line,
                selectorCallSites: st.withSel,
                fix: `Pass a selector to ${sub.hookName}(s => ...) in ${unit.name} to avoid subscribing to the entire store (${st.withSel} other call sites use selectors).`,
            })
        }
    }
}

export function analyzeReactGraph(
    files: readonly ReactGraphFileInput[],
    opts: ReactGraphAnalyzeOptions = {},
): ReactGraphReport {
    const lcom4Limit = opts.componentLcom4Limit ?? REACT_COMPONENT_LCOM4_LIMIT
    const writersLimit = opts.stateWritersLimit ?? REACT_STATE_WRITERS_LIMIT

    let componentsAnalyzed = 0
    let hooksAnalyzed = 0
    const componentSplits: ReactComponentSplit[] = []
    const effectCycles: ReactEffectCycle[] = []
    const derivedStateEffects: ReactDerivedStateEffect[] = []
    const stateMultiWriters: ReactStateMultiWriter[] = []
    const wideSubscriptions: ReactWideSubscription[] = []
    const anatomies: ReactComponentAnatomy[] = []

    const hookStats = buildStoreHookStats(files)
    const { storeHooks, shallowMap } = resolveStoreShallowMap(files)
    const domainHooks = buildDomainHooksMap(files, storeHooks)
    const { memoMap, renderSitesMap } = buildComponentTopologyMaps(files)

    for (const { file, facts } of files) {
        for (const unit of facts.units) {
            if (unit.kind === 'component') componentsAnalyzed++
            else hooksAnalyzed++

            const { effectiveUnit, inlinedHooks, extraStateCount } = buildEffectiveFiberUnit(unit, domainHooks)
            const { lcom4, clusters } = computeComponentClusters(effectiveUnit)
            const effectWaterfalls = detectEffectWaterfalls(unit)
            const renderBlastRadius = unit.kind === 'component'
                ? computeRenderBlastRadius(unit.name, memoMap, renderSitesMap)
                : 0

            if (unit.states.length > 0 || unit.subscriptions.length > 0 || unit.behaviors.length > 0) {
                anatomies.push({
                    file,
                    name: unit.name,
                    kind: unit.kind,
                    memoKind: unit.memoKind,
                    line: unit.line,
                    props: unit.props,
                    states: unit.states,
                    subscriptions: unit.subscriptions,
                    behaviors: unit.behaviors,
                    renderedChildren: unit.renderedChildren,
                    lcom4,
                    clusters,
                    inlinedHooks: inlinedHooks.length > 0 ? inlinedHooks : undefined,
                    effectWaterfalls: effectWaterfalls.length > 0 ? effectWaterfalls : undefined,
                    renderBlastRadius,
                })
            }

            const ownActiveStates = unit.states.filter(s => !s.isDomRef).length
            const totalEffectiveStates = ownActiveStates + extraStateCount
            if (unit.kind === 'component' && totalEffectiveStates >= 5 && lcom4 > lcom4Limit) {
                const subClusters = clusters.filter(c => c.substantive)
                const hasHookCluster = subClusters.some(c => c.states.some(s => s.startsWith('hook:')))
                componentSplits.push({
                    file,
                    component: unit.name,
                    line: unit.line,
                    lcom4,
                    totalStates: totalEffectiveStates,
                    clusters: subClusters,
                    fix: hasHookCluster
                        ? `Split ${subClusters.length} independent Fiber state domains in ${unit.name} into separate child components (remember: custom hooks share the parent Fiber and do not isolate re-renders).`
                        : `Split ${subClusters.length} independent state/effect domains in ${unit.name} into focused child components (to isolate Fiber re-renders) or store slices.`,
                })
            }

            effectCycles.push(...detectEffectCycles(file, unit))
            derivedStateEffects.push(...detectDerivedStateEffects(file, unit))
            stateMultiWriters.push(...detectStateMultiWriters(file, unit, writersLimit))
            collectWideSubscriptionsForUnit(file, unit, storeHooks, hookStats, wideSubscriptions)
        }
    }

    componentSplits.sort((a, b) => b.lcom4 - a.lcom4 || b.totalStates - a.totalStates || a.file.localeCompare(b.file))
    effectCycles.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    derivedStateEffects.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    stateMultiWriters.sort((a, b) => b.writerCount - a.writerCount || a.file.localeCompare(b.file))
    wideSubscriptions.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)

    return {
        componentsAnalyzed,
        hooksAnalyzed,
        componentSplits,
        effectCycles,
        derivedStateEffects,
        stateMultiWriters,
        wideSubscriptions,
        anatomies,
        storeShallowMap: Object.fromEntries(shallowMap),
    }
}
