// Frontend Grandmaster Diagnostics Engine.
//
// Builds on the unified React Fiber IR (`reactGraph.ts`) plus browser/DOM/bundler
// static facts to diagnose four zero-FP frontend architectural families:
//   1. renderBugs:    nestedComponentDef, unguardedRenderSetState, directStateMutation, statefulIndexKey
//   2. memoLeaks:     brokenMemoBoundary (cross-file), unstableContextValue, unstableSelector (shallow-aware)
//   3. effectHazards: asyncEffectNoCancel, effectMissingCleanup
//   4. perfBugs:      layoutThrashing, highFreqStateBomb, blobUrlLeak, nestedInteractiveHtml, brokenCodeSplit
import ts from 'typescript'
import { lineOfPos, unwrapExpr } from './astUtils'
import type {
    AtomEffectHazardKind,
    AtomMemoLeakKind,
    AtomPerfBugKind,
    AtomRenderBugKind,
} from './ecosystemAtoms'
import type {
    MobxReduxEffectHazardKind,
    MobxReduxMemoLeakKind,
    MobxReduxPerfBugKind,
    MobxReduxRenderBugKind,
} from './ecosystemMobxRedux'
import type {
    NextRscEffectHazardKind,
    NextRscMemoLeakKind,
    NextRscPerfBugKind,
    NextRscRenderBugKind,
} from './ecosystemNextRsc'
import type {
    QueryEffectHazardKind,
    QueryMemoLeakKind,
    QueryPerfBugKind,
    QueryRenderBugKind,
} from './ecosystemQuery'
import type {
    ReactGraphFileInput,
    ReactMemoKind,
    ReactUnitFacts,
} from './reactGraph'

const FORCED_LAYOUT_READS = new Set([
    'getBoundingClientRect', 'getClientRects', 'getComputedStyle',
    'offsetWidth', 'offsetHeight', 'offsetTop', 'offsetLeft',
    'clientWidth', 'clientHeight', 'scrollWidth', 'scrollHeight',
])
const HIGH_FREQ_JSX_EVENTS = new Set([
    'onMouseMove', 'onPointerMove', 'onScroll', 'onWheel', 'onTouchMove',
])
const CONTINUOUS_EVENT_PROPS = new Set([
    'clientX', 'clientY', 'pageX', 'pageY', 'screenX', 'screenY',
    'offsetX', 'offsetY', 'movementX', 'movementY',
    'scrollTop', 'scrollLeft', 'deltaX', 'deltaY', 'deltaZ',
])
const INTERACTIVE_HTML_TAGS = new Set(['button', 'a'])
const NESTED_FORBIDDEN_IN_BUTTON = new Set(['button', 'a', 'input', 'select', 'textarea'])
const NESTED_FORBIDDEN_IN_LINK = new Set(['button', 'a'])
const SUPPRESSION_COMMENT_RE = /\barchray-ok:/i
const HOOK_NAME_RE = /^use[A-Z]/
const NON_STORE_HOOKS = new Set([
    // React built-in hooks
    'useState', 'useMemo', 'useCallback', 'useEffect', 'useLayoutEffect', 'useRef', 'useReducer',
    'useImperativeHandle', 'useDebugValue', 'useTransition', 'useDeferredValue', 'useId',
    'useSyncExternalStore', 'useInsertionEffect', 'useOptimistic', 'useActionState',
    'useFormStatus', 'useContext',
    // Common non-store utility / UI / query / form / animation hooks
    'useEvent', 'useEventCallback', 'useDebounce', 'useDebouncedCallback', 'useThrottle', 'useThrottledCallback',
    'useHotkeys', 'useKey', 'useKeyDown', 'useKeyPress', 'useShortcut',
    'useDrag', 'useDrop', 'useVirtualizer', 'useQuery', 'useMutation', 'useInfiniteQuery', 'useSuspenseQuery',
    'useForm', 'useField', 'useController', 'useWatch',
    'useSpring', 'useMotionValue', 'useTransform', 'useAnimationFrame',
    'useResizeObserver', 'useIntersectionObserver', 'useMediaQuery',
    'useLocalStorage', 'useSessionStorage', 'usePrevious', 'useLatest',
    'useInterval', 'useTimeout', 'useRaf', 'useClickOutside', 'useOnClickOutside',
    'useFocusTrap', 'useFloating', 'useInteractions', 'useHover', 'useClick',
    'useDismiss', 'useRole', 'useListNavigation', 'useTypeahead', 'useShallow',
])
const FRESH_ARRAY_METHODS = new Set([
    'filter', 'map', 'slice', 'concat', 'flat', 'flatMap', 'toSorted', 'toReversed',
])
const STRING_ONLY_METHODS = new Set([
    'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'toLocaleLowerCase', 'toLocaleUpperCase',
    'join', 'replace', 'replaceAll', 'substring', 'substr', 'padStart', 'padEnd', 'repeat', 'normalize', 'toString',
])
const IN_PLACE_ARRAY_METHODS = new Set(['sort', 'reverse'])
const IMMUTABLE_VALUE_TYPE_NAMES = new Set([
    'Dayjs', 'Moment', 'DateTime', 'Decimal', 'Big', 'BigNumber',
    'PlainDate', 'PlainDateTime', 'PlainTime', 'ZonedDateTime', 'Instant', 'Duration',
])
const IMMUTABLE_VALUE_FACTORY_CALLEES = new Set([
    'dayjs', 'moment', 'Decimal', 'Big', 'BigNumber',
])
const IMMUTABLE_VALUE_FACTORY_OWNERS = new Set([
    'dayjs', 'moment', 'DateTime', 'Decimal', 'Big', 'BigNumber', 'Temporal',
])
const IMMUTABLE_VALUE_CONSTRUCTORS = new Set([
    'Decimal', 'Big', 'BigNumber',
])
const IMMUTABLE_VALUE_SAFE_METHODS = new Set(['add', 'subtract', 'set'])

export interface LayoutThrashSite {
    line: number
    reads: string[]
    writes: string[]
}

export interface HighFreqStateBombSite {
    line: number
    eventName: string
    setter: string
    reason: string
}

export interface BlobUrlLeakSite {
    line: number
}

export interface NestedInteractiveSite {
    line: number
    outerTag: string
    innerTag: string
}

export interface DynamicImportSite {
    specifier: string
    line: number
}

export interface UnstableStoreSelectorSite {
    line: number
    component: string
    hookName: string
    reason: string
    isDirectUseStore: boolean
}

export interface UncleanedAsyncEffectSite {
    line: number
    component: string
    effectName: 'useEffect' | 'useLayoutEffect'
    deps: string[]
    setters: string[]
}

export interface SafeStateMutationSite {
    state: string
    op: string
    line: number
}

export interface FrontendFileFacts {
    isSpaEntry: boolean
    layoutThrashes: LayoutThrashSite[]
    highFreqStateBombs: HighFreqStateBombSite[]
    blobUrlLeaks: BlobUrlLeakSite[]
    nestedInteractive: NestedInteractiveSite[]
    dynamicImports: DynamicImportSite[]
    unstableStoreSelectors?: UnstableStoreSelectorSite[]
    uncleanedAsyncEffects?: UncleanedAsyncEffectSite[]
    safeStateMutations?: SafeStateMutationSite[]
    suppressedLines?: number[]
}

export const EMPTY_FRONTEND_FILE_FACTS: FrontendFileFacts = {
    isSpaEntry: false,
    layoutThrashes: [],
    highFreqStateBombs: [],
    blobUrlLeaks: [],
    nestedInteractive: [],
    dynamicImports: [],
    unstableStoreSelectors: [],
    uncleanedAsyncEffects: [],
    safeStateMutations: [],
    suppressedLines: [],
}

export type FrontendRenderBugKind =
    | 'nested-component-def'
    | 'unguarded-render-setstate'
    | 'direct-state-mutation'
    | 'stateful-index-key'
    | 'unstable-store-selector'
    | AtomRenderBugKind
    | QueryRenderBugKind
    | MobxReduxRenderBugKind
    | NextRscRenderBugKind

export interface FrontendRenderBug {
    kind: FrontendRenderBugKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type FrontendMemoLeakKind =
    | 'broken-memo-boundary'
    | 'unstable-context-value'
    | 'unstable-selector'
    | AtomMemoLeakKind
    | QueryMemoLeakKind
    | MobxReduxMemoLeakKind
    | NextRscMemoLeakKind

export interface FrontendMemoLeak {
    kind: FrontendMemoLeakKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type FrontendEffectHazardKind =
    | 'async-effect-no-cancel'
    | 'effect-missing-cleanup'
    | 'uncleaned-async-effect'
    | 'cross-library-state-cycle'
    | AtomEffectHazardKind
    | QueryEffectHazardKind
    | MobxReduxEffectHazardKind
    | NextRscEffectHazardKind

export interface FrontendEffectHazard {
    kind: FrontendEffectHazardKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type FrontendPerfBugKind =
    | 'layout-thrashing'
    | 'high-freq-state-bomb'
    | 'blob-url-leak'
    | 'nested-interactive-html'
    | 'broken-code-split'
    | AtomPerfBugKind
    | QueryPerfBugKind
    | MobxReduxPerfBugKind
    | NextRscPerfBugKind

export interface FrontendPerfBug {
    kind: FrontendPerfBugKind
    file: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export interface FrontendGrandmasterReport {
    renderBugs: FrontendRenderBug[]
    memoLeaks: FrontendMemoLeak[]
    effectHazards: FrontendEffectHazard[]
    perfBugs: FrontendPerfBug[]
    eagerEntryFiles: string[]
}

export const EMPTY_FRONTEND_REPORT: FrontendGrandmasterReport = {
    renderBugs: [],
    memoLeaks: [],
    effectHazards: [],
    perfBugs: [],
    eagerEntryFiles: [],
}

function isCreateElementCall(expr: ts.Expression): boolean {
    const inner = unwrapExpr(expr)
    if (!ts.isCallExpression(inner)) return false
    const callee = unwrapExpr(inner.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'createElement') return false
    const obj = unwrapExpr(callee.expression)
    if (ts.isIdentifier(obj)) {
        return obj.text === 'document' || obj.text === 'doc' || obj.text === 'ownerDocument'
    }
    if (ts.isPropertyAccessExpression(obj)) {
        return obj.name.text === 'document' || obj.name.text === 'ownerDocument'
    }
    return false
}

function isSpaEntryFile(rel: string, sf: ts.SourceFile): boolean {
    if (!rel.endsWith('.tsx') && !rel.endsWith('.jsx') && !rel.endsWith('.ts')) return false

    const scopes: Map<string, boolean>[] = [new Map()]

    const lookupCreateElement = (name: string): boolean => {
        for (let i = scopes.length - 1; i >= 0; i--) {
            const val = scopes[i].get(name)
            if (val !== undefined) return val
        }
        return false
    }

    const markAssigned = (name: string, isCreated: boolean) => {
        for (let i = scopes.length - 1; i >= 0; i--) {
            if (scopes[i].has(name)) {
                scopes[i].set(name, isCreated)
                return
            }
        }
        scopes[scopes.length - 1].set(name, isCreated)
    }

    const exprIsCreatedElement = (expr: ts.Expression): boolean => {
        const inner = unwrapExpr(expr)
        if (isCreateElementCall(inner)) return true
        if (ts.isIdentifier(inner)) return lookupCreateElement(inner.text)
        return false
    }

    let found = false

    const walk = (n: ts.Node) => {
        if (found || ts.isTypeNode(n)) return

        const pushesScope =
            ts.isBlock(n)
            || ts.isFunctionDeclaration(n)
            || ts.isFunctionExpression(n)
            || ts.isArrowFunction(n)
            || ts.isMethodDeclaration(n)
            || ts.isConstructorDeclaration(n)
            || ts.isModuleBlock(n)
            || ts.isCaseClause(n)
            || ts.isDefaultClause(n)

        if (pushesScope) {
            const scope = new Map<string, boolean>()
            if (ts.isFunctionLike(n)) {
                for (const p of n.parameters) {
                    if (ts.isIdentifier(p.name)) scope.set(p.name.text, false)
                }
            }
            scopes.push(scope)
        }

        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
            const isCreated = n.initializer ? exprIsCreatedElement(n.initializer) : false
            scopes[scopes.length - 1].set(n.name.text, isCreated)
        }
        else if (
            ts.isBinaryExpression(n)
            && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
            && ts.isIdentifier(n.left)
        ) {
            markAssigned(n.left.text, exprIsCreatedElement(n.right))
        }
        else if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            const isRootCall =
                (ts.isIdentifier(callee) && (callee.text === 'createRoot' || callee.text === 'hydrateRoot'))
                || (ts.isPropertyAccessExpression(callee) && (callee.name.text === 'createRoot' || callee.name.text === 'hydrateRoot'))
            if (isRootCall) {
                const containerArg = n.arguments[0]
                if (!containerArg || !exprIsCreatedElement(containerArg)) {
                    found = true
                    if (pushesScope) scopes.pop()
                    return
                }
            }
        }

        ts.forEachChild(n, walk)

        if (pushesScope) scopes.pop()
    }

    walk(sf)
    return found
}

const DETACHED_DOC_FACTORIES = new Set([
    'createElement',
    'createElementNS',
    'createDocumentFragment',
])

const SINGLE_ARG_DOM_MOUNTS = new Set([
    'appendChild',
    'insertBefore',
    'replaceChild',
])

const VARIADIC_DOM_MOUNTS = new Set([
    'append',
    'prepend',
    'replaceChildren',
    'after',
    'before',
    'replaceWith',
])

interface DetachedBinding {
    detached: boolean
    uninitialized?: boolean
    mountedInLoop?: boolean
}

function isDetachedDomFactoryCall(expr: ts.Expression): boolean {
    const inner = unwrapExpr(expr)
    if (!ts.isCallExpression(inner)) return false
    const callee = unwrapExpr(inner.expression)
    if (!ts.isPropertyAccessExpression(callee)) return false
    const method = callee.name.text
    if (method === 'cloneNode') return true
    if (!DETACHED_DOC_FACTORIES.has(method)) return false
    const obj = unwrapExpr(callee.expression)
    if (ts.isIdentifier(obj)) {
        return obj.text === 'document' || obj.text === 'doc' || obj.text === 'ownerDocument'
    }
    if (ts.isPropertyAccessExpression(obj)) {
        return obj.name.text === 'document' || obj.name.text === 'ownerDocument'
    }
    return false
}

function getMountedNodeArgs(call: ts.CallExpression): readonly ts.Expression[] | null {
    const callee = unwrapExpr(call.expression)
    if (!ts.isPropertyAccessExpression(callee)) return null
    const method = callee.name.text
    if (SINGLE_ARG_DOM_MOUNTS.has(method)) {
        return call.arguments.length >= 1 ? [call.arguments[0]] : null
    }
    if (VARIADIC_DOM_MOUNTS.has(method)) {
        return call.arguments.length >= 1 ? call.arguments : null
    }
    if (method === 'insertAdjacentElement') {
        return call.arguments.length >= 2 ? [call.arguments[1]] : null
    }
    return null
}

function pushesLexicalScope(n: ts.Node): boolean {
    return ts.isBlock(n)
        || ts.isFunctionLike(n)
        || ts.isForStatement(n)
        || ts.isForOfStatement(n)
        || ts.isForInStatement(n)
        || ts.isModuleBlock(n)
        || ts.isCaseClause(n)
        || ts.isDefaultClause(n)
        || ts.isCatchClause(n)
}

function lookupDetachedBinding(scopes: readonly Map<string, DetachedBinding>[], name: string): DetachedBinding | undefined {
    for (let i = scopes.length - 1; i >= 0; i--) {
        const b = scopes[i].get(name)
        if (b !== undefined) return b
    }
    return undefined
}

function exprIsDetachedNode(expr: ts.Expression, scopes: readonly Map<string, DetachedBinding>[]): boolean {
    if (isDetachedDomFactoryCall(expr)) return true
    const inner = unwrapExpr(expr)
    if (ts.isIdentifier(inner)) {
        return lookupDetachedBinding(scopes, inner.text)?.detached === true
    }
    return false
}

function bindVariableDeclInScope(decl: ts.VariableDeclaration, scopes: Map<string, DetachedBinding>[]): void {
    const cur = scopes[scopes.length - 1]
    const isLoopIterVar = ts.isVariableDeclarationList(decl.parent)
        && (ts.isForOfStatement(decl.parent.parent) || ts.isForInStatement(decl.parent.parent))
    if (ts.isIdentifier(decl.name)) {
        if (decl.initializer) {
            cur.set(decl.name.text, { detached: exprIsDetachedNode(decl.initializer, scopes), mountedInLoop: false })
        }
        else if (isLoopIterVar) {
            cur.set(decl.name.text, { detached: false, mountedInLoop: false })
        }
        else {
            cur.set(decl.name.text, { detached: false, uninitialized: true, mountedInLoop: false })
        }
    }
    else {
        const names: string[] = []
        collectBindingNames(decl.name, names)
        for (const nm of names) {
            cur.set(nm, { detached: false, mountedInLoop: false })
        }
    }
}

function scanLoopBodyForThrash(
    body: ts.Node,
    outerScopes: readonly Map<string, DetachedBinding>[],
): { reads: string[], writes: string[] } {
    const baseScopes: Map<string, DetachedBinding>[] = outerScopes.map((s) => {
        const copy = new Map<string, DetachedBinding>()
        for (const [k, v] of s) {
            copy.set(k, { detached: v.detached, uninitialized: v.uninitialized, mountedInLoop: false })
        }
        return copy
    })
    const scopeByNode = new Map<ts.Node, Map<string, DetachedBinding>>()

    // Pass 1: collect lexical detached bindings and detect live-DOM mounts inside this loop body.
    const pass1Scopes: Map<string, DetachedBinding>[] = [...baseScopes]
    const collectPass = (n: ts.Node) => {
        if (n !== body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))) return
        const push = pushesLexicalScope(n)
        if (push) {
            const scope = new Map<string, DetachedBinding>()
            scopeByNode.set(n, scope)
            pass1Scopes.push(scope)
        }
        if (ts.isVariableDeclaration(n)) {
            bindVariableDeclInScope(n, pass1Scopes)
        }
        else if (
            ts.isBinaryExpression(n)
            && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
            && ts.isIdentifier(n.left)
        ) {
            const b = lookupDetachedBinding(pass1Scopes, n.left.text)
            if (b) {
                if (exprIsDetachedNode(n.right, pass1Scopes)) {
                    if (b.uninitialized) {
                        b.detached = true
                        b.uninitialized = false
                    }
                }
                else {
                    b.detached = false
                    b.uninitialized = false
                }
            }
        }
        else if (ts.isCallExpression(n)) {
            const mountedArgs = getMountedNodeArgs(n)
            if (mountedArgs) {
                const callee = unwrapExpr(n.expression) as ts.PropertyAccessExpression
                const recv = unwrapExpr(callee.expression)
                const recvIsDetached = ts.isIdentifier(recv) && lookupDetachedBinding(pass1Scopes, recv.text)?.detached === true
                if (!recvIsDetached) {
                    for (const arg of mountedArgs) {
                        const a = unwrapExpr(arg)
                        if (ts.isIdentifier(a)) {
                            const b = lookupDetachedBinding(pass1Scopes, a.text)
                            if (b) b.mountedInLoop = true
                        }
                    }
                }
            }
        }
        ts.forEachChild(n, collectPass)
        if (push) pass1Scopes.pop()
    }
    collectPass(body)

    // Pass 2: collect layout reads and live-DOM style/class writes (ignoring detached targets).
    const reads = new Set<string>()
    const writes = new Set<string>()
    const pass2Scopes: Map<string, DetachedBinding>[] = [...baseScopes]
    const isDetachedTarget = (expr: ts.Expression): boolean => {
        const u = unwrapExpr(expr)
        if (!ts.isIdentifier(u)) return false
        const b = lookupDetachedBinding(pass2Scopes, u.text)
        return Boolean(b && b.detached && !b.mountedInLoop)
    }
    const scanPass = (n: ts.Node) => {
        if (n !== body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))) return
        const scope = scopeByNode.get(n)
        if (scope) pass2Scopes.push(scope)
        if (ts.isPropertyAccessExpression(n)) {
            const prop = n.name.text
            if (FORCED_LAYOUT_READS.has(prop)) {
                const isAssignLhs = ts.isBinaryExpression(n.parent)
                    && n.parent.left === n
                    && n.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
                if (!isAssignLhs) reads.add(prop)
            }
            if (!isDetachedTarget(n.expression)) {
                if (prop === 'style' && ts.isPropertyAccessExpression(n.parent)
                    && ts.isBinaryExpression(n.parent.parent)
                    && n.parent.parent.left === n.parent
                    && n.parent.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                    writes.add(`style.${n.parent.name.text}`)
                }
                if (prop === 'classList' && ts.isPropertyAccessExpression(n.parent)
                    && (n.parent.name.text === 'add' || n.parent.name.text === 'remove' || n.parent.name.text === 'toggle')) {
                    writes.add(`classList.${n.parent.name.text}`)
                }
                if (prop === 'setAttribute' && ts.isCallExpression(n.parent) && n.parent.arguments[0]
                    && ts.isStringLiteral(n.parent.arguments[0])
                    && (n.parent.arguments[0].text === 'style' || n.parent.arguments[0].text === 'class')) {
                    writes.add(`setAttribute(${n.parent.arguments[0].text})`)
                }
            }
        }
        else if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'getComputedStyle') {
            reads.add('getComputedStyle')
        }
        ts.forEachChild(n, scanPass)
        if (scope) pass2Scopes.pop()
    }
    scanPass(body)
    return { reads: [...reads].sort(), writes: [...writes].sort() }
}

function createDetachedParamScope(params: readonly ts.ParameterDeclaration[]): Map<string, DetachedBinding> {
    const scope = new Map<string, DetachedBinding>()
    for (const p of params) {
        const names: string[] = []
        collectBindingNames(p.name, names)
        for (const nm of names) scope.set(nm, { detached: false })
    }
    return scope
}

function updateDetachedBindingOnAssign(expr: ts.BinaryExpression, scopes: readonly Map<string, DetachedBinding>[]): void {
    if (expr.operatorToken.kind !== ts.SyntaxKind.EqualsToken || !ts.isIdentifier(expr.left)) return
    const b = lookupDetachedBinding(scopes, expr.left.text)
    if (!b) return
    if (exprIsDetachedNode(expr.right, scopes)) {
        if (b.uninitialized) {
            b.detached = true
            b.uninitialized = false
        }
        return
    }
    b.detached = false
    b.uninitialized = false
}

function markMountedDomArgs(call: ts.CallExpression, scopes: readonly Map<string, DetachedBinding>[], inLoop: boolean): void {
    const mountedArgs = getMountedNodeArgs(call)
    if (!mountedArgs) return
    const callee = unwrapExpr(call.expression) as ts.PropertyAccessExpression
    const recv = unwrapExpr(callee.expression)
    const recvIsDetached = ts.isIdentifier(recv) && lookupDetachedBinding(scopes, recv.text)?.detached === true
    if (recvIsDetached) return
    for (const arg of mountedArgs) {
        const a = unwrapExpr(arg)
        if (!ts.isIdentifier(a)) continue
        const b = lookupDetachedBinding(scopes, a.text)
        if (!b) continue
        if (inLoop) b.mountedInLoop = true
        else b.detached = false
    }
}

function extractThrashLoopTarget(
    n: ts.Node,
    scopes: Map<string, DetachedBinding>[],
): { body: ts.Node, cbParamScope: Map<string, DetachedBinding> | null } | null {
    if (ts.isForStatement(n) || ts.isForOfStatement(n) || ts.isForInStatement(n)) {
        if (n.initializer && ts.isVariableDeclarationList(n.initializer)) {
            for (const decl of n.initializer.declarations) {
                bindVariableDeclInScope(decl, scopes)
            }
        }
        return { body: n.statement, cbParamScope: null }
    }
    if (ts.isWhileStatement(n)) {
        return { body: n.statement, cbParamScope: null }
    }
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)
        && (n.expression.name.text === 'forEach' || n.expression.name.text === 'map')
        && n.arguments[0]) {
        const cb = unwrapExpr(n.arguments[0])
        if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
            return { body: cb.body, cbParamScope: createDetachedParamScope(cb.parameters) }
        }
    }
    return null
}

function extractLayoutThrashes(sf: ts.SourceFile, lineOf: (pos: number) => number): LayoutThrashSite[] {
    const out: LayoutThrashSite[] = []
    const scopes: Map<string, DetachedBinding>[] = [new Map()]

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return

        const push = pushesLexicalScope(n)
        if (push) {
            const scope = ts.isFunctionLike(n)
                ? createDetachedParamScope(n.parameters)
                : new Map<string, DetachedBinding>()
            scopes.push(scope)
        }

        if (ts.isVariableDeclaration(n)) {
            bindVariableDeclInScope(n, scopes)
        }
        else if (ts.isBinaryExpression(n)) {
            updateDetachedBindingOnAssign(n, scopes)
        }
        else if (ts.isCallExpression(n)) {
            markMountedDomArgs(n, scopes, false)
        }

        const loopTarget = extractThrashLoopTarget(n, scopes)
        if (loopTarget) {
            if (loopTarget.cbParamScope) scopes.push(loopTarget.cbParamScope)
            const { reads, writes } = scanLoopBodyForThrash(loopTarget.body, scopes)
            if (loopTarget.cbParamScope) scopes.pop()
            if (reads.length > 0 && writes.length > 0) {
                out.push({ line: lineOf(n.getStart(sf)), reads, writes })
            }
        }

        ts.forEachChild(n, walk)
        if (push) scopes.pop()
    }
    walk(sf)
    return out
}

function classifyHighFreqArg(arg: ts.Expression): string | null {
    const u = unwrapExpr(arg)
    if (ts.isObjectLiteralExpression(u)) return 'fresh object literal'
    if (ts.isArrayLiteralExpression(u)) return 'fresh array literal'
    // Direct continuous event coordinate or arithmetic on it (not quantized through a snapping helper like `stopAt(e.clientX)`)
    const findDirectProp = (n: ts.Node): string | null => {
        if (ts.isCallExpression(n)) return null
        if (ts.isPropertyAccessExpression(n) && CONTINUOUS_EVENT_PROPS.has(n.name.text)) {
            return `event.${n.name.text}`
        }
        let hit: string | null = null
        ts.forEachChild(n, (ch) => {
            if (!hit) hit = findDirectProp(ch)
        })
        return hit
    }
    return findDirectProp(u)
}

function extractHighFreqStateBombs(sf: ts.SourceFile, lineOf: (pos: number) => number): HighFreqStateBombSite[] {
    const out: HighFreqStateBombSite[] = []
    const walk = (n: ts.Node) => {
        if (ts.isJsxAttribute(n) && ts.isIdentifier(n.name) && HIGH_FREQ_JSX_EVENTS.has(n.name.text)
            && n.initializer && ts.isJsxExpression(n.initializer) && n.initializer.expression) {
            const expr = unwrapExpr(n.initializer.expression)
            if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
                const eventName = n.name.text
                let hasRaf = false
                const calls: { setter: string, reason: string, line: number }[] = []
                const scan = (x: ts.Node) => {
                    if (ts.isCallExpression(x)) {
                        const c = unwrapExpr(x.expression)
                        if (ts.isIdentifier(c)) {
                            if (c.text === 'requestAnimationFrame') hasRaf = true
                            else if (/^set[A-Z]/.test(c.text) && x.arguments[0]) {
                                const reason = classifyHighFreqArg(x.arguments[0])
                                if (reason) calls.push({ setter: c.text, reason, line: lineOf(x.getStart(sf)) })
                            }
                        }
                    }
                    ts.forEachChild(x, scan)
                }
                scan(expr.body)
                if (!hasRaf) {
                    for (const hit of calls) out.push({ eventName, ...hit })
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)
    return out
}

function extractBlobUrlLeaks(sf: ts.SourceFile, lineOf: (pos: number) => number): BlobUrlLeakSite[] {
    let hasRevoke = false
    const creates: number[] = []
    const walk = (n: ts.Node) => {
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
            const m = n.expression.name.text
            if (m === 'createObjectURL') creates.push(lineOf(n.getStart(sf)))
            else if (m === 'revokeObjectURL') hasRevoke = true
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)
    if (hasRevoke) return []
    return creates.map(line => ({ line }))
}

function extractNestedInteractive(sf: ts.SourceFile, lineOf: (pos: number) => number): NestedInteractiveSite[] {
    const out: NestedInteractiveSite[] = []
    const walk = (n: ts.Node, activeOuter: string | null) => {
        if (ts.isJsxAttribute(n)) {
            // Reset nesting inside render props / callback attributes
            ts.forEachChild(n, ch => walk(ch, null))
            return
        }
        if (ts.isJsxElement(n)) {
            const tag = ts.isIdentifier(n.openingElement.tagName) ? n.openingElement.tagName.text : ''
            if (activeOuter) {
                const forbidden = activeOuter === 'button' ? NESTED_FORBIDDEN_IN_BUTTON : NESTED_FORBIDDEN_IN_LINK
                if (forbidden.has(tag)) {
                    out.push({ line: lineOf(n.getStart(sf)), outerTag: activeOuter, innerTag: tag })
                }
            }
            const nextOuter = INTERACTIVE_HTML_TAGS.has(tag) ? tag : activeOuter
            for (const attr of n.openingElement.attributes.properties) walk(attr, null)
            for (const ch of n.children) walk(ch, nextOuter)
            return
        }
        if (ts.isJsxSelfClosingElement(n)) {
            const tag = ts.isIdentifier(n.tagName) ? n.tagName.text : ''
            if (activeOuter) {
                const forbidden = activeOuter === 'button' ? NESTED_FORBIDDEN_IN_BUTTON : NESTED_FORBIDDEN_IN_LINK
                if (forbidden.has(tag)) {
                    out.push({ line: lineOf(n.getStart(sf)), outerTag: activeOuter, innerTag: tag })
                }
            }
            return
        }
        ts.forEachChild(n, ch => walk(ch, activeOuter))
    }
    walk(sf, null)
    return out
}

function extractDynamicImports(sf: ts.SourceFile, lineOf: (pos: number) => number): DynamicImportSite[] {
    const out: DynamicImportSite[] = []
    const walk = (n: ts.Node) => {
        if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword
            && n.arguments[0] && ts.isStringLiteral(n.arguments[0])) {
            out.push({ specifier: n.arguments[0].text, line: lineOf(n.getStart(sf)) })
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)
    return out
}

function collectSuppressedLines(sf: ts.SourceFile): Set<number> {
    const suppressed = new Set<number>()
    if (!SUPPRESSION_COMMENT_RE.test(sf.text)) return suppressed
    const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, sf.text)
    while (true) {
        const tok = scanner.scan()
        if (tok === ts.SyntaxKind.EndOfFileToken) break
        if (tok === ts.SyntaxKind.SingleLineCommentTrivia || tok === ts.SyntaxKind.MultiLineCommentTrivia) {
            if (!SUPPRESSION_COMMENT_RE.test(scanner.getTokenText())) continue
            const startLine = lineOfPos(sf, scanner.getTokenPos())
            const endLine = lineOfPos(sf, scanner.getTextPos())
            for (let ln = startLine; ln <= endLine; ln++) suppressed.add(ln)
        }
    }
    return suppressed
}

function isSuppressedAtNode(
    sf: ts.SourceFile,
    node: ts.Node,
    suppressedLines: ReadonlySet<number>,
    lineOf: (pos: number) => number,
): boolean {
    if (suppressedLines.size === 0) return false
    const nodeLine = lineOf(node.getStart(sf))
    if (suppressedLines.has(nodeLine) || suppressedLines.has(nodeLine - 1)) return true
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (
            ts.isVariableStatement(cur)
            || ts.isExpressionStatement(cur)
            || ts.isReturnStatement(cur)
            || ts.isThrowStatement(cur)
        ) {
            const stmtLine = lineOf(cur.getStart(sf))
            return suppressedLines.has(stmtLine) || suppressedLines.has(stmtLine - 1)
        }
        if (
            ts.isBlock(cur)
            || ts.isFunctionLike(cur)
            || ts.isClassLike(cur)
        ) {
            break
        }
        cur = cur.parent
    }
    return false
}

function getNamedOwnerForFn(node: ts.Node): string | null {
    if (ts.isFunctionDeclaration(node) && node.name) return node.name.text
    if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
        if (ts.isFunctionExpression(node) && node.name) return node.name.text
        let cur: ts.Node | undefined = node.parent
        while (cur && (ts.isParenthesizedExpression(cur) || ts.isCallExpression(cur) || ts.isAsExpression(cur))) {
            if (ts.isCallExpression(cur)) {
                const callee = unwrapExpr(cur.expression)
                const cname = ts.isIdentifier(callee)
                    ? callee.text
                    : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
                if (cname !== 'memo' && cname !== 'forwardRef') break
            }
            cur = cur.parent
        }
        if (cur && ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) {
            return cur.name.text
        }
    }
    return null
}

function isDefinitelyStringExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u) || ts.isTemplateExpression(u)) {
        return true
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee) && callee.text === 'String') return true
        if (ts.isPropertyAccessExpression(callee) && STRING_ONLY_METHODS.has(callee.name.text)) return true
    }
    return false
}

function collectSelectorLocalBindings(body: ts.Block): Map<string, ts.Expression> {
    const bindings = new Map<string, ts.Expression>()
    const walk = (n: ts.Node) => {
        if (n !== body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            bindings.set(n.name.text, n.initializer)
        }
        ts.forEachChild(n, walk)
    }
    walk(body)
    return bindings
}

function findFreshReturnReason(
    expr: ts.Expression,
    localBindings: ReadonlyMap<string, ts.Expression>,
    visited: Set<string>,
): string | null {
    const u = unwrapExpr(expr)
    if (ts.isJsxElement(u) || ts.isJsxSelfClosingElement(u) || ts.isJsxFragment(u)) return null

    if (ts.isConditionalExpression(u)) {
        return findFreshReturnReason(u.whenTrue, localBindings, visited)
            ?? findFreshReturnReason(u.whenFalse, localBindings, visited)
    }
    if (ts.isBinaryExpression(u)) {
        const op = u.operatorToken.kind
        if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken) {
            return findFreshReturnReason(u.left, localBindings, visited)
                ?? findFreshReturnReason(u.right, localBindings, visited)
        }
        if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.CommaToken) {
            return findFreshReturnReason(u.right, localBindings, visited)
        }
        return null
    }
    if (ts.isArrayLiteralExpression(u)) return 'fresh array literal ([...])'
    if (ts.isObjectLiteralExpression(u)) return 'fresh object literal ({...})'
    if (ts.isNewExpression(u)) {
        const ctor = unwrapExpr(u.expression)
        if (ts.isIdentifier(ctor) && (ctor.text === 'Set' || ctor.text === 'Map')) {
            return `new ${ctor.text}(...)`
        }
        return null
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            const recv = unwrapExpr(callee.expression)
            const method = callee.name.text
            if (ts.isIdentifier(recv) && recv.text === 'Object'
                && (method === 'keys' || method === 'values' || method === 'entries')) {
                return `Object.${method}(...)`
            }
            if (ts.isIdentifier(recv) && recv.text === 'Array' && method === 'from') {
                return 'Array.from(...)'
            }
            if (FRESH_ARRAY_METHODS.has(method)) {
                if ((method === 'slice' || method === 'concat') && isDefinitelyStringExpr(recv)) {
                    return null
                }
                return `.${method}(...)`
            }
            if (IN_PLACE_ARRAY_METHODS.has(method)) {
                const inner = findFreshReturnReason(recv, localBindings, visited)
                if (inner) return `${inner}.${method}(...)`
            }
        }
        return null
    }
    if (ts.isIdentifier(u) && localBindings.has(u.text) && !visited.has(u.text)) {
        visited.add(u.text)
        const res = findFreshReturnReason(localBindings.get(u.text)!, localBindings, visited)
        visited.delete(u.text)
        return res
    }
    return null
}

function inspectUnstableSelectorFn(fn: ts.ArrowFunction | ts.FunctionExpression): string | null {
    if (fn.parameters.length !== 1) return null
    if (!ts.isBlock(fn.body)) {
        return findFreshReturnReason(fn.body, new Map(), new Set())
    }
    const localBindings = collectSelectorLocalBindings(fn.body)
    let reason: string | null = null
    const walk = (n: ts.Node) => {
        if (reason) return
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isReturnStatement(n) && n.expression) {
            reason = findFreshReturnReason(n.expression, localBindings, new Set())
            if (reason) return
        }
        ts.forEachChild(n, walk)
    }
    walk(fn.body)
    return reason
}

function extractUnstableStoreSelectors(
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
    suppressedLines: ReadonlySet<number>,
): UnstableStoreSelectorSite[] {
    const out: UnstableStoreSelectorSite[] = []

    const walk = (n: ts.Node, owner: string) => {
        const nextOwner = getNamedOwnerForFn(n) ?? owner
        if (ts.isCallExpression(n) && !isSuppressedAtNode(sf, n, suppressedLines, lineOf)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee)) {
                const hookName = callee.text
                if (HOOK_NAME_RE.test(hookName) && !NON_STORE_HOOKS.has(hookName)) {
                    const isDirectUseStore = hookName === 'useStore'
                    let selArg: ts.Expression | null = null
                    if (isDirectUseStore) {
                        // useStore(store, selector) — skip when a 3rd equalityFn arg is passed
                        if (n.arguments.length === 2) selArg = unwrapExpr(n.arguments[1])
                    }
                    else if (n.arguments.length === 1) {
                        // use<StoreName>(selector) — skip multi-arg calls (equalityFn or non-store utility hooks)
                        selArg = unwrapExpr(n.arguments[0])
                    }
                    if (selArg && (ts.isArrowFunction(selArg) || ts.isFunctionExpression(selArg))) {
                        const reason = inspectUnstableSelectorFn(selArg)
                        if (reason) {
                            out.push({
                                line: lineOf(n.getStart(sf)),
                                component: nextOwner,
                                hookName,
                                reason,
                                isDirectUseStore,
                            })
                        }
                    }
                }
            }
        }
        ts.forEachChild(n, ch => walk(ch, nextOwner))
    }

    walk(sf, '<module>')
    return out
}

function hookCallNameOf(call: ts.CallExpression): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return callee.text
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === 'React') {
        return callee.name.text
    }
    return null
}

function collectScopeStateSetters(scopeBody: ts.Node): Set<string> {
    const setters = new Set<string>()
    const walk = (n: ts.Node) => {
        if (n !== scopeBody && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isVariableDeclaration(n) && ts.isArrayBindingPattern(n.name) && n.initializer) {
            const init = unwrapExpr(n.initializer)
            if (ts.isCallExpression(init)) {
                const cname = hookCallNameOf(init)
                if (cname === 'useState' || cname === 'useReducer') {
                    const el1 = n.name.elements[1]
                    if (el1 && !ts.isOmittedExpression(el1) && ts.isIdentifier(el1.name)) {
                        setters.add(el1.name.text)
                    }
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(scopeBody)
    return setters
}

function effectHasCleanupReturn(cb: ts.ArrowFunction | ts.FunctionExpression): boolean {
    if (!ts.isBlock(cb.body)) {
        const u = unwrapExpr(cb.body)
        if (ts.isVoidExpression(u)) return false
        if (ts.isIdentifier(u) && u.text === 'undefined') return false
        return true
    }
    let hasCleanup = false
    const walk = (n: ts.Node) => {
        if (hasCleanup) return
        if (n !== cb.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isReturnStatement(n) && n.expression) {
            const u = unwrapExpr(n.expression)
            if (!ts.isVoidExpression(u) && !(ts.isIdentifier(u) && u.text === 'undefined')) {
                hasCleanup = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(cb.body)
    return hasCleanup
}

function containsAbortController(node: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found || ts.isTypeNode(n)) return
        if (ts.isNewExpression(n)) {
            const ctor = unwrapExpr(n.expression)
            if (ts.isIdentifier(ctor) && ctor.text === 'AbortController') {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    return found
}

function collectSyncGuardsInEffect(cbBody: ts.Node): { writtenRefs: Set<string>, writtenExternalCounters: Set<string> } {
    const localDecls = new Set<string>()
    const writtenRefs = new Set<string>()
    const writtenExternalCounters = new Set<string>()

    const recordWriteTarget = (target: ts.Expression) => {
        const u = unwrapExpr(target)
        if (ts.isPropertyAccessExpression(u) && u.name.text === 'current' && ts.isIdentifier(u.expression)) {
            writtenRefs.add(u.expression.text)
        }
        else if (ts.isIdentifier(u) && !localDecls.has(u.text)) {
            writtenExternalCounters.add(u.text)
        }
    }

    const walkDecls = (n: ts.Node) => {
        if (n !== cbBody && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) localDecls.add(n.name.text)
        ts.forEachChild(n, walkDecls)
    }
    walkDecls(cbBody)

    const walkWrites = (n: ts.Node) => {
        if (n !== cbBody && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isBinaryExpression(n)) {
            const op = n.operatorToken.kind
            if (op === ts.SyntaxKind.EqualsToken || op === ts.SyntaxKind.PlusEqualsToken || op === ts.SyntaxKind.MinusEqualsToken) {
                recordWriteTarget(n.left)
            }
        }
        else if (
            (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
            && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
        ) {
            recordWriteTarget(n.operand)
        }
        ts.forEachChild(n, walkWrites)
    }
    walkWrites(cbBody)

    return { writtenRefs, writtenExternalCounters }
}

function exprReadsRefOrCounter(
    expr: ts.Node,
    writtenRefs: ReadonlySet<string>,
    writtenExternalCounters: ReadonlySet<string>,
    anyRefCurrent: boolean,
): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found || ts.isTypeNode(n)) return
        if (ts.isPropertyAccessExpression(n) && n.name.text === 'current' && ts.isIdentifier(n.expression)) {
            if (anyRefCurrent || writtenRefs.has(n.expression.text)) {
                found = true
                return
            }
        }
        if (ts.isIdentifier(n) && writtenExternalCounters.has(n.text)) {
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function stmtAlwaysExits(stmt: ts.Statement): boolean {
    if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true
    if (ts.isBlock(stmt)) {
        return stmt.statements.some(s => ts.isReturnStatement(s) || ts.isThrowStatement(s))
    }
    return false
}

function hasGuardConditionInAsyncBody(
    asyncBody: ts.Node,
    writtenRefs: ReadonlySet<string>,
    writtenExternalCounters: ReadonlySet<string>,
): boolean {
    let guarded = false
    const walk = (n: ts.Node) => {
        if (guarded || ts.isTypeNode(n)) return
        if (n !== asyncBody && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isIfStatement(n)) {
            if (exprReadsRefOrCounter(n.expression, writtenRefs, writtenExternalCounters, true)) {
                if (stmtAlwaysExits(n.thenStatement) || !n.elseStatement) {
                    guarded = true
                    return
                }
            }
        }
        else if (ts.isConditionalExpression(n)) {
            if (exprReadsRefOrCounter(n.condition, writtenRefs, writtenExternalCounters, true)) {
                guarded = true
                return
            }
        }
        else if (ts.isBinaryExpression(n)
            && (n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || n.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
            if (exprReadsRefOrCounter(n.left, writtenRefs, writtenExternalCounters, true)) {
                guarded = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(asyncBody)
    return guarded
}

function collectSettersCalledInNode(
    node: ts.Node,
    knownSetters: ReadonlySet<string>,
    out: Set<string>,
): void {
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && knownSetters.has(callee.text)) {
                out.add(callee.text)
            }
            else if (ts.isPropertyAccessExpression(callee)) {
                const m = callee.name.text
                if (m === 'then' || m === 'catch' || m === 'finally') {
                    for (const arg of n.arguments) {
                        const u = unwrapExpr(arg)
                        if (ts.isIdentifier(u) && knownSetters.has(u.text)) out.add(u.text)
                    }
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
}

function collectSettersAfterAwait(
    asyncFn: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration,
    knownSetters: ReadonlySet<string>,
    out: Set<string>,
): void {
    if (!asyncFn.body) return
    let seenAwait = false
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== asyncFn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isAwaitExpression(n)) {
            ts.forEachChild(n, walk)
            seenAwait = true
            return
        }
        if (ts.isCallExpression(n)) {
            // Evaluate arguments first so `setConfig(await load(cwd))` sets `seenAwait` before checking callee
            for (const arg of n.arguments) walk(arg)
            walk(n.expression)
            if (seenAwait) {
                const callee = unwrapExpr(n.expression)
                if (ts.isIdentifier(callee) && knownSetters.has(callee.text)) {
                    out.add(callee.text)
                }
            }
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(asyncFn.body)
}

function collectAsyncSettersInEffect(
    cb: ts.ArrowFunction | ts.FunctionExpression,
    knownSetters: ReadonlySet<string>,
    writtenRefs: ReadonlySet<string>,
    writtenExternalCounters: ReadonlySet<string>,
): string[] {
    const hitSetters = new Set<string>()
    const isAsyncNode = (n: ts.Node): boolean =>
        Boolean((n as ts.HasModifiers).modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword))

    // Handle `useEffect(async () => ...)` edge case
    if (isAsyncNode(cb)) {
        if (!hasGuardConditionInAsyncBody(cb.body, writtenRefs, writtenExternalCounters)) {
            collectSettersAfterAwait(cb, knownSetters, hitSetters)
        }
    }

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== cb.body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))) {
            if (isAsyncNode(n) && n.body) {
                if (!hasGuardConditionInAsyncBody(n.body, writtenRefs, writtenExternalCounters)) {
                    collectSettersAfterAwait(n, knownSetters, hitSetters)
                }
            }
        }
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const m = callee.name.text
                if (m === 'then' || m === 'catch' || m === 'finally') {
                    for (const arg of n.arguments) {
                        const u = unwrapExpr(arg)
                        if (ts.isIdentifier(u) && knownSetters.has(u.text)) {
                            hitSetters.add(u.text)
                        }
                        else if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
                            if (!hasGuardConditionInAsyncBody(u.body, writtenRefs, writtenExternalCounters)) {
                                collectSettersCalledInNode(u.body, knownSetters, hitSetters)
                            }
                        }
                    }
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(cb.body)
    return [...hitSetters].sort()
}

function collectDepLabels(depsArray: ts.ArrayLiteralExpression): string[] {
    const out: string[] = []
    for (const el of depsArray.elements) {
        if (ts.isOmittedExpression(el)) continue
        const text = el.getText().trim()
        if (text) out.push(text)
    }
    return out
}

function extractUncleanedAsyncEffects(
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
    suppressedLines: ReadonlySet<number>,
): UncleanedAsyncEffectSite[] {
    const out: UncleanedAsyncEffectSite[] = []

    const walk = (n: ts.Node, owner: string, activeSetters: ReadonlySet<string>) => {
        let nextOwner = owner
        let nextSetters = activeSetters

        if ((ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.body) {
            nextOwner = getNamedOwnerForFn(n) ?? owner
            const localSetters = collectScopeStateSetters(n.body)
            if (localSetters.size > 0) {
                nextSetters = new Set([...activeSetters, ...localSetters])
            }
        }

        if (ts.isCallExpression(n) && nextSetters.size > 0 && !isSuppressedAtNode(sf, n, suppressedLines, lineOf)) {
            const cname = hookCallNameOf(n)
            if (cname === 'useEffect' || cname === 'useLayoutEffect') {
                const cbArg = n.arguments[0] ? unwrapExpr(n.arguments[0]) : null
                const depsArg = n.arguments[1] ? unwrapExpr(n.arguments[1]) : null
                if (
                    cbArg
                    && (ts.isArrowFunction(cbArg) || ts.isFunctionExpression(cbArg))
                    && depsArg
                    && ts.isArrayLiteralExpression(depsArg)
                    && depsArg.elements.length > 0
                    && !effectHasCleanupReturn(cbArg)
                    && !containsAbortController(cbArg.body)
                ) {
                    const { writtenRefs, writtenExternalCounters } = collectSyncGuardsInEffect(cbArg.body)
                    const setters = collectAsyncSettersInEffect(cbArg, nextSetters, writtenRefs, writtenExternalCounters)
                    if (setters.length > 0) {
                        out.push({
                            line: lineOf(n.getStart(sf)),
                            component: nextOwner,
                            effectName: cname,
                            deps: collectDepLabels(depsArg),
                            setters,
                        })
                    }
                }
            }
        }

        ts.forEachChild(n, ch => walk(ch, nextOwner, nextSetters))
    }

    walk(sf, '<module>', new Set())
    return out
}

function collectBindingNames(name: ts.BindingName, out: string[]): void {
    if (ts.isIdentifier(name)) {
        out.push(name.text)
    }
    else if (ts.isObjectBindingPattern(name)) {
        for (const el of name.elements) collectBindingNames(el.name, out)
    }
    else if (ts.isArrayBindingPattern(name)) {
        for (const el of name.elements) {
            if (!ts.isOmittedExpression(el)) collectBindingNames(el.name, out)
        }
    }
}

function isNullishTypeNode(node: ts.TypeNode): boolean {
    return (
        node.kind === ts.SyntaxKind.NullKeyword
        || node.kind === ts.SyntaxKind.UndefinedKeyword
        || (ts.isLiteralTypeNode(node) && node.literal.kind === ts.SyntaxKind.NullKeyword)
    )
}

function isImmutableValueTypeNode(typeNode: ts.TypeNode): boolean {
    if (ts.isParenthesizedTypeNode(typeNode)) {
        return isImmutableValueTypeNode(typeNode.type)
    }
    if (ts.isUnionTypeNode(typeNode)) {
        let hasImmutable = false
        for (const branch of typeNode.types) {
            if (isNullishTypeNode(branch)) continue
            if (!isImmutableValueTypeNode(branch)) return false
            hasImmutable = true
        }
        return hasImmutable
    }
    if (ts.isTypeReferenceNode(typeNode)) {
        const name = ts.isIdentifier(typeNode.typeName)
            ? typeNode.typeName.text
            : typeNode.typeName.right.text
        return IMMUTABLE_VALUE_TYPE_NAMES.has(name)
    }
    return false
}

function isNullishExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    return u.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(u) && u.text === 'undefined')
}

function isImmutableValueExpr(expr: ts.Expression, immutableRefs: ReadonlySet<string>): boolean {
    let cur = expr
    while (
        ts.isParenthesizedExpression(cur)
        || ts.isAsExpression(cur)
        || ts.isTypeAssertionExpression(cur)
        || ts.isNonNullExpression(cur)
        || ts.isSatisfiesExpression(cur)
    ) {
        if (
            (ts.isAsExpression(cur) || ts.isTypeAssertionExpression(cur) || ts.isSatisfiesExpression(cur))
            && isImmutableValueTypeNode(cur.type)
        ) {
            return true
        }
        cur = cur.expression
    }
    if (ts.isIdentifier(cur)) {
        return immutableRefs.has(cur.text)
    }
    if (ts.isNewExpression(cur)) {
        const ctor = unwrapExpr(cur.expression)
        if (ts.isIdentifier(ctor) && IMMUTABLE_VALUE_CONSTRUCTORS.has(ctor.text)) return true
        if (ts.isPropertyAccessExpression(ctor) && IMMUTABLE_VALUE_CONSTRUCTORS.has(ctor.name.text)) return true
        return false
    }
    if (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        if (ts.isIdentifier(callee)) {
            return IMMUTABLE_VALUE_FACTORY_CALLEES.has(callee.text)
        }
        if (ts.isPropertyAccessExpression(callee)) {
            const obj = unwrapExpr(callee.expression)
            if (ts.isIdentifier(obj) && IMMUTABLE_VALUE_FACTORY_OWNERS.has(obj.text)) {
                return true
            }
            if (ts.isPropertyAccessExpression(obj)) {
                const rootObj = unwrapExpr(obj.expression)
                if (ts.isIdentifier(rootObj) && rootObj.text === 'Temporal') return true
            }
            return isImmutableValueExpr(obj, immutableRefs)
        }
        return false
    }
    if (ts.isConditionalExpression(cur)) {
        const tImm = isImmutableValueExpr(cur.whenTrue, immutableRefs)
        const fImm = isImmutableValueExpr(cur.whenFalse, immutableRefs)
        if (tImm && (fImm || isNullishExpr(cur.whenFalse))) return true
        if (fImm && isNullishExpr(cur.whenTrue)) return true
        return false
    }
    if (ts.isBinaryExpression(cur)) {
        const op = cur.operatorToken.kind
        if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken) {
            return isImmutableValueExpr(cur.left, immutableRefs) || isImmutableValueExpr(cur.right, immutableRefs)
        }
    }
    return false
}

function isImmutableValueInit(arg: ts.Expression, immutableRefs: ReadonlySet<string>): boolean {
    const u = unwrapExpr(arg)
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
        if (!ts.isBlock(u.body)) {
            return isImmutableValueExpr(u.body, immutableRefs)
        }
        const localRefs = new Set(immutableRefs)
        let hasImmutableReturn = false
        let hasOtherReturn = false
        const walk = (n: ts.Node) => {
            if (n !== u.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
            if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
                const isConst = Boolean(n.parent && ts.isVariableDeclarationList(n.parent) && (n.parent.flags & ts.NodeFlags.Const))
                if (isConst && (
                    (n.type && isImmutableValueTypeNode(n.type))
                    || (n.initializer && isImmutableValueExpr(n.initializer, localRefs))
                )) {
                    localRefs.add(n.name.text)
                }
                else {
                    localRefs.delete(n.name.text)
                }
            }
            else if (ts.isReturnStatement(n)) {
                if (!n.expression || isNullishExpr(n.expression)) return
                if (isImmutableValueExpr(n.expression, localRefs)) hasImmutableReturn = true
                else hasOtherReturn = true
                return
            }
            ts.forEachChild(n, walk)
        }
        walk(u.body)
        return hasImmutableReturn && !hasOtherReturn
    }
    return isImmutableValueExpr(arg, immutableRefs)
}

function isImmutableUseStateDecl(
    decl: ts.VariableDeclaration,
    init: ts.CallExpression,
    immutableRefs: ReadonlySet<string>,
): boolean {
    if (init.typeArguments?.[0] && isImmutableValueTypeNode(init.typeArguments[0])) {
        return true
    }
    if (decl.type && ts.isTupleTypeNode(decl.type) && decl.type.elements[0]) {
        const el0 = decl.type.elements[0]
        const el0Type = ts.isNamedTupleMember(el0) ? el0.type : el0
        if (isImmutableValueTypeNode(el0Type)) return true
    }
    if (init.arguments[0] && isImmutableValueInit(init.arguments[0], immutableRefs)) {
        return true
    }
    return false
}

function isFunctionWithBody(n: ts.Node): n is ts.FunctionLikeDeclaration & { body: ts.ConciseBody } {
    return (
        (
            ts.isArrowFunction(n)
            || ts.isFunctionExpression(n)
            || ts.isFunctionDeclaration(n)
            || ts.isMethodDeclaration(n)
            || ts.isConstructorDeclaration(n)
            || ts.isGetAccessorDeclaration(n)
            || ts.isSetAccessorDeclaration(n)
        )
        && Boolean(n.body)
    )
}

function applyImmutableParamBindings(
    params: readonly ts.ParameterDeclaration[],
    immutableStates: Set<string>,
    immutableRefs: Set<string>,
): void {
    for (const p of params) {
        const paramNames: string[] = []
        collectBindingNames(p.name, paramNames)
        for (const nm of paramNames) {
            immutableStates.delete(nm)
            immutableRefs.delete(nm)
        }
        if (ts.isIdentifier(p.name) && p.type && isImmutableValueTypeNode(p.type)) {
            immutableRefs.add(p.name.text)
            continue
        }
        if (!ts.isObjectBindingPattern(p.name) || !p.type || !ts.isTypeLiteralNode(p.type)) continue
        const propTypes = new Map<string, ts.TypeNode>()
        for (const m of p.type.members) {
            if (ts.isPropertySignature(m) && m.type && ts.isIdentifier(m.name)) {
                propTypes.set(m.name.text, m.type)
            }
        }
        for (const el of p.name.elements) {
            if (!ts.isIdentifier(el.name)) continue
            const propName = el.propertyName && ts.isIdentifier(el.propertyName)
                ? el.propertyName.text
                : el.name.text
            const propType = propTypes.get(propName)
            if (propType && isImmutableValueTypeNode(propType)) {
                immutableRefs.add(el.name.text)
            }
        }
    }
}

function applyImmutableVarDecl(
    n: ts.VariableDeclaration,
    immutableStates: Set<string>,
    immutableRefs: Set<string>,
): boolean {
    if (ts.isArrayBindingPattern(n.name) && n.initializer) {
        const init = unwrapExpr(n.initializer)
        const el0 = n.name.elements[0]
        if (
            ts.isCallExpression(init)
            && hookCallNameOf(init) === 'useState'
            && el0
            && !ts.isOmittedExpression(el0)
            && ts.isIdentifier(el0.name)
        ) {
            const stateName = el0.name.text
            if (isImmutableUseStateDecl(n, init, immutableRefs)) {
                immutableStates.add(stateName)
                immutableRefs.add(stateName)
            }
            else {
                immutableStates.delete(stateName)
                immutableRefs.delete(stateName)
            }
            return true
        }
    }
    const boundNames: string[] = []
    collectBindingNames(n.name, boundNames)
    for (const nm of boundNames) {
        immutableStates.delete(nm)
        immutableRefs.delete(nm)
    }
    const isConst = Boolean(n.parent && ts.isVariableDeclarationList(n.parent) && (n.parent.flags & ts.NodeFlags.Const))
    if (isConst && ts.isIdentifier(n.name)) {
        const hasImmutableType = Boolean(n.type && isImmutableValueTypeNode(n.type))
        const hasImmutableInit = Boolean(n.initializer && isImmutableValueExpr(n.initializer, immutableRefs))
        if (hasImmutableType || hasImmutableInit) {
            immutableRefs.add(n.name.text)
        }
    }
    return false
}

function extractSafeStateMutations(
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
): SafeStateMutationSite[] {
    const out: SafeStateMutationSite[] = []

    const collectDirectScopeBindings = (
        container: ts.SourceFile | (ts.FunctionLikeDeclaration & { body: ts.ConciseBody }),
        parentImmutableStates: ReadonlySet<string>,
        parentImmutableRefs: ReadonlySet<string>,
    ): { immutableStates: Set<string>, immutableRefs: Set<string> } => {
        const immutableStates = new Set(parentImmutableStates)
        const immutableRefs = new Set(parentImmutableRefs)

        if (!ts.isSourceFile(container)) {
            applyImmutableParamBindings(container.parameters, immutableStates, immutableRefs)
        }

        const root: ts.Node = ts.isSourceFile(container) ? container : container.body
        const scanBody = (n: ts.Node) => {
            if (n !== root && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
            if (ts.isVariableDeclaration(n) && applyImmutableVarDecl(n, immutableStates, immutableRefs)) return
            ts.forEachChild(n, scanBody)
        }
        scanBody(root)
        return { immutableStates, immutableRefs }
    }

    const walk = (
        n: ts.Node,
        immutableStates: ReadonlySet<string>,
        immutableRefs: ReadonlySet<string>,
    ) => {
        if (ts.isTypeNode(n)) return

        let nextStates = immutableStates
        let nextRefs = immutableRefs
        if (ts.isSourceFile(n) || isFunctionWithBody(n)) {
            const scoped = collectDirectScopeBindings(n, immutableStates, immutableRefs)
            nextStates = scoped.immutableStates
            nextRefs = scoped.immutableRefs
        }

        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
            const recvExpr = unwrapExpr(n.expression.expression)
            if (ts.isIdentifier(recvExpr)) {
                const recv = recvExpr.text
                const method = n.expression.name.text
                // Set.prototype.add(value) strictly takes 1 arg; multi-arg .add(n, 'day') is immutable date/math API.
                const isNonSetAdd = method === 'add' && n.arguments.length !== 1
                const isImmutableValueCall = nextStates.has(recv) && IMMUTABLE_VALUE_SAFE_METHODS.has(method)
                if (isNonSetAdd || isImmutableValueCall) {
                    out.push({ state: recv, op: `${recv}.${method}()`, line: lineOf(n.getStart(sf)) })
                }
            }
        }

        ts.forEachChild(n, ch => walk(ch, nextStates, nextRefs))
    }

    walk(sf, new Set(), new Set())
    return out
}

export function extractFrontendFileFacts(rel: string, sf: ts.SourceFile): FrontendFileFacts {
    const isJsx = rel.endsWith('.tsx') || rel.endsWith('.jsx')
    const isTs = rel.endsWith('.ts') || rel.endsWith('.mts') || rel.endsWith('.cts')
    if (!isJsx && !isTs) return EMPTY_FRONTEND_FILE_FACTS
    const lineOf = (pos: number) => lineOfPos(sf, pos)
    const suppressedLines = collectSuppressedLines(sf)
    return {
        isSpaEntry: isSpaEntryFile(rel, sf),
        layoutThrashes: extractLayoutThrashes(sf, lineOf),
        highFreqStateBombs: isJsx ? extractHighFreqStateBombs(sf, lineOf) : [],
        blobUrlLeaks: extractBlobUrlLeaks(sf, lineOf),
        nestedInteractive: isJsx ? extractNestedInteractive(sf, lineOf) : [],
        dynamicImports: extractDynamicImports(sf, lineOf),
        unstableStoreSelectors: extractUnstableStoreSelectors(sf, lineOf, suppressedLines),
        uncleanedAsyncEffects: extractUncleanedAsyncEffects(sf, lineOf, suppressedLines),
        safeStateMutations: extractSafeStateMutations(sf, lineOf),
        suppressedLines: [...suppressedLines].sort((a, b) => a - b),
    }
}

// ---------------------------------------------------------------------------
// Cross-file Frontend Grandmaster Analyzer
// ---------------------------------------------------------------------------

interface ComponentTargetMeta {
    file: string
    memoKind: ReactMemoKind
    isStateful: boolean
    isHeavy: boolean
    exported: boolean
}

interface ComponentMetaIndex {
    byFile: Map<string, Map<string, ComponentTargetMeta>>
    exportedByName: Map<string, ComponentTargetMeta[]>
}

function buildComponentMetaIndex(reactFiles: readonly ReactGraphFileInput[]): ComponentMetaIndex {
    const byFile = new Map<string, Map<string, ComponentTargetMeta>>()
    const exportedByName = new Map<string, ComponentTargetMeta[]>()
    for (const { file, facts } of reactFiles) {
        let local = byFile.get(file)
        if (!local) {
            local = new Map()
            byFile.set(file, local)
        }
        for (const u of facts.units) {
            if (u.kind !== 'component') continue
            const isStateful = u.states.some(s => s.kind !== 'ref')
                || u.behaviors.some(b => (b.kind === 'effect' || b.kind === 'layoutEffect') && !b.isCleanupOnly)
            const isHeavy = isStateful || u.subscriptions.length > 0
            const meta: ComponentTargetMeta = {
                file,
                memoKind: u.memoKind ?? 'none',
                isStateful,
                isHeavy,
                exported: u.exported,
            }
            local.set(u.name, meta)
            if (u.exported) {
                const list = exportedByName.get(u.name) ?? []
                list.push(meta)
                exportedByName.set(u.name, list)
            }
        }
    }
    return { byFile, exportedByName }
}

/** Resolve JSX <Target> in `file`/`unit` using lexical scope + module import graph (never cross-matches private or prop-injected components). */
function resolveComponentTarget(
    file: string,
    unit: ReactUnitFacts,
    target: string,
    index: ComponentMetaIndex,
    staticValueImports: ReadonlyMap<string, readonly string[]>,
): ComponentTargetMeta | undefined {
    // Prop-injected component slot (e.g. `parts: { Item }` or `Component`) — identity comes from caller
    if (unit.props.includes(target)) return undefined
    // 1. Same-file component declaration always wins
    const local = index.byFile.get(file)?.get(target)
    if (local) return local
    // 2. Imported exported component (direct import or 1-hop barrel re-export)
    const candidates = index.exportedByName.get(target)
    if (!candidates || candidates.length === 0) return undefined
    const direct = staticValueImports.get(file) ?? []
    if (direct.length === 0) return undefined
    const directSet = new Set(direct)
    const directHits = candidates.filter(c => directSet.has(c.file))
    if (directHits.length === 1) return directHits[0]
    if (directHits.length > 1) return undefined
    // 1-hop barrel check (e.g. import { X } from './index')
    const hopSet = new Set<string>()
    for (const dep of direct) {
        for (const sub of staticValueImports.get(dep) ?? []) hopSet.add(sub)
    }
    const hopHits = candidates.filter(c => hopSet.has(c.file))
    return hopHits.length === 1 ? hopHits[0] : undefined
}

function collectUnitRenderBugs(
    file: string,
    unit: ReactUnitFacts,
    compMeta: ComponentMetaIndex,
    staticValueImports: ReadonlyMap<string, readonly string[]>,
    safeStateMutations: ReadonlySet<string> | undefined,
    out: FrontendRenderBug[],
): void {
    for (const def of unit.nestedComponentDefs ?? []) {
        out.push({
            kind: 'nested-component-def',
            file,
            component: unit.name,
            symbol: def.name,
            line: def.line,
            detail: `<${def.name}> is defined inside ${unit.name}'s render body`,
            fix: `Hoist ${def.name} to module scope so React does not unmount/remount its entire subtree and lose inner state on every render of ${unit.name}.`,
        })
    }
    for (const ss of unit.unguardedRenderSetStates ?? []) {
        out.push({
            kind: 'unguarded-render-setstate',
            file,
            component: unit.name,
            symbol: ss.setter,
            line: ss.line,
            detail: `Unconditional ${ss.setter}() called during ${unit.name} render`,
            fix: `Move ${ss.setter}() into an event handler, useEffect, or guard it with a converging condition (e.g. if (prev !== next)) to prevent an infinite render loop.`,
        })
    }
    for (const mut of unit.directStateMutations ?? []) {
        if (safeStateMutations?.has(`${mut.line}:${mut.state}:${mut.op}`)) continue
        out.push({
            kind: 'direct-state-mutation',
            file,
            component: unit.name,
            symbol: mut.state,
            line: mut.line,
            detail: `In-place React state mutation \`${mut.op}\` in ${unit.name}`,
            fix: `Create a new copy via ${mut.state}'s setter (e.g. setState(prev => [...prev, item])) so React's Object.is bailout detects the change.`,
        })
    }
    for (const site of unit.renderSites ?? []) {
        if (site.keyKind === 'random') {
            out.push({
                kind: 'stateful-index-key',
                file,
                component: unit.name,
                symbol: `${site.target}[key=${site.keyExpr}]`,
                line: site.line,
                detail: `<${site.target} key={${site.keyExpr}}> regenerates key on every render`,
                fix: `Use a stable domain ID as key for <${site.target}> instead of ${site.keyExpr}; random keys destroy and remount the Fiber on every render.`,
            })
        }
        else if (site.keyKind === 'index') {
            const meta = resolveComponentTarget(file, unit, site.target, compMeta, staticValueImports)
            if (meta?.isStateful) {
                out.push({
                    kind: 'stateful-index-key',
                    file,
                    component: unit.name,
                    symbol: `${site.target}[key=${site.keyExpr}]`,
                    line: site.line,
                    detail: `Stateful component <${site.target}> keyed by array index \`${site.keyExpr}\``,
                    fix: `Use a stable item ID as key for stateful <${site.target}>; index keys corrupt Fiber state when items are inserted, deleted, or reordered.`,
                })
            }
        }
    }
}

function collectUnitMemoLeaks(
    file: string,
    unit: ReactUnitFacts,
    compMeta: ComponentMetaIndex,
    staticValueImports: ReadonlyMap<string, readonly string[]>,
    storeShallowMap: Readonly<Record<string, boolean>>,
    out: FrontendMemoLeak[],
): void {
    const canReRender = unit.states.length > 0 || unit.subscriptions.length > 0 || unit.props.length > 0
    if (canReRender) {
        for (const prov of unit.contextProviders ?? []) {
            out.push({
                kind: 'unstable-context-value',
                file,
                component: unit.name,
                symbol: prov.tag,
                line: prov.line,
                detail: `<${prov.tag} value={${prov.unstableKind === 'object' ? '{...}' : '[...]'}}> creates a fresh identity every render`,
                fix: `Wrap the value passed to <${prov.tag}> in useMemo so consumers do not bypass React.memo and re-render on every ${unit.name} render.`,
            })
        }
    }

    for (const sub of unit.subscriptions) {
        const fresh = sub.selectorFreshKind ?? 'none'
        if (fresh === 'none' || !sub.hasInlineSelector) continue
        const isKnownStore = Object.prototype.hasOwnProperty.call(storeShallowMap, sub.hookName)
        if (!isKnownStore) continue
        const isShallow = Boolean(storeShallowMap[sub.hookName]) || Boolean(sub.usesExternalShallow)
        if (!isShallow) {
            out.push({
                kind: 'unstable-selector',
                file,
                component: unit.name,
                symbol: sub.hookName,
                line: sub.line,
                detail: `${sub.hookName}(s => ${fresh}) returns a new reference on every store tick without shallow equality`,
                fix: `Wrap the selector in useShallow(...) or select primitive fields individually so useSyncExternalStore does not re-render/loop on every store update.`,
            })
        }
        else if (fresh === 'nestedFresh') {
            out.push({
                kind: 'unstable-selector',
                file,
                component: unit.name,
                symbol: `${sub.hookName}.${sub.selectorFreshProp ?? 'prop'}`,
                line: sub.line,
                detail: `Shallow selector in ${sub.hookName} allocates fresh nested value for '${sub.selectorFreshProp ?? 'prop'}' (shallow only compares 1 level)`,
                fix: `Select the raw source slice in ${sub.hookName} and derive '${sub.selectorFreshProp ?? 'prop'}' with useMemo, or return a primitive signature.`,
            })
        }
    }

    const parentIsReactive = unit.states.length > 0 || unit.subscriptions.length > 0
    for (const site of unit.renderSites ?? []) {
        if (site.unstableProps.length === 0) continue
        const meta = resolveComponentTarget(file, unit, site.target, compMeta, staticValueImports)
        if (!meta || meta.memoKind !== 'shallow') continue
        // High-value memo barrier filter:
        // - inside a .map()/.flatMap() loop targeting a stateful/subscribed memo row (O(N) cascade), OR
        // - reactive parent passing unstable props to a stateful/subscribed memo subtree with >= 2 stabilized sibling props
        const isHighValue = (site.inLoop && meta.isHeavy) || (parentIsReactive && meta.isHeavy && site.stablePropCount >= 2)
        if (!isHighValue) continue
        const badNames = site.unstableProps.map(p => p.name).join(', ')
        out.push({
            kind: 'broken-memo-boundary',
            file,
            component: unit.name,
            symbol: site.target,
            line: site.line,
            detail: `Inline unstable prop(s) [${badNames}] break React.memo(<${site.target}>)${site.inLoop ? ' inside a list loop' : ` (${site.stablePropCount} sibling props stabilized)`}`,
            fix: `Stabilize [${badNames}] with useCallback/useMemo or pass stable ID + handler so memo(${site.target}) can bail out.`,
        })
    }
}

function collectUnitEffectHazards(
    file: string,
    unit: ReactUnitFacts,
    suppressed: ReadonlySet<number> | undefined,
    out: FrontendEffectHazard[],
): void {
    const reactStates = new Set(unit.states.filter(s => s.kind !== 'ref').map(s => s.name))
    for (const b of unit.behaviors) {
        if (b.kind !== 'effect' && b.kind !== 'layoutEffect') continue
        if (suppressed && (suppressed.has(b.line) || suppressed.has(b.line - 1))) continue
        for (const leak of b.externalSubLeaks ?? []) {
            out.push({
                kind: 'effect-missing-cleanup',
                file,
                component: unit.name,
                symbol: b.name,
                line: b.line,
                detail: `${b.name} registers ${leak} without proper cleanup`,
                fix: leak.startsWith('removeEventListener')
                    ? `Store the event handler in a named variable inside ${b.name} so removeEventListener receives the exact same function reference.`
                    : `Return a cleanup function from ${b.name} to disconnect/clear ${leak} on unmount and React StrictMode re-runs.`,
            })
        }
        const writesReactState = b.writes.some(w => reactStates.has(w))
        if (b.hasAsyncWork && writesReactState && b.deps && b.deps.length > 0 && !b.hasCancelGuard) {
            const written = b.writes.filter(w => reactStates.has(w)).join(', ')
            out.push({
                kind: 'async-effect-no-cancel',
                file,
                component: unit.name,
                symbol: b.name,
                line: b.line,
                detail: `Async ${b.name} (deps: [${b.deps.join(', ')}]) writes [${written}] without a cancellation guard`,
                fix: `Add \`let cancelled = false\` (or AbortController) in ${b.name} and return \`() => { cancelled = true }\` so stale responses cannot overwrite newer state.`,
            })
        }
    }
}

function detectBrokenCodeSplits(
    frontendFiles: readonly { file: string, facts: FrontendFileFacts }[],
    staticValueImports: ReadonlyMap<string, readonly string[]>,
    resolveDynamicSpecifier: (fromFile: string, spec: string) => string | null,
): { perfBugs: FrontendPerfBug[], eagerEntryFiles: string[] } {
    const entries = frontendFiles.filter(f => f.facts.isSpaEntry).map(f => f.file).sort()
    if (entries.length === 0) return { perfBugs: [], eagerEntryFiles: [] }

    // 1. BFS from every eager SPA entry over static value imports -> eager boot bundle
    const parent = new Map<string, string | null>()
    const queue: string[] = []
    for (const e of entries) {
        parent.set(e, null)
        queue.push(e)
    }
    while (queue.length > 0) {
        const cur = queue.shift()!
        for (const nxt of staticValueImports.get(cur) ?? []) {
            if (!parent.has(nxt)) {
                parent.set(nxt, cur)
                queue.push(nxt)
            }
        }
    }

    // 2. BFS over static + dynamic imports from SPA entries -> full frontend bundle graph
    // (excludes Node CLI scripts / electron main files that happen to dynamic-import shared modules)
    const dynByFile = new Map<string, { target: string, specifier: string, line: number }[]>()
    for (const { file, facts } of frontendFiles) {
        if (facts.dynamicImports.length === 0) continue
        const list: { target: string, specifier: string, line: number }[] = []
        for (const dyn of facts.dynamicImports) {
            const target = resolveDynamicSpecifier(file, dyn.specifier)
            if (target) list.push({ target, specifier: dyn.specifier, line: dyn.line })
        }
        if (list.length > 0) dynByFile.set(file, list)
    }
    const frontendReachable = new Set<string>(entries)
    const fQueue = [...entries]
    while (fQueue.length > 0) {
        const cur = fQueue.shift()!
        for (const nxt of staticValueImports.get(cur) ?? []) {
            if (!frontendReachable.has(nxt)) {
                frontendReachable.add(nxt)
                fQueue.push(nxt)
            }
        }
        for (const d of dynByFile.get(cur) ?? []) {
            if (!frontendReachable.has(d.target)) {
                frontendReachable.add(d.target)
                fQueue.push(d.target)
            }
        }
    }

    const perfBugs: FrontendPerfBug[] = []
    const reportedTargets = new Set<string>()
    for (const [file, dynList] of dynByFile) {
        if (!frontendReachable.has(file)) continue
        for (const dyn of dynList) {
            const target = dyn.target
            if (!parent.has(target) || reportedTargets.has(target)) continue
            reportedTargets.add(target)
            const chain: string[] = []
            let cur: string | null | undefined = target
            while (cur) {
                chain.unshift(cur)
                cur = parent.get(cur)
            }
            perfBugs.push({
                kind: 'broken-code-split',
                file,
                symbol: dyn.specifier,
                line: dyn.line,
                detail: `Dynamic chunk (${file}:${dyn.line}) is also statically imported on the eager boot path: ${chain.join(' -> ')}`,
                fix: `Remove or make type-only the static value import pulling ${target} into the eager boot bundle (${chain[chain.length - 2] ?? chain[0]} -> ${target}).`,
            })
        }
    }
    return { perfBugs, eagerEntryFiles: entries }
}

export interface FrontendAnalyzeInput {
    reactFiles: readonly ReactGraphFileInput[]
    frontendFiles: readonly { file: string, facts: FrontendFileFacts }[]
    storeShallowMap: Readonly<Record<string, boolean>>
    staticValueImports: ReadonlyMap<string, readonly string[]>
    resolveDynamicSpecifier: (fromFile: string, spec: string) => string | null
}

function buildFileSuppressionAndSafeMaps(
    frontendFiles: readonly { file: string, facts: FrontendFileFacts }[],
): {
    suppressedByFile: Map<string, Set<number>>
    safeStateMutationsByFile: Map<string, Set<string>>
} {
    const suppressedByFile = new Map<string, Set<number>>()
    const safeStateMutationsByFile = new Map<string, Set<string>>()
    for (const { file, facts } of frontendFiles) {
        if (facts.suppressedLines && facts.suppressedLines.length > 0) {
            suppressedByFile.set(file, new Set(facts.suppressedLines))
        }
        if (facts.safeStateMutations && facts.safeStateMutations.length > 0) {
            const keys = new Set<string>()
            for (const s of facts.safeStateMutations) {
                keys.add(`${s.line}:${s.state}:${s.op}`)
            }
            safeStateMutationsByFile.set(file, keys)
        }
    }
    return { suppressedByFile, safeStateMutationsByFile }
}

function collectKnownNonStoreHooks(
    reactFiles: readonly ReactGraphFileInput[],
    storeShallowMap: Readonly<Record<string, boolean>>,
): Set<string> {
    const knownNonStoreHooks = new Set<string>()
    for (const { facts } of reactFiles) {
        for (const u of facts.units) {
            if (u.kind === 'hook' && !Object.prototype.hasOwnProperty.call(storeShallowMap, u.name)) {
                knownNonStoreHooks.add(u.name)
            }
        }
    }
    return knownNonStoreHooks
}

function collectFileUnstableSelectors(
    file: string,
    selectors: readonly UnstableStoreSelectorSite[] | undefined,
    storeShallowMap: Readonly<Record<string, boolean>>,
    knownNonStoreHooks: ReadonlySet<string>,
    out: FrontendRenderBug[],
): void {
    for (const sel of selectors ?? []) {
        if (!sel.isDirectUseStore) {
            if (Object.prototype.hasOwnProperty.call(storeShallowMap, sel.hookName)) {
                if (storeShallowMap[sel.hookName]) continue
            }
            else if (knownNonStoreHooks.has(sel.hookName)) {
                continue
            }
        }
        out.push({
            kind: 'unstable-store-selector',
            file,
            component: sel.component,
            symbol: sel.hookName,
            line: sel.line,
            detail: `${sel.hookName} selector can return ${sel.reason} on every snapshot without shallow equality`,
            fix: `Return a stable store slice or module-level constant (e.g. const EMPTY = []), wrap the selector in useShallow(...), or derive the value in useMemo so React 19 / useSyncExternalStore does not infinite-loop.`,
        })
    }
}

function collectFileUncleanedAsyncEffects(
    file: string,
    effects: readonly UncleanedAsyncEffectSite[] | undefined,
    asyncNoCancelSites: ReadonlySet<string>,
    out: FrontendEffectHazard[],
): void {
    for (const eff of effects ?? []) {
        if (asyncNoCancelSites.has(`${file}:${eff.line}`)) continue
        out.push({
            kind: 'uncleaned-async-effect',
            file,
            component: eff.component,
            symbol: `${eff.effectName}@${eff.line}`,
            line: eff.line,
            detail: `Async ${eff.effectName} (deps: [${eff.deps.join(', ')}]) invokes [${eff.setters.join(', ')}] without a cleanup or stale-response guard`,
            fix: `Add \`let cancelled = false\` (or AbortController) in ${eff.effectName}, guard [${eff.setters.join(', ')}], and return \`() => { cancelled = true }\` so stale responses cannot overwrite newer state.`,
        })
    }
}

function collectFilePerfBugs(
    file: string,
    facts: FrontendFileFacts,
    out: FrontendPerfBug[],
): void {
    for (const lt of facts.layoutThrashes) {
        out.push({
            kind: 'layout-thrashing',
            file,
            symbol: `${lt.writes[0]}<->${lt.reads[0]}`,
            line: lt.line,
            detail: `Loop interleaves DOM writes [${lt.writes.join(', ')}] with forced synchronous layout reads [${lt.reads.join(', ')}]`,
            fix: `Split into two phases: batch all layout reads (${lt.reads.join(', ')}) first, then apply all DOM style/class writes (${lt.writes.join(', ')}).`,
        })
    }
    for (const hf of facts.highFreqStateBombs) {
        out.push({
            kind: 'high-freq-state-bomb',
            file,
            symbol: `${hf.eventName}->${hf.setter}`,
            line: hf.line,
            detail: `${hf.eventName} calls ${hf.setter}(${hf.reason}) directly without requestAnimationFrame throttling`,
            fix: `Store high-frequency pointer/scroll values in a ref + schedule DOM/state updates inside requestAnimationFrame so React does not re-render at 60–120Hz.`,
        })
    }
    for (const bl of facts.blobUrlLeaks) {
        out.push({
            kind: 'blob-url-leak',
            file,
            symbol: 'URL.createObjectURL',
            line: bl.line,
            detail: `URL.createObjectURL() called without a matching URL.revokeObjectURL() in this module`,
            fix: `Revoke the created Blob URL in a cleanup effect or after load/download completes via URL.revokeObjectURL(url) to prevent browser memory leaks.`,
        })
    }
    for (const ni of facts.nestedInteractive) {
        out.push({
            kind: 'nested-interactive-html',
            file,
            symbol: `<${ni.outerTag}><${ni.innerTag}>`,
            line: ni.line,
            detail: `Invalid HTML5 nesting: <${ni.innerTag}> rendered inside <${ni.outerTag}>`,
            fix: `Flatten the DOM structure (e.g. sibling buttons in a container div) so browser parsing, hydration, focus order, and click handling do not break.`,
        })
    }
}

export function analyzeFrontendRules(input: FrontendAnalyzeInput): FrontendGrandmasterReport {
    const renderBugs: FrontendRenderBug[] = []
    const memoLeaks: FrontendMemoLeak[] = []
    const effectHazards: FrontendEffectHazard[] = []
    const perfBugs: FrontendPerfBug[] = []

    const compMeta = buildComponentMetaIndex(input.reactFiles)
    const { suppressedByFile, safeStateMutationsByFile } = buildFileSuppressionAndSafeMaps(input.frontendFiles)
    const knownNonStoreHooks = collectKnownNonStoreHooks(input.reactFiles, input.storeShallowMap)

    for (const { file, facts } of input.reactFiles) {
        const suppressed = suppressedByFile.get(file)
        const safeStateMutations = safeStateMutationsByFile.get(file)
        for (const unit of facts.units) {
            collectUnitRenderBugs(file, unit, compMeta, input.staticValueImports, safeStateMutations, renderBugs)
            collectUnitMemoLeaks(file, unit, compMeta, input.staticValueImports, input.storeShallowMap, memoLeaks)
            collectUnitEffectHazards(file, unit, suppressed, effectHazards)
        }
    }

    const asyncNoCancelSites = new Set<string>()
    for (const h of effectHazards) {
        if (h.kind === 'async-effect-no-cancel') {
            asyncNoCancelSites.add(`${h.file}:${h.line}`)
        }
    }

    for (const { file, facts } of input.frontendFiles) {
        collectFileUnstableSelectors(file, facts.unstableStoreSelectors, input.storeShallowMap, knownNonStoreHooks, renderBugs)
        collectFileUncleanedAsyncEffects(file, facts.uncleanedAsyncEffects, asyncNoCancelSites, effectHazards)
        collectFilePerfBugs(file, facts, perfBugs)
    }

    const splitResult = detectBrokenCodeSplits(
        input.frontendFiles,
        input.staticValueImports,
        input.resolveDynamicSpecifier,
    )
    perfBugs.push(...splitResult.perfBugs)

    renderBugs.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    memoLeaks.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    effectHazards.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    perfBugs.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)

    return {
        renderBugs,
        memoLeaks,
        effectHazards,
        perfBugs,
        eagerEntryFiles: splitResult.eagerEntryFiles,
    }
}
