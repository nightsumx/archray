// Server-State Ecosystem Analyzer (TanStack Query & SWR).
//
// Zero-FP static diagnostics for `@tanstack/react-query`, `react-query`, and `swr`:
//   1. renderBugs:
//      - `query-client-in-render`      : `new QueryClient()` directly in a React component render body
//      - `query-key-missing-dep`       : `useQuery`/`useSuspenseQuery`/`useInfiniteQuery` `queryFn` reads a reactive local variable omitted from `queryKey`
//      - `swr-key-missing-dep`         : `useSWR` inline `fetcher` reads a reactive local variable omitted from `key`
//      - `swr-cache-provider-in-render`: `<SWRConfig value={{ provider: ... }}>` inline object in render body without `useMemo`
//   2. effectHazards:
//      - `query-data-effect-mirror`    : unguarded `useEffect`/`useLayoutEffect` copying query/SWR `data` into local `useState`
//   3. perfBugs:
//      - `query-fn-ignores-signal`     : inline `queryFn` calling `fetch(...)` without forwarding `signal` / an `AbortSignal`
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'

export type QueryRenderBugKind =
    | 'query-client-in-render'
    | 'query-key-missing-dep'
    | 'swr-key-missing-dep'
    | 'swr-cache-provider-in-render'

export interface QueryRenderBug {
    kind: QueryRenderBugKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type QueryMemoLeakKind = never

export interface QueryMemoLeak {
    kind: QueryMemoLeakKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type QueryEffectHazardKind = 'query-data-effect-mirror'

export interface QueryEffectHazard {
    kind: QueryEffectHazardKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type QueryPerfBugKind = 'query-fn-ignores-signal'

export interface QueryPerfBug {
    kind: QueryPerfBugKind
    file: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export interface EcosystemQueryFindings {
    renderBugs: QueryRenderBug[]
    memoLeaks: QueryMemoLeak[]
    effectHazards: QueryEffectHazard[]
    perfBugs: QueryPerfBug[]
}

const TANSTACK_MODULES = new Set([
    '@tanstack/react-query',
    'react-query',
])

const SWR_MODULES = new Set([
    'swr',
    'swr/immutable',
    'swr/infinite',
    'swr/mutation',
])

const SWR_DATA_HOOK_MODULES = new Set([
    'swr',
    'swr/immutable',
    'swr/infinite',
])

const TANSTACK_QUERY_HOOKS = new Set([
    'useQuery',
    'useSuspenseQuery',
    'useInfiniteQuery',
    'useSuspenseInfiniteQuery',
])

const FAST_GATE_RE = /(?:@tanstack\/react-query|\breact-query\b|\bswr(?:\/(?:immutable|infinite|mutation))?\b)/
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__)\/|(?:\.test|\.spec)\.[^/]+$/i
const SUPPORTED_EXT_RE = /\.(?:tsx?|jsx?|mts|cts|mjs|cjs)$/i
const SUPPRESSION_COMMENT_RE = /\barchray-ok:/i
const PASCAL_CASE_RE = /^[A-Z][A-Za-z0-9_]*$/
const CUSTOM_HOOK_RE = /^use[A-Z0-9]/
const CALLBACK_PROP_RE = /^on[A-Z]/
const SETTER_OR_ACTION_RE = /^(?:set[A-Z]|dispatch|toggle[A-Z]|reset[A-Z]|clear[A-Z]|update[A-Z]|mutate|refetch|invalidate)/

const NON_REACTIVE_HOOKS = new Set([
    'useRef',
    'useCallback',
    'useEffect',
    'useLayoutEffect',
    'useInsertionEffect',
    'useImperativeHandle',
    'useDebugValue',
    'useQueryClient',
    'useIsFetching',
    'useIsMutating',
    'useMutation',
    'useMutationState',
    'useSWRConfig',
    'useSWRMutation',
    'useNavigate',
    'useDispatch',
    'useTranslation',
    'useToast',
    'useSnackbar',
    'useLogger',
    'useAnalytics',
])

const SERVICE_HOOK_SUFFIX_RE = /(?:Client|Service|Api|Sdk|Fetcher|Dispatch|Navigate|Router|Logger|Toast|Tracker|Analytics|Controller|Mutation|Translations?)$/

const SAFE_DATA_METHODS = new Set([
    'toString', 'valueOf', 'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase',
    'toLocaleLowerCase', 'toLocaleUpperCase', 'slice', 'substring', 'substr', 'split',
    'replace', 'replaceAll', 'padStart', 'padEnd', 'startsWith', 'endsWith', 'includes',
    'indexOf', 'lastIndexOf', 'match', 'search', 'normalize',
    'join', 'map', 'filter', 'flat', 'flatMap', 'reduce', 'reduceRight', 'some', 'every',
    'find', 'findIndex', 'at', 'concat', 'toSorted', 'toReversed', 'entries', 'keys', 'values',
    'get', 'getAll', 'has', 'toISOString', 'getTime', 'toJSON', 'toFixed', 'toPrecision',
])

const QUERY_RESULT_STATUS_PROPS = new Set([
    'data',
    'error',
    'status',
    'fetchStatus',
    'isLoading',
    'isPending',
    'isError',
    'isSuccess',
    'isFetched',
    'isFetchedAfterMount',
    'isFetching',
    'isRefetching',
    'isPlaceholderData',
    'isPreviousData',
    'isStale',
    'isInitialLoading',
    'isValidating',
    'dataUpdatedAt',
    'errorUpdatedAt',
    'failureCount',
    'hasNextPage',
    'hasPreviousPage',
    'isFetchingNextPage',
    'isFetchingPreviousPage',
])

const DIRTY_OR_INIT_NAME_RE = /(?:dirty|pristine|touched|init(?:ialized)?|seeded|hydrated|edited|editing|modified|changed|draft|once|loaded|mounted|locked|custom)/i

interface SuppressionInfo {
    inlineLines: Set<number>
    commentOnlyLines: Set<number>
}

interface EcosystemImports {
    hasAny: boolean
    hasTanstack: boolean
    hasSwr: boolean
    queryClientNames: Set<string>
    queryHookNames: Map<string, string>
    queryOptionsNames: Set<string>
    tanstackNamespaces: Set<string>
    swrHookNames: Map<string, string>
    swrConfigNames: Set<string>
    swrNamespaces: Set<string>
    reactNamespaces: Set<string>
    useStateNames: Set<string>
    useReducerNames: Set<string>
    useRefNames: Set<string>
    useMemoNames: Set<string>
    useCallbackNames: Set<string>
    useEffectNames: Set<string>
    useLayoutEffectNames: Set<string>
    useContextNames: Set<string>
    memoOrForwardRefNames: Set<string>
}

interface ReactiveVarInfo {
    name: string
    source: 'param' | 'state' | 'context' | 'hook' | 'derived'
    derivedFrom?: Set<string>
}

interface AccessRef {
    root: string
    path: string[]
    isCalleeOnly: boolean
    isServiceMethodReceiver: boolean
}

interface UnitScope {
    name: string
    kind: 'component' | 'hook'
    fn: ts.FunctionLikeDeclaration
    body: ts.Block | ts.ConciseBody
    reactiveVars: Map<string, ReactiveVarInfo>
    stateSetters: Map<string, string | null>
    stateVars: Set<string>
    refVars: Set<string>
    localConsts: Map<string, ts.Expression>
    localFns: Map<string, ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration>
    queryDataVars: Set<string>
    queryResultVars: Set<string>
    queryStatusVars: Set<string>
    queryDataSourceHook: Map<string, string>
}

function normalizePath(file: string): string {
    return file.replace(/\\/g, '/')
}

type ConcreteFunction =
    | ts.FunctionDeclaration
    | ts.FunctionExpression
    | ts.ArrowFunction
    | ts.MethodDeclaration

function isConcreteFunction(node: ts.Node): node is ConcreteFunction {
    return (
        ts.isFunctionDeclaration(node)
        || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node)
        || ts.isMethodDeclaration(node)
    )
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

function collectSuppressionInfo(sf: ts.SourceFile): SuppressionInfo {
    const inlineLines = new Set<number>()
    const commentOnlyLines = new Set<number>()
    if (!SUPPRESSION_COMMENT_RE.test(sf.text)) {
        return { inlineLines, commentOnlyLines }
    }
    const lineStarts = sf.getLineStarts()
    const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, sf.text)
    while (true) {
        const tok = scanner.scan()
        if (tok === ts.SyntaxKind.EndOfFileToken) break
        if (tok === ts.SyntaxKind.SingleLineCommentTrivia || tok === ts.SyntaxKind.MultiLineCommentTrivia) {
            if (!SUPPRESSION_COMMENT_RE.test(scanner.getTokenText())) continue
            const startPos = scanner.getTokenPos()
            const endPos = scanner.getTextPos()
            const startLineIdx = sf.getLineAndCharacterOfPosition(startPos).line
            const endLineIdx = sf.getLineAndCharacterOfPosition(endPos).line
            const lineStartOffset = lineStarts[startLineIdx] ?? 0
            const prefix = sf.text.slice(lineStartOffset, startPos)
            const isCommentOnly = prefix.trim().length === 0
            for (let idx = startLineIdx; idx <= endLineIdx; idx++) {
                const lineNum = idx + 1
                inlineLines.add(lineNum)
                if (isCommentOnly) commentOnlyLines.add(lineNum)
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
            || ts.isPropertyAssignment(cur)
            || ts.isJsxAttribute(cur)
        ) {
            const stmtLine = lineOf(cur.getStart(sf))
            if (isLineSuppressed(stmtLine, info)) return true
            if (
                ts.isVariableStatement(cur)
                || ts.isExpressionStatement(cur)
                || ts.isReturnStatement(cur)
                || ts.isThrowStatement(cur)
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

function collectEcosystemImports(sf: ts.SourceFile): EcosystemImports {
    const imports: EcosystemImports = {
        hasAny: false,
        hasTanstack: false,
        hasSwr: false,
        queryClientNames: new Set(),
        queryHookNames: new Map(),
        queryOptionsNames: new Set(),
        tanstackNamespaces: new Set(),
        swrHookNames: new Map(),
        swrConfigNames: new Set(),
        swrNamespaces: new Set(),
        reactNamespaces: new Set(['React']),
        useStateNames: new Set(['useState']),
        useReducerNames: new Set(['useReducer']),
        useRefNames: new Set(['useRef']),
        useMemoNames: new Set(['useMemo']),
        useCallbackNames: new Set(['useCallback']),
        useEffectNames: new Set(['useEffect']),
        useLayoutEffectNames: new Set(['useLayoutEffect']),
        useContextNames: new Set(['useContext']),
        memoOrForwardRefNames: new Set(['memo', 'forwardRef']),
    }

    for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt)) continue
        if (!ts.isStringLiteral(stmt.moduleSpecifier)) continue
        const clause = stmt.importClause
        if (!clause || clause.isTypeOnly) continue

        const mod = stmt.moduleSpecifier.text

        if (mod === 'react') {
            if (clause.name) imports.reactNamespaces.add(clause.name.text)
            const bindings = clause.namedBindings
            if (bindings) {
                if (ts.isNamespaceImport(bindings)) {
                    imports.reactNamespaces.add(bindings.name.text)
                }
                else if (ts.isNamedImports(bindings)) {
                    for (const spec of bindings.elements) {
                        if (spec.isTypeOnly) continue
                        const orig = spec.propertyName?.text ?? spec.name.text
                        const local = spec.name.text
                        if (orig === 'useState') imports.useStateNames.add(local)
                        else if (orig === 'useReducer') imports.useReducerNames.add(local)
                        else if (orig === 'useRef') imports.useRefNames.add(local)
                        else if (orig === 'useMemo') imports.useMemoNames.add(local)
                        else if (orig === 'useCallback') imports.useCallbackNames.add(local)
                        else if (orig === 'useEffect') imports.useEffectNames.add(local)
                        else if (orig === 'useLayoutEffect') imports.useLayoutEffectNames.add(local)
                        else if (orig === 'useContext') imports.useContextNames.add(local)
                        else if (orig === 'memo' || orig === 'forwardRef') imports.memoOrForwardRefNames.add(local)
                    }
                }
            }
            continue
        }

        if (TANSTACK_MODULES.has(mod)) {
            let boundRuntime = false
            const bindings = clause.namedBindings
            if (bindings) {
                if (ts.isNamespaceImport(bindings)) {
                    imports.tanstackNamespaces.add(bindings.name.text)
                    boundRuntime = true
                }
                else if (ts.isNamedImports(bindings)) {
                    for (const spec of bindings.elements) {
                        if (spec.isTypeOnly) continue
                        boundRuntime = true
                        const orig = spec.propertyName?.text ?? spec.name.text
                        const local = spec.name.text
                        if (orig === 'QueryClient') imports.queryClientNames.add(local)
                        else if (TANSTACK_QUERY_HOOKS.has(orig)) imports.queryHookNames.set(local, orig)
                        else if (orig === 'queryOptions' || orig === 'infiniteQueryOptions') {
                            imports.queryOptionsNames.add(local)
                        }
                    }
                }
            }
            if (clause.name) {
                imports.tanstackNamespaces.add(clause.name.text)
                boundRuntime = true
            }
            if (boundRuntime) {
                imports.hasTanstack = true
                imports.hasAny = true
            }
            continue
        }

        if (SWR_MODULES.has(mod)) {
            let boundRuntime = false
            const defaultHookCanonical = mod === 'swr/immutable'
                ? 'useSWRImmutable'
                : mod === 'swr/infinite'
                    ? 'useSWRInfinite'
                    : 'useSWR'
            if (clause.name) {
                boundRuntime = true
                if (SWR_DATA_HOOK_MODULES.has(mod)) {
                    imports.swrHookNames.set(clause.name.text, defaultHookCanonical)
                }
            }
            const bindings = clause.namedBindings
            if (bindings) {
                if (ts.isNamespaceImport(bindings)) {
                    boundRuntime = true
                    imports.swrNamespaces.add(bindings.name.text)
                }
                else if (ts.isNamedImports(bindings)) {
                    for (const spec of bindings.elements) {
                        if (spec.isTypeOnly) continue
                        boundRuntime = true
                        const orig = spec.propertyName?.text ?? spec.name.text
                        const local = spec.name.text
                        if (orig === 'SWRConfig') imports.swrConfigNames.add(local)
                        else if (orig === 'default' && SWR_DATA_HOOK_MODULES.has(mod)) {
                            imports.swrHookNames.set(local, defaultHookCanonical)
                        }
                    }
                }
            }
            if (boundRuntime) {
                imports.hasSwr = true
                imports.hasAny = true
            }
        }
    }

    return imports
}

function matchReactHookCall(call: ts.CallExpression, names: ReadonlySet<string>, namespaces: ReadonlySet<string>): boolean {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return names.has(callee.text)
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
        return namespaces.has(callee.expression.text) && names.has(callee.name.text)
    }
    return false
}

function matchTanstackQueryHook(call: ts.CallExpression, imports: EcosystemImports): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) {
        return imports.queryHookNames.get(callee.text) ?? null
    }
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
        if (imports.tanstackNamespaces.has(callee.expression.text) && TANSTACK_QUERY_HOOKS.has(callee.name.text)) {
            return callee.name.text
        }
    }
    return null
}

function matchSwrHook(call: ts.CallExpression, imports: EcosystemImports): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) {
        return imports.swrHookNames.get(callee.text) ?? null
    }
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
        if (imports.swrNamespaces.has(callee.expression.text) && callee.name.text === 'default') {
            return 'useSWR'
        }
    }
    return null
}

function isQueryClientCtor(expr: ts.Expression, imports: EcosystemImports): boolean {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) return imports.queryClientNames.has(u.text)
    if (ts.isPropertyAccessExpression(u) && ts.isIdentifier(u.expression)) {
        return imports.tanstackNamespaces.has(u.expression.text) && u.name.text === 'QueryClient'
    }
    return false
}

function isSwrConfigTagName(tagName: ts.JsxTagNameExpression, imports: EcosystemImports): boolean {
    if (ts.isIdentifier(tagName)) return imports.swrConfigNames.has(tagName.text)
    if (ts.isPropertyAccessExpression(tagName) && ts.isIdentifier(tagName.expression)) {
        return imports.swrNamespaces.has(tagName.expression.text) && tagName.name.text === 'SWRConfig'
    }
    return false
}

function isWrappedInMemoOrForwardRef(fn: ts.Node, imports: EcosystemImports): boolean {
    let cur: ts.Node | undefined = fn.parent
    while (cur && (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur))) {
        cur = cur.parent
    }
    if (!cur || !ts.isCallExpression(cur)) return false
    const callee = unwrapExpr(cur.expression)
    if (ts.isIdentifier(callee)) return imports.memoOrForwardRefNames.has(callee.text)
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
        return imports.reactNamespaces.has(callee.expression.text)
            && (callee.name.text === 'memo' || callee.name.text === 'forwardRef')
    }
    return false
}

function getNamedOwnerForFn(node: ConcreteFunction, imports: EcosystemImports): string | null {
    if (ts.isFunctionDeclaration(node) && node.name) return node.name.text
    if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
        if (ts.isFunctionExpression(node) && node.name) return node.name.text
        let cur: ts.Node | undefined = node.parent
        while (
            cur
            && (
                ts.isParenthesizedExpression(cur)
                || ts.isAsExpression(cur)
                || ts.isSatisfiesExpression(cur)
                || ts.isCallExpression(cur)
            )
        ) {
            if (ts.isCallExpression(cur)) {
                const callee = unwrapExpr(cur.expression)
                const isHoc = (ts.isIdentifier(callee) && imports.memoOrForwardRefNames.has(callee.text))
                    || (
                        ts.isPropertyAccessExpression(callee)
                        && ts.isIdentifier(callee.expression)
                        && imports.reactNamespaces.has(callee.expression.text)
                        && (callee.name.text === 'memo' || callee.name.text === 'forwardRef')
                    )
                if (!isHoc) break
            }
            cur = cur.parent
        }
        if (cur && ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) {
            return cur.name.text
        }
        if (cur && ts.isExportAssignment(cur)) {
            return 'default'
        }
    }
    return null
}

function isDefaultExportFn(node: ConcreteFunction): boolean {
    if (ts.isFunctionDeclaration(node)) {
        const mods = node.modifiers
        if (mods?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword)) return true
    }
    let cur: ts.Node | undefined = node.parent
    while (cur && (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur))) {
        cur = cur.parent
    }
    return Boolean(cur && ts.isExportAssignment(cur))
}

function fnBodyHasJsxOrDirectHook(body: ts.ConciseBody, imports: EcosystemImports): { hasJsx: boolean, callsHook: boolean } {
    let hasJsx = false
    let callsHook = false

    const walk = (n: ts.Node, inNestedFn: boolean) => {
        if (hasJsx && callsHook) return
        if (ts.isTypeNode(n)) return
        if (n !== body && (ts.isFunctionLike(n) || ts.isClassLike(n))) {
            // Do not walk into nested PascalCase component declarations
            if (isConcreteFunction(n)) {
                const nestedName = getNamedOwnerForFn(n, imports)
                if (nestedName && PASCAL_CASE_RE.test(nestedName)) return
            }
            if (ts.isClassLike(n)) return
            ts.forEachChild(n, ch => walk(ch, true))
            return
        }
        if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n) || ts.isJsxFragment(n)) {
            hasJsx = true
        }
        else if (!inNestedFn && ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && CUSTOM_HOOK_RE.test(callee.text)) {
                callsHook = true
            }
            else if (
                ts.isPropertyAccessExpression(callee)
                && ts.isIdentifier(callee.expression)
                && (imports.reactNamespaces.has(callee.expression.text)
                    || imports.tanstackNamespaces.has(callee.expression.text))
                && CUSTOM_HOOK_RE.test(callee.name.text)
            ) {
                callsHook = true
            }
            else if (matchTanstackQueryHook(n, imports) || matchSwrHook(n, imports)) {
                callsHook = true
            }
        }
        ts.forEachChild(n, ch => walk(ch, inNestedFn))
    }

    walk(body, false)
    return { hasJsx, callsHook }
}

function classifyReactUnit(
    fn: ConcreteFunction,
    imports: EcosystemImports,
): { name: string, kind: 'component' | 'hook' } | null {
    if (!fn.body) return null
    const owner = getNamedOwnerForFn(fn, imports)
    if (owner && CUSTOM_HOOK_RE.test(owner)) {
        return { name: owner, kind: 'hook' }
    }
    const wrapped = isWrappedInMemoOrForwardRef(fn, imports)
    const { hasJsx, callsHook } = fnBodyHasJsxOrDirectHook(fn.body, imports)
    if (owner && PASCAL_CASE_RE.test(owner) && (hasJsx || callsHook || wrapped)) {
        return { name: owner, kind: 'component' }
    }
    if (wrapped) {
        return { name: owner ?? 'AnonymousComponent', kind: 'component' }
    }
    if (isDefaultExportFn(fn) && (hasJsx || callsHook)) {
        return { name: owner ?? 'default', kind: 'component' }
    }
    return null
}

function collectBindingNames(name: ts.BindingName, out: Set<string>): void {
    if (ts.isIdentifier(name)) {
        out.add(name.text)
        return
    }
    if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
        for (const el of name.elements) {
            if (ts.isOmittedExpression(el)) continue
            collectBindingNames(el.name, out)
        }
    }
}

function extractHookCallName(expr: ts.Expression, imports: EcosystemImports): string | null {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return null
    const callee = unwrapExpr(u.expression)
    if (ts.isIdentifier(callee)) {
        if (CUSTOM_HOOK_RE.test(callee.text) || imports.swrHookNames.has(callee.text) || imports.queryHookNames.has(callee.text)) {
            return callee.text
        }
    }
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
        if (
            imports.reactNamespaces.has(callee.expression.text)
            || imports.tanstackNamespaces.has(callee.expression.text)
            || imports.swrNamespaces.has(callee.expression.text)
        ) {
            return callee.name.text
        }
    }
    return null
}

function collectReferencedIdentifiers(node: ts.Node, out: Set<string>): void {
    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (ts.isTypeNode(n) || ts.isTypeQueryNode(n) || ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n)) {
            return
        }
        if (ts.isPropertyAccessExpression(n)) {
            walk(n.expression, shadowed)
            return
        }
        if (ts.isPropertyAssignment(n)) {
            if (ts.isComputedPropertyName(n.name)) walk(n.name.expression, shadowed)
            walk(n.initializer, shadowed)
            return
        }
        if (ts.isShorthandPropertyAssignment(n)) {
            if (!shadowed.has(n.name.text)) out.add(n.name.text)
            if (n.objectAssignmentInitializer) walk(n.objectAssignmentInitializer, shadowed)
            return
        }
        if (isConcreteFunction(n)) {
            const innerShadow = new Set(shadowed)
            for (const p of n.parameters) collectBindingNames(p.name, innerShadow)
            if (n.body) walk(n.body, innerShadow)
            return
        }
        if (ts.isVariableDeclaration(n)) {
            if (n.initializer) walk(n.initializer, shadowed)
            return
        }
        if (ts.isIdentifier(n)) {
            if (
                ts.isBreakOrContinueStatement(n.parent)
                || (ts.isLabeledStatement(n.parent) && n.parent.label === n)
                || (ts.isMethodDeclaration(n.parent) && n.parent.name === n)
            ) {
                return
            }
            if (!shadowed.has(n.text)) out.add(n.text)
            return
        }
        ts.forEachChild(n, ch => walk(ch, shadowed))
    }
    walk(node, new Set())
}

function collectUnitScope(
    fn: ConcreteFunction,
    name: string,
    kind: 'component' | 'hook',
    imports: EcosystemImports,
): UnitScope {
    const reactiveVars = new Map<string, ReactiveVarInfo>()
    const stateSetters = new Map<string, string | null>()
    const stateVars = new Set<string>()
    const refVars = new Set<string>()
    const localConsts = new Map<string, ts.Expression>()
    const localFns = new Map<string, ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration>()
    const queryDataVars = new Set<string>()
    const queryResultVars = new Set<string>()
    const queryStatusVars = new Set<string>()
    const queryDataSourceHook = new Map<string, string>()

    // 1. Collect function parameters (props / hook params)
    for (const param of fn.parameters) {
        const paramNames = new Set<string>()
        collectBindingNames(param.name, paramNames)
        for (const pName of paramNames) {
            if (CALLBACK_PROP_RE.test(pName) || SETTER_OR_ACTION_RE.test(pName)) continue
            reactiveVars.set(pName, { name: pName, source: 'param' })
        }
    }

    const body = fn.body!

    const recordQueryDestructuring = (binding: ts.ObjectBindingPattern, hookName: string) => {
        for (const el of binding.elements) {
            const propName = el.propertyName
                ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : null)
                : (ts.isIdentifier(el.name) ? el.name.text : null)
            if (!propName) continue
            const bound = new Set<string>()
            collectBindingNames(el.name, bound)
            if (propName === 'data') {
                for (const b of bound) {
                    queryDataVars.add(b)
                    queryStatusVars.add(b)
                    queryDataSourceHook.set(b, hookName)
                    reactiveVars.set(b, { name: b, source: 'hook' })
                }
            }
            else if (QUERY_RESULT_STATUS_PROPS.has(propName)) {
                for (const b of bound) {
                    queryStatusVars.add(b)
                }
            }
        }
    }

    const visitStatementOrNode = (node: ts.Node) => {
        if (ts.isTypeNode(node)) return
        if (node !== body && (ts.isFunctionLike(node) || ts.isClassLike(node))) {
            if (ts.isFunctionDeclaration(node) && node.name) {
                localFns.set(node.name.text, node)
            }
            return
        }

        if (ts.isVariableDeclaration(node) && node.initializer) {
            const init = unwrapExpr(node.initializer)

            if (ts.isIdentifier(node.name)) {
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    localFns.set(node.name.text, init)
                    return
                }
                localConsts.set(node.name.text, init)
            }

            if (ts.isCallExpression(init)) {
                // useState / useReducer
                if (
                    matchReactHookCall(init, imports.useStateNames, imports.reactNamespaces)
                    || matchReactHookCall(init, imports.useReducerNames, imports.reactNamespaces)
                ) {
                    if (ts.isArrayBindingPattern(node.name)) {
                        const stateEl = node.name.elements[0]
                        const setterEl = node.name.elements[1]
                        let primaryStateName: string | null = null
                        if (stateEl && !ts.isOmittedExpression(stateEl)) {
                            const names = new Set<string>()
                            collectBindingNames(stateEl.name, names)
                            for (const s of names) {
                                if (!primaryStateName) primaryStateName = s
                                stateVars.add(s)
                                reactiveVars.set(s, { name: s, source: 'state' })
                            }
                        }
                        if (setterEl && !ts.isOmittedExpression(setterEl) && ts.isIdentifier(setterEl.name)) {
                            stateSetters.set(setterEl.name.text, primaryStateName)
                        }
                    }
                    else if (ts.isIdentifier(node.name)) {
                        stateVars.add(node.name.text)
                        reactiveVars.set(node.name.text, { name: node.name.text, source: 'state' })
                    }
                    return
                }

                // useRef -> never reactive
                if (matchReactHookCall(init, imports.useRefNames, imports.reactNamespaces)) {
                    if (ts.isIdentifier(node.name)) refVars.add(node.name.text)
                    return
                }

                // useCallback -> never reactive
                if (matchReactHookCall(init, imports.useCallbackNames, imports.reactNamespaces)) {
                    const cbArg = init.arguments[0] ? unwrapExpr(init.arguments[0]) : null
                    if (ts.isIdentifier(node.name) && cbArg && (ts.isArrowFunction(cbArg) || ts.isFunctionExpression(cbArg))) {
                        localFns.set(node.name.text, cbArg)
                    }
                    return
                }

                // useMemo -> derived reactive if it references any reactive variable
                if (matchReactHookCall(init, imports.useMemoNames, imports.reactNamespaces)) {
                    const refs = new Set<string>()
                    collectReferencedIdentifiers(init, refs)
                    const reactiveDeps = expandReactiveDeps(refs, reactiveVars)
                    if (reactiveDeps.size > 0) {
                        const bound = new Set<string>()
                        collectBindingNames(node.name, bound)
                        for (const b of bound) {
                            reactiveVars.set(b, { name: b, source: 'derived', derivedFrom: reactiveDeps })
                        }
                    }
                    return
                }

                // useContext -> reactive
                if (matchReactHookCall(init, imports.useContextNames, imports.reactNamespaces)) {
                    const bound = new Set<string>()
                    collectBindingNames(node.name, bound)
                    for (const b of bound) {
                        if (CALLBACK_PROP_RE.test(b) || SETTER_OR_ACTION_RE.test(b)) continue
                        reactiveVars.set(b, { name: b, source: 'context' })
                    }
                    return
                }

                // TanStack Query / SWR hooks
                const queryHook = matchTanstackQueryHook(init, imports) ?? matchSwrHook(init, imports)
                if (queryHook) {
                    if (ts.isObjectBindingPattern(node.name)) {
                        recordQueryDestructuring(node.name, queryHook)
                    }
                    else if (ts.isIdentifier(node.name)) {
                        queryResultVars.add(node.name.text)
                        queryDataSourceHook.set(node.name.text, queryHook)
                        reactiveVars.set(node.name.text, { name: node.name.text, source: 'hook' })
                    }
                    return
                }

                // Other custom hooks (e.g. useAuthStore, useParams, useSearchParams, useAtom, useSelector)
                const otherHook = extractHookCallName(init, imports)
                if (otherHook) {
                    if (NON_REACTIVE_HOOKS.has(otherHook) || SERVICE_HOOK_SUFFIX_RE.test(otherHook)) {
                        return
                    }
                    if (ts.isArrayBindingPattern(node.name)) {
                        for (let idx = 0; idx < node.name.elements.length; idx++) {
                            const el = node.name.elements[idx]
                            if (ts.isOmittedExpression(el)) continue
                            const bound = new Set<string>()
                            collectBindingNames(el.name, bound)
                            for (const b of bound) {
                                if (idx === 1 && (SETTER_OR_ACTION_RE.test(b) || otherHook === 'useTransition')) continue
                                if (CALLBACK_PROP_RE.test(b) || SETTER_OR_ACTION_RE.test(b)) continue
                                reactiveVars.set(b, { name: b, source: 'hook' })
                            }
                        }
                    }
                    else {
                        const bound = new Set<string>()
                        collectBindingNames(node.name, bound)
                        for (const b of bound) {
                            if (CALLBACK_PROP_RE.test(b) || SETTER_OR_ACTION_RE.test(b)) continue
                            reactiveVars.set(b, { name: b, source: 'hook' })
                        }
                    }
                    return
                }
            }

            // Secondary destructuring from a query result object: `const { data } = query`
            if (ts.isIdentifier(init) && queryResultVars.has(init.text) && ts.isObjectBindingPattern(node.name)) {
                recordQueryDestructuring(node.name, queryDataSourceHook.get(init.text) ?? 'useQuery')
                return
            }

            // Plain derived local variable referencing reactive vars (e.g. `const url = \`/users/${userId}\``)
            const refs = new Set<string>()
            collectReferencedIdentifiers(init, refs)
            const reactiveDeps = expandReactiveDeps(refs, reactiveVars)
            if (reactiveDeps.size > 0) {
                const bound = new Set<string>()
                collectBindingNames(node.name, bound)
                for (const b of bound) {
                    if (CALLBACK_PROP_RE.test(b) || SETTER_OR_ACTION_RE.test(b)) continue
                    reactiveVars.set(b, { name: b, source: 'derived', derivedFrom: reactiveDeps })
                }
            }
            return
        }

        ts.forEachChild(node, visitStatementOrNode)
    }

    visitStatementOrNode(body)

    return {
        name,
        kind,
        fn,
        body,
        reactiveVars,
        stateSetters,
        stateVars,
        refVars,
        localConsts,
        localFns,
        queryDataVars,
        queryResultVars,
        queryStatusVars,
        queryDataSourceHook,
    }
}

function expandReactiveDeps(
    refs: ReadonlySet<string>,
    reactiveVars: ReadonlyMap<string, ReactiveVarInfo>,
): Set<string> {
    const out = new Set<string>()
    for (const r of refs) {
        const info = reactiveVars.get(r)
        if (!info) continue
        if (info.source === 'derived' && info.derivedFrom && info.derivedFrom.size > 0) {
            for (const dep of info.derivedFrom) out.add(dep)
        }
        else {
            out.add(r)
        }
    }
    return out
}

// ---------------------------------------------------------------------------
// Rule 1: query-client-in-render
// ---------------------------------------------------------------------------

function isRefGuardedNewExpr(newExpr: ts.NewExpression, refVars: ReadonlySet<string>, stopAt: ts.Node): boolean {
    let cur: ts.Node | undefined = newExpr.parent
    while (cur && cur !== stopAt) {
        // `clientRef.current ??= new QueryClient()` or `clientRef.current = clientRef.current ?? new QueryClient()`
        if (ts.isBinaryExpression(cur)) {
            const op = cur.operatorToken.kind
            if (
                op === ts.SyntaxKind.QuestionQuestionEqualsToken
                || op === ts.SyntaxKind.BarBarEqualsToken
            ) {
                const lhs = unwrapExpr(cur.left)
                if (ts.isPropertyAccessExpression(lhs) && lhs.name.text === 'current') {
                    return true
                }
            }
            if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken) {
                const lhs = unwrapExpr(cur.left)
                if (ts.isPropertyAccessExpression(lhs) && lhs.name.text === 'current') {
                    return true
                }
            }
        }
        // `if (!clientRef.current) { clientRef.current = new QueryClient() }`
        if (ts.isIfStatement(cur) && exprMentionsRefCurrent(cur.expression, refVars)) {
            return true
        }
        // `clientRef.current ? clientRef.current : (clientRef.current = new QueryClient())`
        if (ts.isConditionalExpression(cur) && exprMentionsRefCurrent(cur.condition, refVars)) {
            return true
        }
        cur = cur.parent
    }
    return false
}

function exprMentionsRefCurrent(expr: ts.Node, refVars: ReadonlySet<string>): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found || ts.isTypeNode(n)) return
        if (ts.isPropertyAccessExpression(n) && n.name.text === 'current') {
            if (refVars.size === 0 || (ts.isIdentifier(n.expression) && refVars.has(n.expression.text))) {
                found = true
                return
            }
            // Any `somethingRef.current` check is a ref guard
            if (ts.isIdentifier(n.expression)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function isDirectArgToSafeClientHook(newExpr: ts.NewExpression, imports: EcosystemImports): boolean {
    let cur: ts.Node | undefined = newExpr.parent
    while (cur && (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur))) {
        cur = cur.parent
    }
    if (!cur || !ts.isCallExpression(cur)) return false
    return (
        matchReactHookCall(cur, imports.useStateNames, imports.reactNamespaces)
        || matchReactHookCall(cur, imports.useRefNames, imports.reactNamespaces)
        || matchReactHookCall(cur, imports.useMemoNames, imports.reactNamespaces)
    )
}

function checkQueryClientInRender(
    file: string,
    sf: ts.SourceFile,
    scope: UnitScope,
    imports: EcosystemImports,
    suppressions: SuppressionInfo,
    lineOf: (pos: number) => number,
    out: QueryRenderBug[],
): void {
    if (scope.kind !== 'component' || !imports.hasTanstack) return

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        // Do not descend into nested functions (useState(() => ...), useMemo(() => ...), useEffect, event handlers)
        if (n !== scope.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

        if (ts.isNewExpression(n) && isQueryClientCtor(n.expression, imports)) {
            if (
                !isDirectArgToSafeClientHook(n, imports)
                && !isRefGuardedNewExpr(n, scope.refVars, scope.body)
                && !isSuppressedAtNode(sf, n, suppressions, lineOf)
            ) {
                const line = lineOf(n.getStart(sf))
                out.push({
                    kind: 'query-client-in-render',
                    file,
                    component: scope.name,
                    symbol: 'QueryClient',
                    line,
                    detail: `\`new QueryClient()\` is instantiated directly in ${scope.name}'s render body, wiping the entire TanStack Query cache on every re-render`,
                    fix: `Move \`new QueryClient()\` to module scope or initialize it lazily via \`const [queryClient] = useState(() => new QueryClient())\`.`,
                })
            }
            return
        }

        ts.forEachChild(n, walk)
    }

    walk(scope.body)
}

// ---------------------------------------------------------------------------
// Rules 2 & 5: query-key-missing-dep & swr-key-missing-dep
// ---------------------------------------------------------------------------

function extractMemberChain(node: ts.Expression): { root: string, path: string[] } | null {
    const u = unwrapExpr(node)
    if (ts.isIdentifier(u)) {
        return { root: u.text, path: [u.text] }
    }
    if (ts.isPropertyAccessExpression(u)) {
        const base = extractMemberChain(u.expression)
        if (!base) return null
        return { root: base.root, path: [...base.path, u.name.text] }
    }
    if (ts.isElementAccessExpression(u)) {
        const base = extractMemberChain(u.expression)
        if (!base) return null
        const arg = unwrapExpr(u.argumentExpression)
        if (ts.isStringLiteral(arg) || ts.isNumericLiteral(arg)) {
            return { root: base.root, path: [...base.path, arg.text] }
        }
        return base
    }
    return null
}

function collectAccessPathsInKey(
    expr: ts.Expression,
    localConsts: ReadonlyMap<string, ts.Expression>,
    localFns: ReadonlyMap<string, ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration>,
    imports: EcosystemImports,
): { paths: string[][], opaque: boolean } {
    const paths: string[][] = []
    let opaque = false
    const visitedConsts = new Set<string>()

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n) || ts.isTypeQueryNode(n)) return

        if (ts.isSpreadElement(n)) {
            const inner = unwrapExpr(n.expression)
            if (ts.isArrayLiteralExpression(inner)) {
                walk(inner)
                return
            }
            if (ts.isIdentifier(inner)) {
                const resolved = localConsts.get(inner.text)
                if (resolved && !visitedConsts.has(inner.text)) {
                    visitedConsts.add(inner.text)
                    walk(resolved)
                    visitedConsts.delete(inner.text)
                    return
                }
            }
            opaque = true
            return
        }

        // Resolve local zero-arg key helper function calls: `getKey()`
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && n.arguments.length === 0) {
                const localFn = localFns.get(callee.text)
                if (localFn?.body && !visitedConsts.has(`fn:${callee.text}`)) {
                    visitedConsts.add(`fn:${callee.text}`)
                    walk(localFn.body)
                    visitedConsts.delete(`fn:${callee.text}`)
                    return
                }
            }
            // Also unwrap `useMemo(() => [...], [...])`
            if (matchReactHookCall(n, imports.useMemoNames, imports.reactNamespaces)) {
                const cb = n.arguments[0] ? unwrapExpr(n.arguments[0]) : null
                if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) {
                    walk(cb.body)
                    return
                }
            }
            // Walk call arguments and callee expression (skipping method name itself)
            if (ts.isPropertyAccessExpression(callee)) {
                walk(callee.expression)
            }
            for (const arg of n.arguments) walk(arg)
            return
        }

        if (ts.isPropertyAccessExpression(n)) {
            // If this is the callee of a call expression (like `id.trim()`), the receiver is the data path
            const chain = extractMemberChain(n)
            if (chain) {
                paths.push(chain.path)
                // Also record root if a local const is being accessed
                return
            }
            walk(n.expression)
            return
        }

        if (ts.isElementAccessExpression(n)) {
            const chain = extractMemberChain(n)
            if (chain) paths.push(chain.path)
            const arg = unwrapExpr(n.argumentExpression)
            if (!ts.isStringLiteral(arg) && !ts.isNumericLiteral(arg)) {
                walk(arg)
            }
            if (!chain) walk(n.expression)
            return
        }

        if (ts.isPropertyAssignment(n)) {
            if (ts.isComputedPropertyName(n.name)) walk(n.name.expression)
            walk(n.initializer)
            return
        }

        if (ts.isShorthandPropertyAssignment(n)) {
            paths.push([n.name.text])
            if (n.objectAssignmentInitializer) walk(n.objectAssignmentInitializer)
            return
        }

        if (ts.isIdentifier(n)) {
            paths.push([n.text])
            // If this identifier is a local const derived expression (e.g. `const id = filter.id`), also walk its initializer
            const resolved = localConsts.get(n.text)
            if (resolved && !visitedConsts.has(n.text)) {
                visitedConsts.add(n.text)
                walk(resolved)
                visitedConsts.delete(n.text)
            }
            return
        }

        ts.forEachChild(n, walk)
    }

    walk(expr)
    return { paths, opaque }
}

function collectReactiveRefsInFn(
    fnNode: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | ts.MethodDeclaration,
    reactiveVars: ReadonlyMap<string, ReactiveVarInfo>,
): AccessRef[] {
    if (!fnNode.body) return []
    const refs: AccessRef[] = []

    const initialShadow = new Set<string>()
    for (const p of fnNode.parameters) collectBindingNames(p.name, initialShadow)

    const collectBlockDecls = (block: ts.Block, target: Set<string>) => {
        for (const stmt of block.statements) {
            if (ts.isVariableStatement(stmt)) {
                for (const d of stmt.declarationList.declarations) {
                    collectBindingNames(d.name, target)
                }
            }
            else if (ts.isFunctionDeclaration(stmt) && stmt.name) {
                target.add(stmt.name.text)
            }
        }
    }

    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (ts.isTypeNode(n) || ts.isTypeQueryNode(n) || ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n)) {
            return
        }

        if (ts.isBlock(n)) {
            const nextShadow = new Set(shadowed)
            collectBlockDecls(n, nextShadow)
            for (const stmt of n.statements) walk(stmt, nextShadow)
            return
        }

        if (ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n)) {
            const nextShadow = new Set(shadowed)
            if (n.initializer && ts.isVariableDeclarationList(n.initializer)) {
                for (const d of n.initializer.declarations) collectBindingNames(d.name, nextShadow)
            }
            ts.forEachChild(n, ch => walk(ch, nextShadow))
            return
        }

        if (ts.isCatchClause(n)) {
            const nextShadow = new Set(shadowed)
            if (n.variableDeclaration) collectBindingNames(n.variableDeclaration.name, nextShadow)
            walk(n.block, nextShadow)
            return
        }

        if (n !== fnNode && isConcreteFunction(n)) {
            const nextShadow = new Set(shadowed)
            for (const p of n.parameters) collectBindingNames(p.name, nextShadow)
            if (n.body) walk(n.body, nextShadow)
            return
        }

        if (ts.isVariableDeclaration(n)) {
            if (n.initializer) walk(n.initializer, shadowed)
            return
        }

        if (ts.isPropertyAssignment(n)) {
            if (ts.isComputedPropertyName(n.name)) walk(n.name.expression, shadowed)
            walk(n.initializer, shadowed)
            return
        }

        if (ts.isShorthandPropertyAssignment(n)) {
            const id = n.name.text
            if (!shadowed.has(id) && reactiveVars.has(id)) {
                refs.push({ root: id, path: [id], isCalleeOnly: false, isServiceMethodReceiver: false })
            }
            if (n.objectAssignmentInitializer) walk(n.objectAssignmentInitializer, shadowed)
            return
        }

        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            // Direct call `fn(...)`: if `fn` is an identifier, it's being invoked as a function (callback/helper)
            if (ts.isIdentifier(callee)) {
                if (!shadowed.has(callee.text) && reactiveVars.has(callee.text)) {
                    refs.push({ root: callee.text, path: [callee.text], isCalleeOnly: true, isServiceMethodReceiver: false })
                }
                for (const arg of n.arguments) walk(arg, shadowed)
                return
            }
            // Method call `obj.method(...)`
            if (ts.isPropertyAccessExpression(callee)) {
                const methodName = callee.name.text
                const receiverChain = extractMemberChain(callee.expression)
                if (receiverChain && !shadowed.has(receiverChain.root) && reactiveVars.has(receiverChain.root)) {
                    const info = reactiveVars.get(receiverChain.root)!
                    const isServiceReceiver = !SAFE_DATA_METHODS.has(methodName)
                        && (info.source === 'context' || info.source === 'hook' || info.source === 'param')
                    // For `props.onSomething(...)`, ignore callback method calls on `props`
                    const isPropsCallback = receiverChain.root === 'props' && CALLBACK_PROP_RE.test(methodName)
                    if (!isPropsCallback) {
                        refs.push({
                            root: receiverChain.root,
                            path: receiverChain.path,
                            isCalleeOnly: false,
                            isServiceMethodReceiver: isServiceReceiver && info.source !== 'state',
                        })
                    }
                }
                else {
                    walk(callee.expression, shadowed)
                }
                for (const arg of n.arguments) walk(arg, shadowed)
                return
            }
        }

        if (ts.isPropertyAccessExpression(n)) {
            const chain = extractMemberChain(n)
            if (chain && !shadowed.has(chain.root) && reactiveVars.has(chain.root)) {
                // Skip `props.onClick` / `props.children`
                if (chain.root === 'props' && chain.path.length >= 2 && (CALLBACK_PROP_RE.test(chain.path[1]) || chain.path[1] === 'children')) {
                    return
                }
                refs.push({
                    root: chain.root,
                    path: chain.path,
                    isCalleeOnly: false,
                    isServiceMethodReceiver: false,
                })
                return
            }
            walk(n.expression, shadowed)
            return
        }

        if (ts.isElementAccessExpression(n)) {
            const chain = extractMemberChain(n)
            if (chain && !shadowed.has(chain.root) && reactiveVars.has(chain.root)) {
                refs.push({
                    root: chain.root,
                    path: chain.path,
                    isCalleeOnly: false,
                    isServiceMethodReceiver: false,
                })
            }
            else {
                walk(n.expression, shadowed)
            }
            const arg = unwrapExpr(n.argumentExpression)
            if (!ts.isStringLiteral(arg) && !ts.isNumericLiteral(arg)) {
                walk(arg, shadowed)
            }
            return
        }

        if (ts.isIdentifier(n)) {
            if (
                ts.isBreakOrContinueStatement(n.parent)
                || (ts.isLabeledStatement(n.parent) && n.parent.label === n)
            ) {
                return
            }
            if (!shadowed.has(n.text) && reactiveVars.has(n.text)) {
                refs.push({
                    root: n.text,
                    path: [n.text],
                    isCalleeOnly: false,
                    isServiceMethodReceiver: false,
                })
            }
            return
        }

        ts.forEachChild(n, ch => walk(ch, shadowed))
    }

    walk(fnNode.body, initialShadow)
    return refs
}

function isPathCoveredByKey(refPath: readonly string[], keyPaths: readonly string[][]): boolean {
    for (const kp of keyPaths) {
        if (kp.length > refPath.length) continue
        let prefixMatch = true
        for (let i = 0; i < kp.length; i++) {
            if (kp[i] !== refPath[i]) {
                prefixMatch = false
                break
            }
        }
        if (prefixMatch) return true
    }
    return false
}

function findMissingKeyDeps(
    keyExpr: ts.Expression,
    fnNode: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | ts.MethodDeclaration,
    scope: UnitScope,
    imports: EcosystemImports,
): string[] {
    let resolvedKey = unwrapExpr(keyExpr)
    const seen = new Set<string>()
    while (ts.isIdentifier(resolvedKey)) {
        if (seen.has(resolvedKey.text)) return []
        seen.add(resolvedKey.text)
        const init = scope.localConsts.get(resolvedKey.text)
        if (!init) {
            // Opaque identifier (e.g. prop/param `queryKey` or external key): skip to avoid FP
            return []
        }
        resolvedKey = unwrapExpr(init)
    }

    // Conditional disabled literal keys like `null` / `false` / `undefined` in SWR
    if (
        resolvedKey.kind === ts.SyntaxKind.NullKeyword
        || resolvedKey.kind === ts.SyntaxKind.FalseKeyword
        || (ts.isIdentifier(resolvedKey) && resolvedKey.text === 'undefined')
    ) {
        return []
    }

    const { paths: keyPaths, opaque } = collectAccessPathsInKey(
        resolvedKey,
        scope.localConsts,
        scope.localFns,
        imports,
    )
    if (opaque) return []

    const rawRefs = collectReactiveRefsInFn(fnNode, scope.reactiveVars)
    if (rawRefs.length === 0) return []

    // Filter out identifiers that are ONLY used as direct callees (`fn(...)`) or service receivers (`api.get(...)`)
    const nonTrivialRoots = new Set<string>()
    for (const r of rawRefs) {
        if (!r.isCalleeOnly && !r.isServiceMethodReceiver) {
            nonTrivialRoots.add(r.root)
        }
    }

    const missing = new Set<string>()
    for (const r of rawRefs) {
        if (r.isCalleeOnly || r.isServiceMethodReceiver) continue
        if (!nonTrivialRoots.has(r.root)) continue

        const info = scope.reactiveVars.get(r.root)
        if (!info) continue

        if (isPathCoveredByKey(r.path, keyPaths)) continue

        // If `r.root` is a derived local variable (e.g. `const url = \`/users/${userId}\``),
        // check whether all its underlying reactive dependencies are covered by `queryKey`.
        if (info.source === 'derived' && info.derivedFrom && info.derivedFrom.size > 0) {
            for (const dep of info.derivedFrom) {
                if (!isPathCoveredByKey([dep], keyPaths)) {
                    missing.add(dep)
                }
            }
            continue
        }

        // Format readable dep label: `props.userId` if root is `props` with property, else `r.root` or `r.path.join('.')`
        const label = r.root === 'props' && r.path.length > 1
            ? r.path.slice(0, 2).join('.')
            : r.path.length > 1 && keyPaths.some(kp => kp[0] === r.root)
                ? r.path.slice(0, 2).join('.')
                : r.root
        missing.add(label)
    }

    return [...missing].sort()
}

interface ExtractedQueryCall {
    hookName: string
    keyExpr: ts.Expression | null
    fnNode: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | ts.MethodDeclaration | null
    isInlineFn: boolean
}

function extractTanstackQueryCall(
    call: ts.CallExpression,
    imports: EcosystemImports,
    localFns?: ReadonlyMap<string, ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration>,
): ExtractedQueryCall | null {
    const hookName = matchTanstackQueryHook(call, imports)
    if (!hookName || call.arguments.length === 0) return null

    let firstArg = unwrapExpr(call.arguments[0])
    // Unwrap `queryOptions({ queryKey, queryFn })`
    if (ts.isCallExpression(firstArg)) {
        const callee = unwrapExpr(firstArg.expression)
        const isQueryOpts = (ts.isIdentifier(callee) && imports.queryOptionsNames.has(callee.text))
            || (
                ts.isPropertyAccessExpression(callee)
                && ts.isIdentifier(callee.expression)
                && imports.tanstackNamespaces.has(callee.expression.text)
                && (callee.name.text === 'queryOptions' || callee.name.text === 'infiniteQueryOptions')
            )
        if (isQueryOpts && firstArg.arguments[0]) {
            firstArg = unwrapExpr(firstArg.arguments[0])
        }
    }

    // Object options form: `useQuery({ queryKey, queryFn })`
    if (ts.isObjectLiteralExpression(firstArg)) {
        let keyExpr: ts.Expression | null = null
        let fnNode: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | ts.MethodDeclaration | null = null
        let isInlineFn = false

        for (const prop of firstArg.properties) {
            if (ts.isPropertyAssignment(prop)) {
                const propName = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : null
                if (propName === 'queryKey') {
                    keyExpr = prop.initializer
                }
                else if (propName === 'queryFn') {
                    const init = unwrapExpr(prop.initializer)
                    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                        fnNode = init
                        isInlineFn = true
                    }
                    else if (ts.isIdentifier(init) && localFns?.has(init.text)) {
                        fnNode = localFns.get(init.text)!
                        isInlineFn = false
                    }
                }
            }
            else if (ts.isShorthandPropertyAssignment(prop)) {
                if (prop.name.text === 'queryKey') {
                    keyExpr = prop.name
                }
                else if (prop.name.text === 'queryFn' && localFns?.has('queryFn')) {
                    fnNode = localFns.get('queryFn')!
                    isInlineFn = false
                }
            }
            else if (ts.isMethodDeclaration(prop)) {
                const propName = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : null
                if (propName === 'queryFn') {
                    fnNode = prop
                    isInlineFn = true
                }
            }
        }
        return { hookName, keyExpr, fnNode, isInlineFn }
    }

    // Legacy 2-arg / 3-arg form: `useQuery(queryKey, queryFn, options?)`
    if (call.arguments.length >= 2) {
        const secondArg = unwrapExpr(call.arguments[1])
        let fnNode: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | null = null
        let isInlineFn = false
        if (ts.isArrowFunction(secondArg) || ts.isFunctionExpression(secondArg)) {
            fnNode = secondArg
            isInlineFn = true
        }
        else if (ts.isIdentifier(secondArg) && localFns?.has(secondArg.text)) {
            fnNode = localFns.get(secondArg.text)!
            isInlineFn = false
        }
        return { hookName, keyExpr: firstArg, fnNode, isInlineFn }
    }

    return null
}

function checkQueryAndSwrKeysInScope(
    file: string,
    sf: ts.SourceFile,
    scope: UnitScope,
    imports: EcosystemImports,
    suppressions: SuppressionInfo,
    lineOf: (pos: number) => number,
    renderBugs: QueryRenderBug[],
): void {
    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== scope.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

        if (ts.isCallExpression(n)) {
            // TanStack Query
            if (imports.hasTanstack) {
                const extracted = extractTanstackQueryCall(n, imports, scope.localFns)
                if (extracted && extracted.keyExpr && extracted.fnNode && !isSuppressedAtNode(sf, n, suppressions, lineOf)) {
                    const missing = findMissingKeyDeps(extracted.keyExpr, extracted.fnNode, scope, imports)
                    if (missing.length > 0) {
                        const line = lineOf(n.getStart(sf))
                        renderBugs.push({
                            kind: 'query-key-missing-dep',
                            file,
                            component: scope.name,
                            symbol: `${extracted.hookName}(${missing.join(', ')})`,
                            line,
                            detail: `${extracted.hookName} queryFn references reactive [${missing.join(', ')}] not included in queryKey; cache entries will collide and fail to refetch when they change`,
                            fix: `Add [${missing.join(', ')}] to queryKey so TanStack Query caches and refetches per unique input.`,
                        })
                    }
                }
            }

            // SWR
            if (imports.hasSwr) {
                const swrHook = matchSwrHook(n, imports)
                if (swrHook && n.arguments.length >= 2 && !isSuppressedAtNode(sf, n, suppressions, lineOf)) {
                    const keyArg = n.arguments[0]
                    const fetcherArg = unwrapExpr(n.arguments[1])
                    let fetcherFn: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | null = null
                    if (ts.isArrowFunction(fetcherArg) || ts.isFunctionExpression(fetcherArg)) {
                        fetcherFn = fetcherArg
                    }
                    else if (ts.isIdentifier(fetcherArg) && scope.localFns.has(fetcherArg.text)) {
                        fetcherFn = scope.localFns.get(fetcherArg.text)!
                    }
                    if (fetcherFn) {
                        const missing = findMissingKeyDeps(keyArg, fetcherFn, scope, imports)
                        if (missing.length > 0) {
                            const line = lineOf(n.getStart(sf))
                            renderBugs.push({
                                kind: 'swr-key-missing-dep',
                                file,
                                component: scope.name,
                                symbol: `${swrHook}(${missing.join(', ')})`,
                                line,
                                detail: `${swrHook} fetcher references reactive [${missing.join(', ')}] not included in the SWR key; stale cache entries will be served across changes`,
                                fix: `Include [${missing.join(', ')}] in the SWR key (e.g. a template string or tuple key \`[url, ${missing.join(', ')}]\`).`,
                            })
                        }
                    }
                }
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(scope.body)
}

// ---------------------------------------------------------------------------
// Rule 3: query-data-effect-mirror
// ---------------------------------------------------------------------------

function exprUsesQueryData(
    expr: ts.Node,
    queryDataVars: ReadonlySet<string>,
    queryResultVars: ReadonlySet<string>,
    localTainted: ReadonlySet<string>,
): string | null {
    let hit: string | null = null
    const walk = (n: ts.Node) => {
        if (hit || ts.isTypeNode(n)) return
        if (ts.isPropertyAccessExpression(n)) {
            const recv = unwrapExpr(n.expression)
            if (ts.isIdentifier(recv) && queryResultVars.has(recv.text) && n.name.text === 'data') {
                hit = `${recv.text}.data`
                return
            }
            walk(n.expression)
            return
        }
        if (ts.isPropertyAssignment(n)) {
            if (ts.isComputedPropertyName(n.name)) walk(n.name.expression)
            walk(n.initializer)
            return
        }
        if (ts.isShorthandPropertyAssignment(n)) {
            const name = n.name.text
            if (queryDataVars.has(name) || localTainted.has(name)) {
                hit = name
                return
            }
            return
        }
        if (ts.isIdentifier(n)) {
            if (queryDataVars.has(n.text) || localTainted.has(n.text)) {
                hit = n.text
                return
            }
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return hit
}

function isDirtyOrInitGuardCondition(cond: ts.Expression, scope: UnitScope): boolean {
    let guarded = false
    const walk = (n: ts.Node) => {
        if (guarded || ts.isTypeNode(n)) return
        // Ref check: `initializedRef.current`, `seeded.current`, etc.
        if (ts.isPropertyAccessExpression(n) && n.name.text === 'current' && ts.isIdentifier(n.expression)) {
            guarded = true
            return
        }
        // Property check like `formState.isDirty`, `draft.length`, etc.
        if (ts.isPropertyAccessExpression(n)) {
            const prop = n.name.text
            const chain = extractMemberChain(n)
            if (chain && (scope.queryDataVars.has(chain.root) || scope.queryResultVars.has(chain.root))) {
                return
            }
            if (DIRTY_OR_INIT_NAME_RE.test(prop)) {
                guarded = true
                return
            }
            walk(n.expression)
            return
        }
        if (ts.isIdentifier(n)) {
            const id = n.text
            if (id === 'undefined' || id === 'null' || id === 'NaN' || id === 'Array' || id === 'Boolean' || id === 'Object') {
                return
            }
            if (scope.queryDataVars.has(id) || scope.queryResultVars.has(id) || scope.queryStatusVars.has(id)) {
                return
            }
            // Any local useState/useReducer var (e.g. `isDirty`, `draft`, `selectedId`, `initialized`)
            // OR any dirty/init-named identifier OR any non-query guard variable
            if (scope.stateVars.has(id) || scope.refVars.has(id) || DIRTY_OR_INIT_NAME_RE.test(id) || scope.reactiveVars.has(id)) {
                guarded = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(cond)
    return guarded
}

function stmtExitsBlock(stmt: ts.Statement): boolean {
    if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true
    if (ts.isBlock(stmt)) {
        return stmt.statements.some(s => ts.isReturnStatement(s) || ts.isThrowStatement(s))
    }
    return false
}

function checkQueryDataEffectMirror(
    file: string,
    sf: ts.SourceFile,
    scope: UnitScope,
    imports: EcosystemImports,
    suppressions: SuppressionInfo,
    lineOf: (pos: number) => number,
    effectHazards: QueryEffectHazard[],
): void {
    if (scope.stateSetters.size === 0) return
    if (scope.queryDataVars.size === 0 && scope.queryResultVars.size === 0) return

    const walkUnit = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== scope.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return

        if (ts.isCallExpression(n)) {
            const isEffect = matchReactHookCall(n, imports.useEffectNames, imports.reactNamespaces)
            const isLayoutEffect = !isEffect && matchReactHookCall(n, imports.useLayoutEffectNames, imports.reactNamespaces)
            if ((isEffect || isLayoutEffect) && !isSuppressedAtNode(sf, n, suppressions, lineOf)) {
                const effectName = isLayoutEffect ? 'useLayoutEffect' : 'useEffect'
                const cbArg = n.arguments[0] ? unwrapExpr(n.arguments[0]) : null
                const depsArg = n.arguments[1] ? unwrapExpr(n.arguments[1]) : null
                // Explicit empty deps `[]` runs only once on mount, not on refetches
                if (depsArg && ts.isArrayLiteralExpression(depsArg) && depsArg.elements.length === 0) {
                    return
                }
                if (cbArg && (ts.isArrowFunction(cbArg) || ts.isFunctionExpression(cbArg))) {
                    const hit = findUnguardedMirrorInEffect(cbArg.body, scope)
                    if (hit) {
                        const line = lineOf(n.getStart(sf))
                        effectHazards.push({
                            kind: 'query-data-effect-mirror',
                            file,
                            component: scope.name,
                            symbol: `${hit.setter}(${hit.dataRef})`,
                            line,
                            detail: `${effectName} mirrors server-state \`${hit.dataRef}\` into local state via \`${hit.setter}(...)\` without a dirty/initialized guard, causing extra renders and clobbering local state on every refetch`,
                            fix: `Derive directly from \`${hit.dataRef}\` during render (or \`useMemo\`) instead of duplicating server state into \`useState\`; if seeding an editable draft, guard with a dirty/initialized ref or key-based reset.`,
                        })
                    }
                }
                return
            }
        }

        ts.forEachChild(n, walkUnit)
    }

    walkUnit(scope.body)
}

function findUnguardedMirrorInEffect(
    body: ts.ConciseBody,
    scope: UnitScope,
): { setter: string, dataRef: string } | null {
    const localTainted = new Set<string>()

    const inspectExpr = (expr: ts.Expression, underGuard: boolean): { setter: string, dataRef: string } | null => {
        if (underGuard) return null
        const u = unwrapExpr(expr)
        if (ts.isFunctionLike(u)) return null

        if (ts.isBinaryExpression(u)) {
            const op = u.operatorToken.kind
            if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
                const leftGuard = isDirtyOrInitGuardCondition(u.left, scope)
                return inspectExpr(u.right, underGuard || leftGuard)
            }
        }
        if (ts.isConditionalExpression(u)) {
            const condGuard = isDirtyOrInitGuardCondition(u.condition, scope)
            if (condGuard) return null
            return inspectExpr(u.whenTrue, false) ?? inspectExpr(u.whenFalse, false)
        }
        if (ts.isCallExpression(u)) {
            const callee = unwrapExpr(u.expression)
            if (ts.isIdentifier(callee) && scope.stateSetters.has(callee.text) && u.arguments.length >= 1) {
                const arg0 = unwrapExpr(u.arguments[0])
                // Functional updater `setState(prev => ...)` explicitly merges/checks previous state -> skip
                if (ts.isArrowFunction(arg0) || ts.isFunctionExpression(arg0)) {
                    return null
                }
                const dataRef = exprUsesQueryData(arg0, scope.queryDataVars, scope.queryResultVars, localTainted)
                if (dataRef) {
                    return { setter: callee.text, dataRef }
                }
            }
        }
        return null
    }

    const inspectStmtList = (stmts: readonly ts.Statement[], underGuard: boolean): { setter: string, dataRef: string } | null => {
        let blockGuarded = underGuard
        for (const stmt of stmts) {
            if (blockGuarded) return null
            if (ts.isVariableStatement(stmt)) {
                for (const d of stmt.declarationList.declarations) {
                    if (d.initializer) {
                        const hit = exprUsesQueryData(d.initializer, scope.queryDataVars, scope.queryResultVars, localTainted)
                        if (hit) {
                            const names = new Set<string>()
                            collectBindingNames(d.name, names)
                            for (const nm of names) localTainted.add(nm)
                        }
                    }
                }
                continue
            }
            if (ts.isIfStatement(stmt)) {
                const isGuard = isDirtyOrInitGuardCondition(stmt.expression, scope)
                // Early return guard protects the rest of the block: `if (isDirty) return` / `if (initializedRef.current) return`
                if (isGuard && stmtExitsBlock(stmt.thenStatement)) {
                    blockGuarded = true
                    continue
                }
                if (isGuard) {
                    // Guarded `if (!isDirty) { setDraft(data) }` -> skip both branches
                    continue
                }
                const thenHit = inspectStmt(stmt.thenStatement, false)
                if (thenHit) return thenHit
                if (stmt.elseStatement) {
                    const elseHit = inspectStmt(stmt.elseStatement, false)
                    if (elseHit) return elseHit
                }
                continue
            }
            const hit = inspectStmt(stmt, false)
            if (hit) return hit
        }
        return null
    }

    const inspectStmt = (stmt: ts.Statement, underGuard: boolean): { setter: string, dataRef: string } | null => {
        if (underGuard) return null
        if (ts.isBlock(stmt)) return inspectStmtList(stmt.statements, false)
        if (ts.isExpressionStatement(stmt)) return inspectExpr(stmt.expression, false)
        if (ts.isIfStatement(stmt)) {
            if (isDirtyOrInitGuardCondition(stmt.expression, scope)) return null
            return inspectStmt(stmt.thenStatement, false)
                ?? (stmt.elseStatement ? inspectStmt(stmt.elseStatement, false) : null)
        }
        return null
    }

    if (ts.isBlock(body)) {
        return inspectStmtList(body.statements, false)
    }
    return inspectExpr(body, false)
}

// ---------------------------------------------------------------------------
// Rule 4: query-fn-ignores-signal
// ---------------------------------------------------------------------------

function isGlobalFetchCallee(expr: ts.Expression, shadowed: ReadonlySet<string>): boolean {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        return u.text === 'fetch' && !shadowed.has('fetch')
    }
    if (ts.isPropertyAccessExpression(u) && ts.isIdentifier(u.expression)) {
        return (u.expression.text === 'globalThis' || u.expression.text === 'window')
            && u.name.text === 'fetch'
            && !shadowed.has(u.expression.text)
    }
    return false
}

function objectExprHasSignalProp(
    expr: ts.Expression,
    localInits: ReadonlyMap<string, ts.Expression>,
    mutatedSignalVars: ReadonlySet<string>,
    visited: Set<string>,
): 'has-signal' | 'missing-signal' | 'unknown' {
    const u = unwrapExpr(expr)
    if (ts.isObjectLiteralExpression(u)) {
        let hasUnknownSpread = false
        for (const prop of u.properties) {
            if (ts.isPropertyAssignment(prop)) {
                const name = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : null
                if (name === 'signal') return 'has-signal'
            }
            else if (ts.isShorthandPropertyAssignment(prop)) {
                if (prop.name.text === 'signal') return 'has-signal'
            }
            else if (ts.isSpreadAssignment(prop)) {
                const spreadStatus = objectExprHasSignalProp(prop.expression, localInits, mutatedSignalVars, visited)
                if (spreadStatus === 'has-signal') return 'has-signal'
                if (spreadStatus === 'unknown') hasUnknownSpread = true
            }
        }
        return hasUnknownSpread ? 'unknown' : 'missing-signal'
    }
    if (ts.isIdentifier(u)) {
        if (mutatedSignalVars.has(u.text)) return 'has-signal'
        const local = localInits.get(u.text)
        if (local && !visited.has(u.text)) {
            visited.add(u.text)
            const res = objectExprHasSignalProp(local, localInits, mutatedSignalVars, visited)
            visited.delete(u.text)
            return res
        }
        return 'unknown'
    }
    return 'unknown'
}

function fetchCallPassesSignal(
    call: ts.CallExpression,
    localInits: ReadonlyMap<string, ts.Expression>,
    mutatedSignalVars: ReadonlySet<string>,
    queryFnAcceptsSignal: boolean,
): boolean {
    // Check `fetch(new Request(url, { signal }))`
    if (call.arguments.length === 1) {
        const arg0 = unwrapExpr(call.arguments[0])
        if (ts.isNewExpression(arg0)) {
            const ctor = unwrapExpr(arg0.expression)
            if (ts.isIdentifier(ctor) && ctor.text === 'Request' && arg0.arguments && arg0.arguments.length >= 2) {
                const reqInitStatus = objectExprHasSignalProp(arg0.arguments[1], localInits, mutatedSignalVars, new Set())
                return reqInitStatus !== 'missing-signal'
            }
        }
        return false
    }
    if (call.arguments.length < 2) return false
    const status = objectExprHasSignalProp(call.arguments[1], localInits, mutatedSignalVars, new Set())
    if (status === 'has-signal') return true
    if (status === 'missing-signal') return false
    // Opaque `init` object passed to `fetch(url, init)`: only treat as passing signal if `queryFn` accepted signal or it came from outside
    return queryFnAcceptsSignal ? true : false
}

function queryFnAcceptsSignalParam(fnNode: ts.ArrowFunction | ts.FunctionExpression | ts.MethodDeclaration): boolean {
    if (fnNode.parameters.length === 0) return false
    const p0 = fnNode.parameters[0].name
    if (ts.isIdentifier(p0)) return true
    if (ts.isObjectBindingPattern(p0)) {
        for (const el of p0.elements) {
            if (el.dotDotDotToken) return true
            const propName = el.propertyName
                ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : null)
                : (ts.isIdentifier(el.name) ? el.name.text : null)
            if (propName === 'signal') return true
        }
    }
    return false
}

function checkQueryFnIgnoresSignal(
    file: string,
    sf: ts.SourceFile,
    imports: EcosystemImports,
    suppressions: SuppressionInfo,
    lineOf: (pos: number) => number,
    perfBugs: QueryPerfBug[],
): void {
    if (!imports.hasTanstack) return

    const walkFile = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const extracted = extractTanstackQueryCall(n, imports)
            if (extracted && extracted.fnNode && extracted.isInlineFn && !ts.isFunctionDeclaration(extracted.fnNode)) {
                const fnNode = extracted.fnNode
                const body = fnNode.body
                if (body) {
                    const acceptsSignal = queryFnAcceptsSignalParam(fnNode)
                    const localInits = new Map<string, ts.Expression>()
                    const mutatedSignalVars = new Set<string>()
                    const initialShadow = new Set<string>()
                    for (const p of fnNode.parameters) collectBindingNames(p.name, initialShadow)

                    // First pass inside queryFn: collect local init objects and `opts.signal = ...` mutations
                    const collectLocals = (node: ts.Node) => {
                        if (ts.isTypeNode(node)) return
                        if (node !== body && ts.isFunctionLike(node)) return
                        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
                            localInits.set(node.name.text, node.initializer)
                        }
                        if (
                            ts.isBinaryExpression(node)
                            && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
                            && ts.isPropertyAccessExpression(node.left)
                            && node.left.name.text === 'signal'
                            && ts.isIdentifier(node.left.expression)
                        ) {
                            mutatedSignalVars.add(node.left.expression.text)
                        }
                        ts.forEachChild(node, collectLocals)
                    }
                    collectLocals(body)

                    // Second pass: inspect all direct `fetch(...)` calls inside `queryFn`
                    const inspectFetches = (node: ts.Node, shadowed: ReadonlySet<string>) => {
                        if (ts.isTypeNode(node)) return
                        if (node !== body && isConcreteFunction(node)) {
                            const nextShadow = new Set(shadowed)
                            for (const p of node.parameters) collectBindingNames(p.name, nextShadow)
                            if (node.body) inspectFetches(node.body, nextShadow)
                            return
                        }
                        if (ts.isBlock(node)) {
                            const nextShadow = new Set(shadowed)
                            for (const stmt of node.statements) {
                                if (ts.isVariableStatement(stmt)) {
                                    for (const d of stmt.declarationList.declarations) {
                                        collectBindingNames(d.name, nextShadow)
                                    }
                                }
                            }
                            for (const stmt of node.statements) inspectFetches(stmt, nextShadow)
                            return
                        }
                        if (ts.isCallExpression(node) && isGlobalFetchCallee(node.expression, shadowed)) {
                            if (
                                !fetchCallPassesSignal(node, localInits, mutatedSignalVars, acceptsSignal)
                                && !isSuppressedAtNode(sf, node, suppressions, lineOf)
                                && !isSuppressedAtNode(sf, n, suppressions, lineOf)
                            ) {
                                const line = lineOf(node.getStart(sf))
                                perfBugs.push({
                                    kind: 'query-fn-ignores-signal',
                                    file,
                                    symbol: `${extracted.hookName}:fetch`,
                                    line,
                                    detail: `${extracted.hookName} inline queryFn calls \`fetch(...)\` without forwarding TanStack Query's \`signal\`, so cancelled or superseded queries keep running in-flight`,
                                    fix: `Accept \`{ signal }\` in \`queryFn\` and pass it to \`fetch(url, { signal })\` so unmounts and key changes abort stale requests.`,
                                })
                            }
                        }
                        ts.forEachChild(node, ch => inspectFetches(ch, shadowed))
                    }
                    inspectFetches(body, initialShadow)
                }
            }
        }
        ts.forEachChild(n, walkFile)
    }

    walkFile(sf)
}

// ---------------------------------------------------------------------------
// Rule 6: swr-cache-provider-in-render
// ---------------------------------------------------------------------------

function objectLiteralHasProviderProp(obj: ts.ObjectLiteralExpression): boolean {
    for (const prop of obj.properties) {
        if (ts.isPropertyAssignment(prop) || ts.isMethodDeclaration(prop)) {
            const name = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : null
            if (name === 'provider') return true
        }
        else if (ts.isShorthandPropertyAssignment(prop)) {
            if (prop.name.text === 'provider') return true
        }
    }
    return false
}

function exprCreatesInlineSwrProvider(
    expr: ts.Expression,
    scope: UnitScope,
    imports: EcosystemImports,
): boolean {
    const u = unwrapExpr(expr)
    if (ts.isObjectLiteralExpression(u)) {
        return objectLiteralHasProviderProp(u)
    }
    // `<SWRConfig value={(parent) => ({ ...parent, provider: () => new Map() })}>`
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
        if (!ts.isBlock(u.body)) {
            const ret = unwrapExpr(u.body)
            return ts.isObjectLiteralExpression(ret) && objectLiteralHasProviderProp(ret)
        }
        for (const stmt of u.body.statements) {
            if (ts.isReturnStatement(stmt) && stmt.expression) {
                const ret = unwrapExpr(stmt.expression)
                if (ts.isObjectLiteralExpression(ret) && objectLiteralHasProviderProp(ret)) return true
            }
        }
        return false
    }
    // Local non-memoized `const config = { provider: () => new Map() }` in the same component render body
    if (ts.isIdentifier(u)) {
        const localInit = scope.localConsts.get(u.text)
        if (!localInit) return false
        const resolved = unwrapExpr(localInit)
        if (ts.isCallExpression(resolved)) {
            if (
                matchReactHookCall(resolved, imports.useMemoNames, imports.reactNamespaces)
                || matchReactHookCall(resolved, imports.useCallbackNames, imports.reactNamespaces)
                || matchReactHookCall(resolved, imports.useRefNames, imports.reactNamespaces)
            ) {
                return false
            }
        }
        return ts.isObjectLiteralExpression(resolved) && objectLiteralHasProviderProp(resolved)
    }
    return false
}

function checkSwrCacheProviderInRender(
    file: string,
    sf: ts.SourceFile,
    scope: UnitScope,
    imports: EcosystemImports,
    suppressions: SuppressionInfo,
    lineOf: (pos: number) => number,
    renderBugs: QueryRenderBug[],
): void {
    if (scope.kind !== 'component' || !imports.hasSwr) return
    if (imports.swrConfigNames.size === 0 && imports.swrNamespaces.size === 0) return

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (n !== scope.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) {
            // Do not descend into nested PascalCase components or callbacks
            return
        }

        if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
            if (isSwrConfigTagName(n.tagName, imports)) {
                for (const attr of n.attributes.properties) {
                    if (!ts.isJsxAttribute(attr)) continue
                    const attrName = ts.isIdentifier(attr.name) ? attr.name.text : null
                    if (attrName !== 'value' || !attr.initializer || !ts.isJsxExpression(attr.initializer) || !attr.initializer.expression) {
                        continue
                    }
                    if (
                        exprCreatesInlineSwrProvider(attr.initializer.expression, scope, imports)
                        && !isSuppressedAtNode(sf, attr, suppressions, lineOf)
                        && !isSuppressedAtNode(sf, n, suppressions, lineOf)
                    ) {
                        const line = lineOf(n.getStart(sf))
                        renderBugs.push({
                            kind: 'swr-cache-provider-in-render',
                            file,
                            component: scope.name,
                            symbol: 'SWRConfig',
                            line,
                            detail: `<SWRConfig value={{ provider: ... }}> creates a fresh config object with a cache provider on every render of ${scope.name}, resetting the SWR cache`,
                            fix: `Hoist the \`SWRConfig\` value object to module scope or memoize it with \`useMemo(() => ({ provider: () => new Map() }), [])\`.`,
                        })
                    }
                }
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(scope.body)
}

// ---------------------------------------------------------------------------
// File & Repository Entrypoint
// ---------------------------------------------------------------------------

function analyzeFile(
    file: string,
    source: string,
    renderBugs: QueryRenderBug[],
    effectHazards: QueryEffectHazard[],
    perfBugs: QueryPerfBug[],
): void {
    const sf = getParsedSourceFile(file, source)
    const imports = collectEcosystemImports(sf)
    if (!imports.hasAny) return

    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    const suppressions = collectSuppressionInfo(sf)

    // File-wide check for inline queryFn ignoring AbortSignal
    checkQueryFnIgnoresSignal(file, sf, imports, suppressions, lineOf, perfBugs)

    // Walk all React components and custom hooks in the file
    const walkUnits = (node: ts.Node) => {
        if (ts.isTypeNode(node)) return
        if (isConcreteFunction(node) && node.body) {
            const unit = classifyReactUnit(node, imports)
            if (unit) {
                const scope = collectUnitScope(node, unit.name, unit.kind, imports)
                checkQueryClientInRender(file, sf, scope, imports, suppressions, lineOf, renderBugs)
                checkQueryAndSwrKeysInScope(file, sf, scope, imports, suppressions, lineOf, renderBugs)
                checkQueryDataEffectMirror(file, sf, scope, imports, suppressions, lineOf, effectHazards)
                checkSwrCacheProviderInRender(file, sf, scope, imports, suppressions, lineOf, renderBugs)
            }
        }
        ts.forEachChild(node, walkUnits)
    }

    walkUnits(sf)
}

export function analyzeQueryEcosystem(
    sources: ReadonlyMap<string, string>,
): EcosystemQueryFindings {
    const renderBugs: QueryRenderBug[] = []
    const memoLeaks: QueryMemoLeak[] = []
    const effectHazards: QueryEffectHazard[] = []
    const perfBugs: QueryPerfBug[] = []

    for (const [rawFile, source] of sources) {
        const file = normalizePath(rawFile)
        if (!SUPPORTED_EXT_RE.test(file)) continue
        if (TEST_FILE_RE.test(file)) continue
        if (!FAST_GATE_RE.test(source)) continue
        analyzeFile(file, source, renderBugs, effectHazards, perfBugs)
    }

    renderBugs.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind))
    effectHazards.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind))
    perfBugs.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind))

    return {
        renderBugs,
        memoLeaks,
        effectHazards,
        perfBugs,
    }
}
