// KeepAlive / Offscreen / Activity Hidden-View Background Leak Analyzer.
//
// When a React application wraps primary views in `<KeepAlive active={...}>`,
// `<Activity>`, or `<Offscreen>` so tab/view switches hide them instead of
// unmounting them, effects and subscriptions inside those subtrees keep running
// forever in the background unless explicitly gated by an active/visible signal.
//
// Pipeline:
//   1. Index React components, local custom hooks, static/lazy imports, and
//      re-export chains across `fileContents` + `edges` (supplemented by `reactGraph`).
//   2. Discover `<KeepAlive>` / `<Activity>` / `<Offscreen>` JSX boundaries and
//      collect all direct JSX component children (unwrapping Suspense/Boundary/div/Fragment
//      wrappers and resolving React.lazy / lazyNamed wrappers).
//   3. BFS down the component render tree (up to `maxDepth`, default 5), pruning
//      edges where an active-aware ancestor conditionally unmounts the child
//      (`if (!active) return null`, `active && <Child />`, `active ? <Child /> : null`).
//   4. For each non-active-gated hosted component (and its directly called same-file
//      custom hooks), detect:
//      - `keepalive-unguarded-effect` (error): continuous active background work —
//        `setInterval`, looping `requestAnimationFrame`, or global
//        `window`/`document`/`globalThis.addEventListener` registered directly
//        inside `useEffect` / `useLayoutEffect` without an active/visibility guard.
//      - `keepalive-unguarded-effect` (advisory): local DOM observers
//        (`ResizeObserver`, `IntersectionObserver`, `MutationObserver`) registered
//        inside `useEffect` / `useLayoutEffect` without an active/visibility guard.
//      - `keepalive-unguarded-subscription` (advisory): `useSyncExternalStore`,
//        configured `hotSubscriptionHooks`, or `.subscribe(...)` inside an effect
//        without an active/visibility guard.

import * as path from 'node:path'
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'
import { getFileImports, isTestFilePath, lineOf, unwrapExpr } from './astUtils'
import type { DepEdge } from './graph'
import type { ReactGraphReport } from './reactGraph'
import type { SemanticFacts } from './semanticFacts'

export interface KeepAliveLeakConfig {
    enabled?: boolean
    /** JSX component names acting as keep-alive boundaries. Default: ['KeepAlive', 'Activity', 'Offscreen']. */
    keepAliveComponents?: readonly string[]
    /** Hook names returning active/visible state. Default: ['useViewActive', 'useIsActive', 'useKeepAliveActive', 'usePageVisible', 'useDocumentVisible']. */
    activeHooks?: readonly string[]
    /** Optional global/hot subscription hook names to flag as keepalive-unguarded-subscription when not active-gated. */
    hotSubscriptionHooks?: readonly string[]
    /** Max render-tree hops below a KeepAlive boundary (default: 5). */
    maxDepth?: number
    ignoreFiles?: readonly string[]
}

export type KeepAliveLeakKind = 'keepalive-unguarded-effect' | 'keepalive-unguarded-subscription'

export interface KeepAliveLeakFinding {
    kind: KeepAliveLeakKind
    severity: 'error' | 'advisory'
    file: string
    line: number
    component: string
    resource: string // e.g. 'setInterval', 'window.addEventListener(keydown)', 'ResizeObserver', 'useSyncExternalStore'
    keepAliveChain: string[] // e.g. ['App (KeepAlive)', 'FilesPanel', 'EditorPane']
    detail: string
    fix: string
}

export interface KeepAliveLeakReport {
    keepAliveRoots: string[]
    hostedComponents: number
    findings: KeepAliveLeakFinding[]
    unguardedEffects: number
    unguardedSubscriptions: number
}

export const EMPTY_KEEPALIVE_REPORT: KeepAliveLeakReport = {
    keepAliveRoots: [],
    hostedComponents: 0,
    findings: [],
    unguardedEffects: 0,
    unguardedSubscriptions: 0,
}

const DEFAULT_KEEPALIVE_COMPONENTS = ['KeepAlive', 'Activity', 'Offscreen'] as const
const DEFAULT_ACTIVE_HOOKS = [
    'useViewActive',
    'useIsActive',
    'useKeepAliveActive',
    'usePageVisible',
    'useDocumentVisible',
] as const
const DEFAULT_MAX_DEPTH = 5

const REACT_WRAPPER_HOCS = new Set(['observer', 'memo', 'forwardRef'])
const BUILTIN_JSX_WRAPPERS = new Set(['Fragment', 'Suspense', 'StrictMode', 'Profiler', 'Portal'])
const OBSERVER_CTORS = new Set(['ResizeObserver', 'IntersectionObserver', 'MutationObserver'])
const GLOBAL_LISTENER_TARGETS = new Set(['window', 'document', 'globalThis'])
const EFFECT_HOOK_NAMES = new Set(['useEffect', 'useLayoutEffect'])
const ACTIVE_PROP_RE = /^(?:active|isActive|visible|isVisible|shown|isShown|open|isOpen)$/
const EFFECT_ACTIVE_IDENT_RE = /^(?:active|isActive|viewActive|visible|isVisible|pageVisible|docVisible|shown|isShown|open|isOpen|enabled)$/
const EFFECT_INACTIVE_IDENT_RE = /^(?:hidden|isHidden|inactive|isInactive|paused|disabled)$/
const HOOK_NAME_RE = /^use[A-Z]/
const RESOLVE_EXTS = ['.tsx', '.ts', '.jsx', '.js', '.mts', '.cts'] as const

interface ImportBinding {
    spec: string
    importedName: string // 'default', '*', or named export
}

interface LazyBinding {
    spec: string
    exportedName: string // 'default' or named export
}

interface JsxRenderSite {
    tagName: string
    namespace?: string
    line: number
    gatedByActive: boolean
}

interface KeepAliveChildNode {
    tagName: string
    namespace?: string
    line: number
    children: KeepAliveChildNode[]
}

interface KeepAliveSite {
    hostComponent: string
    line: number
    children: KeepAliveChildNode[]
}

interface ResourceHit {
    kind: KeepAliveLeakKind
    severity: 'error' | 'advisory'
    line: number
    resource: string
    effectKind?: string
}

interface UnitAnalysis {
    file: string
    name: string
    kind: 'component' | 'hook'
    exported: boolean
    line: number
    props: Set<string>
    hasActiveHook: boolean
    hasActiveProp: boolean
    gatesChildrenProp: boolean
    activeVars: Set<string>
    renderedChildren: JsxRenderSite[]
    keepAliveSites: KeepAliveSite[]
    calledLocalHooks: Set<string>
    unguardedResources: ResourceHit[]
}

interface FileAnalysis {
    file: string
    sf: ts.SourceFile
    imports: Map<string, ImportBinding>
    reexports: Map<string, ImportBinding>
    starReexports: string[]
    lazyBindings: Map<string, LazyBinding>
    components: Map<string, UnitAnalysis>
    hooks: Map<string, UnitAnalysis>
    defaultExportName: string | null
    defaultExportInlineComponent: UnitAnalysis | null
}

// ---------------------------------------------------------------------------
// AST & Path Helpers
// ---------------------------------------------------------------------------

function normalizePath(p: string): string {
    return p.replace(/\\/g, '/')
}

function isSourceFile(file: string): boolean {
    return /\.[cm]?[jt]sx?$/i.test(file) && !file.endsWith('.d.ts')
}

function isJsxFile(file: string): boolean {
    return file.endsWith('.tsx') || file.endsWith('.jsx')
}

function isUpperIdent(name: string): boolean {
    return name.length > 0 && name[0] >= 'A' && name[0] <= 'Z'
}

function unwrapReactFn(expr: ts.Expression): ts.ArrowFunction | ts.FunctionExpression | null {
    let cur = unwrapExpr(expr)
    while (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        const cname = ts.isIdentifier(callee)
            ? callee.text
            : ts.isPropertyAccessExpression(callee)
                ? callee.name.text
                : null
        if (!cname || !REACT_WRAPPER_HOCS.has(cname)) return null
        const firstArg = cur.arguments[0]
        if (!firstArg) return null
        cur = unwrapExpr(firstArg)
    }
    return ts.isArrowFunction(cur) || ts.isFunctionExpression(cur) ? cur : null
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

function matchesIgnore(file: string, ignorePatterns: readonly string[] | undefined): boolean {
    if (!ignorePatterns || ignorePatterns.length === 0) return false
    const norm = normalizePath(file)
    for (const pat of ignorePatterns) {
        const p = normalizePath(pat)
        if (!p) continue
        if (p.includes('*')) {
            const escaped = p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*\*/g, '.*').replace(/\*/g, '[^/]*')
            if (new RegExp(`^${escaped}$`).test(norm) || new RegExp(`(?:^|/)${escaped}$`).test(norm)) return true
        }
        else if (norm === p || norm.startsWith(`${p}/`) || norm.endsWith(`/${p}`) || norm.includes(p)) {
            return true
        }
    }
    return false
}

function collectBindingIdents(name: ts.BindingName, out: string[]): void {
    if (ts.isIdentifier(name)) {
        out.push(name.text)
        return
    }
    for (const el of name.elements) {
        if (!ts.isOmittedExpression(el)) collectBindingIdents(el.name, out)
    }
}

function extractJsxTag(tagName: ts.JsxTagNameExpression): { tagName: string, namespace?: string } | null {
    if (ts.isIdentifier(tagName)) return { tagName: tagName.text }
    if (ts.isPropertyAccessExpression(tagName) && ts.isIdentifier(tagName.expression)) {
        return { namespace: tagName.expression.text, tagName: tagName.name.text }
    }
    return null
}

// ---------------------------------------------------------------------------
// Module Import / Re-export / Lazy Extraction
// ---------------------------------------------------------------------------

function findDynamicImportSpec(node: ts.Node): string | null {
    let spec: string | null = null
    const walk = (n: ts.Node) => {
        if (spec) return
        if (
            ts.isCallExpression(n)
            && n.expression.kind === ts.SyntaxKind.ImportKeyword
            && n.arguments[0]
            && ts.isStringLiteral(n.arguments[0])
        ) {
            spec = n.arguments[0].text
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    return spec
}

function extractLazyThenExportName(node: ts.Node): string | null {
    // Matches `.then(m => ({ default: m.Foo }))` or `.then(({ Foo }) => ({ default: Foo }))`
    let found: string | null = null
    const walk = (n: ts.Node) => {
        if (found) return
        if (
            ts.isCallExpression(n)
            && ts.isPropertyAccessExpression(n.expression)
            && n.expression.name.text === 'then'
            && n.arguments[0]
        ) {
            const cb = unwrapExpr(n.arguments[0])
            if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
                const param = cb.parameters[0]
                const paramIdent = param && ts.isIdentifier(param.name) ? param.name.text : null
                const destructured = new Map<string, string>()
                if (param && ts.isObjectBindingPattern(param.name)) {
                    for (const el of param.name.elements) {
                        if (ts.isIdentifier(el.name)) {
                            const orig = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text
                            destructured.set(el.name.text, orig)
                        }
                    }
                }
                const scanRet = (x: ts.Node) => {
                    if (found) return
                    if (ts.isPropertyAssignment(x)) {
                        const propName = ts.isIdentifier(x.name) || ts.isStringLiteral(x.name) ? x.name.text : null
                        if (propName === 'default') {
                            const init = unwrapExpr(x.initializer)
                            if (paramIdent && ts.isPropertyAccessExpression(init) && ts.isIdentifier(init.expression) && init.expression.text === paramIdent) {
                                found = init.name.text
                                return
                            }
                            if (ts.isIdentifier(init) && destructured.has(init.text)) {
                                found = destructured.get(init.text)!
                                return
                            }
                        }
                    }
                    ts.forEachChild(x, scanRet)
                }
                scanRet(cb.body)
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    return found
}

function collectExportDeclaration(
    stmt: ts.ExportDeclaration,
    reexports: Map<string, ImportBinding>,
    starReexports: string[],
    footerExports: Set<string>,
): void {
    const spec = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
        ? stmt.moduleSpecifier.text
        : null
    if (!stmt.exportClause && spec) {
        starReexports.push(spec)
        return
    }
    if (!stmt.exportClause || !ts.isNamedExports(stmt.exportClause)) return
    for (const el of stmt.exportClause.elements) {
        if (el.isTypeOnly) continue
        const exported = el.name.text
        const orig = el.propertyName ? el.propertyName.text : exported
        if (spec) reexports.set(exported, { spec, importedName: orig })
        else footerExports.add(orig)
    }
}

function extractDefaultExportIdent(stmt: ts.ExportAssignment): string | null {
    const expr = unwrapExpr(stmt.expression)
    if (ts.isIdentifier(expr)) return expr.text
    if (ts.isCallExpression(expr) && expr.arguments[0]) {
        const inner = unwrapExpr(expr.arguments[0])
        if (ts.isIdentifier(inner)) return inner.text
    }
    return null
}

function resolveLazyCallSpec(
    call: ts.CallExpression,
    directDynSpec: string | null,
    loaderSpecs: ReadonlyMap<string, string>,
): string | null {
    if (directDynSpec) return directDynSpec
    for (const arg of call.arguments) {
        const u = unwrapExpr(arg)
        if (ts.isIdentifier(u) && loaderSpecs.has(u.text)) {
            return loaderSpecs.get(u.text)!
        }
    }
    return null
}

function resolveLazyCallExportName(call: ts.CallExpression): string {
    const fromThen = extractLazyThenExportName(call)
    if (fromThen) return fromThen
    // Look for an explicit named export string argument, e.g. `lazyNamed(loader, 'IssuesPanel')`
    for (let i = 1; i < call.arguments.length; i++) {
        const arg = unwrapExpr(call.arguments[i])
        if (ts.isStringLiteral(arg) && isUpperIdent(arg.text)) {
            return arg.text
        }
    }
    return 'default'
}

function tryExtractLazyBinding(
    call: ts.CallExpression,
    directDynSpec: string | null,
    loaderSpecs: ReadonlyMap<string, string>,
): LazyBinding | null {
    const callee = unwrapExpr(call.expression)
    const cname = ts.isIdentifier(callee)
        ? callee.text
        : ts.isPropertyAccessExpression(callee)
            ? callee.name.text
            : ''
    if (!/lazy/i.test(cname) && !directDynSpec) return null
    const spec = resolveLazyCallSpec(call, directDynSpec, loaderSpecs)
    if (!spec) return null
    return {
        spec,
        exportedName: resolveLazyCallExportName(call),
    }
}

function collectVariableModuleBindings(
    stmt: ts.VariableStatement,
    loaderSpecs: Map<string, string>,
    lazyBindings: Map<string, LazyBinding>,
): void {
    for (const decl of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
        const varName = decl.name.text
        const init = unwrapExpr(decl.initializer)

        // Track loader variables: `const loadX = memoLoader(() => import('./X'))` or `const loadX = () => import('./X')`
        const directDynSpec = findDynamicImportSpec(init)
        if (directDynSpec && !isUpperIdent(varName)) {
            loaderSpecs.set(varName, directDynSpec)
            continue
        }

        // Track lazy component bindings:
        //   - `const Panel = lazy(() => import('./Panel'))`
        //   - `const Panel = lazyNamed(loadPanel, 'Panel')`
        //   - `const Panel = lazyNamed(() => import('./Panel'), 'Panel')`
        if (isUpperIdent(varName) && ts.isCallExpression(init)) {
            const lazy = tryExtractLazyBinding(init, directDynSpec, loaderSpecs)
            if (lazy) lazyBindings.set(varName, lazy)
        }
    }
}

function extractModuleBindings(file: string, sf: ts.SourceFile, facts?: SemanticFacts): {
    imports: Map<string, ImportBinding>
    reexports: Map<string, ImportBinding>
    starReexports: string[]
    lazyBindings: Map<string, LazyBinding>
    footerExports: Set<string>
    defaultExportName: string | null
} {
    const imports = new Map<string, ImportBinding>()
    const reexports = new Map<string, ImportBinding>()
    const starReexports: string[] = []
    const lazyBindings = new Map<string, LazyBinding>()
    const loaderSpecs = new Map<string, string>()
    const footerExports = new Set<string>()
    let defaultExportName: string | null = null

    const cachedImports = getFileImports(file, sf, facts)
    for (const [local, imp] of cachedImports) {
        if (imp.isTypeOnly) continue
        imports.set(local, { spec: imp.source, importedName: imp.imported })
    }

    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly) {
            collectExportDeclaration(stmt, reexports, starReexports, footerExports)
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const ident = extractDefaultExportIdent(stmt)
            if (ident) {
                defaultExportName = ident
                footerExports.add(ident)
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            collectVariableModuleBindings(stmt, loaderSpecs, lazyBindings)
        }
    }

    return { imports, reexports, starReexports, lazyBindings, footerExports, defaultExportName }
}

// ---------------------------------------------------------------------------
// Active Signal & Guard Inspection
// ---------------------------------------------------------------------------

function isKeepAliveTag(
    tagName: string,
    imports: ReadonlyMap<string, ImportBinding>,
    keepAliveSet: ReadonlySet<string>,
    allowSuffixFallback: boolean,
): boolean {
    if (keepAliveSet.has(tagName)) return true
    if (allowSuffixFallback && /KeepAlive$/.test(tagName)) return true
    const imp = imports.get(tagName)
    if (imp && imp.importedName !== '*' && imp.importedName !== 'default') {
        if (keepAliveSet.has(imp.importedName)) return true
        if (allowSuffixFallback && /KeepAlive$/.test(imp.importedName)) return true
    }
    return false
}

function getBindingElementPropKey(el: ts.BindingElement): string | null {
    if (el.dotDotDotToken) return null
    if (el.propertyName && ts.isIdentifier(el.propertyName)) return el.propertyName.text
    return ts.isIdentifier(el.name) ? el.name.text : null
}

function scanObjectBindingActiveProps(
    pattern: ts.ObjectBindingPattern,
    props: Set<string> | null,
    activeVars: Set<string>,
): { hasActiveProp: boolean, childrenIdent: string | null } {
    let hasActiveProp = false
    let childrenIdent: string | null = null
    for (const el of pattern.elements) {
        const propKey = getBindingElementPropKey(el)
        if (!propKey) continue
        props?.add(propKey)
        if (propKey === 'children' && ts.isIdentifier(el.name)) {
            childrenIdent = el.name.text
        }
        if (ACTIVE_PROP_RE.test(propKey)) {
            hasActiveProp = true
            if (ts.isIdentifier(el.name)) activeVars.add(el.name.text)
        }
    }
    return { hasActiveProp, childrenIdent }
}

function scanPropsParamUsage(
    body: ts.ConciseBody,
    propsParamName: string,
    props: Set<string>,
    activeVars: Set<string>,
): boolean {
    let hasActiveProp = false
    const scanProps = (n: ts.Node) => {
        if (ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === propsParamName) {
            const propKey = n.name.text
            props.add(propKey)
            if (ACTIVE_PROP_RE.test(propKey)) {
                hasActiveProp = true
                activeVars.add(`${propsParamName}.${propKey}`)
            }
        }
        ts.forEachChild(n, scanProps)
    }
    scanProps(body)
    return hasActiveProp
}

function scanExtraHookActiveParams(
    parameters: readonly ts.ParameterDeclaration[],
    activeVars: Set<string>,
): boolean {
    let hasActiveProp = false
    for (let i = 1; i < parameters.length; i++) {
        const p = parameters[i]
        if (ts.isIdentifier(p.name) && ACTIVE_PROP_RE.test(p.name.text)) {
            hasActiveProp = true
            activeVars.add(p.name.text)
        }
        else if (ts.isObjectBindingPattern(p.name)) {
            if (scanObjectBindingActiveProps(p.name, null, activeVars).hasActiveProp) {
                hasActiveProp = true
            }
        }
    }
    return hasActiveProp
}

function extractPropsAndActivePropInfo(
    fn: ts.FunctionLikeDeclarationBase,
    kind: 'component' | 'hook',
): {
    props: Set<string>
    hasActiveProp: boolean
    activeVars: Set<string>
    propsParamName: string | null
    childrenIdent: string | null
} {
    const props = new Set<string>()
    const activeVars = new Set<string>()
    let hasActiveProp = false
    let propsParamName: string | null = null
    let childrenIdent: string | null = null

    const first = fn.parameters[0]
    if (!first) return { props, hasActiveProp, activeVars, propsParamName, childrenIdent }

    if (ts.isObjectBindingPattern(first.name)) {
        const res = scanObjectBindingActiveProps(first.name, props, activeVars)
        hasActiveProp = res.hasActiveProp
        childrenIdent = res.childrenIdent
    }
    else if (ts.isIdentifier(first.name)) {
        propsParamName = first.name.text
        props.add(propsParamName)
        if (kind === 'hook' && ACTIVE_PROP_RE.test(first.name.text)) {
            hasActiveProp = true
            activeVars.add(first.name.text)
        }
        if (fn.body && scanPropsParamUsage(fn.body, propsParamName, props, activeVars)) {
            hasActiveProp = true
        }
    }

    // For custom hooks, also check additional positional parameters (e.g. `usePoller(url, active)`)
    if (kind === 'hook' && scanExtraHookActiveParams(fn.parameters, activeVars)) {
        hasActiveProp = true
    }

    return { props, hasActiveProp, activeVars, propsParamName, childrenIdent }
}

function exprReferencesActiveVar(
    expr: ts.Node,
    activeVars: ReadonlySet<string>,
    propsParamName: string | null,
): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found || ts.isTypeNode(n)) return
        if (ts.isIdentifier(n) && activeVars.has(n.text)) {
            const parent = n.parent
            const isPropName = parent && ts.isPropertyAccessExpression(parent) && parent.name === n
            if (!isPropName) {
                found = true
                return
            }
        }
        if (
            propsParamName
            && ts.isPropertyAccessExpression(n)
            && ts.isIdentifier(n.expression)
            && n.expression.text === propsParamName
            && activeVars.has(`${propsParamName}.${n.name.text}`)
        ) {
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function isNullishReturnStmt(stmt: ts.Statement): boolean {
    if (ts.isReturnStatement(stmt)) {
        if (!stmt.expression) return true
        const u = unwrapExpr(stmt.expression)
        if (u.kind === ts.SyntaxKind.NullKeyword || u.kind === ts.SyntaxKind.FalseKeyword) return true
        if (ts.isIdentifier(u) && u.text === 'undefined') return true
        return false
    }
    if (ts.isBlock(stmt) && stmt.statements.length === 1) {
        return isNullishReturnStmt(stmt.statements[0])
    }
    return false
}

function exprContainsEffectVisibilityGuard(
    expr: ts.Node,
    activeVars: ReadonlySet<string>,
    propsParamName: string | null,
): boolean {
    if (activeVars.size > 0 && exprReferencesActiveVar(expr, activeVars, propsParamName)) return true
    let found = false
    const walk = (n: ts.Node) => {
        if (found || ts.isTypeNode(n)) return
        if (ts.isPropertyAccessExpression(n)) {
            if (ts.isIdentifier(n.expression) && n.expression.text === 'document' && (n.name.text === 'hidden' || n.name.text === 'visibilityState')) {
                found = true
                return
            }
            if (ACTIVE_PROP_RE.test(n.name.text) || n.name.text === 'hidden' || n.name.text === 'visibilityState') {
                // e.g. props.active or state.isVisible
                found = true
                return
            }
        }
        else if (ts.isIdentifier(n)) {
            const parent = n.parent
            const isPropName = parent && ts.isPropertyAccessExpression(parent) && parent.name === n
            if (!isPropName && (EFFECT_ACTIVE_IDENT_RE.test(n.text) || EFFECT_INACTIVE_IDENT_RE.test(n.text))) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(expr)
    return found
}

function isEmptyReturnStmt(stmt: ts.Statement): boolean {
    if (ts.isReturnStatement(stmt)) {
        if (!stmt.expression) return true
        const u = unwrapExpr(stmt.expression)
        return u.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(u) && u.text === 'undefined')
    }
    if (ts.isBlock(stmt) && stmt.statements.length === 1) {
        return isEmptyReturnStmt(stmt.statements[0])
    }
    return false
}

function isOneShotAddEventListener(call: ts.CallExpression): boolean {
    const opts = call.arguments[2]
    if (!opts) return false
    const u = unwrapExpr(opts)
    if (!ts.isObjectLiteralExpression(u)) return false
    for (const prop of u.properties) {
        if (ts.isPropertyAssignment(prop)) {
            const key = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : null
            if (key === 'once' && unwrapExpr(prop.initializer).kind === ts.SyntaxKind.TrueKeyword) return true
        }
    }
    return false
}

function describeSubscribeTarget(expr: ts.Expression): string {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) return `${u.text}.subscribe`
    if (ts.isPropertyAccessExpression(u)) {
        if (ts.isIdentifier(u.expression)) return `${u.expression.text}.${u.name.text}.subscribe`
        return `${u.name.text}.subscribe`
    }
    return '.subscribe'
}

type HelperFnNode = ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration

function extractBlockHelperFns(
    stmts: readonly ts.Statement[],
    parent?: ReadonlyMap<string, HelperFnNode>,
): Map<string, HelperFnNode> {
    const map = new Map<string, HelperFnNode>(parent)
    for (const stmt of stmts) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
            map.set(stmt.name.text, stmt)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const d of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(d.name) || !d.initializer) continue
                const init = unwrapExpr(d.initializer)
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    map.set(d.name.text, init)
                }
                else if (ts.isCallExpression(init) && callNameOf(init) === 'useCallback' && init.arguments[0]) {
                    const cb = unwrapExpr(init.arguments[0])
                    if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
                        map.set(d.name.text, cb)
                    }
                }
            }
        }
        else if (ts.isExpressionStatement(stmt)) {
            const expr = unwrapExpr(stmt.expression)
            if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                const lhs = unwrapExpr(expr.left)
                const rhs = unwrapExpr(expr.right)
                if (ts.isIdentifier(lhs) && (ts.isArrowFunction(rhs) || ts.isFunctionExpression(rhs))) {
                    map.set(lhs.text, rhs)
                }
            }
        }
    }
    return map
}

function isRafCallExpression(call: ts.CallExpression): boolean {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return callee.text === 'requestAnimationFrame'
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'requestAnimationFrame') {
        const target = unwrapExpr(callee.expression)
        return ts.isIdentifier(target) && GLOBAL_LISTENER_TARGETS.has(target.text)
    }
    return false
}

function resolveRafCallbackFn(
    arg: ts.Expression | undefined,
    helpers: ReadonlyMap<string, HelperFnNode>,
): HelperFnNode | null {
    if (!arg) return null
    const u = unwrapExpr(arg)
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) return u
    if (ts.isIdentifier(u)) return helpers.get(u.text) ?? null
    return null
}

function isAssignedHelperFn(n: ts.ArrowFunction | ts.FunctionExpression): boolean {
    let cur: ts.Node = n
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
    const p = cur.parent
    if (!p) return false
    if (ts.isVariableDeclaration(p) && p.initializer === cur) return true
    if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.right === cur) return true
    return false
}

function isLoopingRafCall(
    rafCall: ts.CallExpression,
    outerHelpers: ReadonlyMap<string, HelperFnNode>,
): boolean {
    const startFn = resolveRafCallbackFn(rafCall.arguments[0], outerHelpers)
    if (!startFn) return false

    // DFS over the local (direct call | requestAnimationFrame callback) graph.
    // A rAF call forms a continuous animation loop iff a cycle crossing at least one
    // `requestAnimationFrame` edge is reachable from its callback (so one-shot single
    // or double rAF and non-rAF recursive helpers are NOT flagged).
    const stackRafDepth = new Map<HelperFnNode, number>()
    let steps = 0
    const MAX_STEPS = 128

    const dfs = (fn: HelperFnNode, rafDepth: number, scopeHelpers: ReadonlyMap<string, HelperFnNode>): boolean => {
        if (++steps > MAX_STEPS) return false
        const body = fn.body
        if (!body) return false

        stackRafDepth.set(fn, rafDepth)

        let localScope: ReadonlyMap<string, HelperFnNode> = scopeHelpers
        const selfName = (ts.isFunctionExpression(fn) || ts.isFunctionDeclaration(fn)) ? fn.name?.text : undefined
        if (ts.isBlock(body)) {
            const inner = extractBlockHelperFns(body.statements, scopeHelpers)
            if (selfName) inner.set(selfName, fn)
            localScope = inner
        }
        else if (selfName) {
            const inner = new Map(scopeHelpers)
            inner.set(selfName, fn)
            localScope = inner
        }

        const followTarget = (target: HelperFnNode, isRafEdge: boolean): boolean => {
            const nextDepth = isRafEdge ? rafDepth + 1 : rafDepth
            const prevDepth = stackRafDepth.get(target)
            if (prevDepth !== undefined) {
                return nextDepth > prevDepth
            }
            return dfs(target, nextDepth, localScope)
        }

        let foundLoop = false
        const walk = (n: ts.Node) => {
            if (foundLoop || ts.isTypeNode(n)) return
            if (n !== body && ts.isFunctionDeclaration(n)) return
            if (n !== body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && isAssignedHelperFn(n)) {
                return
            }

            if (ts.isCallExpression(n)) {
                if (isRafCallExpression(n)) {
                    const nextCb = resolveRafCallbackFn(n.arguments[0], localScope)
                    if (nextCb && followTarget(nextCb, true)) {
                        foundLoop = true
                    }
                    return
                }
                const callee = unwrapExpr(n.expression)
                if (ts.isIdentifier(callee)) {
                    const helper = localScope.get(callee.text)
                    if (helper && followTarget(helper, false)) {
                        foundLoop = true
                        return
                    }
                }
            }

            ts.forEachChild(n, walk)
        }

        walk(body)
        stackRafDepth.delete(fn)
        return foundLoop
    }

    return dfs(startFn, 0, outerHelpers)
}

function inspectEffectNewExpr(
    n: ts.NewExpression,
    sf: ts.SourceFile,
    effectKind: string,
    out: ResourceHit[],
): void {
    const ctor = unwrapExpr(n.expression)
    const cname = ts.isIdentifier(ctor)
        ? ctor.text
        : ts.isPropertyAccessExpression(ctor) && ts.isIdentifier(ctor.expression) && GLOBAL_LISTENER_TARGETS.has(ctor.expression.text)
            ? ctor.name.text
            : null
    if (cname && OBSERVER_CTORS.has(cname)) {
        out.push({
            kind: 'keepalive-unguarded-effect',
            severity: 'advisory',
            line: lineOf(sf, n),
            resource: cname,
            effectKind,
        })
    }
}

function pushEffectTimerOrRafHit(
    name: string,
    call: ts.CallExpression,
    sf: ts.SourceFile,
    effectKind: string,
    rafHelpers: ReadonlyMap<string, HelperFnNode>,
    out: ResourceHit[],
): boolean {
    if (name === 'setInterval') {
        out.push({
            kind: 'keepalive-unguarded-effect',
            severity: 'error',
            line: lineOf(sf, call),
            resource: name,
            effectKind,
        })
        return true
    }
    if (name === 'requestAnimationFrame') {
        if (isLoopingRafCall(call, rafHelpers)) {
            out.push({
                kind: 'keepalive-unguarded-effect',
                severity: 'error',
                line: lineOf(sf, call),
                resource: name,
                effectKind,
            })
        }
        return true
    }
    return false
}

function inspectEffectPropertyCall(
    call: ts.CallExpression,
    callee: ts.PropertyAccessExpression,
    sf: ts.SourceFile,
    effectKind: string,
    rafHelpers: ReadonlyMap<string, HelperFnNode>,
    out: ResourceHit[],
): void {
    const method = callee.name.text
    const target = unwrapExpr(callee.expression)
    if (ts.isIdentifier(target) && GLOBAL_LISTENER_TARGETS.has(target.text)) {
        if (pushEffectTimerOrRafHit(method, call, sf, effectKind, rafHelpers, out)) return
        if (method === 'addEventListener' && !isOneShotAddEventListener(call)) {
            const evArg = call.arguments[0] ? unwrapExpr(call.arguments[0]) : null
            const evName = evArg && ts.isStringLiteral(evArg) ? evArg.text : null
            const resource = evName
                ? `${target.text}.addEventListener(${evName})`
                : `${target.text}.addEventListener`
            out.push({
                kind: 'keepalive-unguarded-effect',
                severity: 'error',
                line: lineOf(sf, call),
                resource,
                effectKind,
            })
        }
        return
    }
    if (method === 'subscribe') {
        out.push({
            kind: 'keepalive-unguarded-subscription',
            severity: 'advisory',
            line: lineOf(sf, call),
            resource: describeSubscribeTarget(callee.expression),
            effectKind,
        })
    }
}

function inspectEffectCallExpr(
    n: ts.CallExpression,
    sf: ts.SourceFile,
    effectKind: string,
    localHelpers: ReadonlyMap<string, HelperFnNode>,
    rafHelpers: ReadonlyMap<string, HelperFnNode>,
    visitedHelpers: Set<string>,
    out: ResourceHit[],
    descendBody: (body: ts.ConciseBody) => void,
): boolean {
    const callee = unwrapExpr(n.expression)
    // Synchronously invoked IIFE inside effect
    if (ts.isArrowFunction(callee) || ts.isFunctionExpression(callee)) {
        descendBody(callee.body)
        return true
    }
    if (ts.isIdentifier(callee)) {
        if (pushEffectTimerOrRafHit(callee.text, n, sf, effectKind, rafHelpers, out)) return false
        if (localHelpers.has(callee.text) && !visitedHelpers.has(callee.text)) {
            visitedHelpers.add(callee.text)
            const helperBody = localHelpers.get(callee.text)!.body
            if (helperBody) descendBody(helperBody)
        }
        return false
    }
    if (ts.isPropertyAccessExpression(callee)) {
        inspectEffectPropertyCall(n, callee, sf, effectKind, rafHelpers, out)
    }
    return false
}

function scanEffectBodyForResources(
    effectFn: ts.ArrowFunction | ts.FunctionExpression,
    effectKind: string,
    sf: ts.SourceFile,
    activeVars: ReadonlySet<string>,
    propsParamName: string | null,
    componentHelpers: ReadonlyMap<string, HelperFnNode>,
    out: ResourceHit[],
): void {
    const body = effectFn.body
    if (!ts.isBlock(body)) {
        // Concise arrow returning a single expression, e.g. `useEffect(() => store.subscribe(...), [])`
        const u = unwrapExpr(body)
        if (ts.isCallExpression(u) && ts.isPropertyAccessExpression(u.expression) && u.expression.name.text === 'subscribe') {
            out.push({
                kind: 'keepalive-unguarded-subscription',
                severity: 'advisory',
                line: lineOf(sf, u),
                resource: describeSubscribeTarget(u.expression.expression),
                effectKind,
            })
        }
        return
    }

    const visitedHelpers = new Set<string>()

    const scanBlockStatements = (
        stmts: readonly ts.Statement[],
        isGuarded: boolean,
        outerLocalHelpers: ReadonlyMap<string, HelperFnNode>,
        outerRafHelpers: ReadonlyMap<string, HelperFnNode>,
    ): void => {
        // Collect local helper functions defined in this block so we only descend into
        // ones synchronously invoked at the effect's top level (NOT event handlers like onMouseDown!).
        const localHelpers = extractBlockHelperFns(stmts, outerLocalHelpers)
        const rafHelpers = extractBlockHelperFns(stmts, outerRafHelpers)

        let guarded = isGuarded
        for (const stmt of stmts) {
            if (ts.isReturnStatement(stmt)) {
                // Cleanup function returned from useEffect — never flag cleanup logic.
                continue
            }
            if (ts.isIfStatement(stmt)) {
                const condIsVisGuard = exprContainsEffectVisibilityGuard(stmt.expression, activeVars, propsParamName)
                if (condIsVisGuard && isEmptyReturnStmt(stmt.thenStatement) && !stmt.elseStatement) {
                    // `if (!active) return` / `if (document.hidden) return` guards all subsequent statements!
                    guarded = true
                    continue
                }
                const thenGuarded = guarded || condIsVisGuard
                if (ts.isBlock(stmt.thenStatement)) scanBlockStatements(stmt.thenStatement.statements, thenGuarded, localHelpers, rafHelpers)
                else scanBlockStatements([stmt.thenStatement], thenGuarded, localHelpers, rafHelpers)

                if (stmt.elseStatement) {
                    const elseGuarded = guarded || condIsVisGuard
                    if (ts.isBlock(stmt.elseStatement)) scanBlockStatements(stmt.elseStatement.statements, elseGuarded, localHelpers, rafHelpers)
                    else scanBlockStatements([stmt.elseStatement], elseGuarded, localHelpers, rafHelpers)
                }
                continue
            }
            if (guarded) continue
            scanStmtExprs(stmt, localHelpers, rafHelpers)
        }
    }

    const scanStmtExprs = (
        root: ts.Node,
        localHelpers: ReadonlyMap<string, HelperFnNode>,
        rafHelpers: ReadonlyMap<string, HelperFnNode>,
    ): void => {
        const descendBody = (fnBody: ts.ConciseBody) => {
            if (ts.isBlock(fnBody)) scanBlockStatements(fnBody.statements, false, localHelpers, rafHelpers)
            else scanStmtExprs(fnBody, localHelpers, rafHelpers)
        }
        const walk = (n: ts.Node) => {
            if (ts.isTypeNode(n)) return
            // Do NOT descend into function declarations/expressions/arrows unless it's an IIFE
            if (n !== root && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))) {
                return
            }
            if (ts.isReturnStatement(n)) return

            if (ts.isNewExpression(n)) {
                inspectEffectNewExpr(n, sf, effectKind, out)
            }
            else if (ts.isCallExpression(n)) {
                const stopHere = inspectEffectCallExpr(
                    n,
                    sf,
                    effectKind,
                    localHelpers,
                    rafHelpers,
                    visitedHelpers,
                    out,
                    descendBody,
                )
                if (stopHere) return
            }

            ts.forEachChild(n, walk)
        }
        walk(root)
    }

    scanBlockStatements(body.statements, false, new Map(), componentHelpers)
}

// ---------------------------------------------------------------------------
// Per-Unit (Component / Custom Hook) Analyzer
// ---------------------------------------------------------------------------

function isChildrenPropRef(
    n: ts.Node,
    childrenIdent: string | null,
    propsParamName: string | null,
): boolean {
    if (
        childrenIdent
        && ts.isIdentifier(n)
        && n.text === childrenIdent
        && !(n.parent && ts.isPropertyAccessExpression(n.parent) && n.parent.name === n)
        && !(n.parent && ts.isBindingElement(n.parent))
    ) {
        return true
    }
    return Boolean(
        propsParamName
        && ts.isPropertyAccessExpression(n)
        && ts.isIdentifier(n.expression)
        && n.expression.text === propsParamName
        && n.name.text === 'children',
    )
}

function isEarlyActiveNullReturn(
    stmt: ts.Statement,
    canGateChildren: boolean,
    activeVars: ReadonlySet<string>,
    propsParamName: string | null,
): boolean {
    return canGateChildren
        && ts.isIfStatement(stmt)
        && !stmt.elseStatement
        && exprReferencesActiveVar(stmt.expression, activeVars, propsParamName)
        && isNullishReturnStmt(stmt.thenStatement)
}

function walkJsxElementNode(
    n: ts.JsxElement,
    gated: boolean,
    hostName: string,
    sf: ts.SourceFile,
    imports: ReadonlyMap<string, ImportBinding>,
    keepAliveSet: ReadonlySet<string>,
    allowSuffixFallback: boolean,
    collectKeepAliveDescendants: (nodes: readonly ts.JsxChild[], outChildren: KeepAliveChildNode[]) => void,
    keepAliveSites: KeepAliveSite[],
    renderedChildren: JsxRenderSite[],
    walkNext: (node: ts.Node, gated: boolean) => void,
): void {
    const tag = extractJsxTag(n.openingElement.tagName)
    if (tag && !tag.namespace && isKeepAliveTag(tag.tagName, imports, keepAliveSet, allowSuffixFallback)) {
        const kaChildren: KeepAliveChildNode[] = []
        collectKeepAliveDescendants(n.children, kaChildren)
        keepAliveSites.push({
            hostComponent: hostName,
            line: lineOf(sf, n),
            children: kaChildren,
        })
        // Continue walking children so nested <KeepAlive> boundaries are also discovered
        for (const ch of n.children) walkNext(ch, gated)
        return
    }
    if (tag && isUpperIdent(tag.tagName) && !BUILTIN_JSX_WRAPPERS.has(tag.tagName)) {
        renderedChildren.push({ ...tag, line: lineOf(sf, n), gatedByActive: gated })
    }
    for (const attr of n.openingElement.attributes.properties) {
        if (ts.isJsxAttribute(attr) && ts.isIdentifier(attr.name) && attr.name.text === 'fallback') continue
        walkNext(attr, gated)
    }
    for (const ch of n.children) walkNext(ch, gated)
}

function analyzeUnit(
    file: string,
    name: string,
    kind: 'component' | 'hook',
    exported: boolean,
    fn: ts.FunctionLikeDeclarationBase,
    sf: ts.SourceFile,
    imports: ReadonlyMap<string, ImportBinding>,
    keepAliveSet: ReadonlySet<string>,
    allowSuffixFallback: boolean,
    activeHookSet: ReadonlySet<string>,
    hotSubHookSet: ReadonlySet<string>,
): UnitAnalysis {
    const { props, hasActiveProp, activeVars, propsParamName, childrenIdent } = extractPropsAndActivePropInfo(fn, kind)
    let hasActiveHook = false
    let gatedChildrenRefs = 0
    let ungatedChildrenRefs = 0
    const renderedChildren: JsxRenderSite[] = []
    const keepAliveSites: KeepAliveSite[] = []
    const calledLocalHooks = new Set<string>()
    const unguardedResources: ResourceHit[] = []

    const body = fn.body
    if (!body) {
        return {
            file,
            name,
            kind,
            exported,
            line: lineOf(sf, fn),
            props,
            hasActiveHook,
            hasActiveProp,
            gatesChildrenProp: false,
            activeVars,
            renderedChildren,
            keepAliveSites,
            calledLocalHooks,
            unguardedResources,
        }
    }

    // Pass 1: Discover active hook calls and derived active variables in this unit's body
    const topBodyWalk = (n: ts.Node) => {
        if (n !== body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))) {
            return
        }
        if (ts.isCallExpression(n)) {
            const cname = callNameOf(n)
            if (cname && activeHookSet.has(cname)) {
                hasActiveHook = true
                if (ts.isVariableDeclaration(n.parent)) {
                    const bound: string[] = []
                    collectBindingIdents(n.parent.name, bound)
                    for (const b of bound) activeVars.add(b)
                }
            }
            if (cname && HOOK_NAME_RE.test(cname)) {
                calledLocalHooks.add(cname)
                if (cname === 'useSyncExternalStore' || hotSubHookSet.has(cname)) {
                    unguardedResources.push({
                        kind: 'keepalive-unguarded-subscription',
                        severity: 'advisory',
                        line: lineOf(sf, n),
                        resource: cname,
                    })
                }
            }
        }
        ts.forEachChild(n, topBodyWalk)
    }
    topBodyWalk(body)

    // Propagate derived active variables (e.g. `const canRun = active && !paused`)
    if (ts.isBlock(body) && activeVars.size > 0) {
        for (let pass = 0; pass < 2; pass++) {
            let changed = false
            for (const stmt of body.statements) {
                if (!ts.isVariableStatement(stmt)) continue
                for (const d of stmt.declarationList.declarations) {
                    if (!ts.isIdentifier(d.name) || !d.initializer || activeVars.has(d.name.text)) continue
                    if (exprReferencesActiveVar(d.initializer, activeVars, propsParamName)) {
                        activeVars.add(d.name.text)
                        changed = true
                    }
                }
            }
            if (!changed) break
        }
    }

    const canGateChildren = hasActiveHook || hasActiveProp

    const componentHelpers = ts.isBlock(body)
        ? extractBlockHelperFns(body.statements)
        : new Map<string, HelperFnNode>()

    // Pass 2: Scan effects at top level of component/hook body
    const scanEffects = (n: ts.Node) => {
        if (n !== body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))) {
            return
        }
        if (ts.isCallExpression(n)) {
            const cname = callNameOf(n)
            if (cname && EFFECT_HOOK_NAMES.has(cname) && n.arguments[0]) {
                const cb = unwrapExpr(n.arguments[0])
                if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
                    scanEffectBodyForResources(cb, cname, sf, activeVars, propsParamName, componentHelpers, unguardedResources)
                }
                return
            }
        }
        ts.forEachChild(n, scanEffects)
    }
    scanEffects(body)

    // Pass 3 (components only): Scan JSX render tree for KeepAlive boundaries and child components (with active-gating)
    if (kind === 'component') {
        const collectKeepAliveDescendants = (
            nodes: readonly ts.JsxChild[],
            outChildren: KeepAliveChildNode[],
        ) => {
            const walkKa = (n: ts.Node, target: KeepAliveChildNode[]) => {
                if (ts.isJsxAttribute(n)) {
                    // Skip attributes (including fallback/render-prop attributes) when collecting KeepAlive children
                    return
                }
                if (ts.isJsxElement(n)) {
                    const tag = extractJsxTag(n.openingElement.tagName)
                    if (tag && !tag.namespace && isKeepAliveTag(tag.tagName, imports, keepAliveSet, allowSuffixFallback)) {
                        // Inner KeepAlive is handled as its own boundary in the main JSX walk
                        return
                    }
                    if (tag && isUpperIdent(tag.tagName) && !BUILTIN_JSX_WRAPPERS.has(tag.tagName)) {
                        const childNode: KeepAliveChildNode = { ...tag, line: lineOf(sf, n), children: [] }
                        target.push(childNode)
                        for (const ch of n.children) walkKa(ch, childNode.children)
                        return
                    }
                    for (const ch of n.children) walkKa(ch, target)
                    return
                }
                if (ts.isJsxSelfClosingElement(n)) {
                    const tag = extractJsxTag(n.tagName)
                    if (tag && !tag.namespace && isKeepAliveTag(tag.tagName, imports, keepAliveSet, allowSuffixFallback)) {
                        return
                    }
                    if (tag && isUpperIdent(tag.tagName) && !BUILTIN_JSX_WRAPPERS.has(tag.tagName)) {
                        target.push({ ...tag, line: lineOf(sf, n), children: [] })
                    }
                    return
                }
                ts.forEachChild(n, ch => walkKa(ch, target))
            }
            for (const ch of nodes) walkKa(ch, outChildren)
        }

        const walkJsx = (n: ts.Node, gated: boolean) => {
            if (ts.isTypeNode(n)) return
            // Don't descend into nested component definitions (e.g. `function Inner() { return <Foo /> }`)
            if (n !== body && ts.isFunctionDeclaration(n) && n.name && isUpperIdent(n.name.text)) return

            if (ts.isBlock(n)) {
                let blockGated = gated
                for (const stmt of n.statements) {
                    if (isEarlyActiveNullReturn(stmt, canGateChildren, activeVars, propsParamName)) {
                        blockGated = true
                        continue
                    }
                    walkJsx(stmt, blockGated)
                }
                return
            }

            if (ts.isIfStatement(n)) {
                const condGates = canGateChildren && exprReferencesActiveVar(n.expression, activeVars, propsParamName)
                walkJsx(n.thenStatement, gated || condGates)
                if (n.elseStatement) walkJsx(n.elseStatement, gated || condGates)
                return
            }

            if (ts.isConditionalExpression(n)) {
                const condGates = canGateChildren && exprReferencesActiveVar(n.condition, activeVars, propsParamName)
                walkJsx(n.whenTrue, gated || condGates)
                walkJsx(n.whenFalse, gated || condGates)
                return
            }

            if (
                ts.isBinaryExpression(n)
                && (n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || n.operatorToken.kind === ts.SyntaxKind.BarBarToken)
            ) {
                const condGates = canGateChildren && exprReferencesActiveVar(n.left, activeVars, propsParamName)
                walkJsx(n.left, gated)
                walkJsx(n.right, gated || condGates)
                return
            }

            if (canGateChildren && isChildrenPropRef(n, childrenIdent, propsParamName)) {
                if (gated) gatedChildrenRefs++
                else ungatedChildrenRefs++
            }

            if (ts.isJsxElement(n)) {
                walkJsxElementNode(
                    n,
                    gated,
                    name,
                    sf,
                    imports,
                    keepAliveSet,
                    allowSuffixFallback,
                    collectKeepAliveDescendants,
                    keepAliveSites,
                    renderedChildren,
                    walkJsx,
                )
                return
            }

            if (ts.isJsxSelfClosingElement(n)) {
                const tag = extractJsxTag(n.tagName)
                if (tag && isUpperIdent(tag.tagName) && !BUILTIN_JSX_WRAPPERS.has(tag.tagName)) {
                    if (!(!tag.namespace && isKeepAliveTag(tag.tagName, imports, keepAliveSet, allowSuffixFallback))) {
                        renderedChildren.push({ ...tag, line: lineOf(sf, n), gatedByActive: gated })
                    }
                }
                return
            }

            ts.forEachChild(n, ch => walkJsx(ch, gated))
        }

        walkJsx(body, false)
    }

    return {
        file,
        name,
        kind,
        exported,
        line: lineOf(sf, fn),
        props,
        hasActiveHook,
        hasActiveProp,
        gatesChildrenProp: canGateChildren && gatedChildrenRefs > 0 && ungatedChildrenRefs === 0,
        activeVars,
        renderedChildren,
        keepAliveSites,
        calledLocalHooks,
        unguardedResources,
    }
}

function analyzeFile(
    file: string,
    factFile: string,
    content: string,
    keepAliveSet: ReadonlySet<string>,
    allowSuffixFallback: boolean,
    activeHookSet: ReadonlySet<string>,
    hotSubHookSet: ReadonlySet<string>,
    facts?: SemanticFacts,
): FileAnalysis {
    const sf = getParsedSourceFile(file, content)
    const isJsx = isJsxFile(file)
    const { imports, reexports, starReexports, lazyBindings, footerExports, defaultExportName: exprDefaultName } = extractModuleBindings(factFile, sf, facts)
    const components = new Map<string, UnitAnalysis>()
    const hooks = new Map<string, UnitAnalysis>()
    let defaultExportName = exprDefaultName
    let defaultExportInlineComponent: UnitAnalysis | null = null

    const registerUnit = (
        unitName: string,
        fn: ts.FunctionLikeDeclarationBase,
        exported: boolean,
        isDefault: boolean,
    ) => {
        if (HOOK_NAME_RE.test(unitName)) {
            const unit = analyzeUnit(
                file,
                unitName,
                'hook',
                exported || footerExports.has(unitName),
                fn,
                sf,
                imports,
                keepAliveSet,
                allowSuffixFallback,
                activeHookSet,
                hotSubHookSet,
            )
            hooks.set(unitName, unit)
            return
        }
        if (isJsx && (isUpperIdent(unitName) || isDefault) && fn.body && containsJsx(fn.body)) {
            const unit = analyzeUnit(
                file,
                unitName,
                'component',
                exported || footerExports.has(unitName) || isDefault,
                fn,
                sf,
                imports,
                keepAliveSet,
                allowSuffixFallback,
                activeHookSet,
                hotSubHookSet,
            )
            components.set(unitName, unit)
            if (isDefault) {
                defaultExportName = unitName
                defaultExportInlineComponent = unit
            }
        }
    }

    for (const stmt of sf.statements) {
        const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined
        const hasExport = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
        const hasDefault = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword))

        if (ts.isFunctionDeclaration(stmt) && stmt.body) {
            const fnName = stmt.name?.text ?? (hasDefault ? path.basename(file, path.extname(file)) : null)
            if (fnName) registerUnit(fnName, stmt, hasExport, hasDefault)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const d of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(d.name) || !d.initializer) continue
                const fn = unwrapReactFn(d.initializer)
                if (fn) registerUnit(d.name.text, fn, hasExport, false)
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const fn = unwrapReactFn(stmt.expression)
            if (fn) {
                const fnName = path.basename(file, path.extname(file))
                registerUnit(fnName, fn, true, true)
            }
        }
    }

    return {
        file,
        sf,
        imports,
        reexports,
        starReexports,
        lazyBindings,
        components,
        hooks,
        defaultExportName,
        defaultExportInlineComponent,
    }
}

// ---------------------------------------------------------------------------
// Cross-File Component Resolution (Static + Re-export + Lazy)
// ---------------------------------------------------------------------------

interface ModuleResolver {
    resolveSpec: (fromFile: string, spec: string) => string | null
    resolveComponentRef: (fromFile: string, tagName: string, namespace?: string, ownerProps?: ReadonlySet<string>) => UnitAnalysis | null
}

function createModuleResolver(
    files: ReadonlyMap<string, FileAnalysis>,
    edges: readonly DepEdge[],
): ModuleResolver {
    // Map normalized `from -> spec -> to` from dependency edges (value, reexport, dynamic)
    const edgeByFromSpec = new Map<string, Map<string, string>>()
    const outgoingByFrom = new Map<string, string[]>()

    for (const e of edges) {
        if (e.external || e.kind === 'type') continue
        const from = normalizePath(e.from)
        const to = normalizePath(e.to)
        if (!files.has(to)) continue
        let specMap = edgeByFromSpec.get(from)
        if (!specMap) {
            specMap = new Map()
            edgeByFromSpec.set(from, specMap)
        }
        specMap.set(e.spec, to)
        let outs = outgoingByFrom.get(from)
        if (!outs) {
            outs = []
            outgoingByFrom.set(from, outs)
        }
        if (!outs.includes(to)) outs.push(to)
    }

    const resolveSpec = (fromFile: string, spec: string): string | null => {
        const direct = edgeByFromSpec.get(fromFile)?.get(spec)
        if (direct && files.has(direct)) return direct

        // Fallback relative path resolution against known files in `fileContents`
        if (spec.startsWith('.')) {
            const base = normalizePath(path.posix.normalize(path.posix.join(path.posix.dirname(fromFile), spec)))
            if (files.has(base)) return base
            for (const ext of RESOLVE_EXTS) {
                if (files.has(base + ext)) return base + ext
            }
            for (const ext of RESOLVE_EXTS) {
                const idx = `${base}/index${ext}`
                if (files.has(idx)) return idx
            }
        }
        return null
    }

    const resolveLazyBindingTarget = (
        file: string,
        fallbackName: string,
        lazy: LazyBinding,
        visited: Set<string>,
        depth: number,
    ): UnitAnalysis | null => {
        const target = resolveSpec(file, lazy.spec)
        if (!target) return null
        const resolved = resolveExported(target, lazy.exportedName, visited, depth + 1)
        if (resolved) return resolved
        if (lazy.exportedName === 'default') {
            return resolveExported(target, fallbackName, visited, depth + 1)
        }
        return null
    }

    const resolveImportedBindingTarget = (
        file: string,
        binding: ImportBinding,
        visited: Set<string>,
        depth: number,
    ): UnitAnalysis | null => {
        const target = resolveSpec(file, binding.spec)
        return target ? resolveExported(target, binding.importedName, visited, depth + 1) : null
    }

    const resolveDefaultExport = (
        file: string,
        fa: FileAnalysis,
        visited: Set<string>,
        depth: number,
    ): UnitAnalysis | null => {
        if (fa.defaultExportInlineComponent) return fa.defaultExportInlineComponent
        if (fa.defaultExportName) {
            const local = fa.components.get(fa.defaultExportName)
            if (local) return local
            const viaName = resolveLocalOrImported(file, fa.defaultExportName, visited, depth + 1)
            if (viaName) return viaName
        }
        // Fallback: single exported component in the module
        const exportedComps = [...fa.components.values()].filter(c => c.exported)
        return exportedComps.length === 1 ? exportedComps[0] : null
    }

    const resolveExported = (file: string, exportName: string, visited: Set<string>, depth: number): UnitAnalysis | null => {
        if (depth > 8) return null
        const visitKey = `${file}::${exportName}`
        if (visited.has(visitKey)) return null
        visited.add(visitKey)

        const fa = files.get(file)
        if (!fa) return null
        if (exportName === 'default') return resolveDefaultExport(file, fa, visited, depth)

        const directComp = fa.components.get(exportName)
        if (directComp) return directComp

        const lazy = fa.lazyBindings.get(exportName)
        if (lazy) {
            const res = resolveLazyBindingTarget(file, exportName, lazy, visited, depth)
            if (res) return res
        }

        const reexp = fa.reexports.get(exportName)
        if (reexp) {
            const res = resolveImportedBindingTarget(file, reexp, visited, depth)
            if (res) return res
        }

        const imp = fa.imports.get(exportName)
        if (imp && imp.importedName !== '*') {
            const res = resolveImportedBindingTarget(file, imp, visited, depth)
            if (res) return res
        }

        for (const starSpec of fa.starReexports) {
            const target = resolveSpec(file, starSpec)
            if (!target) continue
            const resolved = resolveExported(target, exportName, visited, depth + 1)
            if (resolved) return resolved
        }

        return null
    }

    const resolveLocalOrImported = (
        fromFile: string,
        name: string,
        visited: Set<string>,
        depth: number,
    ): UnitAnalysis | null => {
        if (depth > 8) return null
        const fa = files.get(fromFile)
        if (!fa) return null

        const local = fa.components.get(name)
        if (local) return local

        const lazy = fa.lazyBindings.get(name)
        if (lazy) {
            const target = resolveSpec(fromFile, lazy.spec)
            if (target) {
                const resolved = resolveExported(target, lazy.exportedName, visited, depth + 1)
                if (resolved) return resolved
                if (lazy.exportedName === 'default') {
                    const byName = resolveExported(target, name, visited, depth + 1)
                    if (byName) return byName
                }
            }
        }

        const imp = fa.imports.get(name)
        if (imp && imp.importedName !== '*') {
            const target = resolveSpec(fromFile, imp.spec)
            if (target) {
                const resolved = resolveExported(target, imp.importedName, visited, depth + 1)
                if (resolved) return resolved
            }
        }

        // Edge-based unambiguous fallback (e.g. aliased barrel or dynamic import edge)
        const outs = outgoingByFrom.get(fromFile) ?? []
        const hits: UnitAnalysis[] = []
        for (const target of outs) {
            const res = resolveExported(target, name, new Set(visited), depth + 1)
            if (res && !hits.some(h => h.file === res.file && h.name === res.name)) {
                hits.push(res)
            }
        }
        return hits.length === 1 ? hits[0] : null
    }

    const resolveComponentRef = (
        fromFile: string,
        tagName: string,
        namespace?: string,
        ownerProps?: ReadonlySet<string>,
    ): UnitAnalysis | null => {
        if (!namespace && ownerProps?.has(tagName)) return null
        const fa = files.get(fromFile)
        if (!fa) return null

        if (namespace) {
            const nsImp = fa.imports.get(namespace)
            if (!nsImp || nsImp.importedName !== '*') return null
            const target = resolveSpec(fromFile, nsImp.spec)
            if (!target) return null
            return resolveExported(target, tagName, new Set(), 0)
        }

        return resolveLocalOrImported(fromFile, tagName, new Set(), 0)
    }

    return { resolveSpec, resolveComponentRef }
}

// ---------------------------------------------------------------------------
// Main Analyzer Entry Point
// ---------------------------------------------------------------------------

interface HostedEntry {
    unit: UnitAnalysis
    depth: number
    chain: string[]
}

function unitKeyOf(u: UnitAnalysis): string {
    return `${u.file}::${u.name}`
}

function discoverHostedComponents(
    analyzedFiles: ReadonlyMap<string, FileAnalysis>,
    resolver: ModuleResolver,
    maxDepth: number,
): { hostedByKey: Map<string, HostedEntry>, rootLabels: Set<string> } {
    const hostedByKey = new Map<string, HostedEntry>()
    const rootLabels = new Set<string>()
    const queue: HostedEntry[] = []

    const enqueueKaNodes = (
        faFile: string,
        hostProps: ReadonlySet<string>,
        nodes: readonly KeepAliveChildNode[],
        parentChain: string[],
        depth: number,
    ) => {
        for (const node of nodes) {
            const resolved = resolver.resolveComponentRef(faFile, node.tagName, node.namespace, hostProps)
            if (resolved) {
                if (depth === 1) rootLabels.add(`${resolved.name} (${resolved.file})`)
                const nextChain = [...parentChain, resolved.name]
                const key = unitKeyOf(resolved)
                if (!hostedByKey.has(key)) {
                    const entry: HostedEntry = { unit: resolved, depth, chain: nextChain }
                    hostedByKey.set(key, entry)
                    queue.push(entry)
                }
                // If this wrapper gates its `{children}` behind an active signal (e.g. `if (!active) return null`),
                // its JSX children unmount when inactive — do NOT descend into them!
                if (resolved.gatesChildrenProp) continue
                if (node.children.length > 0) enqueueKaNodes(faFile, hostProps, node.children, nextChain, depth)
            }
            else if (node.children.length > 0) {
                // Unresolved wrapper (e.g. third-party ErrorBoundary / TooltipProvider): keep walking its children
                enqueueKaNodes(faFile, hostProps, node.children, parentChain, depth)
            }
        }
    }

    const sortedFiles = [...analyzedFiles.values()].sort((a, b) => a.file.localeCompare(b.file))
    for (const fa of sortedFiles) {
        const sortedComps = [...fa.components.values()].sort((a, b) => a.line - b.line)
        for (const host of sortedComps) {
            for (const site of host.keepAliveSites) {
                enqueueKaNodes(fa.file, host.props, site.children, [`${site.hostComponent} (KeepAlive)`], 1)
            }
        }
    }

    // BFS along ungated JSX render edges up to `maxDepth`
    while (queue.length > 0) {
        const cur = queue.shift()!
        if (cur.depth >= maxDepth) continue
        for (const site of cur.unit.renderedChildren) {
            // If this ancestor explicitly gates rendering of this child behind an active check,
            // the child unmounts when inactive — do NOT traverse into it.
            if (site.gatedByActive) continue
            const child = resolver.resolveComponentRef(cur.unit.file, site.tagName, site.namespace, cur.unit.props)
            if (!child) continue
            const key = unitKeyOf(child)
            if (hostedByKey.has(key)) continue
            const next: HostedEntry = { unit: child, depth: cur.depth + 1, chain: [...cur.chain, child.name] }
            hostedByKey.set(key, next)
            queue.push(next)
        }
    }

    return { hostedByKey, rootLabels }
}

function buildKeepAliveFinding(
    unit: UnitAnalysis,
    chain: string[],
    hit: ResourceHit,
    viaHook?: string,
): KeepAliveLeakFinding {
    const viaText = viaHook ? ` (via ${viaHook})` : ''
    const chainText = chain.join(' -> ')
    if (hit.kind === 'keepalive-unguarded-effect') {
        return {
            kind: 'keepalive-unguarded-effect',
            severity: hit.severity,
            file: unit.file,
            line: hit.line,
            component: unit.name,
            resource: hit.resource,
            keepAliveChain: [...chain],
            detail: `${unit.name}${viaText} starts ${hit.resource} in ${hit.effectKind ?? 'useEffect'} inside KeepAlive subtree (${chainText}) without an active/visible gate`,
            fix: `Gate ${hit.resource} behind an active hook (e.g. const active = useViewActive(); useEffect(() => { if (!active) return; ... }, [active])) or an active prop so hidden KeepAlive views release background work.`,
        }
    }
    return {
        kind: 'keepalive-unguarded-subscription',
        severity: 'advisory',
        file: unit.file,
        line: hit.line,
        component: unit.name,
        resource: hit.resource,
        keepAliveChain: [...chain],
        detail: `${unit.name}${viaText} subscribes via ${hit.resource} inside KeepAlive subtree (${chainText}) without an active/visible gate`,
        fix: `Pause or gate ${hit.resource} with useViewActive() (or conditionally unmount <${unit.name} /> when inactive) to avoid hidden-view re-renders and background subscription work.`,
    }
}

function collectHostedHookFindings(
    comp: UnitAnalysis,
    chain: string[],
    fa: FileAnalysis,
    emitHit: (unit: UnitAnalysis, chain: string[], hit: ResourceHit, viaHook?: string) => void,
): void {
    const hookQueue = [...comp.calledLocalHooks]
    const visitedHooks = new Set<string>()
    while (hookQueue.length > 0) {
        const hName = hookQueue.shift()!
        if (visitedHooks.has(hName)) continue
        visitedHooks.add(hName)
        const hookUnit = fa.hooks.get(hName)
        if (!hookUnit || hookUnit.hasActiveHook || hookUnit.hasActiveProp) continue
        for (const hit of hookUnit.unguardedResources) {
            emitHit(comp, chain, hit, hookUnit.name)
        }
        for (const nested of hookUnit.calledLocalHooks) {
            if (!visitedHooks.has(nested)) hookQueue.push(nested)
        }
    }
}

function collectHostedFindings(
    hostedByKey: ReadonlyMap<string, HostedEntry>,
    analyzedFiles: ReadonlyMap<string, FileAnalysis>,
): KeepAliveLeakFinding[] {
    const findings: KeepAliveLeakFinding[] = []
    const seenFindings = new Set<string>()

    const emitHit = (unit: UnitAnalysis, chain: string[], hit: ResourceHit, viaHook?: string) => {
        const dedupeKey = `${unit.file}:${hit.line}:${unit.name}:${hit.kind}:${hit.resource}`
        if (seenFindings.has(dedupeKey)) return
        seenFindings.add(dedupeKey)
        findings.push(buildKeepAliveFinding(unit, chain, hit, viaHook))
    }

    for (const entry of hostedByKey.values()) {
        const comp = entry.unit
        // Component is explicitly active-gated via hook or active prop -> safe
        if (comp.hasActiveHook || comp.hasActiveProp) continue
        for (const hit of comp.unguardedResources) {
            emitHit(comp, entry.chain, hit)
        }
        // Same-file custom hooks directly called by this component (1-hop + transitive same-file hooks)
        const fa = analyzedFiles.get(comp.file)
        if (fa) collectHostedHookFindings(comp, entry.chain, fa, emitHit)
    }

    findings.sort((a, b) =>
        a.file.localeCompare(b.file)
        || a.line - b.line
        || a.component.localeCompare(b.component)
        || a.kind.localeCompare(b.kind)
        || a.resource.localeCompare(b.resource),
    )
    return findings
}

export function analyzeKeepAliveLeaks(
    fileContents: ReadonlyMap<string, string>,
    edges: readonly DepEdge[],
    _reactGraph?: ReactGraphReport,
    config?: KeepAliveLeakConfig,
    facts?: SemanticFacts,
): KeepAliveLeakReport {
    if (config?.enabled === false) return EMPTY_KEEPALIVE_REPORT

    const keepAliveSet = new Set<string>(config?.keepAliveComponents ?? DEFAULT_KEEPALIVE_COMPONENTS)
    const allowSuffixFallback = !config?.keepAliveComponents
    const activeHookSet = new Set<string>(config?.activeHooks ?? DEFAULT_ACTIVE_HOOKS)
    const hotSubHookSet = new Set<string>(config?.hotSubscriptionHooks ?? [])
    const maxDepth = Math.max(1, config?.maxDepth ?? DEFAULT_MAX_DEPTH)

    // 1. Parse and analyze all eligible source files
    const analyzedFiles = new Map<string, FileAnalysis>()
    for (const [rawPath, content] of fileContents) {
        const file = normalizePath(rawPath)
        if (!isSourceFile(file) || isTestFilePath(file) || matchesIgnore(file, config?.ignoreFiles)) {
            continue
        }
        const factFile = facts?.files.has(rawPath) ? rawPath : file
        analyzedFiles.set(
            file,
            analyzeFile(file, factFile, content, keepAliveSet, allowSuffixFallback, activeHookSet, hotSubHookSet, facts),
        )
    }

    if (analyzedFiles.size === 0) return EMPTY_KEEPALIVE_REPORT

    // 2. Discover all KeepAlive boundary direct component roots and BFS along render edges
    const resolver = createModuleResolver(analyzedFiles, edges)
    const { hostedByKey, rootLabels } = discoverHostedComponents(analyzedFiles, resolver, maxDepth)
    if (hostedByKey.size === 0) return EMPTY_KEEPALIVE_REPORT

    // 3. Check each non-active-gated hosted component (and its same-file called hooks)
    const findings = collectHostedFindings(hostedByKey, analyzedFiles)

    let unguardedEffects = 0
    let unguardedSubscriptions = 0
    for (const f of findings) {
        if (f.kind === 'keepalive-unguarded-effect') {
            if (f.severity === 'error') unguardedEffects++
        }
        else {
            unguardedSubscriptions++
        }
    }

    return {
        keepAliveRoots: [...rootLabels].sort(),
        hostedComponents: hostedByKey.size,
        findings,
        unguardedEffects,
        unguardedSubscriptions,
    }
}
