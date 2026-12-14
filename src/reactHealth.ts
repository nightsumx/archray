// React component-graph structural diagnostics (`--rule react-arch`).
//
// Pure static AST analysis with strict zero-FP abstain guarantees:
//   1. prop-drilling          A prop forwarded unchanged through >= 2 pure pass-through components before consumption
//                             (abstains on {...props} spread, cloneElement, render-props, *.Provider, ambiguous resolution)
//   2. thin-wrapper           An unexported component whose entire body is `return <Child {...props} />` with no hooks/branches
//                             (abstains on memo/forwardRef, exported APIs, Providers, cloneElement, self-render)
//   3. unused-component-prop  A destructured prop never passed by any JSX render site across a closed component world
//                             (abstains if component has any {...spread} call site, is passed as a value, or has 0 JSX sites)
//   4. unrendered-component   An unexported React component never rendered in JSX and never referenced as a value
import ts from 'typescript'
import { hasExportModifier, lineOfPos, unwrapExpr } from './astUtils'

export interface ReactPropForward {
    childName: string
    childAttr: string
    line: number
}

export interface ReactDeclaredProp {
    propName: string
    localName: string
    line: number
    hasDefault: boolean
    role: 'unused' | 'passthrough' | 'consumed'
    forwards: ReactPropForward[]
}

export interface ReactComponentFact {
    name: string
    line: number
    exported: boolean
    isMemoOrForwardRef: boolean
    abstain: boolean
    hasRestProps: boolean
    props: ReactDeclaredProp[]
    isPurePassthrough: boolean
    passthroughTarget?: string
}

export interface ReactRenderSite {
    componentName: string
    line: number
    passedProps: string[]
    hasSpread: boolean
    enclosingComponent?: string
}

export interface ReactFileFacts {
    components: ReactComponentFact[]
    renderSites: ReactRenderSite[]
    valueRefs: string[]
}

export interface PropDrillingChain {
    propName: string
    depth: number
    hops: { file: string, component: string, prop: string, line: number, role: 'source' | 'passthrough' | 'consumer' }[]
}

export interface ThinWrapperFinding {
    file: string
    component: string
    line: number
    targetFile: string
    targetComponent: string
}

export interface UnusedComponentPropFinding {
    file: string
    component: string
    line: number
    propName: string
    callSites: number
}

export interface UnrenderedComponentFinding {
    file: string
    component: string
    line: number
}

export interface ReactHealthReport {
    propDrilling: PropDrillingChain[]
    thinWrappers: ThinWrapperFinding[]
    unusedProps: UnusedComponentPropFinding[]
    unrenderedComponents: UnrenderedComponentFinding[]
}

export const EMPTY_REACT_HEALTH: ReactHealthReport = {
    propDrilling: [],
    thinWrappers: [],
    unusedProps: [],
    unrenderedComponents: [],
}

const SKIP_UNUSED_PROPS = new Set(['children', 'key', 'ref', 'className', 'style'])
const REACT_MEMO_HOCS = new Set(['memo', 'forwardRef'])
const ALL_WRAPPER_HOCS = new Set(['observer', 'memo', 'forwardRef', 'lazy'])
const HOOK_CALL_RE = /^use[A-Z]/

function isUpperCaseIdent(name: string): boolean {
    return name.length > 0 && name[0] >= 'A' && name[0] <= 'Z'
}

function unwrapComponentFn(expr: ts.Expression): { fn: ts.ArrowFunction | ts.FunctionExpression, isMemoOrForwardRef: boolean } | null {
    let cur = unwrapExpr(expr)
    let isMemoOrForwardRef = false
    while (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        const cname = ts.isIdentifier(callee)
            ? callee.text
            : ts.isPropertyAccessExpression(callee)
                ? callee.name.text
                : null
        if (!cname || !ALL_WRAPPER_HOCS.has(cname)) return null
        if (REACT_MEMO_HOCS.has(cname)) isMemoOrForwardRef = true
        const firstArg = cur.arguments[0]
        if (!firstArg) return null
        cur = unwrapExpr(firstArg)
    }
    if (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) {
        return { fn: cur, isMemoOrForwardRef }
    }
    return null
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

function jsxTagNameString(tag: ts.JsxTagNameExpression): { simple: string | null, isProvider: boolean } {
    if (ts.isIdentifier(tag)) {
        return { simple: tag.text, isProvider: tag.text.endsWith('Provider') }
    }
    if (ts.isPropertyAccessExpression(tag)) {
        return { simple: null, isProvider: tag.name.text === 'Provider' }
    }
    return { simple: null, isProvider: false }
}

function rootIdentOfProjection(expr: ts.Expression): string | null {
    let cur = unwrapExpr(expr)
    while (ts.isPropertyAccessExpression(cur)) {
        cur = unwrapExpr(cur.expression)
    }
    return ts.isIdentifier(cur) ? cur.text : null
}

function checkPurePassthrough(
    fn: ts.FunctionLikeDeclarationBase,
    compName: string,
    hasHooksOrBranches: boolean,
    abstain: boolean,
): string | null {
    if (hasHooksOrBranches || abstain || !fn.body) return null
    if (fn.parameters.length !== 1) return null
    const p0 = fn.parameters[0]
    if (!ts.isIdentifier(p0.name)) return null
    const propsParam = p0.name.text

    let returnedExpr: ts.Expression | null = null
    if (ts.isBlock(fn.body)) {
        if (fn.body.statements.length !== 1) return null
        const onlyStmt = fn.body.statements[0]
        if (!ts.isReturnStatement(onlyStmt) || !onlyStmt.expression) return null
        returnedExpr = unwrapExpr(onlyStmt.expression)
    }
    else {
        returnedExpr = unwrapExpr(fn.body)
    }

    if (!ts.isJsxSelfClosingElement(returnedExpr)) return null
    const { simple, isProvider } = jsxTagNameString(returnedExpr.tagName)
    if (!simple || !isUpperCaseIdent(simple) || isProvider || simple === compName) return null

    const attrs = returnedExpr.attributes.properties
    if (attrs.length !== 1) return null
    const attr0 = attrs[0]
    if (!ts.isJsxSpreadAttribute(attr0)) return null
    const spreadExpr = unwrapExpr(attr0.expression)
    if (!ts.isIdentifier(spreadExpr) || spreadExpr.text !== propsParam) return null

    return simple
}

interface ComponentNodeInfo {
    name: string
    fn: ts.FunctionLikeDeclarationBase
    exported: boolean
    isMemoOrForwardRef: boolean
    line: number
}

interface DeclaredPropAcc {
    propName: string
    localName: string
    line: number
    hasDefault: boolean
    forwards: ReactPropForward[]
    usedOutside: boolean
}

interface ComponentBodyScanState {
    abstain: boolean
    hasHooksOrBranches: boolean
}

function isBranchOrLoopNode(n: ts.Node): boolean {
    return (
        ts.isIfStatement(n)
        || ts.isSwitchStatement(n)
        || ts.isConditionalExpression(n)
        || ts.isForStatement(n)
        || ts.isForInStatement(n)
        || ts.isForOfStatement(n)
        || ts.isWhileStatement(n)
        || ts.isTryStatement(n)
    )
}

function calleeNameOf(call: ts.CallExpression): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return callee.text
    if (ts.isPropertyAccessExpression(callee)) return callee.name.text
    return null
}

function isRenderPropFn(expr: ts.Expression): boolean {
    const val = unwrapExpr(expr)
    return (ts.isArrowFunction(val) || ts.isFunctionExpression(val)) && containsJsx(val.body)
}

function isPropKeyIdentifier(n: ts.Identifier): boolean {
    const p = n.parent
    if (!p) return false
    return (
        (ts.isPropertyAccessExpression(p) && p.name === n)
        || (ts.isPropertyAssignment(p) && p.name === n)
        || ts.isTypeReferenceNode(p)
        || ts.isBindingElement(p)
    )
}

function collectFooterExports(sf: ts.SourceFile): Set<string> {
    const footerExports = new Set<string>()
    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                footerExports.add((el.propertyName ?? el.name).text)
            }
        }
        else if (ts.isExportAssignment(stmt)) {
            const expr = unwrapExpr(stmt.expression)
            if (ts.isIdentifier(expr)) footerExports.add(expr.text)
        }
    }
    return footerExports
}

function collectComponentNodes(
    sf: ts.SourceFile,
    footerExports: ReadonlySet<string>,
    lineOf: (pos: number) => number,
): ComponentNodeInfo[] {
    const componentNodes: ComponentNodeInfo[] = []
    for (const stmt of sf.statements) {
        const hasExportMod = hasExportModifier(stmt)
        if (ts.isFunctionDeclaration(stmt) && stmt.name && isUpperCaseIdent(stmt.name.text) && stmt.body && containsJsx(stmt.body)) {
            componentNodes.push({
                name: stmt.name.text,
                fn: stmt,
                exported: hasExportMod || footerExports.has(stmt.name.text),
                isMemoOrForwardRef: false,
                line: lineOf(stmt.getStart(sf)),
            })
            continue
        }
        if (!ts.isVariableStatement(stmt)) continue
        for (const d of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(d.name) || !isUpperCaseIdent(d.name.text) || !d.initializer) continue
            const unwrapped = unwrapComponentFn(d.initializer)
            if (unwrapped && containsJsx(unwrapped.fn.body)) {
                componentNodes.push({
                    name: d.name.text,
                    fn: unwrapped.fn,
                    exported: hasExportMod || footerExports.has(d.name.text),
                    isMemoOrForwardRef: unwrapped.isMemoOrForwardRef,
                    line: lineOf(d.getStart(sf)),
                })
            }
        }
    }
    return componentNodes
}

function collectDeclaredProps(
    fn: ts.FunctionLikeDeclarationBase,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
): { hasRestProps: boolean, declaredProps: Map<string, DeclaredPropAcc> } {
    const p0 = fn.parameters[0]
    let hasRestProps = false
    const declaredProps = new Map<string, DeclaredPropAcc>()
    if (!p0 || !ts.isObjectBindingPattern(p0.name)) {
        return { hasRestProps, declaredProps }
    }
    for (const el of p0.name.elements) {
        if (el.dotDotDotToken) {
            hasRestProps = true
            continue
        }
        if (!ts.isIdentifier(el.name)) continue
        const localName = el.name.text
        const propName = el.propertyName && ts.isIdentifier(el.propertyName)
            ? el.propertyName.text
            : localName
        declaredProps.set(localName, {
            propName,
            localName,
            line: lineOf(el.getStart(sf)),
            hasDefault: Boolean(el.initializer),
            forwards: [],
            usedOutside: false,
        })
    }
    return { hasRestProps, declaredProps }
}

function scanJsxElementForProps(
    node: ts.JsxOpeningElement | ts.JsxSelfClosingElement,
    declaredProps: ReadonlyMap<string, DeclaredPropAcc>,
    state: ComponentBodyScanState,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
    visit: (child: ts.Node) => void,
): void {
    const { simple, isProvider } = jsxTagNameString(node.tagName)
    if (isProvider) state.abstain = true
    for (const attr of node.attributes.properties) {
        if (ts.isJsxSpreadAttribute(attr)) {
            state.abstain = true
            continue
        }
        if (!ts.isJsxAttribute(attr) || !attr.initializer || !ts.isJsxExpression(attr.initializer) || !attr.initializer.expression) {
            continue
        }
        const val = unwrapExpr(attr.initializer.expression)
        // Render prop (prop value is a function returning JSX)
        if (isRenderPropFn(val)) state.abstain = true
        if (simple && isUpperCaseIdent(simple) && ts.isIdentifier(attr.name)) {
            const rootId = rootIdentOfProjection(val)
            const decl = rootId ? declaredProps.get(rootId) : undefined
            if (decl) {
                decl.forwards.push({
                    childName: simple,
                    childAttr: attr.name.text,
                    line: lineOf(attr.getStart(sf)),
                })
                // Don't recurse into the expression's root identifier as an outside use
                continue
            }
        }
        visit(attr.initializer)
    }
}

function analyzeComponentNode(
    comp: ComponentNodeInfo,
    sf: ts.SourceFile,
    lineOf: (pos: number) => number,
): ReactComponentFact {
    const { hasRestProps, declaredProps } = collectDeclaredProps(comp.fn, sf, lineOf)
    const state: ComponentBodyScanState = {
        abstain: hasRestProps,
        hasHooksOrBranches: false,
    }

    const markBody = (n: ts.Node) => {
        if (isBranchOrLoopNode(n)) state.hasHooksOrBranches = true

        if (ts.isCallExpression(n)) {
            const cname = calleeNameOf(n)
            if (cname === 'cloneElement') state.abstain = true
            if (cname && HOOK_CALL_RE.test(cname)) state.hasHooksOrBranches = true
        }

        if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
            scanJsxElementForProps(n, declaredProps, state, sf, lineOf, markBody)
            return
        }

        // Children-as-function: `<Comp>{(x) => <div/>}</Comp>`
        if (ts.isJsxExpression(n) && n.expression && n.parent && ts.isJsxElement(n.parent) && isRenderPropFn(n.expression)) {
            state.abstain = true
        }

        if (ts.isIdentifier(n)) {
            const decl = declaredProps.get(n.text)
            if (decl && !isPropKeyIdentifier(n)) decl.usedOutside = true
        }

        ts.forEachChild(n, markBody)
    }

    if (comp.fn.body) markBody(comp.fn.body)

    const props: ReactDeclaredProp[] = [...declaredProps.values()].map(d => ({
        propName: d.propName,
        localName: d.localName,
        line: d.line,
        hasDefault: d.hasDefault,
        role: d.usedOutside ? 'consumed' : d.forwards.length > 0 ? 'passthrough' : 'unused',
        forwards: d.forwards,
    }))

    const passthroughTarget = !comp.exported && !comp.isMemoOrForwardRef
        ? checkPurePassthrough(comp.fn, comp.name, state.hasHooksOrBranches, false)
        : null

    return {
        name: comp.name,
        line: comp.line,
        exported: comp.exported,
        isMemoOrForwardRef: comp.isMemoOrForwardRef,
        abstain: state.abstain,
        hasRestProps,
        props,
        isPurePassthrough: passthroughTarget !== null,
        ...(passthroughTarget ? { passthroughTarget } : {}),
    }
}

function isDeclOrTypeIdentifier(n: ts.Identifier): boolean {
    const p = n.parent
    if (!p) return true
    return (
        (ts.isFunctionDeclaration(p) && p.name === n)
        || (ts.isVariableDeclaration(p) && p.name === n)
        || (ts.isClassDeclaration(p) && p.name === n)
        || ts.isTypeReferenceNode(p)
        || ts.isInterfaceDeclaration(p)
        || ts.isTypeAliasDeclaration(p)
        || ts.isImportSpecifier(p)
        || ts.isImportClause(p)
        || ts.isExportSpecifier(p)
        || (ts.isPropertyAccessExpression(p) && p.name === n)
        || (ts.isPropertyAssignment(p) && p.name === n)
    )
}

function collectFileRenderSitesAndValueRefs(
    sf: ts.SourceFile,
    componentNodes: readonly ComponentNodeInfo[],
    lineOf: (pos: number) => number,
): { renderSites: ReactRenderSite[], valueRefs: string[] } {
    const renderSites: ReactRenderSite[] = []
    const valueRefsSet = new Set<string>()
    const compBodyToName = new Map<ts.Node, string>()
    for (const c of componentNodes) {
        if (c.fn.body) compBodyToName.set(c.fn.body, c.name)
    }

    const walkFile = (n: ts.Node, enclosingComp?: string) => {
        const curComp = compBodyToName.get(n) ?? enclosingComp

        if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
            const { simple } = jsxTagNameString(n.tagName)
            if (simple && isUpperCaseIdent(simple)) {
                const passedProps: string[] = []
                let hasSpread = false
                for (const attr of n.attributes.properties) {
                    if (ts.isJsxSpreadAttribute(attr)) hasSpread = true
                    else if (ts.isJsxAttribute(attr) && ts.isIdentifier(attr.name)) {
                        passedProps.push(attr.name.text)
                    }
                }
                renderSites.push({
                    componentName: simple,
                    line: lineOf(n.getStart(sf)),
                    passedProps,
                    hasSpread,
                    ...(curComp ? { enclosingComponent: curComp } : {}),
                })
            }
            // Still walk attribute expressions to catch nested JSX & value refs, skip tagName itself
            for (const attr of n.attributes.properties) walkFile(attr, curComp)
            return
        }

        if (ts.isJsxClosingElement(n)) return

        if (ts.isIdentifier(n) && isUpperCaseIdent(n.text) && !isDeclOrTypeIdentifier(n)) {
            valueRefsSet.add(n.text)
        }

        ts.forEachChild(n, c => walkFile(c, curComp))
    }
    walkFile(sf)

    return { renderSites, valueRefs: [...valueRefsSet].sort() }
}

export function extractReactFileFacts(rel: string, sf: ts.SourceFile): ReactFileFacts {
    if (!rel.endsWith('.tsx') && !rel.endsWith('.jsx')) {
        return { components: [], renderSites: [], valueRefs: [] }
    }

    const lineOf = (pos: number) => lineOfPos(sf, pos)
    const footerExports = collectFooterExports(sf)
    const componentNodes = collectComponentNodes(sf, footerExports, lineOf)
    const components = componentNodes.map(comp => analyzeComponentNode(comp, sf, lineOf))
    const { renderSites, valueRefs } = collectFileRenderSitesAndValueRefs(sf, componentNodes, lineOf)

    return {
        components,
        renderSites,
        valueRefs,
    }
}

export interface ReactResolvedFileInput {
    file: string
    facts: ReactFileFacts
    imports: ReadonlyMap<string, { target: string, importedName: string, isNamespace: boolean }>
    hasDynamicImportIn: boolean
    hasNamespaceImportIn: boolean
}

interface ResolvedComponentRef {
    key: string
    file: string
    comp: ReactComponentFact
}

type ResolveCompFn = (
    fromFile: string,
    imports: ReadonlyMap<string, { target: string, importedName: string, isNamespace: boolean }>,
    compName: string,
) => ResolvedComponentRef | null

interface ComponentIndex {
    compByKey: Map<string, { file: string, comp: ReactComponentFact }>
    compNamesByFile: Map<string, Set<string>>
    soleCompByFile: Map<string, string>
    fileByPath: Map<string, ReactResolvedFileInput>
}

interface ComponentUsageSummary {
    callSitesByComp: Map<string, { passedProps: Set<string>, count: number, hasSpread: boolean }>
    valueReferencedComps: Set<string>
    renderedLocalComps: Set<string>
}

function buildComponentIndex(files: readonly ReactResolvedFileInput[]): ComponentIndex {
    const compByKey = new Map<string, { file: string, comp: ReactComponentFact }>()
    const compNamesByFile = new Map<string, Set<string>>()
    const soleCompByFile = new Map<string, string>()
    const fileByPath = new Map<string, ReactResolvedFileInput>()

    for (const f of files) {
        fileByPath.set(f.file, f)
        const names = new Set<string>()
        for (const c of f.facts.components) {
            compByKey.set(`${f.file}::${c.name}`, { file: f.file, comp: c })
            names.add(c.name)
        }
        compNamesByFile.set(f.file, names)
        if (f.facts.components.length === 1) {
            soleCompByFile.set(f.file, f.facts.components[0].name)
        }
    }
    return { compByKey, compNamesByFile, soleCompByFile, fileByPath }
}

function createComponentResolver(
    index: ComponentIndex,
    resolveSymbolTarget: (file: string, symName: string) => { file: string, name: string } | null,
): ResolveCompFn {
    const { compByKey, compNamesByFile, soleCompByFile } = index
    return (fromFile, imports, compName) => {
        if (compNamesByFile.get(fromFile)?.has(compName)) {
            const key = `${fromFile}::${compName}`
            const hit = compByKey.get(key)
            if (hit) return { key, ...hit }
        }
        const imp = imports.get(compName)
        if (!imp || imp.isNamespace) return null
        if (imp.importedName === 'default') {
            const sole = soleCompByFile.get(imp.target)
            if (sole) {
                const hit = compByKey.get(`${imp.target}::${sole}`)
                if (hit) return { key: `${imp.target}::${sole}`, ...hit }
            }
            const sameName = compByKey.get(`${imp.target}::${compName}`)
            if (sameName) return { key: `${imp.target}::${compName}`, ...sameName }
            return null
        }
        const canon = resolveSymbolTarget(imp.target, imp.importedName)
        if (canon) {
            const key = `${canon.file}::${canon.name}`
            const hit = compByKey.get(key)
            if (hit) return { key, ...hit }
        }
        const direct = compByKey.get(`${imp.target}::${imp.importedName}`)
        if (direct) return { key: `${imp.target}::${imp.importedName}`, ...direct }
        return null
    }
}

function collectComponentUsage(
    files: readonly ReactResolvedFileInput[],
    index: ComponentIndex,
    resolveComp: ResolveCompFn,
): ComponentUsageSummary {
    const callSitesByComp = new Map<string, { passedProps: Set<string>, count: number, hasSpread: boolean }>()
    const valueReferencedComps = new Set<string>()
    const renderedLocalComps = new Set<string>()

    for (const f of files) {
        const localNames = index.compNamesByFile.get(f.file)
        for (const site of f.facts.renderSites) {
            if (localNames?.has(site.componentName)) {
                renderedLocalComps.add(`${f.file}::${site.componentName}`)
            }
            const resolved = resolveComp(f.file, f.imports, site.componentName)
            if (!resolved) continue
            let acc = callSitesByComp.get(resolved.key)
            if (!acc) {
                acc = { passedProps: new Set(), count: 0, hasSpread: false }
                callSitesByComp.set(resolved.key, acc)
            }
            acc.count++
            if (site.hasSpread) acc.hasSpread = true
            for (const p of site.passedProps) acc.passedProps.add(p)
        }

        for (const refName of f.facts.valueRefs) {
            const resolved = resolveComp(f.file, f.imports, refName)
            if (resolved) valueReferencedComps.add(resolved.key)
        }
    }
    return { callSitesByComp, valueReferencedComps, renderedLocalComps }
}

function findThinWrappers(
    files: readonly ReactResolvedFileInput[],
    resolveComp: ResolveCompFn,
): ThinWrapperFinding[] {
    const thinWrappers: ThinWrapperFinding[] = []
    for (const f of files) {
        for (const c of f.facts.components) {
            if (!c.isPurePassthrough || !c.passthroughTarget) continue
            const target = resolveComp(f.file, f.imports, c.passthroughTarget)
            if (!target) continue
            thinWrappers.push({
                file: f.file,
                component: c.name,
                line: c.line,
                targetFile: target.file,
                targetComponent: target.comp.name,
            })
        }
    }
    return thinWrappers
}

function findUnusedComponentProps(
    files: readonly ReactResolvedFileInput[],
    usage: ComponentUsageSummary,
): UnusedComponentPropFinding[] {
    const unusedProps: UnusedComponentPropFinding[] = []
    for (const f of files) {
        if (f.hasDynamicImportIn || f.hasNamespaceImportIn) continue
        for (const c of f.facts.components) {
            if (c.abstain || c.hasRestProps) continue
            const key = `${f.file}::${c.name}`
            if (usage.valueReferencedComps.has(key)) continue
            const sites = usage.callSitesByComp.get(key)
            if (!sites || sites.count === 0 || sites.hasSpread) continue
            for (const p of c.props) {
                if (SKIP_UNUSED_PROPS.has(p.propName) || sites.passedProps.has(p.propName)) continue
                unusedProps.push({
                    file: f.file,
                    component: c.name,
                    line: p.line,
                    propName: p.propName,
                    callSites: sites.count,
                })
            }
        }
    }
    return unusedProps
}

function findUnrenderedComponents(
    files: readonly ReactResolvedFileInput[],
    usage: ComponentUsageSummary,
): UnrenderedComponentFinding[] {
    const unrenderedComponents: UnrenderedComponentFinding[] = []
    for (const f of files) {
        for (const c of f.facts.components) {
            if (c.exported) continue
            const key = `${f.file}::${c.name}`
            if (!usage.renderedLocalComps.has(key) && !usage.valueReferencedComps.has(key)) {
                unrenderedComponents.push({ file: f.file, component: c.name, line: c.line })
            }
        }
    }
    return unrenderedComponents
}

function collectFedByPassThrough(
    files: readonly ReactResolvedFileInput[],
    resolveComp: ResolveCompFn,
): Set<string> {
    const fedByPassThrough = new Set<string>()
    for (const f of files) {
        for (const c of f.facts.components) {
            if (c.abstain) continue
            for (const p of c.props) {
                if (p.role !== 'passthrough') continue
                for (const fwd of p.forwards) {
                    const child = resolveComp(f.file, f.imports, fwd.childName)
                    if (!child || child.comp.abstain) continue
                    fedByPassThrough.add(`${child.key}::${fwd.childAttr}`)
                }
            }
        }
    }
    return fedByPassThrough
}

function tracePropDrillingFromHead(
    startFile: string,
    startComp: ReactComponentFact,
    startProp: ReactDeclaredProp,
    index: ComponentIndex,
    resolveComp: ResolveCompFn,
    seenChainSig: Set<string>,
    out: PropDrillingChain[],
): void {
    const visited = new Set<string>([`${startFile}::${startComp.name}::${startProp.propName}`])
    const walkChain = (
        curFile: string,
        curProp: ReactDeclaredProp,
        hops: PropDrillingChain['hops'],
        passThroughCount: number,
    ) => {
        if (hops.length >= 20) return
        const curFileInput = index.fileByPath.get(curFile)
        if (!curFileInput) return

        for (const fwd of curProp.forwards) {
            const child = resolveComp(curFile, curFileInput.imports, fwd.childName)
            if (!child || child.comp.abstain) continue
            const childProp = child.comp.props.find(cp => cp.propName === fwd.childAttr)
            if (!childProp) continue
            const visitKey = `${child.key}::${childProp.propName}`
            if (visited.has(visitKey)) continue

            if (childProp.role === 'consumed') {
                if (passThroughCount < 2) continue
                const fullHops: PropDrillingChain['hops'] = [
                    ...hops,
                    {
                        file: child.file,
                        component: child.comp.name,
                        prop: childProp.propName,
                        line: childProp.line,
                        role: 'consumer',
                    },
                ]
                const sig = fullHops.map(h => `${h.file}:${h.component}.${h.prop}`).join('->')
                if (seenChainSig.has(sig)) continue
                seenChainSig.add(sig)
                out.push({ propName: startProp.propName, depth: fullHops.length, hops: fullHops })
            }
            else if (childProp.role === 'passthrough') {
                visited.add(visitKey)
                walkChain(
                    child.file,
                    childProp,
                    [
                        ...hops,
                        {
                            file: child.file,
                            component: child.comp.name,
                            prop: childProp.propName,
                            line: childProp.line,
                            role: 'passthrough',
                        },
                    ],
                    passThroughCount + 1,
                )
                visited.delete(visitKey)
            }
        }
    }

    walkChain(
        startFile,
        startProp,
        [{ file: startFile, component: startComp.name, prop: startProp.propName, line: startProp.line, role: 'passthrough' }],
        1,
    )
}

function findPropDrillingChains(
    files: readonly ReactResolvedFileInput[],
    index: ComponentIndex,
    resolveComp: ResolveCompFn,
): PropDrillingChain[] {
    const fedByPassThrough = collectFedByPassThrough(files, resolveComp)
    const propDrilling: PropDrillingChain[] = []
    const seenChainSig = new Set<string>()

    for (const f of files) {
        for (const c of f.facts.components) {
            if (c.abstain) continue
            const startKey = `${f.file}::${c.name}`
            for (const p of c.props) {
                if (p.role !== 'passthrough') continue
                if (fedByPassThrough.has(`${startKey}::${p.propName}`)) continue
                tracePropDrillingFromHead(f.file, c, p, index, resolveComp, seenChainSig, propDrilling)
            }
        }
    }
    return propDrilling
}

export function analyzeReactHealth(
    files: readonly ReactResolvedFileInput[],
    resolveSymbolTarget: (file: string, symName: string) => { file: string, name: string } | null,
): ReactHealthReport {
    const index = buildComponentIndex(files)
    const resolveComp = createComponentResolver(index, resolveSymbolTarget)
    const usage = collectComponentUsage(files, index, resolveComp)

    const thinWrappers = findThinWrappers(files, resolveComp)
    const unusedProps = findUnusedComponentProps(files, usage)
    const unrenderedComponents = findUnrenderedComponents(files, usage)
    const propDrilling = findPropDrillingChains(files, index, resolveComp)

    propDrilling.sort((a, b) => b.depth - a.depth || a.hops[0].file.localeCompare(b.hops[0].file))
    thinWrappers.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    unusedProps.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    unrenderedComponents.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)

    return {
        propDrilling,
        thinWrappers,
        unusedProps,
        unrenderedComponents,
    }
}
