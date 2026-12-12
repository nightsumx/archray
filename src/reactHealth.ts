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

export function extractReactFileFacts(rel: string, sf: ts.SourceFile): ReactFileFacts {
    if (!rel.endsWith('.tsx') && !rel.endsWith('.jsx')) {
        return { components: [], renderSites: [], valueRefs: [] }
    }

    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    const components: ReactComponentFact[] = []
    const componentNodes: { name: string, fn: ts.FunctionLikeDeclarationBase, exported: boolean, isMemoOrForwardRef: boolean, line: number }[] = []

    // Collect names exported via `export { Foo, Bar as Baz }` or `export default Foo`
    const footerExports = new Set<string>()
    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                footerExports.add((el.propertyName ?? el.name).text)
            }
        }
        else if (ts.isExportAssignment(stmt) && ts.isIdentifier(unwrapExpr(stmt.expression))) {
            footerExports.add((unwrapExpr(stmt.expression) as ts.Identifier).text)
        }
    }

    for (const stmt of sf.statements) {
        const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined
        const hasExportMod = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))

        if (ts.isFunctionDeclaration(stmt) && stmt.name && isUpperCaseIdent(stmt.name.text) && stmt.body && containsJsx(stmt.body)) {
            componentNodes.push({
                name: stmt.name.text,
                fn: stmt,
                exported: hasExportMod || footerExports.has(stmt.name.text),
                isMemoOrForwardRef: false,
                line: lineOf(stmt.getStart(sf)),
            })
        }
        else if (ts.isVariableStatement(stmt)) {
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
    }

    // Analyze each component's props, forwards, abstain signals, and thin-wrapper eligibility
    for (const comp of componentNodes) {
        const p0 = comp.fn.parameters[0]
        let hasRestProps = false
        const declaredProps = new Map<string, { propName: string, localName: string, line: number, hasDefault: boolean, forwards: ReactPropForward[], usedOutside: boolean }>()

        if (p0 && ts.isObjectBindingPattern(p0.name)) {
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
        }

        let abstain = hasRestProps
        let hasHooksOrBranches = false

        const markBody = (n: ts.Node) => {
            if (
                ts.isIfStatement(n)
                || ts.isSwitchStatement(n)
                || ts.isConditionalExpression(n)
                || ts.isForStatement(n)
                || ts.isForInStatement(n)
                || ts.isForOfStatement(n)
                || ts.isWhileStatement(n)
                || ts.isTryStatement(n)
            ) {
                hasHooksOrBranches = true
            }

            if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                const cname = ts.isIdentifier(callee)
                    ? callee.text
                    : ts.isPropertyAccessExpression(callee)
                        ? callee.name.text
                        : null
                if (cname === 'cloneElement') abstain = true
                if (cname && HOOK_CALL_RE.test(cname)) hasHooksOrBranches = true
            }

            if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
                const { simple, isProvider } = jsxTagNameString(n.tagName)
                if (isProvider) abstain = true
                for (const attr of n.attributes.properties) {
                    if (ts.isJsxSpreadAttribute(attr)) {
                        abstain = true
                    }
                    else if (ts.isJsxAttribute(attr) && attr.initializer && ts.isJsxExpression(attr.initializer) && attr.initializer.expression) {
                        const val = unwrapExpr(attr.initializer.expression)
                        // Render prop (prop value is a function returning JSX)
                        if ((ts.isArrowFunction(val) || ts.isFunctionExpression(val)) && containsJsx(val.body)) {
                            abstain = true
                        }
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
                        markBody(attr.initializer)
                    }
                }
                return
            }

            // Children-as-function: `<Comp>{(x) => <div/>}</Comp>`
            if (ts.isJsxExpression(n) && n.expression && n.parent && ts.isJsxElement(n.parent)) {
                const val = unwrapExpr(n.expression)
                if ((ts.isArrowFunction(val) || ts.isFunctionExpression(val)) && containsJsx(val.body)) {
                    abstain = true
                }
            }

            if (ts.isIdentifier(n)) {
                const decl = declaredProps.get(n.text)
                if (decl) {
                    const p = n.parent
                    const isPropKey = Boolean(
                        p
                        && ((ts.isPropertyAccessExpression(p) && p.name === n)
                            || (ts.isPropertyAssignment(p) && p.name === n)
                            || ts.isTypeReferenceNode(p)
                            || ts.isBindingElement(p)),
                    )
                    if (!isPropKey) {
                        decl.usedOutside = true
                    }
                }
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
            ? checkPurePassthrough(comp.fn, comp.name, hasHooksOrBranches, false)
            : null

        components.push({
            name: comp.name,
            line: comp.line,
            exported: comp.exported,
            isMemoOrForwardRef: comp.isMemoOrForwardRef,
            abstain,
            hasRestProps,
            props,
            isPurePassthrough: passthroughTarget !== null,
            ...(passthroughTarget ? { passthroughTarget } : {}),
        })
    }

    // Collect all JSX render sites & non-JSX value references to uppercase component names across the file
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

        if (ts.isIdentifier(n) && isUpperCaseIdent(n.text)) {
            const p = n.parent
            if (p) {
                const isDeclOrType = (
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
                if (!isDeclOrType) {
                    valueRefsSet.add(n.text)
                }
            }
        }

        ts.forEachChild(n, c => walkFile(c, curComp))
    }
    walkFile(sf)

    return {
        components,
        renderSites,
        valueRefs: [...valueRefsSet].sort(),
    }
}

export interface ReactResolvedFileInput {
    file: string
    facts: ReactFileFacts
    imports: ReadonlyMap<string, { target: string, importedName: string, isNamespace: boolean }>
    hasDynamicImportIn: boolean
    hasNamespaceImportIn: boolean
}

export function analyzeReactHealth(
    files: readonly ReactResolvedFileInput[],
    resolveSymbolTarget: (file: string, symName: string) => { file: string, name: string } | null,
): ReactHealthReport {
    // Index components by `${file}::${name}` and per-file lookup
    const compByKey = new Map<string, { file: string, comp: ReactComponentFact }>()
    const compNamesByFile = new Map<string, Set<string>>()
    const soleCompByFile = new Map<string, string>()

    for (const f of files) {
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

    const resolveComp = (
        fromFile: string,
        imports: ReadonlyMap<string, { target: string, importedName: string, isNamespace: boolean }>,
        compName: string,
    ): { key: string, file: string, comp: ReactComponentFact } | null => {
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

    const fileByPath = new Map<string, ReactResolvedFileInput>()
    for (const f of files) fileByPath.set(f.file, f)

    // 1. Collect call sites & value references per resolved component
    const callSitesByComp = new Map<string, { passedProps: Set<string>, count: number, hasSpread: boolean }>()
    const valueReferencedComps = new Set<string>()
    const renderedLocalComps = new Set<string>()

    for (const f of files) {
        for (const site of f.facts.renderSites) {
            if (compNamesByFile.get(f.file)?.has(site.componentName)) {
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

    // 2. Thin Wrappers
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

    // 3. Unused Component Props (closed world only)
    const unusedProps: UnusedComponentPropFinding[] = []
    for (const f of files) {
        if (f.hasDynamicImportIn || f.hasNamespaceImportIn) continue
        for (const c of f.facts.components) {
            if (c.abstain || c.hasRestProps) continue
            const key = `${f.file}::${c.name}`
            if (valueReferencedComps.has(key)) continue
            const sites = callSitesByComp.get(key)
            if (!sites || sites.count === 0 || sites.hasSpread) continue
            for (const p of c.props) {
                if (SKIP_UNUSED_PROPS.has(p.propName)) continue
                if (!sites.passedProps.has(p.propName)) {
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
    }

    // 4. Unrendered internal (unexported) components
    const unrenderedComponents: UnrenderedComponentFinding[] = []
    for (const f of files) {
        for (const c of f.facts.components) {
            if (c.exported) continue
            const key = `${f.file}::${c.name}`
            if (!renderedLocalComps.has(key) && !valueReferencedComps.has(key)) {
                unrenderedComponents.push({ file: f.file, component: c.name, line: c.line })
            }
        }
    }

    // 5. Prop Drilling: chains with >= 2 consecutive PassThrough components ending at a Consumer (total >= 3 hops)
    // First track which (compKey, propName) are fed by an upstream PassThrough so we only start from chain heads.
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

    const propDrilling: PropDrillingChain[] = []
    const seenChainSig = new Set<string>()

    for (const f of files) {
        for (const c of f.facts.components) {
            if (c.abstain) continue
            const startKey = `${f.file}::${c.name}`
            for (const p of c.props) {
                if (p.role !== 'passthrough') continue
                // Only start from the top-most pass-through component of a chain
                if (fedByPassThrough.has(`${startKey}::${p.propName}`)) continue

                const visited = new Set<string>([`${startKey}::${p.propName}`])
                const walkChain = (
                    curFile: string,
                    curComp: ReactComponentFact,
                    curProp: ReactDeclaredProp,
                    hops: PropDrillingChain['hops'],
                    passThroughCount: number,
                ) => {
                    if (hops.length >= 20) return
                    const curFileInput = fileByPath.get(curFile)
                    if (!curFileInput) return

                    for (const fwd of curProp.forwards) {
                        const child = resolveComp(curFile, curFileInput.imports, fwd.childName)
                        if (!child || child.comp.abstain) continue
                        const childProp = child.comp.props.find(cp => cp.propName === fwd.childAttr)
                        if (!childProp) continue
                        const visitKey = `${child.key}::${childProp.propName}`
                        if (visited.has(visitKey)) continue

                        if (childProp.role === 'consumed') {
                            if (passThroughCount >= 2) {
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
                                if (!seenChainSig.has(sig)) {
                                    seenChainSig.add(sig)
                                    propDrilling.push({
                                        propName: p.propName,
                                        depth: fullHops.length,
                                        hops: fullHops,
                                    })
                                }
                            }
                        }
                        else if (childProp.role === 'passthrough') {
                            visited.add(visitKey)
                            walkChain(
                                child.file,
                                child.comp,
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
                    f.file,
                    c,
                    p,
                    [{ file: f.file, component: c.name, prop: p.propName, line: p.line, role: 'passthrough' }],
                    1,
                )
            }
        }
    }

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
