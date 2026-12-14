// Complexity diagnostics:
//   1. Own-function cognitive & cyclomatic complexity (baseline-stable)
//   2. React component Hook-Density + JSX-gated Prop-Count metrics
//   3. Single-use same-file helper virtual inlining (`expandedCognitive`) + factual coupling indicators
//
// Wording policy: all helper facts are strictly descriptive/factual
// (no prescriptive words like "should", "must", "bad", "undo", "revert", "inline", "only").
import ts from 'typescript'

export interface HotLine {
    line: number
    kind: string
    cost: number
    depth: number
}

export interface ReactMetrics {
    hooks: number
    props: number
    jsxDepth: number
    reactCognitive: number
}

export type HelperCouplingFact =
    | `params=${number}`
    | 'writes-arg'
    | 'writes-outer'
    | 'status-return'

export interface SingleUseHelperFact {
    name: string
    line: number
    ownCognitive: number
    callDepth: number
    addedCognitive: number
    facts: HelperCouplingFact[]
}

export interface FunctionComplexity {
    file: string
    name: string
    line: number
    endLine: number
    cognitive: number
    cyclomatic: number
    hotLines: HotLine[]
    react?: ReactMetrics
    expandedCognitive?: number
    singleUseHelpers?: SingleUseHelperFact[]
}

export const REACT_HOOK_WARN = 12
export const REACT_PROP_WARN = 10
export const REACT_PROP_FREE_BUDGET = 4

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

export function isFnBoundary(n: ts.Node): boolean {
    return (
        ts.isFunctionDeclaration(n)
        || ts.isFunctionExpression(n)
        || ts.isArrowFunction(n)
        || ts.isMethodDeclaration(n)
        || ts.isGetAccessorDeclaration(n)
        || ts.isSetAccessorDeclaration(n)
    )
}

function controlKindLabel(n: ts.Node): string {
    if (ts.isIfStatement(n)) return 'if'
    if (ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n)) return 'for'
    if (ts.isWhileStatement(n) || ts.isDoStatement(n)) return 'while'
    if (ts.isSwitchStatement(n)) return 'switch'
    if (ts.isCatchClause(n)) return 'catch'
    if (ts.isConditionalExpression(n)) return '?:'
    return 'ctrl'
}

function isHookCallName(name: string): boolean {
    return name.length >= 4 && name.startsWith('use') && name[3] >= 'A' && name[3] <= 'Z'
}

function isReactComponentOrHookName(name: string): boolean {
    if (isHookCallName(name)) return true
    if (name.length > 0 && name[0] >= 'A' && name[0] <= 'Z' && !name.includes('.')) return true
    return false
}

function countReactProps(fnNode: ts.FunctionLikeDeclarationBase): number {
    const first = fnNode.parameters[0]
    if (!first) return 0
    if (ts.isObjectBindingPattern(first.name)) {
        let count = 0
        for (const el of first.name.elements) {
            if (!el.dotDotDotToken) count++
        }
        return count
    }
    if (ts.isIdentifier(first.name) && fnNode.body) {
        const paramName = first.name.text
        const props = new Set<string>()
        const walk = (n: ts.Node) => {
            if (n !== fnNode && isFnBoundary(n)) return
            if (ts.isPropertyAccessExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === paramName) {
                props.add(n.name.text)
            }
            ts.forEachChild(n, walk)
        }
        walk(fnNode.body)
        return props.size
    }
    return 0
}

export interface MeasuredComplexity {
    cognitive: number
    cyclomatic: number
    controlSites: number
    hotLines: HotLine[]
    react?: ReactMetrics
}

export function measureOwnComplexity(
    fnNode: ts.FunctionLikeDeclarationBase,
    sf: ts.SourceFile,
    fnName: string,
): MeasuredComplexity {
    const body = fnNode.body
    if (!body) return { cognitive: 0, cyclomatic: 1, controlSites: 0, hotLines: [] }

    let cognitive = 0
    let cyclomatic = 1
    let controlSites = 0
    let hookCalls = 0
    let jsxMaxDepth = 0
    const sites: HotLine[] = []

    const walk = (n: ts.Node, depth: number, jsxDepth: number) => {
        if (n !== fnNode && isFnBoundary(n)) return

        let nextJsxDepth = jsxDepth
        if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n) || ts.isJsxFragment(n)) {
            nextJsxDepth = jsxDepth + 1
            if (nextJsxDepth > jsxMaxDepth) jsxMaxDepth = nextJsxDepth
        }

        if (ts.isCallExpression(n)) {
            let calleeName: string | null = null
            if (ts.isIdentifier(n.expression)) calleeName = n.expression.text
            else if (ts.isPropertyAccessExpression(n.expression)) calleeName = n.expression.name.text
            if (calleeName && isHookCallName(calleeName)) hookCalls++
        }

        if (ts.isBinaryExpression(n)) {
            const op = n.operatorToken.kind
            if (
                op === ts.SyntaxKind.AmpersandAmpersandToken
                || op === ts.SyntaxKind.BarBarToken
                || op === ts.SyntaxKind.QuestionQuestionToken
            ) {
                cyclomatic++
            }
        }
        else if (ts.isCaseClause(n)) {
            cyclomatic++
        }

        const isNestingControl = (
            ts.isIfStatement(n)
            || ts.isForStatement(n)
            || ts.isForInStatement(n)
            || ts.isForOfStatement(n)
            || ts.isWhileStatement(n)
            || ts.isDoStatement(n)
            || ts.isSwitchStatement(n)
            || ts.isCatchClause(n)
            || ts.isConditionalExpression(n)
        )

        if (isNestingControl) {
            controlSites++
            if (!ts.isSwitchStatement(n)) cyclomatic++
            // `else if` does not add extra nesting penalty over its parent `if`
            const isElseIf = ts.isIfStatement(n) && n.parent && ts.isIfStatement(n.parent) && n.parent.elseStatement === n
            const effectiveDepth = isElseIf ? Math.max(0, depth - 1) : depth
            const cost = 1 + effectiveDepth
            cognitive += cost
            if (cost >= 2) {
                sites.push({
                    line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
                    kind: isElseIf ? 'else-if' : controlKindLabel(n),
                    cost,
                    depth: effectiveDepth,
                })
            }
            ts.forEachChild(n, c => walk(c, effectiveDepth + 1, nextJsxDepth))
            return
        }

        ts.forEachChild(n, c => walk(c, depth, nextJsxDepth))
    }

    walk(body, 0, 0)
    sites.sort((a, b) => b.cost - a.cost || a.line - b.line)

    let react: ReactMetrics | undefined
    const isReactUnit = jsxMaxDepth > 0 || (hookCalls > 0 && isReactComponentOrHookName(fnName))
    if (isReactUnit) {
        const props = jsxMaxDepth > 0 ? countReactProps(fnNode) : 0
        const propPenalty = props > REACT_PROP_FREE_BUDGET ? props - REACT_PROP_FREE_BUDGET : 0
        if (hookCalls > 0 || propPenalty > 0) {
            react = {
                hooks: hookCalls,
                props,
                jsxDepth: jsxMaxDepth,
                reactCognitive: cognitive + hookCalls + propPenalty,
            }
        }
    }

    return { cognitive, cyclomatic, controlSites, hotLines: sites.slice(0, 6), react }
}

// ============================================================================
// Single-use same-file helper virtual inlining (`expandedCognitive`)
// ============================================================================
interface TopLevelFnInfo {
    name: string
    exported: boolean
    line: number
    fnNode: ts.FunctionLikeDeclarationBase
    complexityEntry: FunctionComplexity
    controlSites: number
    facts: HelperCouplingFact[]
}

function isExportedStatement(stmt: ts.Statement): boolean {
    if (!ts.canHaveModifiers(stmt)) return false
    return (ts.getModifiers(stmt) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
}

function unwrapFnInitializer(expr: ts.Expression | undefined): ts.FunctionLikeDeclarationBase | null {
    let cur = expr
    while (cur) {
        if (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur)) {
            cur = cur.expression
            continue
        }
        if (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) return cur
        return null
    }
    return null
}

function isNestedCallDepthNode(n: ts.Node): boolean {
    return (
        ts.isIfStatement(n)
        || ts.isForStatement(n)
        || ts.isForInStatement(n)
        || ts.isForOfStatement(n)
        || ts.isWhileStatement(n)
        || ts.isDoStatement(n)
        || ts.isSwitchStatement(n)
        || ts.isCatchClause(n)
        || ts.isConditionalExpression(n)
    )
}

function collectParamNames(fnNode: ts.FunctionLikeDeclarationBase): Set<string> {
    const names = new Set<string>()
    const addBinding = (b: ts.BindingName) => {
        if (ts.isIdentifier(b)) {
            names.add(b.text)
        }
        else {
            for (const el of b.elements) {
                if (ts.isBindingElement(el)) addBinding(el.name)
            }
        }
    }
    for (const p of fnNode.parameters) addBinding(p.name)
    return names
}

function collectLocalDeclNames(body: ts.ConciseBody): Set<string> {
    const locals = new Set<string>()
    const addBinding = (b: ts.BindingName) => {
        if (ts.isIdentifier(b)) locals.add(b.text)
        else {
            for (const el of b.elements) {
                if (ts.isBindingElement(el)) addBinding(el.name)
            }
        }
    }
    const walk = (n: ts.Node) => {
        if (n !== body && isFnBoundary(n)) return
        if (ts.isVariableDeclaration(n)) addBinding(n.name)
        else if (ts.isFunctionDeclaration(n) && n.name) locals.add(n.name.text)
        else if (ts.isCatchClause(n) && n.variableDeclaration) addBinding(n.variableDeclaration.name)
        ts.forEachChild(n, walk)
    }
    walk(body)
    return locals
}

function isIdentifierMutated(id: ts.Identifier): boolean {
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

function isPropertyOrTypeIdentifier(n: ts.Identifier): boolean {
    const p = n.parent
    if (!p) return false
    if (ts.isPropertyAccessExpression(p) && p.name === n) return true
    if (ts.isPropertyAssignment(p) && p.name === n) return true
    if (ts.isBindingElement(p) && p.propertyName === n) return true
    if (ts.isTypeReferenceNode(p) || ts.isImportSpecifier(p) || ts.isExportSpecifier(p)) return true
    return false
}

function isStatusLiteral(expr: ts.Expression): string | null {
    if (expr.kind === ts.SyntaxKind.TrueKeyword) return 'bool:true'
    if (expr.kind === ts.SyntaxKind.FalseKeyword) return 'bool:false'
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
        return expr.text.length <= 24 ? `str:${expr.text}` : null
    }
    if (ts.isNumericLiteral(expr)) return `num:${expr.text}`
    if (ts.isPrefixUnaryExpression(expr) && expr.operator === ts.SyntaxKind.MinusToken && ts.isNumericLiteral(expr.operand)) {
        return `num:-${expr.operand.text}`
    }
    return null
}

function extractHelperCouplingFacts(
    fnNode: ts.FunctionLikeDeclarationBase,
    moduleMutableNames: ReadonlySet<string>,
): HelperCouplingFact[] {
    const facts: HelperCouplingFact[] = []
    if (fnNode.parameters.length >= 4) {
        facts.push(`params=${fnNode.parameters.length}`)
    }
    const body = fnNode.body
    if (!body) return facts

    const params = collectParamNames(fnNode)
    const locals = collectLocalDeclNames(body)
    let writesArg = false
    let writesOuter = false
    const statusReturns = new Set<string>()
    let totalReturns = 0

    const walk = (n: ts.Node) => {
        if (n !== fnNode && isFnBoundary(n)) return
        if (ts.isIdentifier(n) && !isPropertyOrTypeIdentifier(n)) {
            if (isIdentifierMutated(n)) {
                if (params.has(n.text)) {
                    // Direct reassignment of a primitive parameter is local; only object/property/method writes mutate caller's argument
                    const p = n.parent
                    if (p && (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p))) {
                        writesArg = true
                    }
                }
                else if (!locals.has(n.text) && moduleMutableNames.has(n.text)) {
                    writesOuter = true
                }
            }
        }
        else if (ts.isReturnStatement(n) && n.expression) {
            totalReturns++
            const lit = isStatusLiteral(n.expression)
            if (lit) statusReturns.add(lit)
        }
        ts.forEachChild(n, walk)
    }
    walk(body)

    if (writesArg) facts.push('writes-arg')
    if (writesOuter) facts.push('writes-outer')
    if (totalReturns >= 2 && statusReturns.size >= 2) facts.push('status-return')
    return facts
}

interface CallRefSite {
    caller: FunctionComplexity
    depth: number
}

interface SingleUseHelperRef {
    helper: TopLevelFnInfo
    depth: number
}

function collectExplicitExportedNames(sf: ts.SourceFile): Set<string> {
    const exportedNames = new Set<string>()
    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                exportedNames.add((el.propertyName ?? el.name).text)
            }
        }
        else if (ts.isExportAssignment(stmt) && ts.isIdentifier(stmt.expression)) {
            exportedNames.add(stmt.expression.text)
        }
    }
    return exportedNames
}

function isMutableContainerNewExpr(expr: ts.Expression | undefined): boolean {
    if (!expr || !ts.isNewExpression(expr) || !ts.isIdentifier(expr.expression)) return false
    const cn = expr.expression.text
    return cn === 'Map' || cn === 'Set' || cn === 'WeakMap' || cn === 'WeakSet'
}

function collectTopLevelFnAndMutableInfo(
    sf: ts.SourceFile,
    compByNameLine: ReadonlyMap<string, FunctionComplexity>,
    controlSitesByKey: ReadonlyMap<string, number>,
    exportedNames: ReadonlySet<string>,
): { topFns: Map<string, TopLevelFnInfo>, moduleMutableNames: Set<string> } {
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    const topFns = new Map<string, TopLevelFnInfo>()
    const moduleMutableNames = new Set<string>()

    const registerTopFn = (name: string, fnNode: ts.FunctionLikeDeclarationBase, exp: boolean) => {
        const line = lineOf(fnNode.getStart(sf))
        const key = `${name}@${line}`
        const entry = compByNameLine.get(key)
        if (!entry) return
        topFns.set(name, {
            name,
            exported: exp || exportedNames.has(name),
            line,
            fnNode,
            complexityEntry: entry,
            controlSites: controlSitesByKey.get(key) ?? 0,
            facts: [],
        })
    }

    for (const stmt of sf.statements) {
        const exp = isExportedStatement(stmt)
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
            registerTopFn(stmt.name.text, stmt, exp)
            continue
        }
        if (!ts.isVariableStatement(stmt)) continue
        const isLet = (stmt.declarationList.flags & ts.NodeFlags.Let) !== 0
        for (const d of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(d.name)) continue
            const name = d.name.text
            if (isLet || isMutableContainerNewExpr(d.initializer)) {
                moduleMutableNames.add(name)
            }
            const fn = unwrapFnInitializer(d.initializer)
            if (fn && fn.body) registerTopFn(name, fn, exp)
        }
    }

    return { topFns, moduleMutableNames }
}

function collectTopLevelCallRefs(
    sf: ts.SourceFile,
    fnNodeToEntry: ReadonlyMap<ts.Node, FunctionComplexity>,
    topFns: ReadonlyMap<string, TopLevelFnInfo>,
): { totalRefs: Map<string, number>, callRefs: Map<string, CallRefSite[]> } {
    const totalRefs = new Map<string, number>()
    const callRefs = new Map<string, CallRefSite[]>()

    const walkRefs = (n: ts.Node, currentFn: FunctionComplexity | null, depth: number, ownerTopName: string | null) => {
        let nextFn = currentFn
        let nextDepth = depth
        let nextTop = ownerTopName
        if (isFnBoundary(n)) {
            nextFn = fnNodeToEntry.get(n) ?? currentFn
            nextDepth = 0
            if (!ownerTopName && ts.isFunctionDeclaration(n) && n.name && topFns.has(n.name.text)) {
                nextTop = n.name.text
            }
        }
        else if (!ownerTopName && ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && topFns.has(n.name.text)) {
            nextTop = n.name.text
        }

        const isNestingControl = isNestedCallDepthNode(n)
        if (isNestingControl) {
            const isElseIf = ts.isIfStatement(n) && n.parent && ts.isIfStatement(n.parent) && n.parent.elseStatement === n
            nextDepth = isElseIf ? depth : depth + 1
        }

        if (ts.isIdentifier(n) && topFns.has(n.text) && !isPropertyOrTypeIdentifier(n)) {
            const p = n.parent
            const isDeclName = Boolean(
                p
                && ((ts.isFunctionDeclaration(p) && p.name === n)
                    || (ts.isVariableDeclaration(p) && p.name === n)),
            )
            if (!isDeclName) {
                totalRefs.set(n.text, (totalRefs.get(n.text) ?? 0) + 1)
                if (
                    nextFn
                    && n.text !== nextTop
                    && p
                    && ts.isCallExpression(p)
                    && p.expression === n
                ) {
                    let list = callRefs.get(n.text)
                    if (!list) {
                        list = []
                        callRefs.set(n.text, list)
                    }
                    list.push({ caller: nextFn, depth: nextDepth })
                }
            }
        }

        if (ts.isIfStatement(n)) {
            walkRefs(n.expression, nextFn, depth, nextTop)
            walkRefs(n.thenStatement, nextFn, nextDepth, nextTop)
            if (n.elseStatement) walkRefs(n.elseStatement, nextFn, nextDepth, nextTop)
            return
        }

        ts.forEachChild(n, c => walkRefs(c, nextFn, nextDepth, nextTop))
    }
    walkRefs(sf, null, 0, null)

    return { totalRefs, callRefs }
}

function buildSingleUseHelpersByCaller(
    topFns: ReadonlyMap<string, TopLevelFnInfo>,
    totalRefs: ReadonlyMap<string, number>,
    callRefs: ReadonlyMap<string, CallRefSite[]>,
    moduleMutableNames: ReadonlySet<string>,
): Map<FunctionComplexity, SingleUseHelperRef[]> {
    const singleUseByCaller = new Map<FunctionComplexity, SingleUseHelperRef[]>()
    for (const [name, info] of topFns) {
        if (info.exported) continue
        if (info.complexityEntry.cognitive < 3) continue
        if ((totalRefs.get(name) ?? 0) !== 1) continue
        const calls = callRefs.get(name)
        if (!calls || calls.length !== 1) continue
        const { caller, depth } = calls[0]
        if (caller === info.complexityEntry) continue
        info.facts = extractHelperCouplingFacts(info.fnNode, moduleMutableNames)
        let list = singleUseByCaller.get(caller)
        if (!list) {
            list = []
            singleUseByCaller.set(caller, list)
        }
        list.push({ helper: info, depth })
    }
    return singleUseByCaller
}

function expandSingleUseChain(
    entry: FunctionComplexity,
    baseDepth: number,
    singleUseByCaller: ReadonlyMap<FunctionComplexity, SingleUseHelperRef[]>,
    visited: Set<FunctionComplexity>,
    helpersOut: SingleUseHelperFact[],
): number {
    const children = singleUseByCaller.get(entry)
    if (!children || children.length === 0) return 0
    let added = 0
    for (const { helper, depth } of children) {
        if (visited.has(helper.complexityEntry)) continue
        visited.add(helper.complexityEntry)
        const effectiveDepth = baseDepth + depth
        const directDelta = helper.complexityEntry.cognitive + helper.controlSites * effectiveDepth
        const nestedDelta = expandSingleUseChain(helper.complexityEntry, effectiveDepth, singleUseByCaller, visited, helpersOut)
        added += directDelta + nestedDelta
        helpersOut.push({
            name: helper.name,
            line: helper.line,
            ownCognitive: helper.complexityEntry.cognitive,
            callDepth: effectiveDepth,
            addedCognitive: directDelta,
            facts: helper.facts,
        })
    }
    return added
}

/**
 * Enrich `fileComplexities` in-place with `expandedCognitive` & `singleUseHelpers`
 * by virtually inlining same-file unexported single-use helper functions at their
 * call-site nesting depth. Never mutates `cognitive` (preserving baseline counts).
 */
export function enrichExpandedComplexity(
    sf: ts.SourceFile,
    fnNodeToEntry: ReadonlyMap<ts.Node, FunctionComplexity>,
    controlSitesByKey: ReadonlyMap<string, number>,
): void {
    const compByNameLine = new Map<string, FunctionComplexity>()
    for (const fc of fnNodeToEntry.values()) {
        compByNameLine.set(`${fc.name}@${fc.line}`, fc)
    }

    const exportedNames = collectExplicitExportedNames(sf)
    const { topFns, moduleMutableNames } = collectTopLevelFnAndMutableInfo(
        sf,
        compByNameLine,
        controlSitesByKey,
        exportedNames,
    )
    if (topFns.size < 2) return

    // Early exit if no unexported helper has meaningful cognitive complexity (>= 3)
    let hasCandidateHelper = false
    for (const info of topFns.values()) {
        if (!info.exported && info.complexityEntry.cognitive >= 3) {
            hasCandidateHelper = true
            break
        }
    }
    if (!hasCandidateHelper) return

    // Count all references across the entire file to each top-level fn
    // A helper is eligible for single-use inlining only if:
    //   - unexported
    //   - referenced exactly once in the entire file (outside its own declaration)
    //   - that single reference is a direct call expression inside another function
    const { totalRefs, callRefs } = collectTopLevelCallRefs(sf, fnNodeToEntry, topFns)
    const singleUseByCaller = buildSingleUseHelpersByCaller(topFns, totalRefs, callRefs, moduleMutableNames)
    if (singleUseByCaller.size === 0) return

    for (const caller of singleUseByCaller.keys()) {
        // Only annotate root callers (skip helpers that are themselves single-use children of another caller)
        const callerTop = topFns.get(caller.name)
        if (
            callerTop
            && !callerTop.exported
            && (totalRefs.get(caller.name) ?? 0) === 1
            && (callRefs.get(caller.name)?.length ?? 0) === 1
        ) {
            continue
        }
        const helpers: SingleUseHelperFact[] = []
        const visited = new Set<FunctionComplexity>([caller])
        const added = expandSingleUseChain(caller, 0, singleUseByCaller, visited, helpers)
        if (added > 0 && helpers.length > 0) {
            helpers.sort((a, b) => b.addedCognitive - a.addedCognitive || a.line - b.line)
            caller.expandedCognitive = caller.cognitive + added
            caller.singleUseHelpers = helpers
        }
    }
}
