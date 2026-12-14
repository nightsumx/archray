// Pass 2: Open-World POI Semantic Checks (`src/poiSemantic.ts`).
//
// Seven high-precision, zero-FP semantic checks built on `SemanticFacts`, `StateIrReport`,
// and `ReactGraphReport` via the shared `astPool`:
//   1. `redundant-const-state`     (POI R11a, error)
//   2. `mirrored-derived-state`    (POI R11b, error)
//   3. `zombie-self-write-state`   (POI flowsOnlyIntoSelf, error)
//   4. `duplicate-derived-formula` (POI R10, warn)
//   5. `identity-wrapper-hook`     (POI R12, warn)
//   6. `noop-effect`               (empty uncommented useEffect/useLayoutEffect, warn)
//   7. `unused-memo-value`         (0-reference useMemo/useCallback binding, warn)
//
// Open-World Honesty (R8 local masking): any candidate whose state variable, setter,
// enclosing container, or referenced store is tainted in `facts.escapedByFile` is
// recorded in `masked[]` with its exact `EscapeReason` instead of emitting a finding.
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'
import { lineOf, unwrapExpr, unwrapParensOnly, unwrapReactHocFn } from './astUtils'
import type { ReactGraphReport } from './reactGraph'
import { shapeExpression } from './semanticFacts'
import type { EscapeReason, EscapeSite, ImportBinding, SemanticFacts, ShapeResult } from './semanticFacts'
import type { StateIrReport } from './stateIr'

// ---------------------------------------------------------------------------
// Exported Types & Constants
// ---------------------------------------------------------------------------

export type PoiSemanticKind =
    | 'redundant-const-state'
    | 'mirrored-derived-state'
    | 'zombie-self-write-state'
    | 'duplicate-derived-formula'
    | 'identity-wrapper-hook'
    | 'noop-effect'
    | 'unused-memo-value'

export interface PoiSemanticFinding {
    kind: PoiSemanticKind
    file: string
    line: number
    symbol: string
    container: string
    severity: 'error' | 'warn'
    detail: string
    fix: string
    peerFile?: string
    peerLine?: number
    peerSymbol?: string
}

export interface PoiMaskedItem {
    kind: PoiSemanticKind
    file: string
    line: number
    symbol: string
    container: string
    maskedBy: EscapeReason
    detail: string
}

export interface PoiSemanticReport {
    findings: PoiSemanticFinding[]
    masked: PoiMaskedItem[]
    byKind: Record<PoiSemanticKind, number>
    errorCount: number
    warnCount: number
    maskedCount: number
    filesScanned: number
}

export interface PoiSemanticConfig {
    enabled?: boolean
    checkRedundantConst?: boolean
    checkMirroredDerived?: boolean
    checkZombieSelfWrite?: boolean
    checkDuplicateDerived?: boolean
    checkIdentityWrapper?: boolean
    checkNoopEffect?: boolean
    checkUnusedMemo?: boolean
    ignoreFiles?: readonly string[]
}

function emptyByKind(): Record<PoiSemanticKind, number> {
    return {
        'redundant-const-state': 0,
        'mirrored-derived-state': 0,
        'zombie-self-write-state': 0,
        'duplicate-derived-formula': 0,
        'identity-wrapper-hook': 0,
        'noop-effect': 0,
        'unused-memo-value': 0,
    }
}

export const EMPTY_POI_SEMANTIC_REPORT: PoiSemanticReport = {
    findings: [],
    masked: [],
    byKind: emptyByKind(),
    errorCount: 0,
    warnCount: 0,
    maskedCount: 0,
    filesScanned: 0,
}

// ---------------------------------------------------------------------------
// Constants & File Filtering
// ---------------------------------------------------------------------------

const CODE_FILE_RE = /\.[cm]?[jt]sx?$/i
const DTS_FILE_RE = /\.d\.[cm]?ts$/i
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i
const HOOK_NAME_RE = /^use[A-Z]/
const FORCE_UPDATE_RE = /^(force|tick|rev|version|bump|rerender|refresh|nonce|trigger|repaint|updateCount|renderCount|pulse)/i

const DUPLICATE_FORMULA_MIN_WEIGHT = 20

const JS_BUILTIN_GLOBALS = new Set([
    'undefined', 'NaN', 'Infinity',
    'Object', 'Array', 'Map', 'Set', 'WeakMap', 'WeakSet', 'Symbol', 'BigInt',
    'Number', 'String', 'Boolean', 'Date', 'Math', 'JSON', 'RegExp', 'Error',
    'Promise', 'Proxy', 'Reflect', 'URL', 'URLSearchParams', 'Intl',
    'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'encodeURIComponent', 'decodeURIComponent',
    'window', 'document', 'globalThis', 'self', 'global', 'navigator', 'console',
    'crypto', 'performance', 'setTimeout', 'setInterval', 'requestAnimationFrame',
])

function normalizePath(p: string): string {
    let norm = p.replace(/\\/g, '/')
    while (norm.startsWith('./')) norm = norm.slice(2)
    return norm
}

function globToRegExp(pattern: string): RegExp {
    const escaped = pattern
        .replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*\*/g, '\0')
        .replace(/\*/g, '[^/]*')
        .replace(/\0/g, '.*')
    return new RegExp(`^${escaped}$`)
}

function isIgnoredFile(file: string, ignoreFiles?: readonly string[]): boolean {
    if (!ignoreFiles || ignoreFiles.length === 0) return false
    const norm = normalizePath(file)
    for (const raw of ignoreFiles) {
        const entry = normalizePath(raw)
        if (!entry) continue
        if (norm === entry) return true
        if (entry.endsWith('/') && norm.startsWith(entry)) return true
        if (entry.includes('*') && globToRegExp(entry).test(norm)) return true
    }
    return false
}

function shouldScanFile(file: string, ignoreFiles?: readonly string[]): boolean {
    if (!CODE_FILE_RE.test(file) || DTS_FILE_RE.test(file)) return false
    if (TEST_FILE_RE.test(file)) return false
    if (isIgnoredFile(file, ignoreFiles)) return false
    return true
}

// ---------------------------------------------------------------------------
// AST Utilities
// ---------------------------------------------------------------------------

function calleeNameOf(expr: ts.Expression): { base: string | null, name: string } | null {
    const cur = unwrapExpr(expr)
    if (ts.isIdentifier(cur)) return { base: null, name: cur.text }
    if (ts.isPropertyAccessExpression(cur)) {
        const baseNode = unwrapExpr(cur.expression)
        const base = ts.isIdentifier(baseNode) ? baseNode.text : null
        return { base, name: cur.name.text }
    }
    return null
}

function isUseStateCall(expr: ts.Expression): ts.CallExpression | null {
    const cur = unwrapExpr(expr)
    if (!ts.isCallExpression(cur)) return null
    const c = calleeNameOf(cur.expression)
    if (!c) return null
    if (c.name !== 'useState') return null
    if (c.base !== null && c.base !== 'React') return null
    return cur
}

function isUseMemoCall(expr: ts.CallExpression): boolean {
    const c = calleeNameOf(expr.expression)
    if (!c || c.name !== 'useMemo') return false
    return c.base === null || c.base === 'React'
}

function getEffectHookName(expr: ts.CallExpression): 'useEffect' | 'useLayoutEffect' | null {
    const c = calleeNameOf(expr.expression)
    if (!c) return null
    if (c.name !== 'useEffect' && c.name !== 'useLayoutEffect') return null
    if (c.base !== null && c.base !== 'React') return null
    return c.name
}

function getMemoHookName(expr: ts.Expression): 'useMemo' | 'useCallback' | null {
    const cur = unwrapExpr(expr)
    if (!ts.isCallExpression(cur)) return null
    const c = calleeNameOf(cur.expression)
    if (!c) return null
    if (c.name !== 'useMemo' && c.name !== 'useCallback') return null
    if (c.base !== null && c.base !== 'React') return null
    return c.name
}

function isCreateSelectorCall(expr: ts.CallExpression): boolean {
    const c = calleeNameOf(expr.expression)
    if (!c) return false
    return c.name === 'createSelector' || c.name === 'createDraftSafeSelector'
}

function isAtomCall(expr: ts.CallExpression): boolean {
    const c = calleeNameOf(expr.expression)
    if (!c || c.name !== 'atom') return false
    return c.base === null || c.base === 'jotai' || c.base === 'Jotai'
}

function containsJsx(node: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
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

function isDirectTrackedHookCall(node: ts.CallExpression): boolean {
    return Boolean(isUseStateCall(node) || getEffectHookName(node) || getMemoHookName(node))
}

function containsDirectReactHookCall(body: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (n !== body && isNestedFunctionBoundary(n)) return
        if (ts.isCallExpression(n) && isDirectTrackedHookCall(n)) {
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(body)
    return found
}

function isNestedFunctionBoundary(node: ts.Node): boolean {
    return (
        ts.isFunctionDeclaration(node)
        || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node)
        || ts.isMethodDeclaration(node)
        || ts.isGetAccessorDeclaration(node)
        || ts.isSetAccessorDeclaration(node)
        || ts.isClassDeclaration(node)
        || ts.isClassExpression(node)
    )
}

function isPurePrimitiveOrSimpleIdent(expr: ts.Expression | undefined): boolean {
    if (!expr) return true // `useState()` -> undefined
    const cur = unwrapExpr(expr)
    if (
        ts.isNumericLiteral(cur)
        || ts.isStringLiteral(cur)
        || ts.isNoSubstitutionTemplateLiteral(cur)
        || ts.isBigIntLiteral(cur)
        || cur.kind === ts.SyntaxKind.TrueKeyword
        || cur.kind === ts.SyntaxKind.FalseKeyword
        || cur.kind === ts.SyntaxKind.NullKeyword
        || ts.isIdentifier(cur)
    ) {
        return true
    }
    if (ts.isPrefixUnaryExpression(cur)) {
        const op = cur.operator
        if (
            op === ts.SyntaxKind.MinusToken
            || op === ts.SyntaxKind.PlusToken
            || op === ts.SyntaxKind.ExclamationToken
            || op === ts.SyntaxKind.TildeToken
        ) {
            const inner = unwrapExpr(cur.operand)
            return (
                ts.isNumericLiteral(inner)
                || ts.isBigIntLiteral(inner)
                || inner.kind === ts.SyntaxKind.TrueKeyword
                || inner.kind === ts.SyntaxKind.FalseKeyword
            )
        }
    }
    return false
}

function isConstantLiteralExpr(expr: ts.Expression): boolean {
    const cur = unwrapExpr(expr)
    if (
        ts.isNumericLiteral(cur)
        || ts.isStringLiteral(cur)
        || ts.isNoSubstitutionTemplateLiteral(cur)
        || ts.isBigIntLiteral(cur)
        || cur.kind === ts.SyntaxKind.TrueKeyword
        || cur.kind === ts.SyntaxKind.FalseKeyword
        || cur.kind === ts.SyntaxKind.NullKeyword
    ) {
        return true
    }
    if (ts.isIdentifier(cur) && (cur.text === 'undefined' || cur.text === 'NaN' || cur.text === 'Infinity')) {
        return true
    }
    if (ts.isPrefixUnaryExpression(cur)) {
        return isConstantLiteralExpr(cur.operand)
    }
    if (ts.isArrayLiteralExpression(cur) && cur.elements.length === 0) return true
    if (ts.isObjectLiteralExpression(cur) && cur.properties.length === 0) return true
    return false
}

function isZeroArgBareCall(expr: ts.Expression): boolean {
    const cur = unwrapExpr(expr)
    return ts.isCallExpression(cur) && cur.arguments.length === 0 && ts.isIdentifier(unwrapExpr(cur.expression))
}

function collectBindingNames(name: ts.BindingName, out: Set<string>): void {
    if (ts.isIdentifier(name)) {
        out.add(name.text)
        return
    }
    if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
        for (const el of name.elements) {
            if (ts.isBindingElement(el)) collectBindingNames(el.name, out)
        }
    }
}

function collectDirectBlockDeclNames(block: ts.Block): Set<string> {
    const names = new Set<string>()
    for (const st of block.statements) {
        if (ts.isVariableStatement(st)) {
            for (const d of st.declarationList.declarations) {
                collectBindingNames(d.name, names)
            }
        }
        else if (ts.isFunctionDeclaration(st) && st.name) {
            names.add(st.name.text)
        }
        else if (ts.isClassDeclaration(st) && st.name) {
            names.add(st.name.text)
        }
    }
    return names
}

function isValueReference(node: ts.Identifier): boolean {
    const p = node.parent
    if (!p) return true
    if (ts.isPropertyAccessExpression(p) && p.name === node) return false
    if (ts.isPropertyAssignment(p) && p.name === node) return false
    if (ts.isBindingElement(p) && (p.name === node || p.propertyName === node)) return false
    if (ts.isVariableDeclaration(p) && p.name === node) return false
    if (ts.isParameter(p) && p.name === node) return false
    if (ts.isFunctionDeclaration(p) && p.name === node) return false
    if (ts.isFunctionExpression(p) && p.name === node) return false
    if (ts.isClassDeclaration(p) && p.name === node) return false
    if (ts.isClassExpression(p) && p.name === node) return false
    if (ts.isMethodDeclaration(p) && p.name === node) return false
    if (ts.isGetAccessorDeclaration(p) && p.name === node) return false
    if (ts.isSetAccessorDeclaration(p) && p.name === node) return false
    if (ts.isPropertyDeclaration(p) && p.name === node) return false
    if (ts.isJsxAttribute(p) && p.name === node) return false
    if (
        (ts.isJsxOpeningElement(p) || ts.isJsxSelfClosingElement(p) || ts.isJsxClosingElement(p))
        && p.tagName === node
    ) {
        // Lowercase intrinsic HTML/SVG tags like <div> are not JS variable references
        return /^[A-Z]/.test(node.text)
    }
    if (ts.isLabeledStatement(p) && p.label === node) return false
    if ((ts.isBreakStatement(p) || ts.isContinueStatement(p)) && p.label === node) return false
    if (
        ts.isTypeReferenceNode(p)
        || ts.isTypeQueryNode(p)
        || ts.isImportSpecifier(p)
        || ts.isImportClause(p)
        || ts.isNamespaceImport(p)
        || ts.isExportSpecifier(p)
        || ts.isEnumDeclaration(p)
        || ts.isEnumMember(p)
    ) {
        return false
    }
    return true
}

function isCalledInsideFn(fnNode: ts.ArrowFunction | ts.FunctionExpression, paramName: string): boolean {
    let called = false
    const walk = (n: ts.Node): void => {
        if (called) return
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && callee.text === paramName) {
                called = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(fnNode.body)
    return called
}

// ---------------------------------------------------------------------------
// R8 Escape Taint Resolution (Local + Cross-File StateIr Store Taint)
// ---------------------------------------------------------------------------

interface EscapeMatch {
    symbol: string
    reason: EscapeReason
    detail: string
}

interface EscapedStoreEntry {
    file: string
    name: string
    reason: EscapeReason
    detail: string
}

function buildEscapedStoreIndex(
    facts: SemanticFacts,
    stateIr: StateIrReport,
): Map<string, EscapedStoreEntry[]> {
    const byName = new Map<string, EscapedStoreEntry[]>()
    for (const entity of stateIr.entities) {
        const fileEscapes = facts.escapedByFile.get(entity.file)
        if (!fileEscapes || !fileEscapes.has(entity.name)) continue
        const site = findEscapeSite(facts, entity.file, entity.name)
        const entry: EscapedStoreEntry = {
            file: entity.file,
            name: entity.name,
            reason: site?.reason ?? 'as-any',
            detail: site?.detail ?? `Store entity '${entity.name}' in ${entity.file} is escaped.`,
        }
        let list = byName.get(entity.name)
        if (!list) {
            list = []
            byName.set(entity.name, list)
        }
        list.push(entry)
    }
    return byName
}

function findEscapeSite(facts: SemanticFacts, file: string, symbol: string): EscapeSite | undefined {
    const fileFacts = facts.files.get(file)
    if (fileFacts) {
        const hit = fileFacts.escapes.find(e => e.symbol === symbol)
        if (hit) return hit
    }
    return facts.escapes.find(e => e.file === file && e.symbol === symbol)
}

function importSpecifierMatchesFile(spec: string, targetFile: string): boolean {
    const cleanSpec = spec.replace(/^\.{1,2}\//, '').replace(/\.[cm]?[jt]sx?$/i, '')
    const cleanTarget = normalizePath(targetFile).replace(/\.[cm]?[jt]sx?$/i, '')
    if (!cleanSpec) return false
    return (
        cleanTarget === cleanSpec
        || cleanTarget.endsWith(`/${cleanSpec}`)
        || cleanTarget.endsWith(`/${cleanSpec}/index`)
    )
}

function checkEscapeTaint(
    file: string,
    candidates: Iterable<string>,
    facts: SemanticFacts,
    imports: ReadonlyMap<string, ImportBinding> | undefined,
    escapedStores: ReadonlyMap<string, EscapedStoreEntry[]>,
): EscapeMatch | null {
    const escapedSet = facts.escapedByFile.get(file)
    for (const sym of candidates) {
        if (!sym || sym === '<module>' || sym === '<default>') continue
        if (escapedSet && escapedSet.has(sym)) {
            const site = findEscapeSite(facts, file, sym)
            return {
                symbol: sym,
                reason: site?.reason ?? 'as-any',
                detail: site?.detail ?? `'${sym}' is escaped in ${file}.`,
            }
        }
    }
    // Cross-file store escape taint via imports + stateIr.entities
    if (imports && escapedStores.size > 0) {
        for (const sym of candidates) {
            const imp = imports.get(sym)
            if (!imp) continue
            const lookupName = imp.imported === 'default' || imp.imported === '*' ? sym : imp.imported
            const entries = escapedStores.get(lookupName)
            if (!entries) continue
            const matched = entries.find(e => importSpecifierMatchesFile(imp.source, e.file))
            if (matched) {
                return {
                    symbol: sym,
                    reason: matched.reason,
                    detail: matched.detail,
                }
            }
        }
    }
    return null
}

// ---------------------------------------------------------------------------
// Component / Hook Discovery & Reference Analysis
// ---------------------------------------------------------------------------

interface ReactUnitNode {
    name: string
    fn: ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression
    body: ts.ConciseBody
}

interface UseStateEntry {
    valName: string | null
    setterName: string | null
    initExpr: ts.Expression | undefined
    line: number
    declNode: ts.VariableDeclaration
}

interface IdentRef {
    node: ts.Identifier
    shadowed: ReadonlySet<string>
}

function collectReactUnits(sf: ts.SourceFile): ReactUnitNode[] {
    const units: ReactUnitNode[] = []
    const seen = new Set<ts.Node>()

    const maybeAdd = (
        name: string,
        fn: ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression,
        isHocWrapped: boolean,
        isDefaultExport: boolean,
    ): void => {
        if (!fn.body || seen.has(fn)) return
        const isHook = HOOK_NAME_RE.test(name)
        const isUpper = name.length > 0 && name[0] >= 'A' && name[0] <= 'Z'
        if (
            isHook
            || ((isUpper || isHocWrapped || isDefaultExport) && (containsJsx(fn.body) || isHocWrapped || containsDirectReactHookCall(fn.body)))
        ) {
            seen.add(fn)
            units.push({ name, fn, body: fn.body })
        }
    }

    const walk = (node: ts.Node): void => {
        if (ts.isFunctionDeclaration(node) && node.body) {
            const isDefault = Boolean(
                ts.canHaveModifiers(node)
                && ts.getModifiers(node)?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword),
            )
            const name = node.name?.text ?? (isDefault ? '<default>' : '')
            if (name) maybeAdd(name, node, false, isDefault)
        }
        else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
            const unwrapped = unwrapReactHocFn(node.initializer)
            if (unwrapped) {
                maybeAdd(node.name.text, unwrapped.fn, unwrapped.isHocWrapped, false)
            }
        }
        else if (ts.isExportAssignment(node) && !node.isExportEquals) {
            const unwrapped = unwrapReactHocFn(node.expression)
            if (unwrapped) {
                const name = (ts.isFunctionExpression(unwrapped.fn) && unwrapped.fn.name?.text) || '<default>'
                maybeAdd(name, unwrapped.fn, unwrapped.isHocWrapped, true)
            }
        }
        ts.forEachChild(node, walk)
    }
    walk(sf)
    return units
}

function collectDirectUseStates(sf: ts.SourceFile, body: ts.ConciseBody): UseStateEntry[] {
    const entries: UseStateEntry[] = []

    const walk = (node: ts.Node): void => {
        if (node !== body && isNestedFunctionBoundary(node)) return
        if (ts.isVariableDeclaration(node) && node.initializer && ts.isArrayBindingPattern(node.name)) {
            const call = isUseStateCall(node.initializer)
            if (call) {
                const els = node.name.elements
                const first = els[0]
                const second = els[1]

                let valName: string | null = null
                let valid = true
                if (!first || ts.isOmittedExpression(first)) {
                    valName = null
                }
                else if (ts.isBindingElement(first) && ts.isIdentifier(first.name)) {
                    valName = first.name.text
                }
                else {
                    valid = false
                }

                let setterName: string | null = null
                if (second && !ts.isOmittedExpression(second)) {
                    if (ts.isBindingElement(second) && ts.isIdentifier(second.name)) {
                        setterName = second.name.text
                    }
                    else {
                        valid = false
                    }
                }

                if (valid) {
                    entries.push({
                        valName,
                        setterName,
                        initExpr: call.arguments[0],
                        line: lineOf(sf, node),
                        declNode: node,
                    })
                }
            }
        }
        ts.forEachChild(node, walk)
    }
    walk(body)
    return entries
}

function isScopeFunctionNode(node: ts.Node): node is ts.FunctionLikeDeclarationBase {
    return (
        ts.isArrowFunction(node)
        || ts.isFunctionExpression(node)
        || ts.isFunctionDeclaration(node)
        || ts.isMethodDeclaration(node)
        || ts.isGetAccessorDeclaration(node)
        || ts.isSetAccessorDeclaration(node)
    )
}

function extendShadowedForFunction(
    node: ts.FunctionLikeDeclarationBase,
    shadowed: ReadonlySet<string>,
): Set<string> {
    const nextShadowed = new Set(shadowed)
    if ((ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node)) && node.name) {
        nextShadowed.add(node.name.text)
    }
    for (const param of node.parameters) {
        collectBindingNames(param.name, nextShadowed)
    }
    if (node.body && ts.isBlock(node.body)) {
        for (const n of collectDirectBlockDeclNames(node.body)) nextShadowed.add(n)
    }
    return nextShadowed
}

function extendShadowedForBlock(block: ts.Block, shadowed: ReadonlySet<string>): ReadonlySet<string> {
    const localNames = collectDirectBlockDeclNames(block)
    if (localNames.size === 0) return shadowed
    const merged = new Set(shadowed)
    for (const n of localNames) merged.add(n)
    return merged
}

function extendShadowedForCatch(node: ts.CatchClause, shadowed: ReadonlySet<string>): ReadonlySet<string> {
    if (!node.variableDeclaration) return shadowed
    const merged = new Set(shadowed)
    collectBindingNames(node.variableDeclaration.name, merged)
    return merged
}

function extendShadowedFromVarDeclList(
    init: ts.ForInitializer | undefined,
    shadowed: ReadonlySet<string>,
): ReadonlySet<string> {
    if (!init || !ts.isVariableDeclarationList(init)) return shadowed
    const merged = new Set(shadowed)
    for (const d of init.declarations) collectBindingNames(d.name, merged)
    return merged
}

function collectTrackedRefs(
    body: ts.ConciseBody,
    targets: ReadonlySet<string>,
): Map<string, IdentRef[]> {
    const refs = new Map<string, IdentRef[]>()
    for (const t of targets) refs.set(t, [])

    const walk = (node: ts.Node, shadowed: ReadonlySet<string>): void => {
        if (ts.isTypeNode(node) || ts.isTypeParameterDeclaration(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)) {
            return
        }

        if (ts.isIdentifier(node)) {
            const name = node.text
            if (targets.has(name) && !shadowed.has(name) && isValueReference(node)) {
                refs.get(name)!.push({ node, shadowed })
            }
            return
        }

        // Introduce lexical shadowing for nested functions, blocks, catch clauses, and loops
        if (node !== body && isScopeFunctionNode(node)) {
            const nextShadowed = extendShadowedForFunction(node, shadowed)
            const children: Array<ts.Node | undefined> = [node.body, ...node.parameters.map(p => p.initializer)]
            for (const child of children) {
                if (child) walk(child, nextShadowed)
            }
            return
        }

        if (node !== body && ts.isBlock(node)) {
            const nextShadowed = extendShadowedForBlock(node, shadowed)
            ts.forEachChild(node, child => walk(child, nextShadowed))
            return
        }

        if (ts.isCatchClause(node)) {
            walk(node.block, extendShadowedForCatch(node, shadowed))
            return
        }

        if (ts.isForOfStatement(node) || ts.isForInStatement(node)) {
            walk(node.expression, shadowed)
            walk(node.statement, extendShadowedFromVarDeclList(node.initializer, shadowed))
            return
        }

        if (ts.isForStatement(node)) {
            const nextShadowed = extendShadowedFromVarDeclList(node.initializer, shadowed)
            for (const part of [node.initializer, node.condition, node.incrementor, node.statement]) {
                if (part) walk(part, nextShadowed)
            }
            return
        }

        ts.forEachChild(node, child => walk(child, shadowed))
    }

    walk(body, new Set())
    return refs
}

function isInsideSetterCallArgs(
    identNode: ts.Identifier,
    setterCalls: ReadonlySet<ts.CallExpression>,
    stopAt: ts.Node,
): boolean {
    let child: ts.Node = identNode
    let cur: ts.Node | undefined = identNode.parent
    while (cur && cur !== stopAt) {
        if (ts.isCallExpression(cur) && setterCalls.has(cur) && cur.expression !== child) {
            return true
        }
        child = cur
        cur = cur.parent
    }
    return false
}

function containsIdentRef(node: ts.Node, identName: string): boolean {
    let found = false
    const walk = (n: ts.Node): void => {
        if (found) return
        if (ts.isIdentifier(n) && n.text === identName) {
            if (ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) return
            if (ts.isPropertyAssignment(n.parent) && n.parent.name === n) return
            found = true
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    return found
}

/**
 * React's official "storing information from previous renders" pattern:
 *   const [prev, setPrev] = useState(value)
 *   if (prev !== value) { setPrev(value); ... }
 * In render phase, `prev` tracks the previous render's value to detect transitions,
 * so `setPrev(value)` is NOT redundant derived state.
 */
function isPrevRenderComparisonGuard(
    call: ts.CallExpression,
    valName: string,
    unitBody: ts.Node,
): boolean {
    let cur: ts.Node | undefined = call.parent
    while (cur && cur !== unitBody) {
        if (isNestedFunctionBoundary(cur)) return false
        if (ts.isIfStatement(cur) && containsIdentRef(cur.expression, valName)) {
            return true
        }
        cur = cur.parent
    }
    return false
}

function enclosingDirectCallForCallee(identNode: ts.Identifier): ts.CallExpression | null {
    let cur: ts.Node = identNode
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
    if (cur.parent && ts.isCallExpression(cur.parent) && cur.parent.expression === cur) {
        return cur.parent
    }
    return null
}

function resolveFreeLocalNames(
    freeIdents: readonly string[],
    imports: ReadonlyMap<string, ImportBinding> | undefined,
): string[] {
    const out: string[] = []
    for (const id of freeIdents) {
        if (!id.startsWith('#imp:')) {
            out.push(id)
        }
        else if (imports) {
            for (const [localName, imp] of imports) {
                if (`#imp:${imp.source}:${imp.imported}` === id) {
                    out.push(localName)
                }
            }
        }
    }
    return out
}

// ---------------------------------------------------------------------------
// Formula Site Collection for Rule 4 (`duplicate-derived-formula`) & Rule 5 (`identity-wrapper-hook`)
// ---------------------------------------------------------------------------

interface DerivedFormulaSite {
    kind: 'useMemo' | 'createSelector' | 'atom'
    file: string
    line: number
    symbol: string
    container: string
    shape: string
    hash: string
    astWeight: number
    freeLocalIdents: string[]
}

function boundSymbolForCall(call: ts.CallExpression, fallback: string): string {
    let cur: ts.Node = call
    while (
        cur.parent
        && (
            ts.isParenthesizedExpression(cur.parent)
            || ts.isAsExpression(cur.parent)
            || ts.isSatisfiesExpression(cur.parent)
            || ts.isNonNullExpression(cur.parent)
        )
    ) {
        cur = cur.parent
    }
    if (cur.parent && ts.isVariableDeclaration(cur.parent) && ts.isIdentifier(cur.parent.name)) {
        return cur.parent.name.text
    }
    if (cur.parent && ts.isPropertyAssignment(cur.parent) && ts.isIdentifier(cur.parent.name)) {
        return cur.parent.name.text
    }
    return fallback
}

function extractSingleReturnExpr(fnNode: ts.ArrowFunction | ts.FunctionExpression): ts.Expression | null {
    if (ts.isBlock(fnNode.body)) {
        if (fnNode.body.statements.length !== 1) return null
        const st = fnNode.body.statements[0]
        if (!ts.isReturnStatement(st) || !st.expression) return null
        return st.expression
    }
    return fnNode.body
}

// ---------------------------------------------------------------------------
// Per-Rule Semantic Checks & Analysis Pipeline
// ---------------------------------------------------------------------------

interface PoiCheckOptions {
    checkRedundantConst: boolean
    checkMirroredDerived: boolean
    checkZombieSelfWrite: boolean
    checkDuplicateDerived: boolean
    checkIdentityWrapper: boolean
    checkNoopEffect: boolean
    checkUnusedMemo: boolean
}

interface PoiAnalysisContext {
    facts: SemanticFacts
    escapedStores: ReadonlyMap<string, EscapedStoreEntry[]>
    derivedEffectKeys: ReadonlySet<string>
    options: PoiCheckOptions
    findings: PoiSemanticFinding[]
    masked: PoiMaskedItem[]
    formulaSites: DerivedFormulaSite[]
}

interface FileCheckContext {
    file: string
    normFile: string
    sf: ts.SourceFile
    imports: ReadonlyMap<string, ImportBinding> | undefined
}

interface SetterCallUsage {
    call: ts.CallExpression
    shadowed: ReadonlySet<string>
}

interface ClassifiedSetterUsages {
    setterOnlyDirectCalls: boolean
    setterCalls: SetterCallUsage[]
    setterCallSet: Set<ts.CallExpression>
}

function buildDerivedEffectKeys(reactGraph: ReactGraphReport): Set<string> {
    const keys = new Set<string>()
    for (const eff of reactGraph.derivedStateEffects) {
        const normFile = normalizePath(eff.file)
        for (const st of eff.writtenStates) {
            keys.add(`${normFile}\0${eff.component}\0${st}`)
        }
    }
    return keys
}

function emitOrMaskFinding(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    escapeCandidates: Iterable<string>,
    finding: PoiSemanticFinding,
    maskDetailPrefix: string,
): void {
    const esc = checkEscapeTaint(fctx.file, escapeCandidates, ctx.facts, fctx.imports, ctx.escapedStores)
    if (esc) {
        ctx.masked.push({
            kind: finding.kind,
            file: finding.file,
            line: finding.line,
            symbol: finding.symbol,
            container: finding.container,
            maskedBy: esc.reason,
            detail: `${maskDetailPrefix}: ${esc.detail}`,
        })
        return
    }
    ctx.findings.push(finding)
}

function classifySetterUsages(
    setterName: string | null,
    setterRefs: readonly IdentRef[],
): ClassifiedSetterUsages {
    const setterCalls: SetterCallUsage[] = []
    const setterCallSet = new Set<ts.CallExpression>()
    if (!setterName || setterRefs.length === 0) {
        return { setterOnlyDirectCalls: false, setterCalls, setterCallSet }
    }
    for (const ref of setterRefs) {
        const call = enclosingDirectCallForCallee(ref.node)
        if (!call) {
            return { setterOnlyDirectCalls: false, setterCalls, setterCallSet }
        }
        setterCalls.push({ call, shadowed: ref.shadowed })
        setterCallSet.add(call)
    }
    return { setterOnlyDirectCalls: true, setterCalls, setterCallSet }
}

/** Rule 1: `redundant-const-state` (POI R11a). Returns true if the state matched Rule 1. */
function checkRedundantConstState(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    unit: ReactUnitNode,
    st: UseStateEntry,
    valName: string,
    setterRefs: readonly IdentRef[],
): boolean {
    const { setterName, initExpr, line } = st
    const isPatternA = setterName !== null
        && setterRefs.length === 0
        && !(setterName.startsWith('_') && !isPurePrimitiveOrSimpleIdent(initExpr))
    const isPatternB = setterName === null && isPurePrimitiveOrSimpleIdent(initExpr)
    if (!isPatternA && !isPatternB) return false

    const escapeCandidates = setterName ? [valName, unit.name, setterName] : [valName, unit.name]
    const detail = isPatternA
        ? `State '${valName}' in ${unit.name} has setter '${setterName}' with 0 references; reactivity is never triggered.`
        : `State '${valName}' in ${unit.name} destructures no setter and initializes from a constant/simple value; reactivity is unused.`

    emitOrMaskFinding(
        ctx,
        fctx,
        escapeCandidates,
        {
            kind: 'redundant-const-state',
            file: fctx.file,
            line,
            symbol: valName,
            container: unit.name,
            severity: 'error',
            detail,
            fix: `Replace 'useState' for '${valName}' with a plain 'const' declaration.`,
        },
        `Masked R11a on '${valName}' in ${unit.name}`,
    )
    return true
}

function allSetterCallsMatchFormula(
    setterCalls: readonly SetterCallUsage[],
    initShape: ShapeResult,
    localFreeIdents: readonly string[],
    valName: string,
    unitBody: ts.ConciseBody,
    fctx: FileCheckContext,
): boolean {
    for (const { call, shadowed } of setterCalls) {
        if (call.arguments.length !== 1) return false
        const arg = call.arguments[0]
        if (ts.isSpreadElement(arg)) return false
        const unwrappedArg = unwrapExpr(arg)
        if (ts.isArrowFunction(unwrappedArg) || ts.isFunctionExpression(unwrappedArg)) return false
        if (localFreeIdents.some(id => shadowed.has(id))) return false
        if (isPrevRenderComparisonGuard(call, valName, unitBody)) return false
        const argShape = shapeExpression(arg, undefined, fctx.file, fctx.imports)
        if (argShape.hash !== initShape.hash || argShape.shape !== initShape.shape) return false
    }
    return true
}

/** Rule 2: `mirrored-derived-state` (POI R11b). */
function checkMirroredDerivedState(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    unit: ReactUnitNode,
    st: UseStateEntry,
    valName: string,
    setterCalls: readonly SetterCallUsage[],
): void {
    const { setterName, initExpr, line } = st
    if (!setterName || setterCalls.length < 1 || initExpr === undefined) return
    const unwrappedInit = unwrapExpr(initExpr)
    if (ts.isArrowFunction(unwrappedInit) || ts.isFunctionExpression(unwrappedInit)) return
    if (isConstantLiteralExpr(initExpr) || isZeroArgBareCall(initExpr)) return
    if (ctx.derivedEffectKeys.has(`${fctx.normFile}\0${unit.name}\0${valName}`)) return

    const initShape = shapeExpression(initExpr, undefined, fctx.file, fctx.imports)
    const meaningfulIdents = initShape.freeIdents.filter(
        id => id !== valName && !JS_BUILTIN_GLOBALS.has(id),
    )
    if (meaningfulIdents.length < 1) return

    const localFreeIdents = resolveFreeLocalNames(initShape.freeIdents, fctx.imports)
    if (!allSetterCallsMatchFormula(setterCalls, initShape, localFreeIdents, valName, unit.body, fctx)) return

    emitOrMaskFinding(
        ctx,
        fctx,
        [valName, setterName, unit.name, ...localFreeIdents],
        {
            kind: 'mirrored-derived-state',
            file: fctx.file,
            line,
            symbol: valName,
            container: unit.name,
            severity: 'error',
            detail: `State '${valName}' in ${unit.name} is initialized and written (${setterCalls.length} site${setterCalls.length > 1 ? 's' : ''}) with the exact same derived formula.`,
            fix: `Remove 'useState' for '${valName}' and compute it directly (or with 'useMemo' if expensive).`,
        },
        `Masked R11b on '${valName}' in ${unit.name}`,
    )
}

/** Rule 3: `zombie-self-write-state` (POI flowsOnlyIntoSelf). */
function checkZombieSelfWriteState(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    unit: ReactUnitNode,
    st: UseStateEntry,
    valName: string,
    valRefs: readonly IdentRef[],
    setterCalls: readonly SetterCallUsage[],
    setterCallSet: ReadonlySet<ts.CallExpression>,
): void {
    const { setterName, line } = st
    if (!setterName || setterCalls.length < 1) return
    if (FORCE_UPDATE_RE.test(valName) || /^force/i.test(setterName)) return
    const hasExternalRead = valRefs.some(
        ref => !isInsideSetterCallArgs(ref.node, setterCallSet, unit.body),
    )
    if (hasExternalRead) return

    emitOrMaskFinding(
        ctx,
        fctx,
        [valName, setterName, unit.name],
        {
            kind: 'zombie-self-write-state',
            file: fctx.file,
            line,
            symbol: valName,
            container: unit.name,
            severity: 'error',
            detail: `State '${valName}' in ${unit.name} is updated via '${setterName}' (${setterCalls.length} call${setterCalls.length > 1 ? 's' : ''}) but never read outside its own setter.`,
            fix: `Remove unused state '${valName}' and its '${setterName}' calls, or consume '${valName}' in render/effects.`,
        },
        `Masked zombie self-write on '${valName}' in ${unit.name}`,
    )
}

function analyzeUnitUseStates(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    unit: ReactUnitNode,
): void {
    const states = collectDirectUseStates(fctx.sf, unit.body)
    if (states.length === 0) return

    const trackedNames = new Set<string>()
    for (const st of states) {
        if (st.valName) trackedNames.add(st.valName)
        if (st.setterName) trackedNames.add(st.setterName)
    }
    const refsMap = collectTrackedRefs(unit.body, trackedNames)

    for (const st of states) {
        const { valName, setterName } = st
        if (!valName || valName.startsWith('_')) continue

        const valRefs = refsMap.get(valName) ?? []
        const setterRefs = setterName ? (refsMap.get(setterName) ?? []) : []

        if (ctx.options.checkRedundantConst && checkRedundantConstState(ctx, fctx, unit, st, valName, setterRefs)) {
            continue
        }

        const { setterOnlyDirectCalls, setterCalls, setterCallSet } = classifySetterUsages(setterName, setterRefs)
        if (!setterOnlyDirectCalls) continue

        if (ctx.options.checkMirroredDerived) {
            checkMirroredDerivedState(ctx, fctx, unit, st, valName, setterCalls)
        }
        if (ctx.options.checkZombieSelfWrite) {
            checkZombieSelfWriteState(ctx, fctx, unit, st, valName, valRefs, setterCalls, setterCallSet)
        }
    }
}

function inspectNoopEffectCall(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    unit: ReactUnitNode,
    node: ts.CallExpression,
): void {
    if (node.arguments.length < 1) return
    const hookName = getEffectHookName(node)
    if (!hookName) return
    const cb = unwrapParensOnly(node.arguments[0])
    if (!(ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) return
    if (!ts.isBlock(cb.body) || cb.body.statements.length !== 0) return
    const rawBlock = cb.body.getText(fctx.sf)
    if (rawBlock.includes('//') || rawBlock.includes('/*')) return

    emitOrMaskFinding(
        ctx,
        fctx,
        [hookName, unit.name],
        {
            kind: 'noop-effect',
            file: fctx.file,
            line: lineOf(fctx.sf, node),
            symbol: hookName,
            container: unit.name,
            severity: 'warn',
            detail: `'${hookName}' in ${unit.name} has an empty callback body and performs no side effect.`,
            fix: `Remove the no-op '${hookName}' call or implement its side effect.`,
        },
        `Masked noop-effect '${hookName}' in ${unit.name}`,
    )
}

/** Rule 6: `noop-effect` — `useEffect(() => {}, ...)` / `useLayoutEffect(() => {}, ...)` with empty uncommented block. */
function analyzeUnitNoopEffects(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    unit: ReactUnitNode,
): void {
    const walk = (node: ts.Node): void => {
        if (node !== unit.body && isNestedFunctionBoundary(node)) return
        if (ts.isCallExpression(node)) {
            inspectNoopEffectCall(ctx, fctx, unit, node)
        }
        ts.forEachChild(node, walk)
    }
    walk(unit.body)
}

interface DirectMemoDecl {
    name: string
    hookName: 'useMemo' | 'useCallback'
    line: number
}

function collectDirectMemoDecls(sf: ts.SourceFile, body: ts.ConciseBody): DirectMemoDecl[] {
    if (!ts.isBlock(body)) return []
    const decls: DirectMemoDecl[] = []
    for (const st of body.statements) {
        if (!ts.isVariableStatement(st)) continue
        for (const d of st.declarationList.declarations) {
            if (!ts.isIdentifier(d.name) || !d.initializer) continue
            const name = d.name.text
            if (name.startsWith('_')) continue
            const hookName = getMemoHookName(d.initializer)
            if (!hookName) continue
            decls.push({ name, hookName, line: lineOf(sf, d) })
        }
    }
    return decls
}

/** Rule 7: `unused-memo-value` — `const x = useMemo(...)` / `useCallback(...)` with 0 references in component/hook. */
function analyzeUnitUnusedMemos(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    unit: ReactUnitNode,
): void {
    const decls = collectDirectMemoDecls(fctx.sf, unit.body)
    if (decls.length === 0) return

    const trackedNames = new Set(decls.map(d => d.name))
    const refsMap = collectTrackedRefs(unit.body, trackedNames)

    for (const decl of decls) {
        const refs = refsMap.get(decl.name) ?? []
        if (refs.length > 0) continue

        emitOrMaskFinding(
            ctx,
            fctx,
            [decl.name, unit.name, decl.hookName],
            {
                kind: 'unused-memo-value',
                file: fctx.file,
                line: decl.line,
                symbol: decl.name,
                container: unit.name,
                severity: 'warn',
                detail: `'${decl.name}' (${decl.hookName}) in ${unit.name} has 0 references and allocates a Fiber hook slot unnecessarily.`,
                fix: `Remove the unused '${decl.hookName}' binding '${decl.name}' or consume it in render/effects.`,
            },
            `Masked unused-memo-value on '${decl.name}' in ${unit.name}`,
        )
    }
}

function resolveContainerName(node: ts.Node, fallback: string): string {
    if (ts.isFunctionDeclaration(node) && node.name) return node.name.text
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        if (unwrapReactHocFn(node.initializer)) return node.name.text
    }
    if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text
    return fallback
}

/** Rule 5A: identity-wrapper-hook `useMemo(() => x, [x])`. */
function checkIdentityUseMemo(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    node: ts.CallExpression,
    symbol: string,
    line: number,
    container: string,
): void {
    if (node.arguments.length !== 2) return
    const rawArg0 = unwrapParensOnly(node.arguments[0])
    if (!(ts.isArrowFunction(rawArg0) || ts.isFunctionExpression(rawArg0))) return
    if (rawArg0.parameters.length !== 0 || rawArg0.type) return

    const rawRet = extractSingleReturnExpr(rawArg0)
    const rawDeps = unwrapParensOnly(node.arguments[1])
    if (!rawRet || !ts.isArrayLiteralExpression(rawDeps) || rawDeps.elements.length !== 1) return

    const retIdent = unwrapParensOnly(rawRet)
    const depIdent = unwrapParensOnly(rawDeps.elements[0])
    if (!ts.isIdentifier(retIdent) || !ts.isIdentifier(depIdent) || retIdent.text !== depIdent.text) return

    const identName = retIdent.text
    emitOrMaskFinding(
        ctx,
        fctx,
        [symbol, identName, container],
        {
            kind: 'identity-wrapper-hook',
            file: fctx.file,
            line,
            symbol,
            container,
            severity: 'warn',
            detail: `'useMemo(() => ${identName}, [${identName}])' in ${container} is a pure identity pass-through with no transformation.`,
            fix: `Use '${identName}' directly instead of wrapping it in 'useMemo'.`,
        },
        `Masked R12 on '${symbol}' in ${container}`,
    )
}

/** Rule 4A: duplicate-derived-formula `useMemo(fn, deps)`. */
function collectUseMemoFormula(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    node: ts.CallExpression,
    symbol: string,
    line: number,
    container: string,
): void {
    const fnArg = unwrapExpr(node.arguments[0])
    if (!(ts.isArrowFunction(fnArg) || ts.isFunctionExpression(fnArg)) || containsJsx(fnArg)) return
    const shaped = shapeExpression(fnArg, undefined, fctx.file, fctx.imports)
    if (shaped.astWeight < DUPLICATE_FORMULA_MIN_WEIGHT) return

    ctx.formulaSites.push({
        kind: 'useMemo',
        file: fctx.file,
        line,
        symbol,
        container,
        shape: shaped.shape,
        hash: shaped.hash,
        astWeight: shaped.astWeight,
        freeLocalIdents: resolveFreeLocalNames(shaped.freeIdents, fctx.imports),
    })
}

/** Rule 4B: duplicate-derived-formula `createSelector(..., (...args) => ...)`. */
function collectCreateSelectorFormula(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    node: ts.CallExpression,
    container: string,
): void {
    const lastArg = unwrapExpr(node.arguments[node.arguments.length - 1])
    if (!(ts.isArrowFunction(lastArg) || ts.isFunctionExpression(lastArg)) || containsJsx(lastArg)) return
    const shaped = shapeExpression(lastArg, undefined, fctx.file, fctx.imports)
    if (shaped.astWeight < DUPLICATE_FORMULA_MIN_WEIGHT) return

    ctx.formulaSites.push({
        kind: 'createSelector',
        file: fctx.file,
        line: lineOf(fctx.sf, node),
        symbol: boundSymbolForCall(node, 'createSelector'),
        container,
        shape: shaped.shape,
        hash: shaped.hash,
        astWeight: shaped.astWeight,
        freeLocalIdents: shaped.freeIdents.filter(id => !id.startsWith('#imp:')),
    })
}

/** Rule 5B: identity-wrapper-hook `atom((get) => get(baseAtom))` (1 arg only, no write fn). */
function checkIdentityAtom(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    node: ts.CallExpression,
    symbol: string,
    line: number,
    container: string,
): void {
    if (node.arguments.length !== 1) return
    const rawArg0 = unwrapParensOnly(node.arguments[0])
    if (!(ts.isArrowFunction(rawArg0) || ts.isFunctionExpression(rawArg0))) return
    if (rawArg0.parameters.length !== 1 || !ts.isIdentifier(rawArg0.parameters[0].name) || rawArg0.type) return

    const getParam = rawArg0.parameters[0].name.text
    const rawRet = extractSingleReturnExpr(rawArg0)
    if (!rawRet) return

    const retCall = unwrapParensOnly(rawRet)
    if (
        !ts.isCallExpression(retCall)
        || retCall.questionDotToken
        || (retCall.typeArguments && retCall.typeArguments.length > 0)
        || !ts.isIdentifier(retCall.expression)
        || retCall.expression.text !== getParam
        || retCall.arguments.length !== 1
    ) {
        return
    }

    const baseArg = unwrapParensOnly(retCall.arguments[0])
    if (!ts.isIdentifier(baseArg) || baseArg.text === getParam) return

    const baseAtomName = baseArg.text
    emitOrMaskFinding(
        ctx,
        fctx,
        [symbol, baseAtomName, container],
        {
            kind: 'identity-wrapper-hook',
            file: fctx.file,
            line,
            symbol,
            container,
            severity: 'warn',
            detail: `Derived atom '${symbol}' is a pure identity pass-through over '${baseAtomName}'.`,
            fix: `Use '${baseAtomName}' directly instead of wrapping it in a pass-through derived 'atom'.`,
        },
        `Masked R12 on derived atom '${symbol}'`,
    )
}

/** Rule 4C: duplicate-derived-formula `atom((get) => ...)`. */
function collectAtomFormula(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    node: ts.CallExpression,
    symbol: string,
    line: number,
    container: string,
): void {
    const fnArg = unwrapExpr(node.arguments[0])
    if (!(ts.isArrowFunction(fnArg) || ts.isFunctionExpression(fnArg))) return
    if (fnArg.parameters.length < 1 || !ts.isIdentifier(fnArg.parameters[0].name)) return
    if (containsJsx(fnArg) || !isCalledInsideFn(fnArg, fnArg.parameters[0].name.text)) return

    const shaped = shapeExpression(fnArg, undefined, fctx.file, fctx.imports)
    if (shaped.astWeight < DUPLICATE_FORMULA_MIN_WEIGHT) return

    ctx.formulaSites.push({
        kind: 'atom',
        file: fctx.file,
        line,
        symbol,
        container,
        shape: shaped.shape,
        hash: shaped.hash,
        astWeight: shaped.astWeight,
        freeLocalIdents: resolveFreeLocalNames(shaped.freeIdents, fctx.imports),
    })
}

function inspectDerivedCall(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
    node: ts.CallExpression,
    container: string,
): void {
    if (isUseMemoCall(node) && node.arguments.length >= 1) {
        const symbol = boundSymbolForCall(node, 'useMemo')
        const line = lineOf(fctx.sf, node)
        if (ctx.options.checkIdentityWrapper) {
            checkIdentityUseMemo(ctx, fctx, node, symbol, line, container)
        }
        if (ctx.options.checkDuplicateDerived) {
            collectUseMemoFormula(ctx, fctx, node, symbol, line, container)
        }
        return
    }
    if (ctx.options.checkDuplicateDerived && isCreateSelectorCall(node) && node.arguments.length >= 2) {
        collectCreateSelectorFormula(ctx, fctx, node, container)
        return
    }
    if (isAtomCall(node) && node.arguments.length >= 1) {
        const symbol = boundSymbolForCall(node, 'atom')
        const line = lineOf(fctx.sf, node)
        if (ctx.options.checkIdentityWrapper) {
            checkIdentityAtom(ctx, fctx, node, symbol, line, container)
        }
        if (ctx.options.checkDuplicateDerived) {
            collectAtomFormula(ctx, fctx, node, symbol, line, container)
        }
    }
}

function collectDerivedFormulasAndIdentityWrappers(
    ctx: PoiAnalysisContext,
    fctx: FileCheckContext,
): void {
    const walkCalls = (node: ts.Node, container: string): void => {
        const nextContainer = resolveContainerName(node, container)
        if (ts.isCallExpression(node)) {
            inspectDerivedCall(ctx, fctx, node, nextContainer)
        }
        ts.forEachChild(node, child => walkCalls(child, nextContainer))
    }
    walkCalls(fctx.sf, '<module>')
}

function analyzeFilePoiSemantics(
    ctx: PoiAnalysisContext,
    file: string,
    content: string,
): void {
    const sf = getParsedSourceFile(file, content)
    const fctx: FileCheckContext = {
        file,
        normFile: normalizePath(file),
        sf,
        imports: ctx.facts.files.get(file)?.imports,
    }

    const checkStates = ctx.options.checkRedundantConst
        || ctx.options.checkMirroredDerived
        || ctx.options.checkZombieSelfWrite
    if (checkStates || ctx.options.checkNoopEffect || ctx.options.checkUnusedMemo) {
        for (const unit of collectReactUnits(sf)) {
            if (checkStates) analyzeUnitUseStates(ctx, fctx, unit)
            if (ctx.options.checkNoopEffect) analyzeUnitNoopEffects(ctx, fctx, unit)
            if (ctx.options.checkUnusedMemo) analyzeUnitUnusedMemos(ctx, fctx, unit)
        }
    }

    if (ctx.options.checkDuplicateDerived || ctx.options.checkIdentityWrapper) {
        collectDerivedFormulasAndIdentityWrappers(ctx, fctx)
    }
}

function emitDuplicateFormulaGroup(
    ctx: PoiAnalysisContext,
    group: DerivedFormulaSite[],
): void {
    group.sort(
        (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.symbol.localeCompare(b.symbol),
    )
    const canonical = group[0]
    const canonicalImports = ctx.facts.files.get(canonical.file)?.imports
    const canonicalEsc = checkEscapeTaint(
        canonical.file,
        [canonical.symbol, canonical.container, ...canonical.freeLocalIdents],
        ctx.facts,
        canonicalImports,
        ctx.escapedStores,
    )

    for (let i = 1; i < group.length; i++) {
        const dup = group[i]
        // Require either different files or distinct line in same file
        if (dup.file === canonical.file && dup.line === canonical.line) continue

        const dupImports = ctx.facts.files.get(dup.file)?.imports
        const dupEsc = checkEscapeTaint(
            dup.file,
            [dup.symbol, dup.container, ...dup.freeLocalIdents],
            ctx.facts,
            dupImports,
            ctx.escapedStores,
        ) ?? canonicalEsc

        if (dupEsc) {
            ctx.masked.push({
                kind: 'duplicate-derived-formula',
                file: dup.file,
                line: dup.line,
                symbol: dup.symbol,
                container: dup.container,
                maskedBy: dupEsc.reason,
                detail: `Masked R10 duplicate formula on '${dup.symbol}' (matches ${canonical.file}:${canonical.line}): ${dupEsc.detail}`,
            })
        }
        else {
            ctx.findings.push({
                kind: 'duplicate-derived-formula',
                file: dup.file,
                line: dup.line,
                symbol: dup.symbol,
                container: dup.container,
                severity: 'warn',
                detail: `Derived ${dup.kind} formula '${dup.symbol}' (weight ${dup.astWeight}) duplicates '${canonical.symbol}' at ${canonical.file}:${canonical.line}.`,
                fix: `Extract a shared pure selector/helper and reuse it across '${canonical.symbol}' and '${dup.symbol}'.`,
                peerFile: canonical.file,
                peerLine: canonical.line,
                peerSymbol: canonical.symbol,
            })
        }
    }
}

/** Rule 4 Cross-Repo Grouping (`duplicate-derived-formula`, POI R10). */
function reconcileDuplicateFormulas(ctx: PoiAnalysisContext): void {
    if (!ctx.options.checkDuplicateDerived || ctx.formulaSites.length < 2) return
    const groups = new Map<string, DerivedFormulaSite[]>()
    for (const site of ctx.formulaSites) {
        const key = `${site.hash}\0${site.shape}`
        let list = groups.get(key)
        if (!list) {
            list = []
            groups.set(key, list)
        }
        list.push(site)
    }

    for (const group of groups.values()) {
        if (group.length >= 2) emitDuplicateFormulaGroup(ctx, group)
    }
}

function summarizePoiReport(
    findings: PoiSemanticFinding[],
    masked: PoiMaskedItem[],
    filesScanned: number,
): PoiSemanticReport {
    findings.sort(
        (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind) || a.symbol.localeCompare(b.symbol),
    )
    masked.sort(
        (a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind) || a.symbol.localeCompare(b.symbol),
    )

    const byKind = emptyByKind()
    let errorCount = 0
    let warnCount = 0
    for (const f of findings) {
        byKind[f.kind]++
        if (f.severity === 'error') errorCount++
        else warnCount++
    }

    return {
        findings,
        masked,
        byKind,
        errorCount,
        warnCount,
        maskedCount: masked.length,
        filesScanned,
    }
}

// ---------------------------------------------------------------------------
// Main Analyzer
// ---------------------------------------------------------------------------

export function analyzePoiSemantics(
    sources: ReadonlyMap<string, string>,
    facts: SemanticFacts,
    stateIr: StateIrReport,
    reactGraph: ReactGraphReport,
    config?: PoiSemanticConfig,
): PoiSemanticReport {
    if (config?.enabled === false) return EMPTY_POI_SEMANTIC_REPORT

    const ctx: PoiAnalysisContext = {
        facts,
        escapedStores: buildEscapedStoreIndex(facts, stateIr),
        derivedEffectKeys: buildDerivedEffectKeys(reactGraph),
        options: {
            checkRedundantConst: config?.checkRedundantConst ?? true,
            checkMirroredDerived: config?.checkMirroredDerived ?? true,
            checkZombieSelfWrite: config?.checkZombieSelfWrite ?? true,
            checkDuplicateDerived: config?.checkDuplicateDerived ?? true,
            checkIdentityWrapper: config?.checkIdentityWrapper ?? true,
            checkNoopEffect: config?.checkNoopEffect ?? true,
            checkUnusedMemo: config?.checkUnusedMemo ?? true,
        },
        findings: [],
        masked: [],
        formulaSites: [],
    }

    let filesScanned = 0
    for (const [file, content] of sources) {
        if (!shouldScanFile(file, config?.ignoreFiles)) continue
        filesScanned++
        analyzeFilePoiSemantics(ctx, file, content)
    }

    reconcileDuplicateFormulas(ctx)
    return summarizePoiReport(ctx.findings, ctx.masked, filesScanned)
}
