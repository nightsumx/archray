// Frontend Grandmaster Diagnostics Engine.
//
// Builds on the unified React Fiber IR (`reactGraph.ts`) plus browser/DOM/bundler
// static facts to diagnose four zero-FP frontend architectural families:
//   1. renderBugs:    nestedComponentDef, unguardedRenderSetState, directStateMutation, statefulIndexKey
//   2. memoLeaks:     brokenMemoBoundary (cross-file), unstableContextValue, unstableSelector (shallow-aware)
//   3. effectHazards: asyncEffectNoCancel, effectMissingCleanup
//   4. perfBugs:      layoutThrashing, highFreqStateBomb, blobUrlLeak, nestedInteractiveHtml, brokenCodeSplit
import ts from 'typescript'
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

export interface FrontendFileFacts {
    isSpaEntry: boolean
    layoutThrashes: LayoutThrashSite[]
    highFreqStateBombs: HighFreqStateBombSite[]
    blobUrlLeaks: BlobUrlLeakSite[]
    nestedInteractive: NestedInteractiveSite[]
    dynamicImports: DynamicImportSite[]
}

export const EMPTY_FRONTEND_FILE_FACTS: FrontendFileFacts = {
    isSpaEntry: false,
    layoutThrashes: [],
    highFreqStateBombs: [],
    blobUrlLeaks: [],
    nestedInteractive: [],
    dynamicImports: [],
}

export type FrontendRenderBugKind =
    | 'nested-component-def'
    | 'unguarded-render-setstate'
    | 'direct-state-mutation'
    | 'stateful-index-key'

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

function isSpaEntryFile(rel: string, sf: ts.SourceFile): boolean {
    if (!rel.endsWith('.tsx') && !rel.endsWith('.jsx') && !rel.endsWith('.ts')) return false
    const text = sf.getText()
    return /\b(?:createRoot|hydrateRoot)\s*\(/.test(text)
}

function scanLoopBodyForThrash(body: ts.Node): { reads: string[], writes: string[] } {
    const reads = new Set<string>()
    const writes = new Set<string>()
    const walk = (n: ts.Node) => {
        if (n !== body && (ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n))) return
        if (ts.isPropertyAccessExpression(n)) {
            const prop = n.name.text
            if (FORCED_LAYOUT_READS.has(prop)) {
                const isAssignLhs = ts.isBinaryExpression(n.parent)
                    && n.parent.left === n
                    && n.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
                if (!isAssignLhs) reads.add(prop)
            }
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
        else if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'getComputedStyle') {
            reads.add('getComputedStyle')
        }
        ts.forEachChild(n, walk)
    }
    walk(body)
    return { reads: [...reads].sort(), writes: [...writes].sort() }
}

function extractLayoutThrashes(sf: ts.SourceFile, lineOf: (pos: number) => number): LayoutThrashSite[] {
    const out: LayoutThrashSite[] = []
    const walk = (n: ts.Node) => {
        let body: ts.Node | null = null
        if (ts.isForStatement(n) || ts.isForOfStatement(n) || ts.isForInStatement(n) || ts.isWhileStatement(n)) {
            body = n.statement
        }
        else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)
            && (n.expression.name.text === 'forEach' || n.expression.name.text === 'map')
            && n.arguments[0]) {
            const cb = unwrapExpr(n.arguments[0])
            if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) body = cb.body
        }
        if (body) {
            const { reads, writes } = scanLoopBodyForThrash(body)
            if (reads.length > 0 && writes.length > 0) {
                out.push({ line: lineOf(n.getStart(sf)), reads, writes })
            }
        }
        ts.forEachChild(n, walk)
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

export function extractFrontendFileFacts(rel: string, sf: ts.SourceFile): FrontendFileFacts {
    const isJsx = rel.endsWith('.tsx') || rel.endsWith('.jsx')
    const isTs = rel.endsWith('.ts') || rel.endsWith('.mts') || rel.endsWith('.cts')
    if (!isJsx && !isTs) return EMPTY_FRONTEND_FILE_FACTS
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    return {
        isSpaEntry: isSpaEntryFile(rel, sf),
        layoutThrashes: extractLayoutThrashes(sf, lineOf),
        highFreqStateBombs: isJsx ? extractHighFreqStateBombs(sf, lineOf) : [],
        blobUrlLeaks: extractBlobUrlLeaks(sf, lineOf),
        nestedInteractive: isJsx ? extractNestedInteractive(sf, lineOf) : [],
        dynamicImports: extractDynamicImports(sf, lineOf),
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
    out: FrontendEffectHazard[],
): void {
    const reactStates = new Set(unit.states.filter(s => s.kind !== 'ref').map(s => s.name))
    for (const b of unit.behaviors) {
        if (b.kind !== 'effect' && b.kind !== 'layoutEffect') continue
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
                file: target,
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

export function analyzeFrontendRules(input: FrontendAnalyzeInput): FrontendGrandmasterReport {
    const renderBugs: FrontendRenderBug[] = []
    const memoLeaks: FrontendMemoLeak[] = []
    const effectHazards: FrontendEffectHazard[] = []
    const perfBugs: FrontendPerfBug[] = []

    const compMeta = buildComponentMetaIndex(input.reactFiles)

    for (const { file, facts } of input.reactFiles) {
        for (const unit of facts.units) {
            collectUnitRenderBugs(file, unit, compMeta, input.staticValueImports, renderBugs)
            collectUnitMemoLeaks(file, unit, compMeta, input.staticValueImports, input.storeShallowMap, memoLeaks)
            collectUnitEffectHazards(file, unit, effectHazards)
        }
    }

    for (const { file, facts } of input.frontendFiles) {
        for (const lt of facts.layoutThrashes) {
            perfBugs.push({
                kind: 'layout-thrashing',
                file,
                symbol: `${lt.writes[0]}<->${lt.reads[0]}`,
                line: lt.line,
                detail: `Loop interleaves DOM writes [${lt.writes.join(', ')}] with forced synchronous layout reads [${lt.reads.join(', ')}]`,
                fix: `Split into two phases: batch all layout reads (${lt.reads.join(', ')}) first, then apply all DOM style/class writes (${lt.writes.join(', ')}).`,
            })
        }
        for (const hf of facts.highFreqStateBombs) {
            perfBugs.push({
                kind: 'high-freq-state-bomb',
                file,
                symbol: `${hf.eventName}->${hf.setter}`,
                line: hf.line,
                detail: `${hf.eventName} calls ${hf.setter}(${hf.reason}) directly without requestAnimationFrame throttling`,
                fix: `Store high-frequency pointer/scroll values in a ref + schedule DOM/state updates inside requestAnimationFrame so React does not re-render at 60–120Hz.`,
            })
        }
        for (const bl of facts.blobUrlLeaks) {
            perfBugs.push({
                kind: 'blob-url-leak',
                file,
                symbol: 'URL.createObjectURL',
                line: bl.line,
                detail: `URL.createObjectURL() called without a matching URL.revokeObjectURL() in this module`,
                fix: `Revoke the created Blob URL in a cleanup effect or after load/download completes via URL.revokeObjectURL(url) to prevent browser memory leaks.`,
            })
        }
        for (const ni of facts.nestedInteractive) {
            perfBugs.push({
                kind: 'nested-interactive-html',
                file,
                symbol: `<${ni.outerTag}><${ni.innerTag}>`,
                line: ni.line,
                detail: `Invalid HTML5 nesting: <${ni.innerTag}> rendered inside <${ni.outerTag}>`,
                fix: `Flatten the DOM structure (e.g. sibling buttons in a container div) so browser parsing, hydration, focus order, and click handling do not break.`,
            })
        }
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
