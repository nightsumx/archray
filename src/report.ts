// Hierarchical progressive-disclosure CLI formatters for `scripts/arch.ts`.
//
// Zoom levels:
//   L0 (`bun run arch`)                       Satellite overview + budget-expanded tree + Delta receipt (<= ~9KB)
//   L1 (`bun run arch <dir>`)                 Directory/module zoom + budget-expanded tree + scoped diagnostics
//   L2 (`bun run arch <file>`)                File/Function–State scalpel (SCC graph, writers/readers, store X-ray, hot lines)
//   L3 (`bun run arch <file>:<line|::sym>`)   Single-symbol reverse morphism (callers, callees, writers/readers, hot lines)
//   Horizontal (`--rule <name>`)              Full repo slice for a single rule
//   Flat (`--all`)                            Full untruncated diagnostic across all categories
import type { ApiHygieneReport } from './apiHygiene'
import type { AsyncRaceReport } from './asyncRace'
import type { BootLeakReport } from './bootLeak'
import type { ResolvedArchrayConfig } from './config'
import type { ContractGraphReport } from './contractGraph'
import type { DeadItem } from './dead'
import type { DeltaReceipt } from './delta'
import type { DiffAuditReport } from './diffAudit'
import type { KillSignalEntry, ModuleGenePackage } from './distill'
import type { CloneGroup } from './dupes'
import type { GenerationComparison } from './generation'
import type { CoChangePair } from './gitHistory'
import type { GravityReport } from './gravity'
import type { IoResilienceReport } from './ioResilience'
import type { KeepAliveLeakReport } from './keepAliveLeak'
import type { LifecycleLeakReport } from './lifecycleLeak'
import type { PlatformHygieneReport } from './platformHygiene'
import type {
    AccessSite,
    ContainerCohesion,
    ExportCallerCluster,
    FunctionComplexity,
    SharedStateWriters,
    StoreStateInsight,
    TestImpact,
} from './graph'
import type { FileGuardReport } from './guard'
import type { LowSignalTestReport } from './lowSignalTests'
import type { MutationReport } from './mutation'
import type {
    FrontendEffectHazard,
    FrontendMemoLeak,
    FrontendPerfBug,
    FrontendRenderBug,
} from './frontendRules'
import type {
    ReactComponentAnatomy,
    ReactComponentSplit,
    ReactDerivedStateEffect,
    ReactEffectCycle,
    ReactGraphReport,
    ReactStateMultiWriter,
    ReactWideSubscription,
} from './reactGraph'
import type { ReactHealthReport } from './reactHealth'
import type { ReactiveStormReport } from './reactiveStorm'
import type { ArchReport, FileRule, ModuleCycleInfo, RootCauseHub, SymbolCycleInfo, Violation } from './rules'
import type { GateEvaluation } from './gates'
import type { PoiSemanticReport } from './poiSemantic'
import type { ScarReport } from './semanticFacts'
import type { ShallowDirEntry } from './shallowDirs'
import type { StateIrReport } from './stateIr'
import type { TestHygieneReport } from './testHygiene'
import type { TestPortabilityReport } from './testPortability'
import type { DependencyTraceResult, TracePathResult } from './trace'
import { getFileStateSurface } from './stateIr'
import type { UntestedHotspot } from './untested'
import { diffAuditHasFindings } from './diffAudit'
import type {
    CycleWithEdges,
    DirTreeNode,
    InternalSymbolDetail,
    NodeMetrics,
    ResolvedScope,
    RuleFilter,
    ScopedView,
    SymbolInspection,
    WeightedDep,
} from './drilldown'
import { formatDeltaReceipt } from './delta'
import { formatGateDashboard, formatGatePillBar } from './gates'
import {
    computeInternalSccMinCut,
    expandDirTreeByBudget,
    extractCycleEdges,
    extractFilePairSymbols,
    extractInternalCycleAnatomy,
    extractWeightedRuntimeDeps,
    scopeReport,
} from './drilldown'
import {
    classifyFile,
    COGNITIVE_LIMIT,
    COMPOSITION_ROOT_FAN_OUT_LIMIT,
    computeRootCauseHubs,
    CONTAINER_LCOM4_LIMIT,
    CONTAINER_STATE_WRITERS_LIMIT,
    EXPORT_SPLIT_LIMIT,
    FAN_OUT_LIMIT,
    fanOutLimitFor,
    FILE_RULES,
    MODULE_STATE_WRITERS_LIMIT,
} from './rules'

export function printContract(config?: ResolvedArchrayConfig) {
    const limits = config?.limits
    const fanOut = limits?.fanOut ?? FAN_OUT_LIMIT
    const rootFanOut = limits?.compositionRootFanOut ?? COMPOSITION_ROOT_FAN_OUT_LIMIT
    const cog = limits?.cognitive ?? COGNITIVE_LIMIT
    const modW = limits?.moduleStateWriters ?? MODULE_STATE_WRITERS_LIMIT
    const clsW = limits?.containerStateWriters ?? CONTAINER_STATE_WRITERS_LIMIT
    const lcom4 = limits?.containerLcom4 ?? CONTAINER_LCOM4_LIMIT
    const expSplit = limits?.exportSplit ?? EXPORT_SPLIT_LIMIT
    const legend = config?.architectureLegend ?? []

    const lines = [
        'Architecture Contract (dependencies flow strictly downward; zero cycles):',
        ...legend.map(line => `  ${line}`),
        `  Budgets:  fanOut<=${fanOut} (roots<=${rootFanOut}) | cognitive<=${cog} | writers<=${modW}mod/${clsW}cls | LCOM4<=${lcom4} | exportSplit<=${expSplit}`,
        '  Guard:    fix architecture at the root instead of relaxing config or thresholds.',
    ]
    console.log(lines.join('\n'))
}

export function printSummaryTable(report: ArchReport, elapsedMs: number) {
    const s = report.summary
    const fastTag = report.deadIncluded ? '' : ', fast/no-knip'
    console.log(
        `\nFunction–State Architecture Fitness (${report.fileCount} files, ${report.symbolCount} symbols, ${report.symbolEdgeCount} symbol edges, ${elapsedMs}ms${fastTag}, preset: ${report.config.preset})`,
    )
    const pairs: [string, number, string, number, boolean][] = [
        ['boundaryViolation', s.boundaryViolation, 'fanOutExcess', s.fanOutExcess, false],
        ['staticFileCycle', s.staticFileCycle, 'cognitiveExcess', s.cognitiveExcess, false],
        ['dynamicFileCycle', s.dynamicFileCycle, 'multiWriterState', s.multiWriterState, false],
        ['crossFileSymbolCycle', s.crossFileSymbolCycle, 'containerSplit(LCOM4)', s.containerSplit, false],
        ['internalSymbolCycle', s.internalSymbolCycle, 'exportSplit', s.exportSplit, false],
        ['layerViolation', s.layerViolation, 'deadFiles', s.deadFiles, true],
        ['crossFeatureImport', s.crossFeatureImport, 'deadDeps', s.deadDeps, true],
        ['crossModuleReexport', s.crossModuleReexport, 'deadExports', s.deadExports, true],
        ['moduleCycleCount', s.moduleCycleCount, 'deadTypes', s.deadTypes, true],
        ['moduleCycleNodes', s.moduleCycleNodes, 'duplicateExports', s.duplicateExports, true],
    ]
    const fmt = (k: string, v: number, skipped: boolean = false) => {
        if (skipped) return `${k.padEnd(22)} ${'skip'.padStart(5)}  `
        return `${k.padEnd(22)} ${String(v).padStart(5)}${v > 0 ? ' !' : '  '}`
    }
    for (const [k1, v1, k2, v2, isDead] of pairs) {
        console.log(`  ${fmt(k1, v1)}    ${fmt(k2, v2, isDead && !report.deadIncluded)}`)
    }
    const rg = report.reactGraph
    const hasReactData = rg.componentsAnalyzed > 0
        || (s.reactComponentSplit ?? 0) > 0
        || (s.reactEffectCycle ?? 0) > 0
        || (s.reactDerivedEffect ?? 0) > 0
        || (s.reactStateMultiWriter ?? 0) > 0
        || (s.reactWideSubscription ?? 0) > 0
        || (s.reactRenderBug ?? 0) > 0
        || (s.reactMemoLeak ?? 0) > 0
        || (s.reactEffectHazard ?? 0) > 0
        || (s.frontendPerfBug ?? 0) > 0
    if (hasReactData) {
        const entryTag = report.frontend.eagerEntryFiles.length > 0
            ? `, ${report.frontend.eagerEntryFiles.length} entry`
            : ''
        console.log(`  Frontend & React Graph (${rg.componentsAnalyzed} components, ${rg.hooksAnalyzed} hooks${entryTag}):`)
        const reactPairs: [string, number, string, number][] = [
            ['reactComponentSplit', s.reactComponentSplit ?? 0, 'reactStateMultiWriter', s.reactStateMultiWriter ?? 0],
            ['reactEffectCycle', s.reactEffectCycle ?? 0, 'reactWideSubscription', s.reactWideSubscription ?? 0],
            ['reactDerivedEffect', s.reactDerivedEffect ?? 0, 'reactRenderBug', s.reactRenderBug ?? 0],
            ['reactMemoLeak', s.reactMemoLeak ?? 0, 'reactEffectHazard', s.reactEffectHazard ?? 0],
            ['frontendPerfBug', s.frontendPerfBug ?? 0, '', -1],
        ]
        for (const [k1, v1, k2, v2] of reactPairs) {
            const right = k2 ? `    ${fmt(k2, v2)}` : ''
            console.log(`  ${fmt(k1, v1)}${right}`)
        }
    }
    const hasGlobalData = report.bootLeak.bootEntries.length > 0
        || report.reactiveStorm.detectedReactiveStores.length > 0
        || report.contracts.totalEndpoints > 0
        || report.keepAliveLeak.keepAliveRoots.length > 0
        || (s.bootLeak ?? 0) > 0
        || (s.reactiveWriteBurst ?? 0) > 0
        || (s.reactiveBroadcastStorm ?? 0) > 0
        || (s.deadContract ?? 0) > 0
        || (s.lifecycleLeak ?? 0) > 0
        || (s.platformHygiene ?? 0) > 0
        || (s.asyncRace ?? 0) > 0
        || (s.keepAliveLeak ?? 0) > 0
        || (s.ioResilience ?? 0) > 0
        || (s.testHygiene ?? 0) > 0
        || report.ioResilience.filesScanned > 0
        || report.testHygiene.filesScanned > 0
    if (hasGlobalData) {
        const meta: string[] = []
        if (report.bootLeak.bootFileCount > 0) meta.push(`${report.bootLeak.bootFileCount} boot files`)
        if (report.reactiveStorm.detectedReactiveStores.length > 0) meta.push(`${report.reactiveStorm.detectedReactiveStores.length} reactive stores`)
        if (report.contracts.totalEndpoints > 0) meta.push(`${report.contracts.totalEndpoints} contract endpoints`)
        if (report.keepAliveLeak.hostedComponents > 0) meta.push(`${report.keepAliveLeak.hostedComponents} KeepAlive comps`)
        if (report.testHygiene.filesScanned > 0) meta.push(`${report.testHygiene.filesScanned} test files`)
        console.log(`  Global Topology & Runtime Impact (${meta.join(', ')}):`)
        console.log(`  ${fmt('bootLeak', s.bootLeak ?? 0)}    ${fmt('reactiveWriteBurst', s.reactiveWriteBurst ?? 0)}`)
        console.log(`  ${fmt('reactiveBroadcastStorm', s.reactiveBroadcastStorm ?? 0)}    ${fmt('deadContract', s.deadContract ?? 0)}`)
        console.log(`  ${fmt('lifecycleLeak', s.lifecycleLeak ?? 0)}    ${fmt('platformHygiene', s.platformHygiene ?? 0)}`)
        console.log(`  ${fmt('asyncRace', s.asyncRace ?? 0)}    ${fmt('keepAliveLeak', s.keepAliveLeak ?? 0)}`)
        console.log(`  ${fmt('ioResilience', s.ioResilience ?? 0)}    ${fmt('testHygiene', s.testHygiene ?? 0)}`)
        console.log(`  ${fmt('poiSemantic', s.poiSemantic ?? 0)}    ${fmt('unusedIgnore', s.unusedIgnore ?? 0)}`)
    }
    if (report.gates) {
        console.log(`  ${formatGatePillBar(report.gates)}`)
    }
}

export function printCompactSummary(report: ArchReport, elapsedMs: number) {
    const s = report.summary
    const fastTag = report.deadIncluded ? '' : ', fast/no-knip'
    console.log(
        `\nFunction–State Architecture Fitness (${report.fileCount} files, ${report.symbolCount} symbols, ${elapsedMs}ms${fastTag}, preset: ${report.config.preset})`,
    )
    if (report.gates) {
        console.log(`  ${formatGatePillBar(report.gates)}`)
        if (report.gates.firstFail) {
            const fg = report.gates.byId[report.gates.firstFail]
            const maskTag = fg.maskedCount > 0 ? `, ${fg.maskedCount} masked` : ''
            console.log(`  First fail: ${fg.order}.${fg.id} (${fg.label}) — ${fg.rootCount} root(s), ${fg.divergedCount} diverged${maskTag}`)
        }
    }

    const metrics: Array<{ label: string, value: number }> = [
        { label: 'boundaryViolation', value: s.boundaryViolation },
        { label: 'staticFileCycle', value: s.staticFileCycle },
        { label: 'dynamicFileCycle', value: s.dynamicFileCycle },
        { label: 'crossFileSymbolCycle', value: s.crossFileSymbolCycle },
        { label: 'internalSymbolCycle', value: s.internalSymbolCycle },
        { label: 'layerViolation', value: s.layerViolation },
        { label: 'crossFeatureImport', value: s.crossFeatureImport },
        { label: 'crossModuleReexport', value: s.crossModuleReexport },
        { label: 'moduleCycleCount', value: s.moduleCycleCount },
        { label: 'moduleCycleNodes', value: s.moduleCycleNodes },
        { label: 'fanOutExcess', value: s.fanOutExcess },
        { label: 'cognitiveExcess', value: s.cognitiveExcess },
        { label: 'multiWriterState', value: s.multiWriterState },
        { label: 'containerSplit(LCOM4)', value: s.containerSplit },
        { label: 'exportSplit', value: s.exportSplit },
    ]
    if (report.deadIncluded) {
        metrics.push(
            { label: 'deadFiles', value: s.deadFiles },
            { label: 'deadDeps', value: s.deadDeps },
            { label: 'deadExports', value: s.deadExports },
            { label: 'deadTypes', value: s.deadTypes },
            { label: 'duplicateExports', value: s.duplicateExports },
        )
    }
    metrics.push(
        { label: 'reactComponentSplit', value: s.reactComponentSplit ?? 0 },
        { label: 'reactEffectCycle', value: s.reactEffectCycle ?? 0 },
        { label: 'reactDerivedEffect', value: s.reactDerivedEffect ?? 0 },
        { label: 'reactStateMultiWriter', value: s.reactStateMultiWriter ?? 0 },
        { label: 'reactWideSubscription', value: s.reactWideSubscription ?? 0 },
        { label: 'reactRenderBug', value: s.reactRenderBug ?? 0 },
        { label: 'reactMemoLeak', value: s.reactMemoLeak ?? 0 },
        { label: 'reactEffectHazard', value: s.reactEffectHazard ?? 0 },
        { label: 'frontendPerfBug', value: s.frontendPerfBug ?? 0 },
        { label: 'bootLeak', value: s.bootLeak ?? 0 },
        { label: 'reactiveWriteBurst', value: s.reactiveWriteBurst ?? 0 },
        { label: 'reactiveBroadcastStorm', value: s.reactiveBroadcastStorm ?? 0 },
        { label: 'deadContract', value: s.deadContract ?? 0 },
        { label: 'lifecycleLeak', value: s.lifecycleLeak ?? 0 },
        { label: 'platformHygiene', value: s.platformHygiene ?? 0 },
        { label: 'asyncRace', value: s.asyncRace ?? 0 },
        { label: 'keepAliveLeak', value: s.keepAliveLeak ?? 0 },
        { label: 'ioResilience', value: s.ioResilience ?? 0 },
        { label: 'testHygiene', value: s.testHygiene ?? 0 },
        { label: 'poiSemantic', value: s.poiSemantic ?? 0 },
        { label: 'unusedIgnore', value: s.unusedIgnore ?? 0 },
    )

    const nonZero = metrics.filter(m => m.value > 0)
    const zeroCount = metrics.length - nonZero.length
    if (nonZero.length > 6) {
        const half = Math.ceil(nonZero.length / 2)
        for (let i = 0; i < half; i++) {
            const left = nonZero[i]
            const right = nonZero[i + half]
            const lStr = `${left.label.padEnd(23)} ${String(left.value).padStart(5)} !`
            const rStr = right ? `    ${right.label.padEnd(23)} ${String(right.value).padStart(5)} !` : ''
            console.log(`  ${lStr}${rStr}`)
        }
    }
    else {
        for (const m of nonZero) {
            console.log(`  ${m.label.padEnd(24)} ${String(m.value).padStart(5)} !`)
        }
    }
    console.log(`  (${zeroCount} other checks at 0; pass --verbose for full table)`)
}

export function printPassReceipt(report: ArchReport, elapsedMs: number, delta?: DeltaReceipt | null) {
    const fastTag = report.deadIncluded ? '' : ', fast/no-knip'
    const testFiles = report.testHygiene.filesScanned
        || report.testPortability.filesScanned
        || report.lowSignalTests.filesScanned
    const testTag = testFiles > 0 ? `, ${testFiles} test files` : ''
    console.log(
        `${report.config.commandName}: ${report.fileCount} files, ${report.symbolCount} symbols${testTag} (${elapsedMs}ms${fastTag}, preset: ${report.config.preset})`,
    )
    if (delta && delta.improved.length > 0) {
        const deltaLine = formatDeltaReceipt(delta)[0]
        if (deltaLine) console.log(deltaLine)
    }
    console.log('PASS: zero architecture & defect violations.')
}

export function printAdvisoryRadar(report: ArchReport) {
    printDiagnosticRadar(report)
    const reactOnly = report.reactHotComponents.filter(f => f.cognitive <= COGNITIVE_LIMIT)
    printReactHotComponents(reactOnly.length > 0 ? reactOnly : report.reactHotComponents, 4, true)
    printExpandedHotFunctions(report.expandedHotFunctions, 4, true)
    printLogicClones(report.dupes.groups.filter(g => g.crossFile), 4)
}

function formatMetricsBadges(m: NodeMetrics): string {
    const tags: string[] = []
    if (m.boundary) tags.push(`boundary:${m.boundary}`)
    if (m.cycle) tags.push(`cycle:${m.cycle}`)
    if (m.layer) tags.push(`layer:${m.layer}`)
    if (m.layerIn) tags.push(`layer-in:${m.layerIn}`)
    if (m.xfeat) tags.push(`xfeat:${m.xfeat}`)
    if (m.xfeatIn) tags.push(`xfeat-in:${m.xfeatIn}`)
    if (m.reexp) tags.push(`reexp:${m.reexp}`)
    if (m.mw) tags.push(`mw:${m.mw}`)
    if (m.lcom) tags.push(`lcom:${m.lcom}`)
    if (m.reactSplit) tags.push(`react-lcom:${m.reactSplit}`)
    if (m.reactMw) tags.push(`react-mw:${m.reactMw}`)
    if (m.reactEff) tags.push(`react-eff:${m.reactEff}`)
    if (m.reactSub) tags.push(`react-sub:${m.reactSub}`)
    if (m.feRender) tags.push(`fe-render:${m.feRender}`)
    if (m.feMemo) tags.push(`fe-memo:${m.feMemo}`)
    if (m.feEff) tags.push(`fe-eff:${m.feEff}`)
    if (m.fePerf) tags.push(`fe-perf:${m.fePerf}`)
    if (m.esplit) tags.push(`esplit:${m.esplit}`)
    if (m.fanOut) tags.push(`fanOut:${m.fanOut}`)
    if (m.cog) tags.push(`cog:${m.cog}`)
    if (m.dead) tags.push(`dead:${m.dead}`)
    return tags.join(', ')
}

function printReactComponentSplits(splits: readonly ReactComponentSplit[], showFile: boolean, maxPerKind?: number) {
    if (splits.length === 0) return
    const cap = maxPerKind ?? splits.length
    console.log(`\nLow-Cohesion React Components (React LCOM4 > 2, ${splits.length}):`)
    for (const s of splits.slice(0, cap)) {
        const loc = showFile ? `${s.file}:${s.line}` : `:${s.line}`
        console.log(`  LCOM4=${s.lcom4} (${s.totalStates} states)  ${loc}  ${s.component}`)
        for (const [i, c] of s.clusters.entries()) {
            const behs = c.behaviors.slice(0, 4).join(', ') + (c.behaviors.length > 4 ? `, +${c.behaviors.length - 4}` : '')
            console.log(`    C${i + 1}: state[${c.states.join(', ')}]${behs ? `  beh[${behs}]` : ''}`)
        }
    }
    if (splits.length > cap) console.log(`  ... (+${splits.length - cap} more; run \`--rule reactGraph\`)`)
}

function printReactEffectCycles(effectCycles: readonly ReactEffectCycle[], showFile: boolean, maxPerKind?: number) {
    if (effectCycles.length === 0) return
    const cap = maxPerKind ?? effectCycles.length
    console.log(`\nReact Effect Feedback Cycles (${effectCycles.length}):`)
    for (const ec of effectCycles.slice(0, cap)) {
        const loc = showFile ? `${ec.file}:${ec.line}` : `:${ec.line}`
        console.log(`  ${loc}  ${ec.component}: ${ec.effects.map(e => e.name).join(' <-> ')} over [${ec.states.join(', ')}]`)
    }
    if (effectCycles.length > cap) console.log(`  ... (+${effectCycles.length - cap} more)`)
}

function printReactDerivedEffects(derivedEffects: readonly ReactDerivedStateEffect[], showFile: boolean, maxPerKind?: number) {
    if (derivedEffects.length === 0) return
    const cap = maxPerKind ?? derivedEffects.length
    console.log(`\nReact Derived-State-in-Effect (${derivedEffects.length}):`)
    for (const de of derivedEffects.slice(0, cap)) {
        const loc = showFile ? `${de.file}:${de.line}` : `:${de.line}`
        console.log(`  ${loc}  ${de.component} ${de.effectName}  deps=[${de.deps.join(', ')}] -> writes=[${de.writtenStates.join(', ')}]`)
    }
    if (derivedEffects.length > cap) console.log(`  ... (+${derivedEffects.length - cap} more)`)
}

function printReactStateMultiWriters(stateMultiWriters: readonly ReactStateMultiWriter[], showFile: boolean, maxPerKind?: number) {
    if (stateMultiWriters.length === 0) return
    const cap = maxPerKind ?? stateMultiWriters.length
    console.log(`\nReact Component Multi-Writer State (${stateMultiWriters.length}):`)
    for (const mw of stateMultiWriters.slice(0, cap)) {
        const loc = showFile ? `${mw.file}:${mw.line}` : `:${mw.line}`
        const sample = mw.writers.slice(0, 6).join(', ') + (mw.writers.length > 6 ? `, +${mw.writers.length - 6}` : '')
        console.log(`  ${String(mw.writerCount).padStart(2)}w  ${loc}  ${mw.component}.${mw.state}  (${sample})`)
    }
    if (stateMultiWriters.length > cap) console.log(`  ... (+${stateMultiWriters.length - cap} more)`)
}

function printReactWideSubscriptions(wideSubscriptions: readonly ReactWideSubscription[], showFile: boolean, maxPerKind?: number) {
    if (wideSubscriptions.length === 0) return
    const cap = maxPerKind ?? wideSubscriptions.length
    console.log(`\nReact Wide Store Subscriptions (missing selector, ${wideSubscriptions.length}):`)
    for (const ws of wideSubscriptions.slice(0, cap)) {
        const loc = showFile ? `${ws.file}:${ws.line}` : `:${ws.line}`
        console.log(`  ${loc}  ${ws.component}  ${ws.hookName}()  (${ws.selectorCallSites} selector call sites elsewhere)`)
    }
    if (wideSubscriptions.length > cap) console.log(`  ... (+${wideSubscriptions.length - cap} more)`)
}

function printReactGraphFindings(
    splits: readonly ReactComponentSplit[],
    effectCycles: readonly ReactEffectCycle[],
    derivedEffects: readonly ReactDerivedStateEffect[],
    stateMultiWriters: readonly ReactStateMultiWriter[],
    wideSubscriptions: readonly ReactWideSubscription[],
    showFile: boolean,
    maxPerKind?: number,
) {
    printReactComponentSplits(splits, showFile, maxPerKind)
    printReactEffectCycles(effectCycles, showFile, maxPerKind)
    printReactDerivedEffects(derivedEffects, showFile, maxPerKind)
    printReactStateMultiWriters(stateMultiWriters, showFile, maxPerKind)
    printReactWideSubscriptions(wideSubscriptions, showFile, maxPerKind)
}

function compactDetail(detail: string, maxLen: number = 96): string {
    const trimmed = detail.trim()
    if (trimmed.length <= maxLen) return trimmed
    const semi = trimmed.indexOf('; ')
    if (semi >= 24 && semi <= maxLen) return trimmed.slice(0, semi)
    // Match a real sentence boundary (". " followed by an uppercase letter, avoiding "e.g. " / "i.e. ")
    const sentenceMatch = /\.\s+[A-Z]/.exec(trimmed)
    if (sentenceMatch && sentenceMatch.index >= 24 && sentenceMatch.index <= maxLen) {
        return trimmed.slice(0, sentenceMatch.index)
    }
    const slice = trimmed.slice(0, maxLen - 1)
    const lastSpace = slice.lastIndexOf(' ')
    const cut = lastSpace >= Math.floor(maxLen * 0.6) ? slice.slice(0, lastSpace) : slice
    return `${cut.replace(/[\s,;:(]+$/, '')}…`
}

function compactChain(nodes: readonly string[], sep: string = ' -> ', maxNodes: number = 4): string {
    if (nodes.length <= maxNodes) return nodes.join(sep)
    return `${nodes[0]}${sep}…(${nodes.length - 2} hops)…${sep}${nodes[nodes.length - 1]}`
}

function printFrontendSection<T>(
    title: string,
    items: readonly T[],
    maxPerKind: number | undefined,
    formatRow: (item: T) => string,
) {
    if (items.length === 0) return
    const cap = maxPerKind ?? items.length
    console.log(`\n${title} (${items.length}):`)
    for (const item of items.slice(0, cap)) console.log(`  ${formatRow(item)}`)
    if (items.length > cap) console.log(`  ... (+${items.length - cap} more; run \`--rule frontend\`)`)
}

function printFrontendFindings(
    renderBugs: readonly FrontendRenderBug[],
    memoLeaks: readonly FrontendMemoLeak[],
    effectHazards: readonly FrontendEffectHazard[],
    perfBugs: readonly FrontendPerfBug[],
    showFile: boolean,
    maxPerKind?: number,
    compact: boolean = false,
) {
    const fmtDetail = (d: string) => (compact ? compactDetail(d) : d)
    const locOf = (f: { file: string, line: number }) => (showFile ? `${f.file}:${f.line}` : `:${f.line}`)
    printFrontendSection(
        'React Render & Reconciliation Bugs',
        renderBugs,
        maxPerKind,
        r => `[${r.kind}]  ${locOf(r)}  ${r.component}  — ${fmtDetail(r.detail)}`,
    )
    printFrontendSection(
        'React Memoization & Stability Leaks',
        memoLeaks,
        maxPerKind,
        m => `[${m.kind}]  ${locOf(m)}  ${m.component}  — ${fmtDetail(m.detail)}`,
    )
    printFrontendSection(
        'React Effect Concurrency & Cleanup Hazards',
        effectHazards,
        maxPerKind,
        e => `[${e.kind}]  ${locOf(e)}  ${e.component}  — ${fmtDetail(e.detail)}`,
    )
    printFrontendSection(
        'Browser Pipeline, A11y & Bundle Split Hazards',
        perfBugs,
        maxPerKind,
        p => `[${p.kind}]  ${locOf(p)}  — ${fmtDetail(p.detail)}`,
    )
}

function formatSubscriptionEntry(
    s: ReactComponentAnatomy['subscriptions'][number],
    storeShallowMap: Readonly<Record<string, boolean>>,
): string {
    const eqTag = Object.prototype.hasOwnProperty.call(storeShallowMap, s.hookName)
        ? (storeShallowMap[s.hookName] || s.usesExternalShallow ? '[shallow]' : '[strict]')
        : ''
    const args = s.isIdentitySelector
        ? '(s=>s!)'
        : s.selectedFields.length > 0
            ? `(${s.selectedFields.slice(0, 4).join(',')}${s.selectedFields.length > 4 ? ',…' : ''})`
            : s.hasSelector ? '(sel)' : '()'
    return `${s.hookName}${eqTag}${args}`
}

function printSingleComponentAnatomy(
    a: ReactComponentAnatomy,
    storeShallowMap: Readonly<Record<string, boolean>>,
) {
    const activeStates = a.states.filter(s => !s.isDomRef).length
    const domRefs = a.states.filter(s => s.isDomRef).length
    const effects = a.behaviors.filter(b => b.kind === 'effect' || b.kind === 'layoutEffect').length
    const domTag = domRefs > 0 ? `, ${domRefs} domRef` : ''
    const memoTag = a.memoKind && a.memoKind !== 'none' ? ` | memo:${a.memoKind}` : ''
    const blastTag = (a.renderBlastRadius ?? 0) > 0 ? ` | blast:${a.renderBlastRadius} fibers` : ''
    console.log(`  :${a.line} ${a.name}  [LCOM4=${a.lcom4} | ${activeStates} state/ref${domTag} | ${effects} effect(s) | ${a.subscriptions.length} sub(s)${memoTag}${blastTag}]`)
    if (a.inlinedHooks && a.inlinedHooks.length > 0) {
        console.log(`    inlinedHooks: ${a.inlinedHooks.join(', ')} (share parent Fiber)`)
    }
    const subClusters = a.clusters.filter(c => c.substantive)
    for (const [i, c] of subClusters.slice(0, 5).entries()) {
        const behs = c.behaviors.slice(0, 4).join(', ') + (c.behaviors.length > 4 ? `, +${c.behaviors.length - 4}` : '')
        console.log(`    C${i + 1}: state[${c.states.join(', ')}]${behs ? `  beh[${behs}]` : ''}`)
    }
    if (a.subscriptions.length > 0) {
        const subs = a.subscriptions.slice(0, 6).map(s => formatSubscriptionEntry(s, storeShallowMap)).join(', ')
        console.log(`    subs: ${subs}${a.subscriptions.length > 6 ? `, +${a.subscriptions.length - 6}` : ''}`)
    }
    if (a.effectWaterfalls && a.effectWaterfalls.length > 0) {
        const wf = a.effectWaterfalls.slice(0, 3).map(w => `${w.from}->${w.to}(via ${w.via})`).join(', ')
        console.log(`    waterfalls: ${wf}${a.effectWaterfalls.length > 3 ? `, +${a.effectWaterfalls.length - 3}` : ''}`)
    }
    if (a.renderedChildren.length > 0) {
        const kids = a.renderedChildren.slice(0, 8).join(', ')
        console.log(`    renders: ${kids}${a.renderedChildren.length > 8 ? `, +${a.renderedChildren.length - 8}` : ''}`)
    }
}

function printReactComponentAnatomies(
    anatomies: readonly ReactComponentAnatomy[],
    storeShallowMap: Readonly<Record<string, boolean>> = {},
) {
    const interesting = anatomies.filter(a => a.kind === 'component' && (a.states.length > 0 || a.subscriptions.length > 0))
    if (interesting.length === 0) return
    console.log(`\nReact Fiber X-Ray (${interesting.length} stateful/subscribed component(s)):`)
    for (const a of interesting.slice(0, 6)) {
        printSingleComponentAnatomy(a, storeShallowMap)
    }
    if (interesting.length > 6) console.log(`  ... (+${interesting.length - 6} more components in file)`)
}

function printDelta(delta?: DeltaReceipt | null) {
    for (const line of formatDeltaReceipt(delta ?? null)) {
        console.log(line)
    }
}

function formatAccessSites(sites: readonly AccessSite[], maxItems: number = 10): string {
    const shown = sites.slice(0, maxItems).map(s => {
        if (s.lines.length === 0) return s.name
        const ls = s.lines.slice(0, 3).map(l => `:${l}`).join(',')
        const more = s.lines.length > 3 ? `,+${s.lines.length - 3}` : ''
        return `${s.name}(${ls}${more})`
    })
    const extra = sites.length > maxItems ? `, +${sites.length - maxItems} more` : ''
    return `${shown.join(', ')}${extra}`
}

function formatHotLines(fn: FunctionComplexity, maxItems: number = 4): string {
    if (!fn.hotLines || fn.hotLines.length === 0) return ''
    const parts = fn.hotLines.slice(0, maxItems).map(h => `${h.kind}@:${h.line}(+${h.cost})`)
    return `  hot: ${parts.join(', ')}`
}

function formatReactTag(fn: FunctionComplexity): string {
    if (!fn.react) return ''
    const parts: string[] = []
    if (fn.react.hooks > 0) parts.push(`hooks=${fn.react.hooks}`)
    if (fn.react.props > 0) parts.push(`props=${fn.react.props}`)
    if (fn.react.jsxDepth > 0) parts.push(`jsxDepth=${fn.react.jsxDepth}`)
    return `  [reactCog=${fn.react.reactCognitive}: ${parts.join(', ')}]`
}

function formatExpandedTag(fn: FunctionComplexity, maxHelpers: number = 3, includeTotal: boolean = true): string {
    if (fn.expandedCognitive === undefined || !fn.singleUseHelpers || fn.singleUseHelpers.length === 0) return ''
    const delta = fn.expandedCognitive - fn.cognitive
    const helpers = fn.singleUseHelpers.slice(0, maxHelpers).map(h => {
        const factStr = h.facts.length > 0 ? `, ${h.facts.join(', ')}` : ''
        return `${h.name}:${h.line}[+${h.addedCognitive}${factStr}]`
    })
    const more = fn.singleUseHelpers.length > maxHelpers ? `, +${fn.singleUseHelpers.length - maxHelpers}` : ''
    const prefix = includeTotal ? `expanded=${fn.expandedCognitive} ` : ''
    return `  [${prefix}(+${delta} via ${fn.singleUseHelpers.length} single-use: ${helpers.join(', ')}${more})]`
}

function printDiagnosticRadar(report: ArchReport) {
    const reactN = report.reactHotComponents.length
    const expN = report.expandedHotFunctions.length
    const maskedN = report.expandedHotFunctions.filter(f => f.cognitive <= COGNITIVE_LIMIT).length
    const cloneGroups = report.dupes.groups.length
    const dupLines = report.dupes.duplicatedLines
    const cochangeN = report.git.hiddenCoChanges.length
    const shallowN = report.shallowDirs.length
    const untestedN = report.untestedHotspots.length
    const lowSigN = report.lowSignalTests.findings.length
    const reactArchN = report.reactHealth.propDrilling.length
        + report.reactHealth.thinWrappers.length
        + report.reactHealth.unusedProps.length
        + report.reactHealth.unrenderedComponents.length
    const apiHygN = report.apiHygiene.constantParams.length + report.apiHygiene.testOnlyExports.length
    const whiteBoxN = report.testPortability.whiteBoxCount
    const killCandN = report.killSignals.filter(k => k.signal === 'rewrite-candidate').length

    if (
        reactN === 0 && expN === 0 && cloneGroups === 0 && cochangeN === 0
        && shallowN === 0 && untestedN === 0 && lowSigN === 0 && reactArchN === 0
        && apiHygN === 0 && whiteBoxN === 0 && killCandN === 0
    ) {
        return
    }

    const parts: string[] = []
    if (reactN > 0) parts.push(`react-god=${reactN}`)
    if (expN > 0) parts.push(`expanded-cog=${expN}${maskedN > 0 ? ` (${maskedN} below raw limit)` : ''}`)
    if (cloneGroups > 0) parts.push(`clones=${cloneGroups} (${dupLines}L across ${report.dupes.filesWithClones}f)`)
    if (cochangeN > 0) parts.push(`hidden-cochange=${cochangeN}`)
    if (shallowN > 0) parts.push(`shallow-dir=${shallowN}`)
    if (untestedN > 0) parts.push(`untested-hot=${untestedN}`)
    if (lowSigN > 0) parts.push(`low-signal-tests=${lowSigN}`)
    if (reactArchN > 0) parts.push(`react-arch=${reactArchN}`)
    if (apiHygN > 0) parts.push(`api-hygiene=${apiHygN}`)
    if (whiteBoxN > 0) parts.push(`white-box-tests=${whiteBoxN}/${report.testPortability.filesScanned}`)
    if (killCandN > 0) parts.push(`rewrite-candidates=${killCandN}`)
    console.log(`Diagnostic Radar (advisory; --rule react|expanded|dupes|cochange|shallow|untested|low-signal-tests|react-arch|api-hygiene|test-portability|kill-signals|diff): ${parts.join(' | ')}`)
}

function printLowSignalTests(low: LowSignalTestReport, cap?: number) {
    if (low.findings.length === 0) return
    const cats = Object.entries(low.byCategory)
        .filter(([, n]) => n > 0)
        .map(([k, n]) => `${k}=${n}`)
        .join(', ')
    const shown = cap && low.findings.length > cap ? low.findings.slice(0, cap) : low.findings
    const suffix = cap && low.findings.length > cap ? ` (showing ${shown.length} of ${low.findings.length}; \`--rule low-signal-tests\` for all)` : ''
    console.log(`\nLow-Signal / Flaky Tests (${low.findings.length} across ${low.filesScanned} test files: ${cats})${suffix}:`)
    for (const f of shown) {
        console.log(`  [${f.category.padEnd(20)}] ${f.file}:${f.line}  "${f.testTitle}"  (${f.evidence})`)
    }
}

function printReactHealth(rh: ReactHealthReport, cap?: number) {
    const total = rh.propDrilling.length + rh.thinWrappers.length + rh.unusedProps.length + rh.unrenderedComponents.length
    if (total === 0) return
    if (rh.propDrilling.length > 0) {
        const shown = cap ? rh.propDrilling.slice(0, cap) : rh.propDrilling
        console.log(`\nReact Prop Drilling (>=2 pass-through layers, ${rh.propDrilling.length}):`)
        for (const c of shown) {
            const chain = c.hops.map(h => `${h.component}(${h.file}:${h.line})`).join(' -> ')
            console.log(`  [depth=${c.depth}] prop "${c.propName}": ${chain}`)
        }
    }
    if (rh.thinWrappers.length > 0) {
        const shown = cap ? rh.thinWrappers.slice(0, cap) : rh.thinWrappers
        console.log(`\nReact Thin-Wrapper Components (pure <Child {...props} />, ${rh.thinWrappers.length}):`)
        for (const w of shown) {
            console.log(`  ${w.file}:${w.line}  ${w.component}  ->  ${w.targetFile}::${w.targetComponent}`)
        }
    }
    if (rh.unusedProps.length > 0) {
        const shown = cap ? rh.unusedProps.slice(0, cap) : rh.unusedProps
        console.log(`\nReact Unused Component Props (0 JSX callers pass prop, ${rh.unusedProps.length}):`)
        for (const u of shown) {
            console.log(`  ${u.file}:${u.line}  ${u.component}.${u.propName}  (${u.callSites} JSX call site(s))`)
        }
    }
    if (rh.unrenderedComponents.length > 0) {
        const shown = cap ? rh.unrenderedComponents.slice(0, cap) : rh.unrenderedComponents
        console.log(`\nReact Unrendered Local Components (${rh.unrenderedComponents.length}):`)
        for (const u of shown) {
            console.log(`  ${u.file}:${u.line}  ${u.component}`)
        }
    }
}

function printApiHygiene(ah: ApiHygieneReport, cap?: number) {
    if (ah.constantParams.length > 0) {
        const shown = cap ? ah.constantParams.slice(0, cap) : ah.constantParams
        console.log(`\nConstant Parameters (closed-world functions always receiving identical arg, ${ah.constantParams.length}):`)
        for (const cp of shown) {
            console.log(`  [${String(cp.callCount).padStart(2)} calls] ${cp.file}:${cp.line}  ${cp.fnName}(..${cp.paramName}=${cp.constantValue}..)  callers: ${cp.sampleCallers.join(', ')}`)
        }
    }
    if (ah.testOnlyExports.length > 0) {
        const shown = cap ? ah.testOnlyExports.slice(0, cap) : ah.testOnlyExports
        console.log(`\nTest-Only Exports (0 production importers, imported only by tests, ${ah.testOnlyExports.length}):`)
        for (const te of shown) {
            const tfs = te.testFiles.slice(0, 3).join(', ')
            const more = te.testFiles.length > 3 ? ` (+${te.testFiles.length - 3})` : ''
            console.log(`  ${te.file}:${te.line}  export ${te.kind} ${te.symbol}  <- ${tfs}${more}`)
        }
    }
}

function printShallowDirs(items: readonly ShallowDirEntry[], cap?: number) {
    if (items.length === 0) return
    const shown = cap && items.length > cap ? items.slice(0, cap) : items
    const suffix = cap && items.length > cap ? ` (top ${shown.length} of ${items.length}; \`--rule shallow\` for all)` : ''
    console.log(`\nShallow Module Directories (high external interface / low internal hiding)${suffix}:`)
    for (const s of shown) {
        const pct = `${Math.round(s.interfaceRatio * 100)}%`.padStart(4)
        const top = s.topShown.slice(0, 4).map(t => `${t.name}(${t.callers})`).join(', ')
        console.log(`  ${pct} exposed (${s.shown} shown / ${s.hidden} hidden, ${s.fileCount}f, avg ${s.avgExternalCallers} callers)  ${s.dir}/  [${top}]`)
    }
}

function printUntestedHotspots(items: readonly UntestedHotspot[], cap?: number, includeFile: boolean = true) {
    if (items.length === 0) return
    const shown = cap && items.length > cap ? items.slice(0, cap) : items
    const suffix = cap && items.length > cap ? ` (top ${shown.length} of ${items.length}; \`--rule untested\` for all)` : ''
    console.log(`\nUntested Complex Hotspots (0 direct/1-hop static test reachability, CRAP risk)${suffix}:`)
    for (const u of shown) {
        const loc = includeFile ? `${u.file}:${u.line}` : `:${u.line}`
        const expTag = u.expandedCognitive !== undefined && u.expandedCognitive > u.cognitive ? ` exp=${u.expandedCognitive}` : ''
        const gitTag = u.commits > 0 ? ` ${u.commits}c` : ''
        const reactTag = u.isReact ? ' [React]' : ''
        console.log(`  risk=${String(u.riskScore).padStart(5)} (CRAP=${String(u.crap).padStart(4)}, cog=${String(u.cognitive).padStart(3)}, cc=${String(u.cyclomatic).padStart(2)}${expTag}${gitTag})  ${loc}  ${u.name}${reactTag}`)
    }
}

function printReactHotComponents(items: readonly FunctionComplexity[], cap?: number, includeFile: boolean = true) {
    if (items.length === 0) return
    const shown = cap && items.length > cap ? items.slice(0, cap) : items
    const suffix = cap && items.length > cap ? ` (top ${shown.length} of ${items.length}; \`--rule react\` for all)` : ''
    console.log(`\nReact Component Complexity${suffix}:`)
    for (const fn of shown) {
        const r = fn.react!
        const loc = includeFile ? `${fn.file}:${fn.line}` : `:${fn.line}`
        const propsStr = r.props > 0 ? `, props=${r.props}` : ''
        console.log(`  reactCog=${String(r.reactCognitive).padStart(3)} (raw=${String(fn.cognitive).padStart(3)}, hooks=${String(r.hooks).padStart(2)}${propsStr})  ${loc}  ${fn.name}`)
    }
}

function printExpandedHotFunctions(items: readonly FunctionComplexity[], cap?: number, includeFile: boolean = true) {
    if (items.length === 0) return
    const shown = cap && items.length > cap ? items.slice(0, cap) : items
    const suffix = cap && items.length > cap ? ` (top ${shown.length} of ${items.length}; \`--rule expanded\` for all)` : ''
    console.log(`\nExpanded Cognitive via Single-Use Helpers${suffix}:`)
    for (const fn of shown) {
        const loc = includeFile ? `${fn.file}:${fn.line}` : `:${fn.line}`
        const below = fn.cognitive <= COGNITIVE_LIMIT ? ' [raw<=45]' : ''
        console.log(`  raw=${String(fn.cognitive).padStart(3)} -> expanded=${String(fn.expandedCognitive).padStart(3)}${below}  ${loc}  ${fn.name}${formatExpandedTag(fn, 3, false)}`)
    }
}

function printLogicClones(groups: readonly CloneGroup[], cap?: number, focusFile?: string) {
    if (groups.length === 0) return
    const shown = cap && groups.length > cap ? groups.slice(0, cap) : groups
    const suffix = cap && groups.length > cap ? ` (top ${shown.length} of ${groups.length}; \`--rule dupes\` for all)` : ''
    const title = focusFile ? 'Logic Clones Involving This File' : 'Logic Clones (mild token match)'
    console.log(`\n${title}${suffix}:`)
    for (const g of shown) {
        const tag = g.crossFile ? 'cross' : 'intra'
        const ordered = focusFile
            ? [...g.instances].sort((a, b) => Number(a.file !== focusFile) - Number(b.file !== focusFile))
            : g.instances
        const locs = ordered.slice(0, 4).map(i => `${i.file}:${i.startLine}-${i.endLine}`).join(' <-> ')
        const more = ordered.length > 4 ? ` (+${ordered.length - 4})` : ''
        console.log(`  [${String(g.lines).padStart(2)}L x${g.instances.length}, ${String(g.tokens).padStart(3)}tok, ${tag}] ${locs}${more}`)
    }
}

function printHiddenCoChanges(pairs: readonly CoChangePair[], cap?: number, focusFile?: string) {
    if (pairs.length === 0) return
    const shown = cap && pairs.length > cap ? pairs.slice(0, cap) : pairs
    const suffix = cap && pairs.length > cap ? ` (top ${shown.length} of ${pairs.length}; \`--rule cochange\` for all)` : ''
    const title = focusFile
        ? 'Hidden Co-Change Coupling (no static import)'
        : 'Hidden Co-Change Coupling (no static import)'
    console.log(`\n${title}${suffix}:`)
    for (const p of shown) {
        const pct = `${Math.round(p.degree * 100)}%`.padStart(4)
        if (focusFile) {
            const peer = p.fileA === focusFile ? p.fileB : p.fileA
            console.log(`  ${pct} (${p.sharedRevisions}/${p.revisionsA},${p.revisionsB} commits)  <->  ${peer}`)
        }
        else {
            console.log(`  ${pct} (${p.sharedRevisions}/${p.revisionsA},${p.revisionsB})  ${p.fileA}  <->  ${p.fileB}`)
        }
    }
}

function renderBudgetTree(nodes: readonly DirTreeNode[], indent: string = '') {
    for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i]
        const isLast = i === nodes.length - 1
        const branch = isLast ? '└── ' : '├── '
        const nextIndent = indent + (isLast ? '    ' : '│   ')
        const star = node.isHub ? '★ ' : ''
        const foldedHint = node.collapsed ? ` (${node.fileCount}f)` : ''
        const label = `${star}${node.name}${foldedHint}`
        const badges = formatMetricsBadges(node.metrics)
        const padWidth = Math.max(2, 34 - indent.length - label.length)
        console.log(`${indent}${branch}${label}${' '.repeat(padWidth)}[${badges}]`)
        if (node.children.length > 0) {
            renderBudgetTree(node.children, nextIndent)
        }
    }
}

function formatHubRules(rules: readonly string[], compact: boolean): string {
    if (!compact || rules.length <= 4) return rules.join(', ')
    const grouped = new Map<string, { first: string, count: number }>()
    for (const r of rules) {
        const paren = r.indexOf('(')
        const base = paren > 0 ? r.slice(0, paren) : r
        const prev = grouped.get(base)
        if (prev) prev.count++
        else grouped.set(base, { first: r, count: 1 })
    }
    const tags = [...grouped.entries()].map(([base, info]) =>
        info.count > 1 ? `${base}×${info.count}` : info.first,
    )
    if (tags.length <= 4) return tags.join(', ')
    return `${tags.slice(0, 4).join(', ')}, +${tags.length - 4} more`
}

function printHubs(hubs: readonly RootCauseHub[], limit?: number, compact: boolean = false) {
    if (hubs.length === 0) return
    const shown = limit && hubs.length > limit ? hubs.slice(0, limit) : hubs
    const suffix = limit && hubs.length > limit ? ` (top ${shown.length} of ${hubs.length}; \`--all\` for all)` : ''
    console.log(`\nRoot-Cause Leverage Hubs${suffix}:`)
    const seenHints = new Set<string>()
    for (const h of shown) {
        const churnTag = h.commits !== undefined ? ` | ${String(h.commits).padStart(3)}c` : ''
        const rulesStr = formatHubRules(h.rules, compact)
        console.log(`  [${String(h.impactCount).padStart(2)} pts | ${h.role.padEnd(6)}${churnTag}] ${h.file}  (${rulesStr})`)
        if (h.sampleCallers.length > 0) {
            const maxCallers = compact ? 4 : 8
            const callers = h.sampleCallers.length > maxCallers
                ? `${h.sampleCallers.slice(0, maxCallers).join(', ')} (+${h.sampleCallers.length - maxCallers} more)`
                : h.sampleCallers.join(', ')
            console.log(`      Callers: ${callers}`)
        }
        if (!compact || (!h.hint.startsWith('Source of ') && !seenHints.has(h.hint))) {
            seenHints.add(h.hint)
            console.log(`      Design:  ${h.hint}`)
        }
    }
}

interface FileCyclePrintOpts {
    maxCycles?: number
    maxEdgesPerCycle?: number
    cmd?: string
}

function printFileCycles(cycles: readonly CycleWithEdges[], opts?: FileCyclePrintOpts) {
    if (cycles.length === 0) return
    const maxCycles = opts?.maxCycles
    const maxEdges = opts?.maxEdgesPerCycle
    const shown = maxCycles && cycles.length > maxCycles ? cycles.slice(0, maxCycles) : cycles
    console.log(`\nFile Cycles (${cycles.length}):`)
    for (const c of shown) {
        const chain = maxCycles && c.files.length > 5
            ? `${c.files.slice(0, 4).join(' <-> ')} <-> … (+${c.files.length - 4} files)`
            : c.files.join(' <-> ')
        console.log(`  - [${c.kind}] ${chain}`)
        const edges = maxEdges && c.edges.length > maxEdges ? c.edges.slice(0, maxEdges) : c.edges
        for (const e of edges) {
            console.log(`      ${e.from}:${e.line} -> ${e.to} [${e.kind}]`)
        }
        if (maxEdges && c.edges.length > maxEdges) {
            console.log(`      ... (+${c.edges.length - maxEdges} more edges)`)
        }
    }
    if (maxCycles && cycles.length > maxCycles) {
        const cmd = opts?.cmd ?? 'archray'
        console.log(`  ... (+${cycles.length - maxCycles} more cycles; run \`${cmd} --rule cycle\`)`)
    }
}

function printOptimalSccCut(report: ArchReport, cycle: SymbolCycleInfo) {
    const cut = computeInternalSccMinCut(report, cycle)
    if (!cut) return
    const outcome = cut.afterMaxScc === 0
        ? '0 (acyclic!)'
        : `max ${cut.afterMaxScc} (frees ${cut.freedNodes}/${cut.beforeSize} nodes)`
    const edgePreview = cut.edges.length > 6
        ? `${cut.edges.slice(0, 6).join(', ')}, +${cut.edges.length - 6}`
        : cut.edges.join(', ')
    if (cut.kind === 'single-edge') {
        console.log(`    Optimal Cut: break 1 edge [${edgePreview}] => SCC ${cut.beforeSize} -> ${outcome}`)
    }
    else {
        console.log(`    Optimal Cut: invert ${cut.symbol}'s ${cut.cutCount} outgoing edge(s) [${edgePreview}] => SCC ${cut.beforeSize} -> ${outcome}`)
    }
}

function printTestImpact(tests?: TestImpact) {
    if (!tests || (tests.direct.length === 0 && tests.transitive.length === 0)) return
    const primary = tests.direct.length > 0 ? tests.direct : tests.transitive
    const cmdFiles = primary.slice(0, 6).join(' ')
    const extra = primary.length > 6 ? ` (+${primary.length - 6} more)` : ''
    const label = tests.direct.length > 0
        ? `direct: ${tests.direct.length}${tests.transitive.length > 0 ? `, 1-hop: ${tests.transitive.length}` : ''}`
        : `1-hop: ${tests.transitive.length}`
    console.log(`\nVerify Tests (${label}): \`bunx vitest run ${cmdFiles}\`${extra}`)
}

function printInternalAnatomy(file: string, anatomy: readonly InternalSymbolDetail[], limit?: number, cmd: string = 'archray') {
    const shown = limit && anatomy.length > limit ? anatomy.slice(0, limit) : anatomy
    for (const sym of shown) {
        const tag = sym.mutable ? `${sym.kind}:mut` : sym.kind
        const targets = sym.outTargets.length > 0 ? ` -> ${sym.outTargets.join(', ')}` : ''
        console.log(`      ${sym.name.padEnd(24)} [${tag.padEnd(9)} :${String(sym.line).padStart(4)}] deg=${String(sym.degree).padStart(2)} (in=${sym.inCount}, out=${sym.outCount})${targets}`)
    }
    if (limit && anatomy.length > limit) {
        console.log(`      ... (+${anatomy.length - limit} more symbols; run \`${cmd} ${file}\` for full SCC graph)`)
    }
}

function printModuleCycle(c: ModuleCycleInfo, detailed: boolean) {
    const nature = c.hasRealFunctionCycle ? 'REAL function cycle' : '0 function cycles (pure placement)'
    console.log(`  - [${c.modules.length} modules, ${c.edgeCount} cross-edges, ${nature}]`)
    console.log(`    Modules: ${c.modules.join(', ')}`)
    if (detailed || c.pairs.length <= 7) {
        console.log(`    Inter-module edges (${c.pairs.length} directed pairs):`)
        for (const p of c.pairs) {
            const flag = p.illegal ? ' [ILLEGAL]' : ''
            const sample = p.edges.slice(0, detailed ? p.edges.length : 1).map(e => `${e.from}:${e.line}->${e.to}`).join('; ')
            const more = !detailed && p.edges.length > 1 ? ` (+${p.edges.length - 1})` : ''
            console.log(`      ${p.fromModule} -> ${p.toModule} (${p.count})${flag}: ${sample}${more}`)
        }
    }
    else {
        const shown = c.pairs.slice(0, 4)
        console.log(`    Top inter-module edges (${shown.length}/${c.pairs.length} pairs; \`--rule moduleCycle\` for all):`)
        for (const p of shown) {
            const flag = p.illegal ? ' [ILLEGAL]' : ''
            const e = p.edges[0]
            const more = p.edges.length > 1 ? ` (+${p.edges.length - 1})` : ''
            console.log(`      ${p.fromModule} -> ${p.toModule} (${p.count})${flag}: ${e.from}:${e.line}->${e.to}${more}`)
        }
    }
}

function printContainerDetail(c: ContainerCohesion, compact: boolean = false) {
    console.log(`  LCOM4=${c.lcom4}  ${c.kind} ${c.file}:${c.line}::${c.name} (${c.fields}f/${c.methods}m)`)
    const maxClusters = compact ? 4 : c.clusters.length
    const shown = c.clusters.slice(0, maxClusters)
    const fmtList = (items: readonly string[], max: number) =>
        compact && items.length > max ? `${items.slice(0, max).join(', ')}, +${items.length - max}` : items.join(', ')
    for (let i = 0; i < shown.length; i++) {
        const cl = shown[i]
        if (i === 0 && cl.methods.length > 15) {
            console.log(`    cluster 1 (dominant): ${cl.fields.length} fields, ${cl.methods.length} methods`)
        }
        else {
            const fStr = cl.fields.length > 0 ? `fields=[${fmtList(cl.fields, 6)}] ` : ''
            console.log(`    cluster ${i + 1} (isolated): ${fStr}methods=[${fmtList(cl.methods, 6)}]`)
        }
    }
    if (c.clusters.length > maxClusters) {
        console.log(`    ... (+${c.clusters.length - maxClusters} more clusters)`)
    }
}

function printExportSplitDetail(e: ExportCallerCluster, includeCallers: boolean) {
    console.log(`  ${e.clusterCount} clusters  ${e.file}`)
    for (let i = 0; i < e.clusters.length; i++) {
        const cl = e.clusters[i]
        const callers = includeCallers ? `  <- [${cl.callers.join(', ')}]` : `  (${cl.callers.length} caller${cl.callers.length === 1 ? '' : 's'})`
        console.log(`    cluster ${i + 1}: {${cl.exports.join(', ')}}${callers}`)
    }
}

function groupByTarget(items: readonly Violation[]): [string, Violation[]][] {
    const map = new Map<string, Violation[]>()
    for (const v of items) {
        const list = map.get(v.to) ?? []
        list.push(v)
        map.set(v.to, list)
    }
    return [...map.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
}

function groupBySource(items: readonly Violation[]): [string, Violation[]][] {
    const map = new Map<string, Violation[]>()
    for (const v of items) {
        const list = map.get(v.from) ?? []
        list.push(v)
        map.set(v.from, list)
    }
    return [...map.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
}

function printStoreInsight(si: StoreStateInsight) {
    console.log(`\nStore State X-Ray: ${si.name} (${si.totalFields} reactive fields, ${si.totalMethods} methods — plainStore/createStore):`)
    if (si.bridgeMethods.length > 0) {
        const bridges = si.bridgeMethods.map(b => `${b.name}(${b.fieldCount}f)`).join(', ')
        console.log(`  Bridge methods (>=8 fields, excluded from cluster split): ${bridges}`)
    }
    if (si.clusters.length > 0) {
        console.log(`  Emergent sub-domains (${si.clusters.length} clusters after removing bridge methods):`)
        const shown = si.clusters.slice(0, 12)
        for (let i = 0; i < shown.length; i++) {
            const cl = shown[i]
            const fieldsStr = cl.fields.length > 8
                ? `${cl.fields.slice(0, 8).join(', ')}, +${cl.fields.length - 8}f`
                : cl.fields.join(', ')
            const methodsStr = cl.methods.length > 6
                ? `${cl.methods.slice(0, 6).join(', ')}, +${cl.methods.length - 6}m`
                : cl.methods.join(', ')
            console.log(`    domain ${String(i + 1).padStart(2)} (${cl.fields.length}f/${cl.methods.length}m): fields=[${fieldsStr}] | methods=[${methodsStr}]`)
        }
        if (si.clusters.length > shown.length) {
            console.log(`    ... (+${si.clusters.length - shown.length} smaller clusters)`)
        }
    }
    if (si.hotFields.length > 0) {
        console.log(`  Hot reactive fields (>=4 writers, top ${si.hotFields.length}):`)
        for (const hf of si.hotFields.slice(0, 8)) {
            console.log(`    ${String(hf.writers.length).padStart(2)}w/${String(hf.readers.length).padStart(2)}r  ${si.name}.${hf.field}  writers: ${formatAccessSites(hf.writers, 6)}`)
        }
    }
}

function printMultiWriterItem(mw: SharedStateWriters, verbose: boolean) {
    const label = mw.container ? `${mw.container}.${mw.stateName}` : mw.stateName
    const wSites = mw.writerSites && mw.writerSites.length > 0
        ? formatAccessSites(mw.writerSites, verbose ? 12 : 6)
        : mw.writers.join(', ')
    if (verbose) {
        console.log(`  ${String(mw.writers.length).padStart(2)}w [${mw.scope.padEnd(6)}] :${mw.line}  ${label}`)
        console.log(`      writers: ${wSites}`)
        if (mw.readers && mw.readers.length > 0) {
            console.log(`      readers (${mw.readers.length}): ${formatAccessSites(mw.readers, 10)}`)
        }
    }
    else {
        const rTag = mw.readers && mw.readers.length > 0 ? ` | ${mw.readers.length}r` : ''
        console.log(`  ${String(mw.writers.length).padStart(2)}w${rTag} [${mw.scope.padEnd(6)}] ${mw.file}:${mw.line}  ${label}  (${wSites})`)
    }
}

function formatViolationSymTag(report: ArchReport | undefined, v: Violation, maxSyms: number, prefix: string): string {
    if (!report) return ''
    const syms = extractFilePairSymbols(report, v.from, v.to)
    if (syms.length === 0) return ''
    return `${prefix}${syms.slice(0, maxSyms).join(', ')}${prefix === '(' ? ')' : ''}`
}

function printCompactViolationGroups(groups: readonly [string, Violation[]][], report?: ArchReport) {
    const maxGroups = 12
    for (const [key, list] of groups.slice(0, maxGroups)) {
        const sample = list.slice(0, 2).map(v => `${v.from}:${v.line}${formatViolationSymTag(report, v, 2, '(')}`).join(', ')
        const more = list.length > 2 ? ` +${list.length - 2}` : ''
        console.log(`  ${String(list.length).padStart(3)}  <- ${key}  [${sample}${more}]`)
    }
    if (groups.length > maxGroups) {
        console.log(`  ... (+${groups.length - maxGroups} more targets; zoom into a subdir for exact lines)`)
    }
}

function printGroupedViolations(
    title: string,
    items: readonly Violation[],
    by: 'target' | 'source',
    report?: ArchReport,
    compactSummary: boolean = false,
) {
    if (items.length === 0) return
    console.log(`\n${title} (${items.length}):`)
    const groups = by === 'target' ? groupByTarget(items) : groupBySource(items)

    if (compactSummary && items.length > 18) {
        printCompactViolationGroups(groups, report)
        return
    }

    for (const [key, list] of groups) {
        const header = by === 'target' ? `  <- ${key} (${list.length})` : `  -> from ${key} (${list.length})`
        console.log(header)
        for (const v of list) {
            const symTag = formatViolationSymTag(report, v, 3, '  fn: ')
            const loc = by === 'target' ? `${v.from}:${v.line}` : `:${v.line} -> ${v.to}`
            console.log(`     ${loc} [${v.rule}/${v.kind}]${symTag}`)
        }
    }
}

function printDeadByFile(exportsList: readonly DeadItem[], typesList: readonly DeadItem[], fileLimit?: number, cmd: string = 'archray') {
    if (exportsList.length === 0 && typesList.length === 0) return
    const byFile = new Map<string, string[]>()
    for (const e of [...exportsList, ...typesList]) {
        const list = byFile.get(e.file) ?? []
        list.push(e.name)
        byFile.set(e.file, list)
    }
    const entries = [...byFile.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
    const shown = fileLimit && entries.length > fileLimit ? entries.slice(0, fileLimit) : entries
    console.log(`  Unused exports (${exportsList.length}) & types (${typesList.length}) across ${entries.length} files:`)
    for (const [f, names] of shown) {
        console.log(`    ${String(names.length).padStart(3)}  ${f}: ${names.join(', ')}`)
    }
    if (fileLimit && entries.length > fileLimit) {
        console.log(`    ... (+${entries.length - fileLimit} more files; drill into a subdir or run \`${cmd} --rule dead\`)`)
    }
}

// ============================================================================
// L0: Satellite Overview (default `bun run arch`, budget-expanded & never truncated)
// ============================================================================
const PLATFORM_HYGIENE_RANK: Readonly<Record<string, number>> = {
    'unsafe-basename-join': 1,
    'hardcoded-secret-fallback': 2,
    'unvalidated-open-external': 3,
    'non-ascii-header-json': 4,
    'unguarded-webcontents-send': 5,
    'unsafe-shell-spawn': 6,
    'unguarded-stdin-write': 7,
    'forbidden-global': 8,
    'forbidden-call': 9,
    'windows-env-path-spread': 10,
    'unsafe-home-path': 11,
    'posix-tmp-hardcode': 12,
    'empty-catch': 13,
    'sentinel-catch': 14,
    'unreasoned-interval': 15,
}

const IO_RESILIENCE_RANK: Readonly<Record<string, number>> = {
    'unguarded-stream': 1,
    'post-listen-dropped-error': 2,
    'unguarded-ws-send': 3,
    'boundary-unchecked-parse': 4,
    'utf8-chunk-split': 5,
    'unbounded-stream-buffer': 6,
    'non-atomic-json-write': 7,
    'spawn-without-error-handler': 8,
    'fetch-without-timeout': 9,
    'non-unique-atomic-tmp': 10,
    'unbounded-module-cache': 11,
}

const LIFECYCLE_LEAK_RANK: Readonly<Record<string, number>> = {
    'poisoned-inflight-gate': 1,
    'poisoned-bool-lock': 2,
    'poisoned-promise-map': 3,
    'unisolated-fanout': 4,
    'uncleaned-resource': 5,
    'floating-then': 6,
}

const DEAD_CONTRACT_RANK: Readonly<Record<string, number>> = {
    'dead-server-endpoint': 1,
    'orphan-contract-endpoint': 2,
    'dead-client-endpoint': 3,
}

const ASYNC_RACE_RANK: Readonly<Record<string, number>> = {
    'stale-write-after-await': 1,
    'wall-clock-race': 2,
    'unserialized-async-mutator': 3,
}

const TEST_HYGIENE_RANK: Readonly<Record<string, number>> = {
    'test-git-no-identity': 1,
    'test-utc-local-date': 2,
    'test-fixed-sleep': 3,
    'test-rm-no-retry': 4,
}

function printCappedLines(title: string, lines: readonly string[], ruleName: string, cmd: string, cap: number = 5) {
    if (lines.length === 0) return
    console.log(`\n${title} (${lines.length}):`)
    for (const line of lines.slice(0, cap)) console.log(`  ${line}`)
    if (lines.length > cap) {
        console.log(`  ... (+${lines.length - cap} more; run \`${cmd} --rule ${ruleName}\`)`)
    }
}

function printGlobalRuntimeOverview(report: ArchReport, cmd: string, cap: number = 5) {
    // 1. Platform Hygiene
    if (report.platformHygiene.findings.length > 0) {
        const sorted = [...report.platformHygiene.findings].sort((a, b) =>
            (PLATFORM_HYGIENE_RANK[a.kind] ?? 99) - (PLATFORM_HYGIENE_RANK[b.kind] ?? 99)
            || a.file.localeCompare(b.file)
            || a.line - b.line,
        )
        printCappedLines(
            'Platform Hygiene',
            sorted.map(f => `[${f.kind}] ${f.file}:${f.line}  ${f.symbol} — ${compactDetail(f.detail)}`),
            'platformHygiene',
            cmd,
            cap,
        )
    }

    // 2. I/O Resilience (errors only)
    const ioErrors = report.ioResilience.findings
        .filter(f => f.severity === 'error')
        .sort((a, b) =>
            (IO_RESILIENCE_RANK[a.kind] ?? 99) - (IO_RESILIENCE_RANK[b.kind] ?? 99)
            || a.file.localeCompare(b.file)
            || a.line - b.line,
        )
    if (ioErrors.length > 0) {
        printCappedLines(
            'I/O Resilience',
            ioErrors.map(f => `[${f.kind}] ${f.file}:${f.line}  ${f.symbol} — ${compactDetail(f.detail)}`),
            'ioResilience',
            cmd,
            cap,
        )
    }

    // 3. Lifecycle & Teardown Leaks
    if (report.lifecycleLeak.findings.length > 0) {
        const sorted = [...report.lifecycleLeak.findings].sort((a, b) =>
            (LIFECYCLE_LEAK_RANK[a.kind] ?? 99) - (LIFECYCLE_LEAK_RANK[b.kind] ?? 99)
            || a.file.localeCompare(b.file)
            || a.line - b.line,
        )
        printCappedLines(
            'Lifecycle & Teardown Leaks',
            sorted.map(f => `[${f.kind}] ${f.file}:${f.line}  ${f.owner}.${f.resource} — ${compactDetail(f.detail)}`),
            'lifecycleLeak',
            cmd,
            cap,
        )
    }

    // 4. Boot-Graph Leaks
    const bootLines: string[] = [
        ...report.bootLeak.vendorLeaks.map(v =>
            `[${v.kind}] ${v.culpritFile}:${v.line}  ${v.vendor} (${compactChain(v.chain)})`,
        ),
        ...report.bootLeak.lazyBarrelLeaks.map(l =>
            `[lazy-barrel-static-leak] ${l.barrelFile}:${l.line}  -> ${l.targetFile} (${l.subtreeFileCount} files)`,
        ),
        ...report.bootLeak.startupWaterfalls.map(w =>
            `[${w.kind}] ${w.file}:${w.line}  ${compactDetail(w.detail)}`,
        ),
    ]
    if (bootLines.length > 0) {
        printCappedLines('Boot-Graph Leaks', bootLines, 'bootLeak', cmd, cap)
    }

    // 5. Reactive Topology Storms
    const reactiveLines: string[] = [
        ...report.reactiveStorm.broadcastInList.map(b =>
            `[broadcast-in-list] ${b.file}:${b.line}  ${b.component} calls ${b.hookName}()`,
        ),
        ...[...report.reactiveStorm.unbatchedWrites]
            .sort((a, b) => b.amplification - a.amplification || a.file.localeCompare(b.file) || a.line - b.line)
            .map(u => {
                const subTag = u.subscriberCount > 0 ? `${u.writeCount}w x ${u.subscriberCount} subs` : `${u.writeCount}w unbatched`
                return `[unbatched-multi-write] ${u.file}:${u.line}  ${u.container}.${u.method}() (${subTag})`
            }),
        ...report.reactiveStorm.selectorCollectionLeaks.map(s =>
            `[selector-collection-alloc] ${s.file}:${s.line}  ${s.component} (${s.hookName}) — ${compactDetail(s.detail)}`,
        ),
    ]
    if (reactiveLines.length > 0) {
        printCappedLines('Reactive Topology Storms', reactiveLines, 'reactiveStorm', cmd, cap)
    }

    // 6. Dead Contract Endpoints
    if (report.contracts.deadEndpoints.length > 0) {
        const sorted = [...report.contracts.deadEndpoints].sort((a, b) =>
            (DEAD_CONTRACT_RANK[a.kind] ?? 99) - (DEAD_CONTRACT_RANK[b.kind] ?? 99)
            || a.contractFile.localeCompare(b.contractFile)
            || a.line - b.line,
        )
        printCappedLines(
            'Dead Contract Endpoints',
            sorted.map(d => `[${d.kind}] ${d.contractFile}:${d.line}  ${d.contractName}.${d.endpoint} (${d.endpointKind} -> ${d.channelRef})`),
            'contracts',
            cmd,
            cap,
        )
    }

    // 7. Async Race Conditions (errors only)
    const asyncErrors = report.asyncRace.findings
        .filter(f => f.severity === 'error')
        .sort((a, b) =>
            (ASYNC_RACE_RANK[a.kind] ?? 99) - (ASYNC_RACE_RANK[b.kind] ?? 99)
            || a.file.localeCompare(b.file)
            || a.line - b.line,
        )
    if (asyncErrors.length > 0) {
        printCappedLines(
            'Async Race Conditions',
            asyncErrors.map(f => `[${f.kind}] ${f.file}:${f.line}  ${f.owner}.${f.method}() -> ${f.mutatedField}`),
            'asyncRace',
            cmd,
            cap,
        )
    }

    // 8. KeepAlive Hidden-View Leaks (errors only)
    const keepAliveErrors = report.keepAliveLeak.findings
        .filter(f => f.severity === 'error')
        .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    if (keepAliveErrors.length > 0) {
        printCappedLines(
            'KeepAlive Hidden-View Leaks',
            keepAliveErrors.map(f => `[${f.resource}] ${f.file}:${f.line}  ${f.component} (${f.keepAliveChain.join(' -> ')})`),
            'keepAliveLeak',
            cmd,
            cap,
        )
    }

    // 9. Test & CI Hygiene (errors only)
    const testHygieneErrors = report.testHygiene.findings
        .filter(f => f.severity === 'error')
        .sort((a, b) =>
            (TEST_HYGIENE_RANK[a.kind] ?? 99) - (TEST_HYGIENE_RANK[b.kind] ?? 99)
            || a.file.localeCompare(b.file)
            || a.line - b.line,
        )
    if (testHygieneErrors.length > 0) {
        printCappedLines(
            'Test & CI Hygiene',
            testHygieneErrors.map(f => `[${f.kind}] ${f.file}:${f.line}  ${compactDetail(f.detail)}`),
            'testHygiene',
            cmd,
            cap,
        )
    }

    // 10. POI Semantic State Checks (errors only in L0; warns/masked via --rule poiSemantic or --gates)
    const poiErrors = report.poiSemantic.findings
        .filter(f => f.severity === 'error')
        .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
    if (poiErrors.length > 0) {
        printCappedLines(
            'POI Semantic State Defects',
            poiErrors.map(f => `[${f.kind}] ${f.file}:${f.line}  ${f.container}.${f.symbol} — ${compactDetail(f.detail)}`),
            'poiSemantic',
            cmd,
            cap,
        )
    }

    // 11. Unused @archray-ignore directives
    if (report.scars.unusedIgnores.length > 0) {
        printCappedLines(
            'Unused @archray-ignore Directives',
            report.scars.unusedIgnores.map(u => `[unused-archray-ignore] ${u.file}:${u.line}  ${u.snippet}`),
            'scars',
            cmd,
            cap,
        )
    }
}

export interface OverviewReportOptions {
    verbose?: boolean
    radar?: boolean
}

function printOverviewCyclesAndContainers(report: ArchReport, cmd: string) {
    const fileCycles: CycleWithEdges[] = [
        ...report.staticFileCycles.map(files => ({ kind: 'static' as const, files, edges: extractCycleEdges(report, files) })),
        ...report.dynamicFileCycles.map(files => ({ kind: 'dynamic' as const, files, edges: extractCycleEdges(report, files) })),
    ]
    printFileCycles(fileCycles, { maxCycles: 3, maxEdgesPerCycle: 6, cmd })

    if (report.crossFileSymbolCycles.length > 0) {
        const cap = 3
        console.log(`\nCross-File Function Cycles (${report.crossFileSymbolCycles.length}):`)
        for (const c of report.crossFileSymbolCycles.slice(0, cap)) {
            const symList = c.symbols.length > 6
                ? `${c.symbols.slice(0, 6).join(' <-> ')} (+${c.symbols.length - 6} more)`
                : c.symbols.join(' <-> ')
            console.log(`  - [${c.symbols.length} symbols] ${symList}`)
        }
        if (report.crossFileSymbolCycles.length > cap) {
            console.log(`  ... (+${report.crossFileSymbolCycles.length - cap} more cycles; run \`${cmd} --rule symbolCycle\`)`)
        }
    }

    if (report.internalSymbolCycles.length > 0) {
        const cap = 4
        const sorted = [...report.internalSymbolCycles].sort((a, b) =>
            b.symbols.length - a.symbols.length || (a.file ?? '').localeCompare(b.file ?? ''),
        )
        console.log(`\nInternal Symbol Hairballs (${sorted.length}, top glue symbols):`)
        for (const c of sorted.slice(0, cap)) {
            console.log(`  - ${c.file} (${c.symbols.length} symbols in SCC):`)
            printOptimalSccCut(report, c)
            printInternalAnatomy(c.file!, extractInternalCycleAnatomy(report, c), 3, cmd)
        }
        if (sorted.length > cap) {
            console.log(`  ... (+${sorted.length - cap} more hairballs; run \`${cmd} --rule internalCycle\`)`)
        }
    }

    if (report.moduleCycles.length > 0) {
        console.log(`\nModule Cycles (${report.moduleCycles.length} SCCs, ${report.summary.moduleCycleNodes} modules):`)
        for (const c of report.moduleCycles) printModuleCycle(c, false)
    }

    if (report.splitContainers.length > 0) {
        const cap = 4
        const sorted = [...report.splitContainers].sort((a, b) =>
            b.lcom4 - a.lcom4 || a.file.localeCompare(b.file) || a.line - b.line,
        )
        console.log(`\nLow-Cohesion Classes/Stores (LCOM4 > ${CONTAINER_LCOM4_LIMIT}, ${sorted.length}):`)
        for (const c of sorted.slice(0, cap)) printContainerDetail(c, true)
        if (sorted.length > cap) {
            console.log(`  ... (+${sorted.length - cap} more; run \`${cmd} --rule containerSplit\`)`)
        }
    }
}

function printOverviewImmediateDead(report: ArchReport, cmd: string) {
    if (report.dead.unusedFiles.length === 0 && report.dead.unusedDeps.length === 0) return
    console.log(`\nImmediate Dead Files (${report.dead.unusedFiles.length}) & Deps (${report.dead.unusedDeps.length}):`)
    for (const f of report.dead.unusedFiles.slice(0, 6)) console.log(`  - unused file: ${f}`)
    if (report.dead.unusedFiles.length > 6) {
        console.log(`  - ... (+${report.dead.unusedFiles.length - 6} more unused files; run \`${cmd} --rule dead\`)`)
    }
    for (const d of report.dead.unusedDeps) console.log(`  - unused dep:  ${d.name} (${d.file}${d.line ? `:${d.line}` : ''})`)
}

export function printOverviewReport(
    report: ArchReport,
    elapsedMs: number,
    delta?: DeltaReceipt | null,
    opts?: OverviewReportOptions,
) {
    const verbose = opts?.verbose ?? false
    const radar = opts?.radar ?? false
    const cmd = report.config.commandName
    if (verbose) {
        printContract(report.config)
        printSummaryTable(report, elapsedMs)
    }
    else {
        printCompactSummary(report, elapsedMs)
    }
    printDelta(delta)
    if (radar) printDiagnosticRadar(report)

    const hubs = computeRootCauseHubs(report)
    const hubFiles = new Set(hubs.slice(0, 12).map(h => h.file))
    const tree = expandDirTreeByBudget(report, '', { maxLines: 28, maxChildrenPerDir: 6, hubFiles })
    if (tree.length > 0) {
        console.log(`\nDirectory Health Tree (budget-expanded; ★ = root-cause hub; zoom: \`${cmd} <dir|file>\`):`)
        renderBudgetTree(tree)
    }

    printOverviewCyclesAndContainers(report, cmd)
    printReactGraphFindings(
        report.reactGraph.componentSplits,
        report.reactGraph.effectCycles,
        report.reactGraph.derivedStateEffects,
        report.reactGraph.stateMultiWriters,
        report.reactGraph.wideSubscriptions,
        true,
        4,
    )
    printFrontendFindings(
        report.frontend.renderBugs,
        report.frontend.memoLeaks,
        report.frontend.effectHazards,
        report.frontend.perfBugs,
        true,
        4,
        true,
    )
    printGlobalRuntimeOverview(report, cmd, 5)
    printOverviewImmediateDead(report, cmd)
    printHubs(hubs, 8, true)

    if (radar) {
        // Compact advisory previews (top leverage signals outside strict gate)
        const reactOnly = report.reactHotComponents.filter(f => f.cognitive <= COGNITIVE_LIMIT)
        printReactHotComponents(reactOnly.length > 0 ? reactOnly : report.reactHotComponents, 4, true)
        printExpandedHotFunctions(report.expandedHotFunctions, 4, true)
        printLogicClones(report.dupes.groups.filter(g => g.crossFile), 4)
    }

    console.log(`\nNext: \`${cmd} <dir|file|file:line>\` | \`--rule <name>\` | \`--radar\` | \`--verbose\` | \`--all\``)
}

// ============================================================================
// L1: Directory / Module Zoom (`bun run arch <dir>`)
// ============================================================================
function printDirCyclesSection(report: ArchReport, view: ScopedView, dirLabel: string, isCoarseDir: boolean) {
    printFileCycles(view.fileCycles)

    if (view.crossFileSymbolCycles.length > 0) {
        console.log(`\nCross-File Function Cycles (${view.crossFileSymbolCycles.length}):`)
        for (const c of view.crossFileSymbolCycles) console.log(`  - [${c.symbols.length}] ${c.symbols.join(' <-> ')}`)
    }

    if (view.internalSymbolCycles.length > 0) {
        console.log(`\nInternal Symbol Hairballs (${view.internalSymbolCycles.length}):`)
        for (const { cycle, anatomy } of view.internalSymbolCycles) {
            console.log(`  - ${cycle.file} (${cycle.symbols.length} symbols):`)
            printOptimalSccCut(report, cycle)
            printInternalAnatomy(cycle.file!, anatomy, isCoarseDir ? 5 : undefined, report.config.commandName)
        }
    }

    if (view.moduleCycles.length > 0) {
        console.log(`\nModule Cycles Involving ${dirLabel}/ (${view.moduleCycles.length}):`)
        for (const mc of view.moduleCycles) printModuleCycle(mc, false)
    }
}

function printDirStateAndContainersSection(view: ScopedView, isCoarseDir: boolean, hasSubdirs: boolean) {
    if (view.multiWriters.length > 0) {
        const cap = isCoarseDir ? 8 : view.multiWriters.length
        console.log(`\nMulti-Writer Mutable State (${view.multiWriters.length}):`)
        for (const mw of view.multiWriters.slice(0, cap)) printMultiWriterItem(mw, false)
        if (view.multiWriters.length > cap) {
            console.log(`  ... (+${view.multiWriters.length - cap} more; zoom into subdir/file for writer/reader lines)`)
        }
    }

    if (view.splitContainers.length > 0) {
        console.log(`\nLow-Cohesion Classes/Stores (${view.splitContainers.length}):`)
        for (const c of view.splitContainers) printContainerDetail(c)
    }

    if (view.splitExports.length > 0) {
        console.log(`\nMulti-API Disjoint Export Files (${view.splitExports.length}):`)
        for (const e of view.splitExports) printExportSplitDetail(e, !hasSubdirs)
    }
}

function printDirBudgetSection(view: ScopedView, isCoarseDir: boolean) {
    if (view.fanOut.length > 0) {
        const cap = isCoarseDir ? 8 : view.fanOut.length
        console.log(`\nFan-Out Over Budget (${view.fanOut.length}):`)
        for (const f of view.fanOut.slice(0, cap)) console.log(`  ${String(f.count).padStart(3)}/${f.limit}  ${f.file}`)
        if (view.fanOut.length > cap) console.log(`  ... (+${view.fanOut.length - cap} more; zoom deeper)`)
    }

    if (view.hotFunctions.length > 0) {
        const cap = isCoarseDir ? 8 : view.hotFunctions.length
        console.log(`\nCognitive Complexity > ${COGNITIVE_LIMIT} (${view.hotFunctions.length}):`)
        for (const fn of view.hotFunctions.slice(0, cap)) {
            const hot = isCoarseDir ? '' : formatHotLines(fn, 3)
            const exp = formatExpandedTag(fn, 2)
            console.log(`  cog=${String(fn.cognitive).padStart(3)} (cc=${String(fn.cyclomatic).padStart(3)})  ${fn.file}:${fn.line}  ${fn.name}${hot}${exp}`)
        }
        if (view.hotFunctions.length > cap) console.log(`  ... (+${view.hotFunctions.length - cap} more; zoom deeper)`)
    }

    const dirReactOnly = view.reactHotComponents.filter(f => f.cognitive <= COGNITIVE_LIMIT)
    printReactHotComponents(dirReactOnly, isCoarseDir ? 5 : 10, true)
    printExpandedHotFunctions(view.expandedHotFunctions.filter(f => f.cognitive <= COGNITIVE_LIMIT), isCoarseDir ? 5 : 10, true)
    printLogicClones(view.clones, isCoarseDir ? 5 : 10)
    printHiddenCoChanges(view.hiddenCoChanges, isCoarseDir ? 5 : 10)
    printShallowDirs(view.shallowDirs, isCoarseDir ? 4 : 8)
    printUntestedHotspots(view.untestedHotspots, isCoarseDir ? 5 : 8, true)
}

function printDirDeadSection(
    report: ArchReport,
    view: ScopedView,
    dirLabel: string,
    isCoarseDir: boolean,
    hasSubdirs: boolean,
) {
    const hasDead = view.deadFiles.length > 0
        || view.duplicateExports.length > 0
        || view.deadExports.length > 0
        || view.deadTypes.length > 0
    if (!hasDead) return
    console.log(`\nDead Code in ${dirLabel}/:`)
    for (const f of view.deadFiles) console.log(`  - unused file: ${f}`)
    for (const d of view.duplicateExports) console.log(`  - duplicate export: ${d.file}${d.line ? `:${d.line}` : ''} [${d.names.join(' | ')}]`)
    printDeadByFile(view.deadExports, view.deadTypes, isCoarseDir ? 10 : hasSubdirs ? 20 : undefined, report.config.commandName)
}

export function printDirReport(report: ArchReport, scope: ResolvedScope, elapsedMs: number, delta?: DeltaReceipt | null) {
    const view = scopeReport(report, scope)
    const dirLabel = scope.path || '.'
    console.log(`\nDirectory Zoom: ${dirLabel}/ (${scope.files.size} files, ${elapsedMs}ms)`)
    printDelta(delta)

    const hubFiles = new Set(view.hubs.slice(0, 12).map(h => h.file))
    const tree = expandDirTreeByBudget(report, scope.path, { maxLines: 34, maxChildrenPerDir: 8, hubFiles })
    const hasSubdirs = tree.some(n => n.kind === 'dir')
    const isCoarseDir = hasSubdirs && scope.files.size > 25

    if (tree.length > 0) {
        console.log(`\n${dirLabel}/ Health Tree (budget-expanded; ★ = hub):`)
        renderBudgetTree(tree)
    }

    if (!view.hasIssues) {
        printReactHotComponents(view.reactHotComponents, 6, true)
        printExpandedHotFunctions(view.expandedHotFunctions, 6, true)
        printLogicClones(view.clones, 6)
        printHiddenCoChanges(view.hiddenCoChanges, 6)
        printShallowDirs(view.shallowDirs, 6)
        printUntestedHotspots(view.untestedHotspots, 6, true)
        console.log(`\nPASS (${dirLabel}/): zero architecture & dead-code issues in this directory.`)
        return
    }

    printHubs(view.hubs, isCoarseDir ? 6 : 10, isCoarseDir)
    printDirCyclesSection(report, view, dirLabel, isCoarseDir)
    printDirStateAndContainersSection(view, isCoarseDir, hasSubdirs)
    printReactGraphFindings(
        view.reactSplits,
        view.reactEffectCycles,
        view.reactDerivedEffects,
        view.reactStateMultiWriters,
        view.reactWideSubscriptions,
        true,
        isCoarseDir ? 5 : undefined,
    )
    printFrontendFindings(
        view.frontendRenderBugs,
        view.frontendMemoLeaks,
        view.frontendEffectHazards,
        view.frontendPerfBugs,
        true,
        isCoarseDir ? 5 : undefined,
    )
    printGroupedViolations(`Outgoing Violations from ${dirLabel}/`, view.violationsOut, 'target', report, isCoarseDir)
    printGroupedViolations(`Incoming Violations into ${dirLabel}/`, view.violationsIn, 'target', report, isCoarseDir)
    printDirBudgetSection(view, isCoarseDir)
    printDirDeadSection(report, view, dirLabel, isCoarseDir, hasSubdirs)

    const nextTargets = tree.filter(n => !n.foldedCount).slice(0, 4).map(n => n.path)
    if (nextTargets.length > 0) {
        console.log(`\nZoom deeper: ${nextTargets.map(t => `\`${report.config.commandName} ${t}\``).join(' | ')}`)
    }
}

// ============================================================================
// L2: File / Function–State Scalpel View (`bun run arch <file>`)
// ============================================================================
function printFileCleanReport(report: ArchReport, file: string, view: ScopedView) {
    for (const si of view.storeInsights) printStoreInsight(si)
    printFileStateXRay(report, file)
    printReactComponentAnatomies(view.reactAnatomies, report.reactGraph.storeShallowMap)
    printReactHotComponents(view.reactHotComponents, undefined, false)
    printExpandedHotFunctions(view.expandedHotFunctions, undefined, false)
    printLogicClones(view.clones, 8, file)
    printHiddenCoChanges(view.hiddenCoChanges, 8, file)
    printUntestedHotspots(view.untestedHotspots, 6, false)
    printTestImpact(report.testImpact.get(file))
    console.log(`\nPASS (${file}): zero architecture & dead-code issues in this file.`)
}

function printFileCyclesAndStateSection(report: ArchReport, file: string, view: ScopedView) {
    printGroupedViolations('Outgoing Violations', view.violationsOut, 'source', report)
    printGroupedViolations('Incoming Violations (illegal callers)', view.violationsIn, 'target', report)
    printFileCycles(view.fileCycles)

    if (view.crossFileSymbolCycles.length > 0) {
        console.log(`\nCross-File Function Cycles (${view.crossFileSymbolCycles.length}):`)
        for (const c of view.crossFileSymbolCycles) console.log(`  - [${c.symbols.length}] ${c.symbols.join(' <-> ')}`)
    }

    for (const { cycle, anatomy } of view.internalSymbolCycles) {
        console.log(`\nInternal Symbol Hairball (${cycle.symbols.length} symbols in SCC — sorted by coupling degree):`)
        printOptimalSccCut(report, cycle)
        printInternalAnatomy(file, anatomy)
    }

    if (view.multiWriters.length > 0) {
        console.log(`\nMulti-Writer Mutable State (${view.multiWriters.length}):`)
        for (const mw of view.multiWriters) printMultiWriterItem(mw, true)
    }

    if (view.splitContainers.length > 0) {
        console.log(`\nLow-Cohesion Classes/Stores (${view.splitContainers.length}):`)
        for (const c of view.splitContainers) printContainerDetail(c)
    }

    for (const si of view.storeInsights) printStoreInsight(si)
    printFileStateXRay(report, file)
}

function printFileComplexityAndDeadSection(file: string, view: ScopedView) {
    if (view.splitExports.length > 0) {
        console.log(`\nMulti-API Disjoint Export Clusters (${view.splitExports.length}):`)
        for (const e of view.splitExports) printExportSplitDetail(e, true)
    }

    if (view.hotFunctions.length > 0) {
        console.log(`\nCognitive Complexity > ${COGNITIVE_LIMIT} (${view.hotFunctions.length}):`)
        for (const fn of view.hotFunctions) {
            console.log(`  cog=${String(fn.cognitive).padStart(3)} (cc=${String(fn.cyclomatic).padStart(3)})  :${fn.line}  ${fn.name}${formatHotLines(fn, 4)}${formatReactTag(fn)}${formatExpandedTag(fn, 3)}`)
        }
    }

    printReactHotComponents(view.reactHotComponents.filter(f => f.cognitive <= COGNITIVE_LIMIT), undefined, false)
    printExpandedHotFunctions(view.expandedHotFunctions.filter(f => f.cognitive <= COGNITIVE_LIMIT), undefined, false)
    printLogicClones(view.clones, 10, file)
    printHiddenCoChanges(view.hiddenCoChanges, 10, file)
    printUntestedHotspots(view.untestedHotspots, 6, false)

    const hasDead = view.deadFiles.length > 0
        || view.duplicateExports.length > 0
        || view.deadExports.length > 0
        || view.deadTypes.length > 0
    if (hasDead) {
        console.log('\nDead Code:')
        if (view.deadFiles.length > 0) console.log('  - Entire file is unused (no reachable entry imports it)')
        for (const d of view.duplicateExports) console.log(`  - duplicate export :${d.line ?? '?'} [${d.names.join(' | ')}]`)
        if (view.deadExports.length > 0) console.log(`  - unused exports (${view.deadExports.length}): ${view.deadExports.map(e => `${e.name}${e.line ? `:${e.line}` : ''}`).join(', ')}`)
        if (view.deadTypes.length > 0) console.log(`  - unused types (${view.deadTypes.length}): ${view.deadTypes.map(e => `${e.name}${e.line ? `:${e.line}` : ''}`).join(', ')}`)
    }
}

function formatWeightedDep(d: WeightedDep): string {
    if (d.kind === 'dynamic') return `${d.to} (dynamic)`
    if (d.symbols.length === 0) return d.to
    if (d.symbols.includes('*')) return `${d.to} (*)`
    const symList = d.symbols.length <= 2 ? d.symbols.join(',') : `${d.symbols.slice(0, 2).join(',')},+${d.symbols.length - 2}`
    return `${d.to} (${d.symbols.length}: ${symList})`
}

function printFileDependenciesSection(
    weightedDeps: readonly WeightedDep[],
    fanLimit: number,
    incomingImporters: readonly string[],
) {
    if (weightedDeps.length > 0) {
        if (weightedDeps.length > fanLimit) {
            const thin = weightedDeps.filter(d => d.symbolCount > 0 && d.symbolCount <= 2)
            if (thin.length > 0) {
                console.log(`\nThin Dependencies (1–2 symbols — cheapest fanOut cuts, ${thin.length} of ${weightedDeps.length}):`)
                for (const d of thin.slice(0, 12)) console.log(`  - ${formatWeightedDep(d)}`)
                if (thin.length > 12) console.log(`  - ... (+${thin.length - 12} more thin deps)`)
            }
        }

        const byMod = new Map<string, WeightedDep[]>()
        for (const dep of weightedDeps) {
            const list = byMod.get(dep.module) ?? []
            list.push(dep)
            byMod.set(dep.module, list)
        }
        console.log(`\nRuntime Dependencies (${weightedDeps.length} across ${byMod.size} modules, weighted by imported symbols):`)
        for (const [m, deps] of [...byMod.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))) {
            const sorted = [...deps].sort((a, b) => a.symbolCount - b.symbolCount || a.to.localeCompare(b.to))
            console.log(`  ${m.padEnd(24)} (${deps.length}): ${sorted.map(formatWeightedDep).join(', ')}`)
        }
    }

    if (incomingImporters.length > 0) {
        const shown = incomingImporters.slice(0, 15)
        const more = incomingImporters.length > 15 ? ` (+${incomingImporters.length - 15} more)` : ''
        console.log(`\nIncoming Importers (${incomingImporters.length}): ${shown.join(', ')}${more}`)
    }
}

function printFileL3Hints(file: string, view: ScopedView, cmd: string) {
    const l3Hints: string[] = []
    if (view.multiWriters[0]) {
        const mw = view.multiWriters[0]
        const sym = mw.container ? `${mw.container}.${mw.stateName}` : mw.stateName
        l3Hints.push(`\`${cmd} ${file}::${sym}\``)
    }
    if (view.hotFunctions[0]) {
        l3Hints.push(`\`${cmd} ${file}:${view.hotFunctions[0].line}\``)
    }
    if (l3Hints.length > 0) {
        console.log(`\nL3 Symbol Zoom: ${l3Hints.join(' | ')}`)
    }
}

export function printFileReport(report: ArchReport, scope: ResolvedScope, elapsedMs: number, delta?: DeltaReceipt | null) {
    const file = scope.path
    const view = scopeReport(report, scope)
    const cls = classifyFile(file, report.config)
    const weightedDeps = extractWeightedRuntimeDeps(report, file)
    const incomingImporters = [...new Set(
        report.graph.fileEdges
            .filter(e => e.to === file && !e.external && e.from !== file)
            .map(e => e.from),
    )].sort()
    const fanLimit = view.fanOut[0]?.limit ?? fanOutLimitFor(file, report.config)

    const gitTag = view.hotspot ? ` | git: ${view.hotspot.commits} commits (churn=${view.hotspot.weightedChurn})` : ''
    const fg = report.gravity.fileGravity[file]
    const gravityTag = fg ? ` | gravity: ${fg.tier} (${fg.score}${fg.fixCommits > 0 ? `, ${fg.fixCommits} fixes` : ''})` : ''
    console.log(`\nFile Scalpel: ${file} (${elapsedMs}ms)`)
    console.log(`  Layer:  ${cls.process} | layer ${cls.layer} (${cls.layerName}) | module: ${cls.module}${gravityTag}`)
    console.log(`  Graph:  fanOut=${weightedDeps.length}/${fanLimit} runtime local deps | fanIn=${incomingImporters.length} local importer(s)${gitTag}`)
    printDelta(delta)

    if (!view.hasIssues) {
        printFileCleanReport(report, file, view)
        return
    }

    printFileCyclesAndStateSection(report, file, view)
    printReactGraphFindings(
        view.reactSplits,
        view.reactEffectCycles,
        view.reactDerivedEffects,
        view.reactStateMultiWriters,
        view.reactWideSubscriptions,
        false,
    )
    printFrontendFindings(
        view.frontendRenderBugs,
        view.frontendMemoLeaks,
        view.frontendEffectHazards,
        view.frontendPerfBugs,
        false,
    )
    printReactComponentAnatomies(view.reactAnatomies, report.reactGraph.storeShallowMap)
    printFileComplexityAndDeadSection(file, view)
    printFileDependenciesSection(weightedDeps, fanLimit, incomingImporters)
    printTestImpact(report.testImpact.get(file))
    printFileL3Hints(file, view, report.config.commandName)
}

// ============================================================================
// L3: Single-Symbol Reverse Morphism (`bun run arch <file>:<line>` / `<file>::<sym>`)
// ============================================================================
export function symbolHasIssues(info: SymbolInspection): boolean {
    const mwLimit = info.container ? CONTAINER_STATE_WRITERS_LIMIT : MODULE_STATE_WRITERS_LIMIT
    return (
        (info.complexity !== undefined && info.complexity.cognitive > COGNITIVE_LIMIT)
        || info.innerHotFunctions.length > 0
        || info.writers.length > mwLimit
        || info.internalCycle !== undefined
        || info.crossFileCycles.length > 0
        || info.deadStatus.length > 0
        || info.relatedViolations.length > 0
    )
}

function printSymbolComplexitySection(info: SymbolInspection) {
    if (info.complexity) {
        const status = info.complexity.cognitive > COGNITIVE_LIMIT ? `OVER BUDGET (>${COGNITIVE_LIMIT})` : `ok (<=${COGNITIVE_LIMIT})`
        const fnTag = info.complexity.name !== info.name ? ` (${info.complexity.name} :${info.complexity.line})` : ''
        console.log(`  Complexity${fnTag}: cog=${info.complexity.cognitive} (cc=${info.complexity.cyclomatic}) [${status}]${formatHotLines(info.complexity, 6)}${formatReactTag(info.complexity)}`)
        if (info.complexity.expandedCognitive !== undefined && info.complexity.singleUseHelpers && info.complexity.singleUseHelpers.length > 0) {
            const deltaCog = info.complexity.expandedCognitive - info.complexity.cognitive
            console.log(`  Expanded Cognitive: ${info.complexity.expandedCognitive} (+${deltaCog} across ${info.complexity.singleUseHelpers.length} single-use same-file helper(s)):`)
            for (const h of info.complexity.singleUseHelpers) {
                const factStr = h.facts.length > 0 ? `  [${h.facts.join(', ')}]` : ''
                console.log(`    - ${h.name} :${h.line} (own=${h.ownCognitive}, depth=${h.callDepth}, +${h.addedCognitive})${factStr}`)
            }
        }
    }
    if (info.innerHotFunctions.length > 0) {
        console.log(`  Inner Hot Callbacks > ${COGNITIVE_LIMIT} (${info.innerHotFunctions.length}):`)
        for (const fn of info.innerHotFunctions.slice(0, 6)) {
            console.log(`    cog=${String(fn.cognitive).padStart(3)} (cc=${String(fn.cyclomatic).padStart(3)})  :${fn.line}  ${fn.name}${formatHotLines(fn, 4)}`)
        }
    }
}

function printSymbolStateIrSection(s: NonNullable<SymbolInspection['stateIr']>) {
    if (s.entity) {
        console.log(`\nUnified State Entity [${s.entity.library}] ${s.entity.name} (${s.readers.length} reader(s), ${s.writers.length} writer(s)):`)
        if (s.readers.length > 0) {
            console.log(`  Readers: ${s.readers.slice(0, 10).map(r => `${r.file}:${r.line}(${r.symbol})`).join(', ')}${s.readers.length > 10 ? ` +${s.readers.length - 10}` : ''}`)
        }
        if (s.writers.length > 0) {
            console.log(`  Writers: ${s.writers.slice(0, 10).map(w => `${w.file}:${w.line}(${w.symbol}:${w.kind})`).join(', ')}${s.writers.length > 10 ? ` +${s.writers.length - 10}` : ''}`)
        }
        if (s.derivedFrom.length > 0) {
            console.log(`  Derived From: ${s.derivedFrom.slice(0, 8).map(d => `${d.fromEntityId}(${d.via})`).join(', ')}`)
        }
        if (s.derivedTo.length > 0) {
            console.log(`  Feeds Into:   ${s.derivedTo.slice(0, 8).map(d => `${d.toEntityId}(${d.via})`).join(', ')}`)
        }
    }
    if (s.readsEntities.length > 0 || s.writesEntities.length > 0) {
        console.log(`\nUnified State Touched (reads=${s.readsEntities.length}, writes=${s.writesEntities.length}):`)
        if (s.readsEntities.length > 0) {
            console.log(`  Reads:  ${s.readsEntities.slice(0, 10).map(r => `[${r.entity.library}] ${r.entity.name}:${r.site.line}`).join(', ')}`)
        }
        if (s.writesEntities.length > 0) {
            console.log(`  Writes: ${s.writesEntities.slice(0, 10).map(w => `[${w.entity.library}] ${w.entity.name}:${w.site.line}(${w.site.kind})`).join(', ')}`)
        }
    }
}

function printSymbolCallersSection(info: SymbolInspection, skipEmptyFieldRefs: boolean) {
    if (info.callers.length === 0) {
        if (!skipEmptyFieldRefs) console.log('\nCallers / References In (0): none')
        return
    }
    console.log(`\nCallers / References In (${info.callers.length}):`)
    for (const c of info.callers.slice(0, 30)) {
        const loc = c.file === info.file ? '(same file)' : c.file
        const lines = c.callLines.length > 0 ? c.callLines.slice(0, 4).map(l => `:${l}`).join(',') : `:${c.targetLine}`
        const tag = c.via ? `via ${c.via}` : (c.mutable ? `${c.kind}:mut` : c.kind)
        console.log(`  <- ${loc} ${lines.padEnd(14)} ${c.name} [${tag}]`)
    }
    if (info.callers.length > 30) console.log(`  ... (+${info.callers.length - 30} more callers)`)
}

function printSymbolCalleesSection(info: SymbolInspection, skipEmptyFieldRefs: boolean) {
    if (info.callees.length === 0) {
        if (!skipEmptyFieldRefs) console.log('\nCallees / References Out (0): none')
        return
    }
    console.log(`\nCallees / References Out (${info.callees.length}):`)
    for (const c of info.callees.slice(0, 30)) {
        const loc = c.file === info.file ? `:${c.targetLine}` : `${c.file}:${c.targetLine}`
        const at = c.callLines.length > 0 ? `@${c.callLines.slice(0, 3).map(l => `:${l}`).join(',')}` : ''
        const mut = c.mutable ? `${c.kind}:mut` : c.kind
        console.log(`  -> ${at.padEnd(14)} ${c.name} [${mut}]  (${loc})`)
    }
    if (info.callees.length > 30) console.log(`  ... (+${info.callees.length - 30} more callees)`)
}

function printSymbolCallersAndCallees(info: SymbolInspection) {
    const skipEmptyFieldRefs = info.kind === 'field' && (info.writers.length > 0 || info.readers.length > 0)
    printSymbolCallersSection(info, skipEmptyFieldRefs)
    printSymbolCalleesSection(info, skipEmptyFieldRefs)
}

function printSymbolFooterSections(info: SymbolInspection) {
    if (info.relatedViolations.length > 0) {
        console.log(`\nRelated File Violations (${info.relatedViolations.length}):`)
        for (const v of info.relatedViolations.slice(0, 15)) {
            console.log(`  - ${v.from}:${v.line} -> ${v.to} [${v.rule}/${v.kind}]`)
        }
    }
    if (info.clones.length > 0) {
        printLogicClones(info.clones, 8, info.file)
    }
    if (info.testReachability === 'none') {
        const crapTag = info.crapScore !== undefined ? ` (CRAP=${info.crapScore})` : ''
        console.log(`\nTest Reachability: none (0 direct/1-hop test imports)${crapTag}`)
    }
    printTestImpact(info.tests)
}

export function printSymbolReport(
    info: SymbolInspection,
    elapsedMs: number,
    delta?: DeltaReceipt | null,
    config?: ResolvedArchrayConfig,
) {
    const cls = classifyFile(info.file, config)
    const mutTag = info.mutable ? ':mut' : ''
    const expTag = info.exported ? 'exported' : 'local'
    const range = info.endLine > info.line ? `:${info.line}-${info.endLine}` : `:${info.line}`
    console.log(`\nSymbol Scalpel: ${info.file}::${info.name}  [${info.kind}${mutTag}, ${expTag}, ${range}] (${elapsedMs}ms)`)
    console.log(`  Layer:  ${cls.process} | layer ${cls.layer} (${cls.layerName}) | module: ${cls.module} | matched via ${info.resolvedBy}`)
    printDelta(delta)
    printSymbolComplexitySection(info)

    if (info.writers.length > 0 || info.readers.length > 0) {
        console.log(`\nState Access (${info.writers.length} writer(s), ${info.readers.length} reader(s)):`)
        if (info.writers.length > 0) console.log(`  Writers: ${formatAccessSites(info.writers, 20)}`)
        if (info.readers.length > 0) console.log(`  Readers: ${formatAccessSites(info.readers, 20)}`)
    }
    if (info.fieldWrites.length > 0 || info.fieldReads.length > 0) {
        console.log(`\nFields Touched (${info.fieldWrites.length} write(s), ${info.fieldReads.length} read(s)):`)
        if (info.fieldWrites.length > 0) console.log(`  Writes: ${formatAccessSites(info.fieldWrites, 24)}`)
        if (info.fieldReads.length > 0) console.log(`  Reads:  ${formatAccessSites(info.fieldReads, 24)}`)
    }
    if (info.stateIr) printSymbolStateIrSection(info.stateIr)
    if (info.internalCycle) {
        console.log(`\nInternal SCC Hairball (${info.internalCycle.size} symbols; in=${info.internalCycle.inCount}, out=${info.internalCycle.outCount}):`)
        console.log(`  Peers: ${info.internalCycle.peers.join(', ')}`)
    }
    if (info.crossFileCycles.length > 0) {
        console.log(`\nCross-File Function Cycles (${info.crossFileCycles.length}):`)
        for (const c of info.crossFileCycles) console.log(`  - [${c.symbols.length}] ${c.symbols.join(' <-> ')}`)
    }
    if (info.deadStatus.length > 0) {
        console.log(`\nDead Status: ${info.deadStatus.join(', ')}`)
    }

    printSymbolCallersAndCallees(info)
    printSymbolFooterSections(info)
    console.log(`\nZoom out: \`${config?.commandName ?? 'archray'} ${info.file}\``)
}

// ============================================================================
// Horizontal Rule Slice (`bun run arch --rule <name>`)
// ============================================================================
function printDeadCodeDetails(dead: ArchReport['dead']): number {
    const count = dead.unusedFiles.length
        + dead.unusedDeps.length
        + dead.duplicateExports.length
        + dead.unusedExports.length
        + dead.unusedTypes.length
    if (dead.unusedFiles.length > 0) {
        console.log(`  Unused files (${dead.unusedFiles.length}):`)
        for (const f of dead.unusedFiles) console.log(`    - ${f}`)
    }
    if (dead.unusedDeps.length > 0) {
        console.log(`  Unused deps (${dead.unusedDeps.length}):`)
        for (const d of dead.unusedDeps) console.log(`    - ${d.name} (${d.file}${d.line ? `:${d.line}` : ''})`)
    }
    if (dead.duplicateExports.length > 0) {
        console.log(`  Duplicate exports (${dead.duplicateExports.length}):`)
        for (const d of dead.duplicateExports) console.log(`    - ${d.file}${d.line ? `:${d.line}` : ''} [${d.names.join(' | ')}]`)
    }
    printDeadByFile(dead.unusedExports, dead.unusedTypes)
    return count
}

function printReactGraphRuleSlice(report: ArchReport): number {
    const rg: ReactGraphReport = report.reactGraph
    const count = rg.componentSplits.length
        + rg.effectCycles.length
        + rg.derivedStateEffects.length
        + rg.stateMultiWriters.length
        + rg.wideSubscriptions.length
    console.log(`\nReact Function–State Graph (${rg.componentsAnalyzed} components, ${rg.hooksAnalyzed} hooks):`)
    printReactGraphFindings(
        rg.componentSplits,
        rg.effectCycles,
        rg.derivedStateEffects,
        rg.stateMultiWriters,
        rg.wideSubscriptions,
        true,
    )
    return count
}

function printCochangeRuleSlice(report: ArchReport): number {
    if (report.git.topHotspots.length > 0) {
        console.log(`\nTop Git Churn Hotspots (12m, ${report.git.commitsAnalyzed} commits analyzed, ${report.git.commitsSkipped} bulk skipped):`)
        for (const h of report.git.topHotspots.slice(0, 20)) {
            console.log(`  ${String(h.commits).padStart(4)} commits  churn=${String(h.weightedChurn.toFixed(1)).padStart(5)}  ${h.file}`)
        }
    }
    printHiddenCoChanges(report.git.hiddenCoChanges)
    return report.git.hiddenCoChanges.length
}

const RULE_SLICE_PRINTERS: Readonly<Partial<Record<RuleFilter, (report: ArchReport) => number>>> = {
    staticFileCycle: (report) => {
        printFileCycles(report.staticFileCycles.map(files => ({ kind: 'static', files, edges: extractCycleEdges(report, files) })))
        return report.staticFileCycles.length
    },
    dynamicFileCycle: (report) => {
        printFileCycles(report.dynamicFileCycles.map(files => ({ kind: 'dynamic', files, edges: extractCycleEdges(report, files) })))
        return report.dynamicFileCycles.length
    },
    crossFileSymbolCycle: (report) => {
        for (const c of report.crossFileSymbolCycles) console.log(`  - [${c.symbols.length}] ${c.symbols.join(' <-> ')}`)
        return report.crossFileSymbolCycles.length
    },
    internalSymbolCycle: (report) => {
        for (const c of report.internalSymbolCycles) {
            console.log(`  - ${c.file} (${c.symbols.length} symbols):`)
            printOptimalSccCut(report, c)
            printInternalAnatomy(c.file!, extractInternalCycleAnatomy(report, c))
        }
        return report.internalSymbolCycles.length
    },
    moduleCycle: (report) => {
        for (const mc of report.moduleCycles) printModuleCycle(mc, true)
        return report.moduleCycles.length
    },
    fanOut: (report) => {
        for (const f of report.fanOut) console.log(`  ${String(f.count).padStart(3)}/${f.limit}  ${f.file}`)
        return report.fanOut.length
    },
    cognitive: (report) => {
        for (const fn of report.hotFunctions) {
            console.log(`  cog=${String(fn.cognitive).padStart(3)} (cc=${String(fn.cyclomatic).padStart(3)})  ${fn.file}:${fn.line}  ${fn.name}${formatExpandedTag(fn, 2)}`)
        }
        return report.hotFunctions.length
    },
    react: (report) => {
        printReactHotComponents(report.reactHotComponents, undefined, true)
        return report.reactHotComponents.length
    },
    reactGraph: printReactGraphRuleSlice,
    frontend: (report) => {
        const fe = report.frontend
        console.log(`\nFrontend Grandmaster Audit (${report.reactGraph.componentsAnalyzed} components, ${report.reactGraph.hooksAnalyzed} hooks, ${fe.eagerEntryFiles.length} SPA entry):`)
        printFrontendFindings(fe.renderBugs, fe.memoLeaks, fe.effectHazards, fe.perfBugs, true)
        return fe.renderBugs.length + fe.memoLeaks.length + fe.effectHazards.length + fe.perfBugs.length
    },
    bootLeak: report => printBootLeakReport(report.bootLeak),
    reactiveStorm: report => printReactiveStormReport(report.reactiveStorm),
    contracts: report => printContractsReport(report.contracts),
    gravity: report => printGravityReport(report.gravity),
    lifecycleLeak: report => printLifecycleLeakReport(report.lifecycleLeak),
    platformHygiene: report => printPlatformHygieneReport(report.platformHygiene),
    asyncRace: report => printAsyncRaceReport(report.asyncRace),
    keepAliveLeak: report => printKeepAliveLeakReport(report.keepAliveLeak),
    ioResilience: report => printIoResilienceReport(report.ioResilience),
    testHygiene: report => printTestHygieneReport(report.testHygiene),
    poiSemantic: report => printPoiSemanticReport(report.poiSemantic),
    scars: report => printScarsReport(report.scars),
    gates: (report) => {
        console.log(formatGateDashboard(report.gates, report.config.commandName))
        return report.gates.totalRoots
    },
    stateIr: report => printStateIrReport(report.stateIr),
    expanded: (report) => {
        printExpandedHotFunctions(report.expandedHotFunctions, undefined, true)
        return report.expandedHotFunctions.length
    },
    dupes: (report) => {
        printLogicClones(report.dupes.groups)
        return report.dupes.groups.length
    },
    cochange: printCochangeRuleSlice,
    shallow: (report) => {
        printShallowDirs(report.shallowDirs)
        return report.shallowDirs.length
    },
    untested: (report) => {
        printUntestedHotspots(report.untestedHotspots, undefined, true)
        return report.untestedHotspots.length
    },
    lowSignalTests: (report) => {
        printLowSignalTests(report.lowSignalTests)
        return report.lowSignalTests.findings.length
    },
    reactArch: (report) => {
        const rh = report.reactHealth
        printReactHealth(rh)
        return rh.propDrilling.length + rh.thinWrappers.length + rh.unusedProps.length + rh.unrenderedComponents.length
    },
    apiHygiene: (report) => {
        printApiHygiene(report.apiHygiene)
        return report.apiHygiene.constantParams.length + report.apiHygiene.testOnlyExports.length
    },
    testPortability: (report) => {
        printTestPortability(report.testPortability)
        return report.testPortability.whiteBoxCount + report.testPortability.mixedCount
    },
    killSignals: (report) => {
        printKillSignals(report.killSignals)
        return report.killSignals.filter(k => k.signal === 'rewrite-candidate' || k.signal === 'local-replace').length
    },
    multiWriter: (report) => {
        for (const mw of report.multiWriters) {
            const label = mw.container ? `${mw.container}.${mw.stateName}` : mw.stateName
            console.log(`  ${String(mw.writers.length).padStart(2)}w [${mw.scope.padEnd(6)}] ${mw.file}:${mw.line}  ${label}  (${mw.writers.join(', ')})`)
        }
        return report.multiWriters.length
    },
    containerSplit: (report) => {
        for (const c of report.splitContainers) printContainerDetail(c)
        return report.splitContainers.length
    },
    exportSplit: (report) => {
        for (const e of report.splitExports) printExportSplitDetail(e, true)
        return report.splitExports.length
    },
    dead: report => printDeadCodeDetails(report.dead),
}

export function printRuleReport(report: ArchReport, rule: RuleFilter, elapsedMs: number): boolean {
    console.log(`\nRule Slice: ${rule} (${elapsedMs}ms)`)
    let count = 0
    if ((FILE_RULES as readonly string[]).includes(rule)) {
        const items = report.violations.filter(v => v.rule === rule)
        count = items.length
        printGroupedViolations(rule, items, 'target', report)
    }
    else {
        const printer = RULE_SLICE_PRINTERS[rule]
        if (printer) count = printer(report)
    }
    if (count === 0) console.log(`PASS (--rule ${rule}): 0 issues.`)
    return count > 0
}

// ============================================================================
// Full Flat Dump (`bun run arch --all`)
// ============================================================================
function printFullCyclesAndState(report: ArchReport) {
    if (report.crossFileSymbolCycles.length > 0) {
        console.log(`\nCross-File Function Cycles (${report.crossFileSymbolCycles.length}):`)
        for (const c of report.crossFileSymbolCycles) console.log(`  - [${c.symbols.length} symbols] ${c.symbols.join(' <-> ')}`)
    }
    if (report.internalSymbolCycles.length > 0) {
        console.log(`\nInternal Symbol Hairballs (${report.internalSymbolCycles.length}):`)
        for (const c of report.internalSymbolCycles) {
            console.log(`  - ${c.file} (${c.symbols.length} symbols):`)
            printOptimalSccCut(report, c)
            printInternalAnatomy(c.file!, extractInternalCycleAnatomy(report, c))
        }
    }
    printFileCycles([
        ...report.staticFileCycles.map(files => ({ kind: 'static' as const, files, edges: extractCycleEdges(report, files) })),
        ...report.dynamicFileCycles.map(files => ({ kind: 'dynamic' as const, files, edges: extractCycleEdges(report, files) })),
    ])
    if (report.moduleCycles.length > 0) {
        console.log(`\nModule Cycles (${report.moduleCycles.length} SCCs, ${report.summary.moduleCycleNodes} modules):`)
        for (const c of report.moduleCycles) printModuleCycle(c, true)
    }
    if (report.multiWriters.length > 0) {
        console.log(`\nMulti-Writer Mutable State (${report.multiWriters.length}):`)
        for (const mw of report.multiWriters) {
            const label = mw.container ? `${mw.container}.${mw.stateName}` : mw.stateName
            console.log(`  ${String(mw.writers.length).padStart(2)}w [${mw.scope.padEnd(6)}] ${mw.file}:${mw.line}  ${label}  (${mw.writers.join(', ')})`)
        }
    }
    if (report.splitContainers.length > 0) {
        console.log(`\nLow-Cohesion Classes/Stores (LCOM4 > ${CONTAINER_LCOM4_LIMIT}, ${report.splitContainers.length}):`)
        for (const c of report.splitContainers) printContainerDetail(c)
    }
}

function printFullGlobalRuntime(report: ArchReport) {
    if (report.bootLeak.vendorLeaks.length > 0 || report.bootLeak.lazyBarrelLeaks.length > 0 || report.bootLeak.startupWaterfalls.length > 0) {
        printBootLeakReport(report.bootLeak)
    }
    if (
        report.reactiveStorm.unbatchedWrites.length > 0
        || report.reactiveStorm.broadcastInList.length > 0
        || report.reactiveStorm.selectorCollectionLeaks.length > 0
    ) {
        printReactiveStormReport(report.reactiveStorm)
    }
    if (report.contracts.deadEndpoints.length > 0 || report.contracts.parityGaps.length > 0) {
        printContractsReport(report.contracts)
    }
    if (report.lifecycleLeak.findings.length > 0) printLifecycleLeakReport(report.lifecycleLeak)
    if (report.platformHygiene.findings.length > 0) printPlatformHygieneReport(report.platformHygiene)
    if (report.asyncRace.staleWrites > 0 || report.asyncRace.wallClockRaces > 0) printAsyncRaceReport(report.asyncRace)
    if (report.keepAliveLeak.unguardedEffects > 0) printKeepAliveLeakReport(report.keepAliveLeak)
    if (report.ioResilience.errorCount > 0) printIoResilienceReport(report.ioResilience)
    if (report.testHygiene.errorCount > 0) printTestHygieneReport(report.testHygiene)
}

function printFullBudgetsAndDead(report: ArchReport) {
    if (report.splitExports.length > 0) {
        console.log(`\nMulti-API Disjoint Export Files (${report.splitExports.length}):`)
        for (const e of report.splitExports) printExportSplitDetail(e, true)
    }
    for (const rule of FILE_RULES as readonly FileRule[]) {
        const items = report.violations.filter(v => v.rule === rule)
        printGroupedViolations(rule, items, 'target')
    }
    if (report.fanOut.length > 0) {
        console.log(`\nFan-Out Over Budget (${report.fanOut.length}):`)
        for (const f of report.fanOut) console.log(`  ${String(f.count).padStart(3)}/${f.limit}  ${f.file}`)
    }
    if (report.hotFunctions.length > 0) {
        console.log(`\nCognitive Complexity > ${COGNITIVE_LIMIT} (${report.hotFunctions.length}):`)
        for (const fn of report.hotFunctions) {
            console.log(`  cog=${String(fn.cognitive).padStart(3)} (cc=${String(fn.cyclomatic).padStart(3)})  ${fn.file}:${fn.line}  ${fn.name}${formatExpandedTag(fn, 2)}`)
        }
    }
    printReactHotComponents(report.reactHotComponents, undefined, true)
    printExpandedHotFunctions(report.expandedHotFunctions, undefined, true)
    printLogicClones(report.dupes.groups)
    printHiddenCoChanges(report.git.hiddenCoChanges)
    printShallowDirs(report.shallowDirs)
    printUntestedHotspots(report.untestedHotspots, 30, true)

    const hasDead = report.dead.unusedFiles.length > 0
        || report.dead.unusedDeps.length > 0
        || report.dead.duplicateExports.length > 0
        || report.dead.unusedExports.length > 0
        || report.dead.unusedTypes.length > 0
    if (hasDead) {
        console.log('\nDead Code (Knip):')
        printDeadCodeDetails(report.dead)
    }
}

export function printFullReport(report: ArchReport, elapsedMs: number, delta?: DeltaReceipt | null) {
    printContract(report.config)
    printSummaryTable(report, elapsedMs)
    printDelta(delta)
    printDiagnosticRadar(report)
    printHubs(computeRootCauseHubs(report))
    printFullCyclesAndState(report)
    printReactGraphFindings(
        report.reactGraph.componentSplits,
        report.reactGraph.effectCycles,
        report.reactGraph.derivedStateEffects,
        report.reactGraph.stateMultiWriters,
        report.reactGraph.wideSubscriptions,
        true,
    )
    printFrontendFindings(
        report.frontend.renderBugs,
        report.frontend.memoLeaks,
        report.frontend.effectHazards,
        report.frontend.perfBugs,
        true,
    )
    printFullGlobalRuntime(report)
    printFullBudgetsAndDead(report)
}

// ============================================================================
// Diff Audit (`bun run arch --diff [base]` / `--rule diff`)
// ============================================================================
function printDiffTestAndSuppressionSections(audit: DiffAuditReport) {
    if (audit.weakenedTests.length > 0) {
        console.log(`\nTest Changes (${audit.weakenedTests.length}):`)
        for (const w of audit.weakenedTests) {
            const tag = w.severity === 'high' ? 'HIGH    ' : 'ADVISORY'
            console.log(`  [${tag}] ${w.fact}`)
        }
    }
    if (audit.introducedLowSignalTests.length > 0) {
        console.log(`\nIntroduced Low-Signal Tests (${audit.introducedLowSignalTests.length}):`)
        for (const f of audit.introducedLowSignalTests) {
            console.log(`  [${f.category.padEnd(20)}] ${f.file}:${f.line}  "${f.testTitle}"  (${f.evidence})`)
        }
    }
    if (audit.addedSuppressions.length > 0) {
        console.log(`\nAdded Suppressions (${audit.addedSuppressions.length}):`)
        for (const s of audit.addedSuppressions) {
            console.log(`  [${s.kind.padEnd(15)}] ${s.file}:${s.line}  ${s.snippet}`)
        }
    }
    if (audit.clearedComplexity.length > 0) {
        console.log(`\nCleared Complexity vs ${audit.base} (${audit.clearedComplexity.length}):`)
        for (const c of audit.clearedComplexity) {
            console.log(`  - ${c.fact}`)
        }
    }
}

function printDiffCloneAndCoChangeSections(audit: DiffAuditReport) {
    if (audit.divergedClones.length > 0) {
        console.log(`\nDiverged Clone Siblings (${audit.divergedClones.length}):`)
        for (const c of audit.divergedClones) {
            const tag = c.crossFile ? 'cross' : 'intra'
            const touched = c.touched.map(i => `${i.file}:${i.startLine}-${i.endLine}`).join(', ')
            const untouched = c.untouched.slice(0, 4).map(i => `${i.file}:${i.startLine}-${i.endLine}`).join(', ')
            const more = c.untouched.length > 4 ? ` (+${c.untouched.length - 4})` : ''
            console.log(`  [${String(c.lines).padStart(2)}L, ${String(c.tokens).padStart(3)}tok, ${tag}] modified: ${touched}  |  untouched: ${untouched}${more}`)
        }
    }
    if (audit.coChangeGaps.length > 0) {
        console.log(`\nHidden Co-Change Gaps (${audit.coChangeGaps.length}, >=50% historical co-change):`)
        for (const g of audit.coChangeGaps) {
            const pct = `${Math.round(g.degree * 100)}%`.padStart(4)
            console.log(`  ${pct} (${g.sharedRevisions}/${g.revisionsModified},${g.revisionsPartner})  modified: ${g.modifiedFile}  |  untouched: ${g.untouchedPartner}`)
        }
    }
    if (audit.exemptTestFiles.length > 0) {
        console.log(`\nExempt Test Files (${audit.exemptTestFiles.length}, co-deleted source/export or parameterized): ${audit.exemptTestFiles.join(', ')}`)
    }
}

export function printDiffAuditReport(audit: DiffAuditReport, elapsedMs: number): boolean {
    if (!audit.available) {
        console.log(`\nDiff Audit (vs ${audit.base}, ${elapsedMs}ms): git diff unavailable.`)
        return false
    }
    console.log(`\nDiff Audit (vs ${audit.base}, ${audit.filesChanged} changed file(s), ${elapsedMs}ms)`)
    printDiffTestAndSuppressionSections(audit)
    printDiffCloneAndCoChangeSections(audit)
    const hasFindings = diffAuditHasFindings(audit)
    if (!hasFindings) {
        console.log(`PASS (--diff ${audit.base}): 0 diff audit findings.`)
    }
    return hasFindings
}

// ============================================================================
// Pre-Edit Contract Guard (`bun run arch --guard <file>`)
// ============================================================================
function collectGuardDebtTags(debt: FileGuardReport['existingDebt']): string[] {
    const tags: string[] = []
    if (debt.violationsOut > 0) tags.push(`outViolations=${debt.violationsOut}`)
    if (debt.violationsIn > 0) tags.push(`inViolations=${debt.violationsIn}`)
    if (debt.inCycle) tags.push('inCycle=yes')
    if (debt.hotFunctions.length > 0) {
        const top = debt.hotFunctions.slice(0, 2).map(f => {
            const exp = f.expandedCognitive && f.expandedCognitive > f.cognitive ? `->${f.expandedCognitive}` : ''
            return `${f.name}:${f.line}(${f.cognitive}${exp})`
        }).join(', ')
        tags.push(`hotFn=${top}`)
    }
    if (debt.multiWriters.length > 0) {
        tags.push(`multiWriter=${debt.multiWriters.slice(0, 2).map(m => `${m.name}(${m.writers}w/${m.limit})`).join(', ')}`)
    }
    if (debt.splitContainers.length > 0) {
        tags.push(`split=${debt.splitContainers.map(c => `${c.name}(LCOM4=${c.lcom4})`).join(', ')}`)
    }
    return tags
}

function collectGuardReactDebtTags(debt: FileGuardReport['existingDebt']): string[] {
    const tags: string[] = []
    if (debt.reactSplits.length > 0) {
        tags.push(`reactSplit=${debt.reactSplits.map(r => `${r.component}(LCOM4=${r.lcom4})`).join(', ')}`)
    }
    if (debt.reactStateMultiWriters.length > 0) {
        tags.push(`reactMw=${debt.reactStateMultiWriters.map(r => `${r.component}.${r.state}(${r.writers}w)`).join(', ')}`)
    }
    if (debt.reactEffectIssues > 0) tags.push(`reactEffect=${debt.reactEffectIssues}`)
    if (debt.reactWideSubscriptions.length > 0) {
        tags.push(`reactWideSub=${debt.reactWideSubscriptions.map(r => `${r.hookName}():${r.line}`).join(', ')}`)
    }
    if (debt.frontendIssues.length > 0) {
        const top = debt.frontendIssues.slice(0, 3).map(r => `${r.kind}:${r.line}`).join(', ')
        const extra = debt.frontendIssues.length > 3 ? `,+${debt.frontendIssues.length - 3}` : ''
        tags.push(`frontend=${top}${extra}`)
    }
    return tags
}

function printGuardStateSurface(stateSurface: NonNullable<FileGuardReport['stateSurface']>) {
    const parts: string[] = []
    if (stateSurface.owned.length > 0) {
        parts.push(`owns ${stateSurface.owned.slice(0, 3).map(e => `[${e.library}]${e.name}(${e.readers}r/${e.writers}w)`).join(', ')}${stateSurface.owned.length > 3 ? ` +${stateSurface.owned.length - 3}` : ''}`)
    }
    if (stateSurface.writes.length > 0) {
        parts.push(`writes ${stateSurface.writes.slice(0, 3).map(w => `[${w.library}]${w.name}(${w.readers}r)`).join(', ')}${stateSurface.writes.length > 3 ? ` +${stateSurface.writes.length - 3}` : ''}`)
    }
    if (stateSurface.reads.length > 0) {
        parts.push(`reads ${stateSurface.reads.slice(0, 3).map(r => `[${r.library}]${r.name}`).join(', ')}${stateSurface.reads.length > 3 ? ` +${stateSurface.reads.length - 3}` : ''}`)
    }
    if (parts.length > 0) console.log(`  State IR:  ${parts.join(' | ')}`)
}

export function printFileGuardReport(g: FileGuardReport, elapsedMs: number) {
    const cls = g.classification
    const featTag = cls.feature ? ` | feature:${cls.feature}` : ''
    const gitTag = g.commits !== undefined ? ` | git=${g.commits}c` : ''
    const fanTag = g.fanOut.headroom >= 0
        ? `headroom +${g.fanOut.headroom}`
        : `OVER by ${-g.fanOut.headroom}`

    console.log(`\nPre-Edit Guard: ${g.file} (${elapsedMs}ms)`)
    console.log(`  Layer:     ${cls.process} | ${cls.layerName}[${cls.layer}] | module: ${cls.module}${featTag}${gitTag}`)
    console.log(`  Allowed:   ${g.allowedImports.join(', ')}`)
    console.log(`  Forbidden: ${g.forbiddenImports.join(', ')}`)
    console.log(`  Budget:    fanOut=${g.fanOut.count}/${g.fanOut.limit} (${fanTag}) | fanIn=${g.fanIn} | cognitive<=${COGNITIVE_LIMIT}`)

    const debtTags = [...collectGuardDebtTags(g.existingDebt), ...collectGuardReactDebtTags(g.existingDebt)]
    console.log(`  Debt:      ${debtTags.length > 0 ? debtTags.join(' | ') : 'clean (0 existing gate debt)'}`)

    if (g.cloneSiblings.length > 0) {
        const items = g.cloneSiblings.slice(0, 3).map(c => `${c.selfRange} (${c.lines}L) <-> ${c.peers.slice(0, 2).join(', ')}`).join(' ; ')
        console.log(`  Clones:    ${items}`)
    }
    if (g.coChangePartners.length > 0) {
        const items = g.coChangePartners.slice(0, 4).map(p => `${p.partner} (${Math.round(p.degree * 100)}%, ${p.sharedRevisions}c)`).join(', ')
        console.log(`  Co-Change: ${items}`)
    }
    if (g.untestedComplexCount > 0) {
        console.log(`  Coverage:  0 static test reachability (${g.untestedComplexCount} complex function(s))`)
    }
    if (g.stateSurface) printGuardStateSurface(g.stateSurface)
    console.log(`  Verify:    ${g.verifyCmd ? `\`${g.verifyCmd}\`` : '0 static test files linked (run `bun run typecheck` or add unit test)'}`)
}

// ============================================================================
// Import Path & Dependency Tracers (`--trace-path <from> <to>` / `--trace-dep <pkg>`)
// ============================================================================
export function printTracePathReport(res: TracePathResult, elapsedMs: number) {
    console.log(`\nImport Path Trace: ${res.from} -> ${res.to} (${elapsedMs}ms)`)
    if (!res.reachable) {
        console.log('  reachable: false (no import path exists)')
        return
    }
    if (res.hops.length === 0) {
        console.log('  reachable: true (same file, 0 hops)')
        return
    }
    const mode = res.runtimeOnlyReachable ? 'runtime' : 'includes type-only hop'
    console.log(`  reachable: true (${res.hops.length} hop(s), ${mode}):`)
    for (let i = 0; i < res.hops.length; i++) {
        const h = res.hops[i]
        const syms = h.symbols.length > 0 ? `  {${h.symbols.slice(0, 5).join(', ')}${h.symbols.length > 5 ? ', ...' : ''}}` : ''
        console.log(`  ${String(i + 1).padStart(2)}. ${h.from}:${h.line}  -[${h.kind}]->  ${h.to}${syms}`)
    }
}

export function printTraceDependencyReport(res: DependencyTraceResult, elapsedMs: number) {
    console.log(`\nDependency Trace: "${res.pkg}" (${res.siteCount} import site(s) across ${res.fileCount} file(s), ${elapsedMs}ms)`)
    if (res.siteCount === 0) {
        console.log('  0 import sites found in analyzed source roots.')
        return
    }
    if (res.symbolCounts.length > 0) {
        const top = res.symbolCounts.slice(0, 12).map(s => `${s.name}(${s.count})`).join(', ')
        const more = res.symbolCounts.length > 12 ? `, +${res.symbolCounts.length - 12} more` : ''
        console.log(`  Symbols: ${top}${more}`)
    }
    for (const s of res.sites) {
        const syms = s.symbols.length > 0 ? `  {${s.symbols.slice(0, 6).join(', ')}${s.symbols.length > 6 ? ', ...' : ''}}` : ''
        console.log(`  ${s.file}:${s.line}  [${s.kind}]  "${s.spec}"${syms}`)
    }
}

// ============================================================================
// Death-Iteration Engine Formatters
// (`--rule test-portability`, `--rule kill-signals`, `--distill`, `--compare`)
// ============================================================================
export function printTestPortability(port: TestPortabilityReport) {
    console.log(
        `\nTest Portability (${port.filesScanned} test files: seed=${port.seedCount}, mixed=${port.mixedCount}, white-box=${port.whiteBoxCount}):`,
    )
    const wb = port.entries.filter(e => e.classification === 'white-box')
    const mixed = port.entries.filter(e => e.classification === 'mixed')
    if (wb.length > 0) {
        console.log(`\n  White-Box Coupled Tests (bound to v1 internal structure, ${wb.length}):`)
        for (const e of wb) {
            console.log(`    [white-box] ${e.file} (${e.testCount} tests)  —  ${e.reasons.join(' | ')}`)
        }
    }
    if (mixed.length > 0) {
        console.log(`\n  Mixed Coupling Tests (localized v1 anchor, ${mixed.length}):`)
        for (const e of mixed) {
            console.log(`    [mixed    ] ${e.file} (${e.testCount} tests)  —  ${e.reasons.join(' | ')}`)
        }
    }
    if (port.seedCount > 0) {
        console.log(`\n  Portable Black-Box Seed Tests: ${port.seedCount} file(s) (0 internal module mocks, 0 test-only exports).`)
    }
}

export function printKillSignals(signals: readonly KillSignalEntry[], commandName = 'archray') {
    if (signals.length === 0) return
    const rewrites = signals.filter(s => s.signal === 'rewrite-candidate')
    const locals = signals.filter(s => s.signal === 'local-replace')
    const watches = signals.filter(s => s.signal === 'watch')

    console.log(
        `\nSubsystem Entropy / Kill Signals (rewrite-candidate=${rewrites.length}, local-replace=${locals.length}, watch=${watches.length}):`,
    )
    const printGroup = (title: string, items: readonly KillSignalEntry[]) => {
        if (items.length === 0) return
        console.log(`\n  ${title} (${items.length}):`)
        for (const k of items) {
            console.log(
                `    [score=${String(k.entropyScore).padStart(5)}] ${k.module} (${k.fileCount}f)  readiness=${k.readiness}  tests[seed=${k.seedTestCount}, mixed=${k.mixedTestCount}, wb=${k.whiteBoxTestCount}, untestedHot=${k.untestedHotCount}]`,
            )
            console.log(`      facts: ${k.reasons.join(' ; ')}`)
            console.log(`      distill: \`${commandName} --distill ${k.dirPath}\``)
        }
    }
    printGroup('Rewrite Candidates (multi-dimensional entropy + active churn)', rewrites)
    printGroup('Localized Replace (debt concentrated in <=2 files or <35% spread)', locals)
    printGroup('Watchlist', watches)
}

const DISTILL_ROT_FIELDS: ReadonlyArray<readonly [keyof ModuleGenePackage['v1Rot'], string]> = [
    ['violationsOut', 'outViol'],
    ['violationsIn', 'inViol'],
    ['fileCycles', 'fileCycles'],
    ['symbolCycles', 'symCycles'],
    ['multiWriters', 'multiWriters'],
    ['splitContainers', 'splitContainers'],
    ['splitExports', 'splitExports'],
    ['fanOut', 'fanOut'],
    ['hotFunctions', 'hotFn'],
    ['clones', 'clones'],
    ['shallowDirs', 'shallowDir'],
    ['reactArch', 'reactArch'],
    ['reactGraph', 'reactGraph'],
    ['constantParams', 'constParam'],
]

function formatDistillReactGeneLine(rg: ModuleGenePackage['reactGenes'][number]): string {
    const propsStr = rg.props.length > 0
        ? `props(${rg.props.slice(0, 5).join(',')}${rg.props.length > 5 ? ',…' : ''})`
        : 'props()'
    const subStr = rg.subscriptions.length > 0
        ? ` subs[${rg.subscriptions.slice(0, 4).map(s => s.fields.length > 0 ? `${s.hookName}.${s.fields.slice(0, 3).join('/')}` : s.hookName).join(', ')}]`
        : ''
    const kidsStr = rg.renderedChildren.length > 0
        ? ` renders[${rg.renderedChildren.slice(0, 5).join(', ')}${rg.renderedChildren.length > 5 ? ',…' : ''}]`
        : ''
    return `${rg.file}:${rg.line}  ${rg.name} [LCOM4=${rg.lcom4}, st=${rg.stateCount}, eff=${rg.effectCount}] ${propsStr}${subStr}${kidsStr}`
}

function printDistillReactAndStateGenes(pkg: ModuleGenePackage) {
    if (pkg.reactGenes.length > 0) {
        console.log(`\n  React Component Genes (${pkg.reactGenes.length}):`)
        for (const rg of pkg.reactGenes.slice(0, 12)) {
            console.log(`    ${formatDistillReactGeneLine(rg)}`)
        }
        if (pkg.reactGenes.length > 12) console.log(`    ... +${pkg.reactGenes.length - 12} more`)
    }
    if (pkg.stateContracts && pkg.stateContracts.length > 0) {
        console.log(`\n  Unified State Contracts (${pkg.stateContracts.length}):`)
        for (const sc of pkg.stateContracts.slice(0, 12)) {
            console.log(`    [${sc.role.padEnd(5)}/${sc.library}] ${sc.file}:${sc.line}  ${sc.name}  (extReaders=${sc.externalReaders}, extWriters=${sc.externalWriters})`)
        }
        if (pkg.stateContracts.length > 12) console.log(`    ... +${pkg.stateContracts.length - 12} more`)
    }
}

function printDistillContractsAndDeps(pkg: ModuleGenePackage) {
    console.log(`\n1. External Contracts (${pkg.externalContracts.length}, implementation bodies stripped):`)
    if (pkg.externalContracts.length === 0) {
        console.log('  (0 external production importers — entry point or isolated leaf)')
    }
    else {
        for (const c of pkg.externalContracts) {
            const callers = c.sampleCallers.slice(0, 3).join(', ')
            const more = c.externalCallerCount > 3 ? ` +${c.externalCallerCount - 3}` : ''
            console.log(`  [${String(c.externalCallerCount).padStart(2)} callers] ${c.file}:${c.line}  ${c.signature}`)
            console.log(`               callers: ${callers}${more}`)
        }
    }
    if (pkg.testOnlyExports.length > 0) {
        console.log(`\n  Test-Only Exports (0 production callers; v1 test coupling, ${pkg.testOnlyExports.length}):`)
        for (const t of pkg.testOnlyExports.slice(0, 15)) {
            console.log(`    ${t.file}:${t.line}  ${t.symbol}  <- ${t.testFiles.join(', ')}`)
        }
        if (pkg.testOnlyExports.length > 15) {
            console.log(`    ... +${pkg.testOnlyExports.length - 15} more`)
        }
    }

    console.log(`\n2. Upstream Dependencies (packages=${pkg.upstreamPackages.length}, internal-modules=${pkg.upstreamModules.length}):`)
    if (pkg.upstreamPackages.length > 0) {
        console.log(`  Packages: ${pkg.upstreamPackages.map(p => `${p.pkg}(${p.fileCount}f)`).join(', ')}`)
    }
    for (const m of pkg.upstreamModules) {
        const illegalTag = m.illegalEdgeCount > 0 ? `  [ILLEGAL: ${m.illegalEdgeCount} edge(s)]` : ''
        console.log(`  Module:   ${m.module} (${m.edgeCount} edge(s))${illegalTag}  e.g. ${m.sampleTargets.join(', ')}`)
    }
}

function printDistillSideEffects(sideEffects: ModuleGenePackage['sideEffects']) {
    console.log(`\n3. Persistence & Side-Effect Boundaries (${sideEffects.length}):`)
    if (sideEffects.length === 0) {
        console.log('  (pure logic / no fs, ipc, child_process, network, storage, or multi-writer state detected)')
        return
    }
    const byKind = new Map<string, typeof sideEffects>()
    for (const s of sideEffects) {
        let list = byKind.get(s.kind)
        if (!list) {
            list = []
            byKind.set(s.kind, list)
        }
        list.push(s)
    }
    for (const [kind, items] of byKind) {
        console.log(`  [${kind}] (${items.length}):`)
        for (const item of items.slice(0, 12)) {
            const det = item.detail ? `  (${item.detail})` : ''
            console.log(`    ${item.file}:${item.line}  ${item.api}${det}`)
        }
        if (items.length > 12) console.log(`    ... +${items.length - 12} more`)
    }
}

function printDistillPitfallsAndSeeds(pkg: ModuleGenePackage) {
    console.log(`\n4. Historical Pitfalls (git fix commits=${pkg.fixCommits.length}/${pkg.fixCommitsScanned} scanned, external hidden co-changes=${pkg.hiddenExternalCoChanges.length}):`)
    for (const c of pkg.fixCommits) {
        console.log(`  ${c.date} ${c.sha}  ${c.subject}`)
    }
    if (pkg.hiddenExternalCoChanges.length > 0) {
        console.log('  Hidden External Co-Changes:')
        for (const p of pkg.hiddenExternalCoChanges.slice(0, 10)) {
            console.log(`    ${Math.round(p.degree * 100)}% (${p.sharedCommits}c)  ${p.localFile}  <->  ${p.externalFile}`)
        }
    }

    console.log(
        `\n5. Verification Seeds (seed=${pkg.seedTests.length}, mixed=${pkg.mixedTests.length}, white-box=${pkg.whiteBoxTests.length}, untested-hot=${pkg.untestedHotspots.length}):`,
    )
    if (pkg.seedTests.length > 0) {
        console.log('  Portable Black-Box Seed Tests:')
        for (const t of pkg.seedTests) {
            console.log(`    [seed/${t.coverage.padEnd(10)}] ${t.file} (${t.testCount} tests)`)
        }
    }
    if (pkg.mixedTests.length > 0) {
        console.log('  Mixed Tests (localized v1 coupling):')
        for (const t of pkg.mixedTests) {
            console.log(`    [mixed/${t.coverage.padEnd(10)}] ${t.file} (${t.testCount} tests)  —  ${t.reasons.join(' | ')}`)
        }
    }
    if (pkg.whiteBoxTests.length > 0) {
        console.log('  White-Box Tests (bound to v1 internals):')
        for (const t of pkg.whiteBoxTests) {
            console.log(`    [wb/${t.coverage.padEnd(10)}] ${t.file} (${t.testCount} tests)  —  ${t.reasons.join(' | ')}`)
        }
    }
    if (pkg.untestedHotspots.length > 0) {
        console.log('  Untested Complex Functions (coverage gaps before rewrite):')
        for (const u of pkg.untestedHotspots.slice(0, 10)) {
            console.log(`    CRAP=${String(u.crap).padStart(5)}  cog=${String(u.cognitive).padStart(2)} cc=${String(u.cyclomatic).padStart(2)}  ${u.file}:${u.line}  ${u.name}`)
        }
    }
    console.log(`  Seed Verify Cmd: ${pkg.seedTestCommand ? `\`${pkg.seedTestCommand}\`` : '(none — add black-box seed tests before replacing v1)'}`)
}

export function printDistillReport(pkg: ModuleGenePackage, elapsedMs: number) {
    console.log(`\nModule Gene Spec: ${pkg.scopePath} (${pkg.scopeKind}, ${pkg.fileCount} files, ${pkg.totalLines} lines, ${elapsedMs}ms)`)
    console.log(
        `  Surface:   ${pkg.exportedSymbolCount} exports (external=${pkg.externalContractCount}, internal-only=${pkg.internalOnlyExportCount}, test-only=${pkg.testOnlyExportCount})`,
    )
    if (pkg.killSignal) {
        const k = pkg.killSignal
        console.log(
            `  Entropy:   signal=${k.signal} | readiness=${k.readiness} | score=${k.entropyScore} | ${k.reasons.join(' ; ')}`,
        )
    }
    const rotParts = DISTILL_ROT_FIELDS
        .filter(([key]) => pkg.v1Rot[key] > 0)
        .map(([key, label]) => `${label}=${pkg.v1Rot[key]}`)
    console.log(`  v1 Rot:    ${rotParts.length > 0 ? rotParts.join(' | ') : 'none'}`)
    printDistillReactAndStateGenes(pkg)
    printDistillContractsAndDeps(pkg)
    printDistillSideEffects(pkg.sideEffects)
    printDistillPitfallsAndSeeds(pkg)
}

function printGenerationSeedAndTestRun(cmp: GenerationComparison) {
    if (cmp.seedTests) {
        const st = cmp.seedTests
        const sSign = st.delta > 0 ? `+${st.delta}` : String(st.delta)
        const lSign = st.lowSignalDelta > 0 ? `+${st.lowSignalDelta}` : String(st.lowSignalDelta)
        console.log(
            `\n  Verification Seeds:  seed=${st.v1Count} -> ${st.v2Count} (${sSign}) | low-signal=${st.v1LowSignal} -> ${st.v2LowSignal} (${lSign})`,
        )
        if (st.recommendedCommand) {
            console.log(`  Seed Verify Cmd:     \`${st.recommendedCommand}\``)
        }
    }
    if (cmp.missingExternalContracts.length > 0) {
        console.log(`\n  Missing External Contracts (${cmp.missingExternalContracts.length}):`)
        for (const c of cmp.missingExternalContracts.slice(0, 15)) console.log(`    - ${c}`)
    }
    if (cmp.testRun) {
        const tr = cmp.testRun
        console.log(
            `\n  Test Run (${tr.passed ? 'PASS' : 'FAIL'}, exit=${tr.exitCode}, ${tr.elapsedMs}ms): \`${tr.command}\``,
        )
        if (!tr.passed) {
            for (const line of tr.outputTail) console.log(`    ${line}`)
        }
    }
}

export function printGenerationCompareReport(cmp: GenerationComparison, elapsedMs: number) {
    const scopeTag = cmp.scope ? ` [scope: ${cmp.scope}]` : ''
    console.log(`\nGeneration Comparison (${cmp.mode}): ${cmp.v1Label} -> ${cmp.v2Label}${scopeTag} (${elapsedMs}ms)`)
    console.log(`  ${'Metric'.padEnd(20)} ${'v1'.padStart(8)} ${'v2'.padStart(8)} ${'Delta'.padStart(10)}`)
    for (const d of cmp.deltas) {
        const sign = d.delta > 0 ? `+${d.delta}` : String(d.delta)
        const pct = d.pct !== null && d.delta !== 0 ? ` (${d.pct > 0 ? '+' : ''}${d.pct}%)` : ''
        console.log(`  ${d.name.padEnd(20)} ${String(d.v1).padStart(8)} ${String(d.v2).padStart(8)} ${(sign + pct).padStart(10)}`)
    }
    printGenerationSeedAndTestRun(cmp)
    if (cmp.gains.length > 0) {
        console.log(`\n  Gains (${cmp.gains.length}):`)
        for (const g of cmp.gains) console.log(`    + ${g}`)
    }
    if (cmp.blockers.length > 0) {
        console.log(`\n  Blockers (${cmp.blockers.length}):`)
        for (const b of cmp.blockers) console.log(`    ! ${b}`)
    }
    console.log(`\nVerdict: ${cmp.verdict}`)
}

export function printMutationReport(mut: MutationReport, elapsedMs: number): boolean {
    const sampleTag = mut.sampled ? ` (sampled ${mut.mutantsRun}/${mut.totalCandidates})` : ''
    const scoreStr = mut.score !== null ? `${mut.score}%` : 'n/a'
    console.log(
        `\nMutation Test (${mut.mode}: ${mut.target}, ${elapsedMs}ms${sampleTag}): score=${scoreStr}  killed=${mut.killed}  timeout=${mut.timeout}  survived=${mut.survived}  no-tests=${mut.noTests}`,
    )

    if (mut.totalCandidates === 0) {
        console.log('  0 mutable logic sites found in target.')
        return false
    }

    if (mut.files.length > 0) {
        console.log('\n  Per-File Summary:')
        for (const f of mut.files) {
            if (!f.baselinePassed) {
                console.log(`    [BASE-FAIL] ${f.file}  (${f.baselineError ?? 'baseline test failed'})  tests: ${f.testFiles.join(', ')}`)
                continue
            }
            const sc = f.score !== null ? `${f.score}%`.padStart(6) : '   n/a'
            const testLabel = f.testFiles.length > 0 ? `${f.testFiles.length} test file(s), base=${f.baselineMs}ms` : '0 test files'
            console.log(
                `    ${sc}  ${f.file}  (killed=${f.killed}, timeout=${f.timeout}, survived=${f.survived}, no-tests=${f.noTests}; ${testLabel})`,
            )
        }
    }

    if (mut.survivors.length > 0) {
        console.log(`\n  Surviving / Uncovered Mutants (${mut.survivors.length}):`)
        for (const r of mut.survivors) {
            const m = r.mutant
            const tag = r.status === 'no-tests' ? 'NO-TESTS' : 'SURVIVED'
            console.log(
                `    [${tag}] [${m.operator.padEnd(10)}] ${m.file}:${m.line}:${m.col}  ${JSON.stringify(m.original)} -> ${JSON.stringify(m.replacement)}`,
            )
            console.log(`               line: ${m.snippet}`)
        }
    }

    const hasFailures = mut.survived > 0 || mut.noTests > 0 || mut.baselineFailedFiles.length > 0
    if (!hasFailures) {
        console.log(`\nPASS (--mutation ${mut.target}): 100% of ${mut.mutantsRun} mutant(s) killed.`)
    }
    return hasFailures
}

// ============================================================================
// Global Topology & Runtime Impact Formatters
// (`--rule boot`, `--rule reactive`, `--rule contracts`, `--rule gravity`)
// ============================================================================
function printBootLeakReport(bl: BootLeakReport): number {
    const total = bl.vendorLeaks.length + bl.lazyBarrelLeaks.length + bl.startupWaterfalls.length
    console.log(`\nBoot-Graph Leak & Startup Audit (${bl.bootEntries.length} entry, ${bl.bootFileCount} static boot files):`)
    if (bl.vendorLeaks.length > 0) {
        console.log(`\n  Heavy Vendor / Forbidden Boot Leaks (${bl.vendorLeaks.length}):`)
        for (const v of bl.vendorLeaks) {
            const kb = v.estimatedBytes > 0 ? `${Math.round(v.estimatedBytes / 1024)}KB` : v.kind === 'forbidden-boot-import' ? 'forbidden' : 'known-heavy'
            console.log(`    [${kb.padStart(11)}] ${v.vendor}  <-  ${v.culpritFile}:${v.line}`)
            console.log(`                  chain: ${v.chain.join(' -> ')}`)
            console.log(`                  fix:   ${v.fix}`)
        }
    }
    if (bl.lazyBarrelLeaks.length > 0) {
        console.log(`\n  Lazy Barrel Static Re-Export Leaks (${bl.lazyBarrelLeaks.length}):`)
        for (const l of bl.lazyBarrelLeaks) {
            const vendors = l.pulledHeavyVendors.length > 0 ? ` pulls=[${l.pulledHeavyVendors.join(', ')}]` : ''
            console.log(`    ${l.barrelFile}:${l.line} -> ${l.targetFile}  {${l.exportedNames.join(', ')}} (${l.subtreeFileCount} files${vendors})`)
            console.log(`      fix: ${l.fix}`)
        }
    }
    if (bl.startupWaterfalls.length > 0) {
        console.log(`\n  Startup Critical-Path Waterfalls (${bl.startupWaterfalls.length}):`)
        for (const w of bl.startupWaterfalls) {
            console.log(`    [${w.kind.padEnd(21)}] ${w.file}:${w.line}  ${w.detail}`)
            console.log(`      fix: ${w.fix}`)
        }
    }
    return total
}

function printReactiveStoreSliceHints(hints: ReactiveStormReport['storeSliceHints']) {
    if (hints.length === 0) return
    console.log(`\n  Consumer-Driven Store Slicing Radar (${hints.length} large store(s)):`)
    for (const h of hints) {
        console.log(`    ${h.file}  ${h.storeName} (${h.totalFields} fields, ${h.subscriberCount} subs):`)
        if (h.unusedOutsideFields.length > 0) {
            console.log(`      unused-outside (${h.unusedOutsideFields.length}): ${h.unusedOutsideFields.slice(0, 10).join(', ')}${h.unusedOutsideFields.length > 10 ? ', ...' : ''}`)
        }
        for (const sl of h.singleConsumerSlices.slice(0, 6)) {
            console.log(`      exclusive -> ${sl.consumerGroup} (${sl.fields.length}): ${sl.fields.slice(0, 8).join(', ')}${sl.fields.length > 8 ? ', ...' : ''}`)
        }
    }
}

function printReactiveStormReport(rs: ReactiveStormReport): number {
    const total = rs.unbatchedWrites.length + rs.broadcastInList.length + rs.selectorCollectionLeaks.length
    console.log(
        `\nReactive Topology Audit (${rs.detectedReactiveStores.length} stores, ${rs.detectedBroadcastHooks.length} broadcast hooks):`,
    )
    if (rs.unbatchedWrites.length > 0) {
        console.log(`\n  Unbatched Multi-Write Bursts (${rs.unbatchedWrites.length}):`)
        for (const u of rs.unbatchedWrites) {
            console.log(
                `    [amp=${String(u.amplification).padStart(4)}] ${u.file}:${u.line}  ${u.container}.${u.method}()  (${u.writeCount}w x ${u.subscriberCount} subs: ${u.fields.slice(0, 6).join(', ')}${u.fields.length > 6 ? ', ...' : ''})`,
            )
            console.log(`      fix: ${u.fix}`)
        }
    }
    if (rs.broadcastInList.length > 0) {
        console.log(`\n  Broadcast Subscriptions in List Items (${rs.broadcastInList.length}):`)
        for (const b of rs.broadcastInList) {
            console.log(`    ${b.file}:${b.line}  ${b.component} calls ${b.hookName}()  [in list: ${b.renderedInListBy.slice(0, 2).join(', ')}]`)
            console.log(`      fix: ${b.fix}`)
        }
    }
    if (rs.selectorCollectionLeaks.length > 0) {
        console.log(`\n  Shallow-Breaking / Unstable Collection Selectors (${rs.selectorCollectionLeaks.length}):`)
        for (const s of rs.selectorCollectionLeaks) {
            console.log(`    ${s.file}:${s.line}  ${s.component} (${s.hookName}): ${s.detail}`)
            console.log(`      fix: ${s.fix}`)
        }
    }
    printReactiveStoreSliceHints(rs.storeSliceHints)
    return total
}

function printContractsReport(cr: ContractGraphReport): number {
    console.log(`\nCross-Process Contract Reachability (${cr.totalEndpoints} endpoints across ${cr.byContract.length} contract(s)):`)
    for (const c of cr.byContract) {
        console.log(`  - ${c.name}: ${c.total} endpoints, ${c.dead} dead`)
    }
    if (cr.deadEndpoints.length > 0) {
        console.log(`\n  Dead / Orphan Endpoints (${cr.deadEndpoints.length}):`)
        for (const d of cr.deadEndpoints) {
            console.log(
                `    [${d.kind.padEnd(24)}] ${d.contractName}  ${d.endpoint} (${d.endpointKind} -> ${d.channelRef})  ${d.contractFile}:${d.line}`,
            )
            console.log(`      fix: ${d.fix}`)
        }
    }
    if (cr.parityGaps.length > 0) {
        console.log(`\n  Sibling Implementation Parity Gaps (${cr.parityGaps.length}):`)
        for (const p of cr.parityGaps) {
            console.log(
                `    [${p.groupName}] ${p.symbol}${p.sourceModule ? ` (${p.sourceModule})` : ''}: present in [${p.presentIn.join(', ')}], missing in [${p.missingIn.map(m => m.id).join(', ')}]`,
            )
            console.log(`      fix: ${p.fix}`)
        }
    }
    return cr.deadEndpoints.length
}

function printGravityReport(gr: GravityReport): number {
    console.log(`\nHot-Path Gravity & Drift Radar:`)
    if (gr.hotspots.length > 0) {
        console.log(`\n  Top Impact-Gravity Files (${gr.hotspots.length}):`)
        for (const h of gr.hotspots.slice(0, 15)) {
            console.log(
                `    [${h.tier.padEnd(7)} ${String(h.score).padStart(3)}] ${h.file}  (${h.reasons.join(', ')})`,
            )
        }
    }
    if (gr.parallelDriftClusters.length > 0) {
        console.log(`\n  Parallel Implementation Drift Clusters (${gr.parallelDriftClusters.length}):`)
        for (const c of gr.parallelDriftClusters) {
            console.log(
                `    [${c.files.length} files | ${c.coChangeCommits} co-changes | ${c.totalFixCommits} fixes | ${c.sharedCloneGroups} clones] ${c.files.join(', ')}`,
            )
            console.log(`      fix: ${c.fix}`)
        }
    }
    if (gr.shotgunSpreads.length > 0) {
        console.log(`\n  Shotgun Discriminant Spreads (${gr.shotgunSpreads.length}):`)
        for (const s of gr.shotgunSpreads) {
            console.log(`    [${s.fileCount} files] union(${s.values.join(' | ')})`)
            console.log(`      files: ${s.files.slice(0, 8).join(', ')}${s.files.length > 8 ? `, +${s.files.length - 8} more` : ''}`)
            console.log(`      fix:   ${s.fix}`)
        }
    }
    return gr.parallelDriftClusters.length + gr.shotgunSpreads.length
}

function printLifecycleLeakReport(lr: LifecycleLeakReport): number {
    console.log(
        `\nLifecycle & Teardown Symmetry Audit (${lr.uncleanedResources} uncleaned, ${lr.poisonedGates} poisoned gates, ${lr.unisolatedFanouts} unisolated fanouts):`,
    )
    if (lr.findings.length > 0) {
        for (const f of lr.findings) {
            const td = f.teardownMethod ? ` (teardown: ${f.teardownMethod})` : ''
            console.log(`  [${f.kind.padEnd(22)}] ${f.file}:${f.line}  ${f.owner}.${f.resource}${td}`)
            console.log(`    detail: ${f.detail}`)
            console.log(`    fix:    ${f.fix}`)
        }
    }
    return lr.findings.length
}

function printPlatformHygieneReport(pr: PlatformHygieneReport): number {
    console.log(`\nPlatform Boundary & Runtime Hygiene Audit (${pr.findings.length} finding(s)):`)
    if (pr.findings.length > 0) {
        for (const f of pr.findings) {
            console.log(`  [${f.kind.padEnd(21)}] ${f.file}:${f.line}  ${f.symbol}`)
            console.log(`    detail: ${f.detail}`)
            console.log(`    fix:    ${f.fix}`)
        }
    }
    return pr.findings.length
}

function printAsyncRaceReport(ar: AsyncRaceReport): number {
    const errors = ar.findings.filter(f => f.severity === 'error')
    const advisories = ar.findings.filter(f => f.severity === 'advisory')
    console.log(
        `\nAsync Race & State-Machine Guard Audit (${ar.staleWrites} stale write-after-await, ${ar.wallClockRaces} wall-clock race, ${ar.unserializedMutators} advisory):`,
    )
    if (errors.length > 0) {
        console.log(`\n  Errors (${errors.length}):`)
        for (const f of errors) {
            const guard = f.guardHint ? ` [guards: ${f.guardHint}]` : ''
            console.log(`    [${f.kind.padEnd(22)}] ${f.file}:${f.line}  ${f.owner}.${f.method}() -> ${f.mutatedField}${guard}`)
            console.log(`      fix: ${f.fix}`)
        }
    }
    if (advisories.length > 0) {
        console.log(`\n  Advisory (${advisories.length}):`)
        for (const f of advisories.slice(0, 20)) {
            console.log(`    [${f.kind.padEnd(25)}] ${f.file}:${f.line}  ${f.owner}.${f.method}() -> ${f.mutatedField}`)
            console.log(`      fix: ${f.fix}`)
        }
        if (advisories.length > 20) console.log(`    ... (+${advisories.length - 20} more)`)
    }
    return errors.length
}

function printKeepAliveLeakReport(kr: KeepAliveLeakReport): number {
    console.log(
        `\nKeepAlive Hidden-View Leak Audit (${kr.keepAliveRoots.length} roots, ${kr.hostedComponents} hosted components, ${kr.unguardedEffects} unguarded effects, ${kr.unguardedSubscriptions} advisory subscriptions):`,
    )
    if (kr.findings.length > 0) {
        for (const f of kr.findings) {
            const tag = f.severity === 'advisory' ? 'advisory' : 'error'
            console.log(`  [${tag.padEnd(8)} ${f.resource.padEnd(26)}] ${f.file}:${f.line}  ${f.component}`)
            console.log(`    chain: ${f.keepAliveChain.join(' -> ')}`)
            console.log(`    fix:   ${f.fix}`)
        }
    }
    return kr.unguardedEffects
}

function printIoResilienceReport(ir: IoResilienceReport): number {
    const errors = ir.findings.filter(f => f.severity === 'error')
    const advisories = ir.findings.filter(f => f.severity === 'advisory')
    console.log(
        `\nI/O Resilience & Memory Safety Audit (${ir.filesScanned} files: ${errors.length} errors, ${advisories.length} advisory):`,
    )
    if (errors.length > 0) {
        for (const f of errors) {
            console.log(`  [${f.kind.padEnd(27)}] ${f.file}:${f.line}  ${f.symbol}`)
            console.log(`    detail: ${f.detail}`)
            console.log(`    fix:    ${f.fix}`)
        }
    }
    if (advisories.length > 0) {
        console.log(`\n  Advisory (${advisories.length}):`)
        for (const f of advisories.slice(0, 20)) {
            console.log(`    [${f.kind.padEnd(27)}] ${f.file}:${f.line}  ${f.symbol}`)
        }
        if (advisories.length > 20) console.log(`    ... (+${advisories.length - 20} more)`)
    }
    return errors.length
}

function printTestHygieneReport(tr: TestHygieneReport): number {
    const errors = tr.findings.filter(f => f.severity === 'error')
    const advisories = tr.findings.filter(f => f.severity === 'advisory')
    console.log(
        `\nTest & CI Hygiene Audit (${tr.filesScanned} test files: ${errors.length} errors, ${advisories.length} advisory):`,
    )
    if (errors.length > 0) {
        for (const f of errors) {
            console.log(`  [${f.kind.padEnd(22)}] ${f.file}:${f.line}`)
            console.log(`    detail: ${f.detail}`)
            console.log(`    fix:    ${f.fix}`)
        }
    }
    if (advisories.length > 0) {
        console.log(`\n  Advisory (${advisories.length}):`)
        for (const f of advisories.slice(0, 25)) {
            console.log(`    [${f.kind.padEnd(22)}] ${f.file}:${f.line}  ${f.detail}`)
        }
        if (advisories.length > 25) console.log(`    ... (+${advisories.length - 25} more)`)
    }
    return errors.length
}

function printFileStateXRay(report: ArchReport, file: string) {
    const surface = getFileStateSurface(report.stateIr, file)
    if (surface.owned.length === 0 && surface.reads.length === 0 && surface.writes.length === 0) return
    const readersByEntity = new Map<string, number>()
    const writersByEntity = new Map<string, number>()
    for (const r of report.stateIr.reads) readersByEntity.set(r.entityId, (readersByEntity.get(r.entityId) ?? 0) + 1)
    for (const w of report.stateIr.writes) writersByEntity.set(w.entityId, (writersByEntity.get(w.entityId) ?? 0) + 1)
    console.log(`\nUnified State X-Ray (owned=${surface.owned.length}, reads=${surface.reads.length}, writes=${surface.writes.length}):`)
    for (const e of surface.owned.slice(0, 10)) {
        const tags = [e.library, ...(e.isDerived ? ['derived'] : []), ...(e.isServerState ? ['server'] : [])].join('/')
        console.log(`  own   :${e.line}  [${tags}] ${e.name}  (readers=${readersByEntity.get(e.id) ?? 0}, writers=${writersByEntity.get(e.id) ?? 0})`)
    }
    if (surface.owned.length > 10) console.log(`  ... (+${surface.owned.length - 10} more owned entities)`)
    for (const r of surface.reads.slice(0, 8)) {
        const fieldStr = r.site.fields && r.site.fields.length > 0 ? `.{${r.site.fields.slice(0, 4).join(',')}}` : ''
        console.log(`  read  :${r.site.line}  ${r.site.symbol} <- [${r.entity.library}] ${r.entity.name}${fieldStr} (${r.entity.file})  [total R=${r.totalReaders}, W=${r.totalWriters}]`)
    }
    if (surface.reads.length > 8) console.log(`  ... (+${surface.reads.length - 8} more reads)`)
    for (const w of surface.writes.slice(0, 8)) {
        console.log(`  write :${w.site.line}  ${w.site.symbol} -> [${w.entity.library}] ${w.entity.name} (${w.site.kind}, ${w.entity.file})  [total R=${w.totalReaders}, W=${w.totalWriters}]`)
    }
    if (surface.writes.length > 8) console.log(`  ... (+${surface.writes.length - 8} more writes)`)
}

function printTopStateIrEntities(ir: StateIrReport) {
    if (ir.entities.length === 0) return
    const readers = new Map<string, number>()
    const writers = new Map<string, number>()
    for (const r of ir.reads) readers.set(r.entityId, (readers.get(r.entityId) ?? 0) + 1)
    for (const w of ir.writes) writers.set(w.entityId, (writers.get(w.entityId) ?? 0) + 1)
    const ranked = [...ir.entities].sort((a, b) =>
        ((readers.get(b.id) ?? 0) + (writers.get(b.id) ?? 0))
        - ((readers.get(a.id) ?? 0) + (writers.get(a.id) ?? 0))
        || a.id.localeCompare(b.id),
    )
    console.log(`\n  Top Shared State Entities (showing ${Math.min(ranked.length, 20)} of ${ranked.length}):`)
    for (const e of ranked.slice(0, 20)) {
        const label = [e.library, ...(e.isDerived ? ['derived'] : []), ...(e.isServerState ? ['server'] : [])].join('/')
        console.log(`    [${label.padEnd(14)}] ${e.file}:${e.line}  ${e.name}  (R=${readers.get(e.id) ?? 0}, W=${writers.get(e.id) ?? 0})`)
    }
}

function printStateIrReport(ir: StateIrReport): number {
    const libs = ir.librariesDetected.length > 0 ? ir.librariesDetected.join(', ') : 'none'
    console.log(
        `\nUnified State IR (${ir.entities.length} entities, ${ir.reads.length} reads, ${ir.writes.length} writes, ${ir.derivedEdges.length} derived edges; libs: ${libs}):`,
    )
    if (ir.crossLibraryCycles.length > 0) {
        console.log(`\n  Cross-Library / Cross-File State Cycles (${ir.crossLibraryCycles.length}):`)
        for (const c of ir.crossLibraryCycles) {
            console.log(`    [${c.libraries.join(' <-> ')}] ${c.file}:${c.line}  ${c.names.join(' -> ')}`)
            console.log(`      detail: ${c.detail}`)
            console.log(`      fix:    ${c.fix}`)
        }
    }
    if (ir.scatteredWriters.length > 0) {
        console.log(`\n  Scattered External Writers (${ir.scatteredWriters.length}):`)
        for (const sw of ir.scatteredWriters.slice(0, 15)) {
            console.log(`    [${sw.library}] ${sw.file}:${sw.line}  ${sw.name}  (${sw.totalExternalWrites} writes across ${sw.externalWriterFiles.length} external files)`)
        }
    }
    if (ir.writeOnlyEntities.length > 0) {
        console.log(`\n  Write-Only Entities (${ir.writeOnlyEntities.length}, 0 readers):`)
        for (const e of ir.writeOnlyEntities.slice(0, 15)) {
            console.log(`    [${e.library}] ${e.file}:${e.line}  ${e.name}`)
        }
    }
    if (ir.readOnlyEntities.length > 0) {
        console.log(`\n  Never-Written Entities (${ir.readOnlyEntities.length}, 0 writers):`)
        for (const e of ir.readOnlyEntities.slice(0, 15)) {
            console.log(`    [${e.library}] ${e.file}:${e.line}  ${e.name}`)
        }
    }
    printTopStateIrEntities(ir)
    return ir.crossLibraryCycles.length
}

export function printPoiSemanticReport(poi: PoiSemanticReport): number {
    console.log(
        `\nPOI Semantic State Analysis (${poi.filesScanned} files: ${poi.errorCount} error(s), ${poi.warnCount} warn(s), ${poi.maskedCount} masked by R8 escape)`,
    )
    if (poi.findings.length > 0) {
        const sorted = [...poi.findings].sort((a, b) =>
            Number(a.severity !== 'error') - Number(b.severity !== 'error')
            || a.file.localeCompare(b.file)
            || a.line - b.line,
        )
        for (const f of sorted) {
            const peer = f.peerFile ? `  (peer: ${f.peerFile}:${f.peerLine})` : ''
            console.log(`  [${f.severity.toUpperCase()}][${f.kind}] ${f.file}:${f.line}  ${f.container}.${f.symbol}${peer}`)
            console.log(`    detail: ${f.detail}`)
            console.log(`    fix:    ${f.fix}`)
        }
    }
    if (poi.masked.length > 0) {
        console.log(`\n  Locally Masked Candidates (${poi.masked.length} — R8 escape taint prevented false positives):`)
        for (const m of poi.masked.slice(0, 20)) {
            console.log(`    [masked:${m.maskedBy}] ${m.file}:${m.line}  ${m.container}.${m.symbol} (${m.kind})`)
        }
        if (poi.masked.length > 20) {
            console.log(`    ... (+${poi.masked.length - 20} more masked)`)
        }
    }
    return poi.errorCount
}

export function printScarsReport(scars: ScarReport): number {
    const s = scars.summary
    const parts = Object.entries(s.byKind)
        .filter(([, v]) => v > 0)
        .map(([k, v]) => `${k}=${v}`)
    console.log(
        `\nEntropy Scars Inventory (${s.total} scar(s)${parts.length > 0 ? `: ${parts.join(', ')}` : ''}; ${s.unusedIgnores} unused @archray-ignore)`,
    )
    if (scars.unusedIgnores.length > 0) {
        console.log(`\n  Unused @archray-ignore Directives (${scars.unusedIgnores.length} — FAIL):`)
        for (const u of scars.unusedIgnores) {
            const ruleTag = u.targetRule ? ` [rule: ${u.targetRule}]` : ''
            console.log(`    - ${u.file}:${u.line}${ruleTag}  ${u.snippet}`)
        }
    }
    if (scars.items.length > 0) {
        const byFile = Object.entries(scars.perFile).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        console.log(`\n  Top Scarred Files (${byFile.length} file(s)):`)
        for (const [file, count] of byFile.slice(0, 15)) {
            const fileKinds = new Map<string, number>()
            for (const item of scars.items) {
                if (item.file === file) fileKinds.set(item.kind, (fileKinds.get(item.kind) ?? 0) + 1)
            }
            const tag = [...fileKinds.entries()].map(([k, v]) => `${k}:${v}`).join(', ')
            console.log(`    ${String(count).padStart(4)}  ${file}  (${tag})`)
        }
        if (byFile.length > 15) {
            console.log(`    ... (+${byFile.length - 15} more files)`)
        }
    }
    return s.unusedIgnores
}

export function printGateReport(ev: GateEvaluation, elapsedMs: number, cmd: string = 'archray'): void {
    console.log(`\nArchray Causal Gate Dashboard (${elapsedMs}ms, mode: ${ev.mode})`)
    console.log(formatGateDashboard(ev, cmd))
}
