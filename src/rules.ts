// Architecture rules, Function–State cohesion checks, ratchet comparator, and root-cause hub analyzer.
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { FileClassification, ArchrayConfig, ResolvedArchrayConfig } from './config'
import type { ApiHygieneReport } from './apiHygiene'
import type { AsyncRaceReport } from './asyncRace'
import type { BootLeakReport } from './bootLeak'
import type { ContractGraphReport } from './contractGraph'
import type { DeadCodeReport } from './dead'
import type { KillSignalEntry } from './distill'
import type { DupeReport } from './dupes'
import type { FrontendGrandmasterReport } from './frontendRules'
import type { GateEvaluation } from './gates'
import type { GitHistoryReport } from './gitHistory'
import type { GravityReport } from './gravity'
import type { IoResilienceReport } from './ioResilience'
import type { KeepAliveLeakReport } from './keepAliveLeak'
import type { LifecycleLeakReport } from './lifecycleLeak'
import type { PlatformHygieneReport } from './platformHygiene'
import type { PoiSemanticReport } from './poiSemantic'
import type { ScarReport, ScarSummary, SemanticFacts } from './semanticFacts'
import type {
    BuildGraphOptions,
    ContainerCohesion,
    DepEdge,
    EdgeKind,
    ExportCallerCluster,
    FunctionComplexity,
    FunctionStateGraph,
    SharedStateWriters,
    TestImpact,
} from './graph'
import type { LowSignalTestReport } from './lowSignalTests'
import type { ReactGraphReport } from './reactGraph'
import type { ReactHealthReport } from './reactHealth'
import type { ReactiveStormReport } from './reactiveStorm'
import type { ShallowDirEntry } from './shallowDirs'
import type { StateIrReport } from './stateIr'
import type { TestHygieneReport } from './testHygiene'
import type { TestPortabilityReport } from './testPortability'
import type { UntestedHotspot } from './untested'
import {
    DEFAULT_LIMITS,
    ensureResolvedConfig,
    matchesExternalPackage,
    resolveConfig,
} from './config'
import { detectConstantParameters, detectTestOnlyExports, scanTestImportedSymbols } from './apiHygiene'
import { REACT_HOOK_WARN, REACT_PROP_WARN } from './complexity'
import { EMPTY_DEAD_REPORT, runKnip } from './dead'
import { detectKillSignals } from './distill'
import { detectLogicClones } from './dupes'
import { evaluateGates } from './gates'
import { analyzeGitHistory, EMPTY_GIT_HISTORY } from './gitHistory'
import { buildFunctionStateGraph, findSCCs, listProdFiles, scanTestImpact } from './graph'
import { analyzeGravityAndDrift } from './gravity'
import { analyzeLowSignalTests, EMPTY_LOW_SIGNAL_REPORT, listTestFiles } from './lowSignalTests'
import { rerunPoiSemantics, runPass2Analyzers } from './pass2'
import { compareScars, reconcileUnusedIgnores } from './semanticFacts'
import { detectShallowDirectories } from './shallowDirs'
import { analyzeTestHygiene, EMPTY_TEST_HYGIENE_REPORT } from './testHygiene'
import { analyzeTestPortability, EMPTY_TEST_PORTABILITY_REPORT } from './testPortability'
import { enrichWithTypeChecker } from './typedFacts'
import { detectUntestedHotspots } from './untested'

export type { FileClassification } from './config'

export const FAN_OUT_LIMIT = DEFAULT_LIMITS.fanOut
export const COMPOSITION_ROOT_FAN_OUT_LIMIT = DEFAULT_LIMITS.compositionRootFanOut
export const COGNITIVE_LIMIT = DEFAULT_LIMITS.cognitive
export const INTERNAL_SYMBOL_CYCLE_MIN = DEFAULT_LIMITS.internalSymbolCycleMin
export const MODULE_STATE_WRITERS_LIMIT = DEFAULT_LIMITS.moduleStateWriters
export const CONTAINER_STATE_WRITERS_LIMIT = DEFAULT_LIMITS.containerStateWriters
export const CONTAINER_LCOM4_LIMIT = DEFAULT_LIMITS.containerLcom4
export const EXPORT_SPLIT_LIMIT = DEFAULT_LIMITS.exportSplit

const DEFAULT_RESOLVED_CONFIG = resolveConfig()

export function fanOutLimitFor(rel: string, config: ResolvedArchrayConfig = DEFAULT_RESOLVED_CONFIG): number {
    return config.compositionRoots.has(rel)
        ? config.limits.compositionRootFanOut
        : config.limits.fanOut
}

export type ProcessZone = string

export interface Violation {
    rule:
        | 'boundaryViolation'
        | 'layerViolation'
        | 'crossFeatureImport'
        | 'crossModuleReexport'
    from: string
    to: string
    spec: string
    kind: EdgeKind
    line: number
    detail: string
    fix: string
}

export interface SymbolCycleInfo {
    kind: 'crossFile' | 'intraFile'
    file?: string
    symbols: string[]
    fix: string
}

export interface ModuleCyclePair {
    fromModule: string
    toModule: string
    count: number
    illegal: boolean
    edges: DepEdge[]
}

export interface ModuleCycleInfo {
    modules: string[]
    edgeCount: number
    hasRealFunctionCycle: boolean
    pairs: ModuleCyclePair[]
    minCut: {
        fromModule: string
        toModule: string
        edges: DepEdge[]
        symbolLinks: string[]
    }
    fix: string
}

export interface FanOutEntry {
    file: string
    count: number
    limit: number
    excess: number
}

export interface ModuleCohesion {
    module: string
    files: number
    internalEdges: number
    efferentEdges: number
    afferentEdges: number
    cohesion: number
    instability: number
}

export interface ArchSummary {
    boundaryViolation: number
    staticFileCycle: number
    dynamicFileCycle: number
    crossFileSymbolCycle: number
    internalSymbolCycle: number
    layerViolation: number
    crossFeatureImport: number
    crossModuleReexport: number
    moduleCycleCount: number
    moduleCycleNodes: number
    fanOutExcess: number
    cognitiveExcess: number
    multiWriterState: number
    containerSplit: number
    exportSplit: number
    deadFiles: number
    deadDeps: number
    deadExports: number
    deadTypes: number
    duplicateExports: number
    reactComponentSplit?: number
    reactEffectCycle?: number
    reactDerivedEffect?: number
    reactStateMultiWriter?: number
    reactWideSubscription?: number
    reactRenderBug?: number
    reactMemoLeak?: number
    reactEffectHazard?: number
    frontendPerfBug?: number
    bootLeak?: number
    reactiveWriteBurst?: number
    reactiveBroadcastStorm?: number
    deadContract?: number
    lifecycleLeak?: number
    platformHygiene?: number
    asyncRace?: number
    keepAliveLeak?: number
    ioResilience?: number
    testHygiene?: number
    poiSemantic?: number
    unusedIgnore?: number
}

export const FILE_RULES = [
    'boundaryViolation',
    'layerViolation',
    'crossFeatureImport',
    'crossModuleReexport',
] as const
export type FileRule = (typeof FILE_RULES)[number]

export interface ArchBaseline {
    summary: ArchSummary
    files: Record<string, Partial<Record<FileRule, number>>>
    fanOut: Record<string, number>
    cognitive: Record<string, number>
    multiWriter: Record<string, number>
    containerSplit: Record<string, number>
    exportSplit: Record<string, number>
    dead: Record<string, number>
    reactSplit?: Record<string, number>
    reactStateMultiWriter?: Record<string, number>
    reactWideSubscription?: Record<string, number>
    reactEffectCycle?: Record<string, number>
    reactDerivedEffect?: Record<string, number>
    reactRenderBug?: Record<string, number>
    reactMemoLeak?: Record<string, number>
    reactEffectHazard?: Record<string, number>
    frontendPerfBug?: Record<string, number>
    bootLeak?: Record<string, number>
    reactiveWriteBurst?: Record<string, number>
    reactiveBroadcastStorm?: Record<string, number>
    deadContract?: Record<string, number>
    lifecycleLeak?: Record<string, number>
    platformHygiene?: Record<string, number>
    asyncRace?: Record<string, number>
    keepAliveLeak?: Record<string, number>
    ioResilience?: Record<string, number>
    testHygiene?: Record<string, number>
    poiSemantic?: Record<string, number>
    scars?: ScarSummary
}

export interface ArchReport {
    fileCount: number
    edgeCount: number
    symbolCount: number
    symbolEdgeCount: number
    summary: ArchSummary
    violations: Violation[]
    staticFileCycles: string[][]
    dynamicFileCycles: string[][]
    crossFileSymbolCycles: SymbolCycleInfo[]
    internalSymbolCycles: SymbolCycleInfo[]
    moduleCycles: ModuleCycleInfo[]
    fanOut: FanOutEntry[]
    hotFunctions: FunctionComplexity[]
    reactHotComponents: FunctionComplexity[]
    expandedHotFunctions: FunctionComplexity[]
    multiWriters: SharedStateWriters[]
    splitContainers: ContainerCohesion[]
    splitExports: ExportCallerCluster[]
    dead: DeadCodeReport
    deadIncluded: boolean
    dupes: DupeReport
    git: GitHistoryReport
    shallowDirs: ShallowDirEntry[]
    untestedHotspots: UntestedHotspot[]
    lowSignalTests: LowSignalTestReport
    reactHealth: ReactHealthReport
    reactGraph: ReactGraphReport
    frontend: FrontendGrandmasterReport
    stateIr: StateIrReport
    bootLeak: BootLeakReport
    reactiveStorm: ReactiveStormReport
    contracts: ContractGraphReport
    gravity: GravityReport
    lifecycleLeak: LifecycleLeakReport
    platformHygiene: PlatformHygieneReport
    asyncRace: AsyncRaceReport
    keepAliveLeak: KeepAliveLeakReport
    ioResilience: IoResilienceReport
    testHygiene: TestHygieneReport
    semanticFacts: SemanticFacts
    poiSemantic: PoiSemanticReport
    scars: ScarReport
    gates: GateEvaluation
    apiHygiene: ApiHygieneReport
    testPortability: TestPortabilityReport
    killSignals: KillSignalEntry[]
    cohesion: ModuleCohesion[]
    baseline: ArchBaseline
    graph: FunctionStateGraph
    testImpact: Map<string, TestImpact>
    config: ResolvedArchrayConfig
}

export interface RootCauseHub {
    file: string
    role: 'source' | 'target' | 'both'
    impactCount: number
    commits?: number
    weightedChurn?: number
    rules: string[]
    sampleCallers: string[]
    hint: string
}

export interface CompareResult {
    regressions: string[]
    improvements: string[]
}

export function classifyFile(
    relFile: string,
    config: ResolvedArchrayConfig = DEFAULT_RESOLVED_CONFIG,
): FileClassification {
    return config.classifyFile(relFile)
}

function isExportSplitExempt(rel: string, config: ResolvedArchrayConfig): boolean {
    return config.exportSplitExemptPrefixes.some(prefix => rel.startsWith(prefix))
}

function checkBoundaryViolation(
    from: FileClassification,
    to: FileClassification,
    toFile: string,
    config: ResolvedArchrayConfig,
): { detail: string, fix: string } | null {
    if (from.process === to.process) return null
    for (const rule of config.boundaries) {
        if (rule.from !== from.process) continue
        const deniedByAllow = rule.allow !== undefined && !rule.allow.includes(to.process)
        const deniedByDeny = rule.deny !== undefined && rule.deny.includes(to.process)
        if (deniedByAllow || deniedByDeny) {
            return {
                detail: `${from.process} cannot import from ${to.process} (${toFile})`,
                fix: rule.fix ?? `Move shared types/helpers into a shared lower-layer package so both zones depend downward.`,
            }
        }
    }
    return null
}

interface FileEdgeIndices {
    violations: Violation[]
    staticAdj: Map<string, Set<string>>
    runtimeAdj: Map<string, Set<string>>
    localRuntimeDeps: Map<string, Set<string>>
    modAdj: Map<string, Set<string>>
    modPairEdges: Map<string, DepEdge[]>
    modFiles: Map<string, number>
    modInternal: Map<string, number>
    modEfferent: Map<string, number>
    modAfferent: Map<string, number>
}

function checkExternalImportBans(
    e: DepEdge,
    config: ResolvedArchrayConfig,
    violations: Violation[],
) {
    for (const ban of config.forbiddenExternalImports) {
        if (!e.from.startsWith(ban.fromPrefix)) continue
        if (!ban.packages.some(pkg => matchesExternalPackage(e.spec, pkg))) continue
        const detail = typeof ban.detail === 'function'
            ? ban.detail(e.spec, e.from)
            : (ban.detail ?? `${ban.fromPrefix}** cannot import external package '${e.spec}'`)
        violations.push({
            rule: 'boundaryViolation',
            from: e.from,
            to: e.to,
            spec: e.spec,
            kind: e.kind,
            line: e.line,
            detail,
            fix: ban.fix ?? `Move dependency on '${e.spec}' behind an injected interface or boundary adapter.`,
        })
        return
    }
}

function recordLocalEdgeTopology(e: DepEdge, fc: FileClassification, tc: FileClassification, idx: FileEdgeIndices) {
    if (e.kind === 'value' || e.kind === 'reexport') {
        idx.staticAdj.get(e.from)!.add(e.to)
        idx.runtimeAdj.get(e.from)!.add(e.to)
        idx.localRuntimeDeps.get(e.from)!.add(e.to)
    }
    else if (e.kind === 'dynamic') {
        idx.runtimeAdj.get(e.from)!.add(e.to)
        idx.localRuntimeDeps.get(e.from)!.add(e.to)
    }

    if (e.kind === 'type') return
    if (fc.module === tc.module) {
        idx.modInternal.set(fc.module, (idx.modInternal.get(fc.module) ?? 0) + 1)
        return
    }
    idx.modAdj.get(fc.module)!.add(tc.module)
    const pairKey = `${fc.module}=>${tc.module}`
    const list = idx.modPairEdges.get(pairKey) ?? []
    list.push(e)
    idx.modPairEdges.set(pairKey, list)
    idx.modEfferent.set(fc.module, (idx.modEfferent.get(fc.module) ?? 0) + 1)
    idx.modAfferent.set(tc.module, (idx.modAfferent.get(tc.module) ?? 0) + 1)
}

function checkLocalEdgeViolations(
    e: DepEdge,
    fc: FileClassification,
    tc: FileClassification,
    config: ResolvedArchrayConfig,
    violations: Violation[],
) {
    // 1. Cross-process / package boundaries
    const boundaryErr = checkBoundaryViolation(fc, tc, e.to, config)
    if (boundaryErr) {
        violations.push({
            rule: 'boundaryViolation',
            from: e.from,
            to: e.to,
            spec: e.spec,
            kind: e.kind,
            line: e.line,
            detail: boundaryErr.detail,
            fix: boundaryErr.fix,
        })
        return
    }

    // 2. Unidirectional layers
    if (fc.process === tc.process && fc.layer < tc.layer) {
        violations.push({
            rule: 'layerViolation',
            from: e.from,
            to: e.to,
            spec: e.spec,
            kind: e.kind,
            line: e.line,
            detail: `upward import ${fc.layerName}[${fc.layer}] -> ${tc.layerName}[${tc.layer}] (${e.kind})`,
            fix: config.suggestLayerFix(fc, tc),
        })
    }

    // 3. Feature capsule encapsulation
    if (fc.feature && tc.feature && fc.feature !== tc.feature) {
        violations.push({
            rule: 'crossFeatureImport',
            from: e.from,
            to: e.to,
            spec: e.spec,
            kind: e.kind,
            line: e.line,
            detail: `feature:${fc.feature} imports sibling feature:${tc.feature} (${e.kind})`,
            fix: config.crossFeatureFix,
        })
    }

    // 4. Anti-gaming: cross-module re-export barrel laundering
    if (e.kind === 'reexport' && fc.module !== tc.module) {
        violations.push({
            rule: 'crossModuleReexport',
            from: e.from,
            to: e.to,
            spec: e.spec,
            kind: e.kind,
            line: e.line,
            detail: `barrel re-export crosses module boundary (${fc.module} re-exports ${tc.module})`,
            fix: `Import directly from ${tc.module} (if layer allows) instead of laundering through a cross-module barrel.`,
        })
    }
}

function buildFileEdgeIndices(
    files: readonly string[],
    fileEdges: readonly DepEdge[],
    classes: ReadonlyMap<string, FileClassification>,
    config: ResolvedArchrayConfig,
): FileEdgeIndices {
    const idx: FileEdgeIndices = {
        violations: [],
        staticAdj: new Map(),
        runtimeAdj: new Map(),
        localRuntimeDeps: new Map(),
        modAdj: new Map(),
        modPairEdges: new Map(),
        modFiles: new Map(),
        modInternal: new Map(),
        modEfferent: new Map(),
        modAfferent: new Map(),
    }

    for (const f of files) {
        idx.staticAdj.set(f, new Set())
        idx.runtimeAdj.set(f, new Set())
        idx.localRuntimeDeps.set(f, new Set())
        const m = classes.get(f)!.module
        idx.modFiles.set(m, (idx.modFiles.get(m) ?? 0) + 1)
        if (!idx.modAdj.has(m)) idx.modAdj.set(m, new Set())
    }

    for (const e of fileEdges) {
        if (e.external) {
            checkExternalImportBans(e, config, idx.violations)
            continue
        }
        const fc = classes.get(e.from)!
        const tc = classes.get(e.to)!
        recordLocalEdgeTopology(e, fc, tc, idx)
        checkLocalEdgeViolations(e, fc, tc, config, idx.violations)
    }

    return idx
}

function classifySymbolCycles(
    graph: FunctionStateGraph,
    classes: ReadonlyMap<string, FileClassification>,
    minInternalSize: number,
) {
    const { symbols, symAdj } = graph
    let symbolEdgeCount = 0
    for (const s of symAdj.values()) symbolEdgeCount += s.size

    const allSymSCCs = findSCCs([...symbols.keys()], symAdj)
    const crossFileSymbolCycles: SymbolCycleInfo[] = []
    const internalSymbolCycles: SymbolCycleInfo[] = []
    const realCycleModules = new Set<string>()

    for (const comp of allSymSCCs) {
        const compFiles = new Set(comp.map(id => id.split('::')[0]))
        if (compFiles.size > 1) {
            for (const f of compFiles) realCycleModules.add(classes.get(f)!.module)
            crossFileSymbolCycles.push({
                kind: 'crossFile',
                symbols: comp,
                fix: `Real cross-file function cycle (${comp.length} symbols). Break mutual call via callback/event or extract shared leaf function.`,
            })
        }
        else if (comp.length >= minInternalSize) {
            const file = [...compFiles][0]
            const hasModuleState = comp.some((id) => {
                const sym = symbols.get(id)
                return sym?.kind === 'state' || sym?.kind === 'const' || graph.stateAccess.has(id)
            })
            internalSymbolCycles.push({
                kind: 'intraFile',
                file,
                symbols: comp.map(id => id.split('::')[1]).sort(),
                fix: hasModuleState
                    ? `File-internal tangle (${comp.length} mutually coupled symbols in ${file}). Untangle shared module state into explicit state/service modules with one-way calls.`
                    : `Mutual call cycle (${comp.length} symbols in ${file}). Break cycle via callback/data-driven dispatch or extract a shared leaf helper.`,
            })
        }
    }

    return { symbolEdgeCount, crossFileSymbolCycles, internalSymbolCycles, realCycleModules }
}

function buildFilePairSymLinks(symAdj: ReadonlyMap<string, ReadonlySet<string>>): Map<string, string[]> {
    const filePairSymLinks = new Map<string, string[]>()
    for (const [fromId, targets] of symAdj) {
        const [fromFile, fromSym] = fromId.split('::')
        for (const toId of targets) {
            const [toFile, toSym] = toId.split('::')
            if (fromFile === toFile) continue
            const k = `${fromFile}=>${toFile}`
            const list = filePairSymLinks.get(k) ?? []
            list.push(`${fromSym} -> ${toFile}::${toSym}`)
            filePairSymLinks.set(k, list)
        }
    }
    return filePairSymLinks
}

function buildSingleModuleCycle(
    mods: string[],
    modAdj: ReadonlyMap<string, ReadonlySet<string>>,
    modPairEdges: ReadonlyMap<string, DepEdge[]>,
    illegalPairs: ReadonlySet<string>,
    realCycleModules: ReadonlySet<string>,
    filePairSymLinks: ReadonlyMap<string, string[]>,
): ModuleCycleInfo {
    const modSet = new Set(mods)
    let totalEdges = 0
    let bestCut: { fromModule: string, toModule: string, edges: DepEdge[], score: number } | null = null
    const pairs: ModuleCyclePair[] = []

    for (const a of mods) {
        for (const b of modAdj.get(a) ?? []) {
            if (!modSet.has(b)) continue
            const pairKey = `${a}=>${b}`
            const pairEdges = (modPairEdges.get(pairKey) ?? []).slice().sort((x, y) => x.from.localeCompare(y.from) || x.line - y.line)
            totalEdges += pairEdges.length
            const illegal = illegalPairs.has(pairKey)
            pairs.push({ fromModule: a, toModule: b, count: pairEdges.length, illegal, edges: pairEdges })
            const score = (illegal ? 0 : 1000) + pairEdges.length
            const isBetter = !bestCut
                || score < bestCut.score
                || (score === bestCut.score && pairKey < `${bestCut.fromModule}=>${bestCut.toModule}`)
            if (isBetter) {
                bestCut = { fromModule: a, toModule: b, edges: pairEdges, score }
            }
        }
    }
    pairs.sort((x, y) => Number(y.illegal) - Number(x.illegal) || x.count - y.count || x.fromModule.localeCompare(y.fromModule) || x.toModule.localeCompare(y.toModule))

    const cut = bestCut!
    const hasRealFunctionCycle = mods.some(m => realCycleModules.has(m))
    const sortedEdges = cut.edges.slice().sort((a, b) => a.from.localeCompare(b.from) || a.line - b.line)
    const symbolLinks: string[] = []
    for (const e of sortedEdges) {
        const links = filePairSymLinks.get(`${e.from}=>${e.to}`) ?? []
        for (const l of links.slice(0, 3)) symbolLinks.push(`${e.from}::${l}`)
    }

    return {
        modules: mods,
        edgeCount: totalEdges,
        hasRealFunctionCycle,
        pairs,
        minCut: {
            fromModule: cut.fromModule,
            toModule: cut.toModule,
            edges: sortedEdges,
            symbolLinks: symbolLinks.slice(0, 6),
        },
        fix: hasRealFunctionCycle
            ? `Real function cycle spans ${cut.fromModule} -> ${cut.toModule}; break via callback/event inversion.`
            : `0 cross-file function cycles (pure placement cycle): move shared symbol(s) across ${cut.fromModule} -> ${cut.toModule} down to a lower layer.`,
    }
}

function computeFanOutEntries(
    files: readonly string[],
    localRuntimeDeps: ReadonlyMap<string, ReadonlySet<string>>,
    config: ResolvedArchrayConfig,
): FanOutEntry[] {
    const fanOut: FanOutEntry[] = []
    for (const f of files) {
        const count = localRuntimeDeps.get(f)!.size
        const limit = fanOutLimitFor(f, config)
        if (count > limit) {
            fanOut.push({ file: f, count, limit, excess: count - limit })
        }
    }
    return fanOut.sort((a, b) => b.excess - a.excess || b.count - a.count || a.file.localeCompare(b.file))
}

function computeComplexitySlices(functionComplexities: readonly FunctionComplexity[], cogLimit: number) {
    const hotFunctions = functionComplexities
        .filter(fn => fn.cognitive > cogLimit)
        .sort((a, b) => b.cognitive - a.cognitive || a.file.localeCompare(b.file) || a.line - b.line)

    const reactHotComponents = functionComplexities
        .filter(fn =>
            fn.react !== undefined
            && (fn.react.reactCognitive > cogLimit || fn.react.hooks >= REACT_HOOK_WARN || fn.react.props >= REACT_PROP_WARN),
        )
        .sort((a, b) =>
            (b.react!.reactCognitive - a.react!.reactCognitive)
            || (b.react!.hooks - a.react!.hooks)
            || a.file.localeCompare(b.file)
            || a.line - b.line,
        )

    const expandedHotFunctions = functionComplexities
        .filter(fn =>
            fn.expandedCognitive !== undefined
            && fn.expandedCognitive > cogLimit
            && (fn.cognitive <= cogLimit || fn.expandedCognitive - fn.cognitive >= 10),
        )
        .sort((a, b) => {
            const aMasked = a.cognitive <= cogLimit ? 1 : 0
            const bMasked = b.cognitive <= cogLimit ? 1 : 0
            return (
                (bMasked - aMasked)
                || (b.expandedCognitive! - a.expandedCognitive!)
                || a.file.localeCompare(b.file)
                || a.line - b.line
            )
        })

    return { hotFunctions, reactHotComponents, expandedHotFunctions }
}

function computeModuleCohesion(idx: FileEdgeIndices): ModuleCohesion[] {
    return [...idx.modFiles.entries()]
        .filter(([, count]) => count >= 2)
        .map(([mod, count]) => {
            const internalEdges = idx.modInternal.get(mod) ?? 0
            const efferentEdges = idx.modEfferent.get(mod) ?? 0
            const afferentEdges = idx.modAfferent.get(mod) ?? 0
            const totalOut = internalEdges + efferentEdges
            const totalCoupling = afferentEdges + efferentEdges
            return {
                module: mod,
                files: count,
                internalEdges,
                efferentEdges,
                afferentEdges,
                cohesion: totalOut === 0 ? 1 : Number((internalEdges / totalOut).toFixed(3)),
                instability: totalCoupling === 0 ? 0 : Number((efferentEdges / totalCoupling).toFixed(3)),
            }
        })
        .sort((a, b) => a.cohesion - b.cohesion || a.module.localeCompare(b.module))
}

function buildMaxReactHookCountByFile(functionComplexities: readonly FunctionComplexity[]): Map<string, number> {
    const map = new Map<string, number>()
    for (const fn of functionComplexities) {
        if (!fn.react) continue
        const prev = map.get(fn.file) ?? 0
        if (fn.react.hooks > prev) map.set(fn.file, fn.react.hooks)
    }
    return map
}

function sortRecord(rec: Record<string, number>): Record<string, number> {
    return Object.fromEntries(Object.keys(rec).sort().map(k => [k, rec[k]]))
}

function tallyBy<T>(items: readonly T[], keyOf: (item: T) => string | null, weightOf?: (item: T) => number): Record<string, number> {
    const rec: Record<string, number> = {}
    for (const item of items) {
        const key = keyOf(item)
        if (key === null) continue
        rec[key] = (rec[key] ?? 0) + (weightOf ? weightOf(item) : 1)
    }
    return sortRecord(rec)
}

function mapBy<T>(items: readonly T[], keyOf: (item: T) => string, valueOf: (item: T) => number): Record<string, number> {
    const rec: Record<string, number> = {}
    for (const item of items) {
        rec[keyOf(item)] = valueOf(item)
    }
    return sortRecord(rec)
}

function optionalBaselineEntry<K extends keyof ArchBaseline>(
    key: K,
    rec: Record<string, number>,
): Partial<ArchBaseline> {
    return Object.keys(rec).length > 0 ? { [key]: rec } : {}
}

function collectFindingsForIgnoreReconcile(params: {
    violations: readonly Violation[]
    frontend: FrontendGrandmasterReport
    lifecycleLeak: LifecycleLeakReport
    platformHygiene: PlatformHygieneReport
    asyncRace: AsyncRaceReport
    keepAliveLeak: KeepAliveLeakReport
    ioResilience: IoResilienceReport
    poiSemantic: PoiSemanticReport
    testHygieneFindings?: ReadonlyArray<{ file: string, line: number, kind: string }>
}): Array<{ file: string, line: number, rule: string }> {
    const {
        violations,
        frontend,
        lifecycleLeak,
        platformHygiene,
        asyncRace,
        keepAliveLeak,
        ioResilience,
        poiSemantic,
        testHygieneFindings = [],
    } = params
    return [
        ...violations.map(v => ({ file: v.from, line: v.line, rule: v.rule })),
        ...frontend.renderBugs.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...frontend.memoLeaks.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...frontend.effectHazards.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...frontend.perfBugs.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...lifecycleLeak.findings.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...platformHygiene.findings.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...asyncRace.findings.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...keepAliveLeak.findings.map(f => ({ file: f.file, line: f.line, rule: f.resource })),
        ...ioResilience.findings.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...poiSemantic.findings.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
        ...testHygieneFindings.map(f => ({ file: f.file, line: f.line, rule: f.kind })),
    ]
}

interface SummaryInputs {
    violations: readonly Violation[]
    staticFileCycles: readonly string[][]
    dynamicFileCycles: readonly string[][]
    crossFileSymbolCycles: readonly SymbolCycleInfo[]
    internalSymbolCycles: readonly SymbolCycleInfo[]
    moduleCycles: readonly ModuleCycleInfo[]
    fanOut: readonly FanOutEntry[]
    hotFunctions: readonly FunctionComplexity[]
    multiWriters: readonly SharedStateWriters[]
    splitContainers: readonly ContainerCohesion[]
    splitExports: readonly ExportCallerCluster[]
    dead: DeadCodeReport
    reactGraph: ReactGraphReport
    frontend: FrontendGrandmasterReport
    bootLeak: BootLeakReport
    reactiveStorm: ReactiveStormReport
    contracts: ContractGraphReport
    lifecycleLeak: LifecycleLeakReport
    platformHygiene: PlatformHygieneReport
    asyncRace: AsyncRaceReport
    keepAliveLeak: KeepAliveLeakReport
    ioResilience: IoResilienceReport
    poiSemantic: PoiSemanticReport
    scars: ScarReport
}

function buildSummaryMetrics(inp: SummaryInputs): ArchSummary {
    const {
        violations,
        staticFileCycles,
        dynamicFileCycles,
        crossFileSymbolCycles,
        internalSymbolCycles,
        moduleCycles,
        fanOut,
        hotFunctions,
        multiWriters,
        splitContainers,
        splitExports,
        dead,
        reactGraph,
        frontend,
        bootLeak,
        reactiveStorm,
        contracts,
        lifecycleLeak,
        platformHygiene,
        asyncRace,
        keepAliveLeak,
        ioResilience,
        poiSemantic,
        scars,
    } = inp
    return {
        boundaryViolation: violations.filter(v => v.rule === 'boundaryViolation').length,
        staticFileCycle: staticFileCycles.length,
        dynamicFileCycle: dynamicFileCycles.length,
        crossFileSymbolCycle: crossFileSymbolCycles.length,
        internalSymbolCycle: internalSymbolCycles.length,
        layerViolation: violations.filter(v => v.rule === 'layerViolation').length,
        crossFeatureImport: violations.filter(v => v.rule === 'crossFeatureImport').length,
        crossModuleReexport: violations.filter(v => v.rule === 'crossModuleReexport').length,
        moduleCycleCount: moduleCycles.length,
        moduleCycleNodes: moduleCycles.reduce((s, c) => s + c.modules.length, 0),
        fanOutExcess: fanOut.reduce((s, e) => s + e.excess, 0),
        cognitiveExcess: hotFunctions.reduce((s, fn) => s + (fn.cognitive - COGNITIVE_LIMIT), 0),
        multiWriterState: multiWriters.length,
        containerSplit: splitContainers.length,
        exportSplit: splitExports.length,
        deadFiles: dead.unusedFiles.length,
        deadDeps: dead.unusedDeps.length,
        deadExports: dead.unusedExports.length,
        deadTypes: dead.unusedTypes.length,
        duplicateExports: dead.duplicateExports.length,
        reactComponentSplit: reactGraph.componentSplits.length,
        reactEffectCycle: reactGraph.effectCycles.length,
        reactDerivedEffect: reactGraph.derivedStateEffects.length,
        reactStateMultiWriter: reactGraph.stateMultiWriters.length,
        reactWideSubscription: reactGraph.wideSubscriptions.length,
        reactRenderBug: frontend.renderBugs.length,
        reactMemoLeak: frontend.memoLeaks.length,
        reactEffectHazard: frontend.effectHazards.length,
        frontendPerfBug: frontend.perfBugs.length,
        bootLeak: bootLeak.vendorLeaks.length + bootLeak.lazyBarrelLeaks.length + bootLeak.startupWaterfalls.length,
        reactiveWriteBurst: reactiveStorm.unbatchedWrites.length,
        reactiveBroadcastStorm: reactiveStorm.broadcastInList.length + reactiveStorm.selectorCollectionLeaks.length,
        deadContract: contracts.deadEndpoints.length,
        lifecycleLeak: lifecycleLeak.findings.length,
        platformHygiene: platformHygiene.findings.length,
        asyncRace: asyncRace.staleWrites + asyncRace.wallClockRaces,
        keepAliveLeak: keepAliveLeak.unguardedEffects,
        ioResilience: ioResilience.errorCount,
        testHygiene: 0,
        poiSemantic: poiSemantic.errorCount,
        unusedIgnore: scars.summary.unusedIgnores,
    }
}

function buildSortedViolationFiles(violations: readonly Violation[]): Record<string, Partial<Record<FileRule, number>>> {
    const fileCounts: Record<string, Partial<Record<FileRule, number>>> = {}
    for (const v of violations) {
        const entry = fileCounts[v.from] ?? {}
        entry[v.rule] = (entry[v.rule] ?? 0) + 1
        fileCounts[v.from] = entry
    }
    const sortedFiles: Record<string, Partial<Record<FileRule, number>>> = {}
    for (const f of Object.keys(fileCounts).sort()) {
        const c = fileCounts[f]
        sortedFiles[f] = Object.fromEntries(FILE_RULES.filter(r => c[r]).map(r => [r, c[r]]))
    }
    return sortedFiles
}

function buildBaselineSnapshot(inp: SummaryInputs, summary: ArchSummary): ArchBaseline {
    const {
        violations,
        fanOut,
        hotFunctions,
        multiWriters,
        splitContainers,
        splitExports,
        dead,
        reactGraph,
        frontend,
        bootLeak,
        reactiveStorm,
        contracts,
        lifecycleLeak,
        platformHygiene,
        asyncRace,
        keepAliveLeak,
        ioResilience,
        poiSemantic,
        scars,
    } = inp

    const bootKeys = [
        ...bootLeak.vendorLeaks.map(vl => `${vl.culpritFile}::vendor:${vl.vendor}`),
        ...bootLeak.lazyBarrelLeaks.map(ll => `${ll.barrelFile}::lazy:${ll.targetFile}`),
        ...bootLeak.startupWaterfalls.map(sw => `${sw.file}::${sw.kind}`),
    ]
    const broadcastKeys = [
        ...reactiveStorm.broadcastInList.map(bl => `${bl.file}::broadcast:${bl.component}.${bl.hookName}`),
        ...reactiveStorm.selectorCollectionLeaks.map(sl => `${sl.file}::selector:${sl.component}.${sl.hookName}`),
    ]

    return {
        summary,
        files: buildSortedViolationFiles(violations),
        fanOut: mapBy(fanOut, e => e.file, e => e.count),
        cognitive: tallyBy(hotFunctions, fn => fn.file, fn => fn.cognitive - COGNITIVE_LIMIT),
        multiWriter: mapBy(
            multiWriters,
            mw => (mw.container ? `${mw.file}::${mw.container}.${mw.stateName}` : `${mw.file}::${mw.stateName}`),
            mw => mw.writers.length,
        ),
        containerSplit: mapBy(splitContainers, c => `${c.file}::${c.name}`, c => c.lcom4),
        exportSplit: mapBy(splitExports, e => e.file, e => e.clusterCount),
        dead: dead.perFile,
        ...optionalBaselineEntry('reactSplit', mapBy(reactGraph.componentSplits, rc => `${rc.file}::${rc.component}`, rc => rc.lcom4)),
        ...optionalBaselineEntry('reactStateMultiWriter', mapBy(reactGraph.stateMultiWriters, rm => `${rm.file}::${rm.component}.${rm.state}`, rm => rm.writerCount)),
        ...optionalBaselineEntry('reactWideSubscription', tallyBy(reactGraph.wideSubscriptions, rw => `${rw.file}::${rw.component}.${rw.hookName}`)),
        ...optionalBaselineEntry('reactEffectCycle', tallyBy(reactGraph.effectCycles, ec => `${ec.file}::${ec.component}`)),
        ...optionalBaselineEntry('reactDerivedEffect', tallyBy(reactGraph.derivedStateEffects, de => `${de.file}::${de.component}`)),
        ...optionalBaselineEntry('reactRenderBug', tallyBy(frontend.renderBugs, rb => `${rb.file}::${rb.kind}:${rb.component}:${rb.symbol}`)),
        ...optionalBaselineEntry('reactMemoLeak', tallyBy(frontend.memoLeaks, ml => `${ml.file}::${ml.kind}:${ml.component}:${ml.symbol}`)),
        ...optionalBaselineEntry('reactEffectHazard', tallyBy(frontend.effectHazards, eh => `${eh.file}::${eh.kind}:${eh.component}`)),
        ...optionalBaselineEntry('frontendPerfBug', tallyBy(frontend.perfBugs, pb => `${pb.file}::${pb.kind}:${pb.symbol}`)),
        ...optionalBaselineEntry('bootLeak', tallyBy(bootKeys, k => k)),
        ...optionalBaselineEntry('reactiveWriteBurst', mapBy(reactiveStorm.unbatchedWrites, uw => `${uw.file}::${uw.container}.${uw.method}`, uw => uw.writeCount)),
        ...optionalBaselineEntry('reactiveBroadcastStorm', tallyBy(broadcastKeys, k => k)),
        ...optionalBaselineEntry('deadContract', mapBy(contracts.deadEndpoints, dc => `${dc.contractName}::${dc.kind}:${dc.endpoint}`, () => 1)),
        ...optionalBaselineEntry('lifecycleLeak', tallyBy(lifecycleLeak.findings, lf => `${lf.file}::${lf.kind}:${lf.owner}.${lf.resource}`)),
        ...optionalBaselineEntry('platformHygiene', tallyBy(platformHygiene.findings, pf => `${pf.file}::${pf.kind}:${pf.symbol}`)),
        ...optionalBaselineEntry('asyncRace', tallyBy(asyncRace.findings, af => (af.severity === 'error' ? `${af.file}::${af.kind}:${af.owner}.${af.method}` : null))),
        ...optionalBaselineEntry('keepAliveLeak', tallyBy(keepAliveLeak.findings, kf => (kf.severity === 'error' ? `${kf.file}::${kf.component}:${kf.resource}` : null))),
        ...optionalBaselineEntry('ioResilience', tallyBy(ioResilience.findings, ir => (ir.severity === 'error' ? `${ir.file}::${ir.kind}:${ir.symbol}` : null))),
        ...optionalBaselineEntry('poiSemantic', tallyBy(poiSemantic.findings, pf => (pf.severity === 'error' ? `${pf.file}::${pf.kind}:${pf.symbol}` : null))),
        ...(scars.summary.total > 0 ? { scars: scars.summary } : {}),
    }
}

export function analyzeSources(
    sources: ReadonlyMap<string, string>,
    dead: DeadCodeReport = EMPTY_DEAD_REPORT,
    testImpact: Map<string, TestImpact> = new Map(),
    graphOpts?: BuildGraphOptions,
    rawConfig?: ArchrayConfig | ResolvedArchrayConfig,
): ArchReport {
    const config = ensureResolvedConfig(rawConfig)
    const mergedGraphOpts: BuildGraphOptions = {
        ...graphOpts,
        aliases: graphOpts?.aliases ?? config.aliases,
        trackedExternalPackages: graphOpts?.trackedExternalPackages ?? config.trackedExternalPackages,
        reactComponentLcom4Limit: graphOpts?.reactComponentLcom4Limit ?? config.limits.reactComponentLcom4,
        reactStateWritersLimit: graphOpts?.reactStateWritersLimit ?? config.limits.reactStateWriters,
    }
    const graph = buildFunctionStateGraph(sources, mergedGraphOpts)
    const { files, fileEdges, symbols, symAdj } = graph

    const classes = new Map<string, FileClassification>()
    for (const f of files) classes.set(f, config.classifyFile(f))

    const idx = buildFileEdgeIndices(files, fileEdges, classes, config)
    const { violations } = idx

    // 5. File-level cycles
    const staticFileCycles = findSCCs(files, idx.staticAdj)
    const allRuntimeFileCycles = findSCCs(files, idx.runtimeAdj)
    const staticKeySet = new Set(staticFileCycles.map(c => c.join('|')))
    const dynamicFileCycles = allRuntimeFileCycles.filter(c => !staticKeySet.has(c.join('|')))

    // 6. Function/Symbol-level SCCs (cross-file + intra-file >= 3)
    const {
        symbolEdgeCount,
        crossFileSymbolCycles,
        internalSymbolCycles,
        realCycleModules,
    } = classifySymbolCycles(graph, classes, config.limits.internalSymbolCycleMin)

    // 7. Module-level SCCs with Function-Graph diagnosis
    const filePairSymLinks = buildFilePairSymLinks(symAdj)
    const modSCCs = findSCCs([...idx.modAdj.keys()], idx.modAdj)
    const illegalPairs = new Set(
        violations
            .filter(v => v.rule === 'layerViolation' || v.rule === 'crossFeatureImport')
            .map(v => `${classes.get(v.from)!.module}=>${classes.get(v.to)!.module}`),
    )
    const moduleCycles = modSCCs.map(mods =>
        buildSingleModuleCycle(mods, idx.modAdj, idx.modPairEdges, illegalPairs, realCycleModules, filePairSymLinks),
    )

    // 8–13. Fan-out, complexity, cohesion, clones, and shallow dirs
    const fanOut = computeFanOutEntries(files, idx.localRuntimeDeps, config)
    const { hotFunctions, reactHotComponents, expandedHotFunctions } = computeComplexitySlices(
        graph.functionComplexities,
        config.limits.cognitive,
    )
    const dupes = detectLogicClones(sources, { skipSpansByFile: graph.nonLogicSpans })
    const shallowDirs = detectShallowDirectories(graph, config.roots)
    const untestedHotspots = detectUntestedHotspots(graph.functionComplexities, testImpact)
    const emptyTestSyms = { bySymId: new Map<string, Set<string>>(), starByFile: new Map<string, Set<string>>() }
    const apiHygiene: ApiHygieneReport = {
        constantParams: detectConstantParameters(graph.callContractFiles, graph.resolveSymbolTarget, emptyTestSyms, config.entrypoints),
        testOnlyExports: [],
    }
    const multiWriters = graph.sharedStateWriters
        .filter(sw => sw.writers.length > (sw.scope === 'module' ? config.limits.moduleStateWriters : config.limits.containerStateWriters))
        .sort((a, b) => b.writers.length - a.writers.length || a.file.localeCompare(b.file) || a.stateName.localeCompare(b.stateName))
    const splitContainers = graph.containers
        .filter(c => c.lcom4 > config.limits.containerLcom4)
        .sort((a, b) => b.lcom4 - a.lcom4 || (b.fields + b.methods) - (a.fields + a.methods) || a.file.localeCompare(b.file))
    const splitExports = graph.exportCallerSplits
        .filter(e => !isExportSplitExempt(e.file, config) && e.clusterCount > config.limits.exportSplit)
        .sort((a, b) => b.clusterCount - a.clusterCount || a.file.localeCompare(b.file))
    const cohesion = computeModuleCohesion(idx)

    // Global Pass 1 + Pass 2 topology & ecosystem analyzers (single shared AST parse pool)
    const {
        semanticFacts,
        bootLeak,
        reactiveStorm,
        contracts,
        lifecycleLeak,
        platformHygiene,
        asyncRace,
        keepAliveLeak,
        ioResilience,
        stateIr,
        poiSemantic,
        frontend,
    } = runPass2Analyzers({
        sources,
        files,
        fileEdges,
        classes,
        graphFrontend: graph.frontend,
        reactGraph: graph.reactGraph,
        config,
        repoRoot: graphOpts?.cacheRoot ?? '',
    })

    const gravity = analyzeGravityAndDrift({
        repoRoot: graphOpts?.cacheRoot,
        files,
        fileContents: sources,
        edges: fileEdges,
        bootFiles: new Set(bootLeak.bootFiles),
        listHotFiles: new Set(reactiveStorm.broadcastInList.map(b => b.file)),
        reactHookCountByFile: buildMaxReactHookCountByFile(graph.functionComplexities),
        dupes,
        skipGit: true,
        config: config.gravity,
    })

    const scars = reconcileUnusedIgnores(
        semanticFacts.scars,
        collectFindingsForIgnoreReconcile({
            violations,
            frontend,
            lifecycleLeak,
            platformHygiene,
            asyncRace,
            keepAliveLeak,
            ioResilience,
            poiSemantic,
        }),
    )
    semanticFacts.scars = scars

    const summaryInputs: SummaryInputs = {
        violations,
        staticFileCycles,
        dynamicFileCycles,
        crossFileSymbolCycles,
        internalSymbolCycles,
        moduleCycles,
        fanOut,
        hotFunctions,
        multiWriters,
        splitContainers,
        splitExports,
        dead,
        reactGraph: graph.reactGraph,
        frontend,
        bootLeak,
        reactiveStorm,
        contracts,
        lifecycleLeak,
        platformHygiene,
        asyncRace,
        keepAliveLeak,
        ioResilience,
        poiSemantic,
        scars,
    }
    const summary = buildSummaryMetrics(summaryInputs)
    const baseline = buildBaselineSnapshot(summaryInputs, summary)

    const report: ArchReport = {
        fileCount: files.length,
        edgeCount: fileEdges.length,
        symbolCount: symbols.size,
        symbolEdgeCount,
        summary,
        violations: violations.sort((a, b) => a.rule.localeCompare(b.rule) || a.from.localeCompare(b.from) || a.line - b.line),
        staticFileCycles,
        dynamicFileCycles,
        crossFileSymbolCycles,
        internalSymbolCycles,
        moduleCycles,
        fanOut,
        hotFunctions,
        reactHotComponents,
        expandedHotFunctions,
        multiWriters,
        splitContainers,
        splitExports,
        dead,
        deadIncluded: true,
        dupes,
        git: EMPTY_GIT_HISTORY,
        shallowDirs,
        untestedHotspots,
        lowSignalTests: EMPTY_LOW_SIGNAL_REPORT,
        reactHealth: graph.reactHealth,
        reactGraph: graph.reactGraph,
        frontend,
        stateIr,
        bootLeak,
        reactiveStorm,
        contracts,
        gravity,
        lifecycleLeak,
        platformHygiene,
        asyncRace,
        keepAliveLeak,
        ioResilience,
        testHygiene: EMPTY_TEST_HYGIENE_REPORT,
        semanticFacts,
        poiSemantic,
        scars,
        gates: null as unknown as GateEvaluation,
        apiHygiene,
        testPortability: EMPTY_TEST_PORTABILITY_REPORT,
        killSignals: [],
        cohesion,
        baseline,
        graph,
        testImpact,
        config,
    }
    report.gates = evaluateGates(report)
    return report
}

export interface AnalyzeRepoOptions {
    includeDead?: boolean
    useCache?: boolean
    typed?: boolean
    config?: ArchrayConfig | ResolvedArchrayConfig
}

function applyTestHygieneToReport(report: ArchReport) {
    report.summary.testHygiene = report.testHygiene.errorCount
    if (report.testHygiene.errorCount > 0) {
        report.baseline.testHygiene = tallyBy(
            report.testHygiene.findings,
            tf => (tf.severity === 'error' ? `${tf.file}::${tf.kind}` : null),
        )
    }
    report.baseline.summary.testHygiene = report.testHygiene.errorCount
}

function applyTypedEnrichmentToReport(
    root: string,
    sources: ReadonlyMap<string, string>,
    report: ArchReport,
    config: ResolvedArchrayConfig,
) {
    const typedStats = enrichWithTypeChecker(root, sources, report.semanticFacts)
    if (typedStats.addedEscapes <= 0) return

    report.poiSemantic = rerunPoiSemantics(
        sources,
        report.semanticFacts,
        report.stateIr,
        report.reactGraph,
        config.poiSemantic,
    )
    report.summary.poiSemantic = report.poiSemantic.errorCount
    report.baseline.summary.poiSemantic = report.poiSemantic.errorCount
    const sortedPoi = tallyBy(
        report.poiSemantic.findings,
        pf => (pf.severity === 'error' ? `${pf.file}::${pf.kind}:${pf.symbol}` : null),
    )
    if (Object.keys(sortedPoi).length > 0) {
        report.baseline.poiSemantic = sortedPoi
    }
    else {
        delete report.baseline.poiSemantic
    }
}

function reconcileRepoScars(report: ArchReport) {
    if (report.testHygiene.findings.length === 0 && !report.semanticFacts.typedEnriched) return
    const allSites = collectFindingsForIgnoreReconcile({
        violations: report.violations,
        frontend: report.frontend,
        lifecycleLeak: report.lifecycleLeak,
        platformHygiene: report.platformHygiene,
        asyncRace: report.asyncRace,
        keepAliveLeak: report.keepAliveLeak,
        ioResilience: report.ioResilience,
        poiSemantic: report.poiSemantic,
        testHygieneFindings: report.testHygiene.findings,
    })
    report.scars = reconcileUnusedIgnores(report.semanticFacts.scars, allSites)
    report.semanticFacts.scars = report.scars
    report.summary.unusedIgnore = report.scars.summary.unusedIgnores
    report.baseline.summary.unusedIgnore = report.scars.summary.unusedIgnores
    if (report.scars.summary.total > 0) report.baseline.scars = report.scars.summary
}

export function analyzeRepo(root: string, opts: AnalyzeRepoOptions = {}): ArchReport {
    const config = ensureResolvedConfig(opts.config, root)
    const files = listProdFiles(root, config.roots, config.skipDirs)
    const sources = new Map<string, string>()
    for (const rel of files) {
        sources.set(rel, fs.readFileSync(path.join(root, rel), 'utf8'))
    }
    const deadIncluded = opts.includeDead !== false
    const dead = deadIncluded ? runKnip(root) : EMPTY_DEAD_REPORT
    const graphOpts: BuildGraphOptions = {
        ...(opts.useCache === false ? {} : { cacheRoot: root }),
        aliases: config.aliases,
        trackedExternalPackages: config.trackedExternalPackages,
    }
    const report = analyzeSources(sources, dead, new Map(), graphOpts, config)
    report.deadIncluded = deadIncluded
    const testScanOpts = {
        roots: config.roots,
        testRoots: config.testRoots,
        skipDirs: config.skipDirs,
        aliases: config.aliases,
    }
    report.testImpact = scanTestImpact(root, report.graph.files, report.graph.fileEdges, testScanOpts)
    report.git = analyzeGitHistory(root, new Set(report.graph.files), report.graph.fileEdges, config.roots)
    report.gravity = analyzeGravityAndDrift({
        repoRoot: root,
        files: report.graph.files,
        fileContents: sources,
        edges: report.graph.fileEdges,
        bootFiles: new Set(report.bootLeak.bootFiles),
        listHotFiles: new Set(report.reactiveStorm.broadcastInList.map(b => b.file)),
        reactHookCountByFile: buildMaxReactHookCountByFile(report.graph.functionComplexities),
        gitHistory: report.git,
        dupes: report.dupes,
        skipGit: false,
        config: config.gravity,
    })
    report.untestedHotspots = detectUntestedHotspots(report.graph.functionComplexities, report.testImpact, report.git)
    report.lowSignalTests = analyzeLowSignalTests(root, { useCache: opts.useCache, ...testScanOpts })
    const repoTestFiles = listTestFiles(root, testScanOpts)
    report.testHygiene = analyzeTestHygiene(root, repoTestFiles, config.testHygiene)
    applyTestHygieneToReport(report)
    const testImported = scanTestImportedSymbols(root, report.graph.files, { useCache: opts.useCache, ...testScanOpts })
    report.apiHygiene = {
        constantParams: detectConstantParameters(report.graph.callContractFiles, report.graph.resolveSymbolTarget, testImported, config.entrypoints),
        testOnlyExports: detectTestOnlyExports(report.graph, testImported, config.entrypoints),
    }
    report.testPortability = analyzeTestPortability(
        root,
        report.graph.files,
        report.apiHygiene.testOnlyExports,
        report.lowSignalTests,
        { useCache: opts.useCache, ...testScanOpts },
    )
    if (opts.typed ?? config.typed) {
        applyTypedEnrichmentToReport(root, sources, report, config)
    }
    reconcileRepoScars(report)
    report.gates = evaluateGates(report)
    report.killSignals = detectKillSignals(report, report.testPortability)
    return report
}

function compareCountMap(
    label: string,
    wasMap: Record<string, number> | undefined,
    nowMap: Record<string, number> | undefined,
    regressions: string[],
    improvements: string[],
) {
    const a = wasMap ?? {}
    const b = nowMap ?? {}
    for (const key of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
        const was = a[key] ?? 0
        const now = b[key] ?? 0
        if (now > was) regressions.push(`${key}: ${label} rose ${was || 'ok'} -> ${now}`)
        else if (now < was) improvements.push(`${key}: ${label} fell ${was} -> ${now || 'ok'}`)
    }
}

export function compareBaselines(baseline: ArchBaseline, current: ArchBaseline): CompareResult {
    const regressions: string[] = []
    const improvements: string[] = []

    const summaryKeys: (keyof ArchSummary)[] = [
        'boundaryViolation',
        'staticFileCycle',
        'dynamicFileCycle',
        'crossFileSymbolCycle',
        'internalSymbolCycle',
        'layerViolation',
        'crossFeatureImport',
        'crossModuleReexport',
        'moduleCycleCount',
        'moduleCycleNodes',
        'fanOutExcess',
        'cognitiveExcess',
        'multiWriterState',
        'containerSplit',
        'exportSplit',
        'deadFiles',
        'deadDeps',
        'deadExports',
        'deadTypes',
        'duplicateExports',
        'reactComponentSplit',
        'reactEffectCycle',
        'reactDerivedEffect',
        'reactStateMultiWriter',
        'reactWideSubscription',
        'reactRenderBug',
        'reactMemoLeak',
        'reactEffectHazard',
        'frontendPerfBug',
        'bootLeak',
        'reactiveWriteBurst',
        'reactiveBroadcastStorm',
        'deadContract',
        'lifecycleLeak',
        'platformHygiene',
        'asyncRace',
        'keepAliveLeak',
        'ioResilience',
        'testHygiene',
        'poiSemantic',
        'unusedIgnore',
    ]
    for (const key of summaryKeys) {
        const was = baseline.summary[key] ?? 0
        const now = current.summary[key] ?? 0
        if (now > was) regressions.push(`summary.${key} rose ${was} -> ${now}`)
        else if (now < was) improvements.push(`summary.${key} fell ${was} -> ${now}`)
    }

    const allFiles = [...new Set([...Object.keys(baseline.files ?? {}), ...Object.keys(current.files ?? {})])].sort()
    for (const file of allFiles) {
        for (const rule of FILE_RULES) {
            const was = baseline.files?.[file]?.[rule] ?? 0
            const now = current.files?.[file]?.[rule] ?? 0
            if (now > was) regressions.push(`${file}: ${rule} rose ${was} -> ${now}`)
            else if (now < was) improvements.push(`${file}: ${rule} fell ${was} -> ${now}`)
        }
    }

    compareCountMap('fanOut', baseline.fanOut, current.fanOut, regressions, improvements)
    compareCountMap('cognitiveExcess', baseline.cognitive, current.cognitive, regressions, improvements)
    compareCountMap('multiWriter', baseline.multiWriter, current.multiWriter, regressions, improvements)
    compareCountMap('containerSplit(LCOM4)', baseline.containerSplit, current.containerSplit, regressions, improvements)
    compareCountMap('exportSplit', baseline.exportSplit, current.exportSplit, regressions, improvements)
    compareCountMap('deadCode', baseline.dead, current.dead, regressions, improvements)
    compareCountMap('reactSplit(LCOM4)', baseline.reactSplit, current.reactSplit, regressions, improvements)
    compareCountMap('reactStateMultiWriter', baseline.reactStateMultiWriter, current.reactStateMultiWriter, regressions, improvements)
    compareCountMap('reactWideSubscription', baseline.reactWideSubscription, current.reactWideSubscription, regressions, improvements)
    compareCountMap('reactEffectCycle', baseline.reactEffectCycle, current.reactEffectCycle, regressions, improvements)
    compareCountMap('reactDerivedEffect', baseline.reactDerivedEffect, current.reactDerivedEffect, regressions, improvements)
    compareCountMap('reactRenderBug', baseline.reactRenderBug, current.reactRenderBug, regressions, improvements)
    compareCountMap('reactMemoLeak', baseline.reactMemoLeak, current.reactMemoLeak, regressions, improvements)
    compareCountMap('reactEffectHazard', baseline.reactEffectHazard, current.reactEffectHazard, regressions, improvements)
    compareCountMap('frontendPerfBug', baseline.frontendPerfBug, current.frontendPerfBug, regressions, improvements)
    compareCountMap('bootLeak', baseline.bootLeak, current.bootLeak, regressions, improvements)
    compareCountMap('reactiveWriteBurst', baseline.reactiveWriteBurst, current.reactiveWriteBurst, regressions, improvements)
    compareCountMap('reactiveBroadcastStorm', baseline.reactiveBroadcastStorm, current.reactiveBroadcastStorm, regressions, improvements)
    compareCountMap('deadContract', baseline.deadContract, current.deadContract, regressions, improvements)
    compareCountMap('lifecycleLeak', baseline.lifecycleLeak, current.lifecycleLeak, regressions, improvements)
    compareCountMap('platformHygiene', baseline.platformHygiene, current.platformHygiene, regressions, improvements)
    compareCountMap('asyncRace', baseline.asyncRace, current.asyncRace, regressions, improvements)
    compareCountMap('keepAliveLeak', baseline.keepAliveLeak, current.keepAliveLeak, regressions, improvements)
    compareCountMap('ioResilience', baseline.ioResilience, current.ioResilience, regressions, improvements)
    compareCountMap('testHygiene', baseline.testHygiene, current.testHygiene, regressions, improvements)
    compareCountMap('poiSemantic', baseline.poiSemantic, current.poiSemantic, regressions, improvements)
    if (baseline.scars && current.scars) {
        const scarCmp = compareScars(baseline.scars, current.scars)
        regressions.push(...scarCmp.regressions)
        improvements.push(...scarCmp.improvements)
    }

    return { regressions, improvements }
}

interface HubAccumulator {
    asSource: number
    asTarget: number
    rules: Set<string>
    callers: Set<string>
    targetHints: Set<string>
}

function addSourceHub(
    get: (file: string) => HubAccumulator,
    file: string,
    weight: number,
    rule: string,
    hint?: string,
) {
    const s = get(file)
    s.asSource += weight
    s.rules.add(rule)
    if (hint) s.targetHints.add(hint)
}

function accumulateStructuralHubs(report: ArchReport, get: (file: string) => HubAccumulator) {
    for (const v of report.violations) {
        addSourceHub(get, v.from, 1, v.rule, v.fix)
        const t = get(v.to)
        t.asTarget++
        t.rules.add(v.rule)
        t.callers.add(v.from)
    }
    for (const c of report.internalSymbolCycles) {
        if (c.file) addSourceHub(get, c.file, c.symbols.length, `internalSymbolCycle(${c.symbols.length})`, c.fix)
    }
    for (const mw of report.multiWriters) {
        addSourceHub(get, mw.file, mw.writers.length, `multiWriter(${mw.stateName}:${mw.writers.length}w)`)
    }
    for (const sc of report.splitContainers) {
        addSourceHub(get, sc.file, sc.lcom4 * 2, `LCOM4=${sc.lcom4}(${sc.name})`)
    }
}

function accumulateReactAndFrontendHubs(report: ArchReport, get: (file: string) => HubAccumulator) {
    for (const rc of report.reactGraph.componentSplits) {
        addSourceHub(get, rc.file, rc.lcom4 * 2, `reactLCOM4=${rc.lcom4}(${rc.component})`, rc.fix)
    }
    for (const rm of report.reactGraph.stateMultiWriters) {
        addSourceHub(get, rm.file, rm.writerCount, `reactMultiWriter(${rm.component}.${rm.state}:${rm.writerCount}w)`, rm.fix)
    }
    for (const ec of report.reactGraph.effectCycles) {
        addSourceHub(get, ec.file, ec.effects.length * 2, `reactEffectCycle(${ec.component})`, ec.fix)
    }
    for (const rb of report.frontend.renderBugs) {
        addSourceHub(get, rb.file, 3, `fe:${rb.kind}(${rb.component})`, rb.fix)
    }
    for (const ml of report.frontend.memoLeaks) {
        addSourceHub(get, ml.file, 2, `fe:${ml.kind}(${ml.symbol})`, ml.fix)
    }
    for (const eh of report.frontend.effectHazards) {
        addSourceHub(get, eh.file, 2, `fe:${eh.kind}(${eh.component})`, eh.fix)
    }
    for (const pb of report.frontend.perfBugs) {
        addSourceHub(get, pb.file, 3, `fe:${pb.kind}(${pb.symbol})`, pb.fix)
    }
}

function accumulateBootAndReactiveHubs(report: ArchReport, get: (file: string) => HubAccumulator) {
    for (const vl of report.bootLeak.vendorLeaks) {
        addSourceHub(get, vl.culpritFile, 4, `boot:vendor(${vl.vendor})`, vl.fix)
    }
    for (const ll of report.bootLeak.lazyBarrelLeaks) {
        addSourceHub(get, ll.barrelFile, 4, `boot:lazy-barrel(${ll.targetFile})`, ll.fix)
    }
    for (const uw of report.reactiveStorm.unbatchedWrites) {
        addSourceHub(get, uw.file, 3, `reactive:unbatched(${uw.container}.${uw.method}:${uw.writeCount}w)`, uw.fix)
    }
    for (const bl of report.reactiveStorm.broadcastInList) {
        addSourceHub(get, bl.file, 3, `reactive:broadcast-in-list(${bl.component})`, bl.fix)
    }
    for (const sl of report.reactiveStorm.selectorCollectionLeaks) {
        addSourceHub(get, sl.file, 3, `reactive:selector-alloc(${sl.component})`, sl.fix)
    }
}

export function computeRootCauseHubs(report: ArchReport): RootCauseHub[] {
    // Aggregate violations by BOTH source file (e.g. src/lib/lazyViews.ts causing 21 upward edges)
    // and target file (e.g. Toolbar/ProjectBadge.tsx pulled by 4 sibling features) so an AI sees
    // the highest-leverage architectural design moves across the entire codebase at once.
    const map = new Map<string, HubAccumulator>()
    const get = (file: string): HubAccumulator => {
        let a = map.get(file)
        if (!a) {
            a = { asSource: 0, asTarget: 0, rules: new Set(), callers: new Set(), targetHints: new Set() }
            map.set(file, a)
        }
        return a
    }

    accumulateStructuralHubs(report, get)
    accumulateReactAndFrontendHubs(report, get)
    accumulateBootAndReactiveHubs(report, get)

    const hubs: RootCauseHub[] = []
    for (const [file, acc] of map) {
        const impactCount = acc.asSource + acc.asTarget
        if (impactCount < 3) continue
        const role: 'source' | 'target' | 'both' = acc.asSource > 0 && acc.asTarget > 0
            ? 'both'
            : acc.asTarget > 0
                ? 'target'
                : 'source'
        const hint = role === 'target'
            ? `Pulled illegally by ${acc.callers.size} file(s); moving/extracting '${file}' to a lower shared layer resolves all ${acc.asTarget} incoming violations at once.`
            : role === 'source'
                ? [...acc.targetHints][0] ?? `Source of ${acc.asSource} architectural issues; relocate or decompose '${file}'.`
                : `Architectural knot (${acc.asSource} outgoing + ${acc.asTarget} incoming violations across ${acc.callers.size} callers); redesign boundary around '${file}'.`
        const hs = report.git.hotspots.get(file)
        hubs.push({
            file,
            role,
            impactCount,
            ...(hs ? { commits: hs.commits, weightedChurn: hs.weightedChurn } : {}),
            rules: [...acc.rules].sort(),
            sampleCallers: [...acc.callers].sort(),
            hint,
        })
    }

    return hubs.sort((a, b) =>
        b.impactCount - a.impactCount
        || (b.weightedChurn ?? 0) - (a.weightedChurn ?? 0)
        || a.file.localeCompare(b.file),
    )
}

export function isStrictZero(s: ArchSummary): boolean {
    return Object.values(s).every(v => (v ?? 0) === 0)
}
