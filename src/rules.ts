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
import type { GitHistoryReport } from './gitHistory'
import type { GravityReport } from './gravity'
import type { IoResilienceReport } from './ioResilience'
import type { KeepAliveLeakReport } from './keepAliveLeak'
import type { LifecycleLeakReport } from './lifecycleLeak'
import type { PlatformHygieneReport } from './platformHygiene'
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
import { withAstPool } from './astPool'
import { analyzeAsyncRaces } from './asyncRace'
import { analyzeBootLeaks } from './bootLeak'
import { REACT_HOOK_WARN, REACT_PROP_WARN } from './complexity'
import { analyzeContracts } from './contractGraph'
import { EMPTY_DEAD_REPORT, runKnip } from './dead'
import { detectKillSignals } from './distill'
import { detectLogicClones } from './dupes'
import { analyzeAtomEcosystem } from './ecosystemAtoms'
import { analyzeMobxReduxEcosystem } from './ecosystemMobxRedux'
import { analyzeNextRscEcosystem } from './ecosystemNextRsc'
import { analyzeStateIr } from './stateIr'
import { analyzeQueryEcosystem } from './ecosystemQuery'
import { analyzeGitHistory, EMPTY_GIT_HISTORY } from './gitHistory'
import { buildFunctionStateGraph, findSCCs, listProdFiles, scanTestImpact } from './graph'
import { analyzeGravityAndDrift } from './gravity'
import { analyzeIoResilienceSources } from './ioResilience'
import { analyzeKeepAliveLeaks } from './keepAliveLeak'
import { analyzeLifecycleLeaks } from './lifecycleLeak'
import { analyzeLowSignalTests, EMPTY_LOW_SIGNAL_REPORT, listTestFiles } from './lowSignalTests'
import { analyzePlatformHygiene } from './platformHygiene'
import { analyzeReactiveStorm } from './reactiveStorm'
import { detectShallowDirectories } from './shallowDirs'
import { analyzeTestHygiene, EMPTY_TEST_HYGIENE_REPORT } from './testHygiene'
import { analyzeTestPortability, EMPTY_TEST_PORTABILITY_REPORT } from './testPortability'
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

    const violations: Violation[] = []
    const staticAdj = new Map<string, Set<string>>()
    const runtimeAdj = new Map<string, Set<string>>()
    const localRuntimeDeps = new Map<string, Set<string>>()

    const modAdj = new Map<string, Set<string>>()
    const modPairEdges = new Map<string, DepEdge[]>()
    const modFiles = new Map<string, number>()
    const modInternal = new Map<string, number>()
    const modEfferent = new Map<string, number>()
    const modAfferent = new Map<string, number>()

    for (const f of files) {
        staticAdj.set(f, new Set())
        runtimeAdj.set(f, new Set())
        localRuntimeDeps.set(f, new Set())
        const m = classes.get(f)!.module
        modFiles.set(m, (modFiles.get(m) ?? 0) + 1)
        if (!modAdj.has(m)) modAdj.set(m, new Set())
    }

    for (const e of fileEdges) {
        const fc = classes.get(e.from)!

        if (e.external) {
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
                break
            }
            continue
        }

        const tc = classes.get(e.to)!

        if (e.kind === 'value' || e.kind === 'reexport') {
            staticAdj.get(e.from)!.add(e.to)
            runtimeAdj.get(e.from)!.add(e.to)
            localRuntimeDeps.get(e.from)!.add(e.to)
        }
        else if (e.kind === 'dynamic') {
            runtimeAdj.get(e.from)!.add(e.to)
            localRuntimeDeps.get(e.from)!.add(e.to)
        }

        if (e.kind !== 'type') {
            if (fc.module === tc.module) {
                modInternal.set(fc.module, (modInternal.get(fc.module) ?? 0) + 1)
            }
            else {
                modAdj.get(fc.module)!.add(tc.module)
                const pairKey = `${fc.module}=>${tc.module}`
                const list = modPairEdges.get(pairKey) ?? []
                list.push(e)
                modPairEdges.set(pairKey, list)
                modEfferent.set(fc.module, (modEfferent.get(fc.module) ?? 0) + 1)
                modAfferent.set(tc.module, (modAfferent.get(tc.module) ?? 0) + 1)
            }
        }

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
            continue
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

    // 5. File-level cycles
    const staticFileCycles = findSCCs(files, staticAdj)
    const allRuntimeFileCycles = findSCCs(files, runtimeAdj)
    const staticKeySet = new Set(staticFileCycles.map(c => c.join('|')))
    const dynamicFileCycles = allRuntimeFileCycles.filter(c => !staticKeySet.has(c.join('|')))

    // 6. Function/Symbol-level SCCs (cross-file + intra-file >= 3)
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
        else if (comp.length >= config.limits.internalSymbolCycleMin) {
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

    // Index symbol-level links per (fromFile=>toFile) so module min-cuts name the exact functions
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

    // 7. Module-level SCCs with Function-Graph diagnosis
    const modSCCs = findSCCs([...modAdj.keys()], modAdj)
    const illegalPairs = new Set(
        violations
            .filter(v => v.rule === 'layerViolation' || v.rule === 'crossFeatureImport')
            .map(v => `${classes.get(v.from)!.module}=>${classes.get(v.to)!.module}`),
    )

    const moduleCycles: ModuleCycleInfo[] = modSCCs.map((mods) => {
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
                if (
                    !bestCut
                    || score < bestCut.score
                    || (score === bestCut.score && pairKey < `${bestCut.fromModule}=>${bestCut.toModule}`)
                ) {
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
    })

    // 8. Fan-out budget
    const fanOut: FanOutEntry[] = []
    for (const f of files) {
        const count = localRuntimeDeps.get(f)!.size
        const limit = fanOutLimitFor(f, config)
        if (count > limit) {
            fanOut.push({ file: f, count, limit, excess: count - limit })
        }
    }
    fanOut.sort((a, b) => b.excess - a.excess || b.count - a.count || a.file.localeCompare(b.file))

    // 9. Function cognitive complexity over budget
    const cogLimit = config.limits.cognitive
    const hotFunctions = graph.functionComplexities
        .filter(fn => fn.cognitive > cogLimit)
        .sort((a, b) => b.cognitive - a.cognitive || a.file.localeCompare(b.file) || a.line - b.line)

    const reactHotComponents = graph.functionComplexities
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

    const expandedHotFunctions = graph.functionComplexities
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

    const dupes = detectLogicClones(sources, { skipSpansByFile: graph.nonLogicSpans })
    const shallowDirs = detectShallowDirectories(graph, config.roots)
    const untestedHotspots = detectUntestedHotspots(graph.functionComplexities, testImpact)
    const emptyTestSyms = { bySymId: new Map<string, Set<string>>(), starByFile: new Map<string, Set<string>>() }
    const apiHygiene: ApiHygieneReport = {
        constantParams: detectConstantParameters(graph.callContractFiles, graph.resolveSymbolTarget, emptyTestSyms, config.entrypoints),
        testOnlyExports: [],
    }

    // 10. Multi-writer shared mutable state (Single Writer Principle)
    const multiWriters = graph.sharedStateWriters
        .filter(sw => sw.writers.length > (sw.scope === 'module' ? config.limits.moduleStateWriters : config.limits.containerStateWriters))
        .sort((a, b) => b.writers.length - a.writers.length || a.file.localeCompare(b.file) || a.stateName.localeCompare(b.stateName))

    // 11. Low-cohesion containers (LCOM4 > limit)
    const splitContainers = graph.containers
        .filter(c => c.lcom4 > config.limits.containerLcom4)
        .sort((a, b) => b.lcom4 - a.lcom4 || (b.fields + b.methods) - (a.fields + a.methods) || a.file.localeCompare(b.file))

    // 12. External caller-export split (domain junk-drawer files)
    const splitExports = graph.exportCallerSplits
        .filter(e => !isExportSplitExempt(e.file, config) && e.clusterCount > config.limits.exportSplit)
        .sort((a, b) => b.clusterCount - a.clusterCount || a.file.localeCompare(b.file))

    // 13. Module cohesion telemetry
    const cohesion: ModuleCohesion[] = [...modFiles.entries()]
        .filter(([, count]) => count >= 2)
        .map(([mod, count]) => {
            const internalEdges = modInternal.get(mod) ?? 0
            const efferentEdges = modEfferent.get(mod) ?? 0
            const afferentEdges = modAfferent.get(mod) ?? 0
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

    // Build baseline snapshot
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

    const sortedFanOut: Record<string, number> = {}
    for (const entry of [...fanOut].sort((a, b) => a.file.localeCompare(b.file))) {
        sortedFanOut[entry.file] = entry.count
    }

    const cognitiveByFile: Record<string, number> = {}
    for (const fn of hotFunctions) {
        cognitiveByFile[fn.file] = (cognitiveByFile[fn.file] ?? 0) + (fn.cognitive - COGNITIVE_LIMIT)
    }
    const sortedCognitive = Object.fromEntries(Object.keys(cognitiveByFile).sort().map(k => [k, cognitiveByFile[k]]))

    const multiWriterMap: Record<string, number> = {}
    for (const mw of multiWriters) {
        const key = mw.container ? `${mw.file}::${mw.container}.${mw.stateName}` : `${mw.file}::${mw.stateName}`
        multiWriterMap[key] = mw.writers.length
    }
    const sortedMultiWriter = Object.fromEntries(Object.keys(multiWriterMap).sort().map(k => [k, multiWriterMap[k]]))

    const containerSplitMap: Record<string, number> = {}
    for (const c of splitContainers) {
        containerSplitMap[`${c.file}::${c.name}`] = c.lcom4
    }
    const sortedContainerSplit = Object.fromEntries(Object.keys(containerSplitMap).sort().map(k => [k, containerSplitMap[k]]))

    const exportSplitMap: Record<string, number> = {}
    for (const e of splitExports) {
        exportSplitMap[e.file] = e.clusterCount
    }
    const sortedExportSplit = Object.fromEntries(Object.keys(exportSplitMap).sort().map(k => [k, exportSplitMap[k]]))

    const reactSplitMap: Record<string, number> = {}
    for (const rc of graph.reactGraph.componentSplits) {
        reactSplitMap[`${rc.file}::${rc.component}`] = rc.lcom4
    }
    const sortedReactSplit = Object.fromEntries(Object.keys(reactSplitMap).sort().map(k => [k, reactSplitMap[k]]))

    const reactMwMap: Record<string, number> = {}
    for (const rm of graph.reactGraph.stateMultiWriters) {
        reactMwMap[`${rm.file}::${rm.component}.${rm.state}`] = rm.writerCount
    }
    const sortedReactMw = Object.fromEntries(Object.keys(reactMwMap).sort().map(k => [k, reactMwMap[k]]))

    const reactWideMap: Record<string, number> = {}
    for (const rw of graph.reactGraph.wideSubscriptions) {
        const key = `${rw.file}::${rw.component}.${rw.hookName}`
        reactWideMap[key] = (reactWideMap[key] ?? 0) + 1
    }
    const sortedReactWide = Object.fromEntries(Object.keys(reactWideMap).sort().map(k => [k, reactWideMap[k]]))

    const reactEffCycleMap: Record<string, number> = {}
    for (const ec of graph.reactGraph.effectCycles) {
        const key = `${ec.file}::${ec.component}`
        reactEffCycleMap[key] = (reactEffCycleMap[key] ?? 0) + 1
    }
    const sortedReactEffCycle = Object.fromEntries(Object.keys(reactEffCycleMap).sort().map(k => [k, reactEffCycleMap[k]]))

    const reactDerivedMap: Record<string, number> = {}
    for (const de of graph.reactGraph.derivedStateEffects) {
        const key = `${de.file}::${de.component}`
        reactDerivedMap[key] = (reactDerivedMap[key] ?? 0) + 1
    }
    const sortedReactDerived = Object.fromEntries(Object.keys(reactDerivedMap).sort().map(k => [k, reactDerivedMap[k]]))

    // Global topology & ecosystem analyzers (single shared AST parse pool)
    const {
        bootLeak,
        reactiveStorm,
        contracts,
        lifecycleLeak,
        platformHygiene,
        asyncRace,
        keepAliveLeak,
        ioResilience,
        atomEcosystem,
        queryEcosystem,
        mobxReduxEcosystem,
        nextRscEcosystem,
        stateIr,
    } = withAstPool(() => {
        const bootLeak = analyzeBootLeaks({
            repoRoot: graphOpts?.cacheRoot ?? '',
            edges: fileEdges,
            spaEntries: graph.frontend.eagerEntryFiles,
            fileContents: sources,
            config: config.boot,
        })
        const reactiveStorm = analyzeReactiveStorm({
            files,
            fileContents: sources,
            edges: fileEdges,
            classifyModule: f => classes.get(f)?.module ?? config.classifyFile(f).module,
            config: config.reactive,
        })
        const contracts = analyzeContracts({
            files,
            fileContents: sources,
            config: config.contracts,
        })
        const lifecycleLeak = analyzeLifecycleLeaks(sources, config.lifecycle)
        const platformHygiene = analyzePlatformHygiene(sources, config.hygiene)
        const asyncRace = analyzeAsyncRaces(sources, config.asyncRace)
        const keepAliveLeak = analyzeKeepAliveLeaks(sources, fileEdges, graph.reactGraph, config.keepAlive)
        const ioResilience = analyzeIoResilienceSources(sources, config.ioResilience)
        const atomEcosystem = analyzeAtomEcosystem(sources)
        const queryEcosystem = analyzeQueryEcosystem(sources)
        const stateIr = analyzeStateIr(sources)
        const mobxReduxEcosystem = analyzeMobxReduxEcosystem(sources, {
            repoRoot: graphOpts?.cacheRoot ?? '',
            stateIr,
        })
        const nextRscEcosystem = analyzeNextRscEcosystem(sources)
        return {
            bootLeak,
            reactiveStorm,
            contracts,
            lifecycleLeak,
            platformHygiene,
            asyncRace,
            keepAliveLeak,
            ioResilience,
            atomEcosystem,
            queryEcosystem,
            mobxReduxEcosystem,
            nextRscEcosystem,
            stateIr,
        }
    })

    // Merge ecosystem findings into FrontendGrandmasterReport with deduplication on overlapping selector sites
    const existingSelectorSites = new Set<string>()
    for (const rb of graph.frontend.renderBugs) {
        if (rb.kind === 'unstable-store-selector') existingSelectorSites.add(`${rb.file}:${rb.line}`)
    }
    for (const ml of graph.frontend.memoLeaks) {
        if (ml.kind === 'unstable-selector') existingSelectorSites.add(`${ml.file}:${ml.line}`)
    }
    const mergedRenderBugs = [
        ...graph.frontend.renderBugs,
        ...atomEcosystem.renderBugs,
        ...queryEcosystem.renderBugs,
        ...mobxReduxEcosystem.renderBugs,
        ...nextRscEcosystem.renderBugs,
    ].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind))
    const mergedMemoLeaks = [
        ...graph.frontend.memoLeaks,
        ...atomEcosystem.memoLeaks,
        ...queryEcosystem.memoLeaks,
        ...mobxReduxEcosystem.memoLeaks.filter(m =>
            m.kind !== 'redux-unstable-selector' || !existingSelectorSites.has(`${m.file}:${m.line}`),
        ),
        ...nextRscEcosystem.memoLeaks,
    ].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind))
    const existingCycleSites = new Set<string>([
        ...graph.reactGraph.effectCycles.map(c => `${c.file}:${c.line}`),
        ...atomEcosystem.renderBugs.filter(b => b.kind === 'atom-derived-cycle').map(b => `${b.file}:${b.line}`),
    ])
    const crossLibCycleHazards = stateIr.crossLibraryCycles
        .filter(c => !existingCycleSites.has(`${c.file}:${c.line}`))
        .map(c => ({
            kind: 'cross-library-state-cycle' as const,
            file: c.file,
            component: c.libraries.join(' <-> '),
            symbol: c.names.join(' -> '),
            line: c.line,
            detail: c.detail,
            fix: c.fix,
        }))
    const mergedEffectHazards = [
        ...graph.frontend.effectHazards,
        ...atomEcosystem.effectHazards,
        ...queryEcosystem.effectHazards,
        ...mobxReduxEcosystem.effectHazards,
        ...nextRscEcosystem.effectHazards,
        ...crossLibCycleHazards,
    ].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind))
    const mergedPerfBugs = [
        ...graph.frontend.perfBugs,
        ...atomEcosystem.perfBugs,
        ...queryEcosystem.perfBugs,
        ...mobxReduxEcosystem.perfBugs,
        ...nextRscEcosystem.perfBugs,
    ].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind))
    const frontend: FrontendGrandmasterReport = {
        renderBugs: mergedRenderBugs,
        memoLeaks: mergedMemoLeaks,
        effectHazards: mergedEffectHazards,
        perfBugs: mergedPerfBugs,
        eagerEntryFiles: graph.frontend.eagerEntryFiles,
    }

    const feRenderMap: Record<string, number> = {}
    for (const rb of frontend.renderBugs) {
        const key = `${rb.file}::${rb.kind}:${rb.component}:${rb.symbol}`
        feRenderMap[key] = (feRenderMap[key] ?? 0) + 1
    }
    const sortedFeRender = Object.fromEntries(Object.keys(feRenderMap).sort().map(k => [k, feRenderMap[k]]))

    const feMemoMap: Record<string, number> = {}
    for (const ml of frontend.memoLeaks) {
        const key = `${ml.file}::${ml.kind}:${ml.component}:${ml.symbol}`
        feMemoMap[key] = (feMemoMap[key] ?? 0) + 1
    }
    const sortedFeMemo = Object.fromEntries(Object.keys(feMemoMap).sort().map(k => [k, feMemoMap[k]]))

    const feEffectMap: Record<string, number> = {}
    for (const eh of frontend.effectHazards) {
        const key = `${eh.file}::${eh.kind}:${eh.component}`
        feEffectMap[key] = (feEffectMap[key] ?? 0) + 1
    }
    const sortedFeEffect = Object.fromEntries(Object.keys(feEffectMap).sort().map(k => [k, feEffectMap[k]]))

    const fePerfMap: Record<string, number> = {}
    for (const pb of frontend.perfBugs) {
        const key = `${pb.file}::${pb.kind}:${pb.symbol}`
        fePerfMap[key] = (fePerfMap[key] ?? 0) + 1
    }
    const sortedFePerf = Object.fromEntries(Object.keys(fePerfMap).sort().map(k => [k, fePerfMap[k]]))
    const reactHookCountByFile = new Map<string, number>()
    for (const fn of graph.functionComplexities) {
        if (fn.react) {
            const prev = reactHookCountByFile.get(fn.file) ?? 0
            if (fn.react.hooks > prev) reactHookCountByFile.set(fn.file, fn.react.hooks)
        }
    }
    const listHotFiles = new Set<string>(reactiveStorm.broadcastInList.map(b => b.file))
    const gravity = analyzeGravityAndDrift({
        repoRoot: graphOpts?.cacheRoot,
        files,
        fileContents: sources,
        edges: fileEdges,
        bootFiles: new Set(bootLeak.bootFiles),
        listHotFiles,
        reactHookCountByFile,
        dupes,
        skipGit: true,
        config: config.gravity,
    })

    const bootLeakMap: Record<string, number> = {}
    for (const vl of bootLeak.vendorLeaks) {
        const key = `${vl.culpritFile}::vendor:${vl.vendor}`
        bootLeakMap[key] = (bootLeakMap[key] ?? 0) + 1
    }
    for (const ll of bootLeak.lazyBarrelLeaks) {
        const key = `${ll.barrelFile}::lazy:${ll.targetFile}`
        bootLeakMap[key] = (bootLeakMap[key] ?? 0) + 1
    }
    for (const sw of bootLeak.startupWaterfalls) {
        const key = `${sw.file}::${sw.kind}`
        bootLeakMap[key] = (bootLeakMap[key] ?? 0) + 1
    }
    const sortedBootLeak = Object.fromEntries(Object.keys(bootLeakMap).sort().map(k => [k, bootLeakMap[k]]))

    const reactiveWriteMap: Record<string, number> = {}
    for (const uw of reactiveStorm.unbatchedWrites) {
        const key = `${uw.file}::${uw.container}.${uw.method}`
        reactiveWriteMap[key] = uw.writeCount
    }
    const sortedReactiveWrite = Object.fromEntries(Object.keys(reactiveWriteMap).sort().map(k => [k, reactiveWriteMap[k]]))

    const reactiveBroadcastMap: Record<string, number> = {}
    for (const bl of reactiveStorm.broadcastInList) {
        const key = `${bl.file}::broadcast:${bl.component}.${bl.hookName}`
        reactiveBroadcastMap[key] = (reactiveBroadcastMap[key] ?? 0) + 1
    }
    for (const sl of reactiveStorm.selectorCollectionLeaks) {
        const key = `${sl.file}::selector:${sl.component}.${sl.hookName}`
        reactiveBroadcastMap[key] = (reactiveBroadcastMap[key] ?? 0) + 1
    }
    const sortedReactiveBroadcast = Object.fromEntries(Object.keys(reactiveBroadcastMap).sort().map(k => [k, reactiveBroadcastMap[k]]))

    const deadContractMap: Record<string, number> = {}
    for (const dc of contracts.deadEndpoints) {
        const key = `${dc.contractName}::${dc.kind}:${dc.endpoint}`
        deadContractMap[key] = 1
    }
    const sortedDeadContract = Object.fromEntries(Object.keys(deadContractMap).sort().map(k => [k, deadContractMap[k]]))

    const lifecycleLeakMap: Record<string, number> = {}
    for (const lf of lifecycleLeak.findings) {
        const key = `${lf.file}::${lf.kind}:${lf.owner}.${lf.resource}`
        lifecycleLeakMap[key] = (lifecycleLeakMap[key] ?? 0) + 1
    }
    const sortedLifecycleLeak = Object.fromEntries(Object.keys(lifecycleLeakMap).sort().map(k => [k, lifecycleLeakMap[k]]))

    const platformHygieneMap: Record<string, number> = {}
    for (const pf of platformHygiene.findings) {
        const key = `${pf.file}::${pf.kind}:${pf.symbol}`
        platformHygieneMap[key] = (platformHygieneMap[key] ?? 0) + 1
    }
    const sortedPlatformHygiene = Object.fromEntries(Object.keys(platformHygieneMap).sort().map(k => [k, platformHygieneMap[k]]))

    const asyncRaceMap: Record<string, number> = {}
    for (const af of asyncRace.findings) {
        if (af.severity !== 'error') continue
        const key = `${af.file}::${af.kind}:${af.owner}.${af.method}`
        asyncRaceMap[key] = (asyncRaceMap[key] ?? 0) + 1
    }
    const sortedAsyncRace = Object.fromEntries(Object.keys(asyncRaceMap).sort().map(k => [k, asyncRaceMap[k]]))

    const keepAliveLeakMap: Record<string, number> = {}
    for (const kf of keepAliveLeak.findings) {
        if (kf.severity !== 'error') continue
        const key = `${kf.file}::${kf.component}:${kf.resource}`
        keepAliveLeakMap[key] = (keepAliveLeakMap[key] ?? 0) + 1
    }
    const sortedKeepAliveLeak = Object.fromEntries(Object.keys(keepAliveLeakMap).sort().map(k => [k, keepAliveLeakMap[k]]))

    const ioResilienceMap: Record<string, number> = {}
    for (const ir of ioResilience.findings) {
        if (ir.severity !== 'error') continue
        const key = `${ir.file}::${ir.kind}:${ir.symbol}`
        ioResilienceMap[key] = (ioResilienceMap[key] ?? 0) + 1
    }
    const sortedIoResilience = Object.fromEntries(Object.keys(ioResilienceMap).sort().map(k => [k, ioResilienceMap[k]]))

    const summary: ArchSummary = {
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
        reactComponentSplit: graph.reactGraph.componentSplits.length,
        reactEffectCycle: graph.reactGraph.effectCycles.length,
        reactDerivedEffect: graph.reactGraph.derivedStateEffects.length,
        reactStateMultiWriter: graph.reactGraph.stateMultiWriters.length,
        reactWideSubscription: graph.reactGraph.wideSubscriptions.length,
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
    }

    return {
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
        apiHygiene,
        testPortability: EMPTY_TEST_PORTABILITY_REPORT,
        killSignals: [],
        cohesion,
        baseline: {
            summary,
            files: sortedFiles,
            fanOut: sortedFanOut,
            cognitive: sortedCognitive,
            multiWriter: sortedMultiWriter,
            containerSplit: sortedContainerSplit,
            exportSplit: sortedExportSplit,
            dead: dead.perFile,
            ...(Object.keys(sortedReactSplit).length > 0 ? { reactSplit: sortedReactSplit } : {}),
            ...(Object.keys(sortedReactMw).length > 0 ? { reactStateMultiWriter: sortedReactMw } : {}),
            ...(Object.keys(sortedReactWide).length > 0 ? { reactWideSubscription: sortedReactWide } : {}),
            ...(Object.keys(sortedReactEffCycle).length > 0 ? { reactEffectCycle: sortedReactEffCycle } : {}),
            ...(Object.keys(sortedReactDerived).length > 0 ? { reactDerivedEffect: sortedReactDerived } : {}),
            ...(Object.keys(sortedFeRender).length > 0 ? { reactRenderBug: sortedFeRender } : {}),
            ...(Object.keys(sortedFeMemo).length > 0 ? { reactMemoLeak: sortedFeMemo } : {}),
            ...(Object.keys(sortedFeEffect).length > 0 ? { reactEffectHazard: sortedFeEffect } : {}),
            ...(Object.keys(sortedFePerf).length > 0 ? { frontendPerfBug: sortedFePerf } : {}),
            ...(Object.keys(sortedBootLeak).length > 0 ? { bootLeak: sortedBootLeak } : {}),
            ...(Object.keys(sortedReactiveWrite).length > 0 ? { reactiveWriteBurst: sortedReactiveWrite } : {}),
            ...(Object.keys(sortedReactiveBroadcast).length > 0 ? { reactiveBroadcastStorm: sortedReactiveBroadcast } : {}),
            ...(Object.keys(sortedDeadContract).length > 0 ? { deadContract: sortedDeadContract } : {}),
            ...(Object.keys(sortedLifecycleLeak).length > 0 ? { lifecycleLeak: sortedLifecycleLeak } : {}),
            ...(Object.keys(sortedPlatformHygiene).length > 0 ? { platformHygiene: sortedPlatformHygiene } : {}),
            ...(Object.keys(sortedAsyncRace).length > 0 ? { asyncRace: sortedAsyncRace } : {}),
            ...(Object.keys(sortedKeepAliveLeak).length > 0 ? { keepAliveLeak: sortedKeepAliveLeak } : {}),
            ...(Object.keys(sortedIoResilience).length > 0 ? { ioResilience: sortedIoResilience } : {}),
        },
        graph,
        testImpact,
        config,
    }
}

export interface AnalyzeRepoOptions {
    includeDead?: boolean
    useCache?: boolean
    config?: ArchrayConfig | ResolvedArchrayConfig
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
    const hookCountByFile = new Map<string, number>()
    for (const fn of report.graph.functionComplexities) {
        if (fn.react) {
            const prev = hookCountByFile.get(fn.file) ?? 0
            if (fn.react.hooks > prev) hookCountByFile.set(fn.file, fn.react.hooks)
        }
    }
    report.gravity = analyzeGravityAndDrift({
        repoRoot: root,
        files: report.graph.files,
        fileContents: sources,
        edges: report.graph.fileEdges,
        bootFiles: new Set(report.bootLeak.bootFiles),
        listHotFiles: new Set(report.reactiveStorm.broadcastInList.map(b => b.file)),
        reactHookCountByFile: hookCountByFile,
        gitHistory: report.git,
        dupes: report.dupes,
        skipGit: false,
        config: config.gravity,
    })
    report.untestedHotspots = detectUntestedHotspots(report.graph.functionComplexities, report.testImpact, report.git)
    report.lowSignalTests = analyzeLowSignalTests(root, { useCache: opts.useCache, ...testScanOpts })
    const repoTestFiles = listTestFiles(root, testScanOpts)
    report.testHygiene = analyzeTestHygiene(root, repoTestFiles, config.testHygiene)
    report.summary.testHygiene = report.testHygiene.errorCount
    if (report.testHygiene.errorCount > 0) {
        const thMap: Record<string, number> = {}
        for (const tf of report.testHygiene.findings) {
            if (tf.severity !== 'error') continue
            const key = `${tf.file}::${tf.kind}`
            thMap[key] = (thMap[key] ?? 0) + 1
        }
        report.baseline.testHygiene = Object.fromEntries(Object.keys(thMap).sort().map(k => [k, thMap[k]]))
    }
    report.baseline.summary.testHygiene = report.testHygiene.errorCount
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

    return { regressions, improvements }
}

export function computeRootCauseHubs(report: ArchReport): RootCauseHub[] {
    // Aggregate violations by BOTH source file (e.g. src/lib/lazyViews.ts causing 21 upward edges)
    // and target file (e.g. Toolbar/ProjectBadge.tsx pulled by 4 sibling features) so an AI sees
    // the highest-leverage architectural design moves across the entire codebase at once.
    interface Acc {
        asSource: number
        asTarget: number
        rules: Set<string>
        callers: Set<string>
        targetHints: Set<string>
    }
    const map = new Map<string, Acc>()
    const get = (file: string): Acc => {
        let a = map.get(file)
        if (!a) {
            a = { asSource: 0, asTarget: 0, rules: new Set(), callers: new Set(), targetHints: new Set() }
            map.set(file, a)
        }
        return a
    }

    for (const v of report.violations) {
        const s = get(v.from)
        s.asSource++
        s.rules.add(v.rule)
        s.targetHints.add(v.fix)

        const t = get(v.to)
        t.asTarget++
        t.rules.add(v.rule)
        t.callers.add(v.from)
    }

    for (const c of report.internalSymbolCycles) {
        if (!c.file) continue
        const s = get(c.file)
        s.asSource += c.symbols.length
        s.rules.add(`internalSymbolCycle(${c.symbols.length})`)
        s.targetHints.add(c.fix)
    }

    for (const mw of report.multiWriters) {
        const s = get(mw.file)
        s.asSource += mw.writers.length
        s.rules.add(`multiWriter(${mw.stateName}:${mw.writers.length}w)`)
    }

    for (const sc of report.splitContainers) {
        const s = get(sc.file)
        s.asSource += sc.lcom4 * 2
        s.rules.add(`LCOM4=${sc.lcom4}(${sc.name})`)
    }

    for (const rc of report.reactGraph.componentSplits) {
        const s = get(rc.file)
        s.asSource += rc.lcom4 * 2
        s.rules.add(`reactLCOM4=${rc.lcom4}(${rc.component})`)
        s.targetHints.add(rc.fix)
    }

    for (const rm of report.reactGraph.stateMultiWriters) {
        const s = get(rm.file)
        s.asSource += rm.writerCount
        s.rules.add(`reactMultiWriter(${rm.component}.${rm.state}:${rm.writerCount}w)`)
        s.targetHints.add(rm.fix)
    }

    for (const ec of report.reactGraph.effectCycles) {
        const s = get(ec.file)
        s.asSource += ec.effects.length * 2
        s.rules.add(`reactEffectCycle(${ec.component})`)
        s.targetHints.add(ec.fix)
    }

    for (const rb of report.frontend.renderBugs) {
        const s = get(rb.file)
        s.asSource += 3
        s.rules.add(`fe:${rb.kind}(${rb.component})`)
        s.targetHints.add(rb.fix)
    }

    for (const ml of report.frontend.memoLeaks) {
        const s = get(ml.file)
        s.asSource += 2
        s.rules.add(`fe:${ml.kind}(${ml.symbol})`)
        s.targetHints.add(ml.fix)
    }

    for (const eh of report.frontend.effectHazards) {
        const s = get(eh.file)
        s.asSource += 2
        s.rules.add(`fe:${eh.kind}(${eh.component})`)
        s.targetHints.add(eh.fix)
    }

    for (const pb of report.frontend.perfBugs) {
        const s = get(pb.file)
        s.asSource += 3
        s.rules.add(`fe:${pb.kind}(${pb.symbol})`)
        s.targetHints.add(pb.fix)
    }

    for (const vl of report.bootLeak.vendorLeaks) {
        const s = get(vl.culpritFile)
        s.asSource += 4
        s.rules.add(`boot:vendor(${vl.vendor})`)
        s.targetHints.add(vl.fix)
    }
    for (const ll of report.bootLeak.lazyBarrelLeaks) {
        const s = get(ll.barrelFile)
        s.asSource += 4
        s.rules.add(`boot:lazy-barrel(${ll.targetFile})`)
        s.targetHints.add(ll.fix)
    }
    for (const uw of report.reactiveStorm.unbatchedWrites) {
        const s = get(uw.file)
        s.asSource += 3
        s.rules.add(`reactive:unbatched(${uw.container}.${uw.method}:${uw.writeCount}w)`)
        s.targetHints.add(uw.fix)
    }
    for (const bl of report.reactiveStorm.broadcastInList) {
        const s = get(bl.file)
        s.asSource += 3
        s.rules.add(`reactive:broadcast-in-list(${bl.component})`)
        s.targetHints.add(bl.fix)
    }
    for (const sl of report.reactiveStorm.selectorCollectionLeaks) {
        const s = get(sl.file)
        s.asSource += 3
        s.rules.add(`reactive:selector-alloc(${sl.component})`)
        s.targetHints.add(sl.fix)
    }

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
