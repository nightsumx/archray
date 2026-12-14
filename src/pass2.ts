// Global Pass 1 (SemanticFacts) + Pass 2 topology & ecosystem analyzer orchestration.
import type { AsyncRaceReport } from './asyncRace'
import type { BootLeakReport } from './bootLeak'
import type { FileClassification, ResolvedArchrayConfig } from './config'
import type { ContractGraphReport } from './contractGraph'
import type { FrontendGrandmasterReport } from './frontendRules'
import type { DepEdge } from './graph'
import type { IoResilienceReport } from './ioResilience'
import type { KeepAliveLeakReport } from './keepAliveLeak'
import type { LifecycleLeakReport } from './lifecycleLeak'
import type { PlatformHygieneReport } from './platformHygiene'
import type { PoiSemanticConfig, PoiSemanticReport } from './poiSemantic'
import type { ReactGraphReport } from './reactGraph'
import type { ReactiveStormReport } from './reactiveStorm'
import type { SemanticFacts } from './semanticFacts'
import type { StateIrReport } from './stateIr'
import { withAstPool } from './astPool'
import { analyzeAsyncRaces } from './asyncRace'
import { analyzeBootLeaks } from './bootLeak'
import { analyzeContracts } from './contractGraph'
import { analyzeAtomEcosystem } from './ecosystemAtoms'
import { analyzeMobxReduxEcosystem } from './ecosystemMobxRedux'
import { analyzeNextRscEcosystem } from './ecosystemNextRsc'
import { analyzeQueryEcosystem } from './ecosystemQuery'
import { analyzeIoResilienceSources } from './ioResilience'
import { analyzeKeepAliveLeaks } from './keepAliveLeak'
import { analyzeLifecycleLeaks } from './lifecycleLeak'
import { analyzePlatformHygiene } from './platformHygiene'
import { analyzePoiSemantics } from './poiSemantic'
import { analyzeReactiveStorm } from './reactiveStorm'
import { buildSemanticFacts } from './semanticFacts'
import { analyzeStateIr } from './stateIr'

export interface Pass2Input {
    sources: ReadonlyMap<string, string>
    files: string[]
    fileEdges: DepEdge[]
    classes: ReadonlyMap<string, FileClassification>
    graphFrontend: FrontendGrandmasterReport
    reactGraph: ReactGraphReport
    config: ResolvedArchrayConfig
    repoRoot: string
}

export interface Pass2Result {
    semanticFacts: SemanticFacts
    bootLeak: BootLeakReport
    reactiveStorm: ReactiveStormReport
    contracts: ContractGraphReport
    lifecycleLeak: LifecycleLeakReport
    platformHygiene: PlatformHygieneReport
    asyncRace: AsyncRaceReport
    keepAliveLeak: KeepAliveLeakReport
    ioResilience: IoResilienceReport
    stateIr: StateIrReport
    poiSemantic: PoiSemanticReport
    frontend: FrontendGrandmasterReport
}

function compareFrontendItem(
    a: { file: string, line: number, kind: string },
    b: { file: string, line: number, kind: string },
): number {
    return a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind)
}

function collectExistingSelectorSites(base: FrontendGrandmasterReport): Set<string> {
    const sites = new Set<string>()
    for (const rb of base.renderBugs) {
        if (rb.kind === 'unstable-store-selector') sites.add(`${rb.file}:${rb.line}`)
    }
    for (const ml of base.memoLeaks) {
        if (ml.kind === 'unstable-selector') sites.add(`${ml.file}:${ml.line}`)
    }
    return sites
}

export function mergeFrontendEcosystemReports(
    baseFrontend: FrontendGrandmasterReport,
    reactGraph: ReactGraphReport,
    stateIr: StateIrReport,
    ecosystems: {
        atom: Pick<FrontendGrandmasterReport, 'renderBugs' | 'memoLeaks' | 'effectHazards' | 'perfBugs'>
        query: Pick<FrontendGrandmasterReport, 'renderBugs' | 'memoLeaks' | 'effectHazards' | 'perfBugs'>
        mobxRedux: Pick<FrontendGrandmasterReport, 'renderBugs' | 'memoLeaks' | 'effectHazards' | 'perfBugs'>
        nextRsc: Pick<FrontendGrandmasterReport, 'renderBugs' | 'memoLeaks' | 'effectHazards' | 'perfBugs'>
    },
): FrontendGrandmasterReport {
    const { atom, query, mobxRedux, nextRsc } = ecosystems
    const existingSelectorSites = collectExistingSelectorSites(baseFrontend)

    const mergedRenderBugs = [
        ...baseFrontend.renderBugs,
        ...atom.renderBugs,
        ...query.renderBugs,
        ...mobxRedux.renderBugs,
        ...nextRsc.renderBugs,
    ].sort(compareFrontendItem)

    const mergedMemoLeaks = [
        ...baseFrontend.memoLeaks,
        ...atom.memoLeaks,
        ...query.memoLeaks,
        ...mobxRedux.memoLeaks.filter(m =>
            m.kind !== 'redux-unstable-selector' || !existingSelectorSites.has(`${m.file}:${m.line}`),
        ),
        ...nextRsc.memoLeaks,
    ].sort(compareFrontendItem)

    const existingCycleSites = new Set<string>([
        ...reactGraph.effectCycles.map(c => `${c.file}:${c.line}`),
        ...atom.renderBugs.filter(b => b.kind === 'atom-derived-cycle').map(b => `${b.file}:${b.line}`),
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
        ...baseFrontend.effectHazards,
        ...atom.effectHazards,
        ...query.effectHazards,
        ...mobxRedux.effectHazards,
        ...nextRsc.effectHazards,
        ...crossLibCycleHazards,
    ].sort(compareFrontendItem)

    const mergedPerfBugs = [
        ...baseFrontend.perfBugs,
        ...atom.perfBugs,
        ...query.perfBugs,
        ...mobxRedux.perfBugs,
        ...nextRsc.perfBugs,
    ].sort(compareFrontendItem)

    return {
        renderBugs: mergedRenderBugs,
        memoLeaks: mergedMemoLeaks,
        effectHazards: mergedEffectHazards,
        perfBugs: mergedPerfBugs,
        eagerEntryFiles: baseFrontend.eagerEntryFiles,
    }
}

export function runPass2Analyzers(input: Pass2Input): Pass2Result {
    const { sources, files, fileEdges, classes, graphFrontend, reactGraph, config, repoRoot } = input
    const raw = withAstPool(() => {
        const semanticFacts = buildSemanticFacts(sources)
        const bootLeak = analyzeBootLeaks({
            repoRoot,
            edges: fileEdges,
            spaEntries: graphFrontend.eagerEntryFiles,
            fileContents: sources,
            config: config.boot,
            facts: semanticFacts,
        })
        const reactiveStorm = analyzeReactiveStorm({
            files,
            fileContents: sources,
            edges: fileEdges,
            classifyModule: f => classes.get(f)?.module ?? config.classifyFile(f).module,
            config: config.reactive,
            facts: semanticFacts,
        })
        const contracts = analyzeContracts({
            files,
            fileContents: sources,
            config: config.contracts,
            facts: semanticFacts,
        })
        const lifecycleLeak = analyzeLifecycleLeaks(sources, config.lifecycle, semanticFacts)
        const platformHygiene = analyzePlatformHygiene(sources, config.hygiene, semanticFacts)
        const asyncRace = analyzeAsyncRaces(sources, config.asyncRace, semanticFacts)
        const keepAliveLeak = analyzeKeepAliveLeaks(sources, fileEdges, reactGraph, config.keepAlive, semanticFacts)
        const ioResilience = analyzeIoResilienceSources(sources, config.ioResilience, semanticFacts)
        const atomEcosystem = analyzeAtomEcosystem(sources, semanticFacts)
        const queryEcosystem = analyzeQueryEcosystem(sources, semanticFacts)
        const stateIr = analyzeStateIr(sources, semanticFacts)
        const mobxReduxEcosystem = analyzeMobxReduxEcosystem(sources, {
            repoRoot,
            stateIr,
            facts: semanticFacts,
        })
        const nextRscEcosystem = analyzeNextRscEcosystem(sources, semanticFacts)
        const poiSemantic = analyzePoiSemantics(sources, semanticFacts, stateIr, reactGraph, config.poiSemantic)
        return {
            semanticFacts,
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
            poiSemantic,
        }
    })

    const frontend = mergeFrontendEcosystemReports(graphFrontend, reactGraph, raw.stateIr, {
        atom: raw.atomEcosystem,
        query: raw.queryEcosystem,
        mobxRedux: raw.mobxReduxEcosystem,
        nextRsc: raw.nextRscEcosystem,
    })

    return {
        semanticFacts: raw.semanticFacts,
        bootLeak: raw.bootLeak,
        reactiveStorm: raw.reactiveStorm,
        contracts: raw.contracts,
        lifecycleLeak: raw.lifecycleLeak,
        platformHygiene: raw.platformHygiene,
        asyncRace: raw.asyncRace,
        keepAliveLeak: raw.keepAliveLeak,
        ioResilience: raw.ioResilience,
        stateIr: raw.stateIr,
        poiSemantic: raw.poiSemantic,
        frontend,
    }
}

export function rerunPoiSemantics(
    sources: ReadonlyMap<string, string>,
    semanticFacts: SemanticFacts,
    stateIr: StateIrReport,
    reactGraph: ReactGraphReport,
    poiConfig: PoiSemanticConfig | undefined,
): PoiSemanticReport {
    return withAstPool(() => analyzePoiSemantics(sources, semanticFacts, stateIr, reactGraph, poiConfig))
}
