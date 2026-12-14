// Hierarchical progressive-disclosure & drill-down engine for `scripts/arch.ts`.
//
// Slices the single whole-repo Function–State graph into 4 zoom levels:
//   L0: Repo overview + budget-expanded directory health tree (<= ~9KB, never truncated)
//   L1: Directory/module zoom (`bun run arch <dir>`) — budget-expanded for coarse umbrella dirs
//   L2: File/Function–State scalpel view (`bun run arch <file>`)
//   L3: Single-symbol reverse morphism (`bun run arch <file>:<line>` or `<file>::<symbol>`)
//   Horizontal rule slice (`bun run arch --rule <name>`)
import type { DeadItem, DuplicateExportItem } from './dead'
import type { CloneGroup } from './dupes'
import type { CoChangePair, FileHotspot } from './gitHistory'
import type {
    AccessSite,
    ContainerCohesion,
    DepEdge,
    ExportCallerCluster,
    FunctionComplexity,
    MemberSpan,
    SharedStateWriters,
    StoreStateInsight,
    SymbolKind,
    SymbolNode,
    TestImpact,
} from './graph'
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
    ReactStateMultiWriter,
    ReactWideSubscription,
} from './reactGraph'
import type { ArchReport, ModuleCycleInfo, RootCauseHub, SymbolCycleInfo, Violation } from './rules'
import type { ShallowDirEntry } from './shallowDirs'
import type { TestReachability, UntestedHotspot } from './untested'
import { findSCCs } from './graph'
import { classifyFile, COGNITIVE_LIMIT, computeRootCauseHubs } from './rules'
import { getSymbolStateSurface } from './stateIr'
import { computeCrapScore, getTestReachability } from './untested'

export interface NodeMetrics {
    boundary: number
    layer: number
    layerIn: number
    xfeat: number
    xfeatIn: number
    reexp: number
    cycle: number
    mw: number
    lcom: number
    esplit: number
    fanOut: number
    cog: number
    dead: number
    reactSplit: number
    reactMw: number
    reactEff: number
    reactSub: number
    feRender: number
    feMemo: number
    feEff: number
    fePerf: number
    score: number
}

export interface DirTreeNode {
    name: string
    path: string
    kind: 'dir' | 'file'
    fileCount: number
    metrics: NodeMetrics
    children: DirTreeNode[]
    isHub?: boolean
    foldedCount?: number
    foldedMetrics?: NodeMetrics
    collapsed?: boolean
}

export interface ResolvedScope {
    kind: 'file' | 'dir'
    path: string
    files: Set<string>
}

export type ResolvedTarget =
    | ResolvedScope
    | { kind: 'symbol', file: string, query: string, line?: number, symbolName?: string }

export interface SymbolEdgeRef {
    id: string
    file: string
    name: string
    kind: SymbolKind | 'method-call'
    mutable: boolean
    targetLine: number
    callLines: number[]
    via?: 'this' | 'import' | 'prop'
}

export interface SccCutRecommendation {
    kind: 'single-edge' | 'invert-symbol'
    symbol?: string
    edges: string[]
    cutCount: number
    beforeSize: number
    afterMaxScc: number
    freedNodes: number
}

export interface WeightedDep {
    to: string
    module: string
    symbols: string[]
    symbolCount: number
    kind: 'static' | 'dynamic'
}

export interface SymbolInspection {
    file: string
    query: string
    resolvedBy: 'exact-symbol' | 'enclosing-line' | 'member-span' | 'nearest-line'
    name: string
    kind: SymbolKind | MemberSpan['kind']
    mutable: boolean
    exported: boolean
    line: number
    endLine: number
    container?: string
    complexity?: FunctionComplexity
    innerHotFunctions: FunctionComplexity[]
    callers: SymbolEdgeRef[]
    callees: SymbolEdgeRef[]
    writers: AccessSite[]
    readers: AccessSite[]
    fieldWrites: AccessSite[]
    fieldReads: AccessSite[]
    internalCycle?: { file: string, size: number, peers: string[], inCount: number, outCount: number }
    crossFileCycles: SymbolCycleInfo[]
    deadStatus: ('unused-export' | 'unused-type' | 'duplicate-export')[]
    relatedViolations: Violation[]
    clones: CloneGroup[]
    enclosingSymbol?: SymbolNode
    tests?: TestImpact
    testReachability: TestReachability
    crapScore?: number
    stateIr?: ReturnType<typeof getSymbolStateSurface>
}

export interface CycleWithEdges {
    kind: 'static' | 'dynamic'
    files: string[]
    edges: DepEdge[]
}

export interface InternalSymbolDetail {
    name: string
    kind: SymbolKind
    mutable: boolean
    line: number
    inCount: number
    outCount: number
    degree: number
    outTargets: string[]
    inCallers: string[]
}

export interface ScopedView {
    scope: ResolvedScope
    violationsOut: Violation[]
    violationsIn: Violation[]
    fileCycles: CycleWithEdges[]
    crossFileSymbolCycles: SymbolCycleInfo[]
    internalSymbolCycles: { cycle: SymbolCycleInfo, anatomy: InternalSymbolDetail[] }[]
    moduleCycles: ModuleCycleInfo[]
    multiWriters: SharedStateWriters[]
    splitContainers: ContainerCohesion[]
    storeInsights: StoreStateInsight[]
    splitExports: ExportCallerCluster[]
    fanOut: ArchReport['fanOut']
    hotFunctions: FunctionComplexity[]
    reactHotComponents: FunctionComplexity[]
    expandedHotFunctions: FunctionComplexity[]
    clones: CloneGroup[]
    hiddenCoChanges: CoChangePair[]
    shallowDirs: ShallowDirEntry[]
    untestedHotspots: UntestedHotspot[]
    hotspot?: FileHotspot
    deadFiles: string[]
    deadExports: DeadItem[]
    deadTypes: DeadItem[]
    duplicateExports: DuplicateExportItem[]
    reactSplits: ReactComponentSplit[]
    reactEffectCycles: ReactEffectCycle[]
    reactDerivedEffects: ReactDerivedStateEffect[]
    reactStateMultiWriters: ReactStateMultiWriter[]
    reactWideSubscriptions: ReactWideSubscription[]
    reactAnatomies: ReactComponentAnatomy[]
    frontendRenderBugs: FrontendRenderBug[]
    frontendMemoLeaks: FrontendMemoLeak[]
    frontendEffectHazards: FrontendEffectHazard[]
    frontendPerfBugs: FrontendPerfBug[]
    hubs: RootCauseHub[]
    hasIssues: boolean
}

export const RULE_FILTERS = [
    'boundaryViolation',
    'layerViolation',
    'crossFeatureImport',
    'crossModuleReexport',
    'staticFileCycle',
    'dynamicFileCycle',
    'crossFileSymbolCycle',
    'internalSymbolCycle',
    'moduleCycle',
    'fanOut',
    'cognitive',
    'react',
    'reactGraph',
    'frontend',
    'bootLeak',
    'reactiveStorm',
    'contracts',
    'gravity',
    'lifecycleLeak',
    'platformHygiene',
    'asyncRace',
    'keepAliveLeak',
    'ioResilience',
    'testHygiene',
    'poiSemantic',
    'scars',
    'gates',
    'stateIr',
    'expanded',
    'dupes',
    'cochange',
    'shallow',
    'untested',
    'lowSignalTests',
    'reactArch',
    'apiHygiene',
    'testPortability',
    'killSignals',
    'diff',
    'multiWriter',
    'containerSplit',
    'exportSplit',
    'dead',
] as const
export type RuleFilter = (typeof RULE_FILTERS)[number]

const RULE_ALIASES: Record<string, RuleFilter> = {
    boundary: 'boundaryViolation',
    boundaryviolation: 'boundaryViolation',
    layer: 'layerViolation',
    layerviolation: 'layerViolation',
    xfeat: 'crossFeatureImport',
    crossfeature: 'crossFeatureImport',
    crossfeatureimport: 'crossFeatureImport',
    reexport: 'crossModuleReexport',
    crossmodulereexport: 'crossModuleReexport',
    staticcycle: 'staticFileCycle',
    staticfilecycle: 'staticFileCycle',
    dynamiccycle: 'dynamicFileCycle',
    dynamicfilecycle: 'dynamicFileCycle',
    symbolcycle: 'crossFileSymbolCycle',
    crossfilesymbolcycle: 'crossFileSymbolCycle',
    internalcycle: 'internalSymbolCycle',
    internalsymbolcycle: 'internalSymbolCycle',
    modulecycle: 'moduleCycle',
    modulecycles: 'moduleCycle',
    fanout: 'fanOut',
    fanoutexcess: 'fanOut',
    reactgraph: 'reactGraph',
    'react-graph': 'reactGraph',
    reactlcom: 'reactGraph',
    'react-lcom': 'reactGraph',
    reactsplit: 'reactGraph',
    'react-split': 'reactGraph',
    effectcycle: 'reactGraph',
    'effect-cycle': 'reactGraph',
    widesub: 'reactGraph',
    'wide-sub': 'reactGraph',
    frontend: 'frontend',
    fe: 'frontend',
    renderbug: 'frontend',
    'render-bug': 'frontend',
    memo: 'frontend',
    memoleak: 'frontend',
    'memo-leak': 'frontend',
    asynceffect: 'frontend',
    'async-effect': 'frontend',
    effecthazard: 'frontend',
    'effect-hazard': 'frontend',
    layout: 'frontend',
    layoutthrash: 'frontend',
    'layout-thrash': 'frontend',
    bundle: 'frontend',
    codesplit: 'frontend',
    'code-split': 'frontend',
    boot: 'bootLeak',
    bootleak: 'bootLeak',
    'boot-leak': 'bootLeak',
    vendorleak: 'bootLeak',
    'vendor-leak': 'bootLeak',
    lazybarrel: 'bootLeak',
    poi: 'poiSemantic',
    poisemantic: 'poiSemantic',
    'poi-semantic': 'poiSemantic',
    redundantstate: 'poiSemantic',
    'redundant-state': 'poiSemantic',
    zombiestate: 'poiSemantic',
    'zombie-state': 'poiSemantic',
    scar: 'scars',
    scars: 'scars',
    ignores: 'scars',
    gate: 'gates',
    gates: 'gates',
    'lazy-barrel': 'bootLeak',
    waterfall: 'bootLeak',
    startup: 'bootLeak',
    reactive: 'reactiveStorm',
    reactivestorm: 'reactiveStorm',
    'reactive-storm': 'reactiveStorm',
    unbatched: 'reactiveStorm',
    batch: 'reactiveStorm',
    broadcast: 'reactiveStorm',
    slicing: 'reactiveStorm',
    contracts: 'contracts',
    contract: 'contracts',
    ipc: 'contracts',
    bridge: 'contracts',
    rpc: 'contracts',
    parity: 'contracts',
    gravity: 'gravity',
    drift: 'gravity',
    shotgun: 'gravity',
    hotpath: 'gravity',
    'hot-path': 'gravity',
    lifecycle: 'lifecycleLeak',
    lifecycleleak: 'lifecycleLeak',
    'lifecycle-leak': 'lifecycleLeak',
    leak: 'lifecycleLeak',
    teardown: 'lifecycleLeak',
    poison: 'lifecycleLeak',
    hygiene: 'platformHygiene',
    platform: 'platformHygiene',
    platformhygiene: 'platformHygiene',
    'platform-hygiene': 'platformHygiene',
    win32: 'platformHygiene',
    epipe: 'platformHygiene',
    race: 'asyncRace',
    asyncrace: 'asyncRace',
    'async-race': 'asyncRace',
    stale: 'asyncRace',
    await: 'asyncRace',
    keepalive: 'keepAliveLeak',
    'keep-alive': 'keepAliveLeak',
    keepaliveleak: 'keepAliveLeak',
    hidden: 'keepAliveLeak',
    io: 'ioResilience',
    ioresilience: 'ioResilience',
    'io-resilience': 'ioResilience',
    resilience: 'ioResilience',
    cache: 'ioResilience',
    fetch: 'ioResilience',
    testhygiene: 'testHygiene',
    'test-hygiene': 'testHygiene',
    flaky: 'testHygiene',
    stateir: 'stateIr',
    'state-ir': 'stateIr',
    stategraph: 'stateIr',
    'state-graph': 'stateIr',
    state: 'stateIr',
    unisolated: 'lifecycleLeak',
    cog: 'cognitive',
    cognitive: 'cognitive',
    cognitiveexcess: 'cognitive',
    react: 'react',
    reactgod: 'react',
    'react-god': 'react',
    hooks: 'react',
    expanded: 'expanded',
    expandedcog: 'expanded',
    'expanded-cog': 'expanded',
    splitfacts: 'expanded',
    dupes: 'dupes',
    clones: 'dupes',
    duplicates: 'dupes',
    cochange: 'cochange',
    'co-change': 'cochange',
    coupling: 'cochange',
    hotspots: 'cochange',
    git: 'cochange',
    shallow: 'shallow',
    shallowdir: 'shallow',
    'shallow-dir': 'shallow',
    'deep-modules': 'shallow',
    untested: 'untested',
    crap: 'untested',
    'coverage-gap': 'untested',
    'test-gap': 'untested',
    'untested-hotspots': 'untested',
    lowsignaltests: 'lowSignalTests',
    'low-signal-tests': 'lowSignalTests',
    'low-signal': 'lowSignalTests',
    'weak-tests': 'lowSignalTests',
    'flaky-tests': 'lowSignalTests',
    'test-quality': 'lowSignalTests',
    tests: 'lowSignalTests',
    reactarch: 'reactArch',
    'react-arch': 'reactArch',
    'prop-drilling': 'reactArch',
    drilling: 'reactArch',
    'thin-wrapper': 'reactArch',
    'unused-props': 'reactArch',
    unrendered: 'reactArch',
    apihygiene: 'apiHygiene',
    'api-hygiene': 'apiHygiene',
    'constant-param': 'apiHygiene',
    'constant-parameter': 'apiHygiene',
    'test-only-export': 'apiHygiene',
    'test-only': 'apiHygiene',
    testportability: 'testPortability',
    'test-portability': 'testPortability',
    portability: 'testPortability',
    'seed-tests': 'testPortability',
    seeds: 'testPortability',
    'white-box': 'testPortability',
    killsignals: 'killSignals',
    'kill-signals': 'killSignals',
    kill: 'killSignals',
    entropy: 'killSignals',
    rewrite: 'killSignals',
    diff: 'diff',
    'diff-audit': 'diff',
    audit: 'diff',
    mw: 'multiWriter',
    multiwriter: 'multiWriter',
    multiwriterstate: 'multiWriter',
    lcom: 'containerSplit',
    lcom4: 'containerSplit',
    containersplit: 'containerSplit',
    exportsplit: 'exportSplit',
    dead: 'dead',
    deadcode: 'dead',
}

export function normalizeRuleArg(raw: string): RuleFilter | null {
    return RULE_ALIASES[raw.trim().toLowerCase()] ?? null
}

export function normalizeScopePath(raw: string): string {
    return raw.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '')
}

export function resolveScope(report: ArchReport, rawTarget: string): ResolvedScope | null {
    const target = normalizeScopePath(rawTarget)
    if (target === '' || target === '.') {
        return { kind: 'dir', path: '', files: new Set(report.graph.files) }
    }
    const fileSet = new Set(report.graph.files)
    if (fileSet.has(target)) {
        return { kind: 'file', path: target, files: new Set([target]) }
    }
    const prefix = `${target}/`
    const matched = report.graph.files.filter(f => f.startsWith(prefix))
    if (matched.length > 0) {
        return { kind: 'dir', path: target, files: new Set(matched) }
    }
    return null
}

export function resolveTarget(report: ArchReport, rawTarget: string): ResolvedTarget | null {
    const trimmed = rawTarget.trim()
    const fileSet = new Set(report.graph.files)

    // L3 symbol by explicit name: `<file>::<symbol>` (e.g. `electron/acp/service.ts::records`)
    const dblIdx = trimmed.indexOf('::')
    if (dblIdx > 0) {
        const file = normalizeScopePath(trimmed.slice(0, dblIdx))
        const symbolName = trimmed.slice(dblIdx + 2).trim()
        if (fileSet.has(file) && symbolName.length > 0) {
            return { kind: 'symbol', file, query: trimmed, symbolName }
        }
        return null
    }

    // L3 symbol by line: `<file>:<line>` (e.g. `electron/main.ts:456`)
    const lineMatch = /^(.*):(\d+)$/.exec(trimmed)
    if (lineMatch) {
        const file = normalizeScopePath(lineMatch[1])
        const line = Number.parseInt(lineMatch[2], 10)
        if (fileSet.has(file) && Number.isFinite(line) && line >= 1) {
            return { kind: 'symbol', file, query: trimmed, line }
        }
        return null
    }

    return resolveScope(report, trimmed)
}

function emptyMetrics(): NodeMetrics {
    return {
        boundary: 0,
        layer: 0,
        layerIn: 0,
        xfeat: 0,
        xfeatIn: 0,
        reexp: 0,
        cycle: 0,
        mw: 0,
        lcom: 0,
        esplit: 0,
        fanOut: 0,
        cog: 0,
        dead: 0,
        reactSplit: 0,
        reactMw: 0,
        reactEff: 0,
        reactSub: 0,
        feRender: 0,
        feMemo: 0,
        feEff: 0,
        fePerf: 0,
        score: 0,
    }
}

function addMetrics(dst: NodeMetrics, src: NodeMetrics) {
    dst.boundary += src.boundary
    dst.layer += src.layer
    dst.layerIn += src.layerIn
    dst.xfeat += src.xfeat
    dst.xfeatIn += src.xfeatIn
    dst.reexp += src.reexp
    dst.cycle += src.cycle
    dst.mw += src.mw
    dst.lcom += src.lcom
    dst.esplit += src.esplit
    dst.fanOut += src.fanOut
    dst.cog += src.cog
    dst.dead += src.dead
    dst.reactSplit += src.reactSplit
    dst.reactMw += src.reactMw
    dst.reactEff += src.reactEff
    dst.reactSub += src.reactSub
    dst.feRender += src.feRender
    dst.feMemo += src.feMemo
    dst.feEff += src.feEff
    dst.fePerf += src.fePerf
    dst.score += src.score
}

function scoreMetrics(m: NodeMetrics): number {
    return (
        m.boundary * 20
        + m.cycle * 12
        + m.lcom * 10
        + m.reactSplit * 10
        + m.reactEff * 10
        + m.feRender * 12
        + m.fePerf * 10
        + m.feEff * 8
        + m.feMemo * 6
        + m.mw * 8
        + m.reactMw * 8
        + m.reactSub * 5
        + (m.layer + m.layerIn) * 5
        + (m.xfeat + m.xfeatIn) * 4
        + m.reexp * 4
        + m.esplit * 4
        + m.fanOut * 3
        + m.cog * 2
        + Math.min(m.dead, 20)
    )
}

function accumulateViolationMetrics(violations: readonly Violation[], get: (f: string) => NodeMetrics) {
    for (const v of violations) {
        if (v.rule === 'boundaryViolation') {
            get(v.from).boundary++
        }
        else if (v.rule === 'layerViolation') {
            get(v.from).layer++
            get(v.to).layerIn++
        }
        else if (v.rule === 'crossFeatureImport') {
            get(v.from).xfeat++
            get(v.to).xfeatIn++
        }
        else if (v.rule === 'crossModuleReexport') {
            get(v.from).reexp++
        }
    }
}

function accumulateCycleAndGraphMetrics(report: ArchReport, get: (f: string) => NodeMetrics) {
    for (const c of [...report.staticFileCycles, ...report.dynamicFileCycles]) {
        for (const f of c) get(f).cycle++
    }
    for (const c of report.crossFileSymbolCycles) {
        for (const f of new Set(c.symbols.map(s => s.split('::')[0]))) get(f).cycle++
    }
    for (const c of report.internalSymbolCycles) {
        if (c.file) get(c.file).cycle++
    }
    for (const mw of report.multiWriters) get(mw.file).mw++
    for (const sc of report.splitContainers) get(sc.file).lcom++
    for (const se of report.splitExports) get(se.file).esplit++
    for (const fo of report.fanOut) get(fo.file).fanOut++
    for (const fn of report.hotFunctions) get(fn.file).cog++
}

function accumulateFrontendMetrics(report: ArchReport, get: (f: string) => NodeMetrics) {
    for (const rc of report.reactGraph.componentSplits) get(rc.file).reactSplit++
    for (const rm of report.reactGraph.stateMultiWriters) get(rm.file).reactMw++
    for (const ec of report.reactGraph.effectCycles) get(ec.file).reactEff++
    for (const de of report.reactGraph.derivedStateEffects) get(de.file).reactEff++
    for (const rw of report.reactGraph.wideSubscriptions) get(rw.file).reactSub++
    for (const rb of report.frontend.renderBugs) get(rb.file).feRender++
    for (const ml of report.frontend.memoLeaks) get(ml.file).feMemo++
    for (const eh of report.frontend.effectHazards) get(eh.file).feEff++
    for (const pb of report.frontend.perfBugs) get(pb.file).fePerf++
}

export function computeFileMetricsMap(report: ArchReport): Map<string, NodeMetrics> {
    const map = new Map<string, NodeMetrics>()
    const get = (f: string): NodeMetrics => {
        let m = map.get(f)
        if (!m) {
            m = emptyMetrics()
            map.set(f, m)
        }
        return m
    }

    accumulateViolationMetrics(report.violations, get)
    accumulateCycleAndGraphMetrics(report, get)
    accumulateFrontendMetrics(report, get)

    for (const [f, count] of Object.entries(report.dead.perFile)) {
        if (count > 0 && f !== 'package.json') get(f).dead += count
    }

    for (const m of map.values()) m.score = scoreMetrics(m)
    return map
}

export function buildDirTree(report: ArchReport, prefix: string = '', maxDepth: number = 2): DirTreeNode[] {
    const fileMetrics = computeFileMetricsMap(report)
    const normPrefix = normalizeScopePath(prefix)
    const stripPrefix = normPrefix ? `${normPrefix}/` : ''

    interface RawNode {
        name: string
        path: string
        kind: 'dir' | 'file'
        fileCount: number
        metrics: NodeMetrics
        children: Map<string, RawNode>
    }

    const root: RawNode = {
        name: normPrefix || '.',
        path: normPrefix,
        kind: 'dir',
        fileCount: 0,
        metrics: emptyMetrics(),
        children: new Map(),
    }

    for (const f of report.graph.files) {
        if (stripPrefix && !f.startsWith(stripPrefix)) continue
        const rel = stripPrefix ? f.slice(stripPrefix.length) : f
        const parts = rel.split('/')
        const fm = fileMetrics.get(f) ?? emptyMetrics()

        let cur = root
        cur.fileCount++
        addMetrics(cur.metrics, fm)

        const limit = Math.min(parts.length, maxDepth)
        for (let i = 0; i < limit; i++) {
            const seg = parts[i]
            const isLeafFile = i === parts.length - 1
            const nodePath = cur.path ? `${cur.path}/${seg}` : seg
            let child = cur.children.get(seg)
            if (!child) {
                child = {
                    name: isLeafFile ? seg : `${seg}/`,
                    path: nodePath,
                    kind: isLeafFile ? 'file' : 'dir',
                    fileCount: 0,
                    metrics: emptyMetrics(),
                    children: new Map(),
                }
                cur.children.set(seg, child)
            }
            child.fileCount++
            addMetrics(child.metrics, fm)
            cur = child
        }
    }

    const finalize = (node: RawNode): DirTreeNode[] => {
        return [...node.children.values()]
            .filter(c => c.metrics.score > 0)
            .sort((a, b) => b.metrics.score - a.metrics.score || a.path.localeCompare(b.path))
            .map(c => ({
                name: c.name,
                path: c.path,
                kind: c.kind,
                fileCount: c.fileCount,
                metrics: c.metrics,
                children: finalize(c),
            }))
    }

    return finalize(root)
}

// Collapse single-child chains (Fold A, inspired by aihand):
//   `packages/ -> editor/ -> src/`  => `packages/editor/src/`
//   `Automations/ -> Panel.tsx`     => `Automations/Panel.tsx`
function collapseSingleChildChains(nodes: DirTreeNode[]): DirTreeNode[] {
    return nodes.map(node => {
        let cur: DirTreeNode = { ...node, children: collapseSingleChildChains(node.children) }
        while (cur.kind === 'dir' && cur.children.length === 1) {
            const only = cur.children[0]
            cur = {
                ...only,
                name: `${cur.name}${only.name}`,
            }
        }
        return cur
    })
}

export interface BudgetTreeOptions {
    maxLines?: number
    maxChildrenPerDir?: number
    hubFiles?: ReadonlySet<string>
}

// Budget-driven top-down frontier tree expansion (inspired by aihand `expandByBudget`).
// Guarantees the rendered tree stays strictly within `maxLines` regardless of repo/dir depth:
// hot deep hubs expand automatically to file level while low-debt siblings stay folded.
export function expandDirTreeByBudget(
    report: ArchReport,
    prefix: string = '',
    options: BudgetTreeOptions = {},
): DirTreeNode[] {
    const maxLines = options.maxLines ?? 36
    const maxChildrenPerDir = options.maxChildrenPerDir ?? 8
    const hubFiles = options.hubFiles ?? new Set<string>()

    const fullTree = collapseSingleChildChains(buildDirTree(report, prefix, 32))
    if (fullTree.length === 0) return []

    // Track per-directory visible child count (0 = collapsed, >0 = showing top K children)
    const expandedCount = new Map<string, number>()

    // Top-level root list starts visible (capped if root itself exceeds maxLines)
    const rootVisibleCap = Math.max(4, Math.min(fullTree.length, maxLines - 1))
    let usedLines = rootVisibleCap + (fullTree.length > rootVisibleCap ? 1 : 0)

    // Collect currently visible unexpanded dir nodes
    const collectFrontier = (nodes: DirTreeNode[], limit: number): DirTreeNode[] => {
        const frontier: DirTreeNode[] = []
        const shown = nodes.slice(0, limit)
        for (const n of shown) {
            if (n.kind !== 'dir' || n.children.length === 0) continue
            const k = expandedCount.get(n.path) ?? 0
            if (k === 0) {
                frontier.push(n)
            }
            else {
                frontier.push(...collectFrontier(n.children, k))
            }
        }
        return frontier
    }

    while (usedLines < maxLines) {
        const frontier = collectFrontier(fullTree, rootVisibleCap)
        if (frontier.length === 0) break

        // Highest-severity directory expands first (with hub bonus)
        frontier.sort((a, b) => {
            const sa = a.metrics.score
            const sb = b.metrics.score
            return sb - sa || a.path.localeCompare(b.path)
        })

        const best = frontier[0]
        const remaining = maxLines - usedLines
        if (remaining < 1) break

        const desired = Math.min(best.children.length, maxChildrenPerDir)
        if (desired <= remaining) {
            const needFoldLine = best.children.length > desired ? 1 : 0
            if (desired + needFoldLine <= remaining) {
                expandedCount.set(best.path, desired)
                usedLines += desired + needFoldLine
                continue
            }
            const k = Math.max(1, remaining - 1)
            expandedCount.set(best.path, k)
            usedLines += k + 1
            break
        }
        if (remaining >= 2) {
            const k = remaining - 1
            expandedCount.set(best.path, k)
            usedLines += k + 1
        }
        break
    }

    const materialize = (nodes: DirTreeNode[], cap: number): DirTreeNode[] => {
        const shown = nodes.slice(0, cap)
        const hidden = nodes.slice(cap)
        const out: DirTreeNode[] = shown.map(n => {
            const isHub = hubFiles.has(n.path)
            if (n.kind === 'file') {
                return { ...n, isHub, children: [] }
            }
            const k = expandedCount.get(n.path) ?? 0
            if (k === 0) {
                return {
                    ...n,
                    isHub,
                    collapsed: n.children.length > 0,
                    children: [],
                }
            }
            return {
                ...n,
                isHub,
                collapsed: false,
                children: materialize(n.children, k),
            }
        })

        if (hidden.length > 0) {
            const agg = emptyMetrics()
            let filesTotal = 0
            for (const h of hidden) {
                addMetrics(agg, h.metrics)
                filesTotal += h.fileCount
            }
            out.push({
                name: `(+${hidden.length} more)`,
                path: `${prefix ? `${prefix}/` : ''}...`,
                kind: 'file',
                fileCount: filesTotal,
                metrics: agg,
                children: [],
                foldedCount: hidden.length,
                foldedMetrics: agg,
            })
        }
        return out
    }

    return materialize(fullTree, rootVisibleCap)
}

export function extractWeightedRuntimeDeps(report: ArchReport, file: string): WeightedDep[] {
    const depKinds = new Map<string, 'static' | 'dynamic'>()
    for (const e of report.graph.fileEdges) {
        if (e.from !== file || e.external || e.kind === 'type' || e.to === file) continue
        const cur = depKinds.get(e.to)
        if (!cur || e.kind !== 'dynamic') {
            depKinds.set(e.to, e.kind === 'dynamic' ? 'dynamic' : 'static')
        }
    }
    const importMap = report.graph.fileImportSymbols.get(file)
    const out: WeightedDep[] = []
    for (const [to, kind] of depKinds) {
        const syms = importMap?.get(to) ?? []
        out.push({
            to,
            module: classifyFile(to, report.config).module,
            symbols: syms,
            symbolCount: syms.includes('*') ? 99 : syms.length,
            kind,
        })
    }
    return out.sort((a, b) => a.symbolCount - b.symbolCount || a.to.localeCompare(b.to))
}

export function computeInternalSccMinCut(report: ArchReport, cycle: SymbolCycleInfo): SccCutRecommendation | null {
    if (!cycle.file || cycle.symbols.length < 2) return null
    const file = cycle.file
    const nodes = cycle.symbols
    const sccIds = new Set(nodes.map(s => `${file}::${s}`))
    const adj = new Map<string, Set<string>>()
    for (const sym of nodes) {
        const targets = new Set<string>()
        for (const t of report.graph.symAdj.get(`${file}::${sym}`) ?? []) {
            if (sccIds.has(t) && t !== `${file}::${sym}`) {
                targets.add(t.slice(file.length + 2))
            }
        }
        adj.set(sym, targets)
    }

    const evalCut = (removed: ReadonlySet<string>) => {
        const reduced = new Map<string, Set<string>>()
        for (const [u, outs] of adj) {
            const kept = new Set<string>()
            for (const v of outs) {
                if (!removed.has(`${u}->${v}`)) kept.add(v)
            }
            reduced.set(u, kept)
        }
        const sccs = findSCCs(nodes, reduced)
        const maxRem = sccs.reduce((m, c) => Math.max(m, c.length), 0)
        const totalInScc = sccs.reduce((sum, c) => sum + c.length, 0)
        return { maxRem, freed: nodes.length - totalInScc }
    }

    const candidates: SccCutRecommendation[] = []

    // 1. Evaluate inverting all outgoing intra-SCC edges of each symbol (callback/DI inversion)
    for (const sym of nodes) {
        const outs = [...(adj.get(sym) ?? [])].sort()
        if (outs.length === 0) continue
        const removed = new Set(outs.map(v => `${sym}->${v}`))
        const { maxRem, freed } = evalCut(removed)
        if (freed > 0) {
            candidates.push({
                kind: 'invert-symbol',
                symbol: sym,
                edges: outs.map(v => `${sym} -> ${v}`),
                cutCount: outs.length,
                beforeSize: nodes.length,
                afterMaxScc: maxRem,
                freedNodes: freed,
            })
        }
    }

    // 2. Evaluate single-edge cuts (breaking 1 direct edge)
    for (const [u, outs] of adj) {
        for (const v of outs) {
            const { maxRem, freed } = evalCut(new Set([`${u}->${v}`]))
            if (freed > 0) {
                candidates.push({
                    kind: 'single-edge',
                    edges: [`${u} -> ${v}`],
                    cutCount: 1,
                    beforeSize: nodes.length,
                    afterMaxScc: maxRem,
                    freedNodes: freed,
                })
            }
        }
    }

    if (candidates.length === 0) return null
    // Prefer largest SCC collapse (smallest afterMaxScc, highest freedNodes), then fewest edges to cut
    candidates.sort((a, b) =>
        a.afterMaxScc - b.afterMaxScc
        || b.freedNodes - a.freedNodes
        || a.cutCount - b.cutCount
        || (a.symbol ?? a.edges[0]).localeCompare(b.symbol ?? b.edges[0]),
    )
    return candidates[0]
}

interface ResolvedSymbolMatch {
    symNode?: SymbolNode
    memberSpan?: MemberSpan
    resolvedBy: SymbolInspection['resolvedBy']
}

function resolveSymbolByName(
    report: ArchReport,
    file: string,
    symbolName: string,
    fileSymbols: readonly SymbolNode[],
    fileMembers: readonly MemberSpan[],
): ResolvedSymbolMatch {
    const exact = report.graph.symbols.get(`${file}::${symbolName}`)
    if (exact) return { symNode: exact, resolvedBy: 'exact-symbol' }

    const memberSpan = fileMembers.find(m => m.name === symbolName || m.name.endsWith(`.${symbolName}`))
    if (memberSpan) {
        return {
            memberSpan,
            symNode: report.graph.symbols.get(`${file}::${memberSpan.container}`),
            resolvedBy: 'member-span',
        }
    }

    const lower = symbolName.toLowerCase()
    const symNode = fileSymbols.find(s => s.name.toLowerCase() === lower)
    return { symNode, resolvedBy: 'exact-symbol' }
}

function resolveSymbolByLine(
    report: ArchReport,
    file: string,
    line: number,
    fileSymbols: readonly SymbolNode[],
    fileMembers: readonly MemberSpan[],
): ResolvedSymbolMatch {
    const hitMembers = fileMembers
        .filter(m => line >= m.line && line <= m.endLine)
        .sort((a, b) => (a.endLine - a.line) - (b.endLine - b.line))
    const hitSyms = fileSymbols
        .filter(s => line >= s.line && line <= s.endLine)
        .sort((a, b) => (a.endLine - a.line) - (b.endLine - b.line))

    if (hitMembers.length > 0) {
        const memberSpan = hitMembers[0]
        return {
            memberSpan,
            symNode: hitSyms[0] ?? report.graph.symbols.get(`${file}::${memberSpan.container}`),
            resolvedBy: 'member-span',
        }
    }
    if (hitSyms.length > 0) {
        return { symNode: hitSyms[0], resolvedBy: 'enclosing-line' }
    }
    if (fileSymbols.length > 0) {
        const nearest = fileSymbols.reduce((best, cur) =>
            Math.abs(cur.line - line) < Math.abs(best.line - line) ? cur : best,
        )
        return { symNode: nearest, resolvedBy: 'nearest-line' }
    }
    return { resolvedBy: 'exact-symbol' }
}

function collectMethodCallers(report: ArchReport, file: string, memberSpan: MemberSpan): SymbolEdgeRef[] {
    const sites = report.graph.methodCallSites.get(`${file}::${memberSpan.name}`) ?? []
    const grouped = new Map<string, { file: string, caller: string, via: 'this' | 'import' | 'prop', lines: Set<number> }>()
    for (const s of sites) {
        const gk = `${s.file}::${s.caller}::${s.via}`
        let g = grouped.get(gk)
        if (!g) {
            g = { file: s.file, caller: s.caller, via: s.via, lines: new Set() }
            grouped.set(gk, g)
        }
        g.lines.add(s.line)
    }
    const callers: SymbolEdgeRef[] = []
    for (const g of grouped.values()) {
        const sortedLines = [...g.lines].sort((a, b) => a - b)
        callers.push({
            id: `${g.file}::${g.caller}`,
            file: g.file,
            name: g.caller,
            kind: 'method-call',
            mutable: false,
            targetLine: sortedLines[0] ?? 0,
            callLines: sortedLines,
            via: g.via,
        })
    }
    const viaRank = (v?: 'this' | 'import' | 'prop') => (v === 'this' ? 0 : v === 'import' ? 1 : 2)
    return callers.sort((a, b) =>
        viaRank(a.via) - viaRank(b.via)
        || a.file.localeCompare(b.file)
        || (a.callLines[0] ?? 0) - (b.callLines[0] ?? 0),
    )
}

function collectSymbolCallersAndCallees(
    report: ArchReport,
    file: string,
    symId: string | undefined,
    memberSpan: MemberSpan | undefined,
): { callers: SymbolEdgeRef[], callees: SymbolEdgeRef[] } {
    const callers: SymbolEdgeRef[] = memberSpan && memberSpan.kind !== 'field'
        ? collectMethodCallers(report, file, memberSpan)
        : []
    const callees: SymbolEdgeRef[] = []
    if (!symId) return { callers, callees }

    if (!memberSpan) {
        for (const fromId of report.graph.symIn.get(symId) ?? []) {
            const fromMeta = report.graph.symbols.get(fromId)
            if (!fromMeta) continue
            const callLines = report.graph.symCallSites.get(fromId)?.get(symId) ?? []
            callers.push({
                id: fromId,
                file: fromMeta.file,
                name: fromMeta.name,
                kind: fromMeta.kind,
                mutable: fromMeta.mutable,
                targetLine: fromMeta.line,
                callLines,
            })
        }
    }

    for (const toId of report.graph.symAdj.get(symId) ?? []) {
        const toMeta = report.graph.symbols.get(toId)
        if (!toMeta) continue
        const rawLines = report.graph.symCallSites.get(symId)?.get(toId) ?? []
        const callLines = memberSpan
            ? rawLines.filter(l => l >= memberSpan.line && l <= memberSpan.endLine)
            : rawLines
        if (memberSpan && callLines.length === 0) continue
        callees.push({
            id: toId,
            file: toMeta.file,
            name: toMeta.name,
            kind: toMeta.kind,
            mutable: toMeta.mutable,
            targetLine: toMeta.line,
            callLines,
        })
    }

    const sortRefs = (a: SymbolEdgeRef, b: SymbolEdgeRef) =>
        Number(a.file !== file) - Number(b.file !== file)
        || a.file.localeCompare(b.file)
        || (a.callLines[0] ?? a.targetLine) - (b.callLines[0] ?? b.targetLine)
    if (!memberSpan) callers.sort(sortRefs)
    callees.sort(sortRefs)
    return { callers, callees }
}

function resolveSymbolStateAccess(
    report: ArchReport,
    file: string,
    symId: string | undefined,
    memberSpan: MemberSpan | undefined,
): { writers: AccessSite[], readers: AccessSite[], fieldWrites: AccessSite[], fieldReads: AccessSite[] } {
    let writers: AccessSite[] = []
    let readers: AccessSite[] = []
    if (memberSpan && memberSpan.kind === 'field') {
        const shortField = memberSpan.name.slice(memberSpan.container.length + 1)
        const mw = report.graph.sharedStateWriters.find(
            w => w.file === file && w.container === memberSpan.container && w.stateName === shortField,
        )
        if (mw) {
            writers = mw.writerSites ?? mw.writers.map(w => ({ name: w, lines: [] }))
            readers = mw.readers ?? []
        }
        else {
            const insight = report.graph.storeInsights.find(i => i.file === file && i.name === memberSpan.container)
            const hf = insight?.hotFields.find(f => f.field === shortField)
            if (hf) {
                writers = hf.writers
                readers = hf.readers
            }
        }
    }
    else if (symId && report.graph.stateAccess.has(symId)) {
        const acc = report.graph.stateAccess.get(symId)!
        writers = acc.writers
        readers = acc.readers
    }

    let fieldWrites: AccessSite[] = []
    let fieldReads: AccessSite[] = []
    if (memberSpan && memberSpan.kind !== 'field') {
        const fa = report.graph.memberFieldAccess.get(`${file}::${memberSpan.name}`)
        if (fa) {
            fieldWrites = fa.writes
            fieldReads = fa.reads
        }
    }
    return { writers, readers, fieldWrites, fieldReads }
}

function resolveSymbolComplexity(
    report: ArchReport,
    file: string,
    line: number | undefined,
    displayName: string,
    displayLine: number,
    displayEndLine: number,
): { complexity?: FunctionComplexity, innerHotFunctions: FunctionComplexity[] } {
    const fileComplexities = report.graph.functionComplexities.filter(fn => fn.file === file)
    let complexity: FunctionComplexity | undefined
    if (line !== undefined) {
        const containing = fileComplexities
            .filter(fn => line >= fn.line && line <= fn.endLine)
            .sort((a, b) => (a.endLine - a.line) - (b.endLine - b.line))
        complexity = containing[0]
    }
    if (!complexity) {
        complexity = fileComplexities.find(
            fn => (fn.name === displayName && Math.abs(fn.line - displayLine) <= 2)
                || (fn.line >= displayLine && fn.line <= displayLine + 2 && Math.abs(fn.endLine - displayEndLine) <= 2),
        )
    }
    const innerHotFunctions = fileComplexities
        .filter(fn =>
            fn !== complexity
            && fn.cognitive > COGNITIVE_LIMIT
            && fn.line >= displayLine
            && fn.endLine <= displayEndLine,
        )
        .sort((a, b) => b.cognitive - a.cognitive || a.line - b.line)
    return { complexity, innerHotFunctions }
}

function resolveInternalCycleInfo(
    report: ArchReport,
    file: string,
    symNode: SymbolNode | undefined,
): SymbolInspection['internalCycle'] {
    if (!symNode) return undefined
    const ic = report.internalSymbolCycles.find(c => c.file === file && c.symbols.includes(symNode.name))
    if (!ic) return undefined
    const anatomy = extractInternalCycleAnatomy(report, ic)
    const self = anatomy.find(a => a.name === symNode.name)
    return {
        file,
        size: ic.symbols.length,
        peers: ic.symbols.filter(s => s !== symNode.name),
        inCount: self?.inCount ?? 0,
        outCount: self?.outCount ?? 0,
    }
}

function collectSymbolDeadStatus(
    report: ArchReport,
    file: string,
    displayName: string,
): SymbolInspection['deadStatus'] {
    const deadStatus: SymbolInspection['deadStatus'] = []
    if (report.dead.unusedExports.some(e => e.file === file && e.name === displayName)) deadStatus.push('unused-export')
    if (report.dead.unusedTypes.some(e => e.file === file && e.name === displayName)) deadStatus.push('unused-type')
    if (report.dead.duplicateExports.some(e => e.file === file && e.names.includes(displayName))) deadStatus.push('duplicate-export')
    return deadStatus
}

export function inspectSymbol(
    report: ArchReport,
    target: { file: string, query: string, line?: number, symbolName?: string },
): SymbolInspection | null {
    const { file, query, line, symbolName } = target
    const fileSymbols = [...report.graph.symbols.values()]
        .filter(s => s.file === file)
        .sort((a, b) => a.line - b.line)
    const fileMembers = (report.graph.memberSpans.get(file) ?? [])
        .slice()
        .sort((a, b) => a.line - b.line)

    const resolved: ResolvedSymbolMatch = symbolName
        ? resolveSymbolByName(report, file, symbolName, fileSymbols, fileMembers)
        : line !== undefined
            ? resolveSymbolByLine(report, file, line, fileSymbols, fileMembers)
            : { resolvedBy: 'exact-symbol' }

    const { symNode, memberSpan, resolvedBy } = resolved
    if (!symNode && !memberSpan) return null

    const displayName = memberSpan ? memberSpan.name : symNode!.name
    const displayKind = memberSpan ? memberSpan.kind : symNode!.kind
    const displayLine = memberSpan ? memberSpan.line : symNode!.line
    const displayEndLine = memberSpan ? memberSpan.endLine : symNode!.endLine
    const symId = symNode?.id

    const { callers, callees } = collectSymbolCallersAndCallees(report, file, symId, memberSpan)
    const { writers, readers, fieldWrites, fieldReads } = resolveSymbolStateAccess(report, file, symId, memberSpan)
    const { complexity, innerHotFunctions } = resolveSymbolComplexity(report, file, line, displayName, displayLine, displayEndLine)
    const internalCycle = resolveInternalCycleInfo(report, file, symNode)
    const crossFileCycles = symId
        ? report.crossFileSymbolCycles.filter(c => c.symbols.includes(symId))
        : []
    const deadStatus = collectSymbolDeadStatus(report, file, displayName)

    const peerFiles = new Set<string>([
        ...callers.map(c => c.file),
        ...callees.map(c => c.file),
    ])
    const relatedViolations = report.violations.filter(
        v => (v.from === file && peerFiles.has(v.to)) || (v.to === file && peerFiles.has(v.from)),
    )
    const clones = report.dupes.groups.filter(g =>
        g.instances.some(inst =>
            inst.file === file
            && inst.endLine >= displayLine
            && inst.startLine <= displayEndLine,
        ),
    )

    const testReachability = getTestReachability(file, report.testImpact)
    const crapScore = complexity && testReachability === 'none'
        ? computeCrapScore(complexity.cyclomatic, 0)
        : undefined

    const symStateIr = getSymbolStateSurface(report.stateIr, file, displayName)
    const hasStateIr = Boolean(
        symStateIr.entity
        || symStateIr.readsEntities.length > 0
        || symStateIr.writesEntities.length > 0,
    )

    return {
        file,
        query,
        resolvedBy,
        name: displayName,
        kind: displayKind,
        mutable: memberSpan ? memberSpan.kind === 'field' : symNode!.mutable,
        exported: memberSpan ? false : symNode!.exported,
        line: displayLine,
        endLine: displayEndLine,
        container: memberSpan?.container,
        complexity,
        innerHotFunctions,
        callers,
        callees,
        writers,
        readers,
        fieldWrites,
        fieldReads,
        internalCycle,
        crossFileCycles,
        deadStatus,
        relatedViolations,
        clones,
        enclosingSymbol: memberSpan ? symNode : undefined,
        tests: report.testImpact.get(file),
        testReachability,
        crapScore,
        ...(hasStateIr ? { stateIr: symStateIr } : {}),
    }
}

export function extractCycleEdges(report: ArchReport, cycleFiles: readonly string[]): DepEdge[] {
    const set = new Set(cycleFiles)
    return report.graph.fileEdges
        .filter(e => !e.external && e.kind !== 'type' && set.has(e.from) && set.has(e.to))
        .sort((a, b) => a.from.localeCompare(b.from) || a.line - b.line)
}

export function extractInternalCycleAnatomy(report: ArchReport, cycle: SymbolCycleInfo): InternalSymbolDetail[] {
    if (!cycle.file) return []
    const file = cycle.file
    const sccIds = new Set(cycle.symbols.map(s => `${file}::${s}`))
    const details: InternalSymbolDetail[] = []

    for (const symName of cycle.symbols) {
        const id = `${file}::${symName}`
        const node = report.graph.symbols.get(id)
        const outTargets = [...(report.graph.symAdj.get(id) ?? [])]
            .filter(t => sccIds.has(t) && t !== id)
            .map(t => t.slice(file.length + 2))
            .sort()
        const inCallers = [...(report.graph.symIn.get(id) ?? [])]
            .filter(s => sccIds.has(s) && s !== id)
            .map(s => s.slice(file.length + 2))
            .sort()
        details.push({
            name: symName,
            kind: node?.kind ?? 'fn',
            mutable: node?.mutable ?? false,
            line: node?.line ?? 0,
            inCount: inCallers.length,
            outCount: outTargets.length,
            degree: inCallers.length + outTargets.length,
            outTargets,
            inCallers,
        })
    }

    return details.sort((a, b) => b.degree - a.degree || Number(b.mutable) - Number(a.mutable) || b.inCount - a.inCount || a.name.localeCompare(b.name))
}

export function extractFilePairSymbols(report: ArchReport, fromFile: string, toFile: string): string[] {
    const out: string[] = []
    const fromPrefix = `${fromFile}::`
    const toPrefix = `${toFile}::`
    for (const [fromId, targets] of report.graph.symAdj) {
        if (!fromId.startsWith(fromPrefix)) continue
        const fromSym = fromId.slice(fromPrefix.length)
        for (const toId of targets) {
            if (!toId.startsWith(toPrefix)) continue
            out.push(`${fromSym} -> ${toId.slice(toPrefix.length)}`)
        }
    }
    return out.sort()
}

export function scopeReport(report: ArchReport, scope: ResolvedScope): ScopedView {
    const inScope = (f: string) => scope.files.has(f)
    const scopeModules = new Set([...scope.files].map(f => classifyFile(f, report.config).module))

    const violationsOut = report.violations.filter(v => inScope(v.from))
    const violationsIn = report.violations.filter(v => inScope(v.to) && !inScope(v.from))

    const fileCycles: CycleWithEdges[] = [
        ...report.staticFileCycles
            .filter(c => c.some(inScope))
            .map(files => ({ kind: 'static' as const, files, edges: extractCycleEdges(report, files) })),
        ...report.dynamicFileCycles
            .filter(c => c.some(inScope))
            .map(files => ({ kind: 'dynamic' as const, files, edges: extractCycleEdges(report, files) })),
    ]

    const crossFileSymbolCycles = report.crossFileSymbolCycles
        .filter(c => c.symbols.some(s => inScope(s.split('::')[0])))

    const internalSymbolCycles = report.internalSymbolCycles
        .filter(c => c.file !== undefined && inScope(c.file))
        .map(cycle => ({ cycle, anatomy: extractInternalCycleAnatomy(report, cycle) }))

    const moduleCycles = report.moduleCycles
        .filter(mc => mc.modules.some(m => scopeModules.has(m)))

    const multiWriters = report.multiWriters.filter(mw => inScope(mw.file))
    const splitContainers = report.splitContainers.filter(sc => inScope(sc.file))
    const storeInsights = report.graph.storeInsights.filter(si => inScope(si.file))
    const splitExports = report.splitExports.filter(se => inScope(se.file))
    const fanOut = report.fanOut.filter(fo => inScope(fo.file))
    const hotFunctions = report.hotFunctions.filter(fn => inScope(fn.file))
    const reactHotComponents = report.reactHotComponents.filter(fn => inScope(fn.file))
    const expandedHotFunctions = report.expandedHotFunctions.filter(fn => inScope(fn.file))
    const clones = report.dupes.groups.filter(g => g.instances.some(i => inScope(i.file)))
    const hiddenCoChanges = report.git.hiddenCoChanges.filter(p => inScope(p.fileA) || inScope(p.fileB))
    const shallowDirs = scope.kind === 'dir'
        ? report.shallowDirs.filter(s => !scope.path || s.dir === scope.path || s.dir.startsWith(`${scope.path}/`))
        : []
    const untestedHotspots = report.untestedHotspots.filter(u => inScope(u.file))
    const hotspot = scope.kind === 'file' ? report.git.hotspots.get(scope.path) : undefined
    const deadFiles = report.dead.unusedFiles.filter(inScope)
    const deadExports = report.dead.unusedExports.filter(e => inScope(e.file))
    const deadTypes = report.dead.unusedTypes.filter(e => inScope(e.file))
    const duplicateExports = report.dead.duplicateExports.filter(e => inScope(e.file))
    const reactSplits = report.reactGraph.componentSplits.filter(r => inScope(r.file))
    const reactEffectCycles = report.reactGraph.effectCycles.filter(r => inScope(r.file))
    const reactDerivedEffects = report.reactGraph.derivedStateEffects.filter(r => inScope(r.file))
    const reactStateMultiWriters = report.reactGraph.stateMultiWriters.filter(r => inScope(r.file))
    const reactWideSubscriptions = report.reactGraph.wideSubscriptions.filter(r => inScope(r.file))
    const reactAnatomies = report.reactGraph.anatomies.filter(r => inScope(r.file))
    const frontendRenderBugs = report.frontend.renderBugs.filter(r => inScope(r.file))
    const frontendMemoLeaks = report.frontend.memoLeaks.filter(r => inScope(r.file))
    const frontendEffectHazards = report.frontend.effectHazards.filter(r => inScope(r.file))
    const frontendPerfBugs = report.frontend.perfBugs.filter(r => inScope(r.file))
    const hubs = computeRootCauseHubs(report).filter(h => inScope(h.file))

    const hasIssues = (
        violationsOut.length > 0
        || violationsIn.length > 0
        || fileCycles.length > 0
        || crossFileSymbolCycles.length > 0
        || internalSymbolCycles.length > 0
        || multiWriters.length > 0
        || splitContainers.length > 0
        || splitExports.length > 0
        || fanOut.length > 0
        || hotFunctions.length > 0
        || deadFiles.length > 0
        || deadExports.length > 0
        || deadTypes.length > 0
        || duplicateExports.length > 0
        || reactSplits.length > 0
        || reactEffectCycles.length > 0
        || reactDerivedEffects.length > 0
        || reactStateMultiWriters.length > 0
        || reactWideSubscriptions.length > 0
        || frontendRenderBugs.length > 0
        || frontendMemoLeaks.length > 0
        || frontendEffectHazards.length > 0
        || frontendPerfBugs.length > 0
    )

    return {
        scope,
        violationsOut,
        violationsIn,
        fileCycles,
        crossFileSymbolCycles,
        internalSymbolCycles,
        moduleCycles,
        multiWriters,
        splitContainers,
        storeInsights,
        splitExports,
        fanOut,
        hotFunctions,
        reactHotComponents,
        expandedHotFunctions,
        clones,
        hiddenCoChanges,
        shallowDirs,
        untestedHotspots,
        hotspot,
        deadFiles,
        deadExports,
        deadTypes,
        duplicateExports,
        reactSplits,
        reactEffectCycles,
        reactDerivedEffects,
        reactStateMultiWriters,
        reactWideSubscriptions,
        reactAnatomies,
        frontendRenderBugs,
        frontendMemoLeaks,
        frontendEffectHazards,
        frontendPerfBugs,
        hubs,
        hasIssues,
    }
}
