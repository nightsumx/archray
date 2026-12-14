// Pure Causal Gate Pipeline Engine (Pass 3 of Archray v1.0).
//
// 100% pure function module (ZERO `node:fs` or I/O imports).
// Inspired by Limn's causal gate pipeline & stage-diff pruning (`scripts/site-audit-core.ts`,
// `lab/stage-diff.ts`) fused with POI's open-world R8 local masking and entropy scar separation.
//
// Pipeline:
//   6 Core Defect Gates:
//     1. closure    — Dead code & closure (Knip; cleanly `skip`ped under `--fast`)
//     2. topology   — Boundaries, layers, feature capsules, cycles, boot leaks, dead contracts
//     3. state      — Multi-writers, wide subs, reactive storms, POI semantic checks + R8 masking
//     4. flow       — React effect cycles, derived effects, render/memo/effect/perf bugs
//     5. lifecycle  — Resource leaks, poisoned gates/locks, async races, KeepAlive leaks
//     6. boundary   — I/O resilience errors & platform hygiene violations
//   3 Extended Gates:
//     7. tests      — Test & CI hygiene (`skip` when 0 test files scanned)
//     8. structure  — Fan-out, cognitive complexity, LCOM4 splits (`warn` in `--defects-only`)
//     9. scars      — Escape hatches (`as-any`, suppressions, empty-catch) & unused `@archray-ignore`

import type { ArchReport } from './rules'
import type { ScarKind, ScarReport, ScarSite, SemanticFacts } from './semanticFacts'

// ---------------------------------------------------------------------------
// Exported Types
// ---------------------------------------------------------------------------

export type GateId =
    | 'closure'
    | 'topology'
    | 'state'
    | 'flow'
    | 'lifecycle'
    | 'boundary'
    | 'tests'
    | 'structure'
    | 'scars'

export type GateTier = 'core' | 'extended'

export type GateStatus = 'pass' | 'warn' | 'fail' | 'masked' | 'skip'

export interface GateFinding {
    gate: GateId
    rule: string
    file: string
    line: number
    symbol: string
    severity: 'error' | 'warn'
    isRoot: boolean
    divergedFrom?: string
    impact: number
    detail: string
    fix: string
}

export interface GateMasked {
    gate: GateId
    rule: string
    file: string
    line: number
    symbol: string
    maskedBy: string
    detail: string
}

export interface RootCluster {
    gate: GateId
    file: string
    primaryRule: string
    rules: string[]
    rootCount: number
    divergedCount: number
    impact: number
    sampleLine: number
    sampleSymbol: string
    hint: string
}

export interface GateResult {
    id: GateId
    order: number
    label: string
    tier: GateTier
    status: GateStatus
    rootCount: number
    divergedCount: number
    maskedCount: number
    totalCount: number
    findings: GateFinding[]
    masked: GateMasked[]
    clusters: RootCluster[]
    note?: string
}

export interface GateEvaluation {
    ok: boolean
    coreOk: boolean
    firstFail: GateId | null
    gates: GateResult[]
    byId: Record<GateId, GateResult>
    rootClusters: RootCluster[]
    totalRoots: number
    totalDiverged: number
    totalMasked: number
    mode: 'full' | 'defects-only'
}

export interface GateEvalOptions {
    defectsOnly?: boolean
}

export interface PoiSemanticFindingLike {
    kind: string
    file: string
    line: number
    symbol: string
    container: string
    severity: 'error' | 'warn'
    detail: string
    fix: string
}

export interface PoiSemanticMaskedLike {
    kind: string
    file: string
    line: number
    symbol: string
    container: string
    maskedBy: string
    detail: string
}

export interface PoiSemanticReportLike {
    findings: ReadonlyArray<PoiSemanticFindingLike>
    masked: ReadonlyArray<PoiSemanticMaskedLike>
    errorCount: number
    warnCount: number
    maskedCount: number
}

export type GateInputReport = Omit<ArchReport, 'semanticFacts' | 'scars' | 'poiSemantic' | 'gates'> & {
    semanticFacts?: SemanticFacts
    scars?: ScarReport
    poiSemantic?: PoiSemanticReportLike
}

// ---------------------------------------------------------------------------
// Constants & Metadata
// ---------------------------------------------------------------------------

const CORE_GATE_ORDER: readonly GateId[] = [
    'closure',
    'topology',
    'state',
    'flow',
    'lifecycle',
    'boundary',
]

const HIGH_IMPACT_RULES: ReadonlySet<string> = new Set([
    'boundaryViolation',
    'staticFileCycle',
    'poisoned-bool-lock',
    'unsafe-basename-join',
    'stale-write-after-await',
    'redundant-const-state',
    'mirrored-derived-state',
])

const STATUS_ICON: Record<GateStatus, string> = {
    pass: '✓',
    fail: '✗',
    warn: '⚠',
    masked: '◐',
    skip: '○',
}

const SCAR_KIND_ORDER: readonly ScarKind[] = [
    'as-any',
    'ts-suppress',
    'lint-suppress',
    'archray-ignore',
    'empty-catch',
]

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

function findingImpact(rule: string, severity: 'error' | 'warn', isRoot: boolean, countAsRoot: boolean): number {
    if (!isRoot) return 1
    if (severity === 'warn' && !countAsRoot) return 1
    return 3 + (HIGH_IMPACT_RULES.has(rule) ? 2 : 0)
}

function makeFinding(params: {
    gate: GateId
    rule: string
    file: string
    line: number
    symbol: string
    severity: 'error' | 'warn'
    isRoot?: boolean
    divergedFrom?: string
    countWarnAsRoot?: boolean
    detail: string
    fix: string
}): GateFinding {
    const isRoot = params.isRoot ?? true
    const countAsRoot = params.severity === 'error' || Boolean(params.countWarnAsRoot)
    const finding: GateFinding = {
        gate: params.gate,
        rule: params.rule,
        file: params.file,
        line: params.line,
        symbol: params.symbol,
        severity: params.severity,
        isRoot,
        impact: findingImpact(params.rule, params.severity, isRoot, countAsRoot),
        detail: params.detail,
        fix: params.fix,
    }
    if (params.divergedFrom !== undefined) {
        finding.divergedFrom = params.divergedFrom
    }
    return finding
}

interface CausalContext {
    deadFiles: ReadonlySet<string>
    cyclicFiles: ReadonlySet<string>
    effectCycleComponents: ReadonlySet<string>
    deadStateKeys: ReadonlySet<string>
}

function normalizePath(p: string): string {
    let norm = p.replace(/\\/g, '/')
    while (norm.startsWith('./')) norm = norm.slice(2)
    return norm
}

function collectDeadFiles(report: GateInputReport): Set<string> {
    const dead = new Set<string>()
    if (!report.deadIncluded) return dead
    for (const f of report.dead.unusedFiles) {
        if (f) dead.add(normalizePath(f))
    }
    return dead
}

function collectCyclicFiles(report: GateInputReport): Set<string> {
    const cyclic = new Set<string>()
    for (const cyc of report.staticFileCycles) {
        for (const f of cyc) if (f) cyclic.add(normalizePath(f))
    }
    for (const cyc of report.dynamicFileCycles) {
        for (const f of cyc) if (f) cyclic.add(normalizePath(f))
    }
    for (const sc of report.crossFileSymbolCycles) {
        if (sc.file) cyclic.add(normalizePath(sc.file))
        for (const sym of sc.symbols) {
            const sep = sym.indexOf('::')
            if (sep > 0) cyclic.add(normalizePath(sym.slice(0, sep)))
        }
    }
    return cyclic
}

function collectEffectCycleComponents(report: GateInputReport): Set<string> {
    const comps = new Set<string>()
    for (const ec of report.reactGraph.effectCycles) {
        comps.add(`${normalizePath(ec.file)}::${ec.component}`)
    }
    return comps
}

function collectDeadStateKeys(report: GateInputReport): Set<string> {
    const keys = new Set<string>()
    for (const pf of report.poiSemantic?.findings ?? []) {
        if (
            (pf.kind === 'redundant-const-state' || pf.kind === 'zombie-self-write-state')
            && pf.container
            && pf.symbol
        ) {
            keys.add(`${normalizePath(pf.file)}::${pf.container}::${pf.symbol}`)
        }
    }
    return keys
}

function buildCausalContext(report: GateInputReport): CausalContext {
    return {
        deadFiles: collectDeadFiles(report),
        cyclicFiles: collectCyclicFiles(report),
        effectCycleComponents: collectEffectCycleComponents(report),
        deadStateKeys: collectDeadStateKeys(report),
    }
}

function applyDeadFilePruning(findings: GateFinding[], deadFiles: ReadonlySet<string>): void {
    if (deadFiles.size === 0) return
    for (const f of findings) {
        if (deadFiles.has(normalizePath(f.file))) {
            f.isRoot = false
            f.divergedFrom = 'closure:deadFile'
            f.impact = 1
        }
    }
}

function isClusterEligible(finding: GateFinding, defectsOnly: boolean): boolean {
    if (finding.severity === 'error') return true
    return defectsOnly && finding.gate === 'structure' && finding.severity === 'warn'
}

function compareClusters(a: RootCluster, b: RootCluster): number {
    return (
        (b.impact - a.impact)
        || (b.rootCount - a.rootCount)
        || a.file.localeCompare(b.file)
        || a.gate.localeCompare(b.gate)
        || a.primaryRule.localeCompare(b.primaryRule)
    )
}

function buildRootClusters(
    gate: GateId,
    findings: readonly GateFinding[],
    defectsOnly: boolean,
): RootCluster[] {
    const byFile = new Map<string, GateFinding[]>()
    for (const f of findings) {
        if (!isClusterEligible(f, defectsOnly)) continue
        let list = byFile.get(f.file)
        if (!list) {
            list = []
            byFile.set(f.file, list)
        }
        list.push(f)
    }

    const clusters: RootCluster[] = []
    for (const [file, group] of byFile) {
        const roots = group.filter(f => f.isRoot)
        if (roots.length === 0) continue

        const divergedCount = group.length - roots.length
        const rootCount = roots.length

        // Rank root rules by max single-finding impact, then count, then lexical order.
        const ruleStats = new Map<string, { maxImpact: number, count: number, sample: GateFinding }>()
        const allRules = new Set<string>()
        let highImpactBonus = 0

        for (const f of group) allRules.add(f.rule)
        for (const r of roots) {
            if (HIGH_IMPACT_RULES.has(r.rule)) highImpactBonus += 2
            const prev = ruleStats.get(r.rule)
            if (!prev) {
                ruleStats.set(r.rule, { maxImpact: r.impact, count: 1, sample: r })
            }
            else {
                prev.count++
                if (r.impact > prev.maxImpact) {
                    prev.maxImpact = r.impact
                    prev.sample = r
                }
                else if (r.impact === prev.maxImpact && r.line < prev.sample.line) {
                    prev.sample = r
                }
            }
        }

        const rankedRules = [...ruleStats.entries()].sort((a, b) =>
            (b[1].maxImpact - a[1].maxImpact)
            || (b[1].count - a[1].count)
            || a[0].localeCompare(b[0]),
        )

        const [primaryRule, primaryInfo] = rankedRules[0]
        const impact = rootCount * 3 + divergedCount + highImpactBonus

        clusters.push({
            gate,
            file,
            primaryRule,
            rules: [...allRules].sort(),
            rootCount,
            divergedCount,
            impact,
            sampleLine: primaryInfo.sample.line,
            sampleSymbol: primaryInfo.sample.symbol,
            hint: primaryInfo.sample.fix || primaryInfo.sample.detail,
        })
    }

    clusters.sort(compareClusters)
    return clusters
}

function finalizeGate(params: {
    id: GateId
    order: number
    label: string
    tier: GateTier
    status: GateStatus
    findings: GateFinding[]
    masked?: GateMasked[]
    defectsOnly: boolean
    totalCountOverride?: number
    note?: string
}): GateResult {
    const masked = params.masked ?? []
    const clusters = buildRootClusters(params.id, params.findings, params.defectsOnly)
    let rootCount = 0
    let divergedCount = 0
    for (const f of params.findings) {
        if (!isClusterEligible(f, params.defectsOnly)) continue
        if (f.isRoot) rootCount++
        else divergedCount++
    }

    const result: GateResult = {
        id: params.id,
        order: params.order,
        label: params.label,
        tier: params.tier,
        status: params.status,
        rootCount,
        divergedCount,
        maskedCount: masked.length,
        totalCount: params.totalCountOverride ?? params.findings.length,
        findings: params.findings,
        masked,
        clusters,
    }
    if (params.note !== undefined) result.note = params.note
    return result
}

// ---------------------------------------------------------------------------
// Per-Gate Evaluators (1..9)
// ---------------------------------------------------------------------------

function evalClosureGate(report: GateInputReport, defectsOnly: boolean): GateResult {
    const escapeCount = report.semanticFacts?.escapes.length ?? 0

    if (!report.deadIncluded) {
        const note = escapeCount > 0
            ? `--fast (knip skipped); ${escapeCount} escape taint(s)`
            : '--fast (knip skipped)'
        return finalizeGate({
            id: 'closure',
            order: 1,
            label: 'Closure & Dead',
            tier: 'core',
            status: 'skip',
            findings: [],
            defectsOnly,
            note,
        })
    }

    const findings: GateFinding[] = []
    const { dead } = report

    for (const file of dead.unusedFiles) {
        findings.push(makeFinding({
            gate: 'closure',
            rule: 'deadFiles',
            file,
            line: 1,
            symbol: file,
            severity: 'error',
            detail: `Unused file '${file}' is not reachable from any entrypoint.`,
            fix: 'Delete the unused file or connect it to an active entrypoint.',
        }))
    }
    for (const dep of dead.unusedDeps) {
        findings.push(makeFinding({
            gate: 'closure',
            rule: 'deadDeps',
            file: dep.file,
            line: dep.line ?? 1,
            symbol: dep.name,
            severity: 'error',
            detail: `Unused dependency '${dep.name}'.`,
            fix: `Remove '${dep.name}' from package dependencies.`,
        }))
    }
    for (const exp of dead.unusedExports) {
        findings.push(makeFinding({
            gate: 'closure',
            rule: 'deadExports',
            file: exp.file,
            line: exp.line ?? 1,
            symbol: exp.name,
            severity: 'error',
            detail: `Unused export '${exp.name}'.`,
            fix: `Remove unused export '${exp.name}' or make it module-private.`,
        }))
    }
    for (const typ of dead.unusedTypes) {
        findings.push(makeFinding({
            gate: 'closure',
            rule: 'deadTypes',
            file: typ.file,
            line: typ.line ?? 1,
            symbol: typ.name,
            severity: 'error',
            detail: `Unused exported type '${typ.name}'.`,
            fix: `Remove unused type export '${typ.name}' or make it module-private.`,
        }))
    }
    for (const dup of dead.duplicateExports) {
        const joined = dup.names.join(', ')
        findings.push(makeFinding({
            gate: 'closure',
            rule: 'duplicateExports',
            file: dup.file,
            line: dup.line ?? 1,
            symbol: joined,
            severity: 'error',
            detail: `Duplicate exports (${joined}) in ${dup.file}.`,
            fix: 'Consolidate duplicate exports into a single canonical export.',
        }))
    }

    return finalizeGate({
        id: 'closure',
        order: 1,
        label: 'Closure & Dead',
        tier: 'core',
        status: findings.length > 0 ? 'fail' : 'pass',
        findings,
        defectsOnly,
        ...(escapeCount > 0 ? { note: `${escapeCount} escape taint(s)` } : {}),
    })
}

function appendBootLeakFindings(
    report: GateInputReport,
    cyclicFiles: ReadonlySet<string>,
    findings: GateFinding[],
): void {
    for (const vl of report.bootLeak.vendorLeaks) {
        const diverged = cyclicFiles.has(normalizePath(vl.culpritFile))
        findings.push(makeFinding({
            gate: 'topology',
            rule: vl.kind,
            file: vl.culpritFile,
            line: vl.line,
            symbol: vl.vendor,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'topology:cycle' } : {}),
            detail: vl.detail,
            fix: vl.fix,
        }))
    }

    for (const lb of report.bootLeak.lazyBarrelLeaks) {
        const diverged = cyclicFiles.has(normalizePath(lb.barrelFile))
        findings.push(makeFinding({
            gate: 'topology',
            rule: lb.kind,
            file: lb.barrelFile,
            line: lb.line,
            symbol: lb.exportedNames.join(', ') || lb.targetFile,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'topology:cycle' } : {}),
            detail: lb.detail,
            fix: lb.fix,
        }))
    }

    for (const sw of report.bootLeak.startupWaterfalls) {
        const diverged = cyclicFiles.has(normalizePath(sw.file))
        findings.push(makeFinding({
            gate: 'topology',
            rule: sw.kind,
            file: sw.file,
            line: sw.line,
            symbol: sw.kind,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'topology:cycle' } : {}),
            detail: sw.detail,
            fix: sw.fix,
        }))
    }
}

function evalTopologyGate(report: GateInputReport, causal: CausalContext, defectsOnly: boolean): GateResult {
    const findings: GateFinding[] = []

    for (const v of report.violations) {
        findings.push(makeFinding({
            gate: 'topology',
            rule: v.rule,
            file: v.from,
            line: v.line,
            symbol: v.spec,
            severity: 'error',
            detail: v.detail,
            fix: v.fix,
        }))
    }

    for (const cyc of report.staticFileCycles) {
        findings.push(makeFinding({
            gate: 'topology',
            rule: 'staticFileCycle',
            file: cyc[0] ?? '',
            line: 1,
            symbol: cyc.join(' -> '),
            severity: 'error',
            detail: `Static file cycle (${cyc.length} files): ${cyc.join(' -> ')}`,
            fix: 'Break static import cycle via dependency inversion or extracting shared leaf types/helpers.',
        }))
    }

    for (const cyc of report.dynamicFileCycles) {
        findings.push(makeFinding({
            gate: 'topology',
            rule: 'dynamicFileCycle',
            file: cyc[0] ?? '',
            line: 1,
            symbol: cyc.join(' -> '),
            severity: 'error',
            detail: `Dynamic file cycle (${cyc.length} files): ${cyc.join(' -> ')}`,
            fix: 'Eliminate dynamic import cycle by inverting ownership or introducing a callback/event boundary.',
        }))
    }

    for (const sc of report.crossFileSymbolCycles) {
        const firstFile = sc.file ?? (sc.symbols[0]?.split('::')[0] ?? '')
        findings.push(makeFinding({
            gate: 'topology',
            rule: 'crossFileSymbolCycle',
            file: firstFile,
            line: 1,
            symbol: sc.symbols.join(' <-> '),
            severity: 'error',
            detail: `Cross-file symbol cycle (${sc.symbols.length} symbols).`,
            fix: sc.fix,
        }))
    }

    for (const sc of report.internalSymbolCycles) {
        const firstFile = sc.file ?? (sc.symbols[0]?.split('::')[0] ?? '')
        findings.push(makeFinding({
            gate: 'topology',
            rule: 'internalSymbolCycle',
            file: firstFile,
            line: 1,
            symbol: sc.symbols.join(' <-> '),
            severity: 'error',
            detail: `Intra-file symbol cycle (${sc.symbols.length} symbols) in ${firstFile}.`,
            fix: sc.fix,
        }))
    }

    for (const mc of report.moduleCycles) {
        const cutFile = mc.minCut.edges[0]?.from ?? mc.modules[0] ?? ''
        const cutLine = mc.minCut.edges[0]?.line ?? 1
        findings.push(makeFinding({
            gate: 'topology',
            rule: 'moduleCycleCount',
            file: cutFile,
            line: cutLine,
            symbol: mc.modules.join(' <-> '),
            severity: 'error',
            detail: `Module cycle (${mc.modules.length} modules, ${mc.edgeCount} edges; min-cut ${mc.minCut.fromModule} -> ${mc.minCut.toModule}).`,
            fix: mc.fix,
        }))
    }

    appendBootLeakFindings(report, causal.cyclicFiles, findings)

    for (const ep of report.contracts.deadEndpoints) {
        findings.push(makeFinding({
            gate: 'topology',
            rule: ep.kind,
            file: ep.contractFile,
            line: ep.line,
            symbol: `${ep.contractName}.${ep.endpoint}`,
            severity: 'error',
            detail: ep.detail,
            fix: ep.fix,
        }))
    }

    applyDeadFilePruning(findings, causal.deadFiles)

    return finalizeGate({
        id: 'topology',
        order: 2,
        label: 'Dependency Topology',
        tier: 'core',
        status: findings.length > 0 ? 'fail' : 'pass',
        findings,
        defectsOnly,
    })
}

function evalStateGate(
    report: GateInputReport,
    causal: CausalContext,
    defectsOnly: boolean,
): GateResult {
    const findings: GateFinding[] = []

    for (const mw of report.multiWriters) {
        const diverged = causal.cyclicFiles.has(normalizePath(mw.file))
        findings.push(makeFinding({
            gate: 'state',
            rule: 'multiWriterState',
            file: mw.file,
            line: mw.line,
            symbol: mw.container ? `${mw.container}.${mw.stateName}` : mw.stateName,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'topology:cycle' } : {}),
            detail: `Shared ${mw.scope} state '${mw.stateName}' written by ${mw.writers.length} distinct writers (${mw.writers.slice(0, 4).join(', ')}).`,
            fix: 'Consolidate state writes behind a single owner method/action (Single Writer Principle).',
        }))
    }

    for (const rm of report.reactGraph.stateMultiWriters) {
        const normFile = normalizePath(rm.file)
        const divergedFrom = causal.cyclicFiles.has(normFile)
            ? 'topology:cycle'
            : causal.deadStateKeys.has(`${normFile}::${rm.component}::${rm.state}`)
                ? 'state:deadState'
                : undefined
        findings.push(makeFinding({
            gate: 'state',
            rule: 'reactStateMultiWriter',
            file: rm.file,
            line: rm.line,
            symbol: `${rm.component}.${rm.state}`,
            severity: 'error',
            isRoot: divergedFrom === undefined,
            ...(divergedFrom ? { divergedFrom } : {}),
            detail: `React state '${rm.state}' in ${rm.component} written by ${rm.writerCount} distinct behaviors.`,
            fix: rm.fix,
        }))
    }

    for (const rw of report.reactGraph.wideSubscriptions) {
        findings.push(makeFinding({
            gate: 'state',
            rule: 'reactWideSubscription',
            file: rw.file,
            line: rw.line,
            symbol: `${rw.component}.${rw.hookName}`,
            severity: 'error',
            detail: `Wide store subscription '${rw.hookName}' without selector in ${rw.component} (${rw.selectorCallSites} selector call sites elsewhere).`,
            fix: rw.fix,
        }))
    }

    for (const uw of report.reactiveStorm.unbatchedWrites) {
        findings.push(makeFinding({
            gate: 'state',
            rule: uw.kind,
            file: uw.file,
            line: uw.line,
            symbol: `${uw.container}.${uw.method}`,
            severity: 'error',
            detail: uw.detail,
            fix: uw.fix,
        }))
    }

    for (const bl of report.reactiveStorm.broadcastInList) {
        findings.push(makeFinding({
            gate: 'state',
            rule: bl.kind,
            file: bl.file,
            line: bl.line,
            symbol: `${bl.component}.${bl.hookName}`,
            severity: 'error',
            detail: bl.detail,
            fix: bl.fix,
        }))
    }

    for (const sl of report.reactiveStorm.selectorCollectionLeaks) {
        findings.push(makeFinding({
            gate: 'state',
            rule: sl.kind,
            file: sl.file,
            line: sl.line,
            symbol: `${sl.component}.${sl.hookName}`,
            severity: 'error',
            detail: sl.detail,
            fix: sl.fix,
        }))
    }

    for (const pf of report.poiSemantic?.findings ?? []) {
        const diverged = pf.kind === 'mirrored-derived-state'
            && Boolean(pf.container)
            && causal.effectCycleComponents.has(`${normalizePath(pf.file)}::${pf.container}`)
        findings.push(makeFinding({
            gate: 'state',
            rule: pf.kind,
            file: pf.file,
            line: pf.line,
            symbol: pf.container ? `${pf.container}.${pf.symbol}` : pf.symbol,
            severity: pf.severity,
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'flow:reactEffectCycle' } : {}),
            detail: pf.detail,
            fix: pf.fix,
        }))
    }

    applyDeadFilePruning(findings, causal.deadFiles)

    const masked: GateMasked[] = (report.poiSemantic?.masked ?? []).map(m => ({
        gate: 'state',
        rule: m.kind,
        file: m.file,
        line: m.line,
        symbol: m.container ? `${m.container}.${m.symbol}` : m.symbol,
        maskedBy: m.maskedBy,
        detail: m.detail,
    }))

    const hasError = findings.some(f => f.severity === 'error')
    let status: GateStatus
    if (hasError) status = 'fail'
    else if (findings.length > 0) status = 'warn'
    else if (masked.length > 0) status = 'masked'
    else status = 'pass'

    return finalizeGate({
        id: 'state',
        order: 3,
        label: 'State Semantics',
        tier: 'core',
        status,
        findings,
        masked,
        defectsOnly,
    })
}

function evalFlowGate(
    report: GateInputReport,
    causal: CausalContext,
    defectsOnly: boolean,
): GateResult {
    const findings: GateFinding[] = []

    for (const ec of report.reactGraph.effectCycles) {
        const diverged = causal.cyclicFiles.has(normalizePath(ec.file))
        findings.push(makeFinding({
            gate: 'flow',
            rule: 'reactEffectCycle',
            file: ec.file,
            line: ec.line,
            symbol: ec.component,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'topology:cycle' } : {}),
            detail: `Effect cycle in ${ec.component} across ${ec.effects.length} effects via [${ec.states.join(', ')}].`,
            fix: ec.fix,
        }))
    }

    for (const de of report.reactGraph.derivedStateEffects) {
        const diverged = causal.effectCycleComponents.has(`${normalizePath(de.file)}::${de.component}`)
        findings.push(makeFinding({
            gate: 'flow',
            rule: 'reactDerivedEffect',
            file: de.file,
            line: de.line,
            symbol: `${de.component}.${de.effectName}`,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'flow:reactEffectCycle' } : {}),
            detail: `Effect ${de.effectName} in ${de.component} synchronously derives [${de.writtenStates.join(', ')}] from [${de.deps.join(', ')}].`,
            fix: de.fix,
        }))
    }

    for (const rb of report.frontend.renderBugs) {
        const diverged = Boolean(rb.component && rb.symbol)
            && causal.deadStateKeys.has(`${normalizePath(rb.file)}::${rb.component}::${rb.symbol}`)
        findings.push(makeFinding({
            gate: 'flow',
            rule: rb.kind,
            file: rb.file,
            line: rb.line,
            symbol: rb.component ? `${rb.component}.${rb.symbol}` : rb.symbol,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'state:deadState' } : {}),
            detail: rb.detail,
            fix: rb.fix,
        }))
    }

    for (const ml of report.frontend.memoLeaks) {
        const diverged = Boolean(ml.component && ml.symbol)
            && causal.deadStateKeys.has(`${normalizePath(ml.file)}::${ml.component}::${ml.symbol}`)
        findings.push(makeFinding({
            gate: 'flow',
            rule: ml.kind,
            file: ml.file,
            line: ml.line,
            symbol: ml.component ? `${ml.component}.${ml.symbol}` : ml.symbol,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'state:deadState' } : {}),
            detail: ml.detail,
            fix: ml.fix,
        }))
    }

    for (const eh of report.frontend.effectHazards) {
        const diverged = causal.effectCycleComponents.has(`${normalizePath(eh.file)}::${eh.component}`)
        findings.push(makeFinding({
            gate: 'flow',
            rule: eh.kind,
            file: eh.file,
            line: eh.line,
            symbol: eh.component ? `${eh.component}.${eh.symbol}` : eh.symbol,
            severity: 'error',
            isRoot: !diverged,
            ...(diverged ? { divergedFrom: 'flow:reactEffectCycle' } : {}),
            detail: eh.detail,
            fix: eh.fix,
        }))
    }

    for (const pb of report.frontend.perfBugs) {
        findings.push(makeFinding({
            gate: 'flow',
            rule: pb.kind,
            file: pb.file,
            line: pb.line,
            symbol: pb.symbol,
            severity: 'error',
            detail: pb.detail,
            fix: pb.fix,
        }))
    }

    applyDeadFilePruning(findings, causal.deadFiles)

    return finalizeGate({
        id: 'flow',
        order: 4,
        label: 'Render & Effect Flow',
        tier: 'core',
        status: findings.length > 0 ? 'fail' : 'pass',
        findings,
        defectsOnly,
    })
}

function evalLifecycleGate(report: GateInputReport, causal: CausalContext, defectsOnly: boolean): GateResult {
    const findings: GateFinding[] = []

    for (const lf of report.lifecycleLeak.findings) {
        findings.push(makeFinding({
            gate: 'lifecycle',
            rule: lf.kind,
            file: lf.file,
            line: lf.line,
            symbol: lf.owner ? `${lf.owner}.${lf.resource}` : lf.resource,
            severity: 'error',
            detail: lf.detail,
            fix: lf.fix,
        }))
    }

    for (const af of report.asyncRace.findings) {
        if (af.severity !== 'error') continue
        findings.push(makeFinding({
            gate: 'lifecycle',
            rule: af.kind,
            file: af.file,
            line: af.line,
            symbol: af.owner ? `${af.owner}.${af.method}` : af.method,
            severity: 'error',
            detail: af.detail,
            fix: af.fix,
        }))
    }

    for (const kf of report.keepAliveLeak.findings) {
        if (kf.severity !== 'error') continue
        findings.push(makeFinding({
            gate: 'lifecycle',
            rule: kf.kind,
            file: kf.file,
            line: kf.line,
            symbol: kf.component ? `${kf.component}.${kf.resource}` : kf.resource,
            severity: 'error',
            detail: kf.detail,
            fix: kf.fix,
        }))
    }

    applyDeadFilePruning(findings, causal.deadFiles)

    return finalizeGate({
        id: 'lifecycle',
        order: 5,
        label: 'Lifecycle & Concurrency',
        tier: 'core',
        status: findings.length > 0 ? 'fail' : 'pass',
        findings,
        defectsOnly,
    })
}

function evalBoundaryGate(report: GateInputReport, causal: CausalContext, defectsOnly: boolean): GateResult {
    const findings: GateFinding[] = []

    for (const ir of report.ioResilience.findings) {
        if (ir.severity !== 'error') continue
        findings.push(makeFinding({
            gate: 'boundary',
            rule: ir.kind,
            file: ir.file,
            line: ir.line,
            symbol: ir.symbol,
            severity: 'error',
            detail: ir.detail,
            fix: ir.fix,
        }))
    }

    for (const pf of report.platformHygiene.findings) {
        findings.push(makeFinding({
            gate: 'boundary',
            rule: pf.kind,
            file: pf.file,
            line: pf.line,
            symbol: pf.symbol,
            severity: 'error',
            detail: pf.detail,
            fix: pf.fix,
        }))
    }

    applyDeadFilePruning(findings, causal.deadFiles)

    return finalizeGate({
        id: 'boundary',
        order: 6,
        label: 'I/O & Platform Boundary',
        tier: 'core',
        status: findings.length > 0 ? 'fail' : 'pass',
        findings,
        defectsOnly,
    })
}

function evalTestsGate(report: GateInputReport, defectsOnly: boolean): GateResult {
    const findings: GateFinding[] = []

    for (const tf of report.testHygiene.findings) {
        if (tf.severity !== 'error') continue
        findings.push(makeFinding({
            gate: 'tests',
            rule: tf.kind,
            file: tf.file,
            line: tf.line,
            symbol: tf.kind,
            severity: 'error',
            detail: tf.detail,
            fix: tf.fix,
        }))
    }

    if (report.testHygiene.filesScanned === 0 && findings.length === 0) {
        return finalizeGate({
            id: 'tests',
            order: 7,
            label: 'Test Hygiene',
            tier: 'extended',
            status: 'skip',
            findings,
            defectsOnly,
            note: '0 test files scanned',
        })
    }

    return finalizeGate({
        id: 'tests',
        order: 7,
        label: 'Test Hygiene',
        tier: 'extended',
        status: findings.length > 0 ? 'fail' : 'pass',
        findings,
        defectsOnly,
    })
}

function evalStructureGate(report: GateInputReport, causal: CausalContext, defectsOnly: boolean): GateResult {
    const findings: GateFinding[] = []
    const severity: 'error' | 'warn' = defectsOnly ? 'warn' : 'error'

    for (const e of report.fanOut) {
        findings.push(makeFinding({
            gate: 'structure',
            rule: 'fanOutExcess',
            file: e.file,
            line: 1,
            symbol: e.file,
            severity,
            countWarnAsRoot: defectsOnly,
            detail: `Fan-out ${e.count} exceeds limit ${e.limit} (+${e.excess}).`,
            fix: 'Decompose module responsibilities or extract an intermediary facade to lower direct dependencies.',
        }))
    }

    for (const fn of report.hotFunctions) {
        findings.push(makeFinding({
            gate: 'structure',
            rule: 'cognitiveExcess',
            file: fn.file,
            line: fn.line,
            symbol: fn.name,
            severity,
            countWarnAsRoot: defectsOnly,
            detail: `Function '${fn.name}' has cognitive complexity ${fn.cognitive} (cyclomatic ${fn.cyclomatic}).`,
            fix: 'Extract cohesive helper functions or flatten nested control flow.',
        }))
    }

    for (const c of report.splitContainers) {
        findings.push(makeFinding({
            gate: 'structure',
            rule: 'containerSplit',
            file: c.file,
            line: c.line,
            symbol: c.name,
            severity,
            countWarnAsRoot: defectsOnly,
            detail: `Container '${c.name}' has LCOM4=${c.lcom4} (${c.fields} fields, ${c.methods} methods).`,
            fix: `Split '${c.name}' into ${c.lcom4} focused units along its disconnected state clusters.`,
        }))
    }

    for (const e of report.splitExports) {
        findings.push(makeFinding({
            gate: 'structure',
            rule: 'exportSplit',
            file: e.file,
            line: 1,
            symbol: e.file,
            severity,
            countWarnAsRoot: defectsOnly,
            detail: `Exports in ${e.file} partition into ${e.clusterCount} disconnected caller clusters.`,
            fix: 'Split unrelated exports into domain-focused modules.',
        }))
    }

    for (const rc of report.reactGraph.componentSplits) {
        findings.push(makeFinding({
            gate: 'structure',
            rule: 'reactComponentSplit',
            file: rc.file,
            line: rc.line,
            symbol: rc.component,
            severity,
            countWarnAsRoot: defectsOnly,
            detail: `Component '${rc.component}' has React LCOM4=${rc.lcom4} across ${rc.totalStates} states.`,
            fix: rc.fix,
        }))
    }

    applyDeadFilePruning(findings, causal.deadFiles)

    const status: GateStatus = findings.length === 0
        ? 'pass'
        : defectsOnly
            ? 'warn'
            : 'fail'

    return finalizeGate({
        id: 'structure',
        order: 8,
        label: 'Structural Complexity',
        tier: 'extended',
        status,
        findings,
        defectsOnly,
        ...(defectsOnly && findings.length > 0 ? { note: 'advisory (--defects-only)' } : {}),
    })
}

function evalScarsGate(report: GateInputReport, defectsOnly: boolean): GateResult {
    const scarReport = report.scars ?? report.semanticFacts?.scars
    if (!scarReport) {
        return finalizeGate({
            id: 'scars',
            order: 9,
            label: 'Entropy Scars',
            tier: 'extended',
            status: 'pass',
            findings: [],
            defectsOnly,
        })
    }

    const findings: GateFinding[] = []

    // Unused `@archray-ignore` directives are hard errors (`coreOk = false`).
    for (const ui of scarReport.unusedIgnores) {
        findings.push(makeFinding({
            gate: 'scars',
            rule: 'unused-archray-ignore',
            file: ui.file,
            line: ui.line,
            symbol: ui.targetRule ?? 'archray-ignore',
            severity: 'error',
            detail: `Unused @archray-ignore directive: ${ui.snippet}`,
            fix: 'Remove stale @archray-ignore comment that no longer suppresses an active finding.',
        }))
    }

    // Aggregate regular scars per file into advisory warns so large repos never emit 500 individual scar findings.
    const byFile = new Map<string, ScarSite[]>()
    for (const item of scarReport.items) {
        let list = byFile.get(item.file)
        if (!list) {
            list = []
            byFile.set(item.file, list)
        }
        list.push(item)
    }

    const sortedScarFiles = [...byFile.entries()].sort((a, b) =>
        (b[1].length - a[1].length) || a[0].localeCompare(b[0]),
    )
    for (const [file, items] of sortedScarFiles) {
        const counts = new Map<ScarKind, number>()
        let firstLine = items[0]?.line ?? 1
        for (const it of items) {
            counts.set(it.kind, (counts.get(it.kind) ?? 0) + 1)
            if (it.line < firstLine) firstLine = it.line
        }
        const ranked = [...counts.entries()].sort((a, b) => (b[1] - a[1]) || a[0].localeCompare(b[0]))
        const topKind = ranked[0][0]
        const breakdown = ranked.map(([k, n]) => `${k}×${n}`).join(', ')
        findings.push(makeFinding({
            gate: 'scars',
            rule: topKind,
            file,
            line: firstLine,
            symbol: `${items.length} scar(s)`,
            severity: 'warn',
            detail: `${items.length} scar(s) in ${file}: ${breakdown}`,
            fix: 'Avoid introducing new escape hatches; eliminate existing scars opportunistically.',
        }))
    }

    const unusedCount = scarReport.unusedIgnores.length
    const totalScars = Math.max(scarReport.summary.total, unusedCount)

    const status: GateStatus = unusedCount > 0
        ? 'fail'
        : totalScars > 0
            ? 'warn'
            : 'pass'

    let note: string | undefined
    if (totalScars > 0) {
        const parts: string[] = []
        for (const k of SCAR_KIND_ORDER) {
            const n = scarReport.summary.byKind[k] ?? 0
            if (n > 0) parts.push(`${k}=${n}`)
        }
        const breakdown = parts.length > 0 ? ` (${parts.join(', ')})` : ''
        const unusedNote = unusedCount > 0 ? `, ${unusedCount} unused @archray-ignore` : ''
        note = `${totalScars} scar(s)${breakdown}${unusedNote}`
    }

    return finalizeGate({
        id: 'scars',
        order: 9,
        label: 'Entropy Scars',
        tier: 'extended',
        status,
        findings,
        defectsOnly,
        totalCountOverride: totalScars,
        ...(note !== undefined ? { note } : {}),
    })
}

// ---------------------------------------------------------------------------
// Public Gate Evaluation Entry Point
// ---------------------------------------------------------------------------

export function evaluateGates(report: GateInputReport, opts?: GateEvalOptions): GateEvaluation {
    const defectsOnly = Boolean(opts?.defectsOnly)
    const mode: 'full' | 'defects-only' = defectsOnly ? 'defects-only' : 'full'

    const causal = buildCausalContext(report)

    const gates: GateResult[] = [
        evalClosureGate(report, defectsOnly),
        evalTopologyGate(report, causal, defectsOnly),
        evalStateGate(report, causal, defectsOnly),
        evalFlowGate(report, causal, defectsOnly),
        evalLifecycleGate(report, causal, defectsOnly),
        evalBoundaryGate(report, causal, defectsOnly),
        evalTestsGate(report, defectsOnly),
        evalStructureGate(report, causal, defectsOnly),
        evalScarsGate(report, defectsOnly),
    ]

    const byId = Object.fromEntries(gates.map(g => [g.id, g])) as Record<GateId, GateResult>

    let firstFail: GateId | null = null
    for (const id of CORE_GATE_ORDER) {
        if (byId[id].status === 'fail') {
            firstFail = id
            break
        }
    }

    const coreOk = firstFail === null
        && byId.tests.status !== 'fail'
        && byId.scars.status !== 'fail'

    const ok = defectsOnly
        ? coreOk
        : coreOk && byId.structure.status !== 'fail'

    const rootClusters = gates
        .filter(g => !(defectsOnly && g.id === 'structure' && g.status === 'warn'))
        .flatMap(g => g.clusters)
        .sort(compareClusters)

    let totalRoots = 0
    let totalDiverged = 0
    let totalMasked = 0
    for (const g of gates) {
        totalRoots += g.rootCount
        totalDiverged += g.divergedCount
        totalMasked += g.maskedCount
    }

    return {
        ok,
        coreOk,
        firstFail,
        gates,
        byId,
        rootClusters,
        totalRoots,
        totalDiverged,
        totalMasked,
        mode,
    }
}

// ---------------------------------------------------------------------------
// Formatting Helpers (L0 Pill Bar & Causal Gate Dashboard)
// ---------------------------------------------------------------------------

function formatGatePill(g: GateResult): string {
    const icon = STATUS_ICON[g.status]
    const head = `${g.order}.${g.id}`

    if (g.status === 'pass' || g.status === 'skip') {
        return `${head} ${icon}`
    }

    if (g.status === 'masked') {
        return `${head} ${icon}(${g.maskedCount}m)`
    }

    if (g.status === 'warn') {
        return `${head} ${icon}(${g.totalCount})`
    }

    // status === 'fail'
    const parts: string[] = [`${g.rootCount}r`]
    if (g.divergedCount > 0) parts.push(`${g.divergedCount}d`)
    if (g.maskedCount > 0) parts.push(`${g.maskedCount}m`)
    return `${head} ${icon}(${parts.join(',')})`
}

export function formatGatePillBar(ev: GateEvaluation): string {
    const corePills = ev.gates.filter(g => g.tier === 'core').map(formatGatePill).join(' → ')
    const extPills = ev.gates.filter(g => g.tier === 'extended').map(formatGatePill).join('  ')
    return `Gates: ${corePills}  |  ${extPills}`
}

function formatGateDetailCell(g: GateResult): string {
    const parts: string[] = []
    if (g.status === 'fail') {
        parts.push(`${g.rootCount} root(s)`)
        if (g.divergedCount > 0) parts.push(`${g.divergedCount} diverged`)
        if (g.maskedCount > 0) parts.push(`${g.maskedCount} masked`)
    }
    else if (g.status === 'masked') {
        parts.push(`${g.maskedCount} masked`)
    }
    else if (g.status === 'warn' && g.id !== 'scars') {
        parts.push(`${g.totalCount} warning(s)`)
    }
    if (g.note) parts.push(g.note)
    return parts.join(' · ')
}

export function formatGateDashboard(ev: GateEvaluation, cmd = 'archray'): string {
    const lines: string[] = []
    lines.push(formatGatePillBar(ev))

    if (ev.firstFail !== null) {
        const ff = ev.byId[ev.firstFail]
        lines.push(
            `First fail: ${ff.order}.${ff.id} (${ff.label}) — ${ff.rootCount} root(s), ${ff.divergedCount} diverged, ${ff.maskedCount} masked`,
        )
    }
    else {
        const extFails = ev.gates
            .filter(g => g.tier === 'extended' && g.status === 'fail')
            .map(g => `${g.order}.${g.id}`)
        if (extFails.length > 0) {
            lines.push(`Core Defect Gates: PASS  (extended fail: ${extFails.join(', ')})`)
        }
        else {
            lines.push('Core Defect Gates: PASS')
        }
    }

    lines.push('')
    lines.push(`Gate Summary (mode=${ev.mode}, ok=${ev.ok}, coreOk=${ev.coreOk}):`)
    for (const g of ev.gates) {
        const tierTag = g.tier === 'core' ? 'core' : 'ext '
        const idCol = `${g.order}.${g.id}`.padEnd(12)
        const statusRaw = `${STATUS_ICON[g.status]} ${g.status}`
        const detail = formatGateDetailCell(g)
        lines.push(detail
            ? `  ${idCol} [${tierTag}]  ${statusRaw.padEnd(9)}  ${detail}`
            : `  ${idCol} [${tierTag}]  ${statusRaw}`)
    }

    if (ev.rootClusters.length > 0) {
        const maxClusters = 10
        const shown = ev.rootClusters.slice(0, maxClusters)
        lines.push('')
        lines.push(`Root Clusters (top ${shown.length}/${ev.rootClusters.length}, sorted by impact):`)
        for (const c of shown) {
            const g = ev.byId[c.gate]
            const counts = c.divergedCount > 0 ? `${c.rootCount}r,${c.divergedCount}d` : `${c.rootCount}r`
            lines.push(
                `  [impact=${c.impact}] ${g.order}.${c.gate}  ${c.file}:${c.sampleLine}  ${c.primaryRule} (${counts}) — ${c.hint}`,
            )
        }
        lines.push(`  Drill down: ${cmd} ${shown[0].file}`)
    }

    if (ev.totalMasked > 0) {
        const allMasked = ev.gates.flatMap(g => g.masked)
        const maxMasked = 10
        const shown = allMasked.slice(0, maxMasked)
        lines.push('')
        lines.push(`Locally Masked (${shown.length}/${ev.totalMasked}, R8 open-world escape taint):`)
        for (const m of shown) {
            const g = ev.byId[m.gate]
            lines.push(
                `  ${g.order}.${m.gate}  ${m.file}:${m.line}  ${m.symbol} [${m.rule}] — masked by ${m.maskedBy}: ${m.detail}`,
            )
        }
    }

    return lines.join('\n')
}
