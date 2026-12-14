import { describe, expect, it } from 'vitest'
import {
    evaluateGates,
    formatGateDashboard,
    formatGatePillBar,
    type GateInputReport,
    type PoiSemanticReportLike,
} from '../src/gates'
import { analyzeSources } from '../src/rules'
import { EMPTY_SCAR_REPORT, EMPTY_SEMANTIC_FACTS, emptyScarCounts, type ScarReport } from '../src/semanticFacts'

function createCleanReport(overrides: Partial<GateInputReport> = {}): GateInputReport {
    const base = analyzeSources(new Map([
        ['src/clean.ts', 'export function add(a: number, b: number): number {\n    return a + b\n}\n'],
    ]))
    return {
        ...base,
        deadIncluded: true,
        testHygiene: {
            ...base.testHygiene,
            filesScanned: 2,
            findings: [],
            errorCount: 0,
            advisoryCount: 0,
        },
        semanticFacts: EMPTY_SEMANTIC_FACTS,
        scars: EMPTY_SCAR_REPORT,
        ...overrides,
    }
}

describe('Gate Engine (src/gates.ts)', () => {
    it('passes all applicable gates on a clean repo', () => {
        const report = createCleanReport()
        const ev = evaluateGates(report)

        expect(ev.ok).toBe(true)
        expect(ev.coreOk).toBe(true)
        expect(ev.firstFail).toBeNull()
        expect(ev.mode).toBe('full')
        expect(ev.totalRoots).toBe(0)
        expect(ev.totalDiverged).toBe(0)
        expect(ev.totalMasked).toBe(0)
        expect(ev.rootClusters).toEqual([])
        expect(ev.gates).toHaveLength(9)

        for (const g of ev.gates) {
            expect(g.status).toBe('pass')
        }
        expect(ev.byId.closure.order).toBe(1)
        expect(ev.byId.scars.order).toBe(9)
    })

    it('marks 1.closure as skip (not pass) when deadIncluded is false (--fast)', () => {
        const report = createCleanReport({
            deadIncluded: false,
            semanticFacts: {
                ...EMPTY_SEMANTIC_FACTS,
                escapes: [
                    {
                        file: 'src/store.ts',
                        line: 12,
                        symbol: 'state',
                        reason: 'as-any',
                        detail: `'state' cast via 'as any'`,
                    },
                ],
            },
        })
        const ev = evaluateGates(report)

        expect(ev.byId.closure.status).toBe('skip')
        expect(ev.byId.closure.note).toContain('--fast')
        expect(ev.byId.closure.note).toContain('1 escape taint(s)')
        expect(ev.firstFail).toBeNull()
        expect(ev.ok).toBe(true)
    })

    it('fails 1.closure when deadIncluded is true and dead items exist', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            deadIncluded: true,
            dead: {
                ...base.dead,
                unusedFiles: ['src/orphan.ts'],
                unusedExports: [{ file: 'src/a.ts', name: 'deadHelper', line: 9 }],
            },
        })
        const ev = evaluateGates(report)

        expect(ev.byId.closure.status).toBe('fail')
        expect(ev.byId.closure.rootCount).toBe(2)
        expect(ev.firstFail).toBe('closure')
        expect(ev.coreOk).toBe(false)
        expect(ev.ok).toBe(false)
    })

    it('prunes downstream state & flow findings on cyclic files as diverged from topology:cycle', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            staticFileCycles: [['src/a.ts', 'src/b.ts']],
            multiWriters: [
                {
                    file: 'src/a.ts',
                    scope: 'module',
                    stateName: 'cache',
                    line: 14,
                    writers: ['w1', 'w2', 'w3', 'w4'],
                },
                {
                    file: 'src/independent.ts',
                    scope: 'module',
                    stateName: 'flags',
                    line: 22,
                    writers: ['f1', 'f2', 'f3', 'f4'],
                },
            ],
            reactGraph: {
                ...base.reactGraph,
                stateMultiWriters: [
                    {
                        file: 'src/b.ts',
                        component: 'Panel',
                        state: 'open',
                        line: 30,
                        writerCount: 6,
                        writers: ['h1', 'h2', 'h3', 'h4', 'h5', 'h6'],
                        fix: 'Use reducer',
                    },
                ],
                effectCycles: [
                    {
                        file: 'src/a.ts',
                        component: 'CyclicView',
                        line: 40,
                        effects: [{ name: 'useEffect#1', line: 40 }, { name: 'useEffect#2', line: 50 }],
                        states: ['x', 'y'],
                        fix: 'Break effect cycle',
                    },
                ],
            },
        })

        const ev = evaluateGates(report)

        expect(ev.firstFail).toBe('topology')
        expect(ev.byId.topology.status).toBe('fail')
        expect(ev.byId.topology.rootCount).toBe(1)

        // State gate: src/a.ts & src/b.ts are diverged; src/independent.ts remains root
        const stateFindings = ev.byId.state.findings
        const divA = stateFindings.find(f => f.file === 'src/a.ts' && f.rule === 'multiWriterState')
        const divB = stateFindings.find(f => f.file === 'src/b.ts' && f.rule === 'reactStateMultiWriter')
        const rootInd = stateFindings.find(f => f.file === 'src/independent.ts' && f.rule === 'multiWriterState')

        expect(divA?.isRoot).toBe(false)
        expect(divA?.divergedFrom).toBe('topology:cycle')
        expect(divB?.isRoot).toBe(false)
        expect(divB?.divergedFrom).toBe('topology:cycle')
        expect(rootInd?.isRoot).toBe(true)
        expect(rootInd?.divergedFrom).toBeUndefined()

        expect(ev.byId.state.rootCount).toBe(1)
        expect(ev.byId.state.divergedCount).toBe(2)

        // Flow gate: reactEffectCycle on src/a.ts is diverged from topology:cycle
        const effCycle = ev.byId.flow.findings.find(f => f.rule === 'reactEffectCycle')
        expect(effCycle?.isRoot).toBe(false)
        expect(effCycle?.divergedFrom).toBe('topology:cycle')
        expect(ev.byId.flow.rootCount).toBe(0)
        expect(ev.byId.flow.divergedCount).toBe(1)

        expect(ev.totalRoots).toBe(2) // topology cycle + independent multiWriter
        expect(ev.totalDiverged).toBe(3)
    })

    it('prunes flow derivedStateEffects & effectHazards in components with reactEffectCycle', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            reactGraph: {
                ...base.reactGraph,
                effectCycles: [
                    {
                        file: 'src/Form.tsx',
                        component: 'Form',
                        line: 20,
                        effects: [{ name: 'useEffect#1', line: 20 }, { name: 'useEffect#2', line: 30 }],
                        states: ['a', 'b'],
                        fix: 'Consolidate effects',
                    },
                ],
                derivedStateEffects: [
                    {
                        file: 'src/Form.tsx',
                        component: 'Form',
                        effectName: 'useEffect#3',
                        line: 42,
                        deps: ['a'],
                        writtenStates: ['b'],
                        fix: 'Compute during render',
                    },
                    {
                        file: 'src/Form.tsx',
                        component: 'OtherComp',
                        effectName: 'useEffect#1',
                        line: 80,
                        deps: ['x'],
                        writtenStates: ['y'],
                        fix: 'Compute during render',
                    },
                ],
            },
            frontend: {
                ...base.frontend,
                effectHazards: [
                    {
                        kind: 'async-effect-no-cancel',
                        file: 'src/Form.tsx',
                        component: 'Form',
                        symbol: 'useEffect#4',
                        line: 55,
                        detail: 'Async effect missing cancellation guard',
                        fix: 'Add AbortController',
                    },
                ],
            },
        })

        const ev = evaluateGates(report)
        expect(ev.firstFail).toBe('flow')

        const derivedInForm = ev.byId.flow.findings.find(f => f.rule === 'reactDerivedEffect' && f.symbol.startsWith('Form.'))
        const hazardInForm = ev.byId.flow.findings.find(f => f.rule === 'async-effect-no-cancel')
        const derivedOther = ev.byId.flow.findings.find(f => f.rule === 'reactDerivedEffect' && f.symbol.startsWith('OtherComp.'))

        expect(derivedInForm?.isRoot).toBe(false)
        expect(derivedInForm?.divergedFrom).toBe('flow:reactEffectCycle')
        expect(hazardInForm?.isRoot).toBe(false)
        expect(hazardInForm?.divergedFrom).toBe('flow:reactEffectCycle')
        expect(derivedOther?.isRoot).toBe(true)

        expect(ev.byId.flow.rootCount).toBe(2)
        expect(ev.byId.flow.divergedCount).toBe(2)
        // Cluster in src/Form.tsx should accumulate 2 roots + 2 diverged => impact = 2*3 + 2 = 8
        expect(ev.byId.flow.clusters[0].rootCount).toBe(2)
        expect(ev.byId.flow.clusters[0].divergedCount).toBe(2)
        expect(ev.byId.flow.clusters[0].impact).toBe(8)
    })

    it('sets 3.state to masked (◐) when poiSemantic has masked items and 0 findings', () => {
        const poiSemantic: PoiSemanticReportLike = {
            findings: [],
            masked: [
                {
                    kind: 'redundant-const-state',
                    file: 'src/store.ts',
                    line: 15,
                    symbol: 'draft',
                    container: 'EditorStore',
                    maskedBy: 'as-any',
                    detail: 'Entity escaped via as any cast',
                },
            ],
            errorCount: 0,
            warnCount: 0,
            maskedCount: 1,
        }
        const report = createCleanReport({ poiSemantic })
        const ev = evaluateGates(report)

        expect(ev.byId.state.status).toBe('masked')
        expect(ev.byId.state.maskedCount).toBe(1)
        expect(ev.totalMasked).toBe(1)
        expect(ev.firstFail).toBeNull()
        expect(ev.coreOk).toBe(true)
        expect(ev.ok).toBe(true)

        const bar = formatGatePillBar(ev)
        expect(bar).toContain('3.state ◐(1m)')
    })

    it('sets 3.state to warn for warn-only poiSemantic findings, and fail when error findings exist', () => {
        const warnOnly: PoiSemanticReportLike = {
            findings: [
                {
                    kind: 'duplicate-derived-formula',
                    file: 'src/view.tsx',
                    line: 20,
                    symbol: 'filteredItems',
                    container: 'ListView',
                    severity: 'warn',
                    detail: 'Duplicate useMemo formula',
                    fix: 'Share selector helper',
                },
            ],
            masked: [],
            errorCount: 0,
            warnCount: 1,
            maskedCount: 0,
        }
        const evWarn = evaluateGates(createCleanReport({ poiSemantic: warnOnly }))
        expect(evWarn.byId.state.status).toBe('warn')
        expect(evWarn.firstFail).toBeNull()
        expect(evWarn.coreOk).toBe(true)
        expect(formatGatePillBar(evWarn)).toContain('3.state ⚠(1)')

        const withError: PoiSemanticReportLike = {
            findings: [
                ...warnOnly.findings,
                {
                    kind: 'redundant-const-state',
                    file: 'src/view.tsx',
                    line: 10,
                    symbol: 'mode',
                    container: 'ListView',
                    severity: 'error',
                    detail: 'Setter never called',
                    fix: 'Replace useState with const',
                },
            ],
            masked: [
                {
                    kind: 'zombie-self-write-state',
                    file: 'src/view.tsx',
                    line: 30,
                    symbol: 'tick',
                    container: 'ListView',
                    maskedBy: 'spread',
                    detail: 'Escaped via spread',
                },
            ],
            errorCount: 1,
            warnCount: 1,
            maskedCount: 1,
        }
        const evFail = evaluateGates(createCleanReport({ poiSemantic: withError }))
        expect(evFail.byId.state.status).toBe('fail')
        expect(evFail.firstFail).toBe('state')
        expect(evFail.byId.state.rootCount).toBe(1)
        expect(evFail.byId.state.maskedCount).toBe(1)
        expect(formatGatePillBar(evFail)).toContain('3.state ✗(1r,1m)')
    })

    it('handles defectsOnly mode for 8.structure (warn + ok=true vs fail + ok=false)', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            summary: {
                ...base.summary,
                cognitiveExcess: 18,
            },
            hotFunctions: [
                {
                    file: 'src/engine.ts',
                    name: 'runLoop',
                    line: 42,
                    endLine: 180,
                    cognitive: 48,
                    cyclomatic: 14,
                    hotLines: [],
                },
            ],
        })

        const evDefects = evaluateGates(report, { defectsOnly: true })
        expect(evDefects.mode).toBe('defects-only')
        expect(evDefects.byId.structure.status).toBe('warn')
        expect(evDefects.coreOk).toBe(true)
        expect(evDefects.ok).toBe(true)
        expect(evDefects.firstFail).toBeNull()
        expect(evDefects.byId.structure.clusters).toHaveLength(1)
        expect(formatGatePillBar(evDefects)).toContain('8.structure ⚠(1)')

        const evFull = evaluateGates(report, { defectsOnly: false })
        expect(evFull.mode).toBe('full')
        expect(evFull.byId.structure.status).toBe('fail')
        expect(evFull.coreOk).toBe(true)
        expect(evFull.ok).toBe(false)
        expect(evFull.firstFail).toBeNull()
        expect(formatGatePillBar(evFull)).toContain('8.structure ✗(1r)')
    })

    it('tracks regular scars as advisory warn and fails 9.scars on unused @archray-ignore', () => {
        const warnScars: ScarReport = {
            summary: {
                total: 4,
                byKind: {
                    ...emptyScarCounts(),
                    'as-any': 3,
                    'ts-suppress': 1,
                },
                unusedIgnores: 0,
            },
            items: [
                { kind: 'as-any', file: 'src/a.ts', line: 5, snippet: 'x as any' },
                { kind: 'as-any', file: 'src/a.ts', line: 9, snippet: 'y as any' },
                { kind: 'as-any', file: 'src/b.ts', line: 3, snippet: 'z as any' },
                { kind: 'ts-suppress', file: 'src/b.ts', line: 7, snippet: '@ts-ignore' },
            ],
            unusedIgnores: [],
            perFile: { 'src/a.ts': 2, 'src/b.ts': 2 },
        }

        const evWarn = evaluateGates(createCleanReport({ scars: warnScars }))
        expect(evWarn.byId.scars.status).toBe('warn')
        expect(evWarn.byId.scars.totalCount).toBe(4)
        expect(evWarn.byId.scars.findings).toHaveLength(2) // aggregated per file
        expect(evWarn.byId.scars.clusters).toHaveLength(0) // advisory scars do not pollute rootClusters
        expect(evWarn.coreOk).toBe(true)
        expect(evWarn.ok).toBe(true)
        expect(formatGatePillBar(evWarn)).toContain('9.scars ⚠(4)')

        const failScars: ScarReport = {
            ...warnScars,
            summary: {
                ...warnScars.summary,
                total: 5,
                byKind: {
                    ...warnScars.summary.byKind,
                    'archray-ignore': 1,
                },
                unusedIgnores: 1,
            },
            unusedIgnores: [
                {
                    file: 'src/stale.ts',
                    line: 18,
                    snippet: '@archray-ignore boundaryViolation',
                    targetRule: 'boundaryViolation',
                },
            ],
        }

        const evFail = evaluateGates(createCleanReport({ scars: failScars }), { defectsOnly: true })
        expect(evFail.byId.scars.status).toBe('fail')
        expect(evFail.byId.scars.rootCount).toBe(1)
        expect(evFail.byId.scars.clusters).toHaveLength(1)
        expect(evFail.byId.scars.clusters[0].primaryRule).toBe('unused-archray-ignore')
        expect(evFail.coreOk).toBe(false)
        expect(evFail.ok).toBe(false)
    })

    it('filters advisory findings on lifecycle, boundary, and tests gates and skips tests when 0 scanned', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            asyncRace: {
                ...base.asyncRace,
                findings: [
                    {
                        kind: 'unserialized-async-mutator',
                        severity: 'advisory',
                        file: 'src/svc.ts',
                        line: 12,
                        owner: 'Svc',
                        method: 'save',
                        mutatedField: 'data',
                        detail: 'Advisory RMW',
                        fix: 'Serialize',
                    },
                ],
                unserializedMutators: 1,
            },
            keepAliveLeak: {
                ...base.keepAliveLeak,
                findings: [
                    {
                        kind: 'keepalive-unguarded-subscription',
                        severity: 'advisory',
                        file: 'src/Tab.tsx',
                        line: 18,
                        component: 'Tab',
                        resource: 'useSyncExternalStore',
                        keepAliveChain: ['App', 'Tab'],
                        detail: 'Advisory sub',
                        fix: 'Gate on active',
                    },
                ],
            },
            ioResilience: {
                ...base.ioResilience,
                findings: [
                    {
                        kind: 'unbounded-module-cache',
                        severity: 'advisory',
                        file: 'src/cache.ts',
                        line: 4,
                        symbol: 'memo',
                        detail: 'Advisory cache',
                        fix: 'Bound cache',
                    },
                ],
                advisoryCount: 1,
            },
            testHygiene: {
                ...base.testHygiene,
                filesScanned: 0,
                findings: [],
            },
        })

        const ev = evaluateGates(report)
        expect(ev.byId.lifecycle.status).toBe('pass')
        expect(ev.byId.boundary.status).toBe('pass')
        expect(ev.byId.tests.status).toBe('skip')
        expect(ev.ok).toBe(true)

        // Now add real error findings to lifecycle & boundary and verify impact bonus sorting
        const errReport = createCleanReport({
            lifecycleLeak: {
                ...base.lifecycleLeak,
                findings: [
                    {
                        kind: 'poisoned-bool-lock',
                        severity: 'error',
                        file: 'src/lock.ts',
                        line: 25,
                        owner: 'Runner',
                        resource: 'running',
                        detail: 'Bool lock reset outside finally',
                        fix: 'Reset in finally',
                    },
                ],
                poisonedBoolLocks: 1,
            },
            platformHygiene: {
                ...base.platformHygiene,
                findings: [
                    {
                        kind: 'unsafe-basename-join',
                        file: 'src/paths.ts',
                        line: 10,
                        symbol: 'path.join',
                        detail: 'Unvalidated path.basename',
                        fix: 'Reject . and ..',
                    },
                ],
            },
        })
        const evErr = evaluateGates(errReport)
        expect(evErr.firstFail).toBe('lifecycle')
        expect(evErr.byId.lifecycle.status).toBe('fail')
        expect(evErr.byId.boundary.status).toBe('fail')
        expect(evErr.byId.lifecycle.clusters[0].impact).toBe(5) // 1*3 + 2 high-impact bonus
        expect(evErr.byId.boundary.clusters[0].impact).toBe(5) // 1*3 + 2 high-impact bonus
    })

    it('formats crisp pill bar and causal dashboard for both failing and passing runs', () => {
        const base = createCleanReport()
        const failingReport = createCleanReport({
            deadIncluded: false,
            poiSemantic: {
                findings: [
                    {
                        kind: 'redundant-const-state',
                        file: 'src/App.tsx',
                        line: 14,
                        symbol: 'theme',
                        container: 'App',
                        severity: 'error',
                        detail: 'Setter never called',
                        fix: 'Replace with const',
                    },
                    {
                        kind: 'mirrored-derived-state',
                        file: 'src/App.tsx',
                        line: 20,
                        symbol: 'total',
                        container: 'App',
                        severity: 'error',
                        detail: 'Mirrors items.length',
                        fix: 'Derive during render',
                    },
                ],
                masked: [
                    {
                        kind: 'zombie-self-write-state',
                        file: 'src/App.tsx',
                        line: 33,
                        symbol: 'seq',
                        container: 'App',
                        maskedBy: 'dynamic-key',
                        detail: 'Dynamic index access',
                    },
                ],
                errorCount: 2,
                warnCount: 0,
                maskedCount: 1,
            },
            hotFunctions: [
                {
                    file: 'src/heavy.ts',
                    name: 'compute',
                    line: 10,
                    endLine: 90,
                    cognitive: 45,
                    cyclomatic: 12,
                    hotLines: [],
                },
            ],
            testHygiene: {
                ...base.testHygiene,
                filesScanned: 0,
                findings: [],
            },
            scars: {
                summary: {
                    total: 3,
                    byKind: { ...emptyScarCounts(), 'as-any': 3 },
                    unusedIgnores: 0,
                },
                items: [
                    { kind: 'as-any', file: 'src/heavy.ts', line: 12, snippet: 'a as any' },
                    { kind: 'as-any', file: 'src/heavy.ts', line: 15, snippet: 'b as any' },
                    { kind: 'as-any', file: 'src/heavy.ts', line: 18, snippet: 'c as any' },
                ],
                unusedIgnores: [],
                perFile: { 'src/heavy.ts': 3 },
            },
        })

        const evFail = evaluateGates(failingReport, { defectsOnly: true })
        // In defects-only mode, advisory 8.structure stays on byId.structure.clusters
        // but does NOT pollute global rootClusters.
        expect(evFail.byId.structure.clusters).toHaveLength(1)
        expect(evFail.rootClusters.map(c => c.gate)).toEqual(['state'])

        const bar = formatGatePillBar(evFail)
        expect(bar).toBe(
            'Gates: 1.closure ○ → 2.topology ✓ → 3.state ✗(2r,1m) → 4.flow ✓ → 5.lifecycle ✓ → 6.boundary ✓  |  7.tests ○  8.structure ⚠(1)  9.scars ⚠(3)',
        )

        const dash = formatGateDashboard(evFail, 'bun run arch')
        expect(dash).toContain(bar)
        expect(dash).toContain('First fail: 3.state (State Semantics) — 2 root(s), 0 diverged, 1 masked')
        expect(dash).toContain('Root Clusters')
        expect(dash).toContain('src/App.tsx:20')
        expect(dash).toContain('mirrored-derived-state (2r)')
        expect(dash).toContain('Drill down: bun run arch src/App.tsx')
        expect(dash).toContain('Locally Masked (1/1')
        expect(dash).toContain('masked by dynamic-key')

        const cleanDash = formatGateDashboard(evaluateGates(createCleanReport()))
        expect(cleanDash).toContain('Core Defect Gates: PASS')
        expect(cleanDash).toContain('1.closure ✓')
    })

    it('prunes all downstream gates on dead files as diverged from closure:deadFile (Link A)', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            deadIncluded: true,
            dead: {
                ...base.dead,
                unusedFiles: ['./src\\orphan.tsx'],
            },
            violations: [
                {
                    rule: 'layerViolation',
                    from: 'src/orphan.tsx',
                    to: 'src/app.ts',
                    spec: './app',
                    kind: 'value',
                    line: 3,
                    detail: 'Dead file layer violation',
                    fix: 'Delete file',
                },
                {
                    rule: 'layerViolation',
                    from: 'src/live.ts',
                    to: 'src/app.ts',
                    spec: './app',
                    kind: 'value',
                    line: 4,
                    detail: 'Live file layer violation',
                    fix: 'Invert import',
                },
            ],
            multiWriters: [
                {
                    file: 'src/orphan.tsx',
                    scope: 'module',
                    stateName: 'buf',
                    line: 8,
                    writers: ['w1', 'w2', 'w3', 'w4'],
                },
            ],
            frontend: {
                ...base.frontend,
                renderBugs: [
                    {
                        kind: 'direct-state-mutation',
                        file: 'src/orphan.tsx',
                        component: 'Orphan',
                        symbol: 'items',
                        line: 12,
                        detail: 'Mutates items',
                        fix: 'Copy first',
                    },
                ],
            },
            lifecycleLeak: {
                ...base.lifecycleLeak,
                findings: [
                    {
                        kind: 'poisoned-bool-lock',
                        severity: 'error',
                        file: 'src/orphan.tsx',
                        line: 20,
                        owner: 'Orphan',
                        resource: 'busy',
                        detail: 'Lock not reset in finally',
                        fix: 'Use finally',
                    },
                ],
                poisonedBoolLocks: 1,
            },
            platformHygiene: {
                ...base.platformHygiene,
                findings: [
                    {
                        kind: 'unsafe-basename-join',
                        file: 'src/orphan.tsx',
                        line: 25,
                        symbol: 'path.join',
                        detail: 'Unsafe basename',
                        fix: 'Validate basename',
                    },
                ],
            },
            hotFunctions: [
                {
                    file: 'src/orphan.tsx',
                    name: 'heavyOrphan',
                    line: 30,
                    endLine: 90,
                    cognitive: 52,
                    cyclomatic: 15,
                    hotLines: [],
                },
            ],
        })

        const ev = evaluateGates(report)
        expect(ev.firstFail).toBe('closure')
        expect(ev.byId.closure.rootCount).toBe(1)

        // 2.topology: orphan is diverged from closure:deadFile, live remains root
        const topoDead = ev.byId.topology.findings.find(f => f.file === 'src/orphan.tsx')
        const topoLive = ev.byId.topology.findings.find(f => f.file === 'src/live.ts')
        expect(topoDead?.isRoot).toBe(false)
        expect(topoDead?.divergedFrom).toBe('closure:deadFile')
        expect(topoDead?.impact).toBe(1)
        expect(topoLive?.isRoot).toBe(true)
        expect(topoLive?.divergedFrom).toBeUndefined()

        // 3.state, 4.flow, 5.lifecycle, 6.boundary, 8.structure all pruned by closure:deadFile
        for (const gateId of ['state', 'flow', 'lifecycle', 'boundary', 'structure'] as const) {
            const g = ev.byId[gateId]
            expect(g.findings).toHaveLength(1)
            expect(g.findings[0].isRoot).toBe(false)
            expect(g.findings[0].divergedFrom).toBe('closure:deadFile')
            expect(g.findings[0].impact).toBe(1)
            expect(g.rootCount).toBe(0)
            expect(g.divergedCount).toBe(1)
        }

        // When deadIncluded is false (--fast), unusedFiles must not prune downstream gates
        const evFast = evaluateGates({ ...report, deadIncluded: false })
        expect(evFast.byId.lifecycle.findings[0].isRoot).toBe(true)
        expect(evFast.byId.lifecycle.findings[0].divergedFrom).toBeUndefined()
    })

    it('prunes bootLeak findings on cyclic files as diverged from topology:cycle (Link B)', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            staticFileCycles: [['src/a.ts', 'src/b.ts']],
            bootLeak: {
                ...base.bootLeak,
                vendorLeaks: [
                    {
                        kind: 'heavy-vendor-boot-leak',
                        entry: 'src/main.ts',
                        culpritFile: 'src/a.ts',
                        vendor: 'monaco-editor',
                        line: 4,
                        estimatedBytes: 500_000,
                        chain: ['src/main.ts', 'src/a.ts'],
                        detail: 'Heavy vendor in boot graph',
                        fix: 'Lazy-load monaco-editor',
                    },
                    {
                        kind: 'heavy-vendor-boot-leak',
                        entry: 'src/main.ts',
                        culpritFile: 'src/clean-entry.ts',
                        vendor: 'shiki',
                        line: 6,
                        estimatedBytes: 400_000,
                        chain: ['src/main.ts', 'src/clean-entry.ts'],
                        detail: 'Heavy vendor in clean file',
                        fix: 'Lazy-load shiki',
                    },
                ],
                lazyBarrelLeaks: [
                    {
                        kind: 'lazy-barrel-static-leak',
                        entry: 'src/main.ts',
                        barrelFile: 'src/b.ts',
                        targetFile: 'src/modal.tsx',
                        line: 2,
                        exportedNames: ['Modal'],
                        pulledHeavyVendors: ['monaco-editor'],
                        subtreeFileCount: 4,
                        detail: 'Static re-export in barrel',
                        fix: 'Use dynamic import',
                    },
                ],
                startupWaterfalls: [
                    {
                        kind: 'sync-io-before-ready',
                        file: 'src/a.ts',
                        line: 10,
                        detail: 'Sync I/O before ready',
                        fix: 'Use async readFile',
                    },
                ],
            },
        })

        const ev = evaluateGates(report)
        const topo = ev.byId.topology.findings
        const cycVendor = topo.find(f => f.rule === 'heavy-vendor-boot-leak' && f.file === 'src/a.ts')
        const cleanVendor = topo.find(f => f.rule === 'heavy-vendor-boot-leak' && f.file === 'src/clean-entry.ts')
        const cycBarrel = topo.find(f => f.rule === 'lazy-barrel-static-leak')
        const cycWaterfall = topo.find(f => f.rule === 'sync-io-before-ready')

        expect(cycVendor?.isRoot).toBe(false)
        expect(cycVendor?.divergedFrom).toBe('topology:cycle')
        expect(cycBarrel?.isRoot).toBe(false)
        expect(cycBarrel?.divergedFrom).toBe('topology:cycle')
        expect(cycWaterfall?.isRoot).toBe(false)
        expect(cycWaterfall?.divergedFrom).toBe('topology:cycle')

        expect(cleanVendor?.isRoot).toBe(true)
        expect(cleanVendor?.divergedFrom).toBeUndefined()
        expect(ev.byId.topology.rootCount).toBe(2) // staticFileCycle + cleanVendor
        expect(ev.byId.topology.divergedCount).toBe(3)
    })

    it('prunes mirrored-derived-state in components with reactEffectCycle (Link C)', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            reactGraph: {
                ...base.reactGraph,
                effectCycles: [
                    {
                        file: 'src/Form.tsx',
                        component: 'Form',
                        line: 15,
                        effects: [{ name: 'useEffect#1', line: 15 }, { name: 'useEffect#2', line: 25 }],
                        states: ['a', 'b'],
                        fix: 'Break effect cycle',
                    },
                ],
            },
            poiSemantic: {
                findings: [
                    {
                        kind: 'mirrored-derived-state',
                        file: 'src/Form.tsx',
                        line: 8,
                        symbol: 'summary',
                        container: 'Form',
                        severity: 'error',
                        detail: 'Mirrors formula',
                        fix: 'Derive inline',
                    },
                    {
                        kind: 'mirrored-derived-state',
                        file: 'src/Form.tsx',
                        line: 50,
                        symbol: 'label',
                        container: 'OtherComp',
                        severity: 'error',
                        detail: 'Mirrors formula in other component',
                        fix: 'Derive inline',
                    },
                ],
                masked: [],
                errorCount: 2,
                warnCount: 0,
                maskedCount: 0,
            },
        })

        const ev = evaluateGates(report)
        const inCycle = ev.byId.state.findings.find(f => f.symbol === 'Form.summary')
        const outsideCycle = ev.byId.state.findings.find(f => f.symbol === 'OtherComp.label')

        expect(inCycle?.isRoot).toBe(false)
        expect(inCycle?.divergedFrom).toBe('flow:reactEffectCycle')
        expect(outsideCycle?.isRoot).toBe(true)
        expect(outsideCycle?.divergedFrom).toBeUndefined()
    })

    it('prunes reactStateMultiWriter, renderBugs, and memoLeaks targeting dead states as state:deadState (Link D)', () => {
        const base = createCleanReport()
        const report = createCleanReport({
            poiSemantic: {
                findings: [
                    {
                        kind: 'redundant-const-state',
                        file: 'src/Editor.tsx',
                        line: 10,
                        symbol: 'config',
                        container: 'Editor',
                        severity: 'error',
                        detail: 'Setter never called',
                        fix: 'Use const',
                    },
                    {
                        kind: 'zombie-self-write-state',
                        file: 'src/Editor.tsx',
                        line: 12,
                        symbol: 'clicks',
                        container: 'Editor',
                        severity: 'error',
                        detail: 'Only flows into self',
                        fix: 'Delete dead state',
                    },
                ],
                masked: [],
                errorCount: 2,
                warnCount: 0,
                maskedCount: 0,
            },
            reactGraph: {
                ...base.reactGraph,
                stateMultiWriters: [
                    {
                        file: 'src/Editor.tsx',
                        component: 'Editor',
                        state: 'clicks',
                        line: 12,
                        writerCount: 6,
                        writers: ['a', 'b', 'c', 'd', 'e', 'f'],
                        fix: 'Use reducer',
                    },
                    {
                        file: 'src/Editor.tsx',
                        component: 'Editor',
                        state: 'liveState',
                        line: 18,
                        writerCount: 6,
                        writers: ['a', 'b', 'c', 'd', 'e', 'f'],
                        fix: 'Use reducer',
                    },
                ],
            },
            frontend: {
                ...base.frontend,
                renderBugs: [
                    {
                        kind: 'direct-state-mutation',
                        file: 'src/Editor.tsx',
                        component: 'Editor',
                        symbol: 'config',
                        line: 30,
                        detail: 'Mutates config directly',
                        fix: 'Clone before mutating',
                    },
                    {
                        kind: 'direct-state-mutation',
                        file: 'src/Editor.tsx',
                        component: 'OtherEditor',
                        symbol: 'config',
                        line: 80,
                        detail: 'Mutates config in other component',
                        fix: 'Clone before mutating',
                    },
                ],
                memoLeaks: [
                    {
                        kind: 'unstable-context-value',
                        file: 'src/Editor.tsx',
                        component: 'Editor',
                        symbol: 'clicks',
                        line: 40,
                        detail: 'Unstable memo for clicks',
                        fix: 'Memoize value',
                    },
                ],
            },
        })

        const ev = evaluateGates(report)

        const prunedMw = ev.byId.state.findings.find(f => f.rule === 'reactStateMultiWriter' && f.symbol === 'Editor.clicks')
        const liveMw = ev.byId.state.findings.find(f => f.rule === 'reactStateMultiWriter' && f.symbol === 'Editor.liveState')
        expect(prunedMw?.isRoot).toBe(false)
        expect(prunedMw?.divergedFrom).toBe('state:deadState')
        expect(liveMw?.isRoot).toBe(true)
        expect(liveMw?.divergedFrom).toBeUndefined()

        const prunedRender = ev.byId.flow.findings.find(f => f.rule === 'direct-state-mutation' && f.symbol === 'Editor.config')
        const otherCompRender = ev.byId.flow.findings.find(f => f.rule === 'direct-state-mutation' && f.symbol === 'OtherEditor.config')
        const prunedMemo = ev.byId.flow.findings.find(f => f.rule === 'unstable-context-value' && f.symbol === 'Editor.clicks')

        expect(prunedRender?.isRoot).toBe(false)
        expect(prunedRender?.divergedFrom).toBe('state:deadState')
        expect(prunedMemo?.isRoot).toBe(false)
        expect(prunedMemo?.divergedFrom).toBe('state:deadState')
        expect(otherCompRender?.isRoot).toBe(true)
        expect(otherCompRender?.divergedFrom).toBeUndefined()

        expect(ev.byId.state.rootCount).toBe(3) // 2 poiSemantic + 1 liveMw
        expect(ev.byId.state.divergedCount).toBe(1)
        expect(ev.byId.flow.rootCount).toBe(1) // otherCompRender
        expect(ev.byId.flow.divergedCount).toBe(2) // prunedRender + prunedMemo
    })
})
