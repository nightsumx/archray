import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, expect, it } from 'vitest'
import {
    analyzeRepo,
    analyzeSources,
    analyzeTestFileLowSignal,
    analyzeTestPortabilitySources,
    applyMutantToSource,
    auditDiff,
    buildDirTree,
    buildFileGuard,
    buildGitHistoryReport,
    classifyFile,
    COGNITIVE_LIMIT,
    compareBaselines,
    compareSideBySideGenerations,
    computeCrapScore,
    computeDelta,
    computeInternalSccMinCut,
    computeRootCauseHubs,
    defaultClassifyFile,
    defineConfig,
    detectKillSignals,
    detectLogicClones,
    detectShallowDirectories,
    detectSourceRoots,
    detectTestOnlyExports,
    detectUntestedHotspots,
    distillModule,
    EMPTY_LOW_SIGNAL_REPORT,
    expandDirTreeByBudget,
    extractCycleEdges,
    extractExportSignaturesFromSource,
    extractInternalCycleAnatomy,
    extractSideEffectsFromSource,
    extractWeightedRuntimeDeps,
    formatDeltaReceipt,
    generateMutantsForSource,
    inspectSymbol,
    listProdFiles,
    listTestFiles,
    loadConfig,
    normalizeRuleArg,
    parseCacheFilePath,
    parseGitLogToRawData,
    parseKnipJson,
    parseUnifiedDiff,
    readTsconfigAliases,
    resolveConfig,
    resolveScope,
    resolveTarget,
    scopeReport,
    selectMutantsWithBudget,
    shouldUpdateSnapshot,
    traceDependencyUsage,
    traceImportPath,
} from '../src'

const REPO = path.resolve(import.meta.dirname, '..')

const SAMPLE_CONFIG = resolveConfig(undefined, defineConfig({
    roots: ['shared', 'src', 'electron', 'packages/editor/src', 'packages/capabilities'],
    aliases: {
        '@/': 'src/',
        '@shared/': 'shared/',
    },
    entrypoints: ['src/main.tsx', 'src/App.tsx', 'electron/main.ts', 'electron/preload.ts'],
    compositionRoots: ['src/App.tsx', 'src/main.tsx', 'electron/main.ts', 'electron/host/host.ts'],
    exportSplitExemptPrefixes: ['shared/', 'src/lib/', 'src/components/ui/'],
    boundaries: [
        { from: 'shared', allow: [] },
        { from: 'pkg:editor', allow: ['shared'] },
        { from: 'pkg:capabilities', allow: ['shared'] },
        { from: 'renderer', deny: ['main'] },
        { from: 'main', deny: ['renderer'] },
    ],
    forbiddenExternalImports: [
        {
            fromPrefix: 'electron/host/',
            packages: ['electron'],
            detail: spec => `electron/host/** must run headless without importing '${spec}'`,
        },
    ],
    classifyFile(relFile) {
        const f = relFile.split(path.sep).join('/')
        if (f.startsWith('shared/')) return { process: 'shared', layer: 0, layerName: 'shared', module: 'shared' }
        if (f.startsWith('packages/editor/')) return { process: 'pkg:editor', layer: 1, layerName: 'pkg:editor', module: 'pkg:editor' }
        if (f.startsWith('packages/capabilities/')) return { process: 'pkg:capabilities', layer: 1, layerName: 'pkg:capabilities', module: 'pkg:capabilities' }
        if (f.startsWith('src/')) {
            if (f === 'src/App.tsx' || f === 'src/main.tsx') return { process: 'renderer', layer: 5, layerName: 'src:app', module: 'src/app' }
            if (f.startsWith('src/features/')) {
                const feature = f.split('/')[2] ?? 'unknown'
                return { process: 'renderer', layer: 4, layerName: 'src:features', module: `feature:${feature}`, feature }
            }
            if (f.startsWith('src/components/')) return { process: 'renderer', layer: 3, layerName: 'src:components', module: 'src/components' }
            if (f.startsWith('src/store/') || f === 'src/actions.ts') {
                return { process: 'renderer', layer: 2, layerName: 'src:store', module: f === 'src/actions.ts' ? 'src/actions' : 'src/store' }
            }
            return { process: 'renderer', layer: 1, layerName: 'src:lib', module: 'src/lib' }
        }
        if (f.startsWith('electron/')) {
            if (f === 'electron/main.ts' || f === 'electron/preload.ts') return { process: 'main', layer: 5, layerName: 'electron:entry', module: 'electron/entry' }
            const parts = f.split('/')
            if (parts.length === 2) return { process: 'main', layer: 2, layerName: 'electron:domain', module: `electron/${parts[1].replace(/\.[cm]?tsx?$/, '')}` }
            const dir = parts[1]
            if (dir === 'platform') return { process: 'main', layer: 1, layerName: 'electron:platform', module: 'electron/platform' }
            if (dir === 'host') return { process: 'main', layer: 3, layerName: 'electron:host', module: `electron/${dir}` }
            if (dir === 'ipc') return { process: 'main', layer: 4, layerName: 'electron:ipc', module: 'electron/ipc' }
            return { process: 'main', layer: 2, layerName: 'electron:domain', module: `electron/${dir}` }
        }
        return { process: 'shared', layer: 0, layerName: 'other', module: 'other' }
    },
}))

const graph = (files: Record<string, string>) =>
    analyzeSources(new Map(Object.entries(files)), undefined, new Map(), undefined, SAMPLE_CONFIG)

describe('arch classification', () => {
    it('assigns renderer, main, shared, and package layers cleanly', () => {
        expect(classifyFile('shared/agents.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'shared', layer: 0 })
        expect(classifyFile('packages/editor/src/index.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'pkg:editor', layer: 1 })
        expect(classifyFile('src/lib/utils.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'renderer', layer: 1, module: 'src/lib' })
        expect(classifyFile('src/store/app.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'renderer', layer: 2, module: 'src/store' })
        expect(classifyFile('src/components/Button.tsx', SAMPLE_CONFIG)).toMatchObject({ process: 'renderer', layer: 3, module: 'src/components' })
        expect(classifyFile('src/features/Sidebar/index.tsx', SAMPLE_CONFIG)).toMatchObject({ process: 'renderer', layer: 4, module: 'feature:Sidebar', feature: 'Sidebar' })
        expect(classifyFile('src/App.tsx', SAMPLE_CONFIG)).toMatchObject({ process: 'renderer', layer: 5, module: 'src/app' })

        expect(classifyFile('electron/platform/index.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'main', layer: 1 })
        expect(classifyFile('electron/acp/service.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'main', layer: 2, module: 'electron/acp' })
        expect(classifyFile('electron/host/host.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'main', layer: 3, module: 'electron/host' })
        expect(classifyFile('electron/ipc/agents.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'main', layer: 4, module: 'electron/ipc' })
        expect(classifyFile('electron/main.ts', SAMPLE_CONFIG)).toMatchObject({ process: 'main', layer: 5, module: 'electron/entry' })
    })
})

describe('macro architecture rules & anti-gaming', () => {
    it('flags cross-process, package, and headless host electron imports (static and dynamic)', () => {
        const r = graph({
            'shared/a.ts': `import { x } from '../src/lib/u'`,
            'src/lib/u.ts': `import { y } from '../../electron/git'`,
            'electron/git.ts': `export const y = 1`,
            'electron/host/runner.ts': `const e = () => import('electron')`,
        })
        expect(r.summary.boundaryViolation).toBe(3)
        expect(r.violations.map(v => v.from).sort()).toEqual([
            'electron/host/runner.ts',
            'shared/a.ts',
            'src/lib/u.ts',
        ])
    })

    it('flags upward layer imports including type-only and dynamic import() evasion', () => {
        const r = graph({
            'src/lib/a.ts': `import type { S } from '@/store/s'\nexport const load = () => import('@/features/Foo/bar')`,
            'src/store/s.ts': `export type S = { ok: boolean }`,
            'src/features/Foo/bar.ts': `export const bar = 1`,
        })
        expect(r.summary.layerViolation).toBe(2)
        expect(r.violations.every(v => v.rule === 'layerViolation')).toBe(true)
    })

    it('flags sibling feature-to-feature imports but allows intra-feature and downward imports', () => {
        const r = graph({
            'shared/t.ts': `export const t = 1`,
            'src/components/C.tsx': `export const C = 1`,
            'src/features/A/helper.ts': `import { t } from '@shared/t'\nexport const h = t`,
            'src/features/A/index.tsx': `import { h } from './helper'\nimport { C } from '@/components/C'\nimport { b } from '@/features/B/internal'\nexport const A = [h, C, b]`,
            'src/features/B/internal.ts': `export const b = 2`,
        })
        expect(r.summary.crossFeatureImport).toBe(1)
        expect(r.violations[0]).toMatchObject({
            rule: 'crossFeatureImport',
            from: 'src/features/A/index.tsx',
            to: 'src/features/B/internal.ts',
        })
    })

    it('distinguishes pure placement module cycles (0 function cycles) from real cross-file function cycles', () => {
        // Pure placement cycle: A/x::x -> B/y::y and B/z::z -> A/w::w (0 function cycles!)
        const placement = graph({
            'src/features/A/x.ts': `import { y } from '../B/y'\nexport function x() { return y() }`,
            'src/features/A/w.ts': `export function w() { return 1 }`,
            'src/features/B/y.ts': `export function y() { return 2 }`,
            'src/features/B/z.ts': `import { w } from '../A/w'\nexport function z() { return w() }`,
        })
        expect(placement.summary.staticFileCycle).toBe(0)
        expect(placement.summary.crossFileSymbolCycle).toBe(0)
        expect(placement.summary.moduleCycleCount).toBe(1)
        expect(placement.moduleCycles[0].hasRealFunctionCycle).toBe(false)

        // Real cross-file function cycle: A/x::f -> B/y::g -> A/x::f
        const real = graph({
            'src/features/A/x.ts': `import { g } from '../B/y'\nexport function f() { return g() }`,
            'src/features/B/y.ts': `import { f } from '../A/x'\nexport function g() { return f() }`,
        })
        expect(real.summary.crossFileSymbolCycle).toBe(1)
        expect(real.moduleCycles[0].hasRealFunctionCycle).toBe(true)
    })

    it('detects dynamic import file cycles separately from static file cycles', () => {
        const r = graph({
            'src/store/a.ts': `export const go = () => import('./b')`,
            'src/store/b.ts': `import { go } from './a'\nexport const b = go`,
        })
        expect(r.summary.staticFileCycle).toBe(0)
        expect(r.summary.dynamicFileCycle).toBe(1)
    })

    it('flags cross-module barrel re-exports to prevent barrel laundering', () => {
        const r = graph({
            'shared/core.ts': `export const core = 1`,
            'src/lib/reexport.ts': `export { core } from '@shared/core'`,
            'src/lib/local.ts': `export const local = 2`,
            'src/lib/index.ts': `export { local } from './local'`,
        })
        expect(r.summary.crossModuleReexport).toBe(1)
        expect(r.violations[0].from).toBe('src/lib/reexport.ts')
    })
})

describe('micro Function–State cohesion rules (anti-spaghetti, zero line caps)', () => {
    it('flags >=3-node internal symbol hairballs while allowing 2-node mutual recursion', () => {
        const pair = graph({
            'src/lib/tree.ts': `function a(n: number): number { return n > 0 ? b(n - 1) : 0 }\nfunction b(n: number): number { return n > 0 ? a(n - 1) : 0 }\nexport { a }`,
        })
        expect(pair.summary.internalSymbolCycle).toBe(0)

        const hairball = graph({
            'src/lib/soup.ts': `function a() { return b() }\nfunction b() { return c() }\nfunction c() { return a() }\nexport { a }`,
        })
        expect(hairball.summary.internalSymbolCycle).toBe(1)
        expect(hairball.internalSymbolCycles[0].symbols).toEqual(['a', 'b', 'c'])
    })

    it('measures own-function cognitive complexity immune to line minification and ignores clean declarative tables', () => {
        // Large declarative table = 0 cognitive complexity
        const tableLines = Array.from({ length: 200 }, (_, i) => `  k${i}: 'val-${i}',`).join('\n')
        const cleanTable = graph({
            'shared/table.ts': `export const TABLE = {\n${tableLines}\n}`,
        })
        expect(cleanTable.summary.cognitiveExcess).toBe(0)

        // Deeply nested minified single-line spaghetti function MUST still exceed cognitive budget
        const nested = 'if(a){if(b){if(c){if(d){if(e){if(f){if(g){if(h){if(i){if(j){return 1}}}}}}}}}}'
        const spaghetti = graph({
            'src/lib/tangle.ts': `export function ugly(a:any,b:any,c:any,d:any,e:any,f:any,g:any,h:any,i:any,j:any){${nested};return 0}`,
        })
        expect(spaghetti.hotFunctions).toHaveLength(1)
        expect(spaghetti.hotFunctions[0].cognitive).toBeGreaterThan(COGNITIVE_LIMIT)
        expect(spaghetti.summary.cognitiveExcess).toBeGreaterThan(0)
    })

    it('detects multi-writer mutable module state and class fields (Single Writer Principle)', () => {
        const r = graph({
            'src/lib/state.ts': `
                let shared = 0
                const cache = new Map<string, number>()
                export function w1() { shared = 1; cache.set('a', 1) }
                export function w2() { shared += 2; cache.set('b', 2) }
                export function w3() { shared++; cache.delete('a') }
                export function w4() { shared = 0; cache.clear() }
            `,
        })
        expect(r.summary.multiWriterState).toBe(2)
        expect(r.multiWriters.map(m => m.stateName).sort()).toEqual(['cache', 'shared'])
    })

    it('detects low-cohesion classes with LCOM4 > 2 disconnected field/method clusters', () => {
        const r = graph({
            'electron/god.ts': `
                export class God {
                    a = 1; b = 2; c = 3; d = 4
                    m1() { this.a = 10 }
                    m2() { this.b = 20 }
                    m3() { this.c = 30 }
                    m4() { this.d = 40 }
                }
            `,
        })
        expect(r.summary.containerSplit).toBe(1)
        expect(r.splitContainers[0].lcom4).toBe(4)
    })

    it('detects domain junk-drawer files whose external callers split into >= 4 disjoint APIs', () => {
        const r = graph({
            'electron/drawer.ts': `export const a = 1; export const b = 2; export const c = 3; export const d = 4`,
            'electron/u1.ts': `import { a } from './drawer'; export const x = a`,
            'electron/u2.ts': `import { b } from './drawer'; export const x = b`,
            'electron/u3.ts': `import { c } from './drawer'; export const x = c`,
            'electron/u4.ts': `import { d } from './drawer'; export const x = d`,
        })
        expect(r.summary.exportSplit).toBe(1)
        expect(r.splitExports[0].clusterCount).toBe(4)
    })

    it('aggregates root-cause leverage hubs across multiple callers for global design refactors', () => {
        const r = graph({
            'src/features/Toolbar/Badge.tsx': `export const Badge = 1`,
            'src/features/A/index.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const A = Badge`,
            'src/features/B/index.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const B = Badge`,
            'src/features/C/index.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const C = Badge`,
        })
        const hubs = computeRootCauseHubs(r)
        expect(hubs[0]).toMatchObject({
            file: 'src/features/Toolbar/Badge.tsx',
            role: 'target',
            impactCount: 3,
        })
        expect(hubs[0].sampleCallers).toEqual([
            'src/features/A/index.tsx',
            'src/features/B/index.tsx',
            'src/features/C/index.tsx',
        ])
    })
})

describe('arch ratchet compare', () => {
    const emptySummary = {
        boundaryViolation: 0,
        staticFileCycle: 0,
        dynamicFileCycle: 0,
        crossFileSymbolCycle: 0,
        internalSymbolCycle: 0,
        layerViolation: 0,
        crossFeatureImport: 0,
        crossModuleReexport: 0,
        moduleCycleCount: 0,
        moduleCycleNodes: 0,
        fanOutExcess: 0,
        cognitiveExcess: 0,
        multiWriterState: 0,
        containerSplit: 0,
        exportSplit: 0,
        deadFiles: 0,
        deadDeps: 0,
        deadExports: 0,
        deadTypes: 0,
        duplicateExports: 0,
    }

    it('parses knip v6 JSON issues into dead-code counts and per-file ratchet map', () => {
        const parsed = parseKnipJson(JSON.stringify({
            issues: [
                { file: 'src/orphan.ts', files: [{ name: 'src/orphan.ts' }] },
                { file: 'package.json', dependencies: [{ name: 'dayjs', line: 10 }] },
                {
                    file: 'shared/x.ts',
                    exports: [{ name: 'unusedFn', line: 5 }],
                    types: [{ name: 'UnusedType', line: 8 }],
                    duplicates: [[{ name: 'A', line: 1 }, { name: 'B', line: 2 }]],
                },
            ],
        }))
        expect(parsed.unusedFiles).toEqual(['src/orphan.ts'])
        expect(parsed.unusedDeps).toHaveLength(1)
        expect(parsed.unusedExports).toHaveLength(1)
        expect(parsed.unusedTypes).toHaveLength(1)
        expect(parsed.duplicateExports).toHaveLength(1)
        expect(parsed.perFile).toEqual({ 'package.json': 1, 'shared/x.ts': 3, 'src/orphan.ts': 1 })
    })

    it('fails on regressions (including trading files) and reports improvements separately', () => {
        const base = {
            summary: { ...emptySummary, layerViolation: 2, cognitiveExcess: 20 },
            files: { 'src/lib/a.ts': { layerViolation: 2 } },
            fanOut: {},
            cognitive: { 'src/lib/a.ts': 20 },
            multiWriter: {},
            containerSplit: {},
            exportSplit: {},
            dead: {},
        }
        const worse = {
            ...base,
            files: { 'src/lib/a.ts': { layerViolation: 1 }, 'src/lib/b.ts': { layerViolation: 1 } },
            cognitive: { 'src/lib/a.ts': 10, 'src/lib/b.ts': 10 },
        }
        const better = {
            ...base,
            summary: { ...emptySummary, layerViolation: 1, cognitiveExcess: 10 },
            files: { 'src/lib/a.ts': { layerViolation: 1 } },
            cognitive: { 'src/lib/a.ts': 10 },
        }

        const reg = compareBaselines(base, worse).regressions
        expect(reg).toContain('src/lib/b.ts: layerViolation rose 0 -> 1')
        expect(reg).toContain('src/lib/b.ts: cognitiveExcess rose ok -> 10')
        expect(compareBaselines(base, better).regressions).toEqual([])
        expect(compareBaselines(base, better).improvements.length).toBeGreaterThan(0)
    })
})

describe('hierarchical drill-down & progressive disclosure', () => {
    it('builds a directory health tree that aggregates violations bottom-up and prunes clean subtrees', () => {
        const r = graph({
            'shared/clean.ts': `export const clean = 1`,
            'src/features/Toolbar/Badge.tsx': `export const Badge = 1`,
            'src/features/Sidebar/index.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const S = Badge`,
            'src/features/Issues/index.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const I = Badge`,
        })
        const rootTree = buildDirTree(r, '', 2)
        expect(rootTree.map(n => n.path)).toEqual(['src'])
        expect(rootTree[0].metrics.xfeat).toBe(2)
        expect(rootTree[0].metrics.xfeatIn).toBe(2)

        const featTree = buildDirTree(r, 'src/features', 2)
        const toolbar = featTree.find(n => n.path === 'src/features/Toolbar')
        expect(toolbar?.metrics.xfeatIn).toBe(2)
    })

    it('resolves directory/file scopes, rejects unknown targets, and separates outgoing vs incoming violations', () => {
        const r = graph({
            'src/features/Toolbar/Badge.tsx': `export const Badge = 1`,
            'src/features/Sidebar/index.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const S = Badge`,
            'shared/ok.ts': `export const ok = 1`,
        })
        expect(resolveScope(r, 'src/nope')).toBeNull()

        const toolbarScope = resolveScope(r, './src/features/Toolbar/')!
        expect(toolbarScope.kind).toBe('dir')
        const toolbarView = scopeReport(r, toolbarScope)
        expect(toolbarView.hasIssues).toBe(true)
        expect(toolbarView.violationsIn).toHaveLength(1)
        expect(toolbarView.violationsOut).toHaveLength(0)

        const cleanScope = resolveScope(r, 'shared/ok.ts')!
        expect(cleanScope.kind).toBe('file')
        expect(scopeReport(r, cleanScope).hasIssues).toBe(false)
    })

    it('extracts internal symbol hairball glue hubs sorted by degree and dynamic cycle edges with line numbers', () => {
        const r = graph({
            'electron/hub.ts': `
                const hub = { go: () => a() }
                function a() { return b() + (hub ? 1 : 0) }
                function b() { return c() + (hub ? 1 : 0) }
                function c() { return a() + (hub ? 1 : 0) }
                export { hub, a }
            `,
            'src/store/a.ts': `export const loadB = () => import('./b')`,
            'src/store/b.ts': `import { loadB } from './a'\nexport const b = loadB`,
        })
        expect(r.internalSymbolCycles).toHaveLength(1)
        const anatomy = extractInternalCycleAnatomy(r, r.internalSymbolCycles[0])
        expect(anatomy[0].name).toBe('hub')
        expect(anatomy[0].inCount).toBe(3)
        expect(anatomy[0].outTargets).toEqual(['a'])

        expect(r.dynamicFileCycles).toHaveLength(1)
        const edges = extractCycleEdges(r, r.dynamicFileCycles[0])
        expect(edges).toHaveLength(2)
        expect(edges.map(e => `${e.from}:${e.line}->${e.to}[${e.kind}]`)).toEqual([
            'src/store/a.ts:1->src/store/b.ts[dynamic]',
            'src/store/b.ts:1->src/store/a.ts[value]',
        ])
    })

    it('normalizes canonical rule names and short aliases', () => {
        expect(normalizeRuleArg('xfeat')).toBe('crossFeatureImport')
        expect(normalizeRuleArg('moduleCycle')).toBe('moduleCycle')
        expect(normalizeRuleArg('LCOM4')).toBe('containerSplit')
        expect(normalizeRuleArg('dead')).toBe('dead')
        expect(normalizeRuleArg('nonexistent')).toBeNull()
    })

    it('expands directory tree strictly within line budget, collapses Fold A chains, and marks hubs', () => {
        const r = graph({
            'src/features/Toolbar/Badge.tsx': `export const Badge = 1`,
            'src/features/A/deep/Panel.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const A = Badge`,
            'src/features/B/index.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const B = Badge`,
            'src/features/C/index.tsx': `import { Badge } from '@/features/Toolbar/Badge'\nexport const C = Badge`,
        })
        const hubFiles = new Set(['src/features/Toolbar/Badge.tsx'])
        const tree = expandDirTreeByBudget(r, 'src/features', { maxLines: 6, hubFiles })
        const countLines = (nodes: typeof tree): number =>
            nodes.reduce((sum, n) => sum + 1 + countLines(n.children), 0)

        expect(countLines(tree)).toBeLessThanOrEqual(6)
        // Fold A collapses single-child chains (e.g. Toolbar/Badge.tsx, A/deep/Panel.tsx)
        const toolbarNode = tree.find(n => n.path === 'src/features/Toolbar/Badge.tsx')
        expect(toolbarNode?.name).toBe('Toolbar/Badge.tsx')
        expect(toolbarNode?.isHub).toBe(true)
        expect(tree.some(n => n.name === 'A/deep/Panel.tsx')).toBe(true)
    })

    it('supports L3 symbol scalpel via <file>:<line> and <file>::<symbol> with callers, callees, writers, readers & hot lines', () => {
        const r = graph({
            'src/lib/state.ts': [
                'let counter = 0',
                'export function inc() { counter += 1; return read() }',
                'export function dec() { counter -= 1 }',
                'export function read() { return counter }',
            ].join('\n'),
            'src/store/use.ts': `import { inc } from '@/lib/state'\nexport function run() { return inc() }`,
        })

        const byName = resolveTarget(r, 'src/lib/state.ts::counter')!
        expect(byName.kind).toBe('symbol')
        if (byName.kind === 'symbol') {
            const info = inspectSymbol(r, byName)!
            expect(info.name).toBe('counter')
            expect(info.mutable).toBe(true)
            expect(info.writers.map(w => w.name)).toEqual(['dec', 'inc'])
            expect(info.writers[0].lines).toEqual([3])
            expect(info.readers.map(rd => rd.name)).toEqual(['read'])
            expect(info.readers[0].lines).toEqual([4])
        }

        const byLine = resolveTarget(r, 'src/lib/state.ts:2')!
        expect(byLine.kind).toBe('symbol')
        if (byLine.kind === 'symbol') {
            const info = inspectSymbol(r, byLine)!
            expect(info.name).toBe('inc')
            expect(info.resolvedBy).toBe('enclosing-line')
            expect(info.callers.map(c => `${c.file}::${c.name}`)).toEqual(['src/store/use.ts::run'])
            expect(info.callees.map(c => c.name).sort()).toEqual(['counter', 'read'])
        }
    })

    it('unpacks plainStore(this, {...}) virtual state keys into emergent sub-domains and bridge methods', () => {
        const r = graph({
            'src/store/big.ts': `
                declare function plainStore<T>(target: object, init: T): { store: T }
                class BigStore {
                    constructor() {
                        plainStore(this, {
                            a1: 0, a2: 0, a3: 0, a4: 0,
                            b1: 0, b2: 0, b3: 0, b4: 0,
                        })
                    }
                    resetAll() {
                        this.a1 = 0; this.a2 = 0; this.a3 = 0; this.a4 = 0
                        this.b1 = 0; this.b2 = 0; this.b3 = 0; this.b4 = 0
                    }
                    touchA1() { this.a1 = this.a2 + 1 }
                    touchA2() { this.a3 = this.a4 + this.a1 }
                    touchB1() { this.b1 = this.b2 + 1 }
                    touchB2() { this.b3 = this.b4 + this.b1 }
                    extra() { return this.b1 }
                }
                export { BigStore }
            `,
        })
        expect(r.graph.storeInsights).toHaveLength(1)
        const si = r.graph.storeInsights[0]
        expect(si.name).toBe('BigStore')
        expect(si.bridgeMethods.map(b => b.name)).toEqual(['resetAll'])
        expect(si.clusters).toHaveLength(2)
        expect(si.clusters.map(c => c.fields).sort()).toEqual([
            ['a1', 'a2', 'a3', 'a4'],
            ['b1', 'b2', 'b3', 'b4'],
        ])
    })

    it('computes run-to-run delta receipts without false dead-code drops on --fast runs', () => {
        const empty = {
            boundaryViolation: 0, staticFileCycle: 0, dynamicFileCycle: 0,
            crossFileSymbolCycle: 0, internalSymbolCycle: 0, layerViolation: 0,
            crossFeatureImport: 10, crossModuleReexport: 0, moduleCycleCount: 0,
            moduleCycleNodes: 0, fanOutExcess: 0, cognitiveExcess: 0,
            multiWriterState: 0, containerSplit: 0, exportSplit: 0,
            deadFiles: 5, deadDeps: 0, deadExports: 20, deadTypes: 0, duplicateExports: 0,
        }
        const prevSnap = {
            updatedAt: 1000,
            lastFast: false,
            last: { summary: empty, files: {}, fanOut: {}, cognitive: {}, multiWriter: {}, containerSplit: {}, exportSplit: {}, dead: {} },
            lastFull: { summary: empty, files: {}, fanOut: {}, cognitive: {}, multiWriter: {}, containerSplit: {}, exportSplit: {}, dead: {} },
        }
        const fastCurr = {
            ...prevSnap.last,
            summary: { ...empty, crossFeatureImport: 6, deadFiles: 0, deadExports: 0 },
        }
        const delta = computeDelta(prevSnap, fastCurr, true, 31_000)!
        expect(delta.improved.map(i => i.metric)).toEqual(['crossFeatureImport'])
        expect(delta.regressed).toEqual([])
        expect(formatDeltaReceipt(delta)[0]).toContain('crossFeatureImport 10->6 (-4)')
        expect(formatDeltaReceipt(delta)[0]).not.toContain('deadFiles')
    })

    it('names HOC-wrapped components and nested hooks instead of <anon> and matches L3 complexity by span', () => {
        const deep = 'if(a){if(b){if(c){if(d){if(e){if(f){if(g){if(h){if(i){if(j){return 1}}}}}}}}}}'
        const r = graph({
            'src/features/Editor/View.tsx': [
                'declare function observer<T>(fn: T): T',
                'declare function useEffect(fn: () => void): void',
                `export const EditorPane = observer((a:any,b:any,c:any,d:any,e:any,f:any,g:any,h:any,i:any,j:any) => {`,
                `    useEffect(() => { if(a){if(b){return}} })`,
                `    ${deep}`,
                `    return 0`,
                `})`,
            ].join('\n'),
        })
        expect(r.hotFunctions).toHaveLength(1)
        expect(r.hotFunctions[0].name).toBe('EditorPane')
        const hookFn = r.graph.functionComplexities.find(fn => fn.line === 4)
        expect(hookFn?.name).toBe('EditorPane > useEffect')

        const target = resolveTarget(r, 'src/features/Editor/View.tsx:3')!
        expect(target.kind).toBe('symbol')
        if (target.kind === 'symbol') {
            const info = inspectSymbol(r, target)!
            expect(info.name).toBe('EditorPane')
            expect(info.complexity?.cognitive).toBeGreaterThan(COGNITIVE_LIMIT)
        }
    })

    it('attributes real class method callers (this, direct import, unique prop) and computes SCC min-cut & weighted deps', () => {
        const r = graph({
            'electron/svc.ts': [
                'export class Svc {',
                '    restoreUniqueFlow() { return 1 }',
                '    helper() { return this.restoreUniqueFlow() }',
                '}',
            ].join('\n'),
            'electron/host/runner.ts': [
                `import { Svc } from '../svc'`,
                'export function boot(s: Svc) { return s.restoreUniqueFlow() }',
            ].join('\n'),
            'electron/ipc/bridge.ts': [
                'export function relay(api: any) { return api.restoreUniqueFlow() }',
            ].join('\n'),
            'electron/tangle.ts': [
                'const hub = { go: () => a() }',
                'function a() { return b() + (hub ? 1 : 0) }',
                'function b() { return c() + (hub ? 1 : 0) }',
                'function c() { return hub ? 1 : 0 }',
                'export { hub, a }',
            ].join('\n'),
            'src/lib/a.ts': 'export const a1 = 1',
            'src/lib/b.ts': 'export const b1 = 1; export const b2 = 2; export const b3 = 3',
            'src/store/consumer.ts': `import { a1 } from '@/lib/a'\nimport { b1, b2, b3 } from '@/lib/b'\nexport const x = a1 + b1 + b2 + b3`,
        })

        // 1. Class method callers via `this`, `import`, and unique `prop`
        const mTarget = resolveTarget(r, 'electron/svc.ts::restoreUniqueFlow')!
        expect(mTarget.kind).toBe('symbol')
        if (mTarget.kind === 'symbol') {
            const info = inspectSymbol(r, mTarget)!
            expect(info.callers.map(c => `${c.name}[${c.via}]`)).toEqual([
                'Svc.helper[this]',
                'boot[import]',
                'relay[prop]',
            ])
        }

        // 2. SCC min-cut collapses 4-symbol cycle to 0 by cutting 1 edge (`hub -> a`)
        expect(r.internalSymbolCycles).toHaveLength(1)
        const cut = computeInternalSccMinCut(r, r.internalSymbolCycles[0])!
        expect(cut.afterMaxScc).toBe(0)
        expect(cut.cutCount).toBe(1)

        // 3. Weighted runtime deps rank thinnest (1-symbol) dependency first
        const deps = extractWeightedRuntimeDeps(r, 'src/store/consumer.ts')
        expect(deps.map(d => `${d.to}(${d.symbolCount})`)).toEqual([
            'src/lib/a.ts(1)',
            'src/lib/b.ts(3)',
        ])
    })

    it('unpacks plainStore(this, varInit) across conditional/spread expressions and reports L3 method fieldWrites/fieldReads', () => {
        const r = graph({
            'src/store/threadLike.ts': [
                'declare function plainStore<T>(target: object, init: T): { store: T }',
                'const BASE = { a1: 0, a2: 0 }',
                'export class ThreadLike {',
                '    declare a1: number; declare a2: number; declare b1: number; declare b2: number',
                '    declare c1: number; declare c2: number; declare d1: number; declare d2: number',
                '    localFlag = false',
                '    constructor(restored?: Record<string, number>) {',
                '        const initial = restored',
                '            ? { ...restored, a1: 1 }',
                '            : { ...BASE, b1: 0, b2: 0, c1: 0, c2: 0, d1: 0, d2: 0 }',
                '        plainStore(this, initial)',
                '    }',
                '    m1() { this.a1 = this.a2 + 1; this.localFlag = true }',
                '    m2() { return this.b1 + this.b2 }',
                '    m3() { this.b1 = 2 }',
                '    m4() { return this.c1 + this.c2 }',
                '    m5() { this.c1 = 3 }',
                '    m6() { return this.d1 + this.d2 }',
                '}',
            ].join('\n'),
        })
        expect(r.graph.storeInsights).toHaveLength(1)
        expect(r.graph.storeInsights[0].name).toBe('ThreadLike')
        expect(r.graph.storeInsights[0].totalFields).toBe(8)

        const target = resolveTarget(r, 'src/store/threadLike.ts::m1')!
        expect(target.kind).toBe('symbol')
        if (target.kind === 'symbol') {
            const info = inspectSymbol(r, target)!
            expect(info.fieldWrites.map(f => f.name)).toEqual(['a1', 'localFlag'])
            expect(info.fieldReads.map(f => f.name)).toEqual(['a2'])
        }
    })

    it('filters external, builtin, and cross-file imported receivers from L3 method callers', () => {
        const r = graph({
            'electron/api.ts': [
                'export class FiloApi {',
                '    handle(cmd: string) { return cmd }',
                '}',
            ].join('\n'),
            'electron/other.ts': [
                'export const other = { handle: (x: string) => x }',
            ].join('\n'),
            'electron/ipc/common.ts': [
                `import { ipcMain } from 'electron'`,
                `import type { FiloApi } from '../api'`,
                `import { other } from '../other'`,
                'export type ApiRef = FiloApi',
                'export function register() {',
                '    ipcMain.handle("x", () => 1)',
                '    other.handle("y")',
                '}',
            ].join('\n'),
            'electron/headless.ts': [
                `import { FiloApi } from './api'`,
                'export function start(api: FiloApi) { return api.handle("ping") }',
            ].join('\n'),
        })
        const target = resolveTarget(r, 'electron/api.ts::handle')!
        expect(target.kind).toBe('symbol')
        if (target.kind === 'symbol') {
            const info = inspectSymbol(r, target)!
            expect(info.callers.map(c => `${c.file}::${c.name}`)).toEqual([
                'electron/headless.ts::start',
            ])
        }
    })

    it('preserves delta snapshot across L1/L2/L3 zooms and unchanged runs, and marks --fast deadIncluded=false', () => {
        const r = graph({ 'src/lib/a.ts': 'export const a = 1' })
        const prev = { updatedAt: 1000, lastFast: true, last: r.baseline }
        const same = computeDelta(prev, r.baseline, true, 5000)
        expect(shouldUpdateSnapshot(null, null, { isGlobalView: false, fast: true })).toBe(true)
        expect(shouldUpdateSnapshot(prev, same, { isGlobalView: false, fast: true })).toBe(false)
        expect(shouldUpdateSnapshot(prev, same, { isGlobalView: true, fast: true })).toBe(false)
        // Full run upgrading a fast-only snapshot (no lastFull yet) should persist
        expect(shouldUpdateSnapshot(prev, same, { isGlobalView: true, fast: false })).toBe(true)
        // Real change on L0 should persist, but not on L2/L3
        const changed = { ...same!, unchanged: false }
        expect(shouldUpdateSnapshot(prev, changed, { isGlobalView: true, fast: true })).toBe(true)
        expect(shouldUpdateSnapshot(prev, changed, { isGlobalView: false, fast: true })).toBe(false)
    })
})

describe('fallow-inspired diagnostics (React, expandedCognitive, clones, git co-change)', () => {
    it('flags React hook-density & JSX-gated prop-count without perturbing raw cognitive gate', () => {
        const hooks = Array.from({ length: 14 }, (_, i) => `    const [s${i}, setS${i}] = useState(${i})`).join('\n')
        const r = graph({
            'src/features/Demo/GodPanel.tsx': [
                'declare function useState<T>(v: T): [T, (x: T) => void]',
                'export function GodPanel({ a, b, c, d, e, f, g, h, i, j }: Record<string, any>) {',
                hooks,
                '    return <div>{a}{b}{c}{d}{e}{f}{g}{h}{i}{j}{s0}</div>',
                '}',
                'export function nonJsxHelper(a: number, b: number, c: number, d: number, e: number, f: number) {',
                '    return a + b + c + d + e + f',
                '}',
            ].join('\n'),
        })

        // Raw cognitive remains 0 (does not shift cognitiveExcess gate)
        expect(r.summary.cognitiveExcess).toBe(0)
        // React diagnostic captures hooks=14, props=10 (propPenalty=6 -> reactCog=20)
        expect(r.reactHotComponents).toHaveLength(1)
        const god = r.reactHotComponents[0]
        expect(god.name).toBe('GodPanel')
        expect(god.cognitive).toBe(0)
        expect(god.react).toMatchObject({ hooks: 14, props: 10, reactCognitive: 20 })
        expect(god.react!.jsxDepth).toBeGreaterThan(0)
        // Non-JSX helper with 6 params is not misclassified as a React component
        expect(r.reactHotComponents.find(f => f.name === 'nonJsxHelper')).toBeUndefined()
    })

    it('computes expandedCognitive for single-use helpers with factual coupling indicators and skips multi-use/exported helpers', () => {
        const deepBlock = (v: string) => [
            `    if (${v} > 1) {`,
            `        for (let i = 0; i < ${v}; i++) {`,
            `            if (i % 2 === 0) {`,
            `                if (i > 3) return 'hi'`,
            `            }`,
            `        }`,
            `    }`,
            `    return 'lo'`,
        ].join('\n')

        const r = graph({
            'electron/splitGame.ts': [
                'let sharedCounter = 0',
                'function singleHelperA(a: number, b: number, c: number, ctx: { count: number }) {',
                '    ctx.count++',
                '    sharedCounter++',
                deepBlock('a'),
                '}',
                'function singleHelperB(x: number) {',
                deepBlock('x'),
                '}',
                'function multiUseHelper(x: number) {',
                deepBlock('x'),
                '}',
                'export function exportedHelper(x: number) {',
                deepBlock('x'),
                '}',
                'export function orchestrator(n: number, ctx: { count: number }) {',
                '    let out = ""',
                '    if (n > 0) {',
                '        for (let k = 0; k < n; k++) {',
                '            if (k > 1) {',
                '                out += singleHelperA(k, 1, 2, ctx)',
                '                out += singleHelperB(k)',
                '                out += multiUseHelper(k)',
                '                out += exportedHelper(k)',
                '            }',
                '        }',
                '    }',
                '    return out + multiUseHelper(n)',
                '}',
            ].join('\n'),
        })

        expect(r.summary.cognitiveExcess).toBe(0)
        expect(r.expandedHotFunctions).toHaveLength(1)
        const entry = r.expandedHotFunctions[0]
        expect(entry.name).toBe('orchestrator')
        expect(entry.cognitive).toBeLessThanOrEqual(COGNITIVE_LIMIT)
        expect(entry.expandedCognitive).toBeGreaterThan(COGNITIVE_LIMIT)

        const helpers = entry.singleUseHelpers ?? []
        expect(helpers.map(h => h.name).sort()).toEqual(['singleHelperA', 'singleHelperB'])
        // Conservation law: sum of direct helper deltas === expandedCognitive - cognitive
        const sumDeltas = helpers.reduce((s, h) => s + h.addedCognitive, 0)
        expect(sumDeltas).toBe(entry.expandedCognitive! - entry.cognitive)

        const helperA = helpers.find(h => h.name === 'singleHelperA')!
        expect(helperA.facts).toEqual(expect.arrayContaining(['params=4', 'writes-arg', 'writes-outer', 'status-return']))

        // Wording discipline: helper facts must never contain judgmental/prescriptive words
        const banned = /\b(should|must|bad|undo|revert|inline|only)\b/i
        for (const h of helpers) {
            for (const f of h.facts) expect(f).not.toMatch(banned)
        }
    })

    it('detects mild token-level logic clones while ignoring imports and TS type/interface declarations', () => {
        const makeLogic = (label: string, limit: number) => [
            `import { something } from './dep'`,
            `export interface HugeShape { a: string; b: number; c: boolean; d: string; e: number; f: boolean; g: string; h: number }`,
            `export function processQueue(items: number[], target: string[]) {`,
            `    let total = 0`,
            `    for (const item of items) {`,
            `        if (item > ${limit}) {`,
            `            const formatted = \`${label}: \${item}\``,
            `            target.push(formatted)`,
            `            total += item * 2`,
            `        }`,
            `        else if (item > 0) {`,
            `            target.push('${label}-small')`,
            `            total += item`,
            `        }`,
            `    }`,
            `    return { total, count: target.length }`,
            `}`,
        ].join('\n')

        const typeOnly = Array.from({ length: 20 }, (_, i) => `    field${i}: string | number | null`).join('\n')
        const r = detectLogicClones(new Map([
            ['src/lib/a.ts', makeLogic('alpha', 10)],
            ['src/lib/b.ts', makeLogic('beta', 99)],
            ['src/lib/t1.ts', `export interface SameA {\n${typeOnly}\n}`],
            ['src/lib/t2.ts', `export interface SameB {\n${typeOnly}\n}`],
        ]), { minTokens: 40, minLines: 10 })

        expect(r.groups).toHaveLength(1)
        expect(r.groups[0].crossFile).toBe(true)
        expect(r.groups[0].instances.map(i => i.file).sort()).toEqual(['src/lib/a.ts', 'src/lib/b.ts'])
    })

    it('computes hidden git co-change coupling after skipping bulk commits and subtracting static import edges', () => {
        const now = 1_750_000_000
        const lines: string[] = []
        // 6 normal commits touching (a, b) [hidden] and (a, c) [linked by static import]
        for (let i = 0; i < 6; i++) {
            lines.push(`___C ${now - i * 86400}`)
            lines.push('electron/issues.ts')
            lines.push('src/store/issues.ts')
            lines.push('shared/issues.ts')
        }
        // 1 bulk commit touching 35 files — must be skipped from co-change pairs
        lines.push(`___C ${now - 10 * 86400}`)
        for (let i = 0; i < 35; i++) lines.push(`src/lib/bulk${i}.ts`)

        const raw = parseGitLogToRawData(lines.join('\n'), now, 'deadbeef')
        expect(raw.commitsAnalyzed).toBe(6)
        expect(raw.commitsSkipped).toBe(1)

        const live = new Set(['electron/issues.ts', 'src/store/issues.ts', 'shared/issues.ts'])
        const report = buildGitHistoryReport(raw, live, [
            { from: 'electron/issues.ts', to: 'shared/issues.ts', spec: '@shared/issues', kind: 'value', line: 1 },
            { from: 'src/store/issues.ts', to: 'shared/issues.ts', spec: '@shared/issues', kind: 'value', line: 1 },
        ])

        // Static-import pairs with shared/issues.ts are subtracted; only the cross-IPC hidden pair remains
        expect(report.hiddenCoChanges).toHaveLength(1)
        expect(report.hiddenCoChanges[0]).toMatchObject({
            fileA: 'electron/issues.ts',
            fileB: 'src/store/issues.ts',
            sharedRevisions: 6,
            degree: 1,
            strong: true,
        })
    })

    it('routes new advisory rule slices and surfaces overlapping clones in L2/L3 views', () => {
        expect(normalizeRuleArg('react')).toBe('react')
        expect(normalizeRuleArg('hooks')).toBe('react')
        expect(normalizeRuleArg('expanded')).toBe('expanded')
        expect(normalizeRuleArg('splitfacts')).toBe('expanded')
        expect(normalizeRuleArg('dupes')).toBe('dupes')
        expect(normalizeRuleArg('clones')).toBe('dupes')
        expect(normalizeRuleArg('cochange')).toBe('cochange')
        expect(normalizeRuleArg('hotspots')).toBe('cochange')

        const body = Array.from({ length: 14 }, (_, i) => `    acc += items[${i}] ? items[${i}] * ${i + 2} : 0`).join('\n')
        const r = graph({
            'src/lib/dupA.ts': `export function computeA(items: number[]) {\n    let acc = 0\n${body}\n    return acc\n}`,
            'src/lib/dupB.ts': `export function computeB(items: number[]) {\n    let acc = 0\n${body}\n    return acc\n}`,
        })

        const scope = resolveScope(r, 'src/lib/dupA.ts')!
        const view = scopeReport(r, scope)
        expect(view.clones.length).toBeGreaterThanOrEqual(1)
        // Advisory clones do not turn a clean file into a gate failure
        expect(view.hasIssues).toBe(false)

        const target = resolveTarget(r, 'src/lib/dupA.ts::computeA')!
        expect(target.kind).toBe('symbol')
        if (target.kind === 'symbol') {
            const info = inspectSymbol(r, target)!
            expect(info.clones.length).toBeGreaterThanOrEqual(1)
        }
    })

    it('audits unified diffs with 4-tier weakened-test rules, suppressions, clone divergence, and co-change gaps', () => {
        const body = Array.from({ length: 14 }, (_, i) => `    acc += items[${i}] ? items[${i}] * ${i + 2} : 0`).join('\n')
        const r = graph({
            'src/lib/dupA.ts': `export function computeA(items: number[]) {\n    let acc = 0\n${body}\n    return acc\n}`,
            'src/lib/dupB.ts': `export function computeB(items: number[]) {\n    let acc = 0\n${body}\n    return acc\n}`,
            'src/lib/calc.ts': `export function keepFn(x: number) { return x + 1 }`,
            'src/lib/obsolete.ts': `export function oldFn(x: number) { return x }`,
        })
        r.git = {
            available: true,
            headSha: 'abc123',
            commitsAnalyzed: 20,
            commitsSkipped: 0,
            hotspots: new Map(),
            topHotspots: [],
            hiddenCoChanges: [{
                fileA: 'src/lib/calc.ts',
                fileB: 'src/lib/partner.ts',
                sharedRevisions: 8,
                revisionsA: 10,
                revisionsB: 10,
                degree: 0.8,
                strong: true,
            }],
        }

        const diffText = [
            // 1. High-confidence focus/skip addition
            'diff --git a/test/focus.test.ts b/test/focus.test.ts',
            '@@ -1,2 +1,2 @@',
            "-it('works', () => { expect(1).toBe(1) })",
            "+it.skip('works', () => { expect(1).toBe(1) })",
            // 2. High-confidence hollow test (expect stripped while keeping it())
            'diff --git a/test/hollow.test.ts b/test/hollow.test.ts',
            '@@ -1,3 +1,2 @@',
            " it('keeps shell', () => {",
            '-  expect(1).toBe(1)',
            ' })',
            // 3. Auto-exempt: parameterized refactor (it.each replaces 2 it()s)
            'diff --git a/test/param.test.ts b/test/param.test.ts',
            '@@ -1,2 +1,1 @@',
            "-it('a', () => expect(1).toBe(1))",
            "-it('b', () => expect(2).toBe(2))",
            "+it.each([1, 2])('case %i', n => expect(n).toBe(n))",
            // 4. Auto-exempt: co-deleted source file
            'diff --git a/src/lib/obsolete.ts b/src/lib/obsolete.ts',
            'deleted file mode 100644',
            '@@ -1,1 +0,0 @@',
            '-export function oldFn(x: number) { return x }',
            'diff --git a/test/obsolete.test.ts b/test/obsolete.test.ts',
            '@@ -1,3 +1,1 @@',
            "-import { oldFn } from '../src/lib/obsolete'",
            "-it('old', () => expect(oldFn(1)).toBe(1))",
            // 5. Advisory gray zone: imported calc.ts modified (0 deleted exports) while test drops case & expect
            'diff --git a/src/lib/calc.ts b/src/lib/calc.ts',
            '@@ -1,1 +1,3 @@',
            '+// @ts-ignore quick bypass',
            '+const x = (1 as any) + 1',
            '+const safeNote = "@ts-ignore inside string literal"',
            'diff --git a/test/calc.test.ts b/test/calc.test.ts',
            '@@ -1,2 +1,1 @@',
            "-it('edge', () => expect(keepFn(1)).toBe(2))",
            // 6. Diverged clone sibling: dupA.ts touched at line 5, dupB.ts untouched
            'diff --git a/src/lib/dupA.ts b/src/lib/dupA.ts',
            '@@ -5,1 +5,1 @@',
            '-    acc += items[2] ? items[2] * 4 : 0',
            '+    acc += items[2] ? items[2] * 5 : 0',
        ].join('\n')

        const parsed = parseUnifiedDiff(diffText)
        const testSources = new Map<string, string>([
            ['test/calc.test.ts', `import { keepFn } from '../src/lib/calc'\nit('base', () => expect(keepFn(0)).toBe(1))\n`],
            ['test/hollow.test.ts', `import { keepFn } from '../src/lib/calc'\n`],
            ['test/param.test.ts', `import { keepFn } from '../src/lib/calc'\n`],
        ])
        const audit = auditDiff(parsed, r, { base: 'HEAD', testSources })

        // Weakened tests 4-tier assertions
        const focus = audit.weakenedTests.find(w => w.file === 'test/focus.test.ts')
        expect(focus?.severity).toBe('high')
        expect(focus?.kind).toBe('focus-or-skip')

        const hollow = audit.weakenedTests.find(w => w.file === 'test/hollow.test.ts')
        expect(hollow?.severity).toBe('high')
        expect(hollow?.kind).toBe('hollow-assertions')

        const advisory = audit.weakenedTests.find(w => w.file === 'test/calc.test.ts')
        expect(advisory?.severity).toBe('advisory')
        expect(advisory?.modifiedImports).toEqual(['src/lib/calc.ts'])

        // Auto-exempt files must not appear in weakenedTests
        expect(audit.weakenedTests.some(w => w.file === 'test/param.test.ts')).toBe(false)
        expect(audit.weakenedTests.some(w => w.file === 'test/obsolete.test.ts')).toBe(false)
        expect(audit.exemptTestFiles).toContain('test/param.test.ts')
        expect(audit.exemptTestFiles).toContain('test/obsolete.test.ts')

        // Strictly factual wording guard: no prescriptive/judgmental words in diff findings
        const banned = /\b(should|must|bad|undo|revert|inline|only)\b/i
        for (const w of audit.weakenedTests) {
            expect(w.fact).not.toMatch(banned)
        }

        // Suppressions: catches @ts-ignore and `as any`, ignores string literal
        expect(audit.addedSuppressions.map(s => s.kind)).toEqual(['ts-ignore', 'as-any'])

        // Diverged clone sibling: dupA touched, dupB untouched
        expect(audit.divergedClones.length).toBe(1)
        expect(audit.divergedClones[0].touched[0].file).toBe('src/lib/dupA.ts')
        expect(audit.divergedClones[0].untouched[0].file).toBe('src/lib/dupB.ts')

        // Co-change gap: calc.ts modified while strong partner partner.ts untouched
        expect(audit.coChangeGaps.length).toBe(1)
        expect(audit.coChangeGaps[0].modifiedFile).toBe('src/lib/calc.ts')
        expect(audit.coChangeGaps[0].untouchedPartner).toBe('src/lib/partner.ts')
    })

    it('detects shallow directories while filtering catalog, family, and low-reuse directories', () => {
        const r = graph({
            // True shallow directory: 3 files, 6 exported symbols (0 hidden), each called by 2 external files
            'src/lib/shallow/a.ts': `export function a1(x: number) { return x }\nexport function a2(x: number, y: number) { return x + y }`,
            'src/lib/shallow/b.ts': `export function b1(x: number) { return x }\nexport function b2(x: number, y: number, z: number) { return x + y + z }`,
            'src/lib/shallow/c.ts': `export function c1() { return 1 }\nexport function c2(x: number) { return x * 2 }`,
            // Family directory: 3 platform files sharing identical export names (exempt by family filter)
            'electron/platform/darwin.ts': `export function openApp() { return 1 }\nexport function getShell() { return 'zsh' }`,
            'electron/platform/linux.ts': `export function openApp() { return 2 }\nexport function getShell() { return 'bash' }`,
            'electron/platform/win32.ts': `export function openApp() { return 3 }\nexport function getShell() { return 'pwsh' }`,
            // Low-reuse directory: 3 files, 6 exports, each called by only 1 external file (exempt by low-reuse filter)
            'src/lib/lowreuse/a.ts': `export function l1() { return 1 }\nexport function l2() { return 2 }`,
            'src/lib/lowreuse/b.ts': `export function l3() { return 3 }\nexport function l4() { return 4 }`,
            'src/lib/lowreuse/c.ts': `export function l5() { return 5 }\nexport function l6() { return 6 }`,
            // External callers
            'src/store/c1.ts': [
                `import { a1, a2 } from '../lib/shallow/a'`,
                `import { b1, b2 } from '../lib/shallow/b'`,
                `import { c1, c2 } from '../lib/shallow/c'`,
                `import { l1, l2 } from '../lib/lowreuse/a'`,
                `import { l3, l4 } from '../lib/lowreuse/b'`,
                `import { l5, l6 } from '../lib/lowreuse/c'`,
                `export function use1() { return a1(1) + a2(1, 2) + b1(1) + b2(1, 2, 3) + c1() + c2(2) + l1() + l2() + l3() + l4() + l5() + l6() }`,
            ].join('\n'),
            'src/store/c2.ts': [
                `import { a1, a2 } from '../lib/shallow/a'`,
                `import { b1, b2 } from '../lib/shallow/b'`,
                `import { c1, c2 } from '../lib/shallow/c'`,
                `export function use2() { return a1(2) + a2(2, 3) + b1(2) + b2(2, 3, 4) + c1() + c2(3) }`,
            ].join('\n'),
            'electron/domain/u1.ts': `import { openApp as d1, getShell as s1 } from '../platform/darwin'\nimport { openApp as d2, getShell as s2 } from '../platform/linux'\nimport { openApp as d3, getShell as s3 } from '../platform/win32'\nexport function run1() { return [d1(), s1(), d2(), s2(), d3(), s3()] }`,
            'electron/domain/u2.ts': `import { openApp as d1, getShell as s1 } from '../platform/darwin'\nimport { openApp as d2, getShell as s2 } from '../platform/linux'\nimport { openApp as d3, getShell as s3 } from '../platform/win32'\nexport function run2() { return [d1(), s1(), d2(), s2(), d3(), s3()] }`,
        })

        const shallow = detectShallowDirectories(r.graph)
        expect(shallow.map(s => s.dir)).toEqual(['src/lib/shallow'])
        expect(shallow[0].shown).toBe(6)
        expect(shallow[0].hidden).toBe(0)
        expect(shallow[0].interfaceRatio).toBe(1)
        expect(shallow[0].avgExternalCallers).toBe(2)
    })

    it('detects untested complex hotspots with CRAP risk and builds compact pre-edit file guards', () => {
        const branches = Array.from({ length: 12 }, (_, i) => `    if (n === ${i}) acc += ${i + 1}`).join('\n')
        const complexFn = `export function heavyLogic(n: number) {\n    let acc = 0\n${branches}\n    return acc\n}`
        const r = analyzeSources(
            new Map([
                ['electron/host/runner.ts', complexFn],
                ['src/features/Chat/View.tsx', complexFn],
            ]),
            undefined,
            new Map([
                ['src/features/Chat/View.tsx', { direct: ['test/chat.test.ts'], transitive: [] }],
            ]),
            undefined,
            SAMPLE_CONFIG,
        )

        const untested = detectUntestedHotspots(r.graph.functionComplexities, r.testImpact)
        expect(untested.map(u => u.file)).toEqual(['electron/host/runner.ts'])
        expect(untested[0].crap).toBe(computeCrapScore(untested[0].cyclomatic, 0))
        expect(untested[0].crap).toBeGreaterThan(100)

        // L3 symbol scalpel surfaces testReachability & CRAP
        const target = resolveTarget(r, 'electron/host/runner.ts::heavyLogic')!
        expect(target.kind).toBe('symbol')
        if (target.kind === 'symbol') {
            const info = inspectSymbol(r, target)!
            expect(info.testReachability).toBe('none')
            expect(info.crapScore).toBe(untested[0].crap)
        }

        // Pre-edit contract guard
        const hostGuard = buildFileGuard(r, 'electron/host/runner.ts')
        expect(hostGuard.forbiddenImports).toContain("external 'electron'")
        expect(hostGuard.untestedComplexCount).toBe(1)
        expect(hostGuard.verifyCmd).toBeNull()

        const chatGuard = buildFileGuard(r, 'src/features/Chat/View.tsx')
        expect(chatGuard.forbiddenImports).toContain('other sibling features (except Chat)')
        expect(chatGuard.verifyCmd).toBe('bunx vitest run test/chat.test.ts')

        // Rule aliases
        expect(normalizeRuleArg('shallow')).toBe('shallow')
        expect(normalizeRuleArg('deep-modules')).toBe('shallow')
        expect(normalizeRuleArg('untested')).toBe('untested')
        expect(normalizeRuleArg('crap')).toBe('untested')
        expect(normalizeRuleArg('diff')).toBe('diff')
        expect(normalizeRuleArg('audit')).toBe('diff')
    })

    it('produces identical graphs across uncached, cold-cache, warm-cache, and incremental-edit runs', () => {
        const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'filo-arch-cache-test-'))
        try {
            const sources = new Map<string, string>([
                ['src/lib/a.ts', `export function helperA(x: number) { return x > 0 ? x : -x }\nexport const shared = new Map<string, number>()`],
                ['src/lib/b.ts', `import { helperA, shared } from './a'\nexport function runB(k: string, v: number) { shared.set(k, helperA(v)); return shared.get(k) }\nexport function runC(k: string) { shared.delete(k) }`],
            ])
            const uncached = analyzeSources(sources)
            const cold = analyzeSources(sources, undefined, new Map(), { cacheRoot: tmpRoot })
            const warm = analyzeSources(sources, undefined, new Map(), { cacheRoot: tmpRoot })

            expect(fs.existsSync(parseCacheFilePath(tmpRoot))).toBe(true)
            expect(cold.summary).toEqual(uncached.summary)
            expect(warm.summary).toEqual(uncached.summary)
            expect(warm.baseline).toEqual(uncached.baseline)
            expect([...warm.graph.symbols.keys()].sort()).toEqual([...uncached.graph.symbols.keys()].sort())
            expect([...warm.graph.symAdj.get('src/lib/b.ts::runB') ?? []].sort()).toEqual(
                [...uncached.graph.symAdj.get('src/lib/b.ts::runB') ?? []].sort(),
            )

            // Mutate one file and confirm incremental cache invalidation updates only that file
            const mutated = new Map(sources)
            mutated.set('src/lib/a.ts', `export function helperA(x: number) { if (x > 10) return x * 2; return x }\nexport const shared = new Map<string, number>()`)
            const afterEdit = analyzeSources(mutated, undefined, new Map(), { cacheRoot: tmpRoot })
            const uncachedAfterEdit = analyzeSources(mutated)
            expect(afterEdit.baseline).toEqual(uncachedAfterEdit.baseline)
            expect(afterEdit.graph.functionComplexities).toEqual(uncachedAfterEdit.graph.functionComplexities)
        }
        finally {
            try {
                fs.rmSync(parseCacheFilePath(tmpRoot), { force: true })
            }
            catch {
                // ignore
            }
            fs.rmSync(tmpRoot, { recursive: true, force: true })
        }
    })

    it('detects all 6 low-signal test categories while respecting callback doubles, fake timers, and assertion helpers', () => {
        const testSrc = [
            `import { describe, expect, it, vi } from 'vitest'`,
            `function checkResult(v: number) { expect(v).toBe(42) }`,
            `async function until(pred: () => boolean) { if (!pred()) throw new Error('timeout') }`,
            `describe('suite', () => {`,
            `  it('zero assertions', () => { const x = 1 + 1; void x })`,
            `  it('weak smoke only', () => { expect(1).toBeDefined(); expect(() => {}).not.toThrow() })`,
            `  it('tautology', () => { const v = 1; expect(v).toBe(v) })`,
            `  it('mock call mirror on spy', () => {`,
            `    const s = vi.spyOn(console, 'log').mockImplementation(() => {})`,
            `    console.log('hi')`,
            `    expect(s).toHaveBeenCalledTimes(1)`,
            `  })`,
            `  it('callback double handed to SUT is valid', () => {`,
            `    const onSave = vi.fn()`,
            `    runWithCallback({ onSave })`,
            `    expect(onSave).toHaveBeenCalledWith('ok')`,
            `  })`,
            `  it('awaits real timer', async () => {`,
            `    await new Promise(r => setTimeout(r, 20))`,
            `    expect(1 + 1).toBe(2)`,
            `  })`,
            `  it('wall clock perf', () => {`,
            `    const t0 = performance.now()`,
            `    const elapsed = performance.now() - t0`,
            `    expect(elapsed).toBeLessThan(500)`,
            `  })`,
            `  it.each([[1, 2], [3, 4], [1, 2]])('dup row %i', (a, b) => { expect(a + b).toBeGreaterThan(0) })`,
            `  it('helper assertion is valid', async () => { checkResult(42); await until(() => true) })`,
            `  it('type test is valid', () => {`,
            `    // @ts-expect-error intentional type check`,
            `    const bad: number = 'x'`,
            `    void bad`,
            `  })`,
            `  it.skip('skipped is ignored', () => {})`,
            `})`,
        ].join('\n')

        const findings = analyzeTestFileLowSignal('test/sample.test.ts', testSrc)
        const byTitle = new Map(findings.map(f => [f.testTitle, f.category]))

        expect(byTitle.get('suite > zero assertions')).toBe('smoke')
        expect(byTitle.get('suite > weak smoke only')).toBe('smoke')
        expect(byTitle.get('suite > tautology')).toBe('tautology')
        expect(byTitle.get('suite > mock call mirror on spy')).toBe('mock-call-mirror')
        expect(byTitle.get('suite > awaits real timer')).toBe('real-timer-wait')
        expect(byTitle.get('suite > wall clock perf')).toBe('wall-clock-perf')
        expect(findings.some(f => f.category === 'duplicate-table-case' && f.evidence === 'row 3 repeats row 1')).toBe(true)

        // Anti-FP checks
        expect(byTitle.has('suite > callback double handed to SUT is valid')).toBe(false)
        expect(byTitle.has('suite > helper assertion is valid')).toBe(false)
        expect(byTitle.has('suite > type test is valid')).toBe(false)
        expect(byTitle.has('suite > skipped is ignored')).toBe(false)

        // Fake timers exempt real-timer-wait and wall-clock-perf
        const fakeTimerSrc = [
            `import { expect, it, vi } from 'vitest'`,
            `vi.useFakeTimers()`,
            `it('with fake timers', async () => {`,
            `  const t0 = Date.now()`,
            `  await sleep(10)`,
            `  expect(Date.now() - t0).toBeLessThan(100)`,
            `})`,
        ].join('\n')
        expect(analyzeTestFileLowSignal('test/fake.test.ts', fakeTimerSrc)).toEqual([])
    })

    it('detects React prop drilling, thin wrappers, unused props, and unrendered components with abstain guards', () => {
        const r = graph({
            'src/components/Leaf.tsx': [
                `export function Leaf({ theme, unusedFlag }: { theme: string, unusedFlag?: boolean }) {`,
                `  return <div>{theme}{unusedFlag ? '!' : ''}</div>`,
                `}`,
            ].join('\n'),
            'src/components/Mid2.tsx': [
                `import { Leaf } from './Leaf'`,
                `export function Mid2({ theme }: { theme: string }) {`,
                `  return <Leaf theme={theme} />`,
                `}`,
            ].join('\n'),
            'src/components/Mid1.tsx': [
                `import { Mid2 } from './Mid2'`,
                `function ThinBox(props: { theme: string }) { return <Mid2 {...props} /> }`,
                `function DeadLocal() { return <span /> }`,
                `export function Mid1({ theme }: { theme: string }) {`,
                `  return <Mid2 theme={theme} />`,
                `}`,
                `export function UseThin({ theme }: { theme: string }) { return <ThinBox theme={theme} /> }`,
            ].join('\n'),
            // Spread caller abstains unused-prop on SpreadTarget
            'src/components/SpreadTarget.tsx': [
                `export function SpreadTarget({ a, b }: { a: number, b?: number }) { return <div>{a}{b}</div> }`,
                `export function Caller(p: { a: number }) { return <SpreadTarget {...p} /> }`,
            ].join('\n'),
        })

        expect(r.reactHealth.propDrilling.length).toBe(1)
        expect(r.reactHealth.propDrilling[0].propName).toBe('theme')
        expect(r.reactHealth.propDrilling[0].hops.map(h => h.component)).toEqual(['Mid1', 'Mid2', 'Leaf'])

        expect(r.reactHealth.thinWrappers.map(w => `${w.component}->${w.targetComponent}`)).toEqual(['ThinBox->Mid2'])
        expect(r.reactHealth.unusedProps.map(u => `${u.component}.${u.propName}`)).toEqual(['Leaf.unusedFlag'])
        expect(r.reactHealth.unrenderedComponents.map(u => u.component)).toEqual(['DeadLocal'])
    })

    it('detects closed-world constant parameters and test-only exports with abstain guards', () => {
        const r = graph({
            'src/lib/util.ts': [
                `export function formatVal(x: number, strict: boolean) { return strict ? String(x) : '' }`,
                `export function escapedFn(x: number, flag: boolean) { return flag ? x : 0 }`,
                `export function onlyForTests(x: number) { return x * 2 }`,
                `export const refList = [escapedFn]`,
                `export function callInternal() { return escapedFn(1, true) + escapedFn(2, true) }`,
            ].join('\n'),
            'src/store/use.ts': [
                `import { formatVal } from '../lib/util'`,
                `export function a() { return formatVal(1, true) }`,
                `export function b() { return formatVal(2, true) }`,
            ].join('\n'),
        })

        // formatVal always receives `true` for `strict`; escapedFn abstains because it escapes as a value in refList
        expect(r.apiHygiene.constantParams.map(c => `${c.fnName}.${c.paramName}=${c.constantValue}`)).toEqual([
            'formatVal.strict=true',
        ])

        const testOnly = detectTestOnlyExports(r.graph, {
            bySymId: new Map([
                ['src/lib/util.ts::onlyForTests', new Set(['test/util.test.ts'])],
                ['src/lib/util.ts::formatVal', new Set(['test/util.test.ts'])],
            ]),
            starByFile: new Map(),
        })
        expect(testOnly.map(t => `${t.file}::${t.symbol}`)).toEqual(['src/lib/util.ts::onlyForTests'])
    })

    it('traces import paths, npm dependency usage, and diff cleared-complexity + introduced low-signal tests', () => {
        const r = graph({
            'src/lib/leaf.ts': `import { z } from 'zod'\nexport const schema = z.string()\nexport function leaf() { return 1 }`,
            'src/store/mid.ts': `import { leaf } from '../lib/leaf'\nexport function mid() { return leaf() }`,
            'src/features/Chat/View.tsx': `import { mid } from '../../store/mid'\nexport function View() { return mid() }`,
            'src/lib/isolated.ts': `export const alone = 1`,
        })

        const p = traceImportPath(r.graph, 'src/features/Chat/View.tsx', 'src/lib/leaf.ts')
        expect(p.reachable).toBe(true)
        expect(p.runtimeOnlyReachable).toBe(true)
        expect(p.hops.map(h => `${h.from}->${h.to}`)).toEqual([
            'src/features/Chat/View.tsx->src/store/mid.ts',
            'src/store/mid.ts->src/lib/leaf.ts',
        ])
        expect(traceImportPath(r.graph, 'src/features/Chat/View.tsx', 'src/lib/isolated.ts').reachable).toBe(false)

        const dep = traceDependencyUsage(
            new Map([['src/lib/leaf.ts', `import { z } from 'zod'\nimport type { ZodType } from 'zod'\nexport const s = z.string()`]]),
            'zod',
        )
        expect(dep.fileCount).toBe(1)
        expect(dep.siteCount).toBe(2)
        expect(dep.symbolCounts.map(s => s.name)).toContain('z')

        // Cleared complexity & introduced low-signal test in diffAudit
        const hotBody = Array.from({ length: 18 }, (_, i) => `    if (n > ${i}) { if (n % ${i + 2} === 0) acc += ${i} }`).join('\n')
        const baseHotSrc = `export function orchestrate(n: number) {\n    let acc = 0\n${hotBody}\n    return acc\n}`
        const splitCurSrc = [
            `function partA(n: number, a: number, b: number, c: number) {`,
            `    let acc = a + b + c`,
            hotBody,
            `    return acc`,
            `}`,
            `export function orchestrate(n: number) {`,
            `    if (n > 0) return partA(n, 1, 2, 3)`,
            `    return 0`,
            `}`,
        ].join('\n')
        const rSplit = graph({ 'src/lib/orch.ts': splitCurSrc })
        const diff = parseUnifiedDiff([
            'diff --git a/src/lib/orch.ts b/src/lib/orch.ts',
            '@@ -1,2 +1,9 @@',
            '+export function orchestrate(n: number) { return 0 }',
            'diff --git a/test/new.test.ts b/test/new.test.ts',
            'new file mode 100644',
            '@@ -0,0 +1,2 @@',
            "+import { expect, it } from 'vitest'",
            "+it('empty', () => { expect(true).toBe(true) })",
        ].join('\n'))

        const audit = auditDiff(diff, rSplit, {
            base: 'HEAD',
            baseSources: new Map([['src/lib/orch.ts', baseHotSrc]]),
            testSources: new Map([['test/new.test.ts', `import { expect, it } from 'vitest'\nit('empty', () => { expect(true).toBe(true) })`]]),
        })

        expect(audit.clearedComplexity.length).toBe(1)
        expect(audit.clearedComplexity[0].prevCognitive).toBeGreaterThan(COGNITIVE_LIMIT)
        expect(audit.clearedComplexity[0].curCognitive).toBeLessThanOrEqual(COGNITIVE_LIMIT)
        expect(audit.clearedComplexity[0].curExpanded).toBeGreaterThan(COGNITIVE_LIMIT)
        // Strictly factual wording guard
        const banned = /\b(should|must|bad|undo|revert|inline|only)\b/i
        expect(audit.clearedComplexity[0].fact).not.toMatch(banned)

        expect(audit.introducedLowSignalTests.some(f => f.category === 'tautology')).toBe(true)

        // Rule aliases
        expect(normalizeRuleArg('low-signal-tests')).toBe('lowSignalTests')
        expect(normalizeRuleArg('weak-tests')).toBe('lowSignalTests')
        expect(normalizeRuleArg('react-arch')).toBe('reactArch')
        expect(normalizeRuleArg('prop-drilling')).toBe('reactArch')
        expect(normalizeRuleArg('api-hygiene')).toBe('apiHygiene')
        expect(normalizeRuleArg('test-only-export')).toBe('apiHygiene')
        expect(normalizeRuleArg('test-portability')).toBe('testPortability')
        expect(normalizeRuleArg('seed-tests')).toBe('testPortability')
        expect(normalizeRuleArg('kill-signals')).toBe('killSignals')
        expect(normalizeRuleArg('entropy')).toBe('killSignals')
    })
})

describe('death-iteration engine', () => {
    it('classifies portable black-box seed tests vs mixed and white-box coupled tests', () => {
        const prodFiles = [
            'electron/gateway/server.ts',
            'electron/gateway/policy.ts',
            'electron/gateway/internal.ts',
        ]
        const testSources = new Map<string, string>([
            [
                'electron/gateway/server.test.ts',
                [
                    `import { expect, it, vi } from 'vitest'`,
                    `import { createGateway } from './server'`,
                    `vi.mock('electron', () => ({ app: {} }))`,
                    `it('handles requests', () => { expect(createGateway()).toBeTruthy() })`,
                ].join('\n'),
            ],
            [
                'electron/gateway/mixed.test.ts',
                [
                    `import { expect, it, vi } from 'vitest'`,
                    `import { createGateway } from './server'`,
                    `vi.mock('./policy', () => ({ pick: () => 1 }))`,
                    `it('uses policy', () => { expect(createGateway()).toBe(1) })`,
                ].join('\n'),
            ],
            [
                'electron/gateway/whitebox.test.ts',
                [
                    `import { expect, it, vi } from 'vitest'`,
                    `import { secretHelper, secretConst } from './internal'`,
                    `vi.mock('./server', () => ({}))`,
                    `vi.mock('./policy', () => ({}))`,
                    `it('probes internals', () => { expect(secretHelper(secretConst)).toBe(2) })`,
                ].join('\n'),
            ],
        ])
        const testOnlyExports = [
            { file: 'electron/gateway/internal.ts', symbol: 'secretHelper', kind: 'fn', line: 1, testFiles: ['electron/gateway/whitebox.test.ts'] },
            { file: 'electron/gateway/internal.ts', symbol: 'secretConst', kind: 'const', line: 2, testFiles: ['electron/gateway/whitebox.test.ts'] },
        ]
        const port = analyzeTestPortabilitySources(testSources, prodFiles, testOnlyExports, EMPTY_LOW_SIGNAL_REPORT)
        const byFile = new Map(port.entries.map(e => [e.file, e]))

        expect(byFile.get('electron/gateway/server.test.ts')?.classification).toBe('seed')
        expect(byFile.get('electron/gateway/server.test.ts')?.mockedExternalModules).toEqual(['electron'])
        expect(byFile.get('electron/gateway/server.test.ts')?.mockedProdModules).toEqual([])

        expect(byFile.get('electron/gateway/mixed.test.ts')?.classification).toBe('mixed')
        expect(byFile.get('electron/gateway/mixed.test.ts')?.mockedProdModules).toEqual(['electron/gateway/policy.ts'])

        expect(byFile.get('electron/gateway/whitebox.test.ts')?.classification).toBe('white-box')
        expect(byFile.get('electron/gateway/whitebox.test.ts')?.testOnlyExportsUsed).toEqual([
            'electron/gateway/internal.ts::secretConst',
            'electron/gateway/internal.ts::secretHelper',
        ])
        expect(port.seedCount).toBe(1)
        expect(port.mixedCount).toBe(1)
        expect(port.whiteBoxCount).toBe(1)
    })

    it('distills external contract signatures without bodies, captures side effects, and separates seed vs white-box tests', () => {
        const files: Record<string, string> = {
            'electron/gateway/api.ts': [
                `import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'`,
                `import { spawn } from 'node:child_process'`,
                `import { ipcMain } from 'electron'`,
                `import { internalHelper } from './internal'`,
                `export interface RouteSpec { id: string; url: string }`,
                `export function startRoute(spec: RouteSpec): number {`,
                `    const SECRET_BODY_TOKEN = 'MUST_NOT_LEAK_INTO_SIGNATURE'`,
                `    fs.writeFileSync('routes.json', SECRET_BODY_TOKEN)`,
                `    spawn('node', ['-v'])`,
                `    ipcMain.handle('routes:start', () => internalHelper(spec.id))`,
                `    return 1`,
                `}`,
                `export function testOnlyInternal(x: number): number { return x + 1 }`,
            ].join('\n'),
            'electron/gateway/internal.ts': `export function internalHelper(id: string): string { return id }`,
            'electron/routes.ts': `import { startRoute, type RouteSpec } from './gateway/api'\nexport function boot(s: RouteSpec) { return startRoute(s) }`,
        }
        const report = graph(files)
        report.apiHygiene.testOnlyExports = [
            { file: 'electron/gateway/api.ts', symbol: 'testOnlyInternal', kind: 'fn', line: 13, testFiles: ['electron/gateway/wb.test.ts'] },
        ]
        report.testImpact.set('electron/gateway/api.ts', {
            direct: ['electron/gateway/seed.test.ts', 'electron/gateway/wb.test.ts'],
            transitive: [],
        })
        const port = analyzeTestPortabilitySources(
            new Map([
                ['electron/gateway/seed.test.ts', `import { it, expect } from 'vitest'\nimport { startRoute } from './api'\nit('works', () => { expect(startRoute({ id: '1', url: 'x' })).toBe(1) })`],
                ['electron/gateway/wb.test.ts', `import { it, expect, vi } from 'vitest'\nimport { testOnlyInternal } from './api'\nvi.mock('./internal', () => ({}))\nit('helper', () => { expect(testOnlyInternal(1)).toBe(2) })`],
            ]),
            report.graph.files,
            report.apiHygiene.testOnlyExports,
            EMPTY_LOW_SIGNAL_REPORT,
        )

        const scope = resolveScope(report, 'electron/gateway')!
        const pkg = distillModule(REPO, report, scope, port, {
            sources: new Map(Object.entries(files)),
            includeGitLog: false,
        })

        // Bodies stripped, only external callers' symbols in externalContracts
        expect(pkg.externalContracts.map(c => c.symbol).sort()).toEqual(['RouteSpec', 'startRoute'])
        const startSig = pkg.externalContracts.find(c => c.symbol === 'startRoute')!.signature
        expect(startSig).toContain('function startRoute(spec: RouteSpec): number')
        expect(startSig).not.toContain('MUST_NOT_LEAK_INTO_SIGNATURE')
        expect(pkg.internalOnlyExportCount).toBe(1)
        expect(pkg.testOnlyExportCount).toBe(1)

        // Side-effect anchors detected accurately
        expect(pkg.sideEffects.some(s => s.kind === 'fs' && s.detail === 'routes.json')).toBe(true)
        expect(pkg.sideEffects.some(s => s.kind === 'process' && s.api === 'spawn')).toBe(true)
        expect(pkg.sideEffects.some(s => s.kind === 'ipc' && s.detail === 'routes:start')).toBe(true)

        // Seed vs white-box separation and exact command
        expect(pkg.seedTests.map(t => t.file)).toEqual(['electron/gateway/seed.test.ts'])
        expect(pkg.whiteBoxTests.map(t => t.file)).toEqual(['electron/gateway/wb.test.ts'])
        expect(pkg.seedTestCommand).toBe('bunx vitest run electron/gateway/seed.test.ts')

        // Direct helpers sanity
        const sigs = extractExportSignaturesFromSource('electron/gateway/api.ts', files['electron/gateway/api.ts'])
        expect(sigs.get('RouteSpec')?.kind).toBe('interface')
        const se = extractSideEffectsFromSource('a.ts', `localStorage.setItem('k', 'v'); fetch('https://x.test')`)
        expect(se.map(s => s.kind).sort()).toEqual(['network', 'storage'])
    })

    it('detects subsystem kill signals and evaluates side-by-side v1 vs v2 promotion gate', () => {
        const hotBody = Array.from({ length: 18 }, (_, i) => `    if (n > ${i}) { if (n % ${i + 2} === 0) acc += ${i} }`).join('\n')
        const files: Record<string, string> = {
            // v1 directory: thick, cyclic, hot cognitive complexity
            'electron/v1mod/a.ts': `import { b } from './b'\nexport function runMod(n: number): number {\n    let acc = b(n)\n${hotBody}\n    return acc\n}\nexport function helperExtra(x: number) { return x }`,
            'electron/v1mod/b.ts': `import { runMod } from './a'\nexport function b(n: number): number { return n > 100 ? runMod(0) : n }`,
            'electron/v1mod/c.ts': `import { b } from './b'\nexport function c(n: number): number { return b(n) + 1 }`,
            // External caller of v1mod
            'electron/main.ts': `import { runMod } from './v1mod/a'\nexport const out = runMod(1)`,
            // Isolated v2 directory: thinner, zero cycles, low complexity, preserves `runMod`
            'electron/v2mod/index.ts': `export function runMod(n: number): number { return n > 100 ? 0 : n }`,
            // Broken v2 directory: missing external contract `runMod`
            'electron/v2broken/index.ts': `export function renamedMod(n: number): number { return n }`,
        }
        const report = graph(files)
        const port = analyzeTestPortabilitySources(new Map(), report.graph.files, [], EMPTY_LOW_SIGNAL_REPORT)

        // Kill signal for v1mod should trigger (debt + cycles, no seed tests -> needs-seed-tests)
        const signals = detectKillSignals(report, port)
        const v1Sig = signals.find(s => s.module === 'electron/v1mod')
        expect(v1Sig).toBeDefined()
        expect(v1Sig?.readiness).toBe('needs-seed-tests')

        // Side-by-side comparison: v1mod -> v2mod should PROMOTE
        const promoteCmp = compareSideBySideGenerations(
            REPO,
            report,
            'electron/v1mod',
            'electron/v2mod',
            port,
            { sources: new Map(Object.entries(files)) },
        )
        expect(promoteCmp.verdict).toBe('PROMOTE')
        expect(promoteCmp.blockers).toEqual([])
        expect(promoteCmp.missingExternalContracts).toEqual([])
        expect(promoteCmp.v2.totalDebt).toBe(0)
        expect(promoteCmp.v2.lines).toBeLessThan(promoteCmp.v1.lines)

        // Side-by-side comparison: v1mod -> v2broken should HOLD due to missing external contract `runMod`
        const holdCmp = compareSideBySideGenerations(
            REPO,
            report,
            'electron/v1mod',
            'electron/v2broken',
            port,
            { sources: new Map(Object.entries(files)) },
        )
        expect(holdCmp.verdict).toBe('HOLD')
        expect(holdCmp.missingExternalContracts).toEqual(['runMod'])
        expect(holdCmp.blockers.some(b => b.includes('runMod'))).toBe(true)
    })

    it('generates high-signal AST mutants with line filtering, skips logs/types/string-concat/!!, and samples fairly', () => {
        const src = [
            `type Flag = boolean`,
            `export function check(n: number, ok: boolean, label: string): boolean {`,
            `    console.log('n=' + n, n > 0)`,
            `    const msg = 'count:' + n`,
            `    const coerced = !!label`,
            `    if (n >= 3 && !ok) {`,
            `        return false`,
            `    }`,
            `    const score = n + 1`,
            `    return score === 5 ? true : coerced`,
            `}`,
        ].join('\n')

        const all = generateMutantsForSource('src/lib/check.ts', src)
        // Must skip console.log line (line 3), string concat (line 4), and `!!` double negation (line 5)
        expect(all.some(m => m.line === 3)).toBe(false)
        expect(all.some(m => m.line === 4 && m.operator === 'arithmetic')).toBe(false)
        expect(all.some(m => m.line === 5 && m.operator === 'boolean')).toBe(false)

        // Must generate boundary, logical, boolean, branch, arithmetic, equality on real logic lines
        expect(all.some(m => m.line === 6 && m.operator === 'boundary' && m.original === '>=' && m.replacement === '>')).toBe(true)
        expect(all.some(m => m.line === 6 && m.operator === 'logical' && m.original === '&&' && m.replacement === '||')).toBe(true)
        expect(all.some(m => m.line === 6 && m.operator === 'boolean' && m.original === '!ok')).toBe(true)
        expect(all.some(m => m.line === 6 && m.operator === 'branch' && m.replacement === 'true')).toBe(true)
        expect(all.some(m => m.line === 6 && m.operator === 'branch' && m.replacement === 'false')).toBe(true)
        expect(all.some(m => m.line === 7 && m.operator === 'boolean' && m.original === 'false' && m.replacement === 'true')).toBe(true)
        expect(all.some(m => m.line === 9 && m.operator === 'arithmetic' && m.original === '+' && m.replacement === '-')).toBe(true)
        expect(all.some(m => m.line === 10 && m.operator === 'equality' && m.original === '===' && m.replacement === '!==')).toBe(true)

        // Byte-span replacement produces exact mutated code
        const boundaryMut = all.find(m => m.line === 6 && m.operator === 'boundary')!
        const mutated = applyMutantToSource(src, boundaryMut)
        expect(mutated).toContain('if (n > 3 && !ok)')

        // Allowed-lines filter restricts mutants strictly to diff lines
        const line6Only = generateMutantsForSource('src/lib/check.ts', src, new Set([6]))
        expect(line6Only.length).toBeGreaterThan(0)
        expect(line6Only.every(m => m.line === 6)).toBe(true)

        // Budget sampling stratifies round-robin across files
        const other = generateMutantsForSource('src/lib/other.ts', `export const f = (a: number) => a === 1 && a > 0`)
        const sampled = selectMutantsWithBudget([...all, ...other], 4)
        expect(sampled.length).toBe(4)
        expect(new Set(sampled.map(m => m.file)).size).toBe(2)
    })
})

describe('standalone zero-config & tsconfig auto-discovery', () => {
    it('auto-detects roots, reads tsconfig.json paths, and runs zero-config on arbitrary TS repos', async () => {
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-zeroconf-'))
        try {
            fs.mkdirSync(path.join(tmp, 'src/core'), { recursive: true })
            fs.mkdirSync(path.join(tmp, 'src/api'), { recursive: true })
            fs.mkdirSync(path.join(tmp, 'packages/utils/src'), { recursive: true })
            fs.mkdirSync(path.join(tmp, 'tests'), { recursive: true })

            fs.writeFileSync(path.join(tmp, 'tsconfig.json'), JSON.stringify({
                compilerOptions: {
                    paths: {
                        '@/*': ['./src/*'],
                        '@utils': ['./packages/utils/src/index.ts'],
                    },
                },
            }))
            fs.writeFileSync(path.join(tmp, 'packages/utils/src/index.ts'), `export const add = (a: number, b: number) => a + b\n`)
            fs.writeFileSync(path.join(tmp, 'src/core/calc.ts'), `import { add } from '@utils'\nexport const total = (x: number) => add(x, 1)\n`)
            fs.writeFileSync(path.join(tmp, 'src/api/handler.ts'), `import { total } from '@/core/calc'\nexport const handle = (n: number) => total(n)\n`)
            fs.writeFileSync(path.join(tmp, 'tests/handler.test.ts'), `import { expect, it } from 'vitest'\nimport { handle } from '@/api/handler'\nit('works', () => { expect(handle(2)).toBe(3) })\n`)

            expect(detectSourceRoots(tmp)).toEqual(['src', 'packages/utils/src'])
            expect(readTsconfigAliases(tmp)).toEqual({
                '@/': 'src/',
                '@utils': 'packages/utils/src/index.ts',
            })
            expect(defaultClassifyFile('packages/utils/src/index.ts')).toMatchObject({ module: 'pkg:utils', layer: 0 })
            expect(defaultClassifyFile('src/core/calc.ts')).toMatchObject({ module: 'src/core', layer: 0 })

            const cfg = await loadConfig(tmp)
            const report = analyzeRepo(tmp, { includeDead: false, useCache: false, config: cfg })
            expect(report.fileCount).toBe(3)
            expect(report.summary.boundaryViolation).toBe(0)
            expect(report.summary.layerViolation).toBe(0)
            // Aliases resolved both @utils and @/core/calc edges
            expect(report.graph.fileEdges.some(e => e.from === 'src/core/calc.ts' && e.to === 'packages/utils/src/index.ts')).toBe(true)
            expect(report.graph.fileEdges.some(e => e.from === 'src/api/handler.ts' && e.to === 'src/core/calc.ts')).toBe(true)
            // Test impact resolved through @/ alias from tests/
            expect(report.testImpact.get('src/api/handler.ts')?.direct).toEqual(['tests/handler.test.ts'])
            expect(report.testImpact.get('src/core/calc.ts')?.transitive).toEqual(['tests/handler.test.ts'])
        }
        finally {
            fs.rmSync(tmp, { recursive: true, force: true })
        }
    })
})

describe('first-class React Function–State graph', () => {
    it('distinguishes cohesive multi-hook components (LCOM4=1) from multi-domain god components (LCOM4>=3)', () => {
        const cohesiveScroller = `
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
export function CohesiveList({ items }: { items: string[] }) {
    const scrollRef = useRef<HTMLDivElement>(null)
    const anchorRef = useRef(0)
    const wasLoadedRef = useRef(false)
    const [showJump, setShowJump] = useState(false)
    const [pinned, setPinned] = useState(true)
    const [flash, setFlash] = useState(0)
    const controller = useMemo(() => ({
        jump: () => { setShowJump(false); setPinned(true) },
        el: () => scrollRef.current,
    }), [])
    useLayoutEffect(() => {
        anchorRef.current = items.length
        wasLoadedRef.current = true
        controller.jump()
    }, [items.length, controller])
    useEffect(() => {
        if (!pinned) setFlash(f => f + 1)
    }, [pinned])
    return <div ref={scrollRef}>{showJump && flash}</div>
}
`
        const splitSidebar = `
import { useEffect, useRef, useState } from 'react'
export function FatSidebar({ active, viewActive }: { active: string, viewActive: boolean }) {
    const listRef = useRef<HTMLDivElement>(null)
    // Cluster 1: tree expansion
    const [expanded, setExpanded] = useState<string[]>([])
    const prevActiveRef = useRef(active)
    useEffect(() => {
        if (active !== prevActiveRef.current) {
            prevActiveRef.current = active
            setExpanded(s => [...s, active])
        }
    }, [active])
    // Cluster 2: drag reorder
    const [drag, setDrag] = useState<string | null>(null)
    const cleanupDragRef = useRef<(() => void) | null>(null)
    const onPointerDownRow = (id: string) => {
        cleanupDragRef.current?.()
        setDrag(id)
        const rect = listRef.current?.getBoundingClientRect()
        if (rect) cleanupDragRef.current = () => setDrag(null)
    }
    // Cluster 3: marquee multi-select
    const [selected, setSelected] = useState<string[]>([])
    const [marquee, setMarquee] = useState<number | null>(null)
    const cleanupMarqueeRef = useRef<(() => void) | null>(null)
    const onMarqueeStart = (y: number) => {
        cleanupMarqueeRef.current?.()
        setMarquee(y)
        setSelected(['a'])
        const el = listRef.current
        if (el) cleanupMarqueeRef.current = () => setMarquee(null)
    }
    // Shared cleanup-only coordination must NOT glue drag + marquee together
    useEffect(() => () => {
        cleanupDragRef.current?.()
        cleanupMarqueeRef.current?.()
    }, [])
    useEffect(() => {
        if (!viewActive) {
            cleanupDragRef.current?.()
            cleanupMarqueeRef.current?.()
        }
    }, [viewActive])
    return <div ref={listRef} onClick={() => onPointerDownRow('a')} onMouseDown={() => onMarqueeStart(1)}>{expanded.length}{drag}{selected.length}{marquee}</div>
}
`
        const report = analyzeSources(new Map([
            ['src/features/Thread/CohesiveList.tsx', cohesiveScroller],
            ['src/features/Sidebar/FatSidebar.tsx', splitSidebar],
        ]))

        const cohesiveAnatomy = report.reactGraph.anatomies.find(a => a.name === 'CohesiveList')
        expect(cohesiveAnatomy?.lcom4).toBe(1)

        expect(report.reactGraph.componentSplits).toHaveLength(1)
        const split = report.reactGraph.componentSplits[0]
        expect(split.component).toBe('FatSidebar')
        expect(split.lcom4).toBe(3)
        expect(report.summary.reactComponentSplit).toBe(1)
    })

    it('detects effect feedback cycles and local-state derived effects while abstaining on prop-sync and I/O effects', () => {
        const src = `
import { useEffect, useState } from 'react'
export function PingPong({ externalName }: { externalName: string }) {
    const [a, setA] = useState(0)
    const [b, setB] = useState(0)
    const [doubled, setDoubled] = useState(0)
    const [draft, setDraft] = useState(externalName)
    const [loaded, setLoaded] = useState('')
    // Cycle: E1 writes b on [a], E2 writes a on [b]
    useEffect(() => { if (a > 0) setB(a + 1) }, [a])
    useEffect(() => { if (b > 0) setA(b - 1) }, [b])
    // Derived-State-in-Effect: pure local state a -> doubled
    useEffect(() => { setDoubled(a * 2) }, [a])
    // Legitimate prop -> draft sync: should NOT be flagged as derivedStateEffect
    useEffect(() => { setDraft(externalName) }, [externalName])
    // External I/O effect: should NOT be flagged as derivedStateEffect
    useEffect(() => {
        fetch('/api/' + a).then(r => r.text()).then(setLoaded)
    }, [a])
    return <div>{a}{b}{doubled}{draft}{loaded}</div>
}
`
        const report = analyzeSources(new Map([['src/features/Demo/PingPong.tsx', src]]))
        expect(report.reactGraph.effectCycles).toHaveLength(1)
        expect(report.reactGraph.effectCycles[0].states).toEqual(['a', 'b'])
        expect(report.summary.reactEffectCycle).toBe(1)

        // Derived-state effects catch local->local effects without flagging prop-sync or fetch
        expect(report.reactGraph.derivedStateEffects.some(d => d.writtenStates.includes('doubled'))).toBe(true)
        expect(report.reactGraph.derivedStateEffects.some(d => d.writtenStates.includes('draft'))).toBe(false)
        expect(report.reactGraph.derivedStateEffects.some(d => d.writtenStates.includes('loaded'))).toBe(false)
    })

    it('detects component multi-writer state and selector-less wide store subscriptions and ratchets them', () => {
        const storeHook = `
export function useMyStore<T>(sel?: (s: { a: number, b: number }) => T): any {
    const state = { a: 1, b: 2 }
    return sel ? sel(state) : state
}
`
        const good1 = `import { useMyStore } from '../../store/my'\nexport function A() { const a = useMyStore(s => s.a); return <div>{a}</div> }`
        const good2 = `import { useMyStore } from '../../store/my'\nexport function B() { const b = useMyStore(s => s.b); return <div>{b}</div> }`
        const good3 = `import { useMyStore } from '../../store/my'\nconst pickA = (s: { a: number }) => s.a\nexport function C() { const a = useMyStore(s => s.a); const a2 = useMyStore(pickA); return <div>{a}{a2}</div> }`
        const bad = `
import { useState } from 'react'
import { useMyStore } from '../../store/my'
export function BadComp() {
    const whole = useMyStore()
    const [val, setVal] = useState(0)
    const h1 = () => setVal(1)
    const h2 = () => setVal(2)
    const h3 = () => setVal(3)
    const h4 = () => setVal(4)
    return (
        <div>
            <button onClick={h1} />
            <button onClick={h2} />
            <button onClick={h3} />
            <button onClick={h4} />
            <button onClick={() => setVal(5)} />
            <button onClick={() => setVal(6)} />
            {whole.a}{val}
        </div>
    )
}
`
        const report = analyzeSources(new Map([
            ['src/store/my.ts', storeHook],
            ['src/features/X/A.tsx', good1],
            ['src/features/X/B.tsx', good2],
            ['src/features/X/C.tsx', good3],
            ['src/features/X/Bad.tsx', bad],
        ]))

        expect(report.reactGraph.wideSubscriptions).toHaveLength(1)
        expect(report.reactGraph.wideSubscriptions[0]).toMatchObject({ component: 'BadComp', hookName: 'useMyStore' })
        expect(report.reactGraph.stateMultiWriters).toHaveLength(1)
        expect(report.reactGraph.stateMultiWriters[0]).toMatchObject({ component: 'BadComp', state: 'val', writerCount: 6 })
        expect(report.summary.reactWideSubscription).toBe(1)
        expect(report.summary.reactStateMultiWriter).toBe(1)

        // Ratchet catches regression when a new wide subscription appears
        const cleanReport = analyzeSources(new Map([
            ['src/store/my.ts', storeHook],
            ['src/features/X/A.tsx', good1],
            ['src/features/X/B.tsx', good2],
            ['src/features/X/C.tsx', good3],
        ]))
        const cmp = compareBaselines(cleanReport.baseline, report.baseline)
        expect(cmp.regressions.some(r => r.includes('reactWideSubscription'))).toBe(true)
        expect(cmp.regressions.some(r => r.includes('reactStateMultiWriter'))).toBe(true)
        expect(normalizeRuleArg('react-graph')).toBe('reactGraph')
    })

    it('ignores multi-line template string interiors when counting clone logical lines', () => {
        const tmplBlock = Array.from({ length: 25 }, (_, i) => `line ${i} of embedded fixture text`).join('\n')
        const src = `
export const fixtures = [
    {
        id: 'one',
        a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8,
        body: \`${tmplBlock}\`,
    },
    {
        id: 'two',
        a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8,
        body: \`${tmplBlock}\`,
    },
]
`
        const report = analyzeSources(new Map([['src/lib/fixtures.ts', src]]))
        expect(report.dupes.groups).toHaveLength(0)
    })
})

describe('Frontend Grandmaster diagnostics (React Fiber, Store Semantics, Browser Pipeline & Bundles)', () => {
    it('catches render/reconciliation bugs while respecting React idioms and static-element abstains', () => {
        const children = `
import { useState } from 'react'
export function StatefulRow({ label }: { label: string }) {
    const [open, setOpen] = useState(false)
    return <div onClick={() => setOpen(!open)}>{label}</div>
}
export function StaticBadge({ label }: { label: string }) {
    return <span>{label}</span>
}
`
        const parent = `
import { useState } from 'react'
import { StatefulRow, StaticBadge } from './Children'

export function BadParent({ items, open }: { items: { id: string, label: string }[], open: boolean }) {
    const [count, setCount] = useState(0)
    const [list, setList] = useState<string[]>([])
    const [adj, setAdj] = useState(0)

    // Guarded render-time state adjustment (official React pattern -> MUST abstain)
    if (!open && adj !== 0) setAdj(0)

    // Unguarded render-time setState (guaranteed infinite loop -> MUST flag)
    setCount(1)

    // Nested component defined inside render -> MUST flag
    function InlineHeader() {
        return <header>{count}</header>
    }

    const addBad = () => {
        list.push('x')
    }
    const safeShadow = (list: string[]) => {
        list.push('y')
    }

    return (
        <div>
            <InlineHeader />
            <button onClick={addBad}>{safeShadow.length}</button>
            {items.map((item, idx) => (
                <div key={item.id}>
                    <StatefulRow key={idx} label={item.label} />
                    <StaticBadge key={idx} label={item.label} />
                    <span key={idx}>{item.label}</span>
                    <StaticBadge key={Math.random()} label={item.label} />
                </div>
            ))}
        </div>
    )
}
`
        const report = analyzeSources(new Map([
            ['src/features/A/Children.tsx', children],
            ['src/features/A/Parent.tsx', parent],
        ]))

        const kinds = report.frontend.renderBugs.map(b => `${b.kind}:${b.symbol}`)
        expect(kinds).toContain('nested-component-def:InlineHeader')
        expect(kinds).toContain('unguarded-render-setstate:setCount')
        expect(kinds).not.toContain('unguarded-render-setstate:setAdj')
        expect(kinds).toContain('direct-state-mutation:list')
        expect(kinds).toContain('stateful-index-key:StatefulRow[key=idx]')
        expect(kinds).toContain('stateful-index-key:StaticBadge[key=Math.random()]')
        // StaticBadge with index key must NOT fire
        expect(kinds).not.toContain('stateful-index-key:StaticBadge[key=idx]')
        expect(report.frontend.renderBugs).toHaveLength(5)
    })

    it('understands cross-file React.memo boundaries, Context.Provider stability, and shallow-aware store hooks', () => {
        const stores = `
import { useSyncExternalStore } from 'react'
import { useStore } from 'zustand'
import { shallow, useShallow } from 'zustand/shallow'

function useSelected<T>(sub: any, read: () => T): T {
    return useSyncExternalStore(sub, () => shallow(read(), read()) ? read() : read())
}
export function useApp<T>(sel: (s: any) => T): T {
    return useSelected(() => () => {}, () => sel({}))
}
export const useObserve = <T>(sel: (s: any) => T) => useStore({} as any, useShallow(sel))
export const useStrictStore = <T>(sel: (s: any) => T) => useStore({} as any, sel)
`
        const memoChild = `
import { memo, useState } from 'react'
export const MemoRow = memo(function MemoRow({ id, label, onToggle }: { id: string, label: string, onToggle: () => void }) {
    const [x] = useState(0)
    return <button onClick={onToggle}>{id}{label}{x}</button>
})
export const CustomMemoRow = memo(function CustomMemoRow({ onToggle }: { onToggle: () => void }) {
    return <button onClick={onToggle}>custom</button>
}, () => true)
`
        const consumer = `
import { createContext, useMemo, useState } from 'react'
import { useApp, useObserve, useStrictStore } from '@/store/stores'
import { MemoRow, CustomMemoRow } from './MemoChild'

const ThemeCtx = createContext<any>(null)

export function Consumer({ items }: { items: { id: string, label: string }[] }) {
    const [tick, setTick] = useState(0)
    // Safe: useApp and useObserve wrap shallow internally
    const appSlice = useApp(a => ({ a: a.x, b: a.y }))
    const obsSlice = useObserve(o => ({ k: o.k }))
    // Bug 1: nested fresh array inside shallow selector still breaks shallow!
    const nestedBad = useApp(a => ({ list: a.items.filter(Boolean) }))
    // Bug 2: non-shallow store returning fresh object
    const strictBad = useStrictStore(s => ({ v: s.v }))
    // Bug 3: identity selector s => s (caught as wideSubscription!)
    const whole = useStrictStore(s => s)
    // Safe: explicit useMemo context value vs inline literal
    const memoVal = useMemo(() => ({ tick }), [tick])

    return (
        <ThemeCtx.Provider value={{ tick, setTick }}>
            <ThemeCtx.Provider value={memoVal}>
                {items.map(item => (
                    <MemoRow key={item.id} id={item.id} label={item.label} onToggle={() => setTick(t => t + 1)} />
                ))}
                <CustomMemoRow onToggle={() => setTick(0)} />
                {appSlice.a}{obsSlice.k}{nestedBad.list.length}{strictBad.v}{whole.x}
            </ThemeCtx.Provider>
        </ThemeCtx.Provider>
    )
}
`
        const report = analyzeSources(new Map([
            ['src/store/stores.ts', stores],
            ['src/features/M/MemoChild.tsx', memoChild],
            ['src/features/M/Consumer.tsx', consumer],
        ]))

        expect(report.reactGraph.storeShallowMap?.useApp).toBe(true)
        expect(report.reactGraph.storeShallowMap?.useObserve).toBe(true)
        expect(report.reactGraph.storeShallowMap?.useStrictStore).toBe(false)

        const memoKinds = report.frontend.memoLeaks.map(m => `${m.kind}:${m.symbol}`)
        expect(memoKinds).toContain('broken-memo-boundary:MemoRow')
        expect(memoKinds).not.toContain('broken-memo-boundary:CustomMemoRow')
        expect(memoKinds).toContain('unstable-context-value:ThemeCtx.Provider')
        expect(memoKinds).toContain('unstable-selector:useStrictStore')
        expect(memoKinds).toContain('unstable-selector:useApp.list')
        expect(report.frontend.memoLeaks).toHaveLength(4)

        // Identity selector s => s is caught as a wide subscription
        expect(report.reactGraph.wideSubscriptions.some(w => w.hookName === 'useStrictStore' && w.component === 'Consumer')).toBe(true)
    })

    it('detects async effect races, cleanup leaks, and enforces Fiber LCOM4 across inlined domain custom hooks', () => {
        const hooks = `
import { useEffect, useState } from 'react'
export function useDomainAlpha() {
    const [a1, setA1] = useState(0)
    const [a2, setA2] = useState('')
    useEffect(() => { setA2(String(a1)) }, [a1])
    return { a1, a2, setA1 }
}
export function useDomainBeta() {
    const [b1, setB1] = useState(0)
    const [b2, setB2] = useState(false)
    useEffect(() => { setB2(b1 > 0) }, [b1])
    return { b1, b2, setB1 }
}
export function useDomainGamma() {
    const [g1, setG1] = useState(0)
    const [g2, setG2] = useState(0)
    return { g1, g2, setG1, setG2 }
}
`
        const page = `
import { useEffect, useState } from 'react'
import { useDomainAlpha, useDomainBeta, useDomainGamma } from './hooks'

export function LeakyPage({ id }: { id: string }) {
    const alpha = useDomainAlpha()
    const beta = useDomainBeta()
    const gamma = useDomainGamma()
    const [data, setData] = useState<string>('')
    const [safeData, setSafeData] = useState<string>('')

    // Race bug: deps [id], async .then -> setData, no cleanup/cancel guard
    useEffect(() => {
        void fetch(id).then(r => r.text()).then(setData)
    }, [id])

    // Safe: cancelled flag + cleanup return
    useEffect(() => {
        let cancelled = false
        void fetch(id).then(r => r.text()).then(t => { if (!cancelled) setSafeData(t) })
        return () => { cancelled = true }
    }, [id])

    // Leak: addEventListener without cleanup
    useEffect(() => {
        window.addEventListener('resize', () => console.log('r'))
    }, [])

    // Leak: mismatched inline removeEventListener
    useEffect(() => {
        window.addEventListener('keydown', () => console.log('k'))
        return () => window.removeEventListener('keydown', () => console.log('k'))
    }, [])

    return <div>{alpha.a1}{beta.b1}{gamma.g1}{data}{safeData}</div>
}
`
        const report = analyzeSources(new Map([
            ['src/features/E/hooks.ts', hooks],
            ['src/features/E/Page.tsx', page],
        ]))

        // Custom hook Fiber inlining catches 3 independent domain hooks in LeakyPage
        expect(report.reactGraph.componentSplits).toHaveLength(1)
        expect(report.reactGraph.componentSplits[0].component).toBe('LeakyPage')
        expect(report.reactGraph.componentSplits[0].lcom4).toBeGreaterThanOrEqual(3)

        const effKinds = report.frontend.effectHazards.map(e => e.kind)
        expect(effKinds.filter(k => k === 'async-effect-no-cancel')).toHaveLength(1)
        expect(effKinds.filter(k => k === 'effect-missing-cleanup')).toHaveLength(2)
    })

    it('detects browser layout thrashing, high-freq state bombs, blob URL leaks, nested interactive HTML, and broken code-splits', () => {
        const entry = `
import { createRoot } from 'react-dom/client'
import { App } from './App'
createRoot(document.getElementById('root')!).render(<App />)
`
        const app = `
import { useState } from 'react'
import { leakedHelper } from './features/Heavy/Chunk'
export const loadHeavy = () => import('./features/Heavy/Chunk')
export const loadClean = () => import('./features/Clean/Chunk')

export function App() {
    const [pos, setPos] = useState({ x: 0 })
    const [idx, setIdx] = useState(0)
    const [rafPos, setRafPos] = useState({ x: 0 })

    const thrash = (els: HTMLElement[]) => {
        for (const el of els) {
            el.style.visibility = ''
            const r = el.getBoundingClientRect()
            if (r.left < 0) el.style.visibility = 'hidden'
        }
    }
    const leakBlob = (b: Blob) => URL.createObjectURL(b)

    return (
        <div
            onMouseMove={e => setPos({ x: e.clientX })}
            onPointerMove={e => requestAnimationFrame(() => setRafPos({ x: e.clientX }))}
        >
            <div onMouseMove={() => setIdx(1)} />
            <button onClick={() => thrash([])}>
                <button type="button">Nested</button>
            </button>
            {leakedHelper()}{pos.x}{idx}{rafPos.x}{leakBlob.length}
        </div>
    )
}
`
        const heavy = `export function leakedHelper() { return 1 }`
        const cleanChunk = `import { helper } from './Sub'\nexport const view = () => helper()`
        const cleanSub = `export const helper = () => 2`

        const report = analyzeSources(new Map([
            ['src/main.tsx', entry],
            ['src/App.tsx', app],
            ['src/features/Heavy/Chunk.ts', heavy],
            ['src/features/Clean/Chunk.ts', cleanChunk],
            ['src/features/Clean/Sub.ts', cleanSub],
        ]))

        const perfKinds = report.frontend.perfBugs.map(p => p.kind)
        expect(perfKinds).toContain('layout-thrashing')
        expect(perfKinds).toContain('high-freq-state-bomb')
        expect(perfKinds).toContain('blob-url-leak')
        expect(perfKinds).toContain('nested-interactive-html')
        expect(perfKinds).toContain('broken-code-split')
        // Exactly 1 high-freq bomb (onMouseMove setPos), NOT setIdx(1) and NOT rAF setRafPos
        expect(perfKinds.filter(k => k === 'high-freq-state-bomb')).toHaveLength(1)
        // Exactly 1 broken-code-split (import('./features/Heavy/Chunk') in src/App.tsx), NOT Clean/Chunk.ts
        const brokenSplits = report.frontend.perfBugs.filter(p => p.kind === 'broken-code-split')
        expect(brokenSplits).toHaveLength(1)
        expect(brokenSplits[0].file).toBe('src/App.tsx')
        expect(brokenSplits[0].symbol).toBe('./features/Heavy/Chunk')
        expect(brokenSplits[0].detail).toContain('src/features/Heavy/Chunk.ts')

        expect(normalizeRuleArg('frontend')).toBe('frontend')
        expect(normalizeRuleArg('memo-leak')).toBe('frontend')
        expect(normalizeRuleArg('layout-thrash')).toBe('frontend')
        expect(normalizeRuleArg('code-split')).toBe('frontend')

        // Ratchet catches regressions in all 4 Frontend Grandmaster families
        const clean = analyzeSources(new Map([['src/main.tsx', 'export const ok = 1']]))
        const cmp = compareBaselines(clean.baseline, report.baseline)
        expect(cmp.regressions.some(r => r.includes('frontendPerfBug'))).toBe(true)
    })

    it('resolves JSX component targets via lexical scope and import graph without cross-matching prop slots or duplicate names', () => {
        const reviewStep = `
import { memo, useState } from 'react'
const Item = memo(function Item({ onToggle }: { onToggle: () => void }) {
    const [open, setOpen] = useState(false)
    return <li onClick={() => { setOpen(!open); onToggle() }} />
})
export function ReviewStep({ ids }: { ids: string[] }) {
    const [picked, setPicked] = useState<string[]>([])
    return <ul>{ids.map(id => <Item key={id} onToggle={() => setPicked([...picked, id])} />)}</ul>
}
`
        const menuActions = `
import { memo } from 'react'
export const MenuActions = memo(({ ids, parts: { Item } }: { ids: string[], parts: { Item: any } }) => {
    return <>{ids.map(id => <Item key={id} onSelect={() => console.log(id)} />)}</>
})
`
        const treeA = `
import { memo, useState } from 'react'
export const FileTree = memo(({ a, b, onSelect }: { a: number, b: number, onSelect: () => void }) => {
    const [open, setOpen] = useState(false)
    return <div onClick={() => { setOpen(!open); onSelect() }}>{a}{b}</div>
})
`
        const treeB = `
import { memo, useState } from 'react'
export const FileTree = memo(({ x }: { x: number }) => {
    const [s, setS] = useState(0)
    return <div onClick={() => setS(s + 1)}>{x}</div>
})
`
        const workspace = `
import { useState } from 'react'
import { FileTree } from './TreeA'
export function Workspace() {
    const [sel, setSel] = useState(0)
    return <FileTree a={sel} b={2} onSelect={() => setSel(sel + 1)} />
}
`
        const report = analyzeSources(new Map([
            ['src/ReviewStep.tsx', reviewStep],
            ['src/MenuActions.tsx', menuActions],
            ['src/TreeA.tsx', treeA],
            ['src/TreeB.tsx', treeB],
            ['src/Workspace.tsx', workspace],
        ]))
        const leaks = report.frontend.memoLeaks.filter(m => m.kind === 'broken-memo-boundary')
        // ReviewStep's local private Item IS flagged; MenuActions' prop-injected Item is NOT
        expect(leaks.some(l => l.file === 'src/ReviewStep.tsx' && l.symbol === 'Item')).toBe(true)
        expect(leaks.some(l => l.file === 'src/MenuActions.tsx')).toBe(false)
        // Workspace imports TreeA's FileTree explicitly, so duplicate FileTree in TreeB does not blind it
        expect(leaks.some(l => l.file === 'src/Workspace.tsx' && l.symbol === 'FileTree')).toBe(true)
    })

    it('wires all 4 React ecosystem analyzers (Atoms, Query/SWR, MobX/Redux, Next.js RSC) into report.frontend and deduplicates Redux selectors', () => {
        const report = analyzeSources(new Map([
            ['src/atoms/Comp.tsx', `
import { atom, useAtom } from 'jotai'
export function AtomComp() {
    const localAtom = atom(0)
    const [v] = useAtom(localAtom)
    return <div>{v}</div>
}
`],
            ['src/query/Comp.tsx', `
import { QueryClient, useQuery } from '@tanstack/react-query'
export function QueryComp({ userId }: { userId: string }) {
    const qc = new QueryClient()
    const { data } = useQuery({ queryKey: ['user'], queryFn: () => fetch('/api/' + userId) })
    return <div>{qc ? String(data) : ''}</div>
}
`],
            ['src/redux/Comp.tsx', `
import { useSelector } from 'react-redux'
const selectDone = (s: any) => s.items.filter((x: any) => x.done)
export function ReduxComp() {
    const active = useSelector((s: any) => s.items.filter((x: any) => x.active))
    const done = useSelector(selectDone)
    return <div>{active.length}{done.length}</div>
}
`],
            ['src/app/page.tsx', `
import { useState } from 'react'
import Link from 'next/link'
export default function ServerPage() {
    const [n] = useState(0)
    return <Link href="/">{n}</Link>
}
`],
        ]))

        expect(report.frontend.renderBugs.some(b => b.kind === 'atom-in-render')).toBe(true)
        expect(report.frontend.renderBugs.some(b => b.kind === 'query-client-in-render')).toBe(true)
        expect(report.frontend.renderBugs.some(b => b.kind === 'query-key-missing-dep')).toBe(true)
        expect(report.frontend.renderBugs.some(b => b.kind === 'rsc-client-api-in-server')).toBe(true)
        expect(report.frontend.perfBugs.some(p => p.kind === 'query-fn-ignores-signal')).toBe(true)

        // Redux selectors:
        // - line 5 inline selector deduplicates against frontendRules (at most 1 finding on that line across buckets)
        // - line 6 named unmemoized selector `selectDone` is caught specifically as `redux-unstable-selector`
        const reduxLine5 = [
            ...report.frontend.renderBugs.filter(b => b.file === 'src/redux/Comp.tsx' && b.line === 5),
            ...report.frontend.memoLeaks.filter(m => m.file === 'src/redux/Comp.tsx' && m.line === 5),
        ]
        expect(reduxLine5).toHaveLength(1)
        expect(report.frontend.memoLeaks.some(m => m.file === 'src/redux/Comp.tsx' && m.kind === 'redux-unstable-selector')).toBe(true)
        expect(report.summary.reactRenderBug).toBe(report.frontend.renderBugs.length)
        expect(report.summary.reactMemoLeak).toBe(report.frontend.memoLeaks.length)
        expect(report.summary.reactEffectHazard).toBe(report.frontend.effectHazards.length)
        expect(report.summary.frontendPerfBug).toBe(report.frontend.perfBugs.length)
    })

    it('unifies multi-library state into State IR and surfaces cross-library cycles, L3 symbol state, and --guard stateSurface', () => {
        const report = analyzeSources(new Map([
            ['src/state/atoms.ts', `
import { atom } from 'jotai'
export const filterAtom = atom('all')
`],
            ['src/state/store.ts', `
import { create } from 'zustand'
export const useCartStore = create<{ filter: string, setFilter: (v: string) => void }>(set => ({
    filter: 'all',
    setFilter: v => set({ filter: v }),
}))
`],
            ['src/features/Sync/Bridge.tsx', `
import { useEffect } from 'react'
import { useAtom } from 'jotai'
import { filterAtom } from '../../state/atoms'
import { useCartStore } from '../../state/store'
export function SyncBridge() {
    const [filter, setFilterAtom] = useAtom(filterAtom)
    const storeFilter = useCartStore(s => s.filter)
    useEffect(() => {
        useCartStore.setState({ filter })
    }, [filter])
    useEffect(() => {
        setFilterAtom(storeFilter)
    }, [storeFilter, setFilterAtom])
    return <div>{filter}{storeFilter}</div>
}
`],
        ]))

        expect(report.stateIr.librariesDetected).toContain('jotai')
        expect(report.stateIr.librariesDetected).toContain('zustand')
        expect(report.stateIr.crossLibraryCycles).toHaveLength(1)
        expect(report.frontend.effectHazards.some(e => e.kind === 'cross-library-state-cycle')).toBe(true)

        // --guard surfaces unified state ownership & cross-file blast radius
        const bridgeGuard = buildFileGuard(report, 'src/features/Sync/Bridge.tsx')
        expect(bridgeGuard.stateSurface?.reads.some(r => r.library === 'jotai' && r.name === 'filterAtom')).toBe(true)
        expect(bridgeGuard.stateSurface?.writes.some(w => w.library === 'zustand' && w.name === 'useCartStore')).toBe(true)

        // L3 symbol scalpel surfaces cross-file readers/writers for the atom entity
        const atomInfo = inspectSymbol(report, { file: 'src/state/atoms.ts', query: 'filterAtom', symbolName: 'filterAtom' })
        expect(atomInfo?.stateIr?.entity?.library).toBe('jotai')
        expect(atomInfo?.stateIr?.readers.length).toBeGreaterThanOrEqual(1)
        expect(atomInfo?.stateIr?.writers.length).toBeGreaterThanOrEqual(1)

        // Rule alias
        expect(normalizeRuleArg('state-ir')).toBe('stateIr')
        expect(normalizeRuleArg('state-graph')).toBe('stateIr')
    })
})

describe('CLI piped stdout, prod file discovery, and internalSymbolCycleMin', () => {
    it('does not truncate >64KB JSON output when dist/bin.js writes to a non-TTY pipe', () => {
        const binPath = path.join(REPO, 'dist', 'bin.js')
        expect(fs.existsSync(binPath)).toBe(true)

        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-bin-pipe-'))
        try {
            const srcDir = path.join(tmp, 'src')
            fs.mkdirSync(srcDir, { recursive: true })
            // Generate enough files with cross-references & findings so --json output comfortably exceeds 64KB
            const fileCount = 120
            for (let i = 0; i < fileCount; i++) {
                const next = (i + 1) % fileCount
                const name = `module_with_descriptive_name_${String(i).padStart(3, '0')}`
                const nextName = `module_with_descriptive_name_${String(next).padStart(3, '0')}`
                fs.writeFileSync(
                    path.join(srcDir, `${name}.ts`),
                    [
                        `import { fn_${next} } from './${nextName}'`,
                        `export function fn_${i}(x: number): number {`,
                        `    if (x > 10) { return fn_${next}(x - 1) }`,
                        `    return x + ${i}`,
                        `}`,
                    ].join('\n'),
                    'utf8',
                )
            }

            const res = spawnSync(
                process.execPath,
                [binPath, '--json', '--fast', '--no-cache', '--cwd', tmp],
                {
                    encoding: 'utf8',
                    maxBuffer: 16 * 1024 * 1024,
                },
            )
            expect(res.error).toBeUndefined()
            expect(res.signal).toBeNull()
            expect(res.status).toBe(1) // staticFileCycle / crossFileSymbolCycle present
            expect(Buffer.byteLength(res.stdout, 'utf8')).toBeGreaterThan(65536)

            const parsed = JSON.parse(res.stdout) as { ok: boolean, fileCount: number, staticFileCycles: string[][] }
            expect(parsed.ok).toBe(false)
            expect(parsed.fileCount).toBe(fileCount)
            expect(parsed.staticFileCycles.length).toBeGreaterThan(0)
        }
        finally {
            fs.rmSync(tmp, { recursive: true, force: true })
        }
    })

    it('excludes test/mock/parity/fixture/snapshot directories and *.bench.* files from listProdFiles while preserving listTestFiles', () => {
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-prod-skip-'))
        try {
            const write = (rel: string, content = 'export const x = 1\n') => {
                const abs = path.join(tmp, rel)
                fs.mkdirSync(path.dirname(abs), { recursive: true })
                fs.writeFileSync(abs, content, 'utf8')
            }

            write('src/app.ts')
            write('src/__tests__/helper.ts')
            write('src/__tests__/foo.test.ts', `import { expect, it } from 'vitest'\nit('ok', () => { expect(1).toBe(1) })\n`)
            write('src/__parity__/shims/mock.ts')
            write('src/__mocks__/foo.ts')
            write('src/__fixtures__/fixture.ts')
            write('src/__snapshots__/snap.ts')
            write('src/scripts/bench/perf.bench.ts')
            write('__tests__/root-helper.ts')
            write('__tests__/root.test.ts', `import { expect, it } from 'vitest'\nit('ok', () => { expect(1).toBe(1) })\n`)

            const prodFromSrc = listProdFiles(tmp, ['src'])
            expect(prodFromSrc).toEqual(['src/app.ts'])

            const prodFromRoot = listProdFiles(tmp, ['.'])
            expect(prodFromRoot).toEqual(['src/app.ts'])

            const tests = listTestFiles(tmp, { roots: ['src'] })
            expect(tests).toContain('src/__tests__/foo.test.ts')
            expect(tests).toContain('__tests__/root.test.ts')

            const repoReport = analyzeRepo(tmp, {
                includeDead: false,
                useCache: false,
                config: { roots: ['src'] },
            })
            expect(repoReport.graph.files).toEqual(['src/app.ts'])
            expect(repoReport.lowSignalTests.filesScanned).toBe(2)
        }
        finally {
            fs.rmSync(tmp, { recursive: true, force: true })
        }
    })

    it('respects cfg.limits.internalSymbolCycleMin and emits accurate fix text for pure call cycles vs shared module state', () => {
        const twoCycle = new Map([
            ['src/lib/pair.ts', `function a(n: number): number { return n > 0 ? b(n - 1) : 0 }\nfunction b(n: number): number { return n > 0 ? a(n - 1) : 0 }\nexport { a }`],
        ])
        const threePureCycle = new Map([
            ['src/lib/pure.ts', `function a() { return b() }\nfunction b() { return c() }\nfunction c() { return a() }\nexport { a }`],
        ])
        const threeStateCycle = new Map([
            ['src/lib/stateful.ts', [
                `const hub = { run: () => a() }`,
                `function a() { return b() + (hub ? 1 : 0) }`,
                `function b() { return hub ? 1 : 0 }`,
                `export { hub, a }`,
            ].join('\n')],
        ])

        // Respects internalSymbolCycleMin = 2 (flags 2-node mutual recursion)
        const min2 = analyzeSources(twoCycle, undefined, new Map(), undefined, { limits: { internalSymbolCycleMin: 2 } })
        expect(min2.summary.internalSymbolCycle).toBe(1)
        expect(min2.internalSymbolCycles[0].symbols).toEqual(['a', 'b'])

        // Respects internalSymbolCycleMin = 4 (allows 3-node intra-file cycle)
        const min4 = analyzeSources(threePureCycle, undefined, new Map(), undefined, { limits: { internalSymbolCycleMin: 4 } })
        expect(min4.summary.internalSymbolCycle).toBe(0)
        expect(min4.internalSymbolCycles).toHaveLength(0)

        // Pure call cycle gets accurate call-cycle fix text (not "Untangle shared module state")
        const pureDefault = analyzeSources(threePureCycle)
        expect(pureDefault.internalSymbolCycles).toHaveLength(1)
        expect(pureDefault.internalSymbolCycles[0].fix).toContain('Mutual call cycle')
        expect(pureDefault.internalSymbolCycles[0].fix).not.toContain('shared module state')

        // Stateful SCC retains shared module state guidance
        const stateDefault = analyzeSources(threeStateCycle)
        expect(stateDefault.internalSymbolCycles).toHaveLength(1)
        expect(stateDefault.internalSymbolCycles[0].fix).toContain('Untangle shared module state')
    })
})
