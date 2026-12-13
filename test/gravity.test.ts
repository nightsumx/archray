import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, expect, it } from 'vitest'
import type { DupeReport } from '../src/dupes'
import type { CoChangePair, FileHotspot, GitHistoryReport } from '../src/gitHistory'
import type { DepEdge } from '../src/graph'
import {
    analyzeGravityAndDrift,
    collectFixCommits,
    gravityTierFor,
    parseFixCommitsLog,
} from '../src/gravity'

function makeEdge(from: string, to: string, external = false): DepEdge {
    return { from, to, spec: to, kind: 'value', line: 1, external }
}

function makeGitHistory(
    hotspotsList: Array<{ file: string; commits: number }>,
    hiddenCoChanges: CoChangePair[] = [],
): GitHistoryReport {
    const hotspots = new Map<string, FileHotspot>()
    const topHotspots: FileHotspot[] = []
    for (const h of hotspotsList) {
        const entry: FileHotspot = {
            file: h.file,
            commits: h.commits,
            weightedChurn: h.commits,
            lastCommitTs: 1_700_000_000,
        }
        hotspots.set(h.file, entry)
        topHotspots.push(entry)
    }
    return {
        available: true,
        headSha: 'abc123',
        commitsAnalyzed: 100,
        commitsSkipped: 0,
        hotspots,
        topHotspots,
        hiddenCoChanges,
    }
}

function makeCoChange(
    fileA: string,
    fileB: string,
    sharedRevisions: number,
    revisionsA = 10,
    revisionsB = 10,
): CoChangePair {
    const degree = Math.round((sharedRevisions / ((revisionsA + revisionsB) / 2)) * 100) / 100
    return {
        fileA,
        fileB,
        revisionsA,
        revisionsB,
        sharedRevisions,
        degree,
        strong: degree >= 0.5,
    }
}

describe('parseFixCommitsLog & collectFixCommits', () => {
    it('counts conventional fix commits case-insensitively and ignores non-fix commits', () => {
        const log = [
            '---fix(parser): handle empty buffer',
            'src/parser.ts',
            'src/utils.ts',
            '',
            '---FIX: crash during boot',
            'src/parser.ts',
            'src\\boot.ts',
            '',
            '---fix broken stream cleanup',
            'src/stream.ts',
            '',
            '---fix!: breaking error normalization',
            'src/stream.ts',
            '',
            '---feat: add fixture generator',
            'src/parser.ts',
            '',
            '---fixture: seed test data',
            'src/utils.ts',
            '',
            '---fixed width layout tweak',
            'src/layout.ts',
        ].join('\n')

        const counts = parseFixCommitsLog(log)
        expect(counts.get('src/parser.ts')).toBe(2)
        expect(counts.get('src/utils.ts')).toBe(1)
        expect(counts.get('src/boot.ts')).toBe(1)
        expect(counts.get('src/stream.ts')).toBe(2)
        expect(counts.has('src/layout.ts')).toBe(false)
    })

    it('gracefully returns an empty map when repoRoot is not a git repository', () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-gravity-nogit-'))
        try {
            const counts = collectFixCommits(tmpDir)
            expect(counts.size).toBe(0)
        }
        finally {
            fs.rmSync(tmpDir, { recursive: true, force: true })
        }
    })
})

describe('file gravity scoring & tiering', () => {
    it('separates P0-hot, P1-core, and P2-cold files accurately', () => {
        const hotFile = 'src/components/MessageList.tsx'
        const coreFile = 'src/store/session.ts'
        const coldFile = 'src/pages/RareSettings.tsx'
        const fixOnlyHot = 'src/engine/reconciler.ts'
        const highFanInCore = 'src/shared/format.ts'

        const files = [
            hotFile,
            coreFile,
            coldFile,
            fixOnlyHot,
            highFanInCore,
            ...Array.from({ length: 10 }, (_, i) => `src/consumers/c${i}.ts`),
        ]

        // 9 distinct internal importers for highFanInCore (plus duplicate & external & self edges ignored)
        const edges: DepEdge[] = [
            ...Array.from({ length: 9 }, (_, i) => makeEdge(`src/consumers/c${i}.ts`, highFanInCore)),
            makeEdge('src/consumers/c0.ts', highFanInCore), // duplicate importer
            makeEdge(highFanInCore, highFanInCore), // self-import ignored
            makeEdge('src/consumers/c0.ts', 'react', true), // external ignored
            makeEdge('src/consumers/c0.ts', hotFile),
            makeEdge('src/consumers/c1.ts', hotFile),
            makeEdge('src/consumers/c2.ts', coreFile),
        ]

        const report = analyzeGravityAndDrift({
            files,
            edges,
            bootFiles: new Set([hotFile, coreFile]),
            listHotFiles: new Set([hotFile]),
            reactHookCountByFile: new Map([
                [hotFile, 25], // +Math.min(20, (25 - 15) * 0.8) = +8
                [coldFile, 12], // <20 => +0
            ]),
            gitHistory: makeGitHistory([
                { file: hotFile, commits: 20 },
                { file: coreFile, commits: 8 },
                { file: coldFile, commits: 2 },
                { file: fixOnlyHot, commits: 4 },
            ]),
            fixCommitsByFile: new Map([
                [hotFile, 5], // 20*0.8 + 5*4 = 36
                [coreFile, 1], // 8*0.8 + 4 = 10.4
                [coldFile, 0], // 2*0.8 = 1.6
                [fixOnlyHot, 4], // fixCommits >= 4 => P0-hot even if score < 45
            ]),
            skipGit: true,
        })

        // P0-hot: boot(25) + list(30) + churn(36) + fanIn(1.6) + hooks(8) = 100.6
        expect(report.fileGravity[hotFile].tier).toBe('P0-hot')
        expect(report.fileGravity[hotFile].score).toBe(100.6)
        expect(report.fileGravity[hotFile].inBootGraph).toBe(true)
        expect(report.fileGravity[hotFile].inListHotPath).toBe(true)
        expect(report.fileGravity[hotFile].hookCount).toBe(25)
        expect(report.fileGravity[hotFile].fanIn).toBe(2)

        // P0-hot via fixCommits >= 4 rule: churn = 4*0.8 + 4*4 = 19.2
        expect(report.fileGravity[fixOnlyHot].tier).toBe('P0-hot')
        expect(report.fileGravity[fixOnlyHot].score).toBe(19.2)

        // P1-core: boot(25) + churn(10.4) + fanIn(0.8) = 36.2
        expect(report.fileGravity[coreFile].tier).toBe('P1-core')
        expect(report.fileGravity[coreFile].score).toBe(36.2)

        // P1-core via fanIn >= 8 (9 distinct internal importers => 7.2 points, tier P1-core)
        expect(report.fileGravity[highFanInCore].fanIn).toBe(9)
        expect(report.fileGravity[highFanInCore].tier).toBe('P1-core')

        // P2-cold: rare settings page with 2 commits, 0 fix, 0 fanIn, 12 hooks => 1.6
        expect(report.fileGravity[coldFile].tier).toBe('P2-cold')
        expect(report.fileGravity[coldFile].score).toBe(1.6)

        // Hotspots sorted desc by score
        expect(report.hotspots[0].file).toBe(hotFile)
        expect(report.hotspots[1].file).toBe(coreFile)
        expect(report.hotspots.length).toBeLessThanOrEqual(20)

        // gravityTierFor helper & unknown fallback
        expect(gravityTierFor(report, hotFile)).toBe('P0-hot')
        expect(gravityTierFor(report, coldFile)).toBe('P2-cold')
        expect(gravityTierFor(report, 'src/nonexistent.ts')).toBe('P1-core')
        expect(gravityTierFor(undefined, hotFile)).toBe('P1-core')
    })

    it('caps hotspots list to top 20 files', () => {
        const files = Array.from({ length: 30 }, (_, i) => `src/mod${String(i).padStart(2, '0')}.ts`)
        const report = analyzeGravityAndDrift({
            files,
            edges: [],
            gitHistory: makeGitHistory(files.map((file, idx) => ({ file, commits: idx + 1 }))),
            skipGit: true,
        })
        expect(report.hotspots).toHaveLength(20)
        expect(report.hotspots[0].file).toBe('src/mod29.ts')
        expect(report.hotspots[19].file).toBe('src/mod10.ts')
    })
})

describe('parallel implementation drift clusters', () => {
    it('detects a 3-file sibling adapter cluster with co-changes + shared clones and ignores 2-file pairs', () => {
        const adapters = [
            'src/adapters/alpha.ts',
            'src/adapters/beta.ts',
            'src/adapters/gamma.ts',
        ]
        const unrelatedPair = [
            'src/billing/invoice.ts',
            'src/billing/receipt.ts',
        ]
        const excludedFiles = [
            'src/adapters/index.ts',
            'src/adapters/alpha.test.ts',
            'archray.config.ts',
        ]

        const files = [...adapters, ...unrelatedPair, ...excludedFiles]

        const gitHistory = makeGitHistory(
            files.map(file => ({ file, commits: 12 })),
            [
                // 3-file adapter cluster: jaccard = 6 / (10 + 10 - 6) = 6/14 = 0.428 >= 0.2
                makeCoChange('src/adapters/alpha.ts', 'src/adapters/beta.ts', 6, 10, 10),
                makeCoChange('src/adapters/beta.ts', 'src/adapters/gamma.ts', 5, 10, 10),
                makeCoChange('src/adapters/alpha.ts', 'src/adapters/gamma.ts', 4, 10, 10),
                // Unrelated 2-file pair (size 2 < minClusterSize 3)
                makeCoChange('src/billing/invoice.ts', 'src/billing/receipt.ts', 8, 10, 10),
                // Barrel / test files should be ignored even with high co-change
                makeCoChange('src/adapters/alpha.ts', 'src/adapters/index.ts', 9, 10, 10),
                makeCoChange('src/adapters/alpha.ts', 'src/adapters/alpha.test.ts', 9, 10, 10),
            ],
        )

        const dupes: DupeReport = {
            groups: [
                {
                    id: 'clone-1',
                    tokens: 90,
                    lines: 20,
                    crossFile: true,
                    instances: [
                        { file: 'src/adapters/alpha.ts', startLine: 10, endLine: 30 },
                        { file: 'src/adapters/beta.ts', startLine: 12, endLine: 32 },
                        { file: 'src/adapters/gamma.ts', startLine: 14, endLine: 34 },
                    ],
                },
                {
                    id: 'clone-2',
                    tokens: 75,
                    lines: 16,
                    crossFile: true,
                    instances: [
                        { file: 'src/adapters/alpha.ts', startLine: 50, endLine: 66 },
                        { file: 'src/adapters/beta.ts', startLine: 55, endLine: 71 },
                    ],
                },
            ],
            duplicatedLines: 56,
            filesWithClones: 3,
        }

        const report = analyzeGravityAndDrift({
            files,
            edges: [],
            gitHistory,
            dupes,
            fixCommitsByFile: new Map([
                ['src/adapters/alpha.ts', 3],
                ['src/adapters/beta.ts', 2],
                ['src/adapters/gamma.ts', 4],
            ]),
            skipGit: true,
        })

        expect(report.parallelDriftClusters).toHaveLength(1)
        const cluster = report.parallelDriftClusters[0]
        expect(cluster.files).toEqual(adapters)
        expect(cluster.coChangeCommits).toBe(15)
        expect(cluster.totalFixCommits).toBe(9)
        expect(cluster.sharedCloneGroups).toBe(2)
        expect(cluster.avgJaccard).toBeGreaterThan(0.25)
    })

    it('clusters files sharing a nested parent directory prefix and excludes unrelated src/* directories', () => {
        const nestedSiblings = [
            'electron/native/alpha/session.ts',
            'electron/native/beta/session.ts',
            'electron/native/gamma/session.ts',
        ]
        const unrelatedSubsystems = [
            'src/store/thread.ts',
            'src/components/panel.tsx',
            'src/utils/format.ts',
        ]

        const files = [...nestedSiblings, ...unrelatedSubsystems]
        const gitHistory = makeGitHistory(
            files.map(file => ({ file, commits: 10 })),
            [
                // Shared prefix `electron/native/` (depth 2) => qualifies
                makeCoChange(nestedSiblings[0], nestedSiblings[1], 5, 10, 10),
                makeCoChange(nestedSiblings[1], nestedSiblings[2], 5, 10, 10),
                // Only share top-level `src/` root and no shared clones => must NOT cluster
                makeCoChange(unrelatedSubsystems[0], unrelatedSubsystems[1], 6, 10, 10),
                makeCoChange(unrelatedSubsystems[1], unrelatedSubsystems[2], 6, 10, 10),
            ],
        )

        const report = analyzeGravityAndDrift({
            files,
            edges: [],
            gitHistory,
            skipGit: true,
        })

        expect(report.parallelDriftClusters).toHaveLength(1)
        expect(report.parallelDriftClusters[0].files).toEqual(nestedSiblings)
    })

    it('links cross-directory parallel files when they share >=2 clone groups and >=2 co-changes', () => {
        const files = [
            'src/runners/alphaRunner.ts',
            'src/executors/betaRunner.ts',
            'src/workers/gammaRunner.ts',
        ]
        const gitHistory = makeGitHistory(
            files.map(file => ({ file, commits: 8 })),
            [
                makeCoChange(files[0], files[1], 2, 8, 8),
                makeCoChange(files[1], files[2], 2, 8, 8),
            ],
        )
        const dupes: DupeReport = {
            groups: [
                {
                    id: 'c1',
                    tokens: 80,
                    lines: 18,
                    crossFile: true,
                    instances: [
                        { file: files[0], startLine: 1, endLine: 18 },
                        { file: files[1], startLine: 1, endLine: 18 },
                        { file: files[2], startLine: 1, endLine: 18 },
                    ],
                },
                {
                    id: 'c2',
                    tokens: 70,
                    lines: 15,
                    crossFile: true,
                    instances: [
                        { file: files[0], startLine: 30, endLine: 45 },
                        { file: files[1], startLine: 30, endLine: 45 },
                        { file: files[2], startLine: 30, endLine: 45 },
                    ],
                },
            ],
            duplicatedLines: 99,
            filesWithClones: 3,
        }

        const report = analyzeGravityAndDrift({
            files,
            edges: [],
            gitHistory,
            dupes,
            skipGit: true,
        })

        expect(report.parallelDriftClusters).toHaveLength(1)
        expect(report.parallelDriftClusters[0].files).toEqual([...files].sort())
        expect(report.parallelDriftClusters[0].sharedCloneGroups).toBe(2)
    })
})

describe('shotgun spread / discriminant branching', () => {
    it('detects domain string union branched across 6+ files and ignores generic UI/status unions', () => {
        const contents = new Map<string, string>([
            // Domain union definition (own def file is excluded from branch count)
            ['src/types.ts', `
                export type Provider = 'alpha' | 'beta' | 'gamma' | 'delta'
                export type UiSize = 'sm' | 'md' | 'lg'
                export type LogLevel = 'error' | 'warn' | 'info' | 'debug'
                export type RunState = 'idle' | 'running' | 'done' | 'error'
                export type Placement = 'left' | 'right' | 'top' | 'bottom'
                export type ThemeMode = 'light' | 'dark' | 'system'
            `],
            // File 1: switch/case branching on Provider + generic unions
            ['src/f1.ts', `
                export function run1(p: string, s: string, l: string) {
                    switch (p) {
                        case 'alpha': return 1
                        case 'beta': return 2
                        case 'gamma': return 3
                        default: return 0
                    }
                    if (s === 'sm' || s === 'md' || s === 'lg') return 1
                    if (l === 'error' || l === 'warn' || l === 'info') return 2
                }
            `],
            // File 2: === / !== branching on Provider + generic unions
            ['src/f2.ts', `
                export function run2(p: string, st: string) {
                    if (p === 'alpha') return 'a'
                    if (p === 'beta') return 'b'
                    if (p !== 'delta') return 'c'
                    if (st === 'idle' || st === 'running' || st === 'done') return 'd'
                    return 'x'
                }
            `],
            // File 3: switch/case on Provider
            ['src/f3.ts', `
                export function run3(p: string, t: string) {
                    if (t === 'light' || t === 'dark' || t === 'system') return 0
                    switch (p) {
                        case 'beta': return 1
                        case 'gamma': return 2
                        case 'delta': return 3
                    }
                    return 4
                }
            `],
            // File 4: === checks on Provider
            ['src/f4.ts', `
                export function run4(p: string, dir: string) {
                    if (dir === 'left' || dir === 'right' || dir === 'top') return 0
                    return p === 'alpha' ? 1 : p === 'gamma' ? 2 : p === 'delta' ? 3 : 4
                }
            `],
            // File 5: dispatch table with function values (unquoted keys, no string quotes in file!)
            ['src/f5.ts', `
                export const DISPATCH = {
                    alpha: () => 1,
                    beta: () => 2,
                    gamma: () => 3,
                }
            `],
            // File 6: mixed case + equality checks
            ['src/f6.ts', `
                export function run6(p: string, l: string, s: string, st: string, dir: string, t: string) {
                    if (s === 'sm' || s === 'md' || s === 'lg') return 0
                    if (l === 'error' || l === 'warn' || l === 'info') return 0
                    if (st === 'idle' || st === 'running' || st === 'done') return 0
                    if (dir === 'left' || dir === 'right' || dir === 'top') return 0
                    if (t === 'light' || t === 'dark' || t === 'system') return 0
                    if (p === 'alpha') return 1
                    switch (p) {
                        case 'beta': return 2
                        case 'delta': return 3
                    }
                    return 4
                }
            `],
            // Pure static i18n/label lookup table (should be excluded from shotgun branching)
            ['src/i18n/providerLabels.ts', `
                export const PROVIDER_LABELS = {
                    alpha: 'Alpha Engine',
                    beta: 'Beta Engine',
                    gamma: 'Gamma Engine',
                    delta: 'Delta Engine',
                }
            `],
            // Pure static metadata table without i18n in filename (should also be excluded)
            ['src/theme/providerColors.ts', `
                export const PROVIDER_COLORS = {
                    alpha: '#ff0000',
                    beta: '#00ff00',
                    gamma: '#0000ff',
                    delta: '#ffff00',
                }
            `],
            // Test file should be ignored
            ['test/providers.test.ts', `
                export function check(p: string) {
                    return p === 'alpha' || p === 'beta' || p === 'gamma'
                }
            `],
        ])

        const report = analyzeGravityAndDrift({
            files: [...contents.keys()],
            fileContents: contents,
            edges: [],
            skipGit: true,
        })

        expect(report.shotgunSpreads).toHaveLength(1)
        const spread = report.shotgunSpreads[0]
        expect(spread.values).toEqual(['alpha', 'beta', 'delta', 'gamma'])
        expect(spread.fileCount).toBe(6)
        expect(spread.files).toEqual([
            'src/f1.ts',
            'src/f2.ts',
            'src/f3.ts',
            'src/f4.ts',
            'src/f5.ts',
            'src/f6.ts',
        ])
    })

    it('does not emit shotgun spread when fewer than shotgunMinFiles branch on a union', () => {
        const contents = new Map<string, string>([
            ['src/types.ts', `export type Engine = 'mercury' | 'venus' | 'mars' | 'jupiter'`],
            ['src/a.ts', `export const f = (e: string) => e === 'mercury' || e === 'venus' || e === 'mars'`],
            ['src/b.ts', `export const f = (e: string) => e === 'mercury' || e === 'venus' || e === 'jupiter'`],
            ['src/c.ts', `export const f = (e: string) => e === 'mercury' || e === 'mars' || e === 'jupiter'`],
            ['src/d.ts', `export const f = (e: string) => e === 'venus' || e === 'mars' || e === 'jupiter'`],
            ['src/e.ts', `export const f = (e: string) => e === 'mercury' || e === 'venus' || e === 'mars'`],
        ])

        // Default shotgunMinFiles is 6 -> 5 files should NOT report
        const defaultReport = analyzeGravityAndDrift({
            files: [...contents.keys()],
            fileContents: contents,
            edges: [],
            skipGit: true,
        })
        expect(defaultReport.shotgunSpreads).toHaveLength(0)

        // Custom shotgunMinFiles = 5 -> should report
        const customReport = analyzeGravityAndDrift({
            files: [...contents.keys()],
            fileContents: contents,
            edges: [],
            skipGit: true,
            config: { shotgunMinFiles: 5 },
        })
        expect(customReport.shotgunSpreads).toHaveLength(1)
        expect(customReport.shotgunSpreads[0].fileCount).toBe(5)
    })

    it('supports `as const` indexed union definitions and suppresses shadowed subset unions', () => {
        const contents = new Map<string, string>([
            ['src/types.ts', `
                export const ALL_BACKENDS = ['postgres', 'sqlite', 'mysql', 'duckdb'] as const
                export type Backend = (typeof ALL_BACKENDS)[number]
                export type CoreBackend = 'postgres' | 'sqlite' | 'mysql'
            `],
            ...Array.from({ length: 6 }, (_, i): [string, string] => [
                `src/use${i}.ts`,
                `export function f${i}(b: string) {
                    switch (b) {
                        case 'postgres': return 1
                        case 'sqlite': return 2
                        case 'mysql': return 3
                        case 'duckdb': return 4
                    }
                    return 0
                }`,
            ]),
        ])

        const report = analyzeGravityAndDrift({
            files: [...contents.keys()],
            fileContents: contents,
            edges: [],
            skipGit: true,
        })

        expect(report.shotgunSpreads).toHaveLength(1)
        expect(report.shotgunSpreads[0].values).toEqual(['duckdb', 'mysql', 'postgres', 'sqlite'])
        expect(report.shotgunSpreads[0].fileCount).toBe(6)
    })
})
