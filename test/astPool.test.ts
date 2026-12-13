import ts from 'typescript'
import { describe, expect, it } from 'vitest'
import { getAstPoolStats, getParsedSourceFile, scriptKindForFile, withAstPool } from '../src/astPool'
import { analyzeAsyncRaces } from '../src/asyncRace'
import { analyzeIoResilienceSources } from '../src/ioResilience'
import { analyzeLifecycleLeaks } from '../src/lifecycleLeak'
import { analyzePlatformHygiene } from '../src/platformHygiene'
import { analyzeReactiveStorm } from '../src/reactiveStorm'

describe('astPool', () => {
    it('maps file extensions to TypeScript ScriptKind case-insensitively', () => {
        expect(scriptKindForFile('src/App.tsx')).toBe(ts.ScriptKind.TSX)
        expect(scriptKindForFile('src/App.TSX')).toBe(ts.ScriptKind.TSX)
        expect(scriptKindForFile('src/Widget.jsx')).toBe(ts.ScriptKind.JSX)
        expect(scriptKindForFile('src/util.js')).toBe(ts.ScriptKind.JS)
        expect(scriptKindForFile('src/util.mjs')).toBe(ts.ScriptKind.JS)
        expect(scriptKindForFile('src/util.cjs')).toBe(ts.ScriptKind.JS)
        expect(scriptKindForFile('src/core.ts')).toBe(ts.ScriptKind.TS)
        expect(scriptKindForFile('src/core.mts')).toBe(ts.ScriptKind.TS)
    })

    it('reuses the exact ts.SourceFile instance inside withAstPool (1 parse, N-1 hits)', () => {
        const content = 'export const answer = 42\n'
        let sf1!: ts.SourceFile
        let sf2!: ts.SourceFile
        let sf3!: ts.SourceFile
        let sf4!: ts.SourceFile

        withAstPool(() => {
            sf1 = getParsedSourceFile('src/a.ts', content)
            sf2 = getParsedSourceFile('src/a.ts', content)
            sf3 = getParsedSourceFile('./src/a.ts', content)
            sf4 = getParsedSourceFile('src\\a.ts', content)

            const stats = getAstPoolStats()
            expect(stats.active).toBe(true)
            expect(stats.depth).toBe(1)
            expect(stats.size).toBe(1)
            expect(stats.misses).toBe(1)
            expect(stats.hits).toBe(3)
        })

        expect(sf2).toBe(sf1)
        expect(sf3).toBe(sf1)
        expect(sf4).toBe(sf1)

        // Pool is released immediately on exit (zero memory retention)
        const after = getAstPoolStats()
        expect(after.active).toBe(false)
        expect(after.depth).toBe(0)
        expect(after.size).toBe(0)
        expect(after.misses).toBe(1)
        expect(after.hits).toBe(3)
    })

    it('re-parses cleanly when content changes for the same filename', () => {
        const v1 = 'export const x = 1\n'
        const v2 = 'export const x = 2\n'

        withAstPool(() => {
            const first = getParsedSourceFile('src/mod.ts', v1)
            const firstAgain = getParsedSourceFile('src/mod.ts', v1)
            const second = getParsedSourceFile('src/mod.ts', v2)
            const secondAgain = getParsedSourceFile('src/mod.ts', v2)

            expect(firstAgain).toBe(first)
            expect(second).not.toBe(first)
            expect(second.text).toBe(v2)
            expect(secondAgain).toBe(second)

            const stats = getAstPoolStats()
            expect(stats.size).toBe(1)
            expect(stats.misses).toBe(2)
            expect(stats.hits).toBe(2)
        })
    })

    it('shares the outer pool across nested withAstPool calls and clears only when outer exits', () => {
        const contentA = 'export const a = 1\n'
        const contentB = 'export const b = 2\n'

        let outerA!: ts.SourceFile
        let innerA!: ts.SourceFile
        let innerB!: ts.SourceFile
        let afterInnerB!: ts.SourceFile

        withAstPool(() => {
            outerA = getParsedSourceFile('src/a.ts', contentA)
            expect(getAstPoolStats().depth).toBe(1)

            const innerRet = withAstPool(() => {
                expect(getAstPoolStats().depth).toBe(2)
                innerA = getParsedSourceFile('src/a.ts', contentA)
                innerB = getParsedSourceFile('src/b.ts', contentB)
                return 'ok'
            })
            expect(innerRet).toBe('ok')

            // Outer pool must still be active and retain both entries
            const midStats = getAstPoolStats()
            expect(midStats.active).toBe(true)
            expect(midStats.depth).toBe(1)
            expect(midStats.size).toBe(2)

            afterInnerB = getParsedSourceFile('src/b.ts', contentB)
            expect(getAstPoolStats().hits).toBe(2)
            expect(getAstPoolStats().misses).toBe(2)
        })

        expect(innerA).toBe(outerA)
        expect(afterInnerB).toBe(innerB)

        const finalStats = getAstPoolStats()
        expect(finalStats.active).toBe(false)
        expect(finalStats.depth).toBe(0)
        expect(finalStats.size).toBe(0)
    })

    it('cleans up pool state even when the wrapped function throws', () => {
        expect(() => {
            withAstPool(() => {
                getParsedSourceFile('src/boom.ts', 'export const boom = true\n')
                expect(getAstPoolStats().active).toBe(true)
                expect(getAstPoolStats().size).toBe(1)
                throw new Error('simulated analyzer failure')
            })
        }).toThrow('simulated analyzer failure')

        const stats = getAstPoolStats()
        expect(stats.active).toBe(false)
        expect(stats.depth).toBe(0)
        expect(stats.size).toBe(0)
    })

    it('parses fresh without retaining memory outside withAstPool', () => {
        const before = getAstPoolStats()
        expect(before.active).toBe(false)
        expect(before.size).toBe(0)

        const content = 'export const standalone = 1\n'
        const sf1 = getParsedSourceFile('src/standalone.ts', content)
        const sf2 = getParsedSourceFile('src/standalone.ts', content)

        expect(sf1).not.toBe(sf2)
        expect(sf1.text).toBe(content)
        expect(sf2.text).toBe(content)

        const after = getAstPoolStats()
        expect(after.active).toBe(false)
        expect(after.depth).toBe(0)
        expect(after.size).toBe(0)
        expect(after.standaloneParses).toBe(before.standaloneParses + 2)
    })

    it('shares parsed ASTs across global analyzers inside withAstPool', () => {
        const sources = new Map<string, string>([
            [
                'src/worker.ts',
                `export async function loadData(url: string) {
                    const res = await fetch(url)
                    return res.json()
                }\n`,
            ],
            [
                'src/service.ts',
                `export class Service {
                    private timer: ReturnType<typeof setInterval> | null = null
                    start() { this.timer = setInterval(() => {}, 1000) }
                    async run() { await Promise.resolve(); return Date.now() }
                }\n`,
            ],
        ])

        withAstPool(() => {
            analyzeReactiveStorm({
                files: [...sources.keys()],
                fileContents: sources,
                edges: [],
            })
            analyzeLifecycleLeaks(sources)
            analyzePlatformHygiene(sources)
            analyzeAsyncRaces(sources)
            analyzeIoResilienceSources(sources)

            const stats = getAstPoolStats()
            expect(stats.misses).toBe(2)
            expect(stats.hits).toBeGreaterThanOrEqual(8)
        })

        expect(getAstPoolStats().active).toBe(false)
    })
})
