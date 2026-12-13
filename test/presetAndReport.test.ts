import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, expect, it } from 'vitest'
import type { DeltaReceipt, ArchrayPreset } from '../src'
import {
    analyzeRepo,
    analyzeSources,
    applyPreset,
    defineConfig,
    printOverviewReport,
    printPassReceipt,
    resolveConfig,
    runCli,
} from '../src'

function captureLogs(fn: () => void): string[] {
    const lines: string[] = []
    const origLog = console.log
    console.log = (...args: unknown[]) => {
        lines.push(args.map(a => String(a)).join(' '))
    }
    try {
        fn()
    }
    finally {
        console.log = origLog
    }
    return lines.join('\n').split('\n')
}

async function captureCli(argv: string[], root: string): Promise<{ code: number, stdout: string, stderr: string }> {
    const out: string[] = []
    const err: string[] = []
    const origLog = console.log
    const origErr = console.error
    console.log = (...args: unknown[]) => {
        out.push(args.map(a => String(a)).join(' '))
    }
    console.error = (...args: unknown[]) => {
        err.push(args.map(a => String(a)).join(' '))
    }
    try {
        const code = await runCli(argv, { root })
        return { code, stdout: out.join('\n'), stderr: err.join('\n') }
    }
    finally {
        console.log = origLog
        console.error = origErr
    }
}

describe('two-tier presets (balanced vs strict)', () => {
    it('defaults to balanced preset disabling the 4 high-volume hardening checks while keeping defect/security checks active', () => {
        const cfg = resolveConfig()
        const preset: ArchrayPreset = cfg.preset
        expect(preset).toBe('balanced')
        expect(cfg.lifecycle?.checkFloatingThen).toBe(false)
        expect(cfg.ioResilience?.checkModuleCache).toBe(false)
        expect(cfg.ioResilience?.checkNonUniqueAtomicTmp).toBe(false)
        expect(cfg.testHygiene?.checkRmRetry).toBe(false)

        // End-to-end verification on sources containing BOTH balanced-suppressed hardening patterns
        // AND real defect/security/crash patterns
        const sources = new Map<string, string>([
            [
                'src/noisy.ts',
                [
                    `import * as fs from 'node:fs'`,
                    `const cache = new Map<string, string>()`,
                    `export function cachePut(k: string, v: string) { cache.set(k, v) }`,
                    `export function floating(p: Promise<number>) { p.then(x => console.log(x)) }`,
                    `export function atomicWrite(target: string, data: object) {`,
                    `    const tmp = target + '.tmp'`,
                    `    fs.writeFileSync(tmp, JSON.stringify(data))`,
                    `    fs.renameSync(tmp, target)`,
                    `}`,
                ].join('\n'),
            ],
            [
                'src/defects.ts',
                [
                    `import * as path from 'node:path'`,
                    `export function unsafeJoin(base: string, raw: string) {`,
                    `    return path.join(base, path.basename(raw))`,
                    `}`,
                    `export class SyncRunner {`,
                    `    private running = false`,
                    `    async run(work: () => Promise<void>) {`,
                    `        if (this.running) return`,
                    `        this.running = true`,
                    `        await work()`,
                    `        this.running = false`,
                    `    }`,
                    `}`,
                ].join('\n'),
            ],
        ])

        const balancedReport = analyzeSources(sources, undefined, new Map(), undefined, cfg)
        expect(balancedReport.lifecycleLeak.byKind['floating-then']).toBe(0)
        expect(balancedReport.ioResilience.byKind['unbounded-module-cache']).toBe(0)
        expect(balancedReport.ioResilience.byKind['non-unique-atomic-tmp']).toBe(0)

        // Real defect & security checks remain ON in balanced preset
        expect(balancedReport.lifecycleLeak.byKind['poisoned-bool-lock']).toBe(1)
        expect(balancedReport.platformHygiene.findings.some(f => f.kind === 'unsafe-basename-join')).toBe(true)

        // Strict preset enables the 4 hardening checks by default
        const strictCfg = resolveConfig(undefined, { preset: 'strict' })
        expect(strictCfg.preset).toBe('strict')
        expect(strictCfg.lifecycle).toBeUndefined()
        expect(strictCfg.ioResilience).toBeUndefined()
        expect(strictCfg.testHygiene).toBeUndefined()

        const strictReport = analyzeSources(sources, undefined, new Map(), undefined, strictCfg)
        expect(strictReport.lifecycleLeak.byKind['floating-then']).toBe(1)
        expect(strictReport.ioResilience.byKind['unbounded-module-cache']).toBe(1)
        expect(strictReport.ioResilience.byKind['non-unique-atomic-tmp']).toBe(1)
        expect(strictReport.lifecycleLeak.byKind['poisoned-bool-lock']).toBe(1)
    })

    it('preserves explicit user overrides in balanced preset and supports clean preset re-resolution via applyPreset', () => {
        const balancedOverride = resolveConfig(undefined, defineConfig({
            lifecycle: { checkFloatingThen: true, ignoreFiles: ['src/ignored.ts'] },
            ioResilience: { checkModuleCache: true },
            testHygiene: { checkRmRetry: true },
        }))
        expect(balancedOverride.preset).toBe('balanced')
        expect(balancedOverride.lifecycle).toEqual({ checkFloatingThen: true, ignoreFiles: ['src/ignored.ts'] })
        expect(balancedOverride.ioResilience).toEqual({ checkModuleCache: true, checkNonUniqueAtomicTmp: false })
        expect(balancedOverride.testHygiene).toEqual({ checkRmRetry: true })

        // Verify explicit checkFloatingThen: true actually triggers floating-then even in balanced preset
        const report = analyzeSources(
            new Map([['src/a.ts', `export function f(p: Promise<void>) { p.then(() => {}) }`]]),
            undefined,
            new Map(),
            undefined,
            balancedOverride,
        )
        expect(report.lifecycleLeak.byKind['floating-then']).toBe(1)

        // applyPreset switches balanced -> strict cleanly WITHOUT leaking balanced's injected false values
        const baseBalanced = resolveConfig(undefined, defineConfig({
            lifecycle: { ignoreFiles: ['src/keep.ts'] },
        }))
        expect(baseBalanced.lifecycle?.checkFloatingThen).toBe(false)

        const upgradedStrict = applyPreset(baseBalanced, 'strict')
        expect(upgradedStrict.preset).toBe('strict')
        expect(upgradedStrict.lifecycle).toEqual({ ignoreFiles: ['src/keep.ts'] })
        expect(upgradedStrict.lifecycle?.checkFloatingThen).toBeUndefined()
        expect(upgradedStrict.ioResilience).toBeUndefined()
        expect(upgradedStrict.testHygiene).toBeUndefined()

        // Toggling back strict -> balanced restores balanced defaults + user ignoreFiles
        const backToBalanced = applyPreset(upgradedStrict, 'balanced')
        expect(backToBalanced.preset).toBe('balanced')
        expect(backToBalanced.lifecycle).toEqual({ ignoreFiles: ['src/keep.ts'], checkFloatingThen: false })
        expect(backToBalanced.ioResilience?.checkModuleCache).toBe(false)
        expect(backToBalanced.ioResilience?.checkNonUniqueAtomicTmp).toBe(false)
        expect(backToBalanced.testHygiene?.checkRmRetry).toBe(false)
    })

    it('disables test-rm-no-retry in balanced preset while keeping test-utc-local-date active, and enables both in strict', () => {
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-preset-test-'))
        try {
            fs.mkdirSync(path.join(tmp, 'src'), { recursive: true })
            fs.mkdirSync(path.join(tmp, 'test'), { recursive: true })
            fs.writeFileSync(path.join(tmp, 'src/a.ts'), 'export const ok = 1\n')
            fs.writeFileSync(
                path.join(tmp, 'test/a.test.ts'),
                [
                    `import * as fs from 'node:fs'`,
                    `import { it, expect } from 'vitest'`,
                    `it('sample', () => {`,
                    `    const d = new Date('2026-01-15')`,
                    `    fs.rmSync('/tmp/archray-sample-dir', { recursive: true, force: true })`,
                    `    expect(d.getFullYear()).toBe(2026)`,
                    `})`,
                ].join('\n'),
            )

            const bal = analyzeRepo(tmp, { includeDead: false, useCache: false, config: resolveConfig(tmp) })
            expect(bal.testHygiene.byKind['test-rm-no-retry']).toBe(0)
            expect(bal.testHygiene.byKind['test-utc-local-date']).toBe(1)

            const str = analyzeRepo(tmp, {
                includeDead: false,
                useCache: false,
                config: resolveConfig(tmp, { preset: 'strict' }),
            })
            expect(str.testHygiene.byKind['test-rm-no-retry']).toBe(1)
            expect(str.testHygiene.byKind['test-utc-local-date']).toBe(1)
        }
        finally {
            fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 })
        }
    })
})

describe('quiet, high-signal L0 reporting', () => {
    it('printPassReceipt emits <= 4 crisp lines with no 35-row table or radar', () => {
        const report = analyzeSources(new Map([['src/ok.ts', 'export const ok = 1\n']]))
        report.deadIncluded = false

        const plainLines = captureLogs(() => printPassReceipt(report, 12, null))
        expect(plainLines.length).toBe(2)
        expect(plainLines[0]).toContain('archray: 1 files,')
        expect(plainLines[0]).toContain('12ms, fast/no-knip, preset: balanced')
        expect(plainLines[1]).toBe('PASS: zero architecture & defect violations.')
        const plainText = plainLines.join('\n')
        expect(plainText).not.toContain('boundaryViolation')
        expect(plainText).not.toContain('Diagnostic Radar')

        const delta: DeltaReceipt = {
            elapsedSec: 5,
            improved: [{ metric: 'ioResilience', before: 3, after: 0, delta: -3 }],
            regressed: [],
            fileRegressions: [],
            unchanged: false,
        }
        const deltaLines = captureLogs(() => printPassReceipt(report, 15, delta))
        expect(deltaLines.length).toBe(3)
        expect(deltaLines[1]).toContain('ioResilience 3->0 (-3)')
        expect(deltaLines[2]).toBe('PASS: zero architecture & defect violations.')
    })

    it('printOverviewReport default mode omits zero metrics & advisory noise, and surfaces prioritized Wave 1-4 findings', () => {
        const dupBody = Array.from({ length: 14 }, (_, i) => `    acc += items[${i}] ? items[${i}] * ${i + 2} : 0`).join('\n')
        const hooks = Array.from({ length: 14 }, (_, i) => `    const [s${i}, setS${i}] = useState(${i})`).join('\n')

        const sources = new Map<string, string>([
            // Advisory noise: cross-file clones + React GodPanel (should stay hidden without --radar)
            ['src/dupA.ts', `export function computeA(items: number[]) {\n    let acc = 0\n${dupBody}\n    return acc\n}`],
            ['src/dupB.ts', `export function computeB(items: number[]) {\n    let acc = 0\n${dupBody}\n    return acc\n}`],
            [
                'src/GodPanel.tsx',
                [
                    `declare function useState<T>(v: T): [T, (x: T) => void]`,
                    `export function GodPanel({ a, b, c, d, e, f, g, h, i, j }: Record<string, any>) {`,
                    hooks,
                    `    return <div>{a}{b}{c}{d}{e}{f}{g}{h}{i}{j}{s0}</div>`,
                    `}`,
                ].join('\n'),
            ],
            // Wave 1-4 defects across platformHygiene (mix of severities), ioResilience (mix + >5 items), lifecycleLeak
            [
                'src/platform.ts',
                [
                    `import * as path from 'node:path'`,
                    `export const tmpPath = '/tmp/hardcoded-dir'`,
                    `export const secret = process.env.API_SECRET ?? 'dev-secret-fallback'`,
                    `export function joinUser(base: string, name: string) {`,
                    `    return path.join(base, path.basename(name))`,
                    `}`,
                ].join('\n'),
            ],
            [
                'src/io.ts',
                [
                    `import * as fs from 'node:fs'`,
                    `export async function f1() { return fetch('https://example.com/1') }`,
                    `export async function f2() { return fetch('https://example.com/2') }`,
                    `export async function f3() { return fetch('https://example.com/3') }`,
                    `export async function f4() { return fetch('https://example.com/4') }`,
                    `export async function f5() { return fetch('https://example.com/5') }`,
                    `export function badStream(p: string) {`,
                    `    const s = fs.createWriteStream(p)`,
                    `    s.write('hi')`,
                    `}`,
                ].join('\n'),
            ],
            [
                'src/lifecycle.ts',
                [
                    `export class Worker {`,
                    `    private busy = false`,
                    `    async run(fn: () => Promise<void>) {`,
                    `        if (this.busy) return`,
                    `        this.busy = true`,
                    `        await fn()`,
                    `        this.busy = false`,
                    `    }`,
                    `}`,
                    `export function fire(p: Promise<void>) { p.then(() => {}) }`,
                ].join('\n'),
            ],
        ])

        const strictCfg = resolveConfig(undefined, { preset: 'strict' })
        const report = analyzeSources(sources, undefined, new Map(), undefined, strictCfg)

        // 1. Default L0 mode (verbose: false, radar: false)
        const quietOut = captureLogs(() => printOverviewReport(report, 25)).join('\n')

        expect(quietOut).toContain('preset: strict')
        expect(quietOut).toContain('other checks at 0; pass --verbose for full table')
        expect(quietOut).not.toContain('Architecture Contract')
        expect(quietOut).not.toContain('boundaryViolation')
        expect(quietOut).not.toContain('staticFileCycle')
        expect(quietOut).not.toContain('Diagnostic Radar')
        expect(quietOut).not.toContain('React Component Complexity')
        expect(quietOut).not.toContain('Expanded Cognitive')
        expect(quietOut).not.toContain('Logic Clones')
        expect(quietOut).toContain('--radar')
        expect(quietOut).toContain('--verbose')

        // Surfaces non-zero Wave 1-4 findings directly in L0 with severity sorting and 5-item cap
        expect(quietOut).toContain('Platform Hygiene (3):')
        const idxBasename = quietOut.indexOf('[unsafe-basename-join] src/platform.ts:')
        const idxSecret = quietOut.indexOf('[hardcoded-secret-fallback] src/platform.ts:')
        const idxPosixTmp = quietOut.indexOf('[posix-tmp-hardcode] src/platform.ts:')
        expect(idxBasename).toBeGreaterThan(-1)
        expect(idxSecret).toBeGreaterThan(idxBasename)
        expect(idxPosixTmp).toBeGreaterThan(idxSecret)

        expect(quietOut).toContain('I/O Resilience (6):')
        const idxStream = quietOut.indexOf('[unguarded-stream] src/io.ts:')
        const idxFetch = quietOut.indexOf('[fetch-without-timeout] src/io.ts:')
        expect(idxStream).toBeGreaterThan(-1)
        expect(idxFetch).toBeGreaterThan(idxStream)
        expect(quietOut).toContain('... (+1 more; run `archray --rule ioResilience`)')

        expect(quietOut).toContain('Lifecycle & Teardown Leaks (2):')
        const idxLock = quietOut.indexOf('[poisoned-bool-lock] src/lifecycle.ts:')
        const idxFloating = quietOut.indexOf('[floating-then] src/lifecycle.ts:')
        expect(idxLock).toBeGreaterThan(-1)
        expect(idxFloating).toBeGreaterThan(idxLock)

        // 2. Verbose + Radar mode restores full table + contract + radar + advisory previews
        const fullOut = captureLogs(() => printOverviewReport(report, 25, null, { verbose: true, radar: true })).join('\n')
        expect(fullOut).toContain('Architecture Contract')
        expect(fullOut).toContain('boundaryViolation')
        expect(fullOut).toContain('staticFileCycle')
        expect(fullOut).toContain('Diagnostic Radar')
        expect(fullOut).toContain('React Component Complexity')
        expect(fullOut).toContain('Logic Clones')
    })

    it('CLI supports --preset, --strict, --verbose, --radar and concise PASS receipts', async () => {
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-cli-preset-'))
        try {
            fs.mkdirSync(path.join(tmp, 'src'), { recursive: true })
            fs.writeFileSync(
                path.join(tmp, 'src/app.ts'),
                `export function run(p: Promise<number>) { p.then(v => console.log(v)) }\n`,
            )

            // Default (balanced) PASSes with crisp 2-line receipt (floating-then disabled in balanced)
            const passRes = await captureCli(['--fast', '--no-cache'], tmp)
            expect(passRes.code).toBe(0)
            const passLines = passRes.stdout.trim().split('\n')
            expect(passLines.length).toBeLessThanOrEqual(3)
            expect(passLines[0]).toContain('preset: balanced')
            expect(passLines[passLines.length - 1]).toBe('PASS: zero architecture & defect violations.')

            // --verbose PASS shows full summary table
            const verboseRes = await captureCli(['--fast', '--no-cache', '--verbose'], tmp)
            expect(verboseRes.code).toBe(0)
            expect(verboseRes.stdout).toContain('boundaryViolation')
            expect(verboseRes.stdout).toContain('PASS: zero architecture & defect violations.')

            // --strict overrides preset at runtime and catches floating-then directly in L0!
            const strictRes = await captureCli(['--fast', '--no-cache', '--strict'], tmp)
            expect(strictRes.code).toBe(1)
            expect(strictRes.stdout).toContain('preset: strict')
            expect(strictRes.stdout).toContain('lifecycleLeak')
            expect(strictRes.stdout).toContain('[floating-then] src/app.ts:1')
            expect(strictRes.stdout).not.toContain('boundaryViolation')

            // Invalid --preset returns exit code 2
            const badRes = await captureCli(['--preset', 'nope'], tmp)
            expect(badRes.code).toBe(2)
            expect(badRes.stderr).toContain('Invalid --preset')

            // --help documents new flags
            const helpRes = await captureCli(['--help'], tmp)
            expect(helpRes.code).toBe(0)
            expect(helpRes.stdout).toContain('--preset')
            expect(helpRes.stdout).toContain('--strict')
            expect(helpRes.stdout).toContain('--verbose')
            expect(helpRes.stdout).toContain('--radar')
        }
        finally {
            fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 3 })
        }
    })

    it('bounds large/messy L0 sections (cycles, hairballs, LCOM4, hub rule grouping, compact details) for tight information density', () => {
        const sources = new Map<string, string>()

        // 5 distinct file cycles (>3 cap in L0)
        for (let i = 0; i < 5; i++) {
            sources.set(`src/cyc/a${i}.ts`, `import { b${i} } from './b${i}'\nexport function a${i}(n: number): number { return n > 0 ? b${i}(n - 1) : 0 }\n`)
            sources.set(`src/cyc/b${i}.ts`, `import { a${i} } from './a${i}'\nexport function b${i}(n: number): number { return n > 0 ? a${i}(n - 1) : 0 }\n`)
        }

        // 6 distinct internal symbol hairballs (>4 cap in L0)
        for (let i = 0; i < 6; i++) {
            sources.set(`src/hair/h${i}.ts`, [
                `export function f1(n: number): number { return n > 0 ? f2(n - 1) : 0 }`,
                `function f2(n: number): number { return n > 0 ? f3(n - 1) : 0 }`,
                `function f3(n: number): number { return n > 0 ? f4(n - 1) : 0 }`,
                `function f4(n: number): number { return n > 0 ? f1(n - 1) : 0 }`,
            ].join('\n'))
        }

        // 1 file with many multi-writer states to exercise hub rule grouping (multiWriter×N)
        const mwLines: string[] = []
        for (let i = 0; i < 6; i++) {
            mwLines.push(`let state${i} = 0`)
            for (let w = 0; w < 5; w++) {
                mwLines.push(`export function write${i}_${w}(v: number) { state${i} = v }`)
            }
        }
        sources.set('src/hub/noisyStore.ts', mwLines.join('\n'))

        const report = analyzeSources(sources)
        const out = captureLogs(() => printOverviewReport(report, 30)).join('\n')

        // File cycles capped at 3 in L0 with drill-down pointer
        expect(out).toContain('File Cycles (5):')
        expect(out).toContain('... (+2 more cycles; run `archray --rule cycle`)')

        // Internal hairballs capped at 4 in L0 with drill-down pointer, and uses `archray` (never hardcoded `bun run arch`)
        expect(out).toContain('Internal Symbol Hairballs (6, top glue symbols):')
        expect(out).toContain('... (+2 more hairballs; run `archray --rule internalCycle`)')
        expect(out).not.toContain('bun run arch')

        // Hub rules grouped cleanly instead of dumping 6 separate `multiWriter(...)` tags
        expect(out).toContain('multiWriter×6')
    })
})
