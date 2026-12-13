import { describe, expect, it } from 'vitest'
import {
    analyzePlatformHygiene,
    EMPTY_PLATFORM_HYGIENE_REPORT,
    type PlatformHygieneConfig,
} from '../src/platformHygiene'

describe('analyzePlatformHygiene', () => {
    describe('forbidden-global', () => {
        const baseConfig: PlatformHygieneConfig = {
            checkCrossPlatform: false,
            forbiddenGlobals: [
                {
                    symbol: 'process.platform',
                    allowedPrefixes: ['electron/platform/'],
                },
                {
                    symbol: 'process.arch',
                    allowedPrefixes: ['electron/platform/'],
                },
                {
                    symbol: 'window.localStorage',
                    scopePrefixes: ['src/'],
                    allowedPrefixes: ['src/storage/'],
                    detail: 'Use storage facade instead of window.localStorage',
                    fix: 'Import from src/storage/prefs.ts',
                },
            ],
        }

        it('detects direct property access, optional chaining, element access, and globalThis prefix', () => {
            const files = new Map<string, string>([
                ['electron/worker.ts', [
                    `const isWin = process.platform === 'win32'`,
                    `const a = process?.arch`,
                    `const b = process['platform']`,
                    `const c = globalThis.process.platform`,
                    `export const out = [isWin, a, b, c]`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, baseConfig)
            expect(report.counts['forbidden-global']).toBe(4)
            expect(report.findings.map(f => ({ line: f.line, symbol: f.symbol }))).toEqual([
                { line: 1, symbol: 'process.platform' },
                { line: 2, symbol: 'process.arch' },
                { line: 3, symbol: 'process.platform' },
                { line: 4, symbol: 'process.platform' },
            ])
        })

        it('detects object destructuring (direct, renamed, assignment, default param, nested)', () => {
            const files = new Map<string, string>([
                ['electron/destructure.ts', [
                    `const { platform } = process`,
                    `const { arch: cpuArch } = process`,
                    `let p: string`,
                    `({ platform: p } = process)`,
                    `function fn({ platform: pf } = process) { return pf }`,
                    `export const out = [platform, cpuArch, p, fn]`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, baseConfig)
            expect(report.counts['forbidden-global']).toBe(4)
            expect(report.findings.map(f => ({ line: f.line, symbol: f.symbol }))).toEqual([
                { line: 1, symbol: 'process.platform' },
                { line: 2, symbol: 'process.arch' },
                { line: 4, symbol: 'process.platform' },
                { line: 5, symbol: 'process.platform' },
            ])
        })

        it('detects nested destructuring for 3-segment dot-paths', () => {
            const files = new Map<string, string>([
                ['electron/env.ts', `const { env: { HOME } } = process\nexport const h = HOME\n`],
            ])
            const report = analyzePlatformHygiene(files, {
                checkCrossPlatform: false,
                forbiddenGlobals: [{ symbol: 'process.env.HOME' }],
            })
            expect(report.findings).toHaveLength(1)
            expect(report.findings[0]!.symbol).toBe('process.env.HOME')
            expect(report.findings[0]!.line).toBe(1)
        })

        it('respects allowedPrefixes, scopePrefixes, and includeTests defaults', () => {
            const files = new Map<string, string>([
                ['electron/platform/os.ts', `export const isMac = process.platform === 'darwin'\n`],
                ['electron/platform/nested/arch.ts', `export const a = process.arch\n`],
                // Outside scopePrefixes for window.localStorage
                ['electron/other.ts', `export const s = window.localStorage.getItem('k')\n`],
                // Inside allowedPrefixes for window.localStorage
                ['src/storage/prefs.ts', `export const s = window.localStorage.getItem('k')\n`],
                // Inside scopePrefixes and outside allowedPrefixes -> MUST flag with custom detail/fix
                ['src/App.tsx', `export const s = window.localStorage.getItem('k')\n`],
                // Test files skipped by default
                ['electron/worker.test.ts', `export const p = process.platform\n`],
                ['test/platform.ts', `export const p = process.platform\n`],
            ])

            const report = analyzePlatformHygiene(files, baseConfig)
            expect(report.findings).toHaveLength(1)
            expect(report.findings[0]).toMatchObject({
                kind: 'forbidden-global',
                file: 'src/App.tsx',
                line: 1,
                symbol: 'window.localStorage',
                detail: 'Use storage facade instead of window.localStorage',
                fix: 'Import from src/storage/prefs.ts',
            })
        })

        it('checks test files when includeTests is true', () => {
            const files = new Map<string, string>([
                ['electron/worker.test.ts', `export const p = process.platform\n`],
            ])
            const report = analyzePlatformHygiene(files, {
                checkCrossPlatform: false,
                forbiddenGlobals: [{ symbol: 'process.platform', includeTests: true }],
            })
            expect(report.findings).toHaveLength(1)
            expect(report.findings[0]!.file).toBe('electron/worker.test.ts')
        })

        it('skips type-only positions, comments, string literals, non-root property chains, and shadowed params', () => {
            const files = new Map<string, string>([
                ['electron/safe.ts', [
                    `// process.platform in a comment`,
                    `const label = 'process.platform'`,
                    `type Plat = typeof process.platform`,
                    `interface Info { p: typeof process.platform }`,
                    `function inspect(obj: { process: { platform: string } }) { return obj.process.platform }`,
                    `function shadowed(process: { platform: string }) { return process.platform }`,
                    `export const ok = [label, inspect, shadowed]`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, baseConfig)
            expect(report.findings).toEqual([])
        })

        it('still flags process.platform when process is re-imported from node:process', () => {
            const files = new Map<string, string>([
                ['electron/reimport.ts', [
                    `import process from 'node:process'`,
                    `export const p = process.platform`,
                ].join('\n')],
            ])
            const report = analyzePlatformHygiene(files, baseConfig)
            expect(report.findings).toHaveLength(1)
            expect(report.findings[0]!.line).toBe(2)
        })
    })

    describe('posix-tmp-hardcode', () => {
        it('flags /tmp and /tmp/... string literals and template literal heads', () => {
            const files = new Map<string, string>([
                ['electron/cache.ts', [
                    `const a = '/tmp'`,
                    `const b = '/tmp/filo-cache.json'`,
                    `const c = \`/tmp/session-\${id}.log\``,
                    `const d = \`/tmp\``,
                    `export const out = [a, b, c, d]`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files)
            expect(report.counts['posix-tmp-hardcode']).toBe(4)
            expect(report.findings.map(f => f.line)).toEqual([1, 2, 3, 4])
            expect(report.findings[0]!.fix).toContain('os.tmpdir()')
        })

        it('does not flag comments, URLs containing /tmp/, non-head template tails, or exempt platformPrefixes', () => {
            const files = new Map<string, string>([
                ['electron/ok.ts', [
                    `// Default path used to be /tmp/foo`,
                    `const url1 = 'http://localhost:3000/tmp/file.txt'`,
                    `const url2 = \`https://example.com/tmp/\${id}\``,
                    `const url3 = 'https://example.com' + '/tmp/file.txt'`,
                    `const url4 = new URL('/tmp/file.txt', 'https://example.com')`,
                    `const rel = \`\${os.tmpdir()}/tmp/sub\``,
                    `const scratchRoots = ['/tmp', '/private/tmp', os.tmpdir()]`,
                    `const similar = '/tmp2/not-tmp'`,
                    `type T = '/tmp/type-only'`,
                    `export const out = [url1, url2, url3, url4, rel, similar]`,
                ].join('\n')],
                ['electron/platform/posix.ts', `export const p = '/tmp/allowed'\n`],
                ['scripts/dev.ts', `export const p = '/tmp/dev'\n`],
                ['site/demo.ts', `export const p = '/tmp/demo'\n`],
                ['electron/cache.test.ts', `export const p = '/tmp/test-fixture'\n`],
            ])

            const report = analyzePlatformHygiene(files, {
                platformPrefixes: ['electron/platform/', 'scripts/', 'site/'],
            })
            expect(report.findings).toEqual([])
        })

        it('skips UI copy / documentation example properties and JSX placeholder while flagging real path usage', () => {
            const files = new Map<string, string>([
                ['src/Form.tsx', [
                    `import fs from 'node:fs'`,
                    `const copy = {`,
                    `    example: '/tmp',`,
                    `    placeholder: '/tmp/work',`,
                    `    label: '/tmp',`,
                    `    hint: '/tmp/cache',`,
                    `    description: '/tmp/desc',`,
                    `    title: '/tmp',`,
                    `    tooltip: '/tmp',`,
                    `    zh: '/tmp',`,
                    `    en: '/tmp',`,
                    `}`,
                    `export function Form() {`,
                    `    fs.writeFileSync('/tmp/foo', 'data')`,
                    `    const dir = '/tmp/work'`,
                    `    return <input placeholder="/tmp" data-dir={dir} title={copy.title} />`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files)
            expect(report.counts['posix-tmp-hardcode']).toBe(2)
            expect(report.findings.map(f => ({ line: f.line, symbol: f.symbol }))).toEqual([
                { line: 14, symbol: '/tmp/foo' },
                { line: 15, symbol: '/tmp/work' },
            ])
        })
    })

    describe('unsafe-shell-spawn', () => {
        it('flags spawn/execFile/spawnSync/execFileSync with shell: true and dynamic command or args', () => {
            const files = new Map<string, string>([
                ['electron/runner.ts', [
                    `import { spawn, execFile, spawnSync, execFileSync } from 'node:child_process'`,
                    `import * as cp from 'node:child_process'`,
                    `export function run(arg: string) {`,
                    `    spawn(\`git log \${arg}\`, { shell: true })`,
                    `    execFile('git ' + arg, { shell: true })`,
                    `    spawnSync('git', ['commit', '-m', \`msg: \${arg}\`], { shell: true })`,
                    `    execFileSync('cmd', ['--flag=' + arg], { shell: true })`,
                    `    const dynamicCmd = \`echo \${arg}\``,
                    `    cp.spawn(dynamicCmd, { shell: true })`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files)
            expect(report.counts['unsafe-shell-spawn']).toBe(5)
            expect(report.findings.map(f => f.line)).toEqual([4, 5, 6, 7, 9])
        })

        it('does not flag static command/args with shell: true, shell: false, dynamic options only, or exempt platformPrefixes', () => {
            const files = new Map<string, string>([
                ['electron/safeSpawn.ts', [
                    `import { spawn, execFileSync } from 'node:child_process'`,
                    `export function run(arg: string, root: string) {`,
                    `    spawn('npm run build', { shell: true })`,
                    `    spawn(\`npm run build\`, { shell: true })`,
                    `    spawn('git', ['status'], { shell: true, cwd: \`\${root}/app\` })`,
                    `    spawn('git', ['commit', '-m', \`msg: \${arg}\`], { shell: false })`,
                    `    spawn('git', ['commit', '-m', \`msg: \${arg}\`])`,
                    `    const staticCmd = 'echo ok'`,
                    `    execFileSync(staticCmd, { shell: true })`,
                    `}`,
                ].join('\n')],
                ['scripts/build.ts', `spawn(\`echo \${x}\`, { shell: true })\n`],
            ])

            const report = analyzePlatformHygiene(files, {
                platformPrefixes: ['scripts/'],
            })
            expect(report.findings).toEqual([])
        })
    })

    describe('unguarded-stdin-write', () => {
        it('flags stdin.write and stdin.end(data) without an error listener on that target', () => {
            const files = new Map<string, string>([
                ['electron/pipe.ts', [
                    `export function sendRaw(child: any, proc: any, data: string) {`,
                    `    child.stdin.write(data)`,
                    `    proc.stdin?.write(data)`,
                    `    child.stdin.end(data)`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files)
            expect(report.counts['unguarded-stdin-write']).toBe(3)
            expect(report.findings.map(f => ({ line: f.line, symbol: f.symbol }))).toEqual([
                { line: 2, symbol: 'child.stdin.write(...)' },
                { line: 3, symbol: 'proc.stdin.write(...)' },
                { line: 4, symbol: 'child.stdin.end(...)' },
            ])
        })

        it('does not flag stdin.end() with no data args or callback-only, or when error listener is registered', () => {
            const files = new Map<string, string>([
                ['electron/pipeSafe.ts', [
                    `export function guardedDirect(child: any, data: string) {`,
                    `    child.stdin.on('error', () => {})`,
                    `    child.stdin.write(data)`,
                    `    child.stdin.end(data)`,
                    `}`,
                    `export function guardedOptional(proc: any, data: string) {`,
                    `    proc.stdin?.once('error', () => {})`,
                    `    proc.stdin?.write(data)`,
                    `}`,
                    `export function guardedAlias(child: any, data: string) {`,
                    `    const { stdin } = child`,
                    `    stdin.on('error', () => {})`,
                    `    child.stdin.write(data)`,
                    `}`,
                    `export function closeOnly(child: any) {`,
                    `    child.stdin.end()`,
                    `    child.stdin?.end(() => {})`,
                    `    child.stdin.end(undefined)`,
                    `}`,
                    `export class Worker {`,
                    `    private proc: any`,
                    `    start() {`,
                    `        this.proc.stdin?.on('error', () => {})`,
                    `    }`,
                    `    send(msg: string) {`,
                    `        this.proc?.stdin?.write(msg)`,
                    `    }`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files)
            expect(report.findings).toEqual([])
        })

        it('does not confuse error listener on a different target or unrelated sibling function', () => {
            const files = new Map<string, string>([
                ['electron/mismatch.ts', [
                    `export function differentTarget(child: any, other: any) {`,
                    `    other.stdin.on('error', () => {})`,
                    `    child.stdin.write('hello')`,
                    `}`,
                    `export function fnA() {`,
                    `    const child: any = getChild()`,
                    `    child.stdin.on('error', () => {})`,
                    `}`,
                    `export function fnB() {`,
                    `    const child: any = getChild()`,
                    `    child.stdin.write('hello')`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files)
            expect(report.counts['unguarded-stdin-write']).toBe(2)
            expect(report.findings.map(f => f.line)).toEqual([3, 11])
        })

        it('recognizes local factory functions and property assignments that attach stdin error listeners while flagging unguarded ones', () => {
            const files = new Map<string, string>([
                ['electron/factory.ts', [
                    `import { spawn } from 'node:child_process'`,
                    `function startGuarded() {`,
                    `    const child = spawn('worker')`,
                    `    child.stdin.on('error', () => {})`,
                    `    return child`,
                    `}`,
                    `function startUnguarded() {`,
                    `    const child = spawn('worker')`,
                    `    return child`,
                    `}`,
                    `let cached: any`,
                    `export function useGuarded() {`,
                    `    cached ??= startGuarded()`,
                    `    cached.stdin.write('ok')`,
                    `}`,
                    `export function useUnguarded() {`,
                    `    const bad = startUnguarded()`,
                    `    bad.stdin.write('boom')`,
                    `}`,
                    `function attachServer(server: any) {`,
                    `    const child = spawn('lsp')`,
                    `    server.child = child`,
                    `    child.stdin?.on('error', () => {})`,
                    `}`,
                    `export function writeServer(server: any, msg: string) {`,
                    `    server.child?.stdin?.write(msg)`,
                    `}`,
                    `export class UnguardedClass {`,
                    `    private child: any = null`,
                    `    start() {`,
                    `        const child = spawn('helper')`,
                    `        this.child = child`,
                    `    }`,
                    `    send(msg: string) {`,
                    `        this.child?.stdin.write(msg)`,
                    `    }`,
                    `}`,
                    `export const refs = [attachServer]`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files)
            expect(report.counts['unguarded-stdin-write']).toBe(2)
            expect(report.findings.map(f => ({ line: f.line, symbol: f.symbol }))).toEqual([
                { line: 18, symbol: 'bad.stdin.write(...)' },
                { line: 35, symbol: 'this.child.stdin.write(...)' },
            ])
        })
    })

    describe('optional ratchet rules', () => {
        const sampleSource = [
            `export async function work(p: Promise<string>) {`,
            `    try {`,
            `        await p`,
            `    } catch {}`,
            `    const a = await p.catch(() => null)`,
            `    const b = await p.catch(() => false)`,
            `    const c = await p.catch(() => '')`,
            `    const d = await p.catch(() => [])`,
            `    const e = await p.catch(() => ({}))`,
            `    const f = await p.catch(() => undefined)`,
            `    const g = await p.catch(() => 0)`,
            `    const h = await p.catch(() => {})`,
            `    const ok = await p.catch(err => { console.error(err); return null })`,
            `    // poll-ok: heartbeat`,
            `    const t1 = setInterval(() => {}, 1000)`,
            `    const t2 = setInterval(() => {}, 5000)`,
            `    const t3 = window.setInterval(() => {}, 2000) // poll-ok: ui clock`,
            `    return [a, b, c, d, e, f, g, h, ok, t1, t2, t3]`,
            `}`,
        ].join('\n')

        it('are disabled by default', () => {
            const files = new Map<string, string>([['src/work.ts', sampleSource]])
            const report = analyzePlatformHygiene(files)
            expect(report.counts['empty-catch']).toBe(0)
            expect(report.counts['sentinel-catch']).toBe(0)
            expect(report.counts['unreasoned-interval']).toBe(0)
        })

        it('detect emptyCatch, sentinelCatch, and intervalWithoutReason when enabled', () => {
            const files = new Map<string, string>([['src/work.ts', sampleSource]])
            const report = analyzePlatformHygiene(files, {
                checkCrossPlatform: false,
                checkEmptyCatch: true,
                checkSentinelCatch: true,
                checkUnreasonedInterval: true,
            })

            expect(report.counts['empty-catch']).toBe(1)
            expect(report.counts['sentinel-catch']).toBe(8)
            expect(report.counts['unreasoned-interval']).toBe(1)

            const intervalFinding = report.findings.find(f => f.kind === 'unreasoned-interval')
            expect(intervalFinding?.line).toBe(16)
        })

        it('supports custom intervalReasonMarker', () => {
            const files = new Map<string, string>([
                ['src/poll.ts', [
                    `// custom-ok: sync`,
                    `const a = setInterval(() => {}, 1000)`,
                    `// poll-ok: wrong marker`,
                    `const b = setInterval(() => {}, 1000)`,
                    `export const out = [a, b]`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, {
                checkCrossPlatform: false,
                checkUnreasonedInterval: true,
                intervalReasonMarker: 'custom-ok:',
            })

            expect(report.findings).toHaveLength(1)
            expect(report.findings[0]!.line).toBe(4)
        })
    })

    describe('config flags and empty report', () => {
        it('returns empty report when enabled is false and respects ignoreFiles', () => {
            const files = new Map<string, string>([
                ['electron/bad.ts', `export const x = '/tmp/a'\n`],
            ])

            expect(analyzePlatformHygiene(files, { enabled: false })).toEqual(EMPTY_PLATFORM_HYGIENE_REPORT)
            expect(analyzePlatformHygiene(files, { ignoreFiles: ['electron/bad.ts'] })).toEqual(
                EMPTY_PLATFORM_HYGIENE_REPORT,
            )
            expect(analyzePlatformHygiene(files, { ignoreFiles: ['electron/'] })).toEqual(
                EMPTY_PLATFORM_HYGIENE_REPORT,
            )
        })
    })
})
