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

        it('skips string comparisons, inspection/transformation methods, and switch case clauses while still flagging genuine hardcoded /tmp paths', () => {
            const files = new Map<string, string>([
                ['electron/validate.ts', [
                    `import fs from 'node:fs'`,
                    `import path from 'node:path'`,
                    `export function isPosixTmpPath(text: string): boolean {`,
                    `    return text === '/tmp' || text.startsWith('/tmp/')`,
                    `}`,
                    `export function inspect(text: string, prefix: string, id: string) {`,
                    `    const eq1 = text === '/tmp'`,
                    `    const eq2 = '/tmp/' !== text`,
                    `    const eq3 = text == '/tmp/a'`,
                    `    const eq4 = ('/tmp') != text`,
                    `    const eq5 = text === \`/tmp/\${prefix}\``,
                    `    const m1 = text?.startsWith('/tmp/')`,
                    `    const m2 = text.endsWith('/tmp')`,
                    `    const m3 = text.includes('/tmp/')`,
                    `    const m4 = text.indexOf('/tmp/')`,
                    `    const m5 = text.lastIndexOf('/tmp/')`,
                    `    const m6 = text.replace('/tmp/', '/var/tmp/')`,
                    `    const m7 = text.replaceAll('/tmp/', '')`,
                    `    const m8 = text.split('/tmp/')`,
                    `    const m9 = text.startsWith(\`/tmp/\${prefix}\`)`,
                    `    let mode = ''`,
                    `    switch (text) {`,
                    `        case '/tmp':`,
                    `            mode = 'root'`,
                    `            break`,
                    `        case '/tmp/':`,
                    `            mode = 'slash'`,
                    `            break`,
                    `        case 'write':`,
                    `            return '/tmp/inside-case'`,
                    `    }`,
                    `    fs.writeFileSync('/tmp/foo', 'data')`,
                    `    const p = '/tmp/out.json'`,
                    `    const joined = path.join('/tmp', 'a')`,
                    `    const tmpl = \`/tmp/\${id}\``,
                    `    const recv = '/tmp/recv'.replace('recv', 'other')`,
                    `    return [eq1, eq2, eq3, eq4, eq5, m1, m2, m3, m4, m5, m6, m7, m8, m9, mode, p, joined, tmpl, recv]`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files)
            expect(report.counts['posix-tmp-hardcode']).toBe(6)
            expect(report.findings.map(f => ({ line: f.line, symbol: f.symbol }))).toEqual([
                { line: 30, symbol: '/tmp/inside-case' },
                { line: 32, symbol: '/tmp/foo' },
                { line: 33, symbol: '/tmp/out.json' },
                { line: 34, symbol: '/tmp' },
                { line: 35, symbol: '/tmp/${...}' },
                { line: 36, symbol: '/tmp/recv' },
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

    describe('forbidden-call', () => {
        const callConfig: PlatformHygieneConfig = {
            checkCrossPlatform: false,
            checkOpenExternal: false,
            checkWebContentsSend: false,
            forbiddenCalls: [
                {
                    call: 'fileURLToPath',
                    enforceInPrefixes: ['electron/'],
                    allowInPrefixes: ['electron/platform/'],
                    allowFiles: ['electron/safeFileUrl.ts'],
                    allowInTry: true,
                    detail: 'Raw fileURLToPath throws on malformed or non-file URLs',
                    fix: 'Use safeFileUrlToPath from electron/platform/paths.ts',
                },
                {
                    call: 'app.focus',
                    allowInPrefixes: ['electron/platform/'],
                    detail: 'Direct app.focus() steals focus unexpectedly',
                    fix: 'Use the window focus helper in electron/platform/focus.ts',
                },
            ],
        }

        it('matches bare identifier and namespace calls for single-segment rules, and dotted suffix for member rules', () => {
            const files = new Map<string, string>([
                ['electron/loader.ts', [
                    `import { fileURLToPath } from 'node:url'`,
                    `import * as url from 'node:url'`,
                    `import * as electron from 'electron'`,
                    `import { app } from 'electron'`,
                    `export function load(u: string, win: any) {`,
                    `    const a = fileURLToPath(u)`,
                    `    const b = url.fileURLToPath(u)`,
                    `    app.focus({ steal: true })`,
                    `    electron.app.focus()`,
                    `    win.focus()`,
                    `    return [a, b]`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, callConfig)
            expect(report.counts['forbidden-call']).toBe(4)
            expect(report.findings.map(f => ({ line: f.line, symbol: f.symbol }))).toEqual([
                { line: 6, symbol: 'fileURLToPath' },
                { line: 7, symbol: 'fileURLToPath' },
                { line: 8, symbol: 'app.focus' },
                { line: 9, symbol: 'app.focus' },
            ])
            expect(report.findings[0]!.detail).toBe('Raw fileURLToPath throws on malformed or non-file URLs')
            expect(report.findings[0]!.fix).toBe('Use safeFileUrlToPath from electron/platform/paths.ts')
        })

        it('respects enforceInPrefixes, allowInPrefixes, allowFiles, test-file defaults, and archray-ok comments', () => {
            const files = new Map<string, string>([
                // Outside enforceInPrefixes for fileURLToPath
                ['src/utils.ts', `export const p = fileURLToPath('file:///a')\n`],
                // Inside allowInPrefixes
                ['electron/platform/paths.ts', `export const p = fileURLToPath('file:///a')\napp.focus()\n`],
                // Inside allowFiles
                ['electron/safeFileUrl.ts', `export const p = fileURLToPath('file:///a')\n`],
                // Test file skipped by default
                ['electron/loader.test.ts', `export const p = fileURLToPath('file:///a')\napp.focus()\n`],
                // Suppressed by archray-ok comment
                ['electron/ok.ts', [
                    `// archray-ok: intentional focus on user click`,
                    `app.focus()`,
                    `fileURLToPath('file:///a') // archray-ok: static URI`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, callConfig)
            expect(report.findings).toEqual([])
        })

        it('respects allowInTry for synchronous try/catch while still flagging catch blocks and nested callbacks', () => {
            const files = new Map<string, string>([
                ['electron/tryCheck.ts', [
                    `import { fileURLToPath } from 'node:url'`,
                    `import * as url from 'node:url'`,
                    `export function parse(u: string) {`,
                    `    try {`,
                    `        const a = fileURLToPath(u)`,
                    `        const b = url.fileURLToPath(u)`,
                    `        setTimeout(() => fileURLToPath(u), 0)`,
                    `        return [a, b]`,
                    `    } catch {`,
                    `        return [fileURLToPath(u)]`,
                    `    }`,
                    `}`,
                    `export function noTry(u: string) {`,
                    `    try {`,
                    `        return fileURLToPath(u)`,
                    `    } finally {}`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, callConfig)
            expect(report.counts['forbidden-call']).toBe(3)
            expect(report.findings.map(f => f.line)).toEqual([7, 10, 15])
        })
    })

    describe('unvalidated-open-external', () => {
        const openExtConfig: PlatformHygieneConfig = {
            checkCrossPlatform: false,
            checkWebContentsSend: false,
        }

        it('flags unvalidated Electron shell.openExternal calls across ESM, aliased, namespace, and CJS imports', () => {
            const files = new Map<string, string>([
                ['electron/esm.ts', [
                    `import { shell } from 'electron'`,
                    `export function openRaw(url: string) {`,
                    `    shell.openExternal(url)`,
                    `    shell.openExternal('file:///etc/passwd')`,
                    `    shell.openExternal(new URL(url).toString())`,
                    `}`,
                ].join('\n')],
                ['electron/alias.ts', [
                    `import { shell as electronShell } from 'electron'`,
                    `export function openAliased(url: string) {`,
                    `    electronShell.openExternal(url)`,
                    `}`,
                ].join('\n')],
                ['electron/ns.ts', [
                    `import * as electron from 'electron'`,
                    `export function openNs(url: string) {`,
                    `    electron.shell.openExternal(url)`,
                    `}`,
                ].join('\n')],
                ['electron/cjs.ts', [
                    `const { shell } = require('electron')`,
                    `export function openCjs(url: string) {`,
                    `    shell.openExternal(url)`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, openExtConfig)
            expect(report.counts['unvalidated-open-external']).toBe(6)
            expect(report.findings.map(f => ({ file: f.file, line: f.line }))).toEqual([
                { file: 'electron/alias.ts', line: 3 },
                { file: 'electron/cjs.ts', line: 3 },
                { file: 'electron/esm.ts', line: 3 },
                { file: 'electron/esm.ts', line: 4 },
                { file: 'electron/esm.ts', line: 5 },
                { file: 'electron/ns.ts', line: 3 },
            ])
        })

        it('does not flag renderer IPC openExternal or non-Electron shell objects', () => {
            const files = new Map<string, string>([
                ['src/App.tsx', [
                    `export function Link({ url }: { url: string }) {`,
                    `    window.pi.openExternal(url)`,
                    `    return null`,
                    `}`,
                ].join('\n')],
                ['electron/customShell.ts', [
                    `import { shell } from './localShell'`,
                    `export function run(url: string) {`,
                    `    shell.openExternal(url)`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, openExtConfig)
            expect(report.findings).toEqual([])
        })

        it('allows static http/https/mailto literals, safe helpers, protocol/startsWith/regex checks, and archray-ok comments', () => {
            const files = new Map<string, string>([
                ['electron/safeOpen.ts', [
                    `import { shell } from 'electron'`,
                    `const DOCS_URL = 'https://docs.example.com'`,
                    `export function staticUrls() {`,
                    `    shell.openExternal('https://example.com')`,
                    `    shell.openExternal('http://localhost:3000')`,
                    `    shell.openExternal('mailto:support@example.com')`,
                    `    shell.openExternal(\`https://example.com/guide\`)`,
                    `    shell.openExternal(DOCS_URL)`,
                    `    shell.openExternal(new URL('https://example.com/a').toString())`,
                    `    shell.openExternal(new URL('/docs', 'https://example.com').toString())`,
                    `}`,
                    `export function helperArg(err: Error) {`,
                    `    shell.openExternal(bugReportUrl(err))`,
                    `}`,
                    `export function helperGuard(url: string) {`,
                    `    if (!isSafeExternalUrl(url)) return`,
                    `    shell.openExternal(url)`,
                    `}`,
                    `export function protocolCheck(raw: string) {`,
                    `    const parsed = new URL(raw)`,
                    `    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return`,
                    `    shell.openExternal(parsed.toString())`,
                    `}`,
                    `export function startsWithCheck(url: string) {`,
                    `    if (url.startsWith('https://') || url.startsWith('http://')) {`,
                    `        shell.openExternal(url)`,
                    `    }`,
                    `}`,
                    `export function regexCheck(url: string) {`,
                    `    if (/^https?:/i.test(url)) shell.openExternal(url)`,
                    `}`,
                    `export function commentOverride(url: string) {`,
                    `    // archray-ok: pre-validated by trusted caller`,
                    `    shell.openExternal(url)`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, openExtConfig)
            expect(report.findings).toEqual([])
        })

        it('allows local/module const URL objects and safe string/template literals while still flagging dynamic or mutated URLs', () => {
            const files = new Map<string, string>([
                ['electron/oauth.ts', [
                    `import { shell } from 'electron'`,
                    `const MODULE_URL = new URL('https://accounts.google.com/o/oauth2/v2/auth')`,
                    `export async function openSafe(clientId: string, port: number, email: string, slug: string) {`,
                    `    const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth')`,
                    `    authUrl.searchParams.set('client_id', clientId)`,
                    `    await shell.openExternal(authUrl.toString())`,
                    `    await shell.openExternal(authUrl.href)`,
                    `    await shell.openExternal(String(authUrl))`,
                    `    await shell.openExternal(authUrl as unknown as string)`,
                    `    await shell.openExternal(MODULE_URL.toString())`,
                    `    const localHttp = new URL(\`http://localhost:\${port}/callback\`)`,
                    `    await shell.openExternal(localHttp.toString())`,
                    `    const mailUrl = new URL(\`mailto:\${email}\`)`,
                    `    await shell.openExternal(mailUrl.href)`,
                    `    const tmplHttps = \`https://example.com/docs/\${slug}\``,
                    `    const tmplHttp = \`http://localhost:\${port}/status\``,
                    `    const tmplMail = \`mailto:\${email}?subject=hi\``,
                    `    await shell.openExternal(tmplHttps)`,
                    `    await shell.openExternal(tmplHttp)`,
                    `    await shell.openExternal(tmplMail)`,
                    `}`,
                    `export async function openUnsafe(userUrl: string, base: string) {`,
                    `    const dynUrl = new URL(userUrl)`,
                    `    await shell.openExternal(dynUrl.toString())`,
                    `    await shell.openExternal(dynUrl.href)`,
                    `    await shell.openExternal(String(dynUrl))`,
                    `    const fileUrl = new URL('file:///etc/passwd')`,
                    `    await shell.openExternal(fileUrl.toString())`,
                    `    const dynTmpl = \`\${base}/oauth\``,
                    `    await shell.openExternal(dynTmpl)`,
                    `    let mutableStr = 'https://example.com'`,
                    `    mutableStr = userUrl`,
                    `    await shell.openExternal(mutableStr)`,
                    `    let mutableObj = new URL('https://example.com')`,
                    `    await shell.openExternal(mutableObj.toString())`,
                    `    const mutatedHref = new URL('https://example.com')`,
                    `    mutatedHref.href = userUrl`,
                    `    await shell.openExternal(mutatedHref.toString())`,
                    `    let MODULE_URL = new URL(userUrl)`,
                    `    await shell.openExternal(MODULE_URL.toString())`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, openExtConfig)
            expect(report.counts['unvalidated-open-external']).toBe(9)
            expect(report.findings.map(f => f.line)).toEqual([24, 25, 26, 28, 30, 33, 35, 38, 40])
        })

        it('isolates sibling handlers and supports custom safeExternalUrlHelpers and checkOpenExternal: false', () => {
            const files = new Map<string, string>([
                ['electron/ipc.ts', [
                    `import { ipcMain, shell } from 'electron'`,
                    `ipcMain.handle('open-safe', (_e, url: string) => {`,
                    `    if (!verifyExternalHref(url)) return`,
                    `    return shell.openExternal(url)`,
                    `})`,
                    `ipcMain.handle('open-unsafe', (_e, url: string) => {`,
                    `    return shell.openExternal(url)`,
                    `})`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, {
                ...openExtConfig,
                safeExternalUrlHelpers: ['verifyExternalHref'],
            })
            expect(report.counts['unvalidated-open-external']).toBe(1)
            expect(report.findings[0]!.line).toBe(7)

            const disabled = analyzePlatformHygiene(files, {
                ...openExtConfig,
                checkOpenExternal: false,
            })
            expect(disabled.findings).toEqual([])
        })
    })

    describe('unguarded-webcontents-send', () => {
        const wcConfig: PlatformHygieneConfig = {
            checkCrossPlatform: false,
            checkOpenExternal: false,
        }

        it('flags unguarded *.webContents.send and *.webContents?.send calls', () => {
            const files = new Map<string, string>([
                ['electron/notify.ts', [
                    `export function emit(win: any, other: any, data: unknown) {`,
                    `    win.webContents.send('ev', data)`,
                    `    other.webContents?.send('ev', data)`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, wcConfig)
            expect(report.counts['unguarded-webcontents-send']).toBe(2)
            expect(report.findings.map(f => ({ line: f.line, symbol: f.symbol }))).toEqual([
                { line: 2, symbol: 'win.webContents.send(...)' },
                { line: 3, symbol: 'other.webContents.send(...)' },
            ])
        })

        it('allows isDestroyed, canReceive, filtered forEach, try/catch, and archray-ok comments', () => {
            const files = new Map<string, string>([
                ['electron/notifySafe.ts', [
                    `export function guardDestroyed(win: any, data: unknown) {`,
                    `    if (win.isDestroyed()) return`,
                    `    win.webContents.send('ev', data)`,
                    `}`,
                    `export function guardWebContentsDestroyed(win: any, data: unknown) {`,
                    `    if (!win.webContents.isDestroyed()) win.webContents.send('ev', data)`,
                    `}`,
                    `export function guardCanReceive(win: any, data: unknown) {`,
                    `    if (canReceive(win)) win.webContents.send('ev', data)`,
                    `}`,
                    `export function guardFiltered(windows: any[], data: unknown) {`,
                    `    windows.filter(w => !w.isDestroyed()).forEach(w => {`,
                    `        w.webContents.send('ev', data)`,
                    `    })`,
                    `}`,
                    `export function guardTryCatch(win: any, data: unknown) {`,
                    `    try {`,
                    `        win.webContents.send('ev', data)`,
                    `    } catch {}`,
                    `}`,
                    `export function guardComment(win: any, data: unknown) {`,
                    `    // archray-ok: guaranteed live during synchronous lifecycle hook`,
                    `    win.webContents.send('ev', data)`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, wcConfig)
            expect(report.findings).toEqual([])
        })

        it('resolves same-file helper functions and class methods/getters while flagging unguarded helpers', () => {
            const files = new Map<string, string>([
                ['electron/hub.ts', [
                    `function getLiveWindow(win: any) {`,
                    `    return win && !win.isDestroyed() ? win : null`,
                    `}`,
                    `export function notifyOne(win: any, msg: string) {`,
                    `    const target = getLiveWindow(win)`,
                    `    target?.webContents.send('msg', msg)`,
                    `}`,
                    `export class WindowHub {`,
                    `    private entries: any[] = []`,
                    `    private liveEntries() {`,
                    `        return this.entries.filter(e => canReceive(e.win))`,
                    `    }`,
                    `    private get aliveWindows() {`,
                    `        return this.entries.map(e => e.win).filter(w => !w.isDestroyed())`,
                    `    }`,
                    `    private allEntries() {`,
                    `        return this.entries`,
                    `    }`,
                    `    broadcastLive(ch: string, data: unknown) {`,
                    `        for (const entry of this.liveEntries()) {`,
                    `            entry.win.webContents.send(ch, data)`,
                    `        }`,
                    `    }`,
                    `    broadcastGetter(ch: string, data: unknown) {`,
                    `        this.aliveWindows.forEach(w => w.webContents.send(ch, data))`,
                    `    }`,
                    `    broadcastUnsafe(ch: string, data: unknown) {`,
                    `        for (const entry of this.allEntries()) {`,
                    `            entry.win.webContents.send(ch, data)`,
                    `        }`,
                    `    }`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, wcConfig)
            expect(report.counts['unguarded-webcontents-send']).toBe(1)
            expect(report.findings[0]).toMatchObject({
                kind: 'unguarded-webcontents-send',
                line: 29,
                symbol: 'entry.win.webContents.send(...)',
            })
        })

        it('isolates sibling methods, flags async callbacks and try/finally without catch, and supports custom safeWindowGuards', () => {
            const files = new Map<string, string>([
                ['electron/edge.ts', [
                    `export class Pane {`,
                    `    safe(win: any) {`,
                    `        if (!win.isDestroyed()) win.webContents.send('ok')`,
                    `    }`,
                    `    unsafeSibling(win: any) {`,
                    `        win.webContents.send('bad')`,
                    `    }`,
                    `    unsafeTimer(win: any) {`,
                    `        if (!win.isDestroyed()) {`,
                    `            setTimeout(() => win.webContents.send('delayed'), 50)`,
                    `        }`,
                    `    }`,
                    `    unsafeFinally(win: any) {`,
                    `        try {`,
                    `            win.webContents.send('no-catch')`,
                    `        } finally {}`,
                    `    }`,
                    `    customGuard(win: any) {`,
                    `        if (isWindowAlive(win)) win.webContents.send('custom')`,
                    `    }`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, {
                ...wcConfig,
                safeWindowGuards: ['isDestroyed', 'isWindowAlive'],
            })
            expect(report.counts['unguarded-webcontents-send']).toBe(3)
            expect(report.findings.map(f => f.line)).toEqual([6, 10, 15])

            const disabled = analyzePlatformHygiene(files, {
                ...wcConfig,
                checkWebContentsSend: false,
            })
            expect(disabled.findings).toEqual([])
        })
    })

    describe('unsafe-basename-join', () => {
        const basenameConfig: PlatformHygieneConfig = {
            checkCrossPlatform: false,
            checkOpenExternal: false,
            checkWebContentsSend: false,
        }

        it('flags inline and variable path.basename() passed to path.join/resolve without dot-dot validation', () => {
            const files = new Map<string, string>([
                ['electron/store.ts', [
                    `import path from 'node:path'`,
                    `export function inlineDir(base: string, id: string) {`,
                    `    return path.join(base, path.basename(id), 'images')`,
                    `}`,
                    `export function varDir(base: string, id: string) {`,
                    `    const name = path.basename(id)`,
                    `    return path.resolve(base, name)`,
                    `}`,
                    `export function arrayFlow(base: string, id: string, live: { id: string }[]) {`,
                    `    const name = path.basename(id)`,
                    `    const target = live.find(i => i.id === name)`,
                    `    const ids = target ? [target.id] : [name]`,
                    `    return ids.map(itemId => path.join(base, itemId))`,
                    `}`,
                    `export function partialGuard(base: string, id: string) {`,
                    `    const name = path.basename(id)`,
                    `    if (!name || name === '.trash') return null`,
                    `    return path.join(base, name)`,
                    `}`,
                ].join('\n')],
                ['electron/named.ts', [
                    `import { basename, join } from 'node:path'`,
                    `export function load(base: string, id: string) {`,
                    `    const seg = basename(id)`,
                    `    return join(base, seg)`,
                    `}`,
                ].join('\n')],
                ['electron/cjs.ts', [
                    `const { basename, resolve } = require('node:path')`,
                    `export function load(base: string, id: string) {`,
                    `    return resolve(base, basename(id))`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, basenameConfig)
            expect(report.counts['unsafe-basename-join']).toBe(6)
            expect(report.findings.map(f => ({ file: f.file, line: f.line }))).toEqual([
                { file: 'electron/cjs.ts', line: 3 },
                { file: 'electron/named.ts', line: 3 },
                { file: 'electron/store.ts', line: 3 },
                { file: 'electron/store.ts', line: 6 },
                { file: 'electron/store.ts', line: 10 },
                { file: 'electron/store.ts', line: 16 },
            ])
        })

        it('allows validated basenames, safe path idioms, archray-ok comments, and config toggle', () => {
            const files = new Map<string, string>([
                ['electron/safe.ts', [
                    `import path, { basename, dirname } from 'node:path'`,
                    `import { realpath } from 'node:fs/promises'`,
                    `function inRepo(root: string, file: string) {`,
                    `    const abs = path.resolve(root, file)`,
                    `    if (!abs.startsWith(root + path.sep)) throw new Error('outside')`,
                    `    return path.relative(root, abs)`,
                    `}`,
                    `export function guardEq(base: string, id: string) {`,
                    `    const name = path.basename(id)`,
                    `    if (!name || name === '.' || name === '..') throw new Error('bad')`,
                    `    return path.join(base, name)`,
                    `}`,
                    `export function guardRegexDots(base: string, id: string) {`,
                    `    const name = path.basename(id)`,
                    `    if (/^\\.\\.?$/.test(name)) throw new Error('bad')`,
                    `    return path.join(base, name)`,
                    `}`,
                    `export function guardAllowlist(base: string, id: string) {`,
                    `    const name = path.basename(id)`,
                    `    if (!/^[a-zA-Z0-9_-]+$/.test(name)) throw new Error('bad')`,
                    `    return path.join(base, name)`,
                    `}`,
                    `export function guardIncludes(base: string, id: string) {`,
                    `    const name = path.basename(id)`,
                    `    if (name.includes('..')) throw new Error('bad')`,
                    `    return path.join(base, name)`,
                    `}`,
                    `export function guardArrayIncludes(base: string, id: string) {`,
                    `    const name = path.basename(id)`,
                    `    if (['.', '..'].includes(name)) throw new Error('bad')`,
                    `    return path.join(base, name)`,
                    `}`,
                    `export function guardRelative(base: string, id: string) {`,
                    `    const target = path.join(base, path.basename(id))`,
                    `    const rel = path.relative(base, target)`,
                    `    if (rel.startsWith('..')) throw new Error('escape')`,
                    `    return target`,
                    `}`,
                    `export function displayOnly(id: string) {`,
                    `    const name = path.basename(id)`,
                    `    return \`Task: \${name}\``,
                    `}`,
                    `export function prefixedTemplate(base: string, file: string) {`,
                    `    return path.join(base, \`\${path.basename(file)}.png\`)`,
                    `}`,
                    `export function staticLiteral(base: string) {`,
                    `    return path.join(base, path.basename('/a/b/c.txt'))`,
                    `}`,
                    `export async function realpathRejoin(file: string) {`,
                    `    const folder = await realpath(path.dirname(file))`,
                    `    return path.join(folder, path.basename(file))`,
                    `}`,
                    `export function promiseRejoin(dir: string) {`,
                    `    return realpath(path.dirname(dir)).then(r => path.join(r, path.basename(dir)))`,
                    `}`,
                    `export function fromUrlPathname(base: string, selfUrl: string) {`,
                    `    const file = path.basename(new URL(selfUrl).pathname)`,
                    `    return path.join(base, file)`,
                    `}`,
                    `export function fromContainmentHelper(root: string, tmp: string, file: string, origPath?: string) {`,
                    `    const rel = inRepo(root, file)`,
                    `    const head = origPath ? inRepo(root, origPath) : rel`,
                    `    return path.join(tmp, path.basename(head))`,
                    `}`,
                    `export function stemAndParent(root: string, sessionFile: string) {`,
                    `    const session = basename(sessionFile, '.jsonl')`,
                    `    const project = basename(dirname(sessionFile))`,
                    `    return path.join(root, project, session)`,
                    `}`,
                    `export function suppressed(base: string, id: string) {`,
                    `    // archray-ok: pre-validated by caller`,
                    `    const name = path.basename(id)`,
                    `    return path.join(base, name)`,
                    `}`,
                ].join('\n')],
                ['src/customBasename.ts', [
                    `import { basename } from './utils'`,
                    `import path from 'node:path'`,
                    `export const p = (dir: string, id: string) => path.join(dir, basename(id))`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, basenameConfig)
            expect(report.findings).toEqual([])

            const unsafeFile = new Map<string, string>([
                ['electron/bad.ts', `import path from 'node:path'\nexport const f = (d: string, id: string) => path.join(d, path.basename(id))\n`],
            ])
            expect(analyzePlatformHygiene(unsafeFile, { ...basenameConfig, checkUnsafeBasenameJoin: false }).findings).toEqual([])
        })
    })

    describe('non-ascii-header-json', () => {
        const hdrConfig: PlatformHygieneConfig = {
            checkCrossPlatform: false,
            checkOpenExternal: false,
            checkWebContentsSend: false,
        }

        it('flags headers.set(..., JSON.stringify(...)) for Headers instances and header-named receivers', () => {
            const files = new Map<string, string>([
                ['team/src/routes.ts', [
                    `export function handle(req: Request, user: unknown) {`,
                    `    const headers = new Headers(req.headers)`,
                    `    headers.set('x-filo-user', JSON.stringify(user))`,
                    `    const h = new Headers()`,
                    `    h.set('x-meta', JSON.stringify(user))`,
                    `    const payload = JSON.stringify(user)`,
                    `    reqHeaders.set('x-payload', payload)`,
                    `    res.headers.set('x-res', JSON.stringify(user))`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, hdrConfig)
            expect(report.counts['non-ascii-header-json']).toBe(4)
            expect(report.findings.map(f => f.line)).toEqual([3, 5, 7, 8])
        })

        it('does not flag ASCII-encoded JSON, non-header Maps, archray-ok comments, or disabled config', () => {
            const files = new Map<string, string>([
                ['team/src/safe.ts', [
                    `export function handle(req: Request, user: unknown) {`,
                    `    const headers = new Headers(req.headers)`,
                    `    headers.set('x-filo-user', encodeURIComponent(JSON.stringify(user)))`,
                    `    headers.set('x-filo-b64', Buffer.from(JSON.stringify(user)).toString('base64'))`,
                    `    // archray-ok: payload is guaranteed ASCII numeric ids`,
                    `    headers.set('x-ids', JSON.stringify([1, 2, 3]))`,
                    `    const threadMap = new Map<string, string>()`,
                    `    threadMap.set('a', JSON.stringify(user))`,
                    `    const hdrMap = new Map<string, string>()`,
                    `    hdrMap.set('a', JSON.stringify(user))`,
                    `    const fakeHeaders = new Map<string, string>()`,
                    `    fakeHeaders.set('a', JSON.stringify(user))`,
                    `}`,
                ].join('\n')],
            ])

            expect(analyzePlatformHygiene(files, hdrConfig).findings).toEqual([])

            const bad = new Map<string, string>([
                ['team/src/bad.ts', `const headers = new Headers(); headers.set('x', JSON.stringify({ a: '中文' }))\n`],
            ])
            expect(analyzePlatformHygiene(bad, { ...hdrConfig, checkNonAsciiHeaderJson: false }).findings).toEqual([])
        })
    })

    describe('hardcoded-secret-fallback', () => {
        const secretConfig: PlatformHygieneConfig = {
            checkCrossPlatform: false,
            checkOpenExternal: false,
            checkWebContentsSend: false,
        }

        it('flags non-empty hardcoded literal fallbacks for secret env vars', () => {
            const files = new Map<string, string>([
                ['team/src/http.ts', [
                    `export function secrets(env: Record<string, string | undefined>) {`,
                    `    const a = env.BLOB_SECRET ?? 'filo-team-default-blob-cap-key'`,
                    `    const b = process.env.JWT_KEY || 'dev-jwt'`,
                    `    const c = process.env.SIGNING_KEY ?? 'dev-signing'`,
                    `    const d = env.HMAC_KEY || 'hmac-default'`,
                    `    const e = env.CAP_KEY ?? 'cap-default'`,
                    `    const f = env.PRIVATE_KEY || 'priv-default'`,
                    `    const g = env.AUTH_SECRET?.trim() || 'auth-default'`,
                    `    return [a, b, c, d, e, f, g]`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, secretConfig)
            expect(report.counts['hardcoded-secret-fallback']).toBe(7)
            expect(report.findings.map(f => f.line)).toEqual([2, 3, 4, 5, 6, 7, 8])
        })

        it('does not flag empty string fallbacks, non-secret env vars, dynamic fallbacks, archray-ok, or disabled config', () => {
            const files = new Map<string, string>([
                ['team/src/safe.ts', [
                    `export function safe(env: Record<string, string | undefined>, loadKey: () => string) {`,
                    `    const a = env.BLOB_SECRET ?? ''`,
                    `    const b = process.env.AUTH_SECRET || ''`,
                    `    const c = env.APP_NAME ?? 'filo'`,
                    `    const d = process.env.LOG_LEVEL || 'info'`,
                    `    const e = env.BLOB_SECRET ?? loadKey()`,
                    `    const f = maskSecret(env.BLOB_SECRET) ?? '***'`,
                    `    // archray-ok: local dev emulator only`,
                    `    const g = env.JWT_KEY ?? 'local-dev-only'`,
                    `    return [a, b, c, d, e, f, g]`,
                    `}`,
                ].join('\n')],
            ])

            expect(analyzePlatformHygiene(files, secretConfig).findings).toEqual([])

            const bad = new Map<string, string>([
                ['team/src/bad.ts', `export const k = process.env.AUTH_SECRET ?? 'default-secret'\n`],
            ])
            expect(analyzePlatformHygiene(bad, { ...secretConfig, checkHardcodedSecretFallback: false }).findings).toEqual([])
        })
    })

    describe('windows-env-path-spread', () => {
        const pathSpreadConfig: PlatformHygieneConfig = {
            checkOpenExternal: false,
            checkWebContentsSend: false,
            platformPrefixes: ['electron/platform/', 'scripts/'],
        }

        it('flags { ...process.env, PATH: ... } with any casing or key order', () => {
            const files = new Map<string, string>([
                ['electron/runner.ts', [
                    `export function makeEnvs(p: string) {`,
                    `    const a = { ...process.env, PATH: p }`,
                    `    const b = { ...process.env, Path: p }`,
                    `    const c = { PATH: p, ...process.env }`,
                    `    const d = {`,
                    `        ...process.env as Record<string, string>,`,
                    `        'PATH': p,`,
                    `    }`,
                    `    return [a, b, c, d]`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, pathSpreadConfig)
            expect(report.counts['windows-env-path-spread']).toBe(4)
            expect(report.findings.map(f => f.line)).toEqual([2, 3, 4, 5])
        })

        it('skips non-PATH spreads, computed keys, platformPrefixes, tests, archray-ok, and disabled toggles', () => {
            const files = new Map<string, string>([
                ['electron/safe.ts', [
                    `export function ok(p: string, customEnv: Record<string, string>, pathKey: string) {`,
                    `    const a = { ...process.env, NODE_ENV: 'test' }`,
                    `    const b = { ...customEnv, PATH: p }`,
                    `    const c = { ...process.env, [pathKey]: p }`,
                    `    // archray-ok: posix-only branch`,
                    `    const d = { ...process.env, PATH: p }`,
                    `    const e = {`,
                    `        ...process.env,`,
                    `        PATH: p, // archray-ok: normalized downstream`,
                    `    }`,
                    `    return [a, b, c, d, e]`,
                    `}`,
                ].join('\n')],
                ['electron/platform/posix.ts', `export const env = { ...process.env, PATH: '/usr/bin' }\n`],
                ['scripts/run.ts', `export const env = { ...process.env, PATH: '/usr/bin' }\n`],
                ['electron/runner.test.ts', `export const env = { ...process.env, PATH: '/usr/bin' }\n`],
            ])

            expect(analyzePlatformHygiene(files, pathSpreadConfig).findings).toEqual([])

            const bad = new Map<string, string>([
                ['electron/bad.ts', `export const env = { ...process.env, PATH: '/usr/bin' }\n`],
            ])
            expect(analyzePlatformHygiene(bad, { ...pathSpreadConfig, checkWindowsEnvPathSpread: false }).findings).toEqual([])
            expect(analyzePlatformHygiene(bad, { ...pathSpreadConfig, checkCrossPlatform: false }).findings).toEqual([])
        })
    })

    describe('unsafe-home-path', () => {
        const homeConfig: PlatformHygieneConfig = {
            checkOpenExternal: false,
            checkWebContentsSend: false,
            platformPrefixes: ['electron/platform/', 'scripts/'],
        }

        it('flags bare process.env.HOME, unguarded startsWith(homedir()), and dynamic replace(/^~/, home)', () => {
            const files = new Map<string, string>([
                ['electron/homeBugs.ts', [
                    `import os, { homedir } from 'node:os'`,
                    `import path from 'node:path'`,
                    `export function traps(p: string, homeArg: string) {`,
                    `    const a = \`\${process.env.HOME ?? ''}/docs\``,
                    `    const b = process.env.HOME || ''`,
                    `    const c = process.env['HOME']`,
                    `    const d = p.startsWith(homedir()) ? '~' : p`,
                    `    const e = p.startsWith(os.homedir())`,
                    `    const home = os.homedir()`,
                    `    const f = p.startsWith(home)`,
                    `    const resolvedHome = path.resolve(os.homedir())`,
                    `    const g = p.startsWith(resolvedHome)`,
                    `    const h = p.replace(/^~(?=\\/|$)/, homeArg)`,
                    `    const i = p.replace(/^~(?=\\/)/, process.env.TEST_HOME || os.homedir())`,
                    `    return [a, b, c, d, e, f, g, h, i]`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, homeConfig)
            expect(report.counts['unsafe-home-path']).toBe(9)
            expect(report.findings.map(f => f.line)).toEqual([4, 5, 6, 7, 8, 10, 12, 13, 14])
        })

        it('allows Windows fallbacks, boundary-guarded startsWith, literal/callback replace, platformPrefixes, tests, archray-ok, and toggles', () => {
            const files = new Map<string, string>([
                ['electron/homeSafe.ts', [
                    `import os, { homedir } from 'node:os'`,
                    `import path from 'node:path'`,
                    `export function safeEnv() {`,
                    `    const a = process.env.HOME || process.env.USERPROFILE`,
                    `    const b = process.env.HOME ?? process.env.USERPROFILE`,
                    `    const c = process.env.HOME ?? os.homedir()`,
                    `    const d = process.env.HOME || homedir()`,
                    `    return [a, b, c, d]`,
                    `}`,
                    `export function safeStartsWithSep(p: string) {`,
                    `    const home = os.homedir()`,
                    `    return p === home || p.startsWith(home + path.sep) || p.startsWith(\`\${home}/\`)`,
                    `}`,
                    `export function safeStartsWithCharCheck(p: string) {`,
                    `    const home = homedir()`,
                    `    return p.startsWith(home) && (p.length === home.length || p[home.length] === '/')`,
                    `}`,
                    `export function safeStartsWithRelative(p: string) {`,
                    `    const home = os.homedir()`,
                    `    const rel = path.relative(home, p)`,
                    `    return p.startsWith(home) && !rel.startsWith('..')`,
                    `}`,
                    `export function safeReplace(p: string, home: string) {`,
                    `    const a = p.replace(/^~(?=\\/)/, '$HOME')`,
                    `    const b = p.replace(/^~(?=\\/|$)/, () => home)`,
                    `    const replacer = () => home`,
                    `    const c = p.replace(/^~/, replacer)`,
                    `    return [a, b, c]`,
                    `}`,
                    `export function suppressed(p: string, home: string) {`,
                    `    // archray-ok: intentional`,
                    `    const a = process.env.HOME`,
                    `    // archray-ok: intentional`,
                    `    const b = p.startsWith(homedir())`,
                    `    // archray-ok: intentional`,
                    `    const c = p.replace(/^~/, home)`,
                    `    return [a, b, c]`,
                    `}`,
                ].join('\n')],
                ['electron/platform/posix.ts', `export const h = process.env.HOME\n`],
                ['scripts/dev.ts', `export const h = process.env.HOME\n`],
                ['electron/home.test.ts', `export const h = process.env.HOME\n`],
            ])

            expect(analyzePlatformHygiene(files, homeConfig).findings).toEqual([])

            const bad = new Map<string, string>([
                ['electron/bad.ts', `export const h = process.env.HOME\n`],
            ])
            expect(analyzePlatformHygiene(bad, { ...homeConfig, checkUnsafeHomePath: false }).findings).toEqual([])
            expect(analyzePlatformHygiene(bad, { ...homeConfig, checkCrossPlatform: false }).findings).toEqual([])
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
