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

        it('respects enforceInPrefixes, allowInPrefixes, allowFiles, test-file defaults, and remelt-ok comments', () => {
            const files = new Map<string, string>([
                // Outside enforceInPrefixes for fileURLToPath
                ['src/utils.ts', `export const p = fileURLToPath('file:///a')\n`],
                // Inside allowInPrefixes
                ['electron/platform/paths.ts', `export const p = fileURLToPath('file:///a')\napp.focus()\n`],
                // Inside allowFiles
                ['electron/safeFileUrl.ts', `export const p = fileURLToPath('file:///a')\n`],
                // Test file skipped by default
                ['electron/loader.test.ts', `export const p = fileURLToPath('file:///a')\napp.focus()\n`],
                // Suppressed by remelt-ok comment
                ['electron/ok.ts', [
                    `// remelt-ok: intentional focus on user click`,
                    `app.focus()`,
                    `fileURLToPath('file:///a') // remelt-ok: static URI`,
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

        it('allows static http/https/mailto literals, safe helpers, protocol/startsWith/regex checks, and remelt-ok comments', () => {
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
                    `    // remelt-ok: pre-validated by trusted caller`,
                    `    shell.openExternal(url)`,
                    `}`,
                ].join('\n')],
            ])

            const report = analyzePlatformHygiene(files, openExtConfig)
            expect(report.findings).toEqual([])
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

        it('allows isDestroyed, canReceive, filtered forEach, try/catch, and remelt-ok comments', () => {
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
                    `    // remelt-ok: guaranteed live during synchronous lifecycle hook`,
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
