import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, expect, it } from 'vitest'
import {
    analyzeIoResilience,
    analyzeIoResilienceSource,
    EMPTY_IO_RESILIENCE_REPORT,
    type IoResilienceConfig,
} from '../src/ioResilience'

function scan(code: string, rel = 'src/service.ts', config?: IoResilienceConfig) {
    return analyzeIoResilienceSource(rel, code, config)
}

describe('ioResilience — 1. fetch-without-timeout', () => {
    it('flags bare fetch(), globalThis.fetch(), window.fetch(), object literal without signal, and undici/node-fetch imports', () => {
        const code = [
            `import { fetch } from 'undici'`,
            `export async function run(url: string) {`,
            `    await fetch(url)`,
            `    await fetch(url, { method: 'POST', body: '{}' })`,
            `    await fetch(url, undefined)`,
            `    await globalThis.fetch(url)`,
            `    await window.fetch(url, { headers: { 'x-a': '1' } })`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, severity: f.severity, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'fetch-without-timeout', severity: 'error', line: 3, symbol: 'fetch(...)' },
            { kind: 'fetch-without-timeout', severity: 'error', line: 4, symbol: 'fetch(...)' },
            { kind: 'fetch-without-timeout', severity: 'error', line: 5, symbol: 'fetch(...)' },
            { kind: 'fetch-without-timeout', severity: 'error', line: 6, symbol: 'globalThis.fetch(...)' },
            { kind: 'fetch-without-timeout', severity: 'error', line: 7, symbol: 'window.fetch(...)' },
        ])
    })

    it('flags default import from node-fetch without timeout', () => {
        const code = [
            `import fetch from 'node-fetch'`,
            `export async function get(url: string) {`,
            `    return fetch(url)`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings).toHaveLength(1)
        expect(findings[0]).toMatchObject({
            kind: 'fetch-without-timeout',
            severity: 'error',
            line: 3,
            symbol: 'fetch(...)',
        })
    })

    it('does NOT flag fetch with signal, spread init, dynamic init expression, or Request with signal', () => {
        const code = [
            `export async function safeFetch(url: string, init: RequestInit, buildInit: () => RequestInit) {`,
            `    const controller = new AbortController()`,
            `    const { signal } = controller`,
            `    await fetch(url, { signal })`,
            `    await fetch(url, { method: 'POST', signal: AbortSignal.timeout(5000) })`,
            `    await fetch(url, { method: 'GET', ...init })`,
            `    await fetch(url, init)`,
            `    await fetch(url, buildInit())`,
            `    await fetch(new Request(url, { signal: AbortSignal.timeout(1000) }))`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('ignores locally declared, parameterized, custom-imported, and method-call fetch()', () => {
        const customImport = [
            `import { fetch } from './httpClient'`,
            `export async function run() {`,
            `    return fetch('https://example.com')`,
            `}`,
        ].join('\n')
        expect(scan(customImport)).toEqual([])

        const shadowedScopes = [
            `function fetch(url: string) { return Promise.resolve(url) }`,
            `export async function a() { return fetch('https://a.test') }`,
            `export async function b(fetch: (u: string) => Promise<Response>) {`,
            `    return fetch('https://b.test')`,
            `}`,
            `export async function c(client: { fetch: (u: string) => Promise<void> }) {`,
            `    const fetch = (u: string) => client.fetch(u)`,
            `    await fetch('https://c.test')`,
            `    await client.fetch('https://d.test')`,
            `}`,
        ].join('\n')
        expect(scan(shadowedScopes)).toEqual([])
    })
})

describe('ioResilience — 2. spawn-without-error-handler', () => {
    it('flags fire-and-forget spawn(), spawn().unref(), and local child without error listener', () => {
        const code = [
            `import { spawn } from 'node:child_process'`,
            `import * as cp from 'child_process'`,
            `export function launch(url: string) {`,
            `    spawn('open', [url])`,
            `    spawn('open', [url], { detached: true }).unref()`,
            `    const p = cp.spawn('git', ['status'])`,
            `    p.on('close', () => {})`,
            `    p.stdin?.on('error', () => {})`,
            `    const detached = spawn('helper')`,
            `    detached.unref()`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'spawn-without-error-handler', line: 4, symbol: 'spawn(...)' },
            { kind: 'spawn-without-error-handler', line: 5, symbol: 'spawn(...)' },
            { kind: 'spawn-without-error-handler', line: 6, symbol: 'cp.spawn(...)' },
            { kind: 'spawn-without-error-handler', line: 9, symbol: 'spawn(...)' },
        ])
    })

    it('flags aliased spawn import and class field without error listener', () => {
        const code = [
            `import { spawn as launchProc } from 'node:child_process'`,
            `export class Runner {`,
            `    private proc: any = null`,
            `    start() {`,
            `        this.proc = launchProc('worker')`,
            `        this.proc.on('exit', () => {})`,
            `    }`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings).toHaveLength(1)
        expect(findings[0]).toMatchObject({
            kind: 'spawn-without-error-handler',
            line: 5,
            symbol: 'launchProc(...)',
        })
    })

    it('does NOT flag spawn with .on("error"), .once("error"), chained .on("error"), returned, or passed to helper', () => {
        const code = [
            `import { spawn } from 'node:child_process'`,
            `export function directReturn() {`,
            `    return spawn('git', ['status'])`,
            `}`,
            `export const conciseArrow = () => spawn('git', ['status'])`,
            `export function varReturn() {`,
            `    const child = spawn('git', ['status'])`,
            `    return child`,
            `}`,
            `export function passedToHelper(watchChild: (c: any) => void) {`,
            `    const child = spawn('git', ['status'])`,
            `    watchChild(child)`,
            `    watchChild(spawn('ls'))`,
            `}`,
            `export function guardedListeners() {`,
            `    spawn('open', ['https://example.com']).on('error', () => {}).unref()`,
            `    const a = spawn('cmd1')`,
            `    a.on('error', () => {})`,
            `    const b = spawn('cmd2')`,
            `    b.once('error', () => {})`,
            `}`,
            `export class SafeRunner {`,
            `    private child: any = null`,
            `    start() {`,
            `        this.child = spawn('daemon')`,
            `        this.bind()`,
            `    }`,
            `    private bind() {`,
            `        this.child?.on('error', () => {})`,
            `    }`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('ignores spawn() not imported from child_process / node:child_process', () => {
        const code = [
            `import { spawn } from './pty'`,
            `export function run() {`,
            `    spawn('bash', [])`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — 3. non-atomic-json-write', () => {
    it('flags direct JSON writeFile / writeFileSync via fs, fs.promises, and node:fs/promises', () => {
        const code = [
            `import * as fs from 'node:fs'`,
            `import * as fsp from 'node:fs/promises'`,
            `import { writeFileSync } from 'fs'`,
            `import * as path from 'node:path'`,
            `export async function saveAll(dir: string, state: unknown, rawJson: string) {`,
            `    fs.writeFileSync(path.join(dir, 'state.json'), JSON.stringify(state))`,
            `    await fsp.writeFile(path.join(dir, 'settings.json'), rawJson)`,
            `    await fs.promises.writeFile(path.join(dir, 'config.json'), JSON.stringify(state, null, 2))`,
            `    const serialized = JSON.stringify(state)`,
            `    writeFileSync(path.join(dir, 'cache'), serialized)`,
            `    fs.writeFileSync(path.join(dir, 'template.json'), JSON.stringify(state))`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'non-atomic-json-write', line: 6, symbol: 'fs.writeFileSync(...)' },
            { kind: 'non-atomic-json-write', line: 7, symbol: 'fsp.writeFile(...)' },
            { kind: 'non-atomic-json-write', line: 8, symbol: 'fs.promises.writeFile(...)' },
            { kind: 'non-atomic-json-write', line: 10, symbol: 'writeFileSync(...)' },
            { kind: 'non-atomic-json-write', line: 11, symbol: 'fs.writeFileSync(...)' },
        ])
    })

    it('does NOT flag tmp+rename, temp paths, exclusive flags, atomic helper, save dialog, or non-JSON files', () => {
        const code = [
            `import * as fs from 'node:fs'`,
            `import * as fsp from 'node:fs/promises'`,
            `export function saveWithRename(target: string, data: unknown) {`,
            `    const staging = target + '.staging'`,
            `    fs.writeFileSync(staging, JSON.stringify(data))`,
            `    fs.renameSync(staging, target)`,
            `}`,
            `export async function saveToTempPaths(target: string, data: unknown) {`,
            `    const tmpPath = target + '.tmp'`,
            `    await fsp.writeFile(tmpPath, JSON.stringify(data))`,
            `    await fsp.writeFile(target + '.part', JSON.stringify(data))`,
            `    await fsp.writeFile(target + '.new', JSON.stringify(data))`,
            `    const tempFile = target + '.wip'`,
            `    fs.writeFileSync(tempFile, JSON.stringify(data))`,
            `}`,
            `export function saveExclusive(target: string, data: unknown) {`,
            `    fs.writeFileSync(target, JSON.stringify(data), { flag: 'wx' })`,
            `    fs.writeFileSync(target, JSON.stringify(data), { flag: 'ax' })`,
            `}`,
            `export function writeJsonAtomic(target: string, data: unknown) {`,
            `    fs.writeFileSync(target, JSON.stringify(data))`,
            `}`,
            `export async function exportDialog(dialog: any, data: unknown) {`,
            `    const res = await dialog.showSaveDialog({})`,
            `    if (res.filePath) fs.writeFileSync(res.filePath, JSON.stringify(data))`,
            `}`,
            `export function writeNonJson(dir: string, data: unknown) {`,
            `    fs.writeFileSync(dir + '/events.jsonl', JSON.stringify(data) + '\\n')`,
            `    fs.writeFileSync(dir + '/readme.md', '# hi')`,
            `    fs.writeFileSync(dir + '/notes.txt', JSON.stringify(data))`,
            `    fs.writeFileSync(dir + '/plain', 'hello world')`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('respects atomicWriteIgnoreFiles and atomicWriteIgnorePrefixes without disabling other rules', () => {
        const code = [
            `import * as fs from 'node:fs'`,
            `export async function run(p: string, d: unknown) {`,
            `    fs.writeFileSync(p, JSON.stringify(d))`,
            `    await fetch('https://example.com')`,
            `}`,
        ].join('\n')

        const byFile = scan(code, 'scripts/gen.ts', { atomicWriteIgnoreFiles: ['scripts/gen.ts'] })
        expect(byFile.map(f => f.kind)).toEqual(['fetch-without-timeout'])

        const byPrefix = scan(code, 'scripts/gen.ts', { atomicWriteIgnorePrefixes: ['scripts/'] })
        expect(byPrefix.map(f => f.kind)).toEqual(['fetch-without-timeout'])
    })

    it('ignores writeFile when fs is not imported', () => {
        const code = [
            `import { writeFile } from './virtualFs'`,
            `export async function save(data: unknown) {`,
            `    await writeFile('state.json', JSON.stringify(data))`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — 4. unbounded-stream-buffer', () => {
    it('flags stdout/stderr data listeners accumulating into outer string or array without size guard', () => {
        const code = [
            `export function run(child: any) {`,
            `    let out = ''`,
            `    const errs: Buffer[] = []`,
            `    child.stdout.on('data', (chunk: Buffer) => {`,
            `        out += chunk.toString()`,
            `    })`,
            `    child.stderr?.on('data', (chunk: Buffer) => {`,
            `        errs.push(chunk)`,
            `    })`,
            `    return { out, errs }`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'unbounded-stream-buffer', line: 4, symbol: `child.stdout.on('data', ...)` },
            { kind: 'unbounded-stream-buffer', line: 7, symbol: `child.stderr.on('data', ...)` },
        ])
    })

    it('flags named handler function accumulating unboundedly and line splitters that also push unboundedly', () => {
        const code = [
            `export function run(child: any) {`,
            `    let buf = ''`,
            `    const allLines: string[] = []`,
            `    function onOut(chunk: Buffer) {`,
            `        buf += chunk.toString()`,
            `    }`,
            `    child.stdout.on('data', onOut)`,
            `    child.stderr.on('data', (chunk: Buffer) => {`,
            `        buf += chunk.toString()`,
            `        const lines = buf.split('\\n')`,
            `        buf = lines.pop() ?? ''`,
            `        allLines.push(...lines)`,
            `    })`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings).toHaveLength(2)
        expect(findings.map(f => f.line)).toEqual([7, 8])
    })

    it('does NOT flag guarded buffers, streaming line/NDJSON splitters, direct writes, once(), or guarded helpers', () => {
        const code = [
            `const MAX_BYTES = 1024 * 64`,
            `export function run(child: any, onLine: (l: string) => void) {`,
            `    let out = ''`,
            `    let err = ''`,
            `    let ndjson = ''`,
            `    const chunks: Buffer[] = []`,
            `    let total = 0`,
            `    function trimErr() {`,
            `        if (err.length > MAX_BYTES) err = err.slice(-MAX_BYTES)`,
            `    }`,
            `    child.stdout.on('data', (chunk: Buffer) => {`,
            `        if (out.length < 4096) out += chunk.toString()`,
            `    })`,
            `    child.stderr.on('data', (chunk: Buffer) => {`,
            `        err += chunk.toString()`,
            `        trimErr()`,
            `    })`,
            `    child.stdout.on('data', (chunk: Buffer) => {`,
            `        if (total + chunk.byteLength <= MAX_BYTES) {`,
            `            total += chunk.byteLength`,
            `            chunks.push(chunk)`,
            `        }`,
            `    })`,
            `    child.stdout.on('data', (chunk: Buffer) => {`,
            `        ndjson += chunk.toString()`,
            `        const lines = ndjson.split('\\n')`,
            `        ndjson = lines.pop() ?? ''`,
            `        for (const line of lines) onLine(line)`,
            `    })`,
            `    child.stdout.on('data', (chunk: Buffer) => {`,
            `        process.stdout.write(chunk)`,
            `    })`,
            `    child.stdout.once('data', (chunk: Buffer) => {`,
            `        out += chunk.toString()`,
            `    })`,
            `    const splitter = new LineSplitter(onLine)`,
            `    const reader = new FrameReader(onLine)`,
            `    child.stdout.on('data', (chunk: Buffer) => splitter.push(chunk))`,
            `    child.stderr.on('data', (chunk: Buffer) => reader.push(chunk))`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — 5. unbounded-module-cache', () => {
    it('flags non-exported top-level Map/Set mutated in functions without eviction or size cap', () => {
        const code = [
            `const responseCache = new Map<string, string>()`,
            `const seenIds = new Set<string>()`,
            `export function fetchItem(id: string) {`,
            `    responseCache.set(id, 'ok')`,
            `    seenIds.add(id)`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, severity: f.severity, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'unbounded-module-cache', severity: 'error', line: 1, symbol: 'responseCache' },
            { kind: 'unbounded-module-cache', severity: 'error', line: 2, symbol: 'seenIds' },
        ])
    })

    it('supports configurable cacheSeverity and allowedCacheNames', () => {
        const code = [
            `const aCache = new Map<string, number>()`,
            `const knownSmall = new Map<string, number>()`,
            `export function put(k: string, v: number) {`,
            `    aCache.set(k, v)`,
            `    knownSmall.set(k, v)`,
            `}`,
        ].join('\n')

        const findings = scan(code, 'src/cache.ts', {
            cacheSeverity: 'advisory',
            allowedCacheNames: ['knownSmall'],
        })
        expect(findings).toHaveLength(1)
        expect(findings[0]).toMatchObject({
            kind: 'unbounded-module-cache',
            severity: 'advisory',
            line: 1,
            symbol: 'aCache',
        })
    })

    it('does NOT flag exported, read-only, static-init, evicted/capped, registration-only, allowed-name, or WeakMap/WeakSet', () => {
        const code = [
            `export const exportedMap = new Map<string, string>()`,
            `const reExported = new Map<string, string>()`,
            `export { reExported }`,
            `const readOnlyTable = new Map<string, number>([['a', 1]])`,
            `const topLevelPopulated = new Map<string, number>()`,
            `for (const k of ['x', 'y']) topLevelPopulated.set(k, 1)`,
            `const cappedBySize = new Map<string, string>()`,
            `const evictedByDelete = new Map<string, string>()`,
            `const clearedByClear = new Set<string>()`,
            `const helperEvicted = new Map<string, string>()`,
            `const customEntries = new Map<string, unknown>()`,
            `const handlers = new Map<string, () => void>()`,
            `const pluginRegistry = new Map<string, unknown>()`,
            `const weakCache = new WeakMap<object, number>()`,
            `const weakSeen = new WeakSet<object>()`,
            ``,
            `function evictOldest(m: Map<string, string>) {`,
            `    if (m.size > 100) m.clear()`,
            `}`,
            `export function registerProvider(name: string, val: unknown) {`,
            `    customEntries.set(name, val)`,
            `}`,
            `export function useAll(k: string, obj: object) {`,
            `    exportedMap.set(k, k)`,
            `    reExported.set(k, k)`,
            `    if (cappedBySize.size > 50) cappedBySize.set(k, k)`,
            `    evictedByDelete.set(k, k)`,
            `    evictedByDelete.delete(k)`,
            `    clearedByClear.add(k)`,
            `    clearedByClear.clear()`,
            `    helperEvicted.set(k, k)`,
            `    evictOldest(helperEvicted)`,
            `    handlers.set(k, () => {})`,
            `    pluginRegistry.set(k, obj)`,
            `    weakCache.set(obj, 1)`,
            `    weakSeen.add(obj)`,
            `    return readOnlyTable.get(k)`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — inline suppression, config & multi-file analyzeIoResilience', () => {
    it('suppresses any finding with // remelt-ok: <reason> on same or previous line, without suppressing unrelated lines', () => {
        const code = [
            `import { spawn } from 'node:child_process'`,
            `import * as fs from 'node:fs'`,
            `// remelt-ok: bounded by fixed enum`,
            `const okCache = new Map<string, string>()`,
            `const badCache = new Map<string, string>()`,
            `export async function run(url: string, p: string, child: any) {`,
            `    await fetch(url) // remelt-ok: local unix socket`,
            `    // remelt-ok: fire-and-forget launcher`,
            `    spawn('open', [url]).unref()`,
            `    // remelt-ok: diagnostic snapshot`,
            `    fs.writeFileSync(p, JSON.stringify({ ok: 1 }))`,
            `    let out = ''`,
            `    // remelt-ok: short-lived tool`,
            `    child.stdout.on('data', (d: Buffer) => { out += d.toString() })`,
            `    okCache.set('a', out)`,
            `    badCache.set('a', out)`,
            `    await fetch(url)`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'unbounded-module-cache', line: 5, symbol: 'badCache' },
            { kind: 'fetch-without-timeout', line: 17, symbol: 'fetch(...)' },
        ])
    })

    it('scans files on disk via analyzeIoResilience, computes counts/byKind, and honors ignorePrefixes/ignoreFiles/enabled', () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'remelt-iores-'))
        try {
            fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true })
            fs.mkdirSync(path.join(tmpDir, 'remote/web'), { recursive: true })

            fs.writeFileSync(
                path.join(tmpDir, 'src/net.ts'),
                [
                    `const mem = new Map<string, string>()`,
                    `export async function load(url: string) {`,
                    `    const res = await fetch(url)`,
                    `    mem.set(url, res.statusText)`,
                    `}`,
                ].join('\n'),
            )
            fs.writeFileSync(
                path.join(tmpDir, 'remote/web/sw.ts'),
                `export async function ping() { await fetch('/api/ping') }\n`,
            )
            fs.writeFileSync(
                path.join(tmpDir, 'src/net.test.ts'),
                `export async function testFetch() { await fetch('https://example.com') }\n`,
            )

            const prodFiles = ['src/net.ts', 'remote/web/sw.ts', 'src/net.test.ts', 'src/missing.ts']

            const disabled = analyzeIoResilience(tmpDir, prodFiles, { enabled: false })
            expect(disabled).toEqual(EMPTY_IO_RESILIENCE_REPORT)

            const report = analyzeIoResilience(tmpDir, prodFiles, {
                ignorePrefixes: ['remote/web/'],
                cacheSeverity: 'advisory',
            })

            expect(report.filesScanned).toBe(1)
            expect(report.errorCount).toBe(1)
            expect(report.advisoryCount).toBe(1)
            expect(report.byKind).toEqual({
                'fetch-without-timeout': 1,
                'spawn-without-error-handler': 0,
                'non-atomic-json-write': 0,
                'unbounded-stream-buffer': 0,
                'unbounded-module-cache': 1,
            })
            expect(report.findings).toHaveLength(2)
        }
        finally {
            fs.rmSync(tmpDir, { recursive: true, force: true })
        }
    })

    it('supports disabling individual rule toggles via config', () => {
        const code = [
            `import { spawn } from 'node:child_process'`,
            `import * as fs from 'node:fs'`,
            `const cache = new Map<string, string>()`,
            `export async function allFive(url: string, p: string, child: any) {`,
            `    await fetch(url)`,
            `    spawn('open', [url]).unref()`,
            `    fs.writeFileSync(p, JSON.stringify({ a: 1 }))`,
            `    let buf = ''`,
            `    child.stdout.on('data', (d: Buffer) => { buf += d.toString() })`,
            `    cache.set(url, buf)`,
            `}`,
        ].join('\n')

        expect(scan(code)).toHaveLength(5)
        expect(
            scan(code, 'src/all.ts', {
                checkFetchTimeout: false,
                checkSpawnError: false,
                checkAtomicJsonWrite: false,
                checkStreamBuffer: false,
                checkModuleCache: false,
            }),
        ).toEqual([])
    })
})
