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

    it('does NOT flag keepalive: true fire-and-forget telemetry beacons, but still flags keepalive: false or dynamic keepalive', () => {
        const safeCode = [
            `const TRACK_WORKER = 'https://track.example.com/event'`,
            `export function track(uid: string, data: Record<string, unknown>) {`,
            `    fetch(TRACK_WORKER, {`,
            `        method: 'POST',`,
            `        headers: { 'Content-Type': 'application/json' },`,
            `        body: JSON.stringify({ uid, ...data }),`,
            `        keepalive: true,`,
            `    }).catch(() => {})`,
            `    window.fetch(TRACK_WORKER, { method: 'POST', keepalive: true })`,
            `    fetch(new Request(TRACK_WORKER, { method: 'POST', keepalive: true }))`,
            `}`,
        ].join('\n')
        expect(scan(safeCode)).toEqual([])

        const unsafeCode = [
            `export async function send(url: string, keepalive: boolean) {`,
            `    await fetch(url, { method: 'POST', keepalive: false })`,
            `    await fetch(url, { method: 'POST', keepalive })`,
            `    await fetch(url, { method: 'POST', keepalive: Boolean(keepalive) })`,
            `    await fetch(url, { method: 'POST', body: '{}' })`,
            `}`,
        ].join('\n')
        const findings = scan(unsafeCode)
        expect(findings.map(f => ({ kind: f.kind, line: f.line }))).toEqual([
            { kind: 'fetch-without-timeout', line: 2 },
            { kind: 'fetch-without-timeout', line: 3 },
            { kind: 'fetch-without-timeout', line: 4 },
            { kind: 'fetch-without-timeout', line: 5 },
        ])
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

        const findings = scan(code, 'src/service.ts', { checkUtf8ChunkSplit: false })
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

        const findings = scan(code, 'src/service.ts', { checkUtf8ChunkSplit: false })
        expect(findings).toHaveLength(2)
        expect(findings.map(f => f.line)).toEqual([7, 8])
    })

    it('flags arbitrary stream/req/socket data listeners pushing chunks into local arrays without a cap comparison', () => {
        const code = [
            `export function collect(stream: any, req: any, secure: any) {`,
            `    const outChunks: Buffer[] = []`,
            `    const chunks: Buffer[] = []`,
            `    const tlsChunks = []`,
            `    let up = 0`,
            `    stream.on('data', (chunk: Buffer) => outChunks.push(chunk))`,
            `    req.on('data', (chunk: Buffer) => {`,
            `        up += chunk.length`,
            `        chunks.push(chunk)`,
            `    })`,
            `    secure.on('data', (c: Buffer) => tlsChunks.push(c))`,
            `    return { outChunks, chunks, tlsChunks, up }`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'unbounded-stream-buffer', line: 6, symbol: `stream.on('data', ...)` },
            { kind: 'unbounded-stream-buffer', line: 7, symbol: `req.on('data', ...)` },
            { kind: 'unbounded-stream-buffer', line: 11, symbol: `secure.on('data', ...)` },
        ])
    })

    it('does NOT flag guarded buffers, streaming line/NDJSON splitters, direct writes, once(), or non-array push receivers', () => {
        const code = [
            `const MAX_BYTES = 1024 * 64`,
            `export function run(child: any, req: any, onLine: (l: string) => void) {`,
            `    let out = ''`,
            `    let err = ''`,
            `    let ndjson = ''`,
            `    const chunks: Buffer[] = []`,
            `    const captured: Buffer[] = []`,
            `    let total = 0`,
            `    let down = 0`,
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
            `    req.on('data', (chunk: Buffer) => {`,
            `        down += chunk.length`,
            `        if (down <= 4096) captured.push(chunk)`,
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
            `    req.on('data', (chunk: Buffer) => splitter.push(chunk))`,
            `}`,
            `export class PassThroughLike {`,
            `    push(_c: Buffer) {}`,
            `    attach(src: any) {`,
            `        src.on('data', (chunk: Buffer) => this.push(chunk))`,
            `    }`,
            `}`,
        ].join('\n')

        expect(scan(code, 'src/service.ts', { checkUtf8ChunkSplit: false })).toEqual([])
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
    it('suppresses any finding with // archray-ok: <reason> on same or previous line, without suppressing unrelated lines', () => {
        const code = [
            `import { spawn } from 'node:child_process'`,
            `import * as fs from 'node:fs'`,
            `// archray-ok: bounded by fixed enum`,
            `const okCache = new Map<string, string>()`,
            `const badCache = new Map<string, string>()`,
            `export async function run(url: string, p: string, child: any) {`,
            `    await fetch(url) // archray-ok: local unix socket`,
            `    // archray-ok: fire-and-forget launcher`,
            `    spawn('open', [url]).unref()`,
            `    // archray-ok: diagnostic snapshot`,
            `    fs.writeFileSync(p, JSON.stringify({ ok: 1 }))`,
            `    let out = ''`,
            `    // archray-ok: short-lived tool`,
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
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-iores-'))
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
                'non-unique-atomic-tmp': 0,
                'unbounded-stream-buffer': 0,
                'unbounded-module-cache': 1,
                'utf8-chunk-split': 0,
                'post-listen-dropped-error': 0,
                'unguarded-stream': 0,
                'boundary-unchecked-parse': 0,
                'unguarded-ws-send': 0,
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
            `export function directJson(p: string) {`,
            `    fs.writeFileSync(p, JSON.stringify({ a: 1 }))`,
            `}`,
            `export async function allRules(url: string, p: string, child: any, server: any, ctx: any) {`,
            `    await fetch(url)`,
            `    spawn('open', [url]).unref()`,
            `    const tmp = p + '.tmp'`,
            `    fs.writeFileSync(tmp, 'x')`,
            `    fs.renameSync(tmp, p)`,
            `    let buf = ''`,
            `    child.stdout.on('data', (d: Buffer) => { buf += d.toString() })`,
            `    cache.set(url, buf)`,
            `    server.once('error', () => {})`,
            `    server.listen(0, () => { server.off('error', () => {}) })`,
            `    const out = fs.createWriteStream(p)`,
            `    await new Promise<void>(resolve => out.once('drain', resolve))`,
            `    decodeURIComponent(url)`,
            `    for (const ws of ctx.getWebSockets()) ws.send('hi')`,
            `}`,
        ].join('\n')

        const all = scan(code)
        expect(new Set(all.map(f => f.kind))).toEqual(new Set([
            'fetch-without-timeout',
            'spawn-without-error-handler',
            'non-atomic-json-write',
            'non-unique-atomic-tmp',
            'unbounded-stream-buffer',
            'unbounded-module-cache',
            'utf8-chunk-split',
            'post-listen-dropped-error',
            'unguarded-stream',
            'boundary-unchecked-parse',
            'unguarded-ws-send',
        ]))
        expect(
            scan(code, 'src/all.ts', {
                checkFetchTimeout: false,
                checkSpawnError: false,
                checkAtomicJsonWrite: false,
                checkNonUniqueAtomicTmp: false,
                checkStreamBuffer: false,
                checkModuleCache: false,
                checkUtf8ChunkSplit: false,
                checkPostListenDroppedError: false,
                checkUnguardedStream: false,
                checkBoundaryUncheckedParse: false,
                checkUnguardedWsSend: false,
            }),
        ).toEqual([])
    })
})

describe('ioResilience — 6. non-unique-atomic-tmp', () => {
    it('flags fixed, PID-only, PID+timestamp, chained .then rename, and function-local loop counter .tmp writes', () => {
        const code = [
            `import * as fs from 'node:fs'`,
            `import { writeFile, rename } from 'node:fs/promises'`,
            `export async function saveAll(file: string, dir: string, data: string) {`,
            `    fs.writeFileSync(\`\${file}.tmp\`, data)`,
            `    fs.renameSync(\`\${file}.tmp\`, file)`,
            `    const fixedPlus = file + '.tmp'`,
            `    await writeFile(fixedPlus, data)`,
            `    await rename(fixedPlus, file)`,
            `    const pidOnly = \`\${file}.\${process.pid}.tmp\``,
            `    await writeFile(pidOnly, data)`,
            `    await rename(pidOnly, file)`,
            `    const pidTs = \`\${file}.\${process.pid}.\${Date.now()}.tmp\``,
            `    await writeFile(pidTs, data)`,
            `    await rename(pidTs, file)`,
            `    const dashTmp = \`\${file}.tmp-\${process.pid}-\${Date.now()}\``,
            `    await writeFile(dashTmp, data)`,
            `    await rename(dashTmp, file)`,
            `    await writeFile(\`\${file}.tmp\`, data).then(() => rename(\`\${file}.tmp\`, file))`,
            `    let n = 1`,
            `    while (n < 3) n++`,
            `    const numbered = \`\${dir}/\${n}.json\``,
            `    const localLoopTmp = \`\${numbered}.\${process.pid}.\${Date.now()}.tmp\``,
            `    await writeFile(localLoopTmp, data)`,
            `    await rename(localLoopTmp, numbered)`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line }))).toEqual([
            { kind: 'non-unique-atomic-tmp', line: 4 },
            { kind: 'non-unique-atomic-tmp', line: 7 },
            { kind: 'non-unique-atomic-tmp', line: 10 },
            { kind: 'non-unique-atomic-tmp', line: 13 },
            { kind: 'non-unique-atomic-tmp', line: 16 },
            { kind: 'non-unique-atomic-tmp', line: 18 },
            { kind: 'non-unique-atomic-tmp', line: 23 },
        ])
    })

    it('does NOT flag temp paths with randomUUID, randomBytes, Math.random, module counter++, hrtime, nanoid, crypto.*, mkdtemp, or writes without rename', () => {
        const code = [
            `import * as crypto from 'node:crypto'`,
            `import { randomBytes, randomUUID } from 'node:crypto'`,
            `import { mkdtemp, rename, writeFile } from 'node:fs/promises'`,
            `import { nanoid } from 'nanoid'`,
            `let counter = 0`,
            `export async function safeWrites(file: string, data: string) {`,
            `    const a = \`\${file}.\${process.pid}.\${randomUUID().slice(0, 8)}.tmp\``,
            `    await writeFile(a, data)`,
            `    await rename(a, file)`,
            `    const b = \`\${file}.\${randomBytes(6).toString('hex')}.tmp\``,
            `    await writeFile(b, data)`,
            `    await rename(b, file)`,
            `    const c = \`\${file}.\${Math.random().toString(36).slice(2)}.tmp\``,
            `    await writeFile(c, data)`,
            `    await rename(c, file)`,
            `    const d = \`\${file}.\${process.pid}-\${counter++}.tmp\``,
            `    await writeFile(d, data)`,
            `    await rename(d, file)`,
            `    const seq = ++counter`,
            `    const e = \`\${file}.\${seq}.tmp\``,
            `    await writeFile(e, data)`,
            `    await rename(e, file)`,
            `    const f = \`\${file}.\${process.hrtime.bigint()}.tmp\``,
            `    await writeFile(f, data)`,
            `    await rename(f, file)`,
            `    const g = \`\${file}.\${nanoid()}.tmp\``,
            `    await writeFile(g, data)`,
            `    await rename(g, file)`,
            `    const h = \`\${file}.\${crypto.randomUUID()}.tmp\``,
            `    await writeFile(h, data)`,
            `    await rename(h, file)`,
            `    const id = randomUUID()`,
            `    const uniqueTarget = \`/tmp/\${id}.jsonl\``,
            `    const derivedTmp = \`\${uniqueTarget}.tmp-\${process.pid}-\${Date.now()}\``,
            `    await writeFile(derivedTmp, data)`,
            `    await rename(derivedTmp, uniqueTarget)`,
            `    const uniqueDir = await mkdtemp('/tmp/x-')`,
            `    const inMkdtemp = \`\${uniqueDir}/file.tmp\``,
            `    await writeFile(inMkdtemp, data)`,
            `    await rename(inMkdtemp, file)`,
            `    await writeFile(\`\${file}.tmp\`, data)`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('honors // archray-ok: suppression on either tmp declaration or writeFile line', () => {
        const code = [
            `import { rename, writeFile } from 'node:fs/promises'`,
            `export async function run(file: string, data: string) {`,
            `    // archray-ok: serialized by queue`,
            `    const tmp1 = \`\${file}.tmp\``,
            `    await writeFile(tmp1, data)`,
            `    await rename(tmp1, file)`,
            `    const tmp2 = \`\${file}.\${process.pid}.tmp\``,
            `    // archray-ok: single writer lock`,
            `    await writeFile(tmp2, data)`,
            `    await rename(tmp2, file)`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — 7. utf8-chunk-split', () => {
    it('flags raw Buffer .on("data") and Writable write/_write calling chunk.toString() for UTF-8', () => {
        const code = [
            `import { Writable } from 'node:stream'`,
            `export function attach(child: any, socket: any) {`,
            `    let err = ''`,
            `    child.stdout.on('data', (chunk: Buffer | string) => {`,
            `        const t = typeof chunk === 'string' ? chunk : chunk.toString('utf8')`,
            `        err = (err + t).slice(-4000)`,
            `    })`,
            `    child.stderr.on('data', (c: Buffer) => {`,
            `        err = (err + c.toString('utf-8')).slice(-4000)`,
            `    })`,
            `    const keep = (chunk: Buffer) => { err = (err + chunk.toString()).slice(-4000) }`,
            `    socket.on('data', keep)`,
            `    const out = new Writable({`,
            `        write(chunk, _encoding, cb) {`,
            `            for (const line of chunk.toString().split('\\n')) console.log(line)`,
            `            cb()`,
            `        },`,
            `    })`,
            `    return out`,
            `}`,
            `export class CustomWritable extends Writable {`,
            `    override _write(chunk: Buffer, _encoding: string, cb: () => void) {`,
            `        console.log(chunk.toString('utf8'))`,
            `        cb()`,
            `    }`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'utf8-chunk-split', line: 4, symbol: `child.stdout.on('data', ...)` },
            { kind: 'utf8-chunk-split', line: 8, symbol: `child.stderr.on('data', ...)` },
            { kind: 'utf8-chunk-split', line: 12, symbol: `socket.on('data', ...)` },
            { kind: 'utf8-chunk-split', line: 15, symbol: 'Writable.write(chunk, ...)' },
            { kind: 'utf8-chunk-split', line: 23, symbol: 'CustomWritable._write(...)' },
        ])
    })

    it('does NOT flag setEncoding, StringDecoder, streaming TextDecoder, non-UTF-8 encodings, binary Buffer.concat parsers, string-typed callbacks, or objectMode Writable', () => {
        const code = [
            `import { Writable } from 'node:stream'`,
            `import { StringDecoder } from 'node:string_decoder'`,
            `export function safeWithEncoding(child: any, s2: any) {`,
            `    let out = ''`,
            `    child.stdout.setEncoding('utf8')`,
            `    child.stdout.on('data', (chunk: Buffer | string) => { out = (out + chunk.toString()).slice(-100) })`,
            `    s2.setEncoding('utf8').on('data', (chunk: any) => { out = (out + chunk.toString()).slice(-100) })`,
            `}`,
            `export function safeWithDecoders(s1: any, s2: any) {`,
            `    const dec = new StringDecoder('utf8')`,
            `    s1.on('data', (chunk: Buffer) => { dec.write(chunk) })`,
            `    const td = new TextDecoder('utf-8')`,
            `    s2.on('data', (chunk: Buffer) => { td.decode(chunk, { stream: true }) })`,
            `}`,
            `export function safeNonUtf8AndBinary(sock: any, emitter: any) {`,
            `    let buf = Buffer.alloc(0)`,
            `    sock.on('data', (chunk: Buffer) => {`,
            `        console.log(chunk.toString('hex'), chunk.toString('base64'), chunk.toString('latin1'), chunk.toString('ascii'))`,
            `        buf = Buffer.concat([buf, chunk])`,
            `        const head = buf.subarray(0, 4).toString('utf8')`,
            `        if (head.length > 0) buf = buf.subarray(4)`,
            `    })`,
            `    emitter.on('data', (text: string) => { console.log(text.toString()) })`,
            `    return new Writable({`,
            `        objectMode: true,`,
            `        write(chunk, _enc, cb) { console.log(chunk.toString()); cb() },`,
            `    })`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('honors // archray-ok: suppression', () => {
        const code = [
            `export function run(child: any) {`,
            `    let err = ''`,
            `    // archray-ok: ASCII-only status stream`,
            `    child.stderr.on('data', (c: Buffer) => { err = (err + c.toString()).slice(-100) })`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — 8. post-listen-dropped-error', () => {
    it('flags server.once("error") removed via off/removeListener after listen() without a persistent on("error")', () => {
        const code = [
            `import * as net from 'node:net'`,
            `export async function startUnix(sock: string) {`,
            `    const server = net.createServer()`,
            `    await new Promise<void>((resolve, reject) => {`,
            `        server.once('error', reject)`,
            `        server.listen(sock, () => {`,
            `            server.off('error', reject)`,
            `            resolve()`,
            `        })`,
            `    })`,
            `    return server`,
            `}`,
            `export class ProxyServer {`,
            `    private server = net.createServer()`,
            `    start() {`,
            `        return new Promise<void>((resolve, reject) => {`,
            `            const onErr = (e: Error) => reject(e)`,
            `            const onListen = () => {`,
            `                this.server.removeListener('error', onErr)`,
            `                resolve()`,
            `            }`,
            `            this.server.once('error', onErr)`,
            `            this.server.once('listening', onListen)`,
            `            this.server.listen(0, '127.0.0.1')`,
            `        })`,
            `    }`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'post-listen-dropped-error', line: 7, symbol: `server.off('error', ...)` },
            { kind: 'post-listen-dropped-error', line: 19, symbol: `this.server.removeListener('error', ...)` },
        ])
    })

    it('does NOT flag servers registering persistent on("error"), ephemeral port probes closing in listen cb, or non-listening client sockets', () => {
        const code = [
            `import * as net from 'node:net'`,
            `export async function startSafe(port: number) {`,
            `    const server = net.createServer()`,
            `    await new Promise<void>((resolve, reject) => {`,
            `        server.once('error', reject)`,
            `        server.listen(port, '127.0.0.1', () => {`,
            `            server.off('error', reject)`,
            `            server.on('error', err => console.error(err))`,
            `            resolve()`,
            `        })`,
            `    })`,
            `}`,
            `export function allocatePort() {`,
            `    return new Promise<number>((resolve, reject) => {`,
            `        const server = net.createServer()`,
            `        server.once('error', reject)`,
            `        server.listen(0, '127.0.0.1', () => {`,
            `            server.off('error', reject)`,
            `            server.close(() => resolve(1234))`,
            `        })`,
            `    })`,
            `}`,
            `export function dialClient(port: number) {`,
            `    return new Promise<net.Socket>((resolve, reject) => {`,
            `        const socket = net.connect(port)`,
            `        const fail = (e: Error) => reject(e)`,
            `        socket.once('error', fail)`,
            `        socket.once('connect', () => {`,
            `            socket.off('error', fail)`,
            `            resolve(socket)`,
            `        })`,
            `    })`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('honors // archray-ok: suppression', () => {
        const code = [
            `import * as net from 'node:net'`,
            `export async function startSuppressed(sock: string) {`,
            `    const server = net.createServer()`,
            `    await new Promise<void>((resolve, reject) => {`,
            `        server.once('error', reject)`,
            `        server.listen(sock, () => {`,
            `            server.off('error', reject) // archray-ok: caller attaches error handler`,
            `            resolve()`,
            `        })`,
            `    })`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — 9. unguarded-stream', () => {
    it('flags createWriteStream without error listener/pipeline/return and drain Promise without error/close listener', () => {
        const code = [
            `import * as fs from 'node:fs'`,
            `import { createWriteStream } from 'node:fs'`,
            `export async function download(file: string, chunks: Buffer[], readable: any) {`,
            `    const out = fs.createWriteStream(file)`,
            `    for (const chunk of chunks) {`,
            `        if (!out.write(chunk))`,
            `            await new Promise<void>(resolve => out.once('drain', resolve))`,
            `    }`,
            `    const piped = createWriteStream(file + '.2')`,
            `    readable.pipe(piped)`,
            `    await new Promise<void>((resolve) => {`,
            `        piped.once('drain', () => resolve())`,
            `    })`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'unguarded-stream', line: 4, symbol: 'fs.createWriteStream(...)' },
            { kind: 'unguarded-stream', line: 7, symbol: `out.once('drain', ...)` },
            { kind: 'unguarded-stream', line: 9, symbol: 'createWriteStream(...)' },
            { kind: 'unguarded-stream', line: 11, symbol: `piped.once('drain', ...)` },
        ])
    })

    it('does NOT flag createWriteStream with error listener, pipeline(), finished(), returned, or drain Promise paired with error/close', () => {
        const code = [
            `import * as fs from 'node:fs'`,
            `import { pipeline } from 'node:stream/promises'`,
            `export function openOut(file: string) {`,
            `    return fs.createWriteStream(file)`,
            `}`,
            `export async function safeDownload(file: string, src: any, buf: Buffer) {`,
            `    await pipeline(src, fs.createWriteStream(file))`,
            `    const out = fs.createWriteStream(file)`,
            `    out.on('error', () => {})`,
            `    if (!out.write(buf)) {`,
            `        await new Promise<void>((resolve, reject) => {`,
            `            out.once('drain', resolve)`,
            `            out.once('error', reject)`,
            `        })`,
            `    }`,
            `    await new Promise<void>((resolve) => {`,
            `        out.once('drain', resolve)`,
            `        out.once('close', resolve)`,
            `    })`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('honors // archray-ok: suppression', () => {
        const code = [
            `import * as fs from 'node:fs'`,
            `export async function run(file: string) {`,
            `    // archray-ok: error handled externally`,
            `    const out = fs.createWriteStream(file)`,
            `    // archray-ok: bounded test stream`,
            `    await new Promise<void>(resolve => out.once('drain', resolve))`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — 10. boundary-unchecked-parse', () => {
    it('flags unguarded JSON.parse at boundaries, request.json(), decodeURI*, fileURLToPath, and risky new URL()', () => {
        const code = [
            `import { readFile } from 'node:fs/promises'`,
            `import { fileURLToPath } from 'node:url'`,
            `import * as http from 'node:http'`,
            `declare function createStore<T>(): (fn: () => T) => T`,
            `export const store = createStore<{ x: unknown }>()(() => ({`,
            `    x: JSON.parse(globalThis.localStorage?.getItem('k') ?? '{}'),`,
            `}))`,
            `export async function readLog(p: string) {`,
            `    const raw = await readFile(p, 'utf8').catch(() => null)`,
            `    return raw ? JSON.parse(raw) : null`,
            `}`,
            `export function attachWs(ws: any) {`,
            `    ws.onmessage = (e: MessageEvent) => {`,
            `        const msg = JSON.parse(String(e.data))`,
            `        return msg`,
            `    }`,
            `}`,
            `export async function handlePublicRoute(request: Request, parts: string[]) {`,
            `    const id = decodeURIComponent(parts[1]!)`,
            `    const body = await request.json()`,
            `    return { id, body }`,
            `}`,
            `export function parseFile(u: string, parsed: URL) {`,
            `    const p = fileURLToPath(u)`,
            `    const d = decodeURI(u)`,
            `    const inner = new URL(parsed.pathname)`,
            `    return { p, d, inner }`,
            `}`,
            `export function startServer() {`,
            `    const s = http.createServer((req, res) => {`,
            `        const u = new URL(req.url ?? '/', 'http://127.0.0.1')`,
            `        res.end(u.pathname)`,
            `    })`,
            `    return s`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'boundary-unchecked-parse', line: 6, symbol: 'JSON.parse(...)' },
            { kind: 'boundary-unchecked-parse', line: 10, symbol: 'JSON.parse(...)' },
            { kind: 'boundary-unchecked-parse', line: 14, symbol: 'JSON.parse(...)' },
            { kind: 'boundary-unchecked-parse', line: 19, symbol: 'decodeURIComponent(...)' },
            { kind: 'boundary-unchecked-parse', line: 20, symbol: 'request.json()' },
            { kind: 'boundary-unchecked-parse', line: 24, symbol: 'fileURLToPath(...)' },
            { kind: 'boundary-unchecked-parse', line: 25, symbol: 'decodeURI(...)' },
            { kind: 'boundary-unchecked-parse', line: 26, symbol: 'new URL(...)' },
            { kind: 'boundary-unchecked-parse', line: 31, symbol: 'new URL(...)' },
        ])
    })

    it('does NOT flag try/catch, safe* wrappers, JSON.parse(JSON.stringify), request.json().catch(), selective ENOENT rethrow, import.meta.url, URL.canParse, static URL, or DB parse in webSocketMessage', () => {
        const code = [
            `import { readFile, readFileSync } from 'node:fs/promises'`,
            `import { fileURLToPath } from 'node:url'`,
            `import * as http from 'node:http'`,
            `const pkg = JSON.parse(readFileSync('package.json', 'utf8'))`,
            `const selfPath = fileURLToPath(import.meta.url)`,
            `const siblingPath = fileURLToPath(new URL('./a.js', import.meta.url))`,
            `function safeStorage<T>(fn: () => T, fallback: T): T {`,
            `    try { return fn() } catch { return fallback }`,
            `}`,
            `function fromFileUri(uri: string) {`,
            `    return decodeURIComponent(uri.slice(7))`,
            `}`,
            `export function safeCaller(uri: string) {`,
            `    try { return fromFileUri(uri) } catch { return '' }`,
            `}`,
            `export function safePatterns(raw: string, u: string, parsed: URL) {`,
            `    const cloned = JSON.parse(JSON.stringify({ raw }))`,
            `    const stored = safeStorage(() => JSON.parse(localStorage.getItem('k') ?? '{}'), {})`,
            `    const staticUrl = new URL('https://example.com')`,
            `    const checked = URL.canParse(parsed.pathname) ? new URL(parsed.pathname) : null`,
            `    let decoded = ''`,
            `    try { decoded = decodeURIComponent(raw) } catch {}`,
            `    return { pkg, selfPath, siblingPath, cloned, stored, staticUrl, checked, decoded, u }`,
            `}`,
            `export async function readStrict(file: string) {`,
            `    const text = await readFile(file, 'utf8').catch((e: any) => {`,
            `        if (e.code === 'ENOENT') return '[]'`,
            `        throw e`,
            `    })`,
            `    return JSON.parse(text)`,
            `}`,
            `export async function handlePublicRoute(request: Request) {`,
            `    const body = await request.json().catch(() => null)`,
            `    return body`,
            `}`,
            `export class Room {`,
            `    db: any`,
            `    fetch(request: Request) {`,
            `        return new URL(request.url).pathname`,
            `    }`,
            `    webSocketMessage(_ws: WebSocket, _raw: string) {`,
            `        const existing = this.db.get()`,
            `        return JSON.parse(existing.json)`,
            `    }`,
            `}`,
            `export function safeServer() {`,
            `    return http.createServer((req, res) => {`,
            `        try { res.end(new URL(req.url ?? '/', 'http://127.0.0.1').pathname) } catch { res.end() }`,
            `    })`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('honors // archray-ok: suppression', () => {
        const code = [
            `export function parse(s: string) {`,
            `    // archray-ok: pre-validated percent encoding`,
            `    return decodeURIComponent(s)`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})

describe('ioResilience — 11. unguarded-ws-send', () => {
    it('flags *.send() inside getWebSockets() for..of and .forEach loops without per-iteration try/catch', () => {
        const code = [
            `export class Room {`,
            `    ctx: any`,
            `    forward(to: string, message: string) {`,
            `        for (const peer of this.ctx.getWebSockets(to))`,
            `            peer.send(message)`,
            `    }`,
            `    tell(host: boolean) {`,
            `        this.ctx.getWebSockets('phone').forEach((phone: any) => {`,
            `            phone.send(JSON.stringify({ host }))`,
            `        })`,
            `    }`,
            `    outerTryStillUnsafe(msg: string) {`,
            `        try {`,
            `            for (const ws of this.ctx.getWebSockets()) ws.send(msg)`,
            `        }`,
            `        catch {}`,
            `    }`,
            `}`,
        ].join('\n')

        const findings = scan(code)
        expect(findings.map(f => ({ kind: f.kind, line: f.line, symbol: f.symbol }))).toEqual([
            { kind: 'unguarded-ws-send', line: 5, symbol: 'peer.send(...)' },
            { kind: 'unguarded-ws-send', line: 9, symbol: 'phone.send(...)' },
            { kind: 'unguarded-ws-send', line: 14, symbol: 'ws.send(...)' },
        ])
    })

    it('does NOT flag ws.send() wrapped in try/catch inside the loop body, ws.close(), or non-getWebSockets loops', () => {
        const code = [
            `export class SafeRoom {`,
            `    ctx: any`,
            `    broadcast(data: string, except?: WebSocket) {`,
            `        for (const ws of this.ctx.getWebSockets()) {`,
            `            if (ws === except) continue`,
            `            try {`,
            `                ws.send(data)`,
            `            }`,
            `            catch {`,
            `                ws.close()`,
            `            }`,
            `        }`,
            `    }`,
            `    kickOld() {`,
            `        for (const old of this.ctx.getWebSockets('host'))`,
            `            old.close(1000, 'replaced')`,
            `    }`,
            `    localList(sockets: any[], data: string) {`,
            `        for (const s of sockets) s.send(data)`,
            `    }`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })

    it('honors // archray-ok: suppression', () => {
        const code = [
            `export class SuppressedRoom {`,
            `    ctx: any`,
            `    tell(msg: string) {`,
            `        for (const ws of this.ctx.getWebSockets())`,
            `            ws.send(msg) // archray-ok: single test peer`,
            `    }`,
            `}`,
        ].join('\n')

        expect(scan(code)).toEqual([])
    })
})
