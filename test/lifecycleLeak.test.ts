import { describe, expect, it } from 'vitest'
import {
    analyzeLifecycleLeaks,
    EMPTY_LIFECYCLE_REPORT,
} from '../src/lifecycleLeak'

function scan(code: string, file = 'src/service.ts', config?: Parameters<typeof analyzeLifecycleLeaks>[1]) {
    return analyzeLifecycleLeaks(new Map([[file, code]]), config)
}

describe('analyzeLifecycleLeaks — teardown resource symmetry', () => {
    it('flags a 3rd mutated Map missed by close() when close() cleans 2 other Maps', () => {
        const report = scan(`
export class SessionManager {
    private sessions = new Map<string, object>()
    private buffers = new Map<string, string>()
    private pending = new Map<string, number>()

    add(id: string) {
        this.sessions.set(id, {})
        this.buffers.set(id, '')
        this.pending.set(id, 1)
    }

    close() {
        this.sessions.clear()
        this.buffers.clear()
    }
}
`)
        expect(report.uncleanedResources).toBe(1)
        expect(report.poisonedGates).toBe(0)
        expect(report.findings).toHaveLength(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'uncleaned-resource',
            file: 'src/service.ts',
            owner: 'SessionManager',
            resource: 'pending',
            teardownMethod: 'close',
        })
    })

    it('does NOT flag read-only Maps or Sets that are never mutated via .set()/.add()', () => {
        const report = scan(`
export class Router {
    private staticLookup = new Map<string, number>([['a', 1], ['b', 2]])
    private allowed = new Set<string>(['get', 'post'])
    private active = new Map<string, string>()

    register(id: string) {
        this.active.set(id, 'ok')
    }

    lookup(k: string) {
        return this.allowed.has(k) ? this.staticLookup.get(k) : undefined
    }

    close() {
        this.active.clear()
    }
}
`)
        expect(report.findings).toEqual([])
        expect(report.uncleanedResources).toBe(0)
    })

    it('flags per-key onClosed(id) that deletes from 2 Maps but misses a 3rd mutated Map', () => {
        const report = scan(`
export class ActorHub {
    private sockets = new Map<string, object>()
    private queues = new Map<string, string[]>()
    private meta = new Map<string, number>()

    attach(id: string) {
        this.sockets.set(id, {})
        this.queues.set(id, [])
        this.meta.set(id, Date.now())
    }

    onClosed(id: string) {
        this.sockets.delete(id)
        this.queues.delete(id)
    }
}
`)
        expect(report.uncleanedResources).toBe(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'uncleaned-resource',
            owner: 'ActorHub',
            resource: 'meta',
            teardownMethod: 'onClosed',
        })
    })

    it('supports per-key remove(id) and suppresses when all Maps are deleted or cleared in close()', () => {
        const leakReport = scan(`
export class Registry {
    private a = new Map<string, number>()
    private b = new Set<string>()
    private c = new Map<string, number>()

    add(id: string) {
        this.a.set(id, 1)
        this.b.add(id)
        this.c.set(id, 2)
    }

    remove(id: string) {
        this.a.delete(id)
        this.b.delete(id)
    }
}
`)
        expect(leakReport.uncleanedResources).toBe(1)
        expect(leakReport.findings[0]?.resource).toBe('c')
        expect(leakReport.findings[0]?.teardownMethod).toBe('remove')

        const cleanReport = scan(`
export class Registry {
    private a = new Map<string, number>()
    private b = new Set<string>()
    private c = new Map<string, number>()

    add(id: string) {
        this.a.set(id, 1)
        this.b.add(id)
        this.c.set(id, 2)
    }

    remove(id: string) {
        this.a.delete(id)
        this.b.delete(id)
    }

    close() {
        this.c.clear()
    }
}
`)
        expect(cleanReport.findings).toEqual([])
    })

    it('flags setTimeout/setInterval stored on this.timer when not cleared in close(), and allows clearing via helper', () => {
        const leakReport = scan(`
export class Poller {
    private timer: ReturnType<typeof setTimeout> | null = null
    private heartbeat: ReturnType<typeof setInterval> | null = null

    start() {
        this.timer = setTimeout(() => {}, 1000)
        this.heartbeat = setInterval(() => {}, 5000)
    }

    close() {
        if (this.heartbeat) clearInterval(this.heartbeat)
    }
}
`)
        expect(leakReport.uncleanedResources).toBe(1)
        expect(leakReport.findings[0]).toMatchObject({
            kind: 'uncleaned-resource',
            owner: 'Poller',
            resource: 'timer',
            teardownMethod: 'close',
        })

        const cleanHelperReport = scan(`
export class Poller {
    private timer: ReturnType<typeof setTimeout> | null = null
    private heartbeat: ReturnType<typeof setInterval> | null = null

    start() {
        this.timer = setTimeout(() => {}, 1000)
        this.heartbeat = setInterval(() => {}, 5000)
    }

    private clearTimers() {
        const t = this.timer
        this.timer = null
        if (t) clearTimeout(t)
        if (this.heartbeat) clearInterval(this.heartbeat)
    }

    private reset() {
        this.clearTimers()
    }

    close() {
        this.reset()
    }
}
`)
        expect(cleanHelperReport.findings).toEqual([])
    })

    it('detects leaked Set and AbortController in a factory closure createManager() with stop()', () => {
        const report = scan(`
export function createManager() {
    const active = new Set<string>()
    const controller = new AbortController()
    let pollTimer: ReturnType<typeof setInterval> | null = null

    function start(id: string) {
        active.add(id)
        pollTimer = setInterval(() => {}, 1000)
    }

    function stop() {
        if (pollTimer) clearInterval(pollTimer)
    }

    return { start, stop }
}
`)
        expect(report.uncleanedResources).toBe(2)
        const resources = report.findings.map(f => f.resource).sort()
        expect(resources).toEqual(['active', 'controller'])
        for (const f of report.findings) {
            expect(f.owner).toBe('createManager')
            expect(f.teardownMethod).toBe('stop')
        }
    })

    it('passes when a factory closure cleans its Set, AbortController, and timer via local helpers', () => {
        const report = scan(`
export function createManager() {
    const active = new Set<string>()
    const controller = new AbortController()
    let pollTimer: ReturnType<typeof setInterval> | null = null

    function clearAll() {
        active.clear()
        controller.abort()
        if (pollTimer) clearInterval(pollTimer)
    }

    return {
        start(id: string) {
            active.add(id)
            pollTimer = setInterval(() => {}, 1000)
        },
        stop() {
            clearAll()
        },
    }
}
`)
        expect(report.findings).toEqual([])
    })

    it('detects leaked subscriptions, disposer arrays, and addEventListener calls, and suppresses properly cleaned ones', () => {
        const leakReport = scan(`
export class PanelController {
    private unsub: (() => void) | null = null
    private disposers: Array<() => void> = []

    mount(store: { subscribe: (fn: () => void) => () => void }) {
        this.unsub = store.subscribe(() => {})
        this.disposers.push(() => {})
        window.addEventListener('resize', this.onResize)
    }

    private onResize = () => {}

    dispose() {
        // forgot everything
    }
}
`)
        expect(leakReport.uncleanedResources).toBe(3)
        expect(leakReport.findings.map(f => f.resource).sort()).toEqual([
            'disposers',
            'unsub',
            'window:resize',
        ])

        const cleanReport = scan(`
export class PanelController {
    private ac = new AbortController()
    private unsub: (() => void) | null = null
    private disposers: Array<() => void> = []

    mount(store: { subscribe: (fn: () => void) => () => void }) {
        this.unsub = store.subscribe(() => {})
        window.addEventListener('resize', this.onResize, { signal: this.ac.signal })
        window.addEventListener('keydown', this.onKey)
        this.disposers.push(() => window.removeEventListener('keydown', this.onKey))
        window.addEventListener('load', () => {}, { once: true })
    }

    private onResize = () => {}
    private onKey = () => {}

    dispose() {
        this.ac.abort()
        this.unsub?.()
        for (const fn of this.disposers.splice(0)) fn()
    }
}
`)
        expect(cleanReport.findings).toEqual([])
    })

    it('supports stopAll()/closeAll(), exit event handlers, created DOM .remove(), and tuple listener loops without false positives', () => {
        const report = scan(`
export class ProcessWrapper {
    private pending = new Map<string, () => void>()
    private child: { on: (ev: string, fn: () => void) => void; kill: () => void }

    constructor(child: { on: (ev: string, fn: () => void) => void; kill: () => void }) {
        this.child = child
        const finish = () => {
            this.pending.clear()
        }
        this.child.on('exit', finish)
    }

    send(id: string) {
        this.pending.set(id, () => {})
    }

    stop() {
        this.child.kill()
    }
}

export class ThreadPool {
    private byId = new Map<string, object>()
    private byKey = new Map<string, object>()
    private subscribers = new Set<string>()

    add(id: string, key: string) {
        this.byId.set(id, {})
        this.byKey.set(key, {})
        this.subscribers.add(id)
    }

    close(id: string) {
        this.byId.delete(id)
        this.byKey.delete(id)
    }

    stopAll() {
        this.byId.clear()
        this.byKey.clear()
        this.subscribers.clear()
    }
}

export class SingletonStore {
    private items = new Map<string, string>()
    private extra = new Map<string, string>()
    private saveTimer: ReturnType<typeof setTimeout> | null = null

    init() {
        this.saveTimer = setTimeout(() => {}, 300)
        window.addEventListener('focus', () => {})
    }

    remove(id: string) {
        this.items.delete(id)
        this.extra.delete(id)
    }
}

export function createOverlay() {
    const dom = document.createElement('div')
    const listeners: [HTMLElement, () => void][] = []
    const onScroll = () => {}
    dom.addEventListener('click', () => {})
    listeners.push([dom, onScroll])

    return {
        destroy() {
            dom.remove()
            for (const [el, fn] of listeners) el.removeEventListener('scroll', fn)
        },
    }
}
`)
        expect(report.findings).toEqual([])
    })
})

describe('analyzeLifecycleLeaks — poisoned in-flight gate', () => {
    it('flags class property this.startPromise reset after await outside finally', () => {
        const report = scan(`
export class HostClient {
    private startPromise: Promise<void> | null = null

    async start() {
        if (this.startPromise) return this.startPromise
        this.startPromise = this.boot()
        await this.startPromise
        this.startPromise = null
    }

    private async boot() {}
}
`)
        expect(report.poisonedGates).toBe(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'poisoned-inflight-gate',
            owner: 'HostClient.start',
            resource: 'startPromise',
        })
    })

    it('flags module/closure let tsModLoading reset after await outside finally', () => {
        const report = scan(`
let tsModLoading = false

export async function ensureTs() {
    if (tsModLoading) return null
    tsModLoading = true
    const mod = await import('typescript')
    tsModLoading = false
    return mod
}
`)
        expect(report.poisonedGates).toBe(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'poisoned-inflight-gate',
            owner: 'ensureTs',
            resource: 'tsModLoading',
        })
    })

    it('flags try/catch where catch throws without resetting the gate', () => {
        const report = scan(`
export class Loader {
    private loading = false

    async load() {
        if (this.loading) return
        this.loading = true
        try {
            await fetch('/api')
            this.loading = false
        } catch (err) {
            console.error(err)
            throw err
        }
    }
}
`)
        expect(report.poisonedGates).toBe(1)
        expect(report.findings[0]?.resource).toBe('loading')
    })

    it('flags Promise chain resetting gate only in .then() without .finally() or .catch()', () => {
        const report = scan(`
export class Connector {
    private connectPromise: Promise<void> | null = null

    connect() {
        if (this.connectPromise) return this.connectPromise
        this.connectPromise = this.open().then(() => {
            this.connectPromise = null
        })
        return this.connectPromise
    }

    private async open() {}
}
`)
        expect(report.poisonedGates).toBe(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'poisoned-inflight-gate',
            owner: 'Connector.connect',
            resource: 'connectPromise',
        })
    })

    it('flags ??= Promise chain resetting outer let gate only in .then(), and allows .catch()/.finally()', () => {
        const leakReport = scan(`
let starting: Promise<string> | null = null

export function ensureStarted(boot: () => Promise<string>) {
    starting ??= boot().then((res) => {
        starting = null
        return res
    })
    return starting
}
`)
        expect(leakReport.poisonedGates).toBe(1)
        expect(leakReport.findings[0]).toMatchObject({
            kind: 'poisoned-inflight-gate',
            owner: 'ensureStarted',
            resource: 'starting',
        })

        const safeReport = scan(`
let starting: Promise<string> | null = null

export function ensureStarted(boot: () => Promise<string>) {
    starting ??= boot().then((res) => res).catch((err) => {
        starting = null
        throw err
    })
    return starting
}
`)
        expect(safeReport.findings).toEqual([])
    })

    it('flags async IIFE assigned to this.startPromise that resets outside finally', () => {
        const report = scan(`
export class Daemon {
    private startPromise: Promise<void> | null = null

    start() {
        if (this.startPromise) return this.startPromise
        this.startPromise = (async () => {
            await fetch('/boot')
            this.startPromise = null
        })()
        return this.startPromise
    }
}
`)
        expect(report.poisonedGates).toBe(1)
        expect(report.findings[0]?.resource).toBe('startPromise')
    })

    it('does NOT flag when reset is inside finally, .finally(), both try & catch, or after swallowing catch', () => {
        const report = scan(`
let tsModLoading = false

export async function safeFinally() {
    if (tsModLoading) return
    tsModLoading = true
    try {
        await import('typescript')
    } finally {
        tsModLoading = false
    }
}

export class SafeLoader {
    private startPromise: Promise<void> | null = null
    private loading = false
    private pending = false

    safeChain() {
        if (this.startPromise) return this.startPromise
        this.startPromise = fetch('/boot').then(() => {}).finally(() => {
            this.startPromise = null
        })
        return this.startPromise
    }

    async safeTryCatch() {
        this.loading = true
        try {
            await fetch('/a')
            this.loading = false
        } catch (err) {
            this.loading = false
            throw err
        }
    }

    async safeSwallowingCatch() {
        this.pending = true
        try {
            await fetch('/b')
        } catch (err) {
            console.warn(err)
        }
        this.pending = false
    }
}
`)
        expect(report.findings).toEqual([])
        expect(report.poisonedGates).toBe(0)
    })

    it('does NOT flag when there is no await between set and reset, or when gate is a local variable', () => {
        const report = scan(`
export class SyncOrLocal {
    private loading = false

    async syncResetThenAwait() {
        this.loading = true
        const x = 1 + 1
        this.loading = false
        await Promise.resolve(x)
    }

    async localGateOnly() {
        let loading = true
        await Promise.resolve()
        loading = false
        return loading
    }
}
`)
        expect(report.findings).toEqual([])
    })
})

describe('analyzeLifecycleLeaks — filtering & config', () => {
    it('ignores test files, declaration files, ignoreFiles, and enabled: false', () => {
        const leakyCode = `
let tsModLoading = false
export async function run() {
    tsModLoading = true
    await Promise.resolve()
    tsModLoading = false
}
`
        const files = new Map<string, string>([
            ['src/foo.test.ts', leakyCode],
            ['src/foo.spec.tsx', leakyCode],
            ['src/__tests__/helper.ts', leakyCode],
            ['src/types.d.ts', leakyCode],
            ['src/generated/client.ts', leakyCode],
        ])

        expect(analyzeLifecycleLeaks(files, { ignoreFiles: ['src/generated'] })).toEqual(EMPTY_LIFECYCLE_REPORT)
        expect(analyzeLifecycleLeaks(new Map([['src/real.ts', leakyCode]]), { enabled: false })).toEqual(EMPTY_LIFECYCLE_REPORT)
    })
})
