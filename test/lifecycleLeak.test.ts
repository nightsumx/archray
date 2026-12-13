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

    it('does NOT treat a UI visibility toggle close() with no resource teardown as a destructor, while still flagging real teardown close() like IMSocket', () => {
        const uiToggleReport = scan(`
export class HistoryStore {
    open = false
    private lastSnap = new Map<string, { hash: string; at: number }>()

    record(path: string, hash: string) {
        this.lastSnap.set(path, { hash, at: Date.now() })
    }

    openFor(_path: string) {
        this.open = true
    }

    close() {
        this.open = false
    }
}
`)
        expect(uiToggleReport.uncleanedResources).toBe(0)
        expect(uiToggleReport.findings).toEqual([])

        const imSocketReport = scan(`
export class IMSocket {
    private listeners = new Set<(msg: string) => void>()
    private timer: ReturnType<typeof setTimeout> | null = null
    private ws: { close: () => void } | null = null

    on(fn: (msg: string) => void) {
        this.listeners.add(fn)
    }

    close() {
        if (this.timer) clearTimeout(this.timer)
        this.ws?.close()
    }
}
`)
        expect(imSocketReport.uncleanedResources).toBe(1)
        expect(imSocketReport.findings[0]).toMatchObject({
            kind: 'uncleaned-resource',
            owner: 'IMSocket',
            resource: 'listeners',
            teardownMethod: 'close',
        })

        const togglePlusDisposeReport = scan(`
export class DrawerStore {
    open = false
    private items = new Map<string, number>()

    track(id: string) {
        this.items.set(id, 1)
    }

    close() {
        this.open = false
    }

    dispose() {}
}
`)
        expect(togglePlusDisposeReport.uncleanedResources).toBe(1)
        expect(togglePlusDisposeReport.findings[0]).toMatchObject({
            kind: 'uncleaned-resource',
            owner: 'DrawerStore',
            resource: 'items',
            teardownMethod: 'dispose',
        })
    })

    it('recognizes closure teardown draining disposers via .splice(0).reverse() and .splice(0, arr.length) (createContext regression)', () => {
        const cleanReport = scan(`
export function createContext(view: { onDestroy: (fn: () => void) => void }, events: { dispose: () => void }) {
    const disposers: (() => void)[] = []
    let disposed = false
    const dispose = () => {
        if (disposed) return
        disposed = true
        for (const fn of disposers.splice(0).reverse()) {
            try { fn() } catch (err) { console.error(err) }
        }
        events.dispose()
    }
    view.onDestroy(dispose)
    return { onDispose: (fn: () => void) => { disposers.push(fn) }, dispose }
}

export function createWithFunctionDispose() {
    const cleanups: (() => void)[] = []
    function dispose() {
        for (const fn of cleanups.splice(0, cleanups.length)) fn()
    }
    return {
        add(fn: () => void) { cleanups.push(fn) },
        dispose,
    }
}

export function createDirectSpliceDrain() {
    const teardowns: (() => void)[] = []
    const dispose = () => {
        teardowns.splice(0)
    }
    return {
        add(fn: () => void) { teardowns.push(fn) },
        dispose,
    }
}
`)
        expect(cleanReport.findings).toEqual([])
        expect(cleanReport.uncleanedResources).toBe(0)

        const leakyReport = scan(`
export function createLeakyContext() {
    const disposers: (() => void)[] = []
    const dispose = () => {
        // forgot to drain disposers
    }
    return { onDispose: (fn: () => void) => { disposers.push(fn) }, dispose }
}
`)
        expect(leakyReport.uncleanedResources).toBe(1)
        expect(leakyReport.findings[0]).toMatchObject({
            kind: 'uncleaned-resource',
            owner: 'createLeakyContext',
            resource: 'disposers',
            teardownMethod: 'dispose',
        })
    })

    it('suppresses symmetric removeEventListener in paired ws.onclose / cleanup handlers while still flagging IMSocket.listeners and unisolated fanout', () => {
        const imSocketReport = scan(`
export class IMSocket {
    private listeners = new Set<(msg: string) => void>()
    private reconnectTimer: ReturnType<typeof setTimeout> | null = null
    private ws: WebSocket | null = null
    private closed = false

    connect() {
        const ws = new WebSocket('wss://example.com')
        this.ws = ws
        const visible = () => {}
        ws.onopen = () => {
            document.addEventListener('visibilitychange', visible)
        }
        ws.onclose = () => {
            document.removeEventListener('visibilitychange', visible)
        }
        ws.onmessage = (e) => {
            for (const fn of this.listeners) fn(String(e.data))
        }
    }

    on(fn: (msg: string) => void) {
        this.listeners.add(fn)
    }

    close() {
        this.closed = true
        if (this.reconnectTimer) clearTimeout(this.reconnectTimer)
        this.ws?.close()
    }
}
`)
        expect(imSocketReport.findings.some(f => f.resource === 'document:visibilitychange')).toBe(false)
        expect(imSocketReport.uncleanedResources).toBe(1)
        expect(imSocketReport.findings.find(f => f.kind === 'uncleaned-resource')).toMatchObject({
            kind: 'uncleaned-resource',
            owner: 'IMSocket',
            resource: 'listeners',
            teardownMethod: 'close',
        })
        expect(imSocketReport.unisolatedFanouts).toBe(1)
        expect(imSocketReport.findings.find(f => f.kind === 'unisolated-fanout')).toMatchObject({
            kind: 'unisolated-fanout',
            resource: 'listeners',
        })

        const pairedMethodsReport = scan(`
export class PairedSocket {
    private ws: { onclose?: () => void; close: () => void } | null = null

    connect() {
        document.addEventListener('visibilitychange', this.onVis)
        window.addEventListener('online', this.onOnline)
        window.addEventListener('offline', this.onOffline)
        if (this.ws) {
            this.ws.onclose = () => this.detachOnline()
        }
    }

    private onVis = () => {}
    private onOnline = () => {}
    private onOffline = () => {}

    private detachOnline() {
        window.removeEventListener('online', this.onOnline)
    }

    disconnect() {
        document.removeEventListener('visibilitychange', this.onVis)
    }

    close() {
        this.ws?.close()
    }
}
`)
        // document:visibilitychange removed in disconnect(), window:online removed via ws.onclose -> detachOnline(),
        // while window:offline is genuinely leaked!
        expect(pairedMethodsReport.uncleanedResources).toBe(1)
        expect(pairedMethodsReport.findings[0]).toMatchObject({
            kind: 'uncleaned-resource',
            owner: 'PairedSocket',
            resource: 'window:offline',
            teardownMethod: 'close',
        })
    })

    it('suppresses listeners on owned DOM subtree nodes when teardown detaches the DOM root, while still flagging global and passed-in external targets', () => {
        const cleanEditorView = scan(`
export class EditorView {
    dom: HTMLElement
    contentDOM: HTMLElement
    scrollDOM: HTMLElement

    constructor() {
        this.dom = document.createElement('div')
        this.scrollDOM = document.createElement('div')
        this.contentDOM = document.createElement('div')
        this.dom.appendChild(this.scrollDOM)
        this.scrollDOM.appendChild(this.contentDOM)

        this.contentDOM.addEventListener('keydown', this.onKey)
        this.scrollDOM.addEventListener('scroll', this.onScroll)
        this.dom.addEventListener('mousedown', this.onMouse)
    }

    private onKey = () => {}
    private onScroll = () => {}
    private onMouse = () => {}

    destroy() {
        this.dom.remove()
    }
}

export class ReplaceChildrenView {
    private root = document.createElement('section')
    private inner = document.createElement('div')

    constructor() {
        this.root.appendChild(this.inner)
        this.inner.addEventListener('click', () => {})
    }

    destroy() {
        this.root.replaceChildren()
    }
}

export class RemoveChildView {
    private root = document.createElement('div')
    private child = document.createElement('span')

    constructor(parent: HTMLElement) {
        this.root.appendChild(this.child)
        parent.appendChild(this.root)
        this.child.addEventListener('pointerdown', () => {})
    }

    destroy() {
        this.root.parentNode?.removeChild(this.root)
    }
}
`)
        expect(cleanEditorView.findings).toEqual([])
        expect(cleanEditorView.uncleanedResources).toBe(0)

        const externalLeaks = scan(`
declare const ipcRenderer: { addEventListener: (ev: string, fn: () => void) => void }
declare const visualViewport: { addEventListener: (ev: string, fn: () => void) => void }

export class LeakyView {
    private dom = document.createElement('div')
    private contentDOM = document.createElement('div')
    private parent: HTMLElement
    private mq: MediaQueryList

    constructor(parent: HTMLElement) {
        this.parent = parent
        this.mq = window.matchMedia('(prefers-color-scheme: dark)')
        this.contentDOM.addEventListener('keydown', () => {})
        window.addEventListener('resize', () => {})
        document.addEventListener('selectionchange', () => {})
        document.body.addEventListener('click', () => {})
        this.dom.ownerDocument.addEventListener('copy', () => {})
        this.parent.addEventListener('scroll', () => {})
        this.mq.addEventListener('change', () => {})
        visualViewport.addEventListener('resize', () => {})
        ipcRenderer.addEventListener('msg', () => {})
    }

    destroy() {
        this.dom.remove()
    }
}

export class UnremovedDomView {
    private dom = document.createElement('div')

    constructor() {
        this.dom.addEventListener('click', () => {})
    }

    destroy() {
        // forgot this.dom.remove()
    }
}
`)
        expect(externalLeaks.findings.map(f => `${f.owner}:${f.resource}`).sort()).toEqual([
            'LeakyView:document.body:click',
            'LeakyView:document:selectionchange',
            'LeakyView:ipcRenderer:msg',
            'LeakyView:ownerDocument:copy',
            'LeakyView:this.mq:change',
            'LeakyView:this.parent:scroll',
            'LeakyView:visualViewport:resize',
            'LeakyView:window:resize',
            'UnremovedDomView:this.dom:click',
        ])
    })

    it('does NOT misclassify event-listener arrays as Disposer arrays while still flagging genuine disposer arrays', () => {
        const listenerArraysReport = scan(`
export class EditorView {
    private readonly transactionListeners: ((tr: unknown, view: EditorView) => void)[] = []
    private changeCallbacks: Array<(v: number) => void> = []
    private eventHandlers: Array<(e: Event) => void> = []
    private subscribers: Array<() => void> = []
    private dom = document.createElement('div')

    addTransactionListener(fn: (tr: unknown, view: EditorView) => void) {
        this.transactionListeners.push(fn)
    }

    onChange(cb: (v: number) => void) {
        this.changeCallbacks.push(cb)
        this.eventHandlers.push(() => {})
        this.subscribers.push(() => {})
    }

    destroy() {
        this.dom.remove()
    }
}
`)
        expect(listenerArraysReport.findings).toEqual([])
        expect(listenerArraysReport.uncleanedResources).toBe(0)

        const realDisposerArraysReport = scan(`
export class ResourceHost {
    private destroyListeners: (() => void)[] = []
    private disposeListeners: (() => void)[] = []
    private cleanupListeners: (() => void)[] = []
    private offFns: (() => void)[] = []
    private subs: (() => void)[] = []

    init(store: { subscribe: (fn: () => void) => () => void }) {
        this.destroyListeners.push(() => {})
        this.disposeListeners.push(() => {})
        this.cleanupListeners.push(() => {})
        this.offFns.push(() => {})
        this.subs.push(store.subscribe(() => {}))
    }

    destroy() {
        // forgot to drain all disposer arrays
    }
}
`)
        expect(realDisposerArraysReport.uncleanedResources).toBe(5)
        expect(realDisposerArraysReport.findings.map(f => f.resource).sort()).toEqual([
            'cleanupListeners',
            'destroyListeners',
            'disposeListeners',
            'offFns',
            'subs',
        ])
    })

    it('drains all disposer arrays in multi-spread array literals and chained .concat() while still flagging non-drained spreads', () => {
        const cleanReport = scan(`
export class DiffEditor {
    private cleanups: (() => void)[] = []
    private paneCleanups: (() => void)[] = []

    mount() {
        this.cleanups.push(() => {})
        this.paneCleanups.push(() => {})
    }

    destroy() {
        for (const fn of [...this.paneCleanups, ...this.cleanups]) fn()
        this.paneCleanups = []
        this.cleanups = []
    }
}

export class ConcatAndForEachHost {
    private disposersA: { dispose: () => void }[] = []
    private disposersB: { dispose: () => void }[] = []
    private cleanupsC: { cleanup: () => void }[] = []
    private cleanupsD: (() => void)[] = []
    private cleanupsE: (() => void)[] = []

    init() {
        this.disposersA.push({ dispose: () => {} })
        this.disposersB.push({ dispose: () => {} })
        this.cleanupsC.push({ cleanup: () => {} })
        this.cleanupsD.push(() => {})
        this.cleanupsE.push(() => {})
    }

    dispose() {
        for (const d of this.disposersA.concat(this.disposersB)) d.dispose()
        ;[...this.cleanupsC].forEach(c => c.cleanup())
        const combined = [...this.cleanupsD, ...this.cleanupsE]
        combined.forEach(fn => fn())
    }
}

export function createMultiSpreadFactory() {
    const paneCleanups: (() => void)[] = []
    const cleanups: (() => void)[] = []
    return {
        setup() {
            paneCleanups.push(() => {})
            cleanups.push(() => {})
        },
        destroy() {
            for (const fn of [...paneCleanups, ...cleanups]) fn()
        },
    }
}
`)
        expect(cleanReport.uncleanedResources).toBe(0)
        expect(cleanReport.findings).toEqual([])

        const leakyReport = scan(`
export class NonInvokedMultiSpread {
    private cleanups: (() => void)[] = []
    private paneCleanups: (() => void)[] = []

    mount() {
        this.cleanups.push(() => {})
        this.paneCleanups.push(() => {})
    }

    destroy() {
        for (const fn of [...this.paneCleanups, ...this.cleanups]) {
            console.log(fn)
        }
        this.paneCleanups = []
        this.cleanups = []
    }
}

export class PartialSpread {
    private cleanups: (() => void)[] = []
    private paneCleanups: (() => void)[] = []

    mount() {
        this.cleanups.push(() => {})
        this.paneCleanups.push(() => {})
    }

    destroy() {
        for (const fn of [...this.paneCleanups]) fn()
    }
}
`)
        expect(leakyReport.uncleanedResources).toBe(3)
        expect(leakyReport.findings.map(f => `${f.owner}:${f.resource}`).sort()).toEqual([
            'NonInvokedMultiSpread:cleanups',
            'NonInvokedMultiSpread:paneCleanups',
            'PartialSpread:cleanups',
        ])
    })

    it('exempts self-removing transient drag/gesture listeners and { once: true } while still flagging long-lived or incomplete listeners', () => {
        const cleanReport = scan(`
export class DiffEditorSash {
    private dom = document.createElement('div')
    private sash = document.createElement('div')

    constructor() {
        this.dom.appendChild(this.sash)
        this.sash.addEventListener('pointerdown', () => {
            const move = (_ev: PointerEvent) => {}
            const up = () => {
                window.removeEventListener('pointermove', move)
                window.removeEventListener('pointerup', up)
            }
            window.addEventListener('pointermove', move)
            window.addEventListener('pointerup', up)
        })
        window.addEventListener('focus', () => {}, { once: true })
    }

    destroy() {
        this.dom.remove()
    }
}

export class DragHandle {
    private dom = document.createElement('div')

    beginDrag() {
        const move = (_ev: MouseEvent) => {}
        const up = () => {
            document.removeEventListener('mousemove', move)
            document.removeEventListener('mouseup', up)
        }
        document.addEventListener('mousemove', move)
        document.addEventListener('mouseup', up)
    }

    beginTouchDrag() {
        function move(_ev: TouchEvent) {}
        function end() {
            document.removeEventListener('touchmove', move)
            document.removeEventListener('touchend', end)
        }
        document.addEventListener('touchmove', move)
        document.addEventListener('touchend', end)
    }

    beginOnceUpDrag() {
        const move = (_ev: PointerEvent) => {}
        const finish = () => {
            document.removeEventListener('pointermove', move)
        }
        document.addEventListener('pointermove', move)
        document.addEventListener('pointerup', finish, { once: true })
    }

    destroy() {
        this.dom.remove()
    }
}
`)
        expect(cleanReport.uncleanedResources).toBe(0)
        expect(cleanReport.findings).toEqual([])

        const leakyReport = scan(`
export class LeakyListeners {
    private dom = document.createElement('div')
    private onResize = () => {}
    private onGlobalMove = () => {}

    constructor() {
        window.addEventListener('resize', this.onResize)
        document.addEventListener('pointermove', this.onGlobalMove)
    }

    beginValidDrag() {
        const move = () => {}
        const up = () => {
            document.removeEventListener('pointermove', move)
            document.removeEventListener('pointerup', up)
        }
        document.addEventListener('pointermove', move)
        document.addEventListener('pointerup', up)
    }

    beginBrokenDrag() {
        const move = () => {}
        const up = () => {
            window.removeEventListener('pointermove', move)
            // forgot window.removeEventListener('pointerup', up)
        }
        window.addEventListener('pointermove', move)
        window.addEventListener('pointerup', up)
    }

    beginWrongTargetDrag() {
        const move = () => {}
        const up = () => {
            document.removeEventListener('mousemove', move)
            window.removeEventListener('mouseup', up)
        }
        window.addEventListener('mousemove', move)
        window.addEventListener('mouseup', up)
    }

    destroy() {
        this.dom.remove()
    }
}
`)
        expect(leakyReport.uncleanedResources).toBe(4)
        expect(leakyReport.findings.map(f => f.resource).sort()).toEqual([
            'document:pointermove',
            'window:mousemove',
            'window:pointerup',
            'window:resize',
        ])
    })

    it('traces cleanup inside disposer closures pushed into drained disposer arrays and still flags when undrained', () => {
        const cleanReport = scan(`
interface IDisposable { dispose(): void }
declare class Disposable {
    protected _register<T extends IDisposable>(d: T): T
    dispose(): void
}

export class StickyLineCandidateProvider {
    private _soon: ReturnType<typeof setTimeout> | null = null
    private _session: IDisposable[] = []

    private _readConfiguration(ed: { onDidChangeModelContent: (fn: () => void) => IDisposable }) {
        this._session.push(
            ed.onDidChangeModelContent(() => this._updateSoon()),
            { dispose: () => { if (this._soon) clearTimeout(this._soon); this._soon = null } },
        )
    }

    private _updateSoon() {
        if (this._soon) clearTimeout(this._soon)
        this._soon = setTimeout(() => { this._soon = null }, 50)
    }

    dispose(): void {
        for (const d of this._session) d.dispose()
        this._session = []
    }
}

export class MethodShorthandAndArrowSession {
    private _t1: ReturnType<typeof setTimeout> | null = null
    private _t2: ReturnType<typeof setTimeout> | null = null
    private _sessionObjs: IDisposable[] = []
    private _sessionFns: (() => void)[] = []

    start() {
        this._t1 = setTimeout(() => {}, 10)
        this._t2 = setTimeout(() => {}, 20)
        this._sessionObjs.push({
            dispose() {
                if (this._t1) clearTimeout(this._t1)
            },
        })
        this._sessionFns.push(() => {
            if (this._t2) clearTimeout(this._t2)
        })
    }

    dispose() {
        for (const d of this._sessionObjs) d.dispose()
        for (const fn of this._sessionFns) fn()
    }
}

export class LocalRegisterHelper {
    private _disposables: IDisposable[] = []
    private _timer: ReturnType<typeof setTimeout> | null = null

    private _register<T extends IDisposable>(d: T): T {
        this._disposables.push(d)
        return d
    }

    init() {
        this._timer = setTimeout(() => {}, 100)
        this._register({ dispose: () => { if (this._timer) clearTimeout(this._timer) } })
    }

    dispose() {
        for (const d of this._disposables) d.dispose()
    }
}

export class SubclassRegisterHelper extends Disposable {
    private _timer: ReturnType<typeof setTimeout> | null = null

    init() {
        this._timer = setTimeout(() => {}, 100)
        this._register({ dispose: () => { if (this._timer) clearTimeout(this._timer) } })
    }

    override dispose() {
        super.dispose()
    }
}

export function createClosureDisposerFactory() {
    const cleanups: (() => void)[] = []
    let timer: ReturnType<typeof setTimeout> | null = null
    cleanups.push(() => { if (timer) clearTimeout(timer) })
    return {
        start() {
            timer = setTimeout(() => {}, 50)
        },
        dispose() {
            for (const fn of cleanups) fn()
        },
    }
}
`)
        expect(cleanReport.uncleanedResources).toBe(0)
        expect(cleanReport.findings).toEqual([])

        const leakyReport = scan(`
interface IDisposable { dispose(): void }
declare class Disposable {
    protected _register<T extends IDisposable>(d: T): T
    dispose(): void
}

export class UndrainedSession {
    private _soon: ReturnType<typeof setTimeout> | null = null
    private _session: IDisposable[] = []

    setup() {
        this._soon = setTimeout(() => {}, 50)
        this._session.push({
            dispose: () => { if (this._soon) clearTimeout(this._soon); this._soon = null },
        })
    }

    dispose() {
        // forgot to drain this._session before clearing the reference
        this._session = []
    }
}

export class UndrainedArrowSession {
    private _soon: ReturnType<typeof setTimeout> | null = null
    private _session: (() => void)[] = []

    setup() {
        this._soon = setTimeout(() => {}, 50)
        this._session.push(() => { if (this._soon) clearTimeout(this._soon) })
    }

    dispose() {
        // forgot to invoke callbacks in this._session
    }
}

export class MissingSuperDispose extends Disposable {
    private _timer: ReturnType<typeof setTimeout> | null = null

    init() {
        this._timer = setTimeout(() => {}, 100)
        this._register({ dispose: () => { if (this._timer) clearTimeout(this._timer) } })
    }

    override dispose() {
        // forgot super.dispose()
    }
}
`)
        expect(leakyReport.uncleanedResources).toBe(4)
        expect(leakyReport.findings.map(f => `${f.owner}:${f.resource}`).sort()).toEqual([
            'MissingSuperDispose:_timer',
            'UndrainedArrowSession:_soon',
            'UndrainedSession:_session',
            'UndrainedSession:_soon',
        ])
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

    it('abstains on pre-cleared deferred Promise gate in Delayer while still catching genuine poisoned gates', () => {
        const delayerReport = scan(`
class CancellationError extends Error {}

export class Delayer<T> {
    private timeout: ReturnType<typeof setTimeout> | null = null
    private completionPromise: Promise<T> | null = null
    private doResolve: ((value?: unknown) => void) | null = null
    private doReject: ((err: unknown) => void) | null = null
    private task: (() => T | Promise<T>) | null = null

    trigger(task: () => T | Promise<T>, delay = 0): Promise<T> {
        this.task = task
        this.cancelTimeout()
        if (!this.completionPromise) {
            this.completionPromise = new Promise<void>((resolve, reject) => {
                this.doResolve = resolve
                this.doReject = reject
            }).then(() => {
                this.completionPromise = null
                this.doResolve = null
                if (this.task) {
                    const t = this.task
                    this.task = null
                    return t()
                }
                return undefined as T
            })
        }
        this.timeout = setTimeout(() => {
            this.timeout = null
            this.doResolve?.(null)
        }, delay)
        return this.completionPromise
    }

    cancel(): void {
        this.cancelTimeout()
        if (this.completionPromise) {
            this.doReject?.(new CancellationError())
            this.completionPromise.catch(() => {})
            this.completionPromise = null
        }
    }

    private cancelTimeout(): void {
        if (this.timeout !== null) {
            clearTimeout(this.timeout)
            this.timeout = null
        }
    }

    dispose(): void {
        this.cancel()
    }
}

export function createDeferredGate<T>() {
    let completionPromise: Promise<T> | null = null
    let doResolve: ((value?: unknown) => void) | null = null
    let doReject: ((err: unknown) => void) | null = null

    function trigger(task: () => T | Promise<T>): Promise<T> {
        if (!completionPromise) {
            completionPromise = new Promise<void>((resolve, reject) => {
                doResolve = resolve
                doReject = reject
            }).then(() => {
                completionPromise = null
                doResolve = null
                return task()
            })
        }
        return completionPromise
    }

    function cancel() {
        if (completionPromise) {
            doReject?.(new CancellationError())
            completionPromise.catch(() => {})
            completionPromise = null
        }
    }

    return { trigger, cancel }
}
`)
        expect(delayerReport.findings).toEqual([])
        expect(delayerReport.poisonedGates).toBe(0)

        const genuinePoisonedReport = scan(`
declare function addDb(row: object): Promise<string>
let creatingTopicPromise: Promise<string> | null = null

export function ensureTopic() {
    if (!creatingTopicPromise) {
        creatingTopicPromise = addDb({ title: 'New' }).then((id) => {
            creatingTopicPromise = null
            return id
        })
    }
    return creatingTopicPromise
}

export class HoverFeature {
    private mousePending = false

    async showHover() {
        if (this.mousePending) return
        this.mousePending = true
        await Promise.resolve()
        this.mousePending = false
    }
}

export class TsProject {
    private loading = false

    async load() {
        if (this.loading) return
        this.loading = true
        await Promise.resolve()
        this.loading = false
    }
}

export class SyncStore {
    private syncing = false

    async sync() {
        if (this.syncing) return
        this.syncing = true
        await Promise.resolve()
        this.syncing = false
    }
}

export class BrokenDelayerAfterCall {
    private completionPromise: Promise<void> | null = null
    private doReject: ((err: unknown) => void) | null = null
    private task: (() => void) | null = null

    trigger() {
        this.completionPromise = new Promise<void>((_resolve, reject) => {
            this.doReject = reject
        }).then(() => {
            this.task?.()
            this.completionPromise = null
        })
        return this.completionPromise
    }

    cancel() {
        this.doReject?.(new Error('cancel'))
        this.completionPromise = null
    }
}

export class BrokenDelayerMissingCancelClear {
    private completionPromise: Promise<void> | null = null
    private doReject: ((err: unknown) => void) | null = null

    trigger() {
        this.completionPromise = new Promise<void>((_resolve, reject) => {
            this.doReject = reject
        }).then(() => {
            this.completionPromise = null
        })
        return this.completionPromise
    }

    cancel() {
        this.doReject?.(new Error('cancel'))
        // forgot this.completionPromise = null
    }
}
`)
        expect(genuinePoisonedReport.findings.map(f => ({
            kind: f.kind,
            owner: f.owner,
            resource: f.resource,
        }))).toEqual([
            { kind: 'poisoned-inflight-gate', owner: 'ensureTopic', resource: 'creatingTopicPromise' },
            { kind: 'poisoned-inflight-gate', owner: 'HoverFeature.showHover', resource: 'mousePending' },
            { kind: 'poisoned-bool-lock', owner: 'TsProject.load', resource: 'loading' },
            { kind: 'poisoned-bool-lock', owner: 'SyncStore.sync', resource: 'syncing' },
            { kind: 'poisoned-inflight-gate', owner: 'BrokenDelayerAfterCall.trigger', resource: 'completionPromise' },
            { kind: 'poisoned-inflight-gate', owner: 'BrokenDelayerMissingCancelClear.trigger', resource: 'completionPromise' },
        ])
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

describe('analyzeLifecycleLeaks — unisolated fanout', () => {
    it('flags a for-of broadcast loop invoking a listener without per-listener try/catch', () => {
        const report = scan(`
export class HostStateStore {
    private listeners = new Set<(snap: number) => void>()

    private notify(snap: number) {
        for (const fn of this.listeners) {
            fn(snap)
        }
    }
}
`)
        expect(report.unisolatedFanouts).toBe(1)
        expect(report.byKind['unisolated-fanout']).toBe(1)
        expect(report.findings).toHaveLength(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'unisolated-fanout',
            severity: 'error',
            owner: 'HostStateStore.notify',
            resource: 'listeners',
        })
    })

    it('flags .forEach, spread, Array.from, .values(), .get() ?? [], and callback property calls (.cb/.fn/.handler/.listener)', () => {
        const report = scan(`
export class EventBus {
    private subscribers = new Set<{ fn: (d: string) => void }>()
    private handlers = new Map<string, Array<{ handler: (d: string) => void }>>()
    private callbacks = new Set<(d: string) => void>()
    private observers = new Set<{ cb: (d: string) => void }>()
    private hooks = new Set<{ listener: (d: string) => void }>()

    emitAll(topic: string, data: string) {
        this.subscribers.forEach(sub => sub.fn(data))

        for (const h of this.handlers.get(topic) ?? []) {
            h.handler(data)
        }

        for (const cb of [...this.callbacks]) {
            cb(data)
        }

        for (const obs of Array.from(this.observers.values())) {
            obs.cb(data)
        }

        for (const hook of this.hooks.values()) {
            hook.listener(data)
        }
    }
}
`)
        expect(report.unisolatedFanouts).toBe(5)
        expect(report.byKind['unisolated-fanout']).toBe(5)
        expect(report.findings.map(f => f.resource)).toEqual([
            'subscribers',
            'handlers',
            'callbacks',
            'observers',
            'hooks',
        ])
    })

    it('still flags when try/catch is OUTSIDE the entire loop or when loop only uses try/finally without catch', () => {
        const report = scan(`
export class Broadcaster {
    private listeners = new Set<(ev: string) => void>()
    private watchers = new Set<(ev: string) => void>()

    outerTry(ev: string) {
        try {
            for (const fn of this.listeners) {
                fn(ev)
            }
        } catch (err) {
            console.error(err)
        }
    }

    tryFinallyOnly(ev: string) {
        for (const w of this.watchers) {
            try {
                w(ev)
            } finally {
                // still throws out of loop!
            }
        }
    }
}
`)
        expect(report.unisolatedFanouts).toBe(2)
        expect(report.findings.map(f => f.resource)).toEqual(['listeners', 'watchers'])
    })

    it('flags non-callback collections (sinks/clients) ONLY when invoking the loop variable directly as a function', () => {
        const report = scan(`
export class Hub {
    private sinks = new Set<(ev: string) => void>()
    private clients = new Set<{ send: (ev: string) => void; cb: (ev: string) => void }>()

    broadcast(ev: string) {
        for (const sink of this.sinks) {
            sink(ev)
        }
        for (const client of this.clients) {
            client.send(ev)
            client.cb(ev)
        }
    }
}
`)
        expect(report.unisolatedFanouts).toBe(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'unisolated-fanout',
            owner: 'Hub.broadcast',
            resource: 'sinks',
        })
    })

    it('does NOT flag when per-listener try/catch is inside the loop, or for .delete() / .send() / .close() loops', () => {
        const report = scan(`
export class SafeBus {
    private listeners = new Set<(ev: string) => void>()
    private subscribers = new Set<{ send: (ev: string) => void }>()
    private watchers = new Map<string, { close: () => void }>()
    private entries = new Set<{ send: (ev: string) => void }>()

    emitSafe(ev: string) {
        for (const fn of this.listeners) {
            try {
                fn(ev)
            } catch (err) {
                console.error(err)
            }
        }

        this.listeners.forEach(fn => {
            try {
                fn(ev)
            } catch {}
        })

        for (const fn of [...this.listeners]) {
            this.listeners.delete(fn)
        }

        for (const sub of this.subscribers) {
            sub.send(ev)
        }

        for (const watcher of this.watchers.values()) {
            watcher.close()
        }

        for (const entry of this.entries) {
            entry.send(ev)
        }
    }
}
`)
        expect(report.findings).toEqual([])
        expect(report.unisolatedFanouts).toBe(0)
    })

    it('respects // archray-ok: suppression on loop or call line and checkFanoutIsolation: false toggle', () => {
        const suppressed = scan(`
export class AnnotatedBus {
    private listeners = new Set<(ev: string) => void>()
    private onChange = new Set<(ev: string) => void>()

    emit(ev: string) {
        for (const fn of this.listeners) { // archray-ok: intentional fail-fast
            fn(ev)
        }
        for (const fn of this.onChange) {
            fn(ev) // archray-ok: single internal subscriber
        }
    }
}
`)
        expect(suppressed.findings).toEqual([])

        const toggledOff = scan(`
export class Bus {
    private listeners = new Set<(ev: string) => void>()
    emit(ev: string) {
        for (const fn of this.listeners) fn(ev)
    }
}
`, 'src/bus.ts', { checkFanoutIsolation: false })
        expect(toggledOff.findings).toEqual([])
    })
})

describe('analyzeLifecycleLeaks — poisoned boolean lock', () => {
    it('flags class property boolean lock set to true before await and reset to false only on normal path', () => {
        const report = scan(`
export class FlushQueue {
    private flushing = false

    async flush() {
        if (this.flushing) return
        this.flushing = true
        await this.drainBatch()
        this.flushing = false
    }

    private async drainBatch() {}
}
`)
        expect(report.poisonedBoolLocks).toBe(1)
        expect(report.byKind['poisoned-bool-lock']).toBe(1)
        expect(report.byKind['poisoned-inflight-gate']).toBe(0)
        expect(report.findings).toHaveLength(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'poisoned-bool-lock',
            severity: 'error',
            owner: 'FlushQueue.flush',
            resource: 'flushing',
        })
    })

    it('flags outer-scope mutable boolean lock and try/catch where catch throws without resetting', () => {
        const report = scan(`
let syncing = false

export async function syncRemote() {
    if (syncing) return
    syncing = true
    await fetch('/sync')
    syncing = false
}

export class Drainer {
    private draining = false

    async drain() {
        this.draining = true
        try {
            await fetch('/drain')
            this.draining = false
        } catch (err) {
            console.error(err)
            throw err
        }
    }
}
`)
        expect(report.poisonedBoolLocks).toBe(2)
        expect(report.byKind['poisoned-bool-lock']).toBe(2)
        expect(report.findings.map(f => ({ kind: f.kind, owner: f.owner, resource: f.resource }))).toEqual([
            { kind: 'poisoned-bool-lock', owner: 'syncRemote', resource: 'syncing' },
            { kind: 'poisoned-bool-lock', owner: 'Drainer.drain', resource: 'draining' },
        ])
    })

    it('does NOT flag codex.ts-style catch-only rollback where x = false only appears inside catch', () => {
        const report = scan(`
export class CodexAgent {
    private running = false
    private compacting = false

    async compact() {
        await this.takeOver()
        this.running = true
        this.compacting = true
        try {
            await this.rpc('thread/compact/start')
        } catch (error) {
            if (this.compacting) {
                this.compacting = false
            }
            this.running = false
            throw error
        }
        return {}
    }

    private async takeOver() {}
    private async rpc(_method: string) {}
}
`)
        expect(report.findings).toEqual([])
        expect(report.poisonedBoolLocks).toBe(0)
        expect(report.poisonedGates).toBe(0)
    })

    it('does NOT flag try/finally reset, catch+normal reset, swallowing catch+normal reset, or local variables', () => {
        const report = scan(`
export class SafeLocks {
    private flushing = false
    private syncing = false
    private saving = false
    private polling = false

    async safeFinally() {
        this.flushing = true
        try {
            await fetch('/flush')
        } finally {
            this.flushing = false
        }
    }

    async safeCatchAndTryReset() {
        this.syncing = true
        try {
            await fetch('/sync')
            this.syncing = false
        } catch (err) {
            this.syncing = false
            throw err
        }
    }

    async safeCatchAndAfterReset() {
        this.saving = true
        try {
            await fetch('/save')
        } catch (err) {
            this.saving = false
            throw err
        }
        this.saving = false
    }

    async safeSwallowingCatch() {
        this.polling = true
        try {
            await fetch('/poll')
        } catch (err) {
            console.warn(err)
        }
        this.polling = false
    }

    async localBoolOnly() {
        let running = true
        await fetch('/local')
        running = false
        return running
    }
}
`)
        expect(report.findings).toEqual([])
        expect(report.poisonedBoolLocks).toBe(0)
    })

    it('respects checkBoolLocks: false toggle and populates byKind across all 4 rule kinds', () => {
        const disabled = scan(`
export class Worker {
    private running = false
    async run() {
        this.running = true
        await Promise.resolve()
        this.running = false
    }
}
`, 'src/worker.ts', { checkBoolLocks: false })
        expect(disabled.findings).toEqual([])

        const allFour = scan(`
export class KitchenSink {
    private a = new Map<string, number>()
    private b = new Map<string, number>()
    private startPromise: Promise<void> | null = null
    private flushing = false
    private listeners = new Set<(x: number) => void>()

    add(k: string) {
        this.a.set(k, 1)
        this.b.set(k, 2)
    }

    close() {
        this.a.clear()
    }

    async boot() {
        this.startPromise = Promise.resolve()
        await this.startPromise
        this.startPromise = null
    }

    async flush() {
        this.flushing = true
        await Promise.resolve()
        this.flushing = false
    }

    notify(x: number) {
        for (const fn of this.listeners) fn(x)
    }
}
`)
        expect(allFour.byKind).toEqual({
            'uncleaned-resource': 1,
            'poisoned-inflight-gate': 1,
            'unisolated-fanout': 1,
            'poisoned-bool-lock': 1,
            'floating-then': 0,
            'poisoned-promise-map': 0,
        })
        expect(allFour.uncleanedResources).toBe(1)
        expect(allFour.unisolatedFanouts).toBe(1)
        expect(allFour.poisonedBoolLocks).toBe(1)
        expect(allFour.floatingThens).toBe(0)
        expect(allFour.poisonedPromiseMaps).toBe(0)
        expect(allFour.findings).toHaveLength(4)
        expect(allFour.findings.every(f => f.severity === 'error')).toBe(true)
    })
})

describe('analyzeLifecycleLeaks — floating .then()', () => {
    it('flags discarded 1-arg .then(), void .then(), .then().finally(), and .catch().then()', () => {
        const report = scan(`
export class Syncer {
    run(p: Promise<string>) {
        p.then(v => console.log(v))
        void fetch('/a').then(r => r.json())
        void (fetch('/b').then(r => r.text()))
        void fetch('/c').then(r => r.text()).finally(() => console.log('done'))
        fetch('/d').catch(() => 'fallback').then(v => console.log(v))
        fetch('/e').then(r => r.text(), () => 'err').then(v => console.log(v))
        fetch('/f').then(r => r.text(), undefined)
        const onClick = () => void fetch('/g').then(r => r.text())
        return onClick
    }
}
`)
        expect(report.floatingThens).toBe(8)
        expect(report.byKind['floating-then']).toBe(8)
        expect(report.findings).toHaveLength(8)
        expect(report.findings.every(f => f.kind === 'floating-then' && f.severity === 'error')).toBe(true)
        expect(report.findings[3]?.detail).toContain('.then(...).finally(...)')
    })

    it('does NOT flag handled .then().catch(), 2-arg .then(ok, err), void .catch(), void fn(), awaited/returned/assigned chains, or returning arrows', () => {
        const report = scan(`
export class SafeCaller {
    private pending: Promise<unknown> | null = null

    async run(p: Promise<string>, items: Array<{ load: () => Promise<number> }>) {
        p.then(v => console.log(v)).catch(err => console.error(err))
        void p.then(v => console.log(v)).catch(() => {})
        void p.then(v => console.log(v)).catch(() => {}).finally(() => {})
        p.then(v => console.log(v), err => console.error(err))
        void p.then(v => console.log(v), () => {})
        void p.catch(() => {})
        void p.finally(() => {})
        void fetch('/fire-and-forget')
        await p.then(v => v.length)
        const mapped = items.map(x => x.load().then(n => n + 1))
        this.pending = p.then(v => v.trim())
        const arr: Promise<unknown>[] = []
        arr.push(p.then(v => v))
        return p.then(v => ({ v, mapped, arr }))
    }
}
`)
        expect(report.findings).toEqual([])
        expect(report.floatingThens).toBe(0)
    })

    it('respects // archray-ok: suppression on statement or .then line and checkFloatingThen: false toggle', () => {
        const suppressed = scan(`
export function boot() {
    void fetch('/a').then(r => r.text()) // archray-ok: best-effort warmup
    // archray-ok: intentional fire-and-forget
    fetch('/b')
        .then(r => r.text())
    void fetch('/c')
        .then(r => r.text()) // archray-ok: handled downstream
}
`)
        expect(suppressed.findings).toEqual([])

        const toggledOff = scan(`
export function boot() {
    void fetch('/a').then(r => r.text())
}
`, 'src/boot.ts', { checkFloatingThen: false })
        expect(toggledOff.findings).toEqual([])
    })
})

describe('analyzeLifecycleLeaks — poisoned promise map', () => {
    it('flags module-level Promise Maps storing async calls or dynamic imports without eviction (jsToolsRun.ts patterns)', () => {
        const report = scan(`
interface Linter { lintText: (t: string) => Promise<void> }
interface Prettier { format: (t: string) => Promise<string> }

const linters = new Map<string, { stamp: string, linter: Promise<Linter> }>()
const prettiers = new Map<string, Promise<Prettier>>()

async function makeLinter(main: string, dir: string): Promise<Linter> {
    return { lintText: async () => {} }
}

export async function lint(key: string, stamp: string, main: string, dir: string) {
    let entry = linters.get(key)
    if (!entry || entry.stamp !== stamp) {
        entry = { stamp, linter: makeLinter(main, dir) }
        linters.set(key, entry)
        if (linters.size > 64) {
            const first = linters.keys().next().value
            if (first !== undefined) linters.delete(first)
        }
    }
    return await entry.linter
}

export async function format(main: string) {
    let prettier = prettiers.get(main)
    if (!prettier) {
        prettier = import(main).then(m => m.default as Prettier)
        prettiers.set(main, prettier)
    }
    return await prettier
}
`)
        expect(report.poisonedPromiseMaps).toBe(2)
        expect(report.byKind['poisoned-promise-map']).toBe(2)
        expect(report.findings.map(f => ({ kind: f.kind, owner: f.owner, resource: f.resource }))).toEqual([
            { kind: 'poisoned-promise-map', owner: 'lint', resource: 'linters' },
            { kind: 'poisoned-promise-map', owner: 'format', resource: 'prettiers' },
        ])
    })

    it('flags class-field Promise Maps with fetch, new Promise(res, rej), Promise.all, async methods, rethrowing .catch, or .finally without delete', () => {
        const report = scan(`
export class CacheHub {
    private byUrl = new Map<string, Promise<Response>>()
    private deferred = new Map<string, Promise<string>>()
    private batched = new Map<string, Promise<unknown>>()
    private rethrowing = new Map<string, Promise<string>>()
    private noDeleteFinally = new Map<string, Promise<string>>()

    loadUrl(url: string) {
        this.byUrl.set(url, fetch(url))
    }

    loadDeferred(k: string) {
        const p = new Promise<string>((resolve, reject) => {
            if (!k) reject(new Error('bad'))
            else resolve(k)
        })
        this.deferred.set(k, p)
    }

    loadBatched(k: string) {
        this.batched.set(k, Promise.all([fetch('/a'), fetch('/b')]))
    }

    loadRethrow(k: string) {
        const p = this.readRemote(k).catch((err) => {
            console.error(err)
            throw err
        })
        this.rethrowing.set(k, p)
    }

    loadFinallyNoDelete(k: string) {
        const p = this.readRemote(k).finally(() => {
            console.log('done')
        })
        this.noDeleteFinally.set(k, p)
    }

    private async readRemote(k: string): Promise<string> {
        return k
    }
}
`)
        expect(report.poisonedPromiseMaps).toBe(5)
        expect(report.findings.map(f => f.resource)).toEqual([
            'byUrl',
            'deferred',
            'batched',
            'rethrowing',
            'noDeleteFinally',
        ])
    })

    it('does NOT flag routes.ts-style .catch().finally(delete), detached .catch(delete), try/catch/finally await eviction, or non-rejecting Promises', () => {
        const report = scan(`
const cacheA = new Map<string, Promise<string>>()
const cacheB = new Map<string, Promise<string>>()
const cacheC = new Map<string, Promise<string>>()
const checks = new Map<string, Promise<boolean>>()
const servers = new Map<string, { ready: Promise<Record<string, unknown>> }>()

export class RouteManager {
    private adopting = new Map<string, Promise<boolean>>()

    private adopt(agent: string): Promise<boolean> {
        const running = this.adopting.get(agent)
        if (running) return running
        const work = this.adoptConfig(agent).catch(() => {
            return false
        }).finally(() => this.adopting.delete(agent))
        this.adopting.set(agent, work)
        return work
    }

    private async adoptConfig(_agent: string): Promise<boolean> {
        return true
    }
}

export async function safePatterns(key: string) {
    // Detached .catch(() => map.delete(key))
    const a = fetch('/a').then(r => r.text())
    cacheA.set(key, a)
    a.catch(() => cacheA.delete(key))

    // try { await p } catch { map.delete(key) }
    const b = fetch('/b').then(r => r.text())
    cacheB.set(key, b)
    try {
        await b
    } catch (err) {
        cacheB.delete(key)
        throw err
    }

    // try { await p } finally { map.delete(key) }
    const c = fetch('/c').then(r => r.text())
    cacheC.set(key, c)
    try {
        await c
    } finally {
        cacheC.delete(key)
    }

    // Non-rejecting helper + Promise.all (leader.ts / codex.ts regression)
    const help = (arg: string) => new Promise<string>((resolve) => {
        resolve(arg)
    })
    const check = Promise.all([help('a'), help('b')]).then(([x, y]) => x.includes('a') && y.includes('b'))
    checks.set(key, check)

    // Pre-resolved plain object literal placeholder (lspHub.ts regression)
    const server = { ready: Promise.resolve({}) }
    servers.set(key, server)

    // Function-local Map is not a persistent module/class cache
    const localMap = new Map<string, Promise<Response>>()
    localMap.set(key, fetch('/local'))
}
`)
        expect(report.findings).toEqual([])
        expect(report.poisonedPromiseMaps).toBe(0)
    })

    it('respects // archray-ok: suppression and checkPoisonedPromiseMap: false toggle, and populates all 6 byKind counts', () => {
        const suppressed = scan(`
const cache = new Map<string, Promise<Response>>()
export function load(k: string) {
    cache.set(k, fetch(k)) // archray-ok: intentional sticky failure
}
export function loadPrev(k: string) {
    // archray-ok: sticky cache
    cache.set(k, fetch(k))
}
`)
        expect(suppressed.findings).toEqual([])

        const toggledOff = scan(`
const cache = new Map<string, Promise<Response>>()
export function load(k: string) {
    cache.set(k, fetch(k))
}
`, 'src/cache.ts', { checkPoisonedPromiseMap: false })
        expect(toggledOff.findings).toEqual([])

        const allSix = scan(`
const pCache = new Map<string, Promise<Response>>()
export class AllSix {
    private a = new Map<string, number>()
    private b = new Map<string, number>()
    private startPromise: Promise<void> | null = null
    private flushing = false
    private listeners = new Set<(x: number) => void>()

    add(k: string) {
        this.a.set(k, 1)
        this.b.set(k, 2)
    }

    close() {
        this.a.clear()
    }

    async boot() {
        this.startPromise = Promise.resolve()
        await this.startPromise
        this.startPromise = null
    }

    async flush() {
        this.flushing = true
        await Promise.resolve()
        this.flushing = false
    }

    notify(x: number) {
        for (const fn of this.listeners) fn(x)
    }

    fire(url: string) {
        void fetch(url).then(r => r.text())
        pCache.set(url, fetch(url))
    }
}
`)
        expect(allSix.byKind).toEqual({
            'uncleaned-resource': 1,
            'poisoned-inflight-gate': 1,
            'unisolated-fanout': 1,
            'poisoned-bool-lock': 1,
            'floating-then': 1,
            'poisoned-promise-map': 1,
        })
        expect(allSix.floatingThens).toBe(1)
        expect(allSix.poisonedPromiseMaps).toBe(1)
        expect(allSix.findings).toHaveLength(6)
    })

    it('treats .catch(() => {}).then(... map.delete(...)) and 2-arg .then(ok, err) eviction chains as safe, while still catching un-evicted rejections', () => {
        const safeReport = scan(`
export class FolderStore {
    private chains = new Map<string, Promise<unknown>>()
    private inlineCache = new Map<string, Promise<unknown>>()
    private twoArgCache = new Map<string, Promise<unknown>>()

    private chain<T>(path: string, fn: () => Promise<T>): Promise<T> {
        const prev = this.chains.get(path) ?? Promise.resolve()
        const next = prev.catch(() => {}).then(fn)
        this.chains.set(path, next)
        void next.catch(() => {}).then(() => { if (this.chains.get(path) === next) this.chains.delete(path) })
        return next
    }

    loadInline(key: string) {
        const work = fetch(key).catch(() => null).then((res) => {
            this.inlineCache.delete(key)
            return res
        })
        this.inlineCache.set(key, work)
        return work
    }

    loadTwoArg(key: string) {
        const p = fetch(key)
        this.twoArgCache.set(key, p)
        void p.then(
            () => {},
            () => {},
        ).then(() => {
            if (this.twoArgCache.get(key) === p) this.twoArgCache.delete(key)
        })
        return p
    }
}
`)
        expect(safeReport.poisonedPromiseMaps).toBe(0)
        expect(safeReport.byKind['poisoned-promise-map']).toBe(0)

        const poisonedReport = scan(`
export class BrokenCache {
    private bare = new Map<string, Promise<Response>>()
    private thenOnly = new Map<string, Promise<Response>>()
    private rethrowThen = new Map<string, Promise<Response>>()
    private catchNoDelete = new Map<string, Promise<Response>>()

    loadBare(k: string) {
        const p = fetch(k)
        this.bare.set(k, p)
        return p
    }

    loadThenOnly(k: string) {
        const p = fetch(k)
        this.thenOnly.set(k, p)
        void p.then(() => { this.thenOnly.delete(k) })
        return p
    }

    loadRethrowThen(k: string) {
        const p = fetch(k)
        this.rethrowThen.set(k, p)
        void p.catch((err) => { throw err }).then(() => { this.rethrowThen.delete(k) })
        return p
    }

    loadCatchNoDelete(k: string) {
        const p = fetch(k)
        this.catchNoDelete.set(k, p)
        void p.catch(() => {})
        return p
    }
}
`)
        expect(poisonedReport.poisonedPromiseMaps).toBe(4)
        expect(poisonedReport.byKind['poisoned-promise-map']).toBe(4)
        expect(
            poisonedReport.findings
                .filter(f => f.kind === 'poisoned-promise-map')
                .map(f => f.resource),
        ).toEqual(['bare', 'thenOnly', 'rethrowThen', 'catchNoDelete'])
    })
})
