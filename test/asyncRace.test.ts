import { describe, expect, it } from 'vitest'
import {
    analyzeAsyncRaces,
    EMPTY_ASYNC_RACE_REPORT,
    type AsyncRaceConfig,
} from '../src/asyncRace'

function runAsyncRace(sources: Record<string, string>, config?: AsyncRaceConfig) {
    return analyzeAsyncRaces(new Map(Object.entries(sources)), config)
}

describe('analyzeAsyncRaces', () => {
    describe('1. Stale write-after-await (stale-write-after-await)', () => {
        it('flags unguarded state write after await in a class that checks this.closed elsewhere', () => {
            const report = runAsyncRace({
                'src/controller.ts': `
                    export class DataController {
                        private closed = false
                        data: string | null = null
                        other: string | null = null

                        close() {
                            this.closed = true
                        }

                        async loadA() {
                            const res = await fetch('/a').then(r => r.text())
                            if (this.closed) return
                            this.other = res
                        }

                        async loadB() {
                            const res = await fetch('/b').then(r => r.text())
                            this.data = res
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(1)
            const f = report.findings.find(x => x.kind === 'stale-write-after-await')!
            expect(f).toBeDefined()
            expect(f.severity).toBe('error')
            expect(f.owner).toBe('DataController')
            expect(f.method).toBe('loadB')
            expect(f.mutatedField).toBe('data')
            expect(f.guardHint).toContain('this.closed')
            expect(f.line).toBe(19)
        })

        it('does NOT flag when method checks this.closed before writing after await', () => {
            const report = runAsyncRace({
                'src/controller.ts': `
                    export class DataController {
                        private closed = false
                        data: string | null = null

                        close() { this.closed = true }

                        async loadB() {
                            const res = await fetch('/b').then(r => r.text())
                            if (this.closed) return
                            this.data = res
                        }

                        async loadC() {
                            const res = await fetch('/c').then(r => r.text())
                            if (!this.closed) {
                                this.data = res
                            }
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
        })

        it('does NOT flag when guarded by a pre-await epoch snapshot check', () => {
            const report = runAsyncRace({
                'src/machine.ts': `
                    export class TurnMachine {
                        private epoch = 0
                        phase: 'idle' | 'running' = 'idle'

                        reset() {
                            this.epoch++
                        }

                        async run() {
                            const ep = this.epoch
                            await Promise.resolve()
                            if (ep !== this.epoch) return
                            this.phase = 'idle'
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
        })

        it('does NOT flag when guarded by a helper method like this.isStale(ep) or this.assertAlive()', () => {
            const report = runAsyncRace({
                'src/machine.ts': `
                    export class TurnMachine {
                        private epoch = 0
                        private disposed = false
                        phase = 'idle'

                        private isStale(ep: number) {
                            return this.disposed || ep !== this.epoch
                        }

                        private assertAlive() {
                            if (this.disposed) throw new Error('disposed')
                        }

                        async runA() {
                            const ep = this.epoch
                            await Promise.resolve()
                            if (this.isStale(ep)) return
                            this.phase = 'done'
                        }

                        async runB() {
                            await Promise.resolve()
                            this.assertAlive()
                            this.phase = 'done'
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
        })

        it('does NOT flag classes with NO guard fields anywhere (zero FP on simple service classes)', () => {
            const report = runAsyncRace({
                'src/service.ts': `
                    export class UserService {
                        user: { id: string } | null = null
                        ready = false

                        async loadUser(id: string) {
                            const res = await fetch('/users/' + id).then(r => r.json())
                            this.user = res
                            this.ready = true
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
            expect(report.findings).toHaveLength(0)
        })

        it('does NOT flag finally cleanup resets like finally { this.loading = false } or this.reqPromise = null', () => {
            const report = runAsyncRace({
                'src/loader.ts': `
                    export class Loader {
                        private disposed = false
                        loading = false
                        data: string | null = null
                        loadPromise: Promise<void> | null = null

                        async load() {
                            this.loading = true
                            try {
                                const res = await fetch('/x').then(r => r.text())
                                if (this.disposed) return
                                this.data = res
                            } finally {
                                this.loading = false
                                this.loadPromise = null
                            }
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
        })

        it('flags second await when only the first await was guarded', () => {
            const report = runAsyncRace({
                'src/twoStep.ts': `
                    export class TwoStepLoader {
                        private closed = false
                        step1 = false
                        step2 = false

                        async run() {
                            await Promise.resolve()
                            if (this.closed) return
                            this.step1 = true

                            await Promise.resolve()
                            this.step2 = true
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(1)
            expect(report.findings[0]!.mutatedField).toBe('step2')
            expect(report.findings[0]!.line).toBe(13)
        })

        it('flags direct RHS await assignment `this.data = await fetch()` and collection mutation `this.cache.set(...)`', () => {
            const report = runAsyncRace({
                'src/cache.ts': `
                    export class CacheStore {
                        private disposed = false
                        data: string | null = null
                        cache = new Map<string, string>()

                        async check() {
                            await Promise.resolve()
                            if (this.disposed) return
                            this.data = 'ok'
                        }

                        async loadDirect() {
                            this.data = await Promise.resolve('stale')
                        }

                        async loadMap(k: string) {
                            const v = await Promise.resolve('val')
                            this.cache.set(k, v)
                        }
                    }
                `,
            })

            const stale = report.findings.filter(f => f.kind === 'stale-write-after-await')
            expect(stale).toHaveLength(2)
            expect(stale.map(f => `${f.method}:${f.mutatedField}`)).toEqual([
                'loadDirect:data',
                'loadMap:cache',
            ])
        })

        it('skips pure metrics/logging fields and respects AbortSignal.aborted guards', () => {
            const report = runAsyncRace({
                'src/poller.ts': `
                    export class Poller {
                        private aborted = false
                        lastUpdatedAt = 0
                        stats = { ok: 0 }
                        result = ''

                        async pollA(signal: AbortSignal) {
                            const v = await Promise.resolve('a')
                            if (signal.aborted) return
                            this.result = v
                        }

                        async pollMetricsOnly() {
                            await Promise.resolve()
                            this.lastUpdatedAt = Date.now()
                            this.stats.ok++
                        }

                        async pollGuardedByAborted() {
                            const v = await Promise.resolve('b')
                            if (this.aborted) return
                            this.result = v
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
        })

        it('detects stale writes in module-level and closure-based stateful controllers', () => {
            const report = runAsyncRace({
                'src/modController.ts': `
                    let disposed = false
                    let currentValue = ''

                    export function dispose() {
                        disposed = true
                    }

                    export async function safeLoad() {
                        const v = await Promise.resolve('safe')
                        if (disposed) return
                        currentValue = v
                    }

                    export async function unsafeLoad() {
                        const v = await Promise.resolve('unsafe')
                        currentValue = v
                    }
                `,
                'src/closureController.ts': `
                    export function createRunner() {
                        let closed = false
                        let status = 'idle'

                        function close() {
                            closed = true
                        }

                        async function startSafe() {
                            const next = await Promise.resolve('running')
                            if (closed) return
                            status = next
                        }

                        async function startUnsafe() {
                            const next = await Promise.resolve('running')
                            status = next
                        }

                        return { close, startSafe, startUnsafe }
                    }
                `,
            })

            const stale = report.findings.filter(f => f.kind === 'stale-write-after-await')
            expect(stale).toHaveLength(2)
            expect(stale.map(f => `${f.owner}.${f.method}:${f.mutatedField}`)).toEqual([
                'createRunner.startUnsafe:status',
                'modController.ts.unsafeLoad:currentValue',
            ])
        })

        it('detects stale writes inside synchronous batch() callbacks after await', () => {
            const report = runAsyncRace({
                'src/batchedStore.ts': `
                    declare function batch(fn: () => void): void
                    export class BatchedStore {
                        private closed = false
                        items: string[] = []

                        async safe() {
                            const list = await Promise.resolve(['a'])
                            if (this.closed) return
                            batch(() => { this.items = list })
                        }

                        async unsafe() {
                            const list = await Promise.resolve(['b'])
                            batch(() => { this.items = list })
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(1)
            expect(report.findings[0]!.method).toBe('unsafe')
            expect(report.findings[0]!.mutatedField).toBe('items')
        })

        it('ignores static string version properties so version = "1.0.0" is not mistaken for an epoch guard', () => {
            const report = runAsyncRace({
                'src/client.ts': `
                    export class ApiClient {
                        readonly version = '1.0.0'
                        token: string | null = null

                        info() {
                            if (this.version === '1.0.0') return 'v1'
                            return 'other'
                        }

                        async login() {
                            const t = await Promise.resolve('tok')
                            this.token = t
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
        })

        it('does NOT promote local/parameter signal.aborted to a file-wide or class-wide guard', () => {
            const report = runAsyncRace({
                'src/tlsFetch.ts': `
                    let cachedKey: string | null = null

                    export async function probe() {
                        const signal = AbortSignal.timeout(5000)
                        const res = await fetch('/probe', { signal })
                        if (signal.aborted) return null
                        return res.text()
                    }

                    export async function fetchWithSignal(signal: AbortSignal) {
                        const res = await fetch('/s', { signal })
                        if (signal.aborted) return null
                        return res.text()
                    }

                    export async function resolveChannelKey() {
                        const key = await fetch('/key').then(r => r.text())
                        cachedKey = key
                        return key
                    }
                `,
                'src/providerHelper.ts': `
                    export class ProviderHelper {
                        items: string[] = []
                        other: string | null = null

                        async probe(signal: AbortSignal) {
                            const res = await Promise.resolve('ok')
                            if (signal.aborted) return
                            this.other = res
                        }

                        async list() {
                            const res = await Promise.resolve(['a', 'b'])
                            this.items = res
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
        })

        it('enforces signal.aborted for a function that uses it locally or a class with persistent this.abortController', () => {
            const report = runAsyncRace({
                'src/abortAware.ts': `
                    let cached = ''

                    export async function twoStepWithLocalSignal(signal: AbortSignal) {
                        const a = await Promise.resolve('a')
                        if (signal.aborted) return
                        const b = await Promise.resolve(a + 'b')
                        cached = b
                    }

                    export async function unrelatedList() {
                        const x = await Promise.resolve('x')
                        cached = x
                    }

                    export class PersistentAbortClient {
                        private abortController = new AbortController()
                        data = ''
                        other = ''

                        stop() {
                            this.abortController.abort()
                        }

                        async loadSafe() {
                            const res = await Promise.resolve('safe')
                            if (this.abortController.signal.aborted) return
                            this.other = res
                        }

                        async loadUnsafe() {
                            const res = await Promise.resolve('unsafe')
                            this.data = res
                        }
                    }
                `,
            })

            const stale = report.findings.filter(f => f.kind === 'stale-write-after-await')
            expect(stale.map(f => `${f.owner}.${f.method}:${f.mutatedField}`)).toEqual([
                'abortAware.ts.twoStepWithLocalSignal:cached',
                'PersistentAbortClient.loadUnsafe:data',
            ])
        })

        it('enforces scoped epoch/seq guards (historyGen, rewindEpoch) ONLY in methods that engage them, not unrelated methods', () => {
            const report = runAsyncRace({
                'src/agent.ts': `
                    export class HistoryOnlyAgent {
                        private historyGen = 0
                        private rewindEpoch = 0
                        messages: string[] = []
                        status = 'idle'
                        rewound = false

                        async deliver() {
                            const res = await Promise.resolve('sent')
                            this.status = res
                        }

                        async loadHistorySafe() {
                            const gen = ++this.historyGen
                            const msgs = await Promise.resolve(['m1'])
                            if (gen !== this.historyGen) return
                            this.messages = msgs
                        }

                        async loadHistory() {
                            const gen = ++this.historyGen
                            const msgs = await Promise.resolve(['m2'])
                            this.messages = msgs
                        }

                        async rewind() {
                            this.rewindEpoch++
                            const ok = await Promise.resolve(true)
                            this.rewound = ok
                        }
                    }

                    export class UncheckedHistoryGenAgent {
                        private historyGen = 0
                        messages: string[] = []
                        status = 'idle'

                        async deliver() {
                            const res = await Promise.resolve('sent')
                            this.status = res
                        }

                        async loadHistory() {
                            const gen = ++this.historyGen
                            const msgs = await Promise.resolve(['m3'])
                            this.messages = msgs
                        }
                    }
                `,
            })

            const stale = report.findings.filter(f => f.kind === 'stale-write-after-await')
            expect(stale.map(f => `${f.owner}.${f.method}:${f.mutatedField}:${f.guardHint}`)).toEqual([
                'HistoryOnlyAgent.loadHistory:messages:this.historyGen',
                'HistoryOnlyAgent.rewind:rewound:this.rewindEpoch',
                'UncheckedHistoryGenAgent.loadHistory:messages:this.historyGen',
            ])
            expect(stale.some(f => f.method === 'deliver')).toBe(false)
        })

        it('enforces instance-wide lifecycle guards (this.closed) across all non-teardown async methods in a class', () => {
            const report = runAsyncRace({
                'src/lifecycleAgent.ts': `
                    export class LifecycleAgent {
                        private closed = false
                        private historyGen = 0
                        status = 'idle'
                        messages: string[] = []

                        close() {
                            this.closed = true
                        }

                        async loadHistorySafe() {
                            const gen = ++this.historyGen
                            const msgs = await Promise.resolve(['m1'])
                            if (this.closed || gen !== this.historyGen) return
                            this.messages = msgs
                        }

                        async deliver() {
                            const res = await Promise.resolve('sent')
                            this.status = res
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(1)
            const f = report.findings.find(x => x.kind === 'stale-write-after-await')!
            expect(f.owner).toBe('LifecycleAgent')
            expect(f.method).toBe('deliver')
            expect(f.mutatedField).toBe('status')
            expect(f.guardHint).toBe('this.closed')
        })

        it('recognizes CancellationToken .isCancellationRequested guards for both stale-write and RMW', () => {
            const report = runAsyncRace({
                'src/stickymodel.ts': `
                    interface CancellationToken { readonly isCancellationRequested: boolean }
                    interface Model { getVersionId(): number }
                    declare function computeSticky(model: Model, token: CancellationToken, pref: string | undefined): Promise<{ provider: string; roots: string[] } | null>

                    export class StickyModelProvider {
                        private _disposed = false
                        private _preferred: string | undefined
                        private _roots: string[] | null = null
                        private _version: number | undefined

                        dispose() {
                            this._disposed = true
                        }

                        async update(model: Model, token: CancellationToken) {
                            if (this._disposed) return
                            await this._updateModel(model, token)
                        }

                        private async _updateModel(model: Model, token: CancellationToken): Promise<void> {
                            const res = await computeSticky(model, token, this._preferred)
                            if (token.isCancellationRequested) return
                            this._preferred = res?.provider
                            if (token.isCancellationRequested) return
                            this._roots = res?.roots ?? null
                            this._version = model.getVersionId()
                        }

                        private async _updateModelPositive(model: Model, token: CancellationToken): Promise<void> {
                            const res = await computeSticky(model, token, this._preferred)
                            if (!token.isCancellationRequested) {
                                this._preferred = res?.provider
                                this._roots = res?.roots ?? null
                            }
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
            expect(report.unserializedMutators).toBe(0)
            expect(report.findings).toHaveLength(0)
        })

        it('recognizes chained/reference identity-token guards for both stale-write and RMW', () => {
            const report = runAsyncRace({
                'src/linkedediting.ts': `
                    class CancellationTokenSource { readonly token = { isCancellationRequested: false } }
                    declare function getRanges(token: { isCancellationRequested: boolean }): Promise<string[]>

                    export class LinkedEditingController {
                        private _disposed = false
                        private _cts: CancellationTokenSource | null = null
                        private _activeReq: object | null = null
                        private _pattern: string | null = null
                        private _decorations = new Set<string>()

                        dispose() {
                            this._disposed = true
                        }

                        async updateChained(): Promise<void> {
                            if (this._disposed) return
                            const prevCount = this._decorations.size
                            const cts = this._cts = new CancellationTokenSource()
                            try {
                                const ranges = await getRanges(cts.token)
                                if (cts !== this._cts) return
                                this._cts = null
                                this._pattern = ranges[0] ?? String(prevCount)
                                this._decorations.add(this._pattern)
                            } catch {
                                if (this._cts === cts) {
                                    this._pattern = null
                                }
                            }
                        }

                        async updateTwoStep(): Promise<void> {
                            const tok = {}
                            this._activeReq = tok
                            const cur = this._pattern
                            const next = await Promise.resolve((cur ?? '') + '!')
                            if (this._activeReq !== tok) return
                            this._pattern = next
                        }

                        async updatePositiveBranch(): Promise<void> {
                            const tok = this._activeReq
                            const cur = this._pattern
                            const next = await Promise.resolve((cur ?? '') + '?')
                            if (tok === this._activeReq) {
                                this._pattern = next
                            }
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
            expect(report.unserializedMutators).toBe(0)
            expect(report.findings).toHaveLength(0)
        })

        it('recognizes version/snapshot method and property guards for both stale-write and RMW', () => {
            const report = runAsyncRace({
                'src/versionGuard.ts': `
                    interface TextModel { getVersionId(): number }
                    interface Doc { version: number }

                    export class VersionGuardedController {
                        private _disposed = false
                        private _wordPattern: string | null = null
                        private _decorations = new Set<string>()

                        dispose() {
                            this._disposed = true
                        }

                        async refreshFromModel(model: TextModel): Promise<void> {
                            if (this._disposed) return
                            const ver = model.getVersionId()
                            const prev = this._wordPattern
                            const next = await Promise.resolve((prev ?? '') + ':v')
                            if (ver !== model.getVersionId()) return
                            this._wordPattern = next
                            this._decorations.add(next)
                        }

                        async refreshFromDoc(doc: Doc): Promise<void> {
                            const ver = doc.version
                            const prev = this._wordPattern
                            const next = await Promise.resolve((prev ?? '') + ':d')
                            if (doc.version !== ver) return
                            this._wordPattern = next
                        }

                        async refreshPositive(model: TextModel): Promise<void> {
                            const ver = model.getVersionId()
                            const prev = this._wordPattern
                            const next = await Promise.resolve((prev ?? '') + ':p')
                            if (ver === model.getVersionId()) {
                                this._wordPattern = next
                            }
                        }
                    }
                `,
            })

            expect(report.staleWrites).toBe(0)
            expect(report.unserializedMutators).toBe(0)
            expect(report.findings).toHaveLength(0)
        })

        it('still flags genuine unguarded post-await mutations (ensureLoaded, sendJoin, non-guard comparisons)', () => {
            const report = runAsyncRace({
                'src/room.ts': `
                    interface Snap { doc: string; version: number }
                    declare const storage: { get(k: string): Promise<Snap | null> }

                    export class CollabRoom {
                        private doc = ''
                        private version = 0
                        private loaded = false

                        isAtVersion(v: number) {
                            return v === this.version
                        }

                        async ensureLoaded() {
                            if (this.loaded) return
                            const snap = await storage.get('snap')
                            if (snap) {
                                this.doc = snap.doc
                                this.version = snap.version
                            }
                            this.loaded = true
                        }
                    }
                `,
                'src/client.ts': `
                    export class CollabClient {
                        private closed = false
                        private authFailed = false
                        private cfg: { token?: string | (() => Promise<string>) } = {}

                        close() {
                            this.closed = true
                        }

                        async connect() {
                            await Promise.resolve()
                            if (this.closed) return
                            this.authFailed = false
                        }

                        async sendJoin() {
                            let token: string | undefined
                            try {
                                const t = this.cfg.token
                                if (typeof t === 'function') token = await t()
                                else if (typeof t === 'string') token = t
                            } catch {
                                this.authFailed = true
                                return
                            }
                            void token
                        }
                    }
                `,
                'src/wrongPolarity.ts': `
                    interface Doc { version: number }
                    export class WrongPolarity {
                        private disposed = false
                        dirty = false

                        dispose() { this.disposed = true }
                        async ok() {
                            await Promise.resolve()
                            if (this.disposed) return
                            this.dirty = false
                        }

                        async bad(doc: Doc) {
                            const prev = doc.version
                            await Promise.resolve()
                            if (prev !== doc.version) {
                                this.dirty = true
                            }
                        }
                    }
                `,
            })

            const stale = report.findings.filter(f => f.kind === 'stale-write-after-await')
            expect(stale.map(f => `${f.owner}.${f.method}:${f.mutatedField}`)).toEqual([
                'CollabClient.sendJoin:authFailed',
                'CollabRoom.ensureLoaded:doc, loaded',
                'WrongPolarity.bad:dirty',
            ])
        })
    })

    describe('2. Wall-clock ordering race (wall-clock-race)', () => {
        it('flags Date.now() captured before await and compared against a state timestamp', () => {
            const report = runAsyncRace({
                'src/autopilot.ts': `
                    export class Autopilot {
                        lastInputAt = 0

                        onInput() {
                            this.lastInputAt = Date.now()
                        }

                        async decide() {
                            const started = Date.now()
                            await Promise.resolve()
                            if (this.lastInputAt > started) return
                        }
                    }
                `,
            })

            expect(report.wallClockRaces).toBe(1)
            const f = report.findings.find(x => x.kind === 'wall-clock-race')!
            expect(f).toBeDefined()
            expect(f.severity).toBe('error')
            expect(f.owner).toBe('Autopilot')
            expect(f.method).toBe('decide')
            expect(f.mutatedField).toBe('this.lastInputAt')
            expect(f.line).toBe(12)
        })

        it('flags direct ordering comparison between two Date.now() state fields', () => {
            const report = runAsyncRace({
                'src/tracker.ts': `
                    export class ActivityTracker {
                        lastUserMessageAt = 0
                        decisionStartedAt = 0

                        markUser() { this.lastUserMessageAt = Date.now() }
                        markDecision() { this.decisionStartedAt = Date.now() }

                        isSuperseded() {
                            return this.lastUserMessageAt >= this.decisionStartedAt
                        }
                    }
                `,
            })

            expect(report.wallClockRaces).toBe(1)
            expect(report.findings[0]!.kind).toBe('wall-clock-race')
            expect(report.findings[0]!.severity).toBe('error')
        })

        it('does NOT flag valid TTL subtractions like Date.now() - this.lastFetch > 5000', () => {
            const report = runAsyncRace({
                'src/cache.ts': `
                    export class TtlCache {
                        lastFetch = 0
                        expiresAt = 0

                        isFresh() {
                            if (Date.now() - this.lastFetch > 5000) return false
                            const now = Date.now()
                            if (now - this.lastFetch >= 5000) return false
                            if (now >= this.expiresAt) return false
                            const cutoff = Date.now() - 60_000
                            if (this.lastFetch < cutoff) return false
                            return true
                        }
                    }
                `,
            })

            expect(report.wallClockRaces).toBe(0)
        })
    })

    describe('3. Unserialized concurrent async mutator (unserialized-async-mutator)', () => {
        it('flags read-modify-write across await as advisory', () => {
            const report = runAsyncRace({
                'src/cart.ts': `
                    export class CartStore {
                        items: string[] = []

                        async addItem(x: string) {
                            const cur = this.items
                            const normalized = await Promise.resolve(x.trim())
                            this.items = [...cur, normalized]
                        }
                    }
                `,
            })

            expect(report.unserializedMutators).toBe(1)
            const f = report.findings.find(x => x.kind === 'unserialized-async-mutator')!
            expect(f).toBeDefined()
            expect(f.severity).toBe('advisory')
            expect(f.owner).toBe('CartStore')
            expect(f.method).toBe('addItem')
            expect(f.mutatedField).toBe('items')
            expect(f.line).toBe(8)
        })

        it('does NOT flag when wrapped in a serialization wrapper (serial/mutex/queue/lane/enqueue)', () => {
            const report = runAsyncRace({
                'src/safeCart.ts': `
                    export class SafeCartStore {
                        items: string[] = []
                        private queue = { add: <T>(fn: () => Promise<T>) => fn() }
                        private serial<T>(fn: () => Promise<T>): Promise<T> { return fn() }

                        addViaSerial(x: string) {
                            return this.serial(async () => {
                                const cur = this.items
                                const v = await Promise.resolve(x)
                                this.items = [...cur, v]
                            })
                        }

                        async addViaQueue(x: string) {
                            return this.queue.add(async () => {
                                const cur = this.items
                                const v = await Promise.resolve(x)
                                this.items = [...cur, v]
                            })
                        }

                        async addViaHelper(x: string) {
                            return this.serial(() => this._addInternal(x))
                        }

                        private async _addInternal(x: string) {
                            const cur = this.items
                            const v = await Promise.resolve(x)
                            this.items = [...cur, v]
                        }
                    }
                `,
            })

            expect(report.unserializedMutators).toBe(0)
        })

        it('does NOT flag when guarded by an epoch check, CAS check, or busy/inFlight lock', () => {
            const report = runAsyncRace({
                'src/guardedCart.ts': `
                    export class GuardedCartStore {
                        items: string[] = []
                        private epoch = 0
                        private inFlight = false

                        async addWithEpoch(x: string) {
                            const ep = ++this.epoch
                            const cur = this.items
                            const v = await Promise.resolve(x)
                            if (ep !== this.epoch) return
                            this.items = [...cur, v]
                        }

                        async addWithCas(x: string) {
                            const cur = this.items
                            const v = await Promise.resolve(x)
                            if (this.items !== cur) return
                            this.items = [...cur, v]
                        }

                        async addWithBusyFlag(x: string) {
                            if (this.inFlight) return
                            this.inFlight = true
                            try {
                                const cur = this.items
                                const v = await Promise.resolve(x)
                                this.items = [...cur, v]
                            } finally {
                                this.inFlight = false
                            }
                        }
                    }
                `,
            })

            expect(report.unserializedMutators).toBe(0)
        })

        it('does NOT flag early-return lazy init or finally loading resets', () => {
            const report = runAsyncRace({
                'src/lazy.ts': `
                    export class LazyClient {
                        loading = false
                        client: object | null = null

                        async ensureClient() {
                            if (this.client) return this.client
                            this.client = await Promise.resolve({})
                            return this.client
                        }

                        async fetch() {
                            if (this.loading) return
                            this.loading = true
                            try {
                                await Promise.resolve()
                            } finally {
                                this.loading = false
                            }
                        }
                    }
                `,
            })

            expect(report.unserializedMutators).toBe(0)
        })

        it('does NOT flag promise-lock wait loops, *Gen counter guards, or complex early-return guards', () => {
            const report = runAsyncRace({
                'src/serialized.ts': `
                    export class FileSaver {
                        private version = 0
                        private saving: Promise<void> | null = null
                        private loadGen = 0
                        private appliedLoadGen = 0
                        items: string[] = []
                        held = new Map<string, { reqId: string }>()

                        async save() {
                            while (this.saving) await this.saving
                            const v = this.version
                            const run = (async () => {
                                await Promise.resolve()
                                if (v !== this.version) return
                            })()
                            this.saving = run
                            await run
                            this.saving = null
                        }

                        async reload() {
                            const gen = ++this.loadGen
                            const base = this.items
                            const next = await Promise.resolve([...base, 'x'])
                            if (gen < this.appliedLoadGen) return
                            this.appliedLoadGen = gen
                            this.items = next
                        }

                        async handle(reqId: string) {
                            if ([...this.held.values()].some(h => h.reqId === reqId)) return
                            const card = await Promise.resolve('c1')
                            this.held.set(card, { reqId })
                        }
                    }
                `,
            })

            expect(report.unserializedMutators).toBe(0)
            // `save()` has no stale write (version is checked inside run, and this.saving is a promise lock),
            // `reload()` is guarded by `gen < this.appliedLoadGen`, and `handle()` does not reference
            // any scoped epoch/gen guard (and FileSaver has no lifecycle guard).
            expect(report.findings).toHaveLength(0)
        })
    })

    describe('Config & file filtering', () => {
        it('respects enabled: false, ignoreFiles, and skips test/d.ts files', () => {
            const buggy = `
                export class C {
                    private closed = false
                    data = ''
                    async a() { await Promise.resolve(); if (this.closed) return; this.data = 'a' }
                    async b() { await Promise.resolve(); this.data = 'b' }
                }
            `
            expect(runAsyncRace({ 'src/c.ts': buggy }, { enabled: false })).toEqual(EMPTY_ASYNC_RACE_REPORT)
            expect(runAsyncRace({ 'src/c.test.ts': buggy }).findings).toHaveLength(0)
            expect(runAsyncRace({ 'src/c.d.ts': buggy }).findings).toHaveLength(0)
            expect(runAsyncRace({ 'src/gen/c.ts': buggy }, { ignoreFiles: ['src/gen/'] }).findings).toHaveLength(0)
            expect(runAsyncRace({ 'src/gen/c.ts': buggy }, { ignoreFiles: ['src/gen/*.ts'] }).findings).toHaveLength(0)
        })
    })
})
