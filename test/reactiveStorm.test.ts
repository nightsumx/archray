import { describe, expect, it } from 'vitest'
import type { DepEdge } from '../src/graph'
import { analyzeReactiveStorm } from '../src/reactiveStorm'

function runStorm(
    sources: Record<string, string>,
    opts?: {
        edges?: DepEdge[]
        classifyModule?: (file: string) => string
        config?: Parameters<typeof analyzeReactiveStorm>[0]['config']
    },
) {
    const files = Object.keys(sources)
    const fileContents = new Map(Object.entries(sources))
    return analyzeReactiveStorm({
        files,
        fileContents,
        edges: opts?.edges ?? [],
        classifyModule: opts?.classifyModule,
        config: opts?.config,
    })
}

describe('analyzeReactiveStorm', () => {
    describe('1. Unbatched multi-write amplification (unbatched-multi-write)', () => {
        it('flags synchronous multi-writes in plainStore methods while ignoring batched, await-split, single-field, and mutually exclusive branches', () => {
            const report = runStorm({
                'src/store/app.ts': `
                    interface AppState {
                        a: number
                        b: number
                        loading: boolean
                        data: string | null
                    }
                    const initial: AppState = { a: 0, b: 0, loading: false, data: null }
                    export class AppStore {
                        declare a: number
                        declare b: number
                        declare loading: boolean
                        declare data: string | null
                        readonly store = plainStore(this, initial)

                        constructor() {
                            this.a = 1
                            this.b = 2
                        }

                        batch(fn: () => void) {
                            fn()
                        }

                        unbatchedUpdate() {
                            this.a = 10
                            this.b = 20
                        }

                        batchedUpdate() {
                            this.batch(() => {
                                this.a = 1
                                this.b = 2
                            })
                        }

                        async splitByAwait() {
                            this.loading = true
                            await fetch('/api')
                            this.loading = false
                        }

                        async rhsAwaitSplit() {
                            this.loading = true
                            this.data = await fetch('/api').then(r => r.text())
                        }

                        async postAwaitBurst() {
                            this.loading = true
                            const res = await fetch('/api')
                            this.data = await res.text()
                            this.loading = false
                        }

                        sameFieldTwice() {
                            this.a = 1
                            this.a = 2
                        }

                        mutuallyExclusive(flag: boolean) {
                            if (flag) {
                                this.a = 1
                            } else {
                                this.b = 2
                            }
                        }

                        branchBurst(flag: boolean) {
                            if (flag) {
                                this.a = 1
                                this.b = 2
                            } else {
                                this.a = 0
                            }
                        }

                        aroundIf(flag: boolean) {
                            this.a = 1
                            if (flag) {
                                console.log('noop')
                            }
                            this.b = 2
                        }

                        earlyReturnGuard(bad: boolean) {
                            this.a = 1
                            if (bad) return
                            this.b = 2
                        }

                        nestedCallbackNotMerged() {
                            this.a = 1
                            setTimeout(() => {
                                this.b = 2
                            }, 10)
                        }
                    }
                    export const appStore = new AppStore()
                    export function useApp<T>(sel: (s: AppState) => T): T {
                        return useSyncExternalStore(appStore.store.subscribe, () => sel(appStore.store.getState()))
                    }
                `,
                'src/ui/A.tsx': `
                    import { useApp } from '../store/app'
                    export function CompA() {
                        const a = useApp(s => s.a)
                        return <div>{a}</div>
                    }
                `,
                'src/ui/B.tsx': `
                    import { useApp } from '../store/app'
                    export function CompB() {
                        const b = useApp(s => s.b)
                        return <div>{b}</div>
                    }
                `,
            })

            expect(report.detectedReactiveStores).toEqual([
                { file: 'src/store/app.ts', name: 'AppStore', fieldCount: 4, subscriberCount: 2 },
            ])

            const flaggedMethods = report.unbatchedWrites.map(w => w.method).sort()
            expect(flaggedMethods).toEqual([
                'aroundIf',
                'branchBurst',
                'earlyReturnGuard',
                'postAwaitBurst',
                'unbatchedUpdate',
            ])

            const unbatched = report.unbatchedWrites.find(w => w.method === 'unbatchedUpdate')!
            expect(unbatched.kind).toBe('unbatched-multi-write')
            expect(unbatched.container).toBe('AppStore')
            expect(unbatched.fields).toEqual(['a', 'b'])
            expect(unbatched.writeCount).toBe(2)
            expect(unbatched.subscriberCount).toBe(2)
            expect(unbatched.amplification).toBe(4)

            const postAwait = report.unbatchedWrites.find(w => w.method === 'postAwaitBurst')!
            expect(postAwait.fields).toEqual(['data', 'loading'])
        })

        it('auto-detects custom Object.defineProperty + setState reactive factories and type-arg interfaces', () => {
            const report = runStorm({
                'src/store/proxy.ts': `
                    export function createReactiveProps<T extends object>(target: object, init: T) {
                        const backing = { state: { ...init }, setState(patch: Partial<T>) { Object.assign(this.state, patch) } }
                        for (const k of Object.keys(init)) {
                            Object.defineProperty(target, k, {
                                get: () => (backing.state as any)[k],
                                set: (v) => backing.setState({ [k]: v } as Partial<T>),
                            })
                        }
                        return backing
                    }
                `,
                'src/store/session.ts': `
                    import { createReactiveProps } from './proxy'
                    interface SessionState {
                        token: string
                        userId: string
                        expiresAt: number
                    }
                    export class SessionStore {
                        declare token: string
                        declare userId: string
                        declare expiresAt: number
                        readonly store = createReactiveProps<SessionState>(this, makeDefaults())

                        login(token: string, userId: string, exp: number) {
                            this.token = token
                            this.userId = userId
                            this.expiresAt = exp
                        }
                    }
                `,
            })

            expect(report.detectedReactiveStores).toHaveLength(1)
            expect(report.detectedReactiveStores[0].name).toBe('SessionStore')
            expect(report.detectedReactiveStores[0].fieldCount).toBe(3)
            expect(report.unbatchedWrites).toHaveLength(1)
            expect(report.unbatchedWrites[0].method).toBe('login')
            expect(report.unbatchedWrites[0].fields).toEqual(['token', 'userId', 'expiresAt'])
            expect(report.unbatchedWrites[0].writeCount).toBe(3)
        })

        it('extracts reactive fields from constructor-local initial object variable passed to plainStore(this, initial)', () => {
            const report = runStorm({
                'src/store/item.ts': `
                    interface ItemState {
                        draft: string
                        images: string[]
                        role: string | null
                    }
                    export class ItemStore {
                        declare draft: string
                        declare images: string[]
                        declare role: string | null
                        readonly store: any
                        readonly batch: (fn: () => void) => void

                        constructor() {
                            const initial: ItemState = { draft: '', images: [], role: null }
                            const { store, batch } = plainStore(this, initial)
                            this.store = store
                            this.batch = batch
                        }

                        submit() {
                            this.draft = ''
                            this.images = []
                            this.role = null
                        }
                    }
                `,
            })

            expect(report.detectedReactiveStores).toEqual([
                { file: 'src/store/item.ts', name: 'ItemStore', fieldCount: 3, subscriberCount: 0 },
            ])
            expect(report.unbatchedWrites).toHaveLength(1)
            expect(report.unbatchedWrites[0].method).toBe('submit')
            expect(report.unbatchedWrites[0].fields).toEqual(['draft', 'images', 'role'])
            expect(report.unbatchedWrites[0].writeCount).toBe(3)
        })

        it('flags consecutive store.setState calls in non-class functions and sorts by amplification descending', () => {
            const report = runStorm({
                'src/store/counter.ts': `
                    export class CounterStore {
                        readonly store = plainStore(this, { count: 0, label: '', step: 1 })
                        smallBurst() {
                            this.count = 1
                            this.label = 'x'
                        }
                    }
                    export const counterStore = new CounterStore()
                    export function useCounter<T>(sel: (s: any) => T): T {
                        return useSyncExternalStore(counterStore.store.subscribe, () => sel(counterStore.store.getState()))
                    }
                    export function resetUnbatched() {
                        counterStore.setState({ count: 0 })
                        counterStore.setState({ label: '' })
                        counterStore.setState({ step: 1 })
                    }
                    export function resetBatched() {
                        batch(() => {
                            counterStore.setState({ count: 0 })
                            counterStore.setState({ label: '' })
                        })
                    }
                    export async function resetAcrossAwait() {
                        counterStore.setState({ count: 0 })
                        await Promise.resolve()
                        counterStore.setState({ label: '' })
                    }
                `,
                'src/ui/View.tsx': `
                    import { useCounter } from '../store/counter'
                    export function View() {
                        const a = useCounter(s => s.count)
                        const b = useCounter(s => s.label)
                        const c = useCounter(s => s.step)
                        return <div>{a}{b}{c}</div>
                    }
                `,
            })

            expect(report.unbatchedWrites.map(w => w.method)).toEqual(['resetUnbatched', 'smallBurst'])
            expect(report.unbatchedWrites[0].writeCount).toBe(3)
            expect(report.unbatchedWrites[0].subscriberCount).toBe(3)
            expect(report.unbatchedWrites[0].amplification).toBe(9)
            expect(report.unbatchedWrites[1].amplification).toBe(6)
        })

        it('treats MobX makeAutoObservable synchronous methods as batched actions while still flagging false-overridden and post-await unbatched bursts with runInAction fix', () => {
            const report = runStorm({
                'src/store/noteStore.ts': `
                    import { makeAutoObservable, runInAction } from 'mobx'

                    export class NoteStore {
                        title = ''
                        content = ''
                        loading = false
                        error: string | null = null

                        constructor() {
                            makeAutoObservable(this, {
                                unbatchedHelper: false,
                            })
                        }

                        updateNote(title: string, content: string) {
                            this.title = title
                            this.content = content
                            this.error = null
                        }

                        reset = () => {
                            this.title = ''
                            this.content = ''
                            this.loading = false
                        }

                        *flowLoad() {
                            this.loading = true
                            this.error = null
                            const data: any = yield fetch('/api/note')
                            this.title = data.title
                            this.content = data.content
                            this.loading = false
                        }

                        async loadSafe() {
                            this.loading = true
                            this.error = null
                            const data = await fetch('/api/note').then(r => r.json())
                            runInAction(() => {
                                this.title = data.title
                                this.content = data.content
                                this.loading = false
                            })
                        }

                        async loadSinglePostAwait() {
                            this.loading = true
                            this.error = null
                            await fetch('/api/ping')
                            this.loading = false
                        }

                        async loadUnbatchedPostAwait() {
                            this.loading = true
                            this.error = null
                            const data = await fetch('/api/note').then(r => r.json())
                            this.title = data.title
                            this.content = data.content
                            this.loading = false
                        }

                        unbatchedHelper() {
                            this.title = 'raw'
                            this.content = 'unbatched'
                        }
                    }
                `,
                'src/store/nsStore.ts': `
                    import * as mobx from 'mobx'

                    export class NamespaceMobxStore {
                        a = 0
                        b = 0

                        constructor() {
                            mobx.makeAutoObservable(this)
                        }

                        syncUpdate() {
                            this.a = 1
                            this.b = 2
                        }
                    }
                `,
            })

            const noteStoreMeta = report.detectedReactiveStores.find(s => s.name === 'NoteStore')
            expect(noteStoreMeta).toBeDefined()
            expect(noteStoreMeta!.fieldCount).toBe(4)

            const flagged = report.unbatchedWrites.map(w => `${w.container}.${w.method}`).sort()
            expect(flagged).toEqual([
                'NoteStore.loadUnbatchedPostAwait',
                'NoteStore.unbatchedHelper',
            ])

            for (const issue of report.unbatchedWrites) {
                expect(issue.fix).toContain('runInAction')
                expect(issue.fix).not.toContain('this.batch')
            }

            const postAwait = report.unbatchedWrites.find(w => w.method === 'loadUnbatchedPostAwait')!
            expect(postAwait.fields).toEqual(['title', 'content', 'loading'])
            expect(postAwait.writeCount).toBe(3)
        })

        it('respects MobX makeObservable action annotations, @action/@action.bound decorators, and runInAction/action/transaction wrappers', () => {
            const report = runStorm({
                'src/store/explicitMobx.ts': `
                    import { makeObservable, observable, action, runInAction, transaction } from 'mobx'

                    export class ExplicitMobxStore {
                        a = 0
                        b = 0

                        constructor() {
                            makeObservable(this, {
                                a: observable,
                                b: observable,
                                update: action,
                                reset: action.bound,
                            })
                        }

                        update() {
                            this.a = 1
                            this.b = 2
                        }

                        reset() {
                            this.a = 0
                            this.b = 0
                        }

                        wrappedRunInAction() {
                            runInAction(() => {
                                this.a = 10
                                this.b = 20
                            })
                        }

                        wrappedAction() {
                            action(() => {
                                this.a = 30
                                this.b = 40
                            })()
                        }

                        wrappedTransaction() {
                            transaction(() => {
                                this.a = 50
                                this.b = 60
                            })
                        }

                        unmarkedMutation() {
                            this.a = 99
                            this.b = 100
                        }
                    }
                `,
                'src/store/decoratedMobx.ts': `
                    import { makeObservable, observable, action } from 'mobx'

                    export class DecoratedMobxStore {
                        @observable title = ''
                        @observable body = ''

                        constructor() {
                            makeObservable(this)
                        }

                        @action
                        setContent(title: string, body: string) {
                            this.title = title
                            this.body = body
                        }

                        @action.bound
                        clear() {
                            this.title = ''
                            this.body = ''
                        }

                        @action('rename')
                        rename(title: string) {
                            this.title = title
                            this.body = title
                        }

                        unmarkedDecorated() {
                            this.title = 'x'
                            this.body = 'y'
                        }
                    }
                `,
                'src/store/pureDecoratorMobx.ts': `
                    import { observable, action } from 'mobx'

                    export class PureDecoratorStore {
                        @observable count = 0
                        @observable label = ''

                        @action
                        increment() {
                            this.count += 1
                            this.label = 'inc'
                        }

                        unmarkedDirect() {
                            this.count += 1
                            this.label = 'bad'
                        }
                    }
                `,
            })

            const flagged = report.unbatchedWrites.map(w => `${w.container}.${w.method}`).sort()
            expect(flagged).toEqual([
                'DecoratedMobxStore.unmarkedDecorated',
                'ExplicitMobxStore.unmarkedMutation',
                'PureDecoratorStore.unmarkedDirect',
            ])
            for (const issue of report.unbatchedWrites) {
                expect(issue.fix).toContain('runInAction')
                expect(issue.fix).not.toContain('this.batch')
            }
        })

        it('still flags plain non-MobX pub/sub stores and files with only type-only mobx imports', () => {
            const report = runStorm({
                'src/store/pubsub.ts': `
                    export function createPubSubStore<T extends object>(target: object, init: T) {
                        const listeners = new Set<() => void>()
                        const backing = {
                            state: { ...init },
                            notify() { listeners.forEach(fn => fn()) },
                            setState(patch: Partial<T>) {
                                Object.assign(this.state, patch)
                                this.notify()
                            },
                        }
                        for (const k of Object.keys(init)) {
                            Object.defineProperty(target, k, {
                                get: () => (backing.state as any)[k],
                                set: (v) => backing.setState({ [k]: v } as Partial<T>),
                            })
                        }
                        return backing
                    }
                `,
                'src/store/plainNonMobx.ts': `
                    import type { IObservableValue } from 'mobx'
                    import { createPubSubStore } from './pubsub'

                    export class PubSubStore {
                        declare count: number
                        declare label: string
                        readonly store = createPubSubStore(this, { count: 0, label: '' })
                        _typeRef?: IObservableValue<number>

                        updateBoth() {
                            this.count = 1
                            this.label = 'updated'
                        }
                    }

                    export class PlainStoreClass {
                        readonly store = plainStore(this, { x: 0, y: 0 })

                        move() {
                            this.x = 10
                            this.y = 20
                        }
                    }
                `,
            })

            const flagged = report.unbatchedWrites.map(w => `${w.container}.${w.method}`).sort()
            expect(flagged).toEqual([
                'PlainStoreClass.move',
                'PubSubStore.updateBoth',
            ])
            for (const issue of report.unbatchedWrites) {
                expect(issue.fix).toContain('this.batch')
                expect(issue.fix).not.toContain('runInAction')
            }
        })
    })

    describe('2. Broadcast-in-List Storm (broadcast-in-list)', () => {
        it('auto-detects broadcast fan-in hooks and flags list-rendered items & children up to 2 hops, skipping singletons', () => {
            const report = runStorm({
                'src/store/hooks.ts': `
                    import { useSyncExternalStore, useRef } from 'react'
                    import { shallow } from 'zustand/shallow'

                    export function useSelected<S, T>(sub: (cb: () => void) => () => void, get: () => S, sel: (s: S) => T): T {
                        const ref = useRef<T>(undefined as T)
                        return useSyncExternalStore(sub, () => {
                            const next = sel(get())
                            if (shallow(ref.current, next)) return ref.current
                            ref.current = next
                            return next
                        })
                    }

                    function subscribeThreads(onChange: () => void) {
                        const unsubs = [...appStore.threads.values()].map(t => t.store.subscribe(onChange))
                        return () => { for (const u of unsubs) u() }
                    }

                    export function useThreads<T>(sel: (threads: any[]) => T): T {
                        return useSelected(subscribeThreads, () => [...appStore.threads.values()], sel)
                    }

                    export function useSingleThread<T>(thread: any, sel: (s: any) => T): T {
                        return useSelected((cb) => thread.store.subscribe(cb), () => thread.store.getState(), sel)
                    }
                `,
                'src/features/Sidebar/Sidebar.tsx': `
                    import { ProjectNode } from './ProjectNode'
                    import { useThreads } from '../../store/hooks'

                    export function SidebarHeader() {
                        const total = useThreads(ts => ts.length)
                        return <header>{total}</header>
                    }

                    export function Sidebar({ projects }: { projects: any[] }) {
                        const anyBusy = useThreads(ts => ts.some(t => t.busy))
                        return (
                            <aside data-busy={anyBusy}>
                                <SidebarHeader />
                                {projects.map(p => (
                                    <ProjectNode key={p.id} project={p} />
                                ))}
                            </aside>
                        )
                    }
                `,
                'src/features/Sidebar/ProjectNode.tsx': `
                    import { useThreads, useSingleThread } from '../../store/hooks'

                    export function ProjectActions() {
                        const running = useThreads(ts => ts.filter(t => t.busy).length)
                        return <button>{running}</button>
                    }

                    export function TooDeep() {
                        const n = useThreads(ts => ts.length)
                        return <i>{n}</i>
                    }

                    export function SpawnChip() {
                        const spawned = useThreads(ts => ts.length)
                        return (
                            <span>
                                {spawned}
                                <TooDeep />
                            </span>
                        )
                    }

                    export function ThreadRow({ thread }: { thread: any }) {
                        const title = useSingleThread(thread, s => s.title)
                        return (
                            <div>
                                {title}
                                <SpawnChip />
                            </div>
                        )
                    }

                    export function ProjectNode({ project }: { project: any }) {
                        const count = useThreads(ts => ts.length)
                        return (
                            <section>
                                {count}
                                <ProjectActions />
                                <ThreadRow thread={project.mainThread} />
                            </section>
                        )
                    }
                `,
            })

            expect(report.detectedBroadcastHooks).toEqual(['useThreads'])

            const flaggedComponents = report.broadcastInList.map(i => i.component).sort()
            // ProjectNode (hop 0), ProjectActions (hop 1), SpawnChip (hop 2 via ProjectNode -> ThreadRow -> SpawnChip)
            // Sidebar & SidebarHeader are singletons -> NOT flagged
            // ThreadRow only calls useSingleThread (not broadcast) -> NOT flagged
            // TooDeep is hop 3 -> NOT flagged
            expect(flaggedComponents).toEqual(['ProjectActions', 'ProjectNode', 'SpawnChip'])

            const projectNodeIssue = report.broadcastInList.find(i => i.component === 'ProjectNode')!
            expect(projectNodeIssue.hookName).toBe('useThreads')
            expect(projectNodeIssue.renderedInListBy[0]).toMatch(/^Sidebar \(src\/features\/Sidebar\/Sidebar\.tsx:\d+\)$/)

            const actionsIssue = report.broadcastInList.find(i => i.component === 'ProjectActions')!
            expect(actionsIssue.renderedInListBy[0]).toMatch(/^ProjectNode \(src\/features\/Sidebar\/ProjectNode\.tsx:\d+\)$/)
        })

        it('detects inline for-of subscription broadcast hooks and explicit config.broadcastHooks', () => {
            const report = runStorm({
                'src/hooks.ts': `
                    import { useSyncExternalStore } from 'react'
                    export function useAllChannels<T>(sel: (cs: any[]) => T): T {
                        return useSyncExternalStore(
                            (onChange) => {
                                const unsubs: Array<() => void> = []
                                for (const ch of channels.values()) {
                                    unsubs.push(ch.subscribe(onChange))
                                }
                                return () => unsubs.forEach(u => u())
                            },
                            () => sel([...channels.values()]),
                        )
                    }
                `,
                'src/List.tsx': `
                    import { useAllChannels } from './hooks'
                    function ChannelRow() {
                        const n = useAllChannels(cs => cs.length)
                        const custom = useExternalBroadcast(s => s.x)
                        return <li>{n}{custom}</li>
                    }
                    export function ChannelList({ items }: { items: string[] }) {
                        return <ul>{items.map(id => <ChannelRow key={id} />)}</ul>
                    }
                `,
            }, {
                config: { broadcastHooks: ['useExternalBroadcast'] },
            })

            expect(report.detectedBroadcastHooks).toEqual(['useAllChannels', 'useExternalBroadcast'])
            expect(report.broadcastInList.map(i => i.hookName).sort()).toEqual(['useAllChannels', 'useExternalBroadcast'])
        })
    })

    describe('3. Shallow-aware selector collection allocations (selector-collection-alloc)', () => {
        it('distinguishes shallow-safe flat filters from nested fresh objects/arrays and non-shallow collection leaks', () => {
            const report = runStorm({
                'src/store/hooks.ts': `
                    import { useSyncExternalStore, useRef } from 'react'
                    import { shallow } from 'zustand/shallow'

                    export function useSelected<S, T>(sub: (cb: () => void) => () => void, get: () => S, sel: (s: S) => T): T {
                        const ref = useRef<T>(undefined as T)
                        return useSyncExternalStore(sub, () => {
                            const next = sel(get())
                            if (shallow(ref.current, next)) return ref.current
                            ref.current = next
                            return next
                        })
                    }

                    export function useShallowApp<T>(sel: (s: any) => T): T {
                        return useSelected(store.subscribe, store.getState, sel)
                    }

                    export function useRawApp<T>(sel: (s: any) => T): T {
                        return useSyncExternalStore(store.subscribe, () => sel(store.getState()))
                    }
                `,
                'src/ui/Components.tsx': `
                    import { useShallow } from 'zustand/react/shallow'
                    import { useShallowApp, useRawApp } from '../store/hooks'

                    export function SafeShallowFlatFilter() {
                        const filtered = useShallowApp(s => s.list.filter((x: number) => x > 0))
                        const ids = useShallowApp(s => s.list.map((x: any) => x.id))
                        const flatObj = useShallowApp(s => ({ a: s.a, b: s.b }))
                        return <div>{filtered.length}{ids.length}{flatObj.a}</div>
                    }

                    export function BadShallowNestedFilter() {
                        const state = useShallowApp(s => ({ items: s.list.filter((x: number) => x > 0), count: s.count }))
                        return <div>{state.items.length}</div>
                    }

                    export function BadShallowNestedObject() {
                        const state = useShallowApp(s => ({ nested: { a: s.a } }))
                        return <div>{state.nested.a}</div>
                    }

                    export function BadShallowArrayOfObjects() {
                        const rows = useShallowApp(s => s.list.map((x: any) => ({ id: x.id })))
                        return <div>{rows.length}</div>
                    }

                    export function BadShallowBlockReturn() {
                        const res = useShallowApp((s) => {
                            const active = s.list.filter((x: any) => x.active)
                            return { active, count: s.count }
                        })
                        return <div>{res.active.length}</div>
                    }

                    export function BadRawDirectFilter() {
                        const active = useRawApp(s => s.list.filter((x: number) => x > 0))
                        const keys = useRawApp(s => Object.keys(s.record))
                        const copy = useRawApp(s => [...s.list])
                        return <div>{active.length}{keys.length}{copy.length}</div>
                    }

                    export function SafeRawWithUseShallowAndPrimitive() {
                        const active = useRawApp(useShallow(s => s.list.filter((x: number) => x > 0)))
                        const count = useRawApp(s => s.count)
                        return <div>{active.length}{count}</div>
                    }

                    export function BadRawWithUseShallowNested() {
                        const data = useRawApp(useShallow(s => ({ items: s.list.filter((x: number) => x > 0) })))
                        return <div>{data.items.length}</div>
                    }
                `,
            })

            const byComp = report.selectorCollectionLeaks.map(l => `${l.component}:${l.hookName}`)
            expect(byComp).toEqual([
                'BadShallowNestedFilter:useShallowApp',
                'BadShallowNestedObject:useShallowApp',
                'BadShallowArrayOfObjects:useShallowApp',
                'BadShallowBlockReturn:useShallowApp',
                'BadRawDirectFilter:useRawApp',
                'BadRawDirectFilter:useRawApp',
                'BadRawDirectFilter:useRawApp',
                'BadRawWithUseShallowNested:useRawApp',
            ])

            expect(report.selectorCollectionLeaks.find(l => l.component === 'SafeShallowFlatFilter')).toBeUndefined()
            expect(report.selectorCollectionLeaks.find(l => l.component === 'SafeRawWithUseShallowAndPrimitive')).toBeUndefined()
        })
    })

    describe('4. Consumer-Driven Store Slicing (storeSliceHints)', () => {
        it('identifies unused-outside fields and feature-exclusive slices on large (>=20 field) reactive stores', () => {
            const report = runStorm({
                'src/store/bigStore.ts': `
                    interface BigState {
                        // Shared across features (4)
                        theme: string
                        activeProjectId: string
                        sidebarOpen: boolean
                        locale: string
                        // Exclusive to Git feature (4)
                        gitBranch: string
                        gitStatus: string
                        gitAhead: number
                        gitBehind: number
                        // Exclusive to Billing feature (3)
                        planTier: string
                        usageQuota: number
                        invoiceUrl: string
                        // Single-consumer but only 1 field in Search (should not form a >=2 slice)
                        searchQuery: string
                        // Unused outside store (9)
                        internalTick: number
                        lastFlushMs: number
                        debugFlag: boolean
                        retryBackoff: number
                        cacheEpoch: number
                        pendingSyncId: string
                        socketSeq: number
                        bootTimestamp: number
                        hydratedVersion: number
                    }
                    export class BigStore {
                        readonly store = plainStore<BigState>(this, {} as BigState)
                    }
                    export const bigStore = new BigStore()
                    export function useBig<T>(sel: (s: BigState) => T): T {
                        return useSyncExternalStore(bigStore.store.subscribe, () => sel(bigStore.store.getState()))
                    }
                `,
                'src/store/smallStore.ts': `
                    export class SmallStore {
                        readonly store = plainStore(this, { a: 1, b: 2 })
                    }
                `,
                'src/features/Git/GitPanel.tsx': `
                    import { useBig } from '../../store/bigStore'
                    export function GitPanel() {
                        const { gitBranch, gitStatus } = useBig(s => ({
                            gitBranch: s.gitBranch,
                            gitStatus: s.gitStatus,
                        }))
                        const ahead = useBig(s => s.gitAhead)
                        const behind = useBig(s => s.gitBehind)
                        const theme = useBig(s => s.theme)
                        const pid = useBig(s => s.activeProjectId)
                        return <div>{gitBranch}{gitStatus}{ahead}{behind}{theme}{pid}</div>
                    }
                `,
                'src/features/Billing/BillingPage.tsx': `
                    import { useBig } from '../../store/bigStore'
                    export function BillingPage() {
                        const state = useBig(s => ({
                            planTier: s.planTier,
                            usageQuota: s.usageQuota,
                            invoiceUrl: s.invoiceUrl,
                            theme: s.theme,
                            locale: s.locale,
                            sidebarOpen: s.sidebarOpen,
                        }))
                        return <div>{state.planTier}{state.usageQuota}{state.invoiceUrl}</div>
                    }
                `,
                'src/features/Search/SearchBar.tsx': `
                    import { useBig } from '../../store/bigStore'
                    export function SearchBar() {
                        const q = useBig(s => s.searchQuery)
                        const pid = useBig(s => s.activeProjectId)
                        const open = useBig(s => s.sidebarOpen)
                        const loc = useBig(s => s.locale)
                        return <div>{q}{pid}{open}{loc}</div>
                    }
                `,
            })

            // SmallStore has 2 fields (< 20) -> skipped; BigStore has 21 fields -> analyzed
            expect(report.storeSliceHints).toHaveLength(1)
            const hint = report.storeSliceHints[0]
            expect(hint.storeName).toBe('BigStore')
            expect(hint.file).toBe('src/store/bigStore.ts')
            expect(hint.totalFields).toBe(21)
            expect(hint.subscriberCount).toBe(10)

            expect(hint.unusedOutsideFields).toEqual([
                'bootTimestamp',
                'cacheEpoch',
                'debugFlag',
                'hydratedVersion',
                'internalTick',
                'lastFlushMs',
                'pendingSyncId',
                'retryBackoff',
                'socketSeq',
            ])

            expect(hint.singleConsumerSlices).toEqual([
                {
                    consumerGroup: 'src/features/Git',
                    fields: ['gitAhead', 'gitBehind', 'gitBranch', 'gitStatus'],
                },
                {
                    consumerGroup: 'src/features/Billing',
                    fields: ['invoiceUrl', 'planTier', 'usageQuota'],
                },
            ])
        })
    })
})
