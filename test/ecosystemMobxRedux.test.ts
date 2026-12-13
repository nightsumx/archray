import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, expect, it } from 'vitest'
import { analyzeMobxReduxEcosystem, type MobxReduxAnalyzeOptions } from '../src/ecosystemMobxRedux'
import { analyzeStateIr } from '../src/stateIr'

function analyze(files: Record<string, string>, options?: MobxReduxAnalyzeOptions) {
    return analyzeMobxReduxEcosystem(new Map(Object.entries(files)), options)
}

describe('ecosystemMobxRedux — import gating & test skipping', () => {
    it('fast-path skips repositories that do not import MobX or Redux', () => {
        const res = analyze({
            'src/custom.tsx': `
                function autorun(fn: () => void) { fn(); return () => {} }
                function useSelector<T>(fn: (s: any) => T) { return fn({ items: [] }) }
                const userStore = { name: 'Alice' }
                export function Profile() {
                    autorun(() => console.log(userStore.name))
                    const active = useSelector((s: any) => s.items.filter((i: any) => i.ok))
                    active.sort()
                    return <div>{userStore.name}{active.length}</div>
                }
            `,
        })
        expect(res.renderBugs).toEqual([])
        expect(res.memoLeaks).toEqual([])
        expect(res.effectHazards).toEqual([])
        expect(res.perfBugs).toEqual([])
    })

    it('skips *.test.*, *.spec.*, and __tests__/ files', () => {
        const res = analyze({
            'src/store.ts': `
                import { makeAutoObservable } from 'mobx'
                class Store {
                    count = 0
                    constructor() { makeAutoObservable(this) }
                }
                export const store = new Store()
            `,
            'src/App.test.tsx': `
                import { autorun } from 'mobx'
                import { useSelector } from 'react-redux'
                import { store } from './store'
                export function TestComp() {
                    autorun(() => store.count)
                    const list = useSelector((s: any) => s.items.filter(Boolean))
                    list.sort()
                    return <div>{store.count}</div>
                }
            `,
            'src/__tests__/helper.spec.tsx': `
                import { store } from '../store'
                export function SpecComp() {
                    return <div>{store.count}</div>
                }
            `,
        })
        expect(res.renderBugs).toEqual([])
        expect(res.memoLeaks).toEqual([])
        expect(res.effectHazards).toEqual([])
    })
})

describe('MobX — mobx-missing-observer', () => {
    it('flags same-file and cross-file MobX store reads in non-observer React components', () => {
        const res = analyze({
            'src/stores/userStore.ts': `
                import { makeAutoObservable, observable } from 'mobx'
                export class UserStore {
                    name = 'Alice'
                    count = 0
                    constructor() { makeAutoObservable(this) }
                    increment() { this.count += 1 }
                }
                export const userStore = new UserStore()
                export const flagsStore = observable({ darkMode: false })
            `,
            'src/stores/index.ts': `
                export { userStore } from './userStore'
                export * from './userStore'
            `,
            'src/stores/useUserStore.ts': `
                import { userStore } from './userStore'
                export function useUserStore() {
                    return userStore
                }
            `,
            'src/components/Header.tsx': `
                import { userStore } from '../stores'
                export function Header() {
                    return <h1>{userStore.name}</h1>
                }
            `,
            'src/components/Counter.tsx': `
                import { flagsStore } from '../stores/userStore'
                export const Counter = () => {
                    const { darkMode } = flagsStore
                    return <div>{darkMode ? 'dark' : 'light'}</div>
                }
            `,
            'src/components/Profile.tsx': `
                import { useUserStore } from '../stores/useUserStore'
                export function Profile() {
                    const store = useUserStore()
                    const n = store.count
                    return <span>{n}</span>
                }
            `,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'mobx-missing-observer')
        expect(hits).toHaveLength(3)
        expect(hits.map(h => `${h.file}:${h.component}:${h.symbol}`)).toEqual([
            'src/components/Counter.tsx:Counter:flagsStore.darkMode',
            'src/components/Header.tsx:Header:userStore.name',
            'src/components/Profile.tsx:Profile:store.count',
        ])
    })

    it('supports zero-FP exclusions: observer(...), export default observer(Comp), <Observer>, handlers, effects, non-MobX stores', () => {
        const res = analyze({
            'src/stores/userStore.ts': `
                import { makeAutoObservable } from 'mobx'
                class UserStore {
                    name = 'Alice'
                    count = 0
                    constructor() { makeAutoObservable(this) }
                    increment() { this.count += 1 }
                }
                export const userStore = new UserStore()
                export const APP_TITLE = { text: 'MyApp' }
            `,
            'src/utils/plainConfig.ts': `
                export const config = { theme: 'light' }
            `,
            'src/components/Safe.tsx': `
                import { useCallback, useEffect } from 'react'
                import { observer, Observer } from 'mobx-react-lite'
                import { userStore, APP_TITLE } from '../stores/userStore'
                import { config } from '../utils/plainConfig'

                export const DirectObserved = observer(() => {
                    return <div>{userStore.name}</div>
                })

                function ExportDefaultObserved() {
                    return <div>{userStore.count}</div>
                }
                export default observer(ExportDefaultObserved)

                function NamedWrapped() {
                    return <div>{userStore.name}</div>
                }
                export const WrappedComp = observer(NamedWrapped)

                export function WithObserverTag() {
                    return (
                        <div>
                            <Observer>{() => <span>{userStore.name}</span>}</Observer>
                        </div>
                    )
                }

                export function OnlyHandlersAndEffects() {
                    useEffect(() => {
                        console.log(userStore.name)
                    }, [])
                    const handleLog = useCallback(() => {
                        console.log(userStore.count)
                    }, [])
                    const onReset = () => {
                        userStore.increment()
                    }
                    return (
                        <div>
                            <button onClick={() => userStore.increment()}>Inc</button>
                            <button onClick={userStore.increment}>IncRef</button>
                            <button onClick={handleLog}>Log</button>
                            <button onClick={onReset}>Reset</button>
                        </div>
                    )
                }

                export function NonMobxReads() {
                    return <footer>{config.theme}{APP_TITLE.text}</footer>
                }
            `,
        })

        expect(res.renderBugs.filter(b => b.kind === 'mobx-missing-observer')).toEqual([])
    })

    it('honors inline and preceding comment-only // archray-ok: suppressions without bleeding across lines', () => {
        const res = analyze({
            'src/store.ts': `
                import { observable } from 'mobx'
                export const store = observable({ a: 1, b: 2 })
            `,
            'src/Comp.tsx': `
                import { store } from './store'
                export function SuppressedInline() {
                    return <div>{store.a}</div> // archray-ok: intentional static snapshot
                }
                export function SuppressedPrevLine() {
                    // archray-ok: intentional
                    return <div>{store.a}</div>
                }
                export function NotSuppressedBySiblingInline() {
                    const x = store.a // archray-ok: only line 10
                    const y = store.b
                    return <div>{x}{y}</div>
                }
            `,
        })
        const hits = res.renderBugs.filter(b => b.kind === 'mobx-missing-observer')
        expect(hits).toHaveLength(1)
        expect(hits[0]).toMatchObject({
            component: 'NotSuppressedBySiblingInline',
            symbol: 'store.b',
        })
    })
})

describe('MobX — mobx-reaction-leak', () => {
    it('flags discarded autorun, reaction, and 2-arg when disposers inside useEffect, classes, hooks, and components (not module top-level)', () => {
        const res = analyze({
            'src/reactions.tsx': `
                import { useEffect, useLayoutEffect } from 'react'
                import { autorun, reaction, when } from 'mobx'
                declare const store: any

                // Module top-level singleton reaction: intentionally app-lifetime, must NOT be flagged
                autorun(() => console.log(store.count))

                export class Watcher {
                    constructor() {
                        reaction(() => store.id, id => console.log(id))
                        when(() => store.ready, () => console.log('ready'))
                    }
                }

                export function Dashboard() {
                    useEffect(() => {
                        autorun(() => console.log(store.name))
                    }, [])
                    useLayoutEffect(() => {
                        const dispose = reaction(() => store.size, () => {})
                        console.log('forgot to return dispose', Boolean(dispose))
                    }, [])
                    return <div />
                }
            `,
        })

        const hits = res.effectHazards.filter(h => h.kind === 'mobx-reaction-leak')
        expect(hits).toHaveLength(4)
        expect(hits.map(h => `${h.component}:${h.symbol}`)).toEqual([
            'Watcher:reaction',
            'Watcher:when',
            'Dashboard:autorun',
            'Dashboard:reaction',
        ])
    })

    it('abstains on singleton store factories & module top-level reactions, but flags React components, custom hooks, class methods, and nested handlers', () => {
        const res = analyze({
            'src/singletonFactory.ts': `
                import { makeAutoObservable, reaction, autorun, when } from 'mobx'
                declare const chatStore: any

                // App-lifetime singleton store factory (helper function)
                export function create<T extends object>(initial: T): T {
                    makeAutoObservable(initial)
                    const hydrate = async () => {
                        reaction(() => JSON.stringify(initial), () => {})
                    }
                    hydrate()
                    return initial
                }

                // Module top-level singleton reactions
                reaction(() => chatStore.activeTopicId, () => {})
                autorun(() => console.log(chatStore.order))
                when(() => chatStore.ready, () => {})
            `,
            'src/leaks.tsx': `
                import { memo } from 'react'
                import { observer } from 'mobx-react-lite'
                import { autorun, reaction } from 'mobx'
                declare const store: any

                // 1. Direct inside a PascalCase React component returning JSX
                export function LeakyComp() {
                    autorun(() => console.log(store.x))
                    const onClick = () => {
                        reaction(() => store.y, () => {})
                    }
                    return <button onClick={onClick}>Go</button>
                }

                // 2. Inside a React custom hook
                export function useLeakySubscription() {
                    reaction(() => store.z, () => {})
                }

                // 3. Inside an observer/memo wrapped component
                export const WrappedComp = observer(memo(() => {
                    autorun(() => console.log(store.w))
                    return null
                }))

                // 4. Inside a class method
                export class Controller {
                    start() {
                        autorun(() => console.log(store.a))
                    }
                }
            `,
        })

        const hits = res.effectHazards.filter(h => h.kind === 'mobx-reaction-leak')
        expect(hits.filter(h => h.file === 'src/singletonFactory.ts')).toEqual([])
        expect(hits).toHaveLength(5)
        expect(hits.map(h => `${h.file}:${h.symbol}`)).toEqual([
            'src/leaks.tsx:autorun',
            'src/leaks.tsx:reaction',
            'src/leaks.tsx:reaction',
            'src/leaks.tsx:autorun',
            'src/leaks.tsx:autorun',
        ])
    })

    it('never flags properly disposed reactions or 1-arg / options Promise forms of when(...)', () => {
        const res = analyze({
            'src/safeReactions.tsx': `
                import { useEffect } from 'react'
                import { autorun, reaction, when } from 'mobx'
                declare const store: any

                export async function waitUntilReady() {
                    await when(() => store.ready)
                    when(() => store.loaded).then(() => console.log('ok'))
                    await when(() => store.done, { timeout: 5000 })
                    when(() => store.initialized)
                }

                export class SafeService {
                    private disposers: Array<() => void> = []
                    private stop: () => void
                    constructor() {
                        this.stop = autorun(() => console.log(store.count))
                        this.disposers.push(reaction(() => store.id, () => {}))
                        this.disposers.push(when(() => store.ok, () => {}))
                    }
                    dispose() {
                        this.stop()
                        this.disposers.forEach(d => d())
                    }
                }

                export function SafeComponent() {
                    useEffect(() => autorun(() => console.log(store.count)), [])
                    useEffect(() => {
                        return reaction(() => store.id, () => {})
                    }, [])
                    useEffect(() => {
                        const d = when(() => store.ready, () => {})
                        return () => { d() }
                    }, [])
                    useEffect(() => {
                        // archray-ok: intentionally long-lived
                        autorun(() => console.log(store.global))
                    }, [])
                    return <div />
                }
            `,
        })

        expect(res.effectHazards).toEqual([])
    })
})

describe('MobX — mobx-async-mutation-no-action', () => {
    it('flags post-await direct mutations in async MobX class methods, try/finally, and action(async ...)', () => {
        const res = analyze({
            'src/userStore.ts': `
                import { action, makeAutoObservable, observable } from 'mobx'
                declare function fetchUser(): Promise<any>

                export class UserStore {
                    loading = false
                    user: any = null
                    items: string[] = []
                    cache = new Map<string, number>()
                    tags = new Set<string>()
                    temp?: string

                    constructor() {
                        makeAutoObservable(this)
                    }

                    async loadUser() {
                        this.loading = true
                        const data = await fetchUser()
                        this.user = data
                    }

                    async pushAfterAwait() {
                        const data = await fetchUser()
                        this.items.push(data.name)
                    }

                    async mapSetAfterAwait() {
                        const data = await fetchUser()
                        this.cache.set('k', data.id)
                    }

                    async setAddAfterAwait() {
                        const data = await fetchUser()
                        this.tags.add(data.tag)
                    }

                    async deleteAfterAwait() {
                        await fetchUser()
                        delete this.temp
                    }

                    async directAwaitAssign() {
                        this.user = await fetchUser()
                    }

                    async finallyMutate() {
                        this.loading = true
                        try {
                            await fetchUser()
                        } finally {
                            this.loading = false
                        }
                    }
                }

                export const globalStore = observable({ ready: false })
                export const loadGlobal = action(async () => {
                    await fetchUser()
                    globalStore.ready = true
                })
            `,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'mobx-async-mutation-no-action')
        expect(hits).toHaveLength(8)
        expect(hits.map(h => h.symbol)).toEqual([
            'this.user',
            'this.items.push()',
            'this.cache.set()',
            'this.tags.add()',
            'this.temp',
            'this.user',
            'this.loading',
            'globalStore.ready',
        ])
    })

    it('abstains on pre-await mutations, runInAction, action()(), flow generators, early-return branches, and non-observable fields', () => {
        const res = analyze({
            'src/safeStore.ts': `
                import { action, flow, makeAutoObservable, runInAction } from 'mobx'
                declare function fetchUser(): Promise<any>

                export class SafeStore {
                    loading = false
                    user: any = null
                    nonObsCache = ''

                    constructor() {
                        makeAutoObservable(this, { nonObsCache: false })
                    }

                    setUser(u: any) {
                        this.user = u
                    }

                    async loadWithRunInAction() {
                        this.loading = true
                        const data = await fetchUser()
                        runInAction(() => {
                            this.user = data
                            this.loading = false
                        })
                    }

                    async loadWithInlineAction() {
                        const data = await fetchUser()
                        action(() => {
                            this.user = data
                        })()
                    }

                    async loadViaActionMethod() {
                        const data = await fetchUser()
                        this.setUser(data)
                    }

                    async earlyReturnBeforeSyncWrite(shouldFetch: boolean) {
                        if (shouldFetch) {
                            await fetchUser()
                            return
                        }
                        this.loading = false
                    }

                    async writeNonObservable() {
                        await fetchUser()
                        this.nonObsCache = 'done'
                    }

                    async suppressedWrite() {
                        const data = await fetchUser()
                        // archray-ok: enforceActions is never
                        this.user = data
                    }

                    *loadWithGenerator(): Generator<any, void, any> {
                        const data = yield fetchUser()
                        this.user = data
                    }

                    loadWithFlow = flow(function* (this: SafeStore) {
                        const data = yield fetchUser()
                        this.user = data
                    })
                }
            `,
        })

        expect(res.renderBugs.filter(b => b.kind === 'mobx-async-mutation-no-action')).toEqual([])
    })
})

describe('MobX — mobx-computed-side-effect', () => {
    it('flags observable mutations and fetch() calls inside MobX getters and computed(...)', () => {
        const res = analyze({
            'src/cartStore.ts': `
                import { computed, makeAutoObservable, observable } from 'mobx'

                export class CartStore {
                    items: number[] = []
                    cachedTotal = 0

                    constructor() {
                        makeAutoObservable(this)
                    }

                    get total() {
                        const sum = this.items.reduce((a, b) => a + b, 0)
                        this.cachedTotal = sum
                        return sum
                    }

                    get sortedInPlace() {
                        this.items.push(0)
                        return this.items
                    }

                    get remotePrice() {
                        fetch('/api/price')
                        return 0
                    }
                }

                const counter = observable({ n: 0, side: 0 })
                export const doubled = computed(() => {
                    counter.side = counter.n * 2
                    return counter.n * 2
                })
            `,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'mobx-computed-side-effect')
        expect(hits).toHaveLength(4)
        expect(hits.map(h => h.symbol)).toEqual([
            'this.cachedTotal',
            'this.items.push()',
            'get remotePrice -> fetch()',
            'counter.side',
        ])
    })

    it('abstains on pure getters, cloned local array sorts, deferred callbacks, and suppressed getters', () => {
        const res = analyze({
            'src/pureStore.ts': `
                import { makeAutoObservable } from 'mobx'

                export class PureStore {
                    items: number[] = []
                    count = 0

                    constructor() {
                        makeAutoObservable(this)
                    }

                    get sorted() {
                        const copy = [...this.items]
                        copy.sort((a, b) => a - b)
                        return copy
                    }

                    get reversed() {
                        return this.items.slice().reverse()
                    }

                    get resetCallback() {
                        return () => {
                            this.count = 0
                        }
                    }

                    // archray-ok: deliberate lazy memoization
                    get suppressedGetter() {
                        this.count = 1
                        return this.count
                    }
                }
            `,
        })

        expect(res.renderBugs.filter(b => b.kind === 'mobx-computed-side-effect')).toEqual([])
    })
})

describe('Redux / RTK — redux-unstable-selector', () => {
    it('flags inline and cross-file unmemoized selectors returning fresh allocations without equalityFn', () => {
        const res = analyze({
            'src/store/hooks.ts': `
                import { useSelector } from 'react-redux'
                export const useAppSelector = useSelector.withTypes<any>()
            `,
            'src/store/selectors.ts': `
                import { createSelector, createDraftSafeSelector } from '@reduxjs/toolkit'
                export const selectActiveTodos = (state: any) => state.todos.filter((t: any) => !t.done)
                export function selectSummary(state: any) {
                    return { total: state.todos.length, user: state.user }
                }
                export const selectMemoized = createSelector(
                    [(s: any) => s.todos],
                    (todos: any[]) => todos.filter(t => !t.done),
                )
                export const selectDraftSafe = createDraftSafeSelector(
                    [(s: any) => s.todos],
                    (todos: any[]) => todos.map(t => t.id),
                )
                export const selectCount = (state: any) => state.todos.length
            `,
            'src/components/TodoList.tsx': `
                import { useSelector, shallowEqual } from 'react-redux'
                import { useAppSelector } from '../store/hooks'
                import {
                    selectActiveTodos,
                    selectSummary,
                    selectMemoized,
                    selectDraftSafe,
                    selectCount,
                } from '../store/selectors'

                const localUnmemoized = (s: any) => Object.keys(s.byId)

                export function TodoList() {
                    // Inline unstable selectors (Case A)
                    const a = useSelector((s: any) => ({ x: s.x, y: s.y }))
                    const b = useSelector((s: any) => [s.a, s.b])
                    const c = useSelector((s: any) => s.items.filter((i: any) => i.ok))
                    const d = useSelector((s: any) => s.items.map((i: any) => i.id))
                    const e = useSelector((s: any) => s.items.slice(0, 10))
                    const f = useSelector((s: any) => s.items.concat(s.extra))
                    const g = useSelector((s: any) => s.nested.flat())
                    const h = useSelector((s: any) => s.nested.flatMap((x: any) => x.kids))
                    const i = useSelector((s: any) => Object.values(s.map))
                    const j = useSelector((s: any) => Object.entries(s.map))

                    // Named unmemoized selectors (Case B: same-file + cross-file + useAppSelector)
                    const k = useSelector(localUnmemoized)
                    const l = useSelector(selectActiveTodos)
                    const m = useAppSelector(selectSummary)

                    // Zero-FP Safe Cases
                    const safeShallow = useSelector((s: any) => ({ x: s.x, y: s.y }), shallowEqual)
                    const safeMemoized = useSelector(selectMemoized)
                    const safeDraft = useSelector(selectDraftSafe)
                    const safeCount = useSelector(selectCount)
                    const safeLen = useSelector((s: any) => s.items.length)
                    const safeSome = useSelector((s: any) => s.items.some((x: any) => x.ok))
                    const safeFind = useSelector((s: any) => s.items.find((x: any) => x.id === 1))
                    const safeReduce = useSelector((s: any) => s.items.reduce((acc: number, x: number) => acc + x, 0))
                    const safeBool = useSelector((s: any) => Boolean(s.user))
                    const safeFilterLen = useSelector((s: any) => s.items.filter((x: any) => x.ok).length)
                    const safeSuppressed = useSelector((s: any) => ({ a: s.a })) // archray-ok: intentional

                    return (
                        <div>
                            {a.x}{b.length}{c.length}{d.length}{e.length}{f.length}
                            {g.length}{h.length}{i.length}{j.length}{k.length}{l.length}{m.total}
                            {safeShallow.x}{safeMemoized.length}{safeDraft.length}{safeCount}
                            {safeLen}{String(safeSome)}{safeFind}{safeReduce}{String(safeBool)}{safeFilterLen}{safeSuppressed.a}
                        </div>
                    )
                }
            `,
        })

        const hits = res.memoLeaks.filter(m => m.kind === 'redux-unstable-selector')
        expect(hits).toHaveLength(13)
        expect(hits.map(h => h.symbol)).toContain('localUnmemoized')
        expect(hits.map(h => h.symbol)).toContain('selectActiveTodos')
        expect(hits.map(h => h.symbol)).toContain('selectSummary')
    })
})

describe('Redux / RTK — redux-state-mutation-outside-reducer', () => {
    it('flags direct property assignment, delete, and in-place array mutations on useSelector output', () => {
        const res = analyze({
            'src/components/Board.tsx': `
                import { useSelector } from 'react-redux'

                export function Board() {
                    const user = useSelector((s: any) => s.user)
                    const items = useSelector((s: any) => s.items)
                    const queue = useSelector((s: any) => s.queue)

                    user.name = 'Bob'
                    delete user.temp

                    const onSort = () => {
                        items.sort((a: any, b: any) => a - b)
                        items.reverse()
                        items.push('x')
                        items.splice(0, 1)
                        queue.pop()
                        queue.shift()
                        queue.unshift('first')
                    }

                    return <button onClick={onSort}>{user.name}</button>
                }

                export function useBadHook() {
                    const list = useSelector((s: any) => s.list)
                    list.sort()
                    return list
                }
            `,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'redux-state-mutation-outside-reducer')
        expect(hits).toHaveLength(10)
        expect(hits.map(h => h.symbol)).toEqual([
            'user.name',
            'delete user.temp',
            'items.sort()',
            'items.reverse()',
            'items.push()',
            'items.splice()',
            'queue.pop()',
            'queue.shift()',
            'queue.unshift()',
            'list.sort()',
        ])
    })

    it('abstains on non-mutating methods, cloned copies, shadowed variables, and archray-ok suppressions', () => {
        const res = analyze({
            'src/components/SafeBoard.tsx': `
                import { useSelector } from 'react-redux'

                export function SafeBoard() {
                    const items = useSelector((s: any) => s.items)
                    const user = useSelector((s: any) => s.user)

                    // Non-mutating methods
                    const mapped = items.map((x: any) => x)
                    const filtered = items.filter(Boolean)
                    const sliced = items.slice(0, 3)
                    const toSorted = items.toSorted()
                    const toReversed = items.toReversed()

                    // Cloned copies mutated safely
                    const sortedSpread = [...items].sort()
                    const sortedSlice = items.slice().sort()
                    const copyArr = [...items]
                    copyArr.push('ok')
                    const copyUser = { ...user }
                    copyUser.name = 'Charlie'
                    const merged = Object.assign({}, user, { role: 'admin' })

                    // Shadowed param inside callback
                    const helper = (items: any[]) => {
                        items.push('local')
                    }

                    // Suppressed mutation
                    // archray-ok: test mock
                    items.push('suppressed')

                    return (
                        <div>
                            {mapped.length}{filtered.length}{sliced.length}{toSorted.length}{toReversed.length}
                            {sortedSpread.length}{sortedSlice.length}{copyArr.length}{copyUser.name}{merged.role}
                            {String(Boolean(helper))}
                        </div>
                    )
                }
            `,
        })

        expect(res.renderBugs.filter(b => b.kind === 'redux-state-mutation-outside-reducer')).toEqual([])
    })
})

describe('ecosystemMobxRedux — advanced cross-file & edge cases', () => {
    it('tracks cross-file MobX class instantiated in a separate module, useLocalObservable, useState(new Store), and anonymous default export', () => {
        const res = analyze({
            'src/models/CounterStore.ts': `
                import { makeObservable, observable } from 'mobx'
                export class CounterStore {
                    count = 0
                    constructor() {
                        makeObservable(this, { count: observable })
                    }
                }
            `,
            'src/stores/instances.ts': `
                import { CounterStore } from '../models/CounterStore'
                export const counterStore = new CounterStore()
            `,
            'src/views/BadCounter.tsx': `
                import { counterStore } from '../stores/instances'
                export default function () {
                    return <span>{counterStore.count}</span>
                }
            `,
            'src/views/LocalObs.tsx': `
                import { useState } from 'react'
                import { useLocalObservable } from 'mobx-react-lite'
                import { CounterStore } from '../models/CounterStore'

                export function LocalObsComp() {
                    const local = useLocalObservable(() => ({ value: 1 }))
                    return <div>{local.value}</div>
                }

                export function StateStoreComp() {
                    const [store] = useState(() => new CounterStore())
                    return <div>{store.count}</div>
                }
            `,
            'src/views/NamespaceSafe.tsx': `
                import * as mobxReact from 'mobx-react-lite'
                import { forwardRef } from 'react'
                import { counterStore } from '../stores/instances'

                export const SafeNs = mobxReact.observer(forwardRef<HTMLDivElement>((_props, ref) => (
                    <div ref={ref}>{counterStore.count}</div>
                )))

                export function SafeNsTag() {
                    return <mobxReact.Observer>{() => <b>{counterStore.count}</b>}</mobxReact.Observer>
                }
            `,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'mobx-missing-observer')
        expect(hits).toHaveLength(3)
        expect(hits.map(h => `${h.file}:${h.component}:${h.symbol}`)).toEqual([
            'src/views/BadCounter.tsx:default:counterStore.count',
            'src/views/LocalObs.tsx:LocalObsComp:local.value',
            'src/views/LocalObs.tsx:StateStoreComp:store.count',
        ])
    })

    it('handles async arrow class fields, catch-after-await, safe else-branch, and non-MobX sibling classes', () => {
        const res = analyze({
            'src/asyncEdge.ts': `
                import { makeAutoObservable } from 'mobx'
                declare function fetchApi(): Promise<any>

                export class ApiStore {
                    data: any = null
                    error: any = null
                    status = 'idle'

                    constructor() {
                        makeAutoObservable(this)
                    }

                    fetchArrow = async () => {
                        const res = await fetchApi()
                        this.data = res
                    }

                    async catchMutate() {
                        try {
                            await fetchApi()
                        } catch (err) {
                            this.error = err
                        }
                    }

                    async safeElseBranch(remote: boolean) {
                        if (remote) {
                            await fetchApi()
                        } else {
                            this.status = 'local'
                        }
                    }

                    get badForEach() {
                        let acc = 0
                        ;[1, 2].forEach(n => {
                            this.data = n
                            acc += n
                        })
                        return acc
                    }
                }

                export class PlainHelper {
                    x = 0
                    async load() {
                        await fetchApi()
                        this.x = 1
                    }
                    get val() {
                        this.x = 2
                        return this.x
                    }
                }
            `,
        })

        const asyncHits = res.renderBugs.filter(b => b.kind === 'mobx-async-mutation-no-action')
        expect(asyncHits).toHaveLength(2)
        expect(asyncHits.map(h => h.symbol)).toEqual(['this.data', 'this.error'])

        const compHits = res.renderBugs.filter(b => b.kind === 'mobx-computed-side-effect')
        expect(compHits).toHaveLength(1)
        expect(compHits[0].symbol).toBe('this.data')
    })

    it('handles Redux barrel selectors, inline calls to unmemoized helpers, block selectors, direct chained sort, destructured/aliased mutations, and clone reassignments', () => {
        const res = analyze({
            'src/store/rawSelectors.ts': `
                export const selectFiltered = (s: any) => s.items.filter((i: any) => i.active)
            `,
            'src/store/index.ts': `
                export * from './rawSelectors'
            `,
            'src/components/AdvancedRedux.tsx': `
                import * as ReactRedux from 'react-redux'
                import { useSelector } from 'react-redux'
                import { selectFiltered } from '../store'

                export function AdvancedRedux() {
                    const a = useSelector(selectFiltered)
                    const b = useSelector((s: any) => selectFiltered(s))
                    const c = useSelector((s: any) => {
                        const res = s.items.map((x: any) => x.id)
                        return res
                    })
                    const d = ReactRedux.useSelector((s: any) => s.list ?? [])

                    // Safe primitive / string derivations
                    const safeStr = useSelector((s: any) => String(s.title).slice(0, 5))
                    const safeJoined = useSelector((s: any) => s.items.map((x: any) => x.name).join(', '))

                    // Direct chained, destructured, aliased, and Object.assign mutations
                    const directSorted = useSelector((s: any) => s.raw).sort()
                    const { nested } = useSelector((s: any) => s.board)
                    const alias = nested.cards
                    alias.push('card')
                    const profile = useSelector((s: any) => s.profile)
                    Object.assign(profile, { admin: true })

                    // Safe: let reassigned to clone before sort
                    let mutableCopy = useSelector((s: any) => s.other)
                    mutableCopy = [...mutableCopy]
                    mutableCopy.sort()

                    return (
                        <div>
                            {a.length}{b.length}{c.length}{d.length}{safeStr}{safeJoined}
                            {directSorted.length}{alias.length}{profile.admin}{mutableCopy.length}
                        </div>
                    )
                }
            `,
        })

        const selHits = res.memoLeaks.filter(m => m.kind === 'redux-unstable-selector')
        expect(selHits).toHaveLength(4)

        const mutHits = res.renderBugs.filter(b => b.kind === 'redux-state-mutation-outside-reducer')
        expect(mutHits).toHaveLength(3)
        expect(mutHits.map(h => h.symbol)).toEqual([
            'useSelector(...).sort()',
            'alias.push()',
            'Object.assign(profile, ...)',
        ])
    })
})

describe('MobX — stateIr integration, useMemo reads, and mobx-react-observer config', () => {
    const baseAppFiles = {
        'src/lib/mobx.ts': `
            import { makeAutoObservable } from 'mobx'
            export function create<T extends object>(initialState: T): T {
                makeAutoObservable(initialState)
                return initialState
            }
        `,
        'src/store/bot.ts': `
            import { create } from '@/lib/mobx.ts'
            const data = create({
                sortedChatBots: [] as Array<{ id: string; name: string }>,
            })
            export const botStore = {
                get sortedChatBots() { return data.sortedChatBots },
            }
        `,
        'src/store/appUI.ts': `
            import { create } from '@/lib/mobx.ts'
            export const appUIStore = create({ settingsPanelShow: false })
        `,
        'src/components/RolePresetMenu.tsx': `
            import { useMemo } from 'react'
            import { botStore } from '@/store/bot.ts'

            export function RolePresetMenu() {
                const items = useMemo(() => {
                    return botStore.sortedChatBots.map(b => b.name)
                }, [])
                return <ul>{items.map(i => <li key={i}>{i}</li>)}</ul>
            }
        `,
        'src/components/ApiKeyDialog.tsx': `
            import { observer } from 'mobx-react-lite'
            import { appUIStore } from '@/store/appUI.ts'

            export const ApiKeyDialog = observer(() => {
                if (appUIStore.settingsPanelShow) return null
                return <button onClick={() => { appUIStore.settingsPanelShow = true }}>Open</button>
            })
        `,
        'src/features/ChatView.tsx': `
            import { appUIStore } from '@/store/appUI.ts'

            export function ChatView() {
                return <div>{String(appUIStore.settingsPanelShow)}</div>
            }
        `,
        'src/components/HandlerOnly.tsx': `
            import { appUIStore } from '@/store/appUI.ts'

            export function HandlerOnly() {
                return <button onClick={() => { appUIStore.settingsPanelShow = true }}>Toggle</button>
            }
        `,
    }

    it('detects missing observer on factory/facade MobX stores from stateIr (including inside useMemo) and respects vite.config.ts exclude globs', () => {
        const filesWithVite = {
            ...baseAppFiles,
            'vite.config.ts': `
                import observerPlugin from 'mobx-react-observer/babel-plugin'
                import { defineConfig } from 'vite'
                export default defineConfig({
                    plugins: [
                        observerPlugin({ exclude: ['src/components/**'] }),
                    ],
                })
            `,
        }
        const srcMap = new Map(Object.entries(filesWithVite))
        const stateIr = analyzeStateIr(srcMap)
        const res = analyzeMobxReduxEcosystem(srcMap, { stateIr })

        const hits = res.renderBugs.filter(b => b.kind === 'mobx-missing-observer')
        // ChatView.tsx is auto-wrapped (outside exclude), ApiKeyDialog has observer(), HandlerOnly only writes in onClick.
        // Only RolePresetMenu.tsx (inside excluded src/components/**) should be flagged!
        expect(hits).toHaveLength(1)
        expect(hits[0]).toMatchObject({
            file: 'src/components/RolePresetMenu.tsx',
            component: 'RolePresetMenu',
            symbol: 'botStore.sortedChatBots',
        })
    })

    it('reads vite.config.ts from options.repoRoot when config is not in sources map', () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-mobx-cfg-'))
        try {
            fs.writeFileSync(
                path.join(tmpDir, 'vite.config.ts'),
                `
                    import observerPlugin from "mobx-react-observer/babel-plugin"
                    export default {
                        plugins: [observerPlugin({ exclude: ["**/components/**"] })],
                    }
                `,
                'utf8',
            )
            const srcMap = new Map(Object.entries(baseAppFiles))
            const stateIr = analyzeStateIr(srcMap)
            const res = analyzeMobxReduxEcosystem(srcMap, { repoRoot: tmpDir, stateIr })

            const hits = res.renderBugs.filter(b => b.kind === 'mobx-missing-observer')
            expect(hits).toHaveLength(1)
            expect(hits[0].file).toBe('src/components/RolePresetMenu.tsx')
        }
        finally {
            fs.rmSync(tmpDir, { recursive: true, force: true })
        }
    })

    it('skips mobx-missing-observer globally when mobx-react-observer is configured without exclude', () => {
        const filesWithGlobalAuto = {
            ...baseAppFiles,
            '.babelrc': JSON.stringify({
                plugins: ['mobx-react-observer/babel-plugin'],
            }),
        }
        const srcMap = new Map(Object.entries(filesWithGlobalAuto))
        const stateIr = analyzeStateIr(srcMap)
        const res = analyzeMobxReduxEcosystem(srcMap, { stateIr })

        expect(res.renderBugs.filter(b => b.kind === 'mobx-missing-observer')).toEqual([])
    })

    it('checks all files normally when mobx-react-observer is not configured', () => {
        const srcMap = new Map(Object.entries(baseAppFiles))
        const stateIr = analyzeStateIr(srcMap)
        const res = analyzeMobxReduxEcosystem(srcMap, { stateIr })

        const hits = res.renderBugs.filter(b => b.kind === 'mobx-missing-observer')
        expect(hits).toHaveLength(2)
        expect(hits.map(h => `${h.file}:${h.component}:${h.symbol}`)).toEqual([
            'src/components/RolePresetMenu.tsx:RolePresetMenu:botStore.sortedChatBots',
            'src/features/ChatView.tsx:ChatView:appUIStore.settingsPanelShow',
        ])
    })
})
