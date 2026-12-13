import ts from 'typescript'
import { describe, expect, it } from 'vitest'
import {
    analyzeReactGraph,
    extractReactGraphFileFacts,
    type ReactGraphFileInput,
} from '../src/reactGraph'

function analyze(files: Record<string, string>) {
    const inputs: ReactGraphFileInput[] = Object.entries(files).map(([file, code]) => {
        const scriptKind = file.endsWith('.tsx')
            ? ts.ScriptKind.TSX
            : file.endsWith('.jsx')
                ? ts.ScriptKind.JSX
                : ts.ScriptKind.TS
        const sf = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true, scriptKind)
        return { file, facts: extractReactGraphFileFacts(file, sf) }
    })
    return analyzeReactGraph(inputs)
}

describe('reactGraph — unified external state library hooks', () => {
    describe('Jotai first-class StateNode & unification', () => {
        it('catches useAtom + useState effect feedback cycle and records atom metadata', () => {
            const report = analyze({
                'src/CartSync.tsx': `
import React, { useEffect, useState } from 'react'
import { atom, useAtom } from 'jotai'

const cartAtom = atom<number>(0)

export function CartSync() {
    const [cartCount, setCartCount] = useAtom(cartAtom)
    const [badgeCount, setBadgeCount] = useState(0)

    useEffect(() => {
        setBadgeCount(cartCount)
    }, [cartCount])

    useEffect(() => {
        setCartCount(badgeCount)
    }, [badgeCount])

    return <div>{cartCount}:{badgeCount}</div>
}
`,
            })

            expect(report.effectCycles).toHaveLength(1)
            expect(report.effectCycles[0].component).toBe('CartSync')
            expect(report.effectCycles[0].states).toEqual(['badgeCount', 'cartCount'])

            const anatomy = report.anatomies.find(a => a.name === 'CartSync')
            expect(anatomy).toBeDefined()
            const atomNode = anatomy!.states.find(s => s.name === 'cartCount')
            expect(atomNode).toMatchObject({
                name: 'cartCount',
                setter: 'setCartCount',
                kind: 'atom',
                isDomRef: false,
                externalEntity: 'cartAtom',
                library: 'jotai',
            })
            // Zero-FP guard: syncing local state <-> external atom is NOT flagged as derivedStateEffect
            expect(report.derivedStateEffects).toHaveLength(0)
            expect(report.wideSubscriptions).toHaveLength(0)
        })

        it('unifies split useAtomValue + useSetAtom (in either order) into one StateNode for cycles & LCOM4', () => {
            const report = analyze({
                'src/SplitJotai.tsx': `
import React, { useEffect, useState } from 'react'
import { atom, useAtomValue, useSetAtom } from 'jotai'

const countAtom = atom(0)
const mirrorAtom = atom(0)

export function ReadThenWriteCycle() {
    const count = useAtomValue(countAtom)
    const setCount = useSetAtom(countAtom)
    const [local, setLocal] = useState(0)

    useEffect(() => {
        setLocal(count + 1)
    }, [count])

    useEffect(() => {
        setCount(local + 1)
    }, [local])

    return <div>{count}{local}</div>
}

export function WriteThenReadCohesive() {
    const setMirror = useSetAtom(mirrorAtom)
    const mirror = useAtomValue(mirrorAtom)
    const [step, setStep] = useState(1)

    const bump = () => {
        setMirror(mirror + step)
        setStep(step + 1)
    }

    return <button onClick={bump}>{mirror}</button>
}
`,
            })

            expect(report.effectCycles).toHaveLength(1)
            expect(report.effectCycles[0].component).toBe('ReadThenWriteCycle')
            expect(report.effectCycles[0].states).toEqual(['count', 'local'])

            const cycleAnatomy = report.anatomies.find(a => a.name === 'ReadThenWriteCycle')!
            const unified1 = cycleAnatomy.states.find(s => s.externalEntity === 'countAtom')
            expect(unified1).toMatchObject({
                name: 'count',
                setter: 'setCount',
                kind: 'atom',
                externalEntity: 'countAtom',
                library: 'jotai',
            })
            expect(cycleAnatomy.subscriptions.filter(s => s.externalEntity === 'countAtom')).toHaveLength(0)

            const cohesiveAnatomy = report.anatomies.find(a => a.name === 'WriteThenReadCohesive')!
            const unified2 = cohesiveAnatomy.states.find(s => s.externalEntity === 'mirrorAtom')
            expect(unified2).toMatchObject({
                name: 'mirror',
                setter: 'setMirror',
                kind: 'atom',
                externalEntity: 'mirrorAtom',
                library: 'jotai',
            })
            expect(cohesiveAnatomy.lcom4).toBe(1)
            expect(cohesiveAnatomy.clusters[0].states).toEqual(['mirror', 'step'])
            expect(report.derivedStateEffects).toHaveLength(0)
        })

        it('tracks omitted-value useAtom([, setVal]) writes for multi-writer and unguarded render setState', () => {
            const report = analyze({
                'src/WriteOnlyAtom.tsx': `
import React from 'react'
import { atom, useAtom } from 'jotai/react'

const draftAtom = atom('')

export function WriteOnlyAtomComp({ reset }: { reset: boolean }) {
    const [, setDraft] = useAtom(draftAtom)
    if (reset) setDraft('')

    const h1 = () => setDraft('a')
    const h2 = () => setDraft('b')
    const h3 = () => setDraft('c')
    const h4 = () => setDraft('d')
    const h5 = () => setDraft('e')
    const h6 = () => setDraft('f')

    return (
        <div>
            <button onClick={h1}>1</button>
            <button onClick={h2}>2</button>
            <button onClick={h3}>3</button>
            <button onClick={h4}>4</button>
            <button onClick={h5}>5</button>
            <button onClick={h6}>6</button>
        </div>
    )
}
`,
            })

            expect(report.stateMultiWriters).toHaveLength(1)
            expect(report.stateMultiWriters[0]).toMatchObject({
                component: 'WriteOnlyAtomComp',
                state: 'setDraft',
                setter: 'setDraft',
                writerCount: 6,
            })

            const sf = ts.createSourceFile(
                'src/RenderLoopAtom.tsx',
                `
import React from 'react'
import { atom, useAtom } from 'jotai'
const a = atom(0)
export function BadRender() {
    const [, setA] = useAtom(a)
    setA(1)
    return <div />
}
export function GuardedRender({ flag }: { flag: boolean }) {
    const [, setA] = useAtom(a)
    if (flag) setA(1)
    return <div />
}
`,
                ts.ScriptTarget.Latest,
                true,
                ts.ScriptKind.TSX,
            )
            const facts = extractReactGraphFileFacts('src/RenderLoopAtom.tsx', sf)
            const bad = facts.units.find(u => u.name === 'BadRender')!
            const good = facts.units.find(u => u.name === 'GuardedRender')!
            expect(bad.unguardedRenderSetStates).toHaveLength(1)
            expect(bad.unguardedRenderSetStates![0].setter).toBe('setA')
            expect(good.unguardedRenderSetStates).toHaveLength(0)
        })

        it('supports aliased and namespace Jotai imports', () => {
            const report = analyze({
                'src/AliasedJotai.tsx': `
import React, { useEffect, useState } from 'react'
import * as jotai from 'jotai'
import { useAtomValue as readAtom, useSetAtom as writeAtom } from 'jotai/utils'

const alphaAtom = jotai.atom(0)
const betaAtom = jotai.atom(0)

export function AliasedCycle() {
    const [alpha, setAlpha] = jotai.useAtom(alphaAtom)
    const beta = readAtom(betaAtom)
    const setBeta = writeAtom(betaAtom)

    useEffect(() => {
        setBeta(alpha)
    }, [alpha])

    useEffect(() => {
        setAlpha(beta)
    }, [beta])

    return <div>{alpha}{beta}</div>
}
`,
            })

            expect(report.effectCycles).toHaveLength(1)
            expect(report.effectCycles[0].states).toEqual(['alpha', 'beta'])
        })
    })

    describe('Recoil unification — effect cycles & multi-writer', () => {
        it('unifies useRecoilState + useSetRecoilState + useResetRecoilState and catches cycles & >5 writers', () => {
            const report = analyze({
                'src/RecoilPanel.tsx': `
import React, { useEffect, useState } from 'react'
import {
    atom,
    useRecoilState,
    useRecoilValue,
    useSetRecoilState,
    useResetRecoilState,
} from 'recoil'

const filterAtom = atom({ key: 'filter', default: '' })
const statusAtom = atom({ key: 'status', default: 'idle' })

export function RecoilCycleComp() {
    const status = useRecoilValue(statusAtom)
    const setStatus = useSetRecoilState(statusAtom)
    const [localStatus, setLocalStatus] = useState('idle')

    useEffect(() => {
        setLocalStatus(status)
    }, [status])

    useEffect(() => {
        setStatus(localStatus)
    }, [localStatus])

    return <div>{status}:{localStatus}</div>
}

export function RecoilMultiWriterComp() {
    const [filter, setFilter] = useRecoilState(filterAtom)
    const setFilterAgain = useSetRecoilState(filterAtom)
    const resetFilter = useResetRecoilState(filterAtom)

    const w1 = () => setFilter('one')
    const w2 = () => setFilter('two')
    const w3 = () => setFilter('three')
    const w4 = () => setFilterAgain('four')
    const w5 = () => setFilterAgain('five')
    const w6 = () => resetFilter()

    return (
        <div>
            <span>{filter}</span>
            <button onClick={w1}>1</button>
            <button onClick={w2}>2</button>
            <button onClick={w3}>3</button>
            <button onClick={w4}>4</button>
            <button onClick={w5}>5</button>
            <button onClick={w6}>6</button>
        </div>
    )
}
`,
            })

            expect(report.effectCycles).toHaveLength(1)
            expect(report.effectCycles[0].component).toBe('RecoilCycleComp')
            expect(report.effectCycles[0].states).toEqual(['localStatus', 'status'])

            expect(report.stateMultiWriters).toHaveLength(1)
            expect(report.stateMultiWriters[0]).toMatchObject({
                component: 'RecoilMultiWriterComp',
                state: 'filter',
                setter: 'setFilter',
                writerCount: 6,
            })
            expect(report.derivedStateEffects).toHaveLength(0)
            expect(report.wideSubscriptions).toHaveLength(0)
        })
    })

    describe('Multi-domain LCOM4 componentSplit across useAtom + useQuery + useState', () => {
        it('flags LCOM4 = 3 when useAtom, useQuery, and useState domains are disconnected, and merges to 1 when cohesive', () => {
            const report = analyze({
                'src/MultiDomain.tsx': `
import React, { useState } from 'react'
import { atom, useAtom } from 'jotai'
import { useQuery } from '@tanstack/react-query'

const cartAtom = atom<string[]>([])
const couponAtom = atom<string>('')

async function fetchCatalog(page: number, search: string) {
    return { items: [page, search] }
}

export function DisconnectedDashboard() {
    // Cluster 1: Jotai cart domain
    const [cart, setCart] = useAtom(cartAtom)
    const [coupon, setCoupon] = useAtom(couponAtom)
    const applyCoupon = (code: string) => {
        setCoupon(code)
        setCart([...cart, code])
    }

    // Cluster 2: TanStack Query catalog domain
    const [page, setPage] = useState(1)
    const [search, setSearch] = useState('')
    const { data } = useQuery({
        queryKey: ['catalog', page, search],
        queryFn: () => fetchCatalog(page, search),
    })

    // Cluster 3: Local modal UI domain
    const [modalOpen, setModalOpen] = useState(false)
    const [modalTab, setModalTab] = useState('details')
    const openModalTab = (tab: string) => {
        setModalOpen(true)
        setModalTab(tab)
    }

    return (
        <div>
            <button onClick={() => applyCoupon('SAVE10')}>{coupon}</button>
            <button onClick={() => setPage(p => p + 1)}>{String(data?.items.length ?? 0)}</button>
            <button onClick={() => setSearch('shoes')}>search</button>
            <button onClick={() => openModalTab('reviews')}>{String(modalOpen)}{modalTab}</button>
        </div>
    )
}

export function CohesiveDashboard() {
    const [cart, setCart] = useAtom(cartAtom)
    const [coupon, setCoupon] = useAtom(couponAtom)
    const [page, setPage] = useState(1)
    const [search, setSearch] = useState('')
    const { data } = useQuery({
        queryKey: ['catalog', page, search],
        queryFn: () => fetchCatalog(page, search),
    })
    const [modalOpen, setModalOpen] = useState(false)
    const [modalTab, setModalTab] = useState('details')

    const syncAll = () => {
        if (data && modalOpen) {
            setCart([...cart, coupon, modalTab])
            setCoupon('')
            setModalOpen(false)
            setModalTab('done')
            setPage(1)
            setSearch('')
        }
    }

    return <button onClick={syncAll}>{cart.length}</button>
}
`,
            })

            expect(report.componentSplits).toHaveLength(1)
            expect(report.componentSplits[0]).toMatchObject({
                component: 'DisconnectedDashboard',
                lcom4: 3,
                totalStates: 6,
            })

            const cohesive = report.anatomies.find(a => a.name === 'CohesiveDashboard')!
            expect(cohesive.lcom4).toBe(1)
            expect(report.wideSubscriptions).toHaveLength(0)
        })

        it('flags LCOM4 = 3 for disconnected useAtom + useRecoilState + useState domains', () => {
            const report = analyze({
                'src/MixedAtoms.tsx': `
import React, { useState } from 'react'
import { atom as jotaiAtom, useAtom } from 'jotai'
import { atom as recoilAtom, useRecoilState } from 'recoil'

const a1Atom = jotaiAtom(0)
const a2Atom = jotaiAtom(0)
const b1Atom = recoilAtom({ key: 'b1', default: 0 })
const b2Atom = recoilAtom({ key: 'b2', default: 0 })

export function MixedAtomKitchenSink() {
    const [a1, setA1] = useAtom(a1Atom)
    const [a2, setA2] = useAtom(a2Atom)
    const updateA = () => { setA1(a2 + 1); setA2(a1 + 1) }

    const [b1, setB1] = useRecoilState(b1Atom)
    const [b2, setB2] = useRecoilState(b2Atom)
    const updateB = () => { setB1(b2 + 1); setB2(b1 + 1) }

    const [c1, setC1] = useState(0)
    const [c2, setC2] = useState(0)
    const updateC = () => { setC1(c2 + 1); setC2(c1 + 1) }

    return (
        <div>
            <button onClick={updateA}>{a1}{a2}</button>
            <button onClick={updateB}>{b1}{b2}</button>
            <button onClick={updateC}>{c1}{c2}</button>
        </div>
    )
}
`,
            })

            expect(report.componentSplits).toHaveLength(1)
            expect(report.componentSplits[0]).toMatchObject({
                component: 'MixedAtomKitchenSink',
                lcom4: 3,
                totalStates: 6,
            })
        })
    })

    describe('Zero-FP wideSubscriptions & subscription metadata across external libraries', () => {
        it('produces 0 wideSubscription FPs for Jotai, Recoil, Valtio, TanStack Query, SWR, and Redux useDispatch/narrow useSelector', () => {
            const report = analyze({
                'src/AllExternalLibs.tsx': `
import React from 'react'
import { atom, useAtom, useAtomValue, useSetAtom } from 'jotai'
import { atom as rAtom, useRecoilState, useRecoilValue, useSetRecoilState, useResetRecoilState } from 'recoil'
import { proxy, useSnapshot } from 'valtio'
import { useQuery, useSuspenseQuery, useInfiniteQuery, useMutation } from '@tanstack/react-query'
import useSWR from 'swr'
import useSWRImmutable from 'swr/immutable'
import useSWRInfinite from 'swr/infinite'
import { useSelector, useDispatch } from 'react-redux'

const jAtom = atom(1)
const jReadOnly = atom(2)
const jWriteOnly = atom(3)
const recAtom = rAtom({ key: 'rec', default: 1 })
const recReadOnly = rAtom({ key: 'recRO', default: 2 })
const recWriteOnly = rAtom({ key: 'recWO', default: 3 })
const valProxy = proxy({ count: 0 })
const selectUser = (s: { user: string }) => s.user

export function CleanExternalConsumer() {
    const [j1, setJ1] = useAtom(jAtom)
    const j2 = useAtomValue(jReadOnly)
    const setJ3 = useSetAtom(jWriteOnly)

    const [r1, setR1] = useRecoilState(recAtom)
    const r2 = useRecoilValue(recReadOnly)
    const setR3 = useSetRecoilState(recWriteOnly)
    const resetR3 = useResetRecoilState(recWriteOnly)

    const snap = useSnapshot(valProxy)

    const q1 = useQuery({ queryKey: ['users'], queryFn: async () => [] })
    const q2 = useSuspenseQuery({ queryKey: ['profile'], queryFn: async () => ({}) })
    const q3 = useInfiniteQuery({ queryKey: ['feed'], queryFn: async () => [], initialPageParam: 0, getNextPageParam: () => undefined })
    const mut = useMutation({ mutationFn: async (x: number) => x })

    const s1 = useSWR('/api/items', (url: string) => url)
    const s2 = useSWRImmutable('/api/static', (url: string) => url)
    const s3 = useSWRInfinite((idx: number) => '/api/page/' + idx, (url: string) => url)

    const dispatch = useDispatch()
    const user = useSelector(selectUser)
    const count = useSelector((s: { count: number }) => s.count)

    return (
        <div onClick={() => { setJ1(1); setJ3(2); setR1(1); setR3(2); resetR3(); mut.mutate(1); dispatch({ type: 'INC' }) }}>
            {j1}{j2}{r1}{r2}{snap.count}{String(q1.data)}{String(q2.data)}{String(q3.data)}{String(s1.data)}{String(s2.data)}{String(s3.data)}{user}{count}
        </div>
    )
}
`,
            })

            expect(report.wideSubscriptions).toHaveLength(0)

            const anatomy = report.anatomies.find(a => a.name === 'CleanExternalConsumer')!
            const byHook = new Map(anatomy.subscriptions.map(s => [s.hookName, s]))

            expect(byHook.get('useAtomValue')).toMatchObject({
                library: 'jotai',
                externalEntity: 'jReadOnly',
                hasSelector: true,
            })
            expect(byHook.get('useRecoilValue')).toMatchObject({
                library: 'recoil',
                externalEntity: 'recReadOnly',
                hasSelector: true,
            })
            expect(byHook.get('useSnapshot')).toMatchObject({
                library: 'valtio',
                externalEntity: 'valProxy',
                hasSelector: true,
            })
            expect(byHook.get('useQuery')).toMatchObject({
                library: 'tanstack-query',
                externalEntity: "['users']",
                hasSelector: true,
            })
            expect(byHook.get('useSWR')).toMatchObject({
                library: 'swr',
                externalEntity: "'/api/items'",
                hasSelector: true,
            })
            expect(byHook.get('useDispatch')).toMatchObject({
                library: 'redux',
                hasSelector: true,
            })
        })

        it('flags redux useSelector(s => s) identity selector while abstaining on useSelector(selectX)', () => {
            const report = analyze({
                'src/ReduxConsumer.tsx': `
import React from 'react'
import { useSelector } from 'react-redux'

const selectTheme = (s: { theme: string }) => s.theme

export function WideRedux() {
    const everything = useSelector((s: { theme: string }) => s)
    return <div>{everything.theme}</div>
}

export function NarrowRedux() {
    const theme = useSelector(selectTheme)
    return <div>{theme}</div>
}
`,
            })

            expect(report.wideSubscriptions).toHaveLength(1)
            expect(report.wideSubscriptions[0]).toMatchObject({
                component: 'WideRedux',
                hookName: 'useSelector',
            })
        })
    })

    describe('Strict import gating — custom hooks with coincidental names', () => {
        it('does NOT misclassify a non-imported custom hook named useAtom as Jotai', () => {
            const report = analyze({
                'src/CustomUseAtom.tsx': `
import React, { useEffect, useState } from 'react'
import type { useAtom as JotaiUseAtomType } from 'jotai'

function useAtom<T>(initial: T): [T, (v: T) => void] {
    return useState(initial)
}

export function CustomAtomConsumer() {
    const [val, setVal] = useAtom(0)
    const [other, setOther] = useState(0)

    useEffect(() => {
        setOther(val)
    }, [val])

    useEffect(() => {
        setVal(other)
    }, [other])

    return <div>{val}{other}</div>
}

export type _KeepType = typeof JotaiUseAtomType
`,
            })

            const anatomy = report.anatomies.find(a => a.name === 'CustomAtomConsumer')!
            // Only `other` (useState) should be a StateNode; custom `useAtom` must NOT become kind: 'atom'
            expect(anatomy.states.some(s => s.kind === 'atom')).toBe(false)
            expect(anatomy.states.map(s => s.name)).toEqual(['other'])
            const sub = anatomy.subscriptions.find(s => s.hookName === 'useAtom')
            expect(sub).toBeDefined()
            expect(sub!.library).toBeUndefined()
            expect(report.effectCycles).toHaveLength(0)
        })
    })
})
