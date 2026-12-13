import { describe, expect, it } from 'vitest'
import { getAstPoolStats, withAstPool } from '../src/astPool'
import { analyzeAtomEcosystem } from '../src/ecosystemAtoms'

function run(files: Record<string, string>) {
    return withAstPool(() => analyzeAtomEcosystem(new Map(Object.entries(files))))
}

// ============================================================================
// 1. Jotai
// ============================================================================

describe('ecosystemAtoms — Jotai', () => {
    describe('atom-in-render', () => {
        it('flags all Jotai atom creators called directly inside React component render bodies', () => {
            const res = run({
                'src/JotaiRender.tsx': `
import React, { memo, forwardRef } from 'react'
import { atom, useAtomValue } from 'jotai'
import {
    atomWithStorage,
    atomWithReducer,
    atomWithDefault,
    atomWithReset,
    selectAtom,
    splitAtom,
    focusAtom,
    atomFamily,
} from 'jotai/utils'

const baseAtom = atom({ list: [1, 2], count: 0 })

export function DirectCreators() {
    const a1 = atom(0)
    const a2 = atomWithStorage('k', 1)
    const a3 = atomWithReducer(0, (p: number, a: number) => p + a)
    const a4 = atomWithDefault(() => 1)
    const a5 = atomWithReset(0)
    const a6 = selectAtom(baseAtom, s => s.count)
    const a7 = splitAtom(baseAtom as any)
    const a8 = focusAtom(baseAtom, o => o as any)
    const a9 = atomFamily((id: string) => atom(id))
    return <div>{useAtomValue(a1)}{String(a2)}{String(a3)}{String(a4)}{String(a5)}{String(a6)}{String(a7)}{String(a8)}{String(a9)}</div>
}

export const MemoComp = memo(() => {
    const x = atom(1)
    return <span>{useAtomValue(x)}</span>
})

export const RefComp = forwardRef<HTMLDivElement>((_props, ref) => {
    const y = atom(2)
    return <div ref={ref}>{useAtomValue(y)}</div>
})
`,
            })

            const hits = res.renderBugs.filter(b => b.kind === 'atom-in-render')
            expect(hits.map(h => h.symbol)).toEqual([
                'atom',
                'atomWithStorage',
                'atomWithReducer',
                'atomWithDefault',
                'atomWithReset',
                'selectAtom',
                'splitAtom',
                'focusAtom',
                'atomFamily',
                'atom',
                'atom',
            ])
            expect(hits[9].component).toBe('MemoComp')
            expect(hits[10].component).toBe('RefComp')
        })

        it('supports aliased and namespace Jotai imports and custom hooks', () => {
            const res = run({
                'src/Aliased.tsx': `
import * as jotai from 'jotai'
import { atom as createJotaiAtom, useAtomValue } from 'jotai'

export function AliasedComp() {
    const a = createJotaiAtom(1)
    const b = jotai.atom(2)
    return <div>{useAtomValue(a)}{useAtomValue(b)}</div>
}

export function useDynamicAtom(n: number) {
    const d = createJotaiAtom(n)
    return useAtomValue(d)
}
`,
            })

            const hits = res.renderBugs.filter(b => b.kind === 'atom-in-render')
            expect(hits).toHaveLength(3)
            expect(hits.map(h => h.component)).toEqual(['AliasedComp', 'AliasedComp', 'useDynamicAtom'])
        })

        it('abstains on module scope, factory helpers, useMemo, useRef, event handlers, effects, and non-jotai atom()', () => {
            const res = run({
                'src/SafeJotai.tsx': `
import React, { useMemo, useRef, useState, useEffect, useCallback } from 'react'
import { atom, useAtomValue } from 'jotai'
import { atomWithStorage } from 'jotai/utils'

// Module-level definitions
export const countAtom = atom(0)
export const storedAtom = atomWithStorage('count', 0)

// Lowercase & PascalCase factory helpers outside components (no JSX, no hooks)
export function createUserAtom(id: string) {
    return atom({ id })
}
export function UserAtomFactory(id: string) {
    return atom({ id })
}

export function SafeComponent({ id }: { id: string }) {
    const memoized = useMemo(() => atom(id), [id])
    const refAtom = useRef(atom(0))
    const reactRefAtom = React.useRef(atom(1))
    const [lazyAtom] = useState(() => atom(2))

    useEffect(() => {
        const ephemeral = atom(3)
        console.log(ephemeral)
    }, [])

    const onMake = useCallback(() => {
        return atom(4)
    }, [])

    return (
        <button onClick={() => console.log(atom(5), onMake())}>
            {useAtomValue(memoized)}
            {useAtomValue(refAtom.current)}
            {useAtomValue(reactRefAtom.current)}
            {useAtomValue(lazyAtom)}
        </button>
    )
}
`,
                'src/NotJotai.tsx': `
// Mentions jotai in a comment only, defines its own local atom()
function atom(v: number) { return v }
export function LocalComp() {
    const x = atom(42)
    return <div>{x}</div>
}
`,
            })

            expect(res.renderBugs).toHaveLength(0)
        })
    })

    describe('atom-write-only-use-atom', () => {
        it('flags omitted element 0, underscore-prefixed unused element 0, and unreferenced element 0', () => {
            const res = run({
                'src/WriteOnly.tsx': `
import { atom, useAtom } from 'jotai'
const aAtom = atom(0)
const bAtom = atom('')
const cAtom = atom(false)

export function Controls() {
    const [, setA] = useAtom(aAtom)
    const [_ignored, setB] = useAtom(bAtom)
    const [unused, setC] = useAtom(cAtom)
    return (
        <div>
            <button onClick={() => setA(1)}>A</button>
            <button onClick={() => setB('hi')}>B</button>
            <button onClick={() => setC(true)}>C</button>
        </div>
    )
}
`,
            })

            const hits = res.memoLeaks.filter(m => m.kind === 'atom-write-only-use-atom')
            expect(hits).toHaveLength(3)
            expect(hits.map(h => h.symbol)).toEqual(['aAtom', 'bAtom', 'cAtom'])
            expect(hits[0].fix).toContain('useSetAtom(aAtom)')
            expect(hits[0].fix).toContain('useAtom(aAtom)')
        })

        it('abstains when value is read (including shorthand object properties), when useSetAtom is used, or when setter is not bound; flags shadowed-only unused names', () => {
            const res = run({
                'src/UsedCorrectly.tsx': `
import { atom } from 'jotai/vanilla'
import { useAtom, useSetAtom } from 'jotai/react'
const aAtom = atom(0)
const bAtom = atom(0)
const cAtom = atom(0)
const dAtom = atom(0)

export function GoodControls() {
    const [a, setA] = useAtom(aAtom)
    const [_b, setB] = useAtom(bAtom)
    const setC = useSetAtom(cAtom)
    const [shorthandVal, setD] = useAtom(dAtom)
    const payload = { shorthandVal }
    const [onlyRead] = useAtom(aAtom)
    const [,] = useAtom(bAtom)
    return (
        <button onClick={() => { setA(a + 1); setB(_b + 1); setC(2); setD(payload.shorthandVal) }}>
            {a}{_b}{onlyRead}
        </button>
    )
}
`,
                'src/ShadowedUnused.tsx': `
import { atom, useAtom } from 'jotai'
const xAtom = atom(0)

export function ShadowedUnusedComp() {
    const [val, setVal] = useAtom(xAtom)
    const obj = { val: 1 }
    const fn = (val: number) => val + obj.val
    return <button onClick={() => setVal(fn(1))}>go</button>
}
`,
            })

            expect(res.memoLeaks).toHaveLength(1)
            expect(res.memoLeaks[0]).toMatchObject({
                kind: 'atom-write-only-use-atom',
                file: 'src/ShadowedUnused.tsx',
                symbol: 'xAtom',
            })
        })
    })

    describe('atom-derived-cycle', () => {
        it('detects direct self-cycles and same-file multi-atom cycles once per canonical cycle', () => {
            const res = run({
                'src/cycles.ts': `
import { atom } from 'jotai'

export const selfAtom: any = atom((get) => get(selfAtom) + 1)

export const aAtom: any = atom((get) => get(bAtom) + 1)
export const bAtom: any = atom((get) => get(aAtom) * 2)

export const xAtom: any = atom(async (g) => (await g(yAtom)) + 1)
export const yAtom: any = atom((g) => g(zAtom) + 1)
export const zAtom: any = atom((g) => g(xAtom) + 1)
`,
            })

            const hits = res.renderBugs.filter(b => b.kind === 'atom-derived-cycle')
            expect(hits).toHaveLength(3)
            expect(hits.map(h => h.symbol).sort()).toEqual([
                'aAtom -> bAtom -> aAtom',
                'selfAtom -> selfAtom',
                'xAtom -> yAtom -> zAtom -> xAtom',
            ])
        })

        it('detects cross-file derived atom cycles including through barrel re-exports', () => {
            const res = run({
                'src/atoms/a.ts': `
import { atom } from 'jotai'
import { bAtom } from './index'
export const aAtom: any = atom((get) => get(bAtom) + 1)
`,
                'src/atoms/b.ts': `
import { atom } from 'jotai'
import { aAtom } from './a'
export const bAtom: any = atom((get) => get(aAtom) + 1)
`,
                'src/atoms/index.ts': `
export { aAtom } from './a'
export { bAtom } from './b'
`,
            })

            const hits = res.renderBugs.filter(b => b.kind === 'atom-derived-cycle')
            expect(hits).toHaveLength(1)
            expect(hits[0].file).toBe('src/atoms/a.ts')
            expect(hits[0].symbol).toBe('aAtom -> bAtom -> aAtom')
            expect(hits[0].detail).toContain('src/atoms/b.ts')
        })

        it('detects cross-file cycles with default exports, namespace imports, atomWithDefault, and .js ESM specifiers', () => {
            const res = run({
                'src/esm/a.ts': `
import { atom } from 'jotai/vanilla'
import bAtom from './b.js'
export const aAtom: any = atom((get) => get(bAtom) + 1)
`,
                'src/esm/b.ts': `
import { atomWithDefault } from 'jotai/utils'
import * as aMod from './a.js'
export default atomWithDefault((get) => get(aMod.aAtom) + 1)
`,
            })

            const hits = res.renderBugs.filter(b => b.kind === 'atom-derived-cycle')
            expect(hits).toHaveLength(1)
            expect(hits[0].symbol).toBe('aAtom -> default -> aAtom')
        })

        it('abstains on diamond DAGs, write-function get() calls, and shadowed get parameters', () => {
            const res = run({
                'src/validAtoms.ts': `
import { atom } from 'jotai'

export const baseAtom = atom(1)
export const leftAtom = atom((get) => get(baseAtom) + 1)
export const rightAtom = atom((get) => get(baseAtom) + 2)
export const sumAtom = atom((get) => get(leftAtom) + get(rightAtom))

// Valid: read depends on baseAtom, write function reads self & another atom
export const writableA: any = atom(
    (get) => get(baseAtom),
    (get, set, delta: number) => {
        set(writableB, get(writableA) + get(writableB) + delta)
    },
)
export const writableB: any = atom(
    (get) => get(writableA) * 2,
    (get, set, next: number) => {
        set(baseAtom, get(writableB) + next)
    },
)

// Write-only atom (1st arg null)
export const actionAtom = atom(null, (get, set) => {
    set(baseAtom, get(sumAtom))
})

// Shadowed local \`get\`
export const shadowedAtom = atom((get) => {
    const inner = (get: (x: any) => number) => get(shadowedAtom)
    return get(baseAtom) + inner(() => 0)
})
`,
            })

            expect(res.renderBugs.filter(b => b.kind === 'atom-derived-cycle')).toHaveLength(0)
        })
    })

    describe('atom-family-unbounded', () => {
        it('flags Jotai atomFamily without .setShouldRemove() or .remove()', () => {
            const res = run({
                'src/families.ts': `
import { atom } from 'jotai'
import { atomFamily } from 'jotai/utils'

export const unboundedFamily = atomFamily((id: string) => atom({ id }))
`,
            })

            const hits = res.perfBugs.filter(b => b.kind === 'atom-family-unbounded')
            expect(hits).toHaveLength(1)
            expect(hits[0]).toMatchObject({
                kind: 'atom-family-unbounded',
                file: 'src/families.ts',
                symbol: 'unboundedFamily',
                line: 5,
            })
            expect(hits[0].fix).toContain('setShouldRemove')
            expect(hits[0].fix).toContain('remove')
        })

        it('abstains when .setShouldRemove() or .remove() is called in same file or cross-file importer without jotai import', () => {
            const res = run({
                'src/families.ts': `
import { atom } from 'jotai'
import { atomFamily } from 'jotai/utils'

export const ttlFamily = atomFamily((id: string) => atom(id))
ttlFamily.setShouldRemove((createdAt) => Date.now() - createdAt > 60_000)

export const crossRemovedFamily = atomFamily((id: string) => atom(id))
export const nsRemovedFamily = atomFamily((id: string) => atom(id))
`,
                // Notice: this file does NOT import jotai at all!
                'src/cleanup.ts': `
import { crossRemovedFamily } from './families'
import * as fams from './families'

export function evict(id: string) {
    crossRemovedFamily.remove(id)
    fams.nsRemovedFamily.setShouldRemove(() => true)
}
`,
            })

            expect(res.perfBugs.filter(b => b.kind === 'atom-family-unbounded')).toHaveLength(0)
        })
    })
})

// ============================================================================
// 2. Recoil
// ============================================================================

describe('ecosystemAtoms — Recoil', () => {
    it('detects duplicate literal keys across files and across atom/selector/atomFamily/selectorFamily', () => {
        const res = run({
            'src/a.ts': `
import { atom, atomFamily } from 'recoil'
export const userState = atom({ key: 'user', default: null })
export const itemFamily = atomFamily({ key: \`itemKey\`, default: 0 })
`,
            'src/b.ts': `
import { selector, selectorFamily } from 'recoil'
export const userSelector = selector({ key: 'user', get: () => null })
export const itemSelFamily = selectorFamily({ key: 'itemKey', get: () => () => 0 })
`,
            'src/c.ts': `
import { atom } from 'recoil'
export const uniqueState = atom({ key: 'unique', default: 1 })
// archray-ok: intentional override in legacy wrapper
export const suppressedDup = atom({ key: 'user', default: null })
export function makeDynamic(suffix: string) {
    return atom({ key: \`dyn_\${suffix}\`, default: 0 })
}
`,
        })

        const dups = res.renderBugs.filter(b => b.kind === 'recoil-duplicate-key')
        expect(dups).toHaveLength(2)
        expect(dups.map(d => d.symbol).sort()).toEqual(['itemKey', 'user'])
        expect(dups[0].file).toBe('src/b.ts')
        expect(dups[0].detail).toContain('src/a.ts')
        // Recoil atomFamily must NOT trigger Jotai's atom-family-unbounded!
        expect(res.perfBugs.filter(b => b.kind === 'atom-family-unbounded')).toHaveLength(0)
    })

    it('detects recoil-write-only-state and abstains when value is read or useSetRecoilState is used', () => {
        const res = run({
            'src/RecoilHooks.tsx': `
import { atom, useRecoilState, useSetRecoilState } from 'recoil'
const countState = atom({ key: 'count', default: 0 })
const nameState = atom({ key: 'name', default: '' })

export function Editor() {
    const [, setCount] = useRecoilState(countState)
    const [_unused, setName] = useRecoilState(nameState)
    const [val, setVal] = useRecoilState(countState)
    const setOnly = useSetRecoilState(nameState)
    return (
        <button onClick={() => { setCount(1); setName('a'); setVal(val + 1); setOnly('b') }}>
            {val}
        </button>
    )
}
`,
        })

        const leaks = res.memoLeaks.filter(m => m.kind === 'recoil-write-only-state')
        expect(leaks).toHaveLength(2)
        expect(leaks.map(l => l.symbol)).toEqual(['countState', 'nameState'])
        expect(leaks[0].fix).toContain('useSetRecoilState(countState)')
    })

    it('applies atom-in-render to Recoil atom/selector/atomFamily/selectorFamily inside render body', () => {
        const res = run({
            'src/RecoilRender.tsx': `
import { useMemo, useRef } from 'react'
import { atom, selector, atomFamily, selectorFamily, useRecoilValue } from 'recoil'

export function BadRecoilComp() {
    const a = atom({ key: 'inlineA', default: 0 })
    const s = selector({ key: 'inlineS', get: () => 1 })
    const af = atomFamily({ key: 'inlineAF', default: 0 })
    const sf = selectorFamily({ key: 'inlineSF', get: () => () => 0 })
    // Safe: memoized / ref-wrapped
    const okMemo = useMemo(() => selector({ key: 'okMemo', get: () => 2 }), [])
    const okRef = useRef(atom({ key: 'okRef', default: 3 }))
    return <div>{useRecoilValue(a)}{useRecoilValue(s)}{String(af)}{String(sf)}{useRecoilValue(okMemo)}{useRecoilValue(okRef.current)}</div>
}
`,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'atom-in-render')
        expect(hits.map(h => h.symbol)).toEqual(['atom', 'selector', 'atomFamily', 'selectorFamily'])
    })
})

// ============================================================================
// 3. Valtio
// ============================================================================

describe('ecosystemAtoms — Valtio', () => {
    describe('valtio-raw-proxy-in-render', () => {
        it('flags raw proxy reads in render/JSX (same-file, cross-file with/without valtio import, barrel, namespace)', () => {
            const res = run({
                'src/store/app.ts': `
import { proxy } from 'valtio'
export const appState = proxy({ count: 0, user: { name: 'Ada' }, items: ['a'] })
`,
                'src/store/index.ts': `
export { appState } from './app'
`,
                'src/WithValtio.tsx': `
import { useSnapshot } from 'valtio'
import { appState } from './store/app'

export function BadMixed() {
    const snap = useSnapshot(appState)
    const rawName = appState.user.name
    return <div>{snap.count} / {appState.count} / {rawName}</div>
}
`,
                // Notice: NO valtio import in this component at all!
                'src/ForgotSnapshot.tsx': `
import { appState } from './store'
import * as storeNs from './store/app'

export function NoSnapshotComp() {
    const { count } = appState
    return <div>{count} {storeNs.appState.items.length}</div>
}
`,
            })

            const hits = res.renderBugs.filter(b => b.kind === 'valtio-raw-proxy-in-render')
            expect(hits).toHaveLength(4)
            expect(hits.filter(h => h.file === 'src/WithValtio.tsx').map(h => h.symbol)).toEqual([
                'appState.user.name',
                'appState.count',
            ])
            expect(hits.filter(h => h.file === 'src/ForgotSnapshot.tsx').map(h => h.symbol)).toEqual([
                'appState',
                'storeNs.appState.items.length',
            ])
        })

        it('flags prop-passed proxies discovered via useSnapshot(prop) and respects local shadowing', () => {
            const res = run({
                'src/store.ts': `
import { proxy } from 'valtio/vanilla'
export const state = proxy({ count: 0 })
`,
                'src/PropAndShadow.tsx': `
import { useSnapshot } from 'valtio/react'
import { state } from './store'

export function PropProxy({ store }: { store: { count: number } }) {
    const snap = useSnapshot(store)
    return <div>{snap.count} vs {store.count}</div>
}

export function ShadowedByProp({ state }: { state: { count: number } }) {
    return <div>{state.count}</div>
}

export function ShadowedByLocal() {
    const state = { count: 1 }
    return <div>{state.count}</div>
}
`,
            })

            const hits = res.renderBugs.filter(b => b.kind === 'valtio-raw-proxy-in-render')
            expect(hits).toHaveLength(1)
            expect(hits[0]).toMatchObject({
                component: 'PropProxy',
                symbol: 'store.count',
            })
        })

        it('abstains on event handlers, useEffect, useCallback, helpers, useSnapshot(state.sub), method refs, and prop passing', () => {
            const res = run({
                'src/store.ts': `
import { proxy } from 'valtio'
export const state = proxy({
    count: 0,
    nested: { label: 'ok' },
    inc() { state.count++ },
})
export function readOutsideComponent() {
    return state.count
}
`,
                'src/GoodValtio.tsx': `
import { useEffect, useCallback } from 'react'
import { useSnapshot, subscribe } from 'valtio'
import { state } from './store'

function Child({ store }: { store: typeof state }) {
    const snap = useSnapshot(store)
    return <span>{snap.count}</span>
}

export function GoodCounter() {
    const snap = useSnapshot(state)
    const nestedSnap = useSnapshot(state.nested)

    useEffect(() => {
        console.log(state.count)
        return subscribe(state, () => console.log(state.count))
    }, [])

    const handleReset = useCallback(() => {
        if (state.count > 0) state.count = 0
    }, [])

    return (
        <div>
            <span>{snap.count} {nestedSnap.label}</span>
            <button onClick={() => { state.count++ }}>+</button>
            <button onClick={state.inc}>inc</button>
            <button onClick={handleReset}>reset</button>
            <Child store={state} />
        </div>
    )
}
`,
            })

            expect(res.renderBugs).toHaveLength(0)
            expect(res.effectHazards).toHaveLength(0)
        })
    })

    describe('valtio-snapshot-mutation', () => {
        it('flags assignments, ++/--, delete, Object.assign, and mutating Array/Set/Map methods on snapshots', () => {
            const res = run({
                'src/SnapMut.tsx': `
import { proxy, useSnapshot } from 'valtio'

const state = proxy({
    count: 0,
    user: { name: 'a' },
    items: [1, 2, 3],
    tags: new Set<string>(),
    map: new Map<string, number>(),
})

export function MutatingSnap() {
    const snap = useSnapshot(state)
    const { items } = useSnapshot(state)
    const aliasTags = snap.tags

    const onClick = () => {
        snap.count = 1
        snap.count++
        snap.user.name = 'b'
        delete (snap.user as any).name
        snap.items.push(4)
        snap.items.splice(0, 1)
        snap.items.sort()
        items.pop()
        aliasTags.add('x')
        snap.map.set('k', 1)
        snap.map.delete('k')
        snap.map.clear()
        Object.assign(snap.user, { name: 'c' })
    }

    return <button onClick={onClick}>{snap.count}</button>
}
`,
            })

            const hits = res.renderBugs.filter(b => b.kind === 'valtio-snapshot-mutation')
            expect(hits).toHaveLength(13)
            expect(hits[0].fix).toBe('Mutate the source Valtio proxy directly instead of the frozen snapshot returned by useSnapshot().')
        })

        it('abstains on mutating copies ([...snap.items].sort(), slice().reverse()), source proxy mutations, and primitive locals', () => {
            const res = run({
                'src/SnapSafe.tsx': `
import { proxy, useSnapshot } from 'valtio'

const state = proxy({ count: 0, items: [3, 1, 2] })

export function SafeSnap() {
    const snap = useSnapshot(state)
    const sortedA = [...snap.items].sort()
    const sortedB = snap.items.slice().reverse()
    let localCopy = snap.count
    localCopy = 99
    localCopy++

    const helper = (snap: { count: number }) => {
        snap.count = 5 // shadowed parameter, not Valtio snapshot
    }

    return (
        <button onClick={() => { state.count++; state.items.push(4); helper({ count: 0 }) }}>
            {sortedA.length}{sortedB.length}{localCopy}
        </button>
    )
}
`,
            })

            expect(res.renderBugs).toHaveLength(0)
        })
    })

    describe('valtio-subscribe-no-cleanup', () => {
        it('flags subscribe and subscribeKey inside useEffect/useLayoutEffect without returning cleanup', () => {
            const res = run({
                'src/SubLeak.tsx': `
import React, { useEffect, useLayoutEffect } from 'react'
import { proxy, subscribe } from 'valtio'
import { subscribeKey } from 'valtio/utils'

const state = proxy({ count: 0 })

export function LeakyListener() {
    useEffect(() => {
        subscribe(state, () => console.log(state.count))
    }, [])

    useLayoutEffect(() => {
        subscribeKey(state, 'count', (v) => console.log(v))
    }, [])

    React.useEffect(() => {
        const unsub = subscribe(state, () => {})
        // Forgot to call unsub in cleanup!
        return () => { console.log('done') }
    }, [])

    return <div />
}
`,
            })

            const hits = res.effectHazards.filter(e => e.kind === 'valtio-subscribe-no-cleanup')
            expect(hits).toHaveLength(3)
            expect(hits.map(h => h.symbol)).toEqual(['subscribe', 'subscribeKey', 'subscribe'])
        })

        it('abstains when unsubscribe is returned directly or invoked in cleanup (including array of unsubs)', () => {
            const res = run({
                'src/SubSafe.tsx': `
import { useEffect, useLayoutEffect } from 'react'
import { proxy, subscribe } from 'valtio'
import { subscribeKey } from 'valtio/utils'

const state = proxy({ count: 0, name: '' })

export function CleanListener({ active }: { active: boolean }) {
    useEffect(() => subscribe(state, () => {}), [])

    useEffect(() => {
        return subscribeKey(state, 'count', () => {})
    }, [])

    useLayoutEffect(() => {
        const unsub = subscribe(state, () => {})
        return () => { unsub() }
    }, [])

    useEffect(() => {
        let unsub: (() => void) | undefined
        if (active) {
            unsub = subscribe(state, () => {})
        }
        return () => unsub?.()
    }, [active])

    useEffect(() => {
        const unsubs = [
            subscribe(state, () => {}),
            subscribeKey(state, 'name', () => {}),
        ]
        return () => unsubs.forEach(u => u())
    }, [])

    useEffect(() => {
        const cleanups: Array<() => void> = []
        cleanups.push(subscribe(state, () => {}))
        return () => { cleanups.forEach(fn => fn()) }
    }, [])

    return <div />
}
`,
            })

            expect(res.effectHazards).toHaveLength(0)
        })
    })
})

// ============================================================================
// 4. Suppressions, Test Skipping, and Import Gating Performance
// ============================================================================

describe('ecosystemAtoms — Suppressions, Test Skipping & Fast-Path Gating', () => {
    it('honors inline and preceding comment-only // archray-ok: suppressions without bleeding to next line', () => {
        const res = run({
            'src/Suppressed.tsx': `
import { useEffect } from 'react'
import { atom, useAtom } from 'jotai'
import { atomFamily } from 'jotai/utils'
import { proxy, useSnapshot, subscribe } from 'valtio'

const xAtom = atom(0)
const yAtom = atom(0)
const state = proxy({ count: 0 })

// archray-ok: intentionally unbounded lookup cache
export const okFamily = atomFamily((id: string) => atom(id))

// archray-ok: intentional self-ref in demo
export const okCycle: any = atom((get) => get(okCycle))

export function SuppressedComp() {
    // archray-ok: controlled reset
    const a = atom(0)
    const b = atom(1) // archray-ok: inline suppression on b only
    const c = atom(2) // NOT suppressed — previous line was NOT comment-only!

    const [, setX] = useAtom(xAtom) // archray-ok: legacy wrapper
    const [, setY] = useAtom(yAtom)

    const snap = useSnapshot(state)

    useEffect(() => {
        // archray-ok: app-lifetime listener
        subscribe(state, () => {})
    }, [])

    const onClick = () => {
        // archray-ok: mocked in harness
        snap.count = 1
        setX(1)
        setY(2)
    }

    return <div onClick={onClick}>{String(a)}{String(b)}{String(c)}{/* archray-ok: snapshot bypass */}{state.count}</div>
}
`,
        })

        // Only `c = atom(2)` and `useAtom(yAtom)` should be flagged!
        expect(res.renderBugs.map(b => `${b.kind}:${b.line}`)).toEqual(['atom-in-render:21'])
        expect(res.memoLeaks.map(m => `${m.kind}:${m.symbol}`)).toEqual(['atom-write-only-use-atom:yAtom'])
        expect(res.effectHazards).toHaveLength(0)
        expect(res.perfBugs).toHaveLength(0)
    })

    it('skips *.test.*, *.spec.*, __tests__/, and .d.ts files', () => {
        const res = run({
            'src/foo.test.tsx': `
import { atom, useAtom } from 'jotai'
export function TestComp() {
    const a = atom(0)
    const [, setA] = useAtom(a)
    return <button onClick={() => setA(1)} />
}
`,
            'src/bar.spec.ts': `
import { atom } from 'recoil'
export const x = atom({ key: 'dup', default: 0 })
export const y = atom({ key: 'dup', default: 1 })
`,
            'src/__tests__/baz.tsx': `
import { proxy, useSnapshot } from 'valtio'
const s = proxy({ n: 0 })
export function TestValtio() {
    const snap = useSnapshot(s)
    snap.n = 1
    return <div>{s.n}</div>
}
`,
        })

        expect(res.renderBugs).toHaveLength(0)
        expect(res.memoLeaks).toHaveLength(0)
        expect(res.effectHazards).toHaveLength(0)
        expect(res.perfBugs).toHaveLength(0)
    })

    it('fast-path skips repositories with zero jotai/recoil/valtio mentions without parsing any AST', () => {
        let statsAfter = { size: -1, misses: -1 }
        const res = withAstPool(() => {
            const r = analyzeAtomEcosystem(new Map([
                ['src/App.tsx', 'import React from "react"\nexport function App() { return <div>Hello</div> }'],
                ['src/utils.ts', 'export const add = (a: number, b: number) => a + b'],
            ]))
            const st = getAstPoolStats()
            statsAfter = { size: st.size, misses: st.misses }
            return r
        })

        expect(res.renderBugs).toHaveLength(0)
        expect(res.memoLeaks).toHaveLength(0)
        expect(res.effectHazards).toHaveLength(0)
        expect(res.perfBugs).toHaveLength(0)
        expect(statsAfter.size).toBe(0)
        expect(statsAfter.misses).toBe(0)
    })
})
