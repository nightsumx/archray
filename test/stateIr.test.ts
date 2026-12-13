import { describe, expect, it } from 'vitest'
import { getAstPoolStats, withAstPool } from '../src/astPool'
import {
    analyzeStateIr,
    getFileStateSurface,
    getSymbolStateSurface,
} from '../src/stateIr'

function files(map: Record<string, string>): Map<string, string> {
    return new Map(Object.entries(map))
}

describe('Unified State IR (src/stateIr.ts)', () => {
    // ── 1. Fast Gate, AST Pool Reuse & Zero-FP Hygiene ───────────────────────

    describe('Fast gate, AST pool, test/type filtering & shadowing', () => {
        it('skips parsing completely (~0 AST parses) on plain TS repos with no state libraries', () => {
            const src = files({
                'src/math.ts': 'export const add = (a: number, b: number) => a + b\n',
                'src/user.ts': 'export interface User { id: string; name: string }\nexport function greet(u: User) { return u.name }\n',
                'src/App.tsx': 'import { useState, useEffect } from "react"\nexport function App() { const [x, setX] = useState(0); useEffect(() => { setX(1) }, []); return <div>{x}</div> }\n',
            })

            const report = withAstPool(() => {
                const res = analyzeStateIr(src)
                const stats = getAstPoolStats()
                expect(stats.misses).toBe(0)
                expect(stats.hits).toBe(0)
                expect(stats.size).toBe(0)
                return res
            })

            expect(report.entities).toEqual([])
            expect(report.reads).toEqual([])
            expect(report.writes).toEqual([])
            expect(report.derivedEdges).toEqual([])
            expect(report.librariesDetected).toEqual([])
            expect(report.crossLibraryCycles).toEqual([])
            expect(report.scatteredWriters).toEqual([])
            expect(report.writeOnlyEntities).toEqual([])
            expect(report.readOnlyEntities).toEqual([])
        })

        it('ignores type-only imports, test files, mocks, and .d.ts files', () => {
            const report = analyzeStateIr(files({
                'src/types.ts': `
                    import type { Atom } from 'jotai'
                    import { type StoreApi } from 'zustand'
                    export type MyAtom = Atom<number>
                    export type MyStore = StoreApi<{ x: number }>
                `,
                'src/ambient.d.ts': `
                    import { atom } from 'jotai'
                    export declare const fakeAtom: ReturnType<typeof atom<number>>
                `,
                'src/atoms.test.ts': `
                    import { atom } from 'jotai'
                    export const testAtom = atom(0)
                `,
                'src/__tests__/store.spec.tsx': `
                    import { create } from 'zustand'
                    export const useTestStore = create(() => ({ x: 1 }))
                `,
                'src/__mocks__/recoil.ts': `
                    import { atom } from 'recoil'
                    export const mockAtom = atom({ key: 'mock', default: 0 })
                `,
            }))

            expect(report.entities).toEqual([])
            expect(report.librariesDetected).toEqual([])
        })

        it('does not produce false positives when local variables shadow imported atoms or library helpers', () => {
            const report = analyzeStateIr(files({
                'src/atoms.ts': `
                    import { atom } from 'jotai'
                    export const countAtom = atom(0)
                `,
                'src/Shadowed.tsx': `
                    import { useAtomValue, useSetAtom } from 'jotai'
                    import { countAtom } from './atoms'

                    export function ShadowedParam(countAtom: number) {
                        const local = countAtom + 1
                        return <div>{local}</div>
                    }

                    export function ShadowedHook() {
                        const useAtomValue = (x: unknown) => x
                        const v = useAtomValue(countAtom)
                        const useSetAtom = (_x: unknown) => () => {}
                        const s = useSetAtom(countAtom)
                        s()
                        return <div>{String(v)}</div>
                    }
                `,
            }))

            expect(report.entities).toHaveLength(1)
            expect(report.reads).toHaveLength(0)
            expect(report.writes).toHaveLength(0)
        })

        it('reuses getParsedSourceFile from astPool and returns a JSON-serializable report', () => {
            const src = files({
                'src/atoms.ts': `import { atom } from 'jotai'\nexport const countAtom = atom(0)\n`,
                'src/View.tsx': `import { useAtomValue } from 'jotai'\nimport { countAtom } from './atoms'\nexport function View() { return <span>{useAtomValue(countAtom)}</span> }\n`,
            })

            const report = withAstPool(() => {
                analyzeStateIr(src)
                const r2 = analyzeStateIr(src)
                const stats = getAstPoolStats()
                expect(stats.misses).toBe(2)
                expect(stats.hits).toBeGreaterThanOrEqual(2)
                return r2
            })

            const roundTripped = JSON.parse(JSON.stringify(report))
            expect(roundTripped).toEqual(report)
        })
    })

    // ── 2. Jotai Adapter ─────────────────────────────────────────────────────

    describe('Jotai adapter', () => {
        it('tracks primitive, storage, family, derived atoms, cross-file re-exports, reads, writes, and store API', () => {
            const report = analyzeStateIr(files({
                'src/atoms/base.ts': `
                    import { atom, createStore } from 'jotai'
                    import { atomWithStorage, selectAtom, atomFamily } from 'jotai/utils'

                    export const priceAtom = atom(100)
                    export const qtyAtom = atomWithStorage('qty', 1)
                    export const totalAtom = atom((get) => get(priceAtom) * get(qtyAtom))
                    export const selectedPriceAtom = selectAtom(priceAtom, (p) => p)
                    export const itemFamily = atomFamily((id: string) => atom(id))
                    export const appStore = createStore()
                `,
                'src/atoms/index.ts': `
                    export { priceAtom, totalAtom, itemFamily, appStore } from './base'
                    export * from './base'
                `,
                'src/Cart.tsx': `
                    import { useAtom, useAtomValue, useSetAtom } from 'jotai'
                    import { priceAtom, qtyAtom, totalAtom, itemFamily, appStore } from '@/atoms'

                    export function Cart() {
                        const [price, setPrice] = useAtom(priceAtom)
                        const total = useAtomValue(totalAtom)
                        const setQty = useSetAtom(qtyAtom)
                        const item = useAtomValue(itemFamily('sku-1'))

                        const onBump = () => {
                            setPrice((p) => p + 10)
                            setQty(2)
                        }

                        return <button onClick={onBump}>{price}-{total}-{item}</button>
                    }

                    export function imperativeSync() {
                        const cur = appStore.get(priceAtom)
                        appStore.set(priceAtom, cur + 1)
                    }
                `,
                'src/WriteOnlyOmit.tsx': `
                    import { useAtom } from 'jotai'
                    import { qtyAtom } from './atoms/base'

                    export function ResetQty() {
                        const [, setQty] = useAtom(qtyAtom)
                        return <button onClick={() => setQty(0)}>Reset</button>
                    }
                `,
            }))

            expect(report.librariesDetected).toEqual(['jotai'])

            const byName = new Map(report.entities.map(e => [e.name, e]))
            expect(byName.get('priceAtom')?.id).toBe('jotai:src/atoms/base.ts::priceAtom')
            expect(byName.get('priceAtom')?.isDerived).toBe(false)
            expect(byName.get('qtyAtom')?.isDerived).toBe(false)
            expect(byName.get('totalAtom')?.isDerived).toBe(true)
            expect(byName.get('selectedPriceAtom')?.isDerived).toBe(true)
            expect(byName.get('itemFamily')?.isDerived).toBe(false)

            // Derived edges: priceAtom -> totalAtom, qtyAtom -> totalAtom, priceAtom -> selectedPriceAtom
            expect(report.derivedEdges).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    fromEntityId: 'jotai:src/atoms/base.ts::priceAtom',
                    toEntityId: 'jotai:src/atoms/base.ts::totalAtom',
                    via: 'derived-atom',
                }),
                expect.objectContaining({
                    fromEntityId: 'jotai:src/atoms/base.ts::qtyAtom',
                    toEntityId: 'jotai:src/atoms/base.ts::totalAtom',
                    via: 'derived-atom',
                }),
                expect.objectContaining({
                    fromEntityId: 'jotai:src/atoms/base.ts::priceAtom',
                    toEntityId: 'jotai:src/atoms/base.ts::selectedPriceAtom',
                    via: 'derived-atom',
                }),
            ]))

            // Reads in Cart & imperativeSync
            expect(report.reads).toEqual(expect.arrayContaining([
                expect.objectContaining({ entityId: 'jotai:src/atoms/base.ts::priceAtom', file: 'src/Cart.tsx', symbol: 'Cart', kind: 'subscribe' }),
                expect.objectContaining({ entityId: 'jotai:src/atoms/base.ts::totalAtom', file: 'src/Cart.tsx', symbol: 'Cart', kind: 'subscribe' }),
                expect.objectContaining({ entityId: 'jotai:src/atoms/base.ts::itemFamily', file: 'src/Cart.tsx', symbol: 'Cart', kind: 'subscribe' }),
                expect.objectContaining({ entityId: 'jotai:src/atoms/base.ts::priceAtom', file: 'src/Cart.tsx', symbol: 'imperativeSync', kind: 'read' }),
            ]))

            // WriteOnlyOmit uses `const [, setQty] = useAtom(qtyAtom)` -> no read site on qtyAtom in WriteOnlyOmit!
            expect(report.reads.filter(r => r.file === 'src/WriteOnlyOmit.tsx')).toHaveLength(0)

            // Writes
            expect(report.writes).toEqual(expect.arrayContaining([
                expect.objectContaining({ entityId: 'jotai:src/atoms/base.ts::priceAtom', file: 'src/Cart.tsx', symbol: 'Cart', kind: 'setter' }),
                expect.objectContaining({ entityId: 'jotai:src/atoms/base.ts::qtyAtom', file: 'src/Cart.tsx', symbol: 'Cart', kind: 'setter' }),
                expect.objectContaining({ entityId: 'jotai:src/atoms/base.ts::priceAtom', file: 'src/Cart.tsx', symbol: 'imperativeSync', kind: 'setter' }),
                expect.objectContaining({ entityId: 'jotai:src/atoms/base.ts::qtyAtom', file: 'src/WriteOnlyOmit.tsx', symbol: 'ResetQty', kind: 'setter' }),
            ]))
        })
    })

    // ── 3. Recoil Adapter ────────────────────────────────────────────────────

    describe('Recoil adapter', () => {
        it('tracks atoms, selectors, selectorFamily, cross-file reads/writes, and recoil-selector derived edges', () => {
            const report = analyzeStateIr(files({
                'src/recoilState.ts': `
                    import { atom, selector, selectorFamily } from 'recoil'

                    export const cartItemsState = atom({ key: 'cartItems', default: [] as number[] })
                    export const cartCountSelector = selector({
                        key: 'cartCount',
                        get: ({ get }) => get(cartItemsState).length,
                    })
                    export const cartScaledSelector = selectorFamily({
                        key: 'cartScaled',
                        get: (factor: number) => ({ get }) => get(cartCountSelector) * factor,
                    })
                `,
                'src/CartPanel.tsx': `
                    import { useRecoilState, useRecoilValue, useResetRecoilState } from 'recoil'
                    import { cartItemsState, cartCountSelector, cartScaledSelector } from './recoilState'

                    export function CartPanel() {
                        const [items, setItems] = useRecoilState(cartItemsState)
                        const count = useRecoilValue(cartCountSelector)
                        const scaled = useRecoilValue(cartScaledSelector(2))
                        const reset = useResetRecoilState(cartItemsState)

                        return (
                            <div>
                                <span>{items.length} / {count} / {scaled}</span>
                                <button onClick={() => setItems([...items, 1])}>Add</button>
                                <button onClick={() => reset()}>Clear</button>
                            </div>
                        )
                    }
                `,
            }))

            expect(report.librariesDetected).toEqual(['recoil'])
            expect(report.entities.map(e => [e.id, e.isDerived])).toEqual([
                ['recoil:src/recoilState.ts::cartItemsState', false],
                ['recoil:src/recoilState.ts::cartCountSelector', true],
                ['recoil:src/recoilState.ts::cartScaledSelector', true],
            ])

            expect(report.derivedEdges).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    fromEntityId: 'recoil:src/recoilState.ts::cartItemsState',
                    toEntityId: 'recoil:src/recoilState.ts::cartCountSelector',
                    via: 'recoil-selector',
                }),
                expect.objectContaining({
                    fromEntityId: 'recoil:src/recoilState.ts::cartCountSelector',
                    toEntityId: 'recoil:src/recoilState.ts::cartScaledSelector',
                    via: 'recoil-selector',
                }),
            ]))

            const panelWrites = report.writes.filter(w => w.file === 'src/CartPanel.tsx')
            expect(panelWrites).toHaveLength(2)
            expect(panelWrites.every(w => w.entityId === 'recoil:src/recoilState.ts::cartItemsState')).toBe(true)
        })
    })

    // ── 4. Valtio Adapter ────────────────────────────────────────────────────

    describe('Valtio adapter', () => {
        it('tracks proxy, derive, useSnapshot fields, and direct mutations without false reads on LHS assignment', () => {
            const report = analyzeStateIr(files({
                'src/state.ts': `
                    import { proxy } from 'valtio'
                    import { derive } from 'valtio/utils'

                    export const appState = proxy({ count: 0, items: [] as string[] })
                    export const derivedState = derive({
                        doubled: (get) => get(appState).count * 2,
                    })
                `,
                'src/Counter.tsx': `
                    import { useSnapshot } from 'valtio'
                    import { appState, derivedState } from './state'

                    export function Counter() {
                        const snap = useSnapshot(appState)
                        const { doubled } = useSnapshot(derivedState)
                        return (
                            <div>
                                <span>{snap.count} ({doubled})</span>
                                <button onClick={() => { appState.count = snap.count + 1; appState.items.push('a') }}>+</button>
                            </div>
                        )
                    }
                `,
                'src/OnlyWriter.ts': `
                    import { appState } from './state'
                    export function resetState() {
                        appState.count = 0
                    }
                `,
            }))

            expect(report.librariesDetected).toEqual(['valtio'])
            expect(report.entities.map(e => [e.id, e.isDerived])).toEqual([
                ['valtio:src/state.ts::appState', false],
                ['valtio:src/state.ts::derivedState', true],
            ])

            expect(report.derivedEdges).toEqual([
                expect.objectContaining({
                    fromEntityId: 'valtio:src/state.ts::appState',
                    toEntityId: 'valtio:src/state.ts::derivedState',
                    via: 'derived-atom',
                }),
            ])

            const counterAppRead = report.reads.find(
                r => r.file === 'src/Counter.tsx' && r.entityId === 'valtio:src/state.ts::appState',
            )
            expect(counterAppRead?.kind).toBe('subscribe')
            expect(counterAppRead?.fields).toEqual(['count'])

            const counterDerivedRead = report.reads.find(
                r => r.file === 'src/Counter.tsx' && r.entityId === 'valtio:src/state.ts::derivedState',
            )
            expect(counterDerivedRead?.fields).toEqual(['doubled'])

            // Pure LHS assignment in OnlyWriter.ts must NOT emit a read site!
            expect(report.reads.filter(r => r.file === 'src/OnlyWriter.ts')).toHaveLength(0)
            expect(report.writes.filter(w => w.file === 'src/OnlyWriter.ts')).toEqual([
                expect.objectContaining({
                    entityId: 'valtio:src/state.ts::appState',
                    symbol: 'resetState',
                    kind: 'mutation',
                }),
            ])
        })
    })

    // ── 5. MobX Adapter ──────────────────────────────────────────────────────

    describe('MobX adapter', () => {
        it('tracks MobX classes, singletons, observer reads, batched vs unbatched writes, and computed cross-store edges', () => {
            const report = analyzeStateIr(files({
                'src/pricingStore.ts': `
                    import { makeAutoObservable } from 'mobx'

                    export class PricingStore {
                        taxRate = 0.1
                        constructor() {
                            makeAutoObservable(this)
                        }
                        setTaxRate(r: number) {
                            this.taxRate = r
                        }
                    }

                    export const pricingStore = new PricingStore()
                `,
                'src/cartStore.ts': `
                    import { makeAutoObservable } from 'mobx'
                    import { pricingStore } from './pricingStore'

                    export class CartStore {
                        items: number[] = []
                        constructor() {
                            makeAutoObservable(this)
                        }
                        addItem(price: number) {
                            this.items.push(price)
                        }
                        get totalWithTax() {
                            return this.items.reduce((a, b) => a + b, 0) * (1 + pricingStore.taxRate)
                        }
                    }

                    export const cartStore = new CartStore()
                `,
                'src/CartView.tsx': `
                    import { runInAction } from 'mobx'
                    import { observer } from 'mobx-react-lite'
                    import { cartStore } from './cartStore'

                    export const CartView = observer(() => {
                        const onAdd = () => cartStore.addItem(10)
                        const onBatched = () => runInAction(() => { cartStore.items = [] })
                        const onUnbatched = () => { cartStore.items.push(5) }
                        return <div onClick={onAdd} onDoubleClick={onBatched} onMouseUp={onUnbatched}>{cartStore.totalWithTax}</div>
                    })
                `,
            }))

            expect(report.librariesDetected).toEqual(['mobx'])
            expect(report.entities.map(e => e.id)).toEqual([
                'mobx:src/cartStore.ts::CartStore',
                'mobx:src/pricingStore.ts::PricingStore',
            ])

            // Computed cross-store edge: PricingStore -> CartStore
            expect(report.derivedEdges).toEqual([
                expect.objectContaining({
                    fromEntityId: 'mobx:src/pricingStore.ts::PricingStore',
                    toEntityId: 'mobx:src/cartStore.ts::CartStore',
                    via: 'mobx-computed',
                }),
            ])

            // Observer read
            const viewRead = report.reads.find(r => r.file === 'src/CartView.tsx')
            expect(viewRead).toMatchObject({
                entityId: 'mobx:src/cartStore.ts::CartStore',
                symbol: 'CartView',
                kind: 'subscribe',
                fields: ['totalWithTax'],
            })

            // Writes: action call (batched), runInAction (batched), unbatched push (batched: false)
            const viewWrites = report.writes.filter(w => w.file === 'src/CartView.tsx')
            expect(viewWrites).toEqual(expect.arrayContaining([
                expect.objectContaining({ kind: 'action', batched: true }),
                expect.objectContaining({ kind: 'mutation', batched: false }),
            ]))
            expect(viewWrites.filter(w => w.batched === true).length).toBe(2)
            expect(viewWrites.filter(w => w.batched === false).length).toBe(1)
        })
    })

    // ── 6. Redux / RTK Adapter ───────────────────────────────────────────────

    describe('Redux / RTK adapter', () => {
        it('tracks createSlice, exported actions, useSelector, dispatch, and createSelector reselect edges', () => {
            const report = analyzeStateIr(files({
                'src/cartSlice.ts': `
                    import { createSlice, createSelector } from '@reduxjs/toolkit'

                    const cartSlice = createSlice({
                        name: 'cart',
                        initialState: { items: [] as number[], discount: 0 },
                        reducers: {
                            addItem(state, action: { payload: number }) {
                                state.items.push(action.payload)
                            },
                        },
                    })

                    export const { addItem } = cartSlice.actions
                    export const selectCartItems = (state: { cart: { items: number[] } }) => state.cart.items
                    export const selectCartTotal = createSelector(
                        [selectCartItems, (state: { cart: { discount: number } }) => state.cart.discount],
                        (items, discount) => items.reduce((a, b) => a + b, 0) - discount,
                    )
                    export default cartSlice.reducer
                `,
                'src/Checkout.tsx': `
                    import { useSelector, useDispatch } from 'react-redux'
                    import { addItem, selectCartTotal } from './cartSlice'

                    export function Checkout() {
                        const items = useSelector((s: any) => s.cart.items)
                        const total = useSelector(selectCartTotal)
                        const dispatch = useDispatch()
                        return (
                            <button onClick={() => dispatch(addItem(42))}>
                                {items.length}: {total}
                            </button>
                        )
                    }
                `,
            }))

            expect(report.librariesDetected).toEqual(['redux'])
            expect(report.entities.map(e => [e.id, e.name, e.isDerived])).toEqual([
                ['redux:src/cartSlice.ts::cart', 'cart', false],
                ['redux:src/cartSlice.ts::selectCartTotal', 'selectCartTotal', true],
            ])

            expect(report.derivedEdges).toEqual([
                expect.objectContaining({
                    fromEntityId: 'redux:src/cartSlice.ts::cart',
                    toEntityId: 'redux:src/cartSlice.ts::selectCartTotal',
                    via: 'reselect',
                }),
            ])

            expect(report.reads).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    entityId: 'redux:src/cartSlice.ts::cart',
                    file: 'src/Checkout.tsx',
                    symbol: 'Checkout',
                    kind: 'selector',
                    fields: ['items'],
                }),
                expect.objectContaining({
                    entityId: 'redux:src/cartSlice.ts::selectCartTotal',
                    file: 'src/Checkout.tsx',
                    symbol: 'Checkout',
                    kind: 'selector',
                }),
            ]))

            expect(report.writes).toEqual([
                expect.objectContaining({
                    entityId: 'redux:src/cartSlice.ts::cart',
                    file: 'src/Checkout.tsx',
                    symbol: 'Checkout',
                    kind: 'dispatch',
                    batched: true,
                }),
            ])
        })
    })

    // ── 7. Zustand & plainStore Adapter ──────────────────────────────────────

    describe('Zustand & plainStore adapter', () => {
        it('tracks curried create, middleware, selector fields, wide subscriptions, setState, actions, and plainStore', () => {
            const report = analyzeStateIr(files({
                'src/useCart.ts': `
                    import { create } from 'zustand'
                    import { devtools, persist } from 'zustand/middleware'

                    interface CartState {
                        items: string[]
                        addItem: (item: string) => void
                    }

                    export const useCart = create<CartState>()(
                        devtools(
                            persist(
                                (set) => ({
                                    items: [],
                                    addItem: (item) => set((s) => ({ items: [...s.items, item] })),
                                }),
                                { name: 'cart' },
                            ),
                        ),
                    )
                `,
                'src/plain.ts': `
                    declare function plainStore<T>(init: T): T & { getState(): T; setState(p: Partial<T>): void }
                    export const uiStore = plainStore({ open: false })
                `,
                'src/CartBar.tsx': `
                    import { useCart } from './useCart'
                    import { uiStore } from './plain'

                    export function CartBar() {
                        const items = useCart((s) => s.items)
                        const addItem = useCart((s) => s.addItem)
                        const full = useCart()
                        const open = uiStore.getState().open

                        return (
                            <button onClick={() => {
                                addItem('book')
                                useCart.setState({ items: [] })
                                uiStore.setState({ open: !open })
                            }}>
                                {items.length} / {full.items.length}
                            </button>
                        )
                    }
                `,
            }))

            expect(report.librariesDetected).toEqual(['zustand'])
            expect(report.entities.map(e => e.id)).toEqual([
                'zustand:src/plain.ts::uiStore',
                'zustand:src/useCart.ts::useCart',
            ])

            const cartReads = report.reads.filter(r => r.entityId === 'zustand:src/useCart.ts::useCart')
            expect(cartReads).toEqual(expect.arrayContaining([
                expect.objectContaining({ kind: 'selector', fields: ['items'], isWide: false }),
                expect.objectContaining({ kind: 'subscribe', isWide: true }),
            ]))
            // Selecting `addItem` action must NOT be counted as a read!
            expect(cartReads).toHaveLength(2)

            const uiRead = report.reads.find(r => r.entityId === 'zustand:src/plain.ts::uiStore')
            expect(uiRead).toMatchObject({ kind: 'read', fields: ['open'], isWide: false })

            expect(report.writes).toEqual(expect.arrayContaining([
                expect.objectContaining({ entityId: 'zustand:src/useCart.ts::useCart', kind: 'action', batched: true }),
                expect.objectContaining({ entityId: 'zustand:src/useCart.ts::useCart', kind: 'setter', batched: true }),
                expect.objectContaining({ entityId: 'zustand:src/plain.ts::uiStore', kind: 'setter', batched: true }),
            ]))
        })
    })

    // ── 8. TanStack Query & SWR Adapters ─────────────────────────────────────

    describe('TanStack Query & SWR adapters', () => {
        it('tracks static query/SWR keys as server state, ignores dynamic keys, and captures invalidations/mutations', () => {
            const report = analyzeStateIr(files({
                'src/Users.tsx': `
                    import { useQuery, useQueryClient } from '@tanstack/react-query'
                    import useSWR, { mutate } from 'swr'

                    export function Users({ id, dynamicKey }: { id: string; dynamicKey: string }) {
                        const qc = useQueryClient()
                        const { data: users } = useQuery({ queryKey: ['users', id], queryFn: () => fetch('/users') })
                        const { data: ignored } = useQuery({ queryKey: [dynamicKey], queryFn: () => fetch('/dyn') })
                        const { data: profile, mutate: mutateProfile } = useSWR('/api/profile', (u: string) => fetch(u))
                        const { data: dynSwr } = useSWR(dynamicKey, (u: string) => fetch(u))

                        const onRefresh = () => {
                            qc.invalidateQueries({ queryKey: ['users'] })
                            qc.setQueryData(['users', id], [])
                            mutateProfile()
                            mutate('/api/profile')
                        }
                        return <button onClick={onRefresh}>{String(users)}{String(ignored)}{String(profile)}{String(dynSwr)}</button>
                    }
                `,
            }))

            expect(report.librariesDetected).toEqual(['tanstack-query', 'swr'])
            expect(report.entities.map(e => [e.id, e.isServerState, e.library])).toEqual([
                ['query:users', true, 'tanstack-query'],
                ['swr:/api/profile', true, 'swr'],
            ])

            // Dynamic keys are NOT materialized
            expect(report.entities).toHaveLength(2)

            expect(report.reads).toEqual(expect.arrayContaining([
                expect.objectContaining({ entityId: 'query:users', kind: 'subscribe', symbol: 'Users' }),
                expect.objectContaining({ entityId: 'swr:/api/profile', kind: 'subscribe', symbol: 'Users' }),
            ]))

            expect(report.writes.filter(w => w.entityId === 'query:users')).toHaveLength(2)
            expect(report.writes.filter(w => w.entityId === 'swr:/api/profile')).toHaveLength(2)
            expect(report.writes.every(w => w.kind === 'invalidate')).toBe(true)
        })
    })

    // ── 9. Cross-Library Effect Bridge & Cycle Detection ─────────────────────

    describe('Cross-library effect bridge & Tarjan cycle detection', () => {
        it('detects a Jotai <-> Zustand cross-library useEffect feedback cycle', () => {
            const report = analyzeStateIr(files({
                'src/atoms.ts': `
                    import { atom } from 'jotai'
                    export const filterAtom = atom('')
                `,
                'src/store.ts': `
                    import { create } from 'zustand'
                    export const useFilterStore = create<{ query: string; setQuery: (q: string) => void }>((set) => ({
                        query: '',
                        setQuery: (q) => set({ query: q }),
                    }))
                `,
                'src/SyncA.tsx': `
                    import { useEffect } from 'react'
                    import { useAtomValue } from 'jotai'
                    import { filterAtom } from './atoms'
                    import { useFilterStore } from './store'

                    export function SyncA() {
                        const filter = useAtomValue(filterAtom)
                        const setQuery = useFilterStore((s) => s.setQuery)
                        useEffect(() => {
                            setQuery(filter)
                        }, [filter, setQuery])
                        return null
                    }
                `,
                'src/SyncB.tsx': `
                    import { useEffect } from 'react'
                    import { useSetAtom } from 'jotai'
                    import { filterAtom } from './atoms'
                    import { useFilterStore } from './store'

                    export function SyncB() {
                        const query = useFilterStore((s) => s.query)
                        const setFilter = useSetAtom(filterAtom)
                        useEffect(() => {
                            setFilter(query)
                        }, [query, setFilter])
                        return null
                    }
                `,
            }))

            expect(report.crossLibraryCycles).toHaveLength(1)
            const cycle = report.crossLibraryCycles[0]
            expect(cycle.libraries).toEqual(['jotai', 'zustand'])
            expect(cycle.entities).toEqual([
                'jotai:src/atoms.ts::filterAtom',
                'zustand:src/store.ts::useFilterStore',
            ])
            expect(cycle.files).toEqual(['src/SyncA.tsx', 'src/SyncB.tsx'])
            expect(cycle.vias).toEqual(['effect'])
            expect(cycle.file).toBe('src/SyncA.tsx')
            expect(cycle.detail).toContain('jotai')
            expect(cycle.detail).toContain('zustand')
        })

        it('detects a cross-file Recoil <-> Valtio feedback cycle', () => {
            const report = analyzeStateIr(files({
                'src/recoil.ts': `
                    import { atom } from 'recoil'
                    export const themeAtom = atom({ key: 'theme', default: 'light' })
                `,
                'src/valtio.ts': `
                    import { proxy } from 'valtio'
                    export const uiProxy = proxy({ theme: 'light' })
                `,
                'src/BridgeA.tsx': `
                    import { useEffect } from 'react'
                    import { useRecoilValue } from 'recoil'
                    import { themeAtom } from './recoil'
                    import { uiProxy } from './valtio'

                    export function BridgeA() {
                        const theme = useRecoilValue(themeAtom)
                        useEffect(() => {
                            uiProxy.theme = theme
                        }, [theme])
                        return null
                    }
                `,
                'src/BridgeB.tsx': `
                    import { useEffect } from 'react'
                    import { useSetRecoilState } from 'recoil'
                    import { useSnapshot } from 'valtio'
                    import { themeAtom } from './recoil'
                    import { uiProxy } from './valtio'

                    export function BridgeB() {
                        const snap = useSnapshot(uiProxy)
                        const setTheme = useSetRecoilState(themeAtom)
                        useEffect(() => {
                            setTheme(snap.theme)
                        }, [snap.theme, setTheme])
                        return null
                    }
                `,
            }))

            expect(report.crossLibraryCycles).toHaveLength(1)
            expect(report.crossLibraryCycles[0].libraries).toEqual(['recoil', 'valtio'])
        })

        it('does NOT flag a single-entity self-read/write as a cycle', () => {
            const report = analyzeStateIr(files({
                'src/store.ts': `
                    import { create } from 'zustand'
                    export const useApp = create<{ a: number; b: number; setB: (v: number) => void }>((set) => ({
                        a: 0,
                        b: 0,
                        setB: (v) => set({ b: v }),
                    }))
                `,
                'src/SelfSync.tsx': `
                    import { useEffect } from 'react'
                    import { useApp } from './store'

                    export function SelfSync() {
                        const a = useApp((s) => s.a)
                        const setB = useApp((s) => s.setB)
                        useEffect(() => {
                            setB(a * 2)
                        }, [a, setB])
                        return null
                    }
                `,
            }))

            expect(report.derivedEdges).toHaveLength(0)
            expect(report.crossLibraryCycles).toHaveLength(0)
        })

        it('does NOT duplicate pure intra-library Jotai derived atom cycles', () => {
            const report = analyzeStateIr(files({
                'src/atomsA.ts': `
                    import { atom } from 'jotai'
                    import { atomB } from './atomsB'
                    export const atomA: any = atom((get) => get(atomB) + 1)
                `,
                'src/atomsB.ts': `
                    import { atom } from 'jotai'
                    import { atomA } from './atomsA'
                    export const atomB: any = atom((get) => get(atomA) + 1)
                `,
            }))

            // Derived edges ARE recorded in IR, but crossLibraryCycles does NOT duplicate ecosystemAtoms.ts!
            expect(report.derivedEdges).toHaveLength(2)
            expect(report.crossLibraryCycles).toHaveLength(0)
        })

        it('respects // archray-ok: suppression on cross-library cycles (inline and preceding line)', () => {
            const base = {
                'src/atoms.ts': `import { atom } from 'jotai'\nexport const filterAtom = atom('')\n`,
                'src/store.ts': `import { create } from 'zustand'\nexport const useFilterStore = create<{ q: string; setQ: (q: string) => void }>((set) => ({ q: '', setQ: (q) => set({ q }) }))\n`,
                'src/SyncB.tsx': `
                    import { useEffect } from 'react'
                    import { useSetAtom } from 'jotai'
                    import { filterAtom } from './atoms'
                    import { useFilterStore } from './store'
                    export function SyncB() {
                        const q = useFilterStore((s) => s.q)
                        const setFilter = useSetAtom(filterAtom)
                        useEffect(() => { setFilter(q) }, [q, setFilter])
                        return null
                    }
                `,
            }

            const suppressedPreceding = analyzeStateIr(files({
                ...base,
                'src/SyncA.tsx': `
                    import { useEffect } from 'react'
                    import { useAtomValue } from 'jotai'
                    import { filterAtom } from './atoms'
                    import { useFilterStore } from './store'
                    export function SyncA() {
                        const f = useAtomValue(filterAtom)
                        const setQ = useFilterStore((s) => s.setQ)
                        // archray-ok: guarded equality break inside setter
                        useEffect(() => { setQ(f) }, [f, setQ])
                        return null
                    }
                `,
            }))
            expect(suppressedPreceding.crossLibraryCycles).toHaveLength(0)

            const suppressedInline = analyzeStateIr(files({
                ...base,
                'src/SyncA.tsx': `
                    import { useEffect } from 'react'
                    import { useAtomValue } from 'jotai'
                    import { filterAtom } from './atoms'
                    import { useFilterStore } from './store'
                    export function SyncA() {
                        const f = useAtomValue(filterAtom)
                        const setQ = useFilterStore((s) => s.setQ)
                        useEffect(() => { setQ(f) }, [f, setQ]) // archray-ok: intentional bridge
                        return null
                    }
                `,
            }))
            expect(suppressedInline.crossLibraryCycles).toHaveLength(0)
        })
    })

    // ── 10. Diagnostics: scatteredWriters, writeOnlyEntities, readOnlyEntities ──

    describe('Diagnostics (scatteredWriters, writeOnlyEntities, readOnlyEntities)', () => {
        it('flags scatteredWriters only when written from >= 5 distinct external files', () => {
            const makeWriter = (i: number) => `
                import { useSetAtom } from 'jotai'
                import { hotAtom, coolAtom } from './atoms'
                export function Writer${i}() {
                    const setHot = useSetAtom(hotAtom)
                    ${i <= 4 ? 'const setCool = useSetAtom(coolAtom)' : ''}
                    return <button onClick={() => { setHot(${i}); ${i <= 4 ? `setCool(${i})` : ''} }} />
                }
            `
            const report = analyzeStateIr(files({
                'src/atoms.ts': `
                    import { atom, createStore } from 'jotai'
                    export const hotAtom = atom(0)
                    export const coolAtom = atom(0)
                    // archray-ok: intentionally global counter
                    export const suppressedHotAtom = atom(0)
                    const s = createStore()
                    export function internalBump() { s.set(coolAtom, 1) }
                `,
                'src/Reader.tsx': `
                    import { useAtomValue } from 'jotai'
                    import { hotAtom, coolAtom, suppressedHotAtom } from './atoms'
                    export function Reader() { return <div>{useAtomValue(hotAtom)}{useAtomValue(coolAtom)}{useAtomValue(suppressedHotAtom)}</div> }
                `,
                'src/W1.tsx': makeWriter(1) + `\nimport { suppressedHotAtom } from './atoms'\nimport { useSetAtom as u } from 'jotai'\nexport function SW1() { const s = u(suppressedHotAtom); s(1); return null }`,
                'src/W2.tsx': makeWriter(2) + `\nimport { suppressedHotAtom } from './atoms'\nimport { useSetAtom as u } from 'jotai'\nexport function SW2() { const s = u(suppressedHotAtom); s(2); return null }`,
                'src/W3.tsx': makeWriter(3) + `\nimport { suppressedHotAtom } from './atoms'\nimport { useSetAtom as u } from 'jotai'\nexport function SW3() { const s = u(suppressedHotAtom); s(3); return null }`,
                'src/W4.tsx': makeWriter(4) + `\nimport { suppressedHotAtom } from './atoms'\nimport { useSetAtom as u } from 'jotai'\nexport function SW4() { const s = u(suppressedHotAtom); s(4); return null }`,
                'src/W5.tsx': makeWriter(5) + `\nimport { suppressedHotAtom } from './atoms'\nimport { useSetAtom as u } from 'jotai'\nexport function SW5() { const s = u(suppressedHotAtom); s(5); return null }`,
            }))

            expect(report.scatteredWriters).toHaveLength(1)
            expect(report.scatteredWriters[0]).toMatchObject({
                entityId: 'jotai:src/atoms.ts::hotAtom',
                name: 'hotAtom',
                externalWriterFiles: ['src/W1.tsx', 'src/W2.tsx', 'src/W3.tsx', 'src/W4.tsx', 'src/W5.tsx'],
                totalExternalWrites: 5,
            })
        })

        it('detects writeOnlyEntities and readOnlyEntities while skipping stores with internal mutators', () => {
            const report = analyzeStateIr(files({
                'src/atoms.ts': `
                    import { atom } from 'jotai'
                    export const writeOnlyAtom = atom(0)
                    export const readOnlyAtom = atom('constant')
                    export const derivedBaseAtom = atom(1)
                    export const derivedOutAtom = atom((get) => get(derivedBaseAtom) * 2)
                `,
                'src/store.ts': `
                    import { create } from 'zustand'
                    export const useCart = create<{ items: string[]; add: (x: string) => void }>((set) => ({
                        items: [],
                        add: (x) => set((s) => ({ items: [...s.items, x] })),
                    }))
                `,
                'src/Consumer.tsx': `
                    import { useAtomValue, useSetAtom } from 'jotai'
                    import { writeOnlyAtom, readOnlyAtom, derivedBaseAtom, derivedOutAtom } from './atoms'
                    import { useCart } from './store'

                    export function Consumer() {
                        const setWriteOnly = useSetAtom(writeOnlyAtom)
                        const setBase = useSetAtom(derivedBaseAtom)
                        const ro = useAtomValue(readOnlyAtom)
                        const derived = useAtomValue(derivedOutAtom)
                        const items = useCart((s) => s.items)
                        return (
                            <button onClick={() => { setWriteOnly(1); setBase(2) }}>
                                {ro}-{derived}-{items.length}
                            </button>
                        )
                    }
                `,
            }))

            // writeOnlyAtom is written and never read (and has no outgoing derived edges)
            // derivedBaseAtom IS written and never directly read, but derivedOutAtom derives from it -> NOT write-only!
            expect(report.writeOnlyEntities.map(e => e.name)).toEqual(['writeOnlyAtom'])

            // readOnlyAtom is read and never written -> flagged!
            // useCart is read and has internal mutator `add`, so it must NOT be flagged as read-only!
            expect(report.readOnlyEntities.map(e => e.name)).toEqual(['readOnlyAtom'])
        })
    })

    // ── 11. Query Helpers: getFileStateSurface & getSymbolStateSurface ────────

    describe('getFileStateSurface & getSymbolStateSurface', () => {
        it('returns accurate file-level and symbol-level state surfaces', () => {
            const report = analyzeStateIr(files({
                'src/atoms.ts': `
                    import { atom } from 'jotai'
                    export const baseAtom = atom(1)
                    export const doubledAtom = atom((get) => get(baseAtom) * 2)
                `,
                'src/Widget.tsx': `
                    import { useAtom, useAtomValue } from 'jotai'
                    import { baseAtom, doubledAtom } from './atoms'

                    export function Widget() {
                        const [base, setBase] = useAtom(baseAtom)
                        const doubled = useAtomValue(doubledAtom)
                        return <button onClick={() => setBase(base + 1)}>{doubled}</button>
                    }
                `,
            }))

            const atomsSurface = getFileStateSurface(report, './src/atoms.ts')
            expect(atomsSurface.owned.map(e => e.name)).toEqual(['baseAtom', 'doubledAtom'])
            expect(atomsSurface.reads).toHaveLength(1)
            expect(atomsSurface.reads[0].entity.name).toBe('baseAtom')

            const widgetSurface = getFileStateSurface(report, 'src/Widget.tsx')
            expect(widgetSurface.owned).toHaveLength(0)
            expect(widgetSurface.reads.map(r => r.entity.name).sort()).toEqual(['baseAtom', 'doubledAtom'])
            expect(widgetSurface.reads.find(r => r.entity.name === 'baseAtom')?.totalReaders).toBe(2) // derived + Widget
            expect(widgetSurface.writes).toHaveLength(1)
            expect(widgetSurface.writes[0].entity.name).toBe('baseAtom')
            expect(widgetSurface.writes[0].totalWriters).toBe(1)

            // Symbol surface for an entity
            const baseSym = getSymbolStateSurface(report, 'src/atoms.ts', 'baseAtom')
            expect(baseSym.entity?.id).toBe('jotai:src/atoms.ts::baseAtom')
            expect(baseSym.readers).toHaveLength(2)
            expect(baseSym.writers).toHaveLength(1)
            expect(baseSym.derivedFrom).toHaveLength(0)
            expect(baseSym.derivedTo).toHaveLength(1)
            expect(baseSym.derivedTo[0].toEntityId).toBe('jotai:src/atoms.ts::doubledAtom')

            const doubledSym = getSymbolStateSurface(report, 'src/atoms.ts', 'doubledAtom')
            expect(doubledSym.entity?.isDerived).toBe(true)
            expect(doubledSym.derivedFrom).toHaveLength(1)
            expect(doubledSym.derivedFrom[0].fromEntityId).toBe('jotai:src/atoms.ts::baseAtom')
            expect(doubledSym.derivedTo).toHaveLength(0)

            // Symbol surface for a component
            const widgetSym = getSymbolStateSurface(report, 'src/Widget.tsx', 'Widget')
            expect(widgetSym.entity).toBeUndefined()
            expect(widgetSym.readsEntities.map(r => r.entity.name).sort()).toEqual(['baseAtom', 'doubledAtom'])
            expect(widgetSym.writesEntities.map(w => w.entity.name)).toEqual(['baseAtom'])
        })
    })

    // ── 12. Advanced Cross-File & Multi-Library Scenarios ────────────────────

    describe('Advanced cross-file, re-export, alias & multi-library edge cases', () => {
        it('detects Valtio <-> TanStack Query cross-library cycle via useEffect and invalidateQueries', () => {
            const report = analyzeStateIr(files({
                'src/filter.ts': `
                    import { proxy } from 'valtio'
                    export const filterProxy = proxy({ tag: 'all', lastCount: 0 })
                `,
                'src/SyncPanel.tsx': `
                    import { useEffect } from 'react'
                    import { useSnapshot } from 'valtio'
                    import { useQuery, useQueryClient } from '@tanstack/react-query'
                    import { filterProxy } from './filter'

                    export function SyncPanel() {
                        const snap = useSnapshot(filterProxy)
                        const qc = useQueryClient()
                        const { data } = useQuery({ queryKey: ['items', snap.tag], queryFn: () => fetch('/items') })

                        useEffect(() => {
                            qc.invalidateQueries({ queryKey: ['items'] })
                        }, [snap.tag, qc])

                        useEffect(() => {
                            if (data) {
                                filterProxy.lastCount = 1
                            }
                        }, [data])

                        return null
                    }
                `,
            }))

            expect(report.crossLibraryCycles).toHaveLength(1)
            expect(report.crossLibraryCycles[0].libraries).toEqual(['tanstack-query', 'valtio'])
        })

        it('detects cross-file same-library Zustand effect cycle across 2 files but skips single-file same-library effect cycle', () => {
            const crossFile = analyzeStateIr(files({
                'src/stores.ts': `
                    import { create } from 'zustand'
                    export const useStoreA = create<{ a: number; setA: (n: number) => void }>((set) => ({ a: 0, setA: (a) => set({ a }) }))
                    export const useStoreB = create<{ b: number; setB: (n: number) => void }>((set) => ({ b: 0, setB: (b) => set({ b }) }))
                `,
                'src/BridgeA.tsx': `
                    import { useEffect } from 'react'
                    import { useStoreA, useStoreB } from './stores'
                    export function BridgeA() {
                        const a = useStoreA((s) => s.a)
                        const setB = useStoreB((s) => s.setB)
                        useEffect(() => { setB(a) }, [a, setB])
                        return null
                    }
                `,
                'src/BridgeB.tsx': `
                    import { useEffect } from 'react'
                    import { useStoreA, useStoreB } from './stores'
                    export function BridgeB() {
                        const b = useStoreB((s) => s.b)
                        const setA = useStoreA((s) => s.setA)
                        useEffect(() => { setA(b) }, [b, setA])
                        return null
                    }
                `,
            }))

            expect(crossFile.crossLibraryCycles).toHaveLength(1)
            expect(crossFile.crossLibraryCycles[0].libraries).toEqual(['zustand'])
            expect(crossFile.crossLibraryCycles[0].files).toEqual(['src/BridgeA.tsx', 'src/BridgeB.tsx'])

            const singleFile = analyzeStateIr(files({
                'src/stores.ts': `
                    import { create } from 'zustand'
                    export const useStoreA = create<{ a: number; setA: (n: number) => void }>((set) => ({ a: 0, setA: (a) => set({ a }) }))
                    export const useStoreB = create<{ b: number; setB: (n: number) => void }>((set) => ({ b: 0, setB: (b) => set({ b }) }))
                `,
                'src/SingleBridge.tsx': `
                    import { useEffect } from 'react'
                    import { useStoreA, useStoreB } from './stores'
                    export function SingleBridge() {
                        const a = useStoreA((s) => s.a)
                        const b = useStoreB((s) => s.b)
                        const setA = useStoreA((s) => s.setA)
                        const setB = useStoreB((s) => s.setB)
                        useEffect(() => { setB(a) }, [a, setB])
                        useEffect(() => { setA(b) }, [b, setA])
                        return null
                    }
                `,
            }))

            expect(singleFile.crossLibraryCycles).toHaveLength(0)
        })

        it('handles typed Redux hooks (useAppSelector/useAppDispatch), configureStore aliases, createAsyncThunk, and Jotai <-> Redux cycle', () => {
            const report = analyzeStateIr(files({
                'src/cartSlice.ts': `
                    import { createSlice, createAsyncThunk } from '@reduxjs/toolkit'
                    export const fetchCart = createAsyncThunk('cart/fetch', async () => [])
                    const cartSlice = createSlice({
                        name: 'cart',
                        initialState: { items: [] as string[] },
                        reducers: {
                            setItems(state, action: { payload: string[] }) { state.items = action.payload },
                        },
                    })
                    export const { setItems } = cartSlice.actions
                    export default cartSlice.reducer
                `,
                'src/store.ts': `
                    import { configureStore } from '@reduxjs/toolkit'
                    import { useSelector, useDispatch } from 'react-redux'
                    import cartReducer from './cartSlice'

                    export const store = configureStore({ reducer: { shoppingCart: cartReducer } })
                    export const useAppSelector = useSelector.withTypes()
                    export const useAppDispatch = useDispatch.withTypes()
                `,
                'src/atoms.ts': `
                    import { atom } from 'jotai'
                    export const mirrorAtom = atom<string[]>([])
                `,
                'src/Sync.tsx': `
                    import { useEffect } from 'react'
                    import { useAtom } from 'jotai'
                    import { useAppSelector, useAppDispatch } from './store'
                    import { fetchCart, setItems } from './cartSlice'
                    import { mirrorAtom } from './atoms'

                    export function Sync() {
                        const items = useAppSelector((s: any) => s.shoppingCart.items)
                        const dispatch = useAppDispatch()
                        const [mirror, setMirror] = useAtom(mirrorAtom)

                        useEffect(() => {
                            setMirror(items)
                        }, [items, setMirror])

                        useEffect(() => {
                            dispatch(setItems(mirror))
                            dispatch(fetchCart())
                        }, [mirror, dispatch])

                        return null
                    }
                `,
            }))

            expect(report.librariesDetected).toEqual(['jotai', 'redux'])
            expect(report.reads).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    entityId: 'redux:src/cartSlice.ts::cart',
                    file: 'src/Sync.tsx',
                    fields: ['items'],
                }),
            ]))
            expect(report.writes.filter(w => w.entityId === 'redux:src/cartSlice.ts::cart')).toHaveLength(2)
            expect(report.crossLibraryCycles).toHaveLength(1)
            expect(report.crossLibraryCycles[0].libraries).toEqual(['jotai', 'redux'])
        })

        it('handles MobX observable(), context/hook propagation, namespace imports, and SWR conditional + array keys', () => {
            const report = analyzeStateIr(files({
                'src/mobxObs.ts': `
                    import { createContext, useContext } from 'react'
                    import { observable, action } from 'mobx'

                    export const settingsObs = observable({ dark: false })
                    const SettingsCtx = createContext(settingsObs)
                    export const useSettings = () => useContext(SettingsCtx)
                    export const toggleDark = action(() => {
                        settingsObs.dark = !settingsObs.dark
                    })
                `,
                'src/App.tsx': `
                    import { observer } from 'mobx-react-lite'
                    import useSWR, { useSWRConfig } from 'swr'
                    import * as mobxMod from './mobxObs'

                    export const App = observer(({ ready }: { ready: boolean }) => {
                        const settings = mobxMod.useSettings()
                        const { data: me } = useSWR(ready ? '/api/me' : null, (u: string) => fetch(u))
                        const { data: posts } = useSWR(['posts', settings.dark], () => fetch('/posts'))
                        const { mutate } = useSWRConfig()

                        return (
                            <button onClick={() => {
                                mutate('/api/me')
                                mutate(['posts', settings.dark])
                            }}>
                                {String(settings.dark)}{String(me)}{String(posts)}
                            </button>
                        )
                    })
                `,
            }))

            expect(report.librariesDetected).toEqual(['mobx', 'swr'])
            expect(report.entities.map(e => e.id).sort()).toEqual([
                'mobx:src/mobxObs.ts::settingsObs',
                'swr:/api/me',
                'swr:posts',
            ])
            expect(report.writes).toEqual(expect.arrayContaining([
                expect.objectContaining({ entityId: 'mobx:src/mobxObs.ts::settingsObs', batched: true }),
                expect.objectContaining({ entityId: 'swr:/api/me', kind: 'invalidate' }),
                expect.objectContaining({ entityId: 'swr:posts', kind: 'invalidate' }),
            ]))
            expect(report.reads).toEqual(expect.arrayContaining([
                expect.objectContaining({ entityId: 'mobx:src/mobxObs.ts::settingsObs', file: 'src/App.tsx', kind: 'subscribe' }),
            ]))
        })
    })

    // ── 12. 1-Hop State Factory Wrapper Discovery ────────────────────────────

    describe('1-hop state factory wrappers & MobX facades', () => {
        it('discovers 1-hop MobX factory wrappers (makeAutoObservable), MobX facades, and cross-file reads/writes', () => {
            const report = analyzeStateIr(files({
                'src/lib/mobx.ts': `
                    import { makeAutoObservable, reaction } from 'mobx'
                    export function create<T extends object>(initialState: T, _opts?: { persist?: string }): T & { _loading: boolean } {
                        const state = initialState as T & { _loading: boolean }
                        makeAutoObservable(state)
                        reaction(() => state._loading, () => {})
                        return state
                    }
                    export function notAFactory(x: number) {
                        return x + 1
                    }
                `,
                'src/store/chat.ts': `
                    import { create } from '@/lib/mobx.ts'
                    export const chatStore = create({
                        topicsById: {} as Record<string, { name: string }>,
                        order: [] as string[],
                        activeTopicId: '',
                        generatingByTopic: {} as Record<string, boolean>,
                    }, { persist: 'chat' })
                `,
                'src/store/bot.ts': `
                    import { create } from '@/lib/mobx.ts'
                    import { chatStore } from '@/store/chat.ts'

                    const data = create({
                        get topicCount() {
                            return chatStore.order.length
                        },
                        get sortedChatBots() {
                            return [] as Array<{ id: string }>
                        },
                    })

                    const ui = create({
                        currentChatBotId: '',
                    })

                    export const botStore = {
                        get sortedChatBots() { return data.sortedChatBots },
                        get currentChatBotId() { return ui.currentChatBotId },
                        set currentChatBotId(v: string) { ui.currentChatBotId = v },
                    }
                `,
                'src/features/ChatReader.tsx': `
                    import { chatStore } from '@/store/chat.ts'
                    import { botStore } from '@/store/bot.ts'

                    export function ChatReader() {
                        const active = chatStore.activeTopicId
                        const { order } = chatStore
                        const s = chatStore
                        const count = s.order.length
                        const bots = botStore.sortedChatBots
                        return <div>{active}-{order.length}-{count}-{bots.length}</div>
                    }
                `,
                'src/features/ChatWriter.ts': `
                    import { chatStore } from '@/store/chat.ts'
                    import { botStore } from '@/store/bot.ts'

                    export function updateChat(id: string) {
                        chatStore.activeTopicId = id
                        chatStore.topicsById[id].name = 'renamed'
                        delete chatStore.generatingByTopic[id]
                        chatStore.order.push(id)
                        Object.assign(chatStore.topicsById[id], { name: 'patched' })
                        const s = chatStore
                        s.activeTopicId = ''
                        botStore.currentChatBotId = id
                    }
                `,
            }))

            expect(report.librariesDetected).toEqual(['mobx'])
            const entityIds = report.entities.map(e => e.id)
            expect(entityIds).toEqual(expect.arrayContaining([
                'mobx:src/store/chat.ts::chatStore',
                'mobx:src/store/bot.ts::data',
                'mobx:src/store/bot.ts::ui',
                'mobx:src/store/bot.ts::botStore',
            ]))

            // Cross-file reads on chatStore (direct prop, destructured prop, local alias) & botStore
            const readerReads = report.reads.filter(r => r.file === 'src/features/ChatReader.tsx')
            expect(readerReads).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    entityId: 'mobx:src/store/chat.ts::chatStore',
                    symbol: 'ChatReader',
                    kind: 'read',
                    fields: ['activeTopicId'],
                }),
                expect.objectContaining({
                    entityId: 'mobx:src/store/chat.ts::chatStore',
                    symbol: 'ChatReader',
                    kind: 'read',
                    fields: ['order'],
                }),
                expect.objectContaining({
                    entityId: 'mobx:src/store/bot.ts::botStore',
                    symbol: 'ChatReader',
                    kind: 'read',
                    fields: ['sortedChatBots'],
                }),
            ]))

            // Cross-file writes on chatStore (direct prop, nested prop, delete, push, Object.assign, alias) & botStore
            const chatWrites = report.writes.filter(
                w => w.file === 'src/features/ChatWriter.ts' && w.entityId === 'mobx:src/store/chat.ts::chatStore',
            )
            expect(chatWrites.length).toBeGreaterThanOrEqual(6)
            expect(report.writes).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    entityId: 'mobx:src/store/bot.ts::botStore',
                    file: 'src/features/ChatWriter.ts',
                    symbol: 'updateChat',
                    kind: 'mutation',
                }),
            ]))

            // Derived edge from chatStore -> bot.ts::data getter
            expect(report.derivedEdges).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    fromEntityId: 'mobx:src/store/chat.ts::chatStore',
                    toEntityId: 'mobx:src/store/bot.ts::data',
                    via: 'mobx-computed',
                }),
            ]))

            // Pure getter-only MobX object (`data`) is classified as derived and NOT flagged in readOnlyEntities
            const dataEnt = report.entities.find(e => e.id === 'mobx:src/store/bot.ts::data')
            expect(dataEnt?.isDerived).toBe(true)
            expect(report.readOnlyEntities.map(e => e.id)).not.toContain('mobx:src/store/bot.ts::data')
        })

        it('resolves local state object aliases (`const state = { ... }; create(state)`) and classifies getter-only MobX objects/facades as derived', () => {
            const report = analyzeStateIr(files({
                'src/lib/mobx.ts': `
                    import { makeAutoObservable } from 'mobx'
                    export function create<T extends object>(initial: T, _opts?: { persist?: string }): T {
                        makeAutoObservable(initial)
                        return initial
                    }
                `,
                'src/models/scheduler.ts': `
                    import { create } from '@/lib/mobx'

                    const state = {
                        lastAnalyzed: {} as Record<string, number>,
                        progress: null as { symbol: string } | null,

                        startProgress(symbol: string) {
                            state.progress = { symbol }
                        },

                        clearProgress() {
                            state.progress = null
                        },

                        markDone(symbol: string) {
                            if (state.progress) {
                                state.lastAnalyzed[symbol] = Date.now()
                            }
                        },
                    }

                    export const schedulerStore = create(state, { persist: 'scheduler-v1' })

                    const derivedObj = {
                        get activeSymbol() {
                            return schedulerStore.progress?.symbol ?? ''
                        },
                    }
                    export const schedulerView = create(derivedObj)

                    export const readOnlyFacade = {
                        get currentSymbol() {
                            return schedulerView.activeSymbol
                        },
                    }

                    function addEntry(_x: string) {}
                    function findEntry(_x: string) { return null }

                    export const actionFacade = {
                        get currentSymbol() { return schedulerView.activeSymbol },
                        openPanel: () => schedulerStore.startProgress('MSFT'),
                        addEntry,
                        findEntry,
                    }
                `,
                'src/features/Market.tsx': `
                    import { schedulerStore, readOnlyFacade, actionFacade } from '@/models/scheduler'

                    export function Market() {
                        const { progress } = schedulerStore
                        const sym = readOnlyFacade.currentSymbol
                        const hit = actionFacade.findEntry(sym)
                        return (
                            <button onClick={() => { schedulerStore.startProgress('AAPL'); schedulerStore.clearProgress(); actionFacade.openPanel(); actionFacade.addEntry('x') }}>
                                {progress?.symbol ?? sym}{String(hit)}
                            </button>
                        )
                    }
                `,
            }))

            const byId = new Map(report.entities.map(e => [e.id, e]))
            expect(byId.get('mobx:src/models/scheduler.ts::schedulerStore')?.isDerived).toBe(false)
            expect(byId.get('mobx:src/models/scheduler.ts::schedulerView')?.isDerived).toBe(true)
            expect(byId.get('mobx:src/models/scheduler.ts::readOnlyFacade')?.isDerived).toBe(true)
            expect(byId.get('mobx:src/models/scheduler.ts::actionFacade')?.isDerived).toBe(false)

            // Facade action methods (`openPanel`, `addEntry`) record writes; `findEntry` records a read
            expect(report.writes.filter(w => w.entityId === 'mobx:src/models/scheduler.ts::actionFacade' && w.file === 'src/features/Market.tsx').length).toBeGreaterThanOrEqual(1)
            expect(report.reads).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    entityId: 'mobx:src/models/scheduler.ts::actionFacade',
                    file: 'src/features/Market.tsx',
                    fields: ['findEntry'],
                }),
            ]))

            // Neither schedulerStore nor getter-only derived views appear as Never-Written
            expect(report.readOnlyEntities).toEqual([])

            // External method calls on schedulerStore are tracked as action writes
            const externalWrites = report.writes.filter(
                w => w.entityId === 'mobx:src/models/scheduler.ts::schedulerStore' && w.file === 'src/features/Market.tsx',
            )
            expect(externalWrites.length).toBeGreaterThanOrEqual(1)
            expect(externalWrites.every(w => w.kind === 'action' && w.batched === true)).toBe(true)

            // Internal self-reads (`if (state.progress)`) inside scheduler.ts do NOT count as consumer reads
            const selfReads = report.reads.filter(
                r => r.entityId === 'mobx:src/models/scheduler.ts::schedulerStore' && r.file === 'src/models/scheduler.ts',
            )
            expect(selfReads.every(r => r.kind === 'derived')).toBe(true)

            // Derived edge from schedulerStore -> schedulerView via local object literal getter
            expect(report.derivedEdges).toEqual(expect.arrayContaining([
                expect.objectContaining({
                    fromEntityId: 'mobx:src/models/scheduler.ts::schedulerStore',
                    toEntityId: 'mobx:src/models/scheduler.ts::schedulerView',
                    via: 'mobx-computed',
                }),
                expect.objectContaining({
                    fromEntityId: 'mobx:src/models/scheduler.ts::schedulerView',
                    toEntityId: 'mobx:src/models/scheduler.ts::readOnlyFacade',
                    via: 'mobx-computed',
                }),
            ]))
        })

        it('discovers 1-hop factory wrappers across Zustand, Jotai, and Valtio without false positives on plain helpers', () => {
            const report = analyzeStateIr(files({
                'src/lib/factories.ts': `
                    import { create } from 'zustand'
                    import { atom } from 'jotai'
                    import { proxy } from 'valtio'

                    export const makeZustandStore = <T>(init: any) => create<T>()(init)
                    export function makeTrackedAtom<T>(val: T) {
                        return atom(val)
                    }
                    export const makeProxy = <T extends object>(obj: T) => proxy(obj)
                    export const plainHelper = (x: number) => ({ value: x })
                `,
                'src/stores.ts': `
                    import { makeZustandStore, makeTrackedAtom, makeProxy, plainHelper } from './lib/factories'

                    export const useSession = makeZustandStore<{ token: string; setToken: (t: string) => void }>((set: any) => ({
                        token: '',
                        setToken: (t: string) => set({ token: t }),
                    }))
                    export const themeAtom = makeTrackedAtom('light')
                    export const navProxy = makeProxy({ tab: 'home' })
                    export const notAStore = plainHelper(42)
                `,
                'src/Consumer.tsx': `
                    import { useAtomValue } from 'jotai'
                    import { useSnapshot } from 'valtio'
                    import { useSession, themeAtom, navProxy } from './stores'

                    export function Consumer() {
                        const token = useSession((s: any) => s.token)
                        const theme = useAtomValue(themeAtom)
                        const snap = useSnapshot(navProxy)
                        return <div onClick={() => { navProxy.tab = 'settings' }}>{token}{theme}{snap.tab}</div>
                    }
                `,
            }))

            expect(report.entities.map(e => e.id).sort()).toEqual([
                'jotai:src/stores.ts::themeAtom',
                'valtio:src/stores.ts::navProxy',
                'zustand:src/stores.ts::useSession',
            ])
            expect(report.reads.map(r => r.entityId).sort()).toEqual([
                'jotai:src/stores.ts::themeAtom',
                'valtio:src/stores.ts::navProxy',
                'zustand:src/stores.ts::useSession',
            ])
            expect(report.writes).toEqual(expect.arrayContaining([
                expect.objectContaining({ entityId: 'valtio:src/stores.ts::navProxy', kind: 'mutation' }),
            ]))
        })
    })
})
