import { describe, expect, it } from 'vitest'
import { withAstPool } from '../src/astPool'
import { analyzePoiSemantics, EMPTY_POI_SEMANTIC_REPORT } from '../src/poiSemantic'
import type { PoiSemanticConfig, PoiSemanticReport } from '../src/poiSemantic'
import { EMPTY_REACT_GRAPH_REPORT } from '../src/reactGraph'
import type { ReactGraphReport } from '../src/reactGraph'
import { buildSemanticFacts } from '../src/semanticFacts'
import { analyzeStateIr } from '../src/stateIr'
import type { StateIrReport } from '../src/stateIr'

const EMPTY_STATE_IR: StateIrReport = {
    entities: [],
    reads: [],
    writes: [],
    derivedEdges: [],
    librariesDetected: [],
    crossLibraryCycles: [],
    scatteredWriters: [],
    writeOnlyEntities: [],
    readOnlyEntities: [],
}

function runPoi(
    files: Record<string, string>,
    opts?: {
        config?: PoiSemanticConfig
        reactGraph?: ReactGraphReport
        useStateIr?: boolean
    },
): PoiSemanticReport {
    const sources = new Map(Object.entries(files))
    return withAstPool(() => {
        const facts = buildSemanticFacts(sources)
        const stateIr = opts?.useStateIr ? analyzeStateIr(sources) : EMPTY_STATE_IR
        const reactGraph = opts?.reactGraph ?? EMPTY_REACT_GRAPH_REPORT
        return analyzePoiSemantics(sources, facts, stateIr, reactGraph, opts?.config)
    })
}

describe('poiSemantic — Rule 1: redundant-const-state (R11a)', () => {
    it('flags useState with unused setter (Pattern A) in components and custom hooks', () => {
        const report = runPoi({
            'src/Panel.tsx': `
import React, { useState } from 'react'

export function Panel() {
    const [title, setTitle] = useState('Overview')
    return <h1>{title}</h1>
}

export function useTheme() {
    const [mode, setMode] = React.useState('dark')
    return mode
}
`,
        })

        expect(report.errorCount).toBe(2)
        expect(report.byKind['redundant-const-state']).toBe(2)
        expect(report.findings).toEqual([
            expect.objectContaining({
                kind: 'redundant-const-state',
                file: 'src/Panel.tsx',
                symbol: 'title',
                container: 'Panel',
                severity: 'error',
            }),
            expect.objectContaining({
                kind: 'redundant-const-state',
                file: 'src/Panel.tsx',
                symbol: 'mode',
                container: 'useTheme',
                severity: 'error',
            }),
        ])
    })

    it('flags setterless useState initialized from primitive or simple identifier (Pattern B)', () => {
        const report = runPoi({
            'src/Badge.tsx': `
import { useState } from 'react'
const DEFAULT_LABEL = 'beta'

export function Badge() {
    const [count] = useState(0)
    const [label] = useState(DEFAULT_LABEL)
    const [empty] = useState(null)
    return <span>{count}:{label}:{String(empty)}</span>
}
`,
        })

        expect(report.byKind['redundant-const-state']).toBe(3)
        expect(report.findings.map(f => f.symbol)).toEqual(['count', 'label', 'empty'])
    })

    it('does NOT flag lazy ref initializers without setter (zero-FP)', () => {
        const report = runPoi({
            'src/LazyRef.tsx': `
import { useState } from 'react'
function createStore() { return { count: 0 } }

export function LazyRef() {
    const [store] = useState(() => createStore())
    const [cache] = useState(new Map<string, number>())
    const [bag] = useState({})
    const [items] = useState<string[]>([])
    const [direct] = useState(createStore())
    return <div>{store.count}{cache.size}{Object.keys(bag).length}{items.length}{direct.count}</div>
}
`,
        })

        expect(report.findings).toHaveLength(0)
    })

    it('does NOT flag when setter is passed to a child prop, callback, or returned from hook', () => {
        const report = runPoi({
            'src/Control.tsx': `
import { useState } from 'react'

export function Control() {
    const [val, setVal] = useState(0)
    return <Child value={val} onChange={setVal} />
}

export function useToggle() {
    const [on, setOn] = useState(false)
    return { on, setOn }
}
`,
        })

        expect(report.findings).toHaveLength(0)
    })

    it('skips underscore-prefixed or omitted state bindings', () => {
        const report = runPoi({
            'src/Skip.tsx': `
import { useState } from 'react'

export function Skip() {
    const [_ignored, setIgnored] = useState(0)
    const [, setOnly] = useState(0)
    return <div />
}
`,
        })

        expect(report.findings).toHaveLength(0)
    })
})

describe('poiSemantic — Rule 2: mirrored-derived-state (R11b)', () => {
    it('flags state whose init and every setter call assign the exact same derived formula', () => {
        const report = runPoi({
            'src/Summary.tsx': `
import { useState } from 'react'

export function Summary({ items }: { items: Array<{ active: boolean, price: number }> }) {
    const [activeItems, setActiveItems] = useState(items.filter(i => i.active))
    const refresh = () => {
        setActiveItems(items.filter(item => item.active))
    }
    return <button onClick={refresh}>{activeItems.length}</button>
}
`,
        })

        expect(report.byKind['mirrored-derived-state']).toBe(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'mirrored-derived-state',
            file: 'src/Summary.tsx',
            symbol: 'activeItems',
            container: 'Summary',
            severity: 'error',
        })
    })

    it('deduplicates against reactGraph.derivedStateEffects', () => {
        const reactGraph: ReactGraphReport = {
            ...EMPTY_REACT_GRAPH_REPORT,
            derivedStateEffects: [{
                file: 'src/Price.tsx',
                component: 'Price',
                effectName: 'useEffect#1',
                line: 6,
                deps: ['price', 'tax'],
                writtenStates: ['total'],
                fix: 'compute inline',
            }],
        }
        const report = runPoi({
            'src/Price.tsx': `
import { useEffect, useState } from 'react'

export function Price({ price, tax }: { price: number, tax: number }) {
    const [total, setTotal] = useState(price + tax)
    useEffect(() => {
        setTotal(price + tax)
    }, [price, tax])
    return <span>{total}</span>
}
`,
        }, { reactGraph })

        expect(report.findings).toHaveLength(0)
    })

    it('does NOT flag when state is later overwritten with an independent value, functional updater, or shadowed var', () => {
        const report = runPoi({
            'src/Editable.tsx': `
import { useState } from 'react'

export function Editable({ price, tax }: { price: number, tax: number }) {
    const [total, setTotal] = useState(price + tax)
    const reset = () => setTotal(price + tax)
    const override = (custom: number) => setTotal(custom)

    const [now, setNow] = useState(Date.now())
    const refreshNow = () => setNow(Date.now())

    const [shadowed, setShadowed] = useState(price + tax)
    const applyWithParam = (price: number) => setShadowed(price + tax)

    return (
        <div>
            <button onClick={reset}>{total}</button>
            <button onClick={() => override(99)}>override</button>
            <button onClick={refreshNow}>{now}</button>
            <button onClick={() => applyWithParam(10)}>{shadowed}</button>
        </div>
    )
}
`,
        })

        expect(report.findings).toHaveLength(0)
    })

    it('does NOT flag React official "storing information from previous renders" pattern', () => {
        const report = runPoi({
            'src/PrevRender.tsx': `
import { useState } from 'react'

export function Detail({ saved }: { saved: { title: string } }) {
    const [draft, setDraft] = useState(saved)
    const [seen, setSeen] = useState(saved)
    if (JSON.stringify(seen) !== JSON.stringify(saved)) {
        setSeen(saved)
        if (JSON.stringify(draft) === JSON.stringify(seen)) {
            setDraft(saved)
        }
    }
    return <input value={draft.title} onChange={e => setDraft({ title: e.target.value })} />
}
`,
        })

        expect(report.byKind['mirrored-derived-state']).toBe(0)
        expect(report.findings).toHaveLength(0)
    })
})

describe('poiSemantic — Rule 3: zombie-self-write-state (flowsOnlyIntoSelf)', () => {
    it('flags state that is written but never read outside its own setter', () => {
        const report = runPoi({
            'src/Zombie.tsx': `
import { useState } from 'react'

export function Zombie() {
    const [clicks, setClicks] = useState(0)
    const [open, setOpen] = useState(false)
    const handleClick = () => {
        setClicks(clicks + 1)
        setOpen(prev => !prev)
    }
    return <button onClick={handleClick}>Go</button>
}
`,
        })

        expect(report.byKind['zombie-self-write-state']).toBe(2)
        expect(report.findings.map(f => f.symbol)).toEqual(['clicks', 'open'])
        expect(report.findings.every(f => f.severity === 'error')).toBe(true)
    })

    it('does NOT flag intentional force-update idioms, omitted state, or live reads', () => {
        const report = runPoi({
            'src/Alive.tsx': `
import { useEffect, useState } from 'react'

export function Alive() {
    const [, forceUpdate] = useState(0)
    const [tick, setTick] = useState(0)
    const [rev, setRev] = useState(0)
    const [count, setCount] = useState(0)
    const [flag, setFlag] = useState(false)

    useEffect(() => {
        console.log('flag changed')
    }, [flag])

    const onClick = () => {
        forceUpdate(c => c + 1)
        setTick(t => t + 1)
        setRev(r => r + 1)
        setCount(c => c + 1)
        setFlag(f => !f)
    }

    return <button onClick={onClick}>{count}</button>
}
`,
        })

        expect(report.findings).toHaveLength(0)
    })

    it('does NOT flag zombie when setter is passed to a child component', () => {
        const report = runPoi({
            'src/PassOut.tsx': `
import { useState } from 'react'

export function PassOut() {
    const [value, setValue] = useState(0)
    return <Child onReset={setValue} />
}
`,
        })

        expect(report.findings).toHaveLength(0)
    })
})

describe('poiSemantic — Rule 4: duplicate-derived-formula (R10)', () => {
    it('flags non-trivial duplicate createSelector formulas across files with alpha-renamed params', () => {
        const report = runPoi({
            'src/features/a/selectors.ts': `
import { createSelector } from '@reduxjs/toolkit'
const selectTasks = (s: any) => s.tasks
const selectQuery = (s: any) => s.query

export const selectVisibleTasksA = createSelector(
    selectTasks,
    selectQuery,
    (tasks: any[], query: string) =>
        tasks
            .filter(t => t.active && !t.archived && t.title.toLowerCase().includes(query.toLowerCase()))
            .sort((x, y) => x.priority - y.priority)
            .map(t => ({ id: t.id, title: t.title.trim() })),
)
`,
            'src/features/b/selectors.ts': `
import { createSelector } from '@reduxjs/toolkit'
const getTasks = (s: any) => s.tasks
const getFilter = (s: any) => s.query

export const selectVisibleTasksB = createSelector(
    getTasks,
    getFilter,
    (items: any[], q: string) =>
        items
            .filter(item => item.active && !item.archived && item.title.toLowerCase().includes(q.toLowerCase()))
            .sort((left, right) => left.priority - right.priority)
            .map(item => ({ id: item.id, title: item.title.trim() })),
)
`,
        })

        expect(report.byKind['duplicate-derived-formula']).toBe(1)
        expect(report.warnCount).toBe(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'duplicate-derived-formula',
            file: 'src/features/b/selectors.ts',
            symbol: 'selectVisibleTasksB',
            severity: 'warn',
            peerFile: 'src/features/a/selectors.ts',
            peerSymbol: 'selectVisibleTasksA',
        })
    })

    it('flags non-trivial duplicate Jotai derived atoms across files sharing imported atom', () => {
        const report = runPoi({
            'src/atomsA.ts': `
import { atom } from 'jotai'
import { tasksAtom, queryAtom } from '@/store/atoms'

export const filteredTasksAtomA = atom((get) => {
    const q = get(queryAtom).trim().toLowerCase()
    return get(tasksAtom)
        .filter(t => t.enabled && !t.deleted && t.name.toLowerCase().includes(q))
        .sort((a, b) => a.order - b.order)
        .map(t => ({ id: t.id, label: t.name }))
})
`,
            'src/atomsB.ts': `
import { atom } from 'jotai'
import { tasksAtom, queryAtom } from '@/store/atoms'

export const filteredTasksAtomB = atom((read) => {
    const needle = read(queryAtom).trim().toLowerCase()
    return read(tasksAtom)
        .filter(x => x.enabled && !x.deleted && x.name.toLowerCase().includes(needle))
        .sort((l, r) => l.order - r.order)
        .map(x => ({ id: x.id, label: x.name }))
})
`,
        })

        expect(report.byKind['duplicate-derived-formula']).toBe(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'duplicate-derived-formula',
            file: 'src/atomsB.ts',
            symbol: 'filteredTasksAtomB',
            peerFile: 'src/atomsA.ts',
            peerSymbol: 'filteredTasksAtomA',
        })
    })

    it('does NOT flag trivial formulas below astWeight 20 or useMemo returning JSX templates', () => {
        const report = runPoi({
            'src/a.tsx': `
import { useMemo } from 'react'
import { items } from '@/store'

export function A() {
    const count = useMemo(() => items.length, [items])
    const view = useMemo(() => (
        <section className="card">
            <header><h2>{items.length}</h2></header>
            <ul>{items.map((x: any) => <li key={x.id}>{x.name.trim().toLowerCase()}</li>)}</ul>
        </section>
    ), [items])
    return <div>{count}{view}</div>
}
`,
            'src/b.tsx': `
import { useMemo } from 'react'
import { items } from '@/store'

export function B() {
    const count = useMemo(() => items.length, [items])
    const view = useMemo(() => (
        <section className="card">
            <header><h2>{items.length}</h2></header>
            <ul>{items.map((y: any) => <li key={y.id}>{y.name.trim().toLowerCase()}</li>)}</ul>
        </section>
    ), [items])
    return <div>{count}{view}</div>
}
`,
        })

        expect(report.findings).toHaveLength(0)
    })
})

describe('poiSemantic — Rule 5: identity-wrapper-hook (R12)', () => {
    it('flags pure identity useMemo(() => x, [x]) and Jotai atom((get) => get(baseAtom))', () => {
        const report = runPoi({
            'src/Wrap.tsx': `
import { useMemo } from 'react'
import { atom } from 'jotai'

const baseAtom = atom(1)
export const aliasAtom = atom((get) => get(baseAtom))
export const blockAliasAtom = atom((get) => { return get(baseAtom) })

export function Wrap({ value, other }: { value: string, other: number }) {
    const same = useMemo(() => value, [value])
    const sameBlock = useMemo(() => { return other }, [other])
    return <div>{same}{sameBlock}</div>
}
`,
        })

        expect(report.byKind['identity-wrapper-hook']).toBe(4)
        expect(report.warnCount).toBe(4)
        expect(report.findings.map(f => f.symbol)).toEqual([
            'aliasAtom',
            'blockAliasAtom',
            'same',
            'sameBlock',
        ])
    })

    it('does NOT flag referential stabilization, casts, return type annotations, or writable atoms', () => {
        const report = runPoi({
            'src/Stable.tsx': `
import { useMemo } from 'react'
import { atom } from 'jotai'

const baseAtom = atom(1)
export const writableAtom = atom(
    (get) => get(baseAtom),
    (_get, set, next: number) => set(baseAtom, next),
)
export const narrowedAtom = atom((get): number => get(baseAtom))

export function Stable({ a, b, raw }: { a: number, b: number, raw: unknown }) {
    const pair = useMemo(() => ({ a, b }), [a, b])
    const list = useMemo(() => [a], [a])
    const cast = useMemo(() => raw as string, [raw])
    const typed = useMemo((): string => raw as string, [raw])
    const narrowed = useMemo((): unknown => raw, [raw])
    const prop = useMemo(() => pair.a, [pair])
    return <div>{pair.a}{list.length}{cast}{typed}{String(narrowed)}{prop}</div>
}
`,
        })

        expect(report.findings).toHaveLength(0)
    })
})

describe('poiSemantic — R8 escape masking (zero-FP open-world honesty)', () => {
    it('masks findings when state variable is escaped via as-any, spread, Object.assign, or globalThis', () => {
        const cases: Array<{ name: string, code: string, expectedReason: string }> = [
            {
                name: 'as-any',
                expectedReason: 'as-any',
                code: `
import { useState } from 'react'
export function Comp() {
    const [val, setVal] = useState(0)
    const raw = val as any
    return <div>{raw}</div>
}
`,
            },
            {
                name: 'spread',
                expectedReason: 'spread',
                code: `
import { useState } from 'react'
export function Comp() {
    const [val, setVal] = useState({ a: 1 })
    const copy = { ...val }
    return <div>{copy.a}</div>
}
`,
            },
            {
                name: 'object-reflection',
                expectedReason: 'object-reflection',
                code: `
import { useState } from 'react'
export function Comp() {
    const [val, setVal] = useState({ a: 1 })
    Object.assign(val, { b: 2 })
    return <div>{val.a}</div>
}
`,
            },
            {
                name: 'global-escape',
                expectedReason: 'global-escape',
                code: `
import { useState } from 'react'
export function Comp() {
    const [val, setVal] = useState(0)
    globalThis.__leaked = val
    return <div />
}
`,
            },
        ]

        for (const c of cases) {
            const report = runPoi({ 'src/Escaped.tsx': c.code })
            expect(report.findings, `case ${c.name} must emit 0 findings`).toHaveLength(0)
            expect(report.masked.length, `case ${c.name} must emit >= 1 masked`).toBeGreaterThanOrEqual(1)
            expect(report.masked[0].maskedBy, `case ${c.name} maskedBy`).toBe(c.expectedReason)
            expect(report.maskedCount).toBe(report.masked.length)
        }
    })

    it('masks zombie-self-write when setter is cast via as-any', () => {
        const report = runPoi({
            'src/ZombieEscaped.tsx': `
import { useState } from 'react'
export function ZombieEscaped() {
    const [count, setCount] = useState(0)
    const bump = () => (setCount as any)(count + 1)
    return <button onClick={bump}>Go</button>
}
`,
        })

        expect(report.findings).toHaveLength(0)
        expect(report.masked).toHaveLength(1)
        expect(report.masked[0]).toMatchObject({
            kind: 'zombie-self-write-state',
            symbol: 'count',
            maskedBy: 'as-any',
        })
    })

    it('masks cross-file escaped store references using stateIr', () => {
        const report = runPoi({
            'src/atoms.ts': `
import { atom } from 'jotai'
export const baseAtom = atom(0)
globalThis.__atom = baseAtom
`,
            'src/Derived.ts': `
import { atom } from 'jotai'
import { baseAtom } from './atoms'
export const aliasAtom = atom((get) => get(baseAtom))
`,
        }, { useStateIr: true })

        expect(report.findings).toHaveLength(0)
        expect(report.masked).toHaveLength(1)
        expect(report.masked[0]).toMatchObject({
            kind: 'identity-wrapper-hook',
            file: 'src/Derived.ts',
            symbol: 'aliasAtom',
            maskedBy: 'global-escape',
        })
    })
})

describe('poiSemantic — config controls', () => {
    it('respects enabled: false, rule toggles, and ignoreFiles', () => {
        const files = {
            'src/Ignored.tsx': `
import { useState } from 'react'
export function Ignored() {
    const [x, setX] = useState(0)
    return <div>{x}</div>
}
`,
            'src/Active.tsx': `
import { useMemo, useState } from 'react'
export function Active({ v }: { v: number }) {
    const [x, setX] = useState(0)
    const same = useMemo(() => v, [v])
    return <div>{x}{same}</div>
}
`,
        }

        const disabled = runPoi(files, { config: { enabled: false } })
        expect(disabled).toEqual(EMPTY_POI_SEMANTIC_REPORT)

        const filtered = runPoi(files, {
            config: {
                ignoreFiles: ['src/Ignored.tsx'],
                checkRedundantConst: false,
            },
        })
        expect(filtered.filesScanned).toBe(1)
        expect(filtered.findings).toHaveLength(1)
        expect(filtered.findings[0].kind).toBe('identity-wrapper-hook')
    })

    it('respects checkNoopEffect and checkUnusedMemo toggles independently', () => {
        const files = {
            'src/Both.tsx': `
import { useCallback, useEffect, useMemo } from 'react'

export function Both({ items }: { items: number[] }) {
    useEffect(() => {}, [])
    const deadVal = useMemo(() => items.length * 2, [items])
    const deadFn = useCallback(() => items.length, [items])
    return <div>{items.length}</div>
}
`,
        }

        const all = runPoi(files)
        expect(all.byKind['noop-effect']).toBe(1)
        expect(all.byKind['unused-memo-value']).toBe(2)

        const noEffect = runPoi(files, { config: { checkNoopEffect: false } })
        expect(noEffect.byKind['noop-effect']).toBe(0)
        expect(noEffect.byKind['unused-memo-value']).toBe(2)

        const noMemo = runPoi(files, { config: { checkUnusedMemo: false } })
        expect(noMemo.byKind['noop-effect']).toBe(1)
        expect(noMemo.byKind['unused-memo-value']).toBe(0)
    })
})

describe('poiSemantic — Rule 6: noop-effect', () => {
    it('flags empty uncommented useEffect and useLayoutEffect in components and custom hooks', () => {
        const report = runPoi({
            'src/Noop.tsx': `
import React, { useEffect, useLayoutEffect } from 'react'

export function Beacon() {
    useEffect(() => {}, [])
    React.useLayoutEffect(function () {}, [])
    return null
}

export function useNoopHook(id: string) {
    React.useEffect(() => {
    }, [id])
    useLayoutEffect(() => {})
}
`,
        })

        expect(report.byKind['noop-effect']).toBe(4)
        expect(report.warnCount).toBe(4)
        expect(report.errorCount).toBe(0)
        expect(report.findings).toEqual([
            expect.objectContaining({
                kind: 'noop-effect',
                file: 'src/Noop.tsx',
                symbol: 'useEffect',
                container: 'Beacon',
                severity: 'warn',
            }),
            expect.objectContaining({
                kind: 'noop-effect',
                file: 'src/Noop.tsx',
                symbol: 'useLayoutEffect',
                container: 'Beacon',
                severity: 'warn',
            }),
            expect.objectContaining({
                kind: 'noop-effect',
                file: 'src/Noop.tsx',
                symbol: 'useEffect',
                container: 'useNoopHook',
                severity: 'warn',
            }),
            expect.objectContaining({
                kind: 'noop-effect',
                file: 'src/Noop.tsx',
                symbol: 'useLayoutEffect',
                container: 'useNoopHook',
                severity: 'warn',
            }),
        ])
    })

    it('does NOT flag commented empty effects, concise non-block arrows, non-empty effects, or named callbacks (zero-FP)', () => {
        const report = runPoi({
            'src/Intentional.tsx': `
import { useEffect, useLayoutEffect } from 'react'

function onMount() {}

export function Intentional({ active }: { active: boolean }) {
    useEffect(() => {
        // placeholder for future telemetry
    }, [active])
    useLayoutEffect(() => { /* keep subscription warm */ }, [active])
    useEffect(() => void 0, [])
    useLayoutEffect(() => undefined, [])
    useEffect(() => {
        console.log(active)
    }, [active])
    useEffect(onMount, [])
    return <div />
}
`,
        })

        expect(report.byKind['noop-effect']).toBe(0)
        expect(report.findings).toHaveLength(0)
    })

    it('masks noop-effect under R8 escape taint', () => {
        const report = runPoi({
            'src/EscapedNoop.tsx': `
import { useEffect } from 'react'

export function EscapedNoop() {
    useEffect(() => {}, [])
    return <div />
}

globalThis.__noopComp = EscapedNoop
`,
        })

        expect(report.findings).toHaveLength(0)
        expect(report.masked).toHaveLength(1)
        expect(report.masked[0]).toMatchObject({
            kind: 'noop-effect',
            symbol: 'useEffect',
            container: 'EscapedNoop',
            maskedBy: 'global-escape',
        })
    })
})

describe('poiSemantic — Rule 7: unused-memo-value', () => {
    it('flags 0-reference useMemo and useCallback bindings in components and custom hooks', () => {
        const report = runPoi({
            'src/DeadMemo.tsx': `
import React, { useCallback, useMemo } from 'react'

export function Panel({ items }: { items: number[] }) {
    const doubled = useMemo(() => items.map(n => n * 2), [items])
    const handleSave = React.useCallback(() => items.length, [items])
    if (items.length > 0) {
        // Shadowed inner binding must NOT count as a reference to outer 'doubled'
        const doubled = 42
        console.log(doubled)
    }
    return <div>{items.length}</div>
}

export function useDeadCallback(id: string) {
    const noop = useCallback(() => console.log(id), [id])
    const summary = React.useMemo(() => ({ id }), [id])
    return id
}
`,
        })

        expect(report.byKind['unused-memo-value']).toBe(4)
        expect(report.warnCount).toBe(4)
        expect(report.errorCount).toBe(0)
        expect(report.findings.map(f => `${f.container}.${f.symbol}`)).toEqual([
            'Panel.doubled',
            'Panel.handleSave',
            'useDeadCallback.noop',
            'useDeadCallback.summary',
        ])
    })

    it('does NOT flag used memos/callbacks, underscore-prefixed bindings, or destructured results (zero-FP)', () => {
        const report = runPoi({
            'src/UsedMemo.tsx': `
import { useCallback, useMemo } from 'react'

export function UsedPanel({ items }: { items: number[] }) {
    const count = useMemo(() => items.length + 1, [items])
    const trigger = () => onRun()
    const onRun = useCallback(() => console.log(count), [count])
    const _ignoredMemo = useMemo(() => items.length * 3, [items])
    const _ignoredCb = useCallback(() => {}, [])
    const [first] = useMemo(() => [items[0]], [items])
    const { total } = useMemo(() => ({ total: items.length }), [items])
    return <button onClick={trigger}>{count}:{first}:{total}</button>
}

export function useExportedValues(items: number[]) {
    const derived = useMemo(() => items.slice(), [items])
    const reset = useCallback(() => items.length, [items])
    return { derived, reset }
}
`,
        })

        expect(report.byKind['unused-memo-value']).toBe(0)
        expect(report.findings).toHaveLength(0)
    })

    it('masks unused-memo-value under R8 escape taint', () => {
        const report = runPoi({
            'src/EscapedMemo.tsx': `
import { useCallback, useMemo } from 'react'

export function EscapedMemo({ items }: { items: number[] }) {
    const unusedVal = useMemo(() => items.length + 1, [items])
    const unusedCb = useCallback(() => items.length, [items])
    return <div />
}

globalThis.__escapedMemo = EscapedMemo
`,
        })

        expect(report.findings).toHaveLength(0)
        expect(report.masked).toHaveLength(2)
        expect(report.masked.every(m => m.kind === 'unused-memo-value' && m.maskedBy === 'global-escape')).toBe(true)
    })
})
