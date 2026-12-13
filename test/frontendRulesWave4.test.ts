import ts from 'typescript'
import { describe, expect, it } from 'vitest'
import { analyzeFrontendRules, extractFrontendFileFacts } from '../src/frontendRules'
import { analyzeReactGraph, extractReactGraphFileFacts } from '../src/reactGraph'

function analyzeFiles(sources: Record<string, string>) {
    const reactFiles = []
    const frontendFiles = []
    for (const [rel, code] of Object.entries(sources)) {
        const kind = rel.endsWith('.tsx') || rel.endsWith('.jsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
        const sf = ts.createSourceFile(rel, code, ts.ScriptTarget.Latest, true, kind)
        reactFiles.push({ file: rel, facts: extractReactGraphFileFacts(rel, sf) })
        frontendFiles.push({ file: rel, facts: extractFrontendFileFacts(rel, sf) })
    }
    const reactGraph = analyzeReactGraph(reactFiles)
    return analyzeFrontendRules({
        reactFiles,
        frontendFiles,
        storeShallowMap: reactGraph.storeShallowMap ?? {},
        staticValueImports: new Map(),
        resolveDynamicSpecifier: () => null,
    })
}

describe('frontendRules Wave 4 — unstable-store-selector', () => {
    it('catches Filo React 19 + Zustand v5 conditional/nullish array fallback crashes while ignoring .some() reductions', () => {
        const report = analyzeFiles({
            'src/store/issues.ts': `
import { useStore } from 'zustand'
const issuesStore: any = {}
export const useIssues = <T>(select: (s: any) => T) => useStore(issuesStore, select)
`,
            'src/features/Issues/Pane.tsx': `
import { useIssues } from '@/store/issues'
const EMPTY: any[] = []
export function Subtasks({ root, issue, isDraft, trashed }: any) {
    const remote = Boolean(root)
    // Crash 1: conditional + nullish fallback to []
    const all = useIssues(s => (remote ? (s.lists[root] ?? []) : s.all))
    // Safe: reduced to boolean via .some(...) (Filo Pane.tsx:274)
    const hasSubtasks = useIssues(s => !isDraft && !trashed && (remote ? (s.lists[root] ?? []) : s.all).some((i: any) => i.parentId === issue.id))
    // Safe: module-level stable constant fallback
    const safeList = useIssues(s => (remote ? (s.lists[root] ?? EMPTY) : s.all))
    return <div>{all.length}{hasSubtasks ? 1 : 0}{safeList.length}</div>
}
`,
        })

        const hits = report.renderBugs.filter(b => b.kind === 'unstable-store-selector')
        expect(hits).toHaveLength(1)
        expect(hits[0]).toMatchObject({
            kind: 'unstable-store-selector',
            file: 'src/features/Issues/Pane.tsx',
            component: 'Subtasks',
            symbol: 'useIssues',
            line: 7,
        })
    })

    it('catches object/array literals, Set/Map, array-allocating methods, Object.*/Array.from, block returns, and direct useStore', () => {
        const report = analyzeFiles({
            'src/store/issues.ts': `
import { useStore } from 'zustand'
const issuesStore: any = {}
export const useIssues = <T>(select: (s: any) => T) => useStore(issuesStore, select)
`,
            'src/features/Demo.tsx': `
import { useStore } from 'zustand'
import { useIssues } from '@/store/issues'
declare const rawStore: any
export function Demo({ root, ok }: { root: string, ok: boolean }) {
    const a = useIssues(s => s.map[root] ?? {})
    const b = useIssues(s => s.map[root] || [])
    const c = useIssues(s => ok && s.items.filter((x: any) => x.active))
    const d = useIssues(s => ({ a: s.a, b: s.b }))
    const e = useIssues(s => [s.a, s.b])
    const f = useIssues(s => new Set(s.ids))
    const g = useIssues(s => new Map(s.pairs))
    const h = useIssues(s => s.items.map((x: any) => x.id))
    const i = useIssues(s => s.items.slice(0, 5))
    const j = useIssues(s => s.items.concat(s.extra))
    const k = useIssues(s => s.nested.flat())
    const l = useIssues(s => s.nested.flatMap((x: any) => x.kids))
    const m = useIssues(s => s.items.toSorted())
    const n = useIssues(s => s.items.toReversed())
    const o = useIssues(s => Object.keys(s.map))
    const p = useIssues(s => Object.values(s.map))
    const q = useIssues(s => Object.entries(s.map))
    const r = useIssues(s => Array.from(s.set))
    const t = useIssues(s => {
        const filtered = s.items.filter((x: any) => x.done)
        return filtered
    })
    const u = useStore(rawStore, (s: any) => s.lists[root] ?? [])
    const v = useIssues(s => s.items.slice().sort())
    return <div>{a}{b}{c}{d}{e}{f}{g}{h}{i}{j}{k}{l}{m}{n}{o}{p}{q}{r}{t}{u}{v}</div>
}
`,
        })

        const hits = report.renderBugs.filter(b => b.kind === 'unstable-store-selector')
        expect(hits).toHaveLength(21)
        expect(hits.map(h => h.symbol)).toContain('useStore')
        expect(hits.filter(h => h.symbol === 'useIssues')).toHaveLength(20)
    })

    it('abstains on useShallow, equalityFn, shallow-wrapped store hooks, primitive reductions, built-ins, utility hooks, and string slices', () => {
        const report = analyzeFiles({
            'src/store/stores.ts': `
import { useStore } from 'zustand'
import { useShallow } from 'zustand/shallow'
const s1: any = {}
const s2: any = {}
export const useStrict = <T>(sel: (s: any) => T) => useStore(s1, sel)
export const useShallowStore = <T>(sel: (s: any) => T) => useStore(s2, useShallow(sel))
export function useCustomHelper<T>(fn: (x: number) => T): T {
    return fn(1)
}
`,
            'src/features/Safe.tsx': `
import { useCallback, useMemo, useState } from 'react'
import { useStore } from 'zustand'
import { shallow, useShallow } from 'zustand/shallow'
import { useCustomHelper, useShallowStore, useStrict } from '@/store/stores'
declare const rawStore: any
declare function useDebounce<T>(fn: (v: T) => any): any
declare function useQuery<T>(fn: (v: T) => any): any
declare function useLazy<T>(fn: () => T): T

export function Safe({ id }: { id: string }) {
    const [n] = useState(0)
    const memo = useMemo(() => ({ n }), [n])
    const cb = useCallback(() => ({ n }), [n])

    // Wrapped in useShallow or passing equalityFn
    const s1 = useStrict(useShallow(s => ({ a: s.a, b: s.b })))
    const s2 = useStrict(s => ({ a: s.a }), shallow as any)
    const s3 = useStore(rawStore, (s: any) => ({ a: s.a }), shallow as any)
    const s4 = useStore(rawStore, useShallow((s: any) => s.items.filter(Boolean)))

    // Store hook already wraps useShallow internally
    const s5 = useShallowStore(s => ({ a: s.a, b: s.b }))
    const s6 = useShallowStore(s => s.items.filter(Boolean))

    // Primitive reductions
    const p1 = useStrict(s => s.items.filter((x: any) => x.ok).length)
    const p2 = useStrict(s => s.items.some((x: any) => x.id === id))
    const p3 = useStrict(s => s.items.every((x: any) => x.ok))
    const p4 = useStrict(s => s.items.find((x: any) => x.id === id))
    const p5 = useStrict(s => s.items.includes(id))
    const p6 = useStrict(s => s.items.map((x: any) => x.name).join(','))
    const p7 = useStrict(s => Boolean(s.items.filter(Boolean)))
    const p8 = useStrict(s => !!s.items.filter(Boolean))
    const p9 = useStrict(s => s.items.filter(Boolean).length > 0)
    const p10 = useStrict(s => s.items.filter(Boolean)[0])
    const p11 = useStrict(s => s.title.trim().slice(0, 12))
    const p12 = useStrict(s => 'prefix:'.concat(s.id))

    // Non-store hooks (repo-defined, utility, 0-arg thunk)
    const h1 = useCustomHelper(x => ({ x }))
    const h2 = useDebounce(x => ({ x }))
    const h3 = useQuery(x => [x])
    const h4 = useLazy(() => new Map())

    return <div>{memo.n}{cb().n}{s1.a}{s2.a}{s3.a}{s4.length}{s5.a}{s6.length}{p1}{String(p2)}{String(p3)}{p4}{String(p5)}{p6}{String(p7)}{String(p8)}{String(p9)}{p10}{p11}{p12}{h1.x}{h2}{h3}{h4.size}</div>
}
`,
        })

        expect(report.renderBugs.filter(b => b.kind === 'unstable-store-selector')).toEqual([])
    })

    it('respects // archray-ok: suppressions (inline and preceding line)', () => {
        const report = analyzeFiles({
            'src/store/issues.ts': `
import { useStore } from 'zustand'
const issuesStore: any = {}
export const useIssues = <T>(select: (s: any) => T) => useStore(issuesStore, select)
`,
            'src/features/Suppressed.tsx': `
import { useIssues } from '@/store/issues'
export function Suppressed({ root }: { root: string }) {
    // archray-ok: intentional snapshot copy
    const a = useIssues(s => s.lists[root] ?? [])
    const b = useIssues(s => ({ k: s.k })) // archray-ok: benchmark fixture
    return <div>{a.length}{b.k}</div>
}
`,
        })

        expect(report.renderBugs.filter(b => b.kind === 'unstable-store-selector')).toEqual([])
    })
})

describe('frontendRules Wave 4 — uncleaned-async-effect', () => {
    it('catches Filo projectConfig.tsx factory-nested component stale-config race', () => {
        const report = analyzeFiles({
            'src/features/Settings/projectConfig.tsx': `
import { createContext, useEffect, useState } from 'react'
export function createProjectConfigContext<T>(load: (cwd: string) => Promise<T>, resetOnCwdChange = false) {
    const Ctx = createContext<T | undefined>(undefined)
    const ConfigProvider = ({ cwd, children }: { cwd?: string, children: any }) => {
        const [config, setConfig] = useState<T>()
        useEffect(() => {
            if (resetOnCwdChange)
                setConfig(undefined)
            if (cwd)
                void load(cwd).then(setConfig, () => {})
        }, [cwd])
        return <Ctx.Provider value={config}>{children}</Ctx.Provider>
    }
    return { ConfigProvider }
}
`,
        })

        const hits = report.effectHazards.filter(e => e.kind === 'uncleaned-async-effect')
        expect(hits).toHaveLength(1)
        expect(hits[0]).toMatchObject({
            kind: 'uncleaned-async-effect',
            file: 'src/features/Settings/projectConfig.tsx',
            component: 'ConfigProvider',
            symbol: 'useEffect@7',
            line: 7,
        })
        expect(hits[0].detail).toContain('setConfig')
        expect(hits[0].detail).toContain('cwd')
    })

    it('catches .then callbacks, .catch setters, async IIFEs, named async helpers, useLayoutEffect, and effects with token/active deps', () => {
        const report = analyzeFiles({
            'src/features/AsyncRaces.tsx': `
import { useEffect, useLayoutEffect, useState } from 'react'
declare function loadData(id: string): Promise<string>

export function AsyncRaces({ id, token, active }: { id: string, token: string, active: boolean }) {
    const [a, setA] = useState('')
    const [b, setB] = useState('')
    const [c, setC] = useState('')
    const [d, setD] = useState('')
    const [e, setE] = useState('')

    // 1. Direct setter in .then with active/token in deps
    useEffect(() => {
        if (!active) return
        void loadData(token).then(setA)
    }, [active, token])

    // 2. Arrow callback inside .then
    useEffect(() => {
        void loadData(id).then(res => {
            setB(res)
        })
    }, [id])

    // 3. Async IIFE with await -> setter
    useEffect(() => {
        void (async () => {
            const res = await loadData(id)
            setC(res)
        })()
    }, [id])

    // 4. Named async helper with inline await argument to setter
    useLayoutEffect(() => {
        async function run() {
            setD(await loadData(id))
        }
        void run()
    }, [id])

    // 5. Expression-body void promise chain
    useEffect(() => void loadData(id).then(setE), [id])

    return <div>{a}{b}{c}{d}{e}</div>
}
`,
        })

        // Every async effect is reported exactly once (no duplicate on the same file:line):
        // effects 2, 3, 4 are covered by async-effect-no-cancel; effects 1 (token/active) and 5 (expression-body void) by uncleaned-async-effect.
        const asyncHazards = report.effectHazards.filter(
            h => h.kind === 'async-effect-no-cancel' || h.kind === 'uncleaned-async-effect',
        )
        expect(asyncHazards).toHaveLength(5)
        expect(asyncHazards.map(h => h.line).sort((a, b) => a - b)).toEqual([13, 19, 26, 34, 42])
        const uncleanedHits = report.effectHazards.filter(h => h.kind === 'uncleaned-async-effect')
        expect(uncleanedHits.map(h => h.symbol)).toEqual(['useEffect@13', 'useEffect@42'])
    })

    it('abstains on empty deps, cleanup returns, AbortController, ref/generation counters, and fire-and-forget non-state async calls', () => {
        const report = analyzeFiles({
            'src/features/SafeEffects.tsx': `
import { useEffect, useRef, useState } from 'react'
declare function loadData(id: string, signal?: AbortSignal): Promise<string>
declare function logAnalytics(id: string): Promise<void>

export function SafeEffects({ id }: { id: string }) {
    const [data, setData] = useState('')
    const [loading, setLoading] = useState(false)
    const seqRef = useRef(0)
    const latestIdRef = useRef(id)
    latestIdRef.current = id

    // 1. Empty deps (mount-only)
    useEffect(() => {
        void loadData('boot').then(setData)
    }, [])

    // 2. Cleanup return with cancelled flag
    useEffect(() => {
        let cancelled = false
        void loadData(id).then(res => {
            if (!cancelled) setData(res)
        })
        return () => { cancelled = true }
    }, [id])

    // 3. AbortController
    useEffect(() => {
        const ac = new AbortController()
        void loadData(id, ac.signal).then(setData, () => {})
    }, [id])

    // 4. Generation counter ref
    useEffect(() => {
        const req = ++seqRef.current
        void loadData(id).then(res => {
            if (seqRef.current === req) setData(res)
        })
    }, [id])

    // 5. Latest-value ref guard
    useEffect(() => {
        void loadData(id).then(res => {
            if (latestIdRef.current !== id) return
            setData(res)
        })
    }, [id])

    // 6. Fire-and-forget async without React setState inside async boundary
    useEffect(() => {
        setLoading(true)
        void logAnalytics(id).then(() => console.log('done'))
    }, [id])

    // 7. Async IIFE where setter runs ONLY synchronously before await
    useEffect(() => {
        void (async () => {
            setLoading(true)
            await logAnalytics(id)
        })()
    }, [id])

    return <div>{data}{loading ? '...' : ''}</div>
}
`,
        })

        expect(report.effectHazards.filter(h => h.kind === 'uncleaned-async-effect')).toEqual([])
    })

    it('respects // archray-ok: suppression on uncleaned-async-effect', () => {
        const report = analyzeFiles({
            'src/features/SuppressedEffect.tsx': `
import { useEffect, useState } from 'react'
declare function loadData(id: string): Promise<string>

export function SuppressedEffect({ id }: { id: string }) {
    const [data, setData] = useState('')

    // archray-ok: id is monotonic and server responses are idempotent
    useEffect(() => {
        void loadData(id).then(setData)
    }, [id])

    useEffect(() => { // archray-ok: intentional latest-wins cache warm
        void loadData(id).then(res => setData(res))
    }, [id])

    return <div>{data}</div>
}
`,
        })

        expect(report.effectHazards).toEqual([])
    })

    it('deduplicates uncleaned-async-effect when async-effect-no-cancel already fires on the same (file, line)', () => {
        const report = analyzeFiles({
            'src/features/DedupEffect.tsx': `
import { useEffect, useState } from 'react'
declare function fetchUser(id: string): Promise<string>

export function DedupEffect({ id }: { id: string }) {
    const [user, setUser] = useState('')
    useEffect(() => {
        void fetchUser(id).then(res => setUser(res))
    }, [id])
    return <div>{user}</div>
}
`,
        })

        const sameLine = report.effectHazards.filter(h => h.file === 'src/features/DedupEffect.tsx' && h.line === 7)
        expect(sameLine).toHaveLength(1)
        expect(sameLine[0].kind).toBe('async-effect-no-cancel')
        expect(report.effectHazards.filter(h => h.kind === 'uncleaned-async-effect')).toEqual([])
    })
})

describe('frontendRules — SPA entry detection & broken-code-split attribution', () => {
    function parseFacts(rel: string, code: string) {
        const kind = rel.endsWith('.tsx') || rel.endsWith('.jsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
        const sf = ts.createSourceFile(rel, code, ts.ScriptTarget.Latest, true, kind)
        return extractFrontendFileFacts(rel, sf)
    }

    it('ignores createRoot inside template string literals', () => {
        const facts = parseFacts(
            'src/components/TsxRenderer.tsx',
            `
export function renderSandboxHtml(code: string) {
    return \`<!DOCTYPE html>
<html>
  <body>
    <div id="root"></div>
    <script type="module">
      import { createRoot } from 'react-dom/client'
      createRoot(document.getElementById('root')).render(App())
      \${code}
    </script>
  </body>
</html>\`
}
`,
        )
        expect(facts.isSpaEntry).toBe(false)
    })

    it('ignores imperative modal/portal createRoot on document.createElement containers', () => {
        const directCall = parseFacts(
            'src/lib/utils/toast.tsx',
            `
import { createRoot } from 'react-dom/client'
export function showToast(msg: string) {
    createRoot(document.createElement('div')).render(<div>{msg}</div>)
}
`,
        )
        expect(directCall.isSpaEntry).toBe(false)

        const viaLocalVar = parseFacts(
            'src/lib/utils/confirm.tsx',
            `
import { createRoot } from 'react-dom/client'
export function confirmDialog(msg: string): Promise<boolean> {
    const container = document.createElement('div')
    document.body.appendChild(container)
    return new Promise(resolve => {
        const root = createRoot(container)
        root.render(<button onClick={() => { root.unmount(); resolve(true) }}>{msg}</button>)
    })
}
`,
        )
        expect(viaLocalVar.isSpaEntry).toBe(false)
    })

    it('treats real SPA boot entries calling createRoot / hydrateRoot on mount roots as SPA entries', () => {
        const directRoot = parseFacts(
            'src/main.tsx',
            `
import { createRoot } from 'react-dom/client'
import { App } from './App'
createRoot(document.getElementById('root')!).render(<App />)
`,
        )
        expect(directRoot.isSpaEntry).toBe(true)

        const bootstrapFn = parseFacts(
            'src/bootstrap.tsx',
            `
import ReactDOM from 'react-dom/client'
import { App } from './App'
export function mountApp() {
    const el = document.getElementById('root')!
    ReactDOM.createRoot(el).render(<App />)
}
`,
        )
        expect(bootstrapFn.isSpaEntry).toBe(true)

        const hydrateEntry = parseFacts(
            'src/hydrate.tsx',
            `
import { hydrateRoot } from 'react-dom/client'
import { App } from './App'
hydrateRoot(document.getElementById('root')!, <App />)
`,
        )
        expect(hydrateEntry.isSpaEntry).toBe(true)
    })

    it('attributes broken-code-split to the importer file matching dyn.line while preserving eager chain details', () => {
        const sources: Record<string, string> = {
            'src/main.tsx': `
import { createRoot } from 'react-dom/client'
import { initChatStore } from './store/chat'
initChatStore()
createRoot(document.getElementById('root')!).render(<div />)
`,
            'src/store/chat.ts': `
import { migrateV1Chat } from '../models/migrateV1Chat'
export function initChatStore() {
    return migrateV1Chat()
}
export async function lazyMigrate() {
    const mod = await import('../models/migrateV1Chat')
    return mod.migrateV1Chat()
}
`,
            'src/models/migrateV1Chat.ts': `
export function migrateV1Chat() { return 1 }
`,
        }
        const reactFiles = []
        const frontendFiles = []
        for (const [rel, code] of Object.entries(sources)) {
            const kind = rel.endsWith('.tsx') || rel.endsWith('.jsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
            const sf = ts.createSourceFile(rel, code, ts.ScriptTarget.Latest, true, kind)
            reactFiles.push({ file: rel, facts: extractReactGraphFileFacts(rel, sf) })
            frontendFiles.push({ file: rel, facts: extractFrontendFileFacts(rel, sf) })
        }
        const report = analyzeFrontendRules({
            reactFiles,
            frontendFiles,
            storeShallowMap: {},
            staticValueImports: new Map([
                ['src/main.tsx', ['src/store/chat.ts']],
                ['src/store/chat.ts', ['src/models/migrateV1Chat.ts']],
            ]),
            resolveDynamicSpecifier: (fromFile, spec) =>
                fromFile === 'src/store/chat.ts' && spec === '../models/migrateV1Chat'
                    ? 'src/models/migrateV1Chat.ts'
                    : null,
        })

        const hits = report.perfBugs.filter(p => p.kind === 'broken-code-split')
        expect(hits).toHaveLength(1)
        expect(hits[0]).toMatchObject({
            kind: 'broken-code-split',
            file: 'src/store/chat.ts',
            symbol: '../models/migrateV1Chat',
            line: 7,
        })
        expect(hits[0].detail).toContain('src/store/chat.ts:7')
        expect(hits[0].detail).toContain('src/main.tsx -> src/store/chat.ts -> src/models/migrateV1Chat.ts')
        expect(hits[0].fix).toContain('src/models/migrateV1Chat.ts')
    })
})

describe('frontendRules — direct-state-mutation immutable date/math false-positive guards', () => {
    it('abstains on immutable dayjs/moment/DateTime/Decimal/Big .add()/.set()/.subtract() and multi-arg .add()', () => {
        const report = analyzeFiles({
            'src/features/Calendar.tsx': `
import { useState } from 'react'
declare function dayjs(v?: any): any
declare function moment(v?: any): any
declare const DateTime: { now: () => any }
declare class Decimal { constructor(v: number | string); add(v: any): Decimal }
declare class Big { constructor(v: number | string); add(v: any): Big }
type Dayjs = { add: (n: number, unit?: string) => Dayjs, subtract: (n: number, unit?: string) => Dayjs, set: (unit: string, v: number) => Dayjs, format: () => string }

export function Calendar({ initialDate, duration }: { initialDate: any, duration: any }) {
    const [loadMoreDate, setLoadMoreDate] = useState(() => dayjs())
    const [typedDate, setTypedDate] = useState<Dayjs | null>(null)
    const [untypedDate] = useState(initialDate)
    const [momentDate] = useState(() => moment())
    const [luxonDate] = useState(() => DateTime.now())
    const [amount] = useState(() => new Decimal(0))
    const [bigVal] = useState<Big>(() => new Big('1'))

    const handleNextYear = () => {
        const next = loadMoreDate.add(1, 'year')
        const days = [0, 1, 2].map(i => loadMoreDate.add(i, 'day'))
        const zeroed = loadMoreDate.set('hour', 0)
        const sub = loadMoreDate.subtract(1, 'month')
        setLoadMoreDate(next)
        return [days, zeroed, sub]
    }

    const handleOtherLibs = () => {
        const a = typedDate?.set('hour', 0)
        const b = typedDate?.add(duration)
        const c = untypedDate.add(1, 'year')
        const d = untypedDate.add(3, 'day')
        const e = momentDate.add(1, 'week')
        const f = momentDate.set('minute', 0)
        const g = luxonDate.set({ hour: 0 })
        const h = amount.add(10)
        const j = bigVal.add(5)
        if (a) setTypedDate(a)
        return [b, c, d, e, f, g, h, j]
    }

    return <button onClick={() => { handleNextYear(); handleOtherLibs() }}>{loadMoreDate.format()}</button>
}
`,
        })

        expect(report.renderBugs.filter(b => b.kind === 'direct-state-mutation')).toEqual([])
    })

    it('still catches genuine in-place Set.add, Map.set, Array mutators, and property assignments on React state', () => {
        const report = analyzeFiles({
            'src/features/MutableState.tsx': `
import { useState } from 'react'
declare function dayjs(v?: any): any
type Dayjs = { format: () => string }

export function MutableState() {
    const [ids] = useState(() => new Set<string>())
    const [dates] = useState<Set<Dayjs>>(() => new Set())
    const [cache] = useState(() => new Map<string, number>())
    const [items] = useState<string[]>([])
    const [draft] = useState({ count: 0 })

    const mutateAll = () => {
        ids.add('a')
        dates.add(dayjs())
        cache.set('hour', 0)
        items.push('a')
        items.splice(0, 1)
        items.sort()
        draft.count = 1
    }

    return <button onClick={mutateAll}>{ids.size}{dates.size}{cache.size}{items.length}{draft.count}</button>
}
`,
        })

        const hits = report.renderBugs.filter(b => b.kind === 'direct-state-mutation')
        expect(hits.map(h => `${h.symbol}:${h.detail}`)).toEqual([
            'ids:In-place React state mutation `ids.add()` in MutableState',
            'dates:In-place React state mutation `dates.add()` in MutableState',
            'cache:In-place React state mutation `cache.set()` in MutableState',
            'items:In-place React state mutation `items.push()` in MutableState',
            'items:In-place React state mutation `items.splice()` in MutableState',
            'items:In-place React state mutation `items.sort()` in MutableState',
            'draft:In-place React state mutation `draft.count =` in MutableState',
        ])
    })
})

describe('frontendRules — layout-thrashing detached DOM node guards', () => {
    it('abstains when style/class writes target freshly-created detached nodes appended to a DocumentFragment or detached parent', () => {
        const report = analyzeFiles({
            'src/diffeditor.ts': `
export function paintFills(views: any[], fills: HTMLElement[], zones: any[][]) {
    for (const [i, v] of views.entries()) {
        const layer = fills[i]
        const sd = v.scrollDOM
        if (!sd.clientHeight) { layer.replaceChildren(); continue }
        const lr = layer.getBoundingClientRect()
        const cr = v.contentDOM.getBoundingClientRect()
        const dx = cr.left - lr.left
        const dy = cr.top - lr.top
        const width = Math.max(sd.scrollWidth, sd.clientWidth) - dx
        const frag = document.createDocumentFragment()
        for (const z of zones[i]) {
            const n = document.createElement('div')
            n.className = 'diagonal-fill'
            n.style.cssText = \`left:\${dx}px;top:\${dy + z.top}px;width:\${width}px\`
            frag.appendChild(n)
        }
        for (const span of v.contentDOM.querySelectorAll('span.char-insert')) {
            const line = span.closest('.cm-line')
            if (!line) continue
            const r = span.getBoundingClientRect()
            const row = line.getBoundingClientRect()
            const n = document.createElement('div')
            n.className = 'char-insert'
            n.classList.add('highlight')
            n.setAttribute('style', \`left:\${r.left}px;top:\${row.top}px\`)
            n.style.cssText = \`left:\${r.left - lr.left}px;top:\${row.top - lr.top}px\`
            frag.appendChild(n)
        }
        layer.replaceChildren(frag)
    }
}

export function buildSvgAndClones(items: HTMLElement[], template: HTMLElement, host: HTMLElement) {
    const group = document.createElementNS('http://www.w3.org/2000/svg', 'g')
    const frag = document.createDocumentFragment()
    for (const item of items) {
        const rect = item.getBoundingClientRect()
        const svgNode = document.createElementNS('http://www.w3.org/2000/svg', 'rect')
        svgNode.style.width = \`\${rect.width}px\`
        group.appendChild(svgNode)
        const clone = template.cloneNode(true) as HTMLElement
        clone.classList.toggle('wide', rect.width > 100)
        clone.style.top = \`\${rect.top}px\`
        frag.appendChild(clone)
    }
    host.append(group, frag)
}
`,
        })

        expect(report.perfBugs.filter(p => p.kind === 'layout-thrashing')).toEqual([])
    })

    it('still catches genuine live-DOM layout thrashing (mounted before loop, destructured post-mount, queried nodes, and in-loop live mounts)', () => {
        const report = analyzeFiles({
            'src/liveThrash.ts': `
export function paintGutter(gutter: HTMLElement, items: any[], viewH: number) {
    const frag = document.createDocumentFragment()
    const placed: { buttons: HTMLElement, top: number, bottom: number }[] = []
    for (const it of items) {
        const buttons = document.createElement('div')
        buttons.className = 'buttons'
        frag.appendChild(buttons)
        placed.push({ buttons, top: it.top, bottom: it.bottom })
    }
    gutter.replaceChildren(frag)
    for (const { buttons, top, bottom } of placed) {
        const itemH = buttons.clientHeight
        const at = Math.min(viewH - itemH, top + (bottom - top) / 2)
        buttons.style.top = \`\${at - top}px\`
    }
}

export function reflowAfterPaint(body: HTMLElement) {
    const cards = [...body.querySelectorAll('.comment-card')] as HTMLElement[]
    let floor = 0
    for (const c of cards) {
        c.style.top = \`\${floor}px\`
        const h = c.offsetHeight || 120
        floor += h + 8
    }
}

export function mountInsideLoop(container: HTMLElement, widths: number[]) {
    for (const w of widths) {
        const div = document.createElement('div')
        div.style.width = \`\${w}px\`
        container.appendChild(div)
        if (container.offsetHeight > 500) break
    }
}

export function mountedBeforeLoop(items: HTMLElement[]) {
    const box = document.createElement('div')
    document.body.appendChild(box)
    for (const item of items) {
        box.style.width = \`\${item.offsetWidth}px\`
    }
}
`,
        })

        const hits = report.perfBugs.filter(p => p.kind === 'layout-thrashing')
        expect(hits).toHaveLength(4)
        expect(hits.map(h => h.line)).toEqual([12, 22, 30, 41])
    })
})
