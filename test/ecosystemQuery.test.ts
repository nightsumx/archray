import { describe, expect, it } from 'vitest'
import { getAstPoolStats, withAstPool } from '../src/astPool'
import { analyzeQueryEcosystem } from '../src/ecosystemQuery'

function run(files: Record<string, string>) {
    return analyzeQueryEcosystem(new Map(Object.entries(files)))
}

describe('ecosystemQuery — import gating & test file skipping', () => {
    it('fast-path skips files without TanStack Query or SWR runtime imports and skips test files', () => {
        const res = run({
            'src/OtherQuery.tsx': `
import { useEffect, useState } from 'react'
import { useQuery } from '@apollo/client'
class QueryClient {}
function SWRConfig({ value, children }: any) { return children }
export function Other({ userId }: { userId: string }) {
    const qc = new QueryClient()
    const [items, setItems] = useState([])
    const { data } = useQuery({ queryKey: ['users'], queryFn: () => fetch('/api/' + userId) } as any)
    useEffect(() => { setItems(data) }, [data])
    return <SWRConfig value={{ provider: () => new Map() }}>{qc ? items.length : 0}</SWRConfig>
}
`,
            'src/TypeOnly.tsx': `
import type { QueryClient } from '@tanstack/react-query'
export function TypeOnly({ c }: { c: QueryClient | null }) {
    return <div>{String(Boolean(c))}</div>
}
`,
            'src/App.test.tsx': `
import { QueryClient, useQuery } from '@tanstack/react-query'
export function TestFixture({ id }: { id: string }) {
    const qc = new QueryClient()
    const { data } = useQuery({ queryKey: ['x'], queryFn: () => fetch('/api/' + id) })
    return <div>{String(qc)}{String(data)}</div>
}
`,
            'src/__tests__/SwrFixture.tsx': `
import useSWR, { SWRConfig } from 'swr'
export function SwrFixture({ id }: { id: string }) {
    const { data } = useSWR('/api/x', () => fetch('/api/' + id))
    return <SWRConfig value={{ provider: () => new Map() }}>{String(data)}</SWRConfig>
}
`,
            'src/Widget.spec.ts': `
import { useQuery } from '@tanstack/react-query'
export function useWidget(id: string) {
    return useQuery({ queryKey: ['w'], queryFn: () => fetch('/w/' + id) })
}
`,
        })

        expect(res.renderBugs).toEqual([])
        expect(res.memoLeaks).toEqual([])
        expect(res.effectHazards).toEqual([])
        expect(res.perfBugs).toEqual([])
    })
})

describe('ecosystemQuery — query-client-in-render', () => {
    it('flags new QueryClient() directly in React component render bodies (including JSX and aliases)', () => {
        const res = run({
            'src/Providers.tsx': `
import { memo } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { QueryClient as LegacyQC } from 'react-query'

export function App({ children }: { children: any }) {
    const queryClient = new QueryClient()
    return <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
}

export const InlineProvider = memo(({ children }: { children: any }) => (
    <QueryClientProvider client={new LegacyQC()}>{children}</QueryClientProvider>
))
`,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'query-client-in-render')
        expect(hits).toHaveLength(2)
        expect(hits[0]).toMatchObject({
            kind: 'query-client-in-render',
            file: 'src/Providers.tsx',
            component: 'App',
            symbol: 'QueryClient',
            line: 7,
        })
        expect(hits[1]).toMatchObject({
            kind: 'query-client-in-render',
            file: 'src/Providers.tsx',
            component: 'InlineProvider',
            symbol: 'QueryClient',
            line: 12,
        })
    })

    it('abstains on lazy useState, useRef, ref-guarded init, useMemo, module scope, and non-component factories', () => {
        const res = run({
            'src/SafeClient.tsx': `
import { useMemo, useRef, useState } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

const moduleClient = new QueryClient()

export function createQueryClient() {
    return new QueryClient()
}

export function SafeLazy({ children }: { children: any }) {
    const [client] = useState(() => new QueryClient())
    return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

export function SafeMemo({ children }: { children: any }) {
    const client = useMemo(() => new QueryClient(), [])
    return <QueryClientProvider client={client}>{children}</QueryClientProvider>
}

export function SafeRef({ children }: { children: any }) {
    const directRef = useRef(new QueryClient())
    const lazyRef = useRef<QueryClient | null>(null)
    if (!lazyRef.current) {
        lazyRef.current = new QueryClient()
    }
    const nullishRef = useRef<QueryClient | null>(null)
    nullishRef.current ??= new QueryClient()
    const onReset = () => new QueryClient()
    return (
        <QueryClientProvider client={directRef.current ?? moduleClient}>
            <button onClick={onReset}>{children}</button>
        </QueryClientProvider>
    )
}
`,
        })

        expect(res.renderBugs.filter(b => b.kind === 'query-client-in-render')).toEqual([])
    })
})

describe('ecosystemQuery — query-key-missing-dep', () => {
    it('flags missing props, useState, useReducer, useContext, store hooks, legacy 2-arg form, and custom hooks', () => {
        const res = run({
            'src/Queries.tsx': `
import { useContext, useReducer, useState } from 'react'
import { useInfiniteQuery, useQuery, useSuspenseQuery } from '@tanstack/react-query'
declare const TenantContext: any
declare function useAuthStore<T>(sel: (s: any) => T): T
declare function apiGet(path: string, opts?: any): Promise<any>

export function Dashboard({ orgId, filter }: { orgId: string; filter: { status: string; page: number } }) {
    const [tab, setTab] = useState('active')
    const [sort, dispatch] = useReducer((s: string) => s, 'asc')
    const { tenantId } = useContext(TenantContext)
    const userId = useAuthStore(s => s.userId)

    // 1. Missing prop orgId and state tab
    const q1 = useQuery({
        queryKey: ['users'],
        queryFn: () => apiGet('/users', { orgId, tab }),
    })

    // 2. Missing filter.page when only filter.status is in queryKey
    const q2 = useSuspenseQuery({
        queryKey: ['items', filter.status],
        queryFn: () => apiGet('/items', { status: filter.status, page: filter.page }),
    })

    // 3. Missing reducer state sort & context tenantId in useInfiniteQuery
    const q3 = useInfiniteQuery({
        queryKey: ['feed', userId],
        queryFn: ({ pageParam }) => apiGet('/feed', { userId, sort, tenantId, pageParam }),
        initialPageParam: 1,
        getNextPageParam: () => undefined,
    })

    // 4. Legacy 2-arg form missing userId
    const q4 = useQuery(['profile', orgId], () => apiGet('/profile', { orgId, userId }))

    // 5. Local const key resolved and missing tab
    const staticKey = ['audit', orgId]
    const q5 = useQuery({
        queryKey: staticKey,
        queryFn: () => apiGet('/audit', { orgId, tab }),
    })

    return <div onClick={() => { setTab('all'); dispatch() }}>{String(q1)}{String(q2)}{String(q3)}{String(q4)}{String(q5)}</div>
}

export function useOrderHistory(customerId: string) {
    return useQuery({
        queryKey: ['orders'],
        queryFn: () => apiGet('/orders/' + customerId),
    })
}
`,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'query-key-missing-dep')
        expect(hits).toHaveLength(6)
        expect(hits.map(h => ({ component: h.component, symbol: h.symbol }))).toEqual([
            { component: 'Dashboard', symbol: 'useQuery(orgId, tab)' },
            { component: 'Dashboard', symbol: 'useSuspenseQuery(filter.page)' },
            { component: 'Dashboard', symbol: 'useInfiniteQuery(sort, tenantId)' },
            { component: 'Dashboard', symbol: 'useQuery(userId)' },
            { component: 'Dashboard', symbol: 'useQuery(tab)' },
            { component: 'useOrderHistory', symbol: 'useQuery(customerId)' },
        ])
    })

    it('abstains when deps are covered by key, key factory, member base, opaque key, or non-reactive bindings', () => {
        const res = run({
            'src/SafeQueries.tsx': `
import { useCallback, useContext, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
const API_BASE = 'https://api.example.com'
declare const ApiContext: any
declare const queryKeys: { user: (id: string) => readonly unknown[] }
declare function apiGet(url: string, opts?: any): Promise<any>
declare function useApiClient(): { getUser: (id: string) => Promise<any> }

export function SafeComponent({ userId, filter, onLoaded }: { userId: string; filter: { status: string }; onLoaded: (d: any) => void }) {
    const [page, setPage] = useState(1)
    const countRef = useRef(0)
    const queryClient = useQueryClient()
    const api = useApiClient()
    const ctxApi = useContext(ApiContext)
    const format = useCallback((v: any) => v, [])
    function localHelper(v: any) { return v }

    // Covered directly + base of member expression (filter covers filter.status)
    const q1 = useQuery({
        queryKey: ['users', userId, filter, page],
        queryFn: ({ signal, queryKey, meta }) => {
            countRef.current++
            void queryClient
            const res = apiGet(API_BASE, { userId, status: filter.status, page, signal, queryKey, meta })
            onLoaded(res)
            setPage(1)
            return localHelper(format(res))
        },
    })

    // Key factory containing userId + service receiver api.getUser / ctxApi.load
    const q2 = useQuery({
        queryKey: queryKeys.user(userId),
        queryFn: () => ctxApi.load(api.getUser(userId)),
    })

    // Local const key containing userId
    const myKey = ['profile', userId]
    const q3 = useQuery({
        queryKey: myKey,
        queryFn: () => apiGet('/profile/' + userId),
    })

    // Derived local variable whose underlying reactive dep is already in queryKey
    const endpoint = \`/v1/users/\${userId}\`
    const q4 = useQuery({
        queryKey: ['endpoint-user', userId],
        queryFn: () => apiGet(endpoint),
    })

    // Shadowed parameter inside queryFn
    const q5 = useQuery({
        queryKey: ['static'],
        queryFn: () => {
            const list = [1, 2].map(userId => userId * 2)
            return apiGet('/static', list)
        },
    })

    return <div>{String(q1)}{String(q2)}{String(q3)}{String(q4)}{String(q5)}</div>
}

// Opaque queryKey passed as parameter -> abstain to avoid FP
export function useWrappedQuery(opaqueKey: readonly unknown[], id: string) {
    return useQuery({
        queryKey: opaqueKey,
        queryFn: () => apiGet('/wrapped/' + id),
    })
}
`,
        })

        expect(res.renderBugs.filter(b => b.kind === 'query-key-missing-dep')).toEqual([])
    })
})

describe('ecosystemQuery — query-data-effect-mirror', () => {
    it('flags unguarded useEffect/useLayoutEffect mirroring of TanStack Query and SWR data into useState', () => {
        const res = run({
            'src/Mirror.tsx': `
import { useEffect, useLayoutEffect, useState } from 'react'
import { useQuery, useSuspenseQuery } from '@tanstack/react-query'
import useSWR from 'swr'
declare function fetchItems(): Promise<any>

export function MirrorQuery() {
    const [items, setItems] = useState<any[]>([])
    const [users, setUsers] = useState<any[]>([])
    const [profile, setProfile] = useState<any>(null)
    const [swrList, setSwrList] = useState<any[]>([])

    const { data, isSuccess } = useQuery({ queryKey: ['items'], queryFn: fetchItems })
    const { data: userData } = useSuspenseQuery({ queryKey: ['users'], queryFn: fetchItems })
    const profileQuery = useQuery({ queryKey: ['profile'], queryFn: fetchItems })
    const { data: swrData } = useSWR('/api/list', fetchItems)

    useEffect(() => {
        if (isSuccess && data) {
            setItems(data ?? [])
        }
    }, [isSuccess, data])

    useLayoutEffect(() => {
        setUsers(userData.items)
    }, [userData])

    useEffect(() => {
        if (!profileQuery.data) return
        setProfile(profileQuery.data)
    }, [profileQuery.data])

    useEffect(() => {
        if (swrData) setSwrList(swrData)
    }, [swrData])

    return <div>{items.length}{users.length}{String(profile)}{swrList.length}</div>
}
`,
        })

        const hits = res.effectHazards.filter(h => h.kind === 'query-data-effect-mirror')
        expect(hits).toHaveLength(4)
        expect(hits.map(h => h.symbol)).toEqual([
            'setItems(data)',
            'setUsers(userData)',
            'setProfile(profileQuery.data)',
            'setSwrList(swrData)',
        ])
    })

    it('abstains when effect has dirty, initializedRef, draft-null, functional-updater, or mount-only guard', () => {
        const res = run({
            'src/GuardedDraft.tsx': `
import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import useSWR from 'swr'
declare function fetchProfile(): Promise<any>

export function GuardedForms() {
    const [form, setForm] = useState<any>(null)
    const [isDirty, setIsDirty] = useState(false)
    const [draft, setDraft] = useState<string | null>(null)
    const [selected, setSelected] = useState<string>('')
    const [once, setOnce] = useState<any>(null)
    const initializedRef = useRef(false)

    const { data } = useQuery({ queryKey: ['profile'], queryFn: fetchProfile })
    const { data: swrData } = useSWR('/api/profile', fetchProfile)

    // 1. Explicit !isDirty guard
    useEffect(() => {
        if (!isDirty && data) {
            setForm(data)
        }
    }, [data, isDirty])

    // 2. Explicit initializedRef.current early return guard
    useEffect(() => {
        if (initializedRef.current || !data) return
        initializedRef.current = true
        setForm(data)
    }, [data])

    // 3. Explicit draft !== null guard
    useEffect(() => {
        if (draft !== null) return
        if (swrData) setDraft(swrData.bio)
    }, [swrData, draft])

    // 4. Functional updater checking prev state
    useEffect(() => {
        if (data) setSelected(prev => prev || data.defaultId)
    }, [data])

    // 5. Mount-only seed (deps: [])
    useEffect(() => {
        if (data) setOnce(data)
    }, [])

    return <div onClick={() => setIsDirty(true)}>{String(form)}{draft}{selected}{String(once)}</div>
}
`,
        })

        expect(res.effectHazards.filter(h => h.kind === 'query-data-effect-mirror')).toEqual([])
    })
})

describe('ecosystemQuery — query-fn-ignores-signal', () => {
    it('flags direct fetch() inside inline queryFn when signal is omitted or not forwarded', () => {
        const res = run({
            'src/FetchNoSignal.tsx': `
import { useInfiniteQuery, useQuery, useSuspenseQuery } from '@tanstack/react-query'

export function FetchBugs({ id }: { id: string }) {
    // 1. Does not accept signal, 1-arg fetch
    const q1 = useQuery({
        queryKey: ['u1', id],
        queryFn: () => fetch(\`/api/users/\${id}\`).then(r => r.json()),
    })

    // 2. Accepts signal but forgets to pass it in options object
    const q2 = useSuspenseQuery({
        queryKey: ['u2', id],
        queryFn: async ({ signal }) => {
            void signal
            const res = await fetch(\`/api/users/\${id}\`, { headers: { Accept: 'application/json' } })
            return res.json()
        },
    })

    // 3. Local init object without signal in useInfiniteQuery
    const q3 = useInfiniteQuery({
        queryKey: ['u3', id],
        queryFn: async ({ pageParam }) => {
            const init = { method: 'GET' }
            const res = await fetch(\`/api/users/\${id}?p=\${pageParam}\`, init)
            return res.json()
        },
        initialPageParam: 1,
        getNextPageParam: () => undefined,
    })

    // 4. Legacy 2-arg form
    const q4 = useQuery(['u4', id], () => fetch(\`/api/legacy/\${id}\`))

    return <div>{String(q1)}{String(q2)}{String(q3)}{String(q4)}</div>
}
`,
        })

        const hits = res.perfBugs.filter(b => b.kind === 'query-fn-ignores-signal')
        expect(hits).toHaveLength(4)
        expect(hits.map(h => h.symbol)).toEqual([
            'useQuery:fetch',
            'useSuspenseQuery:fetch',
            'useInfiniteQuery:fetch',
            'useQuery:fetch',
        ])
    })

    it('abstains when signal / ctx.signal / AbortController / AbortSignal is passed, or when calling custom helpers', () => {
        const res = run({
            'src/FetchSafe.tsx': `
import { useQuery } from '@tanstack/react-query'
declare const api: { getUsers: (id: string) => Promise<any> }
declare function fetchUsersHelper(id: string): Promise<any>

export function FetchSafe({ id }: { id: string }) {
    const q1 = useQuery({
        queryKey: ['a', id],
        queryFn: ({ signal }) => fetch(\`/api/\${id}\`, { signal }).then(r => r.json()),
    })

    const q2 = useQuery({
        queryKey: ['b', id],
        queryFn: ctx => fetch(\`/api/\${id}\`, { method: 'GET', signal: ctx.signal }),
    })

    const q3 = useQuery({
        queryKey: ['c', id],
        queryFn: () => {
            const controller = new AbortController()
            return fetch(\`/api/\${id}\`, { signal: controller.signal })
        },
    })

    const q4 = useQuery({
        queryKey: ['d', id],
        queryFn: () => fetch(\`/api/\${id}\`, { signal: AbortSignal.timeout(5000) }),
    })

    const q5 = useQuery({
        queryKey: ['e', id],
        queryFn: ({ signal }) => fetch(new Request(\`/api/\${id}\`, { signal })),
    })

    // Custom helpers: must NOT flag
    const q6 = useQuery({
        queryKey: ['f', id],
        queryFn: () => api.getUsers(id),
    })
    const q7 = useQuery({
        queryKey: ['g', id],
        queryFn: () => fetchUsersHelper(id),
    })

    return <div>{String(q1)}{String(q2)}{String(q3)}{String(q4)}{String(q5)}{String(q6)}{String(q7)}</div>
}
`,
        })

        expect(res.perfBugs.filter(b => b.kind === 'query-fn-ignores-signal')).toEqual([])
    })
})

describe('ecosystemQuery — SWR rules (swr-key-missing-dep & swr-cache-provider-in-render)', () => {
    it('flags swr-key-missing-dep for string, template, array, and conditional keys while abstaining when var is in key', () => {
        const res = run({
            'src/SwrKeys.tsx': `
import { useState } from 'react'
import useSWR from 'swr'
import useSWRImmutable from 'swr/immutable'
declare function apiFetch(url: string, opts?: any): Promise<any>

export function SwrView({ orgId, isReady }: { orgId: string; isReady: boolean }) {
    const [page, setPage] = useState(1)

    // Flag 1: static string key missing orgId
    const a = useSWR('/api/users', () => apiFetch('/api/users', { orgId }))

    // Flag 2: array key missing page
    const b = useSWR(['/api/users', orgId], () => apiFetch('/api/users', { orgId, page }))

    // Flag 3: conditional key does not contain page
    const c = useSWRImmutable(isReady ? '/api/orders' : null, () => apiFetch('/api/orders', { page }))

    // Safe 1: template literal contains orgId
    const s1 = useSWR(\`/api/orgs/\${orgId}\`, url => apiFetch(url))

    // Safe 2: array key contains orgId and page
    const s2 = useSWR(['/api/items', orgId, page], () => apiFetch('/api/items', { orgId, page }))

    // Safe 3: conditional null/false key already contains orgId
    const s3 = useSWR(orgId ? '/api/org-summary' : null, () => apiFetch('/api/org-summary', { orgId }))

    // Safe 4: disabled literal null key
    const s4 = useSWR(null, () => apiFetch('/api/disabled', { orgId }))

    // Safe 5: global fetcher (no inline fetcher)
    const s5 = useSWR('/api/global')

    return <div onClick={() => setPage(2)}>{String(a)}{String(b)}{String(c)}{String(s1)}{String(s2)}{String(s3)}{String(s4)}{String(s5)}</div>
}
`,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'swr-key-missing-dep')
        expect(hits).toHaveLength(3)
        expect(hits.map(h => h.symbol)).toEqual([
            'useSWR(orgId)',
            'useSWR(page)',
            'useSWRImmutable(page)',
        ])
    })

    it('flags <SWRConfig value={{ provider: ... }}> in render body and abstains on useMemo, module scope, or config without provider', () => {
        const res = run({
            'src/SwrProvider.tsx': `
import { useMemo } from 'react'
import { SWRConfig } from 'swr'

const STATIC_SWR_CONFIG = { provider: () => new Map() }

export function BadInlineProvider({ children }: { children: any }) {
    return (
        <SWRConfig value={{ revalidateOnFocus: false, provider: () => new Map() }}>
            {children}
        </SWRConfig>
    )
}

export function BadLocalProvider({ children }: { children: any }) {
    const config = { provider: () => new Map() }
    return <SWRConfig value={config}>{children}</SWRConfig>
}

export function GoodProviders({ children }: { children: any }) {
    const memoCfg = useMemo(() => ({ provider: () => new Map() }), [])
    return (
        <SWRConfig value={STATIC_SWR_CONFIG}>
            <SWRConfig value={memoCfg}>
                <SWRConfig value={useMemo(() => ({ provider: () => new Map() }), [])}>
                    <SWRConfig value={{ revalidateOnFocus: false }}>
                        {children}
                    </SWRConfig>
                </SWRConfig>
            </SWRConfig>
        </SWRConfig>
    )
}
`,
        })

        const hits = res.renderBugs.filter(b => b.kind === 'swr-cache-provider-in-render')
        expect(hits).toHaveLength(2)
        expect(hits.map(h => ({ component: h.component, symbol: h.symbol }))).toEqual([
            { component: 'BadInlineProvider', symbol: 'SWRConfig' },
            { component: 'BadLocalProvider', symbol: 'SWRConfig' },
        ])
    })
})

describe('ecosystemQuery — // archray-ok: suppressions', () => {
    it('honors inline and preceding-line suppressions without bleeding into the next statement', () => {
        const res = run({
            'src/Suppressed.tsx': `
import { useEffect, useState } from 'react'
import { QueryClient, useQuery } from '@tanstack/react-query'
import useSWR, { SWRConfig } from 'swr'

export function Suppressed({ userId }: { userId: string }) {
    // archray-ok: intentional isolated client per modal
    const qc1 = new QueryClient()
    const qc2 = new QueryClient() // archray-ok: inline suppression
    const qc3 = new QueryClient()

    const [items, setItems] = useState<any[]>([])

    // archray-ok: static endpoint ignores userId
    const { data } = useQuery({
        queryKey: ['static'],
        queryFn: () => fetch('/api/static/' + userId),
    })

    // archray-ok: intentional full sync
    useEffect(() => {
        if (data) setItems(data)
    }, [data])

    const swr = useSWR('/api/x', () => fetch('/api/' + userId)) // archray-ok: single-tenant

    return (
        // archray-ok: isolated preview sandbox
        <SWRConfig value={{ provider: () => new Map() }}>
            {String(qc1)}{String(qc2)}{String(qc3)}{items.length}{String(swr)}
        </SWRConfig>
    )
}
`,
        })

        // Only qc3 should remain flagged (qc2's inline comment must NOT suppress qc3!)
        expect(res.renderBugs).toHaveLength(1)
        expect(res.renderBugs[0]).toMatchObject({
            kind: 'query-client-in-render',
            component: 'Suppressed',
            line: 10,
        })
        expect(res.effectHazards).toEqual([])
        expect(res.perfBugs).toEqual([])
    })
})

describe('ecosystemQuery — adversarial edge cases & astPool integration', () => {
    it('handles props.x precision, queryOptions(), shorthand properties, opaque spreads, namespace imports, and useSWRInfinite', () => {
        const res = run({
            'src/EdgeCases.tsx': `
import * as RQ from '@tanstack/react-query'
import useSWRInfinite from 'swr/infinite'
declare function apiGet(path: string, opts?: any): Promise<any>

export function PropsObject(props: { orgId: string; userId: string; extraKey: readonly unknown[] }) {
    // Flag: props.orgId is in key, props.userId is NOT
    const q1 = RQ.useQuery(RQ.queryOptions({
        queryKey: ['user', props.orgId],
        queryFn: () => apiGet('/user', { orgId: props.orgId, userId: props.userId }),
    }))

    // Safe: opaque spread [...props.extraKey] -> abstain
    const q2 = RQ.useQuery({
        queryKey: ['user', ...props.extraKey],
        queryFn: () => apiGet('/user', { userId: props.userId }),
    })

    // Flag: shorthand queryKey & queryFn resolved in same component
    const queryKey = ['shorthand']
    const queryFn = () => apiGet('/short', { userId: props.userId })
    const q3 = RQ.useQuery({ queryKey, queryFn })

    // Flag: useSWRInfinite getKey missing props.userId
    const inf1 = useSWRInfinite(
        pageIndex => ['/api/feed', pageIndex, props.orgId],
        () => apiGet('/feed', { orgId: props.orgId, userId: props.userId }),
    )

    // Safe: useSWRInfinite getKey includes props.userId
    const inf2 = useSWRInfinite(
        pageIndex => ['/api/feed', pageIndex, props.userId],
        () => apiGet('/feed', { userId: props.userId }),
    )

    // Safe: mutated init.signal = signal before fetch
    const q4 = RQ.useQuery({
        queryKey: ['mutated-init', props.userId],
        queryFn: ({ signal }) => {
            const init: RequestInit = { method: 'GET' }
            init.signal = signal
            return fetch('/api/u/' + props.userId, init)
        },
    })

    return <div>{String(q1)}{String(q2)}{String(q3)}{String(q4)}{String(inf1)}{String(inf2)}</div>
}
`,
        })

        expect(res.renderBugs.map(b => ({ kind: b.kind, symbol: b.symbol }))).toEqual([
            { kind: 'query-key-missing-dep', symbol: 'useQuery(props.userId)' },
            { kind: 'query-key-missing-dep', symbol: 'useQuery(props.userId)' },
            { kind: 'swr-key-missing-dep', symbol: 'useSWRInfinite(props.userId)' },
        ])
        expect(res.perfBugs).toEqual([])
    })

    it('flags effect mirroring via transformed local variable and data.draft while sharing the astPool', () => {
        const files = new Map<string, string>([
            [
                'src/TransformedMirror.tsx',
                `
import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
declare function fetchDoc(): Promise<{ draft: string; rows: string[] }>

export function DocEditor() {
    const [rows, setRows] = useState<string[]>([])
    const { data } = useQuery({ queryKey: ['doc'], queryFn: fetchDoc })
    useEffect(() => {
        if (data?.draft) {
            const mapped = data.rows.map(r => r.trim())
            setRows(mapped)
        }
    }, [data])
    return <div>{rows.length}</div>
}
`,
            ],
        ])

        const { res1, res2, hitsAfterSecond } = withAstPool(() => {
            const r1 = analyzeQueryEcosystem(files)
            const r2 = analyzeQueryEcosystem(files)
            return { res1: r1, res2: r2, hitsAfterSecond: getAstPoolStats().hits }
        })

        expect(hitsAfterSecond).toBeGreaterThanOrEqual(1)
        expect(res1.effectHazards).toHaveLength(1)
        expect(res2.effectHazards).toHaveLength(1)
        expect(res1.effectHazards[0]).toMatchObject({
            kind: 'query-data-effect-mirror',
            component: 'DocEditor',
            symbol: 'setRows(mapped)',
        })
    })
})
