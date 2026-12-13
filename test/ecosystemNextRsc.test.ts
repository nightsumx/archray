import { describe, expect, it } from 'vitest'
import { getAstPoolStats, withAstPool } from '../src/astPool'
import { analyzeNextRscEcosystem } from '../src/ecosystemNextRsc'

function run(files: Record<string, string>) {
    return analyzeNextRscEcosystem(new Map(Object.entries(files)))
}

describe('ecosystemNextRsc — Zero-FP Activation Gate', () => {
    it('returns empty findings immediately without parsing ASTs for non-Next.js Vite/Electron/SPA repos', () => {
        const res = withAstPool(() => {
            const out = run({
                'src/app/page.tsx': `
import { useState, useEffect } from 'react'
let globalCount = 0
export default function Page() {
    const [count, setCount] = useState(0)
    useEffect(() => { document.title = String(count) }, [count])
    globalCount++
    return <button onClick={() => setCount(c => c + 1)}>{window.location.href}{process.env.API_SECRET}</button>
}
`,
                'src/app/api/route.ts': `
const cache = new Map<string, string>()
export async function GET() {
    cache.set('a', 'b')
    return new Response('ok')
}
`,
            })
            const stats = getAstPoolStats()
            return { out, stats }
        })

        expect(res.out.renderBugs).toEqual([])
        expect(res.out.memoLeaks).toEqual([])
        expect(res.out.effectHazards).toEqual([])
        expect(res.out.perfBugs).toEqual([])
        // Fast pre-gate avoided all AST parsing
        expect(res.stats.misses).toBe(0)
        expect(res.stats.size).toBe(0)
    })

    it('skips test files even in Next.js App Router repos', () => {
        const out = run({
            'app/layout.tsx': `
import Link from 'next/link'
export default function Layout({ children }: { children: React.ReactNode }) {
    return <html><body><Link href="/">Home</Link>{children}</body></html>
}
`,
            'app/page.test.tsx': `
import { useState } from 'react'
export default function Page() {
    const [x] = useState(0)
    return <button onClick={() => window.alert(x)}>Click</button>
}
`,
            'app/__tests__/route.ts': `
let leaked = ''
export async function GET() {
    leaked = 'oops'
    return Response.json({ leaked })
}
`,
        })

        expect(out.renderBugs).toEqual([])
        expect(out.effectHazards).toEqual([])
    })

    it('recognizes leading directives preceded by comments', () => {
        const out = run({
            'app/layout.tsx': `
import Link from 'next/link'
export default function Layout({ children }: { children: React.ReactNode }) {
    return <html><body><Link href="/">Home</Link>{children}</body></html>
}
`,
            'app/page.tsx': `
// Copyright header comment
/* Multi-line comment before directive */
'use client'
import { useState } from 'react'
export default function Page() {
    const [n, setN] = useState(0)
    return <button onClick={() => setN(n + 1)}>{n}</button>
}
`,
        })

        expect(out.renderBugs).toEqual([])
    })
})

describe('Rule 1: rsc-client-api-in-server', () => {
    it('flags React client hooks, Next.js navigation hooks, unguarded browser globals, and HTML event handlers in Server Components', () => {
        const out = run({
            'app/dashboard/page.tsx': `
import { useState, useEffect, useTransition } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'

export default function DashboardPage() {
    const [open, setOpen] = useState(false)
    const [pending] = useTransition()
    const router = useRouter()
    const params = useSearchParams()
    useEffect(() => {
        document.title = 'Dashboard'
    }, [])
    const token = localStorage.getItem('token')
    const href = window.location.href
    return (
        <div>
            <span>{String(open)}{String(pending)}{params.get('q')}{token}{href}</span>
            <button onClick={() => router.push('/home')}>Go</button>
            <input onChange={() => setOpen(true)} />
        </div>
    )
}
`,
        })

        const hits = out.renderBugs.filter(b => b.kind === 'rsc-client-api-in-server')
        const symbols = hits.map(h => h.symbol)
        expect(symbols).toContain('useState')
        expect(symbols).toContain('useTransition')
        expect(symbols).toContain('useRouter')
        expect(symbols).toContain('useSearchParams')
        expect(symbols).toContain('useEffect')
        expect(symbols).toContain('document')
        expect(symbols).toContain('localStorage')
        expect(symbols).toContain('window')
        expect(symbols).toContain('button.onClick')
        expect(symbols).toContain('input.onChange')
        expect(hits.every(h => h.component === 'DashboardPage')).toBe(true)
    })

    it('flags React.useState namespace calls, aliased hooks, error.tsx without use client, and use server files', () => {
        const out = run({
            'src/app/error.tsx': `
import * as React from 'react'
export default function ErrorBoundary({ error }: { error: Error }) {
    const [shown] = React.useState(true)
    return <div>{shown ? error.message : null}</div>
}
`,
            'src/actions/auth.ts': `
'use server'
import { useState as useLocalState } from 'react'
export async function loginAction() {
    const [x] = useLocalState(0)
    return sessionStorage.getItem(String(x))
}
`,
        })

        const hits = out.renderBugs.filter(b => b.kind === 'rsc-client-api-in-server')
        expect(hits.some(h => h.file === 'src/app/error.tsx' && h.symbol === 'useState')).toBe(true)
        expect(hits.some(h => h.file === 'src/actions/auth.ts' && h.symbol === 'useState')).toBe(true)
        expect(hits.some(h => h.file === 'src/actions/auth.ts' && h.symbol === 'sessionStorage')).toBe(true)
    })

    it('zero-FP: allows <form action={serverAction}>, guarded browser globals, shadowed names, client components, and Pages Router', () => {
        const out = run({
            'app/layout.tsx': `
import Link from 'next/link'
export default function Layout({ children }: { children: React.ReactNode }) {
    return <html><body><Link href="/">Home</Link>{children}</body></html>
}
`,
            'app/page.tsx': `
import { savePost } from './actions'
import { ClientButton } from './ClientButton'

function readDocTitle(document: { title: string }) {
    return document.title
}

function safeReadWidth() {
    if (typeof window === 'undefined') return 0
    return window.innerWidth + localStorage.length
}

export default async function Page() {
    const width = typeof window !== 'undefined' ? window.innerWidth : 0
    const title = typeof document !== 'undefined' && document.title
    const guarded = typeof window === 'undefined' ? '' : sessionStorage.getItem('k')
    const meta = { window: 'ok', document: 'ok' }
    return (
        <form action={savePost}>
            <button type="submit" formAction={savePost}>Save</button>
            <ClientButton onClick={savePost} />
            <span>{width}{String(title)}{guarded}{meta.window}{readDocTitle({ title: 'hi' })}{safeReadWidth()}</span>
        </form>
    )
}
`,
            'app/actions.ts': `
'use server'
export async function savePost() {}
`,
            'app/ClientButton.tsx': `
'use client'
import { useState } from 'react'
export function ClientButton({ onClick }: { onClick: () => void }) {
    const [clicked, setClicked] = useState(false)
    return <button onClick={() => { setClicked(true); onClick() }}>{String(clicked)}</button>
}
`,
            'pages/legacy.tsx': `
import { useState } from 'react'
export default function LegacyPagesRoute() {
    const [n, setN] = useState(0)
    return <button onClick={() => setN(n + 1)}>{n}</button>
}
`,
        })

        expect(out.renderBugs.filter(b => b.kind === 'rsc-client-api-in-server')).toEqual([])
    })

    it('honors inline and previous-line // archray-ok: suppressions', () => {
        const out = run({
            'app/page.tsx': `
import { useState } from 'react'
import Link from 'next/link'
export default function Page() {
    // archray-ok: intentional demo
    const [x] = useState(0)
    const w = window.innerWidth // archray-ok: guarded at runtime
    return (
        <div>
            <Link href="/">{x}{w}</Link>
            {/* archray-ok: handled externally */}
            <button onClick={() => {}}>Ok</button>
        </div>
    )
}
`,
        })

        expect(out.renderBugs.filter(b => b.kind === 'rsc-client-api-in-server')).toEqual([])
    })
})

describe('Rule 2: rsc-server-secret-in-client', () => {
    it('flags direct and transitive client -> server-only/Node/DB runtime import chains with shortest path', () => {
        const out = run({
            'components/DirectClient.tsx': `
'use client'
import { cookies } from 'next/headers'
import 'server-only'
export function DirectClient() {
    return <div>{String(Boolean(cookies))}</div>
}
`,
            'components/TransitiveClient.tsx': `
'use client'
import { getUser } from '@/lib/userService'
export function TransitiveClient() {
    return <div>{String(Boolean(getUser))}</div>
}
`,
            'lib/userService.ts': `
export { queryUser as getUser } from './db'
`,
            'lib/db.ts': `
import { Pool } from 'pg'
export const pool = new Pool()
export async function queryUser(id: string) {
    return pool.query('SELECT * FROM users WHERE id = $1', [id])
}
`,
        })

        const hits = out.renderBugs.filter(b => b.kind === 'rsc-server-secret-in-client')
        expect(hits).toHaveLength(3)

        const directHeaders = hits.find(h => h.file === 'components/DirectClient.tsx' && h.symbol === 'next/headers')
        expect(directHeaders).toBeDefined()
        expect(directHeaders?.line).toBe(3)

        const directServerOnly = hits.find(h => h.file === 'components/DirectClient.tsx' && h.symbol === 'server-only')
        expect(directServerOnly).toBeDefined()
        expect(directServerOnly?.line).toBe(4)

        const transitive = hits.find(h => h.file === 'components/TransitiveClient.tsx' && h.symbol === 'pg')
        expect(transitive).toBeDefined()
        expect(transitive?.line).toBe(3)
        expect(transitive?.detail).toContain('components/TransitiveClient.tsx -> lib/userService.ts -> lib/db.ts -> pg')
    })

    it('flags mixed value+type imports and subpath server packages like drizzle-orm/node-postgres', () => {
        const out = run({
            'components/MixedClient.tsx': `
'use client'
import { type Row, runQuery } from '../lib/orm'
export function MixedClient({ row }: { row?: Row }) {
    return <div>{String(Boolean(runQuery))}{String(Boolean(row))}</div>
}
`,
            'lib/orm.ts': `
import { drizzle } from 'drizzle-orm/node-postgres'
export interface Row { id: string }
export const runQuery = () => drizzle({} as any)
`,
        })

        const hits = out.renderBugs.filter(b => b.kind === 'rsc-server-secret-in-client')
        expect(hits).toHaveLength(1)
        expect(hits[0]).toMatchObject({
            kind: 'rsc-server-secret-in-client',
            file: 'components/MixedClient.tsx',
            symbol: 'drizzle-orm/node-postgres',
            line: 3,
        })
        expect(hits[0].detail).toContain('components/MixedClient.tsx -> lib/orm.ts -> drizzle-orm/node-postgres')
    })

    it('zero-FP: stops at use server modules and skips import type / export type / type-only specifiers', () => {
        const out = run({
            'components/SafeClient.tsx': `
'use client'
import { createOrder } from '../actions/orders'
import type { UserRecord } from '../lib/db'
import { type DbConfig } from '../lib/db'
import type { Prisma } from '@prisma/client'
import { formatPrice } from '../lib/shared'

export function SafeClient({ user }: { user: UserRecord, cfg?: DbConfig, p?: Prisma.UserWhereInput }) {
    return <button onClick={() => createOrder(user.id)}>{formatPrice(10)}</button>
}
`,
            'actions/orders.ts': `
'use server'
import { cookies } from 'next/headers'
import { pool } from '../lib/db'
export async function createOrder(userId: string) {
    cookies()
    return pool.query('INSERT INTO orders VALUES ($1)', [userId])
}
`,
            'lib/db.ts': `
import 'server-only'
import { Pool } from 'pg'
export interface UserRecord { id: string }
export interface DbConfig { url: string }
export const pool = new Pool()
`,
            'lib/shared.ts': `
export type { UserRecord } from './db'
export { type DbConfig } from './db'
export function formatPrice(n: number) { return '$' + n }
`,
        })

        expect(out.renderBugs.filter(b => b.kind === 'rsc-server-secret-in-client')).toEqual([])
    })

    it('supports // archray-ok: suppression on the client import statement', () => {
        const out = run({
            'components/SuppressedClient.tsx': `
'use client'
// archray-ok: bundler alias replaces this in client build
import { db } from '../lib/db'
export function SuppressedClient() {
    return <div>{String(Boolean(db))}</div>
}
`,
            'lib/db.ts': `
import Redis from 'ioredis'
export const db = new Redis()
`,
        })

        expect(out.renderBugs.filter(b => b.kind === 'rsc-server-secret-in-client')).toEqual([])
    })
})

describe('Rule 3: nextjs-missing-public-env', () => {
    it('flags non-NEXT_PUBLIC_ / non-NODE_ENV process.env reads in use client components in Next.js repos', () => {
        const out = run({
            'app/layout.tsx': `
import Link from 'next/link'
export default function Layout({ children }: { children: React.ReactNode }) {
    return <html><body><Link href="/">Home</Link>{children}</body></html>
}
`,
            'components/ConfigWidget.tsx': `
'use client'
export function ConfigWidget() {
    const apiKey = process.env.STRIPE_SECRET_KEY
    const dbUrl = process.env['DATABASE_URL']
    const { JWT_SECRET, NEXT_PUBLIC_APP_NAME, NODE_ENV } = process.env
    const okPublic = process.env.NEXT_PUBLIC_API_URL
    const okNodeEnv = process.env.NODE_ENV
    return <div>{apiKey}{dbUrl}{JWT_SECRET}{NEXT_PUBLIC_APP_NAME}{NODE_ENV}{okPublic}{okNodeEnv}</div>
}
`,
        })

        const hits = out.renderBugs.filter(b => b.kind === 'nextjs-missing-public-env')
        expect(hits.map(h => h.symbol)).toEqual([
            'process.env.STRIPE_SECRET_KEY',
            'process.env.DATABASE_URL',
            'process.env.JWT_SECRET',
        ])
        expect(hits.every(h => h.component === 'ConfigWidget')).toBe(true)
    })

    it('zero-FP: skips NEXT_PUBLIC_*, NODE_ENV, typeof process guards, Server files, non-Next RSC repos, and suppressions', () => {
        const out = run({
            'app/page.tsx': `
import Link from 'next/link'
export default function Page() {
    const secret = process.env.DATABASE_URL
    return <Link href="/">{secret}</Link>
}
`,
            'components/SafeEnvClient.tsx': `
'use client'
export function SafeEnvClient({ keyName }: { keyName: string }) {
    const pub = process.env.NEXT_PUBLIC_SITE_URL
    const env = process.env.NODE_ENV
    const guarded1 = typeof process !== 'undefined' ? process.env.INTERNAL_FLAG : undefined
    const guarded2 = typeof process !== 'undefined' && process.env.OTHER_FLAG
    const dyn = process.env[keyName]
    // archray-ok: injected via custom webpack DefinePlugin
    const defined = process.env.BUILD_SHA
    let earlyGuarded: string | undefined
    if (typeof process !== 'undefined') {
        earlyGuarded = process.env.RUNTIME_HINT
    }
    return <div>{pub}{env}{guarded1}{String(guarded2)}{dyn}{defined}{earlyGuarded}</div>
}
`,
        })

        expect(out.renderBugs.filter(b => b.kind === 'nextjs-missing-public-env')).toEqual([])

        // Pure non-Next.js RSC library (has `'use client'` but NO `next/...` import and NO `app/` route files)
        const nonNext = run({
            'src/components/Widget.tsx': `
'use client'
export function Widget() {
    return <div>{process.env.CUSTOM_ENV}</div>
}
`,
        })
        expect(nonNext.renderBugs.filter(b => b.kind === 'nextjs-missing-public-env')).toEqual([])
    })
})

describe('Rule 4: ssr-module-mutable-state', () => {
    it('flags module-level let and unbounded Map/Set/array mutations inside Route Handlers, Server Actions, and Server Components', () => {
        const out = run({
            'app/api/users/route.ts': `
import { NextResponse } from 'next/server'

let currentUser: string | null = null
let requestCount = 0
const userCache = new Map<string, unknown>()
const seenTokens = new Set<string>()
const auditLog: string[] = []

function recordToken(token: string) {
    seenTokens.add(token)
}

export async function GET(req: Request) {
    currentUser = req.headers.get('x-user')
    requestCount++
    userCache.set(currentUser ?? 'anon', { ts: Date.now() })
    return NextResponse.json({ currentUser, requestCount })
}

export async function POST(req: Request) {
    const token = req.headers.get('x-token') ?? ''
    recordToken(token)
    auditLog.push(token)
    return NextResponse.json({ ok: true })
}

const withAuth = <T,>(fn: T) => fn
export const PUT = withAuth(async (req: Request) => {
    currentUser = req.headers.get('x-user')
    return NextResponse.json({ ok: true })
})
`,
            'app/actions.ts': `
'use server'
let lastSubmittedEmail = ''
export async function submitForm(email: string) {
    lastSubmittedEmail = email
    return { email: lastSubmittedEmail }
}
`,
            'app/profile/page.tsx': `
const pageCache = new Map<string, string>()
export default async function ProfilePage() {
    pageCache.set('current', 'user-1')
    return <div>Profile</div>
}
`,
        })

        const hits = out.effectHazards.filter(h => h.kind === 'ssr-module-mutable-state')
        expect(hits.map(h => `${h.file}:${h.component}:${h.symbol}`)).toEqual([
            'app/actions.ts:submitForm:lastSubmittedEmail',
            // recordToken() is declared above GET, so its mutation line sorts first
            'app/api/users/route.ts:POST:seenTokens',
            'app/api/users/route.ts:GET:currentUser',
            'app/api/users/route.ts:GET:requestCount',
            'app/api/users/route.ts:GET:userCache',
            'app/api/users/route.ts:POST:auditLog',
            'app/api/users/route.ts:PUT:currentUser',
            'app/profile/page.tsx:ProfilePage:pageCache',
        ])
        for (const h of hits) {
            expect(h.detail.toLowerCase()).toContain('cross-request state leakage')
            expect(h.fix.toLowerCase()).toContain('cross-request state leakage')
        }
    })

    it('zero-FP: ignores read-only constants, bounded caches (LRUCache / eviction / clear), lazy DB singletons, local vars, client files, and suppressions', () => {
        const out = run({
            'app/api/safe/route.ts': `
import { NextResponse } from 'next/server'

const CONFIG = { region: 'us-east-1' }
const ALLOWED = ['a', 'b'] as const
const lruCache = new LRUCache<string, string>({ max: 500 })
const boundedMap = new Map<string, string>()
const activeRequests = new Set<string>()
let dbClient: { query: () => string } | null = null
let suppressedCounter = 0

declare class LRUCache<K, V> {
    constructor(opts: { max: number })
    set(k: K, v: V): void
}

export async function GET(req: Request) {
    if (!dbClient) {
        dbClient = { query: () => 'ok' }
    }
    const id = req.headers.get('x-id') ?? '1'
    lruCache.set(id, 'val')
    if (boundedMap.size > 100) {
        const first = boundedMap.keys().next().value
        if (first) boundedMap.delete(first)
    }
    boundedMap.set(id, 'val')

    // Local per-request Map is completely safe
    const localMap = new Map<string, string>()
    localMap.set('k', 'v')

    // archray-ok: intentionally tracked in-process telemetry counter
    suppressedCounter++

    try {
        activeRequests.add(id)
        return NextResponse.json({ region: CONFIG.region, allowed: ALLOWED, db: dbClient.query(), c: suppressedCounter })
    }
    finally {
        activeRequests.delete(id)
    }
}
`,
            'components/ClientCounter.tsx': `
'use client'
let clientClicks = 0
export function ClientCounter() {
    clientClicks++
    return <div>{clientClicks}</div>
}
`,
        })

        expect(out.effectHazards.filter(h => h.kind === 'ssr-module-mutable-state')).toEqual([])
    })
})
