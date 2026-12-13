// Shared single-pass TypeScript SourceFile AST pool.
//
// Global analyzers walk the same repository source files read-only; without a
// pool each analyzer re-runs `ts.createSourceFile` on every file (8x parsing).
// `withAstPool` scopes a transient per-pass cache that releases all AST nodes
// immediately when the outermost pool exits so memory is never retained.
import ts from 'typescript'

export interface AstPoolStats {
    active: boolean
    depth: number
    size: number
    hits: number
    misses: number
    standaloneParses: number
}

interface PoolEntry {
    content: string
    sf: ts.SourceFile
}

let activePool: Map<string, PoolEntry> | null = null
let poolDepth = 0
let poolHits = 0
let poolMisses = 0
let standaloneParses = 0

function normalizePoolKey(filePath: string): string {
    let normalized = filePath.replace(/\\/g, '/')
    while (normalized.startsWith('./')) normalized = normalized.slice(2)
    return normalized
}

export function scriptKindForFile(filePath: string): ts.ScriptKind {
    const lower = filePath.toLowerCase()
    if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX
    if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX
    if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) return ts.ScriptKind.JS
    return ts.ScriptKind.TS
}

export function withAstPool<T>(fn: () => T): T {
    if (poolDepth === 0) {
        activePool = new Map()
        poolHits = 0
        poolMisses = 0
    }
    poolDepth++
    try {
        return fn()
    }
    finally {
        poolDepth--
        if (poolDepth === 0) {
            activePool = null
        }
    }
}

export function getParsedSourceFile(filePath: string, content: string): ts.SourceFile {
    const key = normalizePoolKey(filePath)
    if (activePool !== null) {
        const cached = activePool.get(key)
        if (cached !== undefined && cached.content === content) {
            poolHits++
            return cached.sf
        }
        poolMisses++
        const sf = ts.createSourceFile(key, content, ts.ScriptTarget.Latest, true, scriptKindForFile(key))
        activePool.set(key, { content, sf })
        return sf
    }
    standaloneParses++
    return ts.createSourceFile(key, content, ts.ScriptTarget.Latest, true, scriptKindForFile(key))
}

export function getAstPoolStats(): AstPoolStats {
    return {
        active: activePool !== null,
        depth: poolDepth,
        size: activePool?.size ?? 0,
        hits: poolHits,
        misses: poolMisses,
        standaloneParses,
    }
}
