// Content-hash single-file AST extraction cache stored in os.tmpdir().
//
// Caches per-file raw AST facts (independent of other files) keyed by (relPath, sha1(content)),
// so repeat `bun run arch` runs only re-parse files whose contents actually changed.
// Cross-file resolution (import targets, re-export chains, method callers) runs fresh on every call.
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'

export const PARSE_CACHE_VERSION = 12

export interface ParseCacheEntry<T> {
    hash: string
    facts: T
}

interface ParseCacheDiskPayload<T> {
    version: number
    entries: Record<string, ParseCacheEntry<T>>
}

export function hashContent(text: string): string {
    return createHash('sha1').update(text).digest('base64url')
}

export function parseCacheFilePath(root: string): string {
    const repoHash = createHash('sha1').update(path.resolve(root)).digest('hex').slice(0, 12)
    return path.join(os.tmpdir(), `archray-parse-v${PARSE_CACHE_VERSION}-${repoHash}.json`)
}

export function loadParseCache<T>(root: string): Map<string, ParseCacheEntry<T>> {
    const out = new Map<string, ParseCacheEntry<T>>()
    try {
        const file = parseCacheFilePath(root)
        if (!fs.existsSync(file)) return out
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as ParseCacheDiskPayload<T>
        if (!parsed || parsed.version !== PARSE_CACHE_VERSION || typeof parsed.entries !== 'object') {
            return out
        }
        for (const [k, v] of Object.entries(parsed.entries)) {
            if (v && typeof v.hash === 'string' && v.facts) {
                out.set(k, v)
            }
        }
    }
    catch {
        // Corrupted or unavailable cache: silently rebuild
    }
    return out
}

export function saveParseCache<T>(root: string, entries: ReadonlyMap<string, ParseCacheEntry<T>>): void {
    try {
        const file = parseCacheFilePath(root)
        const payload: ParseCacheDiskPayload<T> = {
            version: PARSE_CACHE_VERSION,
            entries: Object.fromEntries(entries),
        }
        const tmp = `${file}.${process.pid}.tmp`
        fs.writeFileSync(tmp, JSON.stringify(payload))
        fs.renameSync(tmp, file)
    }
    catch {
        // Best-effort cache write
    }
}
