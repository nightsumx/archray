// Shared source-file constants and module specifier resolver.
import * as path from 'node:path'
import { DEFAULT_SKIP_DIRS } from './config'

export const EXTS = ['.ts', '.tsx', '.mts', '.cts'] as const
export const SKIP_DIRS: ReadonlySet<string> = new Set(DEFAULT_SKIP_DIRS)
export const PROD_ROOTS = ['src'] as const

export function createResolver(
    fileSet: ReadonlySet<string>,
    aliases?: Readonly<Record<string, string>>,
): (fromRel: string, spec: string) => string | null {
    const exactAliases = new Map<string, string>()
    const prefixAliases: [string, string][] = []
    if (aliases) {
        for (const [k, v] of Object.entries(aliases)) {
            if (k.endsWith('/')) prefixAliases.push([k, v])
            else exactAliases.set(k, v)
        }
        prefixAliases.sort((a, b) => b[0].length - a[0].length)
    }

    return (fromRel: string, spec: string): string | null => {
        let base: string | null = null
        const exact = exactAliases.get(spec)
        if (exact !== undefined) {
            base = exact
        }
        else {
            for (const [prefix, target] of prefixAliases) {
                if (spec.startsWith(prefix)) {
                    base = `${target}${spec.slice(prefix.length)}`
                    break
                }
            }
        }
        if (base === null) {
            if (spec.startsWith('.')) {
                base = path.posix.normalize(path.posix.join(path.posix.dirname(fromRel), spec))
            }
            else {
                return null
            }
        }

        const candidates = [base]
        if (base.endsWith('.js')) {
            candidates.push(`${base.slice(0, -3)}.ts`, `${base.slice(0, -3)}.tsx`)
        }
        else if (base.endsWith('.mjs')) {
            candidates.push(`${base.slice(0, -4)}.mts`)
        }
        for (const ext of EXTS) candidates.push(`${base}${ext}`)
        for (const ext of EXTS) candidates.push(`${base}/index${ext}`)

        for (const c of candidates) {
            if (fileSet.has(c)) return c
        }
        return null
    }
}
