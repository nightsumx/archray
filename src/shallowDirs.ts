// Shallow directory detector (Ousterhout Deep Modules principle; `--rule shallow`).
//
// Measures each module directory's exposed interface (`shown`: exported symbols imported/called
// outside the directory) against its encapsulated internals (`hidden`: unexported symbols),
// using bottom-up file claiming and 3 anti-false-positive filters:
//   1. Catalog filter:   shown / fileCount < 1.5 (component/type catalogs, 1 entry per file)
//   2. Family filter:    >= 30% cross-file shared export names OR parallel single-adapter files with uniform arity
//   3. Low-reuse filter: avg external caller files per shown export < 2.0
import * as path from 'node:path'
import type { FunctionStateGraph, SymbolNode } from './graph'
import { PROD_ROOTS } from './graph'

export const SHALLOW_DIR_MIN_FILES = 3
export const SHALLOW_DIR_MIN_SHOWN = 6
export const SHALLOW_DIR_MIN_RATIO = 0.65
export const SHALLOW_CATALOG_MAX_PER_FILE = 1.5
export const SHALLOW_FAMILY_SHARED_NAME_RATIO = 0.3
export const SHALLOW_LOW_REUSE_MIN_CALLERS = 2.0

export interface ShallowDirEntry {
    dir: string
    fileCount: number
    shown: number
    hidden: number
    interfaceRatio: number
    avgExternalCallers: number
    topShown: { name: string, file: string, callers: number }[]
}

function isProdRootDir(dir: string, roots: readonly string[]): boolean {
    for (const r of roots) {
        if (dir === r || r.startsWith(`${dir}/`)) return true
    }
    return false
}

function parentDirsOf(file: string, roots: readonly string[]): string[] {
    const out: string[] = []
    let cur = path.posix.dirname(file)
    while (cur && cur !== '.' && cur !== '/') {
        if (isProdRootDir(cur, roots)) break
        out.push(cur)
        const next = path.posix.dirname(cur)
        if (next === cur) break
        cur = next
    }
    return out
}

export function detectShallowDirectories(
    graph: FunctionStateGraph,
    roots: readonly string[] = PROD_ROOTS,
): ShallowDirEntry[] {
    // 1. Collect all candidate directories under configured source roots
    const dirToSubtreeFiles = new Map<string, string[]>()
    for (const f of graph.files) {
        for (const d of parentDirsOf(f, roots)) {
            let list = dirToSubtreeFiles.get(d)
            if (!list) {
                list = []
                dirToSubtreeFiles.set(d, list)
            }
            list.push(f)
        }
    }

    // 2. Bottom-up claim: deeper directories with >= SHALLOW_DIR_MIN_FILES claim their files first
    const sortedDirs = [...dirToSubtreeFiles.keys()].sort((a, b) => {
        const da = a.split('/').length
        const db = b.split('/').length
        return db - da || a.localeCompare(b)
    })

    const claimed = new Set<string>()
    const dirUnits: { dir: string, files: Set<string> }[] = []
    for (const dir of sortedDirs) {
        const unclaimed = (dirToSubtreeFiles.get(dir) ?? []).filter(f => !claimed.has(f))
        if (unclaimed.length < SHALLOW_DIR_MIN_FILES) continue
        for (const f of unclaimed) claimed.add(f)
        dirUnits.push({ dir, files: new Set(unclaimed) })
    }

    if (dirUnits.length === 0) return []

    // 3. Pre-index direct symbol imports and namespace imports per target file
    const importersBySymId = new Map<string, Set<string>>()
    const starImportersByFile = new Map<string, Set<string>>()
    for (const [callerFile, byTarget] of graph.fileImportSymbols) {
        for (const [targetFile, syms] of byTarget) {
            for (const s of syms) {
                if (s === '*') {
                    let set = starImportersByFile.get(targetFile)
                    if (!set) {
                        set = new Set()
                        starImportersByFile.set(targetFile, set)
                    }
                    set.add(callerFile)
                }
                else {
                    const id = `${targetFile}::${s}`
                    let set = importersBySymId.get(id)
                    if (!set) {
                        set = new Set()
                        importersBySymId.set(id, set)
                    }
                    set.add(callerFile)
                }
            }
        }
    }

    // Group symbols by file (deduplicating default alias at the same line as a named symbol)
    const symsByFile = new Map<string, SymbolNode[]>()
    const namedLinesByFile = new Map<string, Set<number>>()
    for (const sym of graph.symbols.values()) {
        if (sym.name !== 'default') {
            let lines = namedLinesByFile.get(sym.file)
            if (!lines) {
                lines = new Set()
                namedLinesByFile.set(sym.file, lines)
            }
            lines.add(sym.line)
        }
    }
    for (const sym of graph.symbols.values()) {
        if (sym.name === 'default' && namedLinesByFile.get(sym.file)?.has(sym.line)) continue
        let list = symsByFile.get(sym.file)
        if (!list) {
            list = []
            symsByFile.set(sym.file, list)
        }
        list.push(sym)
    }

    const findings: ShallowDirEntry[] = []

    for (const { dir, files } of dirUnits) {
        const shownItems: {
            name: string
            file: string
            callers: number
            kind: SymbolNode['kind']
            paramCount?: number
        }[] = []
        let hidden = 0

        for (const f of files) {
            const fileSyms = symsByFile.get(f) ?? []
            const starCallers = starImportersByFile.get(f)
            for (const sym of fileSyms) {
                if (!sym.exported) {
                    hidden++
                    continue
                }
                const extCallers = new Set<string>()
                for (const callerId of graph.symIn.get(sym.id) ?? []) {
                    const callerFile = callerId.split('::')[0]
                    if (!files.has(callerFile)) extCallers.add(callerFile)
                }
                for (const callerFile of importersBySymId.get(sym.id) ?? []) {
                    if (!files.has(callerFile)) extCallers.add(callerFile)
                }
                if (starCallers) {
                    for (const callerFile of starCallers) {
                        if (!files.has(callerFile)) extCallers.add(callerFile)
                    }
                }
                if (extCallers.size > 0) {
                    shownItems.push({
                        name: sym.name,
                        file: f,
                        callers: extCallers.size,
                        kind: sym.kind,
                        paramCount: sym.paramCount,
                    })
                }
            }
        }

        const shown = shownItems.length
        if (shown < SHALLOW_DIR_MIN_SHOWN) continue

        const total = shown + hidden
        const interfaceRatio = total === 0 ? 0 : shown / total
        if (interfaceRatio < SHALLOW_DIR_MIN_RATIO) continue

        // Anti-FP Filter 1: Catalog (< 1.5 externally used exports per file)
        if (shown / files.size < SHALLOW_CATALOG_MAX_PER_FILE) continue

        // Anti-FP Filter 2: Family (parallel platform/provider implementations)
        const filesPerExportName = new Map<string, Set<string>>()
        for (const item of shownItems) {
            let set = filesPerExportName.get(item.name)
            if (!set) {
                set = new Set()
                filesPerExportName.set(item.name, set)
            }
            set.add(item.file)
        }
        let sharedNameItems = 0
        for (const item of shownItems) {
            if ((filesPerExportName.get(item.name)?.size ?? 0) >= 2) sharedNameItems++
        }
        if (sharedNameItems / shown >= SHALLOW_FAMILY_SHARED_NAME_RATIO) continue

        // Parallel adapter family: >=3 files each exporting a single handler function with matching paramCount (>=70%)
        const shownByFile = new Map<string, typeof shownItems>()
        for (const item of shownItems) {
            const list = shownByFile.get(item.file) ?? []
            list.push(item)
            shownByFile.set(item.file, list)
        }
        const singleFnFiles = [...shownByFile.values()].filter(list => list.length === 1 && list[0].kind === 'fn')
        if (singleFnFiles.length >= 3 && singleFnFiles.length >= Math.ceil(shownByFile.size * 0.7)) {
            const arityCounts = new Map<number, number>()
            let fnTotal = 0
            for (const [item] of singleFnFiles) {
                if (item.paramCount !== undefined) {
                    fnTotal++
                    arityCounts.set(item.paramCount, (arityCounts.get(item.paramCount) ?? 0) + 1)
                }
            }
            const maxSameArity = Math.max(0, ...arityCounts.values())
            if (fnTotal >= 3 && maxSameArity / fnTotal >= 0.7) continue
        }

        // Anti-FP Filter 3: Low Reuse (avg external caller files per shown item < 2.0)
        const totalCallers = shownItems.reduce((sum, item) => sum + item.callers, 0)
        const avgExternalCallers = totalCallers / shown
        if (avgExternalCallers < SHALLOW_LOW_REUSE_MIN_CALLERS) continue

        shownItems.sort((a, b) => b.callers - a.callers || a.name.localeCompare(b.name))
        findings.push({
            dir,
            fileCount: files.size,
            shown,
            hidden,
            interfaceRatio: Number(interfaceRatio.toFixed(3)),
            avgExternalCallers: Number(avgExternalCallers.toFixed(2)),
            topShown: shownItems.slice(0, 6).map(i => ({ name: i.name, file: i.file, callers: i.callers })),
        })
    }

    return findings.sort((a, b) =>
        b.interfaceRatio - a.interfaceRatio
        || b.shown - a.shown
        || a.dir.localeCompare(b.dir),
    )
}
