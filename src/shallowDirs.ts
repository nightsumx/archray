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

interface ShownSymbolItem {
    name: string
    file: string
    callers: number
    kind: SymbolNode['kind']
    paramCount?: number
}

interface DirUnit {
    dir: string
    files: Set<string>
}

interface ShallowDirIndexes {
    importersBySymId: Map<string, Set<string>>
    starImportersByFile: Map<string, Set<string>>
    symsByFile: Map<string, SymbolNode[]>
}

function addToSetMap(map: Map<string, Set<string>>, key: string, value: string): void {
    let set = map.get(key)
    if (!set) {
        set = new Set()
        map.set(key, set)
    }
    set.add(value)
}

function claimDirectoryUnits(files: readonly string[], roots: readonly string[]): DirUnit[] {
    // 1. Collect all candidate directories under configured source roots
    const dirToSubtreeFiles = new Map<string, string[]>()
    for (const f of files) {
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
    const dirUnits: DirUnit[] = []
    for (const dir of sortedDirs) {
        const unclaimed = (dirToSubtreeFiles.get(dir) ?? []).filter(f => !claimed.has(f))
        if (unclaimed.length < SHALLOW_DIR_MIN_FILES) continue
        for (const f of unclaimed) claimed.add(f)
        dirUnits.push({ dir, files: new Set(unclaimed) })
    }
    return dirUnits
}

function indexImportSymbols(
    fileImportSymbols: FunctionStateGraph['fileImportSymbols'],
): { importersBySymId: Map<string, Set<string>>, starImportersByFile: Map<string, Set<string>> } {
    const importersBySymId = new Map<string, Set<string>>()
    const starImportersByFile = new Map<string, Set<string>>()
    for (const [callerFile, byTarget] of fileImportSymbols) {
        for (const [targetFile, syms] of byTarget) {
            for (const s of syms) {
                if (s === '*') {
                    addToSetMap(starImportersByFile, targetFile, callerFile)
                }
                else {
                    addToSetMap(importersBySymId, `${targetFile}::${s}`, callerFile)
                }
            }
        }
    }
    return { importersBySymId, starImportersByFile }
}

function groupSymbolsByFile(symbols: ReadonlyMap<string, SymbolNode>): Map<string, SymbolNode[]> {
    // Group symbols by file (deduplicating default alias at the same line as a named symbol)
    const namedLinesByFile = new Map<string, Set<number>>()
    for (const sym of symbols.values()) {
        if (sym.name === 'default') continue
        let lines = namedLinesByFile.get(sym.file)
        if (!lines) {
            lines = new Set()
            namedLinesByFile.set(sym.file, lines)
        }
        lines.add(sym.line)
    }

    const symsByFile = new Map<string, SymbolNode[]>()
    for (const sym of symbols.values()) {
        if (sym.name === 'default' && namedLinesByFile.get(sym.file)?.has(sym.line)) continue
        let list = symsByFile.get(sym.file)
        if (!list) {
            list = []
            symsByFile.set(sym.file, list)
        }
        list.push(sym)
    }
    return symsByFile
}

function countExternalCallers(
    sym: SymbolNode,
    dirFiles: ReadonlySet<string>,
    graph: FunctionStateGraph,
    importersBySymId: ReadonlyMap<string, Set<string>>,
    starCallers: ReadonlySet<string> | undefined,
): number {
    const extCallers = new Set<string>()
    for (const callerId of graph.symIn.get(sym.id) ?? []) {
        const callerFile = callerId.split('::')[0]
        if (!dirFiles.has(callerFile)) extCallers.add(callerFile)
    }
    for (const callerFile of importersBySymId.get(sym.id) ?? []) {
        if (!dirFiles.has(callerFile)) extCallers.add(callerFile)
    }
    if (starCallers) {
        for (const callerFile of starCallers) {
            if (!dirFiles.has(callerFile)) extCallers.add(callerFile)
        }
    }
    return extCallers.size
}

function collectDirectoryExposure(
    dirFiles: ReadonlySet<string>,
    graph: FunctionStateGraph,
    indexes: ShallowDirIndexes,
): { shownItems: ShownSymbolItem[], hidden: number } {
    const shownItems: ShownSymbolItem[] = []
    let hidden = 0

    for (const f of dirFiles) {
        const fileSyms = indexes.symsByFile.get(f) ?? []
        const starCallers = indexes.starImportersByFile.get(f)
        for (const sym of fileSyms) {
            if (!sym.exported) {
                hidden++
                continue
            }
            const callers = countExternalCallers(sym, dirFiles, graph, indexes.importersBySymId, starCallers)
            if (callers > 0) {
                shownItems.push({
                    name: sym.name,
                    file: f,
                    callers,
                    kind: sym.kind,
                    paramCount: sym.paramCount,
                })
            }
        }
    }
    return { shownItems, hidden }
}

function isSharedNameFamily(shownItems: readonly ShownSymbolItem[]): boolean {
    const filesPerExportName = new Map<string, Set<string>>()
    for (const item of shownItems) {
        addToSetMap(filesPerExportName, item.name, item.file)
    }
    let sharedNameItems = 0
    for (const item of shownItems) {
        if ((filesPerExportName.get(item.name)?.size ?? 0) >= 2) sharedNameItems++
    }
    return sharedNameItems / shownItems.length >= SHALLOW_FAMILY_SHARED_NAME_RATIO
}

function isParallelAdapterFamily(shownItems: readonly ShownSymbolItem[]): boolean {
    // Parallel adapter family: >=3 files each exporting a single handler function with matching paramCount (>=70%)
    const shownByFile = new Map<string, ShownSymbolItem[]>()
    for (const item of shownItems) {
        const list = shownByFile.get(item.file) ?? []
        list.push(item)
        shownByFile.set(item.file, list)
    }
    const singleFnFiles = [...shownByFile.values()].filter(list => list.length === 1 && list[0].kind === 'fn')
    if (singleFnFiles.length < 3 || singleFnFiles.length < Math.ceil(shownByFile.size * 0.7)) {
        return false
    }
    const arityCounts = new Map<number, number>()
    let fnTotal = 0
    for (const [item] of singleFnFiles) {
        if (item.paramCount === undefined) continue
        fnTotal++
        arityCounts.set(item.paramCount, (arityCounts.get(item.paramCount) ?? 0) + 1)
    }
    const maxSameArity = Math.max(0, ...arityCounts.values())
    return fnTotal >= 3 && maxSameArity / fnTotal >= 0.7
}

function evaluateDirectoryUnit(
    unit: DirUnit,
    graph: FunctionStateGraph,
    indexes: ShallowDirIndexes,
): ShallowDirEntry | null {
    const { dir, files } = unit
    const { shownItems, hidden } = collectDirectoryExposure(files, graph, indexes)

    const shown = shownItems.length
    if (shown < SHALLOW_DIR_MIN_SHOWN) return null

    const total = shown + hidden
    const interfaceRatio = total === 0 ? 0 : shown / total
    if (interfaceRatio < SHALLOW_DIR_MIN_RATIO) return null

    // Anti-FP Filter 1: Catalog (< 1.5 externally used exports per file)
    if (shown / files.size < SHALLOW_CATALOG_MAX_PER_FILE) return null

    // Anti-FP Filter 2: Family (parallel platform/provider implementations)
    if (isSharedNameFamily(shownItems)) return null
    if (isParallelAdapterFamily(shownItems)) return null

    // Anti-FP Filter 3: Low Reuse (avg external caller files per shown item < 2.0)
    const totalCallers = shownItems.reduce((sum, item) => sum + item.callers, 0)
    const avgExternalCallers = totalCallers / shown
    if (avgExternalCallers < SHALLOW_LOW_REUSE_MIN_CALLERS) return null

    shownItems.sort((a, b) => b.callers - a.callers || a.name.localeCompare(b.name))
    return {
        dir,
        fileCount: files.size,
        shown,
        hidden,
        interfaceRatio: Number(interfaceRatio.toFixed(3)),
        avgExternalCallers: Number(avgExternalCallers.toFixed(2)),
        topShown: shownItems.slice(0, 6).map(i => ({ name: i.name, file: i.file, callers: i.callers })),
    }
}

export function detectShallowDirectories(
    graph: FunctionStateGraph,
    roots: readonly string[] = PROD_ROOTS,
): ShallowDirEntry[] {
    const dirUnits = claimDirectoryUnits(graph.files, roots)
    if (dirUnits.length === 0) return []

    // 3. Pre-index direct symbol imports, namespace imports, and symbols per file
    const { importersBySymId, starImportersByFile } = indexImportSymbols(graph.fileImportSymbols)
    const symsByFile = groupSymbolsByFile(graph.symbols)
    const indexes: ShallowDirIndexes = { importersBySymId, starImportersByFile, symsByFile }

    const findings: ShallowDirEntry[] = []
    for (const unit of dirUnits) {
        const entry = evaluateDirectoryUnit(unit, graph, indexes)
        if (entry) findings.push(entry)
    }

    return findings.sort((a, b) =>
        b.interfaceRatio - a.interfaceRatio
        || b.shown - a.shown
        || a.dir.localeCompare(b.dir),
    )
}
