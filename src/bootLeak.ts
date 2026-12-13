// Boot-Graph Heavy Vendor Leak & Lazy Barrel Analyzer.
//
// Detects two high-impact SPA cold-start bundle regressions from the static
// module dependency graph:
//   1. heavy-vendor-boot-leak: a heavy external vendor is statically reachable
//      from an SPA boot entry via `value` / `reexport` edges (not code-split).
//   2. lazy-barrel-static-leak: a lazy barrel file (e.g. `lazy.ts`) reachable
//      at boot statically re-exports a target module that pulls heavy vendors
//      or a large dialog/modal/drawer overlay into the initial bundle.
import * as fs from 'node:fs'
import { builtinModules } from 'node:module'
import * as path from 'node:path'
import ts from 'typescript'
import type { DepEdge } from './graph'

export const DEFAULT_HEAVY_VENDOR_BYTES = 200_000
export const DEFAULT_LAZY_BARREL_PATTERN = /(?:^|\/)lazy\.[cm]?tsx?$/
const OVERLAY_FILE_PATTERN = /(?:Dialog|Modal|Drawer)\.[cm]?tsx?$/i
const OVERLAY_MIN_LINES = 300
const MAX_VENDOR_SCAN_FILES = 200
const MAX_VENDOR_SCAN_DEPTH = 6

const NODE_BUILTINS: ReadonlySet<string> = new Set([
    ...builtinModules.map(m => (m.startsWith('node:') ? m.slice(5) : m)),
    'fs',
    'path',
    'crypto',
    'url',
    'events',
    'stream',
    'util',
    'os',
    'child_process',
    'http',
    'https',
    'net',
    'tls',
    'zlib',
    'buffer',
    'process',
    'worker_threads',
    'module',
    'assert',
    'querystring',
    'readline',
    'timers',
    'perf_hooks',
])

export const DEFAULT_ALLOWED_BOOT_VENDORS: ReadonlySet<string> = new Set([
    'react',
    'react-dom',
    'scheduler',
    'react-router',
    'react-router-dom',
    'zustand',
    'use-sync-external-store',
    'clsx',
    'tailwind-merge',
    'class-variance-authority',
    'lucide-react',
    'sonner',
    'immer',
    'jotai',
    'recoil',
    '@tanstack/react-query',
    '@tanstack/react-virtual',
])

const DEFAULT_ALLOWED_BOOT_PREFIXES: readonly string[] = ['@radix-ui/']

export const DEFAULT_HEAVY_VENDORS: ReadonlySet<string> = new Set([
    'monaco-editor',
    'lite-monaco',
    'shiki',
    'codemirror',
    '@codemirror/view',
    '@codemirror/state',
    'xterm',
    '@xterm/xterm',
    'mermaid',
    'recharts',
    'echarts',
    'd3',
    'three',
    'katex',
    'pdfjs-dist',
    'pdf-lib',
    'typescript',
    'elkjs',
    'cytoscape',
    'xlsx',
    'highlight.js',
    'prismjs',
    'lodash',
])

const VENDOR_SKIP_DIRS: ReadonlySet<string> = new Set([
    'node_modules',
    'test',
    'tests',
    '__tests__',
    'spec',
    'specs',
    'docs',
    'doc',
    'examples',
    'example',
    'coverage',
    'bench',
    'benchmarks',
    '.git',
])

const VENDOR_SCAN_SUBDIRS = ['dist', 'esm', 'lib', 'build'] as const
const RUNTIME_ASSET_EXT_RE = /\.(?:[cm]?js|wasm)$/i
const NON_ESM_BUILD_FILE_RE = /(?:\.cjs$|\.(?:cjs|umd|iife)\.)/i
const STATIC_ASSET_IMPORT_RE = /\.(?:css|scss|sass|less|styl|svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|otf|eot)(?:\?.*)?$/i

export interface BootLeakConfig {
    /** Explicit SPA boot entry files relative to repo root (e.g. ['src/main.tsx']). If omitted, auto-discovered from `isSpaEntry` files. */
    bootEntries?: readonly string[]
    /** External packages allowed in the static boot graph regardless of size (e.g. ['react', 'react-dom', 'zustand']). Merged with safe framework defaults. */
    allowedBootVendors?: readonly string[]
    /** External packages explicitly flagged as heavy/lazy-only if reachable from boot (even if node_modules size cannot be read). */
    heavyVendors?: readonly string[]
    /** Size threshold in bytes for auto-detecting heavy node_modules packages (default: 200_000 = 200 KB). */
    heavyVendorBytes?: number
    /** Regex identifying lazy barrel files (default: /(?:^|\/)lazy\.[cm]?tsx?$/). */
    lazyBarrelPattern?: RegExp
}

export interface BootVendorLeak {
    kind: 'heavy-vendor-boot-leak'
    entry: string
    vendor: string
    estimatedBytes: number
    culpritFile: string
    line: number
    chain: string[] // [entry, ..., culpritFile]
    detail: string
    fix: string
}

export interface LazyBarrelLeak {
    kind: 'lazy-barrel-static-leak'
    entry: string
    barrelFile: string
    targetFile: string
    exportedNames: string[]
    line: number
    pulledHeavyVendors: string[]
    subtreeFileCount: number
    detail: string
    fix: string
}

export interface BootLeakReport {
    bootEntries: string[]
    bootFileCount: number
    bootFiles: string[]
    vendorLeaks: BootVendorLeak[]
    lazyBarrelLeaks: LazyBarrelLeak[]
}

interface ExternalImportSite {
    pkg: string
    spec: string
    line: number
}

interface StaticReexportDecl {
    spec: string
    exportedNames: string[]
    line: number
}

/**
 * Normalize an external import specifier to its npm package name (`pkg` or `@scope/pkg`).
 * Returns `null` for relative paths, Node built-ins (`node:*` and bare built-ins), or invalid specs.
 */
export function normalizeExternalPackage(spec: string): string | null {
    if (!spec || spec.startsWith('.') || spec.startsWith('/')) return null
    if (spec.startsWith('node:') || spec.startsWith('bun:')) return null

    if (spec.startsWith('@')) {
        const parts = spec.split('/')
        if (parts.length < 2 || parts[0]!.length < 2 || !parts[1]) return null
        return `${parts[0]}/${parts[1]}`
    }

    const slashIdx = spec.indexOf('/')
    const pkg = slashIdx === -1 ? spec : spec.slice(0, slashIdx)
    if (!pkg || NODE_BUILTINS.has(pkg)) return null
    return pkg
}

function matchesPatternList(pkg: string, exact: ReadonlySet<string>, prefixes: readonly string[]): boolean {
    if (exact.has(pkg)) return true
    for (const prefix of prefixes) {
        if (pkg.startsWith(prefix)) return true
    }
    return false
}

function parseVendorMatchers(items?: readonly string[]): { exact: Set<string>, prefixes: string[] } {
    const exact = new Set<string>()
    const prefixes: string[] = []
    if (!items) return { exact, prefixes }
    for (const raw of items) {
        const item = raw.trim()
        if (!item) continue
        if (item.endsWith('/*')) {
            prefixes.push(item.slice(0, -1))
        }
        else if (item.endsWith('/')) {
            prefixes.push(item)
        }
        else {
            exact.add(item)
        }
    }
    return { exact, prefixes }
}

function extractConditionalTarget(node: unknown): string | undefined {
    if (typeof node === 'string') {
        if (node.includes('*') || /\.d\.[cm]?ts$/i.test(node)) return undefined
        return node
    }
    if (Array.isArray(node)) {
        for (const item of node) {
            const hit = extractConditionalTarget(item)
            if (hit) return hit
        }
        return undefined
    }
    if (node && typeof node === 'object') {
        const rec = node as Record<string, unknown>
        for (const key of ['import', 'browser', 'module', 'default', 'require']) {
            if (key in rec) {
                const hit = extractConditionalTarget(rec[key])
                if (hit) return hit
            }
        }
    }
    return undefined
}

function resolvePackageEntryFile(pkgDir: string, pkgJson: Record<string, unknown>): string | undefined {
    const candidates: string[] = []

    const exp = pkgJson.exports
    if (typeof exp === 'string') {
        const hit = extractConditionalTarget(exp)
        if (hit) candidates.push(hit)
    }
    else if (exp && typeof exp === 'object' && !Array.isArray(exp)) {
        const rec = exp as Record<string, unknown>
        if ('.' in rec) {
            const hit = extractConditionalTarget(rec['.'])
            if (hit) candidates.push(hit)
        }
        else if (!Object.keys(rec).some(k => k.startsWith('.'))) {
            const hit = extractConditionalTarget(rec)
            if (hit) candidates.push(hit)
        }
    }

    for (const field of ['module', 'browser', 'main'] as const) {
        const val = pkgJson[field]
        if (typeof val === 'string' && val.trim().length > 0) {
            candidates.push(val.trim())
        }
    }

    const normalizedPkgDir = path.resolve(pkgDir)
    const prefix = normalizedPkgDir.endsWith(path.sep) ? normalizedPkgDir : normalizedPkgDir + path.sep

    for (const rel of candidates) {
        const base = path.resolve(normalizedPkgDir, rel)
        if (base !== normalizedPkgDir && !base.startsWith(prefix)) continue

        const probes = [base, `${base}.js`, `${base}.mjs`, `${base}.cjs`, path.join(base, 'index.js')]
        for (const probe of probes) {
            try {
                const st = fs.statSync(probe)
                if (st.isFile()) return probe
            }
            catch {
                // ignore missing candidate
            }
        }
    }
    return undefined
}

function findPackageDir(repoRoot: string, pkg: string): string | undefined {
    const pkgSegments = pkg.split('/')
    let dir = path.resolve(repoRoot)
    while (true) {
        const pkgDir = path.join(dir, 'node_modules', ...pkgSegments)
        const pkgJsonPath = path.join(pkgDir, 'package.json')
        try {
            if (fs.statSync(pkgJsonPath).isFile()) return pkgDir
        }
        catch {
            // continue walking up parent directories
        }
        const parent = path.dirname(dir)
        if (parent === dir) return undefined
        dir = parent
    }
}

function scanRuntimeAssetBytes(rootDir: string, preferEsm = false): number {
    let totalBytes = 0
    let scannedFiles = 0
    const queue: Array<{ dir: string, depth: number }> = [{ dir: rootDir, depth: 0 }]

    for (let head = 0; head < queue.length && scannedFiles < MAX_VENDOR_SCAN_FILES; head++) {
        const current = queue[head]!
        let entries: fs.Dirent[]
        try {
            entries = fs.readdirSync(current.dir, { withFileTypes: true })
        }
        catch {
            continue
        }

        for (const entry of entries) {
            if (scannedFiles >= MAX_VENDOR_SCAN_FILES) break
            const name = entry.name
            if (entry.isDirectory()) {
                if (current.depth < MAX_VENDOR_SCAN_DEPTH && !VENDOR_SKIP_DIRS.has(name)) {
                    queue.push({ dir: path.join(current.dir, name), depth: current.depth + 1 })
                }
                continue
            }
            if (!entry.isFile()) continue
            if (!RUNTIME_ASSET_EXT_RE.test(name)) continue
            if (name.endsWith('.map') || /\.d\.[cm]?ts$/i.test(name)) continue
            if (preferEsm && NON_ESM_BUILD_FILE_RE.test(name)) continue

            scannedFiles++
            try {
                totalBytes += fs.statSync(path.join(current.dir, name)).size
            }
            catch {
                // ignore unreadable file
            }
        }
    }

    return totalBytes
}

/**
 * Estimate the shipped JS/WASM size in bytes of an external package under `node_modules`.
 * Walks up parent directories for monorepo layouts and bounds file scans for speed.
 */
export function estimateVendorBytes(
    repoRoot: string,
    pkg: string,
    cache?: Map<string, number>,
): number {
    const cacheKey = `${repoRoot}\0${pkg}`
    const cached = cache?.get(cacheKey)
    if (cached !== undefined) return cached

    let bytes = 0
    const pkgDir = findPackageDir(repoRoot, pkg)
    if (pkgDir) {
        let pkgJson: Record<string, unknown> | undefined
        try {
            const raw = fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8')
            const parsed: unknown = JSON.parse(raw)
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                pkgJson = parsed as Record<string, unknown>
            }
        }
        catch {
            // ignore malformed package.json
        }

        const primaryEntry = pkgJson ? resolvePackageEntryFile(pkgDir, pkgJson) : undefined
        let entryBytes = 0
        if (primaryEntry) {
            try {
                entryBytes = fs.statSync(primaryEntry).size
            }
            catch {
                entryBytes = 0
            }
        }

        const resolvedPkgDir = path.resolve(pkgDir)
        let scanDir: string | undefined

        if (primaryEntry) {
            const entryDir = path.dirname(path.resolve(primaryEntry))
            if (entryDir !== resolvedPkgDir) {
                scanDir = entryDir
            }
        }

        if (!scanDir) {
            for (const sub of VENDOR_SCAN_SUBDIRS) {
                const candidate = path.join(resolvedPkgDir, sub)
                try {
                    if (fs.statSync(candidate).isDirectory()) {
                        scanDir = candidate
                        break
                    }
                }
                catch {
                    // try next standard build directory
                }
            }
        }

        const preferEsm = Boolean(
            primaryEntry && !NON_ESM_BUILD_FILE_RE.test(path.basename(primaryEntry)),
        )
        const scannedBytes = scanRuntimeAssetBytes(scanDir ?? resolvedPkgDir, preferEsm)
        bytes = Math.max(entryBytes, scannedBytes)
    }

    cache?.set(cacheKey, bytes)
    return bytes
}

function getScriptKind(filePath: string): ts.ScriptKind {
    if (filePath.endsWith('.tsx')) return ts.ScriptKind.TSX
    if (filePath.endsWith('.jsx')) return ts.ScriptKind.JSX
    if (filePath.endsWith('.js') || filePath.endsWith('.mjs') || filePath.endsWith('.cjs')) {
        return ts.ScriptKind.JS
    }
    return ts.ScriptKind.TS
}

function readSourceText(
    repoRoot: string,
    relFile: string,
    fileContents: ReadonlyMap<string, string> | undefined,
    diskCache: Map<string, string | null>,
): string | undefined {
    const fromMem = fileContents?.get(relFile)
    if (fromMem !== undefined) return fromMem

    if (diskCache.has(relFile)) {
        return diskCache.get(relFile) ?? undefined
    }

    try {
        const text = fs.readFileSync(path.resolve(repoRoot, relFile), 'utf8')
        diskCache.set(relFile, text)
        return text
    }
    catch {
        diskCache.set(relFile, null)
        return undefined
    }
}

function parseStaticExternalImports(
    filePath: string,
    sourceText: string,
    internalSpecs?: ReadonlySet<string>,
): ExternalImportSite[] {
    const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true, getScriptKind(filePath))
    const sites: ExternalImportSite[] = []

    for (const stmt of sf.statements) {
        let spec: string | undefined

        if (ts.isImportDeclaration(stmt)) {
            if (!stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
            if (stmt.importClause) {
                if (stmt.importClause.isTypeOnly) continue
                const { name, namedBindings } = stmt.importClause
                if (
                    !name
                    && namedBindings
                    && ts.isNamedImports(namedBindings)
                    && namedBindings.elements.length > 0
                    && namedBindings.elements.every(el => el.isTypeOnly)
                ) {
                    continue
                }
            }
            spec = stmt.moduleSpecifier.text
        }
        else if (ts.isExportDeclaration(stmt)) {
            if (stmt.isTypeOnly) continue
            if (!stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
            if (
                stmt.exportClause
                && ts.isNamedExports(stmt.exportClause)
                && stmt.exportClause.elements.length > 0
                && stmt.exportClause.elements.every(el => el.isTypeOnly)
            ) {
                continue
            }
            spec = stmt.moduleSpecifier.text
        }
        else {
            continue
        }

        if (!spec || internalSpecs?.has(spec) || STATIC_ASSET_IMPORT_RE.test(spec)) continue
        const pkg = normalizeExternalPackage(spec)
        if (!pkg) continue
        const line = sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1
        sites.push({ pkg, spec, line })
    }

    return sites
}

function parseStaticReexports(filePath: string, sourceText: string): StaticReexportDecl[] {
    const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true, getScriptKind(filePath))
    const decls: StaticReexportDecl[] = []

    for (const stmt of sf.statements) {
        if (!ts.isExportDeclaration(stmt)) continue
        if (stmt.isTypeOnly) continue
        if (!stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue

        const spec = stmt.moduleSpecifier.text
        const line = sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1

        if (!stmt.exportClause) {
            decls.push({ spec, exportedNames: ['*'], line })
            continue
        }

        if (ts.isNamespaceExport(stmt.exportClause)) {
            decls.push({ spec, exportedNames: [stmt.exportClause.name.text], line })
            continue
        }

        if (ts.isNamedExports(stmt.exportClause)) {
            const names: string[] = []
            for (const el of stmt.exportClause.elements) {
                if (el.isTypeOnly) continue
                names.push(el.name.text)
            }
            if (names.length > 0) {
                decls.push({ spec, exportedNames: names, line })
            }
        }
    }

    return decls
}

function bfsReachable(
    start: string,
    adj: ReadonlyMap<string, readonly string[]>,
): { order: string[], parent: Map<string, string | null> } {
    const parent = new Map<string, string | null>([[start, null]])
    const order: string[] = [start]

    for (let head = 0; head < order.length; head++) {
        const cur = order[head]!
        const nexts = adj.get(cur)
        if (!nexts) continue
        for (const next of nexts) {
            if (parent.has(next)) continue
            parent.set(next, cur)
            order.push(next)
        }
    }

    return { order, parent }
}

function buildChain(target: string, parent: ReadonlyMap<string, string | null>): string[] {
    const chain: string[] = []
    let cur: string | null | undefined = target
    while (cur !== null && cur !== undefined) {
        chain.push(cur)
        cur = parent.get(cur)
    }
    chain.reverse()
    return chain
}

function formatBytesKB(bytes: number): string {
    return `${Math.round(bytes / 1024)} KB`
}

function stripStatefulFlags(re: RegExp): RegExp {
    const flags = re.flags.replace(/[gy]/g, '')
    return flags === re.flags ? re : new RegExp(re.source, flags)
}

export function analyzeBootLeaks(params: {
    repoRoot: string
    edges: readonly DepEdge[]
    spaEntries: readonly string[]
    fileContents?: ReadonlyMap<string, string>
    config?: BootLeakConfig
}): BootLeakReport {
    const { repoRoot, edges, spaEntries, fileContents, config } = params

    const rawEntries = config?.bootEntries && config.bootEntries.length > 0
        ? config.bootEntries
        : spaEntries
    const bootEntries = [...new Set(rawEntries)]

    if (bootEntries.length === 0) {
        return {
            bootEntries: [],
            bootFileCount: 0,
            bootFiles: [],
            vendorLeaks: [],
            lazyBarrelLeaks: [],
        }
    }

    const threshold = config?.heavyVendorBytes ?? DEFAULT_HEAVY_VENDOR_BYTES
    const lazyBarrelPattern = stripStatefulFlags(config?.lazyBarrelPattern ?? DEFAULT_LAZY_BARREL_PATTERN)
    const userAllowed = parseVendorMatchers(config?.allowedBootVendors)
    const userHeavy = new Set(config?.heavyVendors ?? [])
    const allHeavy = new Set<string>([...DEFAULT_HEAVY_VENDORS, ...userHeavy])

    // 1. Build static runtime internal adjacency map, reexport index, and external import map.
    const internalAdjSet = new Map<string, Set<string>>()
    const internalEdgeSpecsByFile = new Map<string, Set<string>>()
    const reexportEdgesByFile = new Map<string, DepEdge[]>()
    const externalByFile = new Map<string, Map<string, ExternalImportSite>>()

    for (const edge of edges) {
        if (!edge.external && edge.spec) {
            let specs = internalEdgeSpecsByFile.get(edge.from)
            if (!specs) {
                specs = new Set()
                internalEdgeSpecsByFile.set(edge.from, specs)
            }
            specs.add(edge.spec)
        }

        if (edge.kind !== 'value' && edge.kind !== 'reexport') continue

        if (edge.external) {
            const rawSpec = edge.spec || edge.to
            if (STATIC_ASSET_IMPORT_RE.test(rawSpec)) continue
            const pkg = normalizeExternalPackage(rawSpec)
            if (!pkg) continue
            let perFile = externalByFile.get(edge.from)
            if (!perFile) {
                perFile = new Map()
                externalByFile.set(edge.from, perFile)
            }
            const existing = perFile.get(pkg)
            if (!existing || edge.line < existing.line) {
                perFile.set(pkg, { pkg, spec: edge.spec || edge.to, line: edge.line })
            }
            continue
        }

        let neighbors = internalAdjSet.get(edge.from)
        if (!neighbors) {
            neighbors = new Set()
            internalAdjSet.set(edge.from, neighbors)
        }
        neighbors.add(edge.to)

        if (edge.kind === 'reexport') {
            let list = reexportEdgesByFile.get(edge.from)
            if (!list) {
                list = []
                reexportEdgesByFile.set(edge.from, list)
            }
            list.push(edge)
        }
    }

    // Sort adjacency lists for deterministic shortest paths.
    const internalAdj = new Map<string, string[]>()
    for (const [from, targets] of internalAdjSet) {
        internalAdj.set(from, [...targets].sort())
    }

    const vendorBytesCache = new Map<string, number>()
    const vendorHeavyDecision = new Map<string, { heavy: boolean, estimatedBytes: number }>()

    const inspectVendor = (pkg: string): { heavy: boolean, estimatedBytes: number } => {
        const cached = vendorHeavyDecision.get(pkg)
        if (cached) return cached

        // Explicit user allow-list overrides defaults and size thresholds.
        if (matchesPatternList(pkg, userAllowed.exact, userAllowed.prefixes)) {
            const res = { heavy: false, estimatedBytes: 0 }
            vendorHeavyDecision.set(pkg, res)
            return res
        }

        // Default framework allow-list unless user explicitly marked it as heavy.
        if (
            matchesPatternList(pkg, DEFAULT_ALLOWED_BOOT_VENDORS, DEFAULT_ALLOWED_BOOT_PREFIXES)
            && !userHeavy.has(pkg)
        ) {
            const res = { heavy: false, estimatedBytes: 0 }
            vendorHeavyDecision.set(pkg, res)
            return res
        }

        const estimatedBytes = estimateVendorBytes(repoRoot, pkg, vendorBytesCache)
        const heavy = allHeavy.has(pkg) || estimatedBytes >= threshold
        const res = { heavy, estimatedBytes }
        vendorHeavyDecision.set(pkg, res)
        return res
    }

    const diskSourceCache = new Map<string, string | null>()
    const lineCountCache = new Map<string, number>()

    const getLineCount = (relFile: string): number => {
        const cached = lineCountCache.get(relFile)
        if (cached !== undefined) return cached
        const text = readSourceText(repoRoot, relFile, fileContents, diskSourceCache)
        const count = !text || text.length === 0 ? 0 : text.split('\n').length
        lineCountCache.set(relFile, count)
        return count
    }

    const parsedExternalFiles = new Set<string>()
    const getExternalImportsForFile = (file: string): Map<string, ExternalImportSite> | undefined => {
        if (!parsedExternalFiles.has(file)) {
            parsedExternalFiles.add(file)
            const sourceText = fileContents?.get(file)
            if (sourceText !== undefined) {
                const internalSpecs = internalEdgeSpecsByFile.get(file)
                const sites = parseStaticExternalImports(file, sourceText, internalSpecs)
                if (sites.length > 0) {
                    let perFile = externalByFile.get(file)
                    if (!perFile) {
                        perFile = new Map()
                        externalByFile.set(file, perFile)
                    }
                    for (const site of sites) {
                        if (!perFile.has(site.pkg)) {
                            perFile.set(site.pkg, site)
                        }
                    }
                }
            }
        }
        return externalByFile.get(file)
    }

    const subtreeCache = new Map<string, { subtreeFileCount: number, pulledHeavyVendors: string[] }>()
    const inspectSubtree = (targetFile: string): { subtreeFileCount: number, pulledHeavyVendors: string[] } => {
        const cached = subtreeCache.get(targetFile)
        if (cached) return cached

        const { order } = bfsReachable(targetFile, internalAdj)
        const heavySet = new Set<string>()
        for (const file of order) {
            const extMap = getExternalImportsForFile(file)
            if (!extMap) continue
            for (const pkg of extMap.keys()) {
                if (inspectVendor(pkg).heavy) {
                    heavySet.add(pkg)
                }
            }
        }

        const result = {
            subtreeFileCount: order.length,
            pulledHeavyVendors: [...heavySet].sort(),
        }
        subtreeCache.set(targetFile, result)
        return result
    }

    const allBootFiles = new Set<string>()
    const vendorLeaks: BootVendorLeak[] = []
    const lazyBarrelLeaks: LazyBarrelLeak[] = []

    for (const entry of bootEntries) {
        const { order, parent } = bfsReachable(entry, internalAdj)
        const reportedVendors = new Set<string>()

        for (const file of order) {
            allBootFiles.add(file)

            // 2. Heavy vendor boot leak detection (BFS order guarantees shortest chain).
            const extMap = getExternalImportsForFile(file)
            if (extMap) {
                const sortedSites = [...extMap.values()].sort(
                    (a, b) => a.line - b.line || a.pkg.localeCompare(b.pkg),
                )
                for (const site of sortedSites) {
                    if (reportedVendors.has(site.pkg)) continue
                    const verdict = inspectVendor(site.pkg)
                    if (!verdict.heavy) continue

                    reportedVendors.add(site.pkg)
                    const chain = buildChain(file, parent)
                    const sizeLabel = verdict.estimatedBytes > 0
                        ? `~${formatBytesKB(verdict.estimatedBytes)}`
                        : 'known heavy vendor'
                    vendorLeaks.push({
                        kind: 'heavy-vendor-boot-leak',
                        entry,
                        vendor: site.pkg,
                        estimatedBytes: verdict.estimatedBytes,
                        culpritFile: file,
                        line: site.line,
                        chain,
                        detail: `Heavy vendor "${site.pkg}" (${sizeLabel}) is statically reachable from boot entry ${entry} via ${chain.join(' -> ')}`,
                        fix: `Code-split "${site.pkg}" behind a dynamic import() or React.lazy() boundary instead of statically importing it in ${file}.`,
                    })
                }
            }

            // 3. Lazy barrel static re-export leak detection.
            if (!lazyBarrelPattern.test(file)) continue

            const reexportEdges = reexportEdgesByFile.get(file)
            if (!reexportEdges || reexportEdges.length === 0) continue

            const barrelText = readSourceText(repoRoot, file, fileContents, diskSourceCache)
            const reexportDecls: StaticReexportDecl[] = barrelText !== undefined
                ? parseStaticReexports(file, barrelText)
                : reexportEdges.map(e => ({ spec: e.spec, exportedNames: ['*'], line: e.line }))

            if (reexportDecls.length === 0) continue

            // Aggregate per target file in this barrel so duplicate re-export lines merge cleanly.
            const groupedByTarget = new Map<string, {
                spec: string
                line: number
                exportedNames: Set<string>
            }>()

            for (const decl of reexportDecls) {
                const matchedEdge = reexportEdges.find(e => e.spec === decl.spec && e.line === decl.line)
                    ?? reexportEdges.find(e => e.spec === decl.spec)
                if (!matchedEdge) continue

                let agg = groupedByTarget.get(matchedEdge.to)
                if (!agg) {
                    agg = { spec: decl.spec, line: decl.line, exportedNames: new Set() }
                    groupedByTarget.set(matchedEdge.to, agg)
                }
                else if (decl.line < agg.line) {
                    agg.line = decl.line
                }
                for (const name of decl.exportedNames) {
                    agg.exportedNames.add(name)
                }
            }

            for (const [targetFile, agg] of groupedByTarget) {
                const { subtreeFileCount, pulledHeavyVendors } = inspectSubtree(targetFile)
                const isLargeOverlay = OVERLAY_FILE_PATTERN.test(targetFile)
                    && getLineCount(targetFile) >= OVERLAY_MIN_LINES

                if (pulledHeavyVendors.length === 0 && !isLargeOverlay) continue

                const exportedNames = [...agg.exportedNames]
                const detail = pulledHeavyVendors.length > 0
                    ? `Lazy barrel ${file} statically re-exports [${exportedNames.join(', ')}] from ${targetFile} (${subtreeFileCount} file${subtreeFileCount === 1 ? '' : 's'}), pulling heavy vendor(s) [${pulledHeavyVendors.join(', ')}] into the boot graph of ${entry}`
                    : `Lazy barrel ${file} statically re-exports [${exportedNames.join(', ')}] from large overlay component ${targetFile} (${getLineCount(targetFile)} lines, ${subtreeFileCount} file${subtreeFileCount === 1 ? '' : 's'}) into the boot graph of ${entry}`

                lazyBarrelLeaks.push({
                    kind: 'lazy-barrel-static-leak',
                    entry,
                    barrelFile: file,
                    targetFile,
                    exportedNames,
                    line: agg.line,
                    pulledHeavyVendors,
                    subtreeFileCount,
                    detail,
                    fix: `Replace static re-export of ${exportedNames.join(', ')} in ${file} with React.lazy(() => import('${agg.spec}')) so ${targetFile} is excluded from the initial bundle.`,
                })
            }
        }
    }

    const bootFiles = [...allBootFiles].sort()
    vendorLeaks.sort((a, b) =>
        a.entry.localeCompare(b.entry)
        || b.estimatedBytes - a.estimatedBytes
        || a.vendor.localeCompare(b.vendor),
    )
    lazyBarrelLeaks.sort((a, b) =>
        a.entry.localeCompare(b.entry)
        || a.barrelFile.localeCompare(b.barrelFile)
        || a.line - b.line
        || a.targetFile.localeCompare(b.targetFile),
    )

    return {
        bootEntries,
        bootFileCount: bootFiles.length,
        bootFiles,
        vendorLeaks,
        lazyBarrelLeaks,
    }
}
