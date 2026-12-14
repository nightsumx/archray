// Boot-Graph Heavy Vendor Leak, Entry Budgets, Lazy Barrel & Startup Waterfall Analyzer.
//
// Detects high-impact cold-start regressions from the static dependency graph & AST:
//   1. heavy-vendor-boot-leak: a heavy external vendor is statically reachable
//      from a boot entry via `value` / `reexport` edges (not code-split).
//   2. forbidden-boot-import: an entry-specific forbidden external package/subpath
//      or forbidden internal path prefix is statically reachable from a boot entry.
//   3. lazy-barrel-static-leak: a lazy barrel file (e.g. `lazy.ts`) reachable
//      at boot statically re-exports a target module that pulls heavy vendors
//      or a large dialog/modal/drawer overlay into the initial bundle.
//   4. startupWaterfalls (`sync-io-before-ready`, `serial-await-waterfall`):
//      blocking sync Node APIs or independent consecutive `await` waterfalls
//      before a startup ready marker in Main/Node entrypoints.
import * as fs from 'node:fs'
import { builtinModules } from 'node:module'
import * as path from 'node:path'
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'
import { getFileImports, lineOf, unwrapExpr } from './astUtils'
import type { DepEdge } from './graph'
import type { SemanticFacts } from './semanticFacts'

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
    'mobx',
    'mobx-react-lite',
    'mobx-react',
    'zustand',
    'jotai',
    'recoil',
    'valtio',
    '@reduxjs/toolkit',
    'react-redux',
    'use-sync-external-store',
    '@tanstack/react-query',
    '@tanstack/react-virtual',
    'swr',
    'localforage',
    'dayjs',
    'date-fns',
    'es-toolkit',
    'lodash-es',
    'lucide-react',
    'immer',
    'zod',
    'clsx',
    'tailwind-merge',
    'class-variance-authority',
    'sonner',
])

const DEFAULT_ALLOWED_BOOT_PREFIXES: readonly string[] = ['@radix-ui/']

export const DEFAULT_HEAVY_VENDORS: ReadonlySet<string> = new Set([
    'monaco-editor',
    'lite-monaco',
    'shiki',
    'codemirror',
    '@codemirror/view',
    '@codemirror/state',
    'tiptap',
    'xterm',
    '@xterm/xterm',
    'mermaid',
    'recharts',
    'echarts',
    'd3',
    'three',
    'katex',
    'sucrase',
    'pdfjs-dist',
    'pdf-lib',
    'typescript',
    'prettier',
    'elkjs',
    'cytoscape',
    'xlsx',
    'highlight.js',
    'prismjs',
    'moment',
    'lodash',
])

const DEFAULT_HEAVY_VENDOR_PREFIXES: readonly string[] = ['@codemirror/', '@tiptap/']

const VENDOR_SKIP_DIRS: ReadonlySet<string> = new Set([
    'node_modules',
    'locale',
    'locales',
    'fp',
    'i18n',
    'lang',
    'langs',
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
const RUNTIME_JS_EXT_RE = /\.[cm]?js$/i
const RUNTIME_TS_EXT_RE = /\.[cm]?tsx?$/i
const NON_ESM_BUILD_FILE_RE = /(?:\.cjs$|\.(?:cjs|umd|iife)\.)/i
const STATIC_ASSET_IMPORT_RE = /\.(?:css|scss|sass|less|styl|svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|otf|eot)(?:\?.*)?$/i
const STATIC_REL_IMPORT_RE = /(?:\bimport\s*["'](\.\.?\/[^"']+)["']|\b(?:import|export)(?:\s+|(?=[{*]))[^"'`;()]*?\bfrom\s*["'](\.\.?\/[^"']+)["']|\brequire\s*\(\s*["'](\.\.?\/[^"']+)["']\s*\))/g
const MAX_ENTRY_SCAN_FILE_BYTES = 1_000_000

export interface BootEntryRule {
    /** Repo-relative entry file (e.g. 'remote/web/main.tsx'). */
    entry: string
    /** Optional per-entry heavy vendor byte threshold override (e.g. 120_000 for mobile PWA). */
    heavyVendorBytes?: number
    /** Additional allowed vendors specific to this entry. */
    allowedBootVendors?: readonly string[]
    /** Forbidden internal path prefixes reachable statically from this entry (e.g. ['src/store/'] for mobile web). */
    forbiddenInternalPrefixes?: readonly string[]
    /** Forbidden external package/subpath patterns (e.g. ['highlight.js/lib/common', 'rehype-katex', 'katex']). Exact package or subpath prefix match. */
    forbiddenVendors?: readonly string[]
    /** Optional aliased specifiers intentionally shimmed by the bundler for this entry (e.g. ['highlight.js/lib/common', '@/store/app']). */
    aliasedSpecifiers?: readonly string[]
}

export interface StartupEntrySpec {
    /** Repo-relative startup entry file (e.g. 'electron/main.ts'). */
    entry: string
    /** Function/method call names marking when UI/server is ready (e.g. ['createWindow', 'restore', 'listen']). */
    readyMarkers?: readonly string[]
}

export interface BootLeakConfig {
    /** Explicit SPA boot entry files relative to repo root (e.g. ['src/main.tsx']). If omitted, auto-discovered from `isSpaEntry` files. */
    bootEntries?: readonly string[]
    /** External packages allowed in the static boot graph regardless of size (e.g. ['react', 'react-dom', 'zustand']). Merged with safe framework defaults. */
    allowedBootVendors?: readonly string[]
    /** External packages explicitly flagged as heavy/lazy-only if reachable from boot (even if node_modules size cannot be read). */
    heavyVendors?: readonly string[]
    /** External package/subpath patterns forbidden across all boot entries (exact package or subpath prefix match). Overrides allowlist and tree-shaking checks. */
    forbiddenVendors?: readonly string[]
    /** Size threshold in bytes for auto-detecting heavy node_modules packages (default: 200_000 = 200 KB). */
    heavyVendorBytes?: number
    /** Regex identifying lazy barrel files (default: /(?:^|\/)lazy\.[cm]?tsx?$/). */
    lazyBarrelPattern?: RegExp
    /** Per-entry boot budgets, allow-lists, forbidden imports, and bundler alias shims. */
    entryRules?: readonly BootEntryRule[]
    /** Main/Node startup entrypoints to scan for sync I/O and serial await waterfalls before ready markers. */
    startupEntries?: readonly StartupEntrySpec[]
}

export type BootVendorLeakKind = 'heavy-vendor-boot-leak' | 'forbidden-boot-import'

export interface BootVendorLeak {
    kind: BootVendorLeakKind
    entry: string
    vendor: string
    estimatedBytes: number
    culpritFile: string
    line: number
    chain: string[] // [entry, ..., culpritFile] (or [entry, ..., culpritFile, forbiddenInternalFile])
    detail: string
    fix: string
}

export type BootLeakFinding = BootVendorLeak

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

export type StartupWaterfallKind = 'sync-io-before-ready' | 'serial-await-waterfall'

export interface StartupWaterfallFinding {
    kind: StartupWaterfallKind
    file: string
    line: number
    detail: string
    fix: string
}

export interface BootLeakReport {
    bootEntries: string[]
    bootFileCount: number
    bootFiles: string[]
    vendorLeaks: BootVendorLeak[]
    lazyBarrelLeaks: LazyBarrelLeak[]
    startupWaterfalls: StartupWaterfallFinding[]
}

export const EMPTY_BOOT_LEAK_REPORT: BootLeakReport = {
    bootEntries: [],
    bootFileCount: 0,
    bootFiles: [],
    vendorLeaks: [],
    lazyBarrelLeaks: [],
    startupWaterfalls: [],
}

const DEFAULT_STARTUP_READY_MARKERS: readonly string[] = [
    'createWindow',
    'restore',
    'listen',
    'show',
]

const BLOCKING_SYNC_IO_APIS: ReadonlySet<string> = new Set([
    'execSync',
    'execFileSync',
    'spawnSync',
    'readdirSync',
    'rmSync',
    'cpSync',
])

const STARTUP_FUNCTION_NAME_RE = /^(?:main|start|boot|init|bootstrap|startup)(?:[A-Z_].*)?$/

interface InternalEdgeTarget {
    to: string
    spec: string
    line: number
}

interface ExternalImportSite {
    pkg: string
    spec: string
    line: number
    /** True when AST confirms every static import/re-export of `spec` in this file uses named bindings only. */
    namedOnly?: boolean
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

function parseExternalPackageSpec(spec: string): { pkg: string, subpath?: string } | null {
    const clean = spec.split('?', 1)[0]!.trim()
    const pkg = normalizeExternalPackage(clean)
    if (!pkg) return null
    if (clean.length === pkg.length || !clean.startsWith(`${pkg}/`)) return { pkg }
    const rest = clean.slice(pkg.length + 1).replace(/^\/+/, '')
    if (!rest) return { pkg }
    return { pkg, subpath: `./${rest}` }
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

const EXPORT_CONDITION_PRIORITY = ['browser', 'import', 'module', 'default', 'require'] as const

function collectConditionalTargets(
    node: unknown,
    out: string[],
    wildcardReplacement?: string,
    suffixAppend?: string,
): void {
    if (typeof node === 'string') {
        let target = node
        if (wildcardReplacement !== undefined) {
            target = target.replaceAll('*', wildcardReplacement)
        }
        else if (target.includes('*')) {
            return
        }
        if (suffixAppend !== undefined) {
            if (!target.endsWith('/')) return
            target = `${target}${suffixAppend}`
        }
        if (/\.d\.[cm]?ts$/i.test(target)) return
        if (!out.includes(target)) out.push(target)
        return
    }
    if (Array.isArray(node)) {
        for (const item of node) {
            collectConditionalTargets(item, out, wildcardReplacement, suffixAppend)
        }
        return
    }
    if (node && typeof node === 'object') {
        const rec = node as Record<string, unknown>
        for (const key of EXPORT_CONDITION_PRIORITY) {
            if (key in rec) {
                collectConditionalTargets(rec[key], out, wildcardReplacement, suffixAppend)
            }
        }
    }
}

function collectSubpathExportCandidates(exp: unknown, subpath: string): string[] {
    if (!exp || typeof exp !== 'object' || Array.isArray(exp)) return []
    const rec = exp as Record<string, unknown>
    const candidates: string[] = []

    if (subpath in rec) {
        collectConditionalTargets(rec[subpath], candidates)
        return candidates
    }

    const wildcardMatches: Array<{ key: string, prefixLen: number, suffixLen: number, matched: string }> = []
    const dirPrefixMatches: Array<{ key: string, rest: string }> = []

    for (const key of Object.keys(rec)) {
        if (!key.startsWith('./')) continue
        const starIdx = key.indexOf('*')
        if (starIdx !== -1 && starIdx === key.lastIndexOf('*')) {
            const keyPrefix = key.slice(0, starIdx)
            const keySuffix = key.slice(starIdx + 1)
            if (
                subpath.startsWith(keyPrefix)
                && subpath.endsWith(keySuffix)
                && subpath.length >= keyPrefix.length + keySuffix.length
            ) {
                const matched = keySuffix.length > 0
                    ? subpath.slice(keyPrefix.length, -keySuffix.length)
                    : subpath.slice(keyPrefix.length)
                wildcardMatches.push({
                    key,
                    prefixLen: keyPrefix.length,
                    suffixLen: keySuffix.length,
                    matched,
                })
            }
        }
        else if (key.endsWith('/') && subpath.startsWith(key)) {
            dirPrefixMatches.push({ key, rest: subpath.slice(key.length) })
        }
    }

    wildcardMatches.sort(
        (a, b) => b.prefixLen - a.prefixLen || b.suffixLen - a.suffixLen || a.key.localeCompare(b.key),
    )
    for (const m of wildcardMatches) {
        collectConditionalTargets(rec[m.key], candidates, m.matched)
    }

    dirPrefixMatches.sort((a, b) => b.key.length - a.key.length || a.key.localeCompare(b.key))
    for (const m of dirPrefixMatches) {
        collectConditionalTargets(rec[m.key], candidates, undefined, m.rest)
    }

    return candidates
}

function probeEntryCandidates(
    normalizedPkgDir: string,
    candidates: readonly string[],
): string | undefined {
    const prefix = normalizedPkgDir.endsWith(path.sep) ? normalizedPkgDir : normalizedPkgDir + path.sep
    const resolvedBases: string[] = []

    for (const rel of candidates) {
        const base = path.resolve(normalizedPkgDir, rel)
        if (base !== normalizedPkgDir && !base.startsWith(prefix)) continue
        resolvedBases.push(base)

        const jsProbes = [
            base,
            `${base}.js`,
            `${base}.mjs`,
            `${base}.cjs`,
            path.join(base, 'index.js'),
            path.join(base, 'index.mjs'),
            path.join(base, 'index.cjs'),
        ]
        for (const probe of jsProbes) {
            if (!RUNTIME_JS_EXT_RE.test(probe)) continue
            if (probe.endsWith('.map') || /\.d\.[cm]?ts$/i.test(probe)) continue
            try {
                const st = fs.statSync(probe)
                if (st.isFile()) return probe
            }
            catch {
                // ignore missing candidate
            }
        }
    }

    // Fallback for workspace/source-linked packages whose entry points directly at `.ts`/`.tsx`
    // when no compiled JS file exists for the candidate.
    for (const base of resolvedBases) {
        const tsProbes = [
            base,
            `${base}.ts`,
            `${base}.tsx`,
            `${base}.mts`,
            `${base}.cts`,
            path.join(base, 'index.ts'),
            path.join(base, 'index.tsx'),
            path.join(base, 'index.mts'),
            path.join(base, 'index.cts'),
        ]
        for (const probe of tsProbes) {
            if (!RUNTIME_TS_EXT_RE.test(probe)) continue
            if (probe.endsWith('.map') || /\.d\.[cm]?ts$/i.test(probe)) continue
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

function resolvePackageEntryFile(
    pkgDir: string,
    pkgJson: Record<string, unknown>,
    subpath?: string,
): string | undefined {
    const normalizedPkgDir = path.resolve(pkgDir)

    if (subpath) {
        const normalizedSubpath = subpath.startsWith('./') ? subpath : `./${subpath.replace(/^\/+/, '')}`
        const exportCandidates = collectSubpathExportCandidates(pkgJson.exports, normalizedSubpath)
        if (exportCandidates.length > 0) {
            const resolved = probeEntryCandidates(normalizedPkgDir, exportCandidates)
            if (resolved) return resolved
        }
        return probeEntryCandidates(normalizedPkgDir, [normalizedSubpath])
    }

    const candidates: string[] = []

    const exp = pkgJson.exports
    if (typeof exp === 'string') {
        collectConditionalTargets(exp, candidates)
    }
    else if (exp && typeof exp === 'object' && !Array.isArray(exp)) {
        const rec = exp as Record<string, unknown>
        if ('.' in rec) {
            collectConditionalTargets(rec['.'], candidates)
        }
        else if (!Object.keys(rec).some(k => k.startsWith('.'))) {
            collectConditionalTargets(rec, candidates)
        }
    }

    for (const field of ['module', 'browser', 'main'] as const) {
        const val = pkgJson[field]
        if (typeof val === 'string' && val.trim().length > 0) {
            candidates.push(val.trim())
        }
    }

    return probeEntryCandidates(normalizedPkgDir, candidates)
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

function readPackageJson(pkgDir: string): Record<string, unknown> | undefined {
    try {
        const raw = fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8')
        const parsed: unknown = JSON.parse(raw)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            return parsed as Record<string, unknown>
        }
    }
    catch {
        // ignore malformed package.json
    }
    return undefined
}

function isPackageSideEffectsFalse(
    repoRoot: string,
    pkg: string,
    cache?: Map<string, boolean>,
): boolean {
    const cacheKey = `${repoRoot}\0${pkg}`
    const cached = cache?.get(cacheKey)
    if (cached !== undefined) return cached

    let result = false
    const pkgDir = findPackageDir(repoRoot, pkg)
    if (pkgDir) {
        const pkgJson = readPackageJson(pkgDir)
        result = pkgJson?.sideEffects === false
    }

    cache?.set(cacheKey, result)
    return result
}

function resolveRelativePackageFile(
    fromFile: string,
    relSpec: string,
    resolvedPkgDir: string,
    pkgPrefix: string,
): string | undefined {
    const cleanRel = relSpec.split('?', 1)[0]!
    const base = path.resolve(path.dirname(fromFile), cleanRel)
    if (base !== resolvedPkgDir && !base.startsWith(pkgPrefix)) return undefined

    const checkProbe = (probe: string, extRe: RegExp): string | undefined => {
        if (!extRe.test(probe)) return undefined
        if (probe.endsWith('.map') || /\.d\.[cm]?ts$/i.test(probe)) return undefined
        const relToPkg = path.relative(resolvedPkgDir, probe)
        const segments = relToPkg.split(path.sep)
        if (segments.slice(0, -1).some(seg => VENDOR_SKIP_DIRS.has(seg))) return undefined
        try {
            if (fs.statSync(probe).isFile()) return probe
        }
        catch {
            // try next probe
        }
        return undefined
    }

    const jsProbes = [
        base,
        `${base}.js`,
        `${base}.mjs`,
        `${base}.cjs`,
        path.join(base, 'index.js'),
        path.join(base, 'index.mjs'),
        path.join(base, 'index.cjs'),
    ]
    for (const probe of jsProbes) {
        const hit = checkProbe(probe, RUNTIME_JS_EXT_RE)
        if (hit) return hit
    }

    const tsProbes = [
        base,
        `${base}.ts`,
        `${base}.tsx`,
        `${base}.mts`,
        `${base}.cts`,
        path.join(base, 'index.ts'),
        path.join(base, 'index.tsx'),
        path.join(base, 'index.mts'),
        path.join(base, 'index.cts'),
    ]
    if (/\.js$/i.test(base)) {
        tsProbes.push(base.replace(/\.js$/i, '.ts'), base.replace(/\.js$/i, '.tsx'))
    }
    else if (/\.mjs$/i.test(base)) {
        tsProbes.push(base.replace(/\.mjs$/i, '.mts'))
    }
    else if (/\.cjs$/i.test(base)) {
        tsProbes.push(base.replace(/\.cjs$/i, '.cts'))
    }
    for (const probe of tsProbes) {
        const hit = checkProbe(probe, RUNTIME_TS_EXT_RE)
        if (hit) return hit
    }
    return undefined
}

/**
 * Measure the resolved entry file plus any static relative JS chunks reachable from it
 * inside the package (and co-located `.wasm` payloads in the entry directory), without
 * double-counting sibling CJS/UMD/dev/prod builds or unreferenced locale/fp/test/docs trees.
 */
function measureEntryBundleBytes(resolvedPkgDir: string, primaryEntry: string): number {
    const pkgPrefix = resolvedPkgDir.endsWith(path.sep) ? resolvedPkgDir : resolvedPkgDir + path.sep
    const entryAbs = path.resolve(primaryEntry)
    const visited = new Set<string>([entryAbs])
    const queue: string[] = [entryAbs]
    let totalBytes = 0

    for (let head = 0; head < queue.length; head++) {
        const file = queue[head]!
        let size = 0
        try {
            size = fs.statSync(file).size
        }
        catch {
            continue
        }
        totalBytes += size

        if (visited.size >= MAX_VENDOR_SCAN_FILES || size > MAX_ENTRY_SCAN_FILE_BYTES) continue

        let text: string
        try {
            text = fs.readFileSync(file, 'utf8')
        }
        catch {
            continue
        }

        STATIC_REL_IMPORT_RE.lastIndex = 0
        let match: RegExpExecArray | null
        while ((match = STATIC_REL_IMPORT_RE.exec(text)) !== null) {
            const relSpec = match[1] ?? match[2] ?? match[3]
            if (!relSpec) continue
            const target = resolveRelativePackageFile(file, relSpec, resolvedPkgDir, pkgPrefix)
            if (target && !visited.has(target)) {
                visited.add(target)
                queue.push(target)
                if (visited.size >= MAX_VENDOR_SCAN_FILES) break
            }
        }
    }

    // Include co-located `.wasm` payloads in the entry directory (loaded via URL/fetch/fs rather than ES import).
    const entryDir = path.dirname(entryAbs)
    try {
        for (const ent of fs.readdirSync(entryDir, { withFileTypes: true })) {
            if (!ent.isFile() || !ent.name.endsWith('.wasm')) continue
            try {
                totalBytes += fs.statSync(path.join(entryDir, ent.name)).size
            }
            catch {
                // ignore unreadable wasm asset
            }
        }
    }
    catch {
        // ignore unreadable entry directory
    }

    return totalBytes
}

/**
 * Estimate the shipped JS/WASM size in bytes of an external package or subpath specifier
 * under `node_modules`.
 * Prefers measuring the resolved entry bundle graph from `package.json` (`exports` subpath/root,
 * `module`, `browser`, `main`, or direct subpath probe), falling back to a bounded directory scan
 * only when no entry file is found.
 */
export function estimateVendorBytes(
    repoRoot: string,
    pkgOrSpec: string,
    cache?: Map<string, number>,
): number {
    const cleanSpec = pkgOrSpec.split('?', 1)[0]!.trim()
    const cacheKey = `${repoRoot}\0${cleanSpec}`
    const cached = cache?.get(cacheKey)
    if (cached !== undefined) return cached

    const parsed = parseExternalPackageSpec(cleanSpec)
    if (!parsed) {
        cache?.set(cacheKey, 0)
        return 0
    }

    const { pkg, subpath } = parsed
    let bytes = 0
    const pkgDir = findPackageDir(repoRoot, pkg)
    if (pkgDir) {
        const resolvedPkgDir = path.resolve(pkgDir)
        const pkgJson = readPackageJson(resolvedPkgDir)
        const primaryEntry = pkgJson
            ? resolvePackageEntryFile(resolvedPkgDir, pkgJson, subpath)
            : (subpath ? probeEntryCandidates(resolvedPkgDir, [subpath]) : undefined)

        if (primaryEntry) {
            bytes = measureEntryBundleBytes(resolvedPkgDir, primaryEntry)
        }
        else {
            const rootEntry = subpath && pkgJson
                ? resolvePackageEntryFile(resolvedPkgDir, pkgJson)
                : undefined
            if (rootEntry) {
                bytes = measureEntryBundleBytes(resolvedPkgDir, rootEntry)
            }
            else {
                let scanDir: string | undefined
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
                bytes = scanRuntimeAssetBytes(scanDir ?? resolvedPkgDir, false)
            }
        }
    }

    cache?.set(cacheKey, bytes)
    return bytes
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
    facts?: SemanticFacts,
): ExternalImportSite[] {
    const sf = getParsedSourceFile(filePath, sourceText)
    const sites: ExternalImportSite[] = []

    const pushSite = (spec: string, line: number, namedOnly: boolean): void => {
        if (!spec || internalSpecs?.has(spec) || STATIC_ASSET_IMPORT_RE.test(spec)) return
        const pkg = normalizeExternalPackage(spec)
        if (!pkg) return
        sites.push({ pkg, spec, line, namedOnly })
    }

    for (const imp of getFileImports(filePath, sf, facts).values()) {
        if (imp.isTypeOnly) continue
        const namedOnly = imp.imported !== '*' && imp.imported !== 'default'
        pushSite(imp.source, imp.line, namedOnly)
    }

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt)) {
            if (!stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
            if (!stmt.importClause) {
                pushSite(stmt.moduleSpecifier.text, lineOf(sf, stmt), false)
            }
            else if (
                !stmt.importClause.isTypeOnly
                && !stmt.importClause.name
                && stmt.importClause.namedBindings
                && ts.isNamedImports(stmt.importClause.namedBindings)
                && stmt.importClause.namedBindings.elements.length === 0
            ) {
                pushSite(stmt.moduleSpecifier.text, lineOf(sf, stmt), true)
            }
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
            const namedOnly = Boolean(stmt.exportClause && ts.isNamedExports(stmt.exportClause))
            pushSite(stmt.moduleSpecifier.text, lineOf(sf, stmt), namedOnly)
        }
    }

    return sites
}

function parseStaticReexports(filePath: string, sourceText: string): StaticReexportDecl[] {
    const sf = getParsedSourceFile(filePath, sourceText)
    const decls: StaticReexportDecl[] = []

    for (const stmt of sf.statements) {
        if (!ts.isExportDeclaration(stmt)) continue
        if (stmt.isTypeOnly) continue
        if (!stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) continue

        const spec = stmt.moduleSpecifier.text
        const line = lineOf(sf, stmt)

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

function normalizeSlashPath(p: string): string {
    return p.replace(/\\/g, '/')
}

function matchesSpecifierPattern(spec: string, pattern: string): boolean {
    const cleanSpec = spec.split('?', 1)[0]!
    const pat = pattern.trim()
    if (!pat) return false
    if (pat.endsWith('/*')) {
        return cleanSpec.startsWith(pat.slice(0, -1))
    }
    if (pat.endsWith('/')) {
        return cleanSpec.startsWith(pat)
    }
    return cleanSpec === pat || cleanSpec.startsWith(`${pat}/`)
}

function findMatchingSpecifierPattern(spec: string, patterns: readonly string[]): string | undefined {
    for (const pat of patterns) {
        if (matchesSpecifierPattern(spec, pat)) return pat
    }
    return undefined
}

function findMatchingPathPrefix(filePath: string, prefixes: readonly string[]): string | undefined {
    const normFile = normalizeSlashPath(filePath)
    for (const raw of prefixes) {
        const pat = normalizeSlashPath(raw.trim())
        if (!pat) continue
        if (pat.endsWith('/*')) {
            if (normFile.startsWith(pat.slice(0, -1))) return raw
        }
        else if (pat.endsWith('/')) {
            if (normFile.startsWith(pat)) return raw
        }
        else if (normFile === pat || normFile.startsWith(`${pat}/`)) {
            return raw
        }
    }
    return undefined
}

interface MergedEntryRule {
    entry: string
    heavyVendorBytes?: number
    allowedBootVendors: string[]
    forbiddenInternalPrefixes: string[]
    forbiddenVendors: string[]
    aliasedSpecifiers: string[]
}

function buildEntryRuleMap(entryRules?: readonly BootEntryRule[]): Map<string, MergedEntryRule> {
    const map = new Map<string, MergedEntryRule>()
    if (!entryRules) return map
    for (const rule of entryRules) {
        if (!rule.entry) continue
        let merged = map.get(rule.entry)
        if (!merged) {
            merged = {
                entry: rule.entry,
                heavyVendorBytes: rule.heavyVendorBytes,
                allowedBootVendors: [],
                forbiddenInternalPrefixes: [],
                forbiddenVendors: [],
                aliasedSpecifiers: [],
            }
            map.set(rule.entry, merged)
        }
        else if (rule.heavyVendorBytes !== undefined) {
            merged.heavyVendorBytes = rule.heavyVendorBytes
        }
        if (rule.allowedBootVendors) merged.allowedBootVendors.push(...rule.allowedBootVendors)
        if (rule.forbiddenInternalPrefixes) merged.forbiddenInternalPrefixes.push(...rule.forbiddenInternalPrefixes)
        if (rule.forbiddenVendors) merged.forbiddenVendors.push(...rule.forbiddenVendors)
        if (rule.aliasedSpecifiers) merged.aliasedSpecifiers.push(...rule.aliasedSpecifiers)
    }
    return map
}

function bfsReachableForEntry(
    start: string,
    adj: ReadonlyMap<string, readonly InternalEdgeTarget[]>,
    aliasedSpecifiers: readonly string[],
): {
    order: string[]
    parent: Map<string, string | null>
    parentEdge: Map<string, InternalEdgeTarget | null>
} {
    const parent = new Map<string, string | null>([[start, null]])
    const parentEdge = new Map<string, InternalEdgeTarget | null>([[start, null]])
    const order: string[] = [start]

    for (let head = 0; head < order.length; head++) {
        const cur = order[head]!
        const edgesFromCur = adj.get(cur)
        if (!edgesFromCur) continue
        for (const edge of edgesFromCur) {
            if (aliasedSpecifiers.length > 0 && edge.spec && findMatchingSpecifierPattern(edge.spec, aliasedSpecifiers)) {
                continue
            }
            if (parent.has(edge.to)) continue
            parent.set(edge.to, cur)
            parentEdge.set(edge.to, edge)
            order.push(edge.to)
        }
    }

    return { order, parent, parentEdge }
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

// ============================================================================
// Startup Critical-Path Waterfall Analyzer (Main / Node Entrypoints)
// ============================================================================

interface StartupBlockCandidate {
    node: ts.Node
    statements: readonly ts.Statement[]
}

interface AwaitStmtInfo {
    line: number
    boundIds: Set<string>
    referencedIds: Set<string>
    receivers: Set<string>
    isLifecycleGate: boolean
}

function getCallNames(call: ts.CallExpression): { shortName: string | null, fullName: string | null } {
    const expr = unwrapExpr(call.expression)
    if (ts.isIdentifier(expr)) {
        return { shortName: expr.text, fullName: expr.text }
    }
    if (ts.isPropertyAccessExpression(expr)) {
        const shortName = expr.name.text
        const base = extractReceiverChain(expr.expression)
        return { shortName, fullName: base ? `${base}.${shortName}` : shortName }
    }
    return { shortName: null, fullName: null }
}

function extractReceiverChain(expr: ts.Expression): string | null {
    const cur = unwrapExpr(expr)
    if (ts.isIdentifier(cur)) return cur.text
    if (cur.kind === ts.SyntaxKind.ThisKeyword) return 'this'
    if (ts.isPropertyAccessExpression(cur)) {
        const base = extractReceiverChain(cur.expression)
        return base ? `${base}.${cur.name.text}` : cur.name.text
    }
    if (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
        return extractReceiverChain(cur.expression)
    }
    return null
}

function unwrapPromiseCombinators(expr: ts.Expression): ts.Expression {
    let cur = unwrapExpr(expr)
    while (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
        const method = cur.expression.name.text
        if (method === 'then' || method === 'catch' || method === 'finally') {
            cur = unwrapExpr(cur.expression.expression)
            continue
        }
        break
    }
    return cur
}

function extractAwaitedReceivers(expr: ts.Expression, out: Set<string>): void {
    const cur = unwrapPromiseCombinators(expr)
    if (!ts.isCallExpression(cur)) return

    const callee = unwrapExpr(cur.expression)
    if (ts.isPropertyAccessExpression(callee)) {
        const obj = unwrapExpr(callee.expression)
        const method = callee.name.text
        if (
            ts.isIdentifier(obj)
            && obj.text === 'Promise'
            && (method === 'all' || method === 'allSettled' || method === 'race' || method === 'any')
        ) {
            const firstArg = cur.arguments[0]
            if (firstArg && ts.isArrayLiteralExpression(firstArg)) {
                for (const el of firstArg.elements) {
                    if (ts.isSpreadElement(el)) {
                        extractAwaitedReceivers(el.expression, out)
                    }
                    else {
                        extractAwaitedReceivers(el, out)
                    }
                }
            }
            return
        }

        const receiver = extractReceiverChain(obj)
        if (receiver) out.add(receiver)
    }
}

function isLifecycleGateAwait(expr: ts.Expression): boolean {
    const cur = unwrapPromiseCombinators(expr)
    if (!ts.isCallExpression(cur)) return false
    const { shortName } = getCallNames(cur)
    return shortName === 'whenReady'
}

function collectBindingIdentifiers(name: ts.BindingName, out: Set<string>): void {
    if (ts.isIdentifier(name)) {
        out.add(name.text)
        return
    }
    if (ts.isObjectBindingPattern(name)) {
        for (const el of name.elements) {
            collectBindingIdentifiers(el.name, out)
        }
        return
    }
    if (ts.isArrayBindingPattern(name)) {
        for (const el of name.elements) {
            if (ts.isBindingElement(el)) {
                collectBindingIdentifiers(el.name, out)
            }
        }
    }
}

function collectAssignmentTargetIdentifiers(lhs: ts.Expression, out: Set<string>): void {
    const cur = unwrapExpr(lhs)
    if (ts.isIdentifier(cur)) {
        out.add(cur.text)
        return
    }
    if (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) {
        let root: ts.Expression = cur.expression
        while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root)) {
            root = root.expression
        }
        const unwrapped = unwrapExpr(root)
        if (ts.isIdentifier(unwrapped)) out.add(unwrapped.text)
        return
    }
    if (ts.isObjectLiteralExpression(cur)) {
        for (const prop of cur.properties) {
            if (ts.isShorthandPropertyAssignment(prop)) {
                out.add(prop.name.text)
            }
            else if (ts.isPropertyAssignment(prop)) {
                collectAssignmentTargetIdentifiers(prop.initializer, out)
            }
            else if (ts.isSpreadAssignment(prop)) {
                collectAssignmentTargetIdentifiers(prop.expression, out)
            }
        }
        return
    }
    if (ts.isArrayLiteralExpression(cur)) {
        for (const el of cur.elements) {
            if (ts.isSpreadElement(el)) {
                collectAssignmentTargetIdentifiers(el.expression, out)
            }
            else if (!ts.isOmittedExpression(el)) {
                collectAssignmentTargetIdentifiers(el, out)
            }
        }
    }
}

function isAssignmentOperator(kind: ts.SyntaxKind): boolean {
    return kind >= ts.SyntaxKind.FirstAssignment && kind <= ts.SyntaxKind.LastAssignment
}

function collectReferencedIdentifiers(node: ts.Node, out: Set<string>, shadowed: ReadonlySet<string> = new Set()): void {
    if (ts.isTypeNode(node)) return

    if (ts.isFunctionLike(node)) {
        const innerShadowed = new Set(shadowed)
        if ('name' in node && node.name && ts.isIdentifier(node.name)) {
            innerShadowed.add(node.name.text)
        }
        for (const param of node.parameters) {
            if (param.initializer) {
                collectReferencedIdentifiers(param.initializer, out, innerShadowed)
            }
            collectBindingIdentifiers(param.name, innerShadowed)
        }
        if ('body' in node && node.body) {
            collectReferencedIdentifiers(node.body, out, innerShadowed)
        }
        return
    }

    if (ts.isVariableDeclaration(node)) {
        if (node.initializer) {
            collectReferencedIdentifiers(node.initializer, out, shadowed)
        }
        // Only default-value initializers inside destructuring patterns reference identifiers.
        const visitBindingDefaults = (binding: ts.BindingName) => {
            if (ts.isObjectBindingPattern(binding)) {
                for (const el of binding.elements) {
                    if (el.propertyName && ts.isComputedPropertyName(el.propertyName)) {
                        collectReferencedIdentifiers(el.propertyName.expression, out, shadowed)
                    }
                    if (el.initializer) {
                        collectReferencedIdentifiers(el.initializer, out, shadowed)
                    }
                    visitBindingDefaults(el.name)
                }
            }
            else if (ts.isArrayBindingPattern(binding)) {
                for (const el of binding.elements) {
                    if (ts.isBindingElement(el)) {
                        if (el.initializer) {
                            collectReferencedIdentifiers(el.initializer, out, shadowed)
                        }
                        visitBindingDefaults(el.name)
                    }
                }
            }
        }
        visitBindingDefaults(node.name)
        return
    }

    if (ts.isPropertyAccessExpression(node)) {
        collectReferencedIdentifiers(node.expression, out, shadowed)
        return
    }

    if (ts.isPropertyAssignment(node)) {
        if (ts.isComputedPropertyName(node.name)) {
            collectReferencedIdentifiers(node.name.expression, out, shadowed)
        }
        collectReferencedIdentifiers(node.initializer, out, shadowed)
        return
    }

    if (ts.isShorthandPropertyAssignment(node)) {
        if (!shadowed.has(node.name.text)) out.add(node.name.text)
        if (node.objectAssignmentInitializer) {
            collectReferencedIdentifiers(node.objectAssignmentInitializer, out, shadowed)
        }
        return
    }

    if (ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node)) {
        if (ts.isComputedPropertyName(node.name)) {
            collectReferencedIdentifiers(node.name.expression, out, shadowed)
        }
        const innerShadowed = new Set(shadowed)
        for (const param of node.parameters) {
            if (param.initializer) collectReferencedIdentifiers(param.initializer, out, innerShadowed)
            collectBindingIdentifiers(param.name, innerShadowed)
        }
        if (node.body) collectReferencedIdentifiers(node.body, out, innerShadowed)
        return
    }

    if (ts.isIdentifier(node)) {
        if (!shadowed.has(node.text)) out.add(node.text)
        return
    }

    ts.forEachChild(node, child => collectReferencedIdentifiers(child, out, shadowed))
}

function inspectAwaitStatement(stmt: ts.Statement, sf: ts.SourceFile): AwaitStmtInfo | null {
    if (!ts.isVariableStatement(stmt) && !ts.isExpressionStatement(stmt)) return null

    const awaits: ts.AwaitExpression[] = []
    const findDirectAwaits = (node: ts.Node) => {
        if (ts.isFunctionLike(node) || ts.isClassLike(node)) return
        if (ts.isAwaitExpression(node)) {
            awaits.push(node)
        }
        ts.forEachChild(node, findDirectAwaits)
    }
    findDirectAwaits(stmt)
    if (awaits.length === 0) return null

    const boundIds = new Set<string>()
    if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
            collectBindingIdentifiers(decl.name, boundIds)
        }
    }
    else if (ts.isExpressionStatement(stmt)) {
        const expr = unwrapExpr(stmt.expression)
        if (ts.isBinaryExpression(expr) && isAssignmentOperator(expr.operatorToken.kind)) {
            collectAssignmentTargetIdentifiers(expr.left, boundIds)
        }
    }

    const referencedIds = new Set<string>()
    collectReferencedIdentifiers(stmt, referencedIds)

    const receivers = new Set<string>()
    let isLifecycleGate = awaits.length === 1 && isLifecycleGateAwait(awaits[0]!.expression)
    for (const aw of awaits) {
        extractAwaitedReceivers(aw.expression, receivers)
        if (!isLifecycleGateAwait(aw.expression)) {
            isLifecycleGate = false
        }
    }

    const line = lineOf(sf, stmt)
    return { line, boundIds, referencedIds, receivers, isLifecycleGate }
}

function findDirectReadyMarker(
    stmt: ts.Statement,
    markers: ReadonlySet<string>,
    sf: ts.SourceFile,
): { name: string, line: number } | null {
    let found: { name: string, line: number } | null = null
    const walk = (node: ts.Node) => {
        if (found) return
        if (ts.isFunctionLike(node) || ts.isClassLike(node)) return
        if (ts.isCallExpression(node)) {
            const { shortName, fullName } = getCallNames(node)
            if ((shortName && markers.has(shortName)) || (fullName && markers.has(fullName))) {
                found = {
                    name: fullName ?? shortName!,
                    line: lineOf(sf, node),
                }
                return
            }
        }
        ts.forEachChild(node, walk)
    }
    walk(stmt)
    return found
}

function collectBlockingSyncIoCalls(
    stmt: ts.Statement,
    sf: ts.SourceFile,
    out: Array<{ api: string, line: number }>,
): void {
    const walk = (node: ts.Node) => {
        if (ts.isFunctionLike(node) || ts.isClassLike(node)) return
        if (ts.isCallExpression(node)) {
            const { shortName } = getCallNames(node)
            if (shortName && BLOCKING_SYNC_IO_APIS.has(shortName)) {
                out.push({
                    api: shortName,
                    line: lineOf(sf, node),
                })
            }
        }
        ts.forEachChild(node, walk)
    }
    walk(stmt)
}

function collectStartupBlocks(sf: ts.SourceFile): StartupBlockCandidate[] {
    const namedBlocks = new Map<string, ts.Block>()
    const registerNamedBlocks = (node: ts.Node) => {
        if (ts.isFunctionDeclaration(node) && node.name && node.body) {
            if (!namedBlocks.has(node.name.text)) namedBlocks.set(node.name.text, node.body)
        }
        else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
            const init = unwrapExpr(node.initializer)
            if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && ts.isBlock(init.body)) {
                if (!namedBlocks.has(node.name.text)) namedBlocks.set(node.name.text, init.body)
            }
        }
        ts.forEachChild(node, registerNamedBlocks)
    }
    registerNamedBlocks(sf)

    const blocks: StartupBlockCandidate[] = []
    const seenNodes = new Set<ts.Node>()
    const addBlock = (node: ts.Node, statements: readonly ts.Statement[]) => {
        if (seenNodes.has(node)) return
        seenNodes.add(node)
        blocks.push({ node, statements })
    }

    const resolveCallbackBlock = (arg: ts.Expression | undefined): ts.Block | null => {
        if (!arg) return null
        const expr = unwrapExpr(arg)
        if ((ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) && ts.isBlock(expr.body)) {
            return expr.body
        }
        if (ts.isIdentifier(expr)) {
            return namedBlocks.get(expr.text) ?? null
        }
        return null
    }

    // 1. Top-level file statements & top-level startup functions / IIFEs.
    addBlock(sf, sf.statements)
    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body && STARTUP_FUNCTION_NAME_RE.test(stmt.name.text)) {
            addBlock(stmt.body, stmt.body.statements)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (ts.isIdentifier(decl.name) && STARTUP_FUNCTION_NAME_RE.test(decl.name.text) && decl.initializer) {
                    const init = unwrapExpr(decl.initializer)
                    if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && ts.isBlock(init.body)) {
                        addBlock(init.body, init.body.statements)
                    }
                }
            }
        }
        else if (ts.isExpressionStatement(stmt)) {
            let expr = unwrapExpr(stmt.expression)
            if (ts.isVoidExpression(expr)) expr = unwrapExpr(expr.expression)
            if (ts.isCallExpression(expr)) {
                const callee = unwrapExpr(expr.expression)
                if ((ts.isArrowFunction(callee) || ts.isFunctionExpression(callee)) && ts.isBlock(callee.body)) {
                    addBlock(callee.body, callee.body.statements)
                }
            }
        }
    }

    // 2. Startup lifecycle callbacks anywhere in the file:
    //    `app.whenReady().then(cb)` and `app.on('ready', cb)` / `app.once('ready', cb)`.
    const walkLifecycle = (node: ts.Node) => {
        if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
            const method = node.expression.name.text
            if (method === 'then') {
                const target = unwrapExpr(node.expression.expression)
                if (ts.isCallExpression(target) && ts.isPropertyAccessExpression(target.expression) && target.expression.name.text === 'whenReady') {
                    const cbBlock = resolveCallbackBlock(node.arguments[0])
                    if (cbBlock) addBlock(cbBlock, cbBlock.statements)
                }
            }
            else if (method === 'on' || method === 'once') {
                const firstArg = node.arguments[0]
                if (firstArg && ts.isStringLiteral(firstArg) && firstArg.text === 'ready') {
                    const cbBlock = resolveCallbackBlock(node.arguments[1])
                    if (cbBlock) addBlock(cbBlock, cbBlock.statements)
                }
            }
        }
        ts.forEachChild(node, walkLifecycle)
    }
    walkLifecycle(sf)

    return blocks
}

function setsOverlap(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
    if (a.size === 0 || b.size === 0) return false
    const [smaller, larger] = a.size <= b.size ? [a, b] : [b, a]
    for (const item of smaller) {
        if (larger.has(item)) return true
    }
    return false
}

function collectSerialAwaitFindings(
    entry: string,
    preReadyStmts: readonly ts.Statement[],
    readyMarker: { name: string, line: number },
    sf: ts.SourceFile,
    findings: StartupWaterfallFinding[],
): void {
    let run: AwaitStmtInfo[] = []
    let runBound = new Set<string>()
    let runReceivers = new Set<string>()

    const flushRun = () => {
        if (run.length >= 2) {
            const first = run[0]!
            const last = run[run.length - 1]!
            const lineSpan = first.line === last.line ? `line ${first.line}` : `lines ${first.line}-${last.line}`
            findings.push({
                kind: 'serial-await-waterfall',
                file: entry,
                line: first.line,
                detail: `${run.length} consecutive independent awaits (${lineSpan}) run serially before startup ready marker "${readyMarker.name}()" (line ${readyMarker.line})`,
                fix: `Run independent startup awaits (${lineSpan}) concurrently with Promise.all([...]) before "${readyMarker.name}()".`,
            })
        }
        run = []
        runBound = new Set()
        runReceivers = new Set()
    }

    for (const stmt of preReadyStmts) {
        const info = inspectAwaitStatement(stmt, sf)
        if (!info || info.isLifecycleGate) {
            flushRun()
            continue
        }

        const dependsOnRun = run.length > 0 && (
            setsOverlap(info.referencedIds, runBound)
            || setsOverlap(info.receivers, runReceivers)
        )
        if (dependsOnRun) {
            flushRun()
        }

        run.push(info)
        for (const id of info.boundIds) runBound.add(id)
        for (const recv of info.receivers) runReceivers.add(recv)
    }
    flushRun()
}

function analyzeStartupBlockWaterfalls(
    entry: string,
    block: StartupBlockCandidate,
    markers: ReadonlySet<string>,
    sf: ts.SourceFile,
    findings: StartupWaterfallFinding[],
): void {
    let readyIdx = -1
    let readyMarker: { name: string, line: number } | null = null
    for (let i = 0; i < block.statements.length; i++) {
        const hit = findDirectReadyMarker(block.statements[i]!, markers, sf)
        if (hit) {
            readyIdx = i
            readyMarker = hit
            break
        }
    }

    // Skip blocks where no readyMarker was found rather than guessing.
    if (readyIdx <= 0 || !readyMarker) return

    const preReadyStmts = block.statements.slice(0, readyIdx)

    // 1. Blocking sync I/O before ready marker.
    const syncCalls: Array<{ api: string, line: number }> = []
    for (const stmt of preReadyStmts) {
        collectBlockingSyncIoCalls(stmt, sf, syncCalls)
    }
    for (const call of syncCalls) {
        findings.push({
            kind: 'sync-io-before-ready',
            file: entry,
            line: call.line,
            detail: `Blocking synchronous API "${call.api}()" runs before startup ready marker "${readyMarker.name}()" (line ${readyMarker.line})`,
            fix: `Replace "${call.api}()" with its async equivalent or defer it until after "${readyMarker.name}()".`,
        })
    }

    // 2. Serial await waterfall before ready marker (>= 2 consecutive independent awaits).
    collectSerialAwaitFindings(entry, preReadyStmts, readyMarker, sf, findings)
}

export function analyzeStartupWaterfalls(params: {
    repoRoot: string
    startupEntries: readonly StartupEntrySpec[]
    fileContents?: ReadonlyMap<string, string>
    diskSourceCache?: Map<string, string | null>
}): StartupWaterfallFinding[] {
    const { repoRoot, startupEntries, fileContents } = params
    const diskSourceCache = params.diskSourceCache ?? new Map<string, string | null>()
    const findings: StartupWaterfallFinding[] = []

    for (const spec of startupEntries) {
        if (!spec.entry) continue
        const sourceText = readSourceText(repoRoot, spec.entry, fileContents, diskSourceCache)
        if (sourceText === undefined) continue

        const markers = new Set(
            spec.readyMarkers && spec.readyMarkers.length > 0
                ? spec.readyMarkers
                : DEFAULT_STARTUP_READY_MARKERS,
        )
        const sf = getParsedSourceFile(spec.entry, sourceText)
        const blocks = collectStartupBlocks(sf)

        for (const block of blocks) {
            analyzeStartupBlockWaterfalls(spec.entry, block, markers, sf, findings)
        }
    }

    findings.sort((a, b) =>
        a.file.localeCompare(b.file)
        || a.line - b.line
        || a.kind.localeCompare(b.kind),
    )

    return findings
}

interface BootGraphIndex {
    internalEdgesByFile: Map<string, InternalEdgeTarget[]>
    internalEdgeSpecsByFile: Map<string, Set<string>>
    reexportEdgesByFile: Map<string, DepEdge[]>
    externalByFile: Map<string, Map<string, ExternalImportSite>>
}

function recordExternalBootEdge(
    edge: DepEdge,
    externalByFile: Map<string, Map<string, ExternalImportSite>>,
): void {
    const rawSpec = edge.spec || edge.to
    if (STATIC_ASSET_IMPORT_RE.test(rawSpec)) return
    const pkg = normalizeExternalPackage(rawSpec)
    if (!pkg) return
    let perFile = externalByFile.get(edge.from)
    if (!perFile) {
        perFile = new Map()
        externalByFile.set(edge.from, perFile)
    }
    const existing = perFile.get(rawSpec)
    if (!existing || edge.line < existing.line) {
        perFile.set(rawSpec, { pkg, spec: rawSpec, line: edge.line })
    }
}

function indexBootEdges(edges: readonly DepEdge[]): BootGraphIndex {
    const internalEdgeDedup = new Map<string, Map<string, InternalEdgeTarget>>()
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
            recordExternalBootEdge(edge, externalByFile)
            continue
        }

        let perFrom = internalEdgeDedup.get(edge.from)
        if (!perFrom) {
            perFrom = new Map()
            internalEdgeDedup.set(edge.from, perFrom)
        }
        const edgeKey = `${edge.to}\0${edge.spec ?? ''}`
        const existingEdge = perFrom.get(edgeKey)
        if (!existingEdge || edge.line < existingEdge.line) {
            perFrom.set(edgeKey, { to: edge.to, spec: edge.spec ?? '', line: edge.line })
        }

        if (edge.kind === 'reexport') {
            let list = reexportEdgesByFile.get(edge.from)
            if (!list) {
                list = []
                reexportEdgesByFile.set(edge.from, list)
            }
            list.push(edge)
        }
    }

    // Sort adjacency edge lists for deterministic shortest paths.
    const internalEdgesByFile = new Map<string, InternalEdgeTarget[]>()
    for (const [from, edgeMap] of internalEdgeDedup) {
        const list = [...edgeMap.values()].sort(
            (a, b) => a.to.localeCompare(b.to) || a.line - b.line || a.spec.localeCompare(b.spec),
        )
        internalEdgesByFile.set(from, list)
    }

    return { internalEdgesByFile, internalEdgeSpecsByFile, reexportEdgesByFile, externalByFile }
}

type VendorInspectorFn = (pkg: string, spec?: string, namedOnly?: boolean) => { heavy: boolean, estimatedBytes: number }

interface BootAnalysisSharedContext {
    repoRoot: string
    fileContents?: ReadonlyMap<string, string>
    diskSourceCache: Map<string, string | null>
    facts?: SemanticFacts
    threshold: number
    lazyBarrelPattern: RegExp
    globalAllowedBootVendors: readonly string[]
    globalForbiddenVendors: readonly string[]
    userHeavyMatchers: { exact: Set<string>, prefixes: string[] }
    allHeavyExact: ReadonlySet<string>
    allHeavyPrefixes: readonly string[]
    graph: BootGraphIndex
    vendorBytesCache: Map<string, number>
    sideEffectsCache: Map<string, boolean>
    lineCountCache: Map<string, number>
    parsedExternalFiles: Set<string>
}

function createBootVendorInspector(
    shared: BootAnalysisSharedContext,
    entryRule?: MergedEntryRule,
): VendorInspectorFn {
    const entryThreshold = entryRule?.heavyVendorBytes ?? shared.threshold
    const allowedMatchers = parseVendorMatchers([
        ...shared.globalAllowedBootVendors,
        ...(entryRule?.allowedBootVendors ?? []),
    ])
    const decisionCache = new Map<string, { heavy: boolean, estimatedBytes: number }>()

    return (pkg: string, spec = pkg, namedOnly = false): { heavy: boolean, estimatedBytes: number } => {
        const cleanSpec = spec.split('?', 1)[0]!.trim() || pkg
        const cacheKey = `${cleanSpec}\0${namedOnly ? '1' : '0'}`
        const cached = decisionCache.get(cacheKey)
        if (cached) return cached

        // Explicit user/entry allow-list overrides defaults and size thresholds.
        if (
            matchesPatternList(pkg, allowedMatchers.exact, allowedMatchers.prefixes)
            || (cleanSpec !== pkg && matchesPatternList(cleanSpec, allowedMatchers.exact, allowedMatchers.prefixes))
        ) {
            const res = { heavy: false, estimatedBytes: 0 }
            decisionCache.set(cacheKey, res)
            return res
        }

        const isUserHeavy = matchesPatternList(pkg, shared.userHeavyMatchers.exact, shared.userHeavyMatchers.prefixes)
            || (cleanSpec !== pkg && matchesPatternList(cleanSpec, shared.userHeavyMatchers.exact, shared.userHeavyMatchers.prefixes))

        // Default framework/runtime/utility allow-list unless user explicitly marked it as heavy.
        if (
            matchesPatternList(pkg, DEFAULT_ALLOWED_BOOT_VENDORS, DEFAULT_ALLOWED_BOOT_PREFIXES)
            && !isUserHeavy
        ) {
            const res = { heavy: false, estimatedBytes: 0 }
            decisionCache.set(cacheKey, res)
            return res
        }

        // Known non-tree-shakeable / heavy runtimes are always flagged regardless of named import syntax.
        const isKnownHeavy = matchesPatternList(pkg, shared.allHeavyExact, shared.allHeavyPrefixes) || isUserHeavy
        if (isKnownHeavy) {
            const estimatedBytes = estimateVendorBytes(shared.repoRoot, cleanSpec, shared.vendorBytesCache)
            const res = { heavy: true, estimatedBytes }
            decisionCache.set(cacheKey, res)
            return res
        }

        // Tree-shakeable named-only imports from packages declaring `"sideEffects": false`
        // do not pull the entire library into the boot bundle.
        if (namedOnly && isPackageSideEffectsFalse(shared.repoRoot, pkg, shared.sideEffectsCache)) {
            const res = { heavy: false, estimatedBytes: 0 }
            decisionCache.set(cacheKey, res)
            return res
        }

        const estimatedBytes = estimateVendorBytes(shared.repoRoot, cleanSpec, shared.vendorBytesCache)
        const heavy = estimatedBytes >= entryThreshold
        const res = { heavy, estimatedBytes }
        decisionCache.set(cacheKey, res)
        return res
    }
}

function getCachedLineCount(shared: BootAnalysisSharedContext, relFile: string): number {
    const cached = shared.lineCountCache.get(relFile)
    if (cached !== undefined) return cached
    const text = readSourceText(shared.repoRoot, relFile, shared.fileContents, shared.diskSourceCache)
    const count = !text || text.length === 0 ? 0 : text.split('\n').length
    shared.lineCountCache.set(relFile, count)
    return count
}

function aggregateAstExternalSites(sites: readonly ExternalImportSite[]): Map<string, ExternalImportSite> {
    const astBySpec = new Map<string, ExternalImportSite>()
    for (const site of sites) {
        const prev = astBySpec.get(site.spec)
        if (!prev) {
            astBySpec.set(site.spec, { ...site })
            continue
        }
        const combinedNamedOnly = Boolean(prev.namedOnly && site.namedOnly)
        let chosenLine = Math.min(prev.line, site.line)
        if (prev.namedOnly && !site.namedOnly) chosenLine = site.line
        else if (!prev.namedOnly && site.namedOnly) chosenLine = prev.line
        astBySpec.set(site.spec, {
            pkg: prev.pkg,
            spec: prev.spec,
            line: chosenLine,
            namedOnly: combinedNamedOnly,
        })
    }
    return astBySpec
}

function loadExternalImportsForFile(
    shared: BootAnalysisSharedContext,
    file: string,
): Map<string, ExternalImportSite> | undefined {
    if (shared.parsedExternalFiles.has(file)) {
        return shared.graph.externalByFile.get(file)
    }
    shared.parsedExternalFiles.add(file)

    const sourceText = readSourceText(shared.repoRoot, file, shared.fileContents, shared.diskSourceCache)
    if (sourceText === undefined) {
        return shared.graph.externalByFile.get(file)
    }

    const internalSpecs = shared.graph.internalEdgeSpecsByFile.get(file)
    const sites = parseStaticExternalImports(file, sourceText, internalSpecs, shared.facts)
    if (sites.length === 0) {
        return shared.graph.externalByFile.get(file)
    }

    let perFile = shared.graph.externalByFile.get(file)
    if (!perFile) {
        perFile = new Map()
        shared.graph.externalByFile.set(file, perFile)
    }

    const astBySpec = aggregateAstExternalSites(sites)
    for (const [spec, astSite] of astBySpec) {
        const existing = perFile.get(spec)
        if (!existing) {
            perFile.set(spec, astSite)
        }
        else if (existing.namedOnly === undefined) {
            existing.namedOnly = astSite.namedOnly
        }
    }
    return perFile
}

interface EntryBootContext {
    shared: BootAnalysisSharedContext
    entry: string
    entryAliased: readonly string[]
    entryForbiddenVendors: readonly string[]
    entryForbiddenInternal: readonly string[]
    inspectVendor: VendorInspectorFn
    subtreeCache: Map<string, { subtreeFileCount: number, pulledHeavyVendors: string[] }>
}

function inspectEntrySubtree(
    ctx: EntryBootContext,
    targetFile: string,
): { subtreeFileCount: number, pulledHeavyVendors: string[] } {
    const cached = ctx.subtreeCache.get(targetFile)
    if (cached) return cached

    const { order: subOrder } = bfsReachableForEntry(
        targetFile,
        ctx.shared.graph.internalEdgesByFile,
        ctx.entryAliased,
    )
    const heavySet = new Set<string>()
    for (const subFile of subOrder) {
        const extMap = loadExternalImportsForFile(ctx.shared, subFile)
        if (!extMap) continue
        for (const site of extMap.values()) {
            if (ctx.entryAliased.length > 0 && findMatchingSpecifierPattern(site.spec, ctx.entryAliased)) continue
            if (ctx.inspectVendor(site.pkg, site.spec, site.namedOnly).heavy) {
                heavySet.add(site.pkg)
            }
        }
    }

    const result = {
        subtreeFileCount: subOrder.length,
        pulledHeavyVendors: [...heavySet].sort(),
    }
    ctx.subtreeCache.set(targetFile, result)
    return result
}

function checkForbiddenInternalCrossing(
    ctx: EntryBootContext,
    file: string,
    parent: ReadonlyMap<string, string | null>,
    parentEdge: ReadonlyMap<string, InternalEdgeTarget | null>,
    vendorLeaks: BootVendorLeak[],
): void {
    if (ctx.entryForbiddenInternal.length === 0) return
    const prev = parent.get(file)
    const edge = parentEdge.get(file)
    if (!prev || !edge || findMatchingPathPrefix(prev, ctx.entryForbiddenInternal)) return
    const matchedPrefix = findMatchingPathPrefix(file, ctx.entryForbiddenInternal)
    if (!matchedPrefix) return

    const chain = buildChain(file, parent)
    vendorLeaks.push({
        kind: 'forbidden-boot-import',
        entry: ctx.entry,
        vendor: file,
        estimatedBytes: 0,
        culpritFile: prev,
        line: edge.line,
        chain,
        detail: `Forbidden internal import "${file}" (matches "${matchedPrefix}") is statically reachable from boot entry ${ctx.entry} via ${chain.join(' -> ')}`,
        fix: `Remove static import of "${edge.spec || file}" in ${prev}, code-split behind dynamic import(), or alias it in bundler config for ${ctx.entry}.`,
    })
}

function checkExternalSiteBootLeak(
    ctx: EntryBootContext,
    file: string,
    site: ExternalImportSite,
    parent: ReadonlyMap<string, string | null>,
    reportedVendors: Set<string>,
    reportedForbiddenVendors: Set<string>,
    vendorLeaks: BootVendorLeak[],
): void {
    if (ctx.entryAliased.length > 0 && findMatchingSpecifierPattern(site.spec, ctx.entryAliased)) {
        return
    }

    if (ctx.entryForbiddenVendors.length > 0) {
        const matchedForbidden = findMatchingSpecifierPattern(site.spec, ctx.entryForbiddenVendors)
        if (matchedForbidden !== undefined) {
            if (!reportedForbiddenVendors.has(matchedForbidden)) {
                reportedForbiddenVendors.add(matchedForbidden)
                const chain = buildChain(file, parent)
                const estimatedBytes = estimateVendorBytes(ctx.shared.repoRoot, site.spec, ctx.shared.vendorBytesCache)
                vendorLeaks.push({
                    kind: 'forbidden-boot-import',
                    entry: ctx.entry,
                    vendor: site.spec,
                    estimatedBytes,
                    culpritFile: file,
                    line: site.line,
                    chain,
                    detail: `Forbidden vendor import "${site.spec}" (matches "${matchedForbidden}") is statically reachable from boot entry ${ctx.entry} via ${chain.join(' -> ')}`,
                    fix: `Remove or code-split "${site.spec}" in ${file}, or add a bundler shim and list it in aliasedSpecifiers for ${ctx.entry}.`,
                })
            }
            return
        }
    }

    if (reportedVendors.has(site.pkg)) return
    const verdict = ctx.inspectVendor(site.pkg, site.spec, site.namedOnly)
    if (!verdict.heavy) return

    reportedVendors.add(site.pkg)
    const chain = buildChain(file, parent)
    const sizeLabel = verdict.estimatedBytes > 0
        ? `~${formatBytesKB(verdict.estimatedBytes)}`
        : 'known heavy vendor'
    vendorLeaks.push({
        kind: 'heavy-vendor-boot-leak',
        entry: ctx.entry,
        vendor: site.pkg,
        estimatedBytes: verdict.estimatedBytes,
        culpritFile: file,
        line: site.line,
        chain,
        detail: `Heavy vendor "${site.pkg}" (${sizeLabel}) is statically reachable from boot entry ${ctx.entry} via ${chain.join(' -> ')}`,
        fix: `Code-split "${site.pkg}" behind a dynamic import() or React.lazy() boundary instead of statically importing it in ${file}.`,
    })
}

function groupBarrelReexportsByTarget(
    reexportDecls: readonly StaticReexportDecl[],
    reexportEdges: readonly DepEdge[],
    entryAliased: readonly string[],
): Map<string, { spec: string, line: number, exportedNames: Set<string> }> {
    const groupedByTarget = new Map<string, { spec: string, line: number, exportedNames: Set<string> }>()
    for (const decl of reexportDecls) {
        if (entryAliased.length > 0 && findMatchingSpecifierPattern(decl.spec, entryAliased)) continue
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
    return groupedByTarget
}

function checkLazyBarrelLeaksForFile(
    ctx: EntryBootContext,
    file: string,
    lazyBarrelLeaks: LazyBarrelLeak[],
): void {
    const reexportEdges = ctx.shared.graph.reexportEdgesByFile.get(file)
    if (!reexportEdges || reexportEdges.length === 0) return

    const barrelText = readSourceText(ctx.shared.repoRoot, file, ctx.shared.fileContents, ctx.shared.diskSourceCache)
    const reexportDecls: StaticReexportDecl[] = barrelText !== undefined
        ? parseStaticReexports(file, barrelText)
        : reexportEdges.map(e => ({ spec: e.spec, exportedNames: ['*'], line: e.line }))
    if (reexportDecls.length === 0) return

    const groupedByTarget = groupBarrelReexportsByTarget(reexportDecls, reexportEdges, ctx.entryAliased)
    for (const [targetFile, agg] of groupedByTarget) {
        const { subtreeFileCount, pulledHeavyVendors } = inspectEntrySubtree(ctx, targetFile)
        const isLargeOverlay = OVERLAY_FILE_PATTERN.test(targetFile)
            && getCachedLineCount(ctx.shared, targetFile) >= OVERLAY_MIN_LINES
        if (pulledHeavyVendors.length === 0 && !isLargeOverlay) continue

        const exportedNames = [...agg.exportedNames]
        const detail = pulledHeavyVendors.length > 0
            ? `Lazy barrel ${file} statically re-exports [${exportedNames.join(', ')}] from ${targetFile} (${subtreeFileCount} file${subtreeFileCount === 1 ? '' : 's'}), pulling heavy vendor(s) [${pulledHeavyVendors.join(', ')}] into the boot graph of ${ctx.entry}`
            : `Lazy barrel ${file} statically re-exports [${exportedNames.join(', ')}] from large overlay component ${targetFile} (${getCachedLineCount(ctx.shared, targetFile)} lines, ${subtreeFileCount} file${subtreeFileCount === 1 ? '' : 's'}) into the boot graph of ${ctx.entry}`

        lazyBarrelLeaks.push({
            kind: 'lazy-barrel-static-leak',
            entry: ctx.entry,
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

function analyzeSingleBootEntry(
    shared: BootAnalysisSharedContext,
    entry: string,
    entryRule: MergedEntryRule | undefined,
    allBootFiles: Set<string>,
    vendorLeaks: BootVendorLeak[],
    lazyBarrelLeaks: LazyBarrelLeak[],
): void {
    const ctx: EntryBootContext = {
        shared,
        entry,
        entryAliased: entryRule?.aliasedSpecifiers ?? [],
        entryForbiddenVendors: [
            ...shared.globalForbiddenVendors,
            ...(entryRule?.forbiddenVendors ?? []),
        ],
        entryForbiddenInternal: entryRule?.forbiddenInternalPrefixes ?? [],
        inspectVendor: createBootVendorInspector(shared, entryRule),
        subtreeCache: new Map(),
    }

    const { order, parent, parentEdge } = bfsReachableForEntry(
        entry,
        shared.graph.internalEdgesByFile,
        ctx.entryAliased,
    )
    const reportedVendors = new Set<string>()
    const reportedForbiddenVendors = new Set<string>()

    for (const file of order) {
        allBootFiles.add(file)
        checkForbiddenInternalCrossing(ctx, file, parent, parentEdge, vendorLeaks)

        const extMap = loadExternalImportsForFile(shared, file)
        if (extMap) {
            const sortedSites = [...extMap.values()].sort(
                (a, b) => a.line - b.line || a.spec.localeCompare(b.spec),
            )
            for (const site of sortedSites) {
                checkExternalSiteBootLeak(
                    ctx,
                    file,
                    site,
                    parent,
                    reportedVendors,
                    reportedForbiddenVendors,
                    vendorLeaks,
                )
            }
        }

        if (shared.lazyBarrelPattern.test(file)) {
            checkLazyBarrelLeaksForFile(ctx, file, lazyBarrelLeaks)
        }
    }
}

export function analyzeBootLeaks(params: {
    repoRoot: string
    edges: readonly DepEdge[]
    spaEntries: readonly string[]
    fileContents?: ReadonlyMap<string, string>
    config?: BootLeakConfig
    facts?: SemanticFacts
}): BootLeakReport {
    const { repoRoot, edges, spaEntries, fileContents, config, facts } = params

    const diskSourceCache = new Map<string, string | null>()
    const startupWaterfalls = config?.startupEntries && config.startupEntries.length > 0
        ? analyzeStartupWaterfalls({
            repoRoot,
            startupEntries: config.startupEntries,
            fileContents,
            diskSourceCache,
        })
        : []

    const baseEntries = config?.bootEntries && config.bootEntries.length > 0
        ? config.bootEntries
        : spaEntries
    const entryRuleMap = buildEntryRuleMap(config?.entryRules)
    const bootEntries = [...new Set([...baseEntries, ...entryRuleMap.keys()])]

    if (bootEntries.length === 0) {
        return {
            bootEntries: [],
            bootFileCount: 0,
            bootFiles: [],
            vendorLeaks: [],
            lazyBarrelLeaks: [],
            startupWaterfalls,
        }
    }

    const userHeavyMatchers = parseVendorMatchers(config?.heavyVendors)
    const shared: BootAnalysisSharedContext = {
        repoRoot,
        fileContents,
        diskSourceCache,
        facts,
        threshold: config?.heavyVendorBytes ?? DEFAULT_HEAVY_VENDOR_BYTES,
        lazyBarrelPattern: stripStatefulFlags(config?.lazyBarrelPattern ?? DEFAULT_LAZY_BARREL_PATTERN),
        globalAllowedBootVendors: config?.allowedBootVendors ?? [],
        globalForbiddenVendors: config?.forbiddenVendors ?? [],
        userHeavyMatchers,
        allHeavyExact: new Set<string>([...DEFAULT_HEAVY_VENDORS, ...userHeavyMatchers.exact]),
        allHeavyPrefixes: [...DEFAULT_HEAVY_VENDOR_PREFIXES, ...userHeavyMatchers.prefixes],
        graph: indexBootEdges(edges),
        vendorBytesCache: new Map(),
        sideEffectsCache: new Map(),
        lineCountCache: new Map(),
        parsedExternalFiles: new Set(),
    }

    const allBootFiles = new Set<string>()
    const vendorLeaks: BootVendorLeak[] = []
    const lazyBarrelLeaks: LazyBarrelLeak[] = []

    for (const entry of bootEntries) {
        analyzeSingleBootEntry(
            shared,
            entry,
            entryRuleMap.get(entry),
            allBootFiles,
            vendorLeaks,
            lazyBarrelLeaks,
        )
    }

    const bootFiles = [...allBootFiles].sort()
    vendorLeaks.sort((a, b) =>
        a.entry.localeCompare(b.entry)
        || b.estimatedBytes - a.estimatedBytes
        || a.vendor.localeCompare(b.vendor)
        || a.kind.localeCompare(b.kind),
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
        startupWaterfalls,
    }
}
