// Configuration schema, auto-discovery (tsconfig.json paths + source roots), and zero-config defaults.
//
// Any TypeScript repository works with zero config:
//   - Source roots auto-detected from repo layout (src/, lib/, shared/, app/, server/, packages/*/src, packages/*)
//   - Path aliases auto-read from tsconfig.json / tsconfig.app.json / tsconfig.node.json `compilerOptions.paths`
//   - Modules auto-grouped by directory/package with layer 0 (zero false-positive layer rules)
//
// Drop a `archray.config.ts` in the repo root to define multi-process boundaries, unidirectional layers,
// feature capsules, forbidden external imports, composition roots, and custom baseline paths.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript'
import type { AsyncRaceConfig } from './asyncRace'
import type { BootLeakConfig } from './bootLeak'
import type { ContractGraphConfig } from './contractGraph'
import type { GravityConfig } from './gravity'
import type { IoResilienceConfig } from './ioResilience'
import type { KeepAliveLeakConfig } from './keepAliveLeak'
import type { LifecycleLeakConfig } from './lifecycleLeak'
import type { PlatformHygieneConfig } from './platformHygiene'
import type { PoiSemanticConfig } from './poiSemantic'
import type { ReactiveStormConfig } from './reactiveStorm'
import type { TestHygieneConfig } from './testHygiene'

export interface FileClassification {
    process: string
    layer: number
    layerName: string
    module: string
    feature?: string
}

export interface BoundaryRule {
    /** Source zone (matches `FileClassification.process`). */
    from: string
    /**
     * Allowed target zones (in addition to `from` itself).
     * When provided, importing any zone outside `[from, ...allow]` triggers a `boundaryViolation`.
     */
    allow?: readonly string[]
    /** Explicitly forbidden target zones. */
    deny?: readonly string[]
    /** Optional fix hint shown on violation. */
    fix?: string
}

export interface ExternalImportBan {
    /** Relative file path prefix (e.g. `'electron/host/'`). */
    fromPrefix: string
    /** External package specifiers banned under `fromPrefix` (matches exact or `${pkg}/...`). */
    packages: readonly string[]
    /** Optional violation detail (receives matched specifier). */
    detail?: string | ((spec: string, from: string) => string)
    /** Optional fix hint. */
    fix?: string
}

export interface ArchrayLimits {
    fanOut?: number
    compositionRootFanOut?: number
    cognitive?: number
    internalSymbolCycleMin?: number
    moduleStateWriters?: number
    containerStateWriters?: number
    containerLcom4?: number
    exportSplit?: number
    reactComponentLcom4?: number
    reactStateWriters?: number
}

export type ArchrayPreset = 'balanced' | 'strict'

export interface ArchrayConfig {
    /**
     * Rule strictness preset. Default: `'balanced'`.
     * - `'balanced'`: disables 4 high-volume hardening checks by default (`checkFloatingThen`,
     *   `checkModuleCache`, `checkNonUniqueAtomicTmp`, `checkRmRetry`) while keeping all defect,
     *   crash, security, and architecture checks enabled and preserving explicit user overrides.
     * - `'strict'`: enables all checks by default unless explicitly disabled.
     */
    preset?: ArchrayPreset
    /** Production source roots relative to repo root. Omit to auto-detect. */
    roots?: readonly string[]
    /** Additional test scan roots (relative to repo root). Default: `['test', 'tests', '__tests__']`. */
    testRoots?: readonly string[]
    /** Directory basenames skipped while walking files. */
    skipDirs?: readonly string[]
    /**
     * Import path aliases merged on top of `tsconfig.json` `compilerOptions.paths`.
     * Prefix form: `{ '@/': 'src/', '@shared/': 'shared/' }`
     * Exact form:  `{ '@pkg/ui': 'packages/ui/src/index.ts' }`
     */
    aliases?: Readonly<Record<string, string>>
    /** Baseline file path relative to repo root. Default: `'.archray-baseline.json'`. */
    baselineFile?: string
    /** CLI command name used in help & next-step hints. Default: `'archray'`. */
    commandName?: string
    /** Public entrypoint files excluded from test-only-export findings. */
    entrypoints?: readonly string[]
    /** Composition root files granted `limits.compositionRootFanOut`. */
    compositionRoots?: readonly string[]
    /** File path prefixes exempt from the export-split cohesion rule (e.g. pure utility barrels). */
    exportSplitExemptPrefixes?: readonly string[]
    /** Custom classifier mapping a repo-relative file path to its process/zone, layer, and module. */
    classifyFile?: (relFile: string) => FileClassification
    /** Cross-zone / cross-process boundary rules. */
    boundaries?: readonly BoundaryRule[]
    /** External package bans for specific subtrees (e.g. headless workers banning `'electron'`). */
    forbiddenExternalImports?: readonly ExternalImportBan[]
    /** Custom fix hint for upward layer violations. */
    suggestLayerFix?: (from: FileClassification, to: FileClassification) => string
    /** Custom fix hint for cross-feature imports. */
    crossFeatureFix?: string
    /** Custom mapping from logical module name -> directory path (for `--distill` & kill-signals). */
    resolveModuleDir?: (mod: string, files: readonly string[]) => string | null
    /** Optional lines describing the repo's architecture contract in L0 reports. */
    architectureLegend?: readonly string[]
    /** Optional custom import contract descriptor for `--guard <file>`. */
    describeImportContract?: (file: string, cls: FileClassification) => { allowed: string[], forbidden: string[] }
    /** Threshold overrides. */
    limits?: ArchrayLimits
    /** Boot-graph heavy vendor & lazy-barrel leak config. */
    boot?: BootLeakConfig
    /** Reactive write amplification, broadcast-in-list & store slicing config. */
    reactive?: ReactiveStormConfig
    /** Cross-process contract reachability config (IPC/RPC/Bridge tables). */
    contracts?: ContractGraphConfig
    /** Hot-path gravity, parallel implementation drift & shotgun spread config. */
    gravity?: GravityConfig
    /** Teardown resource symmetry & in-flight Promise gate poisoning config. */
    lifecycle?: LifecycleLeakConfig
    /** Cross-platform boundaries, shell/stdin EPIPE & optional AST hygiene rules config. */
    hygiene?: PlatformHygieneConfig
    /** Async state-machine stale write-after-await & wall-clock race config. */
    asyncRace?: AsyncRaceConfig
    /** KeepAlive hidden-view unguarded background effect & subscription config. */
    keepAlive?: KeepAliveLeakConfig
    /** I/O resilience, fetch timeouts, spawn error handlers, atomic JSON writes & unbounded caches. */
    ioResilience?: IoResilienceConfig
    /** Test & CI portability hygiene (rmSync retries, git identity, UTC dates, fixed sleeps). */
    testHygiene?: TestHygieneConfig
    /** POI-inspired semantic checks (R10/R11/R12 redundant/mirrored/zombie state + R8 masking). */
    poiSemantic?: PoiSemanticConfig
    /** Enable optional TypeScript TypeChecker enrichment pass for type-level escape taint. */
    typed?: boolean
}

export interface ResolvedArchrayLimits {
    fanOut: number
    compositionRootFanOut: number
    cognitive: number
    internalSymbolCycleMin: number
    moduleStateWriters: number
    containerStateWriters: number
    containerLcom4: number
    exportSplit: number
    reactComponentLcom4: number
    reactStateWriters: number
}

export interface ResolvedArchrayConfig {
    preset: ArchrayPreset
    roots: readonly string[]
    testRoots: readonly string[]
    skipDirs: ReadonlySet<string>
    aliases: Readonly<Record<string, string>>
    baselineFile: string
    commandName: string
    entrypoints: ReadonlySet<string>
    compositionRoots: ReadonlySet<string>
    exportSplitExemptPrefixes: readonly string[]
    classifyFile: (relFile: string) => FileClassification
    boundaries: readonly BoundaryRule[]
    forbiddenExternalImports: readonly ExternalImportBan[]
    trackedExternalPackages: ReadonlySet<string>
    suggestLayerFix: (from: FileClassification, to: FileClassification) => string
    crossFeatureFix: string
    resolveModuleDir?: (mod: string, files: readonly string[]) => string | null
    architectureLegend: readonly string[]
    describeImportContract?: (file: string, cls: FileClassification) => { allowed: string[], forbidden: string[] }
    limits: ResolvedArchrayLimits
    boot?: BootLeakConfig
    reactive?: ReactiveStormConfig
    contracts?: ContractGraphConfig
    gravity?: GravityConfig
    lifecycle?: LifecycleLeakConfig
    hygiene?: PlatformHygieneConfig
    asyncRace?: AsyncRaceConfig
    keepAlive?: KeepAliveLeakConfig
    ioResilience?: IoResilienceConfig
    testHygiene?: TestHygieneConfig
    poiSemantic?: PoiSemanticConfig
    typed?: boolean
}

export const DEFAULT_SKIP_DIRS = [
    'node_modules',
    'dist',
    'dist-electron',
    'build',
    'out',
    '.git',
    '.next',
    '.nuxt',
    '.svelte-kit',
    'coverage',
    'fixtures',
] as const

export const DEFAULT_PROD_SKIP_DIRS = [
    '__tests__',
    '__mocks__',
    '__fixtures__',
    '__parity__',
    '__snapshots__',
] as const

export const DEFAULT_TEST_ROOTS = ['test', 'tests', '__tests__'] as const

export const DEFAULT_LIMITS: ResolvedArchrayLimits = {
    fanOut: 20,
    compositionRootFanOut: 30,
    cognitive: 45,
    internalSymbolCycleMin: 3,
    moduleStateWriters: 3,
    containerStateWriters: 5,
    containerLcom4: 2,
    exportSplit: 3,
    reactComponentLcom4: 2,
    reactStateWriters: 5,
}

export function defineConfig(config: ArchrayConfig): ArchrayConfig {
    return config
}

/**
 * Zero-config fallback classifier: groups files by package or top-level subdirectory
 * with `layer: 0` so no artificial layer violations are emitted without explicit user rules.
 */
export function defaultClassifyFile(relFile: string): FileClassification {
    const f = relFile.split(path.sep).join('/')
    const parts = f.split('/')
    if (parts[0] === 'packages' && parts.length >= 2) {
        const pkg = parts[1]
        return { process: `pkg:${pkg}`, layer: 0, layerName: `pkg:${pkg}`, module: `pkg:${pkg}` }
    }
    if (parts.length >= 3 && (parts[0] === 'src' || parts[0] === 'lib' || parts[0] === 'app' || parts[0] === 'server')) {
        if (parts[1] === 'features' && parts.length >= 4) {
            const feature = parts[2]
            return {
                process: 'app',
                layer: 0,
                layerName: `${parts[0]}:features`,
                module: `feature:${feature}`,
                feature,
            }
        }
        return {
            process: 'app',
            layer: 0,
            layerName: `${parts[0]}:${parts[1]}`,
            module: `${parts[0]}/${parts[1]}`,
        }
    }
    if (parts.length >= 2) {
        return { process: 'app', layer: 0, layerName: parts[0], module: parts[0] }
    }
    return { process: 'app', layer: 0, layerName: 'root', module: 'root' }
}

export function defaultSuggestLayerFix(from: FileClassification, to: FileClassification): string {
    return `Direction must flow downward (${from.layerName}[${from.layer}] !-> ${to.layerName}[${to.layer}]). Move shared code to a lower layer or invert dependency.`
}

const DEFAULT_CROSS_FEATURE_FIX = 'Extract shared UI/state/utils into a shared lower layer; compose sibling features only at the app/composition layer.'

/** Auto-detect production source roots for a repository when `config.roots` is omitted. */
export function detectSourceRoots(repoRoot: string): string[] {
    const candidates = ['shared', 'src', 'lib', 'app', 'server', 'electron']
    const found: string[] = []
    for (const dir of candidates) {
        const abs = path.join(repoRoot, dir)
        if (fs.existsSync(abs) && fs.statSync(abs).isDirectory()) {
            found.push(dir)
        }
    }
    const pkgsDir = path.join(repoRoot, 'packages')
    if (fs.existsSync(pkgsDir) && fs.statSync(pkgsDir).isDirectory()) {
        for (const entry of fs.readdirSync(pkgsDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
            if (!entry.isDirectory() || entry.name.startsWith('.')) continue
            const srcSub = path.join(pkgsDir, entry.name, 'src')
            if (fs.existsSync(srcSub) && fs.statSync(srcSub).isDirectory()) {
                found.push(`packages/${entry.name}/src`)
            }
            else {
                found.push(`packages/${entry.name}`)
            }
        }
    }
    return found.length > 0 ? found : ['.']
}

/** Read `compilerOptions.paths` from tsconfig files in `repoRoot` into archray alias entries. */
export function readTsconfigAliases(repoRoot: string): Record<string, string> {
    const aliases: Record<string, string> = {}
    const candidates = ['tsconfig.json', 'tsconfig.app.json', 'tsconfig.node.json']
    for (const name of candidates) {
        const cfgPath = path.join(repoRoot, name)
        if (!fs.existsSync(cfgPath)) continue
        try {
            const parsed = ts.readConfigFile(cfgPath, p => fs.readFileSync(p, 'utf8'))
            if (parsed.error || !parsed.config) continue
            const compilerOpts = parsed.config.compilerOptions as {
                baseUrl?: string
                paths?: Record<string, string[]>
            } | undefined
            if (!compilerOpts?.paths) continue
            const baseUrl = compilerOpts.baseUrl ?? '.'
            for (const [pattern, targets] of Object.entries(compilerOpts.paths)) {
                if (!Array.isArray(targets) || targets.length === 0) continue
                const rawTarget = targets[0]
                if (typeof rawTarget !== 'string') continue
                if (pattern.endsWith('/*') && rawTarget.endsWith('/*')) {
                    const prefixKey = pattern.slice(0, -1) // keeps trailing '/'
                    const resolvedTarget = path.posix
                        .normalize(path.posix.join(baseUrl.replace(/\\/g, '/'), rawTarget.slice(0, -1)))
                        .replace(/^\.\//, '')
                    const targetWithSlash = resolvedTarget.endsWith('/') ? resolvedTarget : `${resolvedTarget}/`
                    if (!(prefixKey in aliases)) aliases[prefixKey] = targetWithSlash
                }
                else if (!pattern.includes('*') && !rawTarget.includes('*')) {
                    const resolvedTarget = path.posix
                        .normalize(path.posix.join(baseUrl.replace(/\\/g, '/'), rawTarget))
                        .replace(/^\.\//, '')
                    if (!(pattern in aliases)) aliases[pattern] = resolvedTarget
                }
            }
        }
        catch {
            // Ignore malformed or unreadable optional tsconfig files
        }
    }
    return aliases
}

interface RawPresetInputs {
    lifecycle?: LifecycleLeakConfig
    ioResilience?: IoResilienceConfig
    testHygiene?: TestHygieneConfig
}

const RAW_PRESET_INPUTS = new WeakMap<ResolvedArchrayConfig, RawPresetInputs>()

function resolvePresetSubconfigs(
    preset: ArchrayPreset,
    raw: RawPresetInputs,
): Pick<ResolvedArchrayConfig, 'lifecycle' | 'ioResilience' | 'testHygiene'> {
    if (preset === 'strict') {
        return {
            ...(raw.lifecycle ? { lifecycle: raw.lifecycle } : {}),
            ...(raw.ioResilience ? { ioResilience: raw.ioResilience } : {}),
            ...(raw.testHygiene ? { testHygiene: raw.testHygiene } : {}),
        }
    }
    return {
        lifecycle: {
            ...raw.lifecycle,
            checkFloatingThen: raw.lifecycle?.checkFloatingThen ?? false,
        },
        ioResilience: {
            ...raw.ioResilience,
            checkModuleCache: raw.ioResilience?.checkModuleCache ?? false,
            checkNonUniqueAtomicTmp: raw.ioResilience?.checkNonUniqueAtomicTmp ?? false,
        },
        testHygiene: {
            ...raw.testHygiene,
            checkRmRetry: raw.testHygiene?.checkRmRetry ?? false,
        },
    }
}

/** Re-resolve preset-controlled analyzer defaults cleanly without leaking the previous preset's defaults. */
export function applyPreset(config: ResolvedArchrayConfig, preset: ArchrayPreset): ResolvedArchrayConfig {
    const raw: RawPresetInputs = RAW_PRESET_INPUTS.get(config) ?? {
        lifecycle: config.lifecycle,
        ioResilience: config.ioResilience,
        testHygiene: config.testHygiene,
    }
    const { lifecycle: _l, ioResilience: _io, testHygiene: _th, ...rest } = config
    const next: ResolvedArchrayConfig = {
        ...rest,
        preset,
        ...resolvePresetSubconfigs(preset, raw),
    }
    RAW_PRESET_INPUTS.set(next, raw)
    return next
}

export function resolveConfig(repoRoot?: string, userConfig?: ArchrayConfig): ResolvedArchrayConfig {
    const cfg = userConfig ?? {}
    const preset: ArchrayPreset = cfg.preset ?? 'balanced'
    const rawPresetInputs: RawPresetInputs = {
        lifecycle: cfg.lifecycle,
        ioResilience: cfg.ioResilience,
        testHygiene: cfg.testHygiene,
    }
    const tsconfigAliases = repoRoot ? readTsconfigAliases(repoRoot) : {}
    const aliases: Record<string, string> = {
        ...tsconfigAliases,
        ...(cfg.aliases ?? {}),
    }

    const roots = cfg.roots
        ? [...cfg.roots]
        : repoRoot
            ? detectSourceRoots(repoRoot)
            : ['src']

    const skipDirs = new Set<string>([...DEFAULT_SKIP_DIRS, ...(cfg.skipDirs ?? [])])
    const forbiddenExternalImports = cfg.forbiddenExternalImports ?? []
    const trackedExternalPackages = new Set<string>()
    for (const ban of forbiddenExternalImports) {
        for (const pkg of ban.packages) trackedExternalPackages.add(pkg)
    }

    const limits: ResolvedArchrayLimits = {
        fanOut: cfg.limits?.fanOut ?? DEFAULT_LIMITS.fanOut,
        compositionRootFanOut: cfg.limits?.compositionRootFanOut ?? DEFAULT_LIMITS.compositionRootFanOut,
        cognitive: cfg.limits?.cognitive ?? DEFAULT_LIMITS.cognitive,
        internalSymbolCycleMin: cfg.limits?.internalSymbolCycleMin ?? DEFAULT_LIMITS.internalSymbolCycleMin,
        moduleStateWriters: cfg.limits?.moduleStateWriters ?? DEFAULT_LIMITS.moduleStateWriters,
        containerStateWriters: cfg.limits?.containerStateWriters ?? DEFAULT_LIMITS.containerStateWriters,
        containerLcom4: cfg.limits?.containerLcom4 ?? DEFAULT_LIMITS.containerLcom4,
        exportSplit: cfg.limits?.exportSplit ?? DEFAULT_LIMITS.exportSplit,
        reactComponentLcom4: cfg.limits?.reactComponentLcom4 ?? DEFAULT_LIMITS.reactComponentLcom4,
        reactStateWriters: cfg.limits?.reactStateWriters ?? DEFAULT_LIMITS.reactStateWriters,
    }

    const resolved: ResolvedArchrayConfig = {
        preset,
        roots,
        testRoots: cfg.testRoots ? [...cfg.testRoots] : [...DEFAULT_TEST_ROOTS],
        skipDirs,
        aliases,
        baselineFile: cfg.baselineFile ?? '.archray-baseline.json',
        commandName: cfg.commandName ?? 'archray',
        entrypoints: new Set(cfg.entrypoints ?? []),
        compositionRoots: new Set(cfg.compositionRoots ?? []),
        exportSplitExemptPrefixes: cfg.exportSplitExemptPrefixes ?? [],
        classifyFile: cfg.classifyFile ?? defaultClassifyFile,
        boundaries: cfg.boundaries ?? [],
        forbiddenExternalImports,
        trackedExternalPackages,
        suggestLayerFix: cfg.suggestLayerFix ?? defaultSuggestLayerFix,
        crossFeatureFix: cfg.crossFeatureFix ?? DEFAULT_CROSS_FEATURE_FIX,
        resolveModuleDir: cfg.resolveModuleDir,
        architectureLegend: cfg.architectureLegend ?? [],
        describeImportContract: cfg.describeImportContract,
        limits,
        ...(cfg.boot ? { boot: cfg.boot } : {}),
        ...(cfg.reactive ? { reactive: cfg.reactive } : {}),
        ...(cfg.contracts ? { contracts: cfg.contracts } : {}),
        ...(cfg.gravity ? { gravity: cfg.gravity } : {}),
        ...(cfg.hygiene ? { hygiene: cfg.hygiene } : {}),
        ...(cfg.asyncRace ? { asyncRace: cfg.asyncRace } : {}),
        ...(cfg.keepAlive ? { keepAlive: cfg.keepAlive } : {}),
        ...(cfg.poiSemantic ? { poiSemantic: cfg.poiSemantic } : {}),
        ...(cfg.typed !== undefined ? { typed: cfg.typed } : {}),
        ...resolvePresetSubconfigs(preset, rawPresetInputs),
    }
    RAW_PRESET_INPUTS.set(resolved, rawPresetInputs)
    return resolved
}

const CONFIG_FILENAMES = [
    'archray.config.ts',
    'archray.config.mts',
    'archray.config.mjs',
    'archray.config.js',
    'archray.config.json',
] as const

/** Load `archray.config.*` from `repoRoot` if present, otherwise return resolved zero-config defaults. */
async function importConfigModule(file: string): Promise<{ default?: ArchrayConfig, config?: ArchrayConfig }> {
    try {
        return await import(pathToFileURL(file).href) as { default?: ArchrayConfig, config?: ArchrayConfig }
    }
    catch (err: unknown) {
        const code = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code?: unknown }).code) : ''
        if (!file.endsWith('.ts') || (code !== 'ERR_UNKNOWN_FILE_EXTENSION' && code !== 'ERR_MODULE_NOT_FOUND')) {
            throw err
        }
        // Fallback for Node.js versions without native TypeScript execution: transpile next to the config file
        // so relative imports and `'archray'` resolve identically, then clean up immediately.
        const source = fs.readFileSync(file, 'utf8')
        const transpiled = ts.transpileModule(source, {
            fileName: file,
            compilerOptions: {
                module: ts.ModuleKind.ESNext,
                target: ts.ScriptTarget.ES2022,
                moduleResolution: ts.ModuleResolutionKind.Bundler,
            },
        })
        const tmpFile = path.join(path.dirname(file), `.archray-config-${process.pid}-${Date.now()}.mjs`)
        fs.writeFileSync(tmpFile, transpiled.outputText, 'utf8')
        try {
            return await import(pathToFileURL(tmpFile).href) as { default?: ArchrayConfig, config?: ArchrayConfig }
        }
        finally {
            try {
                fs.unlinkSync(tmpFile)
            }
            catch {
                // ignore cleanup failure
            }
        }
    }
}

export async function loadConfig(
    repoRoot: string,
    explicitConfigPath?: string,
    presetOverride?: ArchrayPreset,
): Promise<ResolvedArchrayConfig> {
    const candidates = explicitConfigPath
        ? [path.resolve(repoRoot, explicitConfigPath)]
        : CONFIG_FILENAMES.map(name => path.join(repoRoot, name))

    for (const file of candidates) {
        if (!fs.existsSync(file)) continue
        if (file.endsWith('.json')) {
            const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as ArchrayConfig
            return resolveConfig(repoRoot, presetOverride ? { ...raw, preset: presetOverride } : raw)
        }
        const mod = await importConfigModule(file)
        const loaded = mod.default ?? mod.config
        if (!loaded || typeof loaded !== 'object') {
            throw new Error(`Invalid archray config in ${file}: expected default export object.`)
        }
        return resolveConfig(repoRoot, presetOverride ? { ...loaded, preset: presetOverride } : loaded)
    }

    if (explicitConfigPath) {
        throw new Error(`Archray config file not found: ${explicitConfigPath}`)
    }
    return resolveConfig(repoRoot, presetOverride ? { preset: presetOverride } : undefined)
}

/** Check if an external specifier matches a banned package name (exact or subpath). */
export function matchesExternalPackage(spec: string, pkg: string): boolean {
    return spec === pkg || spec.startsWith(`${pkg}/`)
}

export function isResolvedConfig(cfg: ArchrayConfig | ResolvedArchrayConfig): cfg is ResolvedArchrayConfig {
    return (
        'skipDirs' in cfg
        && cfg.skipDirs instanceof Set
        && 'entrypoints' in cfg
        && cfg.entrypoints instanceof Set
        && 'trackedExternalPackages' in cfg
        && cfg.trackedExternalPackages instanceof Set
    )
}

export function ensureResolvedConfig(
    cfg?: ArchrayConfig | ResolvedArchrayConfig,
    repoRoot?: string,
): ResolvedArchrayConfig {
    if (!cfg) return resolveConfig(repoRoot)
    return isResolvedConfig(cfg) ? cfg : resolveConfig(repoRoot, cfg)
}
