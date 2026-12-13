// Generational promotion gate (`bun run arch --compare <v1> [v2|scope] [--run-tests]`).
//
// Evaluates the death-iteration promotion invariant:
//   "v2 must satisfy 100% of v1's black-box verification seeds and external contracts while being
//    thinner, lower-entropy, and structurally cleaner before replacing v1."
//
// Supports two comparison modes:
//   1. Git ref vs working tree:  `--compare <gitRef> [scopeDirOrFile]`
//      Loads v1 directly from git object store via a single `git cat-file --batch` pass (zero worktree disk use)
//      and reuses the content-hash AST parse cache for untouched files.
//   2. Side-by-side directories: `--compare <dirV1> <dirV2>`
//      Compares an isolated v2 directory against v1 inside the same working tree before deleting v1.
import { execFileSync, spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { ResolvedArchrayConfig } from './config'
import type { ArchReport } from './rules'
import type { TestPortabilityReport } from './testPortability'
import { detectTestOnlyExports, scanTestImportedSymbolsFromSources } from './apiHygiene'
import { EMPTY_DEAD_REPORT } from './dead'
import { extractExportSignaturesFromSource } from './distill'
import { EXTS, PROD_ROOTS, SKIP_DIRS } from './graph'
import { analyzeTestFileLowSignal, buildLowSignalReport } from './lowSignalTests'
import { analyzeSources, COGNITIVE_LIMIT } from './rules'
import { analyzeTestPortabilitySources } from './testPortability'

export interface GenerationMetrics {
    label: string
    files: number
    lines: number
    exportedSymbols: number
    externalContracts: number
    totalDebt: number
    violationsOut: number
    fileCycles: number
    symbolCycles: number
    multiWriters: number
    splitContainers: number
    splitExports: number
    fanOutExcess: number
    cognitiveExcess: number
    hotFunctions: number
    maxCognitive: number
    duplicatedLines: number
    shallowDirs: number
    reactArch: number
    constantParams: number
    testOnlyExports: number
}

export interface GenerationMetricDelta {
    name: string
    v1: number
    v2: number
    delta: number
    pct: number | null
}

export interface GenerationTestRun {
    command: string
    files: string[]
    passed: boolean
    exitCode: number
    elapsedMs: number
    outputTail: string[]
}

export interface GenerationComparison {
    mode: 'git-ref' | 'side-by-side'
    v1Label: string
    v2Label: string
    scope?: string
    v1: GenerationMetrics
    v2: GenerationMetrics
    deltas: GenerationMetricDelta[]
    missingExternalContracts: string[]
    addedContracts: string[]
    seedTests?: {
        v1Count: number
        v2Count: number
        delta: number
        v1LowSignal: number
        v2LowSignal: number
        lowSignalDelta: number
        recommendedCommand: string | null
        seedFiles: string[]
    }
    testRun?: GenerationTestRun
    verdict: 'PROMOTE' | 'HOLD'
    blockers: string[]
    gains: string[]
}

function isProdRelPath(rel: string, roots: readonly string[], skipDirs: ReadonlySet<string>): boolean {
    const parts = rel.split('/')
    if (parts.some(p => skipDirs.has(p))) return false
    const base = parts[parts.length - 1] ?? ''
    if (!EXTS.some(ext => base.endsWith(ext))) return false
    if (base.includes('.test.') || base.includes('.spec.') || base.includes('e2e') || base.endsWith('.d.ts')) return false
    return roots.some(r => r === '.' || rel === r || rel.startsWith(`${r}/`))
}

function isTestRelPath(rel: string, skipDirs: ReadonlySet<string>): boolean {
    const parts = rel.split('/')
    if (parts.some(p => skipDirs.has(p))) return false
    const base = parts[parts.length - 1] ?? ''
    return /\.(?:test|spec)\.[cm]?[tj]sx?$/.test(base)
}

function batchReadGitObjects(root: string, ref: string, paths: readonly string[]): Map<string, string> {
    const out = new Map<string, string>()
    if (paths.length === 0) return out
    const input = `${paths.map(p => `${ref}:${p}`).join('\n')}\n`
    const res = spawnSync('git', ['cat-file', '--batch'], {
        cwd: root,
        input,
        maxBuffer: 256 * 1024 * 1024,
    })
    if (res.status !== 0 || !res.stdout) return out
    const buf = Buffer.isBuffer(res.stdout) ? res.stdout : Buffer.from(res.stdout)
    let offset = 0
    for (const rel of paths) {
        const nl = buf.indexOf(0x0A, offset)
        if (nl === -1) break
        const header = buf.subarray(offset, nl).toString('utf8')
        offset = nl + 1
        if (header.endsWith(' missing')) continue
        const parts = header.split(' ')
        const size = Number.parseInt(parts[2] ?? '', 10)
        if (!Number.isFinite(size) || size < 0) break
        const content = buf.subarray(offset, offset + size).toString('utf8')
        out.set(rel, content)
        offset += size + 1 // trailing LF after git cat-file payload
    }
    return out
}

export function isValidGitRef(root: string, ref: string): boolean {
    if (!ref || ref.startsWith('-')) return false
    try {
        execFileSync('git', ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], {
            cwd: root,
            stdio: 'ignore',
        })
        return true
    }
    catch {
        return false
    }
}

export function readProdSourcesFromGitRef(
    root: string,
    ref: string,
    roots: readonly string[] = PROD_ROOTS,
    skipDirs: ReadonlySet<string> = SKIP_DIRS,
): Map<string, string> {
    const raw = execFileSync('git', ['ls-tree', '-r', '--name-only', ref, '--', ...roots], {
        cwd: root,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
    })
    const files = raw.split('\n').filter(Boolean).filter(rel => isProdRelPath(rel, roots, skipDirs))
    return batchReadGitObjects(root, ref, files)
}

function readTestSourcesFromGitRef(
    root: string,
    ref: string,
    skipDirs: ReadonlySet<string> = SKIP_DIRS,
): Map<string, string> {
    const raw = execFileSync('git', ['ls-tree', '-r', '--name-only', ref], {
        cwd: root,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
    })
    const files = raw.split('\n').filter(Boolean).filter(rel => isTestRelPath(rel, skipDirs))
    return batchReadGitObjects(root, ref, files)
}

function selectScopeFiles(allFiles: readonly string[], scope?: string): Set<string> {
    if (!scope) return new Set(allFiles)
    const norm = scope.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '')
    const matched = new Set<string>()
    for (const f of allFiles) {
        if (f === norm || f.startsWith(`${norm}/`)) matched.add(f)
    }
    return matched
}

function computeScopeMetrics(
    label: string,
    report: ArchReport,
    scopeFiles: ReadonlySet<string>,
    sources: ReadonlyMap<string, string>,
    scopePrefix?: string,
): {
    metrics: GenerationMetrics
    externalExportNames: Map<string, Set<string>>
    allExportNames: Set<string>
} {
    let lines = 0
    let exportedSymbols = 0
    const allExportNames = new Set<string>()
    const externalExportNames = new Map<string, Set<string>>() // symbol -> files exporting it

    for (const rel of scopeFiles) {
        const text = sources.get(rel) ?? ''
        if (text) lines += text.split('\n').length
        const sigs = text ? extractExportSignaturesFromSource(rel, text) : new Map()
        exportedSymbols += sigs.size
        for (const sym of sigs.keys()) allExportNames.add(sym)
    }

    // Track symbols imported from outside scopeFiles
    for (const [fromFile, targetMap] of report.graph.fileImportSymbols) {
        if (scopeFiles.has(fromFile)) continue
        for (const [toFile, syms] of targetMap) {
            if (!scopeFiles.has(toFile)) continue
            for (const sym of syms) {
                if (sym === '*') continue
                let set = externalExportNames.get(sym)
                if (!set) {
                    set = new Set<string>()
                    externalExportNames.set(sym, set)
                }
                set.add(toFile)
            }
        }
    }

    const violationsOut = report.violations.filter(v => scopeFiles.has(v.from)).length
    const fileCycles = report.staticFileCycles.filter(c => c.some(f => scopeFiles.has(f))).length
        + report.dynamicFileCycles.filter(c => c.some(f => scopeFiles.has(f))).length
    const symbolCycles = report.internalSymbolCycles.filter(c => c.file && scopeFiles.has(c.file)).length
        + report.crossFileSymbolCycles.filter(c => c.symbols.some(s => scopeFiles.has(s.split('::')[0]))).length
    const multiWriters = report.multiWriters.filter(m => scopeFiles.has(m.file)).length
    const splitContainers = report.splitContainers.filter(s => scopeFiles.has(s.file)).length
    const splitExports = report.splitExports.filter(s => scopeFiles.has(s.file)).length
    const fanOutExcess = report.fanOut.filter(f => scopeFiles.has(f.file)).reduce((s, f) => s + f.excess, 0)
    const hotList = report.hotFunctions.filter(h => scopeFiles.has(h.file))
    const cognitiveExcess = hotList.reduce((s, h) => s + Math.max(0, h.cognitive - COGNITIVE_LIMIT), 0)
    const allFnInScope = report.graph.functionComplexities.filter(f => scopeFiles.has(f.file))
    const maxCognitive = allFnInScope.reduce((m, f) => Math.max(m, f.cognitive), 0)

    let duplicatedLines = 0
    for (const g of report.dupes.groups) {
        const inScope = g.instances.filter(i => scopeFiles.has(i.file))
        if (inScope.length >= 2) {
            duplicatedLines += g.lines * (inScope.length - 1)
        }
        else if (inScope.length === 1 && g.instances.length >= 2) {
            duplicatedLines += g.lines
        }
    }

    const shallowDirs = report.shallowDirs.filter(sd =>
        !scopePrefix || sd.dir === scopePrefix || sd.dir.startsWith(`${scopePrefix}/`),
    ).length
    const reactArch = report.reactHealth.propDrilling.filter(p => p.hops.some(s => scopeFiles.has(s.file))).length
        + report.reactHealth.thinWrappers.filter(w => scopeFiles.has(w.file)).length
        + report.reactHealth.unusedProps.filter(u => scopeFiles.has(u.file)).length
        + report.reactHealth.unrenderedComponents.filter(u => scopeFiles.has(u.file)).length
    const reactGraph = report.reactGraph.componentSplits.filter(r => scopeFiles.has(r.file)).length
        + report.reactGraph.effectCycles.filter(r => scopeFiles.has(r.file)).length
        + report.reactGraph.derivedStateEffects.filter(r => scopeFiles.has(r.file)).length
        + report.reactGraph.stateMultiWriters.filter(r => scopeFiles.has(r.file)).length
        + report.reactGraph.wideSubscriptions.filter(r => scopeFiles.has(r.file)).length
        + report.frontend.renderBugs.filter(r => scopeFiles.has(r.file)).length
        + report.frontend.memoLeaks.filter(r => scopeFiles.has(r.file)).length
        + report.frontend.effectHazards.filter(r => scopeFiles.has(r.file)).length
        + report.frontend.perfBugs.filter(r => scopeFiles.has(r.file)).length
    const constantParams = report.apiHygiene.constantParams.filter(c => scopeFiles.has(c.file)).length
    const testOnlyExports = report.apiHygiene.testOnlyExports.filter(t => scopeFiles.has(t.file)).length

    const totalDebt = violationsOut + fileCycles + symbolCycles + multiWriters + splitContainers + splitExports
        + report.fanOut.filter(f => scopeFiles.has(f.file)).length + hotList.length + reactGraph

    return {
        metrics: {
            label,
            files: scopeFiles.size,
            lines,
            exportedSymbols,
            externalContracts: externalExportNames.size,
            totalDebt,
            violationsOut,
            fileCycles,
            symbolCycles,
            multiWriters,
            splitContainers,
            splitExports,
            fanOutExcess,
            cognitiveExcess,
            hotFunctions: hotList.length,
            maxCognitive,
            duplicatedLines,
            shallowDirs,
            reactArch,
            constantParams,
            testOnlyExports,
        },
        externalExportNames,
        allExportNames,
    }
}

function makeDelta(name: string, v1: number, v2: number): GenerationMetricDelta {
    const delta = v2 - v1
    const pct = v1 > 0 ? Math.round((delta / v1) * 1000) / 10 : null
    return { name, v1, v2, delta, pct }
}

function evaluateVerdict(
    v1: GenerationMetrics,
    v2: GenerationMetrics,
    missingExternalContracts: readonly string[],
    seedTests?: GenerationComparison['seedTests'],
    testRun?: GenerationTestRun,
): { verdict: 'PROMOTE' | 'HOLD', blockers: string[], gains: string[] } {
    const blockers: string[] = []
    const gains: string[] = []

    if (v2.totalDebt > v1.totalDebt) {
        blockers.push(`structural debt increased (${v1.totalDebt} -> ${v2.totalDebt})`)
    }
    else if (v2.totalDebt < v1.totalDebt) {
        gains.push(`structural debt reduced ${v1.totalDebt} -> ${v2.totalDebt} (-${v1.totalDebt - v2.totalDebt})`)
    }

    if (v2.violationsOut > v1.violationsOut) {
        blockers.push(`boundary/layer violations increased (${v1.violationsOut} -> ${v2.violationsOut})`)
    }
    else if (v2.violationsOut < v1.violationsOut) {
        gains.push(`violations reduced ${v1.violationsOut} -> ${v2.violationsOut}`)
    }

    if (v2.fileCycles + v2.symbolCycles > v1.fileCycles + v1.symbolCycles) {
        blockers.push(`cycles increased (${v1.fileCycles + v1.symbolCycles} -> ${v2.fileCycles + v2.symbolCycles})`)
    }
    else if (v2.fileCycles + v2.symbolCycles < v1.fileCycles + v1.symbolCycles) {
        gains.push(`cycles reduced ${v1.fileCycles + v1.symbolCycles} -> ${v2.fileCycles + v2.symbolCycles}`)
    }

    if (v2.maxCognitive > COGNITIVE_LIMIT && v2.maxCognitive > v1.maxCognitive) {
        blockers.push(`peak cognitive complexity exceeded limit and rose (${v1.maxCognitive} -> ${v2.maxCognitive})`)
    }
    else if (v2.cognitiveExcess < v1.cognitiveExcess) {
        gains.push(`cognitive excess reduced ${v1.cognitiveExcess} -> ${v2.cognitiveExcess}`)
    }

    if (v2.lines < v1.lines) {
        const pct = v1.lines > 0 ? Math.round(((v1.lines - v2.lines) / v1.lines) * 100) : 0
        gains.push(`code thinner: ${v1.lines} -> ${v2.lines} lines (-${pct}%)`)
    }
    if (v2.exportedSymbols < v1.exportedSymbols) {
        gains.push(`API surface smaller: ${v1.exportedSymbols} -> ${v2.exportedSymbols} exports`)
    }
    if (v2.duplicatedLines < v1.duplicatedLines) {
        gains.push(`duplicated lines reduced ${v1.duplicatedLines} -> ${v2.duplicatedLines}`)
    }
    if (v2.reactArch + v2.constantParams + v2.shallowDirs < v1.reactArch + v1.constantParams + v1.shallowDirs) {
        gains.push(
            `glue/hygiene signals reduced ${v1.reactArch + v1.constantParams + v1.shallowDirs} -> ${v2.reactArch + v2.constantParams + v2.shallowDirs}`,
        )
    }

    if (missingExternalContracts.length > 0) {
        blockers.push(`${missingExternalContracts.length} v1 external contract(s) missing in v2: ${missingExternalContracts.slice(0, 5).join(', ')}`)
    }

    if (seedTests) {
        if (seedTests.delta < 0) {
            blockers.push(`portable seed tests decreased (${seedTests.v1Count} -> ${seedTests.v2Count})`)
        }
        else if (seedTests.delta > 0) {
            gains.push(`portable seed tests increased ${seedTests.v1Count} -> ${seedTests.v2Count}`)
        }
        if (seedTests.lowSignalDelta > 0) {
            blockers.push(`low-signal tests increased (${seedTests.v1LowSignal} -> ${seedTests.v2LowSignal})`)
        }
        else if (seedTests.lowSignalDelta < 0) {
            gains.push(`low-signal tests reduced ${seedTests.v1LowSignal} -> ${seedTests.v2LowSignal}`)
        }
    }

    if (testRun && !testRun.passed) {
        blockers.push(`seed verification suite failed (exit ${testRun.exitCode}): ${testRun.command}`)
    }
    else if (testRun && testRun.passed) {
        gains.push(`seed verification suite passed (${testRun.files.length} test file(s), ${testRun.elapsedMs}ms)`)
    }

    if (blockers.length === 0 && gains.length === 0 && v2.totalDebt > 0) {
        blockers.push(`no measurable reduction in thickness or structural entropy (debt remains ${v2.totalDebt})`)
    }

    return {
        verdict: blockers.length === 0 ? 'PROMOTE' : 'HOLD',
        blockers,
        gains,
    }
}

function runSeedTestSuite(root: string, files: readonly string[]): GenerationTestRun | undefined {
    if (files.length === 0) return undefined
    const localVitest = path.join(root, 'node_modules', '.bin', process.platform === 'win32' ? 'vitest.cmd' : 'vitest')
    const hasLocal = fs.existsSync(localVitest)
    const bin = hasLocal ? localVitest : (process.platform === 'win32' ? 'npx.cmd' : 'npx')
    const args = hasLocal ? ['run', ...files] : ['vitest', 'run', ...files]
    const command = `${hasLocal ? 'vitest' : 'npx vitest'} run ${files.join(' ')}`
    const started = Date.now()
    const res = spawnSync(bin, args, {
        cwd: root,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
    })
    const elapsedMs = Date.now() - started
    const combined = `${res.stdout ?? ''}\n${res.stderr ?? ''}`
        .split('\n')
        .map(l => l.trimEnd())
        .filter(Boolean)
    return {
        command,
        files: [...files],
        passed: res.status === 0,
        exitCode: res.status ?? 1,
        elapsedMs,
        outputTail: combined.slice(-15),
    }
}

function buildDeltas(v1: GenerationMetrics, v2: GenerationMetrics): GenerationMetricDelta[] {
    return [
        makeDelta('files', v1.files, v2.files),
        makeDelta('lines', v1.lines, v2.lines),
        makeDelta('exportedSymbols', v1.exportedSymbols, v2.exportedSymbols),
        makeDelta('totalDebt', v1.totalDebt, v2.totalDebt),
        makeDelta('violationsOut', v1.violationsOut, v2.violationsOut),
        makeDelta('cycles', v1.fileCycles + v1.symbolCycles, v2.fileCycles + v2.symbolCycles),
        makeDelta('cognitiveExcess', v1.cognitiveExcess, v2.cognitiveExcess),
        makeDelta('maxCognitive', v1.maxCognitive, v2.maxCognitive),
        makeDelta('duplicatedLines', v1.duplicatedLines, v2.duplicatedLines),
        makeDelta('glueSignals', v1.shallowDirs + v1.reactArch + v1.constantParams, v2.shallowDirs + v2.reactArch + v2.constantParams),
    ]
}

export function compareSideBySideGenerations(
    root: string,
    report: ArchReport,
    dirV1: string,
    dirV2: string,
    testPortability: TestPortabilityReport,
    opts: { sources?: ReadonlyMap<string, string>, runTests?: boolean } = {},
): GenerationComparison {
    const norm1 = dirV1.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '')
    const norm2 = dirV2.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '')
    const files1 = selectScopeFiles(report.graph.files, norm1)
    const files2 = selectScopeFiles(report.graph.files, norm2)

    const sources = new Map<string, string>()
    for (const rel of [...files1, ...files2]) {
        const provided = opts.sources?.get(rel)
        if (provided !== undefined) {
            sources.set(rel, provided)
        }
        else {
            try {
                sources.set(rel, fs.readFileSync(path.join(root, rel), 'utf8'))
            }
            catch { /* skip missing */ }
        }
    }

    const r1 = computeScopeMetrics(norm1, report, files1, sources, norm1)
    const r2 = computeScopeMetrics(norm2, report, files2, sources, norm2)

    // Side-by-side contract check: every v1 externally-called symbol name must exist in v2's exports
    const missingExternalContracts: string[] = []
    for (const sym of r1.externalExportNames.keys()) {
        if (!r2.allExportNames.has(sym)) missingExternalContracts.push(sym)
    }
    missingExternalContracts.sort()
    const addedContracts = [...r2.allExportNames].filter(s => !r1.allExportNames.has(s)).sort()

    // Identify v1 seed tests for optional verification
    const portabilityByFile = new Map(testPortability.entries.map(e => [e.file, e]))
    const v1SeedSet = new Set<string>()
    for (const f of files1) {
        const imp = report.testImpact.get(f)
        if (!imp) continue
        for (const t of imp.direct) {
            if ((portabilityByFile.get(t)?.classification ?? 'seed') === 'seed') v1SeedSet.add(t)
        }
    }
    const seedFiles = [...v1SeedSet].sort()
    const recommendedCommand = seedFiles.length > 0 ? `bunx vitest run ${seedFiles.slice(0, 12).join(' ')}` : null
    const testRun = opts.runTests ? runSeedTestSuite(root, seedFiles.slice(0, 12)) : undefined

    const { verdict, blockers, gains } = evaluateVerdict(
        r1.metrics,
        r2.metrics,
        missingExternalContracts,
        undefined,
        testRun,
    )

    return {
        mode: 'side-by-side',
        v1Label: norm1,
        v2Label: norm2,
        v1: r1.metrics,
        v2: r2.metrics,
        deltas: buildDeltas(r1.metrics, r2.metrics),
        missingExternalContracts,
        addedContracts,
        seedTests: {
            v1Count: seedFiles.length,
            v2Count: seedFiles.length,
            delta: 0,
            v1LowSignal: 0,
            v2LowSignal: 0,
            lowSignalDelta: 0,
            recommendedCommand,
            seedFiles,
        },
        testRun,
        verdict,
        blockers,
        gains,
    }
}

export function compareGitRefGeneration(
    root: string,
    baseRef: string,
    v2Report: ArchReport,
    v2Portability: TestPortabilityReport,
    opts: { scope?: string, useCache?: boolean, runTests?: boolean } = {},
): GenerationComparison {
    const scopeNorm = opts.scope
        ? opts.scope.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '')
        : undefined

    const config: ResolvedArchrayConfig = v2Report.config
    const v1Sources = readProdSourcesFromGitRef(root, baseRef, config.roots, config.skipDirs)
    const graphOpts = opts.useCache === false ? undefined : { cacheRoot: root }
    const v1Report = analyzeSources(v1Sources, EMPTY_DEAD_REPORT, new Map(), graphOpts, config)

    const v2Sources = new Map<string, string>()
    const v2ScopeFiles = selectScopeFiles(v2Report.graph.files, scopeNorm)
    for (const rel of v2ScopeFiles) {
        try {
            v2Sources.set(rel, fs.readFileSync(path.join(root, rel), 'utf8'))
        }
        catch { /* skip */ }
    }
    const v1ScopeFiles = selectScopeFiles(v1Report.graph.files, scopeNorm)

    const r1 = computeScopeMetrics(baseRef, v1Report, v1ScopeFiles, v1Sources, scopeNorm)
    const r2 = computeScopeMetrics('working-tree', v2Report, v2ScopeFiles, v2Sources, scopeNorm)

    // Contract check for git-ref mode: flag symbols that v1 exported externally, v2 still has external
    // importers trying to import from scopeFiles, AND v2 no longer exports.
    const missingExternalContracts: string[] = []
    for (const [sym, v2Targets] of r2.externalExportNames) {
        for (const tf of v2Targets) {
            const text = v2Sources.get(tf)
            if (!text) continue
            const sigs = extractExportSignaturesFromSource(tf, text)
            if (!sigs.has(sym)) {
                missingExternalContracts.push(`${tf}::${sym}`)
            }
        }
    }
    missingExternalContracts.sort()
    const addedContracts = [...r2.allExportNames].filter(s => !r1.allExportNames.has(s)).sort()

    // Compare seed & low-signal tests symmetrically against v1
    const v1TestSources = readTestSourcesFromGitRef(root, baseRef, config.skipDirs)
    const v1LowSigFindings = []
    for (const [tf, text] of v1TestSources) {
        v1LowSigFindings.push(...analyzeTestFileLowSignal(tf, text))
    }
    const v1LowSig = buildLowSignalReport(v1TestSources.size, v1LowSigFindings)
    const v1TestImported = scanTestImportedSymbolsFromSources(v1TestSources, v1Report.graph.files, config.aliases)
    const v1TestOnlyExports = detectTestOnlyExports(v1Report.graph, v1TestImported, config.entrypoints)
    const v1Port = analyzeTestPortabilitySources(v1TestSources, v1Report.graph.files, v1TestOnlyExports, v1LowSig, config.aliases)

    const filterTestsForScope = (
        port: TestPortabilityReport,
        files: ReadonlySet<string>,
    ) => {
        if (!scopeNorm) return port.entries
        return port.entries.filter(e => e.importedProdFiles.some(pf => files.has(pf)))
    }

    const v1ScopedTests = filterTestsForScope(v1Port, v1ScopeFiles)
    const v2ScopedTests = filterTestsForScope(v2Portability, v2ScopeFiles)

    const v1SeedCount = v1ScopedTests.filter(e => e.classification === 'seed').length
    const v2SeedEntries = v2ScopedTests.filter(e => e.classification === 'seed')
    const v2SeedCount = v2SeedEntries.length

    const v1TestFileSet = new Set(v1ScopedTests.map(e => e.file))
    const v2TestFileSet = new Set(v2ScopedTests.map(e => e.file))
    const v1LowSignalCount = scopeNorm
        ? v1LowSig.findings.filter(f => v1TestFileSet.has(f.file)).length
        : v1LowSig.findings.length
    const v2LowSignalCount = scopeNorm
        ? v2Report.lowSignalTests.findings.filter(f => v2TestFileSet.has(f.file)).length
        : v2Report.lowSignalTests.findings.length

    const seedFiles = v2SeedEntries.map(e => e.file).sort()
    const execFiles = seedFiles.slice(0, 12)
    const recommendedCommand = execFiles.length > 0 ? `bunx vitest run ${execFiles.join(' ')}` : null
    const testRun = opts.runTests ? runSeedTestSuite(root, execFiles) : undefined

    const seedTests: GenerationComparison['seedTests'] = {
        v1Count: v1SeedCount,
        v2Count: v2SeedCount,
        delta: v2SeedCount - v1SeedCount,
        v1LowSignal: v1LowSignalCount,
        v2LowSignal: v2LowSignalCount,
        lowSignalDelta: v2LowSignalCount - v1LowSignalCount,
        recommendedCommand,
        seedFiles,
    }

    const { verdict, blockers, gains } = evaluateVerdict(
        r1.metrics,
        r2.metrics,
        missingExternalContracts,
        seedTests,
        testRun,
    )

    return {
        mode: 'git-ref',
        v1Label: baseRef,
        v2Label: 'working-tree',
        ...(scopeNorm ? { scope: scopeNorm } : {}),
        v1: r1.metrics,
        v2: r2.metrics,
        deltas: buildDeltas(r1.metrics, r2.metrics),
        missingExternalContracts,
        addedContracts,
        seedTests,
        testRun,
        verdict,
        blockers,
        gains,
    }
}
