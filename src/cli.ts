// Archray CLI entry point.
//
// Works zero-config on any TypeScript repository (reads tsconfig.json paths & detects source roots),
// or auto-loads `archray.config.ts` / `.mjs` / `.js` / `.json` from the target directory.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { ArchrayConfig, ArchrayPreset, ResolvedArchrayConfig } from './config'
import type { DeltaReceipt } from './delta'
import type { RuleFilter } from './drilldown'
import type { ArchBaseline, ArchReport } from './rules'
import { writeFileAtomicSync } from './atomicWrite'
import { applyPreset, isResolvedConfig, loadConfig, resolveConfig } from './config'
import { computeDelta, readLastSnapshot, shouldUpdateSnapshot, writeLastSnapshot } from './delta'
import { diffAuditHasFindings, runDiffAudit } from './diffAudit'
import { distillModule } from './distill'
import {
    buildDirTree,
    inspectSymbol,
    normalizeRuleArg,
    normalizeScopePath,
    resolveTarget,
    RULE_FILTERS,
    scopeReport,
} from './drilldown'
import { compareGitRefGeneration, compareSideBySideGenerations, isValidGitRef } from './generation'
import { evaluateGates } from './gates'
import { listProdFiles } from './graph'
import { buildFileGuard } from './guard'
import { runMutationTesting } from './mutation'
import {
    printAdvisoryRadar,
    printDiffAuditReport,
    printDirReport,
    printDistillReport,
    printFileGuardReport,
    printFileReport,
    printFullReport,
    printGateReport,
    printGenerationCompareReport,
    printMutationReport,
    printOverviewReport,
    printPassReceipt,
    printRuleReport,
    printScarsReport,
    printSummaryTable,
    printSymbolReport,
    printTraceDependencyReport,
    printTracePathReport,
    symbolHasIssues,
} from './report'
import { analyzeRepo, compareBaselines, computeRootCauseHubs, isStrictZero } from './rules'
import { traceDependencyUsage, traceImportPath } from './trace'

export function readBaseline(file: string): ArchBaseline {
    return JSON.parse(fs.readFileSync(file, 'utf8'))
}

interface ParsedCli {
    target?: string
    rule?: string
    cwd?: string
    configPath?: string
    diffBase?: string
    guardFile?: string
    distillTarget?: string
    compareArgs?: [string, string?]
    mutationTarget?: string
    maxMutants?: number
    runTests: boolean
    tracePath?: [string, string]
    traceDep?: string
    all: boolean
    verbose: boolean
    radar: boolean
    preset?: ArchrayPreset
    json: boolean
    ratchet: boolean
    autoRatchet: boolean
    update: boolean
    fast: boolean
    noCache: boolean
    gates: boolean
    scars: boolean
    typed: boolean
    defectsOnly: boolean
    help: boolean
    version: boolean
}

type BooleanCliKey =
    | 'runTests'
    | 'all'
    | 'verbose'
    | 'radar'
    | 'json'
    | 'ratchet'
    | 'autoRatchet'
    | 'update'
    | 'fast'
    | 'noCache'
    | 'gates'
    | 'scars'
    | 'typed'
    | 'defectsOnly'
    | 'help'
    | 'version'

type StringCliKey = 'cwd' | 'configPath' | 'rule' | 'guardFile' | 'distillTarget' | 'traceDep'

const BOOLEAN_FLAGS: Readonly<Record<string, BooleanCliKey>> = {
    '--all': 'all',
    '--verbose': 'verbose',
    '-v': 'verbose',
    '--radar': 'radar',
    '--json': 'json',
    '--ratchet': 'ratchet',
    '--auto-ratchet': 'autoRatchet',
    '--update': 'update',
    '--fast': 'fast',
    '--no-cache': 'noCache',
    '--gates': 'gates',
    '--scars': 'scars',
    '--typed': 'typed',
    '--defects-only': 'defectsOnly',
    '--run-tests': 'runTests',
    '-h': 'help',
    '--help': 'help',
    '-V': 'version',
    '--version': 'version',
}

const STRING_EXACT_FLAGS: Readonly<Record<string, StringCliKey>> = {
    '--cwd': 'cwd',
    '--config': 'configPath',
    '-c': 'configPath',
    '--rule': 'rule',
    '--guard': 'guardFile',
    '--distill': 'distillTarget',
    '--trace-dep': 'traceDep',
}

const STRING_PREFIX_FLAGS: ReadonlyArray<readonly [string, StringCliKey]> = [
    ['--cwd=', 'cwd'],
    ['--config=', 'configPath'],
    ['--rule=', 'rule'],
    ['--guard=', 'guardFile'],
    ['--distill=', 'distillTarget'],
    ['--trace-dep=', 'traceDep'],
]

interface ArgCursor {
    argv: string[]
    i: number
}

function defaultParsedCli(): ParsedCli {
    return {
        runTests: false,
        all: false,
        verbose: false,
        radar: false,
        json: false,
        ratchet: false,
        autoRatchet: false,
        update: false,
        fast: false,
        noCache: false,
        gates: false,
        scars: false,
        typed: false,
        defectsOnly: false,
        help: false,
        version: false,
    }
}

function consumeOptionalValue(cursor: ArgCursor, fallback: string): string {
    const next = cursor.argv[cursor.i + 1]
    if (next && !next.startsWith('-')) {
        cursor.i++
        return next
    }
    return fallback
}

function tryParseStringFlag(a: string, cursor: ArgCursor, out: ParsedCli): boolean {
    const exactKey = STRING_EXACT_FLAGS[a]
    if (exactKey) {
        out[exactKey] = cursor.argv[++cursor.i] ?? ''
        return true
    }
    for (const [prefix, key] of STRING_PREFIX_FLAGS) {
        if (a.startsWith(prefix)) {
            out[key] = a.slice(prefix.length)
            return true
        }
    }
    return false
}

function parsePresetOption(a: string, cursor: ArgCursor, out: ParsedCli): string | null {
    const val = a === '--preset' ? (cursor.argv[++cursor.i] ?? '') : a.slice('--preset='.length)
    if (val !== 'balanced' && val !== 'strict') {
        return `Invalid --preset "${val}". Expected "balanced" or "strict".`
    }
    out.preset = val
    return null
}

function parseCompareOption(a: string, cursor: ArgCursor, out: ParsedCli) {
    const first = a === '--compare' ? (cursor.argv[++cursor.i] ?? '') : a.slice('--compare='.length)
    const next = cursor.argv[cursor.i + 1]
    const second = next && !next.startsWith('-') ? cursor.argv[++cursor.i] : undefined
    out.compareArgs = [first, second]
}

function parseMaxMutantsOption(a: string, cursor: ArgCursor, out: ParsedCli) {
    const raw = a === '--max-mutants' ? (cursor.argv[++cursor.i] ?? '') : a.slice('--max-mutants='.length)
    const n = Number.parseInt(raw, 10)
    if (Number.isFinite(n) && n > 0) out.maxMutants = n
}

function tryParseSpecialFlag(
    a: string,
    cursor: ArgCursor,
    out: ParsedCli,
): { handled: boolean, error?: string } {
    if (a === '--strict') {
        out.preset = 'strict'
        return { handled: true }
    }
    if (a === '--preset' || a.startsWith('--preset=')) {
        const err = parsePresetOption(a, cursor, out)
        return err ? { handled: true, error: err } : { handled: true }
    }
    if (a === '--diff') {
        out.diffBase = consumeOptionalValue(cursor, 'HEAD')
        return { handled: true }
    }
    if (a.startsWith('--diff=')) {
        out.diffBase = a.slice('--diff='.length) || 'HEAD'
        return { handled: true }
    }
    if (a === '--compare' || a.startsWith('--compare=')) {
        parseCompareOption(a, cursor, out)
        return { handled: true }
    }
    if (a === '--mutation' || a === '--mutate') {
        out.mutationTarget = consumeOptionalValue(cursor, 'HEAD')
        return { handled: true }
    }
    if (a.startsWith('--mutation=')) {
        out.mutationTarget = a.slice('--mutation='.length) || 'HEAD'
        return { handled: true }
    }
    if (a.startsWith('--mutate=')) {
        out.mutationTarget = a.slice('--mutate='.length) || 'HEAD'
        return { handled: true }
    }
    if (a === '--max-mutants' || a.startsWith('--max-mutants=')) {
        parseMaxMutantsOption(a, cursor, out)
        return { handled: true }
    }
    if (a === '--trace-path') {
        out.tracePath = [cursor.argv[++cursor.i] ?? '', cursor.argv[++cursor.i] ?? '']
        return { handled: true }
    }
    return { handled: false }
}

function parseCli(argv: string[], cmdName: string): { parsed?: ParsedCli, error?: string } {
    const out = defaultParsedCli()
    const cursor: ArgCursor = { argv, i: 0 }
    for (; cursor.i < argv.length; cursor.i++) {
        const a = argv[cursor.i]
        const boolKey = BOOLEAN_FLAGS[a]
        if (boolKey) {
            out[boolKey] = true
            continue
        }
        if (tryParseStringFlag(a, cursor, out)) continue
        const special = tryParseSpecialFlag(a, cursor, out)
        if (special.error) return { error: special.error }
        if (special.handled) continue
        if (a.startsWith('-')) {
            return { error: `Unknown option: ${a}. Run \`${cmdName} --help\` for usage.` }
        }
        if (!out.target) {
            out.target = a
            continue
        }
        return { error: `Unexpected extra target "${a}". Pass one directory or file path at a time.` }
    }
    return { parsed: out }
}

function printHelp(cmd: string, baselineRel: string) {
    console.log(`Usage: ${cmd} [dir|file|file:line|file::symbol] [options]

4-level progressive zoom (Function–State graph with content-hash AST cache, zero truncation):
  ${cmd}                        L0 satellite overview + budget-expanded tree + Delta (exit 1 until ALL 0)
  ${cmd} <dir>                  L1 directory/module zoom (exit 1 until dir clean)
  ${cmd} <file>                 L2 file/function–state scalpel + store X-ray (exit 1 until file clean)
  ${cmd} <file>:<line>          L3 symbol scalpel by enclosing line (callers, callees, writers/readers)
  ${cmd} <file>::<symbol>       L3 symbol scalpel by symbol/member name
  ${cmd} --guard <file>         Compact pre-edit contract & hazard brief for a file
  ${cmd} --distill <dir|file>   Extract implementation-free gene spec (contracts, side effects, pitfalls, seed tests)
  ${cmd} --compare <v1> [v2]    Generational promotion gate (git ref vs tree, or side-by-side <dirV1> <dirV2>; --run-tests)
  ${cmd} --mutation [base|file] Diff- or file-scoped incremental mutation testing (zero working-tree edits; --max-mutants N)
  ${cmd} --diff [base]          Diff anti-weakening audit vs git base (default: HEAD)
  ${cmd} --trace-path <A> <B>   Shortest import chain from file A to file B (runtime & type hops)
  ${cmd} --trace-dep <pkg>      List all import sites & symbol counts for an npm package
  ${cmd} --rule <name>          Horizontal rule slice (${RULE_FILTERS.join(', ')})
  ${cmd} --all                  Full flat untruncated report

Other options:
  --cwd <dir>                   Target repository root (default: process.cwd())
  --config, -c <path>           Path to archray.config.ts/.js/.json
  --preset <balanced|strict>    Rule preset override (default: balanced; strict enables all hardening checks)
  --strict                      Shorthand for --preset strict
  --verbose, -v                 Show full summary table & architecture contract
  --radar                       Show advisory Diagnostic Radar, React/Expanded complexity & Logic Clones
  --gates                       Show 6+3 Causal Gate Dashboard, firstFail, root clusters & R8 masked items
  --scars                       Show Entropy Scars inventory (as-any, ts/lint suppressions, unused @archray-ignore)
  --defects-only                Gate exit code on Core Defect Gates (1..6 + tests + unused ignores); 8.structure is warn
  --typed                       Enable optional TypeScript TypeChecker pass for type-level R8 escape taint
  --json                        Emit JSON
  --ratchet                     Check against ${baselineRel} (L0 CI non-regression gate)
  --auto-ratchet                Lower baseline monotonically on improvement (fail on regression)
  --update                      Write current measurements to ${baselineRel}
  --fast                        Skip Knip dead-code pass (graph-only, composable)
  --no-cache                    Bypass single-file AST parse cache in os.tmpdir()
  --version, -V                 Print archray version`)
}

function readPackageVersion(): string {
    try {
        const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'package.json')
        const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string }
        return raw.version ?? '0.0.0'
    }
    catch {
        return '0.0.0'
    }
}

export interface RunCliOptions {
    root?: string
    config?: ArchrayConfig | ResolvedArchrayConfig
}

const SKIP_DEAD_RULES = new Set<RuleFilter>([
    'diff',
    'shallow',
    'untested',
    'lowSignalTests',
    'reactArch',
    'apiHygiene',
    'testPortability',
    'killSignals',
    'cochange',
    'dupes',
    'react',
    'expanded',
])

function shouldSkipDeadPass(cli: ParsedCli, normalizedRule: RuleFilter | null): boolean {
    if (
        cli.fast
        || cli.guardFile !== undefined
        || cli.distillTarget !== undefined
        || cli.compareArgs !== undefined
        || cli.mutationTarget !== undefined
        || cli.diffBase !== undefined
        || cli.tracePath !== undefined
    ) {
        return true
    }
    return normalizedRule !== null && SKIP_DEAD_RULES.has(normalizedRule)
}

async function resolveCliConfig(
    cli: ParsedCli,
    opts: RunCliOptions,
    repoRoot: string,
): Promise<ResolvedArchrayConfig> {
    if (!opts.config) {
        return loadConfig(repoRoot, cli.configPath, cli.preset)
    }
    if (isResolvedConfig(opts.config)) {
        return cli.preset ? applyPreset(opts.config, cli.preset) : opts.config
    }
    return resolveConfig(repoRoot, cli.preset ? { ...opts.config, preset: cli.preset } : opts.config)
}

function runTraceDepMode(cli: ParsedCli, repoRoot: string, config: ResolvedArchrayConfig, started: number): number {
    const pkg = (cli.traceDep ?? '').trim()
    if (!pkg) {
        console.error('Missing package name for --trace-dep <pkg>.')
        return 2
    }
    const files = listProdFiles(repoRoot, config.roots, config.skipDirs)
    const sources = new Map<string, string>()
    for (const rel of files) {
        sources.set(rel, fs.readFileSync(path.join(repoRoot, rel), 'utf8'))
    }
    const res = traceDependencyUsage(sources, pkg)
    const elapsedMs = Date.now() - started
    if (cli.json) {
        console.log(JSON.stringify({ ok: true, elapsedMs, traceDep: res }, null, 2))
        return 0
    }
    printTraceDependencyReport(res, elapsedMs)
    return 0
}

function runGatesMode(cli: ParsedCli, report: ArchReport, elapsedMs: number, cmd: string): number {
    if (cli.json) {
        console.log(JSON.stringify({ ok: report.gates.ok, elapsedMs, gates: report.gates }, null, 2))
        return report.gates.ok ? 0 : 1
    }
    printGateReport(report.gates, elapsedMs, cmd)
    return report.gates.ok ? 0 : 1
}

function runScarsMode(cli: ParsedCli, report: ArchReport, elapsedMs: number): number {
    const hasUnused = report.scars.summary.unusedIgnores > 0
    if (cli.json) {
        console.log(JSON.stringify({ ok: !hasUnused, elapsedMs, scars: report.scars }, null, 2))
        return hasUnused ? 1 : 0
    }
    printScarsReport(report.scars)
    return hasUnused ? 1 : 0
}

function runTracePathMode(cli: ParsedCli, report: ArchReport, elapsedMs: number): number {
    const from = normalizeScopePath(cli.tracePath![0])
    const to = normalizeScopePath(cli.tracePath![1])
    const fileSet = new Set(report.graph.files)
    if (!fileSet.has(from) || !fileSet.has(to)) {
        console.error(`Unknown file(s) for --trace-path: from="${from}" (${fileSet.has(from) ? 'ok' : 'missing'}), to="${to}" (${fileSet.has(to) ? 'ok' : 'missing'}).`)
        return 2
    }
    const res = traceImportPath(report.graph, from, to)
    if (cli.json) {
        console.log(JSON.stringify({ ok: true, elapsedMs, tracePath: res }, null, 2))
        return 0
    }
    printTracePathReport(res, elapsedMs)
    return 0
}

function runGuardMode(cli: ParsedCli, report: ArchReport, config: ResolvedArchrayConfig, elapsedMs: number): number {
    const target = resolveTarget(report, cli.guardFile!)
    if (!target || target.kind !== 'file') {
        console.error(`No analyzed file matches --guard "${cli.guardFile}".`)
        console.error(`Valid roots: ${config.roots.join(', ')}`)
        return 2
    }
    const guard = buildFileGuard(report, target.path)
    if (cli.json) {
        console.log(JSON.stringify({ ok: true, elapsedMs, guard }, null, 2))
        return 0
    }
    printFileGuardReport(guard, elapsedMs)
    return 0
}

function runDistillMode(cli: ParsedCli, report: ArchReport, repoRoot: string, config: ResolvedArchrayConfig, started: number): number {
    const target = resolveTarget(report, cli.distillTarget!)
    if (!target || target.kind === 'symbol') {
        console.error(`No analyzed directory or file matches --distill "${cli.distillTarget}".`)
        console.error(`Valid roots: ${config.roots.join(', ')}`)
        return 2
    }
    const pkg = distillModule(repoRoot, report, target, report.testPortability)
    const totalElapsed = Date.now() - started
    if (cli.json) {
        console.log(JSON.stringify({ ok: true, elapsedMs: totalElapsed, distill: pkg }, null, 2))
        return 0
    }
    printDistillReport(pkg, totalElapsed)
    return 0
}

function runCompareMode(cli: ParsedCli, report: ArchReport, repoRoot: string, cmd: string, started: number): number {
    const [arg1, arg2] = cli.compareArgs!
    if (!arg1) {
        console.error(`Usage: ${cmd} --compare <gitRef> [scope]  OR  --compare <dirV1> <dirV2>`)
        return 2
    }
    const t1 = resolveTarget(report, arg1)
    const t2 = arg2 ? resolveTarget(report, arg2) : null
    let cmp
    if (t1 && t1.kind !== 'symbol' && t2 && t2.kind !== 'symbol') {
        cmp = compareSideBySideGenerations(repoRoot, report, t1.path, t2.path, report.testPortability, {
            runTests: cli.runTests,
        })
    }
    else if (isValidGitRef(repoRoot, arg1)) {
        cmp = compareGitRefGeneration(repoRoot, arg1, report, report.testPortability, {
            scope: arg2,
            useCache: !cli.noCache,
            runTests: cli.runTests,
        })
    }
    else {
        console.error(`--compare target "${arg1}" is neither a valid git ref nor a pair of analyzed paths.`)
        return 2
    }
    const totalElapsed = Date.now() - started
    if (cli.json) {
        console.log(JSON.stringify({ ok: cmp.verdict === 'PROMOTE', elapsedMs: totalElapsed, comparison: cmp }, null, 2))
        return cmp.verdict === 'PROMOTE' ? 0 : 1
    }
    printGenerationCompareReport(cmp, totalElapsed)
    return cmp.verdict === 'PROMOTE' ? 0 : 1
}

async function runMutationMode(cli: ParsedCli, report: ArchReport, repoRoot: string, started: number): Promise<number> {
    const rawTarget = cli.mutationTarget!
    const rangeMatch = rawTarget.match(/^(.+):(\d+)(?:-(\d+))?$/)
    const pathCandidate = rangeMatch ? rangeMatch[1] : rawTarget
    const resolved = resolveTarget(report, pathCandidate)
    let targetSpec: Parameters<typeof runMutationTesting>[2]
    if (resolved && resolved.kind === 'file') {
        const lineRange = rangeMatch
            ? {
                start: Number.parseInt(rangeMatch[2], 10),
                end: Number.parseInt(rangeMatch[3] ?? rangeMatch[2], 10),
            }
            : undefined
        targetSpec = { mode: 'file', file: resolved.path, lineRange }
    }
    else if (isValidGitRef(repoRoot, rawTarget)) {
        targetSpec = { mode: 'diff', base: rawTarget }
    }
    else {
        console.error(`--mutation target "${rawTarget}" is neither an analyzed file (optional :start-end) nor a valid git ref.`)
        return 2
    }
    const mut = await runMutationTesting(repoRoot, report, targetSpec, {
        maxMutants: cli.maxMutants,
    })
    const totalElapsed = Date.now() - started
    const hasFailures = mut.survived > 0 || mut.noTests > 0 || mut.baselineFailedFiles.length > 0
    if (cli.json) {
        console.log(JSON.stringify({ ok: !hasFailures, elapsedMs: totalElapsed, mutation: mut }, null, 2))
        return hasFailures ? 1 : 0
    }
    printMutationReport(mut, totalElapsed)
    return hasFailures ? 1 : 0
}

function runDiffMode(cli: ParsedCli, report: ArchReport, repoRoot: string, elapsedMs: number): number {
    const base = cli.diffBase ?? 'HEAD'
    const audit = runDiffAudit(repoRoot, report, base)
    const hasFindings = diffAuditHasFindings(audit)
    if (cli.json) {
        console.log(JSON.stringify({ ok: !hasFindings, elapsedMs, diffAudit: audit }, null, 2))
        return hasFindings ? 1 : 0
    }
    printDiffAuditReport(audit, elapsedMs)
    return hasFindings ? 1 : 0
}

async function dispatchStandaloneMode(
    cli: ParsedCli,
    report: ArchReport,
    ctx: { repoRoot: string, config: ResolvedArchrayConfig, cmd: string, elapsedMs: number, started: number, normalizedRule: RuleFilter | null },
): Promise<number | null> {
    if (cli.gates) return runGatesMode(cli, report, ctx.elapsedMs, ctx.cmd)
    if (cli.scars) return runScarsMode(cli, report, ctx.elapsedMs)
    if (cli.tracePath !== undefined) return runTracePathMode(cli, report, ctx.elapsedMs)
    if (cli.guardFile !== undefined) return runGuardMode(cli, report, ctx.config, ctx.elapsedMs)
    if (cli.distillTarget !== undefined) return runDistillMode(cli, report, ctx.repoRoot, ctx.config, ctx.started)
    if (cli.compareArgs !== undefined) return runCompareMode(cli, report, ctx.repoRoot, ctx.cmd, ctx.started)
    if (cli.mutationTarget !== undefined) return runMutationMode(cli, report, ctx.repoRoot, ctx.started)
    if (cli.diffBase !== undefined || ctx.normalizedRule === 'diff') return runDiffMode(cli, report, ctx.repoRoot, ctx.elapsedMs)
    return null
}

function runRatchetMode(
    cli: ParsedCli,
    report: ArchReport,
    repoRoot: string,
    baselineFile: string,
    cmd: string,
    elapsedMs: number,
): number {
    if (!fs.existsSync(baselineFile)) {
        console.error(`Missing baseline ${path.relative(repoRoot, baselineFile)}. Run \`${cmd} --update\` to initialize.`)
        return 1
    }
    const baseline = readBaseline(baselineFile)
    const { regressions, improvements } = compareBaselines(baseline, report.baseline)

    if (regressions.length > 0) {
        printSummaryTable(report, elapsedMs)
        console.error(`\nFAIL (--ratchet): ${regressions.length} architecture regression(s):`)
        for (const r of regressions) console.error(`  - ${r}`)
        return 1
    }

    if (improvements.length > 0) {
        if (cli.autoRatchet) {
            writeFileAtomicSync(baselineFile, `${JSON.stringify(report.baseline, null, 4)}\n`)
            printSummaryTable(report, elapsedMs)
            console.log(`PASS (--auto-ratchet): locked ${improvements.length} improvement(s) into baseline:`)
            for (const imp of improvements) console.log(`  - ${imp}`)
            return 0
        }
        printSummaryTable(report, elapsedMs)
        console.error(`\nArchitecture improved (${improvements.length} item(s)); lock the lower baseline with \`${cmd} --update\`:`)
        for (const imp of improvements) console.error(`  - ${imp}`)
        return 1
    }

    console.log(`arch PASS (--ratchet, ${report.fileCount} files, ${report.symbolCount} symbols, ${elapsedMs}ms)`)
    return 0
}

function runDrilldownMode(
    cli: ParsedCli,
    report: ArchReport,
    config: ResolvedArchrayConfig,
    elapsedMs: number,
    delta: DeltaReceipt | null,
): number {
    const target = resolveTarget(report, cli.target!)
    if (!target) {
        console.error(`No analyzed file, directory, or symbol matches "${cli.target}".`)
        console.error(`Valid roots: ${config.roots.join(', ')}`)
        return 2
    }
    if (target.kind === 'symbol') {
        const info = inspectSymbol(report, target)
        if (!info) {
            console.error(`No symbol found in "${target.file}" matching "${cli.target}".`)
            return 2
        }
        const hasIssues = symbolHasIssues(info)
        if (cli.json) {
            console.log(JSON.stringify({ ok: !hasIssues, elapsedMs, delta, symbol: info }, null, 2))
            return hasIssues ? 1 : 0
        }
        printSymbolReport(info, elapsedMs, delta, config)
        return hasIssues ? 1 : 0
    }
    const view = scopeReport(report, target)
    if (cli.json) {
        const { scope: _scope, ...rest } = view
        console.log(JSON.stringify({
            ok: !view.hasIssues,
            elapsedMs,
            delta,
            scope: { kind: target.kind, path: target.path, fileCount: target.files.size },
            dirTree: target.kind === 'dir' ? buildDirTree(report, target.path, 2) : undefined,
            ...rest,
        }, null, 2))
        return view.hasIssues ? 1 : 0
    }
    if (target.kind === 'file') {
        printFileReport(report, target, elapsedMs, delta)
    }
    else {
        printDirReport(report, target, elapsedMs, delta)
    }
    return view.hasIssues ? 1 : 0
}

function runJsonMode(
    report: ArchReport,
    config: ResolvedArchrayConfig,
    elapsedMs: number,
    delta: DeltaReceipt | null,
    clean: boolean,
): number {
    console.log(JSON.stringify({
        ok: clean,
        preset: config.preset,
        elapsedMs,
        delta,
        fileCount: report.fileCount,
        edgeCount: report.edgeCount,
        symbolCount: report.symbolCount,
        symbolEdgeCount: report.symbolEdgeCount,
        summary: report.summary,
        dirTree: buildDirTree(report, '', 2),
        rootCauseHubs: computeRootCauseHubs(report),
        violations: report.violations,
        staticFileCycles: report.staticFileCycles,
        dynamicFileCycles: report.dynamicFileCycles,
        crossFileSymbolCycles: report.crossFileSymbolCycles,
        internalSymbolCycles: report.internalSymbolCycles,
        moduleCycles: report.moduleCycles,
        multiWriters: report.multiWriters,
        splitContainers: report.splitContainers,
        splitExports: report.splitExports,
        hotFunctions: report.hotFunctions,
        reactHotComponents: report.reactHotComponents,
        expandedHotFunctions: report.expandedHotFunctions,
        fanOut: report.fanOut,
        dupes: report.dupes,
        shallowDirs: report.shallowDirs,
        untestedHotspots: report.untestedHotspots,
        lowSignalTests: report.lowSignalTests,
        reactHealth: report.reactHealth,
        reactGraph: report.reactGraph,
        frontend: report.frontend,
        stateIr: report.stateIr,
        bootLeak: report.bootLeak,
        reactiveStorm: report.reactiveStorm,
        contracts: report.contracts,
        lifecycleLeak: report.lifecycleLeak,
        platformHygiene: report.platformHygiene,
        asyncRace: report.asyncRace,
        keepAliveLeak: report.keepAliveLeak,
        ioResilience: report.ioResilience,
        testHygiene: report.testHygiene,
        poiSemantic: report.poiSemantic,
        scars: report.scars,
        gates: report.gates,
        apiHygiene: report.apiHygiene,
        testPortability: report.testPortability,
        killSignals: report.killSignals,
        git: {
            available: report.git.available,
            headSha: report.git.headSha,
            commitsAnalyzed: report.git.commitsAnalyzed,
            commitsSkipped: report.git.commitsSkipped,
            topHotspots: report.git.topHotspots.slice(0, 30),
            hiddenCoChanges: report.git.hiddenCoChanges,
        },
        dead: report.dead,
        cohesion: report.cohesion,
    }, null, 2))
    return clean ? 0 : 1
}

function runOverviewMode(
    cli: ParsedCli,
    report: ArchReport,
    cmd: string,
    elapsedMs: number,
    delta: DeltaReceipt | null,
    clean: boolean,
): number {
    if (!clean) {
        if (cli.all) {
            printFullReport(report, elapsedMs, delta)
        }
        else {
            printOverviewReport(report, elapsedMs, delta, { verbose: cli.verbose, radar: cli.radar })
        }
        console.error(`\nFAIL: architecture/dead-code debt remains. Zoom in with \`${cmd} <dir|file|file:line|file::sym>\` and redesign globally until 0.`)
        return 1
    }

    if (!cli.verbose && !cli.radar) {
        printPassReceipt(report, elapsedMs, delta)
        return 0
    }

    printSummaryTable(report, elapsedMs)
    if (cli.radar) printAdvisoryRadar(report)
    console.log('PASS: zero architecture & defect violations.')
    return 0
}

export async function runCli(argv: string[], opts: RunCliOptions = {}): Promise<number> {
    const preCmd = opts.config && 'commandName' in opts.config && opts.config.commandName
        ? opts.config.commandName
        : 'archray'
    const { parsed: cli, error } = parseCli(argv, preCmd)
    if (error || !cli) {
        console.error(error ?? 'Failed to parse CLI arguments.')
        return 2
    }
    if (cli.version) {
        console.log(readPackageVersion())
        return 0
    }

    const repoRoot = path.resolve(cli.cwd ? cli.cwd : (opts.root ?? process.cwd()))
    const config = await resolveCliConfig(cli, opts, repoRoot)
    const cmd = config.commandName
    const baselineFile = path.resolve(repoRoot, config.baselineFile)

    if (cli.help) {
        printHelp(cmd, path.relative(repoRoot, baselineFile))
        return 0
    }

    const started = Date.now()
    const normalizedRule = cli.rule !== undefined ? normalizeRuleArg(cli.rule) : null
    if (cli.rule !== undefined && !normalizedRule) {
        console.error(`Unknown rule "${cli.rule}". Valid rules: ${RULE_FILTERS.join(', ')}`)
        return 2
    }

    if (cli.traceDep !== undefined) {
        return runTraceDepMode(cli, repoRoot, config, started)
    }

    const skipDeadForMode = shouldSkipDeadPass(cli, normalizedRule)
    const report = analyzeRepo(repoRoot, {
        includeDead: !skipDeadForMode,
        useCache: !cli.noCache,
        typed: cli.typed,
        config,
    })
    if (cli.defectsOnly) {
        report.gates = evaluateGates(report, { defectsOnly: true })
    }
    const elapsedMs = Date.now() - started
    const clean = cli.defectsOnly ? report.gates.ok : isStrictZero(report.summary)

    const standaloneCode = await dispatchStandaloneMode(cli, report, {
        repoRoot,
        config,
        cmd,
        elapsedMs,
        started,
        normalizedRule,
    })
    if (standaloneCode !== null) return standaloneCode

    const prevSnap = readLastSnapshot(repoRoot)
    const delta = computeDelta(prevSnap, report.baseline, skipDeadForMode)
    const isGlobalView = !cli.target && cli.rule === undefined
    if (!cli.ratchet && !cli.autoRatchet && !cli.update && shouldUpdateSnapshot(prevSnap, delta, { isGlobalView, fast: skipDeadForMode })) {
        writeLastSnapshot(repoRoot, report.baseline, skipDeadForMode, prevSnap)
    }

    if (cli.update) {
        fs.mkdirSync(path.dirname(baselineFile), { recursive: true })
        writeFileAtomicSync(baselineFile, `${JSON.stringify(report.baseline, null, 4)}\n`)
        printSummaryTable(report, elapsedMs)
        console.log(`Baseline written to ${path.relative(repoRoot, baselineFile)}`)
        return 0
    }

    if (cli.ratchet || cli.autoRatchet) {
        return runRatchetMode(cli, report, repoRoot, baselineFile, cmd, elapsedMs)
    }
    if (normalizedRule) {
        return printRuleReport(report, normalizedRule, elapsedMs) ? 1 : 0
    }
    if (cli.target) {
        return runDrilldownMode(cli, report, config, elapsedMs, delta)
    }
    if (cli.json) {
        return runJsonMode(report, config, elapsedMs, delta, clean)
    }
    return runOverviewMode(cli, report, cmd, elapsedMs, delta, clean)
}
