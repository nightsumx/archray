// Diff-scoped & file-scoped incremental mutation testing (`bun run arch --mutation [base|file[:start-end]]`).
//
// Zero-pollution architecture:
//   - Never modifies any file inside the repository working tree.
//   - Injects a single byte-span mutant per worker via a temporary Vite/Vitest `load(id)` pre-plugin
//     in `os.tmpdir()` that wraps the project's existing `vite.config.ts` / `vitest.config.ts`.
//   - Uses `arch`'s `testImpact` dependency graph to run ONLY the test files reaching each mutated source file
//     with `--bail=1`, saturating CPU cores in parallel after a single baseline green check.
//
// High-signal mutation operators (skips type annotations, imports, and console/logger calls):
//   - boundary   `<` <-> `<=`, `>` <-> `>=`
//   - equality   `===` <-> `!==`, `==` <-> `!=`
//   - logical    `&&` <-> `||`
//   - branch     `if (cond)` -> `if (true)` / `if (false)`, ternary `c ? a : b` -> `!(c) ? a : b`
//   - boolean    `!expr` -> `expr` (skips `!!`), `return true` <-> `return false`
//   - arithmetic `+` <-> `-` (numeric only, skips string concat), `*` <-> `/`
import { execFileSync, spawn } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import ts from 'typescript'
import type { ArchReport } from './rules'
import { writeFileAtomicSync } from './atomicWrite'
import { parseUnifiedDiff } from './diffAudit'

export type MutantOperator =
    | 'boundary'
    | 'equality'
    | 'logical'
    | 'branch'
    | 'boolean'
    | 'arithmetic'

export interface MutantSite {
    id: string
    file: string
    line: number
    col: number
    operator: MutantOperator
    start: number
    end: number
    original: string
    replacement: string
    snippet: string
}

export type MutantStatus = 'killed' | 'survived' | 'timeout' | 'no-tests'

export interface MutantResult {
    mutant: MutantSite
    status: MutantStatus
    elapsedMs: number
    testFiles: string[]
    killedBy?: string
}

export interface FileMutationSummary {
    file: string
    testFiles: string[]
    baselinePassed: boolean
    baselineMs: number
    baselineError?: string
    totalMutants: number
    killed: number
    timeout: number
    survived: number
    noTests: number
    score: number | null
}

export interface MutationReport {
    target: string
    mode: 'diff' | 'file'
    totalCandidates: number
    mutantsRun: number
    sampled: boolean
    killed: number
    timeout: number
    survived: number
    noTests: number
    baselineFailedFiles: string[]
    score: number | null
    files: FileMutationSummary[]
    survivors: MutantResult[]
    results: MutantResult[]
}

export interface MutationOptions {
    maxMutants?: number
    concurrency?: number
    lineRange?: { start: number, end: number }
    includeTransitiveTests?: boolean
}

const DEFAULT_MAX_MUTANTS = 40

const BOUNDARY_FLIP: Partial<Record<ts.SyntaxKind, string>> = {
    [ts.SyntaxKind.LessThanToken]: '<=',
    [ts.SyntaxKind.LessThanEqualsToken]: '<',
    [ts.SyntaxKind.GreaterThanToken]: '>=',
    [ts.SyntaxKind.GreaterThanEqualsToken]: '>',
}

const EQUALITY_FLIP: Partial<Record<ts.SyntaxKind, string>> = {
    [ts.SyntaxKind.EqualsEqualsEqualsToken]: '!==',
    [ts.SyntaxKind.ExclamationEqualsEqualsToken]: '===',
    [ts.SyntaxKind.EqualsEqualsToken]: '!=',
    [ts.SyntaxKind.ExclamationEqualsToken]: '==',
}

const LOGICAL_FLIP: Partial<Record<ts.SyntaxKind, string>> = {
    [ts.SyntaxKind.AmpersandAmpersandToken]: '||',
    [ts.SyntaxKind.BarBarToken]: '&&',
}

const ARITH_FLIP: Partial<Record<ts.SyntaxKind, string>> = {
    [ts.SyntaxKind.PlusToken]: '-',
    [ts.SyntaxKind.MinusToken]: '+',
    [ts.SyntaxKind.AsteriskToken]: '/',
    [ts.SyntaxKind.SlashToken]: '*',
}

const LOGGING_CALLEES = new Set(['console', 'log', 'logger', 'debug', 'warn', 'error'])

function isInsideLoggingOrType(node: ts.Node): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isTypeNode(cur) || ts.isInterfaceDeclaration(cur) || ts.isTypeAliasDeclaration(cur)) {
            return true
        }
        if (ts.isImportDeclaration(cur) || ts.isExportDeclaration(cur)) {
            return true
        }
        if (ts.isCallExpression(cur)) {
            const expr = cur.expression
            if (ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression)) {
                if (LOGGING_CALLEES.has(expr.expression.text)) return true
            }
            else if (ts.isIdentifier(expr) && (expr.text === 'debug' || expr.text === 'log')) {
                return true
            }
        }
        if (ts.isThrowStatement(cur)) {
            return true
        }
        cur = cur.parent
    }
    return false
}

function isStringLikeExpr(node: ts.Expression): boolean {
    if (
        ts.isStringLiteral(node)
        || ts.isNoSubstitutionTemplateLiteral(node)
        || ts.isTemplateExpression(node)
    ) {
        return true
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        return isStringLikeExpr(node.left) || isStringLikeExpr(node.right)
    }
    return false
}

function isBooleanLiteral(node: ts.Expression): boolean {
    return node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword
}

function compactSnippet(text: string, maxLen: number = 96): string {
    const clean = text.replace(/\s+/g, ' ').trim()
    return clean.length <= maxLen ? clean : `${clean.slice(0, maxLen - 3)}...`
}

export function generateMutantsForSource(
    file: string,
    text: string,
    allowedLines?: ReadonlySet<number>,
): MutantSite[] {
    const scriptKind = file.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, scriptKind)
    const lines = text.split('\n')

    const mutants: MutantSite[] = []
    let seq = 0

    const inAllowedLines = (pos: number): { line: number, col: number } | null => {
        const lc = sf.getLineAndCharacterOfPosition(pos)
        const line = lc.line + 1
        if (allowedLines && !allowedLines.has(line)) return null
        return { line, col: lc.character + 1 }
    }

    const push = (
        operator: MutantOperator,
        start: number,
        end: number,
        replacement: string,
        contextLinePos: number = start,
    ) => {
        const loc = inAllowedLines(contextLinePos)
        if (!loc) return
        const original = text.slice(start, end)
        if (!original || original === replacement) return
        const lineText = lines[loc.line - 1] ?? original
        mutants.push({
            id: `M${++seq}`,
            file,
            line: loc.line,
            col: loc.col,
            operator,
            start,
            end,
            original,
            replacement,
            snippet: compactSnippet(lineText),
        })
    }

    const walk = (node: ts.Node) => {
        if (ts.isTypeNode(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)) {
            return
        }

        if (ts.isBinaryExpression(node) && !isInsideLoggingOrType(node)) {
            const opKind = node.operatorToken.kind
            const opStart = node.operatorToken.getStart(sf)
            const opEnd = node.operatorToken.getEnd()

            if (BOUNDARY_FLIP[opKind]) {
                push('boundary', opStart, opEnd, BOUNDARY_FLIP[opKind]!)
            }
            else if (EQUALITY_FLIP[opKind]) {
                push('equality', opStart, opEnd, EQUALITY_FLIP[opKind]!)
            }
            else if (LOGICAL_FLIP[opKind]) {
                push('logical', opStart, opEnd, LOGICAL_FLIP[opKind]!)
            }
            else if (ARITH_FLIP[opKind]) {
                // Skip string concatenation for `+`
                if (opKind !== ts.SyntaxKind.PlusToken || (!isStringLikeExpr(node.left) && !isStringLikeExpr(node.right))) {
                    push('arithmetic', opStart, opEnd, ARITH_FLIP[opKind]!)
                }
            }
        }
        else if (ts.isIfStatement(node) && !isInsideLoggingOrType(node)) {
            const cond = node.expression
            if (!isBooleanLiteral(cond)) {
                const start = cond.getStart(sf)
                const end = cond.getEnd()
                push('branch', start, end, 'true')
                push('branch', start, end, 'false')
            }
        }
        else if (ts.isConditionalExpression(node) && !isInsideLoggingOrType(node)) {
            const cond = node.condition
            if (!isBooleanLiteral(cond)) {
                const start = cond.getStart(sf)
                const end = cond.getEnd()
                push('branch', start, end, `!(${text.slice(start, end)})`)
            }
        }
        else if (
            ts.isPrefixUnaryExpression(node)
            && node.operator === ts.SyntaxKind.ExclamationToken
            && !isInsideLoggingOrType(node)
        ) {
            // Skip `!!expr` double negation (both outer and inner) to avoid equivalent boolean coercions
            const parentIsBang = ts.isPrefixUnaryExpression(node.parent)
                && node.parent.operator === ts.SyntaxKind.ExclamationToken
            const childIsBang = ts.isPrefixUnaryExpression(node.operand)
                && node.operand.operator === ts.SyntaxKind.ExclamationToken
            if (!parentIsBang && !childIsBang) {
                const start = node.getStart(sf)
                const end = node.getEnd()
                const operandText = text.slice(node.operand.getStart(sf), node.operand.getEnd())
                push('boolean', start, end, `(${operandText})`)
            }
        }
        else if (ts.isReturnStatement(node) && node.expression && isBooleanLiteral(node.expression) && !isInsideLoggingOrType(node)) {
            const start = node.expression.getStart(sf)
            const end = node.expression.getEnd()
            const flipped = node.expression.kind === ts.SyntaxKind.TrueKeyword ? 'false' : 'true'
            push('boolean', start, end, flipped)
        }

        ts.forEachChild(node, walk)
    }
    walk(sf)

    return mutants
}

export function applyMutantToSource(text: string, mutant: Pick<MutantSite, 'start' | 'end' | 'replacement'>): string {
    return text.slice(0, mutant.start) + mutant.replacement + text.slice(mutant.end)
}

const OPERATOR_PRIORITY: Record<MutantOperator, number> = {
    equality: 0,
    branch: 1,
    boundary: 2,
    logical: 3,
    boolean: 4,
    arithmetic: 5,
}

export function selectMutantsWithBudget(mutants: readonly MutantSite[], maxMutants: number): MutantSite[] {
    if (mutants.length <= maxMutants) return [...mutants]
    // Stratify by (operator priority, file round-robin) so large diffs cover every touched file & high-signal op
    const byFile = new Map<string, MutantSite[]>()
    for (const m of mutants) {
        let list = byFile.get(m.file)
        if (!list) {
            list = []
            byFile.set(m.file, list)
        }
        list.push(m)
    }
    for (const list of byFile.values()) {
        list.sort((a, b) => OPERATOR_PRIORITY[a.operator] - OPERATOR_PRIORITY[b.operator] || a.line - b.line)
    }

    const picked: MutantSite[] = []
    const files = [...byFile.keys()].sort()
    let round = 0
    while (picked.length < maxMutants) {
        let added = false
        for (const f of files) {
            const list = byFile.get(f)!
            if (round < list.length) {
                picked.push(list[round])
                added = true
                if (picked.length >= maxMutants) break
            }
        }
        if (!added) break
        round++
    }
    return picked
}

function findProjectViteConfig(root: string): string | null {
    for (const name of ['vitest.config.ts', 'vitest.config.mts', 'vitest.config.mjs', 'vite.config.ts', 'vite.config.mts', 'vite.config.mjs']) {
        const full = path.join(root, name)
        if (fs.existsSync(full)) return full
    }
    return null
}

function writeTempMutationHarness(
    root: string,
    mutantsByFile: ReadonlyMap<string, { original: string, mutants: readonly MutantSite[] }>,
): { dir: string, configPath: string } {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-mut-'))
    const specPath = path.join(dir, 'spec.json')
    const configPath = path.join(dir, 'vitest.config.mts')

    const spec: Record<string, { original: string, mutants: Record<string, { start: number, end: number, replacement: string }> }> = {}
    for (const [rel, data] of mutantsByFile) {
        const abs = path.resolve(root, rel)
        const mutMap: Record<string, { start: number, end: number, replacement: string }> = {}
        for (const m of data.mutants) {
            mutMap[m.id] = { start: m.start, end: m.end, replacement: m.replacement }
        }
        const record = { original: data.original, mutants: mutMap }
        spec[abs] = record
        try {
            const real = fs.realpathSync(abs)
            if (real !== abs) spec[real] = record
        }
        catch { /* ignore */ }
    }
    writeFileAtomicSync(specPath, JSON.stringify(spec))

    const baseConfig = findProjectViteConfig(root)
    const pluginCode = [
        `const mutantPlugin = {`,
        `    name: 'arch-mutation-injector',`,
        `    enforce: 'pre',`,
        `    load(id) {`,
        `        const clean = id.split('?')[0]`,
        `        const entry = spec[clean]`,
        `        if (!entry) return null`,
        `        const mid = process.env.ARCH_MUTANT_ID`,
        `        if (!mid || !entry.mutants[mid]) return null`,
        `        const m = entry.mutants[mid]`,
        `        return entry.original.slice(0, m.start) + m.replacement + entry.original.slice(m.end)`,
        `    },`,
        `}`,
    ].join('\n')

    const configSource = baseConfig
        ? [
            `import { readFileSync } from 'node:fs'`,
            `import baseExport from ${JSON.stringify(baseConfig)}`,
            `const spec = JSON.parse(readFileSync(${JSON.stringify(specPath)}, 'utf8'))`,
            pluginCode,
            `export default async function(env) {`,
            `    const resolved = typeof baseExport === 'function' ? await baseExport(env) : (baseExport ?? {})`,
            `    const existing = Array.isArray(resolved.plugins) ? resolved.plugins : []`,
            `    return { ...resolved, plugins: [mutantPlugin, ...existing] }`,
            `}`,
        ].join('\n')
        : [
            `import { readFileSync } from 'node:fs'`,
            `const spec = JSON.parse(readFileSync(${JSON.stringify(specPath)}, 'utf8'))`,
            pluginCode,
            `export default { plugins: [mutantPlugin] }`,
        ].join('\n')

    fs.writeFileSync(configPath, configSource)
    return { dir, configPath }
}

interface VitestRunOutcome {
    exitCode: number
    timedOut: boolean
    elapsedMs: number
    output: string
}

function runVitestProcess(
    root: string,
    configPath: string,
    testFiles: readonly string[],
    mutantId: string | null,
    timeoutMs: number,
): Promise<VitestRunOutcome> {
    return new Promise((resolve) => {
        const started = Date.now()
        const env: NodeJS.ProcessEnv = { ...process.env, VITEST: '1' }
        if (mutantId) env.ARCH_MUTANT_ID = mutantId
        else delete env.ARCH_MUTANT_ID

        const vitestBin = path.join(root, 'node_modules', '.bin', 'vitest')
        const cmd = fs.existsSync(vitestBin) ? vitestBin : 'bunx'
        const args = fs.existsSync(vitestBin)
            ? ['run', '--config', configPath, '--bail=1', '--reporter=dot', '--no-file-parallelism', ...testFiles]
            : ['vitest', 'run', '--config', configPath, '--bail=1', '--reporter=dot', '--no-file-parallelism', ...testFiles]

        const child = spawn(cmd, args, {
            cwd: root,
            env,
            stdio: ['ignore', 'pipe', 'pipe'],
        })

        let output = ''
        let timedOut = false
        let settled = false

        const timer = setTimeout(() => {
            timedOut = true
            try { child.kill('SIGKILL') }
            catch { /* already exited */ }
        }, timeoutMs)

        child.stdout.setEncoding('utf8')
        child.stderr.setEncoding('utf8')
        const append = (chunk: string) => {
            if (output.length < 16384) output += chunk
        }
        child.stdout.on('data', append)
        child.stderr.on('data', append)

        const finish = (code: number) => {
            if (settled) return
            settled = true
            clearTimeout(timer)
            resolve({
                exitCode: code,
                timedOut,
                elapsedMs: Date.now() - started,
                output,
            })
        }

        child.on('error', () => finish(1))
        child.on('close', code => finish(code ?? 1))
    })
}

async function runPool<T, R>(
    items: readonly T[],
    concurrency: number,
    worker: (item: T) => Promise<R>,
): Promise<R[]> {
    const results = new Array<R>(items.length)
    let cursor = 0
    const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
        while (cursor < items.length) {
            const idx = cursor++
            results[idx] = await worker(items[idx])
        }
    })
    await Promise.all(runners)
    return results
}

function extractFirstFailureLine(output: string): string | undefined {
    for (const raw of output.split('\n')) {
        const line = raw.trim()
        if (line.startsWith('FAIL ') || line.startsWith('× ') || line.startsWith('AssertionError:') || line.startsWith('Error:')) {
            return compactSnippet(line, 100)
        }
    }
    return undefined
}

function collectDiffChangedProdLines(root: string, base: string, prodFileSet: ReadonlySet<string>): Map<string, Set<number>> {
    const out = new Map<string, Set<number>>()
    let raw = ''
    try {
        raw = execFileSync('git', ['diff', '--unified=0', '--no-color', base], {
            cwd: root,
            encoding: 'utf8',
            maxBuffer: 32 * 1024 * 1024,
            stdio: ['ignore', 'pipe', 'ignore'],
        })
    }
    catch {
        return out
    }
    const parsed = parseUnifiedDiff(raw)
    for (const f of parsed) {
        if (f.status === 'deleted' || !prodFileSet.has(f.file)) continue
        const set = new Set<number>()
        for (const line of f.addedLines) set.add(line.line)
        if (set.size > 0) out.set(f.file, set)
    }
    return out
}

function selectTestsForMutatedFile(
    file: string,
    report: ArchReport,
    includeTransitive: boolean,
): string[] {
    const impact = report.testImpact.get(file)
    if (!impact) return []
    // Prefer fast non-e2e unit tests for mutation speed
    const isUnit = (t: string) => !t.includes('.e2e.') && !t.includes('-e2e.')
    const directUnit = impact.direct.filter(isUnit)
    if (directUnit.length > 0) return directUnit.slice(0, 6)
    if (impact.direct.length > 0) return impact.direct.slice(0, 4)
    if (includeTransitive) {
        const transUnit = impact.transitive.filter(isUnit)
        if (transUnit.length > 0) return transUnit.slice(0, 4)
    }
    return []
}

type MutationTargetSpec =
    | { mode: 'diff', base: string }
    | { mode: 'file', file: string, lineRange?: { start: number, end: number } }

function resolveTargetLinesByFile(
    root: string,
    targetSpec: MutationTargetSpec,
    prodFileSet: ReadonlySet<string>,
): Map<string, Set<number> | undefined> {
    const targetLinesByFile = new Map<string, Set<number> | undefined>()
    if (targetSpec.mode === 'file') {
        if (targetSpec.lineRange) {
            const set = new Set<number>()
            for (let l = targetSpec.lineRange.start; l <= targetSpec.lineRange.end; l++) set.add(l)
            targetLinesByFile.set(targetSpec.file, set)
        }
        else {
            targetLinesByFile.set(targetSpec.file, undefined)
        }
        return targetLinesByFile
    }

    const changed = collectDiffChangedProdLines(root, targetSpec.base, prodFileSet)
    for (const [f, set] of changed) targetLinesByFile.set(f, set)
    return targetLinesByFile
}

function collectMutantCandidates(
    root: string,
    targetLinesByFile: ReadonlyMap<string, Set<number> | undefined>,
): { rawSources: Map<string, string>, allCandidates: MutantSite[] } {
    const rawSources = new Map<string, string>()
    const allCandidates: MutantSite[] = []
    let globalSeq = 0

    for (const [rel, allowedLines] of targetLinesByFile) {
        let text: string
        try {
            text = fs.readFileSync(path.join(root, rel), 'utf8')
        }
        catch {
            continue
        }
        rawSources.set(rel, text)
        const fileMutants = generateMutantsForSource(rel, text, allowedLines)
        for (const m of fileMutants) {
            allCandidates.push({ ...m, id: `M${++globalSeq}` })
        }
    }

    return { rawSources, allCandidates }
}

function groupMutantsByFile(
    selected: readonly MutantSite[],
    rawSources: ReadonlyMap<string, string>,
): Map<string, { original: string, mutants: MutantSite[] }> {
    const mutantsByFile = new Map<string, { original: string, mutants: MutantSite[] }>()
    for (const m of selected) {
        let entry = mutantsByFile.get(m.file)
        if (!entry) {
            entry = { original: rawSources.get(m.file)!, mutants: [] }
            mutantsByFile.set(m.file, entry)
        }
        entry.mutants.push(m)
    }
    return mutantsByFile
}

async function evaluateFileMutants(
    root: string,
    harnessConfigPath: string,
    rel: string,
    mutants: readonly MutantSite[],
    report: ArchReport,
    includeTransitive: boolean,
    concurrency: number,
): Promise<{ summary: FileMutationSummary, results: MutantResult[], baselineFailed: boolean }> {
    const testFiles = selectTestsForMutatedFile(rel, report, includeTransitive)
    if (testFiles.length === 0) {
        const results: MutantResult[] = mutants.map(m => ({ mutant: m, status: 'no-tests', elapsedMs: 0, testFiles: [] }))
        return {
            results,
            baselineFailed: false,
            summary: {
                file: rel,
                testFiles: [],
                baselinePassed: true,
                baselineMs: 0,
                totalMutants: mutants.length,
                killed: 0,
                timeout: 0,
                survived: 0,
                noTests: mutants.length,
                score: 0,
            },
        }
    }

    // 1. Run baseline once (no mutant active) to confirm tests are green and calibrate timeout
    const baseOutcome = await runVitestProcess(root, harnessConfigPath, testFiles, null, 30000)
    if (baseOutcome.exitCode !== 0) {
        return {
            results: [],
            baselineFailed: true,
            summary: {
                file: rel,
                testFiles,
                baselinePassed: false,
                baselineMs: baseOutcome.elapsedMs,
                baselineError: extractFirstFailureLine(baseOutcome.output) ?? `exit ${baseOutcome.exitCode}`,
                totalMutants: mutants.length,
                killed: 0,
                timeout: 0,
                survived: 0,
                noTests: 0,
                score: null,
            },
        }
    }

    const mutantTimeoutMs = Math.max(8000, Math.min(30000, baseOutcome.elapsedMs * 4))
    const results = await runPool(mutants, concurrency, async (m): Promise<MutantResult> => {
        const res = await runVitestProcess(root, harnessConfigPath, testFiles, m.id, mutantTimeoutMs)
        if (res.timedOut) {
            return { mutant: m, status: 'timeout', elapsedMs: res.elapsedMs, testFiles, killedBy: 'timeout' }
        }
        if (res.exitCode !== 0) {
            return {
                mutant: m,
                status: 'killed',
                elapsedMs: res.elapsedMs,
                testFiles,
                killedBy: extractFirstFailureLine(res.output),
            }
        }
        return { mutant: m, status: 'survived', elapsedMs: res.elapsedMs, testFiles }
    })

    let killed = 0
    let timeout = 0
    let survived = 0
    for (const r of results) {
        if (r.status === 'killed') killed++
        else if (r.status === 'timeout') timeout++
        else if (r.status === 'survived') survived++
    }
    const denom = killed + timeout + survived
    return {
        results,
        baselineFailed: false,
        summary: {
            file: rel,
            testFiles,
            baselinePassed: true,
            baselineMs: baseOutcome.elapsedMs,
            totalMutants: mutants.length,
            killed,
            timeout,
            survived,
            noTests: 0,
            score: denom > 0 ? Math.round(((killed + timeout) / denom) * 1000) / 10 : null,
        },
    }
}

function buildMutationReport(
    targetLabel: string,
    mode: MutationTargetSpec['mode'],
    totalCandidates: number,
    sampled: boolean,
    fileSummaries: FileMutationSummary[],
    allResults: MutantResult[],
    baselineFailedFiles: string[],
): MutationReport {
    let killed = 0
    let timeout = 0
    let survived = 0
    let noTests = 0
    for (const r of allResults) {
        if (r.status === 'killed') killed++
        else if (r.status === 'timeout') timeout++
        else if (r.status === 'survived') survived++
        else noTests++
    }
    const totalScored = killed + timeout + survived + noTests
    const score = totalScored > 0 ? Math.round(((killed + timeout) / totalScored) * 1000) / 10 : null
    const survivors = allResults
        .filter(r => r.status === 'survived' || r.status === 'no-tests')
        .sort((a, b) => a.mutant.file.localeCompare(b.mutant.file) || a.mutant.line - b.mutant.line)

    return {
        target: targetLabel,
        mode,
        totalCandidates,
        mutantsRun: allResults.length,
        sampled,
        killed,
        timeout,
        survived,
        noTests,
        baselineFailedFiles,
        score,
        files: fileSummaries,
        survivors,
        results: allResults,
    }
}

function formatMutationTargetLabel(targetSpec: MutationTargetSpec): string {
    if (targetSpec.mode === 'diff') return targetSpec.base
    return targetSpec.lineRange
        ? `${targetSpec.file}:${targetSpec.lineRange.start}-${targetSpec.lineRange.end}`
        : targetSpec.file
}

export async function runMutationTesting(
    root: string,
    report: ArchReport,
    targetSpec: { mode: 'diff', base: string } | { mode: 'file', file: string, lineRange?: { start: number, end: number } },
    opts: MutationOptions = {},
): Promise<MutationReport> {
    const prodFileSet = new Set(report.graph.files)
    const maxMutants = opts.maxMutants ?? DEFAULT_MAX_MUTANTS
    const concurrency = opts.concurrency ?? Math.min(8, Math.max(4, os.availableParallelism() - 2))
    const includeTransitive = opts.includeTransitiveTests !== false

    const targetLinesByFile = resolveTargetLinesByFile(root, targetSpec, prodFileSet)
    const { rawSources, allCandidates } = collectMutantCandidates(root, targetLinesByFile)
    const targetLabel = formatMutationTargetLabel(targetSpec)

    if (allCandidates.length === 0) {
        return buildMutationReport(targetLabel, targetSpec.mode, 0, false, [], [], [])
    }

    const selected = selectMutantsWithBudget(allCandidates, maxMutants)
    const sampled = selected.length < allCandidates.length
    const mutantsByFile = groupMutantsByFile(selected, rawSources)

    const harness = writeTempMutationHarness(root, mutantsByFile)
    try {
        const fileSummaries: FileMutationSummary[] = []
        const allResults: MutantResult[] = []
        const baselineFailedFiles: string[] = []

        for (const [rel, entry] of mutantsByFile) {
            const outcome = await evaluateFileMutants(
                root,
                harness.configPath,
                rel,
                entry.mutants,
                report,
                includeTransitive,
                concurrency,
            )
            fileSummaries.push(outcome.summary)
            allResults.push(...outcome.results)
            if (outcome.baselineFailed) baselineFailedFiles.push(rel)
        }

        return buildMutationReport(
            targetLabel,
            targetSpec.mode,
            allCandidates.length,
            sampled,
            fileSummaries,
            allResults,
            baselineFailedFiles,
        )
    }
    finally {
        try {
            fs.rmSync(harness.dir, { recursive: true, force: true })
        }
        catch { /* best-effort cleanup */ }
    }
}
