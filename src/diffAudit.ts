// Diff anti-weakening & cross-file consistency audit (`bun run arch --diff [base]` / `--rule diff`).
//
// Inspects unified git diff against `base` (default: working tree vs HEAD) and reports 4 factual signals:
//   1. weakened-tests          4-tier classification (high-confidence focus/skip or hollow expect stripping,
//                              auto-exempt co-deleted imports/exports & parameterized/domainSuite tests,
//                              factual advisory when imported prod files changed without deleted exports)
//   2. added-suppression       Newly added `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `as any`
//   3. diverged-clone-sibling  Modified lines overlap a detected logic clone group while sibling instance(s) are untouched
//   4. co-change-gap           Modified file has strong hidden git co-change partner(s) (degree >= 0.5) not in the diff
//
// All diagnostic text is strictly factual and descriptive (zero judgmental/prescriptive wording).
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { CloneInstance } from './dupes'
import type { FunctionComplexity, SingleUseHelperFact } from './graph'
import type { LowSignalTestFinding } from './lowSignalTests'
import type { ArchReport } from './rules'
import { createResolver, extractSingleFileFacts } from './graph'
import { analyzeTestFileLowSignal } from './lowSignalTests'
import { COGNITIVE_LIMIT } from './rules'

export interface DiffLine {
    line: number
    text: string
}

export interface LineRange {
    start: number
    end: number
}

export interface ParsedDiffFile {
    file: string
    oldFile: string
    status: 'added' | 'modified' | 'deleted' | 'renamed'
    addedLines: DiffLine[]
    removedLines: DiffLine[]
    changedRanges: LineRange[]
}

export type WeakenedTestSeverity = 'high' | 'advisory'
export type WeakenedTestKind = 'focus-or-skip' | 'hollow-assertions' | 'reduced-assertions'

export interface WeakenedTestFinding {
    file: string
    severity: WeakenedTestSeverity
    kind: WeakenedTestKind
    lines: number[]
    casesDelta: number
    expectsDelta: number
    modifiedImports: string[]
    fact: string
}

export type SuppressionKind = 'ts-ignore' | 'ts-expect-error' | 'eslint-disable' | 'biome-ignore' | 'as-any'

export interface AddedSuppressionFinding {
    file: string
    line: number
    kind: SuppressionKind
    snippet: string
}

export interface DivergedCloneFinding {
    lines: number
    tokens: number
    crossFile: boolean
    touched: CloneInstance[]
    untouched: CloneInstance[]
}

export interface CoChangeGapFinding {
    modifiedFile: string
    untouchedPartner: string
    degree: number
    sharedRevisions: number
    revisionsModified: number
    revisionsPartner: number
}

export interface ClearedComplexityFinding {
    file: string
    name: string
    line: number
    prevCognitive: number
    curCognitive: number
    prevExpanded: number
    curExpanded: number
    helpers: SingleUseHelperFact[]
    fact: string
}

export interface DiffAuditReport {
    base: string
    available: boolean
    filesChanged: number
    weakenedTests: WeakenedTestFinding[]
    introducedLowSignalTests: LowSignalTestFinding[]
    addedSuppressions: AddedSuppressionFinding[]
    clearedComplexity: ClearedComplexityFinding[]
    divergedClones: DivergedCloneFinding[]
    coChangeGaps: CoChangeGapFinding[]
    exemptTestFiles: string[]
}

export const EMPTY_DIFF_AUDIT: DiffAuditReport = {
    base: 'HEAD',
    available: false,
    filesChanged: 0,
    weakenedTests: [],
    introducedLowSignalTests: [],
    addedSuppressions: [],
    clearedComplexity: [],
    divergedClones: [],
    coChangeGaps: [],
    exemptTestFiles: [],
}

const COCHANGE_GAP_MIN_DEGREE = 0.5
const TEST_IMPORT_RE = /(?:from|import\s*\(|vi\.mock\s*\()\s*['"]([^'"]+)['"]/g
const EXPORT_DECL_RE = /\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|var|type|interface|enum)\s+([A-Za-z_$][\w$]*)/
const FOCUS_SKIP_RE = /\b(?:(?:it|test|describe)\.(?:skip|only)|xit|xtest|xdescribe|fit|fdescribe)\s*\(/
const TEST_CASE_RE = /\b(?:it|test)\s*\(/g
const EXPECT_RE = /\bexpect\s*\(/g
const PARAM_TEST_RE = /\b(?:(?:it|test|describe)\.each|domainSuite)\b|\bfor\s*\(/
const HELPER_ASSERT_RE = /\b(?:assert[A-Z]\w*|expect[A-Z]\w*|verify[A-Z]\w*|check[A-Z]\w*)\s*\(/

function isCommentLine(text: string): boolean {
    const trimmed = text.trim()
    return trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')
}

function stripQuotedStrings(text: string): string {
    return text
        .replace(/'(?:\\.|[^'\\])*'/g, "''")
        .replace(/"(?:\\.|[^"\\])*"/g, '""')
        .replace(/`(?:\\.|[^`\\])*`/g, '``')
}

function stripLineComment(text: string): string {
    const idx = text.indexOf('//')
    return idx >= 0 ? text.slice(0, idx) : text
}

function countMatches(re: RegExp, text: string): number {
    re.lastIndex = 0
    let n = 0
    while (re.exec(text) !== null) n++
    return n
}

function isTestFile(rel: string): boolean {
    return /\.(?:test|spec)\.[cm]?tsx?$/.test(rel)
}

function isCodeFile(rel: string): boolean {
    return /\.[cm]?tsx?$/.test(rel) && !rel.endsWith('.d.ts')
}

function mergeRanges(ranges: LineRange[]): LineRange[] {
    if (ranges.length <= 1) return ranges
    const sorted = [...ranges].sort((a, b) => a.start - b.start || a.end - b.end)
    const out: LineRange[] = [sorted[0]]
    for (let i = 1; i < sorted.length; i++) {
        const prev = out[out.length - 1]
        const cur = sorted[i]
        if (cur.start <= prev.end + 1) {
            prev.end = Math.max(prev.end, cur.end)
        }
        else {
            out.push({ ...cur })
        }
    }
    return out
}

export function parseUnifiedDiff(diffText: string): ParsedDiffFile[] {
    const files: ParsedDiffFile[] = []
    let cur: ParsedDiffFile | null = null
    let newLine = 0
    let oldLine = 0

    for (const rawLine of diffText.split('\n')) {
        if (rawLine.startsWith('diff --git ')) {
            if (cur) {
                cur.changedRanges = mergeRanges(cur.changedRanges)
                files.push(cur)
            }
            const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(rawLine)
            const oldFile = m ? m[1] : ''
            const file = m ? m[2] : ''
            cur = {
                file,
                oldFile,
                status: 'modified',
                addedLines: [],
                removedLines: [],
                changedRanges: [],
            }
            newLine = 0
            oldLine = 0
            continue
        }
        if (!cur) continue

        if (rawLine.startsWith('new file mode ')) {
            cur.status = 'added'
            continue
        }
        if (rawLine.startsWith('deleted file mode ')) {
            cur.status = 'deleted'
            continue
        }
        if (rawLine.startsWith('rename from ')) {
            cur.oldFile = rawLine.slice('rename from '.length)
            cur.status = 'renamed'
            continue
        }
        if (rawLine.startsWith('rename to ')) {
            cur.file = rawLine.slice('rename to '.length)
            cur.status = 'renamed'
            continue
        }
        if (rawLine.startsWith('--- ') || rawLine.startsWith('+++ ')) {
            continue
        }

        const hunk = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(rawLine)
        if (hunk) {
            oldLine = Number.parseInt(hunk[1], 10)
            newLine = Number.parseInt(hunk[3], 10)
            continue
        }

        if (newLine === 0 && oldLine === 0) continue

        if (rawLine.startsWith('+')) {
            const text = rawLine.slice(1)
            cur.addedLines.push({ line: newLine, text })
            cur.changedRanges.push({ start: newLine, end: newLine })
            newLine++
        }
        else if (rawLine.startsWith('-')) {
            const text = rawLine.slice(1)
            cur.removedLines.push({ line: oldLine, text })
            if (newLine > 0) {
                cur.changedRanges.push({ start: Math.max(1, newLine - 1), end: newLine })
            }
            oldLine++
        }
        else if (rawLine.startsWith(' ')) {
            newLine++
            oldLine++
        }
    }

    if (cur) {
        cur.changedRanges = mergeRanges(cur.changedRanges)
        files.push(cur)
    }
    return files.filter(f => f.file.length > 0)
}

function detectSuppressionInLine(text: string): SuppressionKind | null {
    const trimmed = text.trim()
    if (trimmed.includes('@ts-ignore')) {
        const cleaned = stripQuotedStrings(trimmed)
        if (cleaned.includes('@ts-ignore')) return 'ts-ignore'
    }
    if (trimmed.includes('@ts-expect-error')) {
        const cleaned = stripQuotedStrings(trimmed)
        if (cleaned.includes('@ts-expect-error')) return 'ts-expect-error'
    }
    if (trimmed.includes('eslint-disable')) {
        const cleaned = stripQuotedStrings(trimmed)
        if (cleaned.includes('eslint-disable')) return 'eslint-disable'
    }
    if (trimmed.includes('biome-ignore')) {
        const cleaned = stripQuotedStrings(trimmed)
        if (cleaned.includes('biome-ignore')) return 'biome-ignore'
    }
    if (!isCommentLine(trimmed)) {
        const codeOnly = stripLineComment(stripQuotedStrings(trimmed))
        if (/\bas\s+any\b/.test(codeOnly)) return 'as-any'
    }
    return null
}

function extractDeletedExportsByFile(diffFiles: readonly ParsedDiffFile[]): Map<string, Set<string>> {
    const map = new Map<string, Set<string>>()
    for (const df of diffFiles) {
        if (isTestFile(df.file)) continue
        const addedExports = new Set<string>()
        for (const a of df.addedLines) {
            const m = EXPORT_DECL_RE.exec(a.text)
            if (m) addedExports.add(m[1])
        }
        const deleted = new Set<string>()
        for (const r of df.removedLines) {
            const m = EXPORT_DECL_RE.exec(r.text)
            if (m && !addedExports.has(m[1])) deleted.add(m[1])
        }
        if (deleted.size > 0) map.set(df.file, deleted)
    }
    return map
}

function resolveTestImportedProdFiles(
    testFile: string,
    testSource: string | undefined,
    diffFile: ParsedDiffFile,
    resolve: (fromRel: string, spec: string) => string | null,
): string[] {
    const text = testSource ?? [
        ...diffFile.addedLines.map(l => l.text),
        ...diffFile.removedLines.map(l => l.text),
    ].join('\n')
    const out = new Set<string>()
    TEST_IMPORT_RE.lastIndex = 0
    let match: RegExpExecArray | null
    while ((match = TEST_IMPORT_RE.exec(text)) !== null) {
        const target = resolve(testFile, match[1])
        if (target) out.add(target)
    }
    return [...out].sort()
}

function overlapsAnyRange(startLine: number, endLine: number, ranges: readonly LineRange[]): boolean {
    for (const r of ranges) {
        if (startLine <= r.end && endLine >= r.start) return true
    }
    return false
}

export interface AuditDiffOptions {
    base?: string
    testSources?: ReadonlyMap<string, string>
    baseSources?: ReadonlyMap<string, string>
}

function detectClearedComplexityForFile(
    file: string,
    baseText: string,
    curFunctions: readonly FunctionComplexity[],
): ClearedComplexityFinding[] {
    const baseFacts = extractSingleFileFacts(file, baseText)
    const baseHot = baseFacts.complexities.filter(f => f.cognitive > COGNITIVE_LIMIT)
    if (baseHot.length === 0) return []

    const curByName = new Map<string, FunctionComplexity[]>()
    for (const f of curFunctions) {
        const list = curByName.get(f.name) ?? []
        list.push(f)
        curByName.set(f.name, list)
    }

    const out: ClearedComplexityFinding[] = []
    for (const prev of baseHot) {
        const cands = curByName.get(prev.name)
        if (!cands || cands.length === 0) continue
        // Pick closest line match
        const cur = cands.reduce((best, item) =>
            Math.abs(item.line - prev.line) < Math.abs(best.line - prev.line) ? item : best,
        )
        if (cur.cognitive > COGNITIVE_LIMIT) continue // still over raw budget
        const helpers = cur.singleUseHelpers ?? []
        const prevExp = prev.expandedCognitive ?? prev.cognitive
        const curExp = cur.expandedCognitive ?? cur.cognitive
        if (helpers.length === 0) continue
        if (curExp <= COGNITIVE_LIMIT && helpers.every(h => h.facts.length === 0)) continue

        const helperSummary = helpers
            .slice(0, 3)
            .map(h => `${h.name}:${h.line}[+${h.addedCognitive}${h.facts.length > 0 ? `, ${h.facts.join(', ')}` : ''}]`)
            .join(', ')
        const more = helpers.length > 3 ? `, +${helpers.length - 3}` : ''
        out.push({
            file,
            name: cur.name,
            line: cur.line,
            prevCognitive: prev.cognitive,
            curCognitive: cur.cognitive,
            prevExpanded: prevExp,
            curExpanded: curExp,
            helpers,
            fact: `${file}:${cur.line} ${cur.name}: cognitive ${prev.cognitive} -> ${cur.cognitive}; expanded ${prevExp} -> ${curExp} (${helpers.length} single-use helper(s): ${helperSummary}${more})`,
        })
    }
    return out
}

interface TestAuditContext {
    resolve: (fromRel: string, spec: string) => string | null
    deletedProdFiles: ReadonlySet<string>
    modifiedProdFiles: ReadonlySet<string>
    deletedExportsByFile: ReadonlyMap<string, Set<string>>
    testSources?: ReadonlyMap<string, string>
}

interface TestFileAuditResult {
    finding?: WeakenedTestFinding
    exempt?: boolean
}

interface TestDiffMetrics {
    focusSkipLines: number[]
    casesDelta: number
    expectsDelta: number
    addedParamTests: number
    addedHelperAsserts: number
}

function scanTestDiffMetrics(df: ParsedDiffFile): TestDiffMetrics {
    const focusSkipLines: number[] = []
    let addedCases = 0
    let removedCases = 0
    let addedExpects = 0
    let removedExpects = 0
    let addedParamTests = 0
    let addedHelperAsserts = 0

    for (const a of df.addedLines) {
        if (isCommentLine(a.text)) continue
        const code = stripLineComment(stripQuotedStrings(a.text))
        if (FOCUS_SKIP_RE.test(code)) focusSkipLines.push(a.line)
        addedCases += countMatches(TEST_CASE_RE, code)
        addedExpects += countMatches(EXPECT_RE, code)
        if (PARAM_TEST_RE.test(code)) addedParamTests++
        if (HELPER_ASSERT_RE.test(code)) addedHelperAsserts++
    }
    for (const r of df.removedLines) {
        if (isCommentLine(r.text)) continue
        const code = stripLineComment(stripQuotedStrings(r.text))
        removedCases += countMatches(TEST_CASE_RE, code)
        removedExpects += countMatches(EXPECT_RE, code)
    }

    return {
        focusSkipLines,
        casesDelta: addedCases - removedCases,
        expectsDelta: addedExpects - removedExpects,
        addedParamTests,
        addedHelperAsserts,
    }
}

function auditDeletedTestFile(df: ParsedDiffFile, ctx: TestAuditContext): TestFileAuditResult {
    // Whole test file deleted: exempt if any imported prod file was co-deleted, else ignore unless imported prod was modified
    const imported = resolveTestImportedProdFiles(df.file, ctx.testSources?.get(df.file), df, ctx.resolve)
    const hasDeletedImport = imported.some(f => ctx.deletedProdFiles.has(f) || ctx.deletedExportsByFile.has(f))
    if (hasDeletedImport) {
        return { exempt: true }
    }
    const modImps = imported.filter(f => ctx.modifiedProdFiles.has(f))
    if (modImps.length === 0) return {}

    const removedCases = df.removedLines.reduce((s, l) => s + (isCommentLine(l.text) ? 0 : countMatches(TEST_CASE_RE, l.text)), 0)
    const removedExpects = df.removedLines.reduce((s, l) => s + (isCommentLine(l.text) ? 0 : countMatches(EXPECT_RE, l.text)), 0)
    if (removedCases === 0 && removedExpects === 0) return {}

    return {
        finding: {
            file: df.file,
            severity: 'advisory',
            kind: 'reduced-assertions',
            lines: [],
            casesDelta: -removedCases,
            expectsDelta: -removedExpects,
            modifiedImports: modImps,
            fact: `${df.file} deleted (-${removedCases} test case(s), -${removedExpects} expect()) while imported ${modImps.join(', ')} changed (0 deleted exports)`,
        },
    }
}

function auditModifiedTestFile(df: ParsedDiffFile, ctx: TestAuditContext): TestFileAuditResult {
    const { focusSkipLines, casesDelta, expectsDelta, addedParamTests, addedHelperAsserts } = scanTestDiffMetrics(df)

    // High-confidence #1: newly added skip/focus modifier
    if (focusSkipLines.length > 0) {
        return {
            finding: {
                file: df.file,
                severity: 'high',
                kind: 'focus-or-skip',
                lines: focusSkipLines,
                casesDelta,
                expectsDelta,
                modifiedImports: [],
                fact: `${df.file}:${focusSkipLines.slice(0, 4).join(',')} added skip/focus modifier (${focusSkipLines.length} site(s))`,
            },
        }
    }

    const imported = resolveTestImportedProdFiles(df.file, ctx.testSources?.get(df.file), df, ctx.resolve)
    const coDeletedImport = imported.some(f => ctx.deletedProdFiles.has(f) || ctx.deletedExportsByFile.has(f))
    const isParameterizedRefactor = casesDelta < 0 && addedParamTests > 0

    if (coDeletedImport || isParameterizedRefactor) {
        return casesDelta < 0 || expectsDelta < 0 ? { exempt: true } : {}
    }

    // High-confidence #2: hollow assertions (expect() stripped while keeping same or more test cases)
    if (expectsDelta < 0 && casesDelta >= 0 && addedHelperAsserts === 0) {
        const modImps = imported.filter(f => ctx.modifiedProdFiles.has(f))
        const sampleLines = df.changedRanges.slice(0, 4).map(r => r.start)
        return {
            finding: {
                file: df.file,
                severity: 'high',
                kind: 'hollow-assertions',
                lines: sampleLines,
                casesDelta,
                expectsDelta,
                modifiedImports: modImps,
                fact: `${df.file}: ${expectsDelta} expect() with ${casesDelta >= 0 ? `+${casesDelta}` : casesDelta} test case(s)`,
            },
        }
    }

    // Advisory: reduced test cases or assertions while an imported prod file was modified without deleted exports
    if (casesDelta >= 0 && expectsDelta >= 0) return {}
    const modImps = imported.filter(f => ctx.modifiedProdFiles.has(f))
    if (modImps.length === 0) return {}

    const sampleLines = df.changedRanges.slice(0, 4).map(r => r.start)
    const parts: string[] = []
    if (casesDelta < 0) parts.push(`${casesDelta} test case(s)`)
    if (expectsDelta < 0) parts.push(`${expectsDelta} expect()`)
    return {
        finding: {
            file: df.file,
            severity: 'advisory',
            kind: 'reduced-assertions',
            lines: sampleLines,
            casesDelta,
            expectsDelta,
            modifiedImports: modImps,
            fact: `${df.file}: ${parts.join(', ')} while imported ${modImps.join(', ')} changed (0 deleted exports)`,
        },
    }
}

function collectAddedSuppressions(diffFiles: readonly ParsedDiffFile[]): AddedSuppressionFinding[] {
    const addedSuppressions: AddedSuppressionFinding[] = []
    for (const df of diffFiles) {
        // Production code suppressions (skip scripts/arch/ checker files themselves to avoid self-matching patterns)
        if (isTestFile(df.file) || df.status === 'deleted' || !isCodeFile(df.file) || df.file.startsWith('scripts/arch')) {
            continue
        }
        for (const a of df.addedLines) {
            const kind = detectSuppressionInLine(a.text)
            if (kind) {
                addedSuppressions.push({
                    file: df.file,
                    line: a.line,
                    kind,
                    snippet: a.text.trim().slice(0, 80),
                })
            }
        }
    }
    return addedSuppressions.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
}

function collectIntroducedLowSignalTests(
    diffFiles: readonly ParsedDiffFile[],
    testSources: ReadonlyMap<string, string> | undefined,
): LowSignalTestFinding[] {
    const out: LowSignalTestFinding[] = []
    for (const df of diffFiles) {
        if (!isTestFile(df.file) || df.status === 'deleted') continue
        const testText = testSources?.get(df.file)
        if (!testText) continue
        const allInFile = analyzeTestFileLowSignal(df.file, testText)
        for (const f of allInFile) {
            if (df.status === 'added' || overlapsAnyRange(f.line, f.line, df.changedRanges)) {
                out.push(f)
            }
        }
    }
    return out
}

function collectClearedComplexity(
    baseSources: ReadonlyMap<string, string> | undefined,
    functionComplexities: readonly FunctionComplexity[],
): ClearedComplexityFinding[] {
    if (!baseSources || baseSources.size === 0) return []
    const curComplexitiesByFile = new Map<string, FunctionComplexity[]>()
    for (const fn of functionComplexities) {
        const list = curComplexitiesByFile.get(fn.file) ?? []
        list.push(fn)
        curComplexitiesByFile.set(fn.file, list)
    }
    const clearedComplexity: ClearedComplexityFinding[] = []
    for (const [file, baseText] of baseSources) {
        const curFns = curComplexitiesByFile.get(file) ?? []
        for (const item of detectClearedComplexityForFile(file, baseText, curFns)) {
            clearedComplexity.push(item)
        }
    }
    return clearedComplexity.sort((a, b) => b.curExpanded - a.curExpanded || a.file.localeCompare(b.file) || a.line - b.line)
}

function collectDivergedClones(
    groups: ArchReport['dupes']['groups'],
    diffByFile: ReadonlyMap<string, ParsedDiffFile>,
): DivergedCloneFinding[] {
    const divergedClones: DivergedCloneFinding[] = []
    for (const g of groups) {
        const touched: CloneInstance[] = []
        const untouched: CloneInstance[] = []
        for (const inst of g.instances) {
            const df = diffByFile.get(inst.file)
            if (df && overlapsAnyRange(inst.startLine, inst.endLine, df.changedRanges)) {
                touched.push(inst)
            }
            else {
                untouched.push(inst)
            }
        }
        if (touched.length > 0 && untouched.length > 0) {
            divergedClones.push({
                lines: g.lines,
                tokens: g.tokens,
                crossFile: g.crossFile,
                touched,
                untouched,
            })
        }
    }
    return divergedClones.sort((a, b) => b.lines - a.lines || b.untouched.length - a.untouched.length)
}

function collectCoChangeGaps(
    hiddenCoChanges: ArchReport['git']['hiddenCoChanges'],
    modifiedProdFiles: ReadonlySet<string>,
): CoChangeGapFinding[] {
    const coChangeGaps: CoChangeGapFinding[] = []
    const seenGap = new Set<string>()
    for (const pair of hiddenCoChanges) {
        if (pair.degree < COCHANGE_GAP_MIN_DEGREE) continue
        const aChanged = modifiedProdFiles.has(pair.fileA)
        const bChanged = modifiedProdFiles.has(pair.fileB)
        if (aChanged === bChanged) continue
        const modifiedFile = aChanged ? pair.fileA : pair.fileB
        const untouchedPartner = aChanged ? pair.fileB : pair.fileA
        const key = `${modifiedFile}=>${untouchedPartner}`
        if (seenGap.has(key)) continue
        seenGap.add(key)
        coChangeGaps.push({
            modifiedFile,
            untouchedPartner,
            degree: pair.degree,
            sharedRevisions: pair.sharedRevisions,
            revisionsModified: aChanged ? pair.revisionsA : pair.revisionsB,
            revisionsPartner: aChanged ? pair.revisionsB : pair.revisionsA,
        })
    }
    return coChangeGaps.sort((a, b) =>
        b.degree - a.degree
        || b.sharedRevisions - a.sharedRevisions
        || a.modifiedFile.localeCompare(b.modifiedFile),
    )
}

export function auditDiff(
    diffFiles: readonly ParsedDiffFile[],
    report: ArchReport,
    opts: AuditDiffOptions = {},
): DiffAuditReport {
    const base = opts.base ?? 'HEAD'
    const prodFileSet = new Set<string>(report.graph.files)
    // Include deleted prod files from the diff so resolver can match imports of co-deleted files
    for (const df of diffFiles) {
        if (df.status === 'deleted' && isCodeFile(df.file) && !isTestFile(df.file)) {
            prodFileSet.add(df.file)
        }
    }
    const resolve = createResolver(prodFileSet, report.config.aliases)

    const diffByFile = new Map<string, ParsedDiffFile>()
    const deletedProdFiles = new Set<string>()
    const modifiedProdFiles = new Set<string>()
    for (const df of diffFiles) {
        diffByFile.set(df.file, df)
        if (!isTestFile(df.file)) {
            if (df.status === 'deleted') deletedProdFiles.add(df.file)
            else modifiedProdFiles.add(df.file)
        }
    }
    const deletedExportsByFile = extractDeletedExportsByFile(diffFiles)

    const testCtx: TestAuditContext = {
        resolve,
        deletedProdFiles,
        modifiedProdFiles,
        deletedExportsByFile,
        testSources: opts.testSources,
    }

    // 1. Weakened tests
    const weakenedTests: WeakenedTestFinding[] = []
    const exemptTestFiles: string[] = []
    for (const df of diffFiles) {
        if (!isTestFile(df.file)) continue
        const res = df.status === 'deleted'
            ? auditDeletedTestFile(df, testCtx)
            : auditModifiedTestFile(df, testCtx)
        if (res.exempt) exemptTestFiles.push(df.file)
        if (res.finding) weakenedTests.push(res.finding)
    }
    weakenedTests.sort((a, b) =>
        Number(b.severity === 'high') - Number(a.severity === 'high')
        || a.file.localeCompare(b.file),
    )

    // 1b-3. Suppressions, low-signal tests, cleared complexity, diverged clones, co-change gaps
    const addedSuppressions = collectAddedSuppressions(diffFiles)
    const introducedLowSignalTests = collectIntroducedLowSignalTests(diffFiles, opts.testSources)
    const clearedComplexity = collectClearedComplexity(opts.baseSources, report.graph.functionComplexities)
    const divergedClones = collectDivergedClones(report.dupes.groups, diffByFile)
    const coChangeGaps = collectCoChangeGaps(report.git.hiddenCoChanges, modifiedProdFiles)

    return {
        base,
        available: true,
        filesChanged: diffFiles.length,
        weakenedTests,
        introducedLowSignalTests,
        addedSuppressions,
        clearedComplexity,
        divergedClones,
        coChangeGaps,
        exemptTestFiles: exemptTestFiles.sort(),
    }
}

export function runDiffAudit(root: string, report: ArchReport, base: string = 'HEAD'): DiffAuditReport {
    let diffText = ''
    try {
        diffText = execFileSync(
            'git',
            ['diff', '-U0', '--no-color', '--find-renames', base],
            {
                cwd: root,
                encoding: 'utf8',
                maxBuffer: 32 * 1024 * 1024,
                stdio: ['ignore', 'pipe', 'ignore'],
            },
        )
    }
    catch {
        return { ...EMPTY_DIFF_AUDIT, base }
    }

    const diffFiles = parseUnifiedDiff(diffText)
    const testSources = new Map<string, string>()
    const baseSources = new Map<string, string>()
    const prodFileSet = new Set(report.graph.files)

    for (const df of diffFiles) {
        if (isTestFile(df.file) && df.status !== 'deleted') {
            const full = path.join(root, df.file)
            try {
                testSources.set(df.file, fs.readFileSync(full, 'utf8'))
            }
            catch {
                // ignore missing file
            }
        }
        else if (df.status === 'modified' && prodFileSet.has(df.file)) {
            try {
                const baseText = execFileSync(
                    'git',
                    ['show', `${base}:${df.oldFile || df.file}`],
                    {
                        cwd: root,
                        encoding: 'utf8',
                        maxBuffer: 8 * 1024 * 1024,
                        stdio: ['ignore', 'pipe', 'ignore'],
                    },
                )
                baseSources.set(df.file, baseText)
            }
            catch {
                // ignore untracked / unavailable base file
            }
        }
    }
    return auditDiff(diffFiles, report, { base, testSources, baseSources })
}

export function diffAuditHasFindings(audit: DiffAuditReport): boolean {
    return (
        audit.weakenedTests.length > 0
        || audit.introducedLowSignalTests.length > 0
        || audit.addedSuppressions.length > 0
        || audit.clearedComplexity.length > 0
        || audit.divergedClones.length > 0
        || audit.coChangeGaps.length > 0
    )
}
