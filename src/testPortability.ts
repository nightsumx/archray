// Test portability classifier (`--rule test-portability`, integrated into `--distill` and `--compare`).
//
// Separates every test file into 3 generational portability classes:
//   - seed       Black-box contract tests (0 internal module mocks, 0 test-only exports, minimal private probing);
//                portable across generations — a v2 rewrite is expected to satisfy 100% of these.
//   - mixed      Partially coupled tests with 1 internal mock / 1 test-only export / localized private probes;
//                can be decoupled into black-box seeds before replacing v1.
//   - white-box  Strongly coupled to v1 internals (>=2 internal module mocks, >=2 test-only exports, or internal
//                mock combined with mock-call-mirror / test-only export / private probing); bound to v1's skeleton.
//
// Pure AST extraction with content-hash caching in `os.tmpdir()`.
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import type { TestOnlyExportFinding } from './apiHygiene'
import type { LowSignalTestReport } from './lowSignalTests'
import { createResolver } from './graph'
import { listTestFiles } from './lowSignalTests'
import { hashContent, loadParseCache, saveParseCache } from './parseCache'

export type TestPortabilityClass = 'seed' | 'mixed' | 'white-box'

export interface TestPortabilityFileFacts {
    testCount: number
    importSpecs: string[]
    mockSpecs: string[]
    spyOnCount: number
    privateAccessCount: number
    snapshotCount: number
}

export interface TestPortabilityEntry {
    file: string
    classification: TestPortabilityClass
    testCount: number
    importedProdFiles: string[]
    mockedProdModules: string[]
    mockedExternalModules: string[]
    testOnlyExportsUsed: string[]
    spyOnCount: number
    privateAccessCount: number
    snapshotCount: number
    mockCallMirrorCount: number
    lowSignalCount: number
    reasons: string[]
}

export interface TestPortabilityReport {
    filesScanned: number
    seedCount: number
    mixedCount: number
    whiteBoxCount: number
    entries: TestPortabilityEntry[]
}

export const EMPTY_TEST_PORTABILITY_REPORT: TestPortabilityReport = {
    filesScanned: 0,
    seedCount: 0,
    mixedCount: 0,
    whiteBoxCount: 0,
    entries: [],
}

const PORTABILITY_CACHE_VERSION = 1

function isTestCallExpr(expr: ts.Expression): boolean {
    if (ts.isIdentifier(expr)) {
        return expr.text === 'it' || expr.text === 'test'
    }
    if (ts.isPropertyAccessExpression(expr)) {
        const prop = expr.name.text
        if (prop === 'skip' || prop === 'todo') return false
        return isTestCallExpr(expr.expression)
    }
    if (ts.isCallExpression(expr) && ts.isPropertyAccessExpression(expr.expression)) {
        // it.each([...])('title', ...)
        if (expr.expression.name.text === 'each' || expr.expression.name.text === 'for') {
            return isTestCallExpr(expr.expression.expression)
        }
    }
    return false
}

function getStringLiteral(node: ts.Expression | undefined): string | null {
    if (!node) return null
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text
    return null
}

function isMockRegistrationCall(expr: ts.Expression): boolean {
    if (!ts.isPropertyAccessExpression(expr)) return false
    const prop = expr.name.text
    const obj = expr.expression
    if (!ts.isIdentifier(obj)) return false
    if ((obj.text === 'vi' || obj.text === 'jest') && (prop === 'mock' || prop === 'doMock')) return true
    if (obj.text === 'mock' && prop === 'module') return true
    return false
}

function isSpyOnCall(expr: ts.Expression): boolean {
    if (!ts.isPropertyAccessExpression(expr)) return false
    const obj = expr.expression
    return ts.isIdentifier(obj) && (obj.text === 'vi' || obj.text === 'jest') && expr.name.text === 'spyOn'
}

export function extractTestPortabilityFacts(rel: string, text: string): TestPortabilityFileFacts {
    const kind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, kind)

    let testCount = 0
    const importSpecs = new Set<string>()
    const mockSpecs = new Set<string>()
    let spyOnCount = 0
    let privateAccessCount = 0
    let snapshotCount = 0

    const walk = (node: ts.Node) => {
        if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
            const spec = node.moduleSpecifier
            if (spec && ts.isStringLiteral(spec)) {
                importSpecs.add(spec.text)
            }
        }
        else if (ts.isCallExpression(node)) {
            if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
                const s = getStringLiteral(node.arguments[0])
                if (s) importSpecs.add(s)
            }
            else if (isMockRegistrationCall(node.expression)) {
                const s = getStringLiteral(node.arguments[0])
                if (s) mockSpecs.add(s)
            }
            else if (isSpyOnCall(node.expression)) {
                spyOnCount++
            }
            else if (ts.isPropertyAccessExpression(node.expression)) {
                const name = node.expression.name.text
                if (name === 'toMatchSnapshot' || name === 'toMatchInlineSnapshot') {
                    snapshotCount++
                }
            }
            if (isTestCallExpr(node.expression)) {
                testCount++
            }
        }
        else if (ts.isAsExpression(node)) {
            if (node.type.kind === ts.SyntaxKind.AnyKeyword) {
                privateAccessCount++
            }
            else if (ts.isAsExpression(node.expression) && node.expression.type.kind === ts.SyntaxKind.UnknownKeyword) {
                privateAccessCount++
            }
        }
        else if (ts.isElementAccessExpression(node)) {
            const arg = getStringLiteral(node.argumentExpression)
            if (arg && arg.startsWith('_') && arg.length > 1) {
                privateAccessCount++
            }
        }
        ts.forEachChild(node, walk)
    }
    walk(sf)

    return {
        testCount,
        importSpecs: [...importSpecs].sort(),
        mockSpecs: [...mockSpecs].sort(),
        spyOnCount,
        privateAccessCount,
        snapshotCount,
    }
}

export function classifyTestPortabilityEntry(
    file: string,
    facts: TestPortabilityFileFacts,
    resolve: (fromRel: string, spec: string) => string | null,
    testOnlyByTestFile: ReadonlyMap<string, readonly string[]>,
    mockMirrorCount: number,
    lowSignalCount: number,
): TestPortabilityEntry {
    const importedProd = new Set<string>()
    for (const spec of facts.importSpecs) {
        const target = resolve(file, spec)
        if (target) importedProd.add(target)
    }

    const mockedProd = new Set<string>()
    const mockedExt = new Set<string>()
    for (const spec of facts.mockSpecs) {
        const target = resolve(file, spec)
        if (target) mockedProd.add(target)
        else mockedExt.add(spec)
    }

    const testOnlyUsed = [...new Set(testOnlyByTestFile.get(file) ?? [])].sort()
    const mockedProdModules = [...mockedProd].sort()
    const mockedExternalModules = [...mockedExt].sort()

    const reasons: string[] = []
    if (mockedProdModules.length > 0) {
        reasons.push(`mocks ${mockedProdModules.length} internal module(s): ${mockedProdModules.slice(0, 3).join(', ')}${mockedProdModules.length > 3 ? `, +${mockedProdModules.length - 3}` : ''}`)
    }
    if (testOnlyUsed.length > 0) {
        reasons.push(`imports ${testOnlyUsed.length} test-only export(s): ${testOnlyUsed.slice(0, 3).join(', ')}${testOnlyUsed.length > 3 ? `, +${testOnlyUsed.length - 3}` : ''}`)
    }
    if (mockMirrorCount > 0) {
        reasons.push(`${mockMirrorCount} mock-call-mirror test(s)`)
    }
    if (facts.privateAccessCount >= 2) {
        reasons.push(`${facts.privateAccessCount} unsafe-any/private-key probe(s)`)
    }
    if (facts.snapshotCount > 0) {
        reasons.push(`${facts.snapshotCount} snapshot assertion(s)`)
    }

    let classification: TestPortabilityClass = 'seed'
    if (
        mockedProdModules.length >= 2
        || testOnlyUsed.length >= 2
        || (mockedProdModules.length >= 1 && (testOnlyUsed.length >= 1 || mockMirrorCount >= 1 || facts.privateAccessCount >= 2))
    ) {
        classification = 'white-box'
    }
    else if (
        mockedProdModules.length >= 1
        || testOnlyUsed.length >= 1
        || facts.privateAccessCount >= 3
        || mockMirrorCount >= 2
    ) {
        classification = 'mixed'
    }

    return {
        file,
        classification,
        testCount: facts.testCount,
        importedProdFiles: [...importedProd].sort(),
        mockedProdModules,
        mockedExternalModules,
        testOnlyExportsUsed: testOnlyUsed,
        spyOnCount: facts.spyOnCount,
        privateAccessCount: facts.privateAccessCount,
        snapshotCount: facts.snapshotCount,
        mockCallMirrorCount: mockMirrorCount,
        lowSignalCount,
        reasons,
    }
}

function buildTestIndexes(
    testOnlyExports: readonly TestOnlyExportFinding[],
    lowSignalReport: LowSignalTestReport,
) {
    const testOnlyByTestFile = new Map<string, string[]>()
    for (const item of testOnlyExports) {
        const ref = `${item.file}::${item.symbol}`
        for (const tf of item.testFiles) {
            let list = testOnlyByTestFile.get(tf)
            if (!list) {
                list = []
                testOnlyByTestFile.set(tf, list)
            }
            list.push(ref)
        }
    }

    const mockMirrorByFile = new Map<string, number>()
    const lowSigByFile = new Map<string, number>()
    for (const f of lowSignalReport.findings) {
        lowSigByFile.set(f.file, (lowSigByFile.get(f.file) ?? 0) + 1)
        if (f.category === 'mock-call-mirror') {
            mockMirrorByFile.set(f.file, (mockMirrorByFile.get(f.file) ?? 0) + 1)
        }
    }

    return { testOnlyByTestFile, mockMirrorByFile, lowSigByFile }
}

const CLASS_RANK: Record<TestPortabilityClass, number> = {
    'white-box': 0,
    mixed: 1,
    seed: 2,
}

export function analyzeTestPortabilitySources(
    testSources: ReadonlyMap<string, string>,
    prodFiles: readonly string[],
    testOnlyExports: readonly TestOnlyExportFinding[],
    lowSignalReport: LowSignalTestReport,
    aliases?: Readonly<Record<string, string>>,
): TestPortabilityReport {
    const prodSet = new Set(prodFiles)
    const resolve = createResolver(prodSet, aliases)
    const { testOnlyByTestFile, mockMirrorByFile, lowSigByFile } = buildTestIndexes(testOnlyExports, lowSignalReport)

    const entries: TestPortabilityEntry[] = []
    let seedCount = 0
    let mixedCount = 0
    let whiteBoxCount = 0

    for (const [rel, text] of testSources) {
        const facts = extractTestPortabilityFacts(rel, text)
        const entry = classifyTestPortabilityEntry(
            rel,
            facts,
            resolve,
            testOnlyByTestFile,
            mockMirrorByFile.get(rel) ?? 0,
            lowSigByFile.get(rel) ?? 0,
        )
        entries.push(entry)
        if (entry.classification === 'seed') seedCount++
        else if (entry.classification === 'mixed') mixedCount++
        else whiteBoxCount++
    }

    entries.sort((a, b) =>
        CLASS_RANK[a.classification] - CLASS_RANK[b.classification]
        || (b.mockedProdModules.length + b.testOnlyExportsUsed.length) - (a.mockedProdModules.length + a.testOnlyExportsUsed.length)
        || a.file.localeCompare(b.file),
    )

    return {
        filesScanned: entries.length,
        seedCount,
        mixedCount,
        whiteBoxCount,
        entries,
    }
}

export function analyzeTestPortability(
    root: string,
    prodFiles: readonly string[],
    testOnlyExports: readonly TestOnlyExportFinding[],
    lowSignalReport: LowSignalTestReport,
    opts: {
        useCache?: boolean
        roots?: readonly string[]
        testRoots?: readonly string[]
        skipDirs?: ReadonlySet<string>
        aliases?: Readonly<Record<string, string>>
    } = {},
): TestPortabilityReport {
    const testFiles = listTestFiles(root, opts)
    if (testFiles.length === 0) return EMPTY_TEST_PORTABILITY_REPORT

    const prodSet = new Set(prodFiles)
    const resolve = createResolver(prodSet, opts.aliases)
    const { testOnlyByTestFile, mockMirrorByFile, lowSigByFile } = buildTestIndexes(testOnlyExports, lowSignalReport)

    const cacheKey = opts.useCache === false ? null : `${path.resolve(root)}::test-portability-v${PORTABILITY_CACHE_VERSION}`
    const cached = cacheKey
        ? loadParseCache<TestPortabilityFileFacts>(cacheKey)
        : null
    const nextCache = cacheKey
        ? new Map<string, { hash: string, facts: TestPortabilityFileFacts }>()
        : null
    let cacheDirty = false

    const entries: TestPortabilityEntry[] = []
    let seedCount = 0
    let mixedCount = 0
    let whiteBoxCount = 0

    for (const rel of testFiles) {
        const full = path.join(root, rel)
        let text: string
        try {
            text = fs.readFileSync(full, 'utf8')
        }
        catch {
            continue
        }
        let facts: TestPortabilityFileFacts
        if (cached && nextCache) {
            const hash = hashContent(text)
            const hit = cached.get(rel)
            if (hit && hit.hash === hash) {
                facts = hit.facts
            }
            else {
                facts = extractTestPortabilityFacts(rel, text)
                cacheDirty = true
            }
            nextCache.set(rel, { hash, facts })
        }
        else {
            facts = extractTestPortabilityFacts(rel, text)
        }

        const entry = classifyTestPortabilityEntry(
            rel,
            facts,
            resolve,
            testOnlyByTestFile,
            mockMirrorByFile.get(rel) ?? 0,
            lowSigByFile.get(rel) ?? 0,
        )
        entries.push(entry)
        if (entry.classification === 'seed') seedCount++
        else if (entry.classification === 'mixed') mixedCount++
        else whiteBoxCount++
    }

    if (cacheKey && cached && nextCache && (cacheDirty || nextCache.size !== cached.size)) {
        saveParseCache(cacheKey, nextCache)
    }

    entries.sort((a, b) =>
        CLASS_RANK[a.classification] - CLASS_RANK[b.classification]
        || (b.mockedProdModules.length + b.testOnlyExportsUsed.length) - (a.mockedProdModules.length + a.testOnlyExportsUsed.length)
        || a.file.localeCompare(b.file),
    )

    return {
        filesScanned: entries.length,
        seedCount,
        mixedCount,
        whiteBoxCount,
        entries,
    }
}
