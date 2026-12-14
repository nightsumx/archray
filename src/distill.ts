// Death-iteration kill-signal detector (`--rule kill-signals`) & module gene distiller (`--distill <dir|file>`).
//
// Grounded in the death-iteration workflow ("code is consumable, verifiers and distilled constraints are source"):
//   1. `detectKillSignals` aggregates subsystem-level structural entropy, cross-module hidden co-change,
//      glue/indirection density, active churn, and test readiness to distinguish rewrite candidates from
//      localized replacements.
//   2. `distillModule` extracts an implementation-free gene specification for a directory or file:
//      - external contract signatures (AST-stripped of function bodies)
//      - upstream dependencies (highlighting illegal legacy edges)
//      - persistence & side-effect boundaries (fs, child_process, IPC channels, network, storage, mutable state)
//      - historical bug-fix commits & hidden external co-change partners
//      - portable black-box seed tests vs v1-coupled white-box tests & untested hotspots
//      - v1 structural rot ledger (what v2 should not inherit)
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import type { ResolvedScope } from './drilldown'
import type { ArchReport } from './rules'
import type { TestPortabilityClass, TestPortabilityEntry, TestPortabilityReport } from './testPortability'
import type { UntestedHotspot } from './untested'
import { createResolver } from './graph'

export type KillSignalKind = 'rewrite-candidate' | 'local-replace' | 'watch'
export type KillReadiness = 'ready' | 'needs-seed-tests' | 'high-coupling-tests'

export interface KillSignalEntry {
    module: string
    dirPath: string
    fileCount: number
    affectedFiles: number
    spreadRatio: number
    debtCount: number
    debtPerFile: number
    hotFunctionCount: number
    maxCognitive: number
    externalCoChanges: number
    glueSignals: number
    totalCommits12m: number
    seedTestCount: number
    mixedTestCount: number
    whiteBoxTestCount: number
    untestedHotCount: number
    entropyScore: number
    signal: KillSignalKind
    readiness: KillReadiness
    reasons: string[]
}

export interface ExternalContractItem {
    file: string
    symbol: string
    kind: string
    line: number
    signature: string
    externalCallerCount: number
    sampleCallers: string[]
}

export interface UpstreamPackageDep {
    pkg: string
    fileCount: number
}

export interface UpstreamModuleDep {
    module: string
    edgeCount: number
    illegalEdgeCount: number
    sampleTargets: string[]
}

export type SideEffectKind = 'fs' | 'process' | 'ipc' | 'network' | 'storage' | 'shared-mutable-state'

export interface SideEffectAnchor {
    kind: SideEffectKind
    file: string
    line: number
    api: string
    detail?: string
}

export interface FixCommitFact {
    sha: string
    date: string
    subject: string
}

export interface DistilledTestRef {
    file: string
    classification: TestPortabilityClass
    coverage: 'direct' | 'transitive'
    testCount: number
    reasons: string[]
}

export interface ReactComponentGene {
    file: string
    name: string
    kind: 'component' | 'hook'
    line: number
    props: string[]
    subscriptions: { hookName: string, fields: string[], hasSelector: boolean }[]
    stateCount: number
    effectCount: number
    lcom4: number
    renderedChildren: string[]
}

export interface StateContractGene {
    library: string
    name: string
    file: string
    line: number
    role: 'owned' | 'read' | 'write'
    externalReaders: number
    externalWriters: number
}

export interface ModuleGenePackage {
    scopePath: string
    scopeKind: 'dir' | 'file'
    fileCount: number
    totalLines: number
    exportedSymbolCount: number
    externalContractCount: number
    internalOnlyExportCount: number
    testOnlyExportCount: number
    killSignal?: KillSignalEntry
    externalContracts: ExternalContractItem[]
    testOnlyExports: { file: string, symbol: string, line: number, testFiles: string[] }[]
    upstreamPackages: UpstreamPackageDep[]
    upstreamModules: UpstreamModuleDep[]
    sideEffects: SideEffectAnchor[]
    fixCommits: FixCommitFact[]
    fixCommitsScanned: number
    hiddenExternalCoChanges: { localFile: string, externalFile: string, sharedCommits: number, degree: number }[]
    seedTests: DistilledTestRef[]
    mixedTests: DistilledTestRef[]
    whiteBoxTests: DistilledTestRef[]
    untestedHotspots: UntestedHotspot[]
    seedTestCommand: string | null
    reactGenes: ReactComponentGene[]
    stateContracts?: StateContractGene[]
    v1Rot: {
        violationsOut: number
        violationsIn: number
        fileCycles: number
        symbolCycles: number
        multiWriters: number
        splitContainers: number
        splitExports: number
        fanOut: number
        hotFunctions: number
        clones: number
        shallowDirs: number
        reactArch: number
        reactGraph: number
        constantParams: number
    }
}

function commonDirPrefix(files: readonly string[]): string {
    if (files.length === 0) return ''
    if (files.length === 1) return path.posix.dirname(files[0])
    const parts = files.map(f => path.posix.dirname(f).split('/'))
    const minLen = Math.min(...parts.map(p => p.length))
    const common: string[] = []
    for (let i = 0; i < minLen; i++) {
        const seg = parts[0][i]
        if (parts.every(p => p[i] === seg)) common.push(seg)
        else break
    }
    return common.join('/') || parts[0][0] || ''
}

function resolveModuleDirPath(
    mod: string,
    files: readonly string[],
    customResolver?: (mod: string, files: readonly string[]) => string | null,
): string {
    const custom = customResolver?.(mod, files)
    if (custom) return custom
    if (mod.startsWith('feature:')) return `src/features/${mod.slice('feature:'.length)}`
    if (mod.startsWith('pkg:')) {
        const pkg = mod.slice('pkg:'.length)
        if (files.some(f => f.startsWith(`packages/${pkg}/src/`))) return `packages/${pkg}/src`
        if (files.some(f => f.startsWith(`packages/${pkg}/`))) return `packages/${pkg}`
    }
    if (files.some(f => f.startsWith(`${mod}/`))) return mod
    return commonDirPrefix(files)
}

function collectTestsForFiles(
    files: ReadonlySet<string>,
    report: ArchReport,
    portabilityByFile: ReadonlyMap<string, TestPortabilityEntry>,
): DistilledTestRef[] {
    const coverageMap = new Map<string, 'direct' | 'transitive'>()
    for (const f of files) {
        const impact = report.testImpact.get(f)
        if (!impact) continue
        for (const t of impact.direct) coverageMap.set(t, 'direct')
        for (const t of impact.transitive) {
            if (!coverageMap.has(t)) coverageMap.set(t, 'transitive')
        }
    }
    // Also check portability's direct imports in case testImpact wasn't populated (e.g. unit tests)
    for (const entry of portabilityByFile.values()) {
        if (entry.importedProdFiles.some(pf => files.has(pf))) {
            coverageMap.set(entry.file, 'direct')
        }
    }

    const out: DistilledTestRef[] = []
    for (const [tf, cov] of coverageMap) {
        const p = portabilityByFile.get(tf)
        out.push({
            file: tf,
            classification: p?.classification ?? 'seed',
            coverage: cov,
            testCount: p?.testCount ?? 0,
            reasons: p?.reasons ?? [],
        })
    }
    out.sort((a, b) =>
        (a.coverage === b.coverage ? 0 : a.coverage === 'direct' ? -1 : 1)
        || b.testCount - a.testCount
        || a.file.localeCompare(b.file),
    )
    return out
}

interface KillSignalIndexes {
    fileDebt: Map<string, number>
    fileGlue: Map<string, number>
    portabilityByFile: Map<string, TestPortabilityEntry>
}

interface ModuleKillMetrics {
    fileCount: number
    affectedFiles: number
    spreadRatio: number
    debtCount: number
    debtPerFile: number
    hotFunctionCount: number
    maxCognitive: number
    externalCoChanges: number
    glueSignals: number
    totalCommits12m: number
    seedTestCount: number
    mixedTestCount: number
    whiteBoxTestCount: number
    untestedHotCount: number
}

function groupFilesByModule(report: ArchReport): Map<string, string[]> {
    const byModule = new Map<string, string[]>()
    for (const f of report.graph.files) {
        const mod = report.config.classifyFile(f).module
        let list = byModule.get(mod)
        if (!list) {
            list = []
            byModule.set(mod, list)
        }
        list.push(f)
    }
    return byModule
}

function indexFileDebt(report: ArchReport): Map<string, number> {
    const fileDebt = new Map<string, number>()
    const addDebt = (f: string, n: number = 1) => fileDebt.set(f, (fileDebt.get(f) ?? 0) + n)

    for (const v of report.violations) addDebt(v.from)
    for (const c of report.staticFileCycles) for (const f of c) addDebt(f)
    for (const c of report.dynamicFileCycles) for (const f of c) addDebt(f)
    for (const c of report.internalSymbolCycles) if (c.file) addDebt(c.file)
    for (const c of report.crossFileSymbolCycles) {
        const seen = new Set(c.symbols.map(s => s.split('::')[0]))
        for (const f of seen) addDebt(f)
    }
    for (const mw of report.multiWriters) addDebt(mw.file)
    for (const sc of report.splitContainers) addDebt(sc.file)
    for (const se of report.splitExports) addDebt(se.file)
    for (const fo of report.fanOut) addDebt(fo.file)
    for (const hf of report.hotFunctions) addDebt(hf.file)
    return fileDebt
}

function indexFileGlue(report: ArchReport): Map<string, number> {
    const fileGlue = new Map<string, number>()
    const addGlue = (f: string, n: number = 1) => fileGlue.set(f, (fileGlue.get(f) ?? 0) + n)

    for (const tw of report.reactHealth.thinWrappers) addGlue(tw.file)
    for (const pd of report.reactHealth.propDrilling) {
        for (const step of pd.hops) addGlue(step.file)
    }
    for (const up of report.reactHealth.unusedProps) addGlue(up.file)
    for (const cp of report.apiHygiene.constantParams) addGlue(cp.file)
    for (const g of report.dupes.groups) {
        const seen = new Set(g.instances.map(i => i.file))
        for (const f of seen) addGlue(f)
    }
    return fileGlue
}

function collectModuleKillMetrics(
    files: readonly string[],
    dirPath: string,
    report: ArchReport,
    indexes: KillSignalIndexes,
): ModuleKillMetrics {
    const fileSet = new Set(files)
    let debtCount = 0
    let affectedFiles = 0
    let glueSignals = 0
    let totalCommits12m = 0

    for (const f of files) {
        const d = indexes.fileDebt.get(f) ?? 0
        if (d > 0) {
            debtCount += d
            affectedFiles++
        }
        glueSignals += indexes.fileGlue.get(f) ?? 0
        totalCommits12m += report.git.hotspots.get(f)?.commits ?? 0
    }

    // Shallow directory matches inside this module
    for (const sd of report.shallowDirs) {
        if (sd.dir === dirPath || sd.dir.startsWith(`${dirPath}/`)) {
            glueSignals += 2
        }
    }

    let hotFunctionCount = 0
    let maxCognitive = 0
    for (const hf of report.hotFunctions) {
        if (!fileSet.has(hf.file)) continue
        hotFunctionCount++
        if (hf.cognitive > maxCognitive) maxCognitive = hf.cognitive
    }

    let externalCoChanges = 0
    for (const pair of report.git.hiddenCoChanges) {
        if (fileSet.has(pair.fileA) !== fileSet.has(pair.fileB)) externalCoChanges++
    }

    const tests = collectTestsForFiles(fileSet, report, indexes.portabilityByFile)
    let seedTestCount = 0
    let mixedTestCount = 0
    let whiteBoxTestCount = 0
    for (const t of tests) {
        if (t.classification === 'seed') seedTestCount++
        else if (t.classification === 'mixed') mixedTestCount++
        else whiteBoxTestCount++
    }

    const untestedHotCount = report.untestedHotspots.filter(u => fileSet.has(u.file)).length
    const debtPerFile = Math.round((debtCount / files.length) * 100) / 100
    const spreadRatio = Math.round((affectedFiles / files.length) * 100) / 100

    return {
        fileCount: files.length,
        affectedFiles,
        spreadRatio,
        debtCount,
        debtPerFile,
        hotFunctionCount,
        maxCognitive,
        externalCoChanges,
        glueSignals,
        totalCommits12m,
        seedTestCount,
        mixedTestCount,
        whiteBoxTestCount,
        untestedHotCount,
    }
}

function evaluateKillTriggers(m: ModuleKillMetrics): { triggerCount: number, reasons: string[] } {
    // Check objective multi-dimensional triggers from death-iteration criteria
    let triggerCount = 0
    const reasons: string[] = []
    if (m.debtCount >= 6 && m.debtPerFile >= 0.6) {
        triggerCount++
        reasons.push(`debt=${m.debtCount} (${m.debtPerFile}/file across ${m.affectedFiles}/${m.fileCount} files)`)
    }
    else if (m.debtCount > 0) {
        reasons.push(`debt=${m.debtCount} (${m.affectedFiles}/${m.fileCount} files)`)
    }
    if (m.externalCoChanges >= 3) {
        triggerCount++
        reasons.push(`${m.externalCoChanges} external hidden co-change(s)`)
    }
    else if (m.externalCoChanges > 0) {
        reasons.push(`${m.externalCoChanges} external co-change(s)`)
    }
    if (m.glueSignals >= 4) {
        triggerCount++
        reasons.push(`${m.glueSignals} glue/clone/indirection signal(s)`)
    }
    else if (m.glueSignals > 0) {
        reasons.push(`${m.glueSignals} glue/clone signal(s)`)
    }
    if (m.spreadRatio >= 0.4 && m.totalCommits12m >= 15) {
        triggerCount++
        reasons.push(`spread=${Math.round(m.spreadRatio * 100)}% with ${m.totalCommits12m} commits/12m`)
    }
    else if (m.totalCommits12m > 0) {
        reasons.push(`${m.totalCommits12m} commits/12m`)
    }
    return { triggerCount, reasons }
}

function classifyModuleKillSignal(
    mod: string,
    dirPath: string,
    m: ModuleKillMetrics,
    gitAvailable: boolean,
): KillSignalEntry | null {
    const { triggerCount, reasons } = evaluateKillTriggers(m)

    let signal: KillSignalKind | null = null
    if (m.fileCount >= 3 && triggerCount >= 2 && (m.totalCommits12m >= 10 || !gitAvailable)) {
        signal = 'rewrite-candidate'
    }
    else if (m.debtCount >= 3 && (m.affectedFiles <= 2 || m.spreadRatio < 0.35)) {
        signal = 'local-replace'
    }
    else if (m.debtCount >= 2 || m.externalCoChanges >= 2 || m.glueSignals >= 4) {
        signal = 'watch'
    }
    if (!signal) return null

    let readiness: KillReadiness = 'ready'
    if (m.seedTestCount === 0 || (m.untestedHotCount >= 3 && m.seedTestCount < 2)) {
        readiness = 'needs-seed-tests'
    }
    else if (m.whiteBoxTestCount > m.seedTestCount) {
        readiness = 'high-coupling-tests'
    }

    const churnWeight = 1 + Math.log1p(m.totalCommits12m) * 0.5
    const entropyScore = Math.round(
        ((m.debtCount * 2 + m.externalCoChanges * 3 + m.glueSignals * 1.5 + m.hotFunctionCount * 2) * churnWeight) * 10,
    ) / 10

    return {
        module: mod,
        dirPath,
        ...m,
        entropyScore,
        signal,
        readiness,
        reasons,
    }
}

export function detectKillSignals(
    report: ArchReport,
    testPortability: TestPortabilityReport,
): KillSignalEntry[] {
    const byModule = groupFilesByModule(report)
    const portabilityByFile = new Map<string, TestPortabilityEntry>()
    for (const e of testPortability.entries) portabilityByFile.set(e.file, e)

    const indexes: KillSignalIndexes = {
        fileDebt: indexFileDebt(report),
        fileGlue: indexFileGlue(report),
        portabilityByFile,
    }

    const entries: KillSignalEntry[] = []
    for (const [mod, files] of byModule) {
        if (files.length < 2) continue
        const dirPath = resolveModuleDirPath(mod, files, report.config.resolveModuleDir)
        const metrics = collectModuleKillMetrics(files, dirPath, report, indexes)
        const entry = classifyModuleKillSignal(mod, dirPath, metrics, report.git.available)
        if (entry) entries.push(entry)
    }

    const SIGNAL_RANK: Record<KillSignalKind, number> = {
        'rewrite-candidate': 0,
        'local-replace': 1,
        watch: 2,
    }
    return entries.sort((a, b) =>
        SIGNAL_RANK[a.signal] - SIGNAL_RANK[b.signal]
        || b.entropyScore - a.entropyScore
        || a.module.localeCompare(b.module),
    )
}

function collapseWhitespace(s: string): string {
    return s.replace(/\s+/g, ' ').trim()
}

function truncateText(s: string, maxLen: number): string {
    return s.length <= maxLen ? s : `${s.slice(0, maxLen - 3)}...`
}

type ExportSigEntry = { kind: string, line: number, signature: string }

function nodeText(sf: ts.SourceFile, node: ts.Node): string {
    return collapseWhitespace(node.getText(sf))
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
    return ts.canHaveModifiers(node) && (ts.getModifiers(node)?.some(m => m.kind === kind) ?? false)
}

function formatTypeParams(sf: ts.SourceFile, typeParameters?: ts.NodeArray<ts.TypeParameterDeclaration>): string {
    return typeParameters ? `<${typeParameters.map(t => nodeText(sf, t)).join(', ')}>` : ''
}

function formatParamList(sf: ts.SourceFile, parameters: ts.NodeArray<ts.ParameterDeclaration>): string {
    return parameters.map(p => nodeText(sf, p)).join(', ')
}

function formatFunctionDeclSignature(sf: ts.SourceFile, node: ts.FunctionDeclaration): string {
    const isAsync = hasModifier(node, ts.SyntaxKind.AsyncKeyword) ? 'async ' : ''
    const name = node.name?.text ?? 'default'
    const tp = formatTypeParams(sf, node.typeParameters)
    const params = formatParamList(sf, node.parameters)
    const ret = node.type ? `: ${nodeText(sf, node.type)}` : ''
    return truncateText(`${isAsync}function ${name}${tp}(${params})${ret}`, 220)
}

function formatVariableDeclSignature(sf: ts.SourceFile, node: ts.VariableDeclaration, name: string): string {
    if (node.type) {
        return truncateText(`const ${name}: ${nodeText(sf, node.type)}`, 220)
    }
    const init = node.initializer
    if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
        const isAsync = hasModifier(init, ts.SyntaxKind.AsyncKeyword) ? 'async ' : ''
        const tp = formatTypeParams(sf, init.typeParameters)
        const params = formatParamList(sf, init.parameters)
        const ret = init.type ? `: ${nodeText(sf, init.type)}` : ''
        return truncateText(`const ${name} = ${isAsync}${tp}(${params})${ret} => ...`, 220)
    }
    return truncateText(`const ${name} = ${init ? nodeText(sf, init) : 'unknown'}`, 160)
}

function formatPublicClassMember(sf: ts.SourceFile, m: ts.ClassElement): string | null {
    if (hasModifier(m, ts.SyntaxKind.PrivateKeyword) || hasModifier(m, ts.SyntaxKind.ProtectedKeyword)) {
        return null
    }
    if (ts.isConstructorDeclaration(m)) {
        return `constructor(${formatParamList(sf, m.parameters)})`
    }
    if (ts.isMethodDeclaration(m) && m.name) {
        const isAsync = hasModifier(m, ts.SyntaxKind.AsyncKeyword) ? 'async ' : ''
        const ret = m.type ? `: ${nodeText(sf, m.type)}` : ''
        return `${isAsync}${nodeText(sf, m.name)}(${formatParamList(sf, m.parameters)})${ret}`
    }
    if (ts.isGetAccessorDeclaration(m) && m.name) {
        const ret = m.type ? `: ${nodeText(sf, m.type)}` : ''
        return `get ${nodeText(sf, m.name)}()${ret}`
    }
    if (ts.isPropertyDeclaration(m) && m.name && m.type) {
        return `${nodeText(sf, m.name)}: ${nodeText(sf, m.type)}`
    }
    return null
}

function formatClassDeclSignature(sf: ts.SourceFile, node: ts.ClassDeclaration): string {
    const name = node.name?.text ?? 'default'
    const tp = formatTypeParams(sf, node.typeParameters)
    const members: string[] = []
    for (const m of node.members) {
        const formatted = formatPublicClassMember(sf, m)
        if (formatted) members.push(formatted)
    }
    const shown = members.slice(0, 8).join('; ')
    const more = members.length > 8 ? `; /* +${members.length - 8} members */` : ''
    return truncateText(`class ${name}${tp} { ${shown}${more} }`, 260)
}

function extractDeclarationSignature(sf: ts.SourceFile, node: ts.Node): string {
    if (ts.isFunctionDeclaration(node)) return formatFunctionDeclSignature(sf, node)
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
        return formatVariableDeclSignature(sf, node, node.name.text)
    }
    if (ts.isClassDeclaration(node)) return formatClassDeclSignature(sf, node)
    if (ts.isInterfaceDeclaration(node)) {
        const tp = formatTypeParams(sf, node.typeParameters)
        const members = node.members.slice(0, 8).map(m => nodeText(sf, m)).join('; ')
        const more = node.members.length > 8 ? `; /* +${node.members.length - 8} fields */` : ''
        return truncateText(`interface ${node.name.text}${tp} { ${members}${more} }`, 260)
    }
    if (ts.isTypeAliasDeclaration(node)) {
        const tp = formatTypeParams(sf, node.typeParameters)
        return truncateText(`type ${node.name.text}${tp} = ${nodeText(sf, node.type)}`, 240)
    }
    if (ts.isEnumDeclaration(node)) {
        const members = node.members.slice(0, 8).map(m => nodeText(sf, m.name)).join(', ')
        const more = node.members.length > 8 ? `, +${node.members.length - 8}` : ''
        return truncateText(`enum ${node.name.text} { ${members}${more} }`, 200)
    }
    return truncateText(nodeText(sf, node), 180)
}

function lineOfNode(sf: ts.SourceFile, node: ts.Node): number {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
}

function recordNamedOrDefaultExport(
    sf: ts.SourceFile,
    stmt: ts.FunctionDeclaration | ts.ClassDeclaration,
    kind: 'fn' | 'class',
    isExp: boolean,
    isDef: boolean,
    localDecls: Map<string, ExportSigEntry>,
    exported: Map<string, ExportSigEntry>,
): void {
    const name = isDef ? 'default' : stmt.name?.text
    if (!name) return
    const entry: ExportSigEntry = { kind, line: lineOfNode(sf, stmt), signature: extractDeclarationSignature(sf, stmt) }
    if (stmt.name) localDecls.set(stmt.name.text, entry)
    if (isExp) exported.set(name, entry)
}

function recordVariableStatementExports(
    sf: ts.SourceFile,
    stmt: ts.VariableStatement,
    isExp: boolean,
    localDecls: Map<string, ExportSigEntry>,
    exported: Map<string, ExportSigEntry>,
): void {
    for (const decl of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name)) continue
        const isFnInit = decl.initializer && (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
        const entry: ExportSigEntry = {
            kind: isFnInit ? 'fn' : 'const',
            line: lineOfNode(sf, decl),
            signature: extractDeclarationSignature(sf, decl),
        }
        localDecls.set(decl.name.text, entry)
        if (isExp) exported.set(decl.name.text, entry)
    }
}

function recordExplicitExportStmt(
    sf: ts.SourceFile,
    stmt: ts.Statement,
    localDecls: ReadonlyMap<string, ExportSigEntry>,
    exported: Map<string, ExportSigEntry>,
): void {
    if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
            const localName = (el.propertyName ?? el.name).text
            const expName = el.name.text
            const found = localDecls.get(localName)
            exported.set(expName, found ?? { kind: 'export', line: lineOfNode(sf, el), signature: `export { ${expName} }` })
        }
        return
    }
    if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
        if (ts.isIdentifier(stmt.expression) && localDecls.has(stmt.expression.text)) {
            exported.set('default', localDecls.get(stmt.expression.text)!)
            return
        }
        exported.set('default', {
            kind: 'default',
            line: lineOfNode(sf, stmt),
            signature: truncateText(`export default ${nodeText(sf, stmt.expression)}`, 180),
        })
    }
}

function recordTypeOrEnumDecl(
    sf: ts.SourceFile,
    stmt: ts.InterfaceDeclaration | ts.TypeAliasDeclaration | ts.EnumDeclaration,
    kind: 'interface' | 'type' | 'enum',
    isExp: boolean,
    localDecls: Map<string, ExportSigEntry>,
    exported: Map<string, ExportSigEntry>,
): void {
    const entry: ExportSigEntry = { kind, line: lineOfNode(sf, stmt), signature: extractDeclarationSignature(sf, stmt) }
    localDecls.set(stmt.name.text, entry)
    if (isExp) exported.set(stmt.name.text, entry)
}

export function extractExportSignaturesFromSource(rel: string, text: string): Map<string, ExportSigEntry> {
    const scriptKind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, scriptKind)
    const localDecls = new Map<string, ExportSigEntry>()
    const exported = new Map<string, ExportSigEntry>()

    for (const stmt of sf.statements) {
        const isExp = hasModifier(stmt, ts.SyntaxKind.ExportKeyword)
        const isDef = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword)

        if (ts.isFunctionDeclaration(stmt)) {
            recordNamedOrDefaultExport(sf, stmt, 'fn', isExp, isDef, localDecls, exported)
        }
        else if (ts.isClassDeclaration(stmt)) {
            recordNamedOrDefaultExport(sf, stmt, 'class', isExp, isDef, localDecls, exported)
        }
        else if (ts.isInterfaceDeclaration(stmt)) {
            recordTypeOrEnumDecl(sf, stmt, 'interface', isExp, localDecls, exported)
        }
        else if (ts.isTypeAliasDeclaration(stmt)) {
            recordTypeOrEnumDecl(sf, stmt, 'type', isExp, localDecls, exported)
        }
        else if (ts.isEnumDeclaration(stmt)) {
            recordTypeOrEnumDecl(sf, stmt, 'enum', isExp, localDecls, exported)
        }
        else if (ts.isVariableStatement(stmt)) {
            recordVariableStatementExports(sf, stmt, isExp, localDecls, exported)
        }
        else {
            recordExplicitExportStmt(sf, stmt, localDecls, exported)
        }
    }

    return exported
}

const FS_IO_METHODS = new Set([
    'readFileSync', 'writeFileSync', 'appendFileSync', 'renameSync', 'unlinkSync', 'rmSync', 'mkdirSync',
    'readFile', 'writeFile', 'appendFile', 'rename', 'unlink', 'rm', 'mkdir', 'open', 'createWriteStream',
    'createReadStream', 'watch', 'watchFile',
])
const CHILD_PROC_METHODS = new Set(['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'])
const IPC_METHODS = new Set(['handle', 'on', 'once', 'invoke', 'send', 'sendSync', 'postMessage'])
const NET_METHODS = new Set(['createServer', 'createConnection', 'connect', 'request', 'get'])
const STORAGE_OBJECTS = new Set(['localStorage', 'sessionStorage', 'indexedDB'])

function firstStringArg(args: ts.NodeArray<ts.Expression>): string | undefined {
    for (const a of args.slice(0, 2)) {
        if (ts.isStringLiteral(a) || ts.isNoSubstitutionTemplateLiteral(a)) {
            return truncateText(a.text, 60)
        }
    }
    return undefined
}

interface SideEffectImportSets {
    fsAliases: Set<string>
    fsDirectFns: Set<string>
    cpAliases: Set<string>
    cpDirectFns: Set<string>
    netAliases: Set<string>
    netDirectFns: Set<string>
}

const FS_MODULE_SPECS = new Set(['fs', 'node:fs', 'fs/promises', 'node:fs/promises'])
const CP_MODULE_SPECS = new Set(['child_process', 'node:child_process'])
const NET_MODULE_SPECS = new Set(['http', 'node:http', 'https', 'node:https', 'net', 'node:net'])

function classifySideEffectModule(mod: string): 'fs' | 'cp' | 'net' | null {
    if (FS_MODULE_SPECS.has(mod)) return 'fs'
    if (CP_MODULE_SPECS.has(mod)) return 'cp'
    if (NET_MODULE_SPECS.has(mod)) return 'net'
    return null
}

function collectSideEffectImports(sf: ts.SourceFile): SideEffectImportSets {
    const sets: SideEffectImportSets = {
        fsAliases: new Set<string>(),
        fsDirectFns: new Set<string>(),
        cpAliases: new Set<string>(),
        cpDirectFns: new Set<string>(),
        netAliases: new Set<string>(),
        netDirectFns: new Set<string>(),
    }
    const aliasBuckets = { fs: sets.fsAliases, cp: sets.cpAliases, net: sets.netAliases }
    const directBuckets = { fs: sets.fsDirectFns, cp: sets.cpDirectFns, net: sets.netDirectFns }

    for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
        const clause = stmt.importClause
        if (!clause) continue
        const category = classifySideEffectModule(stmt.moduleSpecifier.text)
        if (!category) continue

        if (clause.name) aliasBuckets[category].add(clause.name.text)
        const nb = clause.namedBindings
        if (nb && ts.isNamespaceImport(nb)) {
            aliasBuckets[category].add(nb.name.text)
        }
        else if (nb && ts.isNamedImports(nb)) {
            for (const el of nb.elements) directBuckets[category].add(el.name.text)
        }
    }
    return sets
}

function matchIdentifierSideEffect(
    rel: string,
    line: number,
    name: string,
    args: ts.NodeArray<ts.Expression>,
    imports: SideEffectImportSets,
): SideEffectAnchor | null {
    if (imports.fsDirectFns.has(name) && FS_IO_METHODS.has(name)) {
        return { kind: 'fs', file: rel, line, api: name, detail: firstStringArg(args) }
    }
    if (imports.cpDirectFns.has(name) && CHILD_PROC_METHODS.has(name)) {
        return { kind: 'process', file: rel, line, api: name, detail: firstStringArg(args) }
    }
    if (imports.netDirectFns.has(name) && NET_METHODS.has(name)) {
        return { kind: 'network', file: rel, line, api: name, detail: firstStringArg(args) }
    }
    if (name === 'fetch') {
        return { kind: 'network', file: rel, line, api: 'fetch', detail: firstStringArg(args) }
    }
    return null
}

function isIpcTarget(baseObj: string, targetText: string): boolean {
    return baseObj === 'ipcMain'
        || baseObj === 'ipcRenderer'
        || targetText.endsWith('webContents')
        || targetText.endsWith('.ipc')
}

function matchPropertySideEffect(
    sf: ts.SourceFile,
    rel: string,
    line: number,
    expr: ts.PropertyAccessExpression,
    args: ts.NodeArray<ts.Expression>,
    imports: SideEffectImportSets,
): SideEffectAnchor | null {
    const method = expr.name.text
    const targetText = expr.expression.getText(sf)
    const baseObj = ts.isIdentifier(expr.expression) ? expr.expression.text : ''

    if ((imports.fsAliases.has(baseObj) || targetText.endsWith('.promises')) && FS_IO_METHODS.has(method)) {
        return { kind: 'fs', file: rel, line, api: `${targetText}.${method}`, detail: firstStringArg(args) }
    }
    if (imports.cpAliases.has(baseObj) && CHILD_PROC_METHODS.has(method)) {
        return { kind: 'process', file: rel, line, api: `${baseObj}.${method}`, detail: firstStringArg(args) }
    }
    if (imports.netAliases.has(baseObj) && NET_METHODS.has(method)) {
        return { kind: 'network', file: rel, line, api: `${baseObj}.${method}`, detail: firstStringArg(args) }
    }
    if (IPC_METHODS.has(method) && isIpcTarget(baseObj, targetText)) {
        return { kind: 'ipc', file: rel, line, api: `${targetText}.${method}`, detail: firstStringArg(args) }
    }
    if (STORAGE_OBJECTS.has(baseObj)) {
        return { kind: 'storage', file: rel, line, api: `${baseObj}.${method}`, detail: firstStringArg(args) }
    }
    return null
}

function inspectNodeSideEffect(
    sf: ts.SourceFile,
    rel: string,
    node: ts.Node,
    imports: SideEffectImportSets,
): SideEffectAnchor | null {
    if (ts.isCallExpression(node)) {
        const expr = node.expression
        const line = lineOfNode(sf, node)
        if (ts.isIdentifier(expr)) {
            return matchIdentifierSideEffect(rel, line, expr.text, node.arguments, imports)
        }
        if (ts.isPropertyAccessExpression(expr)) {
            return matchPropertySideEffect(sf, rel, line, expr, node.arguments, imports)
        }
        return null
    }
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'WebSocket') {
        return {
            kind: 'network',
            file: rel,
            line: lineOfNode(sf, node),
            api: 'new WebSocket',
            detail: node.arguments ? firstStringArg(node.arguments) : undefined,
        }
    }
    return null
}

export function extractSideEffectsFromSource(rel: string, text: string): SideEffectAnchor[] {
    const scriptKind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, scriptKind)
    const imports = collectSideEffectImports(sf)

    const anchors: SideEffectAnchor[] = []
    const seen = new Set<string>()
    const walk = (node: ts.Node) => {
        const anchor = inspectNodeSideEffect(sf, rel, node, imports)
        if (anchor) {
            const key = `${anchor.kind}|${anchor.file}|${anchor.line}|${anchor.api}`
            if (!seen.has(key)) {
                seen.add(key)
                anchors.push(anchor)
            }
        }
        ts.forEachChild(node, walk)
    }
    walk(sf)

    return anchors
}

const FIX_COMMIT_PATTERN = /\b(fix|fixed|fixes|bug|race|crash|leak|regress|regression|revert|guard|corrupt|flicker|stale|deadlock|hang|oom|prevent|avoid)\b|修|防|避免|竞态|闪烁|丢|崩|死锁|兜底|回退/i

function collectFixCommits(root: string, scopePath: string): { commits: FixCommitFact[], scanned: number } {
    if (!scopePath) return { commits: [], scanned: 0 }
    try {
        const raw = execFileSync(
            'git',
            ['log', '--no-merges', '--max-count=80', '--format=%h\t%cs\t%s', '--', scopePath],
            { cwd: root, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] },
        )
        const lines = raw.split('\n').filter(Boolean)
        const commits: FixCommitFact[] = []
        for (const line of lines) {
            const [sha, date, ...rest] = line.split('\t')
            const subject = rest.join('\t').trim()
            if (!sha || !subject) continue
            if (FIX_COMMIT_PATTERN.test(subject)) {
                commits.push({ sha, date: date ?? '', subject: truncateText(subject, 160) })
                if (commits.length >= 20) break
            }
        }
        return { commits, scanned: lines.length }
    }
    catch {
        return { commits: [], scanned: 0 }
    }
}

function addToStringSetMap(map: Map<string, Set<string>>, key: string, value: string): void {
    let set = map.get(key)
    if (!set) {
        set = new Set<string>()
        map.set(key, set)
    }
    set.add(value)
}

function readSourceText(root: string, rel: string, provided?: ReadonlyMap<string, string>): string | undefined {
    const existing = provided?.get(rel)
    if (existing !== undefined) return existing
    try {
        return fs.readFileSync(path.join(root, rel), 'utf8')
    }
    catch {
        return undefined
    }
}

function loadScopeSources(
    root: string,
    scopeFiles: ReadonlySet<string>,
    provided?: ReadonlyMap<string, string>,
): { sources: Map<string, string>, totalLines: number } {
    const sources = new Map<string, string>()
    let totalLines = 0
    for (const rel of scopeFiles) {
        const text = readSourceText(root, rel, provided)
        if (text === undefined) continue
        sources.set(rel, text)
        totalLines += text.split('\n').length
    }
    return { sources, totalLines }
}

function indexScopeImportCallers(
    report: ArchReport,
    scopeFiles: ReadonlySet<string>,
): {
    externalCallersByExport: Map<string, Set<string>>
    internalCallersByExport: Map<string, Set<string>>
    wildcardImportedFiles: Set<string>
} {
    const externalCallersByExport = new Map<string, Set<string>>()
    const internalCallersByExport = new Map<string, Set<string>>()
    const wildcardImportedFiles = new Set<string>()

    for (const [fromFile, targetMap] of report.graph.fileImportSymbols) {
        const isExternalCaller = !scopeFiles.has(fromFile)
        for (const [toFile, syms] of targetMap) {
            if (!scopeFiles.has(toFile)) continue
            for (const sym of syms) {
                if (sym === '*') {
                    if (isExternalCaller) wildcardImportedFiles.add(toFile)
                    continue
                }
                const bucket = isExternalCaller ? externalCallersByExport : internalCallersByExport
                addToStringSetMap(bucket, `${toFile}::${sym}`, fromFile)
            }
        }
    }
    return { externalCallersByExport, internalCallersByExport, wildcardImportedFiles }
}

function recordExternalFileTypeImports(
    extFile: string,
    extText: string,
    scopeFiles: ReadonlySet<string>,
    resolveScopeEdge: (fromRel: string, spec: string) => string | null,
    externalCallersByExport: Map<string, Set<string>>,
    wildcardImportedFiles: Set<string>,
): void {
    const sf = ts.createSourceFile(extFile, extText, ts.ScriptTarget.Latest, false)
    for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
        const target = resolveScopeEdge(extFile, stmt.moduleSpecifier.text)
        if (!target || !scopeFiles.has(target)) continue
        const clause = stmt.importClause
        if (!clause) continue

        if (clause.isTypeOnly && clause.name) {
            addToStringSetMap(externalCallersByExport, `${target}::default`, extFile)
        }
        const nb = clause.namedBindings
        if (nb && ts.isNamedImports(nb)) {
            for (const el of nb.elements) {
                if (clause.isTypeOnly || el.isTypeOnly) {
                    addToStringSetMap(externalCallersByExport, `${target}::${(el.propertyName ?? el.name).text}`, extFile)
                }
            }
        }
        else if (nb && ts.isNamespaceImport(nb) && clause.isTypeOnly) {
            wildcardImportedFiles.add(target)
        }
    }
}

function recordExternalTypeImports(
    root: string,
    report: ArchReport,
    scopeFiles: ReadonlySet<string>,
    providedSources: ReadonlyMap<string, string> | undefined,
    externalCallersByExport: Map<string, Set<string>>,
    wildcardImportedFiles: Set<string>,
): void {
    // Also capture `import type { Foo }` / inline `type Foo` from external files pointing into scope
    // (`fileImportSymbols` tracks runtime value imports; type contracts are equally binding for v2).
    const externalTypeImporters = new Set<string>()
    for (const edge of report.graph.fileEdges) {
        if (!edge.external && !scopeFiles.has(edge.from) && scopeFiles.has(edge.to)) {
            externalTypeImporters.add(edge.from)
        }
    }
    const scopeFileSet = new Set(report.graph.files)
    const resolveScopeEdge = createResolver(scopeFileSet, report.config.aliases)
    for (const extFile of externalTypeImporters) {
        const extText = readSourceText(root, extFile, providedSources)
        if (extText === undefined) continue
        recordExternalFileTypeImports(extFile, extText, scopeFiles, resolveScopeEdge, externalCallersByExport, wildcardImportedFiles)
    }
}

function collectScopeExportContracts(
    root: string,
    report: ArchReport,
    scopeFiles: ReadonlySet<string>,
    sources: ReadonlyMap<string, string>,
    providedSources: ReadonlyMap<string, string> | undefined,
): {
    exportedSymbolCount: number
    internalOnlyExportCount: number
    externalContracts: ExternalContractItem[]
    testOnlyInScope: { file: string, symbol: string, line: number, testFiles: string[] }[]
} {
    const signaturesByFile = new Map<string, Map<string, ExportSigEntry>>()
    for (const [rel, text] of sources) {
        signaturesByFile.set(rel, extractExportSignaturesFromSource(rel, text))
    }

    const { externalCallersByExport, internalCallersByExport, wildcardImportedFiles } = indexScopeImportCallers(report, scopeFiles)
    recordExternalTypeImports(root, report, scopeFiles, providedSources, externalCallersByExport, wildcardImportedFiles)

    const testOnlyInScope = report.apiHygiene.testOnlyExports
        .filter(t => scopeFiles.has(t.file))
        .map(t => ({ file: t.file, symbol: t.symbol, line: t.line, testFiles: t.testFiles }))
    const testOnlyKeys = new Set(testOnlyInScope.map(t => `${t.file}::${t.symbol}`))

    const externalContracts: ExternalContractItem[] = []
    let exportedSymbolCount = 0
    let internalOnlyExportCount = 0

    for (const [rel, sigMap] of signaturesByFile) {
        for (const [sym, info] of sigMap) {
            exportedSymbolCount++
            const key = `${rel}::${sym}`
            const extCallers = externalCallersByExport.get(key)
            if (extCallers && extCallers.size > 0) {
                const callers = [...extCallers].sort()
                externalContracts.push({
                    file: rel,
                    symbol: sym,
                    kind: info.kind,
                    line: info.line,
                    signature: info.signature,
                    externalCallerCount: callers.length,
                    sampleCallers: callers.slice(0, 6),
                })
            }
            else if (wildcardImportedFiles.has(rel)) {
                externalContracts.push({
                    file: rel,
                    symbol: sym,
                    kind: info.kind,
                    line: info.line,
                    signature: info.signature,
                    externalCallerCount: 1,
                    sampleCallers: ['(namespace/star import)'],
                })
            }
            else if (!testOnlyKeys.has(key) && (internalCallersByExport.get(key)?.size ?? 0) > 0) {
                internalOnlyExportCount++
            }
        }
    }

    externalContracts.sort((a, b) =>
        b.externalCallerCount - a.externalCallerCount
        || a.file.localeCompare(b.file)
        || a.line - b.line,
    )
    return { exportedSymbolCount, internalOnlyExportCount, externalContracts, testOnlyInScope }
}

function collectUpstreamDependencies(
    report: ArchReport,
    scopeFiles: ReadonlySet<string>,
): { upstreamPackages: UpstreamPackageDep[], upstreamModules: UpstreamModuleDep[] } {
    const pkgFiles = new Map<string, Set<string>>()
    const modEdgeMap = new Map<string, { edgeCount: number, illegalEdgeCount: number, targets: Set<string> }>()
    const illegalEdgeKey = new Set(report.violations.map(v => `${v.from}|${v.to}|${v.line}`))

    for (const edge of report.graph.fileEdges) {
        if (!scopeFiles.has(edge.from)) continue
        if (edge.external) {
            const pkg = edge.spec.startsWith('@')
                ? edge.spec.split('/').slice(0, 2).join('/')
                : edge.spec.split('/')[0]
            addToStringSetMap(pkgFiles, pkg, edge.from)
            continue
        }
        if (scopeFiles.has(edge.to)) continue
        const targetMod = report.config.classifyFile(edge.to).module
        let acc = modEdgeMap.get(targetMod)
        if (!acc) {
            acc = { edgeCount: 0, illegalEdgeCount: 0, targets: new Set<string>() }
            modEdgeMap.set(targetMod, acc)
        }
        acc.edgeCount++
        acc.targets.add(edge.to)
        if (illegalEdgeKey.has(`${edge.from}|${edge.to}|${edge.line}`)) {
            acc.illegalEdgeCount++
        }
    }

    const upstreamPackages: UpstreamPackageDep[] = [...pkgFiles.entries()]
        .map(([pkg, set]) => ({ pkg, fileCount: set.size }))
        .sort((a, b) => b.fileCount - a.fileCount || a.pkg.localeCompare(b.pkg))

    const upstreamModules: UpstreamModuleDep[] = [...modEdgeMap.entries()]
        .map(([module, acc]) => ({
            module,
            edgeCount: acc.edgeCount,
            illegalEdgeCount: acc.illegalEdgeCount,
            sampleTargets: [...acc.targets].sort().slice(0, 4),
        }))
        .sort((a, b) => b.illegalEdgeCount - a.illegalEdgeCount || b.edgeCount - a.edgeCount || a.module.localeCompare(b.module))

    return { upstreamPackages, upstreamModules }
}

function collectScopeSideEffects(
    sources: ReadonlyMap<string, string>,
    report: ArchReport,
    scopeFiles: ReadonlySet<string>,
): SideEffectAnchor[] {
    const sideEffects: SideEffectAnchor[] = []
    for (const [rel, text] of sources) {
        sideEffects.push(...extractSideEffectsFromSource(rel, text))
    }
    for (const sw of report.graph.sharedStateWriters) {
        if (!scopeFiles.has(sw.file)) continue
        sideEffects.push({
            kind: 'shared-mutable-state',
            file: sw.file,
            line: sw.line,
            api: sw.container ? `${sw.container}.${sw.stateName}` : sw.stateName,
            detail: `${sw.writers.length} writer(s): ${sw.writers.slice(0, 4).join(', ')}`,
        })
    }
    const SIDE_KIND_RANK: Record<SideEffectKind, number> = {
        fs: 0,
        ipc: 1,
        process: 2,
        storage: 3,
        network: 4,
        'shared-mutable-state': 5,
    }
    return sideEffects.sort((a, b) =>
        SIDE_KIND_RANK[a.kind] - SIDE_KIND_RANK[b.kind]
        || a.file.localeCompare(b.file)
        || a.line - b.line,
    )
}

function computeScopeV1Rot(report: ArchReport, scope: ResolvedScope): ModuleGenePackage['v1Rot'] {
    const scopeFiles = scope.files
    return {
        violationsOut: report.violations.filter(v => scopeFiles.has(v.from)).length,
        violationsIn: report.violations.filter(v => scopeFiles.has(v.to) && !scopeFiles.has(v.from)).length,
        fileCycles: report.staticFileCycles.filter(c => c.some(f => scopeFiles.has(f))).length
            + report.dynamicFileCycles.filter(c => c.some(f => scopeFiles.has(f))).length,
        symbolCycles: report.internalSymbolCycles.filter(c => c.file && scopeFiles.has(c.file)).length
            + report.crossFileSymbolCycles.filter(c => c.symbols.some(s => scopeFiles.has(s.split('::')[0]))).length,
        multiWriters: report.multiWriters.filter(m => scopeFiles.has(m.file)).length,
        splitContainers: report.splitContainers.filter(s => scopeFiles.has(s.file)).length,
        splitExports: report.splitExports.filter(s => scopeFiles.has(s.file)).length,
        fanOut: report.fanOut.filter(f => scopeFiles.has(f.file)).length,
        hotFunctions: report.hotFunctions.filter(h => scopeFiles.has(h.file)).length,
        clones: report.dupes.groups.filter(g => g.instances.some(i => scopeFiles.has(i.file))).length,
        shallowDirs: report.shallowDirs.filter(s => !scope.path || s.dir === scope.path || s.dir.startsWith(`${scope.path}/`)).length,
        reactArch: report.reactHealth.propDrilling.filter(p => p.hops.some(s => scopeFiles.has(s.file))).length
            + report.reactHealth.thinWrappers.filter(w => scopeFiles.has(w.file)).length
            + report.reactHealth.unusedProps.filter(u => scopeFiles.has(u.file)).length
            + report.reactHealth.unrenderedComponents.filter(u => scopeFiles.has(u.file)).length,
        reactGraph: report.reactGraph.componentSplits.filter(r => scopeFiles.has(r.file)).length
            + report.reactGraph.effectCycles.filter(r => scopeFiles.has(r.file)).length
            + report.reactGraph.derivedStateEffects.filter(r => scopeFiles.has(r.file)).length
            + report.reactGraph.stateMultiWriters.filter(r => scopeFiles.has(r.file)).length
            + report.reactGraph.wideSubscriptions.filter(r => scopeFiles.has(r.file)).length
            + report.frontend.renderBugs.filter(r => scopeFiles.has(r.file)).length
            + report.frontend.memoLeaks.filter(r => scopeFiles.has(r.file)).length
            + report.frontend.effectHazards.filter(r => scopeFiles.has(r.file)).length
            + report.frontend.perfBugs.filter(r => scopeFiles.has(r.file)).length,
        constantParams: report.apiHygiene.constantParams.filter(c => scopeFiles.has(c.file)).length,
    }
}

function collectScopeReactGenes(report: ArchReport, scopeFiles: ReadonlySet<string>): ReactComponentGene[] {
    return report.reactGraph.anatomies
        .filter(a => scopeFiles.has(a.file))
        .map(a => ({
            file: a.file,
            name: a.name,
            kind: a.kind,
            line: a.line,
            props: a.props,
            subscriptions: a.subscriptions.map(s => ({
                hookName: s.hookName,
                fields: s.selectedFields,
                hasSelector: s.hasSelector,
            })),
            stateCount: a.states.filter(s => !s.isDomRef).length,
            effectCount: a.behaviors.filter(b => b.kind === 'effect' || b.kind === 'layoutEffect').length,
            lcom4: a.lcom4,
            renderedChildren: a.renderedChildren,
        }))
        .sort((a, b) => b.lcom4 - a.lcom4 || b.stateCount - a.stateCount || a.file.localeCompare(b.file))
}

function collectScopeStateContracts(report: ArchReport, scopeFiles: ReadonlySet<string>): StateContractGene[] {
    const entityById = new Map(report.stateIr.entities.map(e => [e.id, e]))
    const extReadersByEntity = new Map<string, Set<string>>()
    const extWritersByEntity = new Map<string, Set<string>>()

    for (const r of report.stateIr.reads) {
        if (!scopeFiles.has(r.file)) addToStringSetMap(extReadersByEntity, r.entityId, r.file)
    }
    for (const w of report.stateIr.writes) {
        if (!scopeFiles.has(w.file)) addToStringSetMap(extWritersByEntity, w.entityId, w.file)
    }

    const stateContracts: StateContractGene[] = []
    const seenStateContract = new Set<string>()
    for (const e of report.stateIr.entities) {
        if (!scopeFiles.has(e.file)) continue
        const extR = extReadersByEntity.get(e.id)?.size ?? 0
        const extW = extWritersByEntity.get(e.id)?.size ?? 0
        if (extR === 0 && extW === 0 && !e.exported) continue
        seenStateContract.add(`owned:${e.id}`)
        stateContracts.push({
            library: e.library,
            name: e.name,
            file: e.file,
            line: e.line,
            role: 'owned',
            externalReaders: extR,
            externalWriters: extW,
        })
    }
    for (const w of report.stateIr.writes) {
        if (!scopeFiles.has(w.file)) continue
        const e = entityById.get(w.entityId)
        if (!e || scopeFiles.has(e.file) || seenStateContract.has(`write:${e.id}`)) continue
        seenStateContract.add(`write:${e.id}`)
        stateContracts.push({
            library: e.library,
            name: e.name,
            file: e.file,
            line: e.line,
            role: 'write',
            externalReaders: extReadersByEntity.get(e.id)?.size ?? 0,
            externalWriters: extWritersByEntity.get(e.id)?.size ?? 0,
        })
    }
    for (const r of report.stateIr.reads) {
        if (!scopeFiles.has(r.file)) continue
        const e = entityById.get(r.entityId)
        if (!e || scopeFiles.has(e.file) || seenStateContract.has(`write:${e.id}`) || seenStateContract.has(`read:${e.id}`)) continue
        seenStateContract.add(`read:${e.id}`)
        stateContracts.push({
            library: e.library,
            name: e.name,
            file: e.file,
            line: e.line,
            role: 'read',
            externalReaders: extReadersByEntity.get(e.id)?.size ?? 0,
            externalWriters: extWritersByEntity.get(e.id)?.size ?? 0,
        })
    }
    return stateContracts.sort((a, b) => a.role.localeCompare(b.role) || b.externalReaders - a.externalReaders || a.name.localeCompare(b.name))
}

export function distillModule(
    root: string,
    report: ArchReport,
    scope: ResolvedScope,
    testPortability: TestPortabilityReport,
    opts: { sources?: ReadonlyMap<string, string>, includeGitLog?: boolean } = {},
): ModuleGenePackage {
    const scopeFiles = scope.files
    const { sources, totalLines } = loadScopeSources(root, scopeFiles, opts.sources)

    // 1. Collect all exports in scope and find which ones are imported by files OUTSIDE scope
    const {
        exportedSymbolCount,
        internalOnlyExportCount,
        externalContracts,
        testOnlyInScope,
    } = collectScopeExportContracts(root, report, scopeFiles, sources, opts.sources)

    // 2. Upstream dependencies (external npm packages + cross-module internal deps)
    const { upstreamPackages, upstreamModules } = collectUpstreamDependencies(report, scopeFiles)

    // 3. Persistence & side-effect boundaries
    const sideEffects = collectScopeSideEffects(sources, report, scopeFiles)

    // 4. Historical pitfalls (git fix commits + hidden external co-changes)
    const { commits: fixCommits, scanned: fixCommitsScanned } = opts.includeGitLog === false
        ? { commits: [], scanned: 0 }
        : collectFixCommits(root, scope.path)

    const hiddenExternalCoChanges = report.git.hiddenCoChanges
        .filter(p => scopeFiles.has(p.fileA) !== scopeFiles.has(p.fileB))
        .map(p => ({
            localFile: scopeFiles.has(p.fileA) ? p.fileA : p.fileB,
            externalFile: scopeFiles.has(p.fileA) ? p.fileB : p.fileA,
            sharedCommits: p.sharedRevisions,
            degree: p.degree,
        }))
        .sort((a, b) => b.degree - a.degree || b.sharedCommits - a.sharedCommits)

    // 5. Verification seeds vs white-box tests
    const portabilityByFile = new Map<string, TestPortabilityEntry>()
    for (const e of testPortability.entries) portabilityByFile.set(e.file, e)
    const allTests = collectTestsForFiles(scopeFiles, report, portabilityByFile)
    const seedTests = allTests.filter(t => t.classification === 'seed')
    const mixedTests = allTests.filter(t => t.classification === 'mixed')
    const whiteBoxTests = allTests.filter(t => t.classification === 'white-box')
    const untestedHotspots = report.untestedHotspots.filter(u => scopeFiles.has(u.file))

    const directSeeds = seedTests.filter(t => t.coverage === 'direct')
    const cmdTargets = (directSeeds.length > 0 ? directSeeds : seedTests).slice(0, 12).map(t => t.file)
    const seedTestCommand = cmdTargets.length > 0 ? `bunx vitest run ${cmdTargets.join(' ')}` : null

    // 6. v1 structural rot ledger, React genes, and state contracts
    const v1Rot = computeScopeV1Rot(report, scope)
    const reactGenes = collectScopeReactGenes(report, scopeFiles)
    const stateContracts = collectScopeStateContracts(report, scopeFiles)
    const killSignal = report.killSignals.find(k => k.dirPath === scope.path || k.module === scope.path)

    return {
        scopePath: scope.path,
        scopeKind: scope.kind,
        fileCount: scopeFiles.size,
        totalLines,
        exportedSymbolCount,
        externalContractCount: externalContracts.length,
        internalOnlyExportCount,
        testOnlyExportCount: testOnlyInScope.length,
        killSignal,
        externalContracts,
        testOnlyExports: testOnlyInScope,
        upstreamPackages,
        upstreamModules,
        sideEffects,
        fixCommits,
        fixCommitsScanned,
        hiddenExternalCoChanges,
        seedTests,
        mixedTests,
        whiteBoxTests,
        untestedHotspots,
        seedTestCommand,
        reactGenes,
        ...(stateContracts.length > 0 ? { stateContracts } : {}),
        v1Rot,
    }
}
