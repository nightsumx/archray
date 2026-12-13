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
import { classifyFile } from './rules'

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

export function detectKillSignals(
    report: ArchReport,
    testPortability: TestPortabilityReport,
): KillSignalEntry[] {
    const byModule = new Map<string, string[]>()
    for (const f of report.graph.files) {
        const mod = classifyFile(f, report.config).module
        let list = byModule.get(mod)
        if (!list) {
            list = []
            byModule.set(mod, list)
        }
        list.push(f)
    }

    const portabilityByFile = new Map<string, TestPortabilityEntry>()
    for (const e of testPortability.entries) portabilityByFile.set(e.file, e)

    // Pre-index file-level debt counters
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

    // Pre-index glue signals per file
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

    const entries: KillSignalEntry[] = []

    for (const [mod, files] of byModule) {
        if (files.length < 2) continue
        const fileSet = new Set(files)
        const dirPath = resolveModuleDirPath(mod, files, report.config.resolveModuleDir)

        let debtCount = 0
        let affectedFiles = 0
        let glueSignals = 0
        let totalCommits12m = 0
        for (const f of files) {
            const d = fileDebt.get(f) ?? 0
            if (d > 0) {
                debtCount += d
                affectedFiles++
            }
            glueSignals += fileGlue.get(f) ?? 0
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
            const aIn = fileSet.has(pair.fileA)
            const bIn = fileSet.has(pair.fileB)
            if (aIn !== bIn) externalCoChanges++
        }

        const tests = collectTestsForFiles(fileSet, report, portabilityByFile)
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

        // Check objective multi-dimensional triggers from death-iteration criteria
        let triggerCount = 0
        const reasons: string[] = []
        if (debtCount >= 6 && debtPerFile >= 0.6) {
            triggerCount++
            reasons.push(`debt=${debtCount} (${debtPerFile}/file across ${affectedFiles}/${files.length} files)`)
        }
        else if (debtCount > 0) {
            reasons.push(`debt=${debtCount} (${affectedFiles}/${files.length} files)`)
        }
        if (externalCoChanges >= 3) {
            triggerCount++
            reasons.push(`${externalCoChanges} external hidden co-change(s)`)
        }
        else if (externalCoChanges > 0) {
            reasons.push(`${externalCoChanges} external co-change(s)`)
        }
        if (glueSignals >= 4) {
            triggerCount++
            reasons.push(`${glueSignals} glue/clone/indirection signal(s)`)
        }
        else if (glueSignals > 0) {
            reasons.push(`${glueSignals} glue/clone signal(s)`)
        }
        if (spreadRatio >= 0.4 && totalCommits12m >= 15) {
            triggerCount++
            reasons.push(`spread=${Math.round(spreadRatio * 100)}% with ${totalCommits12m} commits/12m`)
        }
        else if (totalCommits12m > 0) {
            reasons.push(`${totalCommits12m} commits/12m`)
        }

        let signal: KillSignalKind | null = null
        if (files.length >= 3 && triggerCount >= 2 && (totalCommits12m >= 10 || !report.git.available)) {
            signal = 'rewrite-candidate'
        }
        else if (debtCount >= 3 && (affectedFiles <= 2 || spreadRatio < 0.35)) {
            signal = 'local-replace'
        }
        else if (debtCount >= 2 || externalCoChanges >= 2 || glueSignals >= 4) {
            signal = 'watch'
        }
        if (!signal) continue

        let readiness: KillReadiness = 'ready'
        if (seedTestCount === 0 || (untestedHotCount >= 3 && seedTestCount < 2)) {
            readiness = 'needs-seed-tests'
        }
        else if (whiteBoxTestCount > seedTestCount) {
            readiness = 'high-coupling-tests'
        }

        const churnWeight = 1 + Math.log1p(totalCommits12m) * 0.5
        const entropyScore = Math.round(
            ((debtCount * 2 + externalCoChanges * 3 + glueSignals * 1.5 + hotFunctionCount * 2) * churnWeight) * 10,
        ) / 10

        entries.push({
            module: mod,
            dirPath,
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
            entropyScore,
            signal,
            readiness,
            reasons,
        })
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

function extractDeclarationSignature(sf: ts.SourceFile, node: ts.Node): string {
    const textOf = (n: ts.Node) => collapseWhitespace(n.getText(sf))

    if (ts.isFunctionDeclaration(node)) {
        const isAsync = node.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword) ? 'async ' : ''
        const name = node.name?.text ?? 'default'
        const tp = node.typeParameters ? `<${node.typeParameters.map(textOf).join(', ')}>` : ''
        const params = node.parameters.map(textOf).join(', ')
        const ret = node.type ? `: ${textOf(node.type)}` : ''
        return truncateText(`${isAsync}function ${name}${tp}(${params})${ret}`, 220)
    }

    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
        const name = node.name.text
        if (node.type) {
            return truncateText(`const ${name}: ${textOf(node.type)}`, 220)
        }
        const init = node.initializer
        if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
            const isAsync = init.modifiers?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword) ? 'async ' : ''
            const tp = init.typeParameters ? `<${init.typeParameters.map(textOf).join(', ')}>` : ''
            const params = init.parameters.map(textOf).join(', ')
            const ret = init.type ? `: ${textOf(init.type)}` : ''
            return truncateText(`const ${name} = ${isAsync}${tp}(${params})${ret} => ...`, 220)
        }
        return truncateText(`const ${name} = ${init ? textOf(init) : 'unknown'}`, 160)
    }

    if (ts.isClassDeclaration(node)) {
        const name = node.name?.text ?? 'default'
        const tp = node.typeParameters ? `<${node.typeParameters.map(textOf).join(', ')}>` : ''
        const members: string[] = []
        for (const m of node.members) {
            const mods = ts.canHaveModifiers(m) ? ts.getModifiers(m) : undefined
            const isPriv = mods?.some(
                mod => mod.kind === ts.SyntaxKind.PrivateKeyword || mod.kind === ts.SyntaxKind.ProtectedKeyword,
            )
            if (isPriv) continue
            if (ts.isConstructorDeclaration(m)) {
                members.push(`constructor(${m.parameters.map(textOf).join(', ')})`)
            }
            else if (ts.isMethodDeclaration(m) && m.name) {
                const isAsync = m.modifiers?.some(mod => mod.kind === ts.SyntaxKind.AsyncKeyword) ? 'async ' : ''
                const ret = m.type ? `: ${textOf(m.type)}` : ''
                members.push(`${isAsync}${textOf(m.name)}(${m.parameters.map(textOf).join(', ')})${ret}`)
            }
            else if (ts.isGetAccessorDeclaration(m) && m.name) {
                const ret = m.type ? `: ${textOf(m.type)}` : ''
                members.push(`get ${textOf(m.name)}()${ret}`)
            }
            else if (ts.isPropertyDeclaration(m) && m.name && m.type) {
                members.push(`${textOf(m.name)}: ${textOf(m.type)}`)
            }
        }
        const shown = members.slice(0, 8).join('; ')
        const more = members.length > 8 ? `; /* +${members.length - 8} members */` : ''
        return truncateText(`class ${name}${tp} { ${shown}${more} }`, 260)
    }

    if (ts.isInterfaceDeclaration(node)) {
        const name = node.name.text
        const tp = node.typeParameters ? `<${node.typeParameters.map(textOf).join(', ')}>` : ''
        const members = node.members.slice(0, 8).map(textOf).join('; ')
        const more = node.members.length > 8 ? `; /* +${node.members.length - 8} fields */` : ''
        return truncateText(`interface ${name}${tp} { ${members}${more} }`, 260)
    }

    if (ts.isTypeAliasDeclaration(node)) {
        const name = node.name.text
        const tp = node.typeParameters ? `<${node.typeParameters.map(textOf).join(', ')}>` : ''
        return truncateText(`type ${name}${tp} = ${textOf(node.type)}`, 240)
    }

    if (ts.isEnumDeclaration(node)) {
        const name = node.name.text
        const members = node.members.slice(0, 8).map(m => textOf(m.name)).join(', ')
        const more = node.members.length > 8 ? `, +${node.members.length - 8}` : ''
        return truncateText(`enum ${name} { ${members}${more} }`, 200)
    }

    return truncateText(textOf(node), 180)
}

export function extractExportSignaturesFromSource(rel: string, text: string): Map<string, { kind: string, line: number, signature: string }> {
    const scriptKind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, scriptKind)
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1

    const localDecls = new Map<string, { kind: string, line: number, signature: string }>()
    const exported = new Map<string, { kind: string, line: number, signature: string }>()

    const hasExportMod = (node: ts.Node): boolean =>
        ts.canHaveModifiers(node) && (ts.getModifiers(node)?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) ?? false)
    const hasDefaultMod = (node: ts.Node): boolean =>
        ts.canHaveModifiers(node) && (ts.getModifiers(node)?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword) ?? false)

    for (const stmt of sf.statements) {
        const isExp = hasExportMod(stmt)
        const isDef = hasDefaultMod(stmt)

        if (ts.isFunctionDeclaration(stmt)) {
            const name = isDef ? 'default' : stmt.name?.text
            if (!name) continue
            const entry = { kind: 'fn', line: lineOf(stmt.getStart(sf)), signature: extractDeclarationSignature(sf, stmt) }
            if (stmt.name) localDecls.set(stmt.name.text, entry)
            if (isExp) exported.set(name, entry)
        }
        else if (ts.isClassDeclaration(stmt)) {
            const name = isDef ? 'default' : stmt.name?.text
            if (!name) continue
            const entry = { kind: 'class', line: lineOf(stmt.getStart(sf)), signature: extractDeclarationSignature(sf, stmt) }
            if (stmt.name) localDecls.set(stmt.name.text, entry)
            if (isExp) exported.set(name, entry)
        }
        else if (ts.isInterfaceDeclaration(stmt)) {
            const entry = { kind: 'interface', line: lineOf(stmt.getStart(sf)), signature: extractDeclarationSignature(sf, stmt) }
            localDecls.set(stmt.name.text, entry)
            if (isExp) exported.set(stmt.name.text, entry)
        }
        else if (ts.isTypeAliasDeclaration(stmt)) {
            const entry = { kind: 'type', line: lineOf(stmt.getStart(sf)), signature: extractDeclarationSignature(sf, stmt) }
            localDecls.set(stmt.name.text, entry)
            if (isExp) exported.set(stmt.name.text, entry)
        }
        else if (ts.isEnumDeclaration(stmt)) {
            const entry = { kind: 'enum', line: lineOf(stmt.getStart(sf)), signature: extractDeclarationSignature(sf, stmt) }
            localDecls.set(stmt.name.text, entry)
            if (isExp) exported.set(stmt.name.text, entry)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name)) continue
                const kind = decl.initializer && (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
                    ? 'fn'
                    : 'const'
                const entry = { kind, line: lineOf(decl.getStart(sf)), signature: extractDeclarationSignature(sf, decl) }
                localDecls.set(decl.name.text, entry)
                if (isExp) exported.set(decl.name.text, entry)
            }
        }
        else if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                const localName = (el.propertyName ?? el.name).text
                const expName = el.name.text
                const found = localDecls.get(localName)
                if (found) exported.set(expName, found)
                else exported.set(expName, { kind: 'export', line: lineOf(el.getStart(sf)), signature: `export { ${expName} }` })
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            if (ts.isIdentifier(stmt.expression) && localDecls.has(stmt.expression.text)) {
                exported.set('default', localDecls.get(stmt.expression.text)!)
            }
            else {
                exported.set('default', {
                    kind: 'default',
                    line: lineOf(stmt.getStart(sf)),
                    signature: truncateText(`export default ${collapseWhitespace(stmt.expression.getText(sf))}`, 180),
                })
            }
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

export function extractSideEffectsFromSource(rel: string, text: string): SideEffectAnchor[] {
    const scriptKind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, scriptKind)
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1

    const fsAliases = new Set<string>()
    const fsDirectFns = new Set<string>()
    const cpAliases = new Set<string>()
    const cpDirectFns = new Set<string>()
    const netAliases = new Set<string>()
    const netDirectFns = new Set<string>()

    for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
        const mod = stmt.moduleSpecifier.text
        const clause = stmt.importClause
        if (!clause) continue
        const isFs = mod === 'fs' || mod === 'node:fs' || mod === 'fs/promises' || mod === 'node:fs/promises'
        const isCp = mod === 'child_process' || mod === 'node:child_process'
        const isNet = mod === 'http' || mod === 'node:http' || mod === 'https' || mod === 'node:https' || mod === 'net' || mod === 'node:net'
        if (!isFs && !isCp && !isNet) continue

        if (clause.name) {
            if (isFs) fsAliases.add(clause.name.text)
            if (isCp) cpAliases.add(clause.name.text)
            if (isNet) netAliases.add(clause.name.text)
        }
        const nb = clause.namedBindings
        if (nb && ts.isNamespaceImport(nb)) {
            if (isFs) fsAliases.add(nb.name.text)
            if (isCp) cpAliases.add(nb.name.text)
            if (isNet) netAliases.add(nb.name.text)
        }
        else if (nb && ts.isNamedImports(nb)) {
            for (const el of nb.elements) {
                const local = el.name.text
                if (isFs) fsDirectFns.add(local)
                if (isCp) cpDirectFns.add(local)
                if (isNet) netDirectFns.add(local)
            }
        }
    }

    const anchors: SideEffectAnchor[] = []
    const seen = new Set<string>()
    const push = (a: SideEffectAnchor) => {
        const key = `${a.kind}|${a.file}|${a.line}|${a.api}`
        if (seen.has(key)) return
        seen.add(key)
        anchors.push(a)
    }

    const walk = (node: ts.Node) => {
        if (ts.isCallExpression(node)) {
            const expr = node.expression
            const line = lineOf(node.getStart(sf))
            if (ts.isIdentifier(expr)) {
                const name = expr.text
                if (fsDirectFns.has(name) && FS_IO_METHODS.has(name)) {
                    push({ kind: 'fs', file: rel, line, api: name, detail: firstStringArg(node.arguments) })
                }
                else if (cpDirectFns.has(name) && CHILD_PROC_METHODS.has(name)) {
                    push({ kind: 'process', file: rel, line, api: name, detail: firstStringArg(node.arguments) })
                }
                else if (netDirectFns.has(name) && NET_METHODS.has(name)) {
                    push({ kind: 'network', file: rel, line, api: name, detail: firstStringArg(node.arguments) })
                }
                else if (name === 'fetch') {
                    push({ kind: 'network', file: rel, line, api: 'fetch', detail: firstStringArg(node.arguments) })
                }
            }
            else if (ts.isPropertyAccessExpression(expr)) {
                const method = expr.name.text
                const targetText = expr.expression.getText(sf)
                const baseObj = ts.isIdentifier(expr.expression) ? expr.expression.text : ''

                if (
                    (fsAliases.has(baseObj) || targetText.endsWith('.promises'))
                    && FS_IO_METHODS.has(method)
                ) {
                    push({ kind: 'fs', file: rel, line, api: `${targetText}.${method}`, detail: firstStringArg(node.arguments) })
                }
                else if (cpAliases.has(baseObj) && CHILD_PROC_METHODS.has(method)) {
                    push({ kind: 'process', file: rel, line, api: `${baseObj}.${method}`, detail: firstStringArg(node.arguments) })
                }
                else if (netAliases.has(baseObj) && NET_METHODS.has(method)) {
                    push({ kind: 'network', file: rel, line, api: `${baseObj}.${method}`, detail: firstStringArg(node.arguments) })
                }
                else if (
                    IPC_METHODS.has(method)
                    && (
                        baseObj === 'ipcMain'
                        || baseObj === 'ipcRenderer'
                        || targetText.endsWith('webContents')
                        || targetText.endsWith('.ipc')
                    )
                ) {
                    push({ kind: 'ipc', file: rel, line, api: `${targetText}.${method}`, detail: firstStringArg(node.arguments) })
                }
                else if (STORAGE_OBJECTS.has(baseObj)) {
                    push({ kind: 'storage', file: rel, line, api: `${baseObj}.${method}`, detail: firstStringArg(node.arguments) })
                }
            }
        }
        else if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'WebSocket') {
            push({
                kind: 'network',
                file: rel,
                line: lineOf(node.getStart(sf)),
                api: 'new WebSocket',
                detail: node.arguments ? firstStringArg(node.arguments) : undefined,
            })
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

export function distillModule(
    root: string,
    report: ArchReport,
    scope: ResolvedScope,
    testPortability: TestPortabilityReport,
    opts: { sources?: ReadonlyMap<string, string>, includeGitLog?: boolean } = {},
): ModuleGenePackage {
    const scopeFiles = scope.files
    const sources = new Map<string, string>()
    let totalLines = 0

    for (const rel of scopeFiles) {
        let text = opts.sources?.get(rel)
        if (text === undefined) {
            try {
                text = fs.readFileSync(path.join(root, rel), 'utf8')
            }
            catch {
                continue
            }
        }
        sources.set(rel, text)
        totalLines += text.split('\n').length
    }

    // 1. Collect all exports in scope and find which ones are imported by files OUTSIDE scope
    const signaturesByFile = new Map<string, Map<string, { kind: string, line: number, signature: string }>>()
    for (const [rel, text] of sources) {
        signaturesByFile.set(rel, extractExportSignaturesFromSource(rel, text))
    }

    // Map (targetFile::symbol) -> external caller files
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
                const key = `${toFile}::${sym}`
                const bucket = isExternalCaller ? externalCallersByExport : internalCallersByExport
                let set = bucket.get(key)
                if (!set) {
                    set = new Set<string>()
                    bucket.set(key, set)
                }
                set.add(fromFile)
            }
        }
    }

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
        let extText = opts.sources?.get(extFile)
        if (extText === undefined) {
            try {
                extText = fs.readFileSync(path.join(root, extFile), 'utf8')
            }
            catch {
                continue
            }
        }
        const sf = ts.createSourceFile(extFile, extText, ts.ScriptTarget.Latest, false)
        for (const stmt of sf.statements) {
            if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
            const target = resolveScopeEdge(extFile, stmt.moduleSpecifier.text)
            if (!target || !scopeFiles.has(target)) continue
            const clause = stmt.importClause
            if (!clause) continue
            const record = (sym: string) => {
                const key = `${target}::${sym}`
                let set = externalCallersByExport.get(key)
                if (!set) {
                    set = new Set<string>()
                    externalCallersByExport.set(key, set)
                }
                set.add(extFile)
            }
            if (clause.isTypeOnly && clause.name) record('default')
            const nb = clause.namedBindings
            if (nb && ts.isNamedImports(nb)) {
                for (const el of nb.elements) {
                    if (clause.isTypeOnly || el.isTypeOnly) {
                        record((el.propertyName ?? el.name).text)
                    }
                }
            }
            else if (nb && ts.isNamespaceImport(nb) && clause.isTypeOnly) {
                wildcardImportedFiles.add(target)
            }
        }
    }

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

    // 2. Upstream dependencies (external npm packages + cross-module internal deps)
    const pkgFiles = new Map<string, Set<string>>()
    const modEdgeMap = new Map<string, { edgeCount: number, illegalEdgeCount: number, targets: Set<string> }>()
    const illegalEdgeKey = new Set(report.violations.map(v => `${v.from}|${v.to}|${v.line}`))

    for (const edge of report.graph.fileEdges) {
        if (!scopeFiles.has(edge.from)) continue
        if (edge.external) {
            const pkg = edge.spec.startsWith('@')
                ? edge.spec.split('/').slice(0, 2).join('/')
                : edge.spec.split('/')[0]
            let set = pkgFiles.get(pkg)
            if (!set) {
                set = new Set<string>()
                pkgFiles.set(pkg, set)
            }
            set.add(edge.from)
            continue
        }
        if (scopeFiles.has(edge.to)) continue
        const targetMod = classifyFile(edge.to, report.config).module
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

    // 3. Persistence & side-effect boundaries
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
    sideEffects.sort((a, b) =>
        SIDE_KIND_RANK[a.kind] - SIDE_KIND_RANK[b.kind]
        || a.file.localeCompare(b.file)
        || a.line - b.line,
    )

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

    // 6. v1 structural rot ledger
    const v1Rot = {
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

    const reactGenes: ReactComponentGene[] = report.reactGraph.anatomies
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

    const entityById = new Map(report.stateIr.entities.map(e => [e.id, e]))
    const extReadersByEntity = new Map<string, Set<string>>()
    const extWritersByEntity = new Map<string, Set<string>>()
    for (const r of report.stateIr.reads) {
        if (!scopeFiles.has(r.file)) {
            let set = extReadersByEntity.get(r.entityId)
            if (!set) { set = new Set(); extReadersByEntity.set(r.entityId, set) }
            set.add(r.file)
        }
    }
    for (const w of report.stateIr.writes) {
        if (!scopeFiles.has(w.file)) {
            let set = extWritersByEntity.get(w.entityId)
            if (!set) { set = new Set(); extWritersByEntity.set(w.entityId, set) }
            set.add(w.file)
        }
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
    stateContracts.sort((a, b) => a.role.localeCompare(b.role) || b.externalReaders - a.externalReaders || a.name.localeCompare(b.name))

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
