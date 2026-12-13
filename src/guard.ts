// Pre-edit file contract guard (`bun run arch --guard <file>`).
//
// Produces a compact, surgical pre-edit briefing for an agent about to modify a file:
//   - Layer, allowed downward import layers, forbidden directions & feature boundaries
//   - Fan-out headroom, cognitive / multi-writer / LCOM4 pressure already in the file
//   - Hidden hazards: overlapping clone siblings, hidden git co-change partners, untested complexity
//   - Exact vitest command from static test-impact analysis
import type { ResolvedArchrayConfig } from './config'
import type { CloneGroup } from './dupes'
import type { CoChangePair } from './gitHistory'
import type { FunctionComplexity, TestImpact } from './graph'
import type { ArchReport, FileClassification } from './rules'
import { extractWeightedRuntimeDeps } from './drilldown'
import {
    classifyFile,
    COGNITIVE_LIMIT,
    CONTAINER_LCOM4_LIMIT,
    CONTAINER_STATE_WRITERS_LIMIT,
    fanOutLimitFor,
    MODULE_STATE_WRITERS_LIMIT,
} from './rules'
import { getFileStateSurface } from './stateIr'

export interface FileGuardReport {
    file: string
    classification: FileClassification
    allowedImports: string[]
    forbiddenImports: string[]
    fanOut: { count: number, limit: number, headroom: number }
    fanIn: number
    existingDebt: {
        violationsOut: number
        violationsIn: number
        inCycle: boolean
        hotFunctions: { name: string, line: number, cognitive: number, expandedCognitive?: number }[]
        multiWriters: { name: string, writers: number, limit: number }[]
        splitContainers: { name: string, lcom4: number }[]
        reactSplits: { component: string, lcom4: number, clusters: number }[]
        reactStateMultiWriters: { component: string, state: string, writers: number }[]
        reactEffectIssues: number
        reactWideSubscriptions: { component: string, hookName: string, line: number }[]
        frontendIssues: { kind: string, symbol: string, line: number }[]
    }
    cloneSiblings: { lines: number, selfRange: string, peers: string[] }[]
    coChangePartners: { partner: string, degree: number, sharedRevisions: number }[]
    untestedComplexCount: number
    commits?: number
    tests?: TestImpact
    stateSurface?: {
        owned: Array<{ library: string, name: string, readers: number, writers: number }>
        reads: Array<{ library: string, name: string, fromFile: string, readers: number }>
        writes: Array<{ library: string, name: string, fromFile: string, readers: number }>
    }
    verifyCmd: string | null
}

function describeImportContract(
    file: string,
    cls: FileClassification,
    config: ResolvedArchrayConfig,
): { allowed: string[], forbidden: string[] } {
    if (config.describeImportContract) {
        return config.describeImportContract(file, cls)
    }
    const allowed: string[] = [`${cls.process}[<=${cls.layer}]`]
    const forbidden: string[] = []
    for (const ban of config.forbiddenExternalImports) {
        if (file.startsWith(ban.fromPrefix)) {
            forbidden.push(`external ${ban.packages.map(p => `'${p}'`).join(', ')}`)
        }
    }
    for (const rule of config.boundaries) {
        if (rule.from !== cls.process) continue
        if (rule.allow) {
            for (const zone of rule.allow) {
                if (!allowed.includes(zone)) allowed.push(zone)
            }
            forbidden.push(`zones outside [${[cls.process, ...rule.allow].join(', ')}]`)
        }
        if (rule.deny) {
            for (const zone of rule.deny) forbidden.push(`${zone}/*`)
        }
    }
    if (cls.feature) forbidden.push(`other sibling features (except ${cls.feature})`)
    forbidden.push('cross-module re-exports')
    return { allowed, forbidden }
}

export function buildFileGuard(report: ArchReport, file: string): FileGuardReport {
    const cls = classifyFile(file, report.config)
    const { allowed, forbidden } = describeImportContract(file, cls, report.config)
    const weightedDeps = extractWeightedRuntimeDeps(report, file)
    const limit = fanOutLimitFor(file, report.config)
    const fanIn = new Set(
        report.graph.fileEdges
            .filter(e => e.to === file && !e.external && e.from !== file)
            .map(e => e.from),
    ).size

    const violationsOut = report.violations.filter(v => v.from === file).length
    const violationsIn = report.violations.filter(v => v.to === file).length
    const inCycle = (
        report.staticFileCycles.some(c => c.includes(file))
        || report.dynamicFileCycles.some(c => c.includes(file))
        || report.internalSymbolCycles.some(c => c.file === file)
        || report.crossFileSymbolCycles.some(c => c.symbols.some(s => s.startsWith(`${file}::`)))
    )

    const hotFunctions = report.graph.functionComplexities
        .filter((fn: FunctionComplexity) => fn.file === file && (fn.cognitive > COGNITIVE_LIMIT || (fn.expandedCognitive ?? 0) > COGNITIVE_LIMIT))
        .sort((a, b) => Math.max(b.cognitive, b.expandedCognitive ?? 0) - Math.max(a.cognitive, a.expandedCognitive ?? 0))
        .slice(0, 4)
        .map(fn => ({
            name: fn.name,
            line: fn.line,
            cognitive: fn.cognitive,
            ...(fn.expandedCognitive !== undefined ? { expandedCognitive: fn.expandedCognitive } : {}),
        }))

    const multiWriters = report.multiWriters
        .filter(mw => mw.file === file)
        .map(mw => ({
            name: mw.container ? `${mw.container}.${mw.stateName}` : mw.stateName,
            writers: mw.writers.length,
            limit: mw.scope === 'module' ? MODULE_STATE_WRITERS_LIMIT : CONTAINER_STATE_WRITERS_LIMIT,
        }))

    const splitContainers = report.splitContainers
        .filter(c => c.file === file && c.lcom4 > CONTAINER_LCOM4_LIMIT)
        .map(c => ({ name: c.name, lcom4: c.lcom4 }))

    const reactSplits = report.reactGraph.componentSplits
        .filter(r => r.file === file)
        .map(r => ({ component: r.component, lcom4: r.lcom4, clusters: r.clusters.length }))
    const reactStateMultiWriters = report.reactGraph.stateMultiWriters
        .filter(r => r.file === file)
        .map(r => ({ component: r.component, state: r.state, writers: r.writerCount }))
    const reactEffectIssues = report.reactGraph.effectCycles.filter(r => r.file === file).length
        + report.reactGraph.derivedStateEffects.filter(r => r.file === file).length
    const reactWideSubscriptions = report.reactGraph.wideSubscriptions
        .filter(r => r.file === file)
        .map(r => ({ component: r.component, hookName: r.hookName, line: r.line }))
    const frontendIssues = [
        ...report.frontend.renderBugs.filter(r => r.file === file).map(r => ({ kind: r.kind, symbol: r.symbol, line: r.line })),
        ...report.frontend.memoLeaks.filter(r => r.file === file).map(r => ({ kind: r.kind, symbol: r.symbol, line: r.line })),
        ...report.frontend.effectHazards.filter(r => r.file === file).map(r => ({ kind: r.kind, symbol: r.symbol, line: r.line })),
        ...report.frontend.perfBugs.filter(r => r.file === file).map(r => ({ kind: r.kind, symbol: r.symbol, line: r.line })),
    ]

    const cloneSiblings: FileGuardReport['cloneSiblings'] = []
    for (const g of report.dupes.groups as readonly CloneGroup[]) {
        const selfInsts = g.instances.filter(i => i.file === file)
        if (selfInsts.length === 0) continue
        const peers = g.instances
            .filter(i => i !== selfInsts[0])
            .map(i => `${i.file}:${i.startLine}-${i.endLine}`)
        cloneSiblings.push({
            lines: g.lines,
            selfRange: `:${selfInsts[0].startLine}-${selfInsts[0].endLine}`,
            peers,
        })
    }
    cloneSiblings.sort((a, b) => b.lines - a.lines)

    const coChangePartners = (report.git.hiddenCoChanges as readonly CoChangePair[])
        .filter(p => p.fileA === file || p.fileB === file)
        .map(p => ({
            partner: p.fileA === file ? p.fileB : p.fileA,
            degree: p.degree,
            sharedRevisions: p.sharedRevisions,
        }))
        .sort((a, b) => b.degree - a.degree || b.sharedRevisions - a.sharedRevisions)

    const tests = report.testImpact.get(file)
    const hasTests = Boolean(tests && (tests.direct.length > 0 || tests.transitive.length > 0))
    const untestedComplexCount = hasTests
        ? 0
        : report.graph.functionComplexities.filter(
            fn => fn.file === file && (fn.cognitive >= 15 || fn.cyclomatic >= 10 || (fn.expandedCognitive ?? 0) >= 25),
        ).length

    const primaryTests = tests ? (tests.direct.length > 0 ? tests.direct : tests.transitive) : []
    const verifyCmd = primaryTests.length > 0
        ? `bunx vitest run ${primaryTests.slice(0, 6).join(' ')}`
        : null

    const hotspot = report.git.hotspots.get(file)
    const rawSurface = getFileStateSurface(report.stateIr, file)
    const readersByEntity = new Map<string, number>()
    const writersByEntity = new Map<string, number>()
    for (const r of report.stateIr.reads) readersByEntity.set(r.entityId, (readersByEntity.get(r.entityId) ?? 0) + 1)
    for (const w of report.stateIr.writes) writersByEntity.set(w.entityId, (writersByEntity.get(w.entityId) ?? 0) + 1)
    const seenRead = new Set<string>()
    const seenWrite = new Set<string>()
    const stateSurface = (rawSurface.owned.length > 0 || rawSurface.reads.length > 0 || rawSurface.writes.length > 0)
        ? {
            owned: rawSurface.owned.map(e => ({
                library: e.library,
                name: e.name,
                readers: readersByEntity.get(e.id) ?? 0,
                writers: writersByEntity.get(e.id) ?? 0,
            })),
            reads: rawSurface.reads
                .filter(r => {
                    if (seenRead.has(r.entity.id)) return false
                    seenRead.add(r.entity.id)
                    return true
                })
                .map(r => ({
                    library: r.entity.library,
                    name: r.entity.name,
                    fromFile: r.entity.file,
                    readers: r.totalReaders,
                })),
            writes: rawSurface.writes
                .filter(w => {
                    if (seenWrite.has(w.entity.id)) return false
                    seenWrite.add(w.entity.id)
                    return true
                })
                .map(w => ({
                    library: w.entity.library,
                    name: w.entity.name,
                    fromFile: w.entity.file,
                    readers: w.totalReaders,
                })),
        }
        : undefined

    return {
        file,
        classification: cls,
        allowedImports: allowed,
        forbiddenImports: forbidden,
        fanOut: { count: weightedDeps.length, limit, headroom: limit - weightedDeps.length },
        fanIn,
        existingDebt: {
            violationsOut,
            violationsIn,
            inCycle,
            hotFunctions,
            multiWriters,
            splitContainers,
            reactSplits,
            reactStateMultiWriters,
            reactEffectIssues,
            reactWideSubscriptions,
            frontendIssues,
        },
        cloneSiblings: cloneSiblings.slice(0, 6),
        coChangePartners: coChangePartners.slice(0, 6),
        untestedComplexCount,
        ...(hotspot ? { commits: hotspot.commits } : {}),
        ...(tests ? { tests } : {}),
        ...(stateSurface ? { stateSurface } : {}),
        verifyCmd,
    }
}
