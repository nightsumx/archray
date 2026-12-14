// Hot-path gravity ranking, parallel implementation drift clustering, and
// shotgun discriminant spread detection.
//
// General-purpose static + git-history analyzer:
//   1. File Gravity (`P0-hot` / `P1-core` / `P2-cold`): ranks files by boot-graph
//      reachability, list/streaming hot-path presence, churn + fix-commit density,
//      internal fan-in, and React hook density.
//   2. Parallel Implementation Drift: clusters sibling/parallel production files
//      that repeatedly co-change in git history or share cross-file logic clones.
//   3. Shotgun Spread: finds exported domain string-literal unions whose members
//      are branched on (`case`, `===`/`!==`, or dispatch tables) across many files.
import { execFileSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import type { DupeReport } from './dupes'
import type { CoChangePair, FileHotspot, GitHistoryReport } from './gitHistory'
import type { DepEdge } from './graph'

export type GravityTier = 'P0-hot' | 'P1-core' | 'P2-cold'

export interface FileGravity {
    file: string
    tier: GravityTier
    score: number
    reasons: string[]
    inBootGraph: boolean
    inListHotPath: boolean
    commits: number
    fixCommits: number
    hookCount: number
    fanIn: number
}

export interface ParallelDriftCluster {
    id: string
    files: string[]
    coChangeCommits: number
    avgJaccard: number
    totalFixCommits: number
    sharedCloneGroups: number
    detail: string
    fix: string
}

export interface ShotgunSpreadEntry {
    /** Detected union/discriminant values repeated across files (e.g. ['claude', 'codex', 'grok', 'opencode']). */
    values: string[]
    /** Files containing >=3 literal branches/checks on this discriminant family. */
    files: string[]
    fileCount: number
    detail: string
    fix: string
}

export interface GravityConfig {
    /** Minimum co-change count between two files to form a parallel drift edge (default: 4). */
    driftMinCoChanges?: number
    /** Minimum Jaccard similarity for drift edges (default: 0.2). */
    driftMinJaccard?: number
    /** Minimum cluster size for parallel drift (default: 3). */
    driftMinClusterSize?: number
    /** Minimum files branching on the same discriminant literal set to report shotgun spread (default: 6). */
    shotgunMinFiles?: number
}

export interface GravityReport {
    fileGravity: Record<string, FileGravity>
    hotspots: FileGravity[] // top 20 sorted by score desc
    parallelDriftClusters: ParallelDriftCluster[]
    shotgunSpreads: ShotgunSpreadEntry[]
}

export interface AnalyzeGravityParams {
    repoRoot?: string
    files: readonly string[]
    fileContents?: ReadonlyMap<string, string>
    edges: readonly DepEdge[]
    bootFiles?: ReadonlySet<string>
    listHotFiles?: ReadonlySet<string>
    reactHookCountByFile?: ReadonlyMap<string, number>
    gitHistory?: GitHistoryReport
    dupes?: DupeReport
    fixCommitsByFile?: ReadonlyMap<string, number>
    skipGit?: boolean
    config?: GravityConfig
}

export const DEFAULT_DRIFT_MIN_CO_CHANGES = 4
export const DEFAULT_DRIFT_MIN_JACCARD = 0.2
export const DEFAULT_DRIFT_MIN_CLUSTER_SIZE = 3
export const DEFAULT_SHOTGUN_MIN_FILES = 6
export const HOTSPOTS_LIMIT = 20

export const EMPTY_GRAVITY_REPORT: GravityReport = {
    fileGravity: {},
    hotspots: [],
    parallelDriftClusters: [],
    shotgunSpreads: [],
}

const FIX_HEADER_RE = /^---fix(\(|:|!|\s|$)/i
const DOMAIN_LITERAL_RE = /^[a-z][a-z0-9_-]{2,}$/
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|tests?|e2e)\/|\.(?:test|spec|e2e)\.[cm]?[jt]sx?$|\.d\.[cm]?ts$/i
const BARREL_OR_CONFIG_RE = /(?:^|\/)(?:index\.[cm]?[jt]sx?|package\.json|tsconfig(?:\.[^/]+)?\.json|[^/]+\.config\.[cm]?[jt]s)$/i
const METADATA_PATH_RE = /(?:^|\/)(?:i18n|locales?|translations?|icons?|labels?|metadata)(?:\/|\.|-|_)/i

const GENERIC_SOURCE_ROOTS = new Set([
    'src', 'lib', 'app', 'apps', 'packages', 'pkg', 'electron', 'shared', 'common', 'server', 'client', 'web',
])

const GENERIC_UNION_WORDS = new Set([
    // Log levels & severities
    'error', 'warn', 'warning', 'info', 'debug', 'trace', 'fatal', 'log', 'silent', 'verbose',
    // HTTP methods
    'get', 'post', 'put', 'patch', 'delete', 'head', 'options',
    // Sort, direction, layout, alignment
    'asc', 'desc', 'left', 'right', 'top', 'bottom', 'center', 'start', 'end', 'middle',
    'horizontal', 'vertical', 'row', 'column', 'auto', 'none', 'both', 'inline', 'block',
    // UI sizes, variants, themes
    'small', 'medium', 'large', 'tiny', 'mini', 'light', 'dark', 'system',
    'default', 'primary', 'secondary', 'tertiary', 'ghost', 'outline', 'solid', 'subtle',
    'danger', 'success', 'neutral', 'accent', 'muted',
    // Generic lifecycle & status words
    'idle', 'loading', 'pending', 'running', 'active', 'inactive', 'paused', 'stopped',
    'done', 'completed', 'complete', 'failed', 'failure', 'cancelled', 'canceled', 'aborted',
    'ready', 'open', 'closed', 'init', 'initial', 'unknown', 'queued', 'waiting', 'finished',
    // Generic CRUD, access, polarity
    'read', 'write', 'create', 'update', 'remove', 'yes', 'true', 'false',
    'all', 'any', 'off', 'low', 'high', 'normal', 'always', 'never', 'once',
])

function normalizePosix(filePath: string): string {
    return filePath.replace(/\\/g, '/')
}

function dirnamePosix(filePath: string): string {
    const idx = filePath.lastIndexOf('/')
    return idx === -1 ? '' : filePath.slice(0, idx)
}

function isProductionCandidate(file: string): boolean {
    return !TEST_FILE_RE.test(file) && !BARREL_OR_CONFIG_RE.test(file)
}

function isTestOnlyFile(file: string): boolean {
    return TEST_FILE_RE.test(file)
}

function pairKey(a: string, b: string): string {
    return a < b ? `${a}\0${b}` : `${b}\0${a}`
}

function round1(n: number): number {
    return Math.round(n * 10) / 10
}

function round2(n: number): number {
    return Math.round(n * 100) / 100
}

// ---------------------------------------------------------------------------
// 1. Git fix-commit counting
// ---------------------------------------------------------------------------

/** Parse `git log --pretty=format:---%s --name-only` output into per-file fix-commit counts. */
export function parseFixCommitsLog(logOutput: string): Map<string, number> {
    const counts = new Map<string, number>()
    let inFixCommit = false
    let commitFiles = new Set<string>()

    const flush = () => {
        if (!inFixCommit || commitFiles.size === 0) return
        for (const f of commitFiles) {
            counts.set(f, (counts.get(f) ?? 0) + 1)
        }
    }

    for (const rawLine of logOutput.split('\n')) {
        const line = rawLine.trim()
        if (!line) continue
        if (line.startsWith('---')) {
            flush()
            inFixCommit = FIX_HEADER_RE.test(line)
            commitFiles = new Set()
            continue
        }
        if (inFixCommit) {
            commitFiles.add(normalizePosix(line))
        }
    }
    flush()

    return counts
}

/**
 * Count recent `fix` commits per file using a single fast `git log` invocation.
 * Returns an empty map when `repoRoot` is not a git repo or `git` fails.
 */
export function collectFixCommits(repoRoot: string, maxCommits = 300): Map<string, number> {
    if (!repoRoot || maxCommits <= 0) return new Map()
    try {
        const out = execFileSync(
            'git',
            ['log', '-n', String(Math.floor(maxCommits)), '--pretty=format:---%s', '--name-only'],
            {
                cwd: repoRoot,
                encoding: 'utf8',
                maxBuffer: 32 * 1024 * 1024,
                stdio: ['ignore', 'pipe', 'ignore'],
                timeout: 5000,
            },
        )
        return parseFixCommitsLog(out)
    }
    catch {
        return new Map()
    }
}

// ---------------------------------------------------------------------------
// 2. File Gravity Scoring
// ---------------------------------------------------------------------------

export function gravityTierFor(
    report: GravityReport | undefined,
    file: string,
): GravityTier {
    return report?.fileGravity[file]?.tier ?? 'P1-core'
}

function buildFanInMap(edges: readonly DepEdge[]): Map<string, number> {
    const importers = new Map<string, Set<string>>()
    for (const e of edges) {
        if (e.external || e.from === e.to) continue
        let set = importers.get(e.to)
        if (!set) {
            set = new Set()
            importers.set(e.to, set)
        }
        set.add(e.from)
    }
    const fanIn = new Map<string, number>()
    for (const [target, set] of importers) {
        fanIn.set(target, set.size)
    }
    return fanIn
}

function buildHotspotLookup(gitHistory: GitHistoryReport | undefined): Map<string, FileHotspot> {
    if (!gitHistory) return new Map()
    if (gitHistory.hotspots.size > 0) return gitHistory.hotspots
    const map = new Map<string, FileHotspot>()
    for (const h of gitHistory.topHotspots) {
        map.set(h.file, h)
    }
    return map
}

function scoreFileGravity(
    file: string,
    inBootGraph: boolean,
    inListHotPath: boolean,
    commits: number,
    fixCommits: number,
    fanIn: number,
    hookCount: number,
): FileGravity {
    let rawScore = 0
    const reasons: string[] = []

    if (inBootGraph) {
        rawScore += 25
        reasons.push('in boot graph')
    }

    if (inListHotPath) {
        rawScore += 30
        reasons.push('list/streaming hot path')
    }

    const churnPoints = Math.min(40, commits * 0.8 + fixCommits * 4)
    if (churnPoints > 0) {
        rawScore += churnPoints
        if (fixCommits > 0 && commits > 0) {
            reasons.push(`${commits} commits (${fixCommits} fix)`)
        }
        else if (fixCommits > 0) {
            reasons.push(`${fixCommits} fix commits`)
        }
        else if (commits >= 5) {
            reasons.push(`${commits} commits`)
        }
    }

    const fanInPoints = Math.min(25, fanIn * 0.8)
    if (fanInPoints > 0) {
        rawScore += fanInPoints
        if (fanIn >= 5) {
            reasons.push(`fan-in ${fanIn}`)
        }
    }

    if (hookCount >= 20) {
        rawScore += Math.min(20, (hookCount - 15) * 0.8)
        reasons.push(`${hookCount} React hooks`)
    }

    const score = round1(rawScore)

    let tier: GravityTier
    if (score >= 45 || (inListHotPath && inBootGraph) || fixCommits >= 4) {
        tier = 'P0-hot'
    }
    else if (score >= 20 || inBootGraph || commits >= 10 || fanIn >= 8) {
        tier = 'P1-core'
    }
    else {
        tier = 'P2-cold'
    }

    return {
        file,
        tier,
        score,
        reasons,
        inBootGraph,
        inListHotPath,
        commits,
        fixCommits,
        hookCount,
        fanIn,
    }
}

// ---------------------------------------------------------------------------
// 3. Parallel Implementation Drift Clusters
// ---------------------------------------------------------------------------

function dirsRelated(fileA: string, fileB: string): boolean {
    const dirA = dirnamePosix(fileA)
    const dirB = dirnamePosix(fileB)
    if (dirA === dirB) return true
    if (!dirA || !dirB) return false
    const segsA = dirA.split('/')
    const segsB = dirB.split('/')
    let common = 0
    const minLen = Math.min(segsA.length, segsB.length)
    while (common < minLen && segsA[common] === segsB[common]) common++
    if (common >= 2) return true
    return common === 1 && !GENERIC_SOURCE_ROOTS.has(segsA[0])
}

function commonDirPrefix(files: readonly string[]): string {
    if (files.length === 0) return ''
    let prefix = dirnamePosix(files[0]).split('/').filter(Boolean)
    for (let i = 1; i < files.length; i++) {
        const segs = dirnamePosix(files[i]).split('/').filter(Boolean)
        let k = 0
        while (k < prefix.length && k < segs.length && prefix[k] === segs[k]) k++
        prefix = prefix.slice(0, k)
        if (prefix.length === 0) break
    }
    return prefix.join('/')
}

function computeJaccard(pair: CoChangePair): number {
    const denom = pair.revisionsA + pair.revisionsB - pair.sharedRevisions
    if (pair.revisionsA > 0 && pair.revisionsB > 0 && denom >= pair.sharedRevisions && denom > 0) {
        return Math.min(1, pair.sharedRevisions / denom)
    }
    if (pair.degree > 0) {
        // Fallback: Dice d = 2J / (1 + J) => J = d / (2 - d)
        return Math.min(1, pair.degree / Math.max(1e-9, 2 - pair.degree))
    }
    return 0
}

interface DriftEdge {
    a: string
    b: string
    count: number
    jaccard: number
}

function indexSharedClonesByPair(
    prodFileSet: ReadonlySet<string>,
    dupes: DupeReport | undefined,
): { sharedClonesByPair: Map<string, number>, cloneGroupsByFile: Map<string, Set<string>> } {
    const sharedClonesByPair = new Map<string, number>()
    const cloneGroupsByFile = new Map<string, Set<string>>()
    if (!dupes) return { sharedClonesByPair, cloneGroupsByFile }

    for (const group of dupes.groups) {
        const uniqueFiles = new Set<string>()
        for (const inst of group.instances) {
            if (prodFileSet.has(inst.file)) uniqueFiles.add(inst.file)
        }
        if (uniqueFiles.size < 2) continue
        const sorted = [...uniqueFiles].sort()
        for (const f of sorted) {
            let set = cloneGroupsByFile.get(f)
            if (!set) {
                set = new Set()
                cloneGroupsByFile.set(f, set)
            }
            set.add(group.id)
        }
        for (let i = 0; i < sorted.length; i++) {
            for (let j = i + 1; j < sorted.length; j++) {
                const key = pairKey(sorted[i], sorted[j])
                sharedClonesByPair.set(key, (sharedClonesByPair.get(key) ?? 0) + 1)
            }
        }
    }
    return { sharedClonesByPair, cloneGroupsByFile }
}

function addUndirectedEdge(adj: Map<string, Set<string>>, a: string, b: string): void {
    let setA = adj.get(a)
    if (!setA) {
        setA = new Set()
        adj.set(a, setA)
    }
    setA.add(b)
    let setB = adj.get(b)
    if (!setB) {
        setB = new Set()
        adj.set(b, setB)
    }
    setB.add(a)
}

function buildDriftGraph(
    prodFileSet: ReadonlySet<string>,
    gitHistory: GitHistoryReport,
    sharedClonesByPair: ReadonlyMap<string, number>,
    config: Required<Pick<GravityConfig, 'driftMinCoChanges' | 'driftMinJaccard' | 'driftMinClusterSize'>>,
): { adj: Map<string, Set<string>>, driftEdges: Map<string, DriftEdge> } {
    const adj = new Map<string, Set<string>>()
    const driftEdges = new Map<string, DriftEdge>()

    for (const pair of gitHistory.hiddenCoChanges) {
        const a = pair.fileA
        const b = pair.fileB
        if (a === b) continue
        if (!prodFileSet.has(a) || !prodFileSet.has(b)) continue

        const key = pairKey(a, b)
        const count = pair.sharedRevisions
        const jaccard = computeJaccard(pair)
        const sharedClones = sharedClonesByPair.get(key) ?? 0

        const qualifiesBySiblingCoChange =
            dirsRelated(a, b)
            && count >= config.driftMinCoChanges
            && jaccard >= config.driftMinJaccard
        const qualifiesByCloneAndCoChange = sharedClones >= 2 && count >= 2

        if (!qualifiesBySiblingCoChange && !qualifiesByCloneAndCoChange) continue

        if (!driftEdges.has(key)) {
            driftEdges.set(key, { a, b, count, jaccard })
        }
        addUndirectedEdge(adj, a, b)
    }
    return { adj, driftEdges }
}

function collectConnectedComponent(
    start: string,
    adj: ReadonlyMap<string, ReadonlySet<string>>,
    visited: Set<string>,
): string[] {
    const comp: string[] = []
    const queue: string[] = [start]
    visited.add(start)
    while (queue.length > 0) {
        const cur = queue.pop()!
        comp.push(cur)
        const neighbors = adj.get(cur)
        if (!neighbors) continue
        for (const nxt of neighbors) {
            if (!visited.has(nxt)) {
                visited.add(nxt)
                queue.push(nxt)
            }
        }
    }
    return comp
}

function countSharedCloneGroupsForCluster(
    comp: readonly string[],
    cloneGroupsByFile: ReadonlyMap<string, ReadonlySet<string>>,
): number {
    const groupHitCount = new Map<string, number>()
    for (const f of comp) {
        const gids = cloneGroupsByFile.get(f)
        if (!gids) continue
        for (const gid of gids) {
            groupHitCount.set(gid, (groupHitCount.get(gid) ?? 0) + 1)
        }
    }
    let sharedCloneGroups = 0
    for (const hits of groupHitCount.values()) {
        if (hits >= 2) sharedCloneGroups++
    }
    return sharedCloneGroups
}

function buildDriftCluster(
    comp: string[],
    driftEdges: ReadonlyMap<string, DriftEdge>,
    fixCommitsByFile: ReadonlyMap<string, number>,
    cloneGroupsByFile: ReadonlyMap<string, ReadonlySet<string>>,
    usedIds: Map<string, number>,
): ParallelDriftCluster {
    comp.sort()
    let coChangeCommits = 0
    let jaccardSum = 0
    let edgeCount = 0
    for (let i = 0; i < comp.length; i++) {
        for (let j = i + 1; j < comp.length; j++) {
            const e = driftEdges.get(pairKey(comp[i], comp[j]))
            if (!e) continue
            coChangeCommits += e.count
            jaccardSum += e.jaccard
            edgeCount++
        }
    }

    let totalFixCommits = 0
    for (const f of comp) totalFixCommits += fixCommitsByFile.get(f) ?? 0

    const sharedCloneGroups = countSharedCloneGroupsForCluster(comp, cloneGroupsByFile)
    const avgJaccard = edgeCount > 0 ? round2(jaccardSum / edgeCount) : 0
    const prefix = commonDirPrefix(comp) || dirnamePosix(comp[0]) || comp[0]
    const baseId = `drift:${prefix}`
    const seen = usedIds.get(baseId) ?? 0
    usedIds.set(baseId, seen + 1)
    const id = seen === 0 ? baseId : `${baseId}#${seen + 1}`

    const parts = [
        `${comp.length} parallel files co-changed across ${coChangeCommits} paired commits`,
        `avg Jaccard ${avgJaccard.toFixed(2)}`,
    ]
    if (totalFixCommits > 0) parts.push(`${totalFixCommits} fix commits`)
    if (sharedCloneGroups > 0) parts.push(`${sharedCloneGroups} shared clone groups`)

    return {
        id,
        files: comp,
        coChangeCommits,
        avgJaccard,
        totalFixCommits,
        sharedCloneGroups,
        detail: parts.join(', '),
        fix: 'Extract the shared lifecycle/protocol core into a common module and narrow each parallel implementation to thin, declarative adapter hooks.',
    }
}

function detectParallelDriftClusters(
    prodFileSet: ReadonlySet<string>,
    gitHistory: GitHistoryReport | undefined,
    dupes: DupeReport | undefined,
    fixCommitsByFile: ReadonlyMap<string, number>,
    config: Required<Pick<GravityConfig, 'driftMinCoChanges' | 'driftMinJaccard' | 'driftMinClusterSize'>>,
): ParallelDriftCluster[] {
    if (!gitHistory || gitHistory.hiddenCoChanges.length === 0) return []

    const { sharedClonesByPair, cloneGroupsByFile } = indexSharedClonesByPair(prodFileSet, dupes)
    const { adj, driftEdges } = buildDriftGraph(prodFileSet, gitHistory, sharedClonesByPair, config)

    const visited = new Set<string>()
    const clusters: ParallelDriftCluster[] = []
    const usedIds = new Map<string, number>()

    for (const start of adj.keys()) {
        if (visited.has(start)) continue
        const comp = collectConnectedComponent(start, adj, visited)
        if (comp.length < config.driftMinClusterSize) continue
        clusters.push(buildDriftCluster(comp, driftEdges, fixCommitsByFile, cloneGroupsByFile, usedIds))
    }

    clusters.sort((a, b) =>
        (b.totalFixCommits * 10 + b.coChangeCommits) - (a.totalFixCommits * 10 + a.coChangeCommits)
        || b.files.length - a.files.length
        || a.files[0].localeCompare(b.files[0]),
    )

    return clusters
}

// ---------------------------------------------------------------------------
// 4. Shotgun Spread / Discriminant Branching
// ---------------------------------------------------------------------------

interface FileDiscriminantFacts {
    file: string
    definedUnions: string[][]
    branchLiterals: Set<string>
    objectKeySets: Set<string>[]
    pureMetadataLookup: boolean
}

function scriptKindFor(file: string): ts.ScriptKind {
    if (file.endsWith('.tsx')) return ts.ScriptKind.TSX
    if (file.endsWith('.jsx')) return ts.ScriptKind.JSX
    if (file.endsWith('.js') || file.endsWith('.mjs') || file.endsWith('.cjs')) return ts.ScriptKind.JS
    return ts.ScriptKind.TS
}

function hasExportModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return mods !== undefined && mods.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
}

function unwrapExpr(expr: ts.Expression): ts.Expression {
    let cur = expr
    while (
        ts.isParenthesizedExpression(cur)
        || ts.isAsExpression(cur)
        || ts.isSatisfiesExpression(cur)
    ) {
        cur = cur.expression
    }
    return cur
}

function extractStringLiteral(expr: ts.Expression): string | null {
    const inner = unwrapExpr(expr)
    if (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) {
        return inner.text
    }
    return null
}

function extractPropertyKey(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name)) return name.text
    if (ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) return name.text
    return null
}

function isStaticMetadataExpr(expr: ts.Expression): boolean {
    const inner = unwrapExpr(expr)
    if (
        ts.isStringLiteral(inner)
        || ts.isNoSubstitutionTemplateLiteral(inner)
        || ts.isNumericLiteral(inner)
        || inner.kind === ts.SyntaxKind.TrueKeyword
        || inner.kind === ts.SyntaxKind.FalseKeyword
        || inner.kind === ts.SyntaxKind.NullKeyword
        || ts.isJsxElement(inner)
        || ts.isJsxSelfClosingElement(inner)
        || ts.isJsxFragment(inner)
    ) {
        return true
    }
    if (ts.isPrefixUnaryExpression(inner) && ts.isNumericLiteral(inner.operand)) {
        return true
    }
    if (ts.isArrayLiteralExpression(inner)) {
        return inner.elements.every(el => !ts.isSpreadElement(el) && isStaticMetadataExpr(el))
    }
    if (ts.isObjectLiteralExpression(inner)) {
        return inner.properties.every(prop =>
            ts.isPropertyAssignment(prop) && isStaticMetadataExpr(prop.initializer),
        )
    }
    return false
}

function isValidDomainUnion(members: readonly string[]): string[] | null {
    const unique = [...new Set(members)].sort()
    if (unique.length < 3 || unique.length > 12) return null
    let nonGeneric = 0
    for (const m of unique) {
        if (!DOMAIN_LITERAL_RE.test(m)) return null
        if (!GENERIC_UNION_WORDS.has(m)) nonGeneric++
    }
    // Require at least 3 domain-specific (non-generic) members to avoid UI/HTTP/status false positives
    if (nonGeneric < 3) return null
    return unique
}

function extractUnionFromTypeNode(
    typeNode: ts.TypeNode,
    constStringArrays: ReadonlyMap<string, string[]>,
): string[] | null {
    let node = typeNode
    while (ts.isParenthesizedTypeNode(node)) node = node.type

    // Direct union: 'a' | 'b' | 'c'
    if (ts.isUnionTypeNode(node)) {
        const members: string[] = []
        for (const t of node.types) {
            let member = t
            while (ts.isParenthesizedTypeNode(member)) member = member.type
            if (!ts.isLiteralTypeNode(member)) return null
            if (!ts.isStringLiteral(member.literal) && !ts.isNoSubstitutionTemplateLiteral(member.literal)) {
                return null
            }
            members.push(member.literal.text)
        }
        return isValidDomainUnion(members)
    }

    // Indexed access: (typeof FOO)[number]
    if (
        ts.isIndexedAccessTypeNode(node)
        && node.indexType.kind === ts.SyntaxKind.NumberKeyword
    ) {
        let objType = node.objectType
        while (ts.isParenthesizedTypeNode(objType)) objType = objType.type
        if (ts.isTypeQueryNode(objType) && ts.isIdentifier(objType.exprName)) {
            const arr = constStringArrays.get(objType.exprName.text)
            if (arr) return isValidDomainUnion(arr)
        }
    }

    return null
}

function collectConstStringArrays(sf: ts.SourceFile): Map<string, string[]> {
    const constStringArrays = new Map<string, string[]>()
    for (const stmt of sf.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
            const init = unwrapExpr(decl.initializer)
            if (!ts.isArrayLiteralExpression(init) || init.elements.length < 3 || init.elements.length > 12) continue
            const elems: string[] = []
            let allStrings = true
            for (const el of init.elements) {
                const s = ts.isSpreadElement(el) ? null : extractStringLiteral(el)
                if (s === null) {
                    allStrings = false
                    break
                }
                elems.push(s)
            }
            if (allStrings) constStringArrays.set(decl.name.text, elems)
        }
    }
    return constStringArrays
}

function collectDefinedUnionsAndRuntimeFlag(
    sf: ts.SourceFile,
    constStringArrays: ReadonlyMap<string, string[]>,
): { definedUnions: string[][], hasRuntimeLogic: boolean } {
    const definedUnions: string[][] = []
    let hasRuntimeLogic = false

    for (const stmt of sf.statements) {
        if (
            ts.isImportDeclaration(stmt)
            || ts.isImportEqualsDeclaration(stmt)
            || ts.isExportDeclaration(stmt)
            || ts.isInterfaceDeclaration(stmt)
            || ts.isTypeAliasDeclaration(stmt)
        ) {
            if (ts.isTypeAliasDeclaration(stmt) && hasExportModifier(stmt)) {
                const union = extractUnionFromTypeNode(stmt.type, constStringArrays)
                if (union) definedUnions.push(union)
            }
            continue
        }
        if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!decl.initializer || !isStaticMetadataExpr(decl.initializer)) {
                    hasRuntimeLogic = true
                }
            }
            continue
        }
        hasRuntimeLogic = true
    }

    return { definedUnions, hasRuntimeLogic }
}

function extractObjectDomainKeys(node: ts.ObjectLiteralExpression): Set<string> | null {
    if (node.properties.length < 3) return null
    const keys = new Set<string>()
    for (const prop of node.properties) {
        if (
            ts.isPropertyAssignment(prop)
            || ts.isMethodDeclaration(prop)
            || ts.isGetAccessorDeclaration(prop)
            || ts.isSetAccessorDeclaration(prop)
            || ts.isShorthandPropertyAssignment(prop)
        ) {
            const key = extractPropertyKey(prop.name)
            if (key !== null && DOMAIN_LITERAL_RE.test(key)) {
                keys.add(key)
            }
        }
    }
    return keys.size >= 3 ? keys : null
}

function collectBranchAndObjectFacts(sf: ts.SourceFile): { branchLiterals: Set<string>, objectKeySets: Set<string>[] } {
    const branchLiterals = new Set<string>()
    const objectKeySets: Set<string>[] = []

    const addIfDomainLiteral = (expr: ts.Expression) => {
        const lit = extractStringLiteral(expr)
        if (lit !== null && DOMAIN_LITERAL_RE.test(lit)) branchLiterals.add(lit)
    }

    const visit = (node: ts.Node) => {
        if (ts.isCaseClause(node)) {
            addIfDomainLiteral(node.expression)
        }
        else if (ts.isBinaryExpression(node)) {
            const op = node.operatorToken.kind
            if (
                op === ts.SyntaxKind.EqualsEqualsEqualsToken
                || op === ts.SyntaxKind.ExclamationEqualsEqualsToken
                || op === ts.SyntaxKind.EqualsEqualsToken
                || op === ts.SyntaxKind.ExclamationEqualsToken
            ) {
                addIfDomainLiteral(node.left)
                addIfDomainLiteral(node.right)
            }
        }
        else if (ts.isObjectLiteralExpression(node)) {
            const keys = extractObjectDomainKeys(node)
            if (keys) objectKeySets.push(keys)
        }
        ts.forEachChild(node, visit)
    }

    visit(sf)
    return { branchLiterals, objectKeySets }
}

function extractFileDiscriminantFacts(file: string, content: string): FileDiscriminantFacts {
    const sf = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, false, scriptKindFor(file))
    const constStringArrays = collectConstStringArrays(sf)
    const { definedUnions, hasRuntimeLogic } = collectDefinedUnionsAndRuntimeFlag(sf, constStringArrays)
    const { branchLiterals, objectKeySets } = collectBranchAndObjectFacts(sf)
    const pureMetadataLookup = !hasRuntimeLogic || METADATA_PATH_RE.test(file)

    return {
        file,
        definedUnions,
        branchLiterals,
        objectKeySets,
        pureMetadataLookup,
    }
}

function readSourceContent(
    file: string,
    fileContents: ReadonlyMap<string, string> | undefined,
    repoRoot: string | undefined,
): string | null {
    const injected = fileContents?.get(file)
    if (injected !== undefined) return injected
    if (!repoRoot) return null
    try {
        return fs.readFileSync(path.join(repoRoot, file), 'utf8')
    }
    catch {
        return null
    }
}

interface RawSpread {
    values: string[]
    valueSet: Set<string>
    files: string[]
    fileSet: Set<string>
}

function countSetMatchesAtLeast(set: ReadonlySet<string>, values: readonly string[], threshold: number): boolean {
    let count = 0
    for (const v of values) {
        if (set.has(v) && ++count >= threshold) return true
    }
    return false
}

function fileMatchesDiscriminantUnion(facts: FileDiscriminantFacts, values: readonly string[]): boolean {
    // Control-flow branching (`case 'v':`, `=== 'v'`, `!== 'v'`)
    if (countSetMatchesAtLeast(facts.branchLiterals, values, 3)) return true
    // Object literal dispatch/lookup tables (excluding pure i18n/icon/metadata tables)
    if (facts.pureMetadataLookup) return false
    return facts.objectKeySets.some(keySet => countSetMatchesAtLeast(keySet, values, 3))
}

function collectDiscriminantCandidates(
    files: readonly string[],
    fileContents: ReadonlyMap<string, string> | undefined,
    repoRoot: string | undefined,
): { allFacts: FileDiscriminantFacts[], candidateMap: Map<string, { values: string[], defFiles: Set<string> }> } {
    const allFacts: FileDiscriminantFacts[] = []
    const candidateMap = new Map<string, { values: string[], defFiles: Set<string> }>()

    for (const file of files) {
        if (isTestOnlyFile(file)) continue
        const content = readSourceContent(file, fileContents, repoRoot)
        if (!content) continue

        const facts = extractFileDiscriminantFacts(file, content)
        allFacts.push(facts)

        for (const union of facts.definedUnions) {
            const key = union.join('\0')
            let entry = candidateMap.get(key)
            if (!entry) {
                entry = { values: union, defFiles: new Set() }
                candidateMap.set(key, entry)
            }
            entry.defFiles.add(file)
        }
    }
    return { allFacts, candidateMap }
}

function suppressShadowedSpreads(rawSpreads: readonly RawSpread[]): RawSpread[] {
    return rawSpreads.filter((item, idx) => {
        for (let j = 0; j < rawSpreads.length; j++) {
            if (j === idx) continue
            const other = rawSpreads[j]
            if (other.values.length <= item.values.length) continue
            if (!item.values.every(v => other.valueSet.has(v))) continue
            if (item.files.every(f => other.fileSet.has(f))) return false
        }
        return true
    })
}

function detectShotgunSpreads(
    files: readonly string[],
    fileContents: ReadonlyMap<string, string> | undefined,
    repoRoot: string | undefined,
    shotgunMinFiles: number,
): ShotgunSpreadEntry[] {
    const { allFacts, candidateMap } = collectDiscriminantCandidates(files, fileContents, repoRoot)
    if (candidateMap.size === 0) return []

    const rawSpreads: RawSpread[] = []
    for (const candidate of candidateMap.values()) {
        const matchingFiles: string[] = []
        for (const facts of allFacts) {
            // Exclude the union's own definition file(s)
            if (candidate.defFiles.has(facts.file)) continue
            if (fileMatchesDiscriminantUnion(facts, candidate.values)) {
                matchingFiles.push(facts.file)
            }
        }
        if (matchingFiles.length >= shotgunMinFiles) {
            matchingFiles.sort()
            rawSpreads.push({
                values: candidate.values,
                valueSet: new Set(candidate.values),
                files: matchingFiles,
                fileSet: new Set(matchingFiles),
            })
        }
    }

    const filtered = suppressShadowedSpreads(rawSpreads)
    const results: ShotgunSpreadEntry[] = filtered.map(item => {
        const preview = item.values.length <= 6
            ? item.values.join(' | ')
            : `${item.values.slice(0, 6).join(' | ')} | +${item.values.length - 6} more`
        return {
            values: item.values,
            files: item.files,
            fileCount: item.files.length,
            detail: `Discriminant union (${preview}) branched across ${item.files.length} files`,
            fix: `Consolidate per-variant branching behind a single registry or polymorphic adapter interface instead of scattering checks across ${item.files.length} files.`,
        }
    })

    results.sort((a, b) =>
        b.fileCount - a.fileCount
        || b.values.length - a.values.length
        || a.values[0].localeCompare(b.values[0]),
    )

    return results
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

export function analyzeGravityAndDrift(params: AnalyzeGravityParams): GravityReport {
    const {
        repoRoot,
        files,
        fileContents,
        edges,
        bootFiles,
        listHotFiles,
        reactHookCountByFile,
        gitHistory,
        dupes,
        fixCommitsByFile,
        skipGit = false,
        config,
    } = params

    const driftMinCoChanges = config?.driftMinCoChanges ?? DEFAULT_DRIFT_MIN_CO_CHANGES
    const driftMinJaccard = config?.driftMinJaccard ?? DEFAULT_DRIFT_MIN_JACCARD
    const driftMinClusterSize = config?.driftMinClusterSize ?? DEFAULT_DRIFT_MIN_CLUSTER_SIZE
    const shotgunMinFiles = config?.shotgunMinFiles ?? DEFAULT_SHOTGUN_MIN_FILES

    const resolvedFixCommits: ReadonlyMap<string, number> =
        fixCommitsByFile !== undefined
            ? fixCommitsByFile
            : (!skipGit && repoRoot ? collectFixCommits(repoRoot) : new Map())

    const fanInByFile = buildFanInMap(edges)
    const hotspotByFile = buildHotspotLookup(gitHistory)

    const fileGravity: Record<string, FileGravity> = {}
    const allGravities: FileGravity[] = []
    const prodFileSet = new Set<string>()

    for (const file of files) {
        if (isProductionCandidate(file)) prodFileSet.add(file)
        const inBootGraph = bootFiles?.has(file) ?? false
        const inListHotPath = listHotFiles?.has(file) ?? false
        const commits = hotspotByFile.get(file)?.commits ?? 0
        const fixCommits = resolvedFixCommits.get(file) ?? 0
        const fanIn = fanInByFile.get(file) ?? 0
        const hookCount = reactHookCountByFile?.get(file) ?? 0

        const entry = scoreFileGravity(
            file,
            inBootGraph,
            inListHotPath,
            commits,
            fixCommits,
            fanIn,
            hookCount,
        )
        fileGravity[file] = entry
        allGravities.push(entry)
    }

    allGravities.sort((a, b) =>
        b.score - a.score
        || b.fixCommits - a.fixCommits
        || b.commits - a.commits
        || a.file.localeCompare(b.file),
    )
    const hotspots = allGravities.slice(0, HOTSPOTS_LIMIT)

    const parallelDriftClusters = detectParallelDriftClusters(
        prodFileSet,
        gitHistory,
        dupes,
        resolvedFixCommits,
        {
            driftMinCoChanges,
            driftMinJaccard,
            driftMinClusterSize,
        },
    )

    const shotgunSpreads = detectShotgunSpreads(
        files,
        fileContents,
        repoRoot,
        shotgunMinFiles,
    )

    return {
        fileGravity,
        hotspots,
        parallelDriftClusters,
        shotgunSpreads,
    }
}
