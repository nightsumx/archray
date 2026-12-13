// Git history intelligence: recency-weighted churn hotspots & hidden co-change coupling.
//
// Caches parsed git log per HEAD SHA in os.tmpdir() (~10ms cache hit, ~200ms cold miss).
// Subtracts live static/dynamic/reexport import edges at query time so only *implicit*
// co-change couplings (invisible to the import graph) are surfaced.
import { execFileSync } from 'node:child_process'
import * as crypto from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import type { DepEdge } from './graph'
import { writeFileAtomicSync } from './atomicWrite'
import { PROD_ROOTS } from './graph'

export const COCHANGE_MAX_FILES_PER_COMMIT = 30
export const COCHANGE_MIN_REVISIONS = 5
export const COCHANGE_MIN_SHARED = 5
export const COCHANGE_MIN_DEGREE = 0.35
export const COCHANGE_STRONG_DEGREE = 0.5
const HALF_LIFE_SECONDS = 90 * 86400
const CACHE_VERSION = 1

export interface FileHotspot {
    file: string
    commits: number
    weightedChurn: number
    lastCommitTs: number
}

export interface CoChangePair {
    fileA: string
    fileB: string
    revisionsA: number
    revisionsB: number
    sharedRevisions: number
    degree: number
    strong: boolean
}

export interface GitHistoryReport {
    available: boolean
    headSha: string
    commitsAnalyzed: number
    commitsSkipped: number
    hotspots: Map<string, FileHotspot>
    topHotspots: FileHotspot[]
    hiddenCoChanges: CoChangePair[]
}

export const EMPTY_GIT_HISTORY: GitHistoryReport = {
    available: false,
    headSha: '',
    commitsAnalyzed: 0,
    commitsSkipped: 0,
    hotspots: new Map(),
    topHotspots: [],
    hiddenCoChanges: [],
}

interface CachedGitData {
    version: number
    headSha: string
    commitsAnalyzed: number
    commitsSkipped: number
    hotspots: FileHotspot[]
    rawPairs: CoChangePair[]
}

function cachePathFor(repoRoot: string): string {
    const hash = crypto.createHash('sha1').update(path.resolve(repoRoot)).digest('hex').slice(0, 12)
    return path.join(os.tmpdir(), `archray-git-${hash}.json`)
}

function readHeadSha(repoRoot: string): string | null {
    try {
        return execFileSync('git', ['rev-parse', '--verify', 'HEAD'], {
            cwd: repoRoot,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'ignore'],
            timeout: 3000,
        }).trim() || null
    }
    catch {
        return null
    }
}

export function parseGitLogToRawData(
    logOutput: string,
    nowSec: number,
    headSha: string,
): CachedGitData {
    const revCounts = new Map<string, number>()
    const weightedChurn = new Map<string, number>()
    const lastCommitTs = new Map<string, number>()
    const pairCounts = new Map<string, number>()

    let commitsAnalyzed = 0
    let commitsSkipped = 0

    let curTs = 0
    let curFiles = new Set<string>()

    const flushCommit = () => {
        if (curFiles.size === 0) return
        const files = [...curFiles]
        const ageSec = Math.max(0, nowSec - curTs)
        const weight = 1 / (1 + ageSec / HALF_LIFE_SECONDS)

        for (const f of files) {
            revCounts.set(f, (revCounts.get(f) ?? 0) + 1)
            weightedChurn.set(f, (weightedChurn.get(f) ?? 0) + weight)
            if (curTs > (lastCommitTs.get(f) ?? 0)) lastCommitTs.set(f, curTs)
        }

        if (files.length > COCHANGE_MAX_FILES_PER_COMMIT) {
            commitsSkipped++
            return
        }

        commitsAnalyzed++
        if (files.length < 2) return
        files.sort()
        for (let i = 0; i < files.length; i++) {
            const a = files[i]
            for (let j = i + 1; j < files.length; j++) {
                const key = `${a}\0${files[j]}`
                pairCounts.set(key, (pairCounts.get(key) ?? 0) + 1)
            }
        }
    }

    for (const rawLine of logOutput.split('\n')) {
        const line = rawLine.trim()
        if (!line) continue
        if (line.startsWith('___C ')) {
            flushCommit()
            curTs = Number(line.slice(5)) || nowSec
            curFiles = new Set()
            continue
        }
        if (line.includes('.test.') || line.includes('e2e') || line.endsWith('.d.ts')) continue
        curFiles.add(line)
    }
    flushCommit()

    const hotspots: FileHotspot[] = []
    for (const [file, commits] of revCounts) {
        hotspots.push({
            file,
            commits,
            weightedChurn: Math.round((weightedChurn.get(file) ?? 0) * 10) / 10,
            lastCommitTs: lastCommitTs.get(file) ?? 0,
        })
    }
    hotspots.sort((a, b) => b.weightedChurn - a.weightedChurn || b.commits - a.commits || a.file.localeCompare(b.file))

    const rawPairs: CoChangePair[] = []
    for (const [key, shared] of pairCounts) {
        if (shared < COCHANGE_MIN_SHARED) continue
        const sep = key.indexOf('\0')
        const fileA = key.slice(0, sep)
        const fileB = key.slice(sep + 1)
        const revA = revCounts.get(fileA) ?? 0
        const revB = revCounts.get(fileB) ?? 0
        if (revA < COCHANGE_MIN_REVISIONS || revB < COCHANGE_MIN_REVISIONS) continue
        const degree = shared / ((revA + revB) / 2)
        if (degree < COCHANGE_MIN_DEGREE) continue
        rawPairs.push({
            fileA,
            fileB,
            revisionsA: revA,
            revisionsB: revB,
            sharedRevisions: shared,
            degree: Math.round(degree * 100) / 100,
            strong: degree >= COCHANGE_STRONG_DEGREE,
        })
    }
    rawPairs.sort((a, b) => b.degree - a.degree || b.sharedRevisions - a.sharedRevisions || a.fileA.localeCompare(b.fileA))

    return {
        version: CACHE_VERSION,
        headSha,
        commitsAnalyzed,
        commitsSkipped,
        hotspots,
        rawPairs,
    }
}

export function buildGitHistoryReport(
    cached: CachedGitData,
    liveFiles: ReadonlySet<string>,
    fileEdges: readonly DepEdge[],
): GitHistoryReport {
    // Undirected set of live import/reexport edges (both directions) so we subtract static links
    const linked = new Set<string>()
    for (const e of fileEdges) {
        if (e.external || e.from === e.to) continue
        const pair = e.from < e.to ? `${e.from}\0${e.to}` : `${e.to}\0${e.from}`
        linked.add(pair)
    }

    const hotspots = new Map<string, FileHotspot>()
    const topHotspots: FileHotspot[] = []
    for (const h of cached.hotspots) {
        if (!liveFiles.has(h.file)) continue
        hotspots.set(h.file, h)
        topHotspots.push(h)
    }

    const hiddenCoChanges: CoChangePair[] = []
    for (const p of cached.rawPairs) {
        if (!liveFiles.has(p.fileA) || !liveFiles.has(p.fileB)) continue
        const key = p.fileA < p.fileB ? `${p.fileA}\0${p.fileB}` : `${p.fileB}\0${p.fileA}`
        if (linked.has(key)) continue
        hiddenCoChanges.push(p)
    }

    return {
        available: true,
        headSha: cached.headSha,
        commitsAnalyzed: cached.commitsAnalyzed,
        commitsSkipped: cached.commitsSkipped,
        hotspots,
        topHotspots,
        hiddenCoChanges,
    }
}

export function analyzeGitHistory(
    repoRoot: string,
    liveFiles: ReadonlySet<string>,
    fileEdges: readonly DepEdge[],
    roots: readonly string[] = PROD_ROOTS,
): GitHistoryReport {
    const headSha = readHeadSha(repoRoot)
    if (!headSha) return EMPTY_GIT_HISTORY

    const cacheFile = cachePathFor(repoRoot)
    try {
        if (fs.existsSync(cacheFile)) {
            const parsed = JSON.parse(fs.readFileSync(cacheFile, 'utf8')) as CachedGitData
            if (parsed.version === CACHE_VERSION && parsed.headSha === headSha) {
                return buildGitHistoryReport(parsed, liveFiles, fileEdges)
            }
        }
    }
    catch {
        // Cache unreadable — fall through and regenerate
    }

    try {
        const existingRoots = roots.filter(r => fs.existsSync(path.join(repoRoot, r)))
        if (existingRoots.length === 0) return EMPTY_GIT_HISTORY
        const out = execFileSync(
            'git',
            [
                'log',
                '--since=12 months ago',
                '--no-merges',
                '--format=___C %ct',
                '--name-only',
                '--',
                ...existingRoots,
            ],
            {
                cwd: repoRoot,
                encoding: 'utf8',
                maxBuffer: 32 * 1024 * 1024,
                stdio: ['ignore', 'pipe', 'ignore'],
                timeout: 10000,
            },
        )
        const nowSec = Math.floor(Date.now() / 1000)
        const data = parseGitLogToRawData(out, nowSec, headSha)
        try {
            writeFileAtomicSync(cacheFile, JSON.stringify(data))
        }
        catch {
            // Best-effort tmpdir cache
        }
        return buildGitHistoryReport(data, liveFiles, fileEdges)
    }
    catch {
        return EMPTY_GIT_HISTORY
    }
}
