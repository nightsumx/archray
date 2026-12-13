// Run-to-run Delta Receipt for `scripts/arch.ts`.
//
// Persists the previous run's ArchBaseline in `os.tmpdir()` keyed by repo path hash
// (zero git pollution), so every interactive run prints a crisp 1–2 line delta showing
// exactly what improved or regressed since the last run.
import * as crypto from 'node:crypto'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import type { ArchBaseline, ArchSummary } from './rules'
import { writeFileAtomicSync } from './atomicWrite'
import { compareBaselines } from './rules'

export interface ArchSnapshot {
    updatedAt: number
    lastFast: boolean
    last: ArchBaseline
    lastFull?: ArchBaseline
}

export interface MetricDelta {
    metric: keyof ArchSummary
    before: number
    after: number
    delta: number
}

export interface DeltaReceipt {
    elapsedSec: number
    improved: MetricDelta[]
    regressed: MetricDelta[]
    fileRegressions: string[]
    unchanged: boolean
}

const DEAD_METRICS = new Set<keyof ArchSummary>([
    'deadFiles',
    'deadDeps',
    'deadExports',
    'deadTypes',
    'duplicateExports',
])

export function snapshotPath(repoRoot: string): string {
    const hash = crypto.createHash('sha1').update(path.resolve(repoRoot)).digest('hex').slice(0, 10)
    return path.join(os.tmpdir(), `archray-last-${hash}.json`)
}

export function readLastSnapshot(repoRoot: string): ArchSnapshot | null {
    const file = snapshotPath(repoRoot)
    try {
        if (!fs.existsSync(file)) return null
        const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as ArchSnapshot
        if (!raw || typeof raw.updatedAt !== 'number' || !raw.last?.summary) return null
        return raw
    }
    catch {
        return null
    }
}

export function shouldUpdateSnapshot(
    prev: ArchSnapshot | null,
    delta: DeltaReceipt | null,
    opts: { isGlobalView: boolean, fast: boolean },
): boolean {
    if (!prev) return true
    if (!opts.isGlobalView) return false
    if (!opts.fast && !prev.lastFull) return true
    return Boolean(delta && !delta.unchanged)
}

export function writeLastSnapshot(
    repoRoot: string,
    baseline: ArchBaseline,
    fast: boolean,
    prev: ArchSnapshot | null,
    nowMs: number = Date.now(),
) {
    const file = snapshotPath(repoRoot)
    const next: ArchSnapshot = {
        updatedAt: nowMs,
        lastFast: fast,
        last: baseline,
        lastFull: fast ? prev?.lastFull : baseline,
    }
    try {
        writeFileAtomicSync(file, JSON.stringify(next))
    }
    catch {
        // Best-effort cache in tmpdir; never fail the checker on tmp write errors
    }
}

export function computeDelta(
    prev: ArchSnapshot | null,
    curr: ArchBaseline,
    fast: boolean,
    nowMs: number = Date.now(),
): DeltaReceipt | null {
    if (!prev) return null
    const improved: MetricDelta[] = []
    const regressed: MetricDelta[] = []
    const keys = Object.keys(curr.summary) as (keyof ArchSummary)[]

    for (const k of keys) {
        const isDead = DEAD_METRICS.has(k)
        if (isDead && (fast || !prev.lastFull)) continue
        const before = (isDead ? prev.lastFull!.summary[k] : prev.last.summary[k]) ?? 0
        const after = curr.summary[k] ?? 0
        if (after === before) continue
        const entry: MetricDelta = { metric: k, before, after, delta: after - before }
        if (after < before) improved.push(entry)
        else regressed.push(entry)
    }

    improved.sort((a, b) => a.delta - b.delta || a.metric.localeCompare(b.metric))
    regressed.sort((a, b) => b.delta - a.delta || a.metric.localeCompare(b.metric))

    const refBaseline = !fast && prev.lastFull ? prev.lastFull : prev.last
    const rawRegs = compareBaselines(refBaseline, curr).regressions
    const fileRegressions = rawRegs.filter(r => {
        // Keep per-file/state regressions (summary ones are already in `regressed`)
        if (r.startsWith('summary.')) return false
        if ((fast || !prev.lastFull) && r.includes('deadCode')) return false
        return true
    })

    const elapsedSec = Math.max(0, Math.round((nowMs - prev.updatedAt) / 1000))
    const unchanged = improved.length === 0 && regressed.length === 0 && fileRegressions.length === 0
    return { elapsedSec, improved, regressed, fileRegressions, unchanged }
}

function formatAge(sec: number): string {
    if (sec < 60) return `${sec}s ago`
    if (sec < 3600) return `${Math.round(sec / 60)}m ago`
    return `${Math.round(sec / 3600)}h ago`
}

export function formatDeltaReceipt(delta: DeltaReceipt | null): string[] {
    if (!delta) return []
    const age = formatAge(delta.elapsedSec)
    if (delta.unchanged) return [`Delta vs prev (${age}): no change`]

    const parts: string[] = []
    if (delta.improved.length > 0) {
        const shown = delta.improved.slice(0, 6).map(m => `${m.metric} ${m.before}->${m.after} (${m.delta})`)
        const extra = delta.improved.length > 6 ? ` (+${delta.improved.length - 6})` : ''
        parts.push(`improved: ${shown.join(', ')}${extra}`)
    }
    if (delta.regressed.length > 0) {
        const shown = delta.regressed.slice(0, 5).map(m => `${m.metric} ${m.before}->${m.after} (+${m.delta})`)
        const extra = delta.regressed.length > 5 ? ` (+${delta.regressed.length - 5})` : ''
        parts.push(`REGRESSED: ${shown.join(', ')}${extra}`)
    }
    else if (delta.fileRegressions.length === 0) {
        parts.push('regressions: none')
    }

    const lines = [`Delta vs prev (${age}): ${parts.join(' | ')}`]
    if (delta.fileRegressions.length > 0) {
        const shown = delta.fileRegressions.slice(0, 4).join('; ')
        const extra = delta.fileRegressions.length > 4 ? ` (+${delta.fileRegressions.length - 4} more)` : ''
        lines.push(`  ! new regressions: ${shown}${extra}`)
    }
    return lines
}
