// Static test coverage gaps + CRAP risk scoring (`--rule untested`).
//
// Cross-references function complexity with static test reachability (`testImpact`)
// and git commit churn to surface complex functions with zero direct or 1-hop test reachability.
import type { GitHistoryReport } from './gitHistory'
import type { FunctionComplexity, TestImpact } from './graph'

export const UNTESTED_MIN_COGNITIVE = 15
export const UNTESTED_MIN_CYCLOMATIC = 10
export const UNTESTED_MIN_EXPANDED = 25

export type TestReachability = 'direct' | 'transitive' | 'none'

export interface UntestedHotspot {
    file: string
    name: string
    line: number
    cognitive: number
    cyclomatic: number
    expandedCognitive?: number
    crap: number
    commits: number
    riskScore: number
    isReact: boolean
}

export function getTestReachability(file: string, testImpact: ReadonlyMap<string, TestImpact>): TestReachability {
    const t = testImpact.get(file)
    if (!t) return 'none'
    if (t.direct.length > 0) return 'direct'
    if (t.transitive.length > 0) return 'transitive'
    return 'none'
}

// CRAP(cc, cov) = cc^2 * (1 - cov)^3 + cc; at cov = 0 -> cc^2 + cc
export function computeCrapScore(cyclomatic: number, coverage: number = 0): number {
    const u = Math.max(0, Math.min(1, 1 - coverage))
    return Math.round(cyclomatic * cyclomatic * u * u * u + cyclomatic)
}

export function detectUntestedHotspots(
    complexities: readonly FunctionComplexity[],
    testImpact: ReadonlyMap<string, TestImpact>,
    git?: GitHistoryReport,
): UntestedHotspot[] {
    const out: UntestedHotspot[] = []
    for (const fn of complexities) {
        if (getTestReachability(fn.file, testImpact) !== 'none') continue
        const exp = fn.expandedCognitive ?? 0
        if (
            fn.cognitive < UNTESTED_MIN_COGNITIVE
            && fn.cyclomatic < UNTESTED_MIN_CYCLOMATIC
            && exp < UNTESTED_MIN_EXPANDED
        ) {
            continue
        }
        const crap = computeCrapScore(fn.cyclomatic, 0)
        const commits = git?.hotspots.get(fn.file)?.commits ?? 0
        const riskScore = Math.round(crap * (1 + Math.log1p(commits)))
        out.push({
            file: fn.file,
            name: fn.name,
            line: fn.line,
            cognitive: fn.cognitive,
            cyclomatic: fn.cyclomatic,
            ...(fn.expandedCognitive !== undefined ? { expandedCognitive: fn.expandedCognitive } : {}),
            crap,
            commits,
            riskScore,
            isReact: fn.react !== undefined,
        })
    }

    return out.sort((a, b) =>
        b.riskScore - a.riskScore
        || b.cognitive - a.cognitive
        || a.file.localeCompare(b.file)
        || a.line - b.line,
    )
}
