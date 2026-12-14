// Self-enforcing architecture contract for Archray v1.0.
//
// Encodes Archray's 4-pass compilation topology and Iron Laws (see AGENTS.md & docs/v1-spec.md):
//   Pass 0/1: kernel (astPool, astUtils, semanticFacts, typedFacts, parseCache, atomicWrite)
//   Config:   config (config, fileResolve)
//   Pass 2:   analyzers (read-only domain analyzers over SemanticFacts + Graph)
//   Pass 3:   gates (pure zero-IO causal 6+3 gate engine — ZERO node:* built-ins)
//   Pipeline: pipeline (pass2, rules)
//   Workflow: workflows (delta, diffAudit, distill, drilldown, generation, guard, mutation)
//   Pass 4:   report (L0 pill bar, L1-L3 zoom, JSON & Scar projections)
//   Entry:    cli (cli, bin, index)
import { defineConfig, type FileClassification } from './src/config'

const KERNEL_FILES = new Set([
    'src/astPool.ts',
    'src/astUtils.ts',
    'src/semanticFacts.ts',
    'src/typedFacts.ts',
    'src/parseCache.ts',
    'src/atomicWrite.ts',
])

const CONFIG_FILES = new Set([
    'src/config.ts',
    'src/fileResolve.ts',
])

const GATE_FILES = new Set([
    'src/gates.ts',
])

const PIPELINE_FILES = new Set([
    'src/pass2.ts',
    'src/rules.ts',
])

const WORKFLOW_FILES = new Set([
    'src/delta.ts',
    'src/diffAudit.ts',
    'src/distill.ts',
    'src/drilldown.ts',
    'src/generation.ts',
    'src/guard.ts',
    'src/mutation.ts',
])

const REPORT_FILES = new Set([
    'src/report.ts',
])

const CLI_FILES = new Set([
    'src/cli.ts',
    'src/bin.ts',
    'src/index.ts',
    'src/indexKernel.ts',
    'src/indexFrontendAnalyzers.ts',
    'src/indexRuntimeAnalyzers.ts',
])

/** All Node.js I/O & runtime built-ins forbidden inside the pure Pass 3 Gate Engine & pure AST kernel. */
const NODE_BUILTINS = [
    'node:fs',
    'node:path',
    'node:os',
    'node:child_process',
    'node:crypto',
    'node:url',
    'node:module',
    'node:http',
    'node:https',
    'node:net',
    'node:process',
    'node:stream',
    'node:timers',
    'node:util',
    'node:worker_threads',
    'fs',
    'path',
    'os',
    'child_process',
    'crypto',
    'url',
    'module',
    'http',
    'https',
    'net',
    'stream',
    'timers',
    'worker_threads',
] as const

function classifyArchrayFile(relFile: string): FileClassification {
    const f = relFile.replace(/\\/g, '/')

    if (KERNEL_FILES.has(f)) {
        return { process: 'kernel', layer: 0, layerName: 'pass0-1:kernel', module: 'archray' }
    }
    if (CONFIG_FILES.has(f)) {
        return { process: 'config', layer: 1, layerName: 'config', module: 'archray' }
    }
    if (GATE_FILES.has(f)) {
        return { process: 'gates', layer: 3, layerName: 'pass3:gates', module: 'archray' }
    }
    if (PIPELINE_FILES.has(f)) {
        return { process: 'pipeline', layer: 3, layerName: 'pipeline', module: 'archray' }
    }
    if (WORKFLOW_FILES.has(f)) {
        return { process: 'workflows', layer: 4, layerName: 'workflows', module: 'archray' }
    }
    if (REPORT_FILES.has(f)) {
        return { process: 'report', layer: 5, layerName: 'pass4:report', module: 'archray' }
    }
    if (CLI_FILES.has(f)) {
        const layer = f === 'src/cli.ts' ? 6 : 7
        return { process: 'cli', layer, layerName: f === 'src/cli.ts' ? 'cli:main' : 'cli:entry', module: 'archray' }
    }

    // Default for all other production files under src/: Pass 2 domain analyzers.
    return { process: 'analyzers', layer: 2, layerName: 'pass2:analyzers', module: 'archray' }
}

export default defineConfig({
    preset: 'balanced',
    roots: ['src'],
    testRoots: ['test'],
    entrypoints: [
        'src/index.ts',
        'src/bin.ts',
        'src/cli.ts',
        'src/config.ts',
    ],
    compositionRoots: [
        'src/rules.ts',
        'src/pass2.ts',
        'src/cli.ts',
        'src/report.ts',
        'src/index.ts',
    ],
    exportSplitExemptPrefixes: [
        'src/astUtils.ts',
        'src/index.ts',
        'src/indexKernel.ts',
        'src/indexFrontendAnalyzers.ts',
        'src/indexRuntimeAnalyzers.ts',
    ],
    classifyFile: classifyArchrayFile,
    boundaries: [
        {
            // Iron Law #1: Pass 0/1 kernel is self-contained and never depends upward.
            from: 'kernel',
            allow: [],
            fix: 'Pass 0/1 kernel files (astPool, astUtils, semanticFacts, typedFacts, parseCache, atomicWrite) must never import config, analyzers, gates, pipeline, workflows, report, or CLI.',
        },
        {
            // Config holds schema & analyzer option types (import type), never pipeline/gates/report/CLI.
            from: 'config',
            deny: ['gates', 'pipeline', 'workflows', 'report', 'cli'],
            fix: 'Keep config.ts & fileResolve.ts decoupled from gates, pipeline (rules/pass2), workflows, report, and CLI.',
        },
        {
            // Pass 2 domain analyzers consume kernel/config/analyzers only — never orchestrators, report, or CLI.
            from: 'analyzers',
            allow: ['kernel', 'config'],
            fix: 'Pass 2 analyzers must not import gates.ts, rules.ts, pass2.ts, workflows, report.ts, or cli.ts. Share facts via src/semanticFacts.ts or src/astUtils.ts.',
        },
        {
            // Pass 3 Gate Engine reads only SemanticFacts & ArchReport types — never analyzers, report, or CLI.
            from: 'gates',
            allow: ['kernel', 'pipeline'],
            fix: 'Pass 3 gates.ts must remain a pure projection over SemanticFacts & ArchReport without importing analyzers, workflows, report.ts, or cli.ts.',
        },
        {
            // Pipeline orchestrators (pass2.ts, rules.ts) stay independent of terminal formatting & CLI.
            from: 'pipeline',
            deny: ['report', 'cli'],
            fix: 'Keep pipeline orchestrators (pass2.ts, rules.ts) free of report formatting and CLI concerns.',
        },
        {
            // Refactoring/verification workflows stay decoupled from terminal report & CLI.
            from: 'workflows',
            deny: ['report', 'cli'],
            fix: 'Keep workflow modules decoupled from report.ts and cli.ts.',
        },
        {
            // Pass 4 report formatters never import CLI entrypoints.
            from: 'report',
            deny: ['cli'],
            fix: 'Pass 4 report.ts must not depend on CLI entrypoints.',
        },
    ],
    forbiddenExternalImports: [
        {
            // Iron Law #3: Pass 3 Gate Engine is a 100% pure function (zero fs / child_process / I/O).
            fromPrefix: 'src/gates.ts',
            packages: NODE_BUILTINS,
            detail: spec => `Iron Law violation: pure Gate Engine (src/gates.ts) must not import Node built-in '${spec}'.`,
            fix: 'Keep src/gates.ts 100% pure (zero I/O). Pass precomputed data in via ArchReport / SemanticFacts.',
        },
        {
            // Iron Law #1: Pure AST Pass 0/1 core modules must stay filesystem-free.
            fromPrefix: 'src/astPool.ts',
            packages: NODE_BUILTINS,
            fix: 'Keep src/astPool.ts pure (TypeScript AST only, zero Node I/O).',
        },
        {
            fromPrefix: 'src/astUtils.ts',
            packages: NODE_BUILTINS,
            fix: 'Keep src/astUtils.ts pure (TypeScript AST helpers only, zero Node I/O).',
        },
        {
            fromPrefix: 'src/semanticFacts.ts',
            packages: NODE_BUILTINS,
            fix: 'Keep Pass 1 src/semanticFacts.ts pure (zero Node I/O); filesystem-backed TypeChecker belongs in src/typedFacts.ts.',
        },
    ],
    architectureLegend: [
        '4-Pass Compilation Topology: Pass 0/1 kernel -> Pass 2 analyzers -> Pass 3 pure gates -> Pass 4 report -> cli',
        'Iron Law #1: kernel (astPool, astUtils, semanticFacts, typedFacts) never imports analyzers, gates, pipeline, or cli',
        'Iron Law #2: analyzers never import rules.ts, pass2.ts, report.ts, or cli.ts',
        'Iron Law #3: src/gates.ts is a 100% pure function (ZERO node:* built-in imports)',
    ],
    describeImportContract: (_file, cls) => {
        switch (cls.process) {
            case 'kernel':
                return { allowed: ['kernel'], forbidden: ['config', 'analyzers', 'gates', 'pipeline', 'workflows', 'report', 'cli'] }
            case 'config':
                return { allowed: ['kernel', 'config', 'analyzers (type-only)'], forbidden: ['gates', 'pipeline', 'workflows', 'report', 'cli'] }
            case 'analyzers':
                return { allowed: ['kernel', 'config', 'analyzers'], forbidden: ['gates', 'pipeline', 'workflows', 'report', 'cli'] }
            case 'gates':
                return { allowed: ['kernel', 'pipeline (ArchReport type)'], forbidden: ['analyzers', 'workflows', 'report', 'cli', 'node:*'] }
            case 'pipeline':
                return { allowed: ['kernel', 'config', 'analyzers', 'gates', 'pipeline', 'workflows'], forbidden: ['report', 'cli'] }
            case 'workflows':
                return { allowed: ['kernel', 'config', 'analyzers', 'pipeline', 'workflows'], forbidden: ['report', 'cli'] }
            case 'report':
                return { allowed: ['kernel', 'config', 'analyzers', 'gates', 'pipeline', 'workflows'], forbidden: ['cli'] }
            default:
                return { allowed: ['all internal zones'], forbidden: [] }
        }
    },
})
