# archray

**The X-ray & causal gate engine for TypeScript codebases.**

Linters read one file at a time. AI coding agents edit one file at a time. Neither *sees* the global dependency graph, open-world state semantics, React Fiber traps, or runtime leaks that quietly turn a fast-moving repo into spaghetti.

`archray` v1.0 parses your entire TypeScript / React / Electron / Node repository once through a 3-pass compiler pipeline — producing a single-line causal gate bar, root-cause clusters, 4-level progressive zoom (`L0 -> L1 -> L2 -> L3`), and zero-false-positive CI gates.

[简体中文](./README.zh-CN.md) · [Architecture Spec (`docs/v1-spec.md`)](./docs/v1-spec.md) · [Agent Guide (`AGENTS.md`)](./AGENTS.md)

```text
$ npx archray --fast --gates --defects-only
Archray Causal Gate Dashboard (3120ms, mode: defects-only)
Gates: 1.closure ○ → 2.topology ✓ → 3.state ✗(2r,1m) → 4.flow ✓ → 5.lifecycle ✓ → 6.boundary ✓  |  7.tests ✓  8.structure ⚠(12)  9.scars ⚠(3)
First fail: 3.state (State Semantics) — 2 root(s), 0 diverged, 1 masked
```

> Status symbols: `✓` pass · `✗` fail (`Nr` roots, `Nd` diverged, `Nm` masked) · `⚠` warn · `◐` masked · `○` skip.

## Install

```bash
npm i -D archray
# or
bun add -d archray
```

Run once with zero config (auto-detects source roots and reads `tsconfig.json` path aliases):

```bash
npx archray
```

## v1.0 Architecture: 3-Pass Compiler + Projections

```text
Source Files
  └─► Shared AST Pool (parse once, content-hash cached)
        ├─► Pass 1: SemanticFacts
        │     • Scope & import bindings, α-normalized expression shape() fingerprints
        │     • R8 open-world escape taint (as-any, spread, dynamic key, Reflect, globalThis, export let)
        │     • Lexer-exact Entropy Scar inventory (as-any, @ts-ignore, eslint-disable, @archray-ignore, empty-catch)
        │     • Optional --typed TypeScript TypeChecker pass for type-level escape taint (zero cost when off)
        ├─► Pass 2: Open-World Semantic Checks & Domain Analyzers
        │     • POI open-world checks: R11a redundant-const-state, R11b mirrored-derived-state,
        │       zombie-self-write-state, R10 duplicate-derived-formula, R12 identity-wrapper-hook
        │     • Local masking on R8-escaped entities (never false-positive fail, never silent pass — counted as masked: N)
        │     • Unified State IR (React 19, Zustand v5, Jotai, Recoil, Valtio, TanStack Query, SWR, MobX, Redux/RTK, Next.js RSC/SSR)
        │     • Global runtime & topology analyzers (cycles, boundaries, boot leaks, async races, lifecycle & I/O resilience)
        └─► Pass 3: Pure-Function Causal 6+3 Gate Engine (zero I/O)
              • Core Defect Gates:   1.closure → 2.topology → 3.state → 4.flow → 5.lifecycle → 6.boundary
              • Extended Gates:      7.tests   8.structure   9.scars
              • Causal pruning (roots vs diverged), impact-sorted RootClusters, firstFail, & unused @archray-ignore veto
              └─► Pass 4: Projections — L0 causal pill bar, L1–L3 zoom, --gates, --scars, JSON, & Scar Ratchet
```

### Why v1.0 Feels Different

- **Causal priority over flat walls of counts**: Upstream failures (such as a `2.topology` cycle or `4.flow` effect cycle) tag downstream symptoms on the same file/component as `diverged`, surfacing `First fail:` and impact-sorted `RootCluster`s so you and your agent fix root causes first.
- **Open-world honesty (zero false positives via local masking)**: Arbitrary TypeScript repos are open-world. Any state entity that escapes static visibility (`as any`, object spread, dynamic bracket indexing, `Object.entries`/`Reflect`, `globalThis`, `export let`, or `--typed` `any`-flow) is locally **masked (`◐`)** with its exact escape reason — never a noisy false alarm, never silently rubber-stamped `pass`.
- **Clean separation of Defects vs. Structure vs. Scars**: Core Gates (`1..6`) + `7.tests` enforce real bugs; `8.structure` tracks complexity/coupling budgets (advisory `⚠ warn` under `--defects-only`); `9.scars` ratchets explicit escape hatches monotonically and **fails** on stale, unused `@archray-ignore` comments.
- **Built for AI-driven refactoring loops**: Includes pre-edit contract briefs (`--guard`), implementation-free module gene specs (`--distill`), generational promotion gates (`--compare`), diff anti-weakening audits (`--diff`), and zero-pollution incremental mutation testing (`--mutation`).

## Commands

```bash
# Causal gates & entropy scars (v1.0)
archray --gates                  # Full 6+3 Causal Gate Dashboard, firstFail, root clusters & R8 masked reasons
archray --gates --defects-only   # Exit code governed strictly by Core Gates (1..6) + 7.tests + unused @archray-ignore
archray --scars                  # Lexer-exact Scar inventory + unused @archray-ignore verification
archray --typed --gates          # Enable optional ts.TypeChecker pass for type-level R8 escape taint

# Progressive zoom (L0 -> L1 -> L2 -> L3)
archray                          # L0 quiet summary + causal pill bar (exit 1 on violations)
archray <dir>                    # L1 directory / module zoom
archray <file>                   # L2 file & function-state scalpel + store X-ray
archray <file>:<line>            # L3 symbol scalpel (callers, callees, writers/readers)
archray <file>::<symbol>         # L3 symbol scalpel by name

# AI refactoring & verification loop
archray --guard <file>           # Pre-edit contract, hazards, clone siblings & test command
archray --distill <dir|file>     # Implementation-free gene spec for clean-room rewrites
archray --compare HEAD <dir> --run-tests  # Generational promotion gate (PROMOTE / HOLD)
archray --diff [base]            # Anti-weakening audit (catches deleted assertions & complexity laundering)
archray --mutation [base|file]   # Zero-working-tree-edit incremental mutation testing

# Tracing & CI gates
archray --rule <name>            # Slice by a specific rule (e.g. poiSemantic, state-ir, frontend, ioResilience)
archray --trace-path <A> <B>     # Shortest import chain between two files
archray --trace-dep <pkg>        # Every import site for an npm package
archray --ratchet                # CI monotonic non-regression gate against baseline
archray --auto-ratchet           # Automatically lower baseline on improvement
```

### Flags

| Flag | What it does |
|---|---|
| `--gates` | Show the 6+3 Causal Gate Dashboard, `First fail:`, impact-sorted `RootCluster`s, and R8 masked entities |
| `--scars` | Show lexer-exact Entropy Scar inventory (`as-any`, `ts-suppress`, `lint-suppress`, `archray-ignore`, `empty-catch`) and fail on unused `@archray-ignore` |
| `--typed` | Run optional `ts.TypeChecker` pass from `tsconfig.json` for type-level R8 escape taint |
| `--defects-only` | Exit code governed strictly by Core Defect Gates (`1..6`) + `7.tests` + `unused-archray-ignore` (`8.structure` becomes advisory `warn`) |
| `--preset balanced\|strict` | Rule strictness override (default: `balanced`) |
| `--strict` | Shorthand for `--preset strict` |
| `--verbose`, `-v` | Show full metric table & architecture contract |
| `--radar` | Show advisory Diagnostic Radar, React/Expanded complexity & Logic Clones |
| `--fast` | Skip Knip dead-code pass (`1.closure` cleanly marked `○ skip`) |
| `--json` | Emit machine-readable JSON (includes `semanticFacts`, `poiSemantic`, `scars`, and `gates`) |
| `--config, -c <path>` | Custom path to `archray.config.ts/.mts/.mjs/.js/.json` |
| `--cwd <dir>` | Target repository root |
| `--no-cache` | Bypass content-hash AST parse cache |

## The 6+3 Causal Gates

| # | Gate | Tier | What It Checks |
|---|---|---|---|
| **1** | `closure` | Core | `deadFiles`, `deadDeps`, `deadExports`, `deadTypes`, `duplicateExports` (`○ skip` under `--fast`), plus R8 escape taint telemetry |
| **2** | `topology` | Core | Process/zone boundaries, unidirectional layers, cross-feature isolation, cross-module re-exports, static/dynamic file cycles, symbol & module cycles, boot-time heavy leaks, dead IPC/RPC contracts |
| **3** | `state` | Core | Multi-writer shared/React state, wide store subscriptions, reactive write bursts & broadcast storms, plus **POI open-world semantic checks** (`redundant-const-state`, `mirrored-derived-state`, `zombie-self-write-state`, `duplicate-derived-formula`, `identity-wrapper-hook`) with R8 local masking |
| **4** | `flow` | Core | React effect feedback cycles, derived-state-in-effect, render & reconciliation bugs, memoization/stability leaks, effect concurrency hazards, frontend perf/bundle bugs, plus ecosystem checks (**Zustand v5**, **Jotai/Recoil/Valtio**, **TanStack Query/SWR**, **MobX/Redux RTK**, **Next.js RSC/SSR**) |
| **5** | `lifecycle` | Core | Event/listener/stream/socket teardown leaks, poisoned in-flight Promise gates, async stale-write races & missing `AbortSignal`, KeepAlive hidden-view leaks |
| **6** | `boundary` | Core | I/O resilience (atomic writes, fetch timeouts, spawn error handlers, `JSON.parse`/stream safety) & platform/security hygiene (`unsafe-basename-join`, `unsafe-shell-spawn`, `unvalidated-open-external`, `hardcoded-secret-fallback`) |
| **7** | `tests` | Extended | Test & CI portability hygiene (`rmSync` retries, git identity, local timezone, fixed sleeps; `○ skip` when 0 test files scanned) |
| **8** | `structure` | Extended | `fanOutExcess`, `cognitiveExcess`, `containerSplit` (LCOM4), `exportSplit`, `reactComponentSplit` (`⚠ warn` in `--defects-only`, veto in full mode) |
| **9** | `scars` | Extended | Monotonically tracked escape hatches (`as-any`, `ts-suppress`, `lint-suppress`, `archray-ignore`, `empty-catch`); **unused `@archray-ignore` directives fail the gate** |

## Presets & Suppressions

- **`balanced` (default)**: Keeps every architecture, semantic, React, security/crash, race, leak, and hard IO-defect check enabled, while disabling 4 high-volume hardening checks (`checkFloatingThen`, `checkModuleCache`, `checkNonUniqueAtomicTmp`, `checkRmRetry`) for high signal-to-noise on existing repos.
- **`strict`**: Turns on all checks (`--strict` or `preset: 'strict'`).

Document intentional exceptions inline with a reason (or targeted rule ignore — stale ignores are automatically caught by Gate 9):

```ts
// archray-ok: bounded by fixed 3-language grammar set
// @archray-ignore: redundant-const-state — setter injected at runtime via test harness
```

## Custom Architecture Rules (`archray.config.ts`)

Drop an `archray.config.ts` in your repository root to enforce your own zones, layers, forbidden external imports, and preset (see Archray's own self-enforcing [`archray.config.ts`](./archray.config.ts) for a real-world example):

```ts
import { defineConfig } from 'archray'

export default defineConfig({
    preset: 'balanced',
    roots: ['shared', 'src', 'server'],
    baselineFile: '.archray-baseline.json',
    boundaries: [
        { from: 'shared', allow: [] },
        { from: 'client', deny: ['server'] },
        { from: 'server', deny: ['client'] },
    ],
    forbiddenExternalImports: [
        {
            fromPrefix: 'server/headless/',
            packages: ['electron'],
            fix: 'Keep headless runtime free of Electron GUI imports.',
        },
    ],
})
```

## Performance & Documentation

Built on a shared single-pass `ts.SourceFile` AST pool (`astPool`) plus content-hash parse caching across runs, with a single runtime dependency (`typescript`). On a real 944-file / 8,305-symbol / 404-test Electron + React monorepo (`strict` preset), a full `--fast` scan completes in **~4–8 seconds** on Node.js ≥ 20 and Bun.

- Full technical specification: [`docs/v1-spec.md`](./docs/v1-spec.md)
- Contributor & AI agent iron laws: [`AGENTS.md`](./AGENTS.md)
- Self-enforcing architecture contract: [`archray.config.ts`](./archray.config.ts)

## License

MIT
