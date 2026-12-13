# archray

**The X-ray of your TypeScript codebase.**

Linters read one file at a time. AI coding agents edit one file at a time. Neither *sees* the global dependency graph, React Fiber traps, cross-file state ownership, or runtime leaks that quietly turn a fast-moving repo into spaghetti.

`archray` parses your entire TypeScript/React repo in a single shared AST pass and gives you (and your agent) a 4-level progressive X-ray (`L0 -> L1 -> L2 -> L3`) plus zero-noise CI gates.

[简体中文](./README.zh-CN.md)

```text
$ npx archray --fast
archray: 944 files, 8305 symbols, 404 test files (3901ms, fast/no-knip, preset: strict)
PASS: zero architecture & defect violations.
```

## Install

```bash
npm i -D archray
# or
bun add -d archray
```

Try once with zero config (auto-detects source roots and reads `tsconfig.json` path aliases):

```bash
npx archray
```

## Why archray

- **Quiet by default, ruthless on failure**: Passing runs print 2 lines. Failing runs print *only* metrics `> 0` with top `file:line` locations — no 35-row wall of zeros, no advisory spam unless you pass `--radar` or `--verbose`.
- **Understands React & its ecosystem via a Unified State IR**: Normalizes **React 19** (`useState`/`useRef`/`useEffect`), **Zustand v5**, **Jotai**, **Recoil**, **Valtio**, **TanStack Query**, **SWR**, **MobX**, **Redux / RTK**, and **Next.js App Router (RSC / SSR)** into one cross-file Function–State Graph (import-gated, ~0ms when unused). Catches cross-library reactive cycles, component LCOM4 splits across mixed state hooks, unstable selector crashes, atom-in-render/cycle bugs, stale query keys, missing `observer()`, async mutations outside `action`, RSC server-secret leaks to client bundles, and surfaces unified cross-file readers/writers in `L2`, `L3`, `--guard`, `--distill`, and `--rule state-ir`.
- **Catches real production bugs, not style nits**: Every runtime detector was distilled from recurring real-world bugs across Electron, Node, and browser apps — boot-time eager heavy imports, unbatched store write storms, dead IPC/RPC contracts, stale async races, unref'd keepalive handles, atomic temp-file collisions, unsafe `path.basename` / `shell: true` / `openExternal` security redlines, and flaky tests.
- **Built for AI-driven refactoring loops**: Includes pre-edit contract briefs (`--guard`), implementation-free module gene specs (`--distill`), generational promotion gates (`--compare`), diff anti-weakening audits (`--diff`), and zero-pollution incremental mutation testing (`--mutation`).

## Commands

```bash
# Progressive zoom (L0 -> L1 -> L2 -> L3)
archray                          # L0 quiet summary (exit 1 if any defect > 0)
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
archray --rule <name>            # Slice by a specific rule (e.g. state-ir, frontend, ioResilience, lifecycleLeak)
archray --trace-path <A> <B>     # Shortest import chain between two files
archray --trace-dep <pkg>        # Every import site for an npm package
archray --ratchet                # CI monotonic non-regression gate against baseline
archray --auto-ratchet           # Automatically lower baseline on improvement
```

### Flags

| Flag | What it does |
|---|---|
| `--preset balanced\|strict` | Rule strictness override (default: `balanced`) |
| `--strict` | Shorthand for `--preset strict` |
| `--verbose`, `-v` | Show full metric table & architecture contract |
| `--radar` | Show advisory Diagnostic Radar, React/Expanded complexity & Logic Clones |
| `--fast` | Skip Knip dead-code pass (graph + AST detectors only) |
| `--json` | Emit machine-readable JSON |
| `--config, -c <path>` | Custom path to `archray.config.ts/.js/.json` |
| `--cwd <dir>` | Target repository root |
| `--no-cache` | Bypass content-hash AST parse cache |

## What It Checks

| Pillar | Highlights |
|---|---|
| **Architecture & Graph** | Process/zone boundaries, unidirectional layers, cross-feature isolation, static/dynamic file cycles, symbol cycles, module cycles, LCOM4 split containers, multi-writer shared state, cognitive & expanded complexity, fan-out hubs, shallow dirs, logic clones, Knip dead code |
| **First-Class React & Ecosystem** | Fiber render graph, hook/component LCOM4 cohesion, render-phase side effects, nested component definitions, prop drilling; **Zustand v5** unstable selector infinite-loop traps; **Jotai / Recoil / Valtio** (`atom-in-render`, derived atom cycles, unbounded `atomFamily`, duplicate Recoil keys, raw proxy reads / snapshot mutations / subscribe leaks); **TanStack Query / SWR** (`QueryClient` in render, missing `queryKey`/`useSWR` deps, `useEffect` data mirroring, ignored `AbortSignal`); **MobX / Redux RTK** (missing `observer`, reaction leaks, post-`await` mutations outside `action`, computed side effects, unstable `useSelector`, state mutation outside reducer); **Next.js / RSC / SSR** (client hooks in Server Components, server secrets imported into `'use client'` graphs, missing `NEXT_PUBLIC_` env prefix, SSR module mutable state) |
| **Global Runtime & Reliability** | Boot-time heavy/sync leaks, reactive store write storms, dead IPC/RPC contracts, async stale-write races & missing `AbortSignal`, unref'd timers/sockets (`keepAliveLeak`), listener/stream/socket lifecycle leaks, atomic write & `JSON.parse`/stream IO resilience, zero-FP security redlines (`unsafe-basename-join`, `unsafe-shell-spawn`, `unvalidated-open-external`, `hardcoded-secret-fallback`) |
| **Verification & Test Hygiene** | Portable black-box seed test classification, untested CRAP hotspots, low-signal/weakened tests, flaky test patterns (`rmSync` retry, git identity, local timezone, fixed sleeps), diff anti-weakening audit, incremental mutation testing |

## Presets: `balanced` vs `strict`

- **`balanced` (default)**: Keeps every architecture, React bug, security/crash, race, leak, and hard IO-defect check enabled, while disabling 4 high-volume hardening checks (`checkFloatingThen`, `checkModuleCache`, `checkNonUniqueAtomicTmp`, `checkRmRetry`) so existing repositories get immediate signal without noise.
- **`strict`**: Turns on all checks. Enable via `--strict` or `preset: 'strict'` in `archray.config.ts`.

Any intentional exception can be documented inline with a reason:

```ts
// archray-ok: bounded by fixed 3-language grammar set
```

## Custom Architecture Rules (`archray.config.ts`)

Drop an `archray.config.ts` in your repository root to encode your own boundaries, layers, forbidden external imports, and preset:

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

## Performance

Built on a shared single-pass `ts.SourceFile` AST pool (`astPool`) plus content-hash parse caching across runs. On a real 944-file / 8,305-symbol / 404-test Electron + React monorepo (`strict` preset), a full `--fast` scan completes in **~4–8 seconds** on Node.js and Bun with a single runtime dependency (`typescript`).

## License

MIT
