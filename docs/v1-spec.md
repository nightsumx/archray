# Archray v1.0 Architecture Specification

> **Design Lineage**: Fuses **POI**'s low-entropy semantic core (`compiler/check.ts`, `docs/39-poi-spec.md`, `entropy-cli.ts`) with **Limn**'s causal gate pipeline & local masking engine (`scripts/site-audit-core.ts`, `lab/stage-diff.ts`), adapted to **open-world** TypeScript / React / Electron / Node repositories.

---

## 0. Core Axioms

1. **Unique Compilation Topology** (from POI):
   ```
   Source Files
     └─► Shared AST Pool (parse once)
           └─► Pass 1: SemanticFacts (scope, bindings, CFG guards, escape taint, α-fingerprints, scars)
                 └─► Pass 2: Domain Analyzers (read-only consumers of SemanticFacts + Graph)
                       └─► Pass 3: Pure Gate Engine (zero fs, causal 6+3 gates, local masking, root clusters)
                             └─► Pass 4: Projections (L0 pill bar, L1–L3 zoom, JSON, Scar Ratchet)
   ```
   No analyzer may bypass `withAstPool`. New semantic logic lives in `SemanticFacts`, not duplicated across 20 files.

2. **Open-World Honesty (Zero False Positives via Local Masking)** (POI R8 + Limn `masked`):
   - Unlike POI (a closed-world framework), Archray inspects arbitrary open-world TS/React/Zustand/MobX/Jotai/Redux codebases.
   - Any state entity that escapes closed-world static visibility (`as any`, object spread, dynamic bracket key, `Object.entries`/`Reflect`, `globalThis`, exported mutable `let`) is marked **`escaped`** in `SemanticFacts`.
   - Closed-world semantic checks (R11 redundant state, zombie self-write) are **locally masked** on escaped entities:
     - Never reported as a false-positive `fail`.
     - Never silently reported as `pass` — honestly counted as `masked: N` with exact escape reason.

3. **Causal Priority over Flat Symptom Lists** (from Limn 11-Gate & `stage-diff`):
   - Findings flow through a **6 Core + 3 Extended** causal gate pipeline with `firstFail`.
   - Upstream failures tag downstream symptoms on the same file/component as `diverged` (`isRoot: false`), surfacing `roots` first grouped into impact-sorted `RootCluster`s.

4. **Veto vs. Scar vs. Advisory Separation** (from POI `11-entropy.md`):
   - **Core Defect Gates (1–6)** + **Tests (7)**: real runtime defects, leaks, races, cycles, broken boundaries, provably redundant/zombie state.
   - **Structure Gate (8)**: complexity & coupling budgets (`fanOut`, `cognitive`, `LCOM4`, `exportSplit`) — advisory `warn` in `--defects-only` mode, full gate in default/strict modes.
   - **Scar Gate (9)**: explicit escape hatches (`as any`, `@ts-ignore`, `eslint-disable`, `@archray-ignore`) tracked monotonically; **unused `@archray-ignore`** is flagged as dead hygiene debt.

---

## 1. Pass 1: `SemanticFacts` Schema (`src/semanticFacts.ts`)

Built once per analysis run inside `withAstPool`:

| Facet | Data | Consumers |
|---|---|---|
| **Imports & Symbols** | Per-file import map (`local -> { source, imported, isTypeOnly }`), top-level & member declarations | `poiSemantic`, `gates`, future migrated analyzers |
| **α-Fingerprints (`shape()`)** | Type-erased, α-renamed canonical expression string + FNV-1a hash (`$0,$1` for bound locals, `#name@file:pos` or `#name@import:spec:sym` for free idents) | R10 duplicate derived formulas, R11b mirrored derived state |
| **Escape / Taint (`EscapeFacts`)** | Escaped identifiers / stores / fields with exact `EscapeReason` (`as-any`, `spread`, `dynamic-key`, `object-reflection`, `global-escape`, `exported-mutable`, `unknown-arg-escape`, `typed-any-flow`) | R8 local masking across `poiSemantic` & `GateEngine` |
| **CFG & Guard Summary (`ControlFlowFacts`)** | Per-function `hasTryFinally`, `finallyResetNames`, `awaitCount`, `hasAbortSignal`, `hasGenerationGuard` | `lifecycleLeak`, `asyncRace`, `gates` |
| **Scar Inventory (`ScarFacts`)** | All `as-any`, `ts-suppress`, `lint-suppress`, `archray-ignore`, `empty-catch` sites with file/line/snippet | Gate 9 (`scars`), Scar Ratchet, unused-ignore detector |

Optional **`--typed`** enrichment (`src/typedFacts.ts`):
- Lazy-loads `ts.createProgram` from the repo's `tsconfig.json` only when explicitly requested (`--typed` or `config.typed: true`).
- Adds type-level escape taint (values passed into `any` / `unknown` / `Record<string, unknown>` parameters) with zero cost in default fast AST mode.

---

## 2. Pass 2: Open-World POI Semantic Checks (`src/poiSemantic.ts`)

Five high-precision semantic checks built on `SemanticFacts` + `StateIrReport`:

| Rule | POI Origin | What It Catches | Zero-FP Preconditions |
|---|---|---|---|
| `redundant-const-state` | **R11a** | `useState(init)` whose setter is never called anywhere (and not returned/passed out), or private class/module state never written after init | Not escaped (R8); setter not returned, passed to prop/hook/callback, or spread; init is not a lazy ref/forceUpdate pattern |
| `mirrored-derived-state` | **R11b** | `useState` / store field whose init and every write RHS are α-equivalent (`shape(rhs) === shape(E)`) to an expression over other local state/props (not already reported by `reactDerivedEffect`) | ≥ 1 write; all writes & init share identical α-shape; references ≥ 1 other state/prop; not escaped (R8); deduplicated against `reactDerivedEffect` |
| `zombie-self-write-state` | **`flowsOnlyIntoSelf`** | `useState` / module `let` whose value is ONLY read inside its own self-update (`setN(n => n + 1)`, `n++`, `n = n + 1`) and never read by JSX, return, effect, callback, or external consumer | ≥ 1 write; 0 external reads outside own write RHS/updater; not exported; not escaped (R8); setter not passed out |
| `duplicate-derived-formula` | **R10** | ≥ 2 non-trivial derived computations (`useMemo`, `createSelector`, MobX `get`/`computed`, Jotai derived `atom(get => ...)`) sharing identical α-normalized `shape()` | AST node weight ≥ 14 (eliminates trivial `x => x.id` / `a + b`); same normalized free-symbol bindings or structurally identical multi-step transform |
| `identity-wrapper-hook` | **R12** | Pure pass-through `useMemo(() => x, [x])` or `atom(get => get(a))` wrapping a single identifier with zero transformation | Single identifier return; no object/array/function construction (which may exist for referential stability); not a custom factory wrapper |

When a candidate entity is tainted by R8 `EscapeFacts`, it is recorded in `poiSemantic.masked[]` instead of `poiSemantic.findings[]`.

---

## 3. Pass 3: Pure Causal Gate Engine (`src/gates.ts`)

Pure function `evaluateGates(report: ArchReport): GateEvaluation` (zero `fs` calls).

### 3.1 Gate Pipeline (6 Core + 3 Extended)

| # | Gate ID | Tier | Included Rules / Checks |
|---|---|---|---|
| **1** | `closure` | Core | `deadFiles`, `deadDeps`, `deadExports`, `deadTypes`, `duplicateExports` (skipped cleanly when `--fast` omits Knip; still tracks escape taint counts) |
| **2** | `topology` | Core | `boundaryViolation`, `layerViolation`, `crossFeatureImport`, `crossModuleReexport`, `staticFileCycle`, `dynamicFileCycle`, `crossFileSymbolCycle`, `internalSymbolCycle`, `moduleCycleCount`, `bootLeak`, `deadContract` |
| **3** | `state` | Core | `multiWriterState`, `reactStateMultiWriter`, `reactWideSubscription`, `reactiveWriteBurst`, `reactiveBroadcastStorm`, `poiSemantic` (`redundant-const-state`, `mirrored-derived-state`, `zombie-self-write-state`, `duplicate-derived-formula`, `identity-wrapper-hook`) |
| **4** | `flow` | Core | `reactEffectCycle`, `reactDerivedEffect`, `reactRenderBug`, `reactMemoLeak`, `reactEffectHazard`, `frontendPerfBug` |
| **5** | `lifecycle` | Core | `lifecycleLeak`, `asyncRace`, `keepAliveLeak` |
| **6** | `boundary` | Core | `ioResilience`, `platformHygiene` |
| **7** | `tests` | Extended | `testHygiene` (`skip` if 0 test files scanned) |
| **8** | `structure` | Extended | `fanOutExcess`, `cognitiveExcess`, `containerSplit`, `exportSplit`, `reactComponentSplit` (`warn` when `--defects-only`, `fail` in strict structural gate) |
| **9** | `scars` | Extended | `as-any`, `ts-suppress`, `lint-suppress`, `archray-ignore` (advisory `warn` unless `unused-archray-ignore` > 0 or scar ratchet regresses) |

### 3.2 5-State Semantics

Each gate resolves to one of:
- `pass` — 0 findings, 0 masked items, applicable.
- `masked` — 0 findings, but ≥ 1 candidate was locally masked by upstream escape taint (honest partial blindness).
- `warn` — advisory findings only (e.g. `structure` in `--defects-only` mode, or non-zero tracked `scars`).
- `fail` — ≥ 1 active veto finding (or `unused-archray-ignore` in `scars`).
- `skip` — not applicable in this run (e.g. `closure` dead pass under `--fast`, `tests` with 0 test files).

### 3.3 Causal Pruning (`roots` vs `diverged`) & `RootCluster`

1. **Cross-gate causal pruning**:
   - Files in a `topology` cycle mark downstream `state` (`multiWriterState`) and `flow` (`reactEffectCycle`) findings in those files as `isRoot: false` (`divergedFrom: 'topology:cycle'`).
   - Components with a `flow:reactEffectCycle` mark overlapping `reactDerivedEffect` / `reactEffectHazard` in the same component as `isRoot: false` (`divergedFrom: 'flow:reactEffectCycle'`).
2. **Impact-sorted `RootCluster`**:
   - Root findings are grouped by `(gateId, file, primaryRule)` and sorted by descending `impact` (`rootCount * severityWeight + divergedCount`).
3. **`firstFail`**:
   - The lowest-numbered Core Gate (`1..6`) with status `'fail'` (or `null` if all Core Gates are clean).

---

## 4. Pass 4: Projections & CLI Contract

- **L0 Causal Pill Bar** (single dense line):
  ```
  Gates: 1.closure ○ → 2.topology ✓ → 3.state ✗(2r,1m) → 4.flow ✓ → 5.lifecycle ✓ → 6.boundary ✓ | 7.tests ✓ 8.structure ⚠ 9.scars 3
  ```
  Symbols: `✓` pass, `✗` fail, `⚠` warn, `◐` masked, `○` skip.
- **New CLI Flags**:
  - `--gates` — show full causal Gate Dashboard, `firstFail`, root clusters, and masked-entity reasons.
  - `--scars` — show Scar Inventory (`as-any`, `ts-suppress`, `lint-suppress`, `archray-ignore`, `unused-archray-ignore`).
  - `--typed` — run optional `ts.TypeChecker` pass for type-level escape taint.
  - `--defects-only` — exit code governed strictly by Core Defect Gates (`1..6`) + `7.tests` + `unused-archray-ignore`, keeping `8.structure` as advisory `warn`.
- **100% Backwards Compatibility**:
  - All existing `ArchReport`, `ArchSummary`, `ArchBaseline`, `--preset`, `--ratchet`, `--json`, and L0–L3 commands remain fully supported.
  - `ArchReport` gains `semanticFacts`, `poiSemantic`, `scars`, and `gates`.
