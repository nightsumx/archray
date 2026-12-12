# remelt

High-density static architecture profiler & death-iteration verifier for TypeScript repositories.

Built for AI-driven structural redesign: zero false-positive noise, 4-level progressive zoom (`L0 -> L1 -> L2 -> L3`), implementation-free gene distillation (`--distill`), generational promotion gating (`--compare`), and zero-pollution diff/file incremental mutation testing (`--mutation`).

## Quick Start (Zero-Config)

`remelt` auto-detects source roots and reads `compilerOptions.paths` from `tsconfig.json`:

```bash
remelt                          # L0 satellite overview + budget-expanded health tree
remelt src/store                # L1 directory/module zoom
remelt src/store/app.ts         # L2 file & function-state scalpel
remelt src/store/app.ts:42      # L3 symbol scalpel (callers, callees, writers/readers)
remelt --guard src/store/app.ts # Compact pre-edit contract & hazard brief
remelt --distill src/store      # Implementation-free gene spec (contracts, side effects, pitfalls, seed tests)
remelt --compare HEAD~5 src/store --run-tests  # Generational promotion gate (PROMOTE / HOLD)
remelt --mutation HEAD          # Zero-pollution diff-scoped incremental mutation testing
remelt --diff                   # Diff anti-weakening audit
remelt --ratchet                # CI monotonic non-regression gate
```

## Custom Architecture Rules (`remelt.config.ts`)

Drop a `remelt.config.ts` in your repository root to define multi-process zones, unidirectional layers, feature capsules, forbidden external imports, and custom baseline paths:

```ts
import { defineConfig } from 'remelt'

export default defineConfig({
    roots: ['shared', 'src', 'server'],
    baselineFile: '.remelt-baseline.json',
    boundaries: [
        { from: 'shared', allow: [] },
        { from: 'client', deny: ['server'] },
        { from: 'server', deny: ['client'] },
    ],
})
```
