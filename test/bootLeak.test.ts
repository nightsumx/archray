import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
    analyzeBootLeaks,
    estimateVendorBytes,
    normalizeExternalPackage,
} from '../src/bootLeak'
import type { DepEdge } from '../src/graph'

const tempDirs: string[] = []

function makeTempDir(prefix = 'archray-boot-leak-'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
    tempDirs.push(dir)
    return dir
}

function writeFixtureFile(root: string, rel: string, content: string | Buffer): void {
    const abs = path.join(root, rel)
    fs.mkdirSync(path.dirname(abs), { recursive: true })
    fs.writeFileSync(abs, content)
}

afterEach(() => {
    while (tempDirs.length > 0) {
        const dir = tempDirs.pop()!
        fs.rmSync(dir, { recursive: true, force: true })
    }
})

describe('normalizeExternalPackage', () => {
    it('normalizes bare, subpath, and scoped packages and skips builtins/relatives', () => {
        expect(normalizeExternalPackage('shiki')).toBe('shiki')
        expect(normalizeExternalPackage('shiki/bundle/web')).toBe('shiki')
        expect(normalizeExternalPackage('@codemirror/view')).toBe('@codemirror/view')
        expect(normalizeExternalPackage('@codemirror/view/dist/index.js')).toBe('@codemirror/view')
        expect(normalizeExternalPackage('node:fs')).toBeNull()
        expect(normalizeExternalPackage('fs/promises')).toBeNull()
        expect(normalizeExternalPackage('path')).toBeNull()
        expect(normalizeExternalPackage('crypto')).toBeNull()
        expect(normalizeExternalPackage('./local')).toBeNull()
        expect(normalizeExternalPackage('../parent')).toBeNull()
        expect(normalizeExternalPackage('@/components/Button')).toBeNull()
    })
})

describe('analyzeBootLeaks', () => {
    it('detects static heavy vendor leak through transitive chain and reports shortest chain & culprit', () => {
        const repoRoot = makeTempDir()
        const edges: DepEdge[] = [
            // Shorter chain: main -> lazy -> HeavyDialog -> shiki
            { from: 'src/main.tsx', to: 'src/Thread/lazy.ts', spec: './Thread/lazy', kind: 'value', line: 3 },
            { from: 'src/Thread/lazy.ts', to: 'src/Thread/HeavyDialog.tsx', spec: './HeavyDialog', kind: 'reexport', line: 7 },
            { from: 'src/Thread/HeavyDialog.tsx', to: 'shiki/bundle/web', spec: 'shiki/bundle/web', kind: 'value', line: 12, external: true },
            // Longer alternative chain to the same vendor should not replace shortest chain
            { from: 'src/main.tsx', to: 'src/App.tsx', spec: './App', kind: 'value', line: 4 },
            { from: 'src/App.tsx', to: 'src/Panel.tsx', spec: './Panel', kind: 'value', line: 8 },
            { from: 'src/Panel.tsx', to: 'src/Highlighter.ts', spec: './Highlighter', kind: 'value', line: 2 },
            { from: 'src/Highlighter.ts', to: 'shiki', spec: 'shiki', kind: 'value', line: 1, external: true },
        ]
        const fileContents = new Map<string, string>([
            ['src/Thread/lazy.ts', `export { HeavyDialog } from './HeavyDialog'\n`],
            ['src/Thread/HeavyDialog.tsx', `import { createHighlighter } from 'shiki/bundle/web'\nexport function HeavyDialog() { return null }\n`],
        ])

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: ['src/main.tsx'],
            fileContents,
        })

        expect(report.bootEntries).toEqual(['src/main.tsx'])
        expect(report.bootFileCount).toBe(6)
        expect(report.vendorLeaks).toHaveLength(1)

        const leak = report.vendorLeaks[0]!
        expect(leak.kind).toBe('heavy-vendor-boot-leak')
        expect(leak.entry).toBe('src/main.tsx')
        expect(leak.vendor).toBe('shiki')
        expect(leak.culpritFile).toBe('src/Thread/HeavyDialog.tsx')
        expect(leak.line).toBe(12)
        expect(leak.chain).toEqual([
            'src/main.tsx',
            'src/Thread/lazy.ts',
            'src/Thread/HeavyDialog.tsx',
        ])
    })

    it('breaks the boot chain on dynamic import() with zero leaks', () => {
        const repoRoot = makeTempDir()
        const edges: DepEdge[] = [
            { from: 'src/main.tsx', to: 'src/Thread/lazy.ts', spec: './Thread/lazy', kind: 'value', line: 2 },
            // Properly code-split via dynamic import
            { from: 'src/Thread/lazy.ts', to: 'src/Thread/HeavyDialog.tsx', spec: './HeavyDialog', kind: 'dynamic', line: 5 },
            { from: 'src/Thread/HeavyDialog.tsx', to: 'shiki', spec: 'shiki', kind: 'value', line: 1, external: true },
            // Direct dynamic import of heavy vendor
            { from: 'src/main.tsx', to: 'mermaid', spec: 'mermaid', kind: 'dynamic', line: 10, external: true },
        ]
        const fileContents = new Map<string, string>([
            ['src/Thread/lazy.ts', `import { lazy } from 'react'\nexport const HeavyDialog = lazy(() => import('./HeavyDialog'))\n`],
        ])

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: ['src/main.tsx'],
            fileContents,
        })

        expect(report.bootFiles).toEqual(['src/Thread/lazy.ts', 'src/main.tsx'])
        expect(report.vendorLeaks).toEqual([])
        expect(report.lazyBarrelLeaks).toEqual([])
    })

    it('ignores type-only imports and type-only re-exports', () => {
        const repoRoot = makeTempDir()
        const edges: DepEdge[] = [
            { from: 'src/main.tsx', to: 'src/Thread/lazy.ts', spec: './Thread/lazy', kind: 'value', line: 1 },
            { from: 'src/main.tsx', to: 'src/HeavyModule.ts', spec: './HeavyModule', kind: 'type', line: 2 },
            { from: 'src/HeavyModule.ts', to: 'monaco-editor', spec: 'monaco-editor', kind: 'value', line: 1, external: true },
            { from: 'src/main.tsx', to: 'shiki', spec: 'shiki', kind: 'type', line: 3, external: true },
            { from: 'src/Thread/lazy.ts', to: 'src/Thread/HeavyDialog.tsx', spec: './HeavyDialog', kind: 'type', line: 4 },
        ]
        const fileContents = new Map<string, string>([
            ['src/Thread/lazy.ts', `export type { HeavyDialogProps } from './HeavyDialog'\n`],
        ])

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: ['src/main.tsx'],
            fileContents,
        })

        expect(report.bootFiles).toEqual(['src/Thread/lazy.ts', 'src/main.tsx'])
        expect(report.vendorLeaks).toEqual([])
        expect(report.lazyBarrelLeaks).toEqual([])
    })

    it('respects allowedBootVendors, safe framework defaults, Node builtins, and custom heavyVendors', () => {
        const repoRoot = makeTempDir()
        const edges: DepEdge[] = [
            { from: 'src/main.tsx', to: 'react', spec: 'react', kind: 'value', line: 1, external: true },
            { from: 'src/main.tsx', to: '@radix-ui/react-dialog', spec: '@radix-ui/react-dialog', kind: 'value', line: 2, external: true },
            { from: 'src/main.tsx', to: 'node:path', spec: 'node:path', kind: 'value', line: 3, external: true },
            { from: 'src/main.tsx', to: 'fs/promises', spec: 'fs/promises', kind: 'value', line: 4, external: true },
            { from: 'src/main.tsx', to: 'shiki', spec: 'shiki', kind: 'value', line: 5, external: true },
            { from: 'src/main.tsx', to: 'custom-heavy-sdk', spec: 'custom-heavy-sdk', kind: 'value', line: 6, external: true },
        ]

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: ['src/main.tsx'],
            config: {
                allowedBootVendors: ['shiki'],
                heavyVendors: ['custom-heavy-sdk'],
            },
        })

        expect(report.vendorLeaks).toHaveLength(1)
        expect(report.vendorLeaks[0]!.vendor).toBe('custom-heavy-sdk')
        expect(report.vendorLeaks[0]!.culpritFile).toBe('src/main.tsx')
        expect(report.vendorLeaks[0]!.chain).toEqual(['src/main.tsx'])
    })

    it('flags lazy barrel static re-exports pulling heavy vendors or large dialogs without FP on small helpers', () => {
        const repoRoot = makeTempDir()
        const edges: DepEdge[] = [
            { from: 'src/main.tsx', to: 'src/Feature/lazy.ts', spec: './Feature/lazy', kind: 'value', line: 1 },
            // 1. Pulls heavy vendors via subtree -> MUST flag
            { from: 'src/Feature/lazy.ts', to: 'src/Feature/SystemContextDialog.tsx', spec: './SystemContextDialog', kind: 'reexport', line: 3 },
            { from: 'src/Feature/SystemContextDialog.tsx', to: 'src/Feature/CodePreview.tsx', spec: './CodePreview', kind: 'value', line: 2 },
            { from: 'src/Feature/CodePreview.tsx', to: 'lite-monaco', spec: 'lite-monaco', kind: 'value', line: 1, external: true },
            { from: 'src/Feature/CodePreview.tsx', to: 'shiki', spec: 'shiki', kind: 'value', line: 2, external: true },
            // 2. Large dialog (>= 300 lines, no heavy vendor) -> MUST flag
            { from: 'src/Feature/lazy.ts', to: 'src/Feature/LargeModal.tsx', spec: './LargeModal', kind: 'reexport', line: 4 },
            // 3. Small legitimate eager helper/component -> MUST NOT flag
            { from: 'src/Feature/lazy.ts', to: 'src/Feature/ShortcutHints.tsx', spec: './ShortcutHints', kind: 'reexport', line: 5 },
            { from: 'src/Feature/lazy.ts', to: 'src/Feature/index.tsx', spec: './index', kind: 'reexport', line: 6 },
            // 4. Small dialog (< 300 lines, no heavy vendor) -> MUST NOT flag
            { from: 'src/Feature/lazy.ts', to: 'src/Feature/ConfirmDialog.tsx', spec: './ConfirmDialog', kind: 'reexport', line: 7 },
            // 5. Type-only re-export of heavy dialog in mixed export syntax -> MUST NOT flag
            { from: 'src/Feature/lazy.ts', to: 'src/Feature/TypeOnlyDialog.tsx', spec: './TypeOnlyDialog', kind: 'reexport', line: 8 },
            { from: 'src/Feature/TypeOnlyDialog.tsx', to: 'mermaid', spec: 'mermaid', kind: 'value', line: 1, external: true },
        ]

        const lazySrc = [
            `import { lazy } from 'react'`,
            `export const SplitView = lazy(() => import('./SplitView'))`,
            `export { SystemContextPanel, type SystemContextProps } from './SystemContextDialog'`,
            `export { LargeModal } from './LargeModal'`,
            `export { ShortcutHints } from './ShortcutHints'`,
            `export { FeaturePane } from './index'`,
            `export { ConfirmDialog } from './ConfirmDialog'`,
            `export { type TypeOnlyProps } from './TypeOnlyDialog'`,
        ].join('\n')

        const largeModalSrc = Array.from({ length: 320 }, (_, i) => `const line${i} = ${i}`).join('\n')

        const fileContents = new Map<string, string>([
            ['src/Feature/lazy.ts', lazySrc],
            ['src/Feature/SystemContextDialog.tsx', `export function SystemContextPanel() { return null }\n`],
            ['src/Feature/LargeModal.tsx', largeModalSrc],
            ['src/Feature/ShortcutHints.tsx', `export function ShortcutHints() { return null }\n`],
            ['src/Feature/index.tsx', `export function FeaturePane() { return null }\n`],
            ['src/Feature/ConfirmDialog.tsx', `export function ConfirmDialog() { return null }\n`],
            ['src/Feature/TypeOnlyDialog.tsx', `export interface TypeOnlyProps { open: boolean }\n`],
        ])

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: ['src/main.tsx'],
            fileContents,
        })

        expect(report.lazyBarrelLeaks).toHaveLength(2)

        const sysLeak = report.lazyBarrelLeaks.find(l => l.targetFile === 'src/Feature/SystemContextDialog.tsx')
        expect(sysLeak).toBeDefined()
        expect(sysLeak!.kind).toBe('lazy-barrel-static-leak')
        expect(sysLeak!.entry).toBe('src/main.tsx')
        expect(sysLeak!.barrelFile).toBe('src/Feature/lazy.ts')
        expect(sysLeak!.exportedNames).toEqual(['SystemContextPanel'])
        expect(sysLeak!.line).toBe(3)
        expect(sysLeak!.pulledHeavyVendors).toEqual(['lite-monaco', 'shiki'])
        expect(sysLeak!.subtreeFileCount).toBe(2)

        const modalLeak = report.lazyBarrelLeaks.find(l => l.targetFile === 'src/Feature/LargeModal.tsx')
        expect(modalLeak).toBeDefined()
        expect(modalLeak!.exportedNames).toEqual(['LargeModal'])
        expect(modalLeak!.line).toBe(4)
        expect(modalLeak!.pulledHeavyVendors).toEqual([])
        expect(modalLeak!.subtreeFileCount).toBe(1)
    })

    it('estimates real node_modules package sizes including scoped, monorepo parent, and threshold detection', () => {
        const workspaceRoot = makeTempDir()
        const appRoot = path.join(workspaceRoot, 'packages', 'web')
        fs.mkdirSync(appRoot, { recursive: true })

        // 1. Large non-allowlisted package in app node_modules (>= 200 KB across dist chunks)
        writeFixtureFile(
            appRoot,
            'node_modules/mega-chart/package.json',
            JSON.stringify({ name: 'mega-chart', exports: { '.': { import: './dist/index.mjs' } } }),
        )
        writeFixtureFile(appRoot, 'node_modules/mega-chart/dist/index.mjs', 'export * from "./engine.mjs"\n')
        writeFixtureFile(appRoot, 'node_modules/mega-chart/dist/engine.mjs', 'a'.repeat(240_000))
        // Source maps and tests must be ignored
        writeFixtureFile(appRoot, 'node_modules/mega-chart/dist/engine.mjs.map', 'm'.repeat(500_000))
        writeFixtureFile(appRoot, 'node_modules/mega-chart/tests/fixture.js', 't'.repeat(500_000))

        // 2. Small package (< 200 KB) even with huge tests & .d.ts -> must NOT be flagged
        writeFixtureFile(
            appRoot,
            'node_modules/tiny-util/package.json',
            JSON.stringify({ name: 'tiny-util', main: './dist/index.js' }),
        )
        writeFixtureFile(appRoot, 'node_modules/tiny-util/dist/index.js', 'export const x = 1\n'.repeat(100))
        writeFixtureFile(appRoot, 'node_modules/tiny-util/dist/index.d.ts', 'd'.repeat(300_000))
        writeFixtureFile(appRoot, 'node_modules/tiny-util/dist/index.js.map', 'm'.repeat(300_000))

        // 3. Large scoped package hoisted in monorepo parent node_modules with .wasm payload
        writeFixtureFile(
            workspaceRoot,
            'node_modules/@acme/wasm-engine/package.json',
            JSON.stringify({ name: '@acme/wasm-engine', module: './esm/index.mjs' }),
        )
        writeFixtureFile(workspaceRoot, 'node_modules/@acme/wasm-engine/esm/index.mjs', 'export const init = () => {}\n')
        writeFixtureFile(workspaceRoot, 'node_modules/@acme/wasm-engine/esm/core.wasm', Buffer.alloc(260_000, 1))

        expect(estimateVendorBytes(appRoot, 'mega-chart')).toBeGreaterThanOrEqual(240_000)
        expect(estimateVendorBytes(appRoot, 'mega-chart')).toBeLessThan(300_000)
        expect(estimateVendorBytes(appRoot, 'tiny-util')).toBeLessThan(10_000)
        expect(estimateVendorBytes(appRoot, '@acme/wasm-engine')).toBeGreaterThanOrEqual(260_000)
        expect(estimateVendorBytes(appRoot, 'nonexistent-pkg')).toBe(0)

        const edges: DepEdge[] = [
            { from: 'src/main.tsx', to: 'src/Dashboard.tsx', spec: './Dashboard', kind: 'value', line: 1 },
            { from: 'src/Dashboard.tsx', to: 'mega-chart', spec: 'mega-chart', kind: 'value', line: 4, external: true },
            { from: 'src/Dashboard.tsx', to: 'tiny-util', spec: 'tiny-util', kind: 'value', line: 5, external: true },
            { from: 'src/Dashboard.tsx', to: '@acme/wasm-engine/esm', spec: '@acme/wasm-engine/esm', kind: 'value', line: 6, external: true },
        ]

        const report = analyzeBootLeaks({
            repoRoot: appRoot,
            edges,
            spaEntries: ['src/main.tsx'],
        })

        expect(report.vendorLeaks.map(v => v.vendor)).toEqual(['@acme/wasm-engine', 'mega-chart'])
        expect(report.vendorLeaks[0]!.estimatedBytes).toBeGreaterThanOrEqual(260_000)
        expect(report.vendorLeaks[1]!.estimatedBytes).toBeGreaterThanOrEqual(240_000)
    })

    it('uses config.bootEntries over spaEntries when provided', () => {
        const repoRoot = makeTempDir()
        const edges: DepEdge[] = [
            { from: 'src/alt.tsx', to: 'recharts', spec: 'recharts', kind: 'value', line: 2, external: true },
            { from: 'src/main.tsx', to: 'd3', spec: 'd3', kind: 'value', line: 2, external: true },
        ]

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: ['src/main.tsx'],
            config: { bootEntries: ['src/alt.tsx'] },
        })

        expect(report.bootEntries).toEqual(['src/alt.tsx'])
        expect(report.vendorLeaks.map(v => v.vendor)).toEqual(['recharts'])
    })

    it('detects untracked external static imports directly from fileContents while skipping type-only, aliases, and CSS assets', () => {
        const repoRoot = makeTempDir()
        // Notice: ZERO `external: true` edges — simulates real archray graph.ts where only banned packages emit external edges.
        const edges: DepEdge[] = [
            { from: 'src/main.tsx', to: 'src/Thread/lazy.ts', spec: './Thread/lazy', kind: 'value', line: 1 },
            { from: 'src/Thread/lazy.ts', to: 'src/Thread/SystemContextDialog.tsx', spec: './SystemContextDialog', kind: 'reexport', line: 2 },
            { from: 'src/Thread/SystemContextDialog.tsx', to: 'src/lib/shikiHighlighter.ts', spec: '@/lib/shikiHighlighter', kind: 'value', line: 2 },
            { from: 'src/Thread/SystemContextDialog.tsx', to: 'packages/editor/src/index.ts', spec: '@filo/editor', kind: 'value', line: 3 },
            { from: 'src/main.tsx', to: 'shared/ipc.ts', spec: '@shared/ipc', kind: 'type', line: 2 },
        ]
        const fileContents = new Map<string, string>([
            ['src/main.tsx', [
                `import { SystemContextPanel } from './Thread/lazy'`,
                `import type { IpcChannel } from '@shared/ipc'`,
                `import type { Monaco } from 'monaco-editor'`,
                `import { type ChartProps } from 'recharts'`,
                `import hljsDark from 'highlight.js/styles/github-dark.css?inline'`,
                `import '@/styles/index.css'`,
                `export { type Axis } from 'd3'`,
                `export type * from 'echarts'`,
                `export { SystemContextPanel, hljsDark }`,
            ].join('\n')],
            ['src/Thread/lazy.ts', [
                `import { lazy } from 'react'`,
                `export { SystemContextPanel } from './SystemContextDialog'`,
            ].join('\n')],
            ['src/Thread/SystemContextDialog.tsx', [
                `import { liteMonaco, type LiteMonacoEditor } from 'lite-monaco'`,
                `import { getHighlighter } from '@/lib/shikiHighlighter'`,
                `import { DARK_THEME } from '@filo/editor'`,
                `export function SystemContextPanel() { return [liteMonaco, getHighlighter, DARK_THEME] }`,
            ].join('\n')],
            ['src/lib/shikiHighlighter.ts', [
                `import { createHighlighter } from 'shiki/bundle/web'`,
                `export function getHighlighter() { return createHighlighter }`,
            ].join('\n')],
        ])

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: ['src/main.tsx'],
            fileContents,
        })

        expect(report.vendorLeaks.map(v => v.vendor)).toEqual(['lite-monaco', 'shiki'])
        const lm = report.vendorLeaks.find(v => v.vendor === 'lite-monaco')!
        expect(lm.culpritFile).toBe('src/Thread/SystemContextDialog.tsx')
        expect(lm.line).toBe(1)
        expect(lm.chain).toEqual([
            'src/main.tsx',
            'src/Thread/lazy.ts',
            'src/Thread/SystemContextDialog.tsx',
        ])

        const shiki = report.vendorLeaks.find(v => v.vendor === 'shiki')!
        expect(shiki.culpritFile).toBe('src/lib/shikiHighlighter.ts')
        expect(shiki.line).toBe(1)

        expect(report.lazyBarrelLeaks).toHaveLength(1)
        expect(report.lazyBarrelLeaks[0]!.targetFile).toBe('src/Thread/SystemContextDialog.tsx')
        expect(report.lazyBarrelLeaks[0]!.pulledHeavyVendors).toEqual(['lite-monaco', 'shiki'])
    })

    it('does not double-count duplicate CJS/UMD builds alongside ESM in estimateVendorBytes', () => {
        const repoRoot = makeTempDir()

        // Dual ESM + CJS dev/prod builds (like @dnd-kit/core): only ESM should be counted.
        writeFixtureFile(
            repoRoot,
            'node_modules/dual-pkg/package.json',
            JSON.stringify({ name: 'dual-pkg', main: 'dist/index.js', module: 'dist/core.esm.js' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/dual-pkg/dist/index.js', 'module.exports = {}\n')
        writeFixtureFile(repoRoot, 'node_modules/dual-pkg/dist/core.esm.js', 'e'.repeat(100_000))
        writeFixtureFile(repoRoot, 'node_modules/dual-pkg/dist/core.cjs.development.js', 'd'.repeat(110_000))
        writeFixtureFile(repoRoot, 'node_modules/dual-pkg/dist/core.cjs.production.min.js', 'p'.repeat(45_000))
        writeFixtureFile(repoRoot, 'node_modules/dual-pkg/dist/core.cjs', 'c'.repeat(100_000))

        // CJS-only package: .cjs MUST still be counted.
        writeFixtureFile(
            repoRoot,
            'node_modules/cjs-only-heavy/package.json',
            JSON.stringify({ name: 'cjs-only-heavy', main: 'dist/index.cjs' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/cjs-only-heavy/dist/index.cjs', 'x'.repeat(230_000))

        const dualBytes = estimateVendorBytes(repoRoot, 'dual-pkg')
        expect(dualBytes).toBeGreaterThanOrEqual(100_000)
        expect(dualBytes).toBeLessThan(150_000)

        const cjsBytes = estimateVendorBytes(repoRoot, 'cjs-only-heavy')
        expect(cjsBytes).toBeGreaterThanOrEqual(230_000)
    })

    it('enforces per-entry entryRules for forbiddenVendors subpaths, forbiddenInternalPrefixes, and per-entry byte budgets', () => {
        const repoRoot = makeTempDir()

        // 150 KB package: allowed under default 200 KB desktop budget, but over 120 KB mobile budget.
        writeFixtureFile(
            repoRoot,
            'node_modules/medium-ui/package.json',
            JSON.stringify({ name: 'medium-ui', module: './dist/index.mjs' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/medium-ui/dist/index.mjs', 'm'.repeat(150_000))

        const edges: DepEdge[] = [
            // Desktop entry
            { from: 'src/main.tsx', to: 'src/DesktopShell.tsx', spec: './DesktopShell', kind: 'value', line: 1 },
            { from: 'src/DesktopShell.tsx', to: 'src/store/app.ts', spec: '@/store/app', kind: 'value', line: 2 },
            { from: 'src/DesktopShell.tsx', to: 'medium-ui', spec: 'medium-ui', kind: 'value', line: 3, external: true },
            // Mobile entry (auto-included via entryRules)
            { from: 'remote/web/main.tsx', to: 'remote/web/ui.tsx', spec: './ui', kind: 'value', line: 1 },
            { from: 'remote/web/ui.tsx', to: 'src/components/Markdown.tsx', spec: '@/components/Markdown', kind: 'value', line: 2 },
            { from: 'remote/web/ui.tsx', to: 'src/store/threads.ts', spec: '@/store/threads', kind: 'value', line: 5 },
            // Transitive internal import inside forbidden prefix must NOT cascade into secondary forbidden findings
            { from: 'src/store/threads.ts', to: 'src/store/app.ts', spec: './app', kind: 'value', line: 1 },
            { from: 'remote/web/ui.tsx', to: 'medium-ui', spec: 'medium-ui', kind: 'value', line: 6, external: true },
        ]

        const fileContents = new Map<string, string>([
            ['src/components/Markdown.tsx', [
                `import hljsCore from 'highlight.js/lib/core'`,
                `import hljsCommon from 'highlight.js/lib/common'`,
                `import rehypeKatex from 'rehype-katex'`,
                `import katexAuto from 'katex/dist/contrib/auto-render.mjs'`,
                `import katexExtra from 'katex-extra'`,
                `export const md = [hljsCore, hljsCommon, rehypeKatex, katexAuto, katexExtra]`,
            ].join('\n')],
        ])

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: ['src/main.tsx'],
            fileContents,
            config: {
                entryRules: [
                    {
                        entry: 'remote/web/main.tsx',
                        heavyVendorBytes: 120_000,
                        allowedBootVendors: ['highlight.js'],
                        forbiddenInternalPrefixes: ['src/store/'],
                        forbiddenVendors: ['highlight.js/lib/common', 'rehype-katex', 'katex'],
                    },
                ],
            },
        })

        expect(report.bootEntries).toEqual(['src/main.tsx', 'remote/web/main.tsx'])

        // Desktop entry: 0 leaks (150 KB < 200 KB, src/store/ allowed on desktop)
        expect(report.vendorLeaks.filter(v => v.entry === 'src/main.tsx')).toEqual([])

        // Mobile entry findings
        const mobileLeaks = report.vendorLeaks.filter(v => v.entry === 'remote/web/main.tsx')
        const byVendor = new Map(mobileLeaks.map(v => [v.vendor, v]))

        // 1. Subpath forbiddenVendor caught BEFORE collapsing to highlight.js, while highlight.js/lib/core is allowed!
        expect(byVendor.has('highlight.js')).toBe(false)
        const hljsCommon = byVendor.get('highlight.js/lib/common')
        expect(hljsCommon).toBeDefined()
        expect(hljsCommon!.kind).toBe('forbidden-boot-import')
        expect(hljsCommon!.culpritFile).toBe('src/components/Markdown.tsx')
        expect(hljsCommon!.line).toBe(2)
        expect(hljsCommon!.chain).toEqual(['remote/web/main.tsx', 'remote/web/ui.tsx', 'src/components/Markdown.tsx'])

        // 2. Exact forbiddenVendor (rehype-katex) and subpath prefix (katex/dist/...) caught; katex-extra NOT false-matched
        expect(byVendor.get('rehype-katex')?.kind).toBe('forbidden-boot-import')
        expect(byVendor.get('katex/dist/contrib/auto-render.mjs')?.kind).toBe('forbidden-boot-import')
        expect(byVendor.has('katex-extra')).toBe(false)

        // 3. Forbidden internal prefix src/store/ caught once at boundary crossing (not cascaded to src/store/app.ts)
        const storeLeak = byVendor.get('src/store/threads.ts')
        expect(storeLeak).toBeDefined()
        expect(storeLeak!.kind).toBe('forbidden-boot-import')
        expect(storeLeak!.culpritFile).toBe('remote/web/ui.tsx')
        expect(storeLeak!.line).toBe(5)
        expect(storeLeak!.chain).toEqual(['remote/web/main.tsx', 'remote/web/ui.tsx', 'src/store/threads.ts'])
        expect(byVendor.has('src/store/app.ts')).toBe(false)

        // 4. Per-entry byte budget (120 KB) flags 150 KB medium-ui on mobile only
        const medLeak = byVendor.get('medium-ui')
        expect(medLeak).toBeDefined()
        expect(medLeak!.kind).toBe('heavy-vendor-boot-leak')
        expect(medLeak!.estimatedBytes).toBeGreaterThanOrEqual(150_000)
    })

    it('suppresses intentionally shimmed external and internal imports via aliasedSpecifiers', () => {
        const repoRoot = makeTempDir()
        const edges: DepEdge[] = [
            { from: 'remote/web/main.tsx', to: 'src/components/Message.tsx', spec: '@/components/Message', kind: 'value', line: 1 },
            // Shimmed internal store -> must NOT traverse into src/store/app.ts or pull monaco-editor from it
            { from: 'src/components/Message.tsx', to: 'src/store/app.ts', spec: '@/store/app', kind: 'value', line: 2 },
            { from: 'src/store/app.ts', to: 'monaco-editor', spec: 'monaco-editor', kind: 'value', line: 1, external: true },
            // Unshimmed forbidden store -> MUST still be flagged
            { from: 'src/components/Message.tsx', to: 'src/store/settings.ts', spec: '@/store/settings', kind: 'value', line: 3 },
        ]
        const fileContents = new Map<string, string>([
            ['src/components/Message.tsx', [
                `import hljs from 'highlight.js/lib/common'`,
                `import rehypeKatex from 'rehype-katex'`,
                `import { useAppStore } from '@/store/app'`,
                `import { useSettings } from '@/store/settings'`,
                `export const Message = () => [hljs, rehypeKatex, useAppStore, useSettings]`,
            ].join('\n')],
        ])

        const report = analyzeBootLeaks({
            repoRoot,
            edges,
            spaEntries: [],
            fileContents,
            config: {
                entryRules: [
                    {
                        entry: 'remote/web/main.tsx',
                        forbiddenVendors: ['highlight.js/lib/common', 'rehype-katex'],
                        forbiddenInternalPrefixes: ['src/store/'],
                        aliasedSpecifiers: ['highlight.js/lib/common', 'rehype-katex', '@/store/app'],
                    },
                ],
            },
        })

        // Shimmed highlight.js/lib/common, rehype-katex, @/store/app (and its transitive monaco-editor) are all suppressed;
        // only the unshimmed src/store/settings.ts remains.
        expect(report.vendorLeaks).toHaveLength(1)
        expect(report.vendorLeaks[0]!.kind).toBe('forbidden-boot-import')
        expect(report.vendorLeaks[0]!.vendor).toBe('src/store/settings.ts')
        expect(report.vendorLeaks[0]!.culpritFile).toBe('src/components/Message.tsx')
        expect(report.vendorLeaks[0]!.line).toBe(3)
        expect(report.bootFiles).not.toContain('src/store/app.ts')
    })

    it('flags blocking sync I/O before startup ready marker and ignores calls after ready marker or in deferred handlers', () => {
        const repoRoot = makeTempDir()
        const mainTs = [
            `import { app } from 'electron'`,
            `import { execSync, spawnSync } from 'node:child_process'`,
            `import { readdirSync, rmSync } from 'node:fs'`,
            ``,
            `function bootMain() {`,
            `    app.whenReady().then(async () => {`,
            `        const gitVersion = execSync('git --version')`,
            `        const files = readdirSync('/tmp')`,
            `        app.on('before-quit', () => {`,
            `            rmSync('/tmp/cache', { recursive: true })`,
            `        })`,
            `        windows.restore()`,
            `        execSync('echo after-ready-is-ok')`,
            `        spawnSync('ls')`,
            `    })`,
            `}`,
            `bootMain()`,
        ].join('\n')

        const report = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: [],
            fileContents: new Map([['electron/main.ts', mainTs]]),
            config: {
                startupEntries: [
                    { entry: 'electron/main.ts', readyMarkers: ['restore', 'createWindow'] },
                ],
            },
        })

        expect(report.startupWaterfalls).toHaveLength(2)
        expect(report.startupWaterfalls[0]).toMatchObject({
            kind: 'sync-io-before-ready',
            file: 'electron/main.ts',
            line: 7,
        })
        expect(report.startupWaterfalls[0]!.detail).toContain('execSync')
        expect(report.startupWaterfalls[1]).toMatchObject({
            kind: 'sync-io-before-ready',
            file: 'electron/main.ts',
            line: 8,
        })
        expect(report.startupWaterfalls[1]!.detail).toContain('readdirSync')
    })

    it('flags independent consecutive awaits before ready marker while skipping dependent awaits and same-receiver calls', () => {
        const repoRoot = makeTempDir()
        const startupA = [
            `async function main() {`,
            `    const cfg = await loadConfig()`,
            `    const theme = await loadTheme()`,
            `    createWindow(cfg, theme)`,
            `    await postBootA()`,
            `    await postBootB()`,
            `}`,
        ].join('\n')

        const startupDependent = [
            `async function start() {`,
            `    const token = await login()`,
            `    const { userId } = await fetchProfile(token)`,
            `    await loadPreferences({ userId })`,
            `    createWindow()`,
            `}`,
        ].join('\n')

        const startupSameReceiver = [
            `app.on('ready', async () => {`,
            `    await api.init()`,
            `    await api.start().catch(() => {})`,
            `    createWindow()`,
            `})`,
        ].join('\n')

        const startupPromiseAllThenUse = [
            `app.whenReady().then(async () => {`,
            `    await Promise.all([db.connect(), cache.connect()])`,
            `    await db.migrate()`,
            `    createWindow()`,
            `})`,
        ].join('\n')

        const startupNoMarker = [
            `async function init() {`,
            `    execSync('whoami')`,
            `    await a()`,
            `    await b()`,
            `}`,
        ].join('\n')

        const report = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: [],
            fileContents: new Map([
                ['src/startupA.ts', startupA],
                ['src/startupDependent.ts', startupDependent],
                ['src/startupSameReceiver.ts', startupSameReceiver],
                ['src/startupPromiseAllThenUse.ts', startupPromiseAllThenUse],
                ['src/startupNoMarker.ts', startupNoMarker],
            ]),
            config: {
                startupEntries: [
                    { entry: 'src/startupA.ts', readyMarkers: ['createWindow'] },
                    { entry: 'src/startupDependent.ts', readyMarkers: ['createWindow'] },
                    { entry: 'src/startupSameReceiver.ts', readyMarkers: ['createWindow'] },
                    { entry: 'src/startupPromiseAllThenUse.ts', readyMarkers: ['createWindow'] },
                    { entry: 'src/startupNoMarker.ts', readyMarkers: ['createWindow'] },
                ],
            },
        })

        expect(report.startupWaterfalls).toHaveLength(1)
        expect(report.startupWaterfalls[0]).toMatchObject({
            kind: 'serial-await-waterfall',
            file: 'src/startupA.ts',
            line: 2,
        })
        expect(report.startupWaterfalls[0]!.detail).toContain('2 consecutive independent awaits')
        expect(report.startupWaterfalls[0]!.detail).toContain('lines 2-3')
    })

    it('measures resolved entry bundle size without summing sibling builds, locales, fp, docs, tests, or sourcemaps', () => {
        const repoRoot = makeTempDir()

        // 1. dayjs-like package: tiny root main entry with huge locale/ & plugin/ & esm/locale/ trees
        writeFixtureFile(
            repoRoot,
            'node_modules/mini-date/package.json',
            JSON.stringify({ name: 'mini-date', main: 'mini-date.min.js' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/mini-date/mini-date.min.js', 'd'.repeat(7_200))
        writeFixtureFile(repoRoot, 'node_modules/mini-date/locale/zh-cn.js', 'l'.repeat(150_000))
        writeFixtureFile(repoRoot, 'node_modules/mini-date/locales/en.js', 'l'.repeat(150_000))
        writeFixtureFile(repoRoot, 'node_modules/mini-date/esm/locale/fr.js', 'l'.repeat(150_000))
        writeFixtureFile(repoRoot, 'node_modules/mini-date/fp/index.js', 'f'.repeat(150_000))

        // 2. localforage-like package: single dist entry with multiple sibling alternative builds
        writeFixtureFile(
            repoRoot,
            'node_modules/kv-store/package.json',
            JSON.stringify({ name: 'kv-store', main: 'dist/kv-store.js' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/kv-store/dist/kv-store.js', 'k'.repeat(90_000))
        writeFixtureFile(repoRoot, 'node_modules/kv-store/dist/kv-store.min.js', 'k'.repeat(30_000))
        writeFixtureFile(repoRoot, 'node_modules/kv-store/dist/kv-store.nopromises.js', 'k'.repeat(85_000))
        writeFixtureFile(repoRoot, 'node_modules/kv-store/dist/kv-store.nopromises.min.js', 'k'.repeat(25_000))

        // 3. mobx-like package: ESM entry alongside ESM dev/prod, CJS, UMD, sourcemaps, and types
        writeFixtureFile(
            repoRoot,
            'node_modules/state-lib/package.json',
            JSON.stringify({ name: 'state-lib', main: 'dist/index.js', module: 'dist/state.esm.js' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/state-lib/dist/state.esm.js', 's'.repeat(120_000))
        writeFixtureFile(repoRoot, 'node_modules/state-lib/dist/state.esm.development.js', 's'.repeat(120_000))
        writeFixtureFile(repoRoot, 'node_modules/state-lib/dist/state.esm.production.min.js', 's'.repeat(55_000))
        writeFixtureFile(repoRoot, 'node_modules/state-lib/dist/state.umd.development.js', 's'.repeat(130_000))
        writeFixtureFile(repoRoot, 'node_modules/state-lib/dist/state.esm.js.map', 'm'.repeat(400_000))
        writeFixtureFile(repoRoot, 'node_modules/state-lib/dist/state.d.ts', 't'.repeat(200_000))

        // 4. Fallback bounded scan (no entry field in package.json): must skip locale/, locales/, fp/, tests/, docs/, .d.ts, .map
        writeFixtureFile(
            repoRoot,
            'node_modules/no-entry-pkg/package.json',
            JSON.stringify({ name: 'no-entry-pkg' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/no-entry-pkg/dist/core.js', 'c'.repeat(20_000))
        writeFixtureFile(repoRoot, 'node_modules/no-entry-pkg/dist/locale/de.js', 'l'.repeat(250_000))
        writeFixtureFile(repoRoot, 'node_modules/no-entry-pkg/dist/locales/ja.js', 'l'.repeat(250_000))
        writeFixtureFile(repoRoot, 'node_modules/no-entry-pkg/dist/fp/map.js', 'f'.repeat(250_000))
        writeFixtureFile(repoRoot, 'node_modules/no-entry-pkg/dist/tests/a.js', 't'.repeat(250_000))
        writeFixtureFile(repoRoot, 'node_modules/no-entry-pkg/dist/docs/a.js', 'd'.repeat(250_000))
        writeFixtureFile(repoRoot, 'node_modules/no-entry-pkg/dist/core.d.ts', 't'.repeat(250_000))
        writeFixtureFile(repoRoot, 'node_modules/no-entry-pkg/dist/core.js.map', 'm'.repeat(250_000))

        expect(estimateVendorBytes(repoRoot, 'mini-date')).toBe(7_200)
        expect(estimateVendorBytes(repoRoot, 'kv-store')).toBe(90_000)
        expect(estimateVendorBytes(repoRoot, 'state-lib')).toBe(120_000)
        expect(estimateVendorBytes(repoRoot, 'no-entry-pkg')).toBe(20_000)

        const report = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([
                ['src/main.tsx', [
                    `import miniDate from 'mini-date'`,
                    `import kvStore from 'kv-store'`,
                    `import { store } from 'state-lib'`,
                    `import core from 'no-entry-pkg'`,
                    `export const app = [miniDate, kvStore, store, core]`,
                ].join('\n')],
            ]),
        })

        expect(report.vendorLeaks).toEqual([])
    })

    it('exempts tree-shakeable named-only imports for sideEffects:false packages while still catching namespace/default/non-treeshakeable/forbidden/known-heavy imports', () => {
        const repoRoot = makeTempDir()

        // Large tree-shakeable utility package (sideEffects: false)
        writeFixtureFile(
            repoRoot,
            'node_modules/big-utils/package.json',
            JSON.stringify({ name: 'big-utils', sideEffects: false, exports: { '.': { import: './dist/index.mjs' } } }),
        )
        writeFixtureFile(repoRoot, 'node_modules/big-utils/dist/index.mjs', 'export * from "./all.mjs"\n')
        writeFixtureFile(repoRoot, 'node_modules/big-utils/dist/all.mjs', 'u'.repeat(260_000))

        // Large non-tree-shakeable package (sideEffects omitted)
        writeFixtureFile(
            repoRoot,
            'node_modules/opaque-utils/package.json',
            JSON.stringify({ name: 'opaque-utils', module: './dist/index.mjs' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/opaque-utils/dist/index.mjs', 'o'.repeat(260_000))

        // Known heavy runtime declaring sideEffects: false (like real shiki/recharts) -> MUST still be caught!
        writeFixtureFile(
            repoRoot,
            'node_modules/shiki/package.json',
            JSON.stringify({ name: 'shiki', sideEffects: false, exports: { '.': './dist/index.mjs' } }),
        )
        writeFixtureFile(repoRoot, 'node_modules/shiki/dist/index.mjs', 's'.repeat(260_000))

        // 1. Named-only import from sideEffects:false package -> 0 leaks
        const namedOnlyReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([
                ['src/main.tsx', [
                    `import { debounce, type DebounceOpts } from 'big-utils'`,
                    `export { throttle } from 'big-utils'`,
                    `export const fn = debounce`,
                ].join('\n')],
            ]),
        })
        expect(namedOnlyReport.vendorLeaks).toEqual([])

        // 2. Namespace/default/side-effect import of sideEffects:false, non-sideEffects:false named import, and known heavy shiki -> ALL flagged
        const nonTreeshakenReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([
                ['src/main.tsx', [
                    `import { debounce } from 'big-utils'`,
                    `import * as allUtils from 'big-utils'`,
                    `import { helper } from 'opaque-utils'`,
                    `import { createHighlighter } from 'shiki'`,
                    `export const x = [debounce, allUtils, helper, createHighlighter]`,
                ].join('\n')],
            ]),
        })
        expect(nonTreeshakenReport.vendorLeaks.map(v => v.vendor).sort()).toEqual([
            'big-utils',
            'opaque-utils',
            'shiki',
        ])

        // 3. Named-only import of sideEffects:false package MUST still be caught if listed in config.forbiddenVendors
        const forbiddenReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([
                ['src/main.tsx', `import { debounce } from 'big-utils'\nexport const x = debounce\n`],
            ]),
            config: {
                forbiddenVendors: ['big-utils'],
            },
        })
        expect(forbiddenReport.vendorLeaks).toHaveLength(1)
        expect(forbiddenReport.vendorLeaks[0]!.kind).toBe('forbidden-boot-import')
        expect(forbiddenReport.vendorLeaks[0]!.vendor).toBe('big-utils')
    })

    it('allows core runtime/state/utility vendors by default unless forbidden, while still catching all genuine heavy vendors', () => {
        const repoRoot = makeTempDir()

        // Make allowlisted packages artificially huge (> 250 KB) with no sideEffects:false to verify allowlist works directly
        const coreAllowed = [
            'mobx',
            'mobx-react-lite',
            'mobx-react',
            'zustand',
            'jotai',
            'recoil',
            'valtio',
            '@reduxjs/toolkit',
            'react-redux',
            '@tanstack/react-query',
            'swr',
            'localforage',
            'dayjs',
            'date-fns',
            'es-toolkit',
            'lodash-es',
            'lucide-react',
            'immer',
            'zod',
            'clsx',
            'tailwind-merge',
            'class-variance-authority',
            'sonner',
            'react-router',
            'react-router-dom',
        ]
        for (const pkg of coreAllowed) {
            writeFixtureFile(
                repoRoot,
                `node_modules/${pkg}/package.json`,
                JSON.stringify({ name: pkg, main: 'index.js' }),
            )
            writeFixtureFile(repoRoot, `node_modules/${pkg}/index.js`, 'a'.repeat(260_000))
        }

        const allowlistSrc = coreAllowed
            .map((pkg, i) => `import p${i} from '${pkg}'`)
            .concat(`export const all = [${coreAllowed.map((_, i) => `p${i}`).join(', ')}]`)
            .join('\n')

        const cleanReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([['src/main.tsx', allowlistSrc]]),
        })
        expect(cleanReport.vendorLeaks).toEqual([])

        // Explicit config.forbiddenVendors overrides the core allowlist
        const overrideReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([['src/main.tsx', `import { observable } from 'mobx'\nimport dayjs from 'dayjs'\nexport const x = [observable, dayjs]\n`]]),
            config: {
                forbiddenVendors: ['mobx'],
            },
        })
        expect(overrideReport.vendorLeaks).toHaveLength(1)
        expect(overrideReport.vendorLeaks[0]!.kind).toBe('forbidden-boot-import')
        expect(overrideReport.vendorLeaks[0]!.vendor).toBe('mobx')

        // Genuine heavy non-boot vendors MUST still be caught (including @codemirror/*, @tiptap/*, sucrase, prettier, moment)
        const heavyVendors = [
            'monaco-editor',
            'shiki',
            'highlight.js',
            'mermaid',
            'katex',
            'sucrase',
            'three',
            'pdfjs-dist',
            'echarts',
            'recharts',
            'codemirror',
            '@codemirror/lang-javascript',
            'tiptap',
            '@tiptap/react',
            'xlsx',
            'typescript',
            'prettier',
            'moment',
            'lodash',
        ]
        const heavySrc = heavyVendors
            .map((pkg, i) => `import { x${i} } from '${pkg}'`)
            .concat(`export const heavy = [${heavyVendors.map((_, i) => `x${i}`).join(', ')}]`)
            .join('\n')

        const heavyReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([['src/main.tsx', heavySrc]]),
        })
        expect(heavyReport.vendorLeaks.map(v => v.vendor).sort()).toEqual([...heavyVendors].sort())
    })

    it('resolves lightweight subpath exports without falling back to unrelated dist/ binaries, while still flagging heavy subpaths and known heavy vendors', () => {
        const repoRoot = makeTempDir()

        // Mirrors poi-lang: root main/exports['.'] is a .ts source file, dist/ has a huge 300KB LSP binary,
        // ./store is a tiny conditional export (types + default .js), and ./heavy is a >200KB subpath.
        writeFixtureFile(
            repoRoot,
            'node_modules/poi-like/package.json',
            JSON.stringify({
                name: 'poi-like',
                main: 'compiler/index.ts',
                exports: {
                    '.': './compiler/index.ts',
                    './store': {
                        types: './compiler/store.d.ts',
                        default: './compiler/store.js',
                    },
                    './heavy': {
                        types: './compiler/heavy.d.ts',
                        default: './compiler/heavy.js',
                    },
                },
            }),
        )
        writeFixtureFile(repoRoot, 'node_modules/poi-like/compiler/index.ts', 'export const compile = () => {}\n')
        writeFixtureFile(repoRoot, 'node_modules/poi-like/compiler/store.d.ts', 'd'.repeat(300_000))
        writeFixtureFile(repoRoot, 'node_modules/poi-like/compiler/store.js', 'import { obs } from "./obs.js"\nexport const store = obs\n')
        writeFixtureFile(repoRoot, 'node_modules/poi-like/compiler/obs.js', 'export const obs = {}\n')
        writeFixtureFile(repoRoot, 'node_modules/poi-like/compiler/heavy.js', 'h'.repeat(250_000))
        writeFixtureFile(repoRoot, 'node_modules/poi-like/dist/lsp/server.cjs', 's'.repeat(300_000))

        // Shared cache verifies per-specifier caching (`repoRoot\0spec`) does not conflate subpaths
        const cache = new Map<string, number>()
        const storeBytes = estimateVendorBytes(repoRoot, 'poi-like/store', cache)
        const heavyBytes = estimateVendorBytes(repoRoot, 'poi-like/heavy', cache)
        expect(storeBytes).toBeGreaterThan(0)
        expect(storeBytes).toBeLessThan(1_000)
        expect(heavyBytes).toBeGreaterThanOrEqual(250_000)

        // 1. Importing only the lightweight subpath -> 0 heavy-vendor-boot-leak findings
        const lightReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([
                ['src/main.tsx', `import { store } from 'poi-like/store'\nexport const app = store\n`],
            ]),
        })
        expect(lightReport.vendorLeaks).toEqual([])

        // 2. Importing both lightweight and heavy subpaths -> heavy subpath is still flagged
        const heavyReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([
                ['src/main.tsx', [
                    `import { store } from 'poi-like/store'`,
                    `import { heavy } from 'poi-like/heavy'`,
                    `export const app = [store, heavy]`,
                ].join('\n')],
            ]),
        })
        expect(heavyReport.vendorLeaks).toHaveLength(1)
        expect(heavyReport.vendorLeaks[0]!.kind).toBe('heavy-vendor-boot-leak')
        expect(heavyReport.vendorLeaks[0]!.vendor).toBe('poi-like')
        expect(heavyReport.vendorLeaks[0]!.line).toBe(2)
        expect(heavyReport.vendorLeaks[0]!.estimatedBytes).toBeGreaterThanOrEqual(250_000)

        // 3. DEFAULT_HEAVY_VENDORS (e.g. shiki) must still flag on tiny subpaths unless explicitly allowed
        writeFixtureFile(
            repoRoot,
            'node_modules/shiki/package.json',
            JSON.stringify({
                name: 'shiki',
                exports: {
                    '.': './dist/index.mjs',
                    './core': './dist/core.mjs',
                },
            }),
        )
        writeFixtureFile(repoRoot, 'node_modules/shiki/dist/index.mjs', 'x'.repeat(300_000))
        writeFixtureFile(repoRoot, 'node_modules/shiki/dist/core.mjs', 'export const core = 1\n')

        const shikiSubpathReport = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([
                ['src/main.tsx', `import { core } from 'shiki/core'\nexport const x = core\n`],
            ]),
        })
        expect(shikiSubpathReport.vendorLeaks).toHaveLength(1)
        expect(shikiSubpathReport.vendorLeaks[0]!.vendor).toBe('shiki')
        expect(shikiSubpathReport.vendorLeaks[0]!.estimatedBytes).toBeLessThan(1_000)
    })

    it('resolves wildcard exports["./*"] patterns and direct subpath files accurately', () => {
        const repoRoot = makeTempDir()

        // 1. String wildcard pattern: './*': './dist/*.js'
        writeFixtureFile(
            repoRoot,
            'node_modules/wild-str/package.json',
            JSON.stringify({
                name: 'wild-str',
                exports: {
                    './*': './dist/*.js',
                },
            }),
        )
        writeFixtureFile(repoRoot, 'node_modules/wild-str/dist/lite.js', 'export const lite = 1\n')
        writeFixtureFile(repoRoot, 'node_modules/wild-str/dist/mega.js', 'm'.repeat(240_000))

        // 2. Conditional wildcard pattern with browser/import/default and types
        writeFixtureFile(
            repoRoot,
            'node_modules/wild-cond/package.json',
            JSON.stringify({
                name: 'wild-cond',
                exports: {
                    './*': {
                        types: './dist/*.d.ts',
                        browser: './dist/*.browser.js',
                        import: './dist/*.mjs',
                        default: './dist/*.js',
                    },
                },
            }),
        )
        writeFixtureFile(repoRoot, 'node_modules/wild-cond/dist/client.d.ts', 'd'.repeat(300_000))
        writeFixtureFile(repoRoot, 'node_modules/wild-cond/dist/client.browser.js', 'b'.repeat(4_000))
        writeFixtureFile(repoRoot, 'node_modules/wild-cond/dist/client.mjs', 'n'.repeat(250_000))
        writeFixtureFile(repoRoot, 'node_modules/wild-cond/dist/fallback.js', 'f'.repeat(220_000))

        // 3. No exports field: direct filesystem subpath probe
        writeFixtureFile(
            repoRoot,
            'node_modules/direct-sub/package.json',
            JSON.stringify({ name: 'direct-sub', main: './dist/all.js' }),
        )
        writeFixtureFile(repoRoot, 'node_modules/direct-sub/dist/all.js', 'a'.repeat(300_000))
        writeFixtureFile(repoRoot, 'node_modules/direct-sub/tiny.mjs', 'export const t = 1\n')

        expect(estimateVendorBytes(repoRoot, 'wild-str/lite')).toBeLessThan(1_000)
        expect(estimateVendorBytes(repoRoot, 'wild-str/mega')).toBeGreaterThanOrEqual(240_000)
        expect(estimateVendorBytes(repoRoot, 'wild-cond/client')).toBe(4_000)
        expect(estimateVendorBytes(repoRoot, 'wild-cond/fallback')).toBe(220_000)
        expect(estimateVendorBytes(repoRoot, 'direct-sub/tiny')).toBeLessThan(1_000)

        const report = analyzeBootLeaks({
            repoRoot,
            edges: [],
            spaEntries: ['src/main.tsx'],
            fileContents: new Map([
                ['src/main.tsx', [
                    `import { lite } from 'wild-str/lite'`,
                    `import { client } from 'wild-cond/client'`,
                    `import { t } from 'direct-sub/tiny'`,
                    `import { fallback } from 'wild-cond/fallback'`,
                    `export const out = [lite, client, t, fallback]`,
                ].join('\n')],
            ]),
        })

        expect(report.vendorLeaks).toHaveLength(1)
        expect(report.vendorLeaks[0]!.vendor).toBe('wild-cond')
        expect(report.vendorLeaks[0]!.line).toBe(4)
        expect(report.vendorLeaks[0]!.estimatedBytes).toBe(220_000)
    })
})
