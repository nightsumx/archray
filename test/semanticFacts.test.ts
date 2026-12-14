import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'
import {
    buildSemanticFacts,
    compareScars,
    emptyScarCounts,
    reconcileUnusedIgnores,
    shapeExpression,
    type ScarSummary,
} from '../src/semanticFacts'
import { enrichWithTypeChecker } from '../src/typedFacts'

function parseFirstInitializer(code: string, fileName = 'test.ts'): ts.Expression {
    const sf = ts.createSourceFile(fileName, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    for (const st of sf.statements) {
        if (ts.isVariableStatement(st)) {
            const init = st.declarationList.declarations[0]?.initializer
            if (init) return init
        }
        if (ts.isExpressionStatement(st)) {
            return st.expression
        }
    }
    throw new Error(`No expression found in snippet: ${code}`)
}

describe('shapeExpression', () => {
    it('produces identical shape and hash for alpha-equivalent arrow functions', () => {
        const exprA = parseFirstInitializer('const f = (a, b) => a + b * 2')
        const exprB = parseFirstInitializer('const g = (x, y) => x + y * 2')

        const shapeA = shapeExpression(exprA)
        const shapeB = shapeExpression(exprB)

        expect(shapeA.shape).toBe(shapeB.shape)
        expect(shapeA.hash).toBe(shapeB.hash)
        expect(shapeA.freeIdents).toEqual([])
        expect(shapeA.astWeight).toBeGreaterThan(0)
    })

    it('differentiates structurally distinct expressions', () => {
        const exprA = parseFirstInitializer('const f = (a, b) => a + b * 2')
        const exprB = parseFirstInitializer('const g = (a, b) => a * b + 2')

        const shapeA = shapeExpression(exprA)
        const shapeB = shapeExpression(exprB)

        expect(shapeA.shape).not.toBe(shapeB.shape)
        expect(shapeA.hash).not.toBe(shapeB.hash)
    })

    it('erases type annotations, as-assertions, satisfies, non-null assertions, and parentheses', () => {
        const typed = parseFirstInitializer('const f = (a: number): number => (a as number) + 1')
        const plain = parseFirstInitializer('const g = (x) => x + 1')
        const heavy = parseFirstInitializer('const h = (z: number | null) => (((<number>z!) satisfies number)) + 1')

        const rTyped = shapeExpression(typed)
        const rPlain = shapeExpression(plain)
        const rHeavy = shapeExpression(heavy)

        expect(rTyped.shape).toBe(rPlain.shape)
        expect(rTyped.hash).toBe(rPlain.hash)
        expect(rHeavy.shape).toBe(rPlain.shape)
        expect(rHeavy.hash).toBe(rPlain.hash)
    })

    it('treats concise arrow bodies and single-return block bodies identically', () => {
        const concise = parseFirstInitializer('const f = (x) => x.filter(i => i.ok)')
        const block = parseFirstInitializer('const g = (y) => { return y.filter(j => { return j.ok }) }')

        const rConcise = shapeExpression(concise)
        const rBlock = shapeExpression(block)

        expect(rConcise.shape).toBe(rBlock.shape)
        expect(rConcise.hash).toBe(rBlock.hash)
    })

    it('alpha-renames destructured params and local variables inside multi-statement blocks', () => {
        const blockA = parseFirstInitializer(`
            const f = ({ count, items }: { count: number, items: number[] }) => {
                const doubled = count * 2
                return items.length + doubled
            }
        `)
        const blockB = parseFirstInitializer(`
            const g = ({ n, list }) => {
                const tmp = n * 2
                return list.length + tmp
            }
        `)

        const rA = shapeExpression(blockA)
        const rB = shapeExpression(blockB)

        expect(rA.shape).toBe(rB.shape)
        expect(rA.hash).toBe(rB.hash)
    })

    it('resolves imported helpers across files regardless of local alias', () => {
        const codeA = `
            import { sortItems as s1 } from './utils'
            const runA = (items: number[]) => s1(items)
        `
        const codeB = `
            import { sortItems as s2 } from './utils'
            const runB = (list: number[]) => s2(list)
        `
        const facts = buildSemanticFacts(new Map([
            ['src/a.ts', codeA],
            ['src/b.ts', codeB],
        ]))

        const importsA = facts.files.get('src/a.ts')!.imports
        const importsB = facts.files.get('src/b.ts')!.imports

        const shapeA = shapeExpression(parseFirstInitializer(codeA, 'src/a.ts'), undefined, 'src/a.ts', importsA)
        const shapeB = shapeExpression(parseFirstInitializer(codeB, 'src/b.ts'), undefined, 'src/b.ts', importsB)

        expect(shapeA.shape).toBe(shapeB.shape)
        expect(shapeA.hash).toBe(shapeB.hash)
        expect(shapeA.freeIdents).toEqual(['#imp:./utils:sortItems'])
        expect(shapeB.freeIdents).toEqual(['#imp:./utils:sortItems'])
    })

    it('matches default and namespace imports under different local aliases', () => {
        const codeA = `
            import fmtA from './format'
            import * as nsA from './math'
            const f = (v: number) => fmtA(nsA.clamp(v, 0, 1))
        `
        const codeB = `
            import fmtB from './format'
            import * as nsB from './math'
            const g = (n: number) => fmtB(nsB.clamp(n, 0, 1))
        `
        const facts = buildSemanticFacts(new Map([
            ['src/a.ts', codeA],
            ['src/b.ts', codeB],
        ]))

        const shapeA = shapeExpression(
            parseFirstInitializer(codeA, 'src/a.ts'),
            undefined,
            'src/a.ts',
            facts.files.get('src/a.ts')!.imports,
        )
        const shapeB = shapeExpression(
            parseFirstInitializer(codeB, 'src/b.ts'),
            undefined,
            'src/b.ts',
            facts.files.get('src/b.ts')!.imports,
        )

        expect(shapeA.shape).toBe(shapeB.shape)
        expect(shapeA.hash).toBe(shapeB.hash)
        expect(shapeA.freeIdents).toEqual(['#imp:./format:default', '#imp:./math:*'])
    })

    it('prevents free local variables in different files from falsely colliding', () => {
        const codeA = `
            const runA = (v: number) => localHelper(v) + sharedOffset
        `
        const codeB = `
            const runB = (v: number) => localHelper(v) + sharedOffset
        `
        const emptyImports = new Map()

        const shapeA = shapeExpression(parseFirstInitializer(codeA, 'src/a.ts'), undefined, 'src/a.ts', emptyImports)
        const shapeB = shapeExpression(parseFirstInitializer(codeB, 'src/b.ts'), undefined, 'src/b.ts', emptyImports)

        expect(shapeA.shape).not.toBe(shapeB.shape)
        expect(shapeA.hash).not.toBe(shapeB.hash)
        expect(shapeA.shape).toContain('#localHelper@src/a.ts')
        expect(shapeB.shape).toContain('#localHelper@src/b.ts')
        expect(shapeA.freeIdents).toEqual(['localHelper', 'sharedOffset'])
    })
})

describe('buildSemanticFacts R8 escape detection', () => {
    it('detects all AST-level R8 escape patterns while ignoring safe static accesses', () => {
        const code = [
            'export let counter = 0',
            'export const fixedConst = 1',
            'let privateLet = 2',
            'const storeAny = { a: 1 }',
            'const storeUnknown = { b: 2 }',
            'const storeSpread = { c: 3 }',
            'const storeDyn = { d: 4 }',
            'const storeStatic = { fixed: 5, 0: 6 }',
            'const storeAssign = { e: 7 }',
            'const storeKeys = { f: 8 }',
            'const storeReflect = { g: 9 }',
            'const storeGlobal = { h: 10 }',
            '',
            'const r1 = storeAny as any',
            'const r2 = storeUnknown as unknown',
            'const r3 = { ...storeSpread }',
            'const dynKey = "d"',
            'const r4 = storeDyn[dynKey]',
            'const r5 = storeStatic["fixed"]',
            'const r6 = storeStatic[0]',
            'const r7 = storeStatic[`fixed`]',
            'Object.assign({}, storeAssign)',
            'Object.keys(storeKeys)',
            'Reflect.get(storeReflect, dynKey)',
            'globalThis.leaked = storeGlobal',
            'void [fixedConst, privateLet, r1, r2, r3, r4, r5, r6, r7]',
        ].join('\n')

        const facts = buildSemanticFacts(new Map([['src/escapes.ts', code]]))
        const fileFacts = facts.files.get('src/escapes.ts')!
        const escaped = facts.escapedByFile.get('src/escapes.ts')!

        const hasEscape = (symbol: string, reason: string) =>
            fileFacts.escapes.some(e => e.symbol === symbol && e.reason === reason)

        expect(hasEscape('storeAny', 'as-any')).toBe(true)
        expect(hasEscape('storeUnknown', 'as-any')).toBe(true)
        expect(hasEscape('storeSpread', 'spread')).toBe(true)
        expect(hasEscape('storeDyn', 'dynamic-key')).toBe(true)
        expect(hasEscape('storeAssign', 'object-reflection')).toBe(true)
        expect(hasEscape('storeKeys', 'object-reflection')).toBe(true)
        expect(hasEscape('storeReflect', 'object-reflection')).toBe(true)
        expect(hasEscape('storeGlobal', 'global-escape')).toBe(true)
        expect(hasEscape('counter', 'exported-mutable')).toBe(true)

        // Safe patterns must NOT be marked as escaped
        expect(escaped.has('storeStatic')).toBe(false)
        expect(escaped.has('fixedConst')).toBe(false)
        expect(escaped.has('privateLet')).toBe(false)
        expect(fileFacts.escapes.some(e => e.symbol === 'storeStatic')).toBe(false)
        expect(fileFacts.escapes.some(e => e.symbol === 'fixedConst')).toBe(false)
        expect(fileFacts.escapes.some(e => e.symbol === 'privateLet')).toBe(false)

        // All file escapes propagate to aggregate facts
        expect(facts.escapes).toHaveLength(fileFacts.escapes.length)
        expect(facts.typedEnriched).toBe(false)
    })

    it('detects window/global attachments and Object.entries/values/defineProperty', () => {
        const code = [
            'const a = {}',
            'const b = {}',
            'const c = {}',
            'const d = {}',
            'window.a = a',
            'Object.entries(b)',
            'Object.values(c)',
            'Object.defineProperty(d, "k", { value: 1 })',
        ].join('\n')

        const facts = buildSemanticFacts(new Map([['src/reflect.ts', code]]))
        const escapes = facts.files.get('src/reflect.ts')!.escapes

        expect(escapes.some(e => e.symbol === 'a' && e.reason === 'global-escape')).toBe(true)
        expect(escapes.some(e => e.symbol === 'b' && e.reason === 'object-reflection')).toBe(true)
        expect(escapes.some(e => e.symbol === 'c' && e.reason === 'object-reflection')).toBe(true)
        expect(escapes.some(e => e.symbol === 'd' && e.reason === 'object-reflection')).toBe(true)
    })
})

describe('buildSemanticFacts CFG guard summaries', () => {
    it('extracts async/await, try/finally resets, abort signal, and generation guard', () => {
        const code = `
            function cleanup() {}

            export class FetchController {
                busy = false
                gen = 0

                async refresh(url: string) {
                    const controller = new AbortController()
                    const myGen = ++this.gen
                    this.busy = true
                    try {
                        const res = await fetch(url, { signal: controller.signal })
                        const json = await res.json()
                        if (myGen !== this.gen) return null
                        return json
                    }
                    finally {
                        this.busy = false
                        cleanup()
                    }
                }
            }
        `

        const facts = buildSemanticFacts(new Map([['src/controller.ts', code]]))
        const fileFacts = facts.files.get('src/controller.ts')!
        const refreshFn = fileFacts.functions.find(f => f.name === 'FetchController.refresh')

        expect(refreshFn).toBeDefined()
        expect(refreshFn!.isAsync).toBe(true)
        expect(refreshFn!.awaitCount).toBe(2)
        expect(refreshFn!.hasTryFinally).toBe(true)
        expect(refreshFn!.finallyResetNames).toEqual(['cleanup', 'this.busy'])
        expect(refreshFn!.hasAbortSignal).toBe(true)
        expect(refreshFn!.hasGenerationGuard).toBe(true)
    })

    it('isolates nested function await/try-finally boundaries from outer functions', () => {
        const code = `
            export function outerSync() {
                const nested = async () => {
                    try {
                        await Promise.resolve(1)
                    }
                    finally {
                        resetInner()
                    }
                }
                return nested
            }
            function resetInner() {}
        `

        const facts = buildSemanticFacts(new Map([['src/nested.ts', code]]))
        const fns = facts.files.get('src/nested.ts')!.functions
        const outer = fns.find(f => f.name === 'outerSync')
        const inner = fns.find(f => f.name === 'nested')

        expect(outer).toBeDefined()
        expect(outer!.isAsync).toBe(false)
        expect(outer!.awaitCount).toBe(0)
        expect(outer!.hasTryFinally).toBe(false)
        expect(outer!.finallyResetNames).toEqual([])
        expect(outer!.hasAbortSignal).toBe(false)
        expect(outer!.hasGenerationGuard).toBe(false)

        expect(inner).toBeDefined()
        expect(inner!.isAsync).toBe(true)
        expect(inner!.awaitCount).toBe(1)
        expect(inner!.hasTryFinally).toBe(true)
        expect(inner!.finallyResetNames).toEqual(['resetInner'])
    })
})

describe('buildSemanticFacts Scar inventory, reconcileUnusedIgnores, and compareScars', () => {
    it('detects all scar kinds while ignoring commented catches and plain string directives', () => {
        const code = [
            '// @ts-ignore legacy interop',
            'const a = (1 as any) + 1',
            '// @ts-expect-error deliberate mismatch',
            'const b: number = 2',
            '// eslint-disable-next-line no-console',
            'console.log(a, b)',
            '// @archray-ignore async-race',
            'export async function load() {}',
            'try { load() } catch {}',
            'try { load() } catch { /* intentional */ }',
            'try { load() } catch { // intentional',
            '}',
            'const docTag = "@ts-ignore"',
            'const lineStr = "// @ts-ignore"',
            'const urlExample = "https://example.com/@ts-ignore"',
            '// Documentation mentioning `@archray-ignore`, `unused-archray-ignore`, and eslint-disable in prose',
            'void [docTag, lineStr, urlExample]',
        ].join('\n')

        const facts = buildSemanticFacts(new Map([['src/scars.ts', code]]))
        const { scars } = facts

        expect(scars.summary.byKind['as-any']).toBe(1)
        expect(scars.summary.byKind['ts-suppress']).toBe(2)
        expect(scars.summary.byKind['lint-suppress']).toBe(1)
        expect(scars.summary.byKind['archray-ignore']).toBe(1)
        expect(scars.summary.byKind['empty-catch']).toBe(1)
        expect(scars.summary.total).toBe(6)
        expect(scars.perFile).toEqual({ 'src/scars.ts': 6 })

        const archIgnore = scars.items.find(i => i.kind === 'archray-ignore')
        expect(archIgnore).toBeDefined()
        expect(archIgnore!.line).toBe(7)
        expect(archIgnore!.targetRule).toBe('async-race')

        const emptyCatch = scars.items.find(i => i.kind === 'empty-catch')
        expect(emptyCatch).toBeDefined()
        expect(emptyCatch!.line).toBe(9)
    })

    it('skips as-any scars in .d.ts declaration files', () => {
        const dts = 'export declare const value: typeof (null as any)\n'
        const facts = buildSemanticFacts(new Map([['src/types.d.ts', dts]]))

        expect(facts.scars.summary.byKind['as-any']).toBe(0)
        expect(facts.scars.summary.total).toBe(0)
    })

    it('reconciles valid vs orphaned @archray-ignore directives within 2 lines', () => {
        const code = [
            '// @archray-ignore async-race',        // line 1 -> finding at line 3 (delta 2: VALID)
            'const spacer = 1',                      // line 2
            'export async function ok() {}',         // line 3
            '',                                      // line 4
            '// @archray-ignore lifecycle-leak',     // line 5 -> finding at line 6 has wrong rule (UNUSED)
            'export function wrongRule() {}',        // line 6
            '',                                      // line 7
            '// @archray-ignore',                    // line 8 -> no finding nearby (UNUSED)
            'export function orphan() {}',           // line 9
            '',                                      // line 10
            '// @archray-ignore reactive-storm',     // line 11 -> finding at line 14 (delta 3: UNUSED)
            'const s1 = 1',                          // line 12
            'const s2 = 2',                          // line 13
            'export function tooFar() {}',           // line 14
            'void [spacer, s1, s2]',                 // line 15
        ].join('\n')

        const facts = buildSemanticFacts(new Map([['src/reconcile.ts', code]]))
        const reconciled = reconcileUnusedIgnores(facts.scars, [
            { file: 'src/reconcile.ts', line: 3, rule: 'async-race' },
            { file: 'src/reconcile.ts', line: 6, rule: 'other-rule' },
            { file: 'src/reconcile.ts', line: 14, rule: 'reactive-storm' },
        ])

        expect(reconciled.summary.unusedIgnores).toBe(3)
        expect(reconciled.unusedIgnores.map(u => u.line)).toEqual([5, 8, 11])
        expect(reconciled.unusedIgnores[0].targetRule).toBe('lifecycle-leak')
        expect(reconciled.unusedIgnores[1].targetRule).toBeUndefined()
        expect(reconciled.unusedIgnores[2].targetRule).toBe('reactive-storm')

        // Original scar report remains unmutated
        expect(facts.scars.summary.unusedIgnores).toBe(0)
        expect(facts.scars.unusedIgnores).toEqual([])
    })

    it('detects scar regressions and improvements monotonically in compareScars', () => {
        const baseline: ScarSummary = {
            total: 5,
            byKind: {
                ...emptyScarCounts(),
                'as-any': 2,
                'ts-suppress': 1,
                'empty-catch': 2,
            },
            unusedIgnores: 1,
        }

        // No baseline -> no regressions or improvements
        expect(compareScars(undefined, baseline)).toEqual({ regressions: [], improvements: [] })

        // Identical -> no regressions or improvements
        expect(compareScars(baseline, baseline)).toEqual({ regressions: [], improvements: [] })

        // Mixed: as-any & unusedIgnores regress, empty-catch improves (regression must not be masked)
        const current: ScarSummary = {
            total: 5,
            byKind: {
                ...emptyScarCounts(),
                'as-any': 3,
                'ts-suppress': 1,
                'empty-catch': 1,
            },
            unusedIgnores: 2,
        }

        const diff = compareScars(baseline, current)
        expect(diff.regressions).toEqual([
            'scars.as-any rose 2 -> 3',
            'scars.unusedIgnores rose 1 -> 2',
        ])
        expect(diff.improvements).toEqual([
            'scars.empty-catch fell 2 -> 1',
        ])

        // Pure improvement (including unusedIgnores falling to 0)
        const cleaner: ScarSummary = {
            total: 1,
            byKind: {
                ...emptyScarCounts(),
                'as-any': 1,
                'ts-suppress': 0,
                'empty-catch': 0,
            },
            unusedIgnores: 0,
        }

        const improved = compareScars(baseline, cleaner)
        expect(improved.regressions).toEqual([])
        expect(improved.improvements).toEqual([
            'scars.as-any fell 2 -> 1',
            'scars.ts-suppress fell 1 -> 0',
            'scars.empty-catch fell 2 -> 0',
            'scars.unusedIgnores fell 1 -> 0',
        ])
    })
})

describe('enrichWithTypeChecker', () => {
    it('flags state passed to any/unknown/Record<string, any> params with typed-any-flow and ignores typed params', () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-typed-facts-'))
        try {
            const tsconfig = {
                compilerOptions: {
                    target: 'ES2022',
                    module: 'ESNext',
                    moduleResolution: 'Bundler',
                    strict: true,
                    noEmit: true,
                    skipLibCheck: true,
                },
                include: ['src'],
            }
            fs.writeFileSync(path.join(tmpDir, 'tsconfig.json'), JSON.stringify(tsconfig, null, 2))

            const srcDir = path.join(tmpDir, 'src')
            fs.mkdirSync(srcDir, { recursive: true })

            const appCode = [
                'function leak(x: any) { return x }',
                'function leakUnknown(x: unknown) { return x }',
                'function leakRecord(x: Record<string, any>) { return x }',
                'function safe(x: { count: number }) { return x.count }',
                '',
                'const state = { count: 1 }',
                'const unknownState = { count: 2 }',
                'const recordState = { count: 3 }',
                'const cleanState = { count: 4 }',
                'const alreadyEscaped = { count: 5 }',
                '',
                'void (alreadyEscaped as any)',
                'leak(state)',
                'leakUnknown(unknownState)',
                'leakRecord(recordState)',
                'leak(alreadyEscaped)',
                'safe(cleanState)',
            ].join('\n')

            fs.writeFileSync(path.join(srcDir, 'app.ts'), appCode)

            const sources = new Map<string, string>([['src/app.ts', appCode]])
            const facts = buildSemanticFacts(sources)

            expect(facts.typedEnriched).toBe(false)
            expect(facts.escapedByFile.get('src/app.ts')?.has('state')).toBe(false)
            expect(facts.escapedByFile.get('src/app.ts')?.has('alreadyEscaped')).toBe(true)

            const stats = enrichWithTypeChecker(tmpDir, sources, facts)

            expect(stats.enabled).toBe(true)
            expect(stats.filesTyped).toBe(1)
            expect(stats.addedEscapes).toBe(3)
            expect(stats.tsconfigPath).toBe(path.join(tmpDir, 'tsconfig.json'))
            expect(facts.typedEnriched).toBe(true)

            const typedEscapes = facts.escapes.filter(e => e.reason === 'typed-any-flow')
            expect(typedEscapes.map(e => e.symbol).sort()).toEqual(['recordState', 'state', 'unknownState'])

            const stateEscape = typedEscapes.find(e => e.symbol === 'state')
            expect(stateEscape).toBeDefined()
            expect(stateEscape!.file).toBe('src/app.ts')
            expect(stateEscape!.line).toBe(13)
            expect(stateEscape!.detail).toContain('x: any')

            // cleanState passed only to strongly-typed `safe(...)` must NOT be marked escaped
            expect(facts.escapes.some(e => e.symbol === 'cleanState')).toBe(false)
            expect(facts.escapedByFile.get('src/app.ts')?.has('cleanState')).toBe(false)
            expect(facts.files.get('src/app.ts')?.escapedSymbols.has('cleanState')).toBe(false)

            // alreadyEscaped must not be duplicated with typed-any-flow
            expect(typedEscapes.some(e => e.symbol === 'alreadyEscaped')).toBe(false)
        }
        finally {
            fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 3 })
        }
    })

    it('returns a safe no-op when repoRoot or sources are empty', () => {
        const facts = buildSemanticFacts(new Map())
        const stats = enrichWithTypeChecker('', new Map(), facts)

        expect(stats).toEqual({ enabled: false, filesTyped: 0, addedEscapes: 0 })
        expect(facts.typedEnriched).toBe(false)
    })
})
