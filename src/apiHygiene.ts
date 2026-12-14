// API hygiene diagnostics (`--rule api-hygiene` / `--rule constant-param` / `--rule test-only-export`):
//   1. constant-parameter  Closed-world function (>=2 call sites, no dynamic/value escape) where every caller
//                          passes the exact same literal or always omits a parameter.
//   2. test-only-export    Exported symbol with 0 production importers/re-exporters, imported only by test files.
//
// Strict abstain doctrine: any dynamic import, namespace escape, spread argument, value-passed function reference,
// `eval`/`arguments`, or test-file caller causes `constant-parameter` to abstain with zero false positives.
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import type { FunctionStateGraph } from './graph'
import { createResolver } from './fileResolve'
import { listTestFiles } from './lowSignalTests'
import { hashContent, loadParseCache, saveParseCache } from './parseCache'

export interface FnParamFact {
    name: string
    optional: boolean
    hasDefault: boolean
    isRest: boolean
}

export interface FnContractFact {
    name: string
    line: number
    exported: boolean
    params: FnParamFact[]
    abstain: boolean
}

export interface DirectCallFact {
    calleeName: string
    line: number
    hasSpread: boolean
    // Encoded literal string (e.g. "true", "42", "\"utf8\"", "undefined") or null for dynamic expressions
    args: (string | null)[]
}

export interface CallContractFileFacts {
    functions: FnContractFact[]
    calls: DirectCallFact[]
    valueEscapes: string[]
    hasEval: boolean
}

export interface ConstantParameterFinding {
    file: string
    fnName: string
    line: number
    paramName: string
    paramIndex: number
    constantValue: string
    callCount: number
    sampleCallers: string[]
}

export interface TestOnlyExportFinding {
    file: string
    symbol: string
    kind: string
    line: number
    testFiles: string[]
}

export interface ApiHygieneReport {
    constantParams: ConstantParameterFinding[]
    testOnlyExports: TestOnlyExportFinding[]
}

export const EMPTY_API_HYGIENE: ApiHygieneReport = {
    constantParams: [],
    testOnlyExports: [],
}

const EMPTY_ENTRYPOINTS: ReadonlySet<string> = new Set()

const MIN_CONST_PARAM_CALLS = 2

function unwrapExpr(expr: ts.Expression): ts.Expression {
    let cur = expr
    while (
        ts.isParenthesizedExpression(cur)
        || ts.isAsExpression(cur)
        || ts.isTypeAssertionExpression(cur)
        || ts.isNonNullExpression(cur)
        || ts.isSatisfiesExpression(cur)
    ) {
        cur = cur.expression
    }
    return cur
}

function encodeConstantExpr(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (u.kind === ts.SyntaxKind.TrueKeyword) return 'true'
    if (u.kind === ts.SyntaxKind.FalseKeyword) return 'false'
    if (u.kind === ts.SyntaxKind.NullKeyword) return 'null'
    if (ts.isIdentifier(u) && u.text === 'undefined') return 'undefined'
    if (ts.isNumericLiteral(u)) return u.text
    if (
        ts.isPrefixUnaryExpression(u)
        && (u.operator === ts.SyntaxKind.MinusToken || u.operator === ts.SyntaxKind.PlusToken)
        && ts.isNumericLiteral(unwrapExpr(u.operand))
    ) {
        const num = (unwrapExpr(u.operand) as ts.NumericLiteral).text
        return u.operator === ts.SyntaxKind.MinusToken ? `-${num}` : num
    }
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) {
        if (u.text.length > 40) return null
        return JSON.stringify(u.text)
    }
    return null
}

function isUpperCaseName(name: string): boolean {
    return name.length > 0 && name[0] >= 'A' && name[0] <= 'Z'
}

function fnUsesArgumentsOrEval(node: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isIdentifier(n) && (n.text === 'arguments' || n.text === 'eval')) {
            const p = n.parent
            if (!p || !ts.isPropertyAccessExpression(p) || p.name !== n) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    return found
}

export function extractCallContractFacts(sf: ts.SourceFile): CallContractFileFacts {
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    const functions: FnContractFact[] = []

    const footerExports = new Set<string>()
    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                footerExports.add((el.propertyName ?? el.name).text)
            }
        }
        else if (ts.isExportAssignment(stmt) && ts.isIdentifier(unwrapExpr(stmt.expression))) {
            footerExports.add((unwrapExpr(stmt.expression) as ts.Identifier).text)
        }
    }

    const extractParams = (params: ts.NodeArray<ts.ParameterDeclaration>): FnParamFact[] | null => {
        const out: FnParamFact[] = []
        for (const p of params) {
            if (!ts.isIdentifier(p.name)) return null // destructured params: abstain
            out.push({
                name: p.name.text,
                optional: Boolean(p.questionToken),
                hasDefault: Boolean(p.initializer),
                isRest: Boolean(p.dotDotDotToken),
            })
        }
        return out
    }

    for (const stmt of sf.statements) {
        const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined
        const hasExportMod = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
        const isDefault = Boolean(mods?.some(m => m.kind === ts.SyntaxKind.DefaultKeyword))

        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body && !isDefault && !isUpperCaseName(stmt.name.text)) {
            const params = extractParams(stmt.parameters)
            if (params && params.length > 0) {
                functions.push({
                    name: stmt.name.text,
                    line: lineOf(stmt.getStart(sf)),
                    exported: hasExportMod || footerExports.has(stmt.name.text),
                    params,
                    abstain: fnUsesArgumentsOrEval(stmt.body),
                })
            }
        }
        else if (ts.isVariableStatement(stmt) && (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0) {
            for (const d of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(d.name) || isUpperCaseName(d.name.text) || !d.initializer) continue
                const init = unwrapExpr(d.initializer)
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    const params = extractParams(init.parameters)
                    if (params && params.length > 0) {
                        functions.push({
                            name: d.name.text,
                            line: lineOf(d.getStart(sf)),
                            exported: hasExportMod || footerExports.has(d.name.text),
                            params,
                            abstain: fnUsesArgumentsOrEval(init.body),
                        })
                    }
                }
            }
        }
    }

    const calls: DirectCallFact[] = []
    const valueEscapes = new Set<string>()
    let hasEval = false

    const walk = (n: ts.Node) => {
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee)) {
                if (callee.text === 'eval') hasEval = true
                let hasSpread = false
                const args: (string | null)[] = []
                for (const a of n.arguments) {
                    if (ts.isSpreadElement(a)) {
                        hasSpread = true
                    }
                    else {
                        args.push(encodeConstantExpr(a))
                    }
                }
                calls.push({
                    calleeName: callee.text,
                    line: lineOf(n.getStart(sf)),
                    hasSpread,
                    args,
                })
                // Walk arguments only (callee identifier is a direct call, not a value escape)
                for (const a of n.arguments) walk(a)
                return
            }
        }

        if (ts.isIdentifier(n)) {
            const p = n.parent
            if (p) {
                const isNonValue = (
                    (ts.isFunctionDeclaration(p) && p.name === n)
                    || (ts.isVariableDeclaration(p) && p.name === n)
                    || (ts.isClassDeclaration(p) && p.name === n)
                    || (ts.isParameter(p) && p.name === n)
                    || (ts.isPropertyAccessExpression(p) && p.name === n)
                    || (ts.isPropertyAssignment(p) && p.name === n)
                    || ts.isBindingElement(p)
                    || ts.isImportSpecifier(p)
                    || ts.isImportClause(p)
                    || ts.isNamespaceImport(p)
                    || ts.isExportSpecifier(p)
                    || ts.isTypeReferenceNode(p)
                    || ts.isTypeQueryNode(p)
                    || ts.isInterfaceDeclaration(p)
                    || ts.isTypeAliasDeclaration(p)
                )
                if (!isNonValue) {
                    valueEscapes.add(n.text)
                }
            }
        }

        ts.forEachChild(n, walk)
    }
    walk(sf)

    return {
        functions,
        calls,
        valueEscapes: [...valueEscapes].sort(),
        hasEval,
    }
}

export interface TestImportedSymbols {
    // `${prodFile}::${symName}` -> Set<testFile>
    bySymId: Map<string, Set<string>>
    // prodFile -> Set<testFile> (namespace `import * as X` from tests)
    starByFile: Map<string, Set<string>>
}

function extractTestImportPairs(tf: string, text: string): [string, string][] {
    const out: [string, string][] = []
    const sf = ts.createSourceFile(tf, text, ts.ScriptTarget.Latest, false)
    for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue
        const c = stmt.importClause
        if (!c || c.isTypeOnly) continue
        const spec = stmt.moduleSpecifier.text
        if (c.name) out.push([spec, 'default'])
        if (c.namedBindings) {
            if (ts.isNamespaceImport(c.namedBindings)) {
                out.push([spec, '*'])
            }
            else if (ts.isNamedImports(c.namedBindings)) {
                for (const el of c.namedBindings.elements) {
                    if (el.isTypeOnly) continue
                    out.push([spec, (el.propertyName ?? el.name).text])
                }
            }
        }
    }
    return out
}

export function scanTestImportedSymbolsFromSources(
    testSources: ReadonlyMap<string, string>,
    prodFiles: readonly string[],
    aliases?: Readonly<Record<string, string>>,
): TestImportedSymbols {
    const bySymId = new Map<string, Set<string>>()
    const starByFile = new Map<string, Set<string>>()
    const resolve = createResolver(new Set(prodFiles), aliases)
    const addSym = (id: string, tf: string) => {
        let s = bySymId.get(id)
        if (!s) {
            s = new Set()
            bySymId.set(id, s)
        }
        s.add(tf)
    }
    const addStar = (f: string, tf: string) => {
        let s = starByFile.get(f)
        if (!s) {
            s = new Set()
            starByFile.set(f, s)
        }
        s.add(tf)
    }
    for (const [tf, text] of testSources) {
        for (const [spec, sym] of extractTestImportPairs(tf, text)) {
            const target = resolve(tf, spec)
            if (!target) continue
            if (sym === '*') addStar(target, tf)
            else addSym(`${target}::${sym}`, tf)
        }
    }
    return { bySymId, starByFile }
}

export function scanTestImportedSymbols(
    root: string,
    prodFiles: readonly string[],
    opts: {
        useCache?: boolean
        roots?: readonly string[]
        testRoots?: readonly string[]
        skipDirs?: ReadonlySet<string>
        aliases?: Readonly<Record<string, string>>
    } = {},
): TestImportedSymbols {
    const bySymId = new Map<string, Set<string>>()
    const starByFile = new Map<string, Set<string>>()
    const resolve = createResolver(new Set(prodFiles), opts.aliases)
    const testFiles = listTestFiles(root, opts)
    const cacheKey = opts.useCache === false ? null : `${path.resolve(root)}::test-imports`
    const diskCache = cacheKey ? loadParseCache<[spec: string, sym: string][]>(cacheKey) : null
    const nextCache = cacheKey ? new Map<string, { hash: string, facts: [spec: string, sym: string][] }>() : null
    let cacheDirty = false

    const addSym = (id: string, tf: string) => {
        let s = bySymId.get(id)
        if (!s) {
            s = new Set()
            bySymId.set(id, s)
        }
        s.add(tf)
    }
    const addStar = (f: string, tf: string) => {
        let s = starByFile.get(f)
        if (!s) {
            s = new Set()
            starByFile.set(f, s)
        }
        s.add(tf)
    }

    const extractRaw = extractTestImportPairs

    for (const tf of testFiles) {
        let text: string
        try {
            text = fs.readFileSync(path.join(root, tf), 'utf8')
        }
        catch {
            continue
        }
        let pairs: [string, string][]
        if (diskCache && nextCache) {
            const hash = hashContent(text)
            const hit = diskCache.get(tf)
            if (hit && hit.hash === hash) {
                pairs = hit.facts
            }
            else {
                pairs = extractRaw(tf, text)
                cacheDirty = true
            }
            nextCache.set(tf, { hash, facts: pairs })
        }
        else {
            pairs = extractRaw(tf, text)
        }
        for (const [spec, sym] of pairs) {
            const target = resolve(tf, spec)
            if (!target) continue
            if (sym === '*') addStar(target, tf)
            else addSym(`${target}::${sym}`, tf)
        }
    }

    if (cacheKey && nextCache && diskCache && (cacheDirty || nextCache.size !== diskCache.size)) {
        saveParseCache(cacheKey, nextCache)
    }

    return { bySymId, starByFile }
}

export interface CallContractResolvedFile {
    file: string
    facts: CallContractFileFacts
    imports: ReadonlyMap<string, { target: string, importedName: string, isNamespace: boolean }>
    hasDynamicImportIn: boolean
    hasNamespaceImportIn: boolean
    hasReexportOut: boolean
}

interface IndexedFnContract {
    file: string
    fn: FnContractFact
    open: boolean
}

interface ResolvedCallRecord {
    file: string
    line: number
    hasSpread: boolean
    args: (string | null)[]
}

function indexContractFunctions(
    files: readonly CallContractResolvedFile[],
    testImported: TestImportedSymbols,
    entrypoints: ReadonlySet<string>,
): { fnById: Map<string, IndexedFnContract>, localFnNamesByFile: Map<string, Set<string>> } {
    const fnById = new Map<string, IndexedFnContract>()
    const localFnNamesByFile = new Map<string, Set<string>>()

    for (const f of files) {
        const names = new Set<string>()
        const fileOpen = f.hasDynamicImportIn
            || f.hasNamespaceImportIn
            || f.facts.hasEval
            || entrypoints.has(f.file)
            || f.file.endsWith('/index.ts')
            || f.file.endsWith('/index.tsx')
            || testImported.starByFile.has(f.file)

        for (const fn of f.facts.functions) {
            names.add(fn.name)
            const id = `${f.file}::${fn.name}`
            const open = fn.abstain
                || (fn.exported && (fileOpen || f.hasReexportOut || testImported.bySymId.has(id)))
            fnById.set(id, { file: f.file, fn, open })
        }
        localFnNamesByFile.set(f.file, names)
    }

    return { fnById, localFnNamesByFile }
}

function resolveContractCallee(
    fromFile: string,
    imports: ReadonlyMap<string, { target: string, importedName: string, isNamespace: boolean }>,
    ident: string,
    localFnNamesByFile: ReadonlyMap<string, ReadonlySet<string>>,
    fnById: ReadonlyMap<string, IndexedFnContract>,
    resolveSymbolTarget: (file: string, symName: string) => { file: string, name: string } | null,
): string | null {
    if (localFnNamesByFile.get(fromFile)?.has(ident)) {
        return `${fromFile}::${ident}`
    }
    const imp = imports.get(ident)
    if (!imp || imp.isNamespace || imp.importedName === 'default') return null
    const canon = resolveSymbolTarget(imp.target, imp.importedName)
    if (canon) {
        const id = `${canon.file}::${canon.name}`
        if (fnById.has(id)) return id
    }
    const direct = `${imp.target}::${imp.importedName}`
    return fnById.has(direct) ? direct : null
}

function collectResolvedCallsAndEscapes(
    files: readonly CallContractResolvedFile[],
    fnById: Map<string, IndexedFnContract>,
    localFnNamesByFile: ReadonlyMap<string, ReadonlySet<string>>,
    resolveSymbolTarget: (file: string, symName: string) => { file: string, name: string } | null,
): Map<string, ResolvedCallRecord[]> {
    const callsByFn = new Map<string, ResolvedCallRecord[]>()
    for (const f of files) {
        for (const esc of f.facts.valueEscapes) {
            const id = resolveContractCallee(f.file, f.imports, esc, localFnNamesByFile, fnById, resolveSymbolTarget)
            const entry = id ? fnById.get(id) : undefined
            if (entry) entry.open = true
        }
        for (const call of f.facts.calls) {
            const id = resolveContractCallee(f.file, f.imports, call.calleeName, localFnNamesByFile, fnById, resolveSymbolTarget)
            if (!id) continue
            let list = callsByFn.get(id)
            if (!list) {
                list = []
                callsByFn.set(id, list)
            }
            list.push({ file: f.file, line: call.line, hasSpread: call.hasSpread, args: call.args })
        }
    }
    return callsByFn
}

function findUniformConstantArg(calls: readonly ResolvedCallRecord[], paramIndex: number): string | null {
    let allOmitted = true
    let commonLit: string | undefined

    for (const c of calls) {
        if (paramIndex >= c.args.length) {
            if (commonLit !== undefined && commonLit !== '<omitted>') return null
            commonLit = '<omitted>'
            continue
        }
        allOmitted = false
        const v = c.args[paramIndex]
        if (v === null) return null
        if (commonLit === undefined) commonLit = v
        else if (commonLit !== v) return null
    }

    if (commonLit === undefined) return null
    return allOmitted ? '<always omitted>' : commonLit
}

export function detectConstantParameters(
    files: readonly CallContractResolvedFile[],
    resolveSymbolTarget: (file: string, symName: string) => { file: string, name: string } | null,
    testImported: TestImportedSymbols,
    entrypoints: ReadonlySet<string> = EMPTY_ENTRYPOINTS,
): ConstantParameterFinding[] {
    const { fnById, localFnNamesByFile } = indexContractFunctions(files, testImported, entrypoints)
    const callsByFn = collectResolvedCallsAndEscapes(files, fnById, localFnNamesByFile, resolveSymbolTarget)

    const findings: ConstantParameterFinding[] = []
    for (const [id, { file, fn, open }] of fnById) {
        if (open) continue
        const calls = callsByFn.get(id)
        if (!calls || calls.length < MIN_CONST_PARAM_CALLS) continue
        if (calls.some(c => c.hasSpread)) continue

        for (let i = 0; i < fn.params.length; i++) {
            const param = fn.params[i]
            if (param.isRest || param.name.startsWith('_')) continue

            const constantValue = findUniformConstantArg(calls, i)
            if (constantValue === null) continue

            const sampleCallers = [...new Set(calls.map(c => `${c.file}:${c.line}`))].sort().slice(0, 4)
            findings.push({
                file,
                fnName: fn.name,
                line: fn.line,
                paramName: param.name,
                paramIndex: i,
                constantValue,
                callCount: calls.length,
                sampleCallers,
            })
        }
    }

    return findings.sort((a, b) =>
        b.callCount - a.callCount
        || a.file.localeCompare(b.file)
        || a.line - b.line
        || a.paramIndex - b.paramIndex,
    )
}

export function detectTestOnlyExports(
    graph: FunctionStateGraph,
    testImported: TestImportedSymbols,
    entrypoints: ReadonlySet<string> = EMPTY_ENTRYPOINTS,
): TestOnlyExportFinding[] {
    if (testImported.bySymId.size === 0) return []

    // Build set of symbols imported/re-exported by any production file
    const prodUsedSyms = new Set<string>()
    const prodStarFiles = new Set<string>()
    const prodDynamicTargets = new Set<string>()
    const prodReexportedTargets = new Set<string>()

    for (const [callerFile, byTarget] of graph.fileImportSymbols) {
        for (const [targetFile, syms] of byTarget) {
            if (callerFile === targetFile) continue
            for (const s of syms) {
                if (s === '*') prodStarFiles.add(targetFile)
                else prodUsedSyms.add(`${targetFile}::${s}`)
            }
        }
    }
    for (const e of graph.fileEdges) {
        if (e.external) continue
        if (e.kind === 'dynamic') prodDynamicTargets.add(e.to)
        if (e.kind === 'reexport') prodReexportedTargets.add(e.to)
    }

    const findings: TestOnlyExportFinding[] = []
    for (const [symId, testFiles] of testImported.bySymId) {
        if (testFiles.size === 0) continue
        const sym = graph.symbols.get(symId)
        if (!sym || !sym.exported || sym.name === 'default') continue
        if (entrypoints.has(sym.file)) continue
        if (prodStarFiles.has(sym.file) || prodDynamicTargets.has(sym.file) || prodReexportedTargets.has(sym.file)) continue
        if (prodUsedSyms.has(symId)) continue

        // Also check symbol graph incoming callers from other production files
        let usedInOtherProd = false
        for (const callerId of graph.symIn.get(symId) ?? []) {
            if (!callerId.startsWith(`${sym.file}::`)) {
                usedInOtherProd = true
                break
            }
        }
        if (usedInOtherProd) continue

        findings.push({
            file: sym.file,
            symbol: sym.name,
            kind: sym.kind,
            line: sym.line,
            testFiles: [...testFiles].sort(),
        })
    }

    return findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
}
