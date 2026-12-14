// Unified SemanticFacts Kernel (Pass 1 of Archray v1.0).
//
// Inspired by POI's single compilation topology (`Source -> AST -> SemanticFacts -> readonly projections`):
// parses every source file once via `getParsedSourceFile` (`astPool`) and extracts shared
// cross-analyzer semantic facts in a single pass:
//   1. Per-file imports & declarations
//   2. α-normalized structural expression fingerprinter (`shapeExpression`, POI `compiler/check.ts`)
//   3. R8 closed-world escape & taint tracking (`as any`, spread, dynamic key, reflection, globalThis, exported mutable)
//   4. Unified function CFG & cleanup guard summary (`try/finally`, abort signals, generation guards, await points)
//   5. Architectural Scar inventory (`as-any`, `ts-suppress`, `lint-suppress`, `archray-ignore`, `empty-catch`)
//      plus `unused-archray-ignore` self-reflective verification (POI `entropy-cli.ts`).
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'
import {
    extractFileImports,
    hasExportModifier,
    lineOf,
    lineOfPos,
    rootIdentName,
    unwrapExpr,
} from './astUtils'

// ---------------------------------------------------------------------------
// Exported Types
// ---------------------------------------------------------------------------

export interface ImportBinding {
    localName: string
    source: string
    imported: string // 'default' | '*' | named
    isTypeOnly: boolean
    line: number
}

export interface FileSymbolFact {
    name: string
    kind: 'function' | 'class' | 'variable' | 'const' | 'let'
    line: number
    exported: boolean
    mutable: boolean
}

export type EscapeReason =
    | 'as-any'
    | 'spread'
    | 'dynamic-key'
    | 'object-reflection'
    | 'global-escape'
    | 'exported-mutable'
    | 'unknown-arg-escape'
    | 'typed-any-flow'

export interface EscapeSite {
    file: string
    line: number
    symbol: string
    reason: EscapeReason
    detail: string
}

export interface FunctionCfgSummary {
    file: string
    name: string
    line: number
    isAsync: boolean
    awaitCount: number
    hasTryFinally: boolean
    finallyResetNames: string[]
    hasAbortSignal: boolean
    hasGenerationGuard: boolean
}

export type ScarKind =
    | 'as-any'
    | 'ts-suppress'
    | 'lint-suppress'
    | 'archray-ignore'
    | 'empty-catch'

export interface ScarSite {
    kind: ScarKind
    file: string
    line: number
    snippet: string
    targetRule?: string
}

export interface UnusedIgnoreSite {
    file: string
    line: number
    snippet: string
    targetRule?: string
}

export interface ScarSummary {
    total: number
    byKind: Record<ScarKind, number>
    unusedIgnores: number
}

export interface ScarReport {
    summary: ScarSummary
    items: ScarSite[]
    unusedIgnores: UnusedIgnoreSite[]
    perFile: Record<string, number>
}

export interface FileSemanticFacts {
    file: string
    imports: Map<string, ImportBinding>
    symbols: FileSymbolFact[]
    escapes: EscapeSite[]
    escapedSymbols: Set<string>
    functions: FunctionCfgSummary[]
    scars: ScarSite[]
}

export interface SemanticFacts {
    files: Map<string, FileSemanticFacts>
    escapes: EscapeSite[]
    escapedByFile: Map<string, Set<string>>
    scars: ScarReport
    typedEnriched: boolean
}

export interface ShapeResult {
    shape: string
    hash: string
    astWeight: number
    freeIdents: string[]
}

// ---------------------------------------------------------------------------
// Constants & Empty Defaults
// ---------------------------------------------------------------------------

export function emptyScarCounts(): Record<ScarKind, number> {
    return {
        'as-any': 0,
        'ts-suppress': 0,
        'lint-suppress': 0,
        'archray-ignore': 0,
        'empty-catch': 0,
    }
}

export const EMPTY_SCAR_REPORT: ScarReport = {
    summary: {
        total: 0,
        byKind: emptyScarCounts(),
        unusedIgnores: 0,
    },
    items: [],
    unusedIgnores: [],
    perFile: {},
}

export const EMPTY_SEMANTIC_FACTS: SemanticFacts = {
    files: new Map(),
    escapes: [],
    escapedByFile: new Map(),
    scars: EMPTY_SCAR_REPORT,
    typedEnriched: false,
}

// ---------------------------------------------------------------------------
// FNV-1a 32-bit Deterministic Hash
// ---------------------------------------------------------------------------

export function fnv1a(input: string): string {
    let h = 0x811C9DC5
    for (let i = 0; i < input.length; i++) {
        h ^= input.charCodeAt(i)
        h = Math.imul(h, 0x01000193)
    }
    return (h >>> 0).toString(16).padStart(8, '0')
}

// ---------------------------------------------------------------------------
// α-Normalized Structural Expression Fingerprinter (POI `compiler/check.ts`)
// ---------------------------------------------------------------------------

function collectBindingNames(name: ts.BindingName, out: string[]): void {
    if (ts.isIdentifier(name)) {
        out.push(name.text)
        return
    }
    if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
        for (const el of name.elements) {
            if (ts.isBindingElement(el)) collectBindingNames(el.name, out)
        }
    }
}

interface ShapeContext {
    nextBound: number
    astWeight: number
    freeSet: Set<string>
    file?: string
    imports?: ReadonlyMap<string, ImportBinding>
    visit: (n: ts.Node, scope: Map<string, string>) => string
}

const LEAF_KEYWORD_SHAPES: Partial<Record<ts.SyntaxKind, string>> = {
    [ts.SyntaxKind.TrueKeyword]: 'true',
    [ts.SyntaxKind.FalseKeyword]: 'false',
    [ts.SyntaxKind.NullKeyword]: 'null',
    [ts.SyntaxKind.ThisKeyword]: 'this',
    [ts.SyntaxKind.SuperKeyword]: 'super',
}

function unwrapTransparentNode(n: ts.Node): ts.Node {
    if (
        ts.isParenthesizedExpression(n)
        || ts.isAsExpression(n)
        || ts.isSatisfiesExpression(n)
        || ts.isTypeAssertionExpression(n)
        || ts.isNonNullExpression(n)
    ) {
        return unwrapExpr(n)
    }
    return n
}

function extendShapeScope(
    ctx: ShapeContext,
    scope: Map<string, string>,
    names: readonly string[],
): Map<string, string> {
    if (names.length === 0) return scope
    const next = new Map(scope)
    for (const n of names) {
        if (n) next.set(n, `$${ctx.nextBound++}`)
    }
    return next
}

function formatShapeIdent(
    ctx: ShapeContext,
    name: string,
    scope: Map<string, string>,
): string {
    const bound = scope.get(name)
    if (bound !== undefined) return bound
    const imp = ctx.imports?.get(name)
    if (imp) {
        const tag = `#imp:${imp.source}:${imp.imported}`
        ctx.freeSet.add(tag)
        return tag
    }
    const tag = ctx.file ? `#${name}@${ctx.file}` : `#${name}`
    ctx.freeSet.add(name)
    return tag
}

function shapeLeafNode(
    ctx: ShapeContext,
    n: ts.Node,
    scope: Map<string, string>,
): string | null {
    if (ts.isIdentifier(n)) return formatShapeIdent(ctx, n.text, scope)
    if (ts.isNumericLiteral(n)) return `num(${n.text})`
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) return `str(${JSON.stringify(n.text)})`
    if (ts.isBigIntLiteral(n)) return `big(${n.text})`
    if (ts.isRegularExpressionLiteral(n)) return `re(${n.text})`
    return LEAF_KEYWORD_SHAPES[n.kind] ?? null
}

function shapeCallOrAccess(
    ctx: ShapeContext,
    n: ts.Node,
    scope: Map<string, string>,
): string | null {
    if (ts.isTemplateExpression(n)) {
        const parts = [JSON.stringify(n.head.text)]
        for (const span of n.templateSpans) {
            parts.push(ctx.visit(span.expression, scope))
            parts.push(JSON.stringify(span.literal.text))
        }
        return `tpl(${parts.join(',')})`
    }
    if (ts.isPropertyAccessExpression(n)) {
        const opt = n.questionDotToken ? '?.' : '.'
        return `prop(${ctx.visit(n.expression, scope)}${opt}${n.name.text})`
    }
    if (ts.isElementAccessExpression(n)) {
        const opt = n.questionDotToken ? '?.' : ''
        return `idx(${ctx.visit(n.expression, scope)}${opt}[${ctx.visit(n.argumentExpression, scope)}])`
    }
    if (ts.isCallExpression(n)) {
        const opt = n.questionDotToken ? '?.' : ''
        const args = n.arguments.map(a => ctx.visit(a, scope)).join(',')
        return `call${opt}(${ctx.visit(n.expression, scope)};${args})`
    }
    if (ts.isNewExpression(n)) {
        const args = (n.arguments ?? []).map(a => ctx.visit(a, scope)).join(',')
        return `new(${ctx.visit(n.expression, scope)};${args})`
    }
    return null
}

function shapeOperatorOrArray(
    ctx: ShapeContext,
    n: ts.Node,
    scope: Map<string, string>,
): string | null {
    if (ts.isBinaryExpression(n)) {
        return `bin(${n.operatorToken.kind}:${ctx.visit(n.left, scope)},${ctx.visit(n.right, scope)})`
    }
    if (ts.isPrefixUnaryExpression(n)) return `pre(${n.operator}:${ctx.visit(n.operand, scope)})`
    if (ts.isPostfixUnaryExpression(n)) return `post(${n.operator}:${ctx.visit(n.operand, scope)})`
    if (ts.isConditionalExpression(n)) {
        return `cond(${ctx.visit(n.condition, scope)}?${ctx.visit(n.whenTrue, scope)}:${ctx.visit(n.whenFalse, scope)})`
    }
    if (ts.isAwaitExpression(n)) return `await(${ctx.visit(n.expression, scope)})`
    if (ts.isSpreadElement(n) || ts.isSpreadAssignment(n)) return `...${ctx.visit(n.expression, scope)}`
    if (ts.isTypeOfExpression(n)) return `typeof(${ctx.visit(n.expression, scope)})`
    if (ts.isVoidExpression(n)) return `void(${ctx.visit(n.expression, scope)})`
    if (ts.isArrayLiteralExpression(n)) {
        return `arr[${n.elements.map(e => ctx.visit(e, scope)).join(',')}]`
    }
    return null
}

function shapePropertyName(
    ctx: ShapeContext,
    name: ts.PropertyName,
    scope: Map<string, string>,
): string {
    if (ts.isComputedPropertyName(name)) return `[${ctx.visit(name.expression, scope)}]`
    if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) return name.text
    return name.getText()
}

function shapeObjectProperty(
    ctx: ShapeContext,
    p: ts.ObjectLiteralElementLike,
    scope: Map<string, string>,
): string {
    if (ts.isPropertyAssignment(p)) {
        return `${shapePropertyName(ctx, p.name, scope)}:${ctx.visit(p.initializer, scope)}`
    }
    if (ts.isShorthandPropertyAssignment(p)) {
        return `${p.name.text}:${formatShapeIdent(ctx, p.name.text, scope)}`
    }
    if (ts.isSpreadAssignment(p)) return `...${ctx.visit(p.expression, scope)}`
    if (ts.isMethodDeclaration(p)) {
        const pNames: string[] = []
        for (const param of p.parameters) collectBindingNames(param.name, pNames)
        const inner = extendShapeScope(ctx, scope, pNames)
        const body = p.body ? ctx.visit(p.body, inner) : ''
        return `m:${p.name.getText()}(${pNames.map(nm => inner.get(nm)).join(',')})=>${body}`
    }
    return `p(${p.kind})`
}

function shapeFunctionNode(
    ctx: ShapeContext,
    n: ts.ArrowFunction | ts.FunctionExpression,
    scope: Map<string, string>,
): string {
    const pNames: string[] = []
    for (const param of n.parameters) collectBindingNames(param.name, pNames)
    const inner = extendShapeScope(ctx, scope, pNames)
    const pSig = pNames.map(nm => inner.get(nm)).join(',')
    return `fn(${pSig})=>${ctx.visit(n.body, inner)}`
}

function shapeBlockNode(
    ctx: ShapeContext,
    n: ts.Block,
    scope: Map<string, string>,
): string {
    // Single `return expr;` unwraps identically to concise arrow body `=> expr`
    if (n.statements.length === 1 && ts.isReturnStatement(n.statements[0]) && n.statements[0].expression) {
        return ctx.visit(n.statements[0].expression, scope)
    }
    let cur = scope
    const parts: string[] = []
    for (const st of n.statements) {
        if (ts.isVariableStatement(st)) {
            const declParts: string[] = []
            for (const d of st.declarationList.declarations) {
                const init = d.initializer ? ctx.visit(d.initializer, cur) : 'undef'
                const names: string[] = []
                collectBindingNames(d.name, names)
                cur = extendShapeScope(ctx, cur, names)
                declParts.push(`${names.map(nm => cur.get(nm)).join(',')}=${init}`)
            }
            parts.push(`var(${declParts.join(';')})`)
        }
        else {
            parts.push(ctx.visit(st, cur))
        }
    }
    return `{${parts.join(';')}}`
}

function shapeLoopStatement(
    ctx: ShapeContext,
    n: ts.Node,
    scope: Map<string, string>,
): string | null {
    if (ts.isForOfStatement(n) || ts.isForInStatement(n)) {
        const names: string[] = []
        if (ts.isVariableDeclarationList(n.initializer)) {
            for (const d of n.initializer.declarations) collectBindingNames(d.name, names)
        }
        const inner = extendShapeScope(ctx, scope, names)
        return `for(${ctx.visit(n.expression, scope)};${ctx.visit(n.statement, inner)})`
    }
    if (ts.isForStatement(n)) {
        let cur = scope
        let initStr = ''
        if (n.initializer && ts.isVariableDeclarationList(n.initializer)) {
            const names: string[] = []
            for (const d of n.initializer.declarations) collectBindingNames(d.name, names)
            cur = extendShapeScope(ctx, cur, names)
            initStr = n.initializer.declarations.map(d => (d.initializer ? ctx.visit(d.initializer, cur) : '')).join(',')
        }
        const cond = n.condition ? ctx.visit(n.condition, cur) : ''
        const inc = n.incrementor ? ctx.visit(n.incrementor, cur) : ''
        return `for3(${initStr};${cond};${inc};${ctx.visit(n.statement, cur)})`
    }
    return null
}

function shapeStatementNode(
    ctx: ShapeContext,
    n: ts.Node,
    scope: Map<string, string>,
): string | null {
    if (ts.isReturnStatement(n)) {
        return n.expression ? `ret(${ctx.visit(n.expression, scope)})` : 'ret()'
    }
    if (ts.isExpressionStatement(n)) return ctx.visit(n.expression, scope)
    if (ts.isIfStatement(n)) {
        const th = ctx.visit(n.thenStatement, scope)
        const el = n.elseStatement ? `:${ctx.visit(n.elseStatement, scope)}` : ''
        return `if(${ctx.visit(n.expression, scope)}?${th}${el})`
    }
    const loopShape = shapeLoopStatement(ctx, n, scope)
    if (loopShape !== null) return loopShape
    if (ts.isSwitchStatement(n)) {
        const clauses = n.caseBlock.clauses.map((c) => {
            const head = ts.isCaseClause(c) ? `case(${ctx.visit(c.expression, scope)})` : 'default'
            const body = c.statements.map(s => ctx.visit(s, scope)).join(';')
            return `${head}:${body}`
        }).join('|')
        return `sw(${ctx.visit(n.expression, scope)};${clauses})`
    }
    return null
}

function shapeCompoundNode(
    ctx: ShapeContext,
    n: ts.Node,
    scope: Map<string, string>,
): string | null {
    if (ts.isObjectLiteralExpression(n)) {
        const props = n.properties.map(p => shapeObjectProperty(ctx, p, scope))
        return `obj{${props.join(',')}}`
    }
    if (ts.isArrowFunction(n) || ts.isFunctionExpression(n)) {
        return shapeFunctionNode(ctx, n, scope)
    }
    if (ts.isBlock(n)) return shapeBlockNode(ctx, n, scope)
    return shapeStatementNode(ctx, n, scope)
}

function shapeNode(
    ctx: ShapeContext,
    raw: ts.Node,
    scope: Map<string, string>,
): string {
    const n = unwrapTransparentNode(raw)
    ctx.astWeight++

    const leaf = shapeLeafNode(ctx, n, scope)
    if (leaf !== null) return leaf

    const callOrAccess = shapeCallOrAccess(ctx, n, scope)
    if (callOrAccess !== null) return callOrAccess

    const opOrArr = shapeOperatorOrArray(ctx, n, scope)
    if (opOrArr !== null) return opOrArr

    const compound = shapeCompoundNode(ctx, n, scope)
    if (compound !== null) return compound

    // Generic fallback for remaining syntax kinds
    const children: string[] = []
    ts.forEachChild(n, (child) => {
        if (ts.isTypeNode(child)) return
        children.push(shapeNode(ctx, child, scope))
    })
    return `k${n.kind}(${children.join(',')})`
}

/**
 * Produces a deterministic, type-erased, α-renamed structural shape for any TS AST node.
 *
 * - Strips parentheses, `as` assertions, `satisfies`, non-null `!`, and type annotations.
 * - Maps bound local identifiers (params, arrow params, local `const`/`let`, loop vars)
 *   to canonical `$0`, `$1`, ... slots so alpha-equivalent expressions produce identical shapes.
 * - Resolves free identifiers to `#name` (or `#import:<spec>:<imported>` when imported) so
 *   cross-file formulas using the same imported helper match identically.
 */
export function shapeExpression(
    node: ts.Node,
    outerScope?: ReadonlyMap<string, string>,
    file?: string,
    imports?: ReadonlyMap<string, ImportBinding>,
): ShapeResult {
    const ctx: ShapeContext = {
        nextBound: outerScope ? outerScope.size : 0,
        astWeight: 0,
        freeSet: new Set<string>(),
        file,
        imports,
        visit: (n, scope) => shapeNode(ctx, n, scope),
    }
    const baseScope = outerScope ? new Map(outerScope) : new Map<string, string>()
    const shape = shapeNode(ctx, node, baseScope)
    return {
        shape,
        hash: fnv1a(shape),
        astWeight: ctx.astWeight,
        freeIdents: [...ctx.freeSet].sort(),
    }
}

// ---------------------------------------------------------------------------
// Helpers for Pass 1 Extraction
// ---------------------------------------------------------------------------

function isObjectReflectionCall(node: ts.CallExpression): string | null {
    if (!ts.isPropertyAccessExpression(node.expression)) return null
    if (!ts.isIdentifier(node.expression.expression)) return null
    const obj = node.expression.expression.text
    const prop = node.expression.name.text
    if (obj === 'Object' && (prop === 'assign' || prop === 'entries' || prop === 'keys' || prop === 'values' || prop === 'defineProperty')) {
        return `Object.${prop}`
    }
    if (obj === 'Reflect') return `Reflect.${prop}`
    return null
}

const ABORT_RE = /\b(AbortController|AbortSignal|signal\.aborted|controller\.abort|isAborted|cancelled|canceled|disposed|unmounted|mountedRef)\b/
const GEN_GUARD_RE = /\b(gen|generation|seq|seqId|version|token|requestId|reqId|epoch|runId|ticket)\b/i

function extractFunctionCfg(
    sf: ts.SourceFile,
    file: string,
    name: string,
    line: number,
    fnNode: ts.FunctionLikeDeclarationBase,
): FunctionCfgSummary {
    const isAsync = Boolean(
        ts.canHaveModifiers(fnNode)
        && ts.getModifiers(fnNode)?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword),
    )
    let awaitCount = 0
    let hasTryFinally = false
    const finallyResets = new Set<string>()
    let hasAbortSignal = false
    let hasGenerationGuard = false

    const body = fnNode.body
    if (body) {
        const walkBody = (n: ts.Node): void => {
            if (n !== body && (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n))) {
                return // don't cross nested function boundaries for await / try-finally
            }
            if (ts.isAwaitExpression(n)) awaitCount++
            if (ts.isTryStatement(n) && n.finallyBlock) {
                hasTryFinally = true
                const collectFinally = (fn: ts.Node): void => {
                    if (ts.isBinaryExpression(fn) && fn.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                        const target = rootIdentName(fn.left)
                        if (target) finallyResets.add(target)
                    }
                    else if (ts.isCallExpression(fn)) {
                        if (ts.isPropertyAccessExpression(fn.expression)) {
                            const base = rootIdentName(fn.expression.expression)
                            if (base) finallyResets.add(`${base}.${fn.expression.name.text}`)
                        }
                        else if (ts.isIdentifier(fn.expression)) {
                            finallyResets.add(fn.expression.text)
                        }
                    }
                    ts.forEachChild(fn, collectFinally)
                }
                collectFinally(n.finallyBlock)
            }
            if (ts.isIdentifier(n)) {
                if (ABORT_RE.test(n.text)) hasAbortSignal = true
                if (GEN_GUARD_RE.test(n.text)) hasGenerationGuard = true
            }
            ts.forEachChild(n, walkBody)
        }
        walkBody(body)
    }

    return {
        file,
        name,
        line,
        isAsync,
        awaitCount,
        hasTryFinally,
        finallyResetNames: [...finallyResets].sort(),
        hasAbortSignal,
        hasGenerationGuard,
    }
}

const TS_SUPPRESS_RE = /^@(?:ts-ignore|ts-expect-error|ts-nocheck)\b/
const LINT_SUPPRESS_RE = /^(?:eslint-disable(?:-next-line|-line)?|biome-ignore)\b/
const ARCHRAY_IGNORE_RE = /^@?archray-ignore(?:\s*[:(\s]\s*([a-zA-Z0-9_.-]+))?\b/

function pushCommentLineScars(file: string, lineNo: number, commentText: string, scars: ScarSite[]): void {
    if (TS_SUPPRESS_RE.test(commentText)) {
        scars.push({
            kind: 'ts-suppress',
            file,
            line: lineNo,
            snippet: commentText.slice(0, 80),
        })
    }
    if (LINT_SUPPRESS_RE.test(commentText)) {
        scars.push({
            kind: 'lint-suppress',
            file,
            line: lineNo,
            snippet: commentText.slice(0, 80),
        })
    }
    const archMatch = commentText.match(ARCHRAY_IGNORE_RE)
    if (archMatch) {
        scars.push({
            kind: 'archray-ignore',
            file,
            line: lineNo,
            snippet: commentText.slice(0, 80),
            ...(archMatch[1] ? { targetRule: archMatch[1] } : {}),
        })
    }
}

function collectCommentTokenScars(
    file: string,
    baseLine: number,
    raw: string,
    isSingleLine: boolean,
    scars: ScarSite[],
): void {
    const endTrim = !isSingleLine && raw.endsWith('*/') ? -2 : undefined
    const body = isSingleLine ? raw.slice(2) : raw.slice(2, endTrim)
    const commentLines = body.split('\n')
    for (let offset = 0; offset < commentLines.length; offset++) {
        const commentText = commentLines[offset].trim().replace(/^\*+\s*/, '').trim()
        if (!commentText) continue
        pushCommentLineScars(file, baseLine + offset, commentText, scars)
    }
}

function extractCommentScars(file: string, sf: ts.SourceFile, content: string): ScarSite[] {
    const scars: ScarSite[] = []
    const scanner = ts.createScanner(
        ts.ScriptTarget.Latest,
        /* skipTrivia */ false,
        sf.languageVariant,
        content,
    )
    let token = scanner.scan()
    while (token !== ts.SyntaxKind.EndOfFileToken) {
        if (token === ts.SyntaxKind.SingleLineCommentTrivia || token === ts.SyntaxKind.MultiLineCommentTrivia) {
            const raw = scanner.getTokenText()
            const baseLine = lineOfPos(sf, scanner.getTokenPos())
            collectCommentTokenScars(file, baseLine, raw, token === ts.SyntaxKind.SingleLineCommentTrivia, scars)
        }
        token = scanner.scan()
    }
    return scars
}

// ---------------------------------------------------------------------------
// Single-Pass SemanticFacts Builder
// ---------------------------------------------------------------------------

type EscapeRecorder = (symbol: string, reason: EscapeReason, line: number, detail: string) => void

function variableDeclKind(flags: ts.NodeFlags): FileSymbolFact['kind'] {
    if (flags & ts.NodeFlags.Const) return 'const'
    if (flags & ts.NodeFlags.Let) return 'let'
    return 'variable'
}

function collectVariableStatementSymbols(
    st: ts.VariableStatement,
    sf: ts.SourceFile,
    symbols: FileSymbolFact[],
    recordEscape: EscapeRecorder,
): void {
    const exported = hasExportModifier(st)
    const isConst = Boolean(st.declarationList.flags & ts.NodeFlags.Const)
    const kind = variableDeclKind(st.declarationList.flags)
    for (const d of st.declarationList.declarations) {
        if (!ts.isIdentifier(d.name)) continue
        const line = lineOf(sf, d)
        symbols.push({
            name: d.name.text,
            kind,
            line,
            exported,
            mutable: !isConst,
        })
        if (exported && !isConst) {
            recordEscape(
                d.name.text,
                'exported-mutable',
                line,
                `Exported mutable binding '${d.name.text}' escapes module closed-world visibility.`,
            )
        }
    }
}

function collectTopLevelDeclarations(
    sf: ts.SourceFile,
    recordEscape: EscapeRecorder,
): FileSymbolFact[] {
    const symbols: FileSymbolFact[] = []
    for (const st of sf.statements) {
        if (ts.isFunctionDeclaration(st) && st.name) {
            symbols.push({
                name: st.name.text,
                kind: 'function',
                line: lineOf(sf, st),
                exported: hasExportModifier(st),
                mutable: false,
            })
        }
        else if (ts.isClassDeclaration(st) && st.name) {
            symbols.push({
                name: st.name.text,
                kind: 'class',
                line: lineOf(sf, st),
                exported: hasExportModifier(st),
                mutable: false,
            })
        }
        else if (ts.isVariableStatement(st)) {
            collectVariableStatementSymbols(st, sf, symbols, recordEscape)
        }
    }
    return symbols
}

function recordTypeAssertionEscapeAndScar(
    node: ts.AsExpression | ts.TypeAssertion,
    sf: ts.SourceFile,
    file: string,
    scars: ScarSite[],
    recordEscape: EscapeRecorder,
): void {
    if (node.type.kind === ts.SyntaxKind.AnyKeyword) {
        const line = lineOf(sf, node)
        scars.push({
            kind: 'as-any',
            file,
            line,
            snippet: node.getText(sf).slice(0, 60),
        })
        const target = rootIdentName(node.expression)
        if (target) {
            recordEscape(target, 'as-any', line, `'${target}' cast via 'as any' escapes static tracking.`)
        }
        return
    }
    if (node.type.kind === ts.SyntaxKind.UnknownKeyword) {
        const target = rootIdentName(node.expression)
        if (target) {
            recordEscape(target, 'as-any', lineOf(sf, node), `'${target}' cast via 'as unknown' escapes static tracking.`)
        }
    }
}

function recordReflectionEscapes(
    node: ts.CallExpression,
    sf: ts.SourceFile,
    recordEscape: EscapeRecorder,
): void {
    const refOp = isObjectReflectionCall(node)
    if (!refOp) return
    const line = lineOf(sf, node)
    for (const arg of node.arguments) {
        const target = rootIdentName(arg)
        if (target) {
            recordEscape(
                target,
                'object-reflection',
                line,
                `'${target}' passed to ${refOp}() escapes closed-world property tracking.`,
            )
        }
    }
}

function recordGlobalAttachEscape(
    node: ts.BinaryExpression,
    sf: ts.SourceFile,
    recordEscape: EscapeRecorder,
): void {
    if (node.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return
    if (!ts.isPropertyAccessExpression(node.left) || !ts.isIdentifier(node.left.expression)) return
    const host = node.left.expression.text
    if (host !== 'globalThis' && host !== 'window' && host !== 'global') return
    const rhs = rootIdentName(node.right)
    if (rhs) {
        recordEscape(
            rhs,
            'global-escape',
            lineOf(sf, node),
            `'${rhs}' attached to ${host}.${node.left.name.text}.`,
        )
    }
}

function recordEscapeFromNode(
    node: ts.Node,
    sf: ts.SourceFile,
    file: string,
    isDts: boolean,
    scars: ScarSite[],
    recordEscape: EscapeRecorder,
): void {
    // 1. `as any` / `<any>` escapes & scars
    if (!isDts && (ts.isAsExpression(node) || ts.isTypeAssertionExpression(node))) {
        recordTypeAssertionEscapeAndScar(node, sf, file, scars, recordEscape)
    }

    // 2. Object spread escape: `{ ...store }`
    if (ts.isSpreadAssignment(node)) {
        const target = rootIdentName(node.expression)
        if (target) {
            recordEscape(
                target,
                'spread',
                lineOf(sf, node),
                `Object spread '...${target}' leaks dynamic property reads/copies.`,
            )
        }
    }

    // 3. Dynamic bracket indexing: `store[dynamicKey]` (non-literal key)
    if (ts.isElementAccessExpression(node)) {
        const arg = node.argumentExpression
        const isStaticKey = ts.isStringLiteral(arg) || ts.isNumericLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)
        if (!isStaticKey) {
            const target = rootIdentName(node.expression)
            if (target) {
                recordEscape(
                    target,
                    'dynamic-key',
                    lineOf(sf, node),
                    `Dynamic index access '${target}[...]' prevents closed-world field tracking.`,
                )
            }
        }
    }

    // 4. `Object.assign/entries/keys/values` / `Reflect.*` escape
    if (ts.isCallExpression(node)) {
        recordReflectionEscapes(node, sf, recordEscape)
    }

    // 5. `globalThis.x = sym` / `window.x = sym`
    if (ts.isBinaryExpression(node)) {
        recordGlobalAttachEscape(node, sf, recordEscape)
    }
}

function recordEmptyCatchAndFunctionCfg(
    node: ts.Node,
    sf: ts.SourceFile,
    file: string,
    className: string | undefined,
    scars: ScarSite[],
    functions: FunctionCfgSummary[],
): void {
    // 6. Empty catch blocks (scar, not hard error)
    if (ts.isCatchClause(node) && node.block.statements.length === 0) {
        // Only flag truly empty catch blocks without explanatory comment inside `{}`
        const rawBlock = node.block.getText(sf)
        if (!rawBlock.includes('//') && !rawBlock.includes('/*')) {
            scars.push({
                kind: 'empty-catch',
                file,
                line: lineOf(sf, node),
                snippet: 'catch {}',
            })
        }
    }

    // 7. Function / Method CFG summary
    if (ts.isFunctionDeclaration(node) && node.name && node.body) {
        functions.push(extractFunctionCfg(sf, file, node.name.text, lineOf(sf, node), node))
    }
    else if (ts.isMethodDeclaration(node) && node.body) {
        const mName = ts.isIdentifier(node.name) ? node.name.text : node.name.getText(sf)
        const fullName = className ? `${className}.${mName}` : mName
        functions.push(extractFunctionCfg(sf, file, fullName, lineOf(sf, node), node))
    }
    else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        if (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer)) {
            functions.push(extractFunctionCfg(sf, file, node.name.text, lineOf(sf, node), node.initializer))
        }
    }
}

function extractFileSemanticFacts(file: string, content: string): FileSemanticFacts {
    const sf = getParsedSourceFile(file, content)
    const imports = extractFileImports(sf)
    const escapes: EscapeSite[] = []
    const escapedSymbols = new Set<string>()
    const functions: FunctionCfgSummary[] = []
    const scars: ScarSite[] = extractCommentScars(file, sf, content)

    const recordEscape: EscapeRecorder = (symbol, reason, line, detail) => {
        if (!symbol) return
        escapedSymbols.add(symbol)
        escapes.push({ file, line, symbol, reason, detail })
    }

    const symbols = collectTopLevelDeclarations(sf, recordEscape)

    // Single AST walk for escapes, CFG summaries, and AST scars (`as any`, empty catch)
    const isDts = file.endsWith('.d.ts')
    const walk = (node: ts.Node, className?: string): void => {
        recordEscapeFromNode(node, sf, file, isDts, scars, recordEscape)
        recordEmptyCatchAndFunctionCfg(node, sf, file, className, scars, functions)
        const nextClass = ts.isClassDeclaration(node) && node.name ? node.name.text : className
        ts.forEachChild(node, child => walk(child, nextClass))
    }
    walk(sf)

    return {
        file,
        imports,
        symbols,
        escapes,
        escapedSymbols,
        functions,
        scars,
    }
}

export function buildSemanticFacts(sources: ReadonlyMap<string, string>): SemanticFacts {
    const filesMap = new Map<string, FileSemanticFacts>()
    const allEscapes: EscapeSite[] = []
    const escapedByFile = new Map<string, Set<string>>()
    const allScars: ScarSite[] = []
    const scarCounts = emptyScarCounts()
    const scarsPerFile: Record<string, number> = {}

    for (const [file, content] of sources) {
        const fileFacts = extractFileSemanticFacts(file, content)
        for (const sc of fileFacts.scars) {
            scarCounts[sc.kind]++
            allScars.push(sc)
        }
        if (fileFacts.scars.length > 0) scarsPerFile[file] = fileFacts.scars.length
        for (const e of fileFacts.escapes) allEscapes.push(e)
        if (fileFacts.escapedSymbols.size > 0) escapedByFile.set(file, fileFacts.escapedSymbols)
        filesMap.set(file, fileFacts)
    }

    const totalScars = allScars.length
    const sortedPerFile = Object.fromEntries(
        Object.keys(scarsPerFile).sort().map(k => [k, scarsPerFile[k]]),
    )

    return {
        files: filesMap,
        escapes: allEscapes,
        escapedByFile,
        scars: {
            summary: {
                total: totalScars,
                byKind: scarCounts,
                unusedIgnores: 0,
            },
            items: allScars.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.kind.localeCompare(b.kind)),
            unusedIgnores: [],
            perFile: sortedPerFile,
        },
        typedEnriched: false,
    }
}

// ---------------------------------------------------------------------------
// Unused `@archray-ignore` Reconciliation & Scar Ratchet (POI `entropy-cli`)
// ---------------------------------------------------------------------------

/**
 * Cross-checks every `@archray-ignore` comment against actual findings on the same
 * or immediately following line. Any ignore directive with no nearby finding is flagged
 * as an `unusedIgnore` (mirroring POI's self-reflective `unused-expect-error`).
 */
export function reconcileUnusedIgnores(
    scars: ScarReport,
    findings: ReadonlyArray<{ file: string, line: number, rule?: string }>,
): ScarReport {
    const ignoreItems = scars.items.filter(i => i.kind === 'archray-ignore')
    if (ignoreItems.length === 0) return scars

    const findingsByFile = new Map<string, Array<{ line: number, rule?: string }>>()
    for (const f of findings) {
        let list = findingsByFile.get(f.file)
        if (!list) {
            list = []
            findingsByFile.set(f.file, list)
        }
        list.push({ line: f.line, rule: f.rule })
    }

    const unusedIgnores: UnusedIgnoreSite[] = []
    for (const ig of ignoreItems) {
        const fileFindings = findingsByFile.get(ig.file) ?? []
        const matched = fileFindings.some((f) => {
            const lineClose = f.line >= ig.line && f.line <= ig.line + 2
            if (!lineClose) return false
            if (ig.targetRule && f.rule && f.rule !== ig.targetRule) return false
            return true
        })
        if (!matched) {
            unusedIgnores.push({
                file: ig.file,
                line: ig.line,
                snippet: ig.snippet,
                ...(ig.targetRule ? { targetRule: ig.targetRule } : {}),
            })
        }
    }

    return {
        ...scars,
        summary: {
            ...scars.summary,
            unusedIgnores: unusedIgnores.length,
        },
        unusedIgnores,
    }
}

export function compareScars(
    baseline: ScarSummary | undefined,
    current: ScarSummary,
): { regressions: string[], improvements: string[] } {
    const regressions: string[] = []
    const improvements: string[] = []
    if (!baseline) return { regressions, improvements }

    const kinds: ScarKind[] = ['as-any', 'ts-suppress', 'lint-suppress', 'archray-ignore', 'empty-catch']
    for (const k of kinds) {
        const was = baseline.byKind?.[k] ?? 0
        const now = current.byKind[k] ?? 0
        if (now > was) regressions.push(`scars.${k} rose ${was} -> ${now}`)
        else if (now < was) improvements.push(`scars.${k} fell ${was} -> ${now}`)
    }
    if (current.unusedIgnores > (baseline.unusedIgnores ?? 0)) {
        regressions.push(`scars.unusedIgnores rose ${baseline.unusedIgnores ?? 0} -> ${current.unusedIgnores}`)
    }
    else if (current.unusedIgnores < (baseline.unusedIgnores ?? 0)) {
        improvements.push(`scars.unusedIgnores fell ${baseline.unusedIgnores ?? 0} -> ${current.unusedIgnores}`)
    }
    return { regressions, improvements }
}
