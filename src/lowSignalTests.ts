// Low-signal / flaky test detector (`--rule low-signal-tests`, also checked in `--diff`).
//
// Pure AST classifier across test files detecting 6 high-precision low-signal patterns:
//   1. smoke                0 assertions or only weak matchers (toBeDefined, toBeTruthy, not.toThrow, not.toBeNull/Undefined)
//   2. tautology            self-comparing / literal-only assertions (expect(true).toBe(true), expect(x).toBe(x))
//   3. mock-call-mirror     assertions check only mock/spy call matchers (exempts callback doubles handed to SUT)
//   4. real-timer-wait      awaits real timers (sleep, delay, setTimeout, new Promise(setTimeout), waitForTimeout) without fake timers
//   5. wall-clock-perf      asserts elapsed Date.now()/performance.now()/hrtime() ordering without fake timers / setSystemTime
//   6. duplicate-table-case identical rows inside it.each([...]) / test.each([...]) / describe.each([...])
//
// Strict abstain / anti-FP guarantees:
//   - Recognizes same-file assertion helpers, imported node:assert/chai bindings, custom expect*/assert* calls,
//     `@ts-expect-error` type-test comments, and node:test context assertions (`t.assert.*`, `t.is`).
//   - Distinguishes callback doubles (`const onSave = vi.fn(); render(<C onSave={onSave} />)`) from module/internal mocks.
//   - Skips `.skip` / `.todo` / `xit` / `xdescribe` tests.
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import { DEFAULT_TEST_ROOTS } from './config'
import { EXTS, PROD_ROOTS, SKIP_DIRS } from './fileResolve'
import { hashContent, loadParseCache, saveParseCache } from './parseCache'

export type LowSignalTestCategory =
    | 'smoke'
    | 'tautology'
    | 'mock-call-mirror'
    | 'real-timer-wait'
    | 'wall-clock-perf'
    | 'duplicate-table-case'

export interface LowSignalTestFinding {
    file: string
    line: number
    category: LowSignalTestCategory
    testTitle: string
    evidence: string
}

export interface LowSignalTestReport {
    filesScanned: number
    findings: LowSignalTestFinding[]
    byCategory: Record<LowSignalTestCategory, number>
}

export const EMPTY_LOW_SIGNAL_REPORT: LowSignalTestReport = {
    filesScanned: 0,
    findings: [],
    byCategory: {
        smoke: 0,
        tautology: 0,
        'mock-call-mirror': 0,
        'real-timer-wait': 0,
        'wall-clock-perf': 0,
        'duplicate-table-case': 0,
    },
}

const ASSERTION_MODULES = new Set([
    'assert',
    'assert/strict',
    'node:assert',
    'node:assert/strict',
    'chai',
])

const SMOKE_POS_MATCHERS = new Set(['toBeDefined', 'toBeTruthy'])
const SMOKE_NEG_MATCHERS = new Set(['toThrow', 'toThrowError', 'toBeUndefined', 'toBeNull'])

const MOCK_CALL_MATCHERS = new Set([
    'toHaveBeenCalled',
    'toHaveBeenCalledTimes',
    'toHaveBeenCalledWith',
    'toHaveBeenLastCalledWith',
    'toHaveBeenNthCalledWith',
    'toBeCalled',
    'toBeCalledTimes',
    'toBeCalledWith',
    'lastCalledWith',
    'nthCalledWith',
])

const EQUALITY_MATCHERS = new Set(['toBe', 'toEqual', 'toStrictEqual'])
const ORDERING_MATCHERS = new Set([
    'toBeLessThan',
    'toBeLessThanOrEqual',
    'toBeGreaterThan',
    'toBeGreaterThanOrEqual',
])

const TIMER_ADVANCE_NAMES = new Set([
    'advanceTimersByTime',
    'advanceTimersByTimeAsync',
    'advanceTimersToNextTimer',
    'advanceTimersToNextTimerAsync',
    'runAllTimers',
    'runAllTimersAsync',
    'runOnlyPendingTimers',
    'tick',
])

const CONTEXT_NON_ASSERTION = new Set([
    'test', 'skip', 'todo', 'mock', 'diagnostic', 'before', 'after',
    'beforeEach', 'afterEach', 'runOnly', 'plan', 'timeout', 'teardown', 'log', 'signal',
])

function unwrap(expr: ts.Expression): ts.Expression {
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

function collectMemberChain(expr: ts.Expression): string[] | null {
    const parts: string[] = []
    let cur = unwrap(expr)
    while (true) {
        if (ts.isIdentifier(cur)) {
            parts.push(cur.text)
            parts.reverse()
            return parts
        }
        if (ts.isPropertyAccessExpression(cur)) {
            parts.push(cur.name.text)
            cur = unwrap(cur.expression)
            continue
        }
        return null
    }
}

function lastCalleeName(expr: ts.Expression): string | null {
    const cur = unwrap(expr)
    if (ts.isIdentifier(cur)) return cur.text
    if (ts.isPropertyAccessExpression(cur)) return cur.name.text
    return null
}

function isExpectRootCallee(callee: ts.Expression): boolean {
    const cur = unwrap(callee)
    if (ts.isIdentifier(cur)) return cur.text === 'expect'
    if (ts.isPropertyAccessExpression(cur) && ts.isIdentifier(unwrap(cur.expression))) {
        const obj = (unwrap(cur.expression) as ts.Identifier).text
        const prop = cur.name.text
        if (obj === 'expect' && (prop === 'soft' || prop === 'poll' || prop === 'element')) return true
        if (obj === 'chai' && prop === 'expect') return true
    }
    return false
}

interface ParsedExpect {
    matcher: string
    negated: boolean
    subject?: ts.Expression
    matcherArg?: ts.Expression
}

function parseExpectCall(call: ts.CallExpression): ParsedExpect | null {
    const callee = unwrap(call.expression)
    if (!ts.isPropertyAccessExpression(callee)) return null
    const matcher = callee.name.text
    let negated = false
    let cur = unwrap(callee.expression)
    while (true) {
        if (ts.isPropertyAccessExpression(cur)) {
            if (cur.name.text === 'not') negated = !negated
            cur = unwrap(cur.expression)
            continue
        }
        if (ts.isCallExpression(cur) && isExpectRootCallee(cur.expression)) {
            return {
                matcher,
                negated,
                subject: cur.arguments[0],
                matcherArg: call.arguments[0],
            }
        }
        return null
    }
}

function isAssertCall(call: ts.CallExpression): boolean {
    const chain = collectMemberChain(call.expression)
    return Boolean(chain && chain.includes('assert'))
}

function isCustomAssertionHelperCall(call: ts.CallExpression): boolean {
    const name = lastCalleeName(call.expression)
    if (!name || name === 'expect' || name === 'assert' || name === 'assertions' || name === 'hasAssertions') {
        return false
    }
    return name.startsWith('expect') || name.startsWith('assert') || name.startsWith('verify')
}

function isFunctionDouble(expr: ts.Expression, factories: ReadonlySet<string>): boolean {
    let cur = unwrap(expr)
    while (ts.isCallExpression(cur)) {
        const callee = unwrap(cur.expression)
        if (ts.isIdentifier(callee)) {
            return factories.has(callee.text)
        }
        const chain = collectMemberChain(callee)
        if (chain) {
            if ((chain[0] === 'vi' || chain[0] === 'jest') && chain.length === 2 && chain[1] === 'fn') return true
            if (chain[0] === 'sinon' && chain.length === 2 && chain[1] === 'fake') return true
            if (chain[0] === 'sinon' && chain.length === 2 && (chain[1] === 'spy' || chain[1] === 'stub')) {
                return cur.arguments.length === 0
            }
        }
        if (ts.isPropertyAccessExpression(callee)) {
            cur = unwrap(callee.expression)
            continue
        }
        return false
    }
    return false
}

function fnBodyHasDirectAssertion(node: ts.Node, assertImports: ReadonlySet<string>, allowPredicateThrow: boolean = false): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (allowPredicateThrow && ts.isThrowStatement(n)) {
            found = true
            return
        }
        if (ts.isCallExpression(n)) {
            if (
                parseExpectCall(n) !== null
                || isAssertCall(n)
                || isCustomAssertionHelperCall(n)
            ) {
                found = true
                return
            }
            const chain = collectMemberChain(n.expression)
            if (chain && assertImports.has(chain[0])) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    return found
}

function isWaitAssertHelperName(name: string): boolean {
    return name === 'until' || name === 'waitFor' || name === 'waitUntil'
}

function fnReturnsDouble(body: ts.ConciseBody): boolean {
    const noFactories = new Set<string>()
    if (!ts.isBlock(body)) {
        return isFunctionDouble(body, noFactories)
    }
    const localDoubles = new Set<string>()
    for (const stmt of body.statements) {
        if (ts.isVariableStatement(stmt)) {
            for (const d of stmt.declarationList.declarations) {
                if (ts.isIdentifier(d.name) && d.initializer && isFunctionDouble(d.initializer, noFactories)) {
                    localDoubles.add(d.name.text)
                }
            }
        }
        else if (ts.isReturnStatement(stmt) && stmt.expression) {
            const ret = unwrap(stmt.expression)
            if (ts.isIdentifier(ret) && localDoubles.has(ret.text)) return true
            if (isFunctionDouble(ret, noFactories)) return true
        }
    }
    return false
}

type TestCallKind =
    | { kind: 'suite', eachTable: ts.ArrayLiteralExpression | null }
    | { kind: 'test', eachTable: ts.ArrayLiteralExpression | null }
    | { kind: 'skipped', isSuite: boolean }
    | { kind: 'hook' }

function classifyTestCall(call: ts.CallExpression): TestCallKind | null {
    let eachTable: ts.ArrayLiteralExpression | null = null
    let chain: string[] | null = null

    const callee = unwrap(call.expression)
    if (ts.isCallExpression(callee)) {
        const innerChain = collectMemberChain(callee.expression)
        if (!innerChain || innerChain[innerChain.length - 1] !== 'each') return null
        innerChain.pop()
        chain = innerChain
        const firstArg = callee.arguments[0]
        if (firstArg && ts.isArrayLiteralExpression(unwrap(firstArg))) {
            eachTable = unwrap(firstArg) as ts.ArrayLiteralExpression
        }
    }
    else {
        chain = collectMemberChain(callee)
    }
    if (!chain || chain.length === 0) return null

    const root = chain[0]
    const mods = chain.slice(1)

    if ((root === 'beforeEach' || root === 'afterEach' || root === 'beforeAll' || root === 'afterAll') && mods.length === 0) {
        return { kind: 'hook' }
    }
    if (root === 'xdescribe' || root === 'xcontext' || root === 'xsuite') {
        return { kind: 'skipped', isSuite: true }
    }
    if (root === 'xit' || root === 'xtest' || root === 'xspecify') {
        return { kind: 'skipped', isSuite: false }
    }

    if (mods.some(m => m === 'skip' || m === 'todo' || m === 'fixme')) {
        if (root === 'describe' || root === 'context' || root === 'suite') return { kind: 'skipped', isSuite: true }
        if (root === 'it' || root === 'test' || root === 'specify') return { kind: 'skipped', isSuite: false }
        return null
    }

    // node:test skip option: test('x', { skip: true }, fn)
    for (const arg of call.arguments) {
        const u = unwrap(arg)
        if (ts.isObjectLiteralExpression(u)) {
            for (const prop of u.properties) {
                if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)) {
                    if ((prop.name.text === 'skip' || prop.name.text === 'todo') && prop.initializer.kind !== ts.SyntaxKind.FalseKeyword) {
                        const isSuite = root === 'describe' || root === 'context' || root === 'suite'
                        return { kind: 'skipped', isSuite }
                    }
                }
            }
        }
    }

    if (root === 'test' && mods[0] === 'describe') {
        return { kind: 'suite', eachTable }
    }
    if (root === 'describe' || root === 'context' || root === 'suite') {
        if (mods.every(m => m === 'only' || m === 'concurrent' || m === 'sequential' || m === 'shuffle')) {
            return { kind: 'suite', eachTable }
        }
        return null
    }
    if (root === 'it' || root === 'test' || root === 'specify') {
        if (mods.every(m => m === 'only' || m === 'concurrent' || m === 'sequential' || m === 'fails')) {
            return { kind: 'test', eachTable }
        }
        return null
    }
    return null
}

function extractCallback(call: ts.CallExpression): { body: ts.ConciseBody, contextParam?: string } | null {
    for (let i = call.arguments.length - 1; i >= 0; i--) {
        const arg = unwrap(call.arguments[i])
        if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) {
            const firstParam = arg.parameters[0]
            const contextParam = firstParam && ts.isIdentifier(firstParam.name) ? firstParam.name.text : undefined
            return { body: arg.body, contextParam }
        }
    }
    return null
}

function extractTitle(call: ts.CallExpression): string {
    const first = call.arguments[0]
    if (!first) return '<untitled>'
    const u = unwrap(first)
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) return u.text
    return '<dynamic>'
}

// Collect names passed as values to code under test (call arguments, object properties,
// array elements, JSX attributes, RHS of assignments), excluding direct calls / expect subjects / mockClear().
function collectReceivedNames(root: ts.Node, skipTestCalls: boolean): Set<string> {
    const received = new Set<string>()

    const isExpectSubjectIdent = (id: ts.Identifier): boolean => {
        const p = id.parent
        if (!p || !ts.isCallExpression(p)) return false
        if (isExpectRootCallee(p.expression)) return true
        const chain = collectMemberChain(p.expression)
        if (chain && (chain[0] === 'vi' || chain[0] === 'jest') && chain[1] === 'mocked') return true
        return false
    }

    const walk = (n: ts.Node, nestedFnDepth: number) => {
        if (skipTestCalls && ts.isCallExpression(n)) {
            const kind = classifyTestCall(n)
            if (kind && (kind.kind === 'test' || kind.kind === 'skipped')) return
        }

        if (ts.isIdentifier(n)) {
            const p = n.parent
            if (!p) return
            // Skip declaration names, property keys, type references, import/export specifiers
            if (ts.isVariableDeclaration(p) && p.name === n) return
            if (ts.isParameter(p) && p.name === n) return
            if (ts.isFunctionDeclaration(p) && p.name === n) return
            if (ts.isPropertyAccessExpression(p) && p.name === n) return
            if (ts.isPropertyAssignment(p) && p.name === n) return
            if (ts.isImportSpecifier(p) || ts.isImportClause(p) || ts.isNamespaceImport(p)) return
            if (ts.isTypeNode(p) || ts.isTypeReferenceNode(p)) return
            if (isExpectSubjectIdent(n)) return

            // Direct call `onSave()` outside nested callback = test calling it directly, not SUT
            if (ts.isCallExpression(p) && p.expression === n && nestedFnDepth === 0) return
            // `onSave.mockClear()` etc. = member access on the double itself
            if (ts.isPropertyAccessExpression(p) && p.expression === n) return
            // `onSave = vi.fn()` = assignment target
            if (ts.isBinaryExpression(p) && p.left === n && p.operatorToken.kind === ts.SyntaxKind.EqualsToken) return
            // `typeof onSave` / `if (onSave)`
            if (ts.isTypeOfExpression(p) || (ts.isIfStatement(p) && p.expression === n)) return

            // Passed as argument, property value, shorthand property, array element, JSX expression, assignment RHS, or called inside nested callback
            if (
                nestedFnDepth > 0
                || (ts.isCallExpression(p) && p.arguments.includes(n))
                || (ts.isNewExpression(p) && Boolean(p.arguments?.includes(n)))
                || (ts.isPropertyAssignment(p) && p.initializer === n)
                || ts.isShorthandPropertyAssignment(p)
                || ts.isArrayLiteralExpression(p)
                || ts.isJsxExpression(p)
                || (ts.isBinaryExpression(p) && p.right === n && p.operatorToken.kind === ts.SyntaxKind.EqualsToken)
                || ts.isReturnStatement(p)
            ) {
                received.add(n.text)
            }
            return
        }

        const isNestedFn = ts.isArrowFunction(n) || ts.isFunctionExpression(n) || ts.isFunctionDeclaration(n)
        const nextDepth = isNestedFn ? nestedFnDepth + 1 : nestedFnDepth
        ts.forEachChild(n, c => walk(c, nextDepth))
    }

    walk(root, 0)
    return received
}

function isSimpleLiteral(expr: ts.Expression): boolean {
    const u = unwrap(expr)
    return (
        ts.isStringLiteral(u)
        || ts.isNoSubstitutionTemplateLiteral(u)
        || ts.isNumericLiteral(u)
        || u.kind === ts.SyntaxKind.TrueKeyword
        || u.kind === ts.SyntaxKind.FalseKeyword
        || u.kind === ts.SyntaxKind.NullKeyword
        || (ts.isIdentifier(u) && u.text === 'undefined')
        || (ts.isPrefixUnaryExpression(u)
            && (u.operator === ts.SyntaxKind.MinusToken || u.operator === ts.SyntaxKind.PlusToken)
            && ts.isNumericLiteral(unwrap(u.operand)))
    )
}

function isTautologyExpect(parsed: ParsedExpect, sf: ts.SourceFile): string | null {
    if (parsed.negated || !EQUALITY_MATCHERS.has(parsed.matcher)) return null
    if (!parsed.subject || !parsed.matcherArg) return null
    const left = unwrap(parsed.subject)
    const right = unwrap(parsed.matcherArg)

    // Both sides are constant literals (e.g. expect(true).toBe(true), expect(1).toBe(1))
    if (isSimpleLiteral(left) && isSimpleLiteral(right)) {
        const lt = left.getText(sf)
        const rt = right.getText(sf)
        if (lt === rt) return `expect(${lt}).${parsed.matcher}(${rt})`
    }
    // Identical pure identifier or simple member chain on both sides (expect(x).toBe(x))
    const lc = collectMemberChain(left)
    const rc = collectMemberChain(right)
    if (lc && rc && lc.join('.') === rc.join('.')) {
        const name = lc.join('.')
        return `expect(${name}).${parsed.matcher}(${name})`
    }
    return null
}

function isClockRead(expr: ts.Expression, clockVars: ReadonlySet<string>): boolean {
    const u = unwrap(expr)
    if (ts.isIdentifier(u)) return clockVars.has(u.text)
    if (ts.isCallExpression(u)) {
        const chain = collectMemberChain(u.expression)
        if (chain) {
            if ((chain[0] === 'performance' || chain[0] === 'Date') && chain.length === 2 && chain[1] === 'now') return true
            if (chain[0] === 'process' && chain[1] === 'hrtime') return true
        }
        const callee = unwrap(u.expression)
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'getTime') {
            const obj = unwrap(callee.expression)
            if (ts.isNewExpression(obj) && ts.isIdentifier(unwrap(obj.expression)) && (unwrap(obj.expression) as ts.Identifier).text === 'Date' && (!obj.arguments || obj.arguments.length === 0)) {
                return true
            }
        }
    }
    if (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.PlusToken) {
        const arg = unwrap(u.operand)
        if (ts.isNewExpression(arg) && ts.isIdentifier(unwrap(arg.expression)) && (unwrap(arg.expression) as ts.Identifier).text === 'Date' && (!arg.arguments || arg.arguments.length === 0)) {
            return true
        }
    }
    return false
}

function isElapsedSubtraction(expr: ts.Expression, clockVars: ReadonlySet<string>): boolean {
    const u = unwrap(expr)
    return ts.isBinaryExpression(u)
        && u.operatorToken.kind === ts.SyntaxKind.MinusToken
        && (isClockRead(u.left, clockVars) || isClockRead(u.right, clockVars))
}

function isTimeDifference(expr: ts.Expression, clockVars: ReadonlySet<string>, elapsedVars: ReadonlySet<string>): boolean {
    const u = unwrap(expr)
    if (ts.isIdentifier(u)) return elapsedVars.has(u.text)
    return isElapsedSubtraction(u, clockVars)
}

function detectAwaitedRealTimer(expr: ts.Expression): string | null {
    const u = unwrap(expr)
    if (ts.isNewExpression(u)) {
        const callee = unwrap(u.expression)
        if (ts.isIdentifier(callee) && callee.text === 'Promise' && u.arguments?.[0]) {
            let hasSetTimeout = false
            const walk = (n: ts.Node) => {
                if (hasSetTimeout) return
                if (ts.isCallExpression(n) && lastCalleeName(n.expression) === 'setTimeout') {
                    hasSetTimeout = true
                    return
                }
                ts.forEachChild(n, walk)
            }
            walk(u.arguments[0])
            if (hasSetTimeout) return 'new Promise(setTimeout)'
        }
        return null
    }
    if (ts.isCallExpression(u)) {
        const chain = collectMemberChain(u.expression)
        if (!chain) return null
        if (chain.length === 1 && (chain[0] === 'sleep' || chain[0] === 'delay' || chain[0] === 'setTimeout')) {
            return chain[0]
        }
        if (chain.length === 1 && chain[0] === 'wait' && u.arguments[0]) {
            const first = unwrap(u.arguments[0])
            if (ts.isNumericLiteral(first) || ts.isIdentifier(first)) return 'wait'
        }
        if (chain.length === 2 && chain[0] === 'scheduler' && chain[1] === 'wait') {
            return 'scheduler.wait'
        }
    }
    return null
}

function detectDirectRealTimerCall(call: ts.CallExpression): string | null {
    const callee = unwrap(call.expression)
    if (!ts.isPropertyAccessExpression(callee)) return null
    if (callee.name.text === 'waitForTimeout') return 'waitForTimeout'
    if (
        callee.name.text === 'wait'
        && ts.isIdentifier(unwrap(callee.expression))
        && (unwrap(callee.expression) as ts.Identifier).text === 'cy'
        && call.arguments[0]
        && ts.isNumericLiteral(unwrap(call.arguments[0]))
    ) {
        return 'cy.wait'
    }
    return null
}

function normalizeTableRow(node: ts.Expression, sf: ts.SourceFile): string {
    // Strip comments and whitespace outside string/template/regex literals
    const text = sf.text
    const start = node.getStart(sf)
    const end = node.getEnd()
    const verbatim: [number, number][] = []
    const walk = (n: ts.Node) => {
        if (
            ts.isStringLiteral(n)
            || ts.isNoSubstitutionTemplateLiteral(n)
            || ts.isTemplateExpression(n)
            || ts.isRegularExpressionLiteral(n)
        ) {
            verbatim.push([n.getStart(sf), n.getEnd()])
            return
        }
        ts.forEachChild(n, walk)
    }
    walk(node)
    verbatim.sort((a, b) => a[0] - b[0])

    let out = ''
    let pos = start
    let vi = 0
    while (pos < end) {
        while (vi < verbatim.length && verbatim[vi][1] <= pos) vi++
        if (vi < verbatim.length && verbatim[vi][0] === pos) {
            out += text.slice(verbatim[vi][0], verbatim[vi][1])
            pos = verbatim[vi][1]
            continue
        }
        const ch = text[pos]
        const next = text[pos + 1]
        if (ch === '/' && next === '/') {
            const nl = text.indexOf('\n', pos + 2)
            pos = nl === -1 ? end : nl + 1
            continue
        }
        if (ch === '/' && next === '*') {
            const close = text.indexOf('*/', pos + 2)
            pos = close === -1 ? end : close + 2
            continue
        }
        if (!/\s/.test(ch)) out += ch
        pos++
    }
    return out
}

type AssertionRecord =
    | { kind: 'expect', matcher: string, negated: boolean, subjectIsCallbackDouble: boolean }
    | { kind: 'other' }

interface TestBodyScanState {
    assertions: AssertionRecord[]
    localDoubles: Set<string>
    localValues: Set<string>
    clockVars: Set<string>
    elapsedVars: Set<string>
    realTimerWait: string | null
    advancesTimers: boolean
    wallClockPerf: string | null
    tautology: string | null
    hasSubtests: boolean
}

function isOrderingComparisonOp(op: ts.SyntaxKind): boolean {
    return (
        op === ts.SyntaxKind.LessThanToken
        || op === ts.SyntaxKind.LessThanEqualsToken
        || op === ts.SyntaxKind.GreaterThanToken
        || op === ts.SyntaxKind.GreaterThanEqualsToken
    )
}

function isWallClockAssertArg(
    arg: ts.Expression,
    clockVars: ReadonlySet<string>,
    elapsedVars: ReadonlySet<string>,
): boolean {
    const first = unwrap(arg)
    if (!ts.isBinaryExpression(first)) return false
    if (!isOrderingComparisonOp(first.operatorToken.kind)) return false
    return isTimeDifference(first.left, clockVars, elapsedVars)
        || isTimeDifference(first.right, clockVars, elapsedVars)
}

function recordVarDeclInTestBody(
    n: ts.VariableDeclaration,
    doubleFactories: ReadonlySet<string>,
    state: TestBodyScanState,
): void {
    if (!ts.isIdentifier(n.name) || !n.initializer) return
    if (isClockRead(n.initializer, state.clockVars)) state.clockVars.add(n.name.text)
    else if (isElapsedSubtraction(n.initializer, state.clockVars)) state.elapsedVars.add(n.name.text)
    if (isFunctionDouble(n.initializer, doubleFactories)) state.localDoubles.add(n.name.text)
    else state.localValues.add(n.name.text)
}

function isOtherAssertionCall(
    call: ts.CallExpression,
    lname: string | null,
    contextParam: string | undefined,
    assertionHelpers: ReadonlySet<string>,
    assertImports: ReadonlySet<string>,
): boolean {
    if (isCustomAssertionHelperCall(call)) return true
    if (lname !== null && assertionHelpers.has(lname)) return true
    const chain = collectMemberChain(call.expression)
    if (!chain) return false
    if (assertImports.has(chain[0]) || chain.includes('should')) return true
    return Boolean(contextParam && chain.length >= 2 && chain[0] === contextParam && !CONTEXT_NON_ASSERTION.has(chain[1]))
}

function processTestBodyCallExpr(
    n: ts.CallExpression,
    contextParam: string | undefined,
    assertionHelpers: ReadonlySet<string>,
    assertImports: ReadonlySet<string>,
    isCallbackDoubleName: (name: string) => boolean,
    sf: ts.SourceFile,
    state: TestBodyScanState,
): boolean {
    const nestedKind = classifyTestCall(n)
    if (nestedKind && (nestedKind.kind === 'test' || nestedKind.kind === 'suite' || nestedKind.kind === 'skipped')) {
        return false
    }
    if (contextParam) {
        const chain = collectMemberChain(n.expression)
        if (chain && chain.length === 2 && chain[0] === contextParam && chain[1] === 'test') {
            state.hasSubtests = true
            return false
        }
    }

    const lname = lastCalleeName(n.expression)
    if (lname && TIMER_ADVANCE_NAMES.has(lname)) state.advancesTimers = true
    if (!state.realTimerWait) state.realTimerWait = detectDirectRealTimerCall(n)

    const parsed = parseExpectCall(n)
    if (parsed) {
        if (!state.wallClockPerf && ORDERING_MATCHERS.has(parsed.matcher) && parsed.subject && isTimeDifference(parsed.subject, state.clockVars, state.elapsedVars)) {
            state.wallClockPerf = parsed.matcher
        }
        if (!state.tautology) state.tautology = isTautologyExpect(parsed, sf)
        const subj = parsed.subject ? unwrap(parsed.subject) : undefined
        const subjectIsCallbackDouble = Boolean(subj && ts.isIdentifier(subj) && isCallbackDoubleName(subj.text))
        state.assertions.push({
            kind: 'expect',
            matcher: parsed.matcher,
            negated: parsed.negated,
            subjectIsCallbackDouble,
        })
        return true
    }

    if (isAssertCall(n)) {
        if (!state.wallClockPerf && n.arguments[0] && isWallClockAssertArg(n.arguments[0], state.clockVars, state.elapsedVars)) {
            state.wallClockPerf = 'assert'
        }
        state.assertions.push({ kind: 'other' })
        return true
    }

    if (isOtherAssertionCall(n, lname, contextParam, assertionHelpers, assertImports)) {
        state.assertions.push({ kind: 'other' })
    }
    return true
}

export function analyzeTestFileLowSignal(rel: string, text: string): LowSignalTestFinding[] {
    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1

    // Collect file-wide facts
    const assertImports = new Set<string>()
    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            if (!ASSERTION_MODULES.has(stmt.moduleSpecifier.text)) continue
            const c = stmt.importClause
            if (c?.name) assertImports.add(c.name.text)
            if (c?.namedBindings) {
                if (ts.isNamespaceImport(c.namedBindings)) assertImports.add(c.namedBindings.name.text)
                else if (ts.isNamedImports(c.namedBindings)) {
                    for (const el of c.namedBindings.elements) assertImports.add(el.name.text)
                }
            }
        }
    }

    const factoryCandidates = new Set<string>()
    const nonFactoryFns = new Set<string>()
    const assertionHelpers = new Set<string>()
    const callbackDoubles = new Set<string>()
    let usesFakeTimers = false
    let usesSetSystemTime = false

    const scanFactories = (n: ts.Node) => {
        if (ts.isFunctionDeclaration(n) && n.name && n.body) {
            if (fnReturnsDouble(n.body)) factoryCandidates.add(n.name.text)
            else nonFactoryFns.add(n.name.text)
            if (fnBodyHasDirectAssertion(n.body, assertImports, isWaitAssertHelperName(n.name.text))) {
                assertionHelpers.add(n.name.text)
            }
        }
        else if (ts.isMethodDeclaration(n) && ts.isIdentifier(n.name) && n.body) {
            if (fnBodyHasDirectAssertion(n.body, assertImports, isWaitAssertHelperName(n.name.text))) {
                assertionHelpers.add(n.name.text)
            }
        }
        else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            const init = unwrap(n.initializer)
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                if (fnReturnsDouble(init.body)) factoryCandidates.add(n.name.text)
                else nonFactoryFns.add(n.name.text)
                if (fnBodyHasDirectAssertion(init.body, assertImports, isWaitAssertHelperName(n.name.text))) {
                    assertionHelpers.add(n.name.text)
                }
            }
        }
        ts.forEachChild(n, scanFactories)
    }
    scanFactories(sf)
    const doubleFactories = new Set([...factoryCandidates].filter(name => !nonFactoryFns.has(name)))

    const scanFileFacts = (n: ts.Node) => {
        if (ts.isCallExpression(n)) {
            const name = lastCalleeName(n.expression)
            if (name === 'useFakeTimers') usesFakeTimers = true
            else if (name === 'setSystemTime') usesSetSystemTime = true
        }
        else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            if (isFunctionDouble(n.initializer, doubleFactories)) {
                callbackDoubles.add(n.name.text)
            }
        }
        else if (
            ts.isBinaryExpression(n)
            && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
            && ts.isIdentifier(n.left)
            && isFunctionDouble(n.right, doubleFactories)
        ) {
            callbackDoubles.add(n.left.text)
        }
        ts.forEachChild(n, scanFileFacts)
    }
    scanFileFacts(sf)

    const fileReceived = collectReceivedNames(sf, true)

    // Locate `@ts-expect-error` offsets (type-level assertions)
    const typeAssertOffsets: number[] = []
    let idx = text.indexOf('@ts-expect-error')
    while (idx !== -1) {
        typeAssertOffsets.push(idx)
        idx = text.indexOf('@ts-expect-error', idx + 16)
    }

    const findings: LowSignalTestFinding[] = []
    const suiteTitles: string[] = []

    const checkDuplicateTable = (table: ts.ArrayLiteralExpression, titlePrefix: string) => {
        const seen = new Map<string, number>()
        let rowNum = 0
        for (const el of table.elements) {
            if (ts.isOmittedExpression(el)) continue
            rowNum++
            const norm = normalizeTableRow(el, sf)
            const prev = seen.get(norm)
            if (prev !== undefined) {
                findings.push({
                    file: rel,
                    line: lineOf(el.getStart(sf)),
                    category: 'duplicate-table-case',
                    testTitle: titlePrefix,
                    evidence: `row ${rowNum} repeats row ${prev}`,
                })
            }
            else {
                seen.set(norm, rowNum)
            }
        }
    }

    const analyzeTestBody = (call: ts.CallExpression, eachTable: ts.ArrayLiteralExpression | null) => {
        const cb = extractCallback(call)
        if (!cb) return
        const title = extractTitle(call)
        const fullTitle = [...suiteTitles, title].join(' > ')

        if (eachTable) checkDuplicateTable(eachTable, fullTitle)

        const bodyReceived = collectReceivedNames(cb.body, false)
        const state: TestBodyScanState = {
            assertions: [],
            localDoubles: new Set<string>(),
            localValues: new Set<string>(),
            clockVars: new Set<string>(),
            elapsedVars: new Set<string>(),
            realTimerWait: null,
            advancesTimers: false,
            wallClockPerf: null,
            tautology: null,
            hasSubtests: false,
        }

        const isCallbackDoubleName = (name: string): boolean => {
            if (state.localDoubles.has(name)) return bodyReceived.has(name)
            return !state.localValues.has(name)
                && callbackDoubles.has(name)
                && (fileReceived.has(name) || bodyReceived.has(name))
        }

        const walkBody = (n: ts.Node) => {
            if (ts.isVariableDeclaration(n)) {
                recordVarDeclInTestBody(n, doubleFactories, state)
            }
            else if (ts.isAwaitExpression(n)) {
                if (!state.realTimerWait) state.realTimerWait = detectAwaitedRealTimer(n.expression)
            }
            else if (ts.isCallExpression(n)) {
                const shouldRecurse = processTestBodyCallExpr(
                    n,
                    cb.contextParam,
                    assertionHelpers,
                    assertImports,
                    isCallbackDoubleName,
                    sf,
                    state,
                )
                if (!shouldRecurse) return
            }
            ts.forEachChild(n, walkBody)
        }
        walkBody(cb.body)

        const { assertions, realTimerWait, advancesTimers, wallClockPerf, tautology, hasSubtests } = state

        // Type-assertion comment inside test span
        const callStart = call.getStart(sf)
        const callEnd = call.getEnd()
        if (typeAssertOffsets.some(off => off > callStart && off < callEnd)) {
            assertions.push({ kind: 'other' })
        }

        const line = lineOf(callStart)
        const isSuiteLike = hasSubtests && assertions.length === 0

        // 1. Smoke
        if (!isSuiteLike) {
            if (assertions.length === 0) {
                findings.push({ file: rel, line, category: 'smoke', testTitle: fullTitle, evidence: '0 assertions' })
            }
            else if (assertions.every(a => a.kind === 'expect' && (a.negated ? SMOKE_NEG_MATCHERS.has(a.matcher) : SMOKE_POS_MATCHERS.has(a.matcher)))) {
                const labels = [...new Set(assertions.map(a => {
                    const e = a as Extract<AssertionRecord, { kind: 'expect' }>
                    return e.negated ? `not.${e.matcher}` : e.matcher
                }))].sort()
                findings.push({
                    file: rel,
                    line,
                    category: 'smoke',
                    testTitle: fullTitle,
                    evidence: `weak matchers: ${labels.join(', ')}`,
                })
            }
        }

        // 2. Tautology
        if (tautology) {
            findings.push({ file: rel, line, category: 'tautology', testTitle: fullTitle, evidence: tautology })
        }

        // 3. Mock-call-mirror (all assertions check mock/spy calls, none on callback doubles handed to SUT)
        if (
            assertions.length > 0
            && assertions.every(a => a.kind === 'expect' && MOCK_CALL_MATCHERS.has(a.matcher) && !a.subjectIsCallbackDouble)
        ) {
            const labels = [...new Set(assertions.map(a => {
                const e = a as Extract<AssertionRecord, { kind: 'expect' }>
                return e.negated ? `not.${e.matcher}` : e.matcher
            }))].sort()
            findings.push({
                file: rel,
                line,
                category: 'mock-call-mirror',
                testTitle: fullTitle,
                evidence: `call-matcher assertions (${labels.join(', ')})`,
            })
        }

        // 4. Real-timer-wait
        if (!usesFakeTimers && !advancesTimers && realTimerWait) {
            findings.push({
                file: rel,
                line,
                category: 'real-timer-wait',
                testTitle: fullTitle,
                evidence: `awaits ${realTimerWait}`,
            })
        }

        // 5. Wall-clock-perf
        if (!usesFakeTimers && !usesSetSystemTime && wallClockPerf) {
            findings.push({
                file: rel,
                line,
                category: 'wall-clock-perf',
                testTitle: fullTitle,
                evidence: `asserts elapsed time (${wallClockPerf})`,
            })
        }
    }

    const walkProgram = (n: ts.Node) => {
        if (ts.isCallExpression(n)) {
            const kind = classifyTestCall(n)
            if (kind) {
                if (kind.kind === 'hook' || kind.kind === 'skipped') return
                if (kind.kind === 'suite') {
                    const title = extractTitle(n)
                    suiteTitles.push(title)
                    if (kind.eachTable) checkDuplicateTable(kind.eachTable, suiteTitles.join(' > '))
                    const cb = extractCallback(n)
                    if (cb) walkProgram(cb.body)
                    suiteTitles.pop()
                    return
                }
                if (kind.kind === 'test') {
                    analyzeTestBody(n, kind.eachTable)
                    return
                }
            }
        }
        ts.forEachChild(n, walkProgram)
    }
    walkProgram(sf)

    return findings
}

export interface ListTestFilesOptions {
    roots?: readonly string[]
    testRoots?: readonly string[]
    skipDirs?: ReadonlySet<string>
}

export function listTestFiles(root: string, opts: ListTestFilesOptions = {}): string[] {
    const out: string[] = []
    const seen = new Set<string>()
    const skipDirs = opts.skipDirs ?? SKIP_DIRS
    const scanRoots = [...new Set([...(opts.testRoots ?? DEFAULT_TEST_ROOTS), ...(opts.roots ?? PROD_ROOTS)])]
    const walk = (dir: string) => {
        if (!fs.existsSync(dir)) return
        for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
            if (skipDirs.has(entry.name)) continue
            const full = path.join(dir, entry.name)
            if (entry.isDirectory()) {
                walk(full)
            }
            else if (
                EXTS.some(ext => entry.name.endsWith(ext))
                && (entry.name.includes('.test.') || entry.name.includes('.spec.'))
                && !entry.name.endsWith('.d.ts')
            ) {
                const rel = path.relative(root, full).split(path.sep).join('/')
                if (!seen.has(rel)) {
                    seen.add(rel)
                    out.push(rel)
                }
            }
        }
    }
    for (const r of scanRoots) walk(path.join(root, r))
    return out
}

export function analyzeLowSignalTests(
    root: string,
    opts: { useCache?: boolean, roots?: readonly string[], testRoots?: readonly string[], skipDirs?: ReadonlySet<string> } = {},
): LowSignalTestReport {
    const testFiles = listTestFiles(root, opts)
    const cacheKey = opts.useCache === false ? null : `${path.resolve(root)}::low-signal-tests`
    const diskCache = cacheKey ? loadParseCache<LowSignalTestFinding[]>(cacheKey) : null
    const nextCache = cacheKey ? new Map<string, { hash: string, facts: LowSignalTestFinding[] }>() : null
    let cacheDirty = false

    const findings: LowSignalTestFinding[] = []
    for (const rel of testFiles) {
        let text: string
        try {
            text = fs.readFileSync(path.join(root, rel), 'utf8')
        }
        catch {
            continue
        }
        let fileFindings: LowSignalTestFinding[]
        if (diskCache && nextCache) {
            const hash = hashContent(text)
            const hit = diskCache.get(rel)
            if (hit && hit.hash === hash) {
                fileFindings = hit.facts
            }
            else {
                fileFindings = analyzeTestFileLowSignal(rel, text)
                cacheDirty = true
            }
            nextCache.set(rel, { hash, facts: fileFindings })
        }
        else {
            fileFindings = analyzeTestFileLowSignal(rel, text)
        }
        for (const f of fileFindings) findings.push(f)
    }

    if (cacheKey && nextCache && diskCache && (cacheDirty || nextCache.size !== diskCache.size)) {
        saveParseCache(cacheKey, nextCache)
    }

    return buildLowSignalReport(testFiles.length, findings)
}

export function buildLowSignalReport(
    filesScanned: number,
    findings: LowSignalTestFinding[],
): LowSignalTestReport {
    const byCategory: Record<LowSignalTestCategory, number> = {
        smoke: 0,
        tautology: 0,
        'mock-call-mirror': 0,
        'real-timer-wait': 0,
        'wall-clock-perf': 0,
        'duplicate-table-case': 0,
    }
    const order: Record<LowSignalTestCategory, number> = {
        tautology: 0,
        smoke: 1,
        'mock-call-mirror': 2,
        'wall-clock-perf': 3,
        'real-timer-wait': 4,
        'duplicate-table-case': 5,
    }
    const sorted = [...findings].sort((a, b) =>
        order[a.category] - order[b.category]
        || a.file.localeCompare(b.file)
        || a.line - b.line,
    )
    for (const f of sorted) byCategory[f.category]++
    return { filesScanned, findings: sorted, byCategory }
}
