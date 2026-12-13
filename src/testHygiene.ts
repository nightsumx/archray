// Test & CI Reliability Static Analyzer.
//
// Pure TypeScript AST checks across test files targeting deterministic CI / cross-platform flakes:
//   1. test-rm-no-retry      `rmSync` / `rm` / `fs.rmSync` / `fs.rm` / `fsp.rm` / `fs.promises.rm`
//                            with `{ recursive: true }` and no `maxRetries` (Windows ENOTEMPTY/EBUSY).
//   2. test-git-no-identity  Actual `git` subprocess `commit` invocation via `child_process`
//                            without git author/committer identity configured (`user.name` + `user.email`
//                            or `GIT_AUTHOR_NAME` / `GIT_COMMITTER_NAME`).
//   3. test-utc-local-date   Bare ISO date-only string `new Date('YYYY-MM-DD')`
//                            (or `new Date(Date.parse('YYYY-MM-DD'))`) parsed as UTC midnight rather than
//                            local midnight on non-UTC machines. Standalone `Date.parse('YYYY-MM-DD')`
//                            returns a timezone-independent UTC epoch ms number and is NOT flagged.
//   4. test-fixed-sleep      `new Promise(r => setTimeout(r, N))` (numeric literal N > 0) inside
//                            `it`/`test` bodies outside polling loops and wait helpers.
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import { listTestFiles } from './lowSignalTests'

export type TestHygieneKind =
    | 'test-rm-no-retry'
    | 'test-git-no-identity'
    | 'test-utc-local-date'
    | 'test-fixed-sleep'

export interface TestHygieneFinding {
    kind: TestHygieneKind
    severity: 'error' | 'advisory'
    file: string
    line: number
    detail: string
    fix: string
}

export interface TestHygieneConfig {
    enabled?: boolean
    ignorePrefixes?: readonly string[]
    ignoreFiles?: readonly string[]
    checkRmRetry?: boolean
    checkGitIdentity?: boolean
    checkUtcDate?: boolean
    checkFixedSleep?: boolean
    fixedSleepSeverity?: 'error' | 'advisory'
}

export interface TestHygieneReport {
    filesScanned: number
    findings: TestHygieneFinding[]
    errorCount: number
    advisoryCount: number
    byKind: Record<TestHygieneKind, number>
}

export const EMPTY_TEST_HYGIENE_REPORT: TestHygieneReport = {
    filesScanned: 0,
    findings: [],
    errorCount: 0,
    advisoryCount: 0,
    byKind: {
        'test-rm-no-retry': 0,
        'test-git-no-identity': 0,
        'test-utc-local-date': 0,
        'test-fixed-sleep': 0,
    },
}

const ARCHRAY_OK_MARKER = 'archray-ok:'

const FS_MODULES: ReadonlySet<string> = new Set([
    'fs',
    'node:fs',
    'fs/promises',
    'node:fs/promises',
])

const CHILD_PROCESS_MODULES: ReadonlySet<string> = new Set([
    'child_process',
    'node:child_process',
])

const EXEC_ARRAY_FNS: ReadonlySet<string> = new Set([
    'execFile',
    'execFileSync',
    'spawn',
    'spawnSync',
])

const EXEC_SHELL_FNS: ReadonlySet<string> = new Set([
    'exec',
    'execSync',
])

const STANDARD_FS_RECEIVERS: ReadonlySet<string> = new Set([
    'fs',
    'fsp',
    'fsPromises',
    'fsSync',
    'nodeFs',
])

const KNOWN_NON_COMMIT_GIT_SUBCOMMANDS: ReadonlySet<string> = new Set([
    'init', 'add', 'status', 'log', 'checkout', 'switch', 'branch', 'tag',
    'diff', 'show', 'config', 'merge', 'rebase', 'reset', 'restore', 'rm',
    'mv', 'worktree', 'rev-parse', 'rev-list', 'push', 'pull', 'fetch',
    'clone', 'remote', 'stash', 'blame', 'clean', 'cherry-pick', 'revert',
    'apply', 'archive', 'bisect', 'bundle', 'describe', 'gc', 'grep',
    'ls-files', 'ls-tree', 'cat-file', 'hash-object', 'update-index',
    'write-tree', 'commit-tree', 'symbolic-ref', 'for-each-ref', 'shortlog',
    'submodule', 'reflog', 'fsck', 'prune', 'pack-objects', 'verify-pack',
])

const GIT_GLOBAL_VALUE_FLAGS: ReadonlySet<string> = new Set([
    '-c',
    '-C',
    '--git-dir',
    '--work-tree',
    '--namespace',
    '--super-prefix',
    '--config-env',
])

const BARE_ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/
const GIT_SHELL_COMMIT_RE = /(?:^|[;&|\n]\s*)git(?:\s+(?:-[Cc]\s+\S+|-\S+=\S+|--(?:git-dir|work-tree|namespace|config-env)\s+\S+|--\S+|-[a-zA-Z]))*\s+commit(?:\s|$)/
const GIT_HELPER_SHELL_COMMIT_RE = /^\s*(?:(?:-[Cc]\s+\S+|-\S+=\S+|--(?:git-dir|work-tree|namespace|config-env)\s+\S+|--\S+|-[a-zA-Z])\s+)*commit(?:\s|$)/
const RETRY_HELPER_NAME_RE = /(?:rmretry|retryrm|rmwithretry|removedir|cleanupdir|cleandir|saferm)/i
const WAIT_HELPER_NAME_RE = /(?:waitfor|waituntil|poll|until|eventually|sleep|delay)/i
const GIT_TEST_HELPER_SPEC_RE = /(?:helper|fixture|test[-_]?util|setup|harness|mock)/i
const GIT_TEST_HELPER_IMPORT_RE = /^(?:init|setup|create|make)(?:Test)?(?:Git)?Repo$/i

function createEmptyCounts(): Record<TestHygieneKind, number> {
    return {
        'test-rm-no-retry': 0,
        'test-git-no-identity': 0,
        'test-utc-local-date': 0,
        'test-fixed-sleep': 0,
    }
}

function normalizePath(filePath: string): string {
    let p = filePath.replace(/\\/g, '/')
    while (p.startsWith('./')) p = p.slice(2)
    return p
}

function matchesAnyPrefix(normFile: string, prefixes?: readonly string[]): boolean {
    if (!prefixes || prefixes.length === 0) return false
    for (const raw of prefixes) {
        const prefix = normalizePath(raw.trim())
        if (!prefix) continue
        if (prefix.endsWith('/')) {
            if (normFile.startsWith(prefix)) return true
        }
        else if (normFile === prefix || normFile.startsWith(`${prefix}/`)) {
            return true
        }
    }
    return false
}

function isFileIgnored(normFile: string, config?: TestHygieneConfig): boolean {
    if (matchesAnyPrefix(normFile, config?.ignorePrefixes)) return true
    if (matchesAnyPrefix(normFile, config?.ignoreFiles)) return true
    return false
}

function getScriptKind(filePath: string): ts.ScriptKind {
    const lower = filePath.toLowerCase()
    if (lower.endsWith('.tsx')) return ts.ScriptKind.TSX
    if (lower.endsWith('.jsx')) return ts.ScriptKind.JSX
    if (lower.endsWith('.js') || lower.endsWith('.mjs') || lower.endsWith('.cjs')) {
        return ts.ScriptKind.JS
    }
    return ts.ScriptKind.TS
}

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

function getStringLiteralValue(node: ts.Node): string | null {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        return node.text
    }
    return null
}

function getPropertyNameText(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name)) return name.text
    if (ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) return name.text
    if (ts.isNumericLiteral(name)) return name.text
    if (ts.isComputedPropertyName(name)) {
        return getStringLiteralValue(unwrapExpr(name.expression))
    }
    return null
}

function extractAccessChain(expr: ts.Expression): string[] | null {
    const parts: string[] = []
    let cur: ts.Expression = unwrapExpr(expr)
    while (true) {
        if (ts.isPropertyAccessExpression(cur)) {
            parts.push(cur.name.text)
            cur = unwrapExpr(cur.expression)
            continue
        }
        if (ts.isIdentifier(cur)) {
            parts.push(cur.text)
            parts.reverse()
            return parts
        }
        return null
    }
}

function flattenTemplateWithPlaceholders(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    const lit = getStringLiteralValue(u)
    if (lit !== null) return lit
    if (ts.isTemplateExpression(u)) {
        let out = u.head.text
        for (const span of u.templateSpans) {
            out += '__EXPR__' + span.literal.text
        }
        return out
    }
    if (ts.isBinaryExpression(u) && u.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        const left = flattenTemplateWithPlaceholders(u.left) ?? '__EXPR__'
        const right = flattenTemplateWithPlaceholders(u.right) ?? '__EXPR__'
        return left + right
    }
    return null
}

function getEnclosingFunctionName(fn: ts.Node): string | null {
    if ((ts.isFunctionDeclaration(fn) || ts.isFunctionExpression(fn)) && fn.name) {
        return fn.name.text
    }
    if (ts.isMethodDeclaration(fn) && ts.isIdentifier(fn.name)) {
        return fn.name.text
    }
    const p = fn.parent
    if (!p) return null
    if (ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) {
        return p.name.text
    }
    if (ts.isPropertyAssignment(p)) {
        return getPropertyNameText(p.name)
    }
    if (
        ts.isBinaryExpression(p)
        && p.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && ts.isIdentifier(p.left)
    ) {
        return p.left.text
    }
    return null
}

function hasArchrayOkComment(sf: ts.SourceFile, text: string, node: ts.Node): boolean {
    const line0 = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line
    const nodeStartLine = line0(node.getStart(sf))
    const nodeEndLine = line0(node.end)

    const comments: ts.CommentRange[] = []
    const collectOn = (n: ts.Node) => {
        const leading = ts.getLeadingCommentRanges(text, n.getFullStart())
        if (leading) comments.push(...leading)
        const trailing = ts.getTrailingCommentRanges(text, n.end)
        if (trailing) comments.push(...trailing)
    }

    // Check comments attached to the node and its ancestors up to the enclosing statement.
    for (let p: ts.Node | undefined = node; p; p = p.parent) {
        collectOn(p)
        if (ts.isStatement(p) || ts.isClassElement(p) || ts.isObjectLiteralElementLike(p)) {
            break
        }
    }

    // Check inline comments inside the node span itself (e.g. multi-line object args).
    const walkInside = (n: ts.Node) => {
        collectOn(n)
        ts.forEachChild(n, walkInside)
    }
    ts.forEachChild(node, walkInside)

    return comments.some(
        c =>
            text.slice(c.pos, c.end).includes(ARCHRAY_OK_MARKER)
            && line0(c.end) >= nodeStartLine - 1
            && line0(c.pos) <= nodeEndLine,
    )
}

// --- Test Call Classification (matching lowSignalTests.ts) ---

type TestCallKind = 'test' | 'suite' | 'skipped' | 'hook'

function classifyTestCall(call: ts.CallExpression): TestCallKind | null {
    let chain: string[] | null = null
    const callee = unwrapExpr(call.expression)
    if (ts.isCallExpression(callee)) {
        const innerChain = extractAccessChain(callee.expression)
        if (!innerChain) return null
        const last = innerChain[innerChain.length - 1]
        if (last !== 'each' && last !== 'for') return null
        innerChain.pop()
        chain = innerChain
    }
    else {
        chain = extractAccessChain(callee)
    }
    if (!chain || chain.length === 0) return null

    const root = chain[0]!
    const mods = chain.slice(1)

    if ((root === 'beforeEach' || root === 'afterEach' || root === 'beforeAll' || root === 'afterAll') && mods.length === 0) {
        return 'hook'
    }
    if (root === 'xdescribe' || root === 'xcontext' || root === 'xsuite' || root === 'xit' || root === 'xtest' || root === 'xspecify') {
        return 'skipped'
    }
    if (mods.some(m => m === 'skip' || m === 'todo' || m === 'fixme')) {
        if (root === 'describe' || root === 'context' || root === 'suite' || root === 'it' || root === 'test' || root === 'specify') {
            return 'skipped'
        }
        return null
    }

    // node:test skip option: test('x', { skip: true }, fn)
    for (const arg of call.arguments) {
        const u = unwrapExpr(arg)
        if (ts.isObjectLiteralExpression(u)) {
            for (const prop of u.properties) {
                if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name)) {
                    if ((prop.name.text === 'skip' || prop.name.text === 'todo') && prop.initializer.kind !== ts.SyntaxKind.FalseKeyword) {
                        if (root === 'describe' || root === 'context' || root === 'suite' || root === 'it' || root === 'test' || root === 'specify') {
                            return 'skipped'
                        }
                    }
                }
            }
        }
    }

    if (root === 'test' && mods[0] === 'describe') return 'suite'
    if (root === 'describe' || root === 'context' || root === 'suite') {
        return mods.every(m => m === 'only' || m === 'concurrent' || m === 'sequential' || m === 'shuffle')
            ? 'suite'
            : null
    }
    if (root === 'it' || root === 'test' || root === 'specify') {
        return mods.every(m => m === 'only' || m === 'concurrent' || m === 'sequential' || m === 'fails')
            ? 'test'
            : null
    }
    return null
}

function extractTestCallback(call: ts.CallExpression): ts.ArrowFunction | ts.FunctionExpression | null {
    for (let i = call.arguments.length - 1; i >= 0; i--) {
        const arg = unwrapExpr(call.arguments[i]!)
        if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) {
            return arg
        }
    }
    return null
}

// --- Rule 1: test-rm-no-retry ---

interface FsBindings {
    rmSyncNames: Set<string>
    rmNames: Set<string>
    fsNamespaces: Set<string>
    fsPromisesNamespaces: Set<string>
    nonFsIdentifiers: Set<string>
}

function collectFsBindings(sf: ts.SourceFile): FsBindings {
    const rmSyncNames = new Set<string>(['rmSync'])
    const rmNames = new Set<string>(['rm'])
    const fsNamespaces = new Set<string>(STANDARD_FS_RECEIVERS)
    const fsPromisesNamespaces = new Set<string>(['fsp', 'fsPromises'])
    const nonFsIdentifiers = new Set<string>()

    const recordModuleBindings = (modSpec: string, stmt: ts.ImportDeclaration) => {
        const isFs = FS_MODULES.has(modSpec)
        const isPromisesMod = modSpec === 'fs/promises' || modSpec === 'node:fs/promises'
        const ic = stmt.importClause
        if (!ic) return

        if (ic.name) {
            if (isFs) {
                if (isPromisesMod) fsPromisesNamespaces.add(ic.name.text)
                else fsNamespaces.add(ic.name.text)
            }
            else {
                nonFsIdentifiers.add(ic.name.text)
            }
        }
        if (ic.namedBindings) {
            if (ts.isNamespaceImport(ic.namedBindings)) {
                const name = ic.namedBindings.name.text
                if (isFs) {
                    if (isPromisesMod) fsPromisesNamespaces.add(name)
                    else fsNamespaces.add(name)
                }
                else {
                    nonFsIdentifiers.add(name)
                }
            }
            else if (ts.isNamedImports(ic.namedBindings)) {
                for (const el of ic.namedBindings.elements) {
                    if (el.isTypeOnly) continue
                    const orig = el.propertyName ? el.propertyName.text : el.name.text
                    const local = el.name.text
                    if (isFs) {
                        if (orig === 'rmSync') rmSyncNames.add(local)
                        else if (orig === 'rm') rmNames.add(local)
                        else if (orig === 'promises') fsPromisesNamespaces.add(local)
                    }
                    else {
                        nonFsIdentifiers.add(local)
                    }
                }
            }
        }
    }

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            recordModuleBindings(stmt.moduleSpecifier.text, stmt)
        }
        else if (ts.isFunctionDeclaration(stmt) && stmt.name) {
            // Locally declared `function rm(...)` shadows global/imported rm
            if (stmt.name.text === 'rm' || stmt.name.text === 'rmSync') {
                nonFsIdentifiers.add(stmt.name.text)
            }
        }
    }

    return { rmSyncNames, rmNames, fsNamespaces, fsPromisesNamespaces, nonFsIdentifiers }
}

function matchFsRmCallee(callee: ts.Expression, bindings: FsBindings): string | null {
    const chain = extractAccessChain(callee)
    if (!chain || chain.length === 0) return null

    if (chain.length === 1) {
        const name = chain[0]!
        if (bindings.nonFsIdentifiers.has(name)) return null
        if (bindings.rmSyncNames.has(name)) return name
        if (bindings.rmNames.has(name)) return name
        return null
    }

    if (chain.length === 2) {
        const [obj, prop] = chain
        if (!obj || !prop) return null
        if (bindings.nonFsIdentifiers.has(obj)) return null
        if (prop === 'rmSync' && bindings.fsNamespaces.has(obj)) return `${obj}.${prop}`
        if (prop === 'rm' && (bindings.fsNamespaces.has(obj) || bindings.fsPromisesNamespaces.has(obj))) {
            return `${obj}.${prop}`
        }
        return null
    }

    if (chain.length === 3) {
        const [obj, mid, prop] = chain
        if (!obj || !mid || !prop) return null
        if (bindings.nonFsIdentifiers.has(obj)) return null
        if (mid === 'promises' && prop === 'rm' && bindings.fsNamespaces.has(obj)) {
            return `${obj}.${mid}.${prop}`
        }
    }

    return null
}

function isRecursiveWithoutMaxRetries(optsArg: ts.Expression): boolean {
    const obj = unwrapExpr(optsArg)
    if (!ts.isObjectLiteralExpression(obj)) return false

    let hasRecursiveTrue = false
    for (const prop of obj.properties) {
        if (ts.isSpreadAssignment(prop)) return false
        if (ts.isShorthandPropertyAssignment(prop)) {
            if (prop.name.text === 'maxRetries') return false
            continue
        }
        if (ts.isPropertyAssignment(prop)) {
            const key = getPropertyNameText(prop.name)
            if (key === 'maxRetries') return false
            if (key === 'recursive' && unwrapExpr(prop.initializer).kind === ts.SyntaxKind.TrueKeyword) {
                hasRecursiveTrue = true
            }
        }
    }
    return hasRecursiveTrue
}

function isLoopStatement(node: ts.Node): boolean {
    return (
        ts.isForStatement(node)
        || ts.isForOfStatement(node)
        || ts.isForInStatement(node)
        || ts.isWhileStatement(node)
        || ts.isDoStatement(node)
    )
}

function hasPromiseErrorHandler(call: ts.CallExpression): boolean {
    let cur: ts.Node = call
    while (cur.parent) {
        const p = cur.parent
        if (ts.isParenthesizedExpression(p)) {
            cur = p
            continue
        }
        if (ts.isPropertyAccessExpression(p) && p.expression === cur && p.parent && ts.isCallExpression(p.parent) && p.parent.expression === p) {
            const method = p.name.text
            if (method === 'catch') return true
            if (method === 'then' && p.parent.arguments.length >= 2) return true
            cur = p.parent
            continue
        }
        break
    }
    return false
}

function functionBodyCallsName(body: ts.Node, fnName: string): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee) && callee.text === fnName) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(body)
    return found
}

function isConcreteFunction(node: ts.Node): node is ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration {
    return (
        ts.isFunctionDeclaration(node)
        || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node)
        || ts.isMethodDeclaration(node)
    )
}

function functionBodyHasRetryMechanism(
    fn: ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration,
    fnName: string | null,
): boolean {
    if (!fn.body) return false
    if (fnName && functionBodyCallsName(fn.body, fnName)) return true
    let hasLoopWithCatch = false
    const walk = (n: ts.Node, inLoop: boolean) => {
        if (hasLoopWithCatch) return
        if (n !== fn && isConcreteFunction(n)) return
        const nextLoop = inLoop || isLoopStatement(n)
        if (nextLoop && ts.isTryStatement(n) && n.catchClause) {
            hasLoopWithCatch = true
            return
        }
        ts.forEachChild(n, c => walk(c, nextLoop))
    }
    walk(fn.body, false)
    return hasLoopWithCatch
}

function isWrappedInRetry(call: ts.CallExpression): boolean {
    let sawCatchHandler = hasPromiseErrorHandler(call)
    let prev: ts.Node = call
    let cur: ts.Node | undefined = call.parent

    while (cur) {
        if (ts.isTryStatement(cur) && cur.catchClause && prev === cur.tryBlock) {
            sawCatchHandler = true
        }
        else if (isLoopStatement(cur) && sawCatchHandler) {
            return true
        }
        else if (isConcreteFunction(cur)) {
            const fnName = getEnclosingFunctionName(cur)
            // Recursive retry helper (`try { rmSync(...) } catch { rmRetry(...) }`)
            if (sawCatchHandler && fnName && cur.body && functionBodyCallsName(cur.body, fnName)) {
                return true
            }
            // Named retry/cleanup helper (`rmRetry`, `removeDir`, `cleanupDir`) that actually retries
            if (fnName && RETRY_HELPER_NAME_RE.test(fnName) && functionBodyHasRetryMechanism(cur, fnName)) {
                return true
            }
            break
        }
        prev = cur
        cur = cur.parent
    }

    return false
}

// --- Rule 2: test-git-no-identity ---

type CpCallKind = 'array' | 'shell'

interface ChildProcessBindings {
    directFns: Map<string, CpCallKind>
    namespaces: Set<string>
}

function collectChildProcessBindings(sf: ts.SourceFile): ChildProcessBindings {
    const directFns = new Map<string, CpCallKind>()
    const namespaces = new Set<string>()
    const promisifyNames = new Set<string>(['promisify'])

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const spec = stmt.moduleSpecifier.text
            const ic = stmt.importClause
            if (!ic) continue

            if (spec === 'util' || spec === 'node:util') {
                if (ic.namedBindings && ts.isNamedImports(ic.namedBindings)) {
                    for (const el of ic.namedBindings.elements) {
                        const orig = el.propertyName ? el.propertyName.text : el.name.text
                        if (orig === 'promisify') promisifyNames.add(el.name.text)
                    }
                }
                continue
            }

            if (!CHILD_PROCESS_MODULES.has(spec)) continue

            if (ic.name) namespaces.add(ic.name.text)
            if (ic.namedBindings) {
                if (ts.isNamespaceImport(ic.namedBindings)) {
                    namespaces.add(ic.namedBindings.name.text)
                }
                else if (ts.isNamedImports(ic.namedBindings)) {
                    for (const el of ic.namedBindings.elements) {
                        if (el.isTypeOnly) continue
                        const orig = el.propertyName ? el.propertyName.text : el.name.text
                        const local = el.name.text
                        if (EXEC_ARRAY_FNS.has(orig)) directFns.set(local, 'array')
                        else if (EXEC_SHELL_FNS.has(orig)) directFns.set(local, 'shell')
                    }
                }
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            // Support CommonJS `const { execFileSync } = require('node:child_process')`
            for (const decl of stmt.declarationList.declarations) {
                if (!decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (!ts.isCallExpression(init)) continue
                const callee = unwrapExpr(init.expression)
                if (ts.isIdentifier(callee) && callee.text === 'require' && init.arguments[0]) {
                    const mod = getStringLiteralValue(unwrapExpr(init.arguments[0]))
                    if (!mod || !CHILD_PROCESS_MODULES.has(mod)) continue
                    if (ts.isIdentifier(decl.name)) {
                        namespaces.add(decl.name.text)
                    }
                    else if (ts.isObjectBindingPattern(decl.name)) {
                        for (const el of decl.name.elements) {
                            const orig = el.propertyName
                                ? getPropertyNameText(el.propertyName)
                                : (ts.isIdentifier(el.name) ? el.name.text : null)
                            if (!orig || !ts.isIdentifier(el.name)) continue
                            if (EXEC_ARRAY_FNS.has(orig)) directFns.set(el.name.text, 'array')
                            else if (EXEC_SHELL_FNS.has(orig)) directFns.set(el.name.text, 'shell')
                        }
                    }
                }
            }
        }
    }

    // Track `const execFileAsync = promisify(execFile)` / `promisify(cp.execFile)`
    if (directFns.size > 0 || namespaces.size > 0) {
        const scanPromisify = (n: ts.Node) => {
            if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
                const init = unwrapExpr(n.initializer)
                if (ts.isCallExpression(init) && init.arguments[0]) {
                    const calleeChain = extractAccessChain(init.expression)
                    const isPromisify = calleeChain !== null && (
                        (calleeChain.length === 1 && promisifyNames.has(calleeChain[0]!))
                        || (calleeChain.length === 2 && calleeChain[1] === 'promisify')
                    )
                    if (isPromisify) {
                        const wrappedKind = classifyCpCallee(init.arguments[0], directFns, namespaces)
                        if (wrappedKind) directFns.set(n.name.text, wrappedKind)
                    }
                }
            }
            ts.forEachChild(n, scanPromisify)
        }
        scanPromisify(sf)
    }

    return { directFns, namespaces }
}

function classifyCpCallee(
    expr: ts.Expression,
    directFns: ReadonlyMap<string, CpCallKind>,
    namespaces: ReadonlySet<string>,
): CpCallKind | null {
    const chain = extractAccessChain(expr)
    if (!chain) return null
    if (chain.length === 1) {
        return directFns.get(chain[0]!) ?? null
    }
    if (chain.length === 2 && namespaces.has(chain[0]!)) {
        const prop = chain[1]!
        if (EXEC_ARRAY_FNS.has(prop)) return 'array'
        if (EXEC_SHELL_FNS.has(prop)) return 'shell'
    }
    return null
}

function isGitBinaryArg(expr: ts.Expression): boolean {
    const s = getStringLiteralValue(unwrapExpr(expr))
    if (!s) return false
    return s === 'git' || s === 'git.exe'
}

function tokensHaveGitCommitSubcommand(tokens: readonly (string | null)[]): boolean {
    for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i]
        if (tok === null) continue
        if (GIT_GLOBAL_VALUE_FLAGS.has(tok)) {
            i++ // skip value of -c / -C / --git-dir / etc.
            continue
        }
        if (tok.startsWith('-')) continue
        if (tok === 'commit') return true
        if (KNOWN_NON_COMMIT_GIT_SUBCOMMANDS.has(tok)) return false
        // Unknown first literal (could be a path like '/tmp/repo' in `git('/tmp/repo', 'commit', ...)`):
        // if it looks like a path, keep scanning; otherwise stop to avoid false positives.
        if (tok.includes('/') || tok.includes('\\') || tok === '.' || tok === '..') continue
        return false
    }
    return false
}

function extractArrayTokens(arr: ts.ArrayLiteralExpression): (string | null)[] {
    return arr.elements.map(el => {
        if (ts.isSpreadElement(el) || ts.isOmittedExpression(el)) return null
        return getStringLiteralValue(unwrapExpr(el))
    })
}

function collectLocalGitHelpers(
    sf: ts.SourceFile,
    cp: ChildProcessBindings,
): Map<string, CpCallKind> {
    const helpers = new Map<string, CpCallKind>()

    const inspectFnBody = (body: ts.Node): CpCallKind | null => {
        let found: CpCallKind | null = null
        const walk = (n: ts.Node) => {
            if (found) return
            if (ts.isCallExpression(n)) {
                const cpKind = classifyCpCallee(n.expression, cp.directFns, cp.namespaces)
                if (cpKind === 'array' && n.arguments[0] && isGitBinaryArg(n.arguments[0])) {
                    found = 'array'
                    return
                }
                if (cpKind === 'shell' && n.arguments[0]) {
                    const flat = flattenTemplateWithPlaceholders(n.arguments[0])
                    if (flat && /(?:^|[;&|\n]\s*)git(?:\s|$)/.test(flat)) {
                        found = 'shell'
                        return
                    }
                }
            }
            ts.forEachChild(n, walk)
        }
        walk(body)
        return found
    }

    const scan = (n: ts.Node) => {
        if (ts.isFunctionDeclaration(n) && n.name && n.body) {
            const kind = inspectFnBody(n.body)
            if (kind) helpers.set(n.name.text, kind)
        }
        else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            const init = unwrapExpr(n.initializer)
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                const kind = inspectFnBody(init.body)
                if (kind) helpers.set(n.name.text, kind)
            }
        }
        ts.forEachChild(n, scan)
    }
    scan(sf)
    return helpers
}

function fileConfiguresGitIdentity(sf: ts.SourceFile): boolean {
    let hasUserName = false
    let hasUserEmail = false
    let hasIdentityEnv = false
    let hasUserConfigBlock = false
    let importsGitTestHelper = false

    const inspectText = (value: string) => {
        if (value.includes('user.name')) hasUserName = true
        if (value.includes('user.email')) hasUserEmail = true
        if (value.includes('GIT_AUTHOR_NAME') || value.includes('GIT_COMMITTER_NAME')) {
            hasIdentityEnv = true
        }
        if (value.includes('[user]') && /\bname\s*=/.test(value) && /\bemail\s*=/.test(value)) {
            hasUserConfigBlock = true
        }
    }

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const spec = stmt.moduleSpecifier.text
            const isRelative = spec.startsWith('.') || spec.startsWith('/')
            if (isRelative) {
                if (GIT_TEST_HELPER_SPEC_RE.test(spec) && /(?:git|repo)/i.test(spec)) {
                    importsGitTestHelper = true
                }
                const ic = stmt.importClause
                if (ic?.namedBindings && ts.isNamedImports(ic.namedBindings)) {
                    for (const el of ic.namedBindings.elements) {
                        const orig = el.propertyName ? el.propertyName.text : el.name.text
                        if (GIT_TEST_HELPER_IMPORT_RE.test(orig)) {
                            importsGitTestHelper = true
                        }
                    }
                }
            }
        }
    }

    const walk = (n: ts.Node) => {
        if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n) || ts.isTemplateMiddle(n) || ts.isTemplateTail(n)) {
            inspectText(n.text)
        }
        else if (ts.isIdentifier(n)) {
            if (n.text === 'GIT_AUTHOR_NAME' || n.text === 'GIT_COMMITTER_NAME') {
                hasIdentityEnv = true
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)

    return (hasUserName && hasUserEmail) || hasIdentityEnv || hasUserConfigBlock || importsGitTestHelper
}

function isDirectGitCommitCall(call: ts.CallExpression, cp: ChildProcessBindings): boolean {
    const kind = classifyCpCallee(call.expression, cp.directFns, cp.namespaces)
    if (!kind) return false

    if (kind === 'array') {
        if (!call.arguments[0] || !isGitBinaryArg(call.arguments[0])) return false
        const argsArg = call.arguments[1] ? unwrapExpr(call.arguments[1]) : null
        if (!argsArg || !ts.isArrayLiteralExpression(argsArg)) return false
        return tokensHaveGitCommitSubcommand(extractArrayTokens(argsArg))
    }

    // exec / execSync
    if (!call.arguments[0]) return false
    const flat = flattenTemplateWithPlaceholders(call.arguments[0])
    if (!flat) return false
    return GIT_SHELL_COMMIT_RE.test(flat)
}

function isHelperGitCommitCall(
    call: ts.CallExpression,
    gitHelpers: ReadonlyMap<string, CpCallKind>,
): boolean {
    const callee = unwrapExpr(call.expression)
    if (!ts.isIdentifier(callee)) return false
    const kind = gitHelpers.get(callee.text)
    if (!kind) return false

    if (kind === 'shell') {
        for (const arg of call.arguments) {
            const flat = flattenTemplateWithPlaceholders(arg)
            if (flat && (GIT_HELPER_SHELL_COMMIT_RE.test(flat) || GIT_SHELL_COMMIT_RE.test(flat))) {
                return true
            }
        }
        return false
    }

    // Array/variadic helper: either `git(dir, 'commit', '-m', 'init')` or `git(dir, ['commit', '-m', 'init'])`
    for (const arg of call.arguments) {
        const u = unwrapExpr(arg)
        if (ts.isArrayLiteralExpression(u) && tokensHaveGitCommitSubcommand(extractArrayTokens(u))) {
            return true
        }
    }

    const topTokens = call.arguments.map(arg => getStringLiteralValue(unwrapExpr(arg)))
    return tokensHaveGitCommitSubcommand(topTokens)
}

// --- Rule 3: test-utc-local-date ---

function matchBareIsoDateNode(node: ts.Node): { raw: string, kindLabel: string } | null {
    if (ts.isNewExpression(node)) {
        const callee = unwrapExpr(node.expression)
        if (ts.isIdentifier(callee) && callee.text === 'Date' && node.arguments && node.arguments.length === 1) {
            const arg0 = unwrapExpr(node.arguments[0]!)
            const val = getStringLiteralValue(arg0)
            if (val !== null && BARE_ISO_DATE_RE.test(val)) {
                return { raw: val, kindLabel: `new Date('${val}')` }
            }
            if (ts.isCallExpression(arg0) && arg0.arguments.length === 1) {
                const chain = extractAccessChain(arg0.expression)
                if (chain && chain.length === 2 && chain[0] === 'Date' && chain[1] === 'parse') {
                    const parsedVal = getStringLiteralValue(unwrapExpr(arg0.arguments[0]!))
                    if (parsedVal !== null && BARE_ISO_DATE_RE.test(parsedVal)) {
                        return { raw: parsedVal, kindLabel: `new Date(Date.parse('${parsedVal}'))` }
                    }
                }
            }
        }
        return null
    }
    return null
}

function isPureEpochDateExpression(node: ts.Node): boolean {
    const parent = node.parent
    if (!parent || !ts.isPropertyAccessExpression(parent) || parent.expression !== node) return false
    const prop = parent.name.text
    return prop === 'getTime' || prop === 'valueOf'
}

function subtreeHasExplicitUtcUsage(root: ts.Node): boolean {
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isPropertyAccessExpression(n)) {
            const prop = n.name.text
            if (
                prop === 'toISOString'
                || prop === 'toUTCString'
                || prop.startsWith('getUTC')
                || prop.startsWith('setUTC')
                || (prop === 'UTC' && ts.isIdentifier(unwrapExpr(n.expression)) && (unwrapExpr(n.expression) as ts.Identifier).text === 'Date')
            ) {
                found = true
                return
            }
        }
        else if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
            if (n.text === 'UTC' || n.text === 'Etc/UTC') {
                found = true
                return
            }
        }
        else if (ts.isPropertyAssignment(n)) {
            const key = getPropertyNameText(n.name)
            if (key === 'utc' && unwrapExpr(n.initializer).kind === ts.SyntaxKind.TrueKeyword) {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(root)
    return found
}

function findEnclosingStatement(node: ts.Node): ts.Node | null {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isStatement(cur)) return cur
        cur = cur.parent
    }
    return null
}

// --- Rule 4: test-fixed-sleep ---

function extractPositiveNumericLiteral(expr: ts.Expression): number | null {
    const u = unwrapExpr(expr)
    if (ts.isNumericLiteral(u)) {
        const val = Number(u.text)
        return Number.isFinite(val) && val > 0 ? val : null
    }
    if (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.PlusToken) {
        const op = unwrapExpr(u.operand)
        if (ts.isNumericLiteral(op)) {
            const val = Number(op.text)
            return Number.isFinite(val) && val > 0 ? val : null
        }
    }
    return null
}

function matchFixedSleepNewPromise(node: ts.NewExpression): number | null {
    const callee = unwrapExpr(node.expression)
    if (!ts.isIdentifier(callee) || callee.text !== 'Promise') return null
    if (!node.arguments || node.arguments.length === 0) return null
    const executor = unwrapExpr(node.arguments[0]!)
    if (!ts.isArrowFunction(executor) && !ts.isFunctionExpression(executor)) return null

    let delayMs: number | null = null
    const walk = (n: ts.Node) => {
        if (delayMs !== null) return
        if (ts.isCallExpression(n) && n.arguments.length >= 2) {
            const chain = extractAccessChain(n.expression)
            const isSetTimeout = chain !== null && (
                (chain.length === 1 && chain[0] === 'setTimeout')
                || (chain.length === 2 && (chain[0] === 'globalThis' || chain[0] === 'window' || chain[0] === 'global') && chain[1] === 'setTimeout')
            )
            if (isSetTimeout) {
                const ms = extractPositiveNumericLiteral(n.arguments[1]!)
                if (ms !== null) {
                    delayMs = ms
                    return
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(executor.body)
    return delayMs
}

function isInsidePollingLoopOrWaitHelper(node: ts.Node, testBody: ts.Node): boolean {
    if (node === testBody) return false
    let cur: ts.Node | undefined = node.parent
    while (cur && cur !== testBody) {
        if (isLoopStatement(cur)) return true
        if (ts.isFunctionLike(cur)) {
            const fnName = getEnclosingFunctionName(cur)
            if (fnName && WAIT_HELPER_NAME_RE.test(fnName)) return true
        }
        cur = cur.parent
    }
    return false
}

// --- Public API ---

export function analyzeTestHygieneSource(
    rel: string,
    text: string,
    config?: TestHygieneConfig,
): TestHygieneFinding[] {
    if (config?.enabled === false) return []
    const normFile = normalizePath(rel)
    if (isFileIgnored(normFile, config)) return []

    const checkRmRetry = config?.checkRmRetry ?? true
    const checkGitIdentity = config?.checkGitIdentity ?? true
    const checkUtcDate = config?.checkUtcDate ?? true
    const checkFixedSleep = config?.checkFixedSleep ?? true
    const fixedSleepSeverity: 'error' | 'advisory' = config?.fixedSleepSeverity ?? 'advisory'

    if (!checkRmRetry && !checkGitIdentity && !checkUtcDate && !checkFixedSleep) {
        return []
    }

    const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, getScriptKind(rel))
    const lineOf = (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
    const findings: TestHygieneFinding[] = []

    // Pre-collect file-wide facts for Rules 1 and 2
    const fsBindings = checkRmRetry ? collectFsBindings(sf) : null

    const cpBindings = checkGitIdentity ? collectChildProcessBindings(sf) : null
    const hasChildProcess = Boolean(cpBindings && (cpBindings.directFns.size > 0 || cpBindings.namespaces.size > 0))
    const shouldCheckGitCommits = Boolean(
        checkGitIdentity
        && hasChildProcess
        && !fileConfiguresGitIdentity(sf),
    )
    const gitHelpers = shouldCheckGitCommits && cpBindings
        ? collectLocalGitHelpers(sf, cpBindings)
        : new Map<string, CpCallKind>()

    const testBodyStack: ts.Node[] = []
    const testBodyUtcCache = new Map<ts.Node, boolean>()
    const getTestBodyHasUtc = (body: ts.Node): boolean => {
        const cached = testBodyUtcCache.get(body)
        if (cached !== undefined) return cached
        const res = subtreeHasExplicitUtcUsage(body)
        testBodyUtcCache.set(body, res)
        return res
    }

    const walk = (node: ts.Node, inSkippedTest: boolean): void => {
        // Skip all type-only AST subtrees
        if (
            ts.isTypeNode(node)
            || ts.isInterfaceDeclaration(node)
            || ts.isTypeAliasDeclaration(node)
            || ts.isTypeParameterDeclaration(node)
        ) {
            return
        }

        // Handle test/suite boundaries so we know enclosing test body for Rules 3 & 4
        if (ts.isCallExpression(node)) {
            const testKind = classifyTestCall(node)
            if (testKind === 'skipped') {
                // Still check Rules 1/2/3 inside skipped tests? Skip fixed-sleep inside skipped tests.
                ts.forEachChild(node, c => walk(c, true))
                return
            }
            if (testKind === 'test') {
                const cb = extractTestCallback(node)
                if (cb) {
                    // Visit expression and non-callback arguments normally, then walk callback body with testBody pushed
                    walk(node.expression, inSkippedTest)
                    for (const arg of node.arguments) {
                        if (unwrapExpr(arg) === cb) continue
                        walk(arg, inSkippedTest)
                    }
                    testBodyStack.push(cb.body)
                    try {
                        walk(cb.body, inSkippedTest)
                    }
                    finally {
                        testBodyStack.pop()
                    }
                    return
                }
            }
        }

        // Rule 1: test-rm-no-retry
        if (checkRmRetry && fsBindings && ts.isCallExpression(node) && node.arguments.length >= 2) {
            const rmCallee = matchFsRmCallee(node.expression, fsBindings)
            if (
                rmCallee
                && isRecursiveWithoutMaxRetries(node.arguments[1]!)
                && !isWrappedInRetry(node)
                && !hasArchrayOkComment(sf, text, node)
            ) {
                findings.push({
                    kind: 'test-rm-no-retry',
                    severity: 'error',
                    file: rel,
                    line: lineOf(node.getStart(sf)),
                    detail: `${rmCallee}(..., { recursive: true }) without maxRetries can flake with ENOTEMPTY/EBUSY on Windows CI`,
                    fix: 'Add maxRetries (e.g. { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }) or wrap in a retry helper',
                })
            }
        }

        // Rule 2: test-git-no-identity
        if (shouldCheckGitCommits && cpBindings && ts.isCallExpression(node)) {
            const isCommit = isDirectGitCommitCall(node, cpBindings) || isHelperGitCommitCall(node, gitHelpers)
            if (isCommit && !hasArchrayOkComment(sf, text, node)) {
                findings.push({
                    kind: 'test-git-no-identity',
                    severity: 'error',
                    file: rel,
                    line: lineOf(node.getStart(sf)),
                    detail: 'git commit subprocess invoked without setting user.name/user.email or GIT_AUTHOR_NAME/GIT_COMMITTER_NAME (fails on clean CI runners)',
                    fix: "Pass '-c', 'user.name=test', '-c', 'user.email=test@test' or set git config user.name & user.email in test setup",
                })
            }
        }

        // Rule 3: test-utc-local-date
        if (checkUtcDate && ts.isNewExpression(node)) {
            const bareDate = matchBareIsoDateNode(node)
            if (bareDate && !isPureEpochDateExpression(node)) {
                const stmt = findEnclosingStatement(node)
                const enclosingTestBody = testBodyStack.length > 0 ? testBodyStack[testBodyStack.length - 1]! : null
                const safeByUtc = (stmt !== null && subtreeHasExplicitUtcUsage(stmt))
                    || (enclosingTestBody !== null && getTestBodyHasUtc(enclosingTestBody))
                if (!safeByUtc && !hasArchrayOkComment(sf, text, node)) {
                    findings.push({
                        kind: 'test-utc-local-date',
                        severity: 'error',
                        file: rel,
                        line: lineOf(node.getStart(sf)),
                        detail: `${bareDate.kindLabel} parses date-only ISO strings as UTC midnight, shifting the calendar date on non-UTC machines`,
                        fix: "Use new Date(y, m - 1, d) for local midnight, or append an explicit time/zone (e.g. 'T00:00:00Z') with UTC accessors",
                    })
                }
            }
        }

        // Rule 4: test-fixed-sleep
        if (
            checkFixedSleep
            && !inSkippedTest
            && testBodyStack.length > 0
            && ts.isNewExpression(node)
        ) {
            const delayMs = matchFixedSleepNewPromise(node)
            if (delayMs !== null) {
                const currentTestBody = testBodyStack[testBodyStack.length - 1]!
                if (
                    !isInsidePollingLoopOrWaitHelper(node, currentTestBody)
                    && !hasArchrayOkComment(sf, text, node)
                ) {
                    findings.push({
                        kind: 'test-fixed-sleep',
                        severity: fixedSleepSeverity,
                        file: rel,
                        line: lineOf(node.getStart(sf)),
                        detail: `Fixed ${delayMs}ms sleep (new Promise(r => setTimeout(r, ${delayMs}))) inside test body risks timing flakes on loaded CI`,
                        fix: 'Poll for the expected condition with a waitFor/until helper or use fake timers instead of a fixed sleep',
                    })
                }
            }
        }

        ts.forEachChild(node, c => walk(c, inSkippedTest))
    }

    walk(sf, false)

    findings.sort((a, b) => a.line - b.line || a.kind.localeCompare(b.kind))
    return findings
}

export function analyzeTestHygiene(
    repoRoot: string,
    testFiles?: readonly string[],
    config?: TestHygieneConfig,
): TestHygieneReport {
    if (config?.enabled === false) {
        return {
            filesScanned: 0,
            findings: [],
            errorCount: 0,
            advisoryCount: 0,
            byKind: createEmptyCounts(),
        }
    }

    const files = testFiles ?? listTestFiles(repoRoot)
    const findings: TestHygieneFinding[] = []
    let filesScanned = 0

    for (const rel of files) {
        const normFile = normalizePath(rel)
        if (isFileIgnored(normFile, config)) continue

        let text: string
        try {
            text = fs.readFileSync(path.join(repoRoot, rel), 'utf8')
        }
        catch {
            continue
        }
        filesScanned++
        const fileFindings = analyzeTestHygieneSource(rel, text, config)
        for (const f of fileFindings) {
            findings.push(f)
        }
    }

    findings.sort(
        (a, b) =>
            a.file.localeCompare(b.file)
            || a.line - b.line
            || a.kind.localeCompare(b.kind),
    )

    const byKind = createEmptyCounts()
    let errorCount = 0
    let advisoryCount = 0
    for (const f of findings) {
        byKind[f.kind]++
        if (f.severity === 'error') errorCount++
        else advisoryCount++
    }

    return {
        filesScanned,
        findings,
        errorCount,
        advisoryCount,
        byKind,
    }
}
