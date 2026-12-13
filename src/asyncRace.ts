// Async Lifecycle Race, Wall-Clock Ordering Race & Unserialized Async Mutator Analyzer.
//
// Pure TypeScript AST analyzer (zero runtime/typechecker overhead) targeting three
// high-signal async concurrency hazards with strict low-FP guards:
//   1. stale-write-after-await (error):
//      In a class or stateful controller that already demonstrates lifecycle/epoch
//      awareness (declares and checks a guard like `closed`, `disposed`, `epoch`,
//      `loadSeq`, or `signal.aborted`), an async method mutates state after `await`
//      without checking any guard between the preceding `await` and the mutation.
//   2. wall-clock-race (error):
//      `Date.now()` captured into a variable or state field and compared directly
//      against another state timestamp with `<`, `>`, `<=`, `>=` for concurrency
//      ordering (fails on same-ms collisions & clock adjustments) instead of an
//      epoch/sequence counter. Valid TTL subtractions (`now - prev > TTL`) and
//      deadline/expiry checks (`now > expiresAt`) are ignored.
//   3. unserialized-async-mutator (advisory):
//      In a stateful class, a non-teardown async method reads a state field before
//      `await` and writes the same state field after `await` (read-modify-write
//      across a suspension point) without any serialization wrapper or epoch/CAS guard.

import * as path from 'node:path'
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'

export interface AsyncRaceConfig {
    enabled?: boolean
    ignoreFiles?: readonly string[]
}

export type AsyncRaceKind = 'stale-write-after-await' | 'wall-clock-race' | 'unserialized-async-mutator'

export interface AsyncRaceFinding {
    kind: AsyncRaceKind
    severity: 'error' | 'advisory'
    file: string
    line: number
    owner: string
    method: string
    mutatedField: string
    guardHint?: string
    detail: string
    fix: string
}

export interface AsyncRaceReport {
    findings: AsyncRaceFinding[]
    staleWrites: number
    wallClockRaces: number
    unserializedMutators: number
}

export const EMPTY_ASYNC_RACE_REPORT: AsyncRaceReport = {
    findings: [],
    staleWrites: 0,
    wallClockRaces: 0,
    unserializedMutators: 0,
}

// ─── Constants & Pattern Tables ──────────────────────────────────────────────

const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__|fixtures)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i
const DTS_FILE_RE = /\.d\.[cm]?ts$/i

/** Instance/container-wide lifecycle guard field names (matched after stripping leading `_` or `#`). */
const LIFECYCLE_GUARD_RE = /^(?:closed|isClosed|disposed|isDisposed|destroyed|isDestroyed|aborted|isAborted|stopped|isStopped)$/i

/** Primary lifecycle/epoch guard field names (matched after stripping leading `_` or `#`). */
const GUARD_NAME_RE = /^(?:closed|isClosed|disposed|isDisposed|destroyed|isDestroyed|aborted|isAborted|stopped|isStopped|epoch|activityEpoch|seq|loadSeq|generation|version|revision|runId|turnSeq)$/i

/** Additional camelCase suffix guard names (e.g. `refreshSeq`, `hydrateEpoch`, `loadGen`). */
const GUARD_SUFFIX_RE = /^[a-z][a-zA-Z0-9]*(?:Epoch|Seq|Generation|Gen)$/

/** Guard names that are counter/token-based (as opposed to boolean teardown flags). */
const COUNTER_GUARD_RE = /^(?:epoch|activityEpoch|seq|loadSeq|generation|version|revision|runId|turnSeq)$|^[a-z][a-zA-Z0-9]*(?:Epoch|Seq|Generation|Gen)$/i

/** Guard helper method/function names recognized even when inherited or imported. */
const GUARD_HELPER_NAME_RE = /^(?:isStale|isClosed|isDisposed|isDestroyed|isAborted|isStopped|isAlive|isActive|isCurrent|isCancelled|isCanceled|isRunning|assertAlive|assertOpen|assertNotClosed|assertNotDisposed|assertActive|assertCurrent|checkAlive|checkStale|checkDisposed|checkClosed|checkAborted|ensureAlive|ensureOpen|ensureNotClosed|ensureNotDisposed|throwIfAborted|throwIfClosed|throwIfDisposed|guardAlive|stillAlive|stillCurrent)$/i

/** Teardown / lifecycle-shutdown method names skipped by stale-write & RMW checks. */
const TEARDOWN_METHOD_RE = /^(?:close|dispose|destroy|shutdown|stop|teardown|tearDown|cleanup|cleanUp|abort|cancel|unmount|detach|kill|terminate|deinit|finalize|disconnect|release|reset|clear)(?:All|Async|Now|Gracefully|Force|Sync|State|Session|Client|Host|Connection)?$/i

/** Synchronous wrapper calls whose arrow/function callbacks run immediately in the current flow. */
const SYNC_CALLBACK_WRAPPERS = new Set([
    'batch',
    'runInAction',
    'transaction',
    'untracked',
    'startTransition',
    'unstable_batchedUpdates',
])

/** Serialization wrapper / lock / queue / lane / epoch names for advisory RMW suppression. */
const SERIAL_WRAPPER_RE = /(?:serial|serialize|lane|queue|enqueue|mutex|lock|withLock|runLocked|runExclusive|singleFlight|dedupe|synchronized|atomic|semaphore|barrier|inFlight|epoch)/i

/** Busy-flag / lock / in-flight field names used for manual re-entrancy serialization. */
const BUSY_OR_LOCK_FIELD_RE = /(?:inFlight|loading|busy|running|syncing|locked|lock|mutex|queue|lane|pending|serial|tail|chain|promise|semaphore)/i

/** Cleanup / promise / timer / abort handle fields that are harmless to null/reset. */
const CLEANUP_HANDLE_FIELD_RE = /(?:Promise|InFlight|Pending|Timer|Timeout|Interval|Debounce|Throttle|Lock|Mutex|AbortController|Controller|Unsub|Unsubscribe|Cleanup|Disposer|Handle|Ref)$/i

/** Pure logging, metrics, telemetry, or bookkeeping timestamp fields skipped for stale-write. */
const METRICS_OR_LOG_FIELD_RE = /^(?:stats|metrics|telemetry|counters|logger|log|logs|debug|debugLog|trace|lastUsed|lastUsedAt|lastActiveAt|lastUpdatedAt|lastFetchedAt|lastSyncAt|lastSyncedAt|lastRunAt|lastCheckedAt|lastErrorAt|lastActivityAt|lastPingAt|lastSeenAt|updatedAt|fetchedAt|syncedAt|checkedAt|completedAt|startedAt|finishedAt|errorCount|retryCount|retries|attempts|attemptCount|callCount|requestCount|hitCount|missCount|totalBytes|elapsedMs|durationMs|initialized|inited|booted)$/i
const METRICS_OR_LOG_SUFFIX_RE = /(?:Stats|Metrics|Telemetry|Logger|Counter|DurationMs|ElapsedMs)$|^last[A-Z][a-zA-Z0-9]*At$/

/** Collection methods that mutate their receiver in place. */
const MUTATING_COLLECTION_METHODS = new Set([
    'set', 'delete', 'clear', 'add', 'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin',
])

/** Store-style state setter methods on `this`. */
const STORE_MUTATOR_METHODS = new Set(['setState', 'patch', 'updateState'])

/** Wall-clock deadline/expiry/cooldown/schedule names (valid comparisons against Date.now()). */
const DEADLINE_NAME_RE = /(?:expire|expir|deadline|until|cutoff|cooldown|backoff|retryAt|retryAfter|nextRun|nextCheck|nextTick|nextPoll|nextSync|nextAttempt|dueAt|scheduledAt|validUntil|notBefore|windowStart|windowEnd|resetAt|resumeAt|throttle|debounce|timeout|ttl|budget|threshold|limit|maxAge|minTime|since|endAt|endTime|startTime|closeAt|openAt|keepAlive|lease|grace|staleAfter|freshUntil|waitUntil)/i

/** Variable/field names that look like event timestamps. */
const TIMESTAMP_NAME_RE = /(?:At|Time|Timestamp|Ts|Ms|Date|Clock)$/i

/** Numeric names that are clearly durations/counts/indices rather than epoch-ms timestamps. */
const NON_TIMESTAMP_NUMBER_RE = /(?:count|index|idx|len|length|size|bytes|width|height|port|pid|id|seq|epoch|version|generation|step|attempt|retry|retries|limit|max|min|delay|interval|duration|elapsed|age|ttl|ms$|timeout|offset|delta|diff)/i

const ASSIGN_OPS = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.EqualsToken,
    ts.SyntaxKind.PlusEqualsToken,
    ts.SyntaxKind.MinusEqualsToken,
    ts.SyntaxKind.AsteriskEqualsToken,
    ts.SyntaxKind.SlashEqualsToken,
    ts.SyntaxKind.PercentEqualsToken,
    ts.SyntaxKind.AsteriskAsteriskEqualsToken,
    ts.SyntaxKind.LessThanLessThanEqualsToken,
    ts.SyntaxKind.GreaterThanGreaterThanEqualsToken,
    ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken,
    ts.SyntaxKind.AmpersandEqualsToken,
    ts.SyntaxKind.BarEqualsToken,
    ts.SyntaxKind.CaretEqualsToken,
    ts.SyntaxKind.BarBarEqualsToken,
    ts.SyntaxKind.AmpersandAmpersandEqualsToken,
    ts.SyntaxKind.QuestionQuestionEqualsToken,
])

const ORDERING_COMPARE_OPS = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.LessThanToken,
    ts.SyntaxKind.GreaterThanToken,
    ts.SyntaxKind.LessThanEqualsToken,
    ts.SyntaxKind.GreaterThanEqualsToken,
])

const EQUALITY_OPS = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.EqualsEqualsToken,
    ts.SyntaxKind.EqualsEqualsEqualsToken,
    ts.SyntaxKind.ExclamationEqualsToken,
    ts.SyntaxKind.ExclamationEqualsEqualsToken,
])

// ─── AST & Path Utilities ─────────────────────────────────────────────────────

function normalizePath(p: string): string {
    return p.replace(/\\/g, '/').replace(/^\.\//, '')
}

function isSkippedFile(relPath: string): boolean {
    return TEST_FILE_RE.test(relPath) || DTS_FILE_RE.test(relPath)
}

function globToRegExp(pattern: string): RegExp {
    const escaped = pattern
        .replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*\*/g, '\0')
        .replace(/\*/g, '[^/]*')
        .replace(/\0/g, '.*')
    return new RegExp(`^${escaped}$`)
}

function isIgnoredFile(relPath: string, ignoreFiles?: readonly string[]): boolean {
    if (!ignoreFiles || ignoreFiles.length === 0) return false
    for (const raw of ignoreFiles) {
        const entry = normalizePath(raw)
        if (!entry) continue
        if (relPath === entry) return true
        if (entry.endsWith('/') && relPath.startsWith(entry)) return true
        if (entry.includes('*') && globToRegExp(entry).test(relPath)) return true
    }
    return false
}

function parseSourceFile(file: string, content: string): ts.SourceFile {
    return getParsedSourceFile(file, content)
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
}

function unwrapExpr(node: ts.Expression): ts.Expression {
    let cur = node
    while (true) {
        if (ts.isParenthesizedExpression(cur)) cur = cur.expression
        else if (ts.isAsExpression(cur)) cur = cur.expression
        else if (ts.isSatisfiesExpression(cur)) cur = cur.expression
        else if (ts.isTypeAssertionExpression(cur)) cur = cur.expression
        else if (ts.isNonNullExpression(cur)) cur = cur.expression
        else break
    }
    return cur
}

function stripLeadingSigil(name: string): string {
    if (name.startsWith('#') || name.startsWith('_')) return name.slice(1)
    return name
}

function getPropertyNameText(name: ts.PropertyName | ts.MemberName): string | null {
    if (ts.isIdentifier(name) || ts.isPrivateIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) {
        return name.text
    }
    return null
}

function isFunctionLikeNode(node: ts.Node): node is ts.FunctionLikeDeclaration {
    return ts.isFunctionDeclaration(node)
        || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node)
        || ts.isMethodDeclaration(node)
        || ts.isGetAccessorDeclaration(node)
        || ts.isSetAccessorDeclaration(node)
        || ts.isConstructorDeclaration(node)
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return Boolean(mods?.some(m => m.kind === kind))
}

function isAsyncFunction(node: ts.Node): boolean {
    return hasModifier(node, ts.SyntaxKind.AsyncKeyword)
}

function isThisRef(expr: ts.Expression): boolean {
    return unwrapExpr(expr).kind === ts.SyntaxKind.ThisKeyword
}

/** Extracts `prop` from `this.prop` or `this.#prop` (returns null otherwise). */
function getThisPropertyName(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isPropertyAccessExpression(u) && isThisRef(u.expression)) {
        return u.name.text
    }
    return null
}

/** Extracts root `this.<prop>` even for nested access like `this.map.get` or `this.obj.nested`. */
function getRootThisPropertyName(expr: ts.Expression): string | null {
    let cur = unwrapExpr(expr)
    while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) {
        if (ts.isPropertyAccessExpression(cur) && isThisRef(cur.expression)) {
            return cur.name.text
        }
        cur = unwrapExpr(cur.expression)
    }
    return null
}

function isLifecycleGuardName(rawName: string): boolean {
    return LIFECYCLE_GUARD_RE.test(stripLeadingSigil(rawName))
}

function isGuardName(rawName: string): boolean {
    const clean = stripLeadingSigil(rawName)
    return GUARD_NAME_RE.test(clean) || GUARD_SUFFIX_RE.test(clean)
}

function isCounterGuardName(rawName: string): boolean {
    return COUNTER_GUARD_RE.test(stripLeadingSigil(rawName))
}

function isAbortRelatedName(rawName: string): boolean {
    const clean = stripLeadingSigil(rawName)
    return /^(?:abort|abortController|abortSignal|signal|ac|cancelController|cancelSignal)$/i.test(clean)
        || /(?:AbortController|AbortSignal)$/i.test(clean)
}

function getRootIdentifierName(expr: ts.Expression): string | null {
    let cur = unwrapExpr(expr)
    while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) {
        cur = unwrapExpr(cur.expression)
    }
    return ts.isIdentifier(cur) ? cur.text : null
}

function isAbortInitExpr(expr: ts.Expression | undefined): boolean {
    if (!expr) return false
    const u = unwrapExpr(expr)
    if (ts.isNewExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee) && callee.text === 'AbortController') return true
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === 'AbortSignal') {
            return true
        }
    }
    if (ts.isPropertyAccessExpression(u) && u.name.text === 'signal') {
        const recv = unwrapExpr(u.expression)
        if (ts.isIdentifier(recv) && isAbortRelatedName(recv.text)) return true
        if (ts.isPropertyAccessExpression(recv) && isAbortRelatedName(recv.name.text)) return true
    }
    return false
}

function isAbortTypeNode(typeNode: ts.TypeNode | undefined): boolean {
    if (!typeNode) return false
    let found = false
    const walk = (n: ts.Node) => {
        if (found) return
        if (ts.isTypeReferenceNode(n)) {
            const name = ts.isIdentifier(n.typeName)
                ? n.typeName.text
                : ts.isQualifiedName(n.typeName)
                    ? n.typeName.right.text
                    : null
            if (name === 'AbortSignal' || name === 'AbortController') {
                found = true
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(typeNode)
    return found
}

function bindingHasAbortName(binding: ts.BindingName): boolean {
    if (ts.isIdentifier(binding)) return isAbortRelatedName(binding.text)
    if (ts.isObjectBindingPattern(binding) || ts.isArrayBindingPattern(binding)) {
        for (const el of binding.elements) {
            if (ts.isBindingElement(el)) {
                if (el.propertyName) {
                    const propName = getPropertyNameText(el.propertyName)
                    if (propName && isAbortRelatedName(propName)) return true
                }
                if (bindingHasAbortName(el.name)) return true
            }
        }
    }
    return false
}

function callableHasLocalAbort(callable: AsyncCallable): boolean {
    for (const p of callable.node.parameters) {
        if (bindingHasAbortName(p.name) || isAbortTypeNode(p.type)) return true
    }
    let foundLocal = false
    walkSameFunction(callable.body, (n) => {
        if (foundLocal) return false
        if (ts.isVariableDeclaration(n)) {
            if (isAbortTypeNode(n.type) || isAbortInitExpr(n.initializer)) {
                foundLocal = true
                return false
            }
        }
    })
    return foundLocal
}

function isInsideVariableDeclInitializer(node: ts.Node): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isVariableDeclaration(cur)) return true
        if (ts.isStatement(cur) || isFunctionLikeNode(cur) || ts.isClassLike(cur)) return false
        cur = cur.parent
    }
    return false
}

function isMetricsOrLogField(rawName: string): boolean {
    const clean = stripLeadingSigil(rawName)
    return METRICS_OR_LOG_FIELD_RE.test(clean) || METRICS_OR_LOG_SUFFIX_RE.test(clean)
}

function isNullishOrFalseLiteral(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (u.kind === ts.SyntaxKind.NullKeyword || u.kind === ts.SyntaxKind.FalseKeyword) return true
    if (ts.isIdentifier(u) && u.text === 'undefined') return true
    return false
}

function isBooleanOrNullLiteral(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (
        u.kind === ts.SyntaxKind.TrueKeyword
        || u.kind === ts.SyntaxKind.FalseKeyword
        || u.kind === ts.SyntaxKind.NullKeyword
    ) {
        return true
    }
    if (ts.isIdentifier(u) && u.text === 'undefined') return true
    return false
}

function isDateNowCall(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u) || u.arguments.length !== 0) return false
    const callee = unwrapExpr(u.expression)
    return ts.isPropertyAccessExpression(callee)
        && ts.isIdentifier(callee.expression)
        && callee.expression.text === 'Date'
        && callee.name.text === 'now'
}

function isSyncCallbackWrapperCall(call: ts.CallExpression): boolean {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee)) return SYNC_CALLBACK_WRAPPERS.has(callee.text)
    if (ts.isPropertyAccessExpression(callee)) return SYNC_CALLBACK_WRAPPERS.has(callee.name.text)
    return false
}

function getCalleeName(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) return u.text
    if (ts.isPropertyAccessExpression(u)) return u.name.text
    return null
}

function isSerialWrapperCall(call: ts.CallExpression): boolean {
    const callee = unwrapExpr(call.expression)
    if (ts.isIdentifier(callee) && SERIAL_WRAPPER_RE.test(callee.text)) return true
    if (ts.isPropertyAccessExpression(callee)) {
        if (SERIAL_WRAPPER_RE.test(callee.name.text)) return true
        const recvName = getCalleeName(callee.expression)
        if (recvName && SERIAL_WRAPPER_RE.test(recvName)) return true
    }
    return false
}

/** Walks an AST subtree without descending into nested function/class bodies or type nodes. */
function walkSameFunction(root: ts.Node, visit: (node: ts.Node) => boolean | void): void {
    const step = (node: ts.Node) => {
        if (ts.isTypeNode(node)) return
        if (node !== root && (isFunctionLikeNode(node) || ts.isClassLike(node))) return
        if (visit(node) === false) return
        ts.forEachChild(node, step)
    }
    step(root)
}

function nodeContainsAwait(root: ts.Node): boolean {
    let found = false
    walkSameFunction(root, (n) => {
        if (found) return false
        if (ts.isAwaitExpression(n) || (ts.isForOfStatement(n) && Boolean(n.awaitModifier))) {
            found = true
            return false
        }
    })
    return found
}

function definitelyTerminates(stmt: ts.Statement): boolean {
    if (
        ts.isReturnStatement(stmt)
        || ts.isThrowStatement(stmt)
        || ts.isBreakStatement(stmt)
        || ts.isContinueStatement(stmt)
    ) {
        return true
    }
    if (ts.isBlock(stmt)) {
        for (const s of stmt.statements) {
            if (definitelyTerminates(s)) return true
        }
        return false
    }
    if (ts.isIfStatement(stmt)) {
        return Boolean(stmt.elseStatement)
            && definitelyTerminates(stmt.thenStatement)
            && definitelyTerminates(stmt.elseStatement!)
    }
    if (ts.isTryStatement(stmt)) {
        if (stmt.finallyBlock && definitelyTerminates(stmt.finallyBlock)) return true
        if (definitelyTerminates(stmt.tryBlock)) {
            if (!stmt.catchClause) return true
            return definitelyTerminates(stmt.catchClause.block)
        }
        return false
    }
    if (ts.isSwitchStatement(stmt)) {
        let hasDefault = false
        for (const clause of stmt.caseBlock.clauses) {
            if (ts.isDefaultClause(clause)) hasDefault = true
            let clauseTerminates = false
            for (const s of clause.statements) {
                if (definitelyTerminates(s)) {
                    clauseTerminates = true
                    break
                }
            }
            if (!clauseTerminates) return false
        }
        return hasDefault
    }
    return false
}

// ─── Container Representation (Class / Module / Closure Controller) ──────────

type ContainerKind = 'class' | 'module' | 'closure'

interface AsyncCallable {
    name: string
    node: ts.FunctionLikeDeclaration
    body: ts.Block | ts.Expression
    isPrivate: boolean
    wrappedInSerial: boolean
}

interface SyncCallable {
    name: string
    node: ts.FunctionLikeDeclaration
    body: ts.Block | ts.Expression
}

interface StatefulContainer {
    kind: ContainerKind
    owner: string
    node: ts.Node
    /** All state/member field names belonging to this container. */
    stateFields: Set<string>
    /** All declared guard field names (lifecycle + scoped) that pass validity checks. */
    guardFields: Set<string>
    /** Instance/container-wide lifecycle guard fields (closed, disposed, stopped, destroyed, aborted). */
    lifecycleGuardFields: Set<string>
    /** Scoped epoch/sequence guard fields (historyGen, rewindEpoch, loadSeq, epoch, seq, etc.). */
    scopedGuardFields: Set<string>
    /** Persistent abort controller/signal fields owned by the container (e.g. this.abortController, this.signal). */
    persistentAbortFields: Set<string>
    /** Lifecycle guard fields that are actively checked in at least one conditional in this container. */
    checkedLifecycleGuards: Set<string>
    /** Scoped epoch/seq guard fields that are actively checked in at least one conditional in this container. */
    checkedScopedGuards: Set<string>
    /** Whether the container checks `.aborted` / `.throwIfAborted()` on one of its persistent abort fields. */
    checkedPersistentAbort: boolean
    /** Whether the container has any container-wide lifecycle guard (lifecycle field or persistent abort). */
    hasLifecycleGuard: boolean
    /** Class/container helper methods or getters that check a guard field. */
    guardHelperMethods: Set<string>
    /** Map from guard helper method/getter name to the scoped epoch/seq guard fields it checks. */
    guardHelperScopedFields: Map<string, Set<string>>
    /** All async methods/functions in this container. */
    asyncCallables: AsyncCallable[]
    /** All sync methods/functions in this container (for guard detection & Date.now tracking). */
    syncCallables: SyncCallable[]
    /** Class/module fields known to be assigned raw `Date.now()`. */
    dateNowFields: Set<string>
    /** Fields directly awaited as promise/lock handles (`await this.saving`, `while (this.saving) await this.saving`). */
    awaitedPromiseFields: Set<string>
    /** Class-only: private/`_`-prefixed methods called ONLY inside a serialization wrapper. */
    callerSerializedMethods: Set<string>
}

// ─── Field & Guard Discovery ─────────────────────────────────────────────────

function isStateRefForContainer(
    expr: ts.Expression,
    containerKind: ContainerKind,
    scopeFields: ReadonlySet<string>,
    shadowedLocals?: ReadonlySet<string>,
): string | null {
    const u = unwrapExpr(expr)
    if (containerKind === 'class') {
        return getThisPropertyName(u)
    }
    if (ts.isIdentifier(u) && scopeFields.has(u.text) && !shadowedLocals?.has(u.text)) {
        return u.text
    }
    return null
}

function isAbortAbortedAccess(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isPropertyAccessExpression(u)) return false
    if (u.name.text !== 'aborted') return false
    const recv = unwrapExpr(u.expression)
    if (ts.isIdentifier(recv)) return /signal|abort|ac$/i.test(recv.text)
    if (ts.isPropertyAccessExpression(recv)) return /signal|abort|ac$/i.test(recv.name.text)
    return true
}

function isThrowIfAbortedCall(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const name = getCalleeName(u.expression)
    return name === 'throwIfAborted'
}

/** Recognizes VS Code / Monaco `CancellationToken` `.isCancellationRequested` checks. */
function isCancellationRequestedAccess(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    return ts.isPropertyAccessExpression(u) && u.name.text === 'isCancellationRequested'
}

/**
 * Extracts a container state field from a chained assignment expression, e.g.
 * `this._currentRequestCts = new CancellationTokenSource()` -> `'_currentRequestCts'`.
 */
function extractAssignedStateField(
    expr: ts.Expression,
    containerKind: ContainerKind,
    stateFields: ReadonlySet<string>,
    shadowedLocals?: ReadonlySet<string>,
): string | null {
    let cur = unwrapExpr(expr)
    while (ts.isBinaryExpression(cur) && cur.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const lhsField = isStateRefForContainer(cur.left, containerKind, stateFields, shadowedLocals)
        if (lhsField) return lhsField
        cur = unwrapExpr(cur.right)
    }
    return null
}

function canonicalAccessChain(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (u.kind === ts.SyntaxKind.ThisKeyword) return 'this'
    if (ts.isIdentifier(u)) return u.text
    if (ts.isPropertyAccessExpression(u)) {
        const base = canonicalAccessChain(u.expression)
        if (!base) return null
        return `${base}.${u.name.text}`
    }
    return null
}

/**
 * Canonicalizes a pure snapshot expression captured before `await` so post-`await`
 * comparisons like `modelVersionId !== model.getVersionId()` or `v !== doc.version`
 * are recognized as valid stale-write guards.
 */
function canonicalSnapshotExpr(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isCallExpression(u) && u.arguments.length === 0) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            const chain = canonicalAccessChain(callee)
            if (!chain) return null
            if (chain === 'Date.now' || chain === 'performance.now' || chain === 'Math.random') return null
            return `call:${chain}()`
        }
        if (ts.isIdentifier(callee) && /(?:version|revision|epoch|seq|gen|generation|snapshot|state|token|current|model)/i.test(callee.text)) {
            return `call:${callee.text}()`
        }
        return null
    }
    if (ts.isPropertyAccessExpression(u) && !isThisRef(u.expression)) {
        const chain = canonicalAccessChain(u)
        if (!chain) return null
        return `prop:${chain}`
    }
    return null
}

type GuardPolarity = 'none' | 'any' | 'stale' | 'fresh'

interface TokenRef {
    field: string
    capturedAtAwait: number
}

interface SnapshotExprRef {
    key: string
    capturedAtAwait: number
}

function flipGuardPolarity(p: GuardPolarity): GuardPolarity {
    if (p === 'stale') return 'fresh'
    if (p === 'fresh') return 'stale'
    return p
}

function combineGuardPolarity(a: GuardPolarity, b: GuardPolarity): GuardPolarity {
    if (a === 'any' || b === 'any') return 'any'
    if (a === 'none') return b
    if (b === 'none') return a
    if (a === b) return a
    return 'any'
}

interface GuardExprContext {
    containerKind: ContainerKind
    guardFields: ReadonlySet<string>
    guardHelperMethods: ReadonlySet<string>
    snapshotVars?: ReadonlySet<string>
    localGuardFns?: ReadonlySet<string>
    tokenComparisons?: ReadonlyMap<string, TokenRef> // localVar -> { field, capturedAtAwait }
    snapshotExprs?: ReadonlyMap<string, SnapshotExprRef> // localVar -> { key, capturedAtAwait }
    awaitCount?: number
    ignoreAwaitCount?: boolean
    shadowedLocals?: ReadonlySet<string>
}

function isEqualityMismatchOp(op: ts.SyntaxKind): boolean {
    return op === ts.SyntaxKind.ExclamationEqualsToken || op === ts.SyntaxKind.ExclamationEqualsEqualsToken
}

/**
 * Evaluates whether an expression checks a guard and with what polarity:
 * - `'stale'`: truthy when cancelled/stale (`token.isCancellationRequested`, `tok !== this._cts`, `ver !== model.getVersionId()`)
 * - `'fresh'`: truthy when still current (`!token.isCancellationRequested`, `tok === this._cts`, `ver === model.getVersionId()`)
 * - `'any'`: general guard expression (`this.closed`, `ep !== this.epoch`, `signal.aborted`, `this.isStale()`)
 * - `'none'`: not a guard expression
 */
function exprGuardPolarity(expr: ts.Node, ctx: GuardExprContext): GuardPolarity {
    const evalNode = (node: ts.Node): GuardPolarity => {
        if (ts.isTypeNode(node)) return 'none'
        const u = ts.isExpression(node) ? unwrapExpr(node) : node

        // Negation flips stale <-> fresh
        if (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.ExclamationToken) {
            return flipGuardPolarity(evalNode(u.operand))
        }

        // Logical composition
        if (ts.isBinaryExpression(u)) {
            const op = u.operatorToken.kind
            if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
                return combineGuardPolarity(evalNode(u.left), evalNode(u.right))
            }

            // Equality comparison: identity-token (`tok !== this._cts`) or version-snapshot (`ver !== model.getVersionId()`)
            if (EQUALITY_OPS.has(op)) {
                const l = unwrapExpr(u.left)
                const r = unwrapExpr(u.right)
                const polarity: GuardPolarity = isEqualityMismatchOp(op) ? 'stale' : 'fresh'

                if (ctx.tokenComparisons && ctx.tokenComparisons.size > 0) {
                    const checkTokenPair = (a: ts.Expression, b: ts.Expression): boolean => {
                        if (!ts.isIdentifier(a)) return false
                        const ref = ctx.tokenComparisons!.get(a.text)
                        if (!ref) return false
                        if (!ctx.ignoreAwaitCount && ctx.awaitCount !== undefined && ctx.awaitCount <= ref.capturedAtAwait) {
                            return false
                        }
                        if (ctx.containerKind === 'class') {
                            return getThisPropertyName(b) === ref.field
                        }
                        return ts.isIdentifier(b) && b.text === ref.field && !ctx.shadowedLocals?.has(b.text)
                    }
                    if (checkTokenPair(l, r) || checkTokenPair(r, l)) {
                        return polarity
                    }
                }

                if (ctx.snapshotExprs && ctx.snapshotExprs.size > 0) {
                    const checkSnapPair = (a: ts.Expression, b: ts.Expression): boolean => {
                        if (!ts.isIdentifier(a)) return false
                        const ref = ctx.snapshotExprs!.get(a.text)
                        if (!ref) return false
                        if (!ctx.ignoreAwaitCount && ctx.awaitCount !== undefined && ctx.awaitCount <= ref.capturedAtAwait) {
                            return false
                        }
                        return canonicalSnapshotExpr(b) === ref.key
                    }
                    if (checkSnapPair(l, r) || checkSnapPair(r, l)) {
                        return polarity
                    }
                }
            }
        }

        // VS Code / Monaco `CancellationToken` `.isCancellationRequested`
        if (ts.isPropertyAccessExpression(u) && isCancellationRequestedAccess(u)) {
            return 'stale'
        }

        // Fallback: classic guard scan across subtree (lifecycle/epoch fields, signal.aborted, guard helpers, snapshot vars)
        let foundClassic = false
        walkSameFunction(u, (n) => {
            if (foundClassic) return false

            // 1. Direct guard field read (`this.closed`, `this.epoch`, module `disposed`)
            if (ts.isExpression(n)) {
                const ref = isStateRefForContainer(n, ctx.containerKind, ctx.guardFields, ctx.shadowedLocals)
                if (ref && ctx.guardFields.has(ref)) {
                    foundClassic = true
                    return false
                }
            }

            // 2. AbortSignal `.aborted`, `.throwIfAborted()`, or nested `.isCancellationRequested`
            if (ts.isPropertyAccessExpression(n) && (isAbortAbortedAccess(n) || isCancellationRequestedAccess(n))) {
                foundClassic = true
                return false
            }
            if (ts.isCallExpression(n) && isThrowIfAbortedCall(n)) {
                foundClassic = true
                return false
            }

            // 3. Guard helper method/getter call (`this.isStale(...)`, `this.assertAlive()`, `checkAlive()`)
            if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                if (ctx.containerKind === 'class' && ts.isPropertyAccessExpression(callee) && isThisRef(callee.expression)) {
                    const name = callee.name.text
                    if (ctx.guardHelperMethods.has(name) || GUARD_HELPER_NAME_RE.test(stripLeadingSigil(name))) {
                        foundClassic = true
                        return false
                    }
                }
                else if (ts.isIdentifier(callee)) {
                    if (
                        ctx.guardHelperMethods.has(callee.text)
                        || ctx.localGuardFns?.has(callee.text)
                        || GUARD_HELPER_NAME_RE.test(stripLeadingSigil(callee.text))
                    ) {
                        foundClassic = true
                        return false
                    }
                }
                else if (ts.isPropertyAccessExpression(callee)) {
                    if (GUARD_HELPER_NAME_RE.test(stripLeadingSigil(callee.name.text))) {
                        foundClassic = true
                        return false
                    }
                }
            }

            // 4. Guard getter property (`this.isAlive`, `this.isStale`)
            if (ctx.containerKind === 'class' && ts.isPropertyAccessExpression(n) && isThisRef(n.expression)) {
                if (ctx.guardHelperMethods.has(n.name.text)) {
                    foundClassic = true
                    return false
                }
            }

            // 5. Snapshot variable compared in conditional (`ep !== this.epoch` or `if (!alive)`)
            if (ts.isIdentifier(n) && ctx.snapshotVars?.has(n.text)) {
                foundClassic = true
                return false
            }
        })
        return foundClassic ? 'any' : 'none'
    }

    return evalNode(expr)
}

/**
 * Checks whether an expression checks a guard field, `.aborted`, `.isCancellationRequested`,
 * a snapshot variable, a guard helper method, a local guard closure, a pre-await identity token,
 * or a pre-await version/snapshot expression.
 */
function exprChecksGuard(expr: ts.Node, ctx: GuardExprContext): boolean {
    return exprGuardPolarity(expr, ctx) !== 'none'
}

/** Collects local aliases initialized directly from a container's persistent abort controller/signal. */
function collectPersistentAbortAliases(
    root: ts.Node,
    containerKind: ContainerKind,
    persistentAbortFields: ReadonlySet<string>,
    shadowedLocals?: ReadonlySet<string>,
): Set<string> {
    const aliases = new Set<string>()
    if (persistentAbortFields.size === 0) return aliases

    const exprRefsPersistentAbort = (expr: ts.Expression): boolean => {
        if (containerKind === 'class') {
            const rootProp = getRootThisPropertyName(expr)
            return Boolean(rootProp && persistentAbortFields.has(rootProp))
        }
        const rootId = getRootIdentifierName(expr)
        return Boolean(rootId && persistentAbortFields.has(rootId) && !shadowedLocals?.has(rootId))
    }

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isVariableDeclaration(n) && n.initializer && exprRefsPersistentAbort(n.initializer)) {
            if (ts.isIdentifier(n.name)) {
                aliases.add(n.name.text)
            }
            else if (ts.isObjectBindingPattern(n.name)) {
                for (const el of n.name.elements) {
                    if (ts.isBindingElement(el) && ts.isIdentifier(el.name)) {
                        const propName = el.propertyName ? getPropertyNameText(el.propertyName) : el.name.text
                        if (propName && isAbortRelatedName(propName)) {
                            aliases.add(el.name.text)
                        }
                    }
                }
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(root)
    return aliases
}

/** Checks whether an `.aborted` access or `.throwIfAborted()` call targets a container-owned persistent abort field. */
function isPersistentAbortCheck(
    node: ts.PropertyAccessExpression | ts.CallExpression,
    containerKind: ContainerKind,
    persistentAbortFields: ReadonlySet<string>,
    persistentAbortAliases: ReadonlySet<string>,
    shadowedLocals?: ReadonlySet<string>,
): boolean {
    if (persistentAbortFields.size === 0) return false
    let recv: ts.Expression | null = null
    if (ts.isPropertyAccessExpression(node)) {
        recv = node.expression
    }
    else {
        const callee = unwrapExpr(node.expression)
        if (ts.isPropertyAccessExpression(callee)) recv = callee.expression
    }
    if (!recv) return false

    if (containerKind === 'class') {
        const rootProp = getRootThisPropertyName(recv)
        if (rootProp && persistentAbortFields.has(rootProp)) return true
        const rootId = getRootIdentifierName(recv)
        if (rootId && persistentAbortAliases.has(rootId)) return true
        return false
    }
    const rootId = getRootIdentifierName(recv)
    if (!rootId) return false
    if (persistentAbortAliases.has(rootId)) return true
    return persistentAbortFields.has(rootId) && !shadowedLocals?.has(rootId)
}

/** Returns guard fields and abort checks read in a conditional/guard context (not just assigning them). */
function collectCheckedGuardsInNode(
    root: ts.Node,
    containerKind: ContainerKind,
    candidateGuards: ReadonlySet<string>,
    persistentAbortFields: ReadonlySet<string> = new Set(),
    shadowedLocals?: ReadonlySet<string>,
    sameFunctionOnly = false,
): { checkedFields: Set<string>, checkedPersistentAbort: boolean, checkedLocalAbort: boolean } {
    const checkedFields = new Set<string>()
    let checkedPersistentAbort = false
    let checkedLocalAbort = false
    const persistentAbortAliases = collectPersistentAbortAliases(root, containerKind, persistentAbortFields, shadowedLocals)

    const recordAbortNode = (node: ts.PropertyAccessExpression | ts.CallExpression) => {
        if (isPersistentAbortCheck(node, containerKind, persistentAbortFields, persistentAbortAliases, shadowedLocals)) {
            checkedPersistentAbort = true
        }
        else {
            checkedLocalAbort = true
        }
    }

    const scanCond = (cond: ts.Node) => {
        walkSameFunction(cond, (n) => {
            if (ts.isPropertyAccessExpression(n) && isAbortAbortedAccess(n)) {
                recordAbortNode(n)
            }
            if (ts.isCallExpression(n) && isThrowIfAbortedCall(n)) {
                recordAbortNode(n)
            }
            if (ts.isExpression(n)) {
                const ref = isStateRefForContainer(n, containerKind, candidateGuards, shadowedLocals)
                if (ref && candidateGuards.has(ref)) {
                    checkedFields.add(ref)
                }
            }
        })
    }

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (sameFunctionOnly && n !== root && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isIfStatement(n)) {
            scanCond(n.expression)
        }
        else if (ts.isConditionalExpression(n)) {
            scanCond(n.condition)
        }
        else if (ts.isWhileStatement(n) || ts.isDoStatement(n)) {
            scanCond(n.expression)
        }
        else if (ts.isForStatement(n) && n.condition) {
            scanCond(n.condition)
        }
        else if (ts.isBinaryExpression(n)) {
            const op = n.operatorToken.kind
            if (
                op === ts.SyntaxKind.AmpersandAmpersandToken
                || op === ts.SyntaxKind.BarBarToken
                || EQUALITY_OPS.has(op)
                || ORDERING_COMPARE_OPS.has(op)
            ) {
                scanCond(n)
            }
        }
        else if (ts.isPrefixUnaryExpression(n) && n.operator === ts.SyntaxKind.ExclamationToken) {
            scanCond(n.operand)
        }
        else if (ts.isReturnStatement(n) && n.expression) {
            scanCond(n.expression)
        }
        else if (ts.isCallExpression(n) && isThrowIfAbortedCall(n)) {
            recordAbortNode(n)
        }
        ts.forEachChild(n, walk)
    }
    walk(root)
    return { checkedFields, checkedPersistentAbort, checkedLocalAbort }
}

/** Collects parameter/local names declared directly in a function (to avoid shadowing module vars). */
function collectLocalShadowedNames(fn: ts.FunctionLikeDeclaration): Set<string> {
    const names = new Set<string>()
    const addBinding = (b: ts.BindingName) => {
        if (ts.isIdentifier(b)) {
            names.add(b.text)
        }
        else if (ts.isObjectBindingPattern(b) || ts.isArrayBindingPattern(b)) {
            for (const el of b.elements) {
                if (ts.isBindingElement(el)) addBinding(el.name)
            }
        }
    }
    for (const p of fn.parameters) addBinding(p.name)
    if (fn.body) {
        walkSameFunction(fn.body, (n) => {
            if (ts.isVariableDeclaration(n)) addBinding(n.name)
        })
    }
    return names
}

/** Determines whether a candidate guard field is a genuine lifecycle/epoch guard (not e.g. `version = "1.0.0"`). */
function isValidGuardField(
    name: string,
    initNode: ts.Expression | undefined,
    mutatedFields: ReadonlySet<string>,
    comparedWithLocal: ReadonlySet<string>,
): boolean {
    const clean = stripLeadingSigil(name)
    // Boolean teardown flags are always valid guard names
    if (!isCounterGuardName(clean)) return true
    // `version` and `revision` can be static metadata strings (`version = '1.0.0'`);
    // require numeric/mutated/snapshot usage so static version strings never trigger.
    if (/^(?:version|revision)$/i.test(clean)) {
        if (initNode && (ts.isStringLiteral(unwrapExpr(initNode)) || ts.isNoSubstitutionTemplateLiteral(unwrapExpr(initNode)))) {
            return false
        }
        return mutatedFields.has(name) || comparedWithLocal.has(name) || Boolean(initNode && ts.isNumericLiteral(unwrapExpr(initNode)))
    }
    // Suffix-matched names (`refreshSeq`, `loadEpoch`) also require numeric init, mutation, or local comparison
    if (!GUARD_NAME_RE.test(clean) && GUARD_SUFFIX_RE.test(clean)) {
        if (initNode && (ts.isStringLiteral(unwrapExpr(initNode)) || ts.isNoSubstitutionTemplateLiteral(unwrapExpr(initNode)))) {
            return false
        }
        return mutatedFields.has(name) || comparedWithLocal.has(name) || Boolean(initNode && ts.isNumericLiteral(unwrapExpr(initNode)))
    }
    return true
}

function collectClassContainers(sf: ts.SourceFile): StatefulContainer[] {
    const containers: StatefulContainer[] = []

    const visitClass = (cls: ts.ClassLikeDeclaration, fallbackName?: string) => {
        const owner = cls.name?.text ?? fallbackName ?? '<anonymous-class>'
        const stateFields = new Set<string>()
        const persistentAbortFields = new Set<string>()
        const propInits = new Map<string, ts.Expression>()
        const mutatedFields = new Set<string>()
        const comparedWithLocal = new Set<string>()
        const dateNowFields = new Set<string>()
        const awaitedPromiseFields = new Set<string>()
        const asyncCallables: AsyncCallable[] = []
        const syncCallables: SyncCallable[] = []

        // Collect declared properties and methods
        for (const member of cls.members) {
            if (ts.isPropertyDeclaration(member)) {
                const name = getPropertyNameText(member.name)
                if (!name) continue
                const init = member.initializer ? unwrapExpr(member.initializer) : undefined
                if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
                    const isPriv = hasModifier(member, ts.SyntaxKind.PrivateKeyword) || name.startsWith('_') || name.startsWith('#')
                    if (isAsyncFunction(init)) {
                        asyncCallables.push({ name, node: init, body: init.body, isPrivate: isPriv, wrappedInSerial: false })
                    }
                    else {
                        syncCallables.push({ name, node: init, body: init.body })
                        collectWrappedAsyncCallbacks(init.body, name, isPriv, asyncCallables)
                    }
                }
                else {
                    stateFields.add(name)
                    if (isAbortRelatedName(name) || isAbortTypeNode(member.type) || isAbortInitExpr(init)) {
                        persistentAbortFields.add(name)
                    }
                    if (init) {
                        propInits.set(name, init)
                        if (isDateNowCall(init)) dateNowFields.add(name)
                    }
                }
            }
            else if (ts.isConstructorDeclaration(member)) {
                for (const p of member.parameters) {
                    if (
                        ts.isIdentifier(p.name)
                        && (
                            hasModifier(p, ts.SyntaxKind.PrivateKeyword)
                            || hasModifier(p, ts.SyntaxKind.ProtectedKeyword)
                            || hasModifier(p, ts.SyntaxKind.PublicKeyword)
                            || hasModifier(p, ts.SyntaxKind.ReadonlyKeyword)
                        )
                    ) {
                        stateFields.add(p.name.text)
                        const pInit = p.initializer ? unwrapExpr(p.initializer) : undefined
                        if (isAbortRelatedName(p.name.text) || isAbortTypeNode(p.type) || isAbortInitExpr(pInit)) {
                            persistentAbortFields.add(p.name.text)
                        }
                    }
                }
                if (member.body) {
                    syncCallables.push({ name: 'constructor', node: member, body: member.body })
                }
            }
            else if (ts.isMethodDeclaration(member)) {
                const name = getPropertyNameText(member.name)
                if (!name || !member.body) continue
                const isPriv = hasModifier(member, ts.SyntaxKind.PrivateKeyword) || name.startsWith('_') || name.startsWith('#')
                if (isAsyncFunction(member)) {
                    asyncCallables.push({ name, node: member, body: member.body, isPrivate: isPriv, wrappedInSerial: false })
                }
                else {
                    syncCallables.push({ name, node: member, body: member.body })
                    collectWrappedAsyncCallbacks(member.body, name, isPriv, asyncCallables)
                }
            }
            else if (ts.isGetAccessorDeclaration(member) && member.body) {
                const name = getPropertyNameText(member.name)
                if (name) syncCallables.push({ name, node: member, body: member.body })
            }
            else if (ts.isSetAccessorDeclaration(member) && member.body) {
                const name = getPropertyNameText(member.name)
                if (name) syncCallables.push({ name, node: member, body: member.body })
            }
        }

        // Scan all class members for `this.<field>` assignments, increments, Date.now() assignments, and local comparisons
        const scanMemberBody = (root: ts.Node) => {
            const walk = (n: ts.Node) => {
                if (ts.isTypeNode(n)) return
                if (n !== cls && ts.isClassLike(n)) return
                if (ts.isBinaryExpression(n)) {
                    if (ASSIGN_OPS.has(n.operatorToken.kind)) {
                        const lhs = getThisPropertyName(n.left)
                        if (lhs) {
                            stateFields.add(lhs)
                            mutatedFields.add(lhs)
                            if (n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                                if (isDateNowCall(n.right)) {
                                    dateNowFields.add(lhs)
                                }
                                if (isAbortInitExpr(unwrapExpr(n.right))) {
                                    persistentAbortFields.add(lhs)
                                }
                            }
                        }
                    }
                    else if (EQUALITY_OPS.has(n.operatorToken.kind) || ORDERING_COMPARE_OPS.has(n.operatorToken.kind)) {
                        const lThis = getThisPropertyName(n.left)
                        const rThis = getThisPropertyName(n.right)
                        const l = unwrapExpr(n.left)
                        const r = unwrapExpr(n.right)
                        if (lThis && ts.isIdentifier(r)) comparedWithLocal.add(lThis)
                        if (rThis && ts.isIdentifier(l)) comparedWithLocal.add(rThis)
                    }
                }
                else if (ts.isAwaitExpression(n)) {
                    const awaitedProp = getThisPropertyName(n.expression)
                    if (awaitedProp) awaitedPromiseFields.add(awaitedProp)
                }
                else if (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) {
                    if (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken) {
                        const prop = getThisPropertyName(n.operand)
                        if (prop) {
                            stateFields.add(prop)
                            mutatedFields.add(prop)
                        }
                    }
                }
                ts.forEachChild(n, walk)
            }
            walk(root)
        }
        scanMemberBody(cls)

        // Identify valid guard fields (split into container-wide lifecycle vs scoped epoch/seq)
        const guardFields = new Set<string>()
        const lifecycleGuardFields = new Set<string>()
        const scopedGuardFields = new Set<string>()
        for (const f of stateFields) {
            if (isAbortRelatedName(f)) persistentAbortFields.add(f)
            if (isGuardName(f) && isValidGuardField(f, propInits.get(f), mutatedFields, comparedWithLocal)) {
                guardFields.add(f)
                if (isLifecycleGuardName(f)) lifecycleGuardFields.add(f)
                else scopedGuardFields.add(f)
            }
        }

        // Detect which guards are actually checked in conditionals across the class
        const checkedLifecycleGuards = new Set<string>()
        const checkedScopedGuards = new Set<string>()
        let checkedPersistentAbort = false
        for (const m of [...asyncCallables, ...syncCallables]) {
            const res = collectCheckedGuardsInNode(m.body, 'class', guardFields, persistentAbortFields)
            for (const f of res.checkedFields) {
                if (lifecycleGuardFields.has(f)) checkedLifecycleGuards.add(f)
                else if (scopedGuardFields.has(f)) checkedScopedGuards.add(f)
            }
            if (res.checkedPersistentAbort) checkedPersistentAbort = true
        }

        // Detect guard helper methods/getters (sync methods/getters that check/return a guard field or `.aborted`)
        const guardHelperMethods = new Set<string>()
        const guardHelperScopedFields = new Map<string, Set<string>>()
        for (const m of syncCallables) {
            if (m.name === 'constructor' || TEARDOWN_METHOD_RE.test(stripLeadingSigil(m.name))) continue
            const res = collectCheckedGuardsInNode(m.body, 'class', guardFields, persistentAbortFields)
            if (res.checkedFields.size > 0 || res.checkedPersistentAbort || res.checkedLocalAbort) {
                // Only treat as a guard helper if the method is short/predicative (returns boolean or throws)
                if (isGuardHelperBody(m.body)) {
                    guardHelperMethods.add(m.name)
                    const helperScoped = new Set<string>()
                    for (const f of res.checkedFields) {
                        if (scopedGuardFields.has(f)) helperScoped.add(f)
                    }
                    if (helperScoped.size > 0) guardHelperScopedFields.set(m.name, helperScoped)
                }
            }
        }

        // Detect private/`_`-prefixed async methods that are exclusively called inside a serialization wrapper
        const callerSerializedMethods = findCallerSerializedMethods(cls, asyncCallables)

        containers.push({
            kind: 'class',
            owner,
            node: cls,
            stateFields,
            guardFields,
            lifecycleGuardFields,
            scopedGuardFields,
            persistentAbortFields,
            checkedLifecycleGuards,
            checkedScopedGuards,
            checkedPersistentAbort,
            hasLifecycleGuard: checkedLifecycleGuards.size > 0 || checkedPersistentAbort,
            guardHelperMethods,
            guardHelperScopedFields,
            asyncCallables,
            syncCallables,
            dateNowFields,
            awaitedPromiseFields,
            callerSerializedMethods,
        })
    }

    const walk = (n: ts.Node) => {
        if (ts.isClassDeclaration(n)) {
            visitClass(n)
            return
        }
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            const u = unwrapExpr(n.initializer)
            if (ts.isClassExpression(u)) {
                visitClass(u, n.name.text)
                return
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)
    return containers
}

/**
 * Inside a non-async method like `run() { return this.serial(async () => { ... }) }`,
 * collect directly-wrapped async callbacks (e.g. inside `return fn(async () => ...)`).
 */
function collectWrappedAsyncCallbacks(
    body: ts.Block | ts.Expression,
    methodName: string,
    isPrivate: boolean,
    out: AsyncCallable[],
): void {
    const scan = (n: ts.Node, inSerial: boolean) => {
        if (ts.isTypeNode(n) || ts.isClassLike(n)) return
        if (ts.isCallExpression(n)) {
            const nextSerial = inSerial || isSerialWrapperCall(n)
            for (const arg of n.arguments) {
                const u = unwrapExpr(arg)
                if ((ts.isArrowFunction(u) || ts.isFunctionExpression(u)) && isAsyncFunction(u)) {
                    out.push({
                        name: methodName,
                        node: u,
                        body: u.body,
                        isPrivate,
                        wrappedInSerial: nextSerial,
                    })
                }
                else {
                    scan(arg, nextSerial)
                }
            }
            scan(n.expression, inSerial)
            return
        }
        if (isFunctionLikeNode(n)) return
        ts.forEachChild(n, c => scan(c, inSerial))
    }
    scan(body, false)
}

/** Checks if a method/getter body looks like a predicate/assertion guard helper (short, returns expr or throws). */
function isGuardHelperBody(body: ts.Block | ts.Expression): boolean {
    if (!ts.isBlock(body)) return true
    if (body.statements.length > 6) return false
    // Must not perform awaits or arbitrary state mutations (except throwing/returning)
    if (nodeContainsAwait(body)) return false
    let hasReturnOrThrow = false
    for (const s of body.statements) {
        if (ts.isReturnStatement(s) || ts.isThrowStatement(s)) hasReturnOrThrow = true
        if (ts.isIfStatement(s) && (definitelyTerminates(s.thenStatement))) hasReturnOrThrow = true
    }
    return hasReturnOrThrow
}

/** Finds private/`_`-prefixed async methods whose every `this.<name>()` call site in the class is inside a serial wrapper. */
function findCallerSerializedMethods(cls: ts.ClassLikeDeclaration, asyncCallables: readonly AsyncCallable[]): Set<string> {
    const privateAsync = new Set(asyncCallables.filter(m => m.isPrivate).map(m => m.name))
    if (privateAsync.size === 0) return new Set()

    const totalCalls = new Map<string, number>()
    const serialCalls = new Map<string, number>()

    const walk = (n: ts.Node, inSerial: boolean) => {
        if (ts.isTypeNode(n) || (n !== cls && ts.isClassLike(n))) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && isThisRef(callee.expression)) {
                const name = callee.name.text
                if (privateAsync.has(name)) {
                    totalCalls.set(name, (totalCalls.get(name) ?? 0) + 1)
                    if (inSerial) serialCalls.set(name, (serialCalls.get(name) ?? 0) + 1)
                }
            }
            const nextSerial = inSerial || isSerialWrapperCall(n)
            walk(n.expression, inSerial)
            for (const arg of n.arguments) walk(arg, nextSerial)
            return
        }
        ts.forEachChild(n, c => walk(c, inSerial))
    }
    walk(cls, false)

    const result = new Set<string>()
    for (const name of privateAsync) {
        const total = totalCalls.get(name) ?? 0
        const serial = serialCalls.get(name) ?? 0
        if (total > 0 && total === serial) {
            result.add(name)
        }
    }
    return result
}

/** Extracts a module-level stateful controller (top-level `let`/mutable collection vars + functions). */
function collectModuleContainer(file: string, sf: ts.SourceFile): StatefulContainer | null {
    const stateFields = new Set<string>()
    const persistentAbortFields = new Set<string>()
    const varInits = new Map<string, ts.Expression>()
    const mutatedFields = new Set<string>()
    const comparedWithLocal = new Set<string>()
    const dateNowFields = new Set<string>()
    const asyncCallables: AsyncCallable[] = []
    const syncCallables: SyncCallable[] = []

    for (const stmt of sf.statements) {
        if (ts.isVariableStatement(stmt)) {
            const isConst = Boolean(stmt.declarationList.flags & ts.NodeFlags.Const)
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name)) continue
                const name = decl.name.text
                const init = decl.initializer ? unwrapExpr(decl.initializer) : undefined
                if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
                    if (isAsyncFunction(init)) {
                        asyncCallables.push({ name, node: init, body: init.body, isPrivate: false, wrappedInSerial: false })
                    }
                    else {
                        syncCallables.push({ name, node: init, body: init.body })
                    }
                    continue
                }
                if (isAbortInitExpr(init) || isAbortTypeNode(decl.type) || (!isConst && isAbortRelatedName(name))) {
                    persistentAbortFields.add(name)
                }
                // Mutable `let` variable or mutable collection (`new Map()`, `new Set()`, `[]`)
                const isMutableCollection = init && (
                    (ts.isNewExpression(init) && ts.isIdentifier(init.expression) && (init.expression.text === 'Map' || init.expression.text === 'Set'))
                    || ts.isArrayLiteralExpression(init)
                )
                if (!isConst || isMutableCollection) {
                    stateFields.add(name)
                    if (init) {
                        varInits.set(name, init)
                        if (isDateNowCall(init)) dateNowFields.add(name)
                    }
                }
            }
        }
        else if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
            const name = stmt.name.text
            if (isAsyncFunction(stmt)) {
                asyncCallables.push({ name, node: stmt, body: stmt.body, isPrivate: false, wrappedInSerial: false })
            }
            else {
                syncCallables.push({ name, node: stmt, body: stmt.body })
            }
        }
    }

    if (stateFields.size === 0 || asyncCallables.length === 0) return null

    // Scan top-level functions for writes & comparisons on module-level vars
    for (const fn of [...asyncCallables, ...syncCallables]) {
        const shadowed = collectLocalShadowedNames(fn.node)
        walkSameFunction(fn.body, (n) => {
            if (ts.isBinaryExpression(n)) {
                if (ASSIGN_OPS.has(n.operatorToken.kind)) {
                    const lhs = unwrapExpr(n.left)
                    if (ts.isIdentifier(lhs) && stateFields.has(lhs.text) && !shadowed.has(lhs.text)) {
                        mutatedFields.add(lhs.text)
                        if (n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                            if (isDateNowCall(n.right)) {
                                dateNowFields.add(lhs.text)
                            }
                            if (isAbortInitExpr(unwrapExpr(n.right))) {
                                persistentAbortFields.add(lhs.text)
                            }
                        }
                    }
                }
                else if (EQUALITY_OPS.has(n.operatorToken.kind) || ORDERING_COMPARE_OPS.has(n.operatorToken.kind)) {
                    const l = unwrapExpr(n.left)
                    const r = unwrapExpr(n.right)
                    if (ts.isIdentifier(l) && stateFields.has(l.text) && !shadowed.has(l.text) && ts.isIdentifier(r)) {
                        comparedWithLocal.add(l.text)
                    }
                    if (ts.isIdentifier(r) && stateFields.has(r.text) && !shadowed.has(r.text) && ts.isIdentifier(l)) {
                        comparedWithLocal.add(r.text)
                    }
                }
            }
            else if (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) {
                if (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken) {
                    const op = unwrapExpr(n.operand)
                    if (ts.isIdentifier(op) && stateFields.has(op.text) && !shadowed.has(op.text)) {
                        mutatedFields.add(op.text)
                    }
                }
            }
        })
    }

    const guardFields = new Set<string>()
    const lifecycleGuardFields = new Set<string>()
    const scopedGuardFields = new Set<string>()
    for (const f of stateFields) {
        if (isGuardName(f) && isValidGuardField(f, varInits.get(f), mutatedFields, comparedWithLocal)) {
            guardFields.add(f)
            if (isLifecycleGuardName(f)) lifecycleGuardFields.add(f)
            else scopedGuardFields.add(f)
        }
    }

    const checkedLifecycleGuards = new Set<string>()
    const checkedScopedGuards = new Set<string>()
    let checkedPersistentAbort = false
    let hasAnyLocalAbortCheck = false
    for (const fn of [...asyncCallables, ...syncCallables]) {
        const shadowed = collectLocalShadowedNames(fn.node)
        const res = collectCheckedGuardsInNode(fn.body, 'module', guardFields, persistentAbortFields, shadowed)
        for (const f of res.checkedFields) {
            if (lifecycleGuardFields.has(f)) checkedLifecycleGuards.add(f)
            else if (scopedGuardFields.has(f)) checkedScopedGuards.add(f)
        }
        if (res.checkedPersistentAbort) checkedPersistentAbort = true
        if (res.checkedLocalAbort) hasAnyLocalAbortCheck = true
    }

    if (
        checkedLifecycleGuards.size === 0
        && checkedScopedGuards.size === 0
        && scopedGuardFields.size === 0
        && !checkedPersistentAbort
        && !hasAnyLocalAbortCheck
    ) {
        return null
    }

    const guardHelperMethods = new Set<string>()
    const guardHelperScopedFields = new Map<string, Set<string>>()
    for (const fn of syncCallables) {
        if (TEARDOWN_METHOD_RE.test(stripLeadingSigil(fn.name))) continue
        const shadowed = collectLocalShadowedNames(fn.node)
        const res = collectCheckedGuardsInNode(fn.body, 'module', guardFields, persistentAbortFields, shadowed)
        if ((res.checkedFields.size > 0 || res.checkedPersistentAbort || res.checkedLocalAbort) && isGuardHelperBody(fn.body)) {
            guardHelperMethods.add(fn.name)
            const helperScoped = new Set<string>()
            for (const f of res.checkedFields) {
                if (scopedGuardFields.has(f)) helperScoped.add(f)
            }
            if (helperScoped.size > 0) guardHelperScopedFields.set(fn.name, helperScoped)
        }
    }

    return {
        kind: 'module',
        owner: path.posix.basename(file),
        node: sf,
        stateFields,
        guardFields,
        lifecycleGuardFields,
        scopedGuardFields,
        persistentAbortFields,
        checkedLifecycleGuards,
        checkedScopedGuards,
        checkedPersistentAbort,
        hasLifecycleGuard: checkedLifecycleGuards.size > 0 || checkedPersistentAbort,
        guardHelperMethods,
        guardHelperScopedFields,
        asyncCallables,
        syncCallables,
        dateNowFields,
        awaitedPromiseFields: new Set(),
        callerSerializedMethods: new Set(),
    }
}

/**
 * Extracts closure-based stateful factory controllers (e.g. `export function createHost(...) { let closed = false; ... async function start() { ... } }`).
 */
function collectClosureControllers(sf: ts.SourceFile): StatefulContainer[] {
    const controllers: StatefulContainer[] = []

    const inspectFactory = (factoryName: string, body: ts.Block) => {
        const stateFields = new Set<string>()
        const persistentAbortFields = new Set<string>()
        const varInits = new Map<string, ts.Expression>()
        const mutatedFields = new Set<string>()
        const comparedWithLocal = new Set<string>()
        const dateNowFields = new Set<string>()
        const awaitedPromiseFields = new Set<string>()
        const asyncCallables: AsyncCallable[] = []
        const syncCallables: SyncCallable[] = []

        for (const stmt of body.statements) {
            if (ts.isVariableStatement(stmt)) {
                const isConst = Boolean(stmt.declarationList.flags & ts.NodeFlags.Const)
                for (const decl of stmt.declarationList.declarations) {
                    if (!ts.isIdentifier(decl.name)) continue
                    const name = decl.name.text
                    const init = decl.initializer ? unwrapExpr(decl.initializer) : undefined
                    if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init))) {
                        if (isAsyncFunction(init)) {
                            asyncCallables.push({ name, node: init, body: init.body, isPrivate: false, wrappedInSerial: false })
                        }
                        else {
                            syncCallables.push({ name, node: init, body: init.body })
                        }
                        continue
                    }
                    if (isAbortInitExpr(init) || isAbortTypeNode(decl.type) || (!isConst && isAbortRelatedName(name))) {
                        persistentAbortFields.add(name)
                    }
                    const isMutableCollection = init && (
                        (ts.isNewExpression(init) && ts.isIdentifier(init.expression) && (init.expression.text === 'Map' || init.expression.text === 'Set'))
                        || ts.isArrayLiteralExpression(init)
                    )
                    if (!isConst || isMutableCollection) {
                        stateFields.add(name)
                        if (init) {
                            varInits.set(name, init)
                            if (isDateNowCall(init)) dateNowFields.add(name)
                        }
                    }
                }
            }
            else if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
                const name = stmt.name.text
                if (isAsyncFunction(stmt)) {
                    asyncCallables.push({ name, node: stmt, body: stmt.body, isPrivate: false, wrappedInSerial: false })
                }
                else {
                    syncCallables.push({ name, node: stmt, body: stmt.body })
                }
            }
            else if (ts.isReturnStatement(stmt) && stmt.expression) {
                // Collect methods defined directly inside `return { async load() {}, dispose() {} }`
                const retExpr = unwrapExpr(stmt.expression)
                if (ts.isObjectLiteralExpression(retExpr)) {
                    for (const prop of retExpr.properties) {
                        if (ts.isMethodDeclaration(prop) && prop.body) {
                            const name = getPropertyNameText(prop.name)
                            if (!name) continue
                            if (isAsyncFunction(prop)) {
                                asyncCallables.push({ name, node: prop, body: prop.body, isPrivate: false, wrappedInSerial: false })
                            }
                            else {
                                syncCallables.push({ name, node: prop, body: prop.body })
                            }
                        }
                        else if (ts.isPropertyAssignment(prop)) {
                            const name = getPropertyNameText(prop.name)
                            const init = unwrapExpr(prop.initializer)
                            if (!name) continue
                            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                                if (isAsyncFunction(init)) {
                                    asyncCallables.push({ name, node: init, body: init.body, isPrivate: false, wrappedInSerial: false })
                                }
                                else {
                                    syncCallables.push({ name, node: init, body: init.body })
                                }
                            }
                        }
                    }
                }
            }
        }

        // Must look like a multi-method stateful controller (not a single standalone helper function)
        if (stateFields.size === 0 || asyncCallables.length === 0) return
        if (asyncCallables.length + syncCallables.length < 2) return

        for (const fn of [...asyncCallables, ...syncCallables]) {
            const shadowed = collectLocalShadowedNames(fn.node)
            walkSameFunction(fn.body, (n) => {
                if (ts.isBinaryExpression(n)) {
                    if (ASSIGN_OPS.has(n.operatorToken.kind)) {
                        const lhs = unwrapExpr(n.left)
                        if (ts.isIdentifier(lhs) && stateFields.has(lhs.text) && !shadowed.has(lhs.text)) {
                            mutatedFields.add(lhs.text)
                            if (n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                                if (isDateNowCall(n.right)) {
                                    dateNowFields.add(lhs.text)
                                }
                                if (isAbortInitExpr(unwrapExpr(n.right))) {
                                    persistentAbortFields.add(lhs.text)
                                }
                            }
                        }
                    }
                    else if (EQUALITY_OPS.has(n.operatorToken.kind) || ORDERING_COMPARE_OPS.has(n.operatorToken.kind)) {
                        const l = unwrapExpr(n.left)
                        const r = unwrapExpr(n.right)
                        if (ts.isIdentifier(l) && stateFields.has(l.text) && !shadowed.has(l.text) && ts.isIdentifier(r)) {
                            comparedWithLocal.add(l.text)
                        }
                        if (ts.isIdentifier(r) && stateFields.has(r.text) && !shadowed.has(r.text) && ts.isIdentifier(l)) {
                            comparedWithLocal.add(r.text)
                        }
                    }
                }
                else if (ts.isAwaitExpression(n)) {
                    const awaitedProp = getThisPropertyName(n.expression)
                    if (awaitedProp) awaitedPromiseFields.add(awaitedProp)
                }
                else if (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) {
                    if (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken) {
                        const op = unwrapExpr(n.operand)
                        if (ts.isIdentifier(op) && stateFields.has(op.text) && !shadowed.has(op.text)) {
                            mutatedFields.add(op.text)
                        }
                    }
                }
            })
        }

        const guardFields = new Set<string>()
        const lifecycleGuardFields = new Set<string>()
        const scopedGuardFields = new Set<string>()
        for (const f of stateFields) {
            if (isGuardName(f) && isValidGuardField(f, varInits.get(f), mutatedFields, comparedWithLocal)) {
                guardFields.add(f)
                if (isLifecycleGuardName(f)) lifecycleGuardFields.add(f)
                else scopedGuardFields.add(f)
            }
        }
        if (guardFields.size === 0 && persistentAbortFields.size === 0) return

        const checkedLifecycleGuards = new Set<string>()
        const checkedScopedGuards = new Set<string>()
        let checkedPersistentAbort = false
        for (const fn of [...asyncCallables, ...syncCallables]) {
            const shadowed = collectLocalShadowedNames(fn.node)
            const res = collectCheckedGuardsInNode(fn.body, 'closure', guardFields, persistentAbortFields, shadowed)
            for (const f of res.checkedFields) {
                if (lifecycleGuardFields.has(f)) checkedLifecycleGuards.add(f)
                else if (scopedGuardFields.has(f)) checkedScopedGuards.add(f)
            }
            if (res.checkedPersistentAbort) checkedPersistentAbort = true
        }
        if (
            checkedLifecycleGuards.size === 0
            && checkedScopedGuards.size === 0
            && scopedGuardFields.size === 0
            && !checkedPersistentAbort
        ) {
            return
        }

        const guardHelperMethods = new Set<string>()
        const guardHelperScopedFields = new Map<string, Set<string>>()
        for (const fn of syncCallables) {
            if (TEARDOWN_METHOD_RE.test(stripLeadingSigil(fn.name))) continue
            const shadowed = collectLocalShadowedNames(fn.node)
            const res = collectCheckedGuardsInNode(fn.body, 'closure', guardFields, persistentAbortFields, shadowed)
            if ((res.checkedFields.size > 0 || res.checkedPersistentAbort || res.checkedLocalAbort) && isGuardHelperBody(fn.body)) {
                guardHelperMethods.add(fn.name)
                const helperScoped = new Set<string>()
                for (const f of res.checkedFields) {
                    if (scopedGuardFields.has(f)) helperScoped.add(f)
                }
                if (helperScoped.size > 0) guardHelperScopedFields.set(fn.name, helperScoped)
            }
        }

        controllers.push({
            kind: 'closure',
            owner: factoryName,
            node: body,
            stateFields,
            guardFields,
            lifecycleGuardFields,
            scopedGuardFields,
            persistentAbortFields,
            checkedLifecycleGuards,
            checkedScopedGuards,
            checkedPersistentAbort,
            hasLifecycleGuard: checkedLifecycleGuards.size > 0 || checkedPersistentAbort,
            guardHelperMethods,
            guardHelperScopedFields,
            asyncCallables,
            syncCallables,
            dateNowFields,
            awaitedPromiseFields: new Set(),
            callerSerializedMethods: new Set(),
        })
    }

    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body && !isAsyncFunction(stmt)) {
            inspectFactory(stmt.name.text, stmt.body)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && !isAsyncFunction(init) && ts.isBlock(init.body)) {
                    inspectFactory(decl.name.text, init.body)
                }
            }
        }
    }

    return controllers
}

// ─── Detector 1: Stale Write-After-Await ─────────────────────────────────────

interface FlowState {
    afterAwaitUnguarded: boolean
    lastAwaitLine: number
    awaitCount: number
    inFinally: boolean
    snapshotVars: Set<string>
    localGuardFns: Set<string>
    tokenComparisons: Map<string, TokenRef>
    snapshotExprs: Map<string, SnapshotExprRef>
}

interface UnguardedWriteHit {
    line: number
    awaitLine: number
    field: string
}

function cloneFlowState(s: FlowState): FlowState {
    return {
        afterAwaitUnguarded: s.afterAwaitUnguarded,
        lastAwaitLine: s.lastAwaitLine,
        awaitCount: s.awaitCount,
        inFinally: s.inFinally,
        snapshotVars: new Set(s.snapshotVars),
        localGuardFns: new Set(s.localGuardFns),
        tokenComparisons: new Map(s.tokenComparisons),
        snapshotExprs: new Map(s.snapshotExprs),
    }
}

function mergeFlowStates(a: FlowState, b: FlowState): FlowState {
    const afterAwaitUnguarded = a.afterAwaitUnguarded || b.afterAwaitUnguarded
    const lastAwaitLine = a.afterAwaitUnguarded
        ? (b.afterAwaitUnguarded ? Math.max(a.lastAwaitLine, b.lastAwaitLine) : a.lastAwaitLine)
        : b.lastAwaitLine
    const snapshotVars = new Set<string>([...a.snapshotVars, ...b.snapshotVars])
    const localGuardFns = new Set<string>([...a.localGuardFns, ...b.localGuardFns])
    const tokenComparisons = new Map<string, TokenRef>(a.tokenComparisons)
    for (const [k, v] of b.tokenComparisons) {
        const prev = tokenComparisons.get(k)
        if (!prev || v.capturedAtAwait < prev.capturedAtAwait) {
            tokenComparisons.set(k, v)
        }
    }
    const snapshotExprs = new Map<string, SnapshotExprRef>(a.snapshotExprs)
    for (const [k, v] of b.snapshotExprs) {
        const prev = snapshotExprs.get(k)
        if (!prev || v.capturedAtAwait < prev.capturedAtAwait) {
            snapshotExprs.set(k, v)
        }
    }
    return {
        afterAwaitUnguarded,
        lastAwaitLine,
        awaitCount: Math.max(a.awaitCount, b.awaitCount),
        inFinally: a.inFinally && b.inFinally,
        snapshotVars,
        localGuardFns,
        tokenComparisons,
        snapshotExprs,
    }
}

/** Returns true if a state mutation should be ignored (guard field, metrics/log, or handle cleanup). */
function isSkippableMutation(
    field: string,
    rhs: ts.Expression | undefined,
    container: StatefulContainer,
    isCollectionMutator: boolean,
): boolean {
    if (container.guardFields.has(field)) return true
    if (isGuardName(field) || isAbortRelatedName(field)) return true
    if (isMetricsOrLogField(field)) return true
    // Skip promise/lock handles that are directly awaited (`while (this.saving) await this.saving`)
    if (container.awaitedPromiseFields.has(field)) return true
    // Skip nulling/clearing single-flight promises, timers, locks, abort controllers
    const clean = stripLeadingSigil(field)
    if (CLEANUP_HANDLE_FIELD_RE.test(clean)) {
        if (rhs && isNullishOrFalseLiteral(rhs)) return true
        if (isCollectionMutator) return true
    }
    return false
}

/** Extracts mutated field names from `this.setState(...)` / `Object.assign(this, ...)`. */
function extractObjectLiteralKeys(arg: ts.Expression): string[] {
    const u = unwrapExpr(arg)
    if (!ts.isObjectLiteralExpression(u)) return []
    const keys: string[] = []
    for (const prop of u.properties) {
        if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) {
            const name = getPropertyNameText(prop.name)
            if (name) keys.push(name)
        }
    }
    return keys
}

/**
 * Finds scoped epoch/sequence guard fields that a specific async callable actually engages
 * (references/captures/increments or checks via a guard helper). Scoped guards are ONLY
 * enforced on methods that participate in them, never on unrelated methods of the same class.
 */
function findEngagedScopedGuards(
    sf: ts.SourceFile,
    callable: AsyncCallable,
    container: StatefulContainer,
    shadowedLocals?: ReadonlySet<string>,
): Set<string> {
    const engaged = new Set<string>()
    if (container.scopedGuardFields.size === 0) return engaged

    let lastAwaitPos = -1
    walkSameFunction(callable.body, (n) => {
        if (ts.isAwaitExpression(n) || (ts.isForOfStatement(n) && Boolean(n.awaitModifier))) {
            const pos = n.getStart(sf)
            if (pos > lastAwaitPos) lastAwaitPos = pos
        }
    })
    if (lastAwaitPos === -1) return engaged

    const referenced = new Set<string>()
    const barePreAwaitMutations = new Set<string>()
    const preAwaitSnapshots = new Map<string, string>() // localVar -> scopedGuardField

    walkSameFunction(callable.body, (n) => {
        const pos = n.getStart(sf)

        if (ts.isExpression(n)) {
            const ref = isStateRefForContainer(n, container.kind, container.scopedGuardFields, shadowedLocals)
            if (ref && container.scopedGuardFields.has(ref)) {
                referenced.add(ref)
            }
        }

        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            let helperName: string | null = null
            if (container.kind === 'class' && ts.isPropertyAccessExpression(callee) && isThisRef(callee.expression)) {
                helperName = callee.name.text
            }
            else if (ts.isIdentifier(callee)) {
                helperName = callee.text
            }
            if (helperName) {
                const helperScoped = container.guardHelperScopedFields.get(helperName)
                if (helperScoped) {
                    for (const g of helperScoped) referenced.add(g)
                }
            }
        }

        if (container.kind === 'class' && ts.isPropertyAccessExpression(n) && isThisRef(n.expression)) {
            const helperScoped = container.guardHelperScopedFields.get(n.name.text)
            if (helperScoped) {
                for (const g of helperScoped) referenced.add(g)
            }
        }

        if (pos >= lastAwaitPos) return

        // Pre-await variable capture: `const gen = this.historyGen` or `const gen = ++this.historyGen`
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            let capturedGuard: string | null = null
            walkSameFunction(n.initializer, (sub) => {
                if (capturedGuard) return false
                if (ts.isExpression(sub)) {
                    const ref = isStateRefForContainer(sub, container.kind, container.scopedGuardFields, shadowedLocals)
                    if (ref && container.scopedGuardFields.has(ref)) {
                        capturedGuard = ref
                        return false
                    }
                }
            })
            if (capturedGuard) {
                preAwaitSnapshots.set(n.name.text, capturedGuard)
            }
        }

        // Pre-await bare bump/mutation: `this.rewindEpoch++`, `++this.rewindEpoch`, `this.rewindEpoch += 1`
        if (
            (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
            && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
        ) {
            const ref = isStateRefForContainer(n.operand, container.kind, container.scopedGuardFields, shadowedLocals)
            if (ref && container.scopedGuardFields.has(ref) && !isInsideVariableDeclInitializer(n)) {
                barePreAwaitMutations.add(ref)
            }
        }
        else if (ts.isBinaryExpression(n) && ASSIGN_OPS.has(n.operatorToken.kind)) {
            const ref = isStateRefForContainer(n.left, container.kind, container.scopedGuardFields, shadowedLocals)
            if (ref && container.scopedGuardFields.has(ref) && !isInsideVariableDeclInitializer(n)) {
                barePreAwaitMutations.add(ref)
            }
        }
    })

    // 1. Any scoped guard actively checked in the container AND referenced by this callable
    for (const g of referenced) {
        if (container.checkedScopedGuards.has(g)) {
            engaged.add(g)
        }
    }

    // 2. Any scoped guard bumped directly before await in this callable
    for (const g of barePreAwaitMutations) {
        engaged.add(g)
    }

    // 3. Any scoped guard captured into a snapshot variable before await in this callable
    //    (skipping generic seq/runId/version/revision passed as a request/correlation ID argument when never checked)
    if (preAwaitSnapshots.size > 0) {
        const usedAsCallArg = new Set<string>()
        walkSameFunction(callable.body, (n) => {
            if (ts.isCallExpression(n)) {
                for (const arg of n.arguments) {
                    walkSameFunction(arg, (sub) => {
                        if (ts.isIdentifier(sub) && preAwaitSnapshots.has(sub.text)) {
                            usedAsCallArg.add(sub.text)
                        }
                    })
                }
            }
        })
        for (const [varName, guardField] of preAwaitSnapshots) {
            const clean = stripLeadingSigil(guardField)
            const isGenericIdName = /^(?:seq|runId|version|revision)$/i.test(clean)
            if (isGenericIdName && usedAsCallArg.has(varName)) continue
            engaged.add(guardField)
        }
    }

    return engaged
}

function analyzeStaleWritesInContainer(
    file: string,
    sf: ts.SourceFile,
    container: StatefulContainer,
    findings: AsyncRaceFinding[],
): void {
    const formatGuardLabel = (f: string) => container.kind === 'class' ? `this.${f}` : f
    const lifecycleLabels: string[] = [...container.checkedLifecycleGuards].sort().map(formatGuardLabel)
    if (container.checkedPersistentAbort) lifecycleLabels.push('signal.aborted')

    for (const callable of container.asyncCallables) {
        if (TEARDOWN_METHOD_RE.test(stripLeadingSigil(callable.name))) continue

        const shadowedLocals = container.kind === 'class' ? undefined : collectLocalShadowedNames(callable.node)

        // Compute guards applicable specifically to this callable:
        //  1. Container-wide lifecycle guards (closed/disposed/stopped/destroyed/aborted or persistent abortController/signal)
        //  2. Scoped epoch/seq guards ONLY if this callable actually references/captures/bumps them
        //  3. Local/parameter signal.aborted ONLY if this callable itself has a signal param/local AbortController AND checks it
        const applicableLabels = [...lifecycleLabels]
        const engagedScoped = findEngagedScopedGuards(sf, callable, container, shadowedLocals)
        for (const f of [...engagedScoped].sort()) {
            const label = formatGuardLabel(f)
            if (!applicableLabels.includes(label)) applicableLabels.push(label)
        }
        if (!container.checkedPersistentAbort && callableHasLocalAbort(callable)) {
            const localAbortCheck = collectCheckedGuardsInNode(
                callable.body,
                container.kind,
                container.guardFields,
                container.persistentAbortFields,
                shadowedLocals,
                true,
            )
            if (localAbortCheck.checkedLocalAbort) {
                applicableLabels.push('signal.aborted')
            }
        }

        if (applicableLabels.length === 0) continue

        const guardHint = applicableLabels.join(', ')
        const hits: UnguardedWriteHit[] = []

        const guardCtx = (state: FlowState, ignoreAwaitCount = false): GuardExprContext => ({
            containerKind: container.kind,
            guardFields: container.guardFields,
            guardHelperMethods: container.guardHelperMethods,
            snapshotVars: state.snapshotVars,
            localGuardFns: state.localGuardFns,
            tokenComparisons: state.tokenComparisons,
            snapshotExprs: state.snapshotExprs,
            awaitCount: state.awaitCount,
            ignoreAwaitCount,
            shadowedLocals,
        })

        const recordWrite = (state: FlowState, node: ts.Node, field: string, rhs?: ts.Expression, isCollectionMutator = false) => {
            if (!state.afterAwaitUnguarded || state.inFinally) return
            if (isSkippableMutation(field, rhs, container, isCollectionMutator)) return
            hits.push({
                line: lineOf(sf, node),
                awaitLine: state.lastAwaitLine,
                field,
            })
        }

        const evalExpr = (expr: ts.Expression, state: FlowState): void => {
            const u = unwrapExpr(expr)

            // Await expression: evaluate inner expression first, then mark unguarded post-await
            if (ts.isAwaitExpression(u)) {
                evalExpr(u.expression, state)
                state.afterAwaitUnguarded = true
                state.lastAwaitLine = lineOf(sf, u)
                state.awaitCount++
                return
            }

            // Do not descend into nested function/class declarations except synchronous wrapper calls
            if (isFunctionLikeNode(u) || ts.isClassLike(u)) {
                return
            }

            // Logical short-circuit: `!this.closed && (this.data = res)` or `this.closed || (this.data = res)`
            if (ts.isBinaryExpression(u)) {
                const op = u.operatorToken.kind
                if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
                    evalExpr(u.left, state)
                    const rhsState = cloneFlowState(state)
                    const lhsPolarity = exprGuardPolarity(u.left, guardCtx(state))
                    if (
                        lhsPolarity === 'any'
                        || (op === ts.SyntaxKind.AmpersandAmpersandToken && lhsPolarity === 'fresh')
                        || (op === ts.SyntaxKind.BarBarToken && lhsPolarity === 'stale')
                    ) {
                        rhsState.afterAwaitUnguarded = false
                    }
                    evalExpr(u.right, rhsState)
                    // Propagate any await inside rhs conservatively
                    if (rhsState.afterAwaitUnguarded && !state.afterAwaitUnguarded) {
                        state.afterAwaitUnguarded = true
                        state.lastAwaitLine = rhsState.lastAwaitLine
                    }
                    if (rhsState.awaitCount > state.awaitCount) {
                        state.awaitCount = rhsState.awaitCount
                    }
                    return
                }

                // Assignment expression: evaluate RHS FIRST (catches `this.data = await fetch()`),
                // then inspect LHS mutation!
                if (ASSIGN_OPS.has(op)) {
                    evalExpr(u.right, state)

                    // Track pre-await token assignments (`this.activeReq = req`, `req = this.activeReq = ...`, `req = this.activeReq`)
                    const rhsU = unwrapExpr(u.right)
                    const lhsU = unwrapExpr(u.left)
                    if (op === ts.SyntaxKind.EqualsToken && ts.isIdentifier(rhsU)) {
                        const targetField = isStateRefForContainer(u.left, container.kind, container.stateFields, shadowedLocals)
                        if (targetField) {
                            state.tokenComparisons.set(rhsU.text, { field: targetField, capturedAtAwait: state.awaitCount })
                        }
                    }

                    // Check direct state property assignment (`this.x = ...` or `moduleVar = ...`)
                    const directField = isStateRefForContainer(u.left, container.kind, container.stateFields, shadowedLocals)
                    if (directField) {
                        recordWrite(state, u, directField, u.right, false)
                        return
                    }

                    // Check nested property/element assignment (`this.cache[k] = ...`, `this.obj.prop = ...`)
                    if (container.kind === 'class') {
                        const rootProp = getRootThisPropertyName(u.left)
                        if (rootProp) {
                            recordWrite(state, u, rootProp, u.right, false)
                            return
                        }
                    }
                    else {
                        if (ts.isPropertyAccessExpression(lhsU) || ts.isElementAccessExpression(lhsU)) {
                            let base: ts.Expression = lhsU.expression
                            while (ts.isPropertyAccessExpression(base) || ts.isElementAccessExpression(base)) {
                                base = base.expression
                            }
                            const baseU = unwrapExpr(base)
                            if (ts.isIdentifier(baseU) && container.stateFields.has(baseU.text) && !shadowedLocals?.has(baseU.text)) {
                                recordWrite(state, u, baseU.text, u.right, false)
                                return
                            }
                        }
                    }

                    // Also track reassignment of local snapshot/token/version vars (`ep = this.epoch`, `tok = this._cts = ...`, `ver = model.getVersionId()`)
                    if (op === ts.SyntaxKind.EqualsToken && ts.isIdentifier(lhsU)) {
                        const lhsId = lhsU.text
                        if (exprChecksGuard(u.right, guardCtx(state))) {
                            state.snapshotVars.add(lhsId)
                        }
                        const refField = isStateRefForContainer(rhsU, container.kind, container.stateFields, shadowedLocals)
                            ?? extractAssignedStateField(rhsU, container.kind, container.stateFields, shadowedLocals)
                        if (refField) {
                            state.tokenComparisons.set(lhsId, { field: refField, capturedAtAwait: state.awaitCount })
                        }
                        else {
                            state.tokenComparisons.delete(lhsId)
                        }
                        const snapKey = canonicalSnapshotExpr(rhsU)
                        if (snapKey) {
                            state.snapshotExprs.set(lhsId, { key: snapKey, capturedAtAwait: state.awaitCount })
                        }
                        else {
                            state.snapshotExprs.delete(lhsId)
                        }
                    }

                    evalExpr(u.left, state)
                    return
                }

                // General binary expression
                evalExpr(u.left, state)
                evalExpr(u.right, state)
                return
            }

            // Conditional expression: `this.closed ? null : (this.data = res)`
            if (ts.isConditionalExpression(u)) {
                evalExpr(u.condition, state)
                const condPolarity = exprGuardPolarity(u.condition, guardCtx(state))
                const whenTrueState = cloneFlowState(state)
                const whenFalseState = cloneFlowState(state)
                if (condPolarity === 'any') {
                    whenTrueState.afterAwaitUnguarded = false
                    whenFalseState.afterAwaitUnguarded = false
                }
                else if (condPolarity === 'fresh') {
                    whenTrueState.afterAwaitUnguarded = false
                }
                else if (condPolarity === 'stale') {
                    whenFalseState.afterAwaitUnguarded = false
                }
                evalExpr(u.whenTrue, whenTrueState)
                evalExpr(u.whenFalse, whenFalseState)
                const merged = mergeFlowStates(whenTrueState, whenFalseState)
                state.afterAwaitUnguarded = merged.afterAwaitUnguarded
                state.lastAwaitLine = merged.lastAwaitLine
                state.awaitCount = merged.awaitCount
                return
            }

            // Prefix/postfix increment/decrement (`this.count++`, `delete this.x`)
            if (ts.isPrefixUnaryExpression(u) || ts.isPostfixUnaryExpression(u)) {
                if (u.operator === ts.SyntaxKind.PlusPlusToken || u.operator === ts.SyntaxKind.MinusMinusToken) {
                    const field = isStateRefForContainer(u.operand, container.kind, container.stateFields, shadowedLocals)
                    if (field) {
                        recordWrite(state, u, field, undefined, false)
                        return
                    }
                }
                evalExpr(u.operand, state)
                return
            }
            if (ts.isDeleteExpression(u)) {
                const field = container.kind === 'class'
                    ? getRootThisPropertyName(u.expression)
                    : isStateRefForContainer(u.expression, container.kind, container.stateFields, shadowedLocals)
                if (field) {
                    recordWrite(state, u, field, undefined, true)
                }
                return
            }

            // Call expressions
            if (ts.isCallExpression(u)) {
                // Evaluate arguments first (in case an argument has `await`)
                const isSyncWrapper = isSyncCallbackWrapperCall(u)
                for (const arg of u.arguments) {
                    const argU = unwrapExpr(arg)
                    if (isSyncWrapper && (ts.isArrowFunction(argU) || ts.isFunctionExpression(argU)) && !isAsyncFunction(argU)) {
                        if (ts.isBlock(argU.body)) {
                            const out = walkBlock(argU.body, state)
                            Object.assign(state, out.state)
                        }
                        else {
                            evalExpr(argU.body, state)
                        }
                    }
                    else {
                        evalExpr(arg, state)
                    }
                }

                // Check for assertion guard call (`this.assertAlive()`, `signal.throwIfAborted()`)
                if (isThrowIfAbortedCall(u)) {
                    state.afterAwaitUnguarded = false
                    return
                }
                const calleeU = unwrapExpr(u.expression)
                const calleeName = getCalleeName(calleeU)
                if (calleeName && /^(?:assert|ensure|check|throwIf|guard)/i.test(stripLeadingSigil(calleeName))) {
                    if (GUARD_HELPER_NAME_RE.test(stripLeadingSigil(calleeName)) || container.guardHelperMethods.has(calleeName)) {
                        state.afterAwaitUnguarded = false
                        return
                    }
                }

                // Check store mutator calls (`this.setState(...)`, `this.patch(...)`)
                if (container.kind === 'class' && ts.isPropertyAccessExpression(calleeU) && isThisRef(calleeU.expression)) {
                    if (STORE_MUTATOR_METHODS.has(calleeU.name.text)) {
                        const keys = u.arguments.length > 0 ? extractObjectLiteralKeys(u.arguments[0]) : []
                        if (keys.length > 0) {
                            for (const k of keys) recordWrite(state, u, k, undefined, false)
                        }
                        else {
                            recordWrite(state, u, calleeU.name.text, undefined, false)
                        }
                        return
                    }
                }

                // Check `Object.assign(this, ...)` / `Object.assign(this.field, ...)`
                if (
                    ts.isPropertyAccessExpression(calleeU)
                    && ts.isIdentifier(calleeU.expression)
                    && calleeU.expression.text === 'Object'
                    && calleeU.name.text === 'assign'
                    && u.arguments.length >= 2
                ) {
                    const target0 = unwrapExpr(u.arguments[0])
                    if (container.kind === 'class' && isThisRef(target0)) {
                        const keys = extractObjectLiteralKeys(u.arguments[1])
                        if (keys.length > 0) {
                            for (const k of keys) recordWrite(state, u, k, undefined, false)
                        }
                        else {
                            recordWrite(state, u, 'this', undefined, false)
                        }
                        return
                    }
                    const targetField = container.kind === 'class'
                        ? getRootThisPropertyName(target0)
                        : isStateRefForContainer(target0, container.kind, container.stateFields, shadowedLocals)
                    if (targetField) {
                        recordWrite(state, u, targetField, undefined, false)
                        return
                    }
                }

                // Check mutating method calls on a state field (`this.map.set(...)`, `this.items.push(...)`)
                if (ts.isPropertyAccessExpression(calleeU) && MUTATING_COLLECTION_METHODS.has(calleeU.name.text)) {
                    const recv = unwrapExpr(calleeU.expression)
                    const recvField = container.kind === 'class'
                        ? getThisPropertyName(recv)
                        : isStateRefForContainer(recv, container.kind, container.stateFields, shadowedLocals)
                    if (recvField) {
                        recordWrite(state, u, recvField, undefined, true)
                        return
                    }
                }

                evalExpr(u.expression, state)
                return
            }

            // Recurse into other expression children (array literals, object literals, template expressions, etc.)
            ts.forEachChild(u, (child) => {
                if (ts.isExpression(child)) evalExpr(child, state)
            })
        }

        const walkStmt = (stmt: ts.Statement, inState: FlowState): { state: FlowState, terminated: boolean } => {
            const state = cloneFlowState(inState)

            if (ts.isBlock(stmt)) {
                return walkBlock(stmt, state)
            }

            if (ts.isEmptyStatement(stmt) || ts.isTypeAliasDeclaration(stmt) || ts.isInterfaceDeclaration(stmt)) {
                return { state, terminated: false }
            }

            if (ts.isVariableStatement(stmt)) {
                for (const decl of stmt.declarationList.declarations) {
                    if (!decl.initializer) continue
                    const initU = unwrapExpr(decl.initializer)

                    // Local guard closure: `const isStale = () => this.closed || ep !== this.epoch`
                    if (ts.isIdentifier(decl.name) && (ts.isArrowFunction(initU) || ts.isFunctionExpression(initU)) && !isAsyncFunction(initU)) {
                        const res = collectCheckedGuardsInNode(initU.body, container.kind, container.guardFields, container.persistentAbortFields, shadowedLocals)
                        const usesSnapshot = exprChecksGuard(initU.body, guardCtx(state, true))
                        if (res.checkedFields.size > 0 || res.checkedPersistentAbort || res.checkedLocalAbort || usesSnapshot) {
                            state.localGuardFns.add(decl.name.text)
                        }
                        continue
                    }

                    evalExpr(decl.initializer, state)

                    // Local snapshot of a guard field (`const ep = this.epoch`, `const seq = ++this.loadSeq`),
                    // identity-token field (`const prev = this.activeReq`, `const cts = this._cts = new CTS()`),
                    // or version/snapshot expression (`const ver = model.getVersionId()`, `const v = doc.version`).
                    if (ts.isIdentifier(decl.name)) {
                        if (exprChecksGuard(decl.initializer, guardCtx(state))) {
                            state.snapshotVars.add(decl.name.text)
                        }
                        const refField = isStateRefForContainer(decl.initializer, container.kind, container.stateFields, shadowedLocals)
                            ?? extractAssignedStateField(decl.initializer, container.kind, container.stateFields, shadowedLocals)
                        if (refField && !container.guardFields.has(refField)) {
                            state.tokenComparisons.set(decl.name.text, { field: refField, capturedAtAwait: state.awaitCount })
                        }
                        const snapKey = canonicalSnapshotExpr(decl.initializer)
                        if (snapKey) {
                            state.snapshotExprs.set(decl.name.text, { key: snapKey, capturedAtAwait: state.awaitCount })
                        }
                    }
                }
                return { state, terminated: false }
            }

            if (ts.isExpressionStatement(stmt)) {
                evalExpr(stmt.expression, state)
                return { state, terminated: false }
            }

            if (ts.isReturnStatement(stmt)) {
                if (stmt.expression) evalExpr(stmt.expression, state)
                return { state, terminated: true }
            }

            if (ts.isThrowStatement(stmt)) {
                if (stmt.expression) evalExpr(stmt.expression, state)
                return { state, terminated: true }
            }

            if (ts.isBreakStatement(stmt) || ts.isContinueStatement(stmt)) {
                return { state, terminated: true }
            }

            if (ts.isIfStatement(stmt)) {
                evalExpr(stmt.expression, state)
                const guardPolarity = exprGuardPolarity(stmt.expression, guardCtx(state))
                const thenTerminatesStatic = definitelyTerminates(stmt.thenStatement)
                const elseTerminatesStatic = stmt.elseStatement ? definitelyTerminates(stmt.elseStatement) : false

                const thenIn = cloneFlowState(state)
                const elseIn = cloneFlowState(state)

                if (guardPolarity === 'any') {
                    if (thenTerminatesStatic && !elseTerminatesStatic) {
                        // Pattern: `if (this.closed) return; ...` -> fallthrough / else is guarded!
                        elseIn.afterAwaitUnguarded = false
                    }
                    else if (!thenTerminatesStatic && elseTerminatesStatic) {
                        // Pattern: `if (!this.closed) { ... } else { return }` -> then is guarded!
                        thenIn.afterAwaitUnguarded = false
                    }
                    else if (!thenTerminatesStatic && !elseTerminatesStatic) {
                        // Pattern: `if (!this.closed) { this.data = res }` -> then is guarded, fallthrough stays unguarded
                        thenIn.afterAwaitUnguarded = false
                    }
                }
                else if (guardPolarity === 'stale') {
                    // Truthy when stale/cancelled (`token.isCancellationRequested`, `tok !== this._cts`, `ver !== model.getVersionId()`):
                    // early-exit `then` guards fallthrough; non-terminating `then` with `else` guards `else`.
                    if (thenTerminatesStatic && !elseTerminatesStatic) {
                        elseIn.afterAwaitUnguarded = false
                    }
                    else if (!thenTerminatesStatic && !elseTerminatesStatic && stmt.elseStatement) {
                        elseIn.afterAwaitUnguarded = false
                    }
                }
                else if (guardPolarity === 'fresh') {
                    // Truthy when still current (`!token.isCancellationRequested`, `tok === this._cts`, `ver === model.getVersionId()`):
                    // non-terminating `then` is guarded (and if `else` terminates, fallthrough inherits `then`).
                    if (!thenTerminatesStatic) {
                        thenIn.afterAwaitUnguarded = false
                    }
                }

                const thenRes = walkStmt(stmt.thenStatement, thenIn)
                const elseRes = stmt.elseStatement
                    ? walkStmt(stmt.elseStatement, elseIn)
                    : { state: elseIn, terminated: false }

                if (thenRes.terminated && elseRes.terminated) {
                    return { state: mergeFlowStates(thenRes.state, elseRes.state), terminated: true }
                }
                if (thenRes.terminated) {
                    return { state: elseRes.state, terminated: false }
                }
                if (elseRes.terminated) {
                    return { state: thenRes.state, terminated: false }
                }
                return { state: mergeFlowStates(thenRes.state, elseRes.state), terminated: false }
            }

            if (ts.isTryStatement(stmt)) {
                const tryRes = walkBlock(stmt.tryBlock, state)
                const tryHadAwait = nodeContainsAwait(stmt.tryBlock)

                let catchRes: { state: FlowState, terminated: boolean } | null = null
                if (stmt.catchClause) {
                    const catchIn = cloneFlowState(state)
                    if (tryHadAwait || tryRes.state.afterAwaitUnguarded) {
                        catchIn.afterAwaitUnguarded = true
                        catchIn.lastAwaitLine = tryRes.state.lastAwaitLine || lineOf(sf, stmt.tryBlock)
                        catchIn.awaitCount = Math.max(catchIn.awaitCount + 1, tryRes.state.awaitCount)
                    }
                    catchRes = walkBlock(stmt.catchClause.block, catchIn)
                }

                if (stmt.finallyBlock) {
                    const finallyIn = cloneFlowState(state)
                    finallyIn.inFinally = true
                    walkBlock(stmt.finallyBlock, finallyIn)
                }

                if (catchRes) {
                    if (tryRes.terminated && catchRes.terminated) {
                        return { state: mergeFlowStates(tryRes.state, catchRes.state), terminated: true }
                    }
                    if (tryRes.terminated) return catchRes
                    if (catchRes.terminated) return tryRes
                    return { state: mergeFlowStates(tryRes.state, catchRes.state), terminated: false }
                }
                return tryRes
            }

            if (ts.isForOfStatement(stmt)) {
                evalExpr(stmt.expression, state)
                const bodyIn = cloneFlowState(state)
                if (stmt.awaitModifier) {
                    bodyIn.afterAwaitUnguarded = true
                    bodyIn.lastAwaitLine = lineOf(sf, stmt)
                    bodyIn.awaitCount++
                }
                const bodyRes = walkStmt(stmt.statement, bodyIn)
                return { state: mergeFlowStates(state, bodyRes.state), terminated: false }
            }

            if (ts.isForInStatement(stmt)) {
                evalExpr(stmt.expression, state)
                const bodyRes = walkStmt(stmt.statement, state)
                return { state: mergeFlowStates(state, bodyRes.state), terminated: false }
            }

            if (ts.isForStatement(stmt)) {
                if (stmt.initializer) {
                    if (ts.isVariableDeclarationList(stmt.initializer)) {
                        for (const d of stmt.initializer.declarations) {
                            if (d.initializer) evalExpr(d.initializer, state)
                        }
                    }
                    else {
                        evalExpr(stmt.initializer, state)
                    }
                }
                if (stmt.condition) evalExpr(stmt.condition, state)
                const bodyIn = cloneFlowState(state)
                if (stmt.condition) {
                    const condPolarity = exprGuardPolarity(stmt.condition, guardCtx(state))
                    if (condPolarity === 'any' || condPolarity === 'fresh') {
                        bodyIn.afterAwaitUnguarded = false
                    }
                }
                const bodyRes = walkStmt(stmt.statement, bodyIn)
                if (stmt.incrementor) evalExpr(stmt.incrementor, bodyRes.state)
                return { state: mergeFlowStates(state, bodyRes.state), terminated: false }
            }

            if (ts.isWhileStatement(stmt)) {
                evalExpr(stmt.expression, state)
                const bodyIn = cloneFlowState(state)
                const condPolarity = exprGuardPolarity(stmt.expression, guardCtx(state))
                if (condPolarity === 'any' || condPolarity === 'fresh') {
                    bodyIn.afterAwaitUnguarded = false
                }
                const bodyRes = walkStmt(stmt.statement, bodyIn)
                return { state: mergeFlowStates(state, bodyRes.state), terminated: false }
            }

            if (ts.isDoStatement(stmt)) {
                const bodyRes = walkStmt(stmt.statement, state)
                evalExpr(stmt.expression, bodyRes.state)
                return { state: bodyRes.state, terminated: false }
            }

            if (ts.isSwitchStatement(stmt)) {
                evalExpr(stmt.expression, state)
                let merged = cloneFlowState(state)
                for (const clause of stmt.caseBlock.clauses) {
                    let cur = cloneFlowState(state)
                    for (const s of clause.statements) {
                        const r = walkStmt(s, cur)
                        cur = r.state
                        if (r.terminated) break
                    }
                    merged = mergeFlowStates(merged, cur)
                }
                return { state: merged, terminated: false }
            }

            if (ts.isLabeledStatement(stmt)) {
                return walkStmt(stmt.statement, state)
            }

            return { state, terminated: false }
        }

        const walkBlock = (block: ts.Block, inState: FlowState): { state: FlowState, terminated: boolean } => {
            let cur = cloneFlowState(inState)
            for (const s of block.statements) {
                const res = walkStmt(s, cur)
                cur = res.state
                if (res.terminated) return { state: cur, terminated: true }
            }
            return { state: cur, terminated: false }
        }

        const initialState: FlowState = {
            afterAwaitUnguarded: false,
            lastAwaitLine: 0,
            awaitCount: 0,
            inFinally: false,
            snapshotVars: new Set(),
            localGuardFns: new Set(),
            tokenComparisons: new Map(),
            snapshotExprs: new Map(),
        }

        if (ts.isBlock(callable.body)) {
            walkBlock(callable.body, initialState)
        }
        else {
            evalExpr(callable.body, initialState)
        }

        if (hits.length === 0) continue

        // Group consecutive/same-await unguarded writes into one crisp finding per await checkpoint
        const byAwait = new Map<number, { firstLine: number, fields: string[] }>()
        for (const h of hits) {
            let group = byAwait.get(h.awaitLine)
            if (!group) {
                group = { firstLine: h.line, fields: [] }
                byAwait.set(h.awaitLine, group)
            }
            if (!group.fields.includes(h.field)) {
                group.fields.push(h.field)
            }
        }

        for (const [awaitLine, group] of byAwait) {
            const mutatedField = group.fields.join(', ')
            const primaryGuard = applicableLabels[0] ?? 'this.closed'
            findings.push({
                kind: 'stale-write-after-await',
                severity: 'error',
                file,
                line: group.firstLine,
                owner: container.owner,
                method: callable.name,
                mutatedField,
                guardHint,
                detail: `${container.owner}.${callable.name}() mutates ${mutatedField} after await (line ${awaitLine}) without checking lifecycle/epoch guard (${guardHint}).`,
                fix: `Check ${primaryGuard} (or capture/compare an epoch/AbortSignal) immediately after await before mutating ${mutatedField}.`,
            })
        }
    }
}

// ─── Detector 2: Wall-Clock Ordering Race ────────────────────────────────────

function isLikelyTimestampName(rawName: string): boolean {
    const clean = stripLeadingSigil(rawName)
    if (DEADLINE_NAME_RE.test(clean)) return false
    if (NON_TIMESTAMP_NUMBER_RE.test(clean) && !TIMESTAMP_NAME_RE.test(clean)) return false
    return TIMESTAMP_NAME_RE.test(clean)
}

function isDeadlineName(rawName: string): boolean {
    return DEADLINE_NAME_RE.test(stripLeadingSigil(rawName))
}

interface RefInfo {
    label: string
    leafName: string
    isStateRef: boolean
    isKnownDateNow: boolean
    capturedBeforeAwait: boolean
}

function analyzeWallClockRacesInFile(
    file: string,
    sf: ts.SourceFile,
    classDateNowFields: ReadonlyMap<ts.Node, ReadonlySet<string>>,
    moduleDateNowVars: ReadonlySet<string>,
    findings: AsyncRaceFinding[],
): void {
    const reportedKeys = new Set<string>()

    const inspectFunction = (
        fnNode: ts.FunctionLikeDeclaration,
        owner: string,
        methodName: string,
        enclosingClassDateNow: ReadonlySet<string>,
    ) => {
        if (!fnNode.body) return

        // Pass 1: track local variables assigned raw `Date.now()` (not `Date.now() +/- offset`),
        // and note their declaration/assignment source position so we know whether an `await` occurred after capture.
        const localDateNowPos = new Map<string, number>()
        const localArithmeticOffset = new Set<string>()
        const awaitPositions: number[] = []

        walkSameFunction(fnNode.body, (n) => {
            if (ts.isAwaitExpression(n) || (ts.isForOfStatement(n) && Boolean(n.awaitModifier))) {
                awaitPositions.push(n.getStart(sf))
            }
            if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
                const name = n.name.text
                if (isDateNowCall(n.initializer)) {
                    localDateNowPos.set(name, n.getStart(sf))
                }
                else if (ts.isBinaryExpression(unwrapExpr(n.initializer))) {
                    const bin = unwrapExpr(n.initializer) as ts.BinaryExpression
                    if (
                        (bin.operatorToken.kind === ts.SyntaxKind.PlusToken || bin.operatorToken.kind === ts.SyntaxKind.MinusToken)
                        && (isDateNowCall(bin.left) || isDateNowCall(bin.right))
                    ) {
                        localArithmeticOffset.add(name)
                    }
                }
            }
            else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                const lhs = unwrapExpr(n.left)
                if (ts.isIdentifier(lhs)) {
                    if (isDateNowCall(n.right)) {
                        localDateNowPos.set(lhs.text, n.getStart(sf))
                    }
                }
            }
        })

        // Pass 2: inspect ordering comparisons `<`, `>`, `<=`, `>=`
        const describeRef = (expr: ts.Expression, cmpPos: number): RefInfo | null => {
            const u = unwrapExpr(expr)
            if (ts.isIdentifier(u)) {
                const name = u.text
                if (localArithmeticOffset.has(name) || isDeadlineName(name)) return null
                const localPos = localDateNowPos.get(name)
                if (localPos !== undefined) {
                    const hasAwaitBetween = awaitPositions.some(ap => ap > localPos && ap < cmpPos)
                    return {
                        label: name,
                        leafName: name,
                        isStateRef: false,
                        isKnownDateNow: true,
                        capturedBeforeAwait: hasAwaitBetween,
                    }
                }
                if (moduleDateNowVars.has(name)) {
                    return {
                        label: name,
                        leafName: name,
                        isStateRef: true,
                        isKnownDateNow: true,
                        capturedBeforeAwait: false,
                    }
                }
                if (isLikelyTimestampName(name)) {
                    return {
                        label: name,
                        leafName: name,
                        isStateRef: false,
                        isKnownDateNow: false,
                        capturedBeforeAwait: false,
                    }
                }
                return null
            }

            if (ts.isPropertyAccessExpression(u)) {
                const prop = u.name.text
                if (isDeadlineName(prop)) return null
                if (isThisRef(u.expression)) {
                    const known = enclosingClassDateNow.has(prop)
                    if (!known && !isLikelyTimestampName(prop)) return null
                    return {
                        label: `this.${prop}`,
                        leafName: prop,
                        isStateRef: true,
                        isKnownDateNow: known,
                        capturedBeforeAwait: false,
                    }
                }
                if (isLikelyTimestampName(prop)) {
                    return {
                        label: `${u.expression.getText(sf)}.${prop}`,
                        leafName: prop,
                        isStateRef: true,
                        isKnownDateNow: false,
                        capturedBeforeAwait: false,
                    }
                }
                return null
            }

            return null
        }

        walkSameFunction(fnNode.body, (n) => {
            if (!ts.isBinaryExpression(n)) return
            if (!ORDERING_COMPARE_OPS.has(n.operatorToken.kind)) return

            const cmpPos = n.getStart(sf)
            const left = describeRef(n.left, cmpPos)
            const right = describeRef(n.right, cmpPos)
            if (!left || !right) return

            // Must involve at least one known raw Date.now() source AND at least one state field/property
            if (!left.isKnownDateNow && !right.isKnownDateNow) return
            if (!left.isStateRef && !right.isStateRef) return

            // Must be either:
            // (a) a local Date.now() captured before an await compared against a state timestamp, OR
            // (b) two known raw Date.now() timestamps compared directly (e.g. `this.lastMsgAt > this.startedAt`)
            const isAwaitCaptureRace = left.capturedBeforeAwait || right.capturedBeforeAwait
            const isDualDateNowRace = left.isKnownDateNow && right.isKnownDateNow
            if (!isAwaitCaptureRace && !isDualDateNowRace) return

            const line = lineOf(sf, n)
            const opText = n.operatorToken.getText(sf)
            const key = `${file}:${line}:${left.label}:${right.label}`
            if (reportedKeys.has(key)) return
            reportedKeys.add(key)

            const stateSide = left.isStateRef ? left.label : right.label
            findings.push({
                kind: 'wall-clock-race',
                severity: 'error',
                file,
                line,
                owner,
                method: methodName,
                mutatedField: stateSide,
                detail: `Wall-clock ordering comparison \`${left.label} ${opText} ${right.label}\` uses Date.now() timestamps, which collide within the same millisecond and are vulnerable to clock adjustments.`,
                fix: `Replace wall-clock timestamp ordering with a monotonic integer counter/epoch (e.g. \`const seq = ++this.epoch; ... if (seq !== this.epoch) return\`).`,
            })
        })
    }

    // Walk all classes and standalone functions in the file
    const walkAll = (
        node: ts.Node,
        owner: string,
        enclosingClassDateNow: ReadonlySet<string>,
    ) => {
        if (ts.isTypeNode(node)) return

        if (ts.isClassLike(node)) {
            const clsName = node.name?.text ?? owner
            const clsDateNow = classDateNowFields.get(node) ?? new Set<string>()
            for (const member of node.members) {
                if (ts.isMethodDeclaration(member) && member.body) {
                    const mName = getPropertyNameText(member.name) ?? '<method>'
                    inspectFunction(member, clsName, mName, clsDateNow)
                    walkNestedFunctions(member.body, clsName, mName, clsDateNow)
                }
                else if (ts.isPropertyDeclaration(member) && member.initializer) {
                    const mName = getPropertyNameText(member.name) ?? '<prop>'
                    const init = unwrapExpr(member.initializer)
                    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                        inspectFunction(init, clsName, mName, clsDateNow)
                        walkNestedFunctions(init.body, clsName, mName, clsDateNow)
                    }
                }
                else if (ts.isConstructorDeclaration(member) && member.body) {
                    inspectFunction(member, clsName, 'constructor', clsDateNow)
                    walkNestedFunctions(member.body, clsName, 'constructor', clsDateNow)
                }
            }
            return
        }

        if (ts.isFunctionDeclaration(node) && node.body) {
            const fnName = node.name?.text ?? '<anonymous>'
            inspectFunction(node, owner, fnName, enclosingClassDateNow)
            walkNestedFunctions(node.body, fnName, fnName, enclosingClassDateNow)
            return
        }

        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
            const init = unwrapExpr(node.initializer)
            if (ts.isClassExpression(init)) {
                walkAll(init, node.name.text, enclosingClassDateNow)
                return
            }
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                inspectFunction(init, owner, node.name.text, enclosingClassDateNow)
                walkNestedFunctions(init.body, node.name.text, node.name.text, enclosingClassDateNow)
                return
            }
        }

        ts.forEachChild(node, c => walkAll(c, owner, enclosingClassDateNow))
    }

    const walkNestedFunctions = (
        root: ts.Node,
        owner: string,
        parentMethod: string,
        enclosingClassDateNow: ReadonlySet<string>,
    ) => {
        const walk = (n: ts.Node) => {
            if (ts.isTypeNode(n)) return
            if (ts.isClassLike(n)) {
                walkAll(n, owner, enclosingClassDateNow)
                return
            }
            if (n !== root && isFunctionLikeNode(n)) {
                let name = parentMethod
                if (ts.isFunctionDeclaration(n) && n.name) name = n.name.text
                else if (ts.isMethodDeclaration(n)) name = getPropertyNameText(n.name) ?? parentMethod
                else if (n.parent && ts.isVariableDeclaration(n.parent) && ts.isIdentifier(n.parent.name)) {
                    name = n.parent.name.text
                }
                else if (n.parent && ts.isPropertyAssignment(n.parent)) {
                    name = getPropertyNameText(n.parent.name) ?? parentMethod
                }
                inspectFunction(n, owner, name, enclosingClassDateNow)
            }
            ts.forEachChild(n, walk)
        }
        walk(root)
    }

    walkAll(sf, path.posix.basename(file), new Set())
}

// ─── Detector 3: Unserialized Concurrent Async Mutator (advisory) ────────────

/** Checks if an async function body uses a serialization wrapper, lock/mutex acquire, or manual busy-flag guard. */
function methodHasSerialization(callable: AsyncCallable, body: ts.Block | ts.Expression): boolean {
    if (callable.wrappedInSerial) return true

    let hasSerial = false
    const busyChecked = new Set<string>()
    const busyWritten = new Set<string>()
    const promiseAwaited = new Set<string>()
    const promiseWritten = new Set<string>()

    walkSameFunction(body, (n) => {
        if (hasSerial) return false

        // 1. Call to a serialization wrapper (`this.serial(...)`, `this.mutex.runExclusive(...)`, `lock.acquire()`)
        if (ts.isCallExpression(n) && isSerialWrapperCall(n)) {
            hasSerial = true
            return false
        }

        // 2. Promise-lock serialization loop (`while (this.saving) await this.saving` + `this.saving = ...`)
        if (ts.isAwaitExpression(n)) {
            const prop = getThisPropertyName(n.expression)
            if (prop) promiseAwaited.add(prop)
        }

        // 3. Manual busy-flag / in-flight / promise-queue guard: reads `this.<busy>` AND writes `this.<busy>`
        if (ts.isIfStatement(n) || ts.isWhileStatement(n)) {
            walkSameFunction(n.expression, (c) => {
                if (ts.isExpression(c)) {
                    const prop = getThisPropertyName(c)
                    if (prop && BUSY_OR_LOCK_FIELD_RE.test(stripLeadingSigil(prop))) {
                        busyChecked.add(prop)
                    }
                }
            })
        }
        if (ts.isBinaryExpression(n) && ASSIGN_OPS.has(n.operatorToken.kind)) {
            const prop = getThisPropertyName(n.left)
            if (prop) {
                promiseWritten.add(prop)
                if (BUSY_OR_LOCK_FIELD_RE.test(stripLeadingSigil(prop))) {
                    busyWritten.add(prop)
                }
            }
        }
    })

    if (hasSerial) return true
    for (const f of busyChecked) {
        if (busyWritten.has(f)) return true
    }
    for (const f of promiseAwaited) {
        if (promiseWritten.has(f)) return true
    }
    return false
}

/**
 * Checks whether a read of `this.<field>` occurs ONLY inside an early-exit condition
 * (`if (this.loading) return`, `if ([...this.held.values()].some(...)) return`) rather than as data.
 */
function isGuardOnlyEarlyReturnRead(propExpr: ts.PropertyAccessExpression): boolean {
    let cur: ts.Node = propExpr
    while (cur.parent) {
        const p = cur.parent
        if (ts.isIfStatement(p) && p.expression === cur) {
            return definitelyTerminates(p.thenStatement)
        }
        // Stop at statement / declaration / assignment boundaries
        if (
            ts.isVariableDeclaration(p)
            || (ts.isBinaryExpression(p) && ASSIGN_OPS.has(p.operatorToken.kind))
            || ts.isReturnStatement(p)
            || ts.isThrowStatement(p)
            || ts.isExpressionStatement(p)
            || ts.isBlock(p)
            || ts.isClassLike(p)
        ) {
            return false
        }
        cur = p
    }
    return false
}

function analyzeUnserializedMutatorsInClass(
    file: string,
    sf: ts.SourceFile,
    container: StatefulContainer,
    findings: AsyncRaceFinding[],
): void {
    if (container.kind !== 'class') return

    for (const callable of container.asyncCallables) {
        if (TEARDOWN_METHOD_RE.test(stripLeadingSigil(callable.name))) continue
        if (container.callerSerializedMethods.has(callable.name)) continue
        if (methodHasSerialization(callable, callable.body)) continue
        if (!nodeContainsAwait(callable.body)) continue

        // Walk statements in order to detect:
        //  - data read of `this.<field>` before an `await`
        //  - write of the same `this.<field>` after that `await` (outside `finally`)
        //  - WITHOUT an epoch/seq/CAS/cancellation/identity-token/version-snapshot check between the `await` and the write
        const readBeforeAwait = new Map<string, number>() // field -> first read line
        const tokenComparisons = new Map<string, TokenRef>() // localVar -> { field, capturedAtAwait }
        const snapshotExprs = new Map<string, SnapshotExprRef>() // localVar -> { key, capturedAtAwait }
        const epochSnapshots = new Set<string>()
        const localGuardFns = new Set<string>()
        let awaitCount = 0
        let seenAwait = false
        let lastAwaitLine = 0
        let epochGuardedSinceAwait = false
        const rmwHits = new Map<string, { readLine: number, awaitLine: number, writeLine: number }>()

        const isCandidateRmwField = (field: string): boolean => {
            if (container.guardFields.has(field)) return false
            if (container.awaitedPromiseFields.has(field)) return false
            if (isGuardName(field) || isAbortRelatedName(field)) return false
            if (isMetricsOrLogField(field)) return false
            const clean = stripLeadingSigil(field)
            if (CLEANUP_HANDLE_FIELD_RE.test(clean) || BUSY_OR_LOCK_FIELD_RE.test(clean)) return false
            return true
        }

        const checkRmwGuardPolarity = (cond: ts.Node, ignoreAwaitCount = false): GuardPolarity => {
            const evalNode = (node: ts.Node): GuardPolarity => {
                if (ts.isTypeNode(node)) return 'none'
                const u = ts.isExpression(node) ? unwrapExpr(node) : node

                if (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.ExclamationToken) {
                    return flipGuardPolarity(evalNode(u.operand))
                }

                if (ts.isBinaryExpression(u)) {
                    const op = u.operatorToken.kind
                    if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.BarBarToken) {
                        return combineGuardPolarity(evalNode(u.left), evalNode(u.right))
                    }

                    // Identity-token / CAS check (`tok !== this._cts`, `this.items !== cur`)
                    // and version-snapshot check (`ver !== model.getVersionId()`, `v !== doc.version`)
                    if (EQUALITY_OPS.has(op)) {
                        const l = unwrapExpr(u.left)
                        const r = unwrapExpr(u.right)
                        const polarity: GuardPolarity = isEqualityMismatchOp(op) ? 'stale' : 'fresh'

                        const checkTokenPair = (a: ts.Expression, b: ts.Expression): boolean => {
                            if (!ts.isIdentifier(a)) return false
                            const ref = tokenComparisons.get(a.text)
                            if (!ref) return false
                            if (!ignoreAwaitCount && awaitCount <= ref.capturedAtAwait) return false
                            return getThisPropertyName(b) === ref.field
                        }
                        if (checkTokenPair(l, r) || checkTokenPair(r, l)) {
                            return polarity
                        }

                        const checkSnapPair = (a: ts.Expression, b: ts.Expression): boolean => {
                            if (!ts.isIdentifier(a)) return false
                            const ref = snapshotExprs.get(a.text)
                            if (!ref) return false
                            if (!ignoreAwaitCount && awaitCount <= ref.capturedAtAwait) return false
                            return canonicalSnapshotExpr(b) === ref.key
                        }
                        if (checkSnapPair(l, r) || checkSnapPair(r, l)) {
                            return polarity
                        }
                    }
                }

                // VS Code / Monaco `CancellationToken` `.isCancellationRequested`
                if (ts.isPropertyAccessExpression(u) && isCancellationRequestedAccess(u)) {
                    return 'stale'
                }

                let foundClassic = false
                walkSameFunction(u, (n) => {
                    if (foundClassic) return false
                    // Counter epoch/seq check (`ep !== this.epoch`, `this.seq !== seq`)
                    if (ts.isExpression(n)) {
                        const prop = getThisPropertyName(n)
                        if (prop && isCounterGuardName(prop)) {
                            foundClassic = true
                            return false
                        }
                    }
                    if (ts.isPropertyAccessExpression(n) && isCancellationRequestedAccess(n)) {
                        foundClassic = true
                        return false
                    }
                    if (ts.isIdentifier(n) && epochSnapshots.has(n.text)) {
                        foundClassic = true
                        return false
                    }
                    // Guard helper call (`this.isStale(...)`, `this.isCurrent(...)`, local guard closure)
                    if (ts.isCallExpression(n)) {
                        const callee = unwrapExpr(n.expression)
                        if (ts.isIdentifier(callee) && localGuardFns.has(callee.text)) {
                            foundClassic = true
                            return false
                        }
                        const calleeName = getCalleeName(callee)
                        if (calleeName && (container.guardHelperMethods.has(calleeName) || GUARD_HELPER_NAME_RE.test(stripLeadingSigil(calleeName)))) {
                            foundClassic = true
                            return false
                        }
                    }
                })
                return foundClassic ? 'any' : 'none'
            }
            return evalNode(cond)
        }

        const recordFieldRead = (node: ts.PropertyAccessExpression, field: string) => {
            if (!isCandidateRmwField(field)) return
            if (isGuardOnlyEarlyReturnRead(node)) return
            // Don't treat the LHS of a simple assignment (`this.x = ...`) as a read
            if (
                node.parent
                && ts.isBinaryExpression(node.parent)
                && node.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
                && unwrapExpr(node.parent.left) === node
            ) {
                return
            }
            // Don't treat a method call directly on `this` (`this.helper()`) as a state field read
            if (node.parent && ts.isCallExpression(node.parent) && unwrapExpr(node.parent.expression) === node) {
                return
            }
            if (!readBeforeAwait.has(field)) {
                readBeforeAwait.set(field, lineOf(sf, node))
            }
        }

        const recordFieldWrite = (node: ts.Node, field: string, rhs: ts.Expression | undefined, inFinally: boolean) => {
            if (inFinally || !seenAwait) return
            if (epochGuardedSinceAwait) return
            if (!isCandidateRmwField(field)) return
            // Ignore writing a boolean/null literal unless the field was genuinely read as data into a var or used in RHS
            const readLine = readBeforeAwait.get(field)
            if (readLine === undefined) return
            if (rhs && isBooleanOrNullLiteral(rhs)) return
            if (!rmwHits.has(field)) {
                rmwHits.set(field, { readLine, awaitLine: lastAwaitLine, writeLine: lineOf(sf, node) })
            }
        }

        const scanExpr = (expr: ts.Expression, inFinally: boolean) => {
            const u = unwrapExpr(expr)
            if (isFunctionLikeNode(u) || ts.isClassLike(u)) return

            if (ts.isAwaitExpression(u)) {
                scanExpr(u.expression, inFinally)
                seenAwait = true
                awaitCount++
                lastAwaitLine = lineOf(sf, u)
                epochGuardedSinceAwait = false
                return
            }

            if (ts.isBinaryExpression(u) && (u.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken || u.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
                scanExpr(u.left, inFinally)
                const polarity = checkRmwGuardPolarity(u.left, false)
                const prev = epochGuardedSinceAwait
                const guardsRhs = seenAwait && (
                    polarity === 'any'
                    || (u.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken && polarity === 'fresh')
                    || (u.operatorToken.kind === ts.SyntaxKind.BarBarToken && polarity === 'stale')
                )
                if (guardsRhs) epochGuardedSinceAwait = true
                scanExpr(u.right, inFinally)
                if (guardsRhs) epochGuardedSinceAwait = prev
                return
            }

            if (ts.isConditionalExpression(u)) {
                scanExpr(u.condition, inFinally)
                const polarity = checkRmwGuardPolarity(u.condition, false)
                const prev = epochGuardedSinceAwait
                if (seenAwait && (polarity === 'any' || polarity === 'fresh')) epochGuardedSinceAwait = true
                scanExpr(u.whenTrue, inFinally)
                epochGuardedSinceAwait = prev
                if (seenAwait && (polarity === 'any' || polarity === 'stale')) epochGuardedSinceAwait = true
                scanExpr(u.whenFalse, inFinally)
                epochGuardedSinceAwait = prev
                return
            }

            if (ts.isBinaryExpression(u) && ASSIGN_OPS.has(u.operatorToken.kind)) {
                // Compound assignments like `this.count += ...` read `this.count` too
                const lhsProp = getThisPropertyName(u.left)
                if (lhsProp && u.operatorToken.kind !== ts.SyntaxKind.EqualsToken && !seenAwait) {
                    const lhsU = unwrapExpr(u.left)
                    if (ts.isPropertyAccessExpression(lhsU)) recordFieldRead(lhsU, lhsProp)
                }
                scanExpr(u.right, inFinally)
                if (u.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                    const rhsU = unwrapExpr(u.right)
                    const lhsU = unwrapExpr(u.left)
                    if (lhsProp && ts.isIdentifier(rhsU)) {
                        tokenComparisons.set(rhsU.text, { field: lhsProp, capturedAtAwait: awaitCount })
                    }
                    if (ts.isIdentifier(lhsU)) {
                        const refField = getThisPropertyName(rhsU)
                            ?? extractAssignedStateField(rhsU, 'class', container.stateFields)
                        if (refField && !isCounterGuardName(refField)) {
                            tokenComparisons.set(lhsU.text, { field: refField, capturedAtAwait: awaitCount })
                        }
                        else {
                            tokenComparisons.delete(lhsU.text)
                        }
                        const snapKey = canonicalSnapshotExpr(rhsU)
                        if (snapKey) {
                            snapshotExprs.set(lhsU.text, { key: snapKey, capturedAtAwait: awaitCount })
                        }
                        else {
                            snapshotExprs.delete(lhsU.text)
                        }
                        if (checkRmwGuardPolarity(rhsU, false) !== 'none') {
                            epochSnapshots.add(lhsU.text)
                        }
                    }
                }
                if (lhsProp) {
                    recordFieldWrite(u, lhsProp, u.right, inFinally)
                    return
                }
                const rootProp = getRootThisPropertyName(u.left)
                if (rootProp) {
                    recordFieldWrite(u, rootProp, u.right, inFinally)
                    return
                }
                scanExpr(u.left, inFinally)
                return
            }

            if (ts.isPrefixUnaryExpression(u) || ts.isPostfixUnaryExpression(u)) {
                if (u.operator === ts.SyntaxKind.PlusPlusToken || u.operator === ts.SyntaxKind.MinusMinusToken) {
                    const prop = getThisPropertyName(u.operand)
                    if (prop) {
                        if (!seenAwait) {
                            const opU = unwrapExpr(u.operand)
                            if (ts.isPropertyAccessExpression(opU)) recordFieldRead(opU, prop)
                        }
                        else {
                            recordFieldWrite(u, prop, undefined, inFinally)
                        }
                        return
                    }
                }
                scanExpr(u.operand, inFinally)
                return
            }

            if (ts.isCallExpression(u)) {
                const isSyncWrapper = isSyncCallbackWrapperCall(u)
                for (const arg of u.arguments) {
                    const argU = unwrapExpr(arg)
                    if (isSyncWrapper && (ts.isArrowFunction(argU) || ts.isFunctionExpression(argU)) && !isAsyncFunction(argU)) {
                        if (ts.isBlock(argU.body)) scanBlock(argU.body, inFinally)
                        else scanExpr(argU.body, inFinally)
                    }
                    else {
                        scanExpr(arg, inFinally)
                    }
                }
                const calleeU = unwrapExpr(u.expression)
                if (ts.isPropertyAccessExpression(calleeU) && MUTATING_COLLECTION_METHODS.has(calleeU.name.text)) {
                    const recvProp = getThisPropertyName(calleeU.expression)
                    if (recvProp) {
                        recordFieldWrite(u, recvProp, undefined, inFinally)
                        return
                    }
                }
                if (ts.isPropertyAccessExpression(calleeU) && isThisRef(calleeU.expression) && STORE_MUTATOR_METHODS.has(calleeU.name.text)) {
                    const keys = u.arguments.length > 0 ? extractObjectLiteralKeys(u.arguments[0]) : []
                    for (const k of keys) recordFieldWrite(u, k, undefined, inFinally)
                    return
                }
                scanExpr(u.expression, inFinally)
                return
            }

            if (ts.isPropertyAccessExpression(u) && isThisRef(u.expression)) {
                if (!seenAwait) {
                    recordFieldRead(u, u.name.text)
                }
                return
            }

            ts.forEachChild(u, (c) => {
                if (ts.isExpression(c)) scanExpr(c, inFinally)
            })
        }

        const scanStmt = (stmt: ts.Statement, inFinally: boolean) => {
            if (ts.isBlock(stmt)) {
                scanBlock(stmt, inFinally)
                return
            }
            if (ts.isVariableStatement(stmt)) {
                for (const decl of stmt.declarationList.declarations) {
                    if (!decl.initializer) continue
                    const initU = unwrapExpr(decl.initializer)

                    if (ts.isIdentifier(decl.name) && (ts.isArrowFunction(initU) || ts.isFunctionExpression(initU)) && !isAsyncFunction(initU)) {
                        if (checkRmwGuardPolarity(initU.body, true) !== 'none') {
                            localGuardFns.add(decl.name.text)
                        }
                        continue
                    }

                    scanExpr(decl.initializer, inFinally)

                    if (ts.isIdentifier(decl.name)) {
                        const prop = getThisPropertyName(decl.initializer)
                            ?? extractAssignedStateField(decl.initializer, 'class', container.stateFields)
                        if (prop) {
                            if (isCounterGuardName(prop)) epochSnapshots.add(decl.name.text)
                            else tokenComparisons.set(decl.name.text, { field: prop, capturedAtAwait: awaitCount })
                        }
                        else {
                            // Also handle `const seq = ++this.epoch`
                            walkSameFunction(decl.initializer, (n) => {
                                if (ts.isExpression(n)) {
                                    const p = getThisPropertyName(n)
                                    if (p && isCounterGuardName(p)) epochSnapshots.add(decl.name.getText(sf))
                                }
                            })
                        }
                        const snapKey = canonicalSnapshotExpr(decl.initializer)
                        if (snapKey) {
                            snapshotExprs.set(decl.name.text, { key: snapKey, capturedAtAwait: awaitCount })
                        }
                        if (checkRmwGuardPolarity(decl.initializer, false) !== 'none') {
                            epochSnapshots.add(decl.name.text)
                        }
                    }
                }
                return
            }
            if (ts.isExpressionStatement(stmt)) {
                scanExpr(stmt.expression, inFinally)
                return
            }
            if (ts.isReturnStatement(stmt) && stmt.expression) {
                scanExpr(stmt.expression, inFinally)
                return
            }
            if (ts.isThrowStatement(stmt) && stmt.expression) {
                scanExpr(stmt.expression, inFinally)
                return
            }
            if (ts.isIfStatement(stmt)) {
                scanExpr(stmt.expression, inFinally)
                const polarity = checkRmwGuardPolarity(stmt.expression, false)
                const thenTerm = definitelyTerminates(stmt.thenStatement)
                const elseTerm = stmt.elseStatement ? definitelyTerminates(stmt.elseStatement) : false

                const guardsFallthroughAfterThenTerm = seenAwait && thenTerm && !elseTerm && (polarity === 'any' || polarity === 'stale')
                const guardsThenBranch = seenAwait && !thenTerm && (polarity === 'any' || polarity === 'fresh')
                const guardsElseBranch = seenAwait && !thenTerm && !elseTerm && Boolean(stmt.elseStatement) && polarity === 'stale'

                if (guardsFallthroughAfterThenTerm) {
                    epochGuardedSinceAwait = true
                }

                // Reads inside a terminating branch (e.g. `if (this.client) return this.client`)
                // cannot flow past the `if` into a subsequent `await`.
                const savedReads = new Map(readBeforeAwait)
                const savedTokens = new Map(tokenComparisons)
                const savedSnapExprs = new Map(snapshotExprs)
                const prevEpochGuard = epochGuardedSinceAwait
                if (guardsThenBranch) {
                    epochGuardedSinceAwait = true
                }
                scanStmt(stmt.thenStatement, inFinally)
                if (!thenTerm && !(elseTerm && guardsThenBranch)) {
                    epochGuardedSinceAwait = prevEpochGuard
                }
                if (thenTerm && !elseTerm) {
                    readBeforeAwait.clear()
                    for (const [k, v] of savedReads) readBeforeAwait.set(k, v)
                    tokenComparisons.clear()
                    for (const [k, v] of savedTokens) tokenComparisons.set(k, v)
                    snapshotExprs.clear()
                    for (const [k, v] of savedSnapExprs) snapshotExprs.set(k, v)
                }

                if (stmt.elseStatement) {
                    const beforeElseReads = new Map(readBeforeAwait)
                    const beforeElseTokens = new Map(tokenComparisons)
                    const beforeElseSnapExprs = new Map(snapshotExprs)
                    const beforeElseGuard = epochGuardedSinceAwait
                    if (guardsElseBranch) {
                        epochGuardedSinceAwait = true
                    }
                    scanStmt(stmt.elseStatement, inFinally)
                    if (guardsElseBranch) {
                        epochGuardedSinceAwait = beforeElseGuard
                    }
                    if (elseTerm && !thenTerm) {
                        readBeforeAwait.clear()
                        for (const [k, v] of beforeElseReads) readBeforeAwait.set(k, v)
                        tokenComparisons.clear()
                        for (const [k, v] of beforeElseTokens) tokenComparisons.set(k, v)
                        snapshotExprs.clear()
                        for (const [k, v] of beforeElseSnapExprs) snapshotExprs.set(k, v)
                    }
                }
                return
            }
            if (ts.isTryStatement(stmt)) {
                const beforeTryEpochGuard = epochGuardedSinceAwait
                scanBlock(stmt.tryBlock, inFinally)
                const afterTryEpochGuard = epochGuardedSinceAwait
                if (stmt.catchClause) {
                    epochGuardedSinceAwait = beforeTryEpochGuard
                    scanBlock(stmt.catchClause.block, inFinally)
                    if (definitelyTerminates(stmt.catchClause.block)) {
                        epochGuardedSinceAwait = afterTryEpochGuard
                    }
                    else {
                        epochGuardedSinceAwait = afterTryEpochGuard && epochGuardedSinceAwait
                    }
                }
                if (stmt.finallyBlock) scanBlock(stmt.finallyBlock, true)
                return
            }
            if (ts.isForOfStatement(stmt)) {
                scanExpr(stmt.expression, inFinally)
                if (stmt.awaitModifier) {
                    seenAwait = true
                    awaitCount++
                    lastAwaitLine = lineOf(sf, stmt)
                    epochGuardedSinceAwait = false
                }
                scanStmt(stmt.statement, inFinally)
                return
            }
            if (ts.isForInStatement(stmt)) {
                scanExpr(stmt.expression, inFinally)
                scanStmt(stmt.statement, inFinally)
                return
            }
            if (ts.isForStatement(stmt)) {
                if (stmt.initializer) {
                    if (ts.isVariableDeclarationList(stmt.initializer)) {
                        for (const d of stmt.initializer.declarations) {
                            if (d.initializer) scanExpr(d.initializer, inFinally)
                        }
                    }
                    else {
                        scanExpr(stmt.initializer, inFinally)
                    }
                }
                if (stmt.condition) scanExpr(stmt.condition, inFinally)
                scanStmt(stmt.statement, inFinally)
                if (stmt.incrementor) scanExpr(stmt.incrementor, inFinally)
                return
            }
            if (ts.isWhileStatement(stmt)) {
                scanExpr(stmt.expression, inFinally)
                scanStmt(stmt.statement, inFinally)
                return
            }
            if (ts.isDoStatement(stmt)) {
                scanStmt(stmt.statement, inFinally)
                scanExpr(stmt.expression, inFinally)
                return
            }
            if (ts.isSwitchStatement(stmt)) {
                scanExpr(stmt.expression, inFinally)
                for (const c of stmt.caseBlock.clauses) {
                    for (const s of c.statements) scanStmt(s, inFinally)
                }
                return
            }
            if (ts.isLabeledStatement(stmt)) {
                scanStmt(stmt.statement, inFinally)
            }
        }

        const scanBlock = (block: ts.Block, inFinally: boolean) => {
            for (const s of block.statements) scanStmt(s, inFinally)
        }

        if (ts.isBlock(callable.body)) {
            scanBlock(callable.body, false)
        }
        else {
            scanExpr(callable.body, false)
        }

        for (const [field, hit] of rmwHits) {
            findings.push({
                kind: 'unserialized-async-mutator',
                severity: 'advisory',
                file,
                line: hit.writeLine,
                owner: container.owner,
                method: callable.name,
                mutatedField: field,
                detail: `${container.owner}.${callable.name}() reads this.${field} (line ${hit.readLine}) before await (line ${hit.awaitLine}) and mutates this.${field} after await without serialization or an epoch/CAS guard.`,
                fix: `Serialize concurrent calls (e.g. via a queue/mutex/lane), re-read this.${field} after await, or guard the write with an epoch/CAS check.`,
            })
        }
    }
}

// ─── Entrypoint ──────────────────────────────────────────────────────────────

function collectModuleDateNowVars(sf: ts.SourceFile): Set<string> {
    const vars = new Set<string>()
    for (const stmt of sf.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name)) continue
            if (decl.initializer && isDateNowCall(decl.initializer)) {
                vars.add(decl.name.text)
            }
        }
    }
    // Also detect top-level `let x = 0` later assigned `x = Date.now()`
    const topLevelLets = new Set<string>()
    for (const stmt of sf.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        if (stmt.declarationList.flags & ts.NodeFlags.Const) continue
        for (const decl of stmt.declarationList.declarations) {
            if (ts.isIdentifier(decl.name)) topLevelLets.add(decl.name.text)
        }
    }
    if (topLevelLets.size > 0) {
        const walk = (n: ts.Node) => {
            if (ts.isTypeNode(n)) return
            if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                const lhs = unwrapExpr(n.left)
                if (ts.isIdentifier(lhs) && topLevelLets.has(lhs.text) && isDateNowCall(n.right)) {
                    vars.add(lhs.text)
                }
            }
            ts.forEachChild(n, walk)
        }
        walk(sf)
    }
    return vars
}

export function analyzeAsyncRaces(
    fileContents: ReadonlyMap<string, string>,
    config?: AsyncRaceConfig,
): AsyncRaceReport {
    if (config?.enabled === false) {
        return {
            findings: [],
            staleWrites: 0,
            wallClockRaces: 0,
            unserializedMutators: 0,
        }
    }

    const findings: AsyncRaceFinding[] = []

    const sortedFiles = [...fileContents.keys()].sort()
    for (const rawFile of sortedFiles) {
        const content = fileContents.get(rawFile)
        if (!content) continue
        const file = normalizePath(rawFile)
        if (isSkippedFile(file) || isIgnoredFile(file, config?.ignoreFiles)) continue

        // Fast pre-filter: skip files with neither `await` nor `Date.now`
        if (!content.includes('await') && !content.includes('Date.now')) continue

        const sf = parseSourceFile(file, content)

        // 1. Discover stateful containers (classes, module controllers, closure controllers)
        const classContainers = collectClassContainers(sf)
        const moduleContainer = collectModuleContainer(file, sf)
        const closureContainers = collectClosureControllers(sf)

        const allContainers: StatefulContainer[] = [
            ...classContainers,
            ...(moduleContainer ? [moduleContainer] : []),
            ...closureContainers,
        ]

        // 2. Run Detector 1 (stale-write-after-await) on all lifecycle-guarded containers
        for (const container of allContainers) {
            analyzeStaleWritesInContainer(file, sf, container, findings)
        }

        // 3. Run Detector 2 (wall-clock-race) across the file
        if (content.includes('Date.now')) {
            const classDateNowFields = new Map<ts.Node, ReadonlySet<string>>()
            for (const c of classContainers) {
                classDateNowFields.set(c.node, c.dateNowFields)
            }
            const moduleDateNowVars = collectModuleDateNowVars(sf)
            analyzeWallClockRacesInFile(file, sf, classDateNowFields, moduleDateNowVars, findings)
        }

        // 4. Run Detector 3 (unserialized-async-mutator) on stateful classes
        for (const container of classContainers) {
            analyzeUnserializedMutatorsInClass(file, sf, container, findings)
        }
    }

    findings.sort((a, b) =>
        a.file.localeCompare(b.file)
        || a.line - b.line
        || a.kind.localeCompare(b.kind)
        || a.owner.localeCompare(b.owner)
        || a.method.localeCompare(b.method)
        || a.mutatedField.localeCompare(b.mutatedField),
    )

    let staleWrites = 0
    let wallClockRaces = 0
    let unserializedMutators = 0
    for (const f of findings) {
        if (f.kind === 'stale-write-after-await') staleWrites++
        else if (f.kind === 'wall-clock-race') wallClockRaces++
        else if (f.kind === 'unserialized-async-mutator') unserializedMutators++
    }

    return {
        findings,
        staleWrites,
        wallClockRaces,
        unserializedMutators,
    }
}
