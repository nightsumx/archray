// Lifecycle Resource Leak, In-Flight Gate / Bool Lock Poisoning & Fanout Isolation Analyzer.
//
// Pure TypeScript AST static analyzer (zero regex over source text) detecting six
// high-impact runtime lifecycle bugs with strict false-positive suppression:
//   1. uncleaned-resource:       mutable resources (Map/Set, setTimeout/setInterval,
//                                AbortController, subscription handles, disposer arrays,
//                                addEventListener) owned by a class or factory closure
//                                with teardown methods that are not cleaned in teardown
//                                (or its 1-2 hop helpers / per-key teardown).
//   2. poisoned-inflight-gate:   single-flight Promise/gate values (`this.xxxPromise`,
//                                outer `let xxxLoading`, etc.) set to a truthy/Promise
//                                value before an `await` (or Promise chain) and reset
//                                only in the happy path (outside `finally`, `.finally()`,
//                                or error-handling recovery).
//   3. unisolated-fanout:        observer/listener broadcast loops (`for...of` / `.forEach`)
//                                invoking subscriber callbacks without a per-listener
//                                `try { ... } catch` inside the loop body, allowing one
//                                throwing subscriber to abort notification for all others.
//   4. poisoned-bool-lock:       async re-entrancy boolean locks (`this.running`,
//                                `this.flushing`, outer `let syncing`, etc.) set to `true`
//                                before `await` and reset to `false` only on the normal
//                                completion path outside `finally`/`catch` recovery.
//   5. floating-then:            discarded 1-argument `.then(onFulfilled)` chains
//                                (including `.then(fn).finally(...)` and `void ...`)
//                                with no trailing `.catch(...)` or 2nd `onRejected` arg.
//   6. poisoned-promise-map:     module-level or class-field `Map` caches storing a
//                                Promise (or object containing a Promise) without
//                                handling rejection or evicting the key on rejection.

import ts from 'typescript'
import { getParsedSourceFile } from './astPool'

export interface LifecycleLeakConfig {
    enabled?: boolean
    ignoreFiles?: readonly string[]
    checkFanoutIsolation?: boolean
    checkBoolLocks?: boolean
    checkFloatingThen?: boolean
    checkPoisonedPromiseMap?: boolean
}

export type LifecycleLeakKind =
    | 'uncleaned-resource'
    | 'poisoned-inflight-gate'
    | 'unisolated-fanout'
    | 'poisoned-bool-lock'
    | 'floating-then'
    | 'poisoned-promise-map'

export interface LifecycleLeakFinding {
    kind: LifecycleLeakKind
    severity: 'error' | 'advisory'
    file: string
    line: number
    owner: string // class name or factory/function name
    resource: string // field/var/collection name
    teardownMethod?: string
    detail: string
    fix: string
}

export interface LifecycleLeakReport {
    findings: LifecycleLeakFinding[]
    uncleanedResources: number
    poisonedGates: number
    unisolatedFanouts: number
    poisonedBoolLocks: number
    floatingThens: number
    poisonedPromiseMaps: number
    byKind: Record<LifecycleLeakKind, number>
}

export const EMPTY_LIFECYCLE_REPORT: LifecycleLeakReport = {
    findings: [],
    uncleanedResources: 0,
    poisonedGates: 0,
    unisolatedFanouts: 0,
    poisonedBoolLocks: 0,
    floatingThens: 0,
    poisonedPromiseMaps: 0,
    byKind: {
        'uncleaned-resource': 0,
        'poisoned-inflight-gate': 0,
        'unisolated-fanout': 0,
        'poisoned-bool-lock': 0,
        'floating-then': 0,
        'poisoned-promise-map': 0,
    },
}

// ─── Constants & Matchers (applied only to AST identifier/path strings) ──────

const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i
const SOURCE_FILE_RE = /\.[cm]?[jt]sx?$/i
const DECL_FILE_RE = /\.d\.[cm]?ts$/i

const FULL_TEARDOWN_RE = /^(?:close|dispose|destroy|stop|shutdown|teardown|onClosed|cleanup|closeAll|disposeAll|destroyAll|stopAll|shutdownAll|cleanupAll)$/i
const EXPLICIT_ENTITY_TEARDOWN_RE = /^(?:onClosed|dispose|destroy|close|disposeAll|destroyAll|closeAll)$/i
const PER_KEY_TEARDOWN_RE = /^(?:onClosed|remove|delete|unregister|detach|evict|release|close|dispose|destroy|cleanup)$/i

const GATE_NAME_RE = /(?:Promise|Loading|Pending|InFlight|Running|Busy)$|^(?:loading|pending|inFlight|starting|initializing)$/i
const BOOL_LOCK_NAME_RE = /^(running|busy|flushing|draining|syncing|loading|connecting|starting|reconnecting|refreshing|scanning|polling|inFlight|locked|updating|saving|processing|emitting|sending|compacting|reloading)$/i

const FANOUT_COLLECTION_RE = /(listeners?|subscribers?|handlers?|callbacks?|observers?|watchers?|onChange|hooks)$/i
const FANOUT_NON_CALLBACK_COLLECTION_RE = /(clients?|sockets?|threads?|entries|sinks?)$/i
const FANOUT_CALLBACK_PROPS = new Set(['cb', 'fn', 'handler', 'listener'])

const DISPOSER_NAME_RE = /(?:unsub|dispos|cleanup|teardown|destroy)/i
const OFF_DISPOSER_NAME_RE = /^_?off(?:s|Fns?|Handlers?|Callbacks?|Listeners?)?$|^_?off[A-Z]/
const GENERAL_SUBSCRIBER_ARRAY_RE = /(?:listeners?|callbacks?|handlers?|subscribers?|observers?|hooks)$/i
const CLEANUP_HELPER_NAME_RE = /^(?:clear|dispose|cleanup|destroy|stop|close|abort|cancel|unsub|remove|reset|drain|flush|release|teardown)/i
const PAIRED_CLOSE_PROP_RE = /^on(?:close|closed|exit|end|disconnect|dispose|destroy|abort|unload|pagehide)$/i
const PAIRED_CLEANUP_METHOD_RE = /^(?:onClose|onClosed|onDisconnect|onExit|onEnd|onDispose|onDestroy|handleClose|handleDisconnect|cleanup|cleanUp|teardown|disconnect|reset|detach|unmount|unbind|deactivate|removeListeners|clearListeners|unbindEvents|detachEvents)$/i

const TIMER_CREATE_NAMES = new Set(['setTimeout', 'setInterval'])
const TIMER_CLEAR_NAMES = new Set(['clearTimeout', 'clearInterval'])
const EXTRA_TEARDOWN_CALL_NAMES = new Set(['cancelAnimationFrame', 'clearImmediate', 'cancelIdleCallback'])
const SUBSCRIPTION_METHODS = new Set(['subscribe', 'on'])
const SUBSCRIPTION_CLEANUP_METHODS = new Set([
    'unsubscribe', 'dispose', 'close', 'destroy', 'stop', 'off', 'remove', 'disconnect', 'cancel',
    'cleanup', 'removeEventListener', 'removeAllListeners',
])
const TRANSIENT_COMPLETION_EVENTS = new Set([
    'mouseup', 'pointerup', 'pointercancel', 'touchend', 'touchcancel',
    'dragend', 'blur', 'keyup',
])
const DISPOSER_OBJECT_METHOD_NAMES = new Set(['dispose', 'cleanup', 'unsubscribe'])
const DISPOSER_STORE_CLEANUP_METHODS = new Set(['dispose', 'destroy', 'cleanup', 'clear'])
const LIFECYCLE_EXIT_EVENTS = new Set(['exit', 'close', 'disconnect', 'end', 'dispose', 'destroy', 'abort'])
const GATE_ASSIGN_OPS = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.EqualsToken,
    ts.SyntaxKind.QuestionQuestionEqualsToken,
    ts.SyntaxKind.BarBarEqualsToken,
])
const GENERIC_CLEANUP_METHODS = new Set([
    'clear', 'delete', 'abort', 'close', 'dispose', 'destroy', 'stop', 'shutdown',
    'unsubscribe', 'disconnect', 'kill', 'terminate', 'end', 'off', 'remove',
    'removeEventListener', 'removeAllListeners', 'cancel', 'release', 'unobserve', 'unref',
])
const GLOBAL_EVENT_TARGETS = new Set([
    'window', 'document', 'globalThis', 'self', 'process',
    'navigator', 'ipcRenderer', 'screen', 'history', 'visualViewport',
])
const EXTERNAL_DOM_PROPS = new Set([
    'ownerDocument', 'defaultView', 'body', 'documentElement', 'head',
    'visualViewport', 'parentElement', 'parentNode', 'host',
])
const EXTERNAL_DOM_QUERY_METHODS = new Set([
    'matchMedia', 'querySelector', 'querySelectorAll', 'getElementById',
    'getElementsByClassName', 'getElementsByTagName', 'getElementsByName',
    'closest',
])

function isDisposerArrayName(name: string): boolean {
    return DISPOSER_NAME_RE.test(name) || OFF_DISPOSER_NAME_RE.test(name)
}

const MAX_HELPER_HOPS = 2

// ─── AST Utilities ───────────────────────────────────────────────────────────

function parseSourceFile(file: string, content: string): ts.SourceFile {
    return getParsedSourceFile(file, content)
}

function lineOf(sf: ts.SourceFile, node: ts.Node): number {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
}

function normalizePath(file: string): string {
    return file.replace(/\\/g, '/')
}

function isTestFile(file: string): boolean {
    return TEST_FILE_RE.test(normalizePath(file))
}

function shouldSkipFile(file: string, ignoreFiles?: readonly string[]): boolean {
    const norm = normalizePath(file)
    if (!SOURCE_FILE_RE.test(norm) || DECL_FILE_RE.test(norm)) return true
    if (isTestFile(norm)) return true
    if (!ignoreFiles || ignoreFiles.length === 0) return false
    for (const raw of ignoreFiles) {
        const pat = normalizePath(raw).trim()
        if (!pat) continue
        if (norm === pat || norm.endsWith(`/${pat}`) || norm.startsWith(`${pat}/`)) return true
        if (pat.includes('*')) {
            const escaped = pat
                .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
                .replace(/\*\*/g, '.*')
                .replace(/\*/g, '[^/]*')
            if (new RegExp(`(?:^|/)${escaped}$`).test(norm)) return true
        }
    }
    return false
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

function getPropertyNameText(name: ts.PropertyName | ts.BindingName): string | null {
    if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) {
        return name.text
    }
    if (ts.isPrivateIdentifier(name)) {
        return name.text
    }
    return null
}

function hasStaticModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return !!mods?.some(m => m.kind === ts.SyntaxKind.StaticKeyword)
}

function hasAsyncModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return !!mods?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword)
}

function isFunctionLikeNode(
    node: ts.Node,
): node is ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration | ts.ConstructorDeclaration {
    return ts.isFunctionDeclaration(node)
        || ts.isFunctionExpression(node)
        || ts.isArrowFunction(node)
        || ts.isMethodDeclaration(node)
        || ts.isConstructorDeclaration(node)
}

function getThisPropName(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isPropertyAccessExpression(u) && unwrapExpr(u.expression).kind === ts.SyntaxKind.ThisKeyword) {
        return u.name.text
    }
    return null
}

function isSimpleCallee(expr: ts.Expression, names: ReadonlySet<string>): string | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u) && names.has(u.text)) return u.text
    if (ts.isPropertyAccessExpression(u)) {
        const obj = unwrapExpr(u.expression)
        if (ts.isIdentifier(obj) && (obj.text === 'globalThis' || obj.text === 'window' || obj.text === 'self') && names.has(u.name.text)) {
            return u.name.text
        }
    }
    return null
}

function isNewExpressionOf(expr: ts.Expression, className: string): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isNewExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    if (ts.isIdentifier(callee) && callee.text === className) return true
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === className) {
        const base = unwrapExpr(callee.expression)
        if (ts.isIdentifier(base) && (base.text === 'globalThis' || base.text === 'window')) return true
    }
    return false
}

function isCreateElementCall(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    if (ts.isPropertyAccessExpression(callee) && (callee.name.text === 'createElement' || callee.name.text === 'createElementNS')) {
        return true
    }
    return false
}

function isDrainSpliceCall(node: ts.CallExpression): boolean {
    if (node.arguments.length === 0) return false
    const arg0 = unwrapExpr(node.arguments[0]!)
    if (!ts.isNumericLiteral(arg0) || arg0.text !== '0') return false
    if (node.arguments.length === 1) return true
    if (node.arguments.length === 2) {
        const arg1 = unwrapExpr(node.arguments[1]!)
        if (ts.isPropertyAccessExpression(arg1) && arg1.name.text === 'length') return true
        if (ts.isIdentifier(arg1) && arg1.text === 'Infinity') return true
    }
    return false
}

function isExternalTargetExpr(expr: ts.Expression, externalNames: ReadonlySet<string>): boolean {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        return GLOBAL_EVENT_TARGETS.has(u.text) || externalNames.has(u.text)
    }
    if (ts.isPropertyAccessExpression(u)) {
        if (EXTERNAL_DOM_PROPS.has(u.name.text)) return true
        return isExternalTargetExpr(u.expression, externalNames)
    }
    if (ts.isElementAccessExpression(u)) {
        return isExternalTargetExpr(u.expression, externalNames)
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee) && callee.text === 'matchMedia') return true
        if (ts.isPropertyAccessExpression(callee)) {
            const m = callee.name.text
            if (m === 'matchMedia') return true
            if (EXTERNAL_DOM_QUERY_METHODS.has(m) && isExternalTargetExpr(callee.expression, externalNames)) {
                return true
            }
        }
    }
    if (ts.isBinaryExpression(u)
        && (u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken
            || u.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
        return isExternalTargetExpr(u.left, externalNames) || isExternalTargetExpr(u.right, externalNames)
    }
    if (ts.isConditionalExpression(u)) {
        return isExternalTargetExpr(u.whenTrue, externalNames) || isExternalTargetExpr(u.whenFalse, externalNames)
    }
    return false
}

function collectParamNames(fn: ts.FunctionLikeDeclaration): Set<string> {
    const names = new Set<string>()
    for (const p of fn.parameters) {
        const ids: string[] = []
        collectBindingIdentifiers(p.name, ids)
        for (const id of ids) names.add(id)
    }
    return names
}

function isEmptyArrayLiteral(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    return ts.isArrayLiteralExpression(u) && u.elements.length === 0
}

function isTimerCall(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isCallExpression(u)) {
        if (isSimpleCallee(u.expression, TIMER_CREATE_NAMES) !== null) return true
        // Support setTimeout(...).unref?.() chained return
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'unref') {
            return isTimerCall(callee.expression)
        }
    }
    return false
}

function isSubscriptionCall(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    if (ts.isIdentifier(callee) && callee.text === 'on') return true
    if (ts.isPropertyAccessExpression(callee) && SUBSCRIPTION_METHODS.has(callee.name.text)) {
        return true
    }
    return false
}

function isLiteralKey(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    return ts.isStringLiteral(u)
        || ts.isNumericLiteral(u)
        || ts.isNoSubstitutionTemplateLiteral(u)
        || u.kind === ts.SyntaxKind.TrueKeyword
        || u.kind === ts.SyntaxKind.FalseKeyword
        || u.kind === ts.SyntaxKind.NullKeyword
}

function isFalsyResetValue(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (u.kind === ts.SyntaxKind.NullKeyword || u.kind === ts.SyntaxKind.FalseKeyword) return true
    if (ts.isIdentifier(u) && u.text === 'undefined') return true
    if (ts.isVoidExpression(u)) return true
    return false
}

function isTruthyGateValue(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (isFalsyResetValue(u)) return false
    if (ts.isNumericLiteral(u) && u.text === '0') return false
    if ((ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) && u.text === '') return false
    return true
}

function isTrueLiteral(expr: ts.Expression): boolean {
    return unwrapExpr(expr).kind === ts.SyntaxKind.TrueKeyword
}

function isFalseLiteral(expr: ts.Expression): boolean {
    return unwrapExpr(expr).kind === ts.SyntaxKind.FalseKeyword
}

function hasArchrayOkCommentOnLine(sf: ts.SourceFile, line1Based: number, commentOnlyLine = false): boolean {
    const starts = sf.getLineStarts()
    if (line1Based < 1 || line1Based > starts.length) return false
    const start = starts[line1Based - 1]!
    const end = line1Based < starts.length ? starts[line1Based]! : sf.text.length
    const lineText = sf.text.slice(start, end)
    if (!lineText.includes('archray-ok:')) return false

    const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, lineText)
    let foundComment = false
    let hasCodeToken = false
    while (true) {
        const kind = scanner.scan()
        if (kind === ts.SyntaxKind.EndOfFileToken) break
        if (kind === ts.SyntaxKind.SingleLineCommentTrivia || kind === ts.SyntaxKind.MultiLineCommentTrivia) {
            if (scanner.getTokenText().includes('archray-ok:')) {
                foundComment = true
            }
        }
        else if (kind !== ts.SyntaxKind.WhitespaceTrivia && kind !== ts.SyntaxKind.NewLineTrivia) {
            hasCodeToken = true
        }
    }
    if (!foundComment) return false
    return commentOnlyLine ? !hasCodeToken : true
}

function isSuppressedByArchrayOk(sf: ts.SourceFile, ...lines: number[]): boolean {
    for (const ln of lines) {
        if (hasArchrayOkCommentOnLine(sf, ln, false)) return true
        if (hasArchrayOkCommentOnLine(sf, ln - 1, true)) return true
    }
    return false
}

function collectBindingIdentifiers(name: ts.BindingName, out: string[]): void {
    if (ts.isIdentifier(name)) {
        out.push(name.text)
    }
    else if (ts.isArrayBindingPattern(name)) {
        for (const el of name.elements) {
            if (ts.isBindingElement(el)) collectBindingIdentifiers(el.name, out)
        }
    }
    else if (ts.isObjectBindingPattern(name)) {
        for (const el of name.elements) {
            collectBindingIdentifiers(el.name, out)
        }
    }
}

function countRequiredParams(params: ts.NodeArray<ts.ParameterDeclaration>): number {
    let count = 0
    for (const p of params) {
        if (!p.questionToken && !p.initializer && !p.dotDotDotToken) count++
    }
    return count
}

function inferClassName(node: ts.ClassLikeDeclaration): string {
    if (node.name) return node.name.text
    const parent = node.parent
    if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text
    if (ts.isPropertyAssignment(parent)) {
        const prop = getPropertyNameText(parent.name)
        if (prop) return prop
    }
    if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = unwrapExpr(parent.left)
        if (ts.isIdentifier(left)) return left.text
        if (ts.isPropertyAccessExpression(left)) return left.name.text
    }
    return '<anonymous class>'
}

function inferFunctionName(
    node: ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration,
): string {
    if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) && node.name) {
        return node.name.text
    }
    if (ts.isMethodDeclaration(node)) {
        const prop = getPropertyNameText(node.name)
        if (prop) return prop
    }
    const parent = node.parent
    if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text
    if (ts.isPropertyAssignment(parent)) {
        const prop = getPropertyNameText(parent.name)
        if (prop) return prop
    }
    if (ts.isPropertyDeclaration(parent)) {
        const prop = getPropertyNameText(parent.name)
        if (prop) return prop
    }
    if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = unwrapExpr(parent.left)
        if (ts.isIdentifier(left)) return left.text
        if (ts.isPropertyAccessExpression(left)) return left.name.text
    }
    return '<anonymous>'
}

function collectSameFunctionLocalVars(fn: ts.FunctionLikeDeclaration): Set<string> {
    const locals = new Set<string>()
    for (const p of fn.parameters) {
        const ids: string[] = []
        collectBindingIdentifiers(p.name, ids)
        for (const id of ids) locals.add(id)
    }
    if (!fn.body) return locals
    const visit = (node: ts.Node): void => {
        if (node !== fn && (isFunctionLikeNode(node) || ts.isClassLike(node))) return
        if (ts.isVariableDeclaration(node)) {
            const ids: string[] = []
            collectBindingIdentifiers(node.name, ids)
            for (const id of ids) locals.add(id)
        }
        else if (ts.isFunctionDeclaration(node) && node.name) {
            locals.add(node.name.text)
        }
        else if (ts.isClassDeclaration(node) && node.name) {
            locals.add(node.name.text)
        }
        else if (ts.isCatchClause(node) && node.variableDeclaration) {
            const ids: string[] = []
            collectBindingIdentifiers(node.variableDeclaration.name, ids)
            for (const id of ids) locals.add(id)
        }
        ts.forEachChild(node, visit)
    }
    visit(fn.body)
    return locals
}

// ─── Detector 1: Teardown Resource Symmetry ──────────────────────────────────

type ResourceKind =
    | 'map'
    | 'set'
    | 'timer'
    | 'timer-collection'
    | 'abort-controller'
    | 'abort-collection'
    | 'subscription'
    | 'disposer-array'
    | 'event-listener'

interface OwnedResource {
    name: string
    kind: ResourceKind
    line: number
    mutated: boolean
    hasNonLiteralKey: boolean
    // For disposer arrays
    pushedCount: number
    pushedCallbacks: ts.FunctionLikeDeclaration[]
    // For event listeners
    targetKey?: string
    eventName?: string
    signalController?: string | null
    once?: boolean
    // True if resource is only acquired inside teardown methods
    acquiredOutsideTeardown: boolean
}

interface OwnerMethod {
    name: string
    node: ts.FunctionLikeDeclaration
    params: ts.NodeArray<ts.ParameterDeclaration>
    requiredParams: number
    isFullTeardown: boolean
    isPerKeyCandidate: boolean
}

interface OwnerAnalysisContext {
    kind: 'class' | 'factory'
    ownerName: string
    file: string
    sf: ts.SourceFile
    resources: Map<string, OwnedResource>
    methods: Map<string, OwnerMethod>
    topLevelHelpers: ReadonlyMap<string, ts.FunctionLikeDeclaration>
    createdDomTargets: Set<string>
    hasCreatedDomElements: boolean
    externalTargets: Set<string>
    exitHandlers: ts.FunctionLikeDeclaration[]
    pushedMemberCallbacks: Map<string, ts.FunctionLikeDeclaration[]>
    superRegisteredCallbacks: ts.FunctionLikeDeclaration[]
    hasSuperclass: boolean
    // For factories: closure variable names that are owned (not local to inner functions)
    closureVars?: Set<string>
    factoryParams?: Set<string>
}

function getTargetKey(expr: ts.Expression, mode: 'class' | 'factory', ctx: OwnerAnalysisContext, localVars: ReadonlySet<string>): string | null {
    const u = unwrapExpr(expr)
    if (u.kind === ts.SyntaxKind.ThisKeyword && mode === 'class') return 'this'
    if (ts.isPropertyAccessExpression(u)) {
        const prop = getThisPropName(u)
        if (prop && mode === 'class') return `this.${prop}`
        const base = unwrapExpr(u.expression)
        if (ts.isIdentifier(base) && GLOBAL_EVENT_TARGETS.has(base.text)) {
            return `${base.text}.${u.name.text}`
        }
        if (u.name.text === 'ownerDocument' || u.name.text === 'defaultView') {
            return u.name.text
        }
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if ((ts.isIdentifier(callee) && callee.text === 'matchMedia')
            || (ts.isPropertyAccessExpression(callee) && callee.name.text === 'matchMedia')) {
            return 'matchMedia'
        }
    }
    if (ts.isIdentifier(u)) {
        if (GLOBAL_EVENT_TARGETS.has(u.text)) return u.text
        if (mode === 'factory' && !localVars.has(u.text) && (ctx.closureVars?.has(u.text) || ctx.factoryParams?.has(u.text))) {
            return u.text
        }
    }
    return null
}

function isGlobalOrExternalTargetKey(targetKey: string, ctx: OwnerAnalysisContext): boolean {
    if (targetKey === 'this') return true
    if (targetKey === 'ownerDocument' || targetKey === 'defaultView' || targetKey === 'matchMedia') return true
    const root = targetKey.split('.')[0]!
    if (GLOBAL_EVENT_TARGETS.has(root)) return true
    if (ctx.externalTargets.has(targetKey)) return true
    if (ctx.kind === 'factory' && ctx.factoryParams?.has(targetKey)) return true
    return false
}

function findLocalFunctionInEnclosingBlocks(name: string, anchorNode: ts.Node): ts.FunctionLikeDeclaration | null {
    let cur: ts.Node | undefined = anchorNode.parent
    while (cur) {
        if (ts.isClassLike(cur) || ts.isSourceFile(cur)) break
        if (ts.isBlock(cur)) {
            for (const st of cur.statements) {
                if (ts.isFunctionDeclaration(st) && st.name?.text === name && st.body) {
                    return st
                }
                if (ts.isVariableStatement(st)) {
                    for (const d of st.declarationList.declarations) {
                        if (ts.isIdentifier(d.name) && d.name.text === name && d.initializer) {
                            const init = unwrapExpr(d.initializer)
                            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                                return init
                            }
                        }
                    }
                }
            }
        }
        cur = cur.parent
    }
    return null
}

function resolveCallbackFunctionNode(
    expr: ts.Expression,
    anchorNode: ts.Node,
    ctx: OwnerAnalysisContext,
): ts.FunctionLikeDeclaration | null {
    const u = unwrapExpr(expr)
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
        return u
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'bind') {
            return resolveCallbackFunctionNode(callee.expression, anchorNode, ctx)
        }
    }
    if (ctx.kind === 'class') {
        const prop = getThisPropName(u)
        if (prop) {
            return ctx.methods.get(prop)?.node ?? null
        }
    }
    if (ts.isIdentifier(u)) {
        const methodFn = ctx.methods.get(u.text)?.node
        if (methodFn) return methodFn
        const localFn = findLocalFunctionInEnclosingBlocks(u.text, anchorNode)
        if (localFn) return localFn
    }
    return null
}

function findEnclosingFunctionLike(node: ts.Node): ts.FunctionLikeDeclaration | null {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (isFunctionLikeNode(cur)) return cur
        if (ts.isClassLike(cur) || ts.isSourceFile(cur)) return null
        cur = cur.parent
    }
    return null
}

function collectScopeLocalFunctionsAndDecls(
    root: ts.Node,
): { localFns: Map<string, ts.FunctionLikeDeclaration>, localDecls: Set<string> } {
    const localFns = new Map<string, ts.FunctionLikeDeclaration>()
    const localDecls = new Set<string>()
    const visit = (n: ts.Node): void => {
        if (n !== root && (isFunctionLikeNode(n) || ts.isClassLike(n))) {
            if (ts.isFunctionDeclaration(n) && n.name) {
                localDecls.add(n.name.text)
                if (n.body) localFns.set(n.name.text, n)
            }
            return
        }
        if (ts.isVariableDeclaration(n)) {
            const ids: string[] = []
            collectBindingIdentifiers(n.name, ids)
            for (const id of ids) localDecls.add(id)
            if (ts.isIdentifier(n.name) && n.initializer) {
                const init = unwrapExpr(n.initializer)
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    localFns.set(n.name.text, init)
                }
            }
        }
        ts.forEachChild(n, visit)
    }
    visit(root)
    return { localFns, localDecls }
}

function fnBodyRemovesListener(
    fn: ts.FunctionLikeDeclaration,
    targetKey: string,
    eventName: string,
    handlerName: string,
    localFns: ReadonlyMap<string, ts.FunctionLikeDeclaration>,
    ctx: OwnerAnalysisContext,
    localVars: ReadonlySet<string>,
    depth = 0,
    visited = new Set<ts.Node>(),
): boolean {
    if (!fn.body || visited.has(fn)) return false
    visited.add(fn)
    let matched = false
    const scan = (n: ts.Node): void => {
        if (matched) return
        if (n !== fn.body && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'removeEventListener' && n.arguments.length >= 2) {
                const remTarget = getTargetKey(callee.expression, ctx.kind, ctx, localVars)
                const remEv = unwrapExpr(n.arguments[0]!)
                const remHandler = unwrapExpr(n.arguments[1]!)
                if (remTarget === targetKey
                    && (ts.isStringLiteral(remEv) || ts.isNoSubstitutionTemplateLiteral(remEv))
                    && remEv.text === eventName
                    && ts.isIdentifier(remHandler)
                    && remHandler.text === handlerName) {
                    matched = true
                    return
                }
            }
            else if (depth < 1 && ts.isIdentifier(callee)) {
                const helper = localFns.get(callee.text)
                if (helper && fnBodyRemovesListener(helper, targetKey, eventName, handlerName, localFns, ctx, localVars, depth + 1, visited)) {
                    matched = true
                    return
                }
            }
        }
        ts.forEachChild(n, scan)
    }
    scan(fn.body)
    return matched
}

function isSelfRemovingTransientEventListener(
    callNode: ts.CallExpression,
    targetKey: string,
    eventName: string | undefined,
    ctx: OwnerAnalysisContext,
    localVars: ReadonlySet<string>,
): boolean {
    if (!eventName || callNode.arguments.length < 2) return false
    const handlerArg = unwrapExpr(callNode.arguments[1]!)
    if (!ts.isIdentifier(handlerArg)) return false
    const handlerName = handlerArg.text

    const enclosingFn = findEnclosingFunctionLike(callNode)
    if (!enclosingFn?.body) return false

    const { localFns, localDecls } = collectScopeLocalFunctionsAndDecls(enclosingFn.body)
    if (!localDecls.has(handlerName)) return false

    const completionHandlers: ts.FunctionLikeDeclaration[] = []
    const findCompletions = (n: ts.Node): void => {
        if (n !== enclosingFn.body && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isCallExpression(n) && n.arguments.length >= 2) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'addEventListener') {
                const evArg = unwrapExpr(n.arguments[0]!)
                if ((ts.isStringLiteral(evArg) || ts.isNoSubstitutionTemplateLiteral(evArg))
                    && TRANSIENT_COMPLETION_EVENTS.has(evArg.text)) {
                    const cbArg = unwrapExpr(n.arguments[1]!)
                    if (ts.isIdentifier(cbArg)) {
                        const fn = localFns.get(cbArg.text)
                        if (fn) completionHandlers.push(fn)
                    }
                    else if (ts.isArrowFunction(cbArg) || ts.isFunctionExpression(cbArg)) {
                        completionHandlers.push(cbArg)
                    }
                }
            }
        }
        ts.forEachChild(n, findCompletions)
    }
    findCompletions(enclosingFn.body)

    for (const completionFn of completionHandlers) {
        if (fnBodyRemovesListener(completionFn, targetKey, eventName, handlerName, localFns, ctx, localVars)) {
            return true
        }
    }
    return false
}

function isDisposerObjectLiteral(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isObjectLiteralExpression(u)) return false
    return u.properties.some(prop => {
        if (ts.isPropertyAssignment(prop) || ts.isMethodDeclaration(prop)) {
            const key = getPropertyNameText(prop.name)
            return key !== null && DISPOSER_OBJECT_METHOD_NAMES.has(key)
        }
        if (ts.isShorthandPropertyAssignment(prop)) {
            return DISPOSER_OBJECT_METHOD_NAMES.has(prop.name.text)
        }
        return false
    })
}

function extractDisposerCallbacksFromArg(
    arg: ts.Expression,
    anchorNode: ts.Node,
    ctx: OwnerAnalysisContext,
    resolveIdentifiers = false,
): ts.FunctionLikeDeclaration[] {
    const u = unwrapExpr(arg)
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
        return [u]
    }
    if (ts.isObjectLiteralExpression(u)) {
        const out: ts.FunctionLikeDeclaration[] = []
        for (const prop of u.properties) {
            if (ts.isMethodDeclaration(prop) && prop.body) {
                const key = getPropertyNameText(prop.name)
                if (key && DISPOSER_OBJECT_METHOD_NAMES.has(key)) {
                    out.push(prop)
                }
            }
            else if (ts.isPropertyAssignment(prop)) {
                const key = getPropertyNameText(prop.name)
                if (key && DISPOSER_OBJECT_METHOD_NAMES.has(key)) {
                    const fn = resolveCallbackFunctionNode(prop.initializer, anchorNode, ctx)
                    if (fn) out.push(fn)
                }
            }
            else if (ts.isShorthandPropertyAssignment(prop)) {
                if (DISPOSER_OBJECT_METHOD_NAMES.has(prop.name.text)) {
                    const fn = resolveCallbackFunctionNode(prop.name, anchorNode, ctx)
                    if (fn) out.push(fn)
                }
            }
        }
        return out
    }
    if (resolveIdentifiers && ts.isIdentifier(u)) {
        const fn = resolveCallbackFunctionNode(u, anchorNode, ctx)
        if (fn) return [fn]
    }
    return []
}

function findForwardedDisposerTarget(
    fnNode: ts.FunctionLikeDeclaration,
    paramIndex: number,
    mode: 'class' | 'factory',
    ctx: OwnerAnalysisContext,
): string | null {
    const param = fnNode.parameters[paramIndex]
    if (!param || !ts.isIdentifier(param.name) || !fnNode.body) return null
    const pName = param.name.text
    let target: string | null = null
    const visit = (n: ts.Node): void => {
        if (target) return
        if (n !== fnNode.body && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isPropertyAccessExpression(callee)
                && (callee.name.text === 'push' || callee.name.text === 'add')
                && n.arguments.some(a => {
                    const u = unwrapExpr(a)
                    return ts.isIdentifier(u) && u.text === pName
                })) {
                const obj = unwrapExpr(callee.expression)
                const memberName = mode === 'class'
                    ? getThisPropName(obj)
                    : (ts.isIdentifier(obj) && ctx.closureVars?.has(obj.text) ? obj.text : null)
                if (memberName) {
                    target = memberName
                    return
                }
            }
        }
        ts.forEachChild(n, visit)
    }
    visit(fnNode.body)
    return target
}

function recordPushedMemberCallbacks(
    ctx: OwnerAnalysisContext,
    memberName: string,
    cbs: readonly ts.FunctionLikeDeclaration[],
): void {
    if (cbs.length === 0) return
    let list = ctx.pushedMemberCallbacks.get(memberName)
    if (!list) {
        list = []
        ctx.pushedMemberCallbacks.set(memberName, list)
    }
    for (const cb of cbs) list.push(cb)
}

function extractOwnerRef(
    expr: ts.Expression,
    mode: 'class' | 'factory',
    knownNames: ReadonlySet<string>,
    aliases?: ReadonlyMap<string, string>,
    localShadowed?: ReadonlySet<string>,
): string | null {
    const u = unwrapExpr(expr)
    if (mode === 'class') {
        const prop = getThisPropName(u)
        if (prop && knownNames.has(prop)) return prop
        if (ts.isIdentifier(u) && aliases?.has(u.text)) return aliases.get(u.text)!
        return null
    }
    if (ts.isIdentifier(u)) {
        if (aliases?.has(u.text)) return aliases.get(u.text)!
        if (!localShadowed?.has(u.text) && knownNames.has(u.text)) return u.text
    }
    return null
}

function extractAnyOwnedMemberName(
    expr: ts.Expression,
    mode: 'class' | 'factory',
    ctx: OwnerAnalysisContext,
    aliases?: ReadonlyMap<string, string>,
    localShadowed?: ReadonlySet<string>,
): string | null {
    const u = unwrapExpr(expr)
    if (mode === 'class') {
        const prop = getThisPropName(u)
        if (prop) return prop
        if (ts.isIdentifier(u) && aliases?.has(u.text)) return aliases.get(u.text)!
        return null
    }
    if (ts.isIdentifier(u)) {
        if (aliases?.has(u.text)) return aliases.get(u.text)!
        if (!localShadowed?.has(u.text) && (ctx.closureVars?.has(u.text) || ctx.factoryParams?.has(u.text))) {
            return u.text
        }
    }
    return null
}

function parseEventListenerOptions(
    arg: ts.Expression | undefined,
    mode: 'class' | 'factory',
    knownNames: ReadonlySet<string>,
    localShadowed?: ReadonlySet<string>,
): { once: boolean, signalController: string | null, hasSignal: boolean } {
    if (!arg) return { once: false, signalController: null, hasSignal: false }
    const u = unwrapExpr(arg)
    if (!ts.isObjectLiteralExpression(u)) return { once: false, signalController: null, hasSignal: false }

    let once = false
    let hasSignal = false
    let signalController: string | null = null

    for (const prop of u.properties) {
        if (ts.isPropertyAssignment(prop)) {
            const key = getPropertyNameText(prop.name)
            if (key === 'once' && unwrapExpr(prop.initializer).kind === ts.SyntaxKind.TrueKeyword) {
                once = true
            }
            if (key === 'signal') {
                hasSignal = true
                const val = unwrapExpr(prop.initializer)
                if (ts.isPropertyAccessExpression(val) && val.name.text === 'signal') {
                    signalController = extractOwnerRef(val.expression, mode, knownNames, undefined, localShadowed)
                }
            }
        }
        else if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === 'signal') {
            hasSignal = true
        }
    }
    return { once, signalController, hasSignal }
}

function ensureResource(
    resources: Map<string, OwnedResource>,
    name: string,
    kind: ResourceKind,
    line: number,
    acquiredOutsideTeardown: boolean,
): OwnedResource {
    const existing = resources.get(name)
    if (existing) {
        // Upgrade map/set to timer-collection or abort-collection if timers/ACs are stored inside
        if ((existing.kind === 'map' || existing.kind === 'set') && (kind === 'timer-collection' || kind === 'abort-collection')) {
            existing.kind = kind
        }
        if (acquiredOutsideTeardown) existing.acquiredOutsideTeardown = true
        return existing
    }
    const created: OwnedResource = {
        name,
        kind,
        line,
        mutated: false,
        hasNonLiteralKey: false,
        pushedCount: 0,
        pushedCallbacks: [],
        acquiredOutsideTeardown,
    }
    resources.set(name, created)
    return created
}

function scanOwnerBodyForResources(
    root: ts.Node,
    ctx: OwnerAnalysisContext,
    insideTeardown: boolean,
    isClassBody: boolean,
    outerLocals: ReadonlySet<string>,
    initialExternalNames: ReadonlySet<string> = new Set(),
): void {
    const mode = ctx.kind
    const visit = (
        node: ts.Node,
        localVars: ReadonlySet<string>,
        externalNames: ReadonlySet<string>,
        inTeardown: boolean,
    ): void => {
        // Do not descend into nested classes
        if (node !== root && ts.isClassLike(node)) return

        // For class mode, non-arrow functions rebind `this`, so don't treat their `this` as outer class's `this`
        if (isClassBody && node !== root && (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node))) {
            return
        }

        // Extend localVars and externalNames when entering an inner function
        let nextLocals = localVars
        let nextExternal = externalNames
        if (node !== root && isFunctionLikeNode(node)) {
            const fnLocals = collectSameFunctionLocalVars(node)
            nextLocals = new Set([...localVars, ...fnLocals])
            const fnParams = collectParamNames(node)
            if (fnParams.size > 0) {
                nextExternal = new Set([...externalNames, ...fnParams])
            }
        }

        // Track local variables derived from external targets (e.g. const { parent } = config; const doc = this.dom.ownerDocument)
        if (ts.isVariableDeclaration(node) && node.initializer && isExternalTargetExpr(node.initializer, nextExternal)) {
            const ids: string[] = []
            collectBindingIdentifiers(node.name, ids)
            if (ids.length > 0) {
                const updated = new Set(nextExternal)
                for (const id of ids) updated.add(id)
                nextExternal = updated
            }
        }

        // Track any createElement / createElementNS call inside this owner
        if (ts.isCallExpression(node) && isCreateElementCall(node)) {
            ctx.hasCreatedDomElements = true
        }

        // 1. Assignments: this.x = ... or closureVar = ... or ws.onclose = ...
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
            const left = unwrapExpr(node.left)
            const right = unwrapExpr(node.right)

            // Collect property-assigned close/exit handlers (e.g. ws.onclose = () => { ... }, this.ws.onclose = ...)
            if (ts.isPropertyAccessExpression(left) && PAIRED_CLOSE_PROP_RE.test(left.name.text)) {
                const handlerFn = resolveCallbackFunctionNode(right, node, ctx)
                if (handlerFn) {
                    ctx.exitHandlers.push(handlerFn)
                }
            }

            const targetName = mode === 'class'
                ? getThisPropName(left)
                : (ts.isIdentifier(left) && !localVars.has(left.text) && ctx.closureVars?.has(left.text) ? left.text : null)

            if (targetName) {
                const ln = lineOf(ctx.sf, node)
                const targetKey = mode === 'class' ? `this.${targetName}` : targetName
                if (isNewExpressionOf(right, 'Map')) {
                    ensureResource(ctx.resources, targetName, 'map', ln, !inTeardown)
                }
                else if (isNewExpressionOf(right, 'Set')) {
                    ensureResource(ctx.resources, targetName, 'set', ln, !inTeardown)
                }
                else if (isNewExpressionOf(right, 'AbortController')) {
                    ensureResource(ctx.resources, targetName, 'abort-controller', ln, !inTeardown)
                }
                else if (isTimerCall(right)) {
                    // Ignore if immediately cleared on the same line (rare, guarded anyway)
                    ensureResource(ctx.resources, targetName, 'timer', ln, !inTeardown)
                }
                else if (isSubscriptionCall(right)) {
                    ensureResource(ctx.resources, targetName, 'subscription', ln, !inTeardown)
                }
                else if (isEmptyArrayLiteral(right) && isDisposerArrayName(targetName)) {
                    ensureResource(ctx.resources, targetName, 'disposer-array', ln, !inTeardown)
                }
                else if (isCreateElementCall(right)) {
                    ctx.hasCreatedDomElements = true
                    ctx.createdDomTargets.add(targetKey)
                }
                else if (isExternalTargetExpr(right, nextExternal)) {
                    ctx.externalTargets.add(targetKey)
                }
            }
        }

        // 1b. Collect lifecycle exit/close event handlers (e.g. this.child.on('exit', finish), this.ws.on('close', ...))
        if (ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)
            if (ts.isPropertyAccessExpression(callee) && (callee.name.text === 'on' || callee.name.text === 'once' || callee.name.text === 'addEventListener')) {
                const evArg = node.arguments[0] ? unwrapExpr(node.arguments[0]) : undefined
                const cbArg = node.arguments[1] ? unwrapExpr(node.arguments[1]) : undefined
                if (evArg && cbArg && (ts.isStringLiteral(evArg) || ts.isNoSubstitutionTemplateLiteral(evArg)) && LIFECYCLE_EXIT_EVENTS.has(evArg.text)) {
                    const handlerFn = resolveCallbackFunctionNode(cbArg, node, ctx)
                    if (handlerFn) {
                        ctx.exitHandlers.push(handlerFn)
                    }
                }
            }
        }

        // 2. Method calls on owned resources (.set, .add, .push) & addEventListener
        if (ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const methodName = callee.name.text
                const obj = unwrapExpr(callee.expression)

                // Map.set / Set.add (and DisposableStore.add({ dispose: ... }))
                if (methodName === 'set' || methodName === 'add') {
                    const ownedName = extractOwnerRef(obj, mode, new Set(ctx.resources.keys()), undefined, localVars)
                    if (ownedName) {
                        const res = ctx.resources.get(ownedName)!
                        if (res.kind === 'map' || res.kind === 'set' || res.kind === 'timer-collection' || res.kind === 'abort-collection') {
                            res.mutated = true
                            const keyArg = node.arguments[0]
                            if (keyArg && !isLiteralKey(keyArg)) {
                                res.hasNonLiteralKey = true
                            }
                            const valArg = methodName === 'set' ? node.arguments[1] : node.arguments[0]
                            if (valArg) {
                                if (isTimerCall(valArg)) {
                                    res.kind = 'timer-collection'
                                }
                                else if (isNewExpressionOf(valArg, 'AbortController')) {
                                    res.kind = 'abort-collection'
                                }
                            }
                        }
                    }
                    else if (methodName === 'add' && node.arguments.length > 0) {
                        const memberName = mode === 'class'
                            ? getThisPropName(obj)
                            : (ts.isIdentifier(obj) && !localVars.has(obj.text) && ctx.closureVars?.has(obj.text) ? obj.text : null)
                        if (memberName) {
                            const extractedCbs: ts.FunctionLikeDeclaration[] = []
                            for (const arg of node.arguments) {
                                if (isDisposerObjectLiteral(arg)) {
                                    extractedCbs.push(...extractDisposerCallbacksFromArg(arg, node, ctx, false))
                                }
                            }
                            recordPushedMemberCallbacks(ctx, memberName, extractedCbs)
                        }
                    }
                }

                // disposers.push(...) / unsubs.push(...) / _session.push(...)
                if (methodName === 'push' && node.arguments.length > 0) {
                    const memberName = mode === 'class'
                        ? getThisPropName(obj)
                        : (ts.isIdentifier(obj) && !localVars.has(obj.text) && ctx.closureVars?.has(obj.text) ? obj.text : null)

                    if (memberName) {
                        const existing = ctx.resources.get(memberName)
                        const isDisposerName = isDisposerArrayName(memberName)
                        const isGeneralSubscriber = GENERAL_SUBSCRIBER_ARRAY_RE.test(memberName) && !isDisposerName
                        const hasDisposerObjArg = node.arguments.some(arg => isDisposerObjectLiteral(arg))
                        const hasCleanupReturnArg = hasDisposerObjArg || node.arguments.some(arg => {
                            const u = unwrapExpr(arg)
                            return isSubscriptionCall(u)
                                || isTimerCall(u)
                                || isNewExpressionOf(u, 'AbortController')
                                || (ts.isIdentifier(u) && isDisposerArrayName(u.text))
                        })
                        const hasFnArg = node.arguments.some(arg => {
                            const u = unwrapExpr(arg)
                            return ts.isArrowFunction(u) || ts.isFunctionExpression(u)
                        })

                        const isDisposerArr = existing?.kind === 'disposer-array'
                            || (isDisposerName && (hasCleanupReturnArg || hasFnArg))
                            || (!isGeneralSubscriber && hasCleanupReturnArg)

                        const extractedCbs: ts.FunctionLikeDeclaration[] = []
                        for (const arg of node.arguments) {
                            extractedCbs.push(...extractDisposerCallbacksFromArg(arg, node, ctx, isDisposerArr))
                        }
                        recordPushedMemberCallbacks(ctx, memberName, extractedCbs)

                        if (isDisposerArr) {
                            const res = ensureResource(ctx.resources, memberName, 'disposer-array', lineOf(ctx.sf, node), !inTeardown)
                            res.pushedCount++
                            for (const cb of extractedCbs) {
                                res.pushedCallbacks.push(cb)
                            }
                        }
                    }
                }

                // Helper forwarding into a disposer array / superclass _register (e.g. this._register({ dispose: () => ... }))
                if (mode === 'class' && unwrapExpr(obj).kind === ts.SyntaxKind.ThisKeyword && node.arguments.length > 0) {
                    const targetMethod = ctx.methods.get(methodName)
                    if (targetMethod) {
                        for (let i = 0; i < node.arguments.length; i++) {
                            const arg = node.arguments[i]!
                            const hasDisposerObj = isDisposerObjectLiteral(arg)
                            const cbs = extractDisposerCallbacksFromArg(arg, node, ctx, false)
                            if (cbs.length === 0 && !hasDisposerObj) continue
                            const forwardedTarget = findForwardedDisposerTarget(targetMethod.node, i, mode, ctx)
                            if (forwardedTarget) {
                                recordPushedMemberCallbacks(ctx, forwardedTarget, cbs)
                                const existing = ctx.resources.get(forwardedTarget)
                                const isDispName = isDisposerArrayName(forwardedTarget)
                                if (existing?.kind === 'disposer-array' || isDispName || hasDisposerObj) {
                                    const res = ensureResource(ctx.resources, forwardedTarget, 'disposer-array', lineOf(ctx.sf, node), !inTeardown)
                                    res.pushedCount++
                                    for (const cb of cbs) res.pushedCallbacks.push(cb)
                                }
                            }
                        }
                    }
                    else if (ctx.hasSuperclass && (methodName === '_register' || methodName === 'register')) {
                        for (const arg of node.arguments) {
                            const cbs = extractDisposerCallbacksFromArg(arg, node, ctx, true)
                            for (const cb of cbs) ctx.superRegisteredCallbacks.push(cb)
                        }
                    }
                }

                // target.addEventListener(event, handler, options?)
                if (methodName === 'addEventListener' && !inTeardown && node.arguments.length >= 2) {
                    const targetKey = getTargetKey(obj, mode, ctx, localVars)
                    if (targetKey) {
                        const evArg = unwrapExpr(node.arguments[0]!)
                        const eventName = (ts.isStringLiteral(evArg) || ts.isNoSubstitutionTemplateLiteral(evArg))
                            ? evArg.text
                            : undefined
                        const opts = parseEventListenerOptions(
                            node.arguments[2],
                            mode,
                            new Set(ctx.resources.keys()),
                            localVars,
                        )
                        if (!opts.once && !isSelfRemovingTransientEventListener(node, targetKey, eventName, ctx, localVars)) {
                            const resKey = eventName ? `${targetKey}:${eventName}` : `${targetKey}:addEventListener`
                            if (!ctx.resources.has(resKey)) {
                                const res = ensureResource(ctx.resources, resKey, 'event-listener', lineOf(ctx.sf, node), true)
                                res.targetKey = targetKey
                                res.eventName = eventName
                                res.signalController = opts.signalController
                                // If passed an external/unknown signal object (`{ signal }`), don't flag as unhandled
                                if (opts.hasSignal && !opts.signalController) {
                                    res.once = true // managed externally by caller's AbortSignal
                                }
                            }
                        }
                    }
                }
            }
            else if (mode === 'factory' && ts.isIdentifier(callee) && node.arguments.length > 0) {
                const targetMethod = ctx.methods.get(callee.text)
                if (targetMethod) {
                    for (let i = 0; i < node.arguments.length; i++) {
                        const arg = node.arguments[i]!
                        const hasDisposerObj = isDisposerObjectLiteral(arg)
                        const cbs = extractDisposerCallbacksFromArg(arg, node, ctx, false)
                        if (cbs.length === 0 && !hasDisposerObj) continue
                        const forwardedTarget = findForwardedDisposerTarget(targetMethod.node, i, mode, ctx)
                        if (forwardedTarget) {
                            recordPushedMemberCallbacks(ctx, forwardedTarget, cbs)
                            const existing = ctx.resources.get(forwardedTarget)
                            const isDispName = isDisposerArrayName(forwardedTarget)
                            if (existing?.kind === 'disposer-array' || isDispName || hasDisposerObj) {
                                const res = ensureResource(ctx.resources, forwardedTarget, 'disposer-array', lineOf(ctx.sf, node), !inTeardown)
                                res.pushedCount++
                                for (const cb of cbs) res.pushedCallbacks.push(cb)
                            }
                        }
                    }
                }
            }
        }

        ts.forEachChild(node, child => visit(child, nextLocals, nextExternal, inTeardown))
    }

    visit(root, outerLocals, initialExternalNames, insideTeardown)
}

interface CleanupSummary {
    cleanedResources: Set<string>
    drainedDisposers: Set<string>
    deletedMapSets: Set<string>
    cleanedEvents: Set<string> // `${targetKey}:${eventName}` or `${targetKey}:*`
    cleanedAnyOwnedMember: boolean
    cleanedOtherMembers: Set<string>
    performedResourceTeardown: boolean
    detachedDomRoot: boolean
    calledSuperTeardown: boolean
}

function createEmptyCleanupSummary(): CleanupSummary {
    return {
        cleanedResources: new Set(),
        drainedDisposers: new Set(),
        deletedMapSets: new Set(),
        cleanedEvents: new Set(),
        cleanedAnyOwnedMember: false,
        cleanedOtherMembers: new Set(),
        performedResourceTeardown: false,
        detachedDomRoot: false,
        calledSuperTeardown: false,
    }
}

function mergeCleanupSummary(dst: CleanupSummary, src: CleanupSummary): void {
    for (const r of src.cleanedResources) dst.cleanedResources.add(r)
    for (const d of src.drainedDisposers) dst.drainedDisposers.add(d)
    for (const d of src.deletedMapSets) dst.deletedMapSets.add(d)
    for (const e of src.cleanedEvents) dst.cleanedEvents.add(e)
    if (src.cleanedAnyOwnedMember) dst.cleanedAnyOwnedMember = true
    for (const m of src.cleanedOtherMembers) dst.cleanedOtherMembers.add(m)
    if (src.performedResourceTeardown) dst.performedResourceTeardown = true
    if (src.detachedDomRoot) dst.detachedDomRoot = true
    if (src.calledSuperTeardown) dst.calledSuperTeardown = true
}

function inspectHelperParamCleanup(
    helper: ts.FunctionLikeDeclaration,
    paramIndex: number,
    resourceKind: ResourceKind,
    sf: ts.SourceFile,
): { cleaned: boolean, deleted: boolean, drained: boolean } {
    const param = helper.parameters[paramIndex]
    if (!param || !ts.isIdentifier(param.name) || !helper.body) {
        return { cleaned: false, deleted: false, drained: false }
    }
    const pName = param.name.text
    let cleaned = false
    let deleted = false
    let drained = false

    const visit = (node: ts.Node): void => {
        if (ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)
            // clearTimeout(p) / clearInterval(p)
            if (isSimpleCallee(callee, TIMER_CLEAR_NAMES) && node.arguments.some(a => {
                const u = unwrapExpr(a)
                return ts.isIdentifier(u) && u.text === pName
            })) {
                cleaned = true
            }
            // p() / p?.()
            if (ts.isIdentifier(callee) && callee.text === pName) {
                if (resourceKind === 'subscription') cleaned = true
            }
            // p.clear() / p.delete() / p.abort() / p.unsubscribe() / p.forEach() / p.splice()
            if (ts.isPropertyAccessExpression(callee)) {
                const obj = unwrapExpr(callee.expression)
                const m = callee.name.text
                if (ts.isIdentifier(obj) && obj.text === pName) {
                    if (m === 'clear' && (resourceKind === 'map' || resourceKind === 'set' || resourceKind === 'timer-collection' || resourceKind === 'abort-collection')) {
                        cleaned = true
                    }
                    else if (m === 'delete' && (resourceKind === 'map' || resourceKind === 'set')) {
                        cleaned = true
                        deleted = true
                    }
                    else if (m === 'abort' && resourceKind === 'abort-controller') {
                        cleaned = true
                    }
                    else if (SUBSCRIPTION_CLEANUP_METHODS.has(m) && resourceKind === 'subscription') {
                        cleaned = true
                    }
                    else if (m === 'forEach' && (resourceKind === 'disposer-array' || resourceKind === 'timer-collection' || resourceKind === 'abort-collection')) {
                        cleaned = true
                        if (resourceKind === 'disposer-array') drained = true
                    }
                    else if (m === 'splice' && (resourceKind === 'disposer-array' || resourceKind === 'timer-collection' || resourceKind === 'abort-collection')) {
                        cleaned = true
                    }
                }
            }
        }
        if (ts.isForOfStatement(node)) {
            let iter = unwrapExpr(node.expression)
            while (ts.isCallExpression(iter) && ts.isPropertyAccessExpression(unwrapExpr(iter.expression))) {
                iter = unwrapExpr((unwrapExpr(iter.expression) as ts.PropertyAccessExpression).expression)
            }
            const isOverParam = ts.isIdentifier(iter) && iter.text === pName
            if (isOverParam) {
                if (resourceKind === 'disposer-array' || resourceKind === 'timer-collection' || resourceKind === 'abort-collection') {
                    cleaned = true
                    if (resourceKind === 'disposer-array') drained = true
                }
            }
        }
        ts.forEachChild(node, visit)
    }

    void sf
    visit(helper.body)
    return { cleaned, deleted, drained }
}

function analyzeTeardownNode(
    fnNode: ts.FunctionLikeDeclaration,
    ctx: OwnerAnalysisContext,
    hop: number,
    visitedFns: Set<ts.Node>,
    summary: CleanupSummary,
    localShadowedBase: ReadonlySet<string>,
): void {
    if (!fnNode.body || visitedFns.has(fnNode)) return
    visitedFns.add(fnNode)

    const mode = ctx.kind
    const knownNames = new Set<string>([
        ...ctx.resources.keys(),
        ...ctx.pushedMemberCallbacks.keys(),
    ])

    // Build local alias maps: const t = this.timer / const list = this.disposers.splice(0) / const all = [...this.a, ...this.b]
    const aliases = new Map<string, string>()
    const multiAliases = new Map<string, string[]>()
    const localShadowed = new Set(localShadowedBase)
    for (const p of fnNode.parameters) {
        const ids: string[] = []
        collectBindingIdentifiers(p.name, ids)
        for (const id of ids) localShadowed.add(id)
    }

    const resolveAliasSources = (init: ts.Expression): string[] => {
        const u = unwrapExpr(init)
        if (ts.isIdentifier(u) && multiAliases.has(u.text)) {
            return [...multiAliases.get(u.text)!]
        }
        const direct = extractOwnerRef(u, mode, knownNames, aliases, localShadowed)
        if (direct) return [direct]
        // this.arr.splice(0).reverse() / this.arr.slice() / this.a.concat(this.b) / this.map.values() / ...
        if (ts.isCallExpression(u)) {
            const callee = unwrapExpr(u.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const m = callee.name.text
                if (m === 'concat') {
                    const out = new Set<string>()
                    for (const s of resolveAliasSources(callee.expression)) out.add(s)
                    for (const arg of u.arguments) {
                        for (const s of resolveAliasSources(arg)) out.add(s)
                    }
                    return [...out]
                }
                if (m === 'splice' || m === 'slice' || m === 'reverse' || m === 'toReversed'
                    || m === 'values' || m === 'keys' || m === 'entries' || m === 'pop'
                    || m === 'shift' || m === 'get' || m === 'filter' || m === 'flat') {
                    return resolveAliasSources(callee.expression)
                }
                // Array.from(this.map.values())
                if (m === 'from' && ts.isIdentifier(unwrapExpr(callee.expression)) && (unwrapExpr(callee.expression) as ts.Identifier).text === 'Array' && u.arguments[0]) {
                    return resolveAliasSources(u.arguments[0])
                }
            }
        }
        // [...this.arr] / [...this.paneCleanups, ...this.cleanups]
        if (ts.isArrayLiteralExpression(u)) {
            const out = new Set<string>()
            for (const el of u.elements) {
                if (ts.isSpreadElement(el)) {
                    for (const s of resolveAliasSources(el.expression)) out.add(s)
                }
            }
            return [...out]
        }
        return []
    }

    const resolveAliasSource = (init: ts.Expression): string | null => {
        const srcs = resolveAliasSources(init)
        return srcs.length === 1 ? srcs[0]! : null
    }

    const markCleaned = (resName: string, viaDelete = false): void => {
        summary.cleanedResources.add(resName)
        summary.cleanedAnyOwnedMember = true
        summary.cleanedOtherMembers.add(resName)
        summary.performedResourceTeardown = true
        const res = ctx.resources.get(resName)
        if (viaDelete && res && (res.kind === 'map' || res.kind === 'set')) {
            summary.deletedMapSets.add(resName)
        }
    }

    const markDrainedDisposer = (resName: string): void => {
        summary.drainedDisposers.add(resName)
        summary.performedResourceTeardown = true
        const res = ctx.resources.get(resName)
        if (res) {
            markCleaned(resName)
        }
        else {
            summary.cleanedAnyOwnedMember = true
            summary.cleanedOtherMembers.add(resName)
        }
    }

    const checkIterationBodyForCleanup = (body: ts.Node, loopVars: ReadonlySet<string>, resName: string): void => {
        const res = ctx.resources.get(resName)
        const hasPushedCbs = ctx.pushedMemberCallbacks.has(resName)
        if (!res && !hasPushedCbs) return
        const check = (n: ts.Node): void => {
            if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                // clearTimeout(loopVar) / clearInterval(loopVar)
                if (isSimpleCallee(callee, TIMER_CLEAR_NAMES) && n.arguments.some(a => {
                    const u = unwrapExpr(a)
                    return ts.isIdentifier(u) && loopVars.has(u.text)
                })) {
                    if (res?.kind === 'timer-collection') markCleaned(resName)
                    else if (res?.kind === 'disposer-array') markDrainedDisposer(resName)
                }
                // loopVar() / loopVar?.()
                if (ts.isIdentifier(callee) && loopVars.has(callee.text)) {
                    if (res?.kind === 'disposer-array' || hasPushedCbs) markDrainedDisposer(resName)
                }
                // loopVar.abort() / loopVar.unsubscribe() / loopVar.dispose() / loopVar.cleanup() / this.map.delete(loopVar)
                if (ts.isPropertyAccessExpression(callee)) {
                    const obj = unwrapExpr(callee.expression)
                    const m = callee.name.text
                    if (ts.isIdentifier(obj) && loopVars.has(obj.text)) {
                        if (m === 'abort') {
                            if (res?.kind === 'abort-collection') markCleaned(resName)
                            else if (res?.kind === 'disposer-array') markDrainedDisposer(resName)
                        }
                        if (SUBSCRIPTION_CLEANUP_METHODS.has(m) && (res?.kind === 'disposer-array' || hasPushedCbs)) {
                            markDrainedDisposer(resName)
                        }
                    }
                    if (m === 'delete' && res) {
                        const target = extractOwnerRef(obj, mode, knownNames, aliases, localShadowed)
                        if (target === resName) markCleaned(resName, true)
                    }
                }
            }
            ts.forEachChild(n, check)
        }
        check(body)
    }

    const visit = (node: ts.Node): void => {
        if (node !== fnNode && ts.isClassLike(node)) return
        if (mode === 'class' && node !== fnNode && (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node))) {
            return
        }

        // Variable declarations creating local aliases to resources
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
            if (node.initializer) {
                const srcs = resolveAliasSources(node.initializer)
                if (srcs.length === 1) {
                    aliases.set(node.name.text, srcs[0]!)
                }
                else if (srcs.length > 1) {
                    multiAliases.set(node.name.text, srcs)
                }
                else {
                    localShadowed.add(node.name.text)
                }
            }
            else {
                localShadowed.add(node.name.text)
            }
        }

        // Reassignments: this.map = new Map() / this.map = null / this.map = undefined
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
            const left = unwrapExpr(node.left)
            const right = unwrapExpr(node.right)
            const resName = extractOwnerRef(left, mode, knownNames, undefined, localShadowed)
            if (resName) {
                const res = ctx.resources.get(resName)
                if (res?.kind === 'map' && (isNewExpressionOf(right, 'Map') || isFalsyResetValue(right))) {
                    markCleaned(resName)
                }
                else if (res?.kind === 'set' && (isNewExpressionOf(right, 'Set') || isFalsyResetValue(right))) {
                    markCleaned(resName)
                }
            }
        }

        // for (const x of this.disposers) ... / for (const fn of [...this.paneCleanups, ...this.cleanups]) ...
        if (ts.isForOfStatement(node)) {
            const sourceResources = resolveAliasSources(node.expression)
            if (sourceResources.length > 0) {
                const loopVars = new Set<string>()
                if (ts.isVariableDeclarationList(node.initializer)) {
                    for (const d of node.initializer.declarations) {
                        const ids: string[] = []
                        collectBindingIdentifiers(d.name, ids)
                        for (const id of ids) loopVars.add(id)
                    }
                }
                else if (ts.isIdentifier(node.initializer)) {
                    loopVars.add(node.initializer.text)
                }
                if (loopVars.size > 0) {
                    for (const sourceRes of sourceResources) {
                        checkIterationBodyForCleanup(node.statement, loopVars, sourceRes)
                    }
                }
            }
        }

        // for (let i = 0; i < this.disposers.length; i++) this.disposers[i]()
        if (ts.isForStatement(node) || ts.isWhileStatement(node)) {
            // Check while (this.disposers.length) this.disposers.pop()?.() / this._session.pop()?.dispose()
            const extractIndexedOrPoppedArray = (expr: ts.Expression): string | null => {
                const u = unwrapExpr(expr)
                if (ts.isElementAccessExpression(u)) {
                    return extractOwnerRef(u.expression, mode, knownNames, aliases, localShadowed)
                }
                if (ts.isCallExpression(u)) {
                    const innerCallee = unwrapExpr(u.expression)
                    if (ts.isPropertyAccessExpression(innerCallee) && (innerCallee.name.text === 'pop' || innerCallee.name.text === 'shift')) {
                        return extractOwnerRef(innerCallee.expression, mode, knownNames, aliases, localShadowed)
                    }
                }
                return null
            }
            const checkLoopBody = (n: ts.Node): void => {
                if (ts.isCallExpression(n)) {
                    const callee = unwrapExpr(n.expression)
                    // this.disposers.pop()?.() / this.disposers[i]()
                    const directArr = extractIndexedOrPoppedArray(callee)
                    if (directArr && (ctx.resources.get(directArr)?.kind === 'disposer-array' || ctx.pushedMemberCallbacks.has(directArr))) {
                        markDrainedDisposer(directArr)
                    }
                    // this._session.pop()?.dispose() / this._session[i].dispose()
                    else if (ts.isPropertyAccessExpression(callee) && SUBSCRIPTION_CLEANUP_METHODS.has(callee.name.text)) {
                        const methodArr = extractIndexedOrPoppedArray(callee.expression)
                        if (methodArr && (ctx.resources.get(methodArr)?.kind === 'disposer-array' || ctx.pushedMemberCallbacks.has(methodArr))) {
                            markDrainedDisposer(methodArr)
                        }
                    }
                }
                ts.forEachChild(n, checkLoopBody)
            }
            checkLoopBody(node.statement)
        }

        // Call expressions
        if (ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)

            // 1. clearTimeout(x) / clearInterval(x)
            if (isSimpleCallee(callee, TIMER_CLEAR_NAMES) && node.arguments[0]) {
                summary.performedResourceTeardown = true
                const arg0 = unwrapExpr(node.arguments[0])
                const resName = resolveAliasSource(arg0)
                const res = resName ? ctx.resources.get(resName) : undefined
                if (resName && res) {
                    if (res.kind === 'timer' || res.kind === 'timer-collection') {
                        markCleaned(resName)
                    }
                }
                else {
                    const anyMember = extractAnyOwnedMemberName(arg0, mode, ctx, aliases, localShadowed)
                    if (anyMember) {
                        summary.cleanedAnyOwnedMember = true
                        summary.cleanedOtherMembers.add(anyMember)
                    }
                }
            }
            else if (isSimpleCallee(callee, EXTRA_TEARDOWN_CALL_NAMES)) {
                summary.performedResourceTeardown = true
                if (node.arguments[0]) {
                    const anyMember = extractAnyOwnedMemberName(unwrapExpr(node.arguments[0]), mode, ctx, aliases, localShadowed)
                    if (anyMember) {
                        summary.cleanedAnyOwnedMember = true
                        summary.cleanedOtherMembers.add(anyMember)
                    }
                }
            }

            // 2. Direct call on subscription handle: this.unsub() / unsub() / alias()
            const directSub = extractOwnerRef(callee, mode, knownNames, aliases, localShadowed)
            if (directSub && ctx.resources.get(directSub)?.kind === 'subscription') {
                markCleaned(directSub)
            }

            // 3. Method calls: obj.method(...)
            if (ts.isPropertyAccessExpression(callee)) {
                const m = callee.name.text
                const obj = unwrapExpr(callee.expression)

                // super.dispose() / super.destroy() in subclasses
                if (mode === 'class' && obj.kind === ts.SyntaxKind.SuperKeyword && FULL_TEARDOWN_RE.test(m)) {
                    summary.calledSuperTeardown = true
                    summary.performedResourceTeardown = true
                }

                // removeEventListener / removeAllListeners
                if (m === 'removeEventListener' && node.arguments[0]) {
                    summary.performedResourceTeardown = true
                    const targetKey = getTargetKey(obj, mode, ctx, localShadowed)
                    if (targetKey) {
                        const evArg = unwrapExpr(node.arguments[0])
                        if (ts.isStringLiteral(evArg) || ts.isNoSubstitutionTemplateLiteral(evArg)) {
                            summary.cleanedEvents.add(`${targetKey}:${evArg.text}`)
                        }
                        else {
                            summary.cleanedEvents.add(`${targetKey}:*`)
                        }
                        summary.cleanedAnyOwnedMember = true
                        summary.cleanedOtherMembers.add(targetKey)
                    }
                }
                else if (m === 'removeAllListeners') {
                    summary.performedResourceTeardown = true
                    const targetKey = getTargetKey(obj, mode, ctx, localShadowed)
                    if (targetKey) {
                        summary.cleanedEvents.add(`${targetKey}:*`)
                        summary.cleanedAnyOwnedMember = true
                        summary.cleanedOtherMembers.add(targetKey)
                    }
                }
                else if (m === 'remove') {
                    // Detaching a locally created DOM element (e.g. dom = document.createElement('div'); dom.remove()) releases its listeners
                    const targetKey = getTargetKey(obj, mode, ctx, localShadowed)
                    if (targetKey && ctx.createdDomTargets.has(targetKey)) {
                        summary.cleanedEvents.add(`${targetKey}:*`)
                        summary.cleanedAnyOwnedMember = true
                        summary.cleanedOtherMembers.add(targetKey)
                        summary.performedResourceTeardown = true
                        summary.detachedDomRoot = true
                    }
                    else if (ctx.hasCreatedDomElements && (!targetKey || !isGlobalOrExternalTargetKey(targetKey, ctx))) {
                        const knownRes = resolveAliasSource(obj)
                        if (!knownRes || !ctx.resources.has(knownRes)) {
                            summary.detachedDomRoot = true
                            summary.performedResourceTeardown = true
                        }
                    }
                }
                else if (m === 'replaceChildren' || m === 'removeChild') {
                    summary.detachedDomRoot = true
                    summary.performedResourceTeardown = true
                    const targetKey = getTargetKey(obj, mode, ctx, localShadowed)
                    if (targetKey) {
                        summary.cleanedAnyOwnedMember = true
                        summary.cleanedOtherMembers.add(targetKey)
                    }
                }

                if (GENERIC_CLEANUP_METHODS.has(m)) {
                    summary.performedResourceTeardown = true
                }

                // Direct method calls on known resources / multi-spread / concat iterables
                const objSources = resolveAliasSources(obj)
                if (m === 'forEach' && node.arguments[0] && objSources.length > 0) {
                    const cb = unwrapExpr(node.arguments[0])
                    if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
                        const paramIds: string[] = []
                        for (const p of cb.parameters) collectBindingIdentifiers(p.name, paramIds)
                        if (paramIds.length > 0) {
                            const paramSet = new Set(paramIds)
                            for (const srcRes of objSources) {
                                checkIterationBodyForCleanup(cb.body, paramSet, srcRes)
                            }
                        }
                    }
                }
                else if (objSources.length === 1) {
                    const resName = objSources[0]!
                    const res = ctx.resources.get(resName)
                    if (res) {
                        if (m === 'clear' && (res.kind === 'map' || res.kind === 'set')) {
                            markCleaned(resName)
                        }
                        else if (m === 'delete' && (res.kind === 'map' || res.kind === 'set')) {
                            markCleaned(resName, true)
                        }
                        else if (m === 'abort' && (res.kind === 'abort-controller' || res.kind === 'abort-collection')) {
                            markCleaned(resName)
                        }
                        else if (SUBSCRIPTION_CLEANUP_METHODS.has(m) && res.kind === 'subscription') {
                            markCleaned(resName)
                        }
                        else if (m === 'splice' && res.kind === 'disposer-array' && isDrainSpliceCall(node)) {
                            markCleaned(resName)
                        }
                    }
                    else if (ctx.pushedMemberCallbacks.has(resName) && DISPOSER_STORE_CLEANUP_METHODS.has(m)) {
                        // DisposableStore-style store.dispose() / store.clear()
                        markDrainedDisposer(resName)
                    }
                }
                else if (GENERIC_CLEANUP_METHODS.has(m)) {
                    // Check if cleaning another owned member (e.g. this.ws.close(), this.watcher.close())
                    const otherMember = extractAnyOwnedMemberName(obj, mode, ctx, aliases, localShadowed)
                    if (otherMember) {
                        summary.cleanedAnyOwnedMember = true
                        summary.cleanedOtherMembers.add(otherMember)
                    }
                }

                // 4. Class helper delegation: this.helper(...)
                if (mode === 'class' && hop < MAX_HELPER_HOPS && unwrapExpr(obj).kind === ts.SyntaxKind.ThisKeyword) {
                    const helperMethod = ctx.methods.get(m)
                    if (helperMethod) {
                        // Also check argument forwarding into helperMethod
                        for (let i = 0; i < node.arguments.length; i++) {
                            for (const argRes of resolveAliasSources(node.arguments[i]!)) {
                                const res = ctx.resources.get(argRes)
                                const resKind: ResourceKind = res?.kind ?? 'disposer-array'
                                const result = inspectHelperParamCleanup(helperMethod.node, i, resKind, ctx.sf)
                                if (result.drained) markDrainedDisposer(argRes)
                                else if (result.cleaned && res) markCleaned(argRes, result.deleted)
                            }
                        }
                        analyzeTeardownNode(helperMethod.node, ctx, hop + 1, visitedFns, summary, new Set())
                    }
                }
            }

            // 5. Factory local helper delegation or same-file / imported cleanup helper
            if (ts.isIdentifier(callee)) {
                const fnName = callee.text
                const localHelper = mode === 'factory' ? ctx.methods.get(fnName) : undefined
                const lexicalLocalFn = !localHelper && hop < MAX_HELPER_HOPS
                    ? findLocalFunctionInEnclosingBlocks(fnName, fnNode)
                    : null
                if (localHelper && hop < MAX_HELPER_HOPS) {
                    for (let i = 0; i < node.arguments.length; i++) {
                        for (const argRes of resolveAliasSources(node.arguments[i]!)) {
                            const res = ctx.resources.get(argRes)
                            const resKind: ResourceKind = res?.kind ?? 'disposer-array'
                            const result = inspectHelperParamCleanup(localHelper.node, i, resKind, ctx.sf)
                            if (result.drained) markDrainedDisposer(argRes)
                            else if (result.cleaned && res) markCleaned(argRes, result.deleted)
                        }
                    }
                    analyzeTeardownNode(localHelper.node, ctx, hop + 1, visitedFns, summary, localShadowed)
                }
                else if (lexicalLocalFn && hop < MAX_HELPER_HOPS) {
                    for (let i = 0; i < node.arguments.length; i++) {
                        for (const argRes of resolveAliasSources(node.arguments[i]!)) {
                            const res = ctx.resources.get(argRes)
                            const resKind: ResourceKind = res?.kind ?? 'disposer-array'
                            const result = inspectHelperParamCleanup(lexicalLocalFn, i, resKind, ctx.sf)
                            if (result.drained) markDrainedDisposer(argRes)
                            else if (result.cleaned && res) markCleaned(argRes, result.deleted)
                        }
                    }
                    analyzeTeardownNode(lexicalLocalFn, ctx, hop + 1, visitedFns, summary, localShadowed)
                }
                else {
                    if (CLEANUP_HELPER_NAME_RE.test(fnName)) {
                        summary.performedResourceTeardown = true
                    }
                    const topHelper = ctx.topLevelHelpers.get(fnName)
                    for (let i = 0; i < node.arguments.length; i++) {
                        for (const argRes of resolveAliasSources(node.arguments[i]!)) {
                            const res = ctx.resources.get(argRes)
                            const resKind: ResourceKind = res?.kind ?? 'disposer-array'
                            if (topHelper) {
                                const result = inspectHelperParamCleanup(topHelper, i, resKind, ctx.sf)
                                if (result.drained) markDrainedDisposer(argRes)
                                else if (result.cleaned && res) markCleaned(argRes, result.deleted)
                            }
                            else if (CLEANUP_HELPER_NAME_RE.test(fnName)) {
                                // External/imported helper explicitly named clear*/dispose*/cleanup* taking the resource
                                if (res) markCleaned(argRes)
                                if (res?.kind === 'disposer-array' || ctx.pushedMemberCallbacks.has(argRes)) {
                                    markDrainedDisposer(argRes)
                                }
                            }
                        }
                    }
                }
            }
        }

        ts.forEachChild(node, visit)
    }

    visit(fnNode.body)
}

function formatResourceFix(resource: OwnedResource, ownerKind: 'class' | 'factory', teardownName: string): string {
    const ref = ownerKind === 'class' ? `this.${resource.name}` : resource.name
    switch (resource.kind) {
        case 'map':
        case 'set':
            return `Clear or delete entries from \`${ref}\` inside \`${teardownName}()\`.`
        case 'timer':
            return `Call \`clearTimeout(${ref})\` / \`clearInterval(${ref})\` inside \`${teardownName}()\`.`
        case 'timer-collection':
            return `Iterate \`${ref}\` to clear all timers and clear the collection inside \`${teardownName}()\`.`
        case 'abort-controller':
            return `Call \`${ref}?.abort()\` inside \`${teardownName}()\`.`
        case 'abort-collection':
            return `Abort all controllers in \`${ref}\` and clear the collection inside \`${teardownName}()\`.`
        case 'subscription':
            return `Invoke/dispose \`${ref}\` inside \`${teardownName}()\`.`
        case 'disposer-array':
            return `Drain and invoke all disposers in \`${ref}\` inside \`${teardownName}()\`.`
        case 'event-listener':
            return `Call \`${resource.targetKey}.removeEventListener(${resource.eventName ? `'${resource.eventName}'` : '...'}, ...)\` (or pass an aborted \`AbortSignal\`) inside \`${teardownName}()\`.`
    }
}

function evaluateOwnerLeaks(ctx: OwnerAnalysisContext, findings: LifecycleLeakFinding[]): void {
    const fullTeardowns: OwnerMethod[] = []
    const perKeyCandidates: OwnerMethod[] = []

    for (const m of ctx.methods.values()) {
        if (m.isFullTeardown) fullTeardowns.push(m)
        if (m.isPerKeyCandidate) perKeyCandidates.push(m)
    }

    if (fullTeardowns.length === 0 && perKeyCandidates.length === 0) return

    // Analyze every full teardown and per-key candidate
    const perMethodSummaries = new Map<string, CleanupSummary>()
    const allTeardownMethods = new Map<string, OwnerMethod>()
    for (const m of fullTeardowns) allTeardownMethods.set(m.name, m)
    for (const m of perKeyCandidates) allTeardownMethods.set(m.name, m)

    for (const m of allTeardownMethods.values()) {
        const sum = createEmptyCleanupSummary()
        analyzeTeardownNode(m.node, ctx, 0, new Set(), sum, new Set())
        perMethodSummaries.set(m.name, sum)
    }

    // UI visibility toggles often name their method `close()` (e.g. `close() { this.open = false }`)
    // without performing any resource teardown. Only treat `close()` as a lifecycle destructor when
    // it actually calls a resource teardown API (directly or via helpers). Unambiguous destructors
    // like `dispose()`/`destroy()`/`teardown()`/`cleanup()` remain active even when empty.
    const effectiveFullTeardowns = fullTeardowns.filter(m =>
        m.name.toLowerCase() !== 'close'
        || perMethodSummaries.get(m.name)!.performedResourceTeardown,
    )

    // Identify qualifying per-key teardowns: takes >= 1 param and deletes >= 2 Map/Set fields
    const activePerKeyTeardowns: OwnerMethod[] = []
    for (const m of perKeyCandidates) {
        const sum = perMethodSummaries.get(m.name)!
        if (sum.deletedMapSets.size >= 2) {
            activePerKeyTeardowns.push(m)
        }
    }

    // Keep only effective full teardowns + qualifying per-key teardowns
    const activeTeardowns: OwnerMethod[] = []
    const activeSet = new Set<string>()
    for (const m of effectiveFullTeardowns) {
        if (!activeSet.has(m.name)) {
            activeSet.add(m.name)
            activeTeardowns.push(m)
        }
    }
    for (const m of activePerKeyTeardowns) {
        if (!activeSet.has(m.name)) {
            activeSet.add(m.name)
            activeTeardowns.push(m)
        }
    }

    if (activeTeardowns.length === 0) return

    // Merge cleanup across all active teardown methods
    const unionSummary = createEmptyCleanupSummary()
    for (const m of activeTeardowns) {
        mergeCleanupSummary(unionSummary, perMethodSummaries.get(m.name)!)
    }

    // If the owner has a full teardown, also trace event-driven exit/close handlers (e.g. child.on('exit', finish), ws.on('close', ...), ws.onclose = ...)
    if (effectiveFullTeardowns.length > 0 && ctx.exitHandlers.length > 0) {
        const exitVisited = new Set<ts.Node>()
        for (const handler of ctx.exitHandlers) {
            analyzeTeardownNode(handler, ctx, 0, exitVisited, unionSummary, new Set())
        }
    }

    // Also inspect paired lifecycle cleanup methods (onClose, disconnect, reset, cleanup, etc.)
    // for symmetric removeEventListener calls so paired event cleanup is not flagged as leaked.
    if (effectiveFullTeardowns.length > 0) {
        const pairedEventSummary = createEmptyCleanupSummary()
        const pairedVisited = new Set<ts.Node>()
        for (const m of ctx.methods.values()) {
            if (activeSet.has(m.name)) continue
            if (PAIRED_CLEANUP_METHOD_RE.test(m.name)) {
                analyzeTeardownNode(m.node, ctx, 0, pairedVisited, pairedEventSummary, new Set())
            }
        }
        for (const ev of pairedEventSummary.cleanedEvents) {
            unionSummary.cleanedEvents.add(ev)
        }
    }

    // Also inspect callbacks pushed into DRAINED disposer arrays / stores
    // (e.g. disposers.push(() => window.removeEventListener(...)), _session.push({ dispose: () => clearTimeout(this._soon) }))
    if (unionSummary.calledSuperTeardown && ctx.superRegisteredCallbacks.length > 0) {
        for (const cb of ctx.superRegisteredCallbacks) {
            analyzeTeardownNode(cb, ctx, 0, new Set(), unionSummary, new Set())
        }
    }
    const processedDrainedDisposers = new Set<string>()
    let drainedExpanded = true
    while (drainedExpanded) {
        drainedExpanded = false
        for (const arrayName of unionSummary.drainedDisposers) {
            if (processedDrainedDisposers.has(arrayName)) continue
            processedDrainedDisposers.add(arrayName)
            const cbs = ctx.pushedMemberCallbacks.get(arrayName)
            if (!cbs || cbs.length === 0) continue
            drainedExpanded = true
            for (const cb of cbs) {
                analyzeTeardownNode(cb, ctx, 0, new Set(), unionSummary, new Set())
            }
        }
    }

    const primaryFullTeardown = effectiveFullTeardowns[0]
    const primaryPerKeyTeardown = activePerKeyTeardowns[0]
    const explicitEntityTeardown = effectiveFullTeardowns.find(m => EXPLICIT_ENTITY_TEARDOWN_RE.test(m.name))
    const defaultTeardownName = (primaryFullTeardown ?? primaryPerKeyTeardown)!.name
    const hasFullTeardown = primaryFullTeardown !== undefined

    for (const res of ctx.resources.values()) {
        if (!res.acquiredOutsideTeardown) continue

        if (res.kind === 'event-listener') {
            if (!hasFullTeardown) continue
            if (res.once) continue
            // Cleaned if its AbortSignal's controller is aborted in teardown
            if (res.signalController && unionSummary.cleanedResources.has(res.signalController)) continue
            // Listeners attached to owned DOM nodes are GC'd when the owner detaches its created DOM root
            if (res.targetKey
                && ctx.hasCreatedDomElements
                && unionSummary.detachedDomRoot
                && !isGlobalOrExternalTargetKey(res.targetKey, ctx)) {
                continue
            }
            // Cleaned if matching removeEventListener or removeAllListeners called in teardown or paired close handler
            if (res.targetKey) {
                if (unionSummary.cleanedEvents.has(`${res.targetKey}:*`)) continue
                if (res.eventName && unionSummary.cleanedEvents.has(`${res.targetKey}:${res.eventName}`)) continue
                if (!res.eventName) {
                    // Any removeEventListener on the same target suppresses dynamic event name
                    let anyOnTarget = false
                    for (const ev of unionSummary.cleanedEvents) {
                        if (ev.startsWith(`${res.targetKey}:`)) {
                            anyOnTarget = true
                            break
                        }
                    }
                    if (anyOnTarget) continue
                }
            }
            findings.push({
                kind: 'uncleaned-resource',
                severity: 'error',
                file: ctx.file,
                line: res.line,
                owner: ctx.ownerName,
                resource: res.name,
                teardownMethod: primaryFullTeardown.name,
                detail: `Event listener \`${res.name}\` registered in \`${ctx.ownerName}\` is never removed in \`${primaryFullTeardown.name}()\`.`,
                fix: formatResourceFix(res, ctx.kind, primaryFullTeardown.name),
            })
            continue
        }

        if (res.kind === 'disposer-array') {
            if (!hasFullTeardown) continue
            if (res.pushedCount === 0) continue
            if (unionSummary.cleanedResources.has(res.name)) continue
            findings.push({
                kind: 'uncleaned-resource',
                severity: 'error',
                file: ctx.file,
                line: res.line,
                owner: ctx.ownerName,
                resource: res.name,
                teardownMethod: primaryFullTeardown.name,
                detail: `Disposer array \`${res.name}\` in \`${ctx.ownerName}\` collects cleanup callbacks but is never drained in \`${primaryFullTeardown.name}()\`.`,
                fix: formatResourceFix(res, ctx.kind, primaryFullTeardown.name),
            })
            continue
        }

        if (res.kind === 'timer' || res.kind === 'timer-collection') {
            if (!hasFullTeardown) continue
            if (unionSummary.cleanedResources.has(res.name)) continue
            findings.push({
                kind: 'uncleaned-resource',
                severity: 'error',
                file: ctx.file,
                line: res.line,
                owner: ctx.ownerName,
                resource: res.name,
                teardownMethod: primaryFullTeardown.name,
                detail: `Timer handle \`${res.name}\` in \`${ctx.ownerName}\` is never cleared with \`clearTimeout\`/\`clearInterval\` in \`${primaryFullTeardown.name}()\`.`,
                fix: formatResourceFix(res, ctx.kind, primaryFullTeardown.name),
            })
            continue
        }

        if (res.kind === 'abort-controller' || res.kind === 'abort-collection') {
            if (!hasFullTeardown) continue
            if (unionSummary.cleanedResources.has(res.name)) continue
            findings.push({
                kind: 'uncleaned-resource',
                severity: 'error',
                file: ctx.file,
                line: res.line,
                owner: ctx.ownerName,
                resource: res.name,
                teardownMethod: primaryFullTeardown.name,
                detail: `AbortController \`${res.name}\` in \`${ctx.ownerName}\` is never aborted in \`${primaryFullTeardown.name}()\`.`,
                fix: formatResourceFix(res, ctx.kind, primaryFullTeardown.name),
            })
            continue
        }

        if (res.kind === 'subscription') {
            if (!hasFullTeardown) continue
            if (unionSummary.cleanedResources.has(res.name)) continue
            findings.push({
                kind: 'uncleaned-resource',
                severity: 'error',
                file: ctx.file,
                line: res.line,
                owner: ctx.ownerName,
                resource: res.name,
                teardownMethod: primaryFullTeardown.name,
                detail: `Subscription/listener handle \`${res.name}\` in \`${ctx.ownerName}\` is never unsubscribed in \`${primaryFullTeardown.name}()\`.`,
                fix: formatResourceFix(res, ctx.kind, primaryFullTeardown.name),
            })
            continue
        }

        if (res.kind === 'map' || res.kind === 'set') {
            // Read-only Map/Set (never mutated via .set/.add) -> ignore
            if (!res.mutated) continue
            // Cleaned in any teardown (full or per-key) -> ignore
            if (unionSummary.cleanedResources.has(res.name)) continue

            // False-positive suppression gate:
            //   1. Per-key teardown deletes from >= 2 other Map/Sets
            //   2. Full teardown cleans at least one other resource
            //   3. Explicit onClosed/dispose/destroy/close teardown AND holds per-entity state
            const hasPerKeySymmetry = primaryPerKeyTeardown !== undefined
            const hasOtherResourceCleaned = unionSummary.cleanedAnyOwnedMember
                && (unionSummary.cleanedOtherMembers.size > 1
                    || (unionSummary.cleanedOtherMembers.size === 1 && !unionSummary.cleanedOtherMembers.has(res.name)))
            const hasExplicitEntityTeardown = explicitEntityTeardown !== undefined && res.hasNonLiteralKey

            if (!hasPerKeySymmetry && !hasOtherResourceCleaned && !hasExplicitEntityTeardown) {
                continue
            }

            const reportedTeardown = hasPerKeySymmetry
                ? primaryPerKeyTeardown.name
                : (hasOtherResourceCleaned
                    ? (effectiveFullTeardowns.find(m => perMethodSummaries.get(m.name)!.cleanedAnyOwnedMember)?.name ?? defaultTeardownName)
                    : explicitEntityTeardown!.name)

            const kindLabel = res.kind === 'map' ? 'Map' : 'Set'
            const reason = hasPerKeySymmetry
                ? `\`${reportedTeardown}()\` deletes from ${perMethodSummaries.get(reportedTeardown)!.deletedMapSets.size} other Map/Set fields but misses \`${res.name}\``
                : hasOtherResourceCleaned
                    ? `\`${reportedTeardown}()\` cleans other resources but does not clear \`${res.name}\``
                    : `\`${reportedTeardown}()\` does not clear per-entity ${kindLabel} \`${res.name}\``

            findings.push({
                kind: 'uncleaned-resource',
                severity: 'error',
                file: ctx.file,
                line: res.line,
                owner: ctx.ownerName,
                resource: res.name,
                teardownMethod: reportedTeardown,
                detail: `Mutable ${kindLabel} \`${res.name}\` in \`${ctx.ownerName}\` leaks on teardown: ${reason}.`,
                fix: formatResourceFix(res, ctx.kind, reportedTeardown),
            })
        }
    }
}

function analyzeClassOwner(
    cls: ts.ClassLikeDeclaration,
    file: string,
    sf: ts.SourceFile,
    topLevelHelpers: ReadonlyMap<string, ts.FunctionLikeDeclaration>,
    findings: LifecycleLeakFinding[],
): void {
    const ownerName = inferClassName(cls)
    const hasSuperclass = !!cls.heritageClauses?.some(h => h.token === ts.SyntaxKind.ExtendsKeyword)
    const ctx: OwnerAnalysisContext = {
        kind: 'class',
        ownerName,
        file,
        sf,
        resources: new Map(),
        methods: new Map(),
        topLevelHelpers,
        createdDomTargets: new Set(),
        hasCreatedDomElements: false,
        externalTargets: new Set(),
        exitHandlers: [],
        pushedMemberCallbacks: new Map(),
        superRegisteredCallbacks: [],
        hasSuperclass,
    }

    // Pass 1: collect property declarations & method definitions
    for (const member of cls.members) {
        if (hasStaticModifier(member)) continue

        if (ts.isConstructorDeclaration(member)) {
            for (const p of member.parameters) {
                if (ts.isParameterPropertyDeclaration(p, member) && ts.isIdentifier(p.name)) {
                    ctx.externalTargets.add(`this.${p.name.text}`)
                }
            }
        }
        else if (ts.isPropertyDeclaration(member)) {
            const propName = getPropertyNameText(member.name)
            if (!propName) continue
            const init = member.initializer ? unwrapExpr(member.initializer) : undefined
            if (init) {
                const ln = lineOf(sf, member)
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    const req = countRequiredParams(init.parameters)
                    ctx.methods.set(propName, {
                        name: propName,
                        node: init,
                        params: init.parameters,
                        requiredParams: req,
                        isFullTeardown: FULL_TEARDOWN_RE.test(propName) && req === 0,
                        isPerKeyCandidate: PER_KEY_TEARDOWN_RE.test(propName) && req >= 1,
                    })
                }
                else if (isNewExpressionOf(init, 'Map')) {
                    ensureResource(ctx.resources, propName, 'map', ln, true)
                }
                else if (isNewExpressionOf(init, 'Set')) {
                    ensureResource(ctx.resources, propName, 'set', ln, true)
                }
                else if (isNewExpressionOf(init, 'AbortController')) {
                    ensureResource(ctx.resources, propName, 'abort-controller', ln, true)
                }
                else if (isTimerCall(init)) {
                    ensureResource(ctx.resources, propName, 'timer', ln, true)
                }
                else if (isSubscriptionCall(init)) {
                    ensureResource(ctx.resources, propName, 'subscription', ln, true)
                }
                else if (isEmptyArrayLiteral(init) && isDisposerArrayName(propName)) {
                    ensureResource(ctx.resources, propName, 'disposer-array', ln, true)
                }
                else if (isCreateElementCall(init)) {
                    ctx.hasCreatedDomElements = true
                    ctx.createdDomTargets.add(`this.${propName}`)
                }
                else if (isExternalTargetExpr(init, new Set())) {
                    ctx.externalTargets.add(`this.${propName}`)
                }
            }
        }
        else if (ts.isMethodDeclaration(member)) {
            const methodName = getPropertyNameText(member.name)
            if (!methodName || !member.body) continue
            const req = countRequiredParams(member.parameters)
            ctx.methods.set(methodName, {
                name: methodName,
                node: member,
                params: member.parameters,
                requiredParams: req,
                isFullTeardown: FULL_TEARDOWN_RE.test(methodName) && req === 0,
                isPerKeyCandidate: PER_KEY_TEARDOWN_RE.test(methodName) && req >= 1,
            })
        }
    }

    // Quick exit if class has no teardown methods or per-key candidates
    let hasCandidate = false
    for (const m of ctx.methods.values()) {
        if (m.isFullTeardown || m.isPerKeyCandidate) {
            hasCandidate = true
            break
        }
    }
    if (!hasCandidate) return

    // Pass 2: scan constructor and all methods for resource acquisitions & mutations
    for (const member of cls.members) {
        if (hasStaticModifier(member)) continue
        if (ts.isConstructorDeclaration(member) && member.body) {
            scanOwnerBodyForResources(member.body, ctx, false, true, collectSameFunctionLocalVars(member), collectParamNames(member))
        }
        else if (ts.isMethodDeclaration(member) && member.body) {
            const mName = getPropertyNameText(member.name)
            const isTd = mName ? FULL_TEARDOWN_RE.test(mName) : false
            scanOwnerBodyForResources(member.body, ctx, isTd, true, collectSameFunctionLocalVars(member), collectParamNames(member))
        }
        else if (ts.isPropertyDeclaration(member) && member.initializer) {
            const init = unwrapExpr(member.initializer)
            if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && init.body) {
                const mName = getPropertyNameText(member.name)
                const isTd = mName ? FULL_TEARDOWN_RE.test(mName) : false
                scanOwnerBodyForResources(init.body, ctx, isTd, true, collectSameFunctionLocalVars(init), collectParamNames(init))
            }
        }
    }

    evaluateOwnerLeaks(ctx, findings)
}

function findReturnedObjectLiteral(body: ts.Block, localObjectVars: ReadonlyMap<string, ts.ObjectLiteralExpression>): ts.ObjectLiteralExpression | null {
    let found: ts.ObjectLiteralExpression | null = null
    const visit = (node: ts.Node): void => {
        if (found) return
        if (node !== body && (isFunctionLikeNode(node) || ts.isClassLike(node))) return
        if (ts.isReturnStatement(node) && node.expression) {
            const u = unwrapExpr(node.expression)
            if (ts.isObjectLiteralExpression(u)) {
                found = u
                return
            }
            if (ts.isIdentifier(u) && localObjectVars.has(u.text)) {
                found = localObjectVars.get(u.text)!
                return
            }
        }
        ts.forEachChild(node, visit)
    }
    visit(body)
    return found
}

function analyzeFactoryOwner(
    fn: ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction,
    file: string,
    sf: ts.SourceFile,
    topLevelHelpers: ReadonlyMap<string, ts.FunctionLikeDeclaration>,
    findings: LifecycleLeakFinding[],
): void {
    if (!fn.body || !ts.isBlock(fn.body)) return

    // Collect top-level statements inside factory body: closure vars, local functions, local object literals
    const closureVars = new Set<string>()
    const localFns = new Map<string, ts.FunctionLikeDeclaration>()
    const localObjectVars = new Map<string, ts.ObjectLiteralExpression>()

    for (const stmt of fn.body.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
            localFns.set(stmt.name.text, stmt)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name)) continue
                const varName = decl.name.text
                closureVars.add(varName)
                if (decl.initializer) {
                    const init = unwrapExpr(decl.initializer)
                    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                        localFns.set(varName, init)
                    }
                    else if (ts.isObjectLiteralExpression(init)) {
                        localObjectVars.set(varName, init)
                    }
                }
            }
        }
    }

    const returnedObj = findReturnedObjectLiteral(fn.body, localObjectVars)
    if (!returnedObj) return

    const methods = new Map<string, OwnerMethod>()
    // Register local helper functions first
    for (const [fnName, fnNode] of localFns) {
        methods.set(fnName, {
            name: fnName,
            node: fnNode,
            params: fnNode.parameters,
            requiredParams: countRequiredParams(fnNode.parameters),
            isFullTeardown: false,
            isPerKeyCandidate: false,
        })
    }

    // Register returned object properties/methods as public API (marking teardown methods)
    let hasTeardownCandidate = false
    const teardownNodes = new Set<ts.Node>()

    for (const prop of returnedObj.properties) {
        let propName: string | null = null
        let fnNode: ts.FunctionLikeDeclaration | null = null

        if (ts.isMethodDeclaration(prop) && prop.body) {
            propName = getPropertyNameText(prop.name)
            fnNode = prop
        }
        else if (ts.isPropertyAssignment(prop)) {
            propName = getPropertyNameText(prop.name)
            const init = unwrapExpr(prop.initializer)
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                fnNode = init
            }
            else if (ts.isIdentifier(init) && localFns.has(init.text)) {
                fnNode = localFns.get(init.text)!
            }
        }
        else if (ts.isShorthandPropertyAssignment(prop)) {
            propName = prop.name.text
            if (localFns.has(propName)) {
                fnNode = localFns.get(propName)!
            }
        }

        if (!propName || !fnNode) continue
        const req = countRequiredParams(fnNode.parameters)
        const isFull = FULL_TEARDOWN_RE.test(propName) && req === 0
        const isPerKey = PER_KEY_TEARDOWN_RE.test(propName) && req >= 1
        if (isFull || isPerKey) {
            hasTeardownCandidate = true
            teardownNodes.add(fnNode)
        }
        methods.set(propName, {
            name: propName,
            node: fnNode,
            params: fnNode.parameters,
            requiredParams: req,
            isFullTeardown: isFull,
            isPerKeyCandidate: isPerKey,
        })
    }

    if (!hasTeardownCandidate) return

    const factoryParams = new Set<string>()
    for (const p of fn.parameters) {
        const ids: string[] = []
        collectBindingIdentifiers(p.name, ids)
        for (const id of ids) factoryParams.add(id)
    }

    const ctx: OwnerAnalysisContext = {
        kind: 'factory',
        ownerName: inferFunctionName(fn),
        file,
        sf,
        resources: new Map(),
        methods,
        topLevelHelpers,
        createdDomTargets: new Set(),
        hasCreatedDomElements: false,
        externalTargets: new Set(),
        exitHandlers: [],
        pushedMemberCallbacks: new Map(),
        superRegisteredCallbacks: [],
        hasSuperclass: false,
        closureVars,
        factoryParams,
    }

    // Pass 1: inspect top-level variable initializers in factory body
    for (const stmt of fn.body.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
            const varName = decl.name.text
            const init = unwrapExpr(decl.initializer)
            const ln = lineOf(sf, decl)
            if (isNewExpressionOf(init, 'Map')) {
                ensureResource(ctx.resources, varName, 'map', ln, true)
            }
            else if (isNewExpressionOf(init, 'Set')) {
                ensureResource(ctx.resources, varName, 'set', ln, true)
            }
            else if (isNewExpressionOf(init, 'AbortController')) {
                ensureResource(ctx.resources, varName, 'abort-controller', ln, true)
            }
            else if (isTimerCall(init)) {
                ensureResource(ctx.resources, varName, 'timer', ln, true)
            }
            else if (isSubscriptionCall(init)) {
                ensureResource(ctx.resources, varName, 'subscription', ln, true)
            }
            else if (isEmptyArrayLiteral(init) && isDisposerArrayName(varName)) {
                ensureResource(ctx.resources, varName, 'disposer-array', ln, true)
            }
            else if (isCreateElementCall(init)) {
                ctx.hasCreatedDomElements = true
                ctx.createdDomTargets.add(varName)
            }
            else if (isExternalTargetExpr(init, factoryParams)) {
                ctx.externalTargets.add(varName)
            }
        }
    }

    // Pass 2: scan factory statements & non-teardown functions for resource acquisitions/mutations
    for (const stmt of fn.body.statements) {
        if (ts.isFunctionDeclaration(stmt) && teardownNodes.has(stmt)) continue
        if (ts.isVariableStatement(stmt)) {
            const isTdVar = stmt.declarationList.declarations.every(
                d => d.initializer && teardownNodes.has(unwrapExpr(d.initializer)),
            )
            if (isTdVar) continue
        }
        if (ts.isReturnStatement(stmt) && stmt.expression && unwrapExpr(stmt.expression) === returnedObj) {
            // Scan non-teardown methods on the returned object literal
            for (const prop of returnedObj.properties) {
                if (ts.isMethodDeclaration(prop) && !teardownNodes.has(prop) && prop.body) {
                    const extNames = new Set([...factoryParams, ...collectParamNames(prop)])
                    scanOwnerBodyForResources(prop.body, ctx, false, false, collectSameFunctionLocalVars(prop), extNames)
                }
                else if (ts.isPropertyAssignment(prop)) {
                    const init = unwrapExpr(prop.initializer)
                    if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && !teardownNodes.has(init) && init.body) {
                        const extNames = new Set([...factoryParams, ...collectParamNames(init)])
                        scanOwnerBodyForResources(init.body, ctx, false, false, collectSameFunctionLocalVars(init), extNames)
                    }
                }
            }
            continue
        }
        scanOwnerBodyForResources(stmt, ctx, false, false, new Set(), factoryParams)
    }

    evaluateOwnerLeaks(ctx, findings)
}

// ─── Detector 2: In-Flight Promise Gate & Boolean Lock Poisoning ─────────────

interface GateTarget {
    key: string
    resource: string
}

interface GateMatcher {
    matchTarget: (
        expr: ts.Expression,
        outerMutableVars: ReadonlySet<string>,
        fnLocals: ReadonlySet<string>,
    ) => GateTarget | null
    isSetValue: (expr: ts.Expression) => boolean
    isResetValue: (expr: ts.Expression) => boolean
    flagExposedBeforeFinally: boolean
}

function matchGateTargetByRegex(
    expr: ts.Expression,
    regex: RegExp,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
): GateTarget | null {
    const u = unwrapExpr(expr)
    const prop = getThisPropName(u)
    if (prop && regex.test(prop)) {
        return { key: `this.${prop}`, resource: prop }
    }
    if (ts.isIdentifier(u) && regex.test(u.text) && outerMutableVars.has(u.text) && !fnLocals.has(u.text)) {
        return { key: `var:${u.text}`, resource: u.text }
    }
    return null
}

function matchGateTarget(
    expr: ts.Expression,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
): GateTarget | null {
    return matchGateTargetByRegex(expr, GATE_NAME_RE, outerMutableVars, fnLocals)
}

function matchBoolLockTarget(
    expr: ts.Expression,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
): GateTarget | null {
    return matchGateTargetByRegex(expr, BOOL_LOCK_NAME_RE, outerMutableVars, fnLocals)
}

const INFLIGHT_GATE_MATCHER: GateMatcher = {
    matchTarget: matchGateTarget,
    isSetValue: isTruthyGateValue,
    isResetValue: isFalsyResetValue,
    flagExposedBeforeFinally: true,
}

const BOOL_LOCK_MATCHER: GateMatcher = {
    matchTarget: matchBoolLockTarget,
    isSetValue: isTrueLiteral,
    isResetValue: isFalseLiteral,
    flagExposedBeforeFinally: false,
}

function exprContainsResetOfGate(
    node: ts.Node,
    gateKey: string,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
    matcher: GateMatcher = INFLIGHT_GATE_MATCHER,
): boolean {
    let found = false
    const visit = (n: ts.Node): void => {
        if (found) return
        if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
            const target = matcher.matchTarget(n.left, outerMutableVars, fnLocals)
            if (target && target.key === gateKey && matcher.isResetValue(n.right)) {
                found = true
                return
            }
        }
        ts.forEachChild(n, visit)
    }
    visit(node)
    return found
}

function nodeContainsAwait(node: ts.Node): boolean {
    let found = false
    const visit = (n: ts.Node): void => {
        if (found) return
        if (n !== node && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isAwaitExpression(n)) {
            found = true
            return
        }
        ts.forEachChild(n, visit)
    }
    visit(node)
    return found
}

function blockHasAbruptExit(block: ts.Block): boolean {
    let exits = false
    const visit = (n: ts.Node): void => {
        if (exits) return
        if (n !== block && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isThrowStatement(n) || ts.isReturnStatement(n)) {
            exits = true
            return
        }
        ts.forEachChild(n, visit)
    }
    visit(block)
    return exits
}

function stmtsResetGateBeforeAwait(
    stmts: readonly ts.Statement[],
    startIdx: number,
    gateKey: string,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
    matcher: GateMatcher = INFLIGHT_GATE_MATCHER,
): boolean {
    for (let i = startIdx; i < stmts.length; i++) {
        const stmt = stmts[i]!
        // If there's another await before reset, not immediately reset on fallthrough
        if (nodeContainsAwait(stmt)) {
            // Check if reset occurs inside a simple expression before await? Usually no, stop here.
            return false
        }
        if (ts.isExpressionStatement(stmt) && ts.isBinaryExpression(stmt.expression)
            && stmt.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
            const target = matcher.matchTarget(stmt.expression.left, outerMutableVars, fnLocals)
            if (target && target.key === gateKey && matcher.isResetValue(stmt.expression.right)) {
                return true
            }
        }
        if (ts.isThrowStatement(stmt) || ts.isReturnStatement(stmt)) {
            return false
        }
    }
    return false
}

interface GateFlowState {
    active: boolean
    exposedAwait: boolean
    poisonedLine: number | null
}

function analyzeAsyncGateFlow(
    stmts: readonly ts.Statement[],
    gateKey: string,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
    sf: ts.SourceFile,
    initialState: GateFlowState,
    continuationResetsGate: boolean,
    matcher: GateMatcher = INFLIGHT_GATE_MATCHER,
): GateFlowState {
    let state: GateFlowState = { ...initialState }

    const scanExprForGateAndAwait = (expr: ts.Node): void => {
        if (isFunctionLikeNode(expr) || ts.isClassLike(expr)) return

        // Handle assignment expression: order is RHS evaluated first, then LHS assigned!
        if (ts.isBinaryExpression(expr) && GATE_ASSIGN_OPS.has(expr.operatorToken.kind)) {
            scanExprForGateAndAwait(expr.right)
            const target = matcher.matchTarget(expr.left, outerMutableVars, fnLocals)
            if (target && target.key === gateKey) {
                if (matcher.isResetValue(expr.right)) {
                    if (state.exposedAwait && state.poisonedLine === null) {
                        state.poisonedLine = lineOf(sf, expr)
                    }
                    state.active = false
                    state.exposedAwait = false
                }
                else if (matcher.isSetValue(expr.right)) {
                    state.active = true
                }
            }
            return
        }

        if (ts.isAwaitExpression(expr)) {
            scanExprForGateAndAwait(expr.expression)
            if (state.active) {
                state.exposedAwait = true
            }
            return
        }

        ts.forEachChild(expr, scanExprForGateAndAwait)
    }

    for (let i = 0; i < stmts.length; i++) {
        const stmt = stmts[i]!

        if (ts.isTryStatement(stmt)) {
            const finallyResets = stmt.finallyBlock
                ? exprContainsResetOfGate(stmt.finallyBlock, gateKey, outerMutableVars, fnLocals, matcher)
                : false

            const catchResets = stmt.catchClause
                ? exprContainsResetOfGate(stmt.catchClause.block, gateKey, outerMutableVars, fnLocals, matcher)
                : false

            const fallthroughResets = stmtsResetGateBeforeAwait(stmts, i + 1, gateKey, outerMutableVars, fnLocals, matcher)
                || continuationResetsGate

            const catchSwallowsAndFallsThroughToReset = !!stmt.catchClause
                && !blockHasAbruptExit(stmt.catchClause.block)
                && fallthroughResets

            if (finallyResets) {
                // Everything inside try/catch is protected by finally!
                // However, if there was ALREADY an exposedAwait BEFORE entering try, finally won't run if that earlier await threw!
                if (matcher.flagExposedBeforeFinally && state.exposedAwait && state.poisonedLine === null) {
                    state.poisonedLine = lineOf(sf, stmt.finallyBlock!)
                }
                state.active = false
                state.exposedAwait = false
                continue
            }

            if (catchResets || catchSwallowsAndFallsThroughToReset) {
                // Any await inside tryBlock is protected by catch!
                // Still check if tryBlock leaves state active without resetting.
                const tryInit: GateFlowState = { active: state.active, exposedAwait: false, poisonedLine: null }
                const afterTry = analyzeAsyncGateFlow(
                    stmt.tryBlock.statements,
                    gateKey,
                    outerMutableVars,
                    fnLocals,
                    sf,
                    tryInit,
                    fallthroughResets,
                    matcher,
                )
                // Because catch handles errors, try's own awaits aren't poisoned; preserve any earlier exposedAwait
                if (state.exposedAwait && !afterTry.active && state.poisonedLine === null) {
                    state.poisonedLine = afterTry.poisonedLine ?? lineOf(sf, stmt)
                }
                state.active = afterTry.active
                if (!state.active) state.exposedAwait = false
                continue
            }

            // Unprotected try (no finally reset, and either no catch or catch throws/returns or doesn't reset)
            const afterTry = analyzeAsyncGateFlow(
                stmt.tryBlock.statements,
                gateKey,
                outerMutableVars,
                fnLocals,
                sf,
                state,
                fallthroughResets,
                matcher,
            )
            state = afterTry
            if (stmt.catchClause && matcher.flagExposedBeforeFinally) {
                const afterCatch = analyzeAsyncGateFlow(
                    stmt.catchClause.block.statements,
                    gateKey,
                    outerMutableVars,
                    fnLocals,
                    sf,
                    { active: state.active, exposedAwait: false, poisonedLine: null },
                    fallthroughResets,
                    matcher,
                )
                if (afterCatch.poisonedLine !== null && state.poisonedLine === null) {
                    state.poisonedLine = afterCatch.poisonedLine
                }
            }
            continue
        }

        if (ts.isBlock(stmt)) {
            const nextCont = stmtsResetGateBeforeAwait(stmts, i + 1, gateKey, outerMutableVars, fnLocals, matcher) || continuationResetsGate
            state = analyzeAsyncGateFlow(stmt.statements, gateKey, outerMutableVars, fnLocals, sf, state, nextCont, matcher)
            continue
        }

        if (ts.isIfStatement(stmt)) {
            scanExprForGateAndAwait(stmt.expression)
            const nextCont = stmtsResetGateBeforeAwait(stmts, i + 1, gateKey, outerMutableVars, fnLocals, matcher) || continuationResetsGate
            const thenStmts = ts.isBlock(stmt.thenStatement) ? stmt.thenStatement.statements : [stmt.thenStatement]
            const afterThen = analyzeAsyncGateFlow(thenStmts, gateKey, outerMutableVars, fnLocals, sf, state, nextCont, matcher)
            const thenExits = ts.isBlock(stmt.thenStatement)
                ? blockHasAbruptExit(stmt.thenStatement)
                : (ts.isReturnStatement(stmt.thenStatement) || ts.isThrowStatement(stmt.thenStatement))

            let afterElse = state
            let elseExits = false
            if (stmt.elseStatement) {
                const elseStmts = ts.isBlock(stmt.elseStatement) ? stmt.elseStatement.statements : [stmt.elseStatement]
                afterElse = analyzeAsyncGateFlow(elseStmts, gateKey, outerMutableVars, fnLocals, sf, state, nextCont, matcher)
                elseExits = ts.isBlock(stmt.elseStatement)
                    ? blockHasAbruptExit(stmt.elseStatement)
                    : (ts.isReturnStatement(stmt.elseStatement) || ts.isThrowStatement(stmt.elseStatement))
            }

            const poisonedLine = state.poisonedLine ?? afterThen.poisonedLine ?? afterElse.poisonedLine
            if (thenExits && !elseExits) {
                state = { ...afterElse, poisonedLine }
            }
            else if (elseExits && !thenExits) {
                state = { ...afterThen, poisonedLine }
            }
            else {
                state = {
                    active: afterThen.active || afterElse.active,
                    exposedAwait: afterThen.exposedAwait || afterElse.exposedAwait,
                    poisonedLine,
                }
            }
            continue
        }

        if (ts.isForStatement(stmt) || ts.isForOfStatement(stmt) || ts.isForInStatement(stmt) || ts.isWhileStatement(stmt) || ts.isDoStatement(stmt)) {
            if (ts.isForStatement(stmt)) {
                if (stmt.initializer) scanExprForGateAndAwait(stmt.initializer)
                if (stmt.condition) scanExprForGateAndAwait(stmt.condition)
                if (stmt.incrementor) scanExprForGateAndAwait(stmt.incrementor)
            }
            else if (ts.isForOfStatement(stmt) || ts.isForInStatement(stmt)) {
                scanExprForGateAndAwait(stmt.expression)
            }
            else {
                scanExprForGateAndAwait(stmt.expression)
            }
            const nextCont = stmtsResetGateBeforeAwait(stmts, i + 1, gateKey, outerMutableVars, fnLocals, matcher) || continuationResetsGate
            const bodyStmts = ts.isBlock(stmt.statement) ? stmt.statement.statements : [stmt.statement]
            state = analyzeAsyncGateFlow(bodyStmts, gateKey, outerMutableVars, fnLocals, sf, state, nextCont, matcher)
            continue
        }

        // Standard statement (ExpressionStatement, VariableStatement, ReturnStatement, ThrowStatement, SwitchStatement, etc.)
        scanExprForGateAndAwait(stmt)
    }

    return state
}

interface PromiseChainAnalysis {
    resetsInThenOnly: boolean
    resetLine: number | null
    protectedByFinallyOrCatch: boolean
    chainRoot: ts.Expression
    firstResettingThenCallback: ts.Expression | null
}

function inspectPromiseChainForGate(
    rootExpr: ts.Expression,
    gateKey: string,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
    sf: ts.SourceFile,
): PromiseChainAnalysis {
    // Walk the chained calls from outermost down to innermost: a().then(...).catch(...).finally(...)
    const calls: Array<{ method: string, node: ts.CallExpression }> = []
    let cur: ts.Expression = unwrapExpr(rootExpr)
    while (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        if (!ts.isPropertyAccessExpression(callee)) break
        const m = callee.name.text
        if (m === 'then' || m === 'catch' || m === 'finally') {
            calls.push({ method: m, node: cur })
            cur = unwrapExpr(callee.expression)
        }
        else {
            break
        }
    }
    const chainRoot = cur
    // Reverse so calls are in execution order: earliest -> latest
    calls.reverse()

    let resetInThenLine: number | null = null
    let firstResettingThenCallback: ts.Expression | null = null
    let protectedReset = false
    let precedingSwallowingCatch = false

    for (const c of calls) {
        if (c.method === 'finally') {
            const arg0 = c.node.arguments[0]
            if (arg0 && exprContainsResetOfGate(arg0, gateKey, outerMutableVars, fnLocals)) {
                protectedReset = true
            }
        }
        else if (c.method === 'catch') {
            const arg0 = c.node.arguments[0]
            if (arg0 && exprContainsResetOfGate(arg0, gateKey, outerMutableVars, fnLocals)) {
                protectedReset = true
            }
            else if (arg0 && (ts.isArrowFunction(unwrapExpr(arg0)) || ts.isFunctionExpression(unwrapExpr(arg0)))) {
                const fn = unwrapExpr(arg0) as ts.ArrowFunction | ts.FunctionExpression
                if (ts.isBlock(fn.body)) {
                    if (!blockHasAbruptExit(fn.body)) precedingSwallowingCatch = true
                }
                else {
                    precedingSwallowingCatch = true
                }
            }
        }
        else if (c.method === 'then') {
            const onFulfilled = c.node.arguments[0]
            const onRejected = c.node.arguments[1]
            const fulfilledResets = !!onFulfilled && exprContainsResetOfGate(onFulfilled, gateKey, outerMutableVars, fnLocals)
            const rejectedResets = !!onRejected && exprContainsResetOfGate(onRejected, gateKey, outerMutableVars, fnLocals)
            if (fulfilledResets) {
                if (rejectedResets || precedingSwallowingCatch) {
                    protectedReset = true
                }
                else if (resetInThenLine === null) {
                    resetInThenLine = lineOf(sf, c.node)
                    firstResettingThenCallback = onFulfilled ?? null
                }
            }
        }
    }

    return {
        resetsInThenOnly: resetInThenLine !== null && !protectedReset,
        resetLine: resetInThenLine,
        protectedByFinallyOrCatch: protectedReset,
        chainRoot,
        firstResettingThenCallback,
    }
}

function isDirectGateResetExpr(
    expr: ts.Expression,
    gateKey: string,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isBinaryExpression(u) || u.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return false
    const target = INFLIGHT_GATE_MATCHER.matchTarget(u.left, outerMutableVars, fnLocals)
    return !!target && target.key === gateKey && INFLIGHT_GATE_MATCHER.isResetValue(u.right)
}

function exprContainsFallibleOp(node: ts.Node): boolean {
    let found = false
    const visit = (n: ts.Node): void => {
        if (found) return
        if (n !== node && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isCallExpression(n)
            || ts.isNewExpression(n)
            || ts.isAwaitExpression(n)
            || ts.isTaggedTemplateExpression(n)
            || ts.isThrowStatement(n)
            || ts.isReturnStatement(n)) {
            found = true
            return
        }
        ts.forEachChild(n, visit)
    }
    visit(node)
    return found
}

function thenResetsGateBeforeFallibleCall(
    onFulfilled: ts.Expression,
    gateKey: string,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
): boolean {
    const u = unwrapExpr(onFulfilled)
    if (!ts.isArrowFunction(u) && !ts.isFunctionExpression(u)) return false
    const innerLocals = new Set([...fnLocals, ...collectSameFunctionLocalVars(u)])
    if (!ts.isBlock(u.body)) {
        return isDirectGateResetExpr(u.body, gateKey, outerMutableVars, innerLocals)
    }
    for (const stmt of u.body.statements) {
        if (ts.isExpressionStatement(stmt) && isDirectGateResetExpr(stmt.expression, gateKey, outerMutableVars, innerLocals)) {
            return true
        }
        if (exprContainsFallibleOp(stmt)) return false
    }
    return false
}

function extractDeferredPromiseRejectHandles(
    chainRoot: ts.Expression,
    gateKey: string,
): Set<string> | null {
    const u = unwrapExpr(chainRoot)
    if (!isNewExpressionOf(u, 'Promise') || !ts.isNewExpression(u) || !u.arguments?.[0]) {
        return null
    }
    const exec = unwrapExpr(u.arguments[0])
    if (!ts.isArrowFunction(exec) && !ts.isFunctionExpression(exec)) return null
    if (blockContainsThrow(exec.body)) return null

    const storedRejectKeys = new Set<string>()
    const rejectParam = exec.parameters[1]
    if (!rejectParam) {
        return storedRejectKeys
    }
    if (!ts.isIdentifier(rejectParam.name)) return null

    const rejectName = rejectParam.name.text
    const isThisGate = gateKey.startsWith('this.')
    let unsafeRejectUse = false

    const visit = (node: ts.Node): void => {
        if (unsafeRejectUse) return
        if (node !== exec.body && ts.isClassLike(node)) return
        if (ts.isIdentifier(node) && node.text === rejectName) {
            // Skip property name position (e.g. obj.reject)
            if (ts.isPropertyAccessExpression(node.parent) && node.parent.name === node) return
            if (ts.isPropertyAssignment(node.parent) && node.parent.name === node) return
            // Only safe if directly stored onto a field/var: `this.doReject = reject` or `doReject = reject`
            let cur: ts.Node = node
            while (cur.parent && (ts.isParenthesizedExpression(cur.parent) || ts.isAsExpression(cur.parent) || ts.isNonNullExpression(cur.parent))) {
                cur = cur.parent
            }
            const parent = cur.parent
            if (parent && ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken && parent.right === cur) {
                const lhs = unwrapExpr(parent.left)
                if (isThisGate) {
                    const prop = getThisPropName(lhs)
                    if (prop) {
                        storedRejectKeys.add(`this.${prop}`)
                        return
                    }
                }
                else if (ts.isIdentifier(lhs)) {
                    storedRejectKeys.add(`var:${lhs.text}`)
                    return
                }
            }
            unsafeRejectUse = true
            return
        }
        ts.forEachChild(node, visit)
    }

    visit(exec.body)
    if (unsafeRejectUse) return null
    return storedRejectKeys
}

function collectSiblingFunctionsInScope(
    scopeNode: ts.ClassLikeDeclaration | ts.Block | ts.SourceFile,
    isThisGate: boolean,
    currentFn: ts.Node,
): ts.FunctionLikeDeclaration[] {
    const siblings: ts.FunctionLikeDeclaration[] = []
    if (isThisGate) {
        if (!ts.isClassLike(scopeNode)) return siblings
        for (const member of scopeNode.members) {
            if (hasStaticModifier(member)) continue
            if (ts.isMethodDeclaration(member) && member.body && member !== currentFn) {
                siblings.push(member)
            }
            else if (ts.isPropertyDeclaration(member) && member.initializer) {
                const init = unwrapExpr(member.initializer)
                if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && init !== currentFn) {
                    siblings.push(init)
                }
            }
        }
        return siblings
    }

    if (ts.isClassLike(scopeNode)) return siblings
    const visitStmt = (stmt: ts.Statement): void => {
        if (ts.isFunctionDeclaration(stmt) && stmt.body && stmt !== currentFn) {
            siblings.push(stmt)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const d of stmt.declarationList.declarations) {
                if (!d.initializer) continue
                const init = unwrapExpr(d.initializer)
                if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && init !== currentFn) {
                    siblings.push(init)
                }
                else if (ts.isObjectLiteralExpression(init)) {
                    for (const p of init.properties) {
                        if (ts.isMethodDeclaration(p) && p.body && p !== currentFn) siblings.push(p)
                        else if (ts.isPropertyAssignment(p)) {
                            const pi = unwrapExpr(p.initializer)
                            if ((ts.isArrowFunction(pi) || ts.isFunctionExpression(pi)) && pi !== currentFn) siblings.push(pi)
                        }
                    }
                }
            }
        }
        else if (ts.isReturnStatement(stmt) && stmt.expression) {
            const ret = unwrapExpr(stmt.expression)
            if (ts.isObjectLiteralExpression(ret)) {
                for (const p of ret.properties) {
                    if (ts.isMethodDeclaration(p) && p.body && p !== currentFn) siblings.push(p)
                    else if (ts.isPropertyAssignment(p)) {
                        const pi = unwrapExpr(p.initializer)
                        if ((ts.isArrowFunction(pi) || ts.isFunctionExpression(pi)) && pi !== currentFn) siblings.push(pi)
                    }
                }
            }
        }
    }
    for (const stmt of scopeNode.statements) visitStmt(stmt)
    return siblings
}

function nodeInvokesAnyTarget(body: ts.Node, targetKeys: ReadonlySet<string>): boolean {
    if (targetKeys.size === 0) return false
    const aliases = new Set<string>()
    let invoked = false
    const matchesTarget = (expr: ts.Expression): boolean => {
        const u = unwrapExpr(expr)
        const prop = getThisPropName(u)
        if (prop && targetKeys.has(`this.${prop}`)) return true
        if (ts.isIdentifier(u) && (targetKeys.has(`var:${u.text}`) || aliases.has(u.text))) return true
        return false
    }
    const visit = (node: ts.Node): void => {
        if (invoked) return
        if (node !== body && ts.isClassLike(node)) return
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
            if (matchesTarget(node.initializer)) aliases.add(node.name.text)
        }
        if (ts.isCallExpression(node) && matchesTarget(node.expression)) {
            invoked = true
            return
        }
        ts.forEachChild(node, visit)
    }
    visit(body)
    return invoked
}

function nodeCallsCatchOnGate(
    body: ts.Node,
    gateKey: string,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
): boolean {
    let found = false
    const visit = (node: ts.Node): void => {
        if (found) return
        if (node !== body && ts.isClassLike(node)) return
        if (ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'catch') {
                const target = matchGateTarget(callee.expression, outerMutableVars, fnLocals)
                if (target && target.key === gateKey) {
                    found = true
                    return
                }
            }
        }
        ts.forEachChild(node, visit)
    }
    visit(body)
    return found
}

function isPreClearedDeferredPromiseChain(
    chain: PromiseChainAnalysis,
    gateKey: string,
    currentFn: ts.Node,
    enclosingClassNode: ts.ClassLikeDeclaration | null,
    enclosingScopeNode: ts.Block | ts.SourceFile,
    outerMutableVars: ReadonlySet<string>,
    fnLocals: ReadonlySet<string>,
): boolean {
    if (!chain.firstResettingThenCallback) return false
    const storedRejectKeys = extractDeferredPromiseRejectHandles(chain.chainRoot, gateKey)
    if (!storedRejectKeys) return false
    if (!thenResetsGateBeforeFallibleCall(chain.firstResettingThenCallback, gateKey, outerMutableVars, fnLocals)) {
        return false
    }

    const isThisGate = gateKey.startsWith('this.')
    const scopeNode = isThisGate ? enclosingClassNode : enclosingScopeNode
    if (!scopeNode) return false

    const siblings = collectSiblingFunctionsInScope(scopeNode, isThisGate, currentFn)
    let hasPairedCancelHandler = false
    for (const sib of siblings) {
        if (!sib.body) continue
        const sibLocals = collectSameFunctionLocalVars(sib)
        const resetsGate = exprContainsResetOfGate(sib.body, gateKey, outerMutableVars, sibLocals)
        const invokesReject = nodeInvokesAnyTarget(sib.body, storedRejectKeys)
        const attachesCatch = nodeCallsCatchOnGate(sib.body, gateKey, outerMutableVars, sibLocals)
        if (invokesReject && !resetsGate) {
            return false
        }
        if (resetsGate && (invokesReject || attachesCatch)) {
            hasPairedCancelHandler = true
        }
    }

    return hasPairedCancelHandler
}

function getEnclosingIifeAssignedGate(
    fn: ts.FunctionLikeDeclaration,
    outerMutableVars: ReadonlySet<string>,
    parentLocals: ReadonlySet<string>,
): GateTarget | null {
    // Check pattern: this.startPromise = (async () => { ... })()
    let cur: ts.Node | undefined = fn.parent
    while (cur && ts.isParenthesizedExpression(cur)) cur = cur.parent
    if (!cur || !ts.isCallExpression(cur)) return null
    let callParent: ts.Node | undefined = cur.parent
    while (callParent && ts.isParenthesizedExpression(callParent)) callParent = callParent.parent
    if (callParent && ts.isBinaryExpression(callParent) && GATE_ASSIGN_OPS.has(callParent.operatorToken.kind)) {
        return matchGateTarget(callParent.left, outerMutableVars, parentLocals)
    }
    return null
}

interface BoolLockUsage {
    target: GateTarget
    hasTrueSet: boolean
    hasNormalFalseReset: boolean
    hasNonBoolTruthySet: boolean
}

function analyzeFunctionGatePoisoning(
    fn: ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration,
    ownerName: string,
    file: string,
    sf: ts.SourceFile,
    outerMutableVars: ReadonlySet<string>,
    parentLocals: ReadonlySet<string>,
    findings: LifecycleLeakFinding[],
    checkBoolLocks: boolean,
    enclosingClassNode: ts.ClassLikeDeclaration | null,
    enclosingScopeNode: ts.Block | ts.SourceFile,
): void {
    if (!fn.body) return
    const fnLocals = collectSameFunctionLocalVars(fn)
    const isAsync = hasAsyncModifier(fn)

    // Collect candidate gates & boolean locks touched in this function (without crossing into nested functions)
    const setGates = new Map<string, { target: GateTarget, line: number }>()
    const resetGates = new Set<string>()
    const boolLocks = new Map<string, BoolLockUsage>()

    const iifeGate = isAsync ? getEnclosingIifeAssignedGate(fn, outerMutableVars, parentLocals) : null
    if (iifeGate) {
        setGates.set(iifeGate.key, { target: iifeGate, line: lineOf(sf, fn) })
    }

    const collectGates = (node: ts.Node, inCatch: boolean, inFinally: boolean): void => {
        if (node !== fn && (isFunctionLikeNode(node) || ts.isClassLike(node))) return

        if (ts.isTryStatement(node)) {
            collectGates(node.tryBlock, inCatch, inFinally)
            if (node.catchClause) collectGates(node.catchClause.block, true, inFinally)
            if (node.finallyBlock) collectGates(node.finallyBlock, inCatch, true)
            return
        }

        if (ts.isBinaryExpression(node) && GATE_ASSIGN_OPS.has(node.operatorToken.kind)) {
            const target = matchGateTarget(node.left, outerMutableVars, fnLocals)
            if (target) {
                if (isFalsyResetValue(node.right)) {
                    resetGates.add(target.key)
                }
                else if (isTruthyGateValue(node.right)) {
                    if (!setGates.has(target.key)) {
                        setGates.set(target.key, { target, line: lineOf(sf, node) })
                    }
                }
            }

            const boolTarget = matchBoolLockTarget(node.left, outerMutableVars, fnLocals)
            if (boolTarget) {
                let usage = boolLocks.get(boolTarget.key)
                if (!usage) {
                    usage = {
                        target: boolTarget,
                        hasTrueSet: false,
                        hasNormalFalseReset: false,
                        hasNonBoolTruthySet: false,
                    }
                    boolLocks.set(boolTarget.key, usage)
                }
                if (node.operatorToken.kind === ts.SyntaxKind.EqualsToken && isTrueLiteral(node.right)) {
                    usage.hasTrueSet = true
                }
                else if (node.operatorToken.kind === ts.SyntaxKind.EqualsToken && isFalseLiteral(node.right)) {
                    if (!inCatch && !inFinally) {
                        usage.hasNormalFalseReset = true
                    }
                }
                else if (isTruthyGateValue(node.right)) {
                    usage.hasNonBoolTruthySet = true
                }
            }
        }
        ts.forEachChild(node, child => collectGates(child, inCatch, inFinally))
    }
    collectGates(fn.body, false, false)

    const reportedGates = new Set<string>()
    const boolLockOwnedKeys = new Set<string>()

    // Pattern 1a: async/await boolean re-entrancy lock poisoning (`poisoned-bool-lock`)
    if (isAsync && ts.isBlock(fn.body)) {
        for (const [lockKey, usage] of boolLocks) {
            if (!usage.hasTrueSet || usage.hasNonBoolTruthySet) continue
            // This variable is used strictly as an async boolean lock (not a Promise gate)
            boolLockOwnedKeys.add(lockKey)
            // Critical FP prevention: if `x = false` ONLY appears inside `catch` or `finally`
            // (never on the normal completion path), do NOT flag it (e.g. catch-only rollback on RPC error).
            if (!usage.hasNormalFalseReset) continue
            if (!checkBoolLocks) continue

            const initial: GateFlowState = {
                active: false,
                exposedAwait: false,
                poisonedLine: null,
            }
            const result = analyzeAsyncGateFlow(
                fn.body.statements,
                lockKey,
                outerMutableVars,
                fnLocals,
                sf,
                initial,
                false,
                BOOL_LOCK_MATCHER,
            )
            if (result.poisonedLine !== null && !isSuppressedByArchrayOk(sf, result.poisonedLine)) {
                reportedGates.add(lockKey)
                const ref = lockKey.startsWith('this.') ? lockKey : usage.target.resource
                findings.push({
                    kind: 'poisoned-bool-lock',
                    severity: 'error',
                    file,
                    line: result.poisonedLine,
                    owner: ownerName,
                    resource: usage.target.resource,
                    detail: `Boolean lock \`${ref}\` in \`${ownerName}\` is set to \`true\` before \`await\` and reset to \`false\` only on the normal path; if \`await\` throws, the lock stays permanently \`true\`.`,
                    fix: `Wrap the \`await\` section in \`try { ... } finally { ${ref} = false }\` (or reset \`${ref} = false\` in a \`catch\` block covering the \`await\`).`,
                })
            }
        }
    }

    // Pattern 1b: async/await in-flight gate poisoning (`poisoned-inflight-gate`)
    if (isAsync && ts.isBlock(fn.body)) {
        for (const [gateKey, info] of setGates) {
            if (boolLockOwnedKeys.has(gateKey) || reportedGates.has(gateKey)) continue
            if (!resetGates.has(gateKey)) continue
            const initial: GateFlowState = {
                active: iifeGate?.key === gateKey,
                exposedAwait: false,
                poisonedLine: null,
            }
            const result = analyzeAsyncGateFlow(
                fn.body.statements,
                gateKey,
                outerMutableVars,
                fnLocals,
                sf,
                initial,
                false,
                INFLIGHT_GATE_MATCHER,
            )
            if (result.poisonedLine !== null) {
                reportedGates.add(gateKey)
                const ref = gateKey.startsWith('this.') ? gateKey : info.target.resource
                findings.push({
                    kind: 'poisoned-inflight-gate',
                    severity: 'error',
                    file,
                    line: result.poisonedLine,
                    owner: ownerName,
                    resource: info.target.resource,
                    detail: `In-flight gate \`${ref}\` in \`${ownerName}\` is reset after \`await\` only in the happy path; if \`await\` throws, the gate stays permanently poisoned.`,
                    fix: `Reset \`${ref}\` inside a \`finally { ... }\` block so rejections cannot leave the gate stuck.`,
                })
            }
        }
    }

    // Pattern 2: Promise chain (.then resetting gate without .finally/.catch/onRejected)
    // Check both `this.p = work().then(...)` and `const p = work(); this.p = p; p.then(...)`
    const checkPromiseChains = (node: ts.Node): void => {
        if (node !== fn && (isFunctionLikeNode(node) || ts.isClassLike(node))) return

        // Direct assignment: gate = work().then(...) or gate ??= work().then(...)
        if (ts.isBinaryExpression(node) && GATE_ASSIGN_OPS.has(node.operatorToken.kind)) {
            const target = matchGateTarget(node.left, outerMutableVars, fnLocals)
            if (target && !reportedGates.has(target.key) && isTruthyGateValue(node.right)) {
                const chain = inspectPromiseChainForGate(node.right, target.key, outerMutableVars, fnLocals, sf)
                if (chain.resetsInThenOnly
                    && chain.resetLine !== null
                    && !isPreClearedDeferredPromiseChain(chain, target.key, fn, enclosingClassNode, enclosingScopeNode, outerMutableVars, fnLocals)) {
                    reportedGates.add(target.key)
                    const ref = target.key.startsWith('this.') ? target.key : target.resource
                    findings.push({
                        kind: 'poisoned-inflight-gate',
                        severity: 'error',
                        file,
                        line: chain.resetLine,
                        owner: ownerName,
                        resource: target.resource,
                        detail: `In-flight Promise gate \`${ref}\` in \`${ownerName}\` is reset in \`.then()\` only; if the Promise rejects, the gate stays permanently poisoned.`,
                        fix: `Move the reset of \`${ref}\` into \`.finally(() => { ... })\` (or also reset in \`.catch()\` / \`onRejected\`).`,
                    })
                }
            }
        }

        // Detached statement chain: p.then(() => { gate = null }) or gate.then(() => { gate = null })
        if (ts.isExpressionStatement(node)) {
            const expr = unwrapExpr(node.expression)
            if (ts.isCallExpression(expr)) {
                for (const [gateKey, info] of setGates) {
                    if (reportedGates.has(gateKey)) continue
                    const chain = inspectPromiseChainForGate(expr, gateKey, outerMutableVars, fnLocals, sf)
                    if (chain.resetsInThenOnly
                        && chain.resetLine !== null
                        && !isPreClearedDeferredPromiseChain(chain, gateKey, fn, enclosingClassNode, enclosingScopeNode, outerMutableVars, fnLocals)) {
                        reportedGates.add(gateKey)
                        const ref = gateKey.startsWith('this.') ? gateKey : info.target.resource
                        findings.push({
                            kind: 'poisoned-inflight-gate',
                            severity: 'error',
                            file,
                            line: chain.resetLine,
                            owner: ownerName,
                            resource: info.target.resource,
                            detail: `In-flight Promise gate \`${ref}\` in \`${ownerName}\` is reset in \`.then()\` only; if the Promise rejects, the gate stays permanently poisoned.`,
                            fix: `Move the reset of \`${ref}\` into \`.finally(() => { ... })\` (or also reset in \`.catch()\` / \`onRejected\`).`,
                        })
                    }
                }
            }
        }

        ts.forEachChild(node, checkPromiseChains)
    }

    checkPromiseChains(fn.body)
}

// ─── Detector 3: Unisolated Observer / Listener Fanout ───────────────────────

function extractFanoutCollectionName(
    expr: ts.Expression,
    aliases?: ReadonlyMap<string, string>,
): string | null {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) {
        return aliases?.get(u.text) ?? u.text
    }
    if (ts.isPropertyAccessExpression(u)) {
        return u.name.text
    }
    if (ts.isElementAccessExpression(u)) {
        return extractFanoutCollectionName(u.expression, aliases)
    }
    // [...collectionExpr]
    if (ts.isArrayLiteralExpression(u) && u.elements.length === 1 && ts.isSpreadElement(u.elements[0]!)) {
        return extractFanoutCollectionName(u.elements[0]!.expression, aliases)
    }
    // collectionExpr.get(...) ?? []  or  collectionExpr || []
    if (ts.isBinaryExpression(u)
        && (u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || u.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
        return extractFanoutCollectionName(u.left, aliases)
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee)) {
            const m = callee.name.text
            const base = unwrapExpr(callee.expression)
            // Array.from(x), Object.values(x), Object.entries(x)
            if (ts.isIdentifier(base)
                && ((base.text === 'Array' && m === 'from')
                    || (base.text === 'Object' && (m === 'values' || m === 'entries')))
                && u.arguments[0]) {
                return extractFanoutCollectionName(u.arguments[0], aliases)
            }
            // x.values() / x.keys() / x.entries() / x.slice() / x.concat() / x.get(...) / x.filter(...)
            if (m === 'values' || m === 'keys' || m === 'entries' || m === 'slice' || m === 'concat' || m === 'get' || m === 'filter') {
                return extractFanoutCollectionName(callee.expression, aliases)
            }
        }
    }
    return null
}

function classifyFanoutCollection(collectionName: string | null): 'callback-collection' | 'non-callback-collection' | null {
    if (!collectionName) return null
    if (FANOUT_COLLECTION_RE.test(collectionName)) return 'callback-collection'
    if (FANOUT_NON_CALLBACK_COLLECTION_RE.test(collectionName)) return 'non-callback-collection'
    return null
}

function findUnisolatedFanoutCall(
    body: ts.Node,
    loopVars: ReadonlySet<string>,
    allowCallbackProp: boolean,
): { callNode: ts.CallExpression, calleeText: string } | null {
    let found: { callNode: ts.CallExpression, calleeText: string } | null = null
    const callbackAliases = new Set<string>()

    const visit = (node: ts.Node, insideTryCatch: boolean): void => {
        if (found) return
        if (node !== body && (isFunctionLikeNode(node) || ts.isClassLike(node))) return

        if (ts.isTryStatement(node)) {
            if (node.catchClause) {
                visit(node.tryBlock, true)
                visit(node.catchClause, insideTryCatch)
                if (node.finallyBlock) visit(node.finallyBlock, insideTryCatch)
            }
            else {
                // try/finally without catch does NOT isolate throwing listeners
                visit(node.tryBlock, insideTryCatch)
                if (node.finallyBlock) visit(node.finallyBlock, insideTryCatch)
            }
            return
        }

        if (allowCallbackProp && ts.isVariableDeclaration(node) && node.initializer) {
            const init = unwrapExpr(node.initializer)
            if (ts.isIdentifier(node.name)) {
                if (ts.isIdentifier(init) && loopVars.has(init.text)) {
                    callbackAliases.add(node.name.text)
                }
                else if (ts.isPropertyAccessExpression(init)
                    && FANOUT_CALLBACK_PROPS.has(init.name.text)
                    && ts.isIdentifier(unwrapExpr(init.expression))
                    && loopVars.has((unwrapExpr(init.expression) as ts.Identifier).text)) {
                    callbackAliases.add(node.name.text)
                }
            }
            else if (ts.isObjectBindingPattern(node.name) && ts.isIdentifier(init) && loopVars.has(init.text)) {
                for (const el of node.name.elements) {
                    const propName = el.propertyName
                        ? getPropertyNameText(el.propertyName)
                        : (ts.isIdentifier(el.name) ? el.name.text : null)
                    if (propName && FANOUT_CALLBACK_PROPS.has(propName) && ts.isIdentifier(el.name)) {
                        callbackAliases.add(el.name.text)
                    }
                }
            }
        }

        if (!insideTryCatch && ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)
            if (ts.isIdentifier(callee) && (loopVars.has(callee.text) || callbackAliases.has(callee.text))) {
                found = { callNode: node, calleeText: `${callee.text}(...)` }
                return
            }
            if (allowCallbackProp && ts.isPropertyAccessExpression(callee) && FANOUT_CALLBACK_PROPS.has(callee.name.text)) {
                const obj = unwrapExpr(callee.expression)
                if (ts.isIdentifier(obj) && loopVars.has(obj.text)) {
                    found = { callNode: node, calleeText: `${obj.text}.${callee.name.text}(...)` }
                    return
                }
            }
        }

        ts.forEachChild(node, child => visit(child, insideTryCatch))
    }

    visit(body, false)
    return found
}

function collectFanoutAliasesFromStatements(
    stmts: readonly ts.Statement[],
    baseAliases: ReadonlyMap<string, string>,
): Map<string, string> {
    const next = new Map(baseAliases)
    for (const stmt of stmts) {
        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name)) continue
            if (decl.initializer) {
                const resolved = extractFanoutCollectionName(decl.initializer, next)
                if (classifyFanoutCollection(resolved) !== null) {
                    next.set(decl.name.text, resolved!)
                    continue
                }
            }
            // Shadow any outer alias if redeclared as something unrelated
            next.delete(decl.name.text)
        }
    }
    return next
}

function analyzeFanoutIsolation(
    sf: ts.SourceFile,
    file: string,
    findings: LifecycleLeakFinding[],
): void {
    const checkLoop = (
        loopNode: ts.Node,
        collectionExpr: ts.Expression,
        loopVars: ReadonlySet<string>,
        body: ts.Node,
        ownerName: string,
        aliases: ReadonlyMap<string, string>,
    ): void => {
        if (loopVars.size === 0) return
        const collectionName = extractFanoutCollectionName(collectionExpr, aliases)
        const classification = classifyFanoutCollection(collectionName)
        if (!classification || !collectionName) return

        const allowCallbackProp = classification === 'callback-collection'
        const hit = findUnisolatedFanoutCall(body, loopVars, allowCallbackProp)
        if (!hit) return

        const loopLine = lineOf(sf, loopNode)
        const callLine = lineOf(sf, hit.callNode)
        if (isSuppressedByArchrayOk(sf, loopLine, callLine)) return

        findings.push({
            kind: 'unisolated-fanout',
            severity: 'error',
            file,
            line: loopLine,
            owner: ownerName,
            resource: collectionName,
            detail: `Fanout loop over \`${collectionName}\` in \`${ownerName}\` invokes \`${hit.calleeText}\` without a per-listener \`try/catch\`; a throwing subscriber will abort notification for all remaining listeners.`,
            fix: `Wrap \`${hit.calleeText}\` in \`try { ... } catch (err) { ... }\` inside the loop body so one failing subscriber cannot break delivery to others.`,
        })
    }

    const walk = (
        node: ts.Node,
        enclosingClass: string | null,
        ownerName: string,
        aliases: ReadonlyMap<string, string>,
    ): void => {
        if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
            const clsName = inferClassName(node)
            ts.forEachChild(node, child => walk(child, clsName, clsName, aliases))
            return
        }

        if (ts.isConstructorDeclaration(node)) {
            const nextOwner = enclosingClass ? `${enclosingClass}.constructor` : 'constructor'
            const nextAliases = node.body ? collectFanoutAliasesFromStatements(node.body.statements, aliases) : aliases
            ts.forEachChild(node, child => walk(child, enclosingClass, nextOwner, nextAliases))
            return
        }

        if (ts.isMethodDeclaration(node)) {
            const mName = inferFunctionName(node)
            const nextOwner = enclosingClass ? `${enclosingClass}.${mName}` : mName
            const nextAliases = node.body ? collectFanoutAliasesFromStatements(node.body.statements, aliases) : aliases
            ts.forEachChild(node, child => walk(child, enclosingClass, nextOwner, nextAliases))
            return
        }

        if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) {
            const fnName = inferFunctionName(node)
            const nextOwner = fnName !== '<anonymous>'
                ? (enclosingClass ? `${enclosingClass}.${fnName}` : fnName)
                : ownerName
            const nextAliases = node.body && ts.isBlock(node.body)
                ? collectFanoutAliasesFromStatements(node.body.statements, aliases)
                : aliases
            ts.forEachChild(node, child => walk(child, enclosingClass, nextOwner, nextAliases))
            return
        }

        if (ts.isBlock(node)) {
            const nextAliases = collectFanoutAliasesFromStatements(node.statements, aliases)
            ts.forEachChild(node, child => walk(child, enclosingClass, ownerName, nextAliases))
            return
        }

        if (ts.isForOfStatement(node) && !node.awaitModifier) {
            const loopVars = new Set<string>()
            if (ts.isVariableDeclarationList(node.initializer)) {
                for (const d of node.initializer.declarations) {
                    const ids: string[] = []
                    collectBindingIdentifiers(d.name, ids)
                    for (const id of ids) loopVars.add(id)
                }
            }
            else if (ts.isIdentifier(node.initializer)) {
                loopVars.add(node.initializer.text)
            }
            checkLoop(node, node.expression, loopVars, node.statement, ownerName, aliases)
        }
        else if (ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'forEach' && node.arguments.length >= 1) {
                const cb = unwrapExpr(node.arguments[0]!)
                if ((ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) && cb.parameters.length >= 1) {
                    const ids: string[] = []
                    collectBindingIdentifiers(cb.parameters[0]!.name, ids)
                    checkLoop(node, callee.expression, new Set(ids), cb.body, ownerName, aliases)
                }
            }
        }

        ts.forEachChild(node, child => walk(child, enclosingClass, ownerName, aliases))
    }

    const moduleAliases = collectFanoutAliasesFromStatements(sf.statements, new Map())
    walk(sf, null, '<module>', moduleAliases)
}

// ─── Detector 5: Floating Unhandled `.then(onFulfilled)` ────────────────────

const PROMISE_STATIC_REJECTING_METHODS = new Set(['resolve', 'reject', 'all', 'race', 'any', 'try'])
const FETCH_CALLEE_NAMES = new Set(['fetch'])

function isNullOrUndefinedExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (u.kind === ts.SyntaxKind.NullKeyword) return true
    if (ts.isIdentifier(u) && u.text === 'undefined') return true
    if (ts.isVoidExpression(u)) return true
    return false
}

function unwrapDiscardedPromiseExpr(expr: ts.Expression): ts.Expression {
    let cur = unwrapExpr(expr)
    while (ts.isVoidExpression(cur)) {
        cur = unwrapExpr(cur.expression)
    }
    return cur
}

function extractPromiseChainRootName(expr: ts.Expression): string {
    let cur = unwrapExpr(expr)
    while (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        if (ts.isPropertyAccessExpression(callee)
            && (callee.name.text === 'then' || callee.name.text === 'catch' || callee.name.text === 'finally')) {
            cur = unwrapExpr(callee.expression)
            continue
        }
        break
    }
    if (ts.isCallExpression(cur)) {
        if (cur.expression.kind === ts.SyntaxKind.ImportKeyword) return 'import()'
        const callee = unwrapExpr(cur.expression)
        if (ts.isIdentifier(callee)) return `${callee.text}()`
        if (ts.isPropertyAccessExpression(callee)) {
            const base = unwrapExpr(callee.expression)
            if (base.kind === ts.SyntaxKind.ThisKeyword) return `this.${callee.name.text}()`
            return `${callee.name.text}()`
        }
    }
    if (ts.isIdentifier(cur)) return cur.text
    if (ts.isPropertyAccessExpression(cur)) {
        const base = unwrapExpr(cur.expression)
        if (base.kind === ts.SyntaxKind.ThisKeyword) return `this.${cur.name.text}`
        return cur.name.text
    }
    return 'promise'
}

interface FloatingThenHit {
    thenCall: ts.CallExpression
    thenNameNode: ts.MemberName
    targetName: string
    hasFinally: boolean
}

function findFloatingThenInChain(expr: ts.Expression): FloatingThenHit | null {
    let cur = unwrapDiscardedPromiseExpr(expr)
    let hasFinally = false

    while (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        if (!ts.isPropertyAccessExpression(callee)) return null
        const method = callee.name.text
        if (method === 'finally') {
            hasFinally = true
            cur = unwrapExpr(callee.expression)
            continue
        }
        if (method === 'catch') {
            // Trailing .catch(...) handles rejections from everything preceding it
            return null
        }
        if (method === 'then') {
            const arg0 = cur.arguments[0]
            const arg1 = cur.arguments[1]
            // 2nd argument provided (and not null/undefined) -> onRejected handles rejection
            if (cur.arguments.length >= 2 && arg1 && !isNullOrUndefinedExpr(arg1)) {
                return null
            }
            // 1-arg .then(onFulfilled) (or .then(onFulfilled, undefined/null)) -> unhandled!
            if (arg0 && !isNullOrUndefinedExpr(arg0)) {
                return {
                    thenCall: cur,
                    thenNameNode: callee.name,
                    targetName: extractPromiseChainRootName(callee.expression),
                    hasFinally,
                }
            }
            return null
        }
        return null
    }

    return null
}

function analyzeFloatingThen(
    sf: ts.SourceFile,
    file: string,
    findings: LifecycleLeakFinding[],
): void {
    const reportHit = (
        containerNode: ts.Node,
        expr: ts.Expression,
        ownerName: string,
    ): void => {
        const hit = findFloatingThenInChain(expr)
        if (!hit) return

        const stmtLine = lineOf(sf, containerNode)
        const thenLine = lineOf(sf, hit.thenNameNode)
        if (isSuppressedByArchrayOk(sf, stmtLine, thenLine)) return

        const chainSuffix = hit.hasFinally ? '.then(...).finally(...)' : '.then(...)'
        findings.push({
            kind: 'floating-then',
            severity: 'error',
            file,
            line: thenLine,
            owner: ownerName,
            resource: `${hit.targetName}.then`,
            detail: `Discarded Promise chain \`${hit.targetName}${chainSuffix}\` in \`${ownerName}\` has no rejection handler; a rejection or thrown error inside \`.then()\` will trigger an unhandled rejection.`,
            fix: `Attach a trailing \`.catch((err) => { ... })\` (or pass a 2nd \`onRejected\` callback to \`.then()\`, or \`await\` / return the Promise).`,
        })
    }

    const walk = (
        node: ts.Node,
        enclosingClass: string | null,
        ownerName: string,
    ): void => {
        if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
            const clsName = inferClassName(node)
            ts.forEachChild(node, child => walk(child, clsName, clsName))
            return
        }

        if (ts.isConstructorDeclaration(node)) {
            const nextOwner = enclosingClass ? `${enclosingClass}.constructor` : 'constructor'
            ts.forEachChild(node, child => walk(child, enclosingClass, nextOwner))
            return
        }

        if (ts.isMethodDeclaration(node)) {
            const mName = inferFunctionName(node)
            const nextOwner = enclosingClass ? `${enclosingClass}.${mName}` : mName
            ts.forEachChild(node, child => walk(child, enclosingClass, nextOwner))
            return
        }

        if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) {
            const fnName = inferFunctionName(node)
            const nextOwner = fnName !== '<anonymous>'
                ? (enclosingClass ? `${enclosingClass}.${fnName}` : fnName)
                : ownerName
            if (ts.isArrowFunction(node) && !ts.isBlock(node.body)) {
                const bodyExpr = unwrapExpr(node.body)
                if (ts.isVoidExpression(bodyExpr)) {
                    reportHit(node.body, bodyExpr, nextOwner)
                }
            }
            ts.forEachChild(node, child => walk(child, enclosingClass, nextOwner))
            return
        }

        if (ts.isExpressionStatement(node)) {
            reportHit(node, node.expression, ownerName)
        }

        ts.forEachChild(node, child => walk(child, enclosingClass, ownerName))
    }

    walk(sf, null, '<module>')
}

// ─── Detector 6: Poisoned Promise Map Cache ──────────────────────────────────

interface TrackedPromiseMapInfo {
    name: string
    scope: 'module' | 'class'
    className: string | null
    isStatic: boolean
    hasDirectPromiseType: boolean
    promisePropTypeNames: Set<string>
}

interface PromiseMapFileContext {
    sf: ts.SourceFile
    file: string
    moduleMaps: Map<string, TrackedPromiseMapInfo>
    fileAsyncFns: Map<string, ts.FunctionLikeDeclaration>
    fileAllFns: Map<string, ts.FunctionLikeDeclaration>
}

interface PromiseMapScopeContext {
    fileCtx: PromiseMapFileContext
    className: string | null
    classMaps: ReadonlyMap<string, TrackedPromiseMapInfo>
    classAsyncMethods: ReadonlyMap<string, ts.FunctionLikeDeclaration>
    classAllMethods: ReadonlyMap<string, ts.FunctionLikeDeclaration>
    localAsyncFns: ReadonlyMap<string, ts.FunctionLikeDeclaration>
    localAllFns: ReadonlyMap<string, ts.FunctionLikeDeclaration>
    localShadowed: ReadonlySet<string>
}

function typeNodeContainsPromise(typeNode: ts.TypeNode | undefined): boolean {
    if (!typeNode) return false
    if (ts.isParenthesizedTypeNode(typeNode)) return typeNodeContainsPromise(typeNode.type)
    if (ts.isTypeReferenceNode(typeNode)) {
        if (ts.isIdentifier(typeNode.typeName) && typeNode.typeName.text === 'Promise') return true
    }
    if (ts.isUnionTypeNode(typeNode)) {
        return typeNode.types.some(t => typeNodeContainsPromise(t))
    }
    return false
}

function inspectMapValueType(typeNode: ts.TypeNode | undefined): { hasDirectPromiseType: boolean, promisePropTypeNames: Set<string> } {
    const promisePropTypeNames = new Set<string>()
    if (!typeNode) return { hasDirectPromiseType: false, promisePropTypeNames }
    if (typeNodeContainsPromise(typeNode)) {
        return { hasDirectPromiseType: true, promisePropTypeNames }
    }
    let cur: ts.TypeNode = typeNode
    while (ts.isParenthesizedTypeNode(cur)) cur = cur.type
    if (ts.isTypeLiteralNode(cur)) {
        for (const member of cur.members) {
            if (ts.isPropertySignature(member) && member.type && typeNodeContainsPromise(member.type)) {
                const propName = getPropertyNameText(member.name)
                if (propName) promisePropTypeNames.add(propName)
            }
        }
    }
    return { hasDirectPromiseType: false, promisePropTypeNames }
}

function extractMapValueTypeFromDecl(
    typeAnnotation: ts.TypeNode | undefined,
    initializer: ts.Expression | undefined,
): { hasDirectPromiseType: boolean, promisePropTypeNames: Set<string> } {
    if (initializer) {
        const u = unwrapExpr(initializer)
        if (ts.isNewExpression(u) && u.typeArguments && u.typeArguments.length >= 2) {
            const res = inspectMapValueType(u.typeArguments[1])
            if (res.hasDirectPromiseType || res.promisePropTypeNames.size > 0) return res
        }
    }
    if (typeAnnotation) {
        let cur: ts.TypeNode = typeAnnotation
        while (ts.isParenthesizedTypeNode(cur)) cur = cur.type
        if (ts.isTypeReferenceNode(cur)
            && ts.isIdentifier(cur.typeName)
            && (cur.typeName.text === 'Map' || cur.typeName.text === 'ReadonlyMap')
            && cur.typeArguments
            && cur.typeArguments.length >= 2) {
            return inspectMapValueType(cur.typeArguments[1])
        }
    }
    return { hasDirectPromiseType: false, promisePropTypeNames: new Set() }
}

function isMapTargetExpr(
    expr: ts.Expression,
    mapInfo: TrackedPromiseMapInfo,
    localShadowed: ReadonlySet<string>,
): boolean {
    const u = unwrapExpr(expr)
    if (mapInfo.scope === 'module') {
        return ts.isIdentifier(u) && u.text === mapInfo.name && !localShadowed.has(u.text)
    }
    if (ts.isPropertyAccessExpression(u) && u.name.text === mapInfo.name) {
        const base = unwrapExpr(u.expression)
        if (base.kind === ts.SyntaxKind.ThisKeyword) return true
        if (mapInfo.isStatic && mapInfo.className && ts.isIdentifier(base) && base.text === mapInfo.className) {
            return true
        }
    }
    return false
}

function matchTrackedMapCall(
    expr: ts.Expression,
    scope: PromiseMapScopeContext,
): TrackedPromiseMapInfo | null {
    const u = unwrapExpr(expr)
    if (ts.isPropertyAccessExpression(u)) {
        const base = unwrapExpr(u.expression)
        if (base.kind === ts.SyntaxKind.ThisKeyword) {
            const clsMap = scope.classMaps.get(u.name.text)
            if (clsMap) return clsMap
        }
        if (scope.className && ts.isIdentifier(base) && base.text === scope.className) {
            const clsMap = scope.classMaps.get(u.name.text)
            if (clsMap && clsMap.isStatic) return clsMap
        }
        return null
    }
    if (ts.isIdentifier(u) && !scope.localShadowed.has(u.text)) {
        return scope.fileCtx.moduleMaps.get(u.text) ?? null
    }
    return null
}

function nodeDeletesFromMap(
    root: ts.Node,
    mapInfo: TrackedPromiseMapInfo,
    scope: PromiseMapScopeContext,
    depth = 0,
): boolean {
    if (depth === 0 && ts.isExpression(root)) {
        const uRoot = unwrapExpr(root)
        if (ts.isIdentifier(uRoot)) {
            const helper = scope.localAllFns.get(uRoot.text) ?? scope.fileCtx.fileAllFns.get(uRoot.text)
            if (helper?.body) {
                return nodeDeletesFromMap(helper.body, mapInfo, scope, depth + 1)
            }
        }
        else if (ts.isPropertyAccessExpression(uRoot) && unwrapExpr(uRoot.expression).kind === ts.SyntaxKind.ThisKeyword) {
            const helper = scope.classAllMethods.get(uRoot.name.text)
            if (helper?.body) {
                return nodeDeletesFromMap(helper.body, mapInfo, scope, depth + 1)
            }
        }
    }
    let found = false
    const visit = (node: ts.Node): void => {
        if (found) return
        if (node !== root && ts.isClassLike(node)) return
        if (ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)
            if (ts.isPropertyAccessExpression(callee)
                && (callee.name.text === 'delete' || callee.name.text === 'clear')) {
                if (isMapTargetExpr(callee.expression, mapInfo, scope.localShadowed)) {
                    found = true
                    return
                }
            }
            if (depth < 1) {
                if (ts.isIdentifier(callee)) {
                    const helper = scope.localAllFns.get(callee.text) ?? scope.fileCtx.fileAllFns.get(callee.text)
                    if (helper?.body && nodeDeletesFromMap(helper.body, mapInfo, scope, depth + 1)) {
                        found = true
                        return
                    }
                }
                else if (ts.isPropertyAccessExpression(callee) && unwrapExpr(callee.expression).kind === ts.SyntaxKind.ThisKeyword) {
                    const helper = scope.classAllMethods.get(callee.name.text)
                    if (helper?.body && nodeDeletesFromMap(helper.body, mapInfo, scope, depth + 1)) {
                        found = true
                        return
                    }
                }
            }
        }
        ts.forEachChild(node, visit)
    }
    visit(root)
    return found
}

function blockContainsThrow(node: ts.Node): boolean {
    let hasThrow = false
    const visit = (n: ts.Node): void => {
        if (hasThrow) return
        if (n !== node && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
        if (ts.isThrowStatement(n)) {
            hasThrow = true
            return
        }
        ts.forEachChild(n, visit)
    }
    visit(node)
    return hasThrow
}

function callbackRethrowsOrRejects(cbExpr: ts.Expression): boolean {
    const u = unwrapExpr(cbExpr)
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
        if (ts.isBlock(u.body)) {
            return blockContainsThrow(u.body)
        }
        const bodyExpr = unwrapExpr(u.body)
        if (ts.isCallExpression(bodyExpr)) {
            const callee = unwrapExpr(bodyExpr.expression)
            if (ts.isPropertyAccessExpression(callee)
                && callee.name.text === 'reject'
                && ts.isIdentifier(unwrapExpr(callee.expression))
                && (unwrapExpr(callee.expression) as ts.Identifier).text === 'Promise') {
                return true
            }
        }
        return false
    }
    // Identifier callback (e.g. `.catch(handleError)`) — assume it handles rejection
    return false
}

function asyncBodyEvictsOrNeverRejects(
    fn: ts.FunctionLikeDeclaration,
    mapInfo: TrackedPromiseMapInfo,
    scope: PromiseMapScopeContext,
): boolean {
    if (!fn.body) return false
    if (!ts.isBlock(fn.body)) return false

    // Check if the body has a try/catch or try/finally that deletes from mapInfo
    let evictsInErrorOrFinally = false
    const scanTry = (node: ts.Node): void => {
        if (evictsInErrorOrFinally) return
        if (node !== fn.body && (isFunctionLikeNode(node) || ts.isClassLike(node))) return
        if (ts.isTryStatement(node)) {
            if (node.catchClause && nodeDeletesFromMap(node.catchClause.block, mapInfo, scope)) {
                evictsInErrorOrFinally = true
                return
            }
            if (node.finallyBlock && nodeDeletesFromMap(node.finallyBlock, mapInfo, scope)) {
                evictsInErrorOrFinally = true
                return
            }
        }
        ts.forEachChild(node, scanTry)
    }
    scanTry(fn.body)
    if (evictsInErrorOrFinally) return true

    // Check if the entire function body is a single try { ... } catch { ... } where catch never throws
    const stmts = fn.body.statements
    if (stmts.length === 1 && ts.isTryStatement(stmts[0]!) && stmts[0]!.catchClause && !blockContainsThrow(stmts[0]!.catchClause.block)) {
        return true
    }
    return false
}

function isSimpleNonRejectingPromiseResolve(expr: ts.CallExpression): boolean {
    const callee = unwrapExpr(expr.expression)
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== 'resolve') return false
    const base = unwrapExpr(callee.expression)
    if (!ts.isIdentifier(base) || base.text !== 'Promise') return false
    if (expr.arguments.length === 0) return true
    const arg0 = unwrapExpr(expr.arguments[0]!)
    if (ts.isStringLiteral(arg0)
        || ts.isNumericLiteral(arg0)
        || ts.isNoSubstitutionTemplateLiteral(arg0)
        || arg0.kind === ts.SyntaxKind.TrueKeyword
        || arg0.kind === ts.SyntaxKind.FalseKeyword
        || arg0.kind === ts.SyntaxKind.NullKeyword
        || (ts.isIdentifier(arg0) && arg0.text === 'undefined')) {
        return true
    }
    if (ts.isArrayLiteralExpression(arg0)) return true
    if (ts.isObjectLiteralExpression(arg0)) {
        // Plain object literal without a `then` property or spread cannot be a rejecting thenable
        const maybeThenable = arg0.properties.some(p =>
            ts.isSpreadAssignment(p)
            || ((ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || ts.isMethodDeclaration(p))
                && getPropertyNameText(p.name) === 'then'),
        )
        return !maybeThenable
    }
    return false
}

function isNonRejectingPromiseExpr(
    expr: ts.Expression,
    scope: PromiseMapScopeContext,
    depth = 0,
): boolean {
    const u = unwrapExpr(expr)
    if (isNewExpressionOf(u, 'Promise') && ts.isNewExpression(u) && u.arguments?.[0]) {
        const exec = unwrapExpr(u.arguments[0])
        if ((ts.isArrowFunction(exec) || ts.isFunctionExpression(exec))
            && exec.parameters.length <= 1
            && !blockContainsThrow(exec.body)) {
            return true
        }
    }
    if (ts.isCallExpression(u)) {
        if (isSimpleNonRejectingPromiseResolve(u)) return true
        const callee = unwrapExpr(u.expression)
        // Promise.all([p1, p2, ...]) where every element is non-rejecting
        if (ts.isPropertyAccessExpression(callee)
            && callee.name.text === 'all'
            && ts.isIdentifier(unwrapExpr(callee.expression))
            && (unwrapExpr(callee.expression) as ts.Identifier).text === 'Promise'
            && u.arguments[0]) {
            const arr = unwrapExpr(u.arguments[0])
            if (ts.isArrayLiteralExpression(arr) && arr.elements.length > 0) {
                return arr.elements.every(el => !ts.isSpreadElement(el) && isNonRejectingPromiseExpr(el, scope, depth))
            }
        }
        // 1-hop local/file helper returning a non-rejecting Promise (e.g. `const help = () => new Promise(resolve => ...)`)
        if (depth < 1 && ts.isIdentifier(callee)) {
            const helper = scope.localAllFns.get(callee.text) ?? scope.fileCtx.fileAllFns.get(callee.text)
            if (helper && !hasAsyncModifier(helper) && helper.body) {
                if (!ts.isBlock(helper.body)) {
                    return isNonRejectingPromiseExpr(helper.body, scope, depth + 1)
                }
                if (helper.body.statements.length === 1 && ts.isReturnStatement(helper.body.statements[0]!) && helper.body.statements[0]!.expression) {
                    return isNonRejectingPromiseExpr(helper.body.statements[0]!.expression, scope, depth + 1)
                }
            }
        }
    }
    return false
}

function thenCallbackCanReject(cbExpr: ts.Expression, scope: PromiseMapScopeContext): boolean {
    const u = unwrapExpr(cbExpr)
    if (!(ts.isArrowFunction(u) || ts.isFunctionExpression(u))) return true
    if (hasAsyncModifier(u)) return true
    if (ts.isBlock(u.body)) return true
    if (blockContainsThrow(u.body)) return true
    if (isClearlyPromiseExpr(u.body, scope, false)) return true
    return false
}

function isClearlyPromiseExpr(
    expr: ts.Expression,
    scope: PromiseMapScopeContext,
    mapHintIsPromise: boolean,
): boolean {
    const u = unwrapExpr(expr)
    if (isNewExpressionOf(u, 'Promise')) return true

    if (ts.isCallExpression(u)) {
        // Dynamic import(...)
        if (u.expression.kind === ts.SyntaxKind.ImportKeyword) return true

        // fetch(...)
        if (isSimpleCallee(u.expression, FETCH_CALLEE_NAMES) !== null) return true

        const callee = unwrapExpr(u.expression)

        // Async IIFE: (async () => ...)() or (async function() {})()
        if ((ts.isArrowFunction(callee) || ts.isFunctionExpression(callee)) && hasAsyncModifier(callee)) {
            return true
        }

        // Promise.resolve / Promise.all / Promise.race / Promise.any / Promise.reject / Promise.try
        if (ts.isPropertyAccessExpression(callee)) {
            const base = unwrapExpr(callee.expression)
            const method = callee.name.text
            if (ts.isIdentifier(base) && base.text === 'Promise') {
                if (method === 'allSettled') return false
                if (PROMISE_STATIC_REJECTING_METHODS.has(method)) {
                    return !isSimpleNonRejectingPromiseResolve(u)
                }
            }

            // Chained .then / .catch / .finally
            if (method === 'then' || method === 'catch' || method === 'finally') {
                return true
            }

            // Same-class async method: this.asyncMethod(...) or ClassName.asyncMethod(...)
            if (base.kind === ts.SyntaxKind.ThisKeyword && scope.classAsyncMethods.has(method)) {
                return true
            }
            if (scope.className && ts.isIdentifier(base) && base.text === scope.className && scope.classAsyncMethods.has(method)) {
                return true
            }

            // Map value type explicitly says Promise<...>, and this is a non-.get() call
            if (mapHintIsPromise && method !== 'get') {
                return true
            }
        }

        // Same-file or local async function call
        if (ts.isIdentifier(callee)) {
            if (scope.localAsyncFns.has(callee.text) || scope.fileCtx.fileAsyncFns.has(callee.text)) {
                return true
            }
            if (mapHintIsPromise) {
                return true
            }
        }
    }

    return false
}

function isPromiseChainProtectedForMap(
    promiseExpr: ts.Expression,
    mapInfo: TrackedPromiseMapInfo,
    scope: PromiseMapScopeContext,
): boolean {
    const calls: Array<{ method: string, node: ts.CallExpression }> = []
    let cur = unwrapExpr(promiseExpr)
    while (ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        if (!ts.isPropertyAccessExpression(callee)) break
        const m = callee.name.text
        if (m === 'then' || m === 'catch' || m === 'finally') {
            calls.push({ method: m, node: cur })
            cur = unwrapExpr(callee.expression)
        }
        else {
            break
        }
    }

    // Check if the root expression itself is a safe async IIFE, same-file async helper that evicts / never rejects,
    // or a statically non-rejecting Promise (e.g. `new Promise(resolve => ...)` / `Promise.all([nonRejecting...])`).
    let rootSafe = isNonRejectingPromiseExpr(cur, scope)
    if (!rootSafe && ts.isCallExpression(cur)) {
        const callee = unwrapExpr(cur.expression)
        if ((ts.isArrowFunction(callee) || ts.isFunctionExpression(callee)) && hasAsyncModifier(callee)) {
            rootSafe = asyncBodyEvictsOrNeverRejects(callee, mapInfo, scope)
        }
        else if (ts.isIdentifier(callee)) {
            const targetFn = scope.localAsyncFns.get(callee.text) ?? scope.fileCtx.fileAsyncFns.get(callee.text)
            if (targetFn) rootSafe = asyncBodyEvictsOrNeverRejects(targetFn, mapInfo, scope)
        }
        else if (ts.isPropertyAccessExpression(callee)) {
            const base = unwrapExpr(callee.expression)
            if (base.kind === ts.SyntaxKind.ThisKeyword || (scope.className && ts.isIdentifier(base) && base.text === scope.className)) {
                const targetFn = scope.classAsyncMethods.get(callee.name.text)
                if (targetFn) rootSafe = asyncBodyEvictsOrNeverRejects(targetFn, mapInfo, scope)
            }
        }
    }

    // Walk calls in execution order: earliest -> latest
    calls.reverse()
    let handled = rootSafe

    for (const c of calls) {
        if (c.method === 'finally') {
            const arg0 = c.node.arguments[0]
            if (arg0 && nodeDeletesFromMap(arg0, mapInfo, scope)) {
                return true
            }
        }
        else if (c.method === 'catch') {
            const arg0 = c.node.arguments[0]
            if (!arg0) continue
            if (nodeDeletesFromMap(arg0, mapInfo, scope)) {
                return true
            }
            if (!callbackRethrowsOrRejects(arg0)) {
                handled = true
            }
        }
        else if (c.method === 'then') {
            const arg0 = c.node.arguments[0]
            const arg1 = c.node.arguments[1]
            if (handled && arg0 && !isNullOrUndefinedExpr(arg0) && nodeDeletesFromMap(arg0, mapInfo, scope)) {
                return true
            }
            if (arg1 && !isNullOrUndefinedExpr(arg1)) {
                if (nodeDeletesFromMap(arg1, mapInfo, scope)) {
                    return true
                }
                if (!callbackRethrowsOrRejects(arg1)) {
                    handled = true
                }
            }
            else if (arg0 && !isNullOrUndefinedExpr(arg0)) {
                // A 1-arg .then(onFulfilled) can still reject if onFulfilled can throw/reject
                if (handled && thenCallbackCanReject(arg0, scope)) {
                    handled = false
                }
            }
        }
    }

    return handled
}

interface StoredPromiseCandidate {
    promiseExpr: ts.Expression
    assignLine: number
    promiseVarName: string | null
    holderVarName: string | null
    propName: string | null
}

function matchesCandidatePromiseRef(
    expr: ts.Expression,
    cand: StoredPromiseCandidate,
    mapInfo: TrackedPromiseMapInfo,
    localShadowed: ReadonlySet<string>,
): boolean {
    const u = unwrapExpr(expr)
    if (cand.promiseVarName && ts.isIdentifier(u) && u.text === cand.promiseVarName) {
        return true
    }
    if (cand.holderVarName && cand.propName && ts.isPropertyAccessExpression(u) && u.name.text === cand.propName) {
        const base = unwrapExpr(u.expression)
        if (ts.isIdentifier(base) && base.text === cand.holderVarName) {
            return true
        }
    }
    // Also match map.get(key) or map.get(key).prop
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isPropertyAccessExpression(callee)
            && callee.name.text === 'get'
            && isMapTargetExpr(callee.expression, mapInfo, localShadowed)) {
            return true
        }
    }
    if (cand.propName && ts.isPropertyAccessExpression(u) && u.name.text === cand.propName) {
        const base = unwrapExpr(u.expression)
        if (ts.isCallExpression(base)) {
            const callee = unwrapExpr(base.expression)
            if (ts.isPropertyAccessExpression(callee)
                && callee.name.text === 'get'
                && isMapTargetExpr(callee.expression, mapInfo, localShadowed)) {
                return true
            }
        }
    }
    return false
}

function hasDetachedRejectionEviction(
    fnBody: ts.Node,
    cand: StoredPromiseCandidate,
    mapInfo: TrackedPromiseMapInfo,
    scope: PromiseMapScopeContext,
): boolean {
    let safe = false

    const visit = (node: ts.Node): void => {
        if (safe) return
        if (node !== fnBody && (isFunctionLikeNode(node) || ts.isClassLike(node))) return

        // 1. Detached p.catch(...) / p.finally(...) / p.then(_, err)
        if (ts.isCallExpression(node)) {
            const callee = unwrapExpr(node.expression)
            if (ts.isPropertyAccessExpression(callee)) {
                const m = callee.name.text
                if (m === 'catch' || m === 'finally' || m === 'then') {
                    // Find base of this chain
                    let base: ts.Expression = callee.expression
                    const chainCalls: Array<{ method: string, node: ts.CallExpression }> = [{ method: m, node }]
                    while (ts.isCallExpression(unwrapExpr(base))) {
                        const bc = unwrapExpr(base) as ts.CallExpression
                        const bCallee = unwrapExpr(bc.expression)
                        if (ts.isPropertyAccessExpression(bCallee)
                            && (bCallee.name.text === 'then' || bCallee.name.text === 'catch' || bCallee.name.text === 'finally')) {
                            chainCalls.push({ method: bCallee.name.text, node: bc })
                            base = bCallee.expression
                        }
                        else {
                            break
                        }
                    }
                    if (matchesCandidatePromiseRef(base, cand, mapInfo, scope.localShadowed)) {
                        chainCalls.reverse()
                        let rejectionSwallowed = false
                        for (const c of chainCalls) {
                            if (c.method === 'finally') {
                                const arg0 = c.node.arguments[0]
                                if (arg0 && nodeDeletesFromMap(arg0, mapInfo, scope)) {
                                    safe = true
                                    return
                                }
                            }
                            else if (c.method === 'catch') {
                                const arg0 = c.node.arguments[0]
                                if (!arg0 || isNullOrUndefinedExpr(arg0)) continue
                                if (!rejectionSwallowed) {
                                    if (nodeDeletesFromMap(arg0, mapInfo, scope)) {
                                        safe = true
                                        return
                                    }
                                    if (!callbackRethrowsOrRejects(arg0)) {
                                        rejectionSwallowed = true
                                    }
                                }
                            }
                            else if (c.method === 'then') {
                                const arg0 = c.node.arguments[0]
                                const arg1 = c.node.arguments[1]
                                if (rejectionSwallowed) {
                                    if (arg0 && !isNullOrUndefinedExpr(arg0)) {
                                        if (nodeDeletesFromMap(arg0, mapInfo, scope)) {
                                            safe = true
                                            return
                                        }
                                        if (thenCallbackCanReject(arg0, scope)) {
                                            rejectionSwallowed = false
                                        }
                                    }
                                }
                                else if (arg1 && !isNullOrUndefinedExpr(arg1)) {
                                    if (nodeDeletesFromMap(arg1, mapInfo, scope)) {
                                        safe = true
                                        return
                                    }
                                    if (!callbackRethrowsOrRejects(arg1)) {
                                        rejectionSwallowed = true
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. try { ... await p ... } catch { map.delete(...) } / finally { map.delete(...) }
        if (ts.isTryStatement(node)) {
            const catchDeletes = !!node.catchClause && nodeDeletesFromMap(node.catchClause.block, mapInfo, scope)
            const finallyDeletes = !!node.finallyBlock && nodeDeletesFromMap(node.finallyBlock, mapInfo, scope)
            if (catchDeletes || finallyDeletes) {
                let awaitsCand = false
                const findAwait = (n: ts.Node): void => {
                    if (awaitsCand) return
                    if (n !== node.tryBlock && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
                    if (ts.isAwaitExpression(n) && matchesCandidatePromiseRef(n.expression, cand, mapInfo, scope.localShadowed)) {
                        awaitsCand = true
                        return
                    }
                    ts.forEachChild(n, findAwait)
                }
                findAwait(node.tryBlock)
                if (awaitsCand) {
                    safe = true
                    return
                }
            }
        }

        ts.forEachChild(node, visit)
    }

    visit(fnBody)
    return safe
}

interface LocalAssignmentRecord {
    pos: number
    expr: ts.Expression
    line: number
}

function analyzeBodyForPoisonedPromiseMaps(
    body: ts.Node,
    ownerName: string,
    scope: PromiseMapScopeContext,
    findings: LifecycleLeakFinding[],
): void {
    const sf = scope.fileCtx.sf
    const file = scope.fileCtx.file

    // Collect local variable assignments (both decl initializers and reassignments) in source order
    const localAssignments = new Map<string, LocalAssignmentRecord[]>()
    const recordAssignment = (name: string, expr: ts.Expression, node: ts.Node): void => {
        // Ignore `x = map.get(...)` lookup initializers so we don't clobber or confuse with promise creation
        const u = unwrapExpr(expr)
        if (ts.isCallExpression(u)) {
            const callee = unwrapExpr(u.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'get' && matchTrackedMapCall(callee.expression, scope)) {
                return
            }
        }
        let list = localAssignments.get(name)
        if (!list) {
            list = []
            localAssignments.set(name, list)
        }
        list.push({ pos: node.getStart(sf), expr, line: lineOf(sf, node) })
    }

    const setCalls: Array<{ callNode: ts.CallExpression, mapInfo: TrackedPromiseMapInfo, valueExpr: ts.Expression }> = []

    const collectPass = (node: ts.Node): void => {
        if (node !== body && (isFunctionLikeNode(node) || ts.isClassLike(node))) return

        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
            recordAssignment(node.name.text, node.initializer, node)
        }
        else if (ts.isBinaryExpression(node) && GATE_ASSIGN_OPS.has(node.operatorToken.kind)) {
            const left = unwrapExpr(node.left)
            if (ts.isIdentifier(left)) {
                recordAssignment(left.text, node.right, node)
            }
        }
        else if (ts.isCallExpression(node) && node.arguments.length >= 2) {
            const callee = unwrapExpr(node.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'set') {
                const mapInfo = matchTrackedMapCall(callee.expression, scope)
                if (mapInfo) {
                    setCalls.push({ callNode: node, mapInfo, valueExpr: node.arguments[1]! })
                }
            }
        }

        ts.forEachChild(node, collectPass)
    }

    collectPass(body)
    if (setCalls.length === 0) return

    const resolveLatestLocal = (varName: string, beforePos: number): LocalAssignmentRecord | null => {
        const list = localAssignments.get(varName)
        if (!list || list.length === 0) return null
        let best: LocalAssignmentRecord | null = null
        for (const rec of list) {
            if (rec.pos <= beforePos) best = rec
            else break
        }
        return best
    }

    for (const { callNode, mapInfo, valueExpr } of setCalls) {
        const setPos = callNode.getStart(sf)
        const setLine = lineOf(sf, callNode)
        const rawVal = unwrapExpr(valueExpr)

        let resolvedVal: ts.Expression = rawVal
        let valVarName: string | null = null
        let valAssignLine = setLine

        if (ts.isIdentifier(rawVal)) {
            valVarName = rawVal.text
            const rec = resolveLatestLocal(rawVal.text, setPos)
            if (!rec) continue
            resolvedVal = unwrapExpr(rec.expr)
            valAssignLine = rec.line
        }
        else if (ts.isBinaryExpression(rawVal) && GATE_ASSIGN_OPS.has(rawVal.operatorToken.kind)) {
            const left = unwrapExpr(rawVal.left)
            if (ts.isIdentifier(left)) valVarName = left.text
            resolvedVal = unwrapExpr(rawVal.right)
        }

        const candidates: StoredPromiseCandidate[] = []

        if (ts.isObjectLiteralExpression(resolvedVal)) {
            for (const prop of resolvedVal.properties) {
                if (ts.isPropertyAssignment(prop)) {
                    const propName = getPropertyNameText(prop.name)
                    if (!propName) continue
                    const initRaw = unwrapExpr(prop.initializer)
                    let propExpr = initRaw
                    let propVarName: string | null = null
                    let propLine = lineOf(sf, prop)
                    if (ts.isIdentifier(initRaw)) {
                        propVarName = initRaw.text
                        const rec = resolveLatestLocal(initRaw.text, setPos)
                        if (rec) {
                            propExpr = unwrapExpr(rec.expr)
                            propLine = rec.line
                        }
                    }
                    const propHint = mapInfo.promisePropTypeNames.has(propName)
                    if (isClearlyPromiseExpr(propExpr, scope, propHint)) {
                        candidates.push({
                            promiseExpr: propExpr,
                            assignLine: propLine,
                            promiseVarName: propVarName,
                            holderVarName: valVarName,
                            propName,
                        })
                    }
                }
                else if (ts.isShorthandPropertyAssignment(prop)) {
                    const propName = prop.name.text
                    const rec = resolveLatestLocal(propName, setPos)
                    if (!rec) continue
                    const propExpr = unwrapExpr(rec.expr)
                    const propHint = mapInfo.promisePropTypeNames.has(propName)
                    if (isClearlyPromiseExpr(propExpr, scope, propHint)) {
                        candidates.push({
                            promiseExpr: propExpr,
                            assignLine: rec.line,
                            promiseVarName: propName,
                            holderVarName: valVarName,
                            propName,
                        })
                    }
                }
            }
        }
        else if (isClearlyPromiseExpr(resolvedVal, scope, mapInfo.hasDirectPromiseType)) {
            candidates.push({
                promiseExpr: resolvedVal,
                assignLine: valAssignLine,
                promiseVarName: valVarName,
                holderVarName: null,
                propName: null,
            })
        }

        for (const cand of candidates) {
            if (isSuppressedByArchrayOk(sf, setLine, cand.assignLine)) continue
            if (isPromiseChainProtectedForMap(cand.promiseExpr, mapInfo, scope)) continue
            if (hasDetachedRejectionEviction(body, cand, mapInfo, scope)) continue

            const mapDisplay = mapInfo.scope === 'class' ? `this.${mapInfo.name}` : mapInfo.name
            const propSuffix = cand.propName ? ` (property \`${cand.propName}\`)` : ''
            findings.push({
                kind: 'poisoned-promise-map',
                severity: 'error',
                file,
                line: setLine,
                owner: ownerName,
                resource: mapInfo.name,
                detail: `Cached Promise stored in \`${mapDisplay}.set(...)\`${propSuffix} in \`${ownerName}\` has no rejection handler or error-path eviction; a transient rejection will permanently poison the cache entry.`,
                fix: `Evict the entry on failure (e.g. \`.catch((err) => { ${mapDisplay}.delete(key); throw err })\`, \`.finally(() => ${mapDisplay}.delete(key))\`, or \`try { await p } catch { ${mapDisplay}.delete(key) }\`).`,
            })
            break
        }
    }
}

function collectLocalFunctionsInScope(
    body: ts.Node,
): { asyncFns: Map<string, ts.FunctionLikeDeclaration>, allFns: Map<string, ts.FunctionLikeDeclaration> } {
    const asyncFns = new Map<string, ts.FunctionLikeDeclaration>()
    const allFns = new Map<string, ts.FunctionLikeDeclaration>()

    const visit = (node: ts.Node): void => {
        if (node !== body && (isFunctionLikeNode(node) || ts.isClassLike(node))) return
        if (ts.isFunctionDeclaration(node) && node.name && node.body) {
            allFns.set(node.name.text, node)
            if (hasAsyncModifier(node)) asyncFns.set(node.name.text, node)
            return
        }
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
            const init = unwrapExpr(node.initializer)
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                allFns.set(node.name.text, init)
                if (hasAsyncModifier(init)) asyncFns.set(node.name.text, init)
                return
            }
        }
        ts.forEachChild(node, visit)
    }

    visit(body)
    return { asyncFns, allFns }
}

function collectClassPromiseMapContext(
    cls: ts.ClassLikeDeclaration,
    clsName: string,
): {
    classMaps: Map<string, TrackedPromiseMapInfo>
    classAsyncMethods: Map<string, ts.FunctionLikeDeclaration>
    classAllMethods: Map<string, ts.FunctionLikeDeclaration>
} {
    const classMaps = new Map<string, TrackedPromiseMapInfo>()
    const classAsyncMethods = new Map<string, ts.FunctionLikeDeclaration>()
    const classAllMethods = new Map<string, ts.FunctionLikeDeclaration>()

    for (const member of cls.members) {
        if (ts.isPropertyDeclaration(member)) {
            const propName = getPropertyNameText(member.name)
            if (!propName) continue
            const isStatic = hasStaticModifier(member)
            if (member.initializer) {
                const init = unwrapExpr(member.initializer)
                if (isNewExpressionOf(init, 'Map')) {
                    const typeInfo = extractMapValueTypeFromDecl(member.type, member.initializer)
                    classMaps.set(propName, {
                        name: propName,
                        scope: 'class',
                        className: clsName,
                        isStatic,
                        ...typeInfo,
                    })
                }
                else if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    classAllMethods.set(propName, init)
                    if (hasAsyncModifier(init)) classAsyncMethods.set(propName, init)
                }
            }
        }
        else if (ts.isMethodDeclaration(member)) {
            const mName = getPropertyNameText(member.name)
            if (!mName) continue
            classAllMethods.set(mName, member)
            if (hasAsyncModifier(member)) classAsyncMethods.set(mName, member)
        }
        else if (ts.isConstructorDeclaration(member) && member.body) {
            // Also detect `this.cache = new Map(...)` initialized in constructor
            const visitCtor = (n: ts.Node): void => {
                if (n !== member.body && (isFunctionLikeNode(n) || ts.isClassLike(n))) return
                if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                    const propName = getThisPropName(n.left)
                    if (propName && isNewExpressionOf(n.right, 'Map') && !classMaps.has(propName)) {
                        const typeInfo = extractMapValueTypeFromDecl(undefined, n.right)
                        classMaps.set(propName, {
                            name: propName,
                            scope: 'class',
                            className: clsName,
                            isStatic: false,
                            ...typeInfo,
                        })
                    }
                }
                ts.forEachChild(n, visitCtor)
            }
            visitCtor(member.body)
        }
    }

    return { classMaps, classAsyncMethods, classAllMethods }
}

function analyzePoisonedPromiseMaps(
    sf: ts.SourceFile,
    file: string,
    findings: LifecycleLeakFinding[],
): void {
    const moduleMaps = new Map<string, TrackedPromiseMapInfo>()
    const fileAsyncFns = new Map<string, ts.FunctionLikeDeclaration>()
    const fileAllFns = new Map<string, ts.FunctionLikeDeclaration>()

    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
            fileAllFns.set(stmt.name.text, stmt)
            if (hasAsyncModifier(stmt)) fileAsyncFns.set(stmt.name.text, stmt)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (isNewExpressionOf(init, 'Map')) {
                    const typeInfo = extractMapValueTypeFromDecl(decl.type, decl.initializer)
                    moduleMaps.set(decl.name.text, {
                        name: decl.name.text,
                        scope: 'module',
                        className: null,
                        isStatic: false,
                        ...typeInfo,
                    })
                }
                else if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    fileAllFns.set(decl.name.text, init)
                    if (hasAsyncModifier(init)) fileAsyncFns.set(decl.name.text, init)
                }
            }
        }
    }

    const fileCtx: PromiseMapFileContext = {
        sf,
        file,
        moduleMaps,
        fileAsyncFns,
        fileAllFns,
    }

    const emptyMaps = new Map<string, TrackedPromiseMapInfo>()
    const emptyFns = new Map<string, ts.FunctionLikeDeclaration>()

    const walk = (
        node: ts.Node,
        enclosingClass: string | null,
        ownerName: string,
        classMaps: ReadonlyMap<string, TrackedPromiseMapInfo>,
        classAsyncMethods: ReadonlyMap<string, ts.FunctionLikeDeclaration>,
        classAllMethods: ReadonlyMap<string, ts.FunctionLikeDeclaration>,
        outerAsyncFns: ReadonlyMap<string, ts.FunctionLikeDeclaration>,
        outerAllFns: ReadonlyMap<string, ts.FunctionLikeDeclaration>,
        outerShadowed: ReadonlySet<string>,
    ): void => {
        if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
            const clsName = inferClassName(node)
            const clsCtx = collectClassPromiseMapContext(node, clsName)
            ts.forEachChild(node, child =>
                walk(
                    child,
                    clsName,
                    clsName,
                    clsCtx.classMaps,
                    clsCtx.classAsyncMethods,
                    clsCtx.classAllMethods,
                    outerAsyncFns,
                    outerAllFns,
                    outerShadowed,
                ),
            )
            return
        }

        if (ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node)
            || ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) {
            let nextOwner = ownerName
            if (ts.isConstructorDeclaration(node)) {
                nextOwner = enclosingClass ? `${enclosingClass}.constructor` : 'constructor'
            }
            else if (ts.isMethodDeclaration(node)) {
                const mName = inferFunctionName(node)
                nextOwner = enclosingClass ? `${enclosingClass}.${mName}` : mName
            }
            else {
                const fnName = inferFunctionName(node)
                nextOwner = fnName !== '<anonymous>'
                    ? (enclosingClass ? `${enclosingClass}.${fnName}` : fnName)
                    : ownerName
            }

            if (node.body) {
                const fnLocals = collectSameFunctionLocalVars(node)
                const mergedShadowed = new Set<string>([...outerShadowed, ...fnLocals])
                const localFns = collectLocalFunctionsInScope(node.body)
                const mergedAsyncFns = new Map<string, ts.FunctionLikeDeclaration>([...outerAsyncFns, ...localFns.asyncFns])
                const mergedAllFns = new Map<string, ts.FunctionLikeDeclaration>([...outerAllFns, ...localFns.allFns])

                // Only analyze if there is at least one tracked module or class Map in scope
                if (moduleMaps.size > 0 || classMaps.size > 0) {
                    const scope: PromiseMapScopeContext = {
                        fileCtx,
                        className: enclosingClass,
                        classMaps,
                        classAsyncMethods,
                        classAllMethods,
                        localAsyncFns: mergedAsyncFns,
                        localAllFns: mergedAllFns,
                        localShadowed: mergedShadowed,
                    }
                    analyzeBodyForPoisonedPromiseMaps(node.body, nextOwner, scope, findings)
                }

                ts.forEachChild(node, child =>
                    walk(
                        child,
                        enclosingClass,
                        nextOwner,
                        classMaps,
                        classAsyncMethods,
                        classAllMethods,
                        mergedAsyncFns,
                        mergedAllFns,
                        mergedShadowed,
                    ),
                )
                return
            }
        }

        ts.forEachChild(node, child =>
            walk(
                child,
                enclosingClass,
                ownerName,
                classMaps,
                classAsyncMethods,
                classAllMethods,
                outerAsyncFns,
                outerAllFns,
                outerShadowed,
            ),
        )
    }

    // Also analyze top-level module statements if moduleMaps exist
    if (moduleMaps.size > 0) {
        const modScope: PromiseMapScopeContext = {
            fileCtx,
            className: null,
            classMaps: emptyMaps,
            classAsyncMethods: emptyFns,
            classAllMethods: emptyFns,
            localAsyncFns: emptyFns,
            localAllFns: emptyFns,
            localShadowed: new Set(),
        }
        analyzeBodyForPoisonedPromiseMaps(sf, '<module>', modScope, findings)
    }

    walk(sf, null, '<module>', emptyMaps, emptyFns, emptyFns, emptyFns, emptyFns, new Set())
}

// ─── File-Level Driver ───────────────────────────────────────────────────────

function collectMutableVarsFromStatements(stmts: ts.NodeArray<ts.Statement>, out: Set<string>): void {
    for (const stmt of stmts) {
        if (ts.isVariableStatement(stmt)) {
            const flags = ts.getCombinedNodeFlags(stmt.declarationList)
            if ((flags & ts.NodeFlags.Const) === 0) {
                for (const decl of stmt.declarationList.declarations) {
                    const ids: string[] = []
                    collectBindingIdentifiers(decl.name, ids)
                    for (const id of ids) out.add(id)
                }
            }
        }
    }
}

function analyzeFile(
    file: string,
    content: string,
    findings: LifecycleLeakFinding[],
    config?: LifecycleLeakConfig,
): void {
    const sf = parseSourceFile(file, content)
    const checkFanoutIsolation = config?.checkFanoutIsolation !== false
    const checkBoolLocks = config?.checkBoolLocks !== false
    const checkFloatingThen = config?.checkFloatingThen !== false
    const checkPoisonedPromiseMap = config?.checkPoisonedPromiseMap !== false

    // Collect top-level helpers in the same file for teardown helper resolution
    const topLevelHelpers = new Map<string, ts.FunctionLikeDeclaration>()
    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
            topLevelHelpers.set(stmt.name.text, stmt)
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (ts.isIdentifier(decl.name) && decl.initializer) {
                    const init = unwrapExpr(decl.initializer)
                    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                        topLevelHelpers.set(decl.name.text, init)
                    }
                }
            }
        }
    }

    // Track enclosing mutable (let/var) variables & enclosing class name as we walk
    const moduleMutableVars = new Set<string>()
    collectMutableVarsFromStatements(sf.statements, moduleMutableVars)

    const walk = (
        node: ts.Node,
        outerMutableVars: ReadonlySet<string>,
        enclosingClass: string | null,
        parentLocals: ReadonlySet<string>,
        enclosingClassNode: ts.ClassLikeDeclaration | null,
        enclosingScopeNode: ts.Block | ts.SourceFile,
    ): void => {
        if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
            const clsName = inferClassName(node)
            analyzeClassOwner(node, file, sf, topLevelHelpers, findings)
            ts.forEachChild(node, child => walk(child, outerMutableVars, clsName, parentLocals, node, enclosingScopeNode))
            return
        }

        if (ts.isMethodDeclaration(node)) {
            const mName = inferFunctionName(node)
            const ownerName = enclosingClass ? `${enclosingClass}.${mName}` : mName
            analyzeFunctionGatePoisoning(node, ownerName, file, sf, outerMutableVars, parentLocals, findings, checkBoolLocks, enclosingClassNode, enclosingScopeNode)
            const nextMutable = new Set(outerMutableVars)
            const nextLocals = collectSameFunctionLocalVars(node)
            if (node.body) collectMutableVarsFromStatements(node.body.statements, nextMutable)
            ts.forEachChild(node, child => walk(child, nextMutable, enclosingClass, nextLocals, enclosingClassNode, enclosingScopeNode))
            return
        }

        if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node)) {
            analyzeFactoryOwner(node, file, sf, topLevelHelpers, findings)
            const fnName = inferFunctionName(node)
            const ownerName = enclosingClass && fnName !== '<anonymous>'
                ? `${enclosingClass}.${fnName}`
                : (fnName === '<anonymous>' && enclosingClass ? enclosingClass : fnName)
            analyzeFunctionGatePoisoning(node, ownerName, file, sf, outerMutableVars, parentLocals, findings, checkBoolLocks, enclosingClassNode, enclosingScopeNode)

            const nextMutable = new Set(outerMutableVars)
            const nextLocals = collectSameFunctionLocalVars(node)
            if (node.body && ts.isBlock(node.body)) {
                collectMutableVarsFromStatements(node.body.statements, nextMutable)
            }
            ts.forEachChild(node, child => walk(child, nextMutable, enclosingClass, nextLocals, enclosingClassNode, enclosingScopeNode))
            return
        }

        if (ts.isBlock(node)) {
            const nextMutable = new Set(outerMutableVars)
            collectMutableVarsFromStatements(node.statements, nextMutable)
            ts.forEachChild(node, child => walk(child, nextMutable, enclosingClass, parentLocals, enclosingClassNode, node))
            return
        }

        ts.forEachChild(node, child => walk(child, outerMutableVars, enclosingClass, parentLocals, enclosingClassNode, enclosingScopeNode))
    }

    walk(sf, moduleMutableVars, null, new Set(), null, sf)

    if (checkFanoutIsolation) {
        analyzeFanoutIsolation(sf, file, findings)
    }

    if (checkFloatingThen) {
        analyzeFloatingThen(sf, file, findings)
    }

    if (checkPoisonedPromiseMap) {
        analyzePoisonedPromiseMaps(sf, file, findings)
    }
}

// ─── Public Entry Point ──────────────────────────────────────────────────────

export function analyzeLifecycleLeaks(
    fileContents: ReadonlyMap<string, string>,
    config?: LifecycleLeakConfig,
): LifecycleLeakReport {
    if (config?.enabled === false) {
        return {
            findings: [],
            uncleanedResources: 0,
            poisonedGates: 0,
            unisolatedFanouts: 0,
            poisonedBoolLocks: 0,
            floatingThens: 0,
            poisonedPromiseMaps: 0,
            byKind: {
                'uncleaned-resource': 0,
                'poisoned-inflight-gate': 0,
                'unisolated-fanout': 0,
                'poisoned-bool-lock': 0,
                'floating-then': 0,
                'poisoned-promise-map': 0,
            },
        }
    }

    const rawFindings: LifecycleLeakFinding[] = []

    for (const [file, content] of fileContents) {
        if (!content || shouldSkipFile(file, config?.ignoreFiles)) continue
        analyzeFile(file, content, rawFindings, config)
    }

    // Deduplicate & sort deterministically
    const seen = new Set<string>()
    const findings: LifecycleLeakFinding[] = []
    for (const f of rawFindings) {
        const key = `${f.kind}|${f.file}|${f.line}|${f.owner}|${f.resource}`
        if (seen.has(key)) continue
        seen.add(key)
        findings.push(f)
    }

    findings.sort((a, b) =>
        a.file.localeCompare(b.file)
        || a.line - b.line
        || a.kind.localeCompare(b.kind)
        || a.owner.localeCompare(b.owner)
        || a.resource.localeCompare(b.resource),
    )

    const byKind: Record<LifecycleLeakKind, number> = {
        'uncleaned-resource': 0,
        'poisoned-inflight-gate': 0,
        'unisolated-fanout': 0,
        'poisoned-bool-lock': 0,
        'floating-then': 0,
        'poisoned-promise-map': 0,
    }
    for (const f of findings) {
        byKind[f.kind]++
    }

    return {
        findings,
        uncleanedResources: byKind['uncleaned-resource'],
        poisonedGates: byKind['poisoned-inflight-gate'] + byKind['poisoned-bool-lock'],
        unisolatedFanouts: byKind['unisolated-fanout'],
        poisonedBoolLocks: byKind['poisoned-bool-lock'],
        floatingThens: byKind['floating-then'],
        poisonedPromiseMaps: byKind['poisoned-promise-map'],
        byKind,
    }
}
