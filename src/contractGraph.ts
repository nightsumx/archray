// Cross-process contract reachability analyzer (`contractGraph.ts`).
//
// Detects zombie/broken endpoints across process boundaries (Electron IPC, RPC bridges,
// worker message tables) where dynamic dispatch (`Object.entries(BRIDGE)`, `BRIDGE[name]`)
// hides one-sided dead endpoints from standard export/import dead-code tools like Knip.
//
// Two complementary modes:
//   1. Configured contract tables (`ContractTableSpec`): parses exported endpoint tables
//      (`methodName: [kind, channelExpr]`) and checks AST-level client reads/calls vs
//      server registrations/emissions.
//   2. Zero-config raw Electron IPC pairing (`scanRawElectronIpc`, default true): pairs
//      literal-channel `ipcMain.*` / `webContents.*` against `ipcRenderer.*`.
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'
import { getFileImports, hasExportModifier, lineOf, unwrapExpr } from './astUtils'
import type { SemanticFacts } from './semanticFacts'

export type ContractEndpointKind = 'call' | 'send' | 'push' | 'answer'

export interface ContractTableSpec {
    /** Human-readable name (e.g. 'electron-bridge'). */
    name: string
    /** Repo-relative file defining the contract map (e.g. 'shared/ipc/channels.ts'). */
    contractFile: string
    /** Exported const object name mapping methodName -> [kind, channelExpr] (e.g. 'BRIDGE'). */
    tableExport: string
    /** Repo-relative directory prefixes for the client side (e.g. ['src/', 'remote/web/']). */
    clientPrefixes: readonly string[]
    /** Repo-relative directory prefixes for the server/main side (e.g. ['electron/']). */
    serverPrefixes: readonly string[]
    /** Optional file paths excluded from caller/handler counts (e.g. preload or type declaration barrels, in addition to contractFile itself). */
    ignoreFiles?: readonly string[]
    /** Optional endpoint names intentionally exposed for external/test/preload-only consumers. */
    allowUnused?: readonly string[]
}

export interface RpcInterfaceSpec {
    /** Human-readable name (e.g. 'host-api', 'host-events'). */
    name: string
    /** Repo-relative file defining the interface/type (e.g. 'electron/host/api.ts'). */
    contractFile: string
    /** Exported interface or type alias name (e.g. 'HostApi', 'HostEvents'). */
    interfaceExport: string
    /** Kind: 'rpc' (methods called by client, implemented on server) or 'events' (emitted by server, listened on client). */
    mode: 'rpc' | 'events'
    /** Directory/file prefixes where clients call RPC methods or subscribe to events. */
    clientPrefixes: readonly string[]
    /** Directory/file prefixes where server implements RPC methods or emits events. */
    serverPrefixes: readonly string[]
    /** Optional explicit server file paths (treated identically to entries in serverPrefixes). */
    serverFiles?: readonly string[]
    /** Files to ignore when scanning callers/servers (e.g. transport glue like wire.ts, rpc.ts, types). */
    ignoreFiles?: readonly string[]
    /** Intentionally unused or externally-called endpoints (dot-path like 'acp.cli' or top-level 'start'). */
    allowUnused?: readonly string[]
}

export interface ParityGroupSpec {
    /** Human-readable group name (e.g. 'agent-adapters'). */
    name: string
    /** Sibling implementation files (repo-relative) expected to implement shared contracts consistently. */
    members: readonly { id: string, file: string }[]
    /** Optional explicit list of shared contract symbols/methods every member should use or implement. */
    requiredSymbols?: readonly string[]
    /** Minimum fraction of members (default 0.65, min 3 members) that must use a shared imported symbol before flagging the missing minority as a parity gap. */
    consensusThreshold?: number
}

export interface ParityGap {
    groupName: string
    symbol: string
    sourceModule?: string
    presentIn: string[]
    missingIn: Array<{ id: string, file: string }>
    detail: string
    fix: string
}

export interface ContractGraphConfig {
    tables?: readonly ContractTableSpec[]
    rpcInterfaces?: readonly RpcInterfaceSpec[]
    parityGroups?: readonly ParityGroupSpec[]
    /** Enable zero-config raw Electron ipcMain/ipcRenderer literal pairing check (default: true). */
    scanRawElectronIpc?: boolean
}

export type DeadContractKind =
    | 'dead-client-endpoint' // declared in contract, handled/emitted on server, NEVER called/listened on client
    | 'dead-server-endpoint' // declared in contract, called/listened on client, NEVER handled/emitted on server
    | 'orphan-contract-endpoint' // declared in contract, used on NEITHER side

export interface DeadContractEndpoint {
    kind: DeadContractKind
    contractName: string
    endpoint: string
    endpointKind: ContractEndpointKind
    channelRef: string
    contractFile: string
    line: number
    clientRefs: string[]
    serverRefs: string[]
    detail: string
    fix: string
}

export interface ContractGraphReport {
    totalEndpoints: number
    deadEndpoints: DeadContractEndpoint[]
    byContract: Array<{ name: string, total: number, dead: number }>
    parityGaps: ParityGap[]
}

export const EMPTY_CONTRACT_REPORT: ContractGraphReport = {
    totalEndpoints: 0,
    deadEndpoints: [],
    byContract: [],
    parityGaps: [],
}

interface ParsedEndpoint {
    endpoint: string
    endpointKind: ContractEndpointKind
    line: number
    channelRef: string
    channelObjName?: string
    channelPropName?: string
    channelIdentName?: string
    resolvedChannel?: string
}

interface HandlerMapCandidate {
    keys: Set<string>
    contextText: string
    alwaysHandlerMap: boolean
}

interface ServerFileFacts {
    /** Map from resolved object identifier (e.g. 'IPC', 'BRIDGE') -> accessed property names. */
    memberReads: Map<string, Set<string>>
    /** Imported symbol names referenced in value expressions. */
    importedIdentReads: Set<string>
    /** Runtime string literals in call arguments, object keys, or variable initializers. */
    stringLiterals: Set<string>
    /** First string-literal argument of non-excluded call expressions (e.g. `handle('foo', fn)`). */
    endpointCallArg0: Set<string>
    /** Object literal handler map candidates (`registerBridge({ foo: async () => ... })`). */
    handlerMaps: HandlerMapCandidate[]
}

interface RawIpcOccurrence {
    channel: string
    side: 'client' | 'server'
    endpointKind: ContractEndpointKind
    file: string
    line: number
    devOnly?: boolean
}

interface RawIpcFileFacts {
    primary: RawIpcOccurrence[]
    /** Secondary server emissions like `wc.postMessage('ch', ...)` or `e.sender.send('ch', ...)`. */
    secondaryServerChannels: Set<string>
}

interface ParsedRpcEndpoint {
    endpoint: string
    namespace?: string
    leaf: string
    line: number
    sourceFile: string
    isDiscriminatedUnion?: boolean
}

interface RpcClientFacts {
    topLevelReads: Set<string>
    qualifiedPaths: Set<string>
    rpcCallLiterals: Set<string>
}

interface DelegatedNamespaceCandidate {
    namespace: string
    siblingKeys: Set<string>
    contextText: string
}

interface RpcServerFacts {
    topLevelDefs: Set<string>
    nestedDefs: Set<string>
    explicitNamespaces: Set<string>
    delegatedCandidates: DelegatedNamespaceCandidate[]
    dotPathLiterals: Set<string>
    pickBareLiterals: Set<string>
    caseLiterals: Set<string>
}

interface EventServerFacts {
    propertyReads: Set<string>
    discriminantObjects: Set<string>
    emitCallArg0: Set<string>
}

interface EventClientFacts {
    caseAndCompareLiterals: Set<string>
    listenerCallArg0: Set<string>
    handlerMapKeys: Set<string>
    propertyReads: Set<string>
}

interface ParityMemberFacts {
    importsByModule: Map<string, Set<string>>
    symbolToModule: Map<string, string>
    allSymbols: Set<string>
}

const TEST_FILE_RE = /\.(test|spec)\.[cm]?[jt]sx?$/i
const TEST_DIR_RE = /(^|\/)(__tests__|__mocks__)\//i
const DTS_FILE_RE = /\.d\.[cm]?ts$/i

const IPC_SINGLE_ARG_VERB_RE = /^(handle|handleOnce|on|once|off|emit|send|push|ask|answer|broadcast|notify|register|dispatch|publish|reply|trigger)$/i

const SERVER_HANDLER_CALL_RE = /^(register|bind|mount|attach|wire|serve|expose|handle|route|define|setup|install|provide|add|set|use)|(?:Handlers?|Routes?|Bridge|Endpoints?|Ipc|Rpc|Server|Methods?)$/i
const SERVER_HANDLER_VAR_RE = /handler|bridge|route|endpoint|rpc|ipc|dispatch|server|method|contract/i

const NON_IPC_RECEIVERS = new Set([
    'console',
    'logger',
    'Math',
    'JSON',
    'Object',
    'Reflect',
    'Array',
    'Buffer',
    'URL',
    'process',
    'fs',
    'path',
    'os',
    'crypto',
    'assert',
    'expect',
])

const NON_IPC_DIRECT_CALLEES = new Set([
    'log',
    'warn',
    'error',
    'info',
    'debug',
    'trace',
    'assert',
    'expect',
    'require',
    'fetch',
])

const DOM_POSTMESSAGE_RECEIVERS = new Set([
    'window',
    'self',
    'globalThis',
    'parent',
    'top',
    'opener',
    'ipcRenderer',
])

const BRIDGE_FORWARDED_IPC_METHODS = new Set([
    'invoke',
    'send',
    'sendSync',
    'postMessage',
    'on',
    'once',
    'addListener',
])

const GLOBAL_BRIDGE_HOSTS = new Set([
    'window',
    'globalThis',
    'self',
])

const NON_RPC_LOG_CALLEES = new Set([
    ...NON_IPC_DIRECT_CALLEES,
    'degraded',
    'recovered',
    'count',
    'slow',
    'tr',
    'Error',
    'TypeError',
    'RangeError',
])

const EVENT_EMIT_VERB_RE = /^(emit|send|publish|dispatch|broadcast|notify|push|trigger|postMessage|fire|raise|forward|deliver)$/i
const EVENT_LISTEN_VERB_RE = /^(on|once|off|subscribe|addEventListener|addListener|handle|when|listen|register|watch)$/i
const EVENT_DISCRIMINANT_KEYS = new Set(['type', 'event', 'kind'])

const NODE_BUILTIN_MODULES = new Set([
    'assert',
    'async_hooks',
    'buffer',
    'child_process',
    'cluster',
    'console',
    'constants',
    'crypto',
    'dgram',
    'diagnostics_channel',
    'dns',
    'domain',
    'events',
    'fs',
    'fs/promises',
    'http',
    'http2',
    'https',
    'inspector',
    'module',
    'net',
    'os',
    'path',
    'path/posix',
    'path/win32',
    'perf_hooks',
    'process',
    'punycode',
    'querystring',
    'readline',
    'readline/promises',
    'repl',
    'stream',
    'stream/consumers',
    'stream/promises',
    'stream/web',
    'string_decoder',
    'timers',
    'timers/promises',
    'tls',
    'trace_events',
    'tty',
    'url',
    'util',
    'v8',
    'vm',
    'worker_threads',
    'zlib',
])

const GENERIC_PARITY_HELPERS = new Set([
    'log',
    'warn',
    'error',
    'info',
    'debug',
    'trace',
    'err',
    'tr',
    't',
    'msg',
    'isWin',
    'isMac',
    'isLinux',
    'isWindows',
    'isDarwin',
    'platform',
    'join',
    'resolve',
    'basename',
    'dirname',
    'extname',
    'relative',
    'normalize',
    'isAbsolute',
    'readFile',
    'writeFile',
    'readFileSync',
    'writeFileSync',
    'existsSync',
    'mkdir',
    'mkdirSync',
    'rm',
    'rmSync',
    'stat',
    'statSync',
    'realpath',
    'readdir',
    'unlink',
    'randomUUID',
    'randomBytes',
    'createHash',
    'spawn',
    'exec',
    'execFile',
    'sleep',
    'delay',
    'noop',
    'clamp',
    'debounce',
    'throttle',
    'once',
    'pick',
    'omit',
    'ENV',
    'IPC',
    'BRIDGE',
])

const BUILTIN_TYPE_NAMES = new Set([
    'Promise',
    'Array',
    'ReadonlyArray',
    'Record',
    'Partial',
    'Required',
    'Readonly',
    'Omit',
    'Exclude',
    'Extract',
    'NonNullable',
    'ReturnType',
    'Parameters',
    'Awaited',
    'Set',
    'Map',
    'WeakMap',
    'WeakSet',
    'Date',
    'RegExp',
    'Error',
    'Uint8Array',
    'Buffer',
])

function normalizePath(filePath: string): string {
    return filePath.replace(/\\/g, '/').replace(/^\.\//, '')
}

function isSkippedSourceFile(relPath: string): boolean {
    return TEST_FILE_RE.test(relPath) || TEST_DIR_RE.test(relPath) || DTS_FILE_RE.test(relPath)
}

function matchesAnyPrefix(relPath: string, prefixes: readonly string[]): boolean {
    for (const raw of prefixes) {
        const prefix = normalizePath(raw)
        if (prefix === '') return true
        if (relPath === prefix) return true
        const withSlash = prefix.endsWith('/') ? prefix : `${prefix}/`
        if (relPath.startsWith(withSlash)) return true
    }
    return false
}

function isIgnoredFile(relPath: string, ignored: readonly string[]): boolean {
    for (const raw of ignored) {
        const entry = normalizePath(raw)
        if (entry === '') continue
        if (relPath === entry) return true
        if (entry.endsWith('/') && relPath.startsWith(entry)) return true
    }
    return false
}

function unwrapObjectContainer(expr: ts.Expression): ts.Expression {
    let cur = unwrapExpr(expr)
    if (
        ts.isCallExpression(cur)
        && ts.isPropertyAccessExpression(cur.expression)
        && ts.isIdentifier(cur.expression.expression)
        && cur.expression.expression.text === 'Object'
        && cur.expression.name.text === 'freeze'
        && cur.arguments.length >= 1
    ) {
        cur = unwrapExpr(cur.arguments[0])
    }
    return cur
}

function getStringLiteralValue(node: ts.Node): string | undefined {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        return node.text
    }
    return undefined
}

function getPropertyNameText(name: ts.PropertyName): string | undefined {
    if (ts.isIdentifier(name)) return name.text
    if (ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) return name.text
    if (ts.isNumericLiteral(name)) return name.text
    return undefined
}

function normalizeEndpointKind(raw: string): ContractEndpointKind | undefined {
    if (raw === 'call' || raw === 'send' || raw === 'push' || raw === 'answer') return raw
    if (raw === 'ask') return 'answer'
    return undefined
}

function hasDeclareModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return !!mods?.some(m => m.kind === ts.SyntaxKind.DeclareKeyword)
}

function isAssignmentTarget(node: ts.Node): boolean {
    const parent = node.parent
    return !!parent
        && ts.isBinaryExpression(parent)
        && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && parent.left === node
}

function isSkippedAstSubtree(node: ts.Node): boolean {
    return ts.isTypeNode(node)
        || ts.isInterfaceDeclaration(node)
        || ts.isTypeAliasDeclaration(node)
        || ts.isTypeParameterDeclaration(node)
        || ts.isImportDeclaration(node)
        || ts.isExportDeclaration(node)
        || hasDeclareModifier(node)
}

function addToMapSet(map: Map<string, Set<string>>, key: string, value: string): void {
    let set = map.get(key)
    if (!set) {
        set = new Set<string>()
        map.set(key, set)
    }
    set.add(value)
}

function extractImportAliases(
    file: string,
    sf: ts.SourceFile,
    facts?: SemanticFacts,
): { aliasToOriginal: Map<string, string>, importedLocals: Set<string> } {
    const aliasToOriginal = new Map<string, string>()
    const importedLocals = new Set<string>()
    for (const imp of getFileImports(file, sf, facts).values()) {
        if (imp.isTypeOnly) continue
        if (imp.imported === 'default' || imp.imported === '*') continue
        importedLocals.add(imp.localName)
        aliasToOriginal.set(imp.localName, imp.imported)
    }
    return { aliasToOriginal, importedLocals }
}

function extractStringConstMap(obj: ts.ObjectLiteralExpression): Map<string, string> {
    const strMap = new Map<string, string>()
    for (const prop of obj.properties) {
        if (!ts.isPropertyAssignment(prop)) continue
        const key = getPropertyNameText(prop.name)
        if (!key) continue
        const val = getStringLiteralValue(unwrapExpr(prop.initializer))
        if (val !== undefined) strMap.set(key, val)
    }
    return strMap
}

function indexContractTableFileDecls(sf: ts.SourceFile): {
    constMaps: Map<string, Map<string, string>>
    stringConsts: Map<string, string>
    objectLiterals: Map<string, ts.ObjectLiteralExpression>
    exportedNameToLocal: Map<string, string>
} {
    const constMaps = new Map<string, Map<string, string>>()
    const stringConsts = new Map<string, string>()
    const objectLiterals = new Map<string, ts.ObjectLiteralExpression>()
    const exportedNameToLocal = new Map<string, string>()

    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                if (el.isTypeOnly) continue
                const exportedName = el.name.text
                const localName = el.propertyName ? el.propertyName.text : exportedName
                exportedNameToLocal.set(exportedName, localName)
            }
            continue
        }
        if (!ts.isVariableStatement(stmt) || hasDeclareModifier(stmt)) continue
        const isExported = hasExportModifier(stmt)
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
            const varName = decl.name.text
            if (isExported) exportedNameToLocal.set(varName, varName)
            const init = unwrapObjectContainer(decl.initializer)
            const strVal = getStringLiteralValue(init)
            if (strVal !== undefined) {
                stringConsts.set(varName, strVal)
                continue
            }
            if (ts.isObjectLiteralExpression(init)) {
                objectLiterals.set(varName, init)
                const strMap = extractStringConstMap(init)
                if (strMap.size > 0) constMaps.set(varName, strMap)
            }
        }
    }

    return { constMaps, stringConsts, objectLiterals, exportedNameToLocal }
}

function resolveContractChannelNode(
    channelNode: ts.Expression,
    sf: ts.SourceFile,
    constMaps: ReadonlyMap<string, Map<string, string>>,
    stringConsts: ReadonlyMap<string, string>,
): {
    channelRef: string
    channelObjName?: string
    channelPropName?: string
    channelIdentName?: string
    resolvedChannel?: string
} {
    const literalChannel = getStringLiteralValue(channelNode)
    if (literalChannel !== undefined) {
        return { channelRef: literalChannel, resolvedChannel: literalChannel }
    }

    const channelRef = channelNode.getText(sf)
    if (ts.isPropertyAccessExpression(channelNode)) {
        const channelPropName = channelNode.name.text
        const base = unwrapExpr(channelNode.expression)
        const channelObjName = ts.isIdentifier(base)
            ? base.text
            : ts.isPropertyAccessExpression(base)
                ? base.name.text
                : undefined
        const resolvedChannel = channelObjName ? constMaps.get(channelObjName)?.get(channelPropName) : undefined
        return { channelRef, channelObjName, channelPropName, resolvedChannel }
    }
    if (ts.isElementAccessExpression(channelNode) && channelNode.argumentExpression) {
        const propKey = getStringLiteralValue(unwrapExpr(channelNode.argumentExpression))
        const base = unwrapExpr(channelNode.expression)
        if (propKey !== undefined && ts.isIdentifier(base)) {
            const channelObjName = base.text
            const resolvedChannel = constMaps.get(channelObjName)?.get(propKey)
            return { channelRef, channelObjName, channelPropName: propKey, resolvedChannel }
        }
    }
    if (ts.isIdentifier(channelNode)) {
        const channelIdentName = channelNode.text
        return { channelRef, channelIdentName, resolvedChannel: stringConsts.get(channelIdentName) }
    }
    return { channelRef }
}

function parseContractEndpointProp(
    prop: ts.PropertyAssignment,
    sf: ts.SourceFile,
    constMaps: ReadonlyMap<string, Map<string, string>>,
    stringConsts: ReadonlyMap<string, string>,
    seenEndpoints: ReadonlySet<string>,
): ParsedEndpoint | null {
    const endpoint = getPropertyNameText(prop.name)
    if (!endpoint || seenEndpoints.has(endpoint)) return null
    const init = unwrapExpr(prop.initializer)
    if (!ts.isArrayLiteralExpression(init) || init.elements.length < 2) return null

    const rawKind = getStringLiteralValue(unwrapExpr(init.elements[0]))
    if (!rawKind) return null
    const endpointKind = normalizeEndpointKind(rawKind)
    if (!endpointKind) return null

    const channelNode = unwrapExpr(init.elements[1])
    const channelInfo = resolveContractChannelNode(channelNode, sf, constMaps, stringConsts)
    return {
        endpoint,
        endpointKind,
        line: lineOf(sf, prop),
        ...channelInfo,
    }
}

/**
 * Parse a contract table file (`export const BRIDGE = { ... }`) into structured endpoints.
 * Also resolves channel references against same-file string dictionaries (`export const IPC = { ... }`)
 * and same-file string constants.
 */
function parseContractTable(sf: ts.SourceFile, tableExport: string): ParsedEndpoint[] {
    const { constMaps, stringConsts, objectLiterals, exportedNameToLocal } = indexContractTableFileDecls(sf)

    const localTableName = exportedNameToLocal.get(tableExport)
    if (!localTableName) return []
    const tableObj = objectLiterals.get(localTableName)
    if (!tableObj) return []

    const endpoints: ParsedEndpoint[] = []
    const seenEndpoints = new Set<string>()
    const visitedObjects = new Set<ts.ObjectLiteralExpression>()

    function collectObject(obj: ts.ObjectLiteralExpression): void {
        if (visitedObjects.has(obj)) return
        visitedObjects.add(obj)
        for (const prop of obj.properties) {
            if (ts.isSpreadAssignment(prop)) {
                const spreadTarget = unwrapObjectContainer(prop.expression)
                if (ts.isIdentifier(spreadTarget)) {
                    const nested = objectLiterals.get(spreadTarget.text)
                    if (nested) collectObject(nested)
                }
                else if (ts.isObjectLiteralExpression(spreadTarget)) {
                    collectObject(spreadTarget)
                }
                continue
            }
            if (!ts.isPropertyAssignment(prop)) continue
            const parsed = parseContractEndpointProp(prop, sf, constMaps, stringConsts, seenEndpoints)
            if (parsed) {
                seenEndpoints.add(parsed.endpoint)
                endpoints.push(parsed)
            }
        }
    }

    collectObject(tableObj)
    return endpoints
}

/**
 * Extract all client-side member reads/calls (`obj.foo`, `obj['foo']`, `{ foo } = obj`).
 * Explicitly ignores object/class property definitions and type declarations so shims
 * and type interfaces never mask dead endpoints.
 */
function extractClientMemberReads(sf: ts.SourceFile): Set<string> {
    const reads = new Set<string>()

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return

        if (ts.isPropertyAccessExpression(node)) {
            if (!isAssignmentTarget(node)) {
                reads.add(node.name.text)
            }
        }
        else if (ts.isElementAccessExpression(node) && node.argumentExpression) {
            if (!isAssignmentTarget(node)) {
                const key = getStringLiteralValue(unwrapExpr(node.argumentExpression))
                if (key !== undefined) reads.add(key)
            }
        }
        else if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
            if (node.propertyName) {
                const key = getPropertyNameText(node.propertyName)
                if (key !== undefined) reads.add(key)
            }
            else if (ts.isIdentifier(node.name)) {
                reads.add(node.name.text)
            }
        }

        ts.forEachChild(node, visit)
    }

    visit(sf)
    return reads
}

function getCalleeInfo(expr: ts.Expression): { receiver?: string, name?: string } {
    const unwrapped = unwrapExpr(expr)
    if (ts.isIdentifier(unwrapped)) {
        return { name: unwrapped.text }
    }
    if (ts.isPropertyAccessExpression(unwrapped)) {
        const base = unwrapExpr(unwrapped.expression)
        const receiver = ts.isIdentifier(base)
            ? base.text
            : ts.isPropertyAccessExpression(base)
                ? base.name.text
                : undefined
        return { receiver, name: unwrapped.name.text }
    }
    return {}
}

function isFunctionLikeValue(expr: ts.Expression): boolean {
    const unwrapped = unwrapExpr(expr)
    return ts.isArrowFunction(unwrapped) || ts.isFunctionExpression(unwrapped)
}

function extractHandlerMapKeys(
    obj: ts.ObjectLiteralExpression,
    requireFunctionValue: boolean,
): Set<string> {
    const keys = new Set<string>()
    for (const prop of obj.properties) {
        if (ts.isMethodDeclaration(prop)) {
            const key = getPropertyNameText(prop.name)
            if (key) keys.add(key)
        }
        else if (ts.isPropertyAssignment(prop)) {
            const key = getPropertyNameText(prop.name)
            if (!key) continue
            if (!requireFunctionValue || isFunctionLikeValue(prop.initializer)) {
                keys.add(key)
            }
        }
        else if (ts.isShorthandPropertyAssignment(prop)) {
            if (!requireFunctionValue) {
                keys.add(prop.name.text)
            }
        }
    }
    return keys
}

function unwrapParentExpressionWrapper(node: ts.Node): ts.Node {
    let cur = node
    while (
        cur.parent
        && (
            ts.isParenthesizedExpression(cur.parent)
            || ts.isAsExpression(cur.parent)
            || ts.isTypeAssertionExpression(cur.parent)
            || ts.isNonNullExpression(cur.parent)
            || ts.isSatisfiesExpression(cur.parent)
        )
    ) {
        cur = cur.parent
    }
    return cur
}

function isExcludedIpcCallee(
    expr: ts.Expression,
    directSet: ReadonlySet<string>,
): { excluded: boolean, receiver?: string, name?: string } {
    const { receiver, name } = getCalleeInfo(expr)
    const excludedReceiver = receiver !== undefined && NON_IPC_RECEIVERS.has(receiver)
    const excludedDirect = receiver === undefined && name !== undefined && directSet.has(name)
    return { excluded: excludedReceiver || excludedDirect, receiver, name }
}

function recordDestructuredServerReads(
    node: ts.VariableDeclaration,
    resolveObjName: (name: string) => string,
    memberReads: Map<string, Set<string>>,
): void {
    if (!ts.isObjectBindingPattern(node.name) || !node.initializer) return
    const init = unwrapExpr(node.initializer)
    if (!ts.isIdentifier(init) && !ts.isPropertyAccessExpression(init)) return
    const targetObj = ts.isIdentifier(init)
        ? resolveObjName(init.text)
        : resolveObjName(init.name.text)
    for (const el of node.name.elements) {
        const key = el.propertyName
            ? getPropertyNameText(el.propertyName)
            : ts.isIdentifier(el.name)
                ? el.name.text
                : undefined
        if (key) addToMapSet(memberReads, targetObj, key)
    }
}

function isPropertyNamePosition(node: ts.Identifier): boolean {
    const parent = node.parent
    if (!parent) return false
    return (ts.isPropertyAccessExpression(parent) && parent.name === node)
        || (ts.isPropertyAssignment(parent) && parent.name === node)
        || (ts.isMethodDeclaration(parent) && parent.name === node)
}

function isServerTrackedStringLiteralParent(parent: ts.Node | undefined): boolean {
    if (!parent) return false
    return ts.isCallExpression(parent)
        || ts.isPropertyAssignment(parent)
        || ts.isVariableDeclaration(parent)
        || ts.isArrayLiteralExpression(parent)
        || ts.isBinaryExpression(parent)
        || ts.isCaseClause(parent)
        || ts.isComputedPropertyName(parent)
        || ts.isReturnStatement(parent)
}

function recordServerHandlerMapCandidate(
    node: ts.ObjectLiteralExpression,
    sf: ts.SourceFile,
    handlerMaps: HandlerMapCandidate[],
): void {
    const wrapped = unwrapParentExpressionWrapper(node)
    const parent = wrapped.parent
    if (parent && ts.isCallExpression(parent) && parent.arguments.includes(wrapped as ts.Expression)) {
        const { excluded, receiver, name } = isExcludedIpcCallee(parent.expression, NON_IPC_DIRECT_CALLEES)
        if (excluded) return
        const isExplicitReg = (name !== undefined && SERVER_HANDLER_CALL_RE.test(name))
            || (receiver !== undefined && SERVER_HANDLER_VAR_RE.test(receiver))
        const keys = extractHandlerMapKeys(node, !isExplicitReg)
        if (keys.size > 0) {
            handlerMaps.push({ keys, contextText: `${receiver ?? ''} ${name ?? ''}`, alwaysHandlerMap: true })
        }
        return
    }
    if (parent && ts.isVariableDeclaration(parent) && parent.initializer === wrapped) {
        const varName = ts.isIdentifier(parent.name) ? parent.name.text : ''
        const typeText = parent.type ? parent.type.getText(sf) : ''
        const contextText = `${varName} ${typeText}`
        const alwaysHandlerMap = SERVER_HANDLER_VAR_RE.test(contextText)
        const keys = extractHandlerMapKeys(node, false)
        if (keys.size > 0 && (alwaysHandlerMap || contextText.trim().length > 0)) {
            handlerMaps.push({ keys, contextText, alwaysHandlerMap })
        }
    }
}

/**
 * Extract all server-side contract references from a single file:
 *   - Channel dictionary reads (`IPC.fooBar`, `IPC['fooBar']`, `const { fooBar } = IPC`)
 *   - Direct contract table reads (`BRIDGE.foo`)
 *   - Imported channel constant identifier references
 *   - Runtime channel string literals (`'ns:foo-bar'`)
 *   - Helper registration/emission calls passing endpoint name as arg0 (`handle('foo', fn)`)
 *   - Object literal handler maps (`registerBridge({ foo: async () => ... })`)
 */
function extractServerFileFacts(file: string, sf: ts.SourceFile, facts?: SemanticFacts): ServerFileFacts {
    const { aliasToOriginal, importedLocals } = extractImportAliases(file, sf, facts)
    const memberReads = new Map<string, Set<string>>()
    const importedIdentReads = new Set<string>()
    const stringLiterals = new Set<string>()
    const endpointCallArg0 = new Set<string>()
    const handlerMaps: HandlerMapCandidate[] = []

    const resolveObjName = (name: string): string => aliasToOriginal.get(name) ?? name

    function recordMemberRead(baseExpr: ts.Expression, propName: string): void {
        const base = unwrapExpr(baseExpr)
        if (ts.isIdentifier(base)) {
            addToMapSet(memberReads, resolveObjName(base.text), propName)
        }
        else if (ts.isPropertyAccessExpression(base)) {
            addToMapSet(memberReads, resolveObjName(base.name.text), propName)
        }
    }

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return

        if (ts.isPropertyAccessExpression(node)) {
            recordMemberRead(node.expression, node.name.text)
        }
        else if (ts.isElementAccessExpression(node) && node.argumentExpression) {
            const key = getStringLiteralValue(unwrapExpr(node.argumentExpression))
            if (key !== undefined) recordMemberRead(node.expression, key)
        }
        else if (ts.isVariableDeclaration(node)) {
            recordDestructuredServerReads(node, resolveObjName, memberReads)
        }
        else if (ts.isIdentifier(node)) {
            if (importedLocals.has(node.text) && !isPropertyNamePosition(node)) {
                importedIdentReads.add(resolveObjName(node.text))
            }
        }
        else if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
            if (isServerTrackedStringLiteralParent(node.parent)) stringLiterals.add(node.text)
        }
        else if (ts.isCallExpression(node) && node.arguments.length >= 1) {
            const { excluded, name } = isExcludedIpcCallee(node.expression, NON_IPC_DIRECT_CALLEES)
            if (!excluded) {
                const firstArg = getStringLiteralValue(unwrapExpr(node.arguments[0]))
                if (firstArg !== undefined && (node.arguments.length >= 2 || (name !== undefined && IPC_SINGLE_ARG_VERB_RE.test(name)))) {
                    endpointCallArg0.add(firstArg)
                }
            }
        }
        else if (ts.isObjectLiteralExpression(node)) {
            recordServerHandlerMapCandidate(node, sf, handlerMaps)
        }

        ts.forEachChild(node, visit)
    }

    visit(sf)
    return {
        memberReads,
        importedIdentReads,
        stringLiterals,
        endpointCallArg0,
        handlerMaps,
    }
}

function forwardsIpcRenderer(
    node: ts.Node,
    localBindings: ReadonlyMap<string, ts.Node>,
    resolveName: (name: string) => string,
    visited: Set<ts.Node>,
): boolean {
    if (visited.has(node)) return false
    visited.add(node)

    const root = ts.isExpression(node) ? unwrapObjectContainer(node) : node
    if (root !== node) {
        if (visited.has(root)) return false
        visited.add(root)
    }

    if (ts.isIdentifier(root)) {
        if (resolveName(root.text) === 'ipcRenderer') return true
        const bound = localBindings.get(root.text)
        return bound ? forwardsIpcRenderer(bound, localBindings, resolveName, visited) : false
    }

    let found = false
    function visit(sub: ts.Node): void {
        if (found || isSkippedAstSubtree(sub)) return

        if (ts.isSpreadAssignment(sub)) {
            if (forwardsIpcRenderer(sub.expression, localBindings, resolveName, visited)) {
                found = true
                return
            }
        }
        else if (ts.isShorthandPropertyAssignment(sub)) {
            const bound = localBindings.get(sub.name.text)
            if (bound && forwardsIpcRenderer(bound, localBindings, resolveName, visited)) {
                found = true
                return
            }
        }
        else if (ts.isPropertyAccessExpression(sub)) {
            const recv = unwrapExpr(sub.expression)
            if (
                ts.isIdentifier(recv)
                && resolveName(recv.text) === 'ipcRenderer'
                && BRIDGE_FORWARDED_IPC_METHODS.has(sub.name.text)
            ) {
                const wrapped = unwrapParentExpressionWrapper(sub)
                const parent = wrapped.parent
                if (parent && ts.isCallExpression(parent) && parent.expression === wrapped) {
                    if (parent.arguments.length === 0) {
                        found = true
                        return
                    }
                    const firstArg = parent.arguments[0]
                    if (ts.isSpreadElement(firstArg) || getStringLiteralValue(unwrapExpr(firstArg)) === undefined) {
                        found = true
                        return
                    }
                }
                else {
                    found = true
                    return
                }
            }
        }
        else if (ts.isIdentifier(sub)) {
            const parent = sub.parent
            const isNonValuePos = parent && (
                (ts.isPropertyAccessExpression(parent) && parent.name === sub)
                || (ts.isPropertyAssignment(parent) && parent.name === sub)
                || (ts.isMethodDeclaration(parent) && parent.name === sub)
                || (ts.isParameter(parent) && parent.name === sub)
            )
            if (!isNonValuePos) {
                const bound = localBindings.get(sub.text)
                if (bound && forwardsIpcRenderer(bound, localBindings, resolveName, visited)) {
                    found = true
                    return
                }
            }
        }

        ts.forEachChild(sub, visit)
    }

    visit(root)
    return found
}

/**
 * Check whether an exposed bridge object actually exposes a generic raw IPC method
 * (`invoke`, `send`, `sendSync`, `postMessage`, `on`, `once`, `addListener`) at its surface,
 * rather than only typed domain methods (e.g. `{ onAgentEvent: (cb) => on('agent:event', cb) }`).
 */
function exposesGenericIpcMethodSurface(
    expr: ts.Node,
    localBindings: ReadonlyMap<string, ts.Node>,
    resolveName: (name: string) => string,
    visited: Set<ts.Node>,
): boolean {
    const unwrapped = ts.isExpression(expr) ? unwrapExpr(expr) : expr
    if (visited.has(unwrapped)) return false
    visited.add(unwrapped)

    if (ts.isIdentifier(unwrapped)) {
        if (resolveName(unwrapped.text) === 'ipcRenderer') return true
        const bound = localBindings.get(unwrapped.text)
        return bound ? exposesGenericIpcMethodSurface(bound, localBindings, resolveName, visited) : false
    }
    if (ts.isObjectLiteralExpression(unwrapped)) {
        for (const prop of unwrapped.properties) {
            if (ts.isSpreadAssignment(prop)) {
                if (exposesGenericIpcMethodSurface(prop.expression, localBindings, resolveName, visited)) {
                    return true
                }
                continue
            }
            const name = prop.name ? getPropertyNameText(prop.name) : undefined
            if (name && BRIDGE_FORWARDED_IPC_METHODS.has(name)) {
                if (forwardsIpcRenderer(prop, localBindings, resolveName, new Set())) {
                    return true
                }
            }
        }
        return false
    }
    return false
}

/**
 * Discover window bridge names exposed via `contextBridge.exposeInMainWorld('<name>', obj)`
 * where the exposed object generically exposes `invoke` / `send` / `on` / `once` / `addListener`
 * forwarding `ipcRenderer.*`.
 */
function extractExposedIpcBridgeNames(file: string, sf: ts.SourceFile, facts?: SemanticFacts): Set<string> {
    const { aliasToOriginal } = extractImportAliases(file, sf, facts)
    const resolveName = (name: string): string => aliasToOriginal.get(name) ?? name

    const localBindings = new Map<string, ts.Node>()
    function collectBindings(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
            localBindings.set(node.name.text, node.initializer)
        }
        else if (ts.isFunctionDeclaration(node) && node.name) {
            localBindings.set(node.name.text, node)
        }
        ts.forEachChild(node, collectBindings)
    }
    collectBindings(sf)

    const bridgeNames = new Set<string>()
    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return
        if (ts.isCallExpression(node) && node.arguments.length >= 2) {
            const callee = unwrapExpr(node.expression)
            if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'exposeInMainWorld') {
                const recv = unwrapExpr(callee.expression)
                const isContextBridge = (ts.isIdentifier(recv) && resolveName(recv.text) === 'contextBridge')
                    || (ts.isPropertyAccessExpression(recv) && recv.name.text === 'contextBridge')
                if (isContextBridge) {
                    const bridgeName = getStringLiteralValue(unwrapExpr(node.arguments[0]))
                    if (bridgeName && exposesGenericIpcMethodSurface(node.arguments[1], localBindings, resolveName, new Set())) {
                        bridgeNames.add(bridgeName)
                    }
                }
            }
        }
        ts.forEachChild(node, visit)
    }
    visit(sf)
    return bridgeNames
}

const DEV_TRUTHY_IDENTS = new Set([
    'VITE_DEV_SERVER_URL',
    'ELECTRON_RENDERER_URL',
    'isDev',
    'IS_DEV',
    'isDevelopment',
    'IS_DEVELOPMENT',
])

const PROD_TRUTHY_IDENTS = new Set([
    'isProd',
    'IS_PROD',
    'isProduction',
    'IS_PRODUCTION',
])

const DEV_TRUTHY_URL_KEYS = new Set([
    'VITE_DEV_SERVER_URL',
    'ELECTRON_RENDERER_URL',
])

function isNodeEnvExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) return u.text === 'NODE_ENV'
    if (ts.isPropertyAccessExpression(u)) {
        if (u.name.text === 'NODE_ENV') return true
        if (u.name.text === 'MODE') {
            const recv = unwrapExpr(u.expression)
            if (ts.isPropertyAccessExpression(recv) && recv.name.text === 'env') return true
        }
    }
    if (ts.isElementAccessExpression(u) && u.argumentExpression) {
        return getStringLiteralValue(unwrapExpr(u.argumentExpression)) === 'NODE_ENV'
    }
    return false
}

function isDevUrlExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) return DEV_TRUTHY_URL_KEYS.has(u.text)
    if (ts.isPropertyAccessExpression(u)) return DEV_TRUTHY_URL_KEYS.has(u.name.text)
    if (ts.isElementAccessExpression(u) && u.argumentExpression) {
        const key = getStringLiteralValue(unwrapExpr(u.argumentExpression))
        return key !== undefined && DEV_TRUTHY_URL_KEYS.has(key)
    }
    return false
}

function flipDevMode(mode: 'dev' | 'prod' | null): 'dev' | 'prod' | null {
    if (mode === 'dev') return 'prod'
    if (mode === 'prod') return 'dev'
    return null
}

function classifyDevModePropAccess(u: ts.PropertyAccessExpression): 'dev' | 'prod' | null {
    const prop = u.name.text
    const recv = unwrapExpr(u.expression)
    if (
        prop === 'isPackaged'
        && ((ts.isIdentifier(recv) && recv.text === 'app') || (ts.isPropertyAccessExpression(recv) && recv.name.text === 'app'))
    ) {
        return 'prod'
    }
    if (ts.isIdentifier(recv) && recv.text === 'is') {
        if (prop === 'dev') return 'dev'
        if (prop === 'prod') return 'prod'
    }
    if (ts.isPropertyAccessExpression(recv) && recv.name.text === 'env') {
        if (prop === 'DEV') return 'dev'
        if (prop === 'PROD') return 'prod'
    }
    return null
}

function classifyDevModeEqualityPair(
    a: ts.Expression,
    b: ts.Expression,
    isEq: boolean,
    classify: (expr: ts.Expression) => 'dev' | 'prod' | null,
): 'dev' | 'prod' | null {
    const ua = unwrapExpr(a)
    const ub = unwrapExpr(b)
    if (isNodeEnvExpr(ua)) {
        const val = getStringLiteralValue(ub)
        if (val === 'development' || val === 'dev') return isEq ? 'dev' : 'prod'
        if (val === 'production' || val === 'prod') return isEq ? 'prod' : 'dev'
    }
    if (ts.isTypeOfExpression(ua) && isDevUrlExpr(ua.expression)) {
        const val = getStringLiteralValue(ub)
        if (val === 'undefined') return isEq ? 'prod' : 'dev'
        if (val === 'string') return isEq ? 'dev' : 'prod'
    }
    if (isDevUrlExpr(ua) && ((ts.isIdentifier(ub) && ub.text === 'undefined') || ub.kind === ts.SyntaxKind.NullKeyword)) {
        return isEq ? 'prod' : 'dev'
    }
    if (ub.kind === ts.SyntaxKind.TrueKeyword || ub.kind === ts.SyntaxKind.FalseKeyword) {
        const ca = classify(ua)
        if (ca) {
            const expectTrue = ub.kind === ts.SyntaxKind.TrueKeyword
            return (isEq === expectTrue) ? ca : flipDevMode(ca)
        }
    }
    return null
}

function classifyDevModeBinaryExpr(
    u: ts.BinaryExpression,
    classify: (expr: ts.Expression) => 'dev' | 'prod' | null,
): 'dev' | 'prod' | null {
    const op = u.operatorToken.kind
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
        const l = classify(u.left)
        const r = classify(u.right)
        if (l === 'dev' || r === 'dev') return 'dev'
        if (l === 'prod' && r === 'prod') return 'prod'
        return null
    }
    if (op === ts.SyntaxKind.BarBarToken) {
        const l = classify(u.left)
        const r = classify(u.right)
        if (l === 'prod' || r === 'prod') return 'prod'
        if (l === 'dev' && r === 'dev') return 'dev'
        return null
    }
    const isEq = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken
    const isNeq = op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken
    if (isEq || isNeq) {
        return classifyDevModeEqualityPair(u.left, u.right, isEq, classify)
            ?? classifyDevModeEqualityPair(u.right, u.left, isEq, classify)
    }
    return null
}

function classifyDevModeCondition(expr: ts.Expression): 'dev' | 'prod' | null {
    const u = unwrapExpr(expr)

    if (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.ExclamationToken) {
        return flipDevMode(classifyDevModeCondition(u.operand))
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee) && callee.text === 'Boolean' && u.arguments.length === 1) {
            return classifyDevModeCondition(u.arguments[0])
        }
        if (u.arguments.length === 0 && ts.isIdentifier(callee)) {
            if (DEV_TRUTHY_IDENTS.has(callee.text)) return 'dev'
            if (PROD_TRUTHY_IDENTS.has(callee.text)) return 'prod'
        }
        return null
    }
    if (ts.isIdentifier(u)) {
        if (DEV_TRUTHY_IDENTS.has(u.text)) return 'dev'
        if (PROD_TRUTHY_IDENTS.has(u.text)) return 'prod'
        return null
    }
    if (isDevUrlExpr(u)) return 'dev'
    if (ts.isPropertyAccessExpression(u)) return classifyDevModePropAccess(u)
    if (ts.isBinaryExpression(u)) return classifyDevModeBinaryExpr(u, classifyDevModeCondition)
    return null
}

function statementUnconditionallyExits(stmt: ts.Statement): boolean {
    if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true
    if (ts.isBlock(stmt)) {
        for (const s of stmt.statements) {
            if (statementUnconditionallyExits(s)) return true
        }
    }
    return false
}

function isEarlyExitDevGuard(stmt: ts.Statement): boolean {
    if (!ts.isIfStatement(stmt)) return false
    if (classifyDevModeCondition(stmt.expression) !== 'prod') return false
    return statementUnconditionallyExits(stmt.thenStatement)
}

function isInsideDevOnlyGuard(node: ts.Node): boolean {
    let cur: ts.Node = node
    let parent: ts.Node | undefined = cur.parent
    while (parent) {
        if (ts.isIfStatement(parent)) {
            const cond = classifyDevModeCondition(parent.expression)
            if (cur === parent.thenStatement && cond === 'dev') return true
            if (cur === parent.elseStatement && cond === 'prod') return true
        }
        else if (ts.isConditionalExpression(parent)) {
            const cond = classifyDevModeCondition(parent.condition)
            if (cur === parent.whenTrue && cond === 'dev') return true
            if (cur === parent.whenFalse && cond === 'prod') return true
        }
        else if (ts.isBinaryExpression(parent) && cur === parent.right) {
            const op = parent.operatorToken.kind
            if (op === ts.SyntaxKind.AmpersandAmpersandToken && classifyDevModeCondition(parent.left) === 'dev') {
                return true
            }
            if (op === ts.SyntaxKind.BarBarToken && classifyDevModeCondition(parent.left) === 'prod') {
                return true
            }
        }
        else if (
            (ts.isBlock(parent) || ts.isSourceFile(parent) || ts.isCaseClause(parent) || ts.isDefaultClause(parent))
            && !ts.isFunctionDeclaration(cur)
        ) {
            for (const s of parent.statements) {
                if (s === cur) break
                if (isEarlyExitDevGuard(s)) return true
            }
        }
        cur = parent
        parent = cur.parent
    }
    return false
}

const EMPTY_STRING_SET: ReadonlySet<string> = new Set()

function isIpcBridgeReceiver(
    receiver: ts.Expression,
    bridgeNames: ReadonlySet<string>,
    localBridgeAliases: ReadonlySet<string>,
    shadowedNames: ReadonlySet<string> = EMPTY_STRING_SET,
): boolean {
    if (ts.isIdentifier(receiver)) {
        if (localBridgeAliases.has(receiver.text)) return true
        return bridgeNames.has(receiver.text) && !shadowedNames.has(receiver.text)
    }
    if (ts.isPropertyAccessExpression(receiver)) {
        if (!bridgeNames.has(receiver.name.text)) return false
        const host = unwrapExpr(receiver.expression)
        return ts.isIdentifier(host) && GLOBAL_BRIDGE_HOSTS.has(host.text)
    }
    if (ts.isElementAccessExpression(receiver) && receiver.argumentExpression) {
        const key = getStringLiteralValue(unwrapExpr(receiver.argumentExpression))
        if (key === undefined || !bridgeNames.has(key)) return false
        const host = unwrapExpr(receiver.expression)
        return ts.isIdentifier(host) && GLOBAL_BRIDGE_HOSTS.has(host.text)
    }
    return false
}

function recordImportClauseShadowedNames(node: ts.ImportClause, shadowedNames: Set<string>): void {
    if (node.name) shadowedNames.add(node.name.text)
    if (!node.namedBindings) return
    if (ts.isNamespaceImport(node.namedBindings)) {
        shadowedNames.add(node.namedBindings.name.text)
    }
    else if (ts.isNamedImports(node.namedBindings)) {
        for (const el of node.namedBindings.elements) shadowedNames.add(el.name.text)
    }
}

function recordVarDeclBridgeAlias(
    node: ts.VariableDeclaration,
    bridgeNames: ReadonlySet<string>,
    localBridgeAliases: Set<string>,
    shadowedNames: Set<string>,
): void {
    if (ts.isIdentifier(node.name)) {
        const init = node.initializer ? unwrapExpr(node.initializer) : undefined
        if (init && isIpcBridgeReceiver(init, bridgeNames, EMPTY_STRING_SET)) {
            localBridgeAliases.add(node.name.text)
        }
        else {
            shadowedNames.add(node.name.text)
        }
        return
    }
    if (!ts.isObjectBindingPattern(node.name) || !node.initializer) return
    const init = unwrapExpr(node.initializer)
    if (!ts.isIdentifier(init) || !GLOBAL_BRIDGE_HOSTS.has(init.text)) return
    for (const el of node.name.elements) {
        const propKey = el.propertyName
            ? getPropertyNameText(el.propertyName)
            : ts.isIdentifier(el.name)
                ? el.name.text
                : undefined
        if (propKey && bridgeNames.has(propKey) && ts.isIdentifier(el.name)) {
            localBridgeAliases.add(el.name.text)
        }
    }
}

function isWebContentsReceiver(receiver: ts.Expression): boolean {
    return (ts.isPropertyAccessExpression(receiver) && receiver.name.text === 'webContents')
        || (ts.isIdentifier(receiver) && receiver.text === 'webContents')
}

function classifyRawIpcClientMethod(method: string): ContractEndpointKind | null {
    if (method === 'invoke' || method === 'sendSync') return 'call'
    if (method === 'send' || method === 'postMessage') return 'send'
    if (method === 'on' || method === 'once' || method === 'addListener') return 'push'
    return null
}

function recordRawElectronIpcCall(
    node: ts.CallExpression,
    sf: ts.SourceFile,
    relPath: string,
    bridgeNames: ReadonlySet<string>,
    localBridgeAliases: ReadonlySet<string>,
    shadowedNames: ReadonlySet<string>,
    primary: RawIpcOccurrence[],
    secondaryServerChannels: Set<string>,
): void {
    if (node.arguments.length < 1) return
    const callee = unwrapExpr(node.expression)
    if (!ts.isPropertyAccessExpression(callee)) return
    const channel = getStringLiteralValue(unwrapExpr(node.arguments[0]))
    if (channel === undefined) return

    const method = callee.name.text
    const receiver = unwrapExpr(callee.expression)
    const line = lineOf(sf, node)

    if (ts.isIdentifier(receiver) && receiver.text === 'ipcMain') {
        const endpointKind = (method === 'handle' || method === 'handleOnce')
            ? 'call'
            : (method === 'on' || method === 'once')
                ? 'send'
                : null
        if (endpointKind) {
            primary.push({ channel, side: 'server', endpointKind, file: relPath, line, devOnly: isInsideDevOnlyGuard(node) || undefined })
        }
        return
    }
    const isClientRecv = (ts.isIdentifier(receiver) && receiver.text === 'ipcRenderer')
        || (bridgeNames.size > 0 && isIpcBridgeReceiver(receiver, bridgeNames, localBridgeAliases, shadowedNames))
    if (isClientRecv) {
        const endpointKind = classifyRawIpcClientMethod(method)
        if (endpointKind) primary.push({ channel, side: 'client', endpointKind, file: relPath, line })
        return
    }
    if (method !== 'send' && method !== 'postMessage') return
    if (isWebContentsReceiver(receiver)) {
        primary.push({ channel, side: 'server', endpointKind: 'push', file: relPath, line, devOnly: isInsideDevOnlyGuard(node) || undefined })
        return
    }
    const rootName = ts.isIdentifier(receiver)
        ? receiver.text
        : ts.isPropertyAccessExpression(receiver) && ts.isIdentifier(receiver.expression)
            ? receiver.expression.text
            : undefined
    if (!rootName || !DOM_POSTMESSAGE_RECEIVERS.has(rootName)) {
        secondaryServerChannels.add(channel)
    }
}

/**
 * Scan a file for zero-config raw Electron IPC calls using string literal channels.
 */
function extractRawElectronIpc(
    sf: ts.SourceFile,
    relPath: string,
    bridgeNames: ReadonlySet<string> = EMPTY_STRING_SET,
): RawIpcFileFacts {
    const primary: RawIpcOccurrence[] = []
    const secondaryServerChannels = new Set<string>()
    const localBridgeAliases = new Set<string>()
    const shadowedNames = new Set<string>()

    if (bridgeNames.size > 0) {
        function collectBridgeAliases(node: ts.Node): void {
            if (isSkippedAstSubtree(node)) return
            if (ts.isParameter(node) && ts.isIdentifier(node.name)) {
                shadowedNames.add(node.name.text)
            }
            else if (ts.isImportClause(node)) {
                recordImportClauseShadowedNames(node, shadowedNames)
            }
            else if ((ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node)) && node.name) {
                shadowedNames.add(node.name.text)
            }
            else if (ts.isVariableDeclaration(node)) {
                recordVarDeclBridgeAlias(node, bridgeNames, localBridgeAliases, shadowedNames)
            }
            ts.forEachChild(node, collectBridgeAliases)
        }
        collectBridgeAliases(sf)
    }

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return
        if (ts.isCallExpression(node)) {
            recordRawElectronIpcCall(node, sf, relPath, bridgeNames, localBridgeAliases, shadowedNames, primary, secondaryServerChannels)
        }
        ts.forEachChild(node, visit)
    }

    visit(sf)
    return { primary, secondaryServerChannels }
}

function dirnamePosix(filePath: string): string {
    const idx = filePath.lastIndexOf('/')
    return idx === -1 ? '' : filePath.slice(0, idx)
}

function joinPosixPath(baseDir: string, rel: string): string {
    const parts = (baseDir ? `${baseDir}/${rel}` : rel).split('/')
    const out: string[] = []
    for (const part of parts) {
        if (!part || part === '.') continue
        if (part === '..') {
            if (out.length > 0 && out[out.length - 1] !== '..') {
                out.pop()
            }
            else {
                out.push('..')
            }
        }
        else {
            out.push(part)
        }
    }
    return out.join('/')
}

function resolveImportFile(
    fromFile: string,
    specifier: string,
    knownContents: ReadonlyMap<string, string>,
): string | undefined {
    if (!specifier.startsWith('./') && !specifier.startsWith('../')) return undefined
    const base = joinPosixPath(dirnamePosix(fromFile), specifier)
    const candidates = [
        base,
        `${base}.ts`,
        `${base}.tsx`,
        `${base}.mts`,
        `${base}.cts`,
        `${base}.js`,
        `${base}.jsx`,
        `${base}.mjs`,
        `${base}.cjs`,
        `${base}/index.ts`,
        `${base}/index.tsx`,
        `${base}/index.mts`,
        `${base}/index.js`,
    ]
    for (const candidate of candidates) {
        if (knownContents.has(candidate)) return candidate
    }
    return undefined
}

function stripModuleExt(spec: string): string {
    return spec
        .replace(/\.(?:[cm]?[jt]sx?)$/i, '')
        .replace(/\/index$/i, '')
}

function canonicalizeInternalModule(fromFile: string, specifier: string): string | undefined {
    const clean = specifier.trim()
    if (!clean) return undefined
    if (clean.startsWith('node:') || NODE_BUILTIN_MODULES.has(clean)) return undefined

    let canonical: string
    if (clean.startsWith('./') || clean.startsWith('../')) {
        canonical = stripModuleExt(joinPosixPath(dirnamePosix(fromFile), clean))
    }
    else if (
        clean.startsWith('@shared/')
        || clean.startsWith('@/')
        || clean.startsWith('~/')
        || clean.startsWith('#/')
    ) {
        canonical = stripModuleExt(clean)
    }
    else {
        return undefined
    }

    // Ignore generic IPC channel barrels (e.g. shared/ipc, @shared/ipc)
    const bare = canonical.replace(/^@/, '')
    if (bare === 'shared/ipc' || bare.startsWith('shared/ipc/')) return undefined

    return canonical
}

function unwrapTypeNode(node: ts.TypeNode): ts.TypeNode {
    let cur = node
    while (ts.isParenthesizedTypeNode(cur)) {
        cur = cur.type
    }
    return cur
}

function getTypeNameText(typeName: ts.EntityName): string {
    if (ts.isIdentifier(typeName)) return typeName.text
    return `${getTypeNameText(typeName.left)}.${typeName.right.text}`
}

interface ResolvedTypeDecl {
    decl: ts.InterfaceDeclaration | ts.TypeAliasDeclaration
    sf: ts.SourceFile
    file: string
}

function indexFileTypeDeclBindings(
    file: string,
    sf: ts.SourceFile,
    facts?: SemanticFacts,
    normToRaw?: ReadonlyMap<string, string>,
): {
    localDecls: Map<string, ts.InterfaceDeclaration | ts.TypeAliasDeclaration>
    exportedToLocal: Map<string, string>
    importedFrom: Map<string, { specifier: string, original: string }>
    reExportFrom: Map<string, { specifier: string, original: string }>
    starExports: string[]
} {
    const localDecls = new Map<string, ts.InterfaceDeclaration | ts.TypeAliasDeclaration>()
    const exportedToLocal = new Map<string, string>()
    const importedFrom = new Map<string, { specifier: string, original: string }>()
    const reExportFrom = new Map<string, { specifier: string, original: string }>()
    const starExports: string[] = []

    const rawFile = normToRaw?.get(file) ?? file
    for (const imp of getFileImports(rawFile, sf, facts).values()) {
        if (imp.imported === 'default' || imp.imported === '*') continue
        importedFrom.set(imp.localName, { specifier: imp.source, original: imp.imported })
    }

    for (const stmt of sf.statements) {
        if (ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt)) {
            const name = stmt.name.text
            localDecls.set(name, stmt)
            if (hasExportModifier(stmt)) exportedToLocal.set(name, name)
        }
        else if (ts.isExportDeclaration(stmt)) {
            const spec = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
                ? stmt.moduleSpecifier.text
                : undefined
            if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
                for (const el of stmt.exportClause.elements) {
                    const exported = el.name.text
                    const original = el.propertyName ? el.propertyName.text : exported
                    if (spec) reExportFrom.set(exported, { specifier: spec, original })
                    else exportedToLocal.set(exported, original)
                }
            }
            else if (!stmt.exportClause && spec) {
                starExports.push(spec)
            }
        }
    }

    return { localDecls, exportedToLocal, importedFrom, reExportFrom, starExports }
}

/**
 * Resolve an exported (or local, when allowLocal=true) interface or type alias declaration,
 * following local `export { X }`, `import type { X } from './...'`, `export { X } from './...'`,
 * and `export * from './...'`.
 */
function resolveTypeDeclaration(
    file: string,
    targetName: string,
    getSourceFile: (relPath: string) => ts.SourceFile | null,
    knownContents: ReadonlyMap<string, string>,
    allowLocal: boolean,
    visited: Set<string> = new Set(),
    facts?: SemanticFacts,
    normToRaw?: ReadonlyMap<string, string>,
): ResolvedTypeDecl | undefined {
    const visitKey = `${file}#${targetName}#${allowLocal ? '1' : '0'}`
    if (visited.has(visitKey) || visited.size > 64) return undefined
    visited.add(visitKey)

    const sf = getSourceFile(file)
    if (!sf) return undefined

    const { localDecls, exportedToLocal, importedFrom, reExportFrom, starExports } = indexFileTypeDeclBindings(
        file,
        sf,
        facts,
        normToRaw,
    )

    const directLocalName = allowLocal ? (exportedToLocal.get(targetName) ?? targetName) : exportedToLocal.get(targetName)
    if (directLocalName) {
        const localDecl = localDecls.get(directLocalName)
        if (localDecl) return { decl: localDecl, sf, file }

        const imp = importedFrom.get(directLocalName)
        if (imp) {
            const nextFile = resolveImportFile(file, imp.specifier, knownContents)
            if (nextFile) {
                return resolveTypeDeclaration(nextFile, imp.original, getSourceFile, knownContents, false, visited, facts, normToRaw)
            }
        }
    }

    const reExp = reExportFrom.get(targetName)
    if (reExp) {
        const nextFile = resolveImportFile(file, reExp.specifier, knownContents)
        if (nextFile) {
            return resolveTypeDeclaration(nextFile, reExp.original, getSourceFile, knownContents, false, visited, facts, normToRaw)
        }
    }

    for (const spec of starExports) {
        const nextFile = resolveImportFile(file, spec, knownContents)
        if (!nextFile) continue
        const found = resolveTypeDeclaration(nextFile, targetName, getSourceFile, knownContents, false, visited, facts, normToRaw)
        if (found) return found
    }

    return undefined
}

function extractStringLiteralsFromType(
    typeNode: ts.TypeNode,
    sf: ts.SourceFile,
    file: string,
    getSourceFile: (relPath: string) => ts.SourceFile | null,
    knownContents: ReadonlyMap<string, string>,
    visited: Set<string> = new Set(),
    facts?: SemanticFacts,
    normToRaw?: ReadonlyMap<string, string>,
): Array<{ text: string, line: number, file: string }> {
    const cur = unwrapTypeNode(typeNode)
    if (ts.isLiteralTypeNode(cur)) {
        const val = getStringLiteralValue(cur.literal)
        if (val !== undefined) {
            const line = lineOf(sf, cur)
            return [{ text: val, line, file }]
        }
        return []
    }
    if (ts.isUnionTypeNode(cur)) {
        const out: Array<{ text: string, line: number, file: string }> = []
        for (const member of cur.types) {
            out.push(...extractStringLiteralsFromType(member, sf, file, getSourceFile, knownContents, visited, facts, normToRaw))
        }
        return out
    }
    if (ts.isTypeReferenceNode(cur)) {
        const name = getTypeNameText(cur.typeName)
        if (!BUILTIN_TYPE_NAMES.has(name) && !name.includes('.')) {
            const resolved = resolveTypeDeclaration(file, name, getSourceFile, knownContents, true, new Set(visited), facts, normToRaw)
            if (resolved && ts.isTypeAliasDeclaration(resolved.decl)) {
                return extractStringLiteralsFromType(resolved.decl.type, resolved.sf, resolved.file, getSourceFile, knownContents, visited, facts, normToRaw)
            }
        }
    }
    return []
}

function extractDiscriminantFromTypeLiteral(
    members: ts.NodeArray<ts.TypeElement>,
    sf: ts.SourceFile,
    file: string,
    getSourceFile: (relPath: string) => ts.SourceFile | null,
    knownContents: ReadonlyMap<string, string>,
    facts?: SemanticFacts,
    normToRaw?: ReadonlyMap<string, string>,
): Array<{ text: string, line: number, file: string }> {
    let fallback: Array<{ text: string, line: number, file: string }> = []
    for (const member of members) {
        if (!ts.isPropertySignature(member) || !member.type) continue
        const propName = getPropertyNameText(member.name)
        if (!propName || !EVENT_DISCRIMINANT_KEYS.has(propName)) continue
        const lits = extractStringLiteralsFromType(member.type, sf, file, getSourceFile, knownContents, new Set(), facts, normToRaw)
        if (lits.length === 0) continue
        if (propName === 'type') return lits
        if (fallback.length === 0) fallback = lits
    }
    return fallback
}

function parseRpcInterface(
    spec: RpcInterfaceSpec,
    getSourceFile: (relPath: string) => ts.SourceFile | null,
    knownContents: ReadonlyMap<string, string>,
    facts?: SemanticFacts,
    normToRaw?: ReadonlyMap<string, string>,
): { endpoints: ParsedRpcEndpoint[], resolvedFile?: string } {
    const contractFile = normalizePath(spec.contractFile)
    const resolved = resolveTypeDeclaration(contractFile, spec.interfaceExport, getSourceFile, knownContents, false, new Set(), facts, normToRaw)
    if (!resolved) return { endpoints: [] }

    const endpoints: ParsedRpcEndpoint[] = []
    const seen = new Set<string>()

    function addEndpoint(endpoint: string, line: number, sourceFile: string, isDiscriminatedUnion = false): void {
        if (!endpoint || seen.has(endpoint)) return
        seen.add(endpoint)
        const dotIdx = endpoint.lastIndexOf('.')
        const namespace = dotIdx === -1 ? undefined : endpoint.slice(0, dotIdx)
        const leaf = dotIdx === -1 ? endpoint : endpoint.slice(dotIdx + 1)
        endpoints.push({ endpoint, namespace, leaf, line, sourceFile, isDiscriminatedUnion })
    }

    function isNamespaceType(
        node: ts.TypeNode,
        curFile: string,
        checkVisited: Set<string> = new Set(),
    ): boolean {
        const cur = unwrapTypeNode(node)
        if (ts.isTypeLiteralNode(cur) || ts.isMappedTypeNode(cur)) return true
        if (ts.isIntersectionTypeNode(cur)) {
            return cur.types.some(t => isNamespaceType(t, curFile, checkVisited))
        }
        if (ts.isTypeReferenceNode(cur)) {
            const name = getTypeNameText(cur.typeName)
            if ((name === 'Methods' || name === 'Pick') && cur.typeArguments && cur.typeArguments.length >= 2) {
                return true
            }
            if (BUILTIN_TYPE_NAMES.has(name) || name.includes('.')) return false
            const key = `${curFile}#${name}`
            if (checkVisited.has(key)) return false
            checkVisited.add(key)
            const target = resolveTypeDeclaration(curFile, name, getSourceFile, knownContents, true, new Set(), facts, normToRaw)
            if (!target) return false
            if (ts.isInterfaceDeclaration(target.decl)) return true
            return isNamespaceType(target.decl.type, target.file, checkVisited)
        }
        return false
    }

    function collectMembersList(
        members: ts.NodeArray<ts.TypeElement>,
        sf: ts.SourceFile,
        file: string,
        prefix: string,
        depth: number,
        visitedTypes: Set<string>,
    ): void {
        for (const member of members) {
            if (ts.isMethodSignature(member)) {
                const name = getPropertyNameText(member.name)
                if (!name) continue
                const fullName = prefix ? `${prefix}.${name}` : name
                const line = lineOf(sf, member)
                addEndpoint(fullName, line, file)
                continue
            }
            if (!ts.isPropertySignature(member)) continue
            const name = getPropertyNameText(member.name)
            if (!name) continue
            const fullName = prefix ? `${prefix}.${name}` : name
            const line = lineOf(sf, member)

            if (spec.mode === 'events') {
                addEndpoint(fullName, line, file)
                continue
            }

            if (!member.type) {
                addEndpoint(fullName, line, file)
                continue
            }

            const memberType = unwrapTypeNode(member.type)
            if (ts.isFunctionTypeNode(memberType) || depth >= 2) {
                addEndpoint(fullName, line, file)
                continue
            }

            if (isNamespaceType(memberType, file)) {
                collectTypeNode(memberType, sf, file, fullName, depth + 1, visitedTypes)
            }
            else {
                addEndpoint(fullName, line, file)
            }
        }
    }

    function collectInterfaceDecl(
        decl: ts.InterfaceDeclaration,
        sf: ts.SourceFile,
        file: string,
        prefix: string,
        depth: number,
        visitedTypes: Set<string>,
    ): void {
        const key = `iface:${file}#${decl.name.text}#${prefix}`
        if (visitedTypes.has(key)) return
        visitedTypes.add(key)

        if (decl.heritageClauses) {
            for (const clause of decl.heritageClauses) {
                if (clause.token !== ts.SyntaxKind.ExtendsKeyword) continue
                for (const exprType of clause.types) {
                    if (!ts.isIdentifier(exprType.expression)) continue
                    const baseName = exprType.expression.text
                    const baseResolved = resolveTypeDeclaration(file, baseName, getSourceFile, knownContents, true, new Set(), facts, normToRaw)
                    if (!baseResolved) continue
                    if (ts.isInterfaceDeclaration(baseResolved.decl)) {
                        collectInterfaceDecl(baseResolved.decl, baseResolved.sf, baseResolved.file, prefix, depth, visitedTypes)
                    }
                    else {
                        collectTypeNode(baseResolved.decl.type, baseResolved.sf, baseResolved.file, prefix, depth, visitedTypes)
                    }
                }
            }
        }

        collectMembersList(decl.members, sf, file, prefix, depth, visitedTypes)
    }

    function collectTypeReferenceNode(
        cur: ts.TypeReferenceNode,
        sf: ts.SourceFile,
        file: string,
        prefix: string,
        depth: number,
        visitedTypes: Set<string>,
    ): void {
        const name = getTypeNameText(cur.typeName)
        if ((name === 'Methods' || name === 'Pick') && cur.typeArguments && cur.typeArguments.length >= 2) {
            const lits = extractStringLiteralsFromType(cur.typeArguments[1], sf, file, getSourceFile, knownContents, new Set(), facts, normToRaw)
            for (const lit of lits) {
                addEndpoint(prefix ? `${prefix}.${lit.text}` : lit.text, lit.line, lit.file)
            }
            return
        }
        if (BUILTIN_TYPE_NAMES.has(name) || name.includes('.')) return
        const visitKey = `ref:${file}#${name}#${prefix}`
        if (visitedTypes.has(visitKey)) return
        visitedTypes.add(visitKey)
        const target = resolveTypeDeclaration(file, name, getSourceFile, knownContents, true, new Set(), facts, normToRaw)
        if (!target) return
        if (ts.isInterfaceDeclaration(target.decl)) {
            collectInterfaceDecl(target.decl, target.sf, target.file, prefix, depth, visitedTypes)
        }
        else {
            collectTypeNode(target.decl.type, target.sf, target.file, prefix, depth, visitedTypes)
        }
    }

    function collectMappedTypeNode(
        cur: ts.MappedTypeNode,
        file: string,
        prefix: string,
        depth: number,
        visitedTypes: Set<string>,
    ): void {
        // Try resolving `[K in keyof Target]` when `Target` is a statically enumerable interface/type literal.
        const constraint = cur.typeParameter.constraint ? unwrapTypeNode(cur.typeParameter.constraint) : undefined
        if (!constraint || !ts.isTypeOperatorNode(constraint) || constraint.operator !== ts.SyntaxKind.KeyOfKeyword) return
        const inner = unwrapTypeNode(constraint.type)
        if (!ts.isTypeReferenceNode(inner)) return
        const name = getTypeNameText(inner.typeName)
        if (BUILTIN_TYPE_NAMES.has(name) || name.includes('.')) return
        const target = resolveTypeDeclaration(file, name, getSourceFile, knownContents, true, new Set(), facts, normToRaw)
        if (!target) return
        if (ts.isInterfaceDeclaration(target.decl)) {
            collectInterfaceDecl(target.decl, target.sf, target.file, prefix, depth, visitedTypes)
            return
        }
        const aliasType = unwrapTypeNode(target.decl.type)
        // Skip unresolvable mapped targets like `ReturnType<typeof fn>` cleanly.
        if (
            ts.isTypeLiteralNode(aliasType)
            || ts.isIntersectionTypeNode(aliasType)
            || (ts.isTypeReferenceNode(aliasType) && !BUILTIN_TYPE_NAMES.has(getTypeNameText(aliasType.typeName)))
        ) {
            collectTypeNode(aliasType, target.sf, target.file, prefix, depth, visitedTypes)
        }
    }

    function collectTypeNode(
        typeNode: ts.TypeNode,
        sf: ts.SourceFile,
        file: string,
        prefix: string,
        depth: number,
        visitedTypes: Set<string>,
    ): void {
        const cur = unwrapTypeNode(typeNode)

        if (ts.isIntersectionTypeNode(cur)) {
            for (const branch of cur.types) collectTypeNode(branch, sf, file, prefix, depth, visitedTypes)
        }
        else if (ts.isTypeLiteralNode(cur)) {
            collectMembersList(cur.members, sf, file, prefix, depth, visitedTypes)
        }
        else if (ts.isTypeReferenceNode(cur)) {
            collectTypeReferenceNode(cur, sf, file, prefix, depth, visitedTypes)
        }
        else if (ts.isMappedTypeNode(cur)) {
            collectMappedTypeNode(cur, file, prefix, depth, visitedTypes)
        }
    }

    function collectUnionEvents(
        typeNode: ts.TypeNode,
        sf: ts.SourceFile,
        file: string,
        visitedTypes: Set<string>,
    ): boolean {
        const cur = unwrapTypeNode(typeNode)
        if (!ts.isUnionTypeNode(cur)) return false
        let foundAny = false

        const visitBranch = (branch: ts.TypeNode, bSf: ts.SourceFile, bFile: string): void => {
            const b = unwrapTypeNode(branch)
            if (ts.isUnionTypeNode(b)) {
                for (const sub of b.types) visitBranch(sub, bSf, bFile)
                return
            }
            if (ts.isTypeLiteralNode(b)) {
                const lits = extractDiscriminantFromTypeLiteral(b.members, bSf, bFile, getSourceFile, knownContents, facts, normToRaw)
                for (const lit of lits) {
                    foundAny = true
                    addEndpoint(lit.text, lit.line, lit.file, true)
                }
                return
            }
            if (ts.isIntersectionTypeNode(b)) {
                for (const part of b.types) visitBranch(part, bSf, bFile)
                return
            }
            if (ts.isTypeReferenceNode(b)) {
                const name = getTypeNameText(b.typeName)
                if (BUILTIN_TYPE_NAMES.has(name) || name.includes('.')) return
                const key = `union:${bFile}#${name}`
                if (visitedTypes.has(key)) return
                visitedTypes.add(key)
                const target = resolveTypeDeclaration(bFile, name, getSourceFile, knownContents, true, new Set(), facts, normToRaw)
                if (!target) return
                if (ts.isInterfaceDeclaration(target.decl)) {
                    const lits = extractDiscriminantFromTypeLiteral(target.decl.members, target.sf, target.file, getSourceFile, knownContents, facts, normToRaw)
                    for (const lit of lits) {
                        foundAny = true
                        addEndpoint(lit.text, lit.line, lit.file, true)
                    }
                }
                else {
                    visitBranch(target.decl.type, target.sf, target.file)
                }
            }
        }

        for (const branch of cur.types) {
            visitBranch(branch, sf, file)
        }
        return foundAny
    }

    const visitedTypes = new Set<string>()
    if (ts.isInterfaceDeclaration(resolved.decl)) {
        collectInterfaceDecl(resolved.decl, resolved.sf, resolved.file, '', 0, visitedTypes)
    }
    else {
        const aliasType = unwrapTypeNode(resolved.decl.type)
        if (spec.mode === 'events' && ts.isUnionTypeNode(aliasType)) {
            collectUnionEvents(aliasType, resolved.sf, resolved.file, visitedTypes)
        }
        else {
            collectTypeNode(aliasType, resolved.sf, resolved.file, '', 0, visitedTypes)
        }
    }

    return { endpoints, resolvedFile: resolved.file }
}

/**
 * Extract the property-access chain for an expression (e.g. `api.acp?.renameSession` -> `['api', 'acp', 'renameSession']`).
 */
function extractAccessChain(expr: ts.Expression): string[] {
    const cur = unwrapExpr(expr)
    if (ts.isIdentifier(cur)) return [cur.text]
    if (ts.isPropertyAccessExpression(cur)) {
        const left = extractAccessChain(cur.expression)
        return [...left, cur.name.text]
    }
    if (ts.isElementAccessExpression(cur) && cur.argumentExpression) {
        const key = getStringLiteralValue(unwrapExpr(cur.argumentExpression))
        if (key !== undefined) {
            const left = extractAccessChain(cur.expression)
            return [...left, key]
        }
    }
    return []
}

function recordChainSuffixes(chain: string[], out: Set<string>, aliases?: ReadonlyMap<string, string[]>): void {
    if (chain.length === 0) return
    const variants: string[][] = [chain]
    if (aliases && chain.length >= 2) {
        const mapped = aliases.get(chain[0])
        if (mapped && mapped.length > 0) {
            variants.push([...mapped, ...chain.slice(1)])
        }
    }
    for (const seq of variants) {
        if (seq.length >= 2) {
            out.add(`${seq[seq.length - 2]}.${seq[seq.length - 1]}`)
        }
        if (seq.length >= 3) {
            out.add(`${seq[seq.length - 3]}.${seq[seq.length - 2]}.${seq[seq.length - 1]}`)
        }
    }
}

/**
 * Extract client-side RPC calls and reads (supporting top-level methods, nested property chains,
 * optional chaining, destructuring, local namespace aliases, and string-literal RPC invocations).
 */
function extractRpcClientFacts(sf: ts.SourceFile): RpcClientFacts {
    const topLevelReads = new Set<string>()
    const qualifiedPaths = new Set<string>()
    const rpcCallLiterals = new Set<string>()
    const localAliases = new Map<string, string[]>()

    // First pass: capture simple local namespace aliases like `const acp = api.acp` or `const { acp } = api`.
    function collectAliases(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return
        if (ts.isVariableDeclaration(node) && node.initializer) {
            const init = unwrapExpr(node.initializer)
            if (ts.isIdentifier(node.name)) {
                const chain = extractAccessChain(init)
                if (chain.length >= 2) {
                    localAliases.set(node.name.text, chain.slice(-2))
                }
            }
        }
        ts.forEachChild(node, collectAliases)
    }
    collectAliases(sf)

    function recordDestructuredPattern(pattern: ts.ObjectBindingPattern, baseChain: string[]): void {
        for (const el of pattern.elements) {
            const propKey = el.propertyName
                ? getPropertyNameText(el.propertyName)
                : ts.isIdentifier(el.name)
                    ? el.name.text
                    : undefined
            if (!propKey) continue
            topLevelReads.add(propKey)
            const nextChain = [...baseChain, propKey]
            recordChainSuffixes(nextChain, qualifiedPaths, localAliases)
            if (ts.isObjectBindingPattern(el.name)) {
                recordDestructuredPattern(el.name, nextChain)
            }
        }
    }

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return

        if (ts.isPropertyAccessExpression(node)) {
            if (!isAssignmentTarget(node)) {
                topLevelReads.add(node.name.text)
                const chain = extractAccessChain(node)
                recordChainSuffixes(chain, qualifiedPaths, localAliases)
            }
        }
        else if (ts.isElementAccessExpression(node) && node.argumentExpression) {
            if (!isAssignmentTarget(node)) {
                const key = getStringLiteralValue(unwrapExpr(node.argumentExpression))
                if (key !== undefined) {
                    topLevelReads.add(key)
                    const chain = extractAccessChain(node)
                    recordChainSuffixes(chain, qualifiedPaths, localAliases)
                }
            }
        }
        else if (ts.isVariableDeclaration(node) && ts.isObjectBindingPattern(node.name)) {
            const baseChain = node.initializer ? extractAccessChain(node.initializer) : []
            recordDestructuredPattern(node.name, baseChain)
        }
        else if (ts.isParameter(node) && ts.isObjectBindingPattern(node.name)) {
            recordDestructuredPattern(node.name, [])
        }
        else if (ts.isCallExpression(node) && node.arguments.length >= 1) {
            const { receiver, name } = getCalleeInfo(node.expression)
            const excludedReceiver = receiver !== undefined && NON_IPC_RECEIVERS.has(receiver)
            const excludedDirect = receiver === undefined && name !== undefined && NON_RPC_LOG_CALLEES.has(name)
            if (!excludedReceiver && !excludedDirect) {
                const arg0 = getStringLiteralValue(unwrapExpr(node.arguments[0]))
                if (arg0 !== undefined) {
                    rpcCallLiterals.add(arg0)
                }
                if (name === 'dispatch' && node.arguments.length >= 2) {
                    const arg1 = getStringLiteralValue(unwrapExpr(node.arguments[1]))
                    if (arg1 !== undefined) rpcCallLiterals.add(arg1)
                }
            }
        }

        ts.forEachChild(node, visit)
    }

    visit(sf)
    return { topLevelReads, qualifiedPaths, rpcCallLiterals }
}

function extractStringArrayArg(expr: ts.Expression): string[] {
    const unwrapped = unwrapExpr(expr)
    if (!ts.isArrayLiteralExpression(unwrapped)) return []
    const out: string[] = []
    for (const el of unwrapped.elements) {
        const val = getStringLiteralValue(unwrapExpr(el))
        if (val !== undefined) out.push(val)
    }
    return out
}

function getObjectLiteralContext(node: ts.ObjectLiteralExpression, sf: ts.SourceFile): string {
    const wrapped = unwrapParentExpressionWrapper(node)
    const parent = wrapped.parent
    if (parent && ts.isVariableDeclaration(parent) && parent.initializer === wrapped) {
        const varName = ts.isIdentifier(parent.name) ? parent.name.text : ''
        const typeText = parent.type ? parent.type.getText(sf) : ''
        return `${varName} ${typeText}`.trim()
    }
    if (parent && ts.isCallExpression(parent)) {
        const { receiver, name } = getCalleeInfo(parent.expression)
        return `${receiver ?? ''} ${name ?? ''}`.trim()
    }
    if (parent && ts.isReturnStatement(parent)) {
        return 'return'
    }
    return ''
}

function collectObjectSiblingKeys(obj: ts.ObjectLiteralExpression): { siblingKeys: Set<string>, hasSpread: boolean } {
    const siblingKeys = new Set<string>()
    let hasSpread = false
    for (const prop of obj.properties) {
        if (ts.isSpreadAssignment(prop)) {
            hasSpread = true
        }
        else if (ts.isPropertyAssignment(prop) || ts.isMethodDeclaration(prop)) {
            const k = getPropertyNameText(prop.name)
            if (k) siblingKeys.add(k)
        }
        else if (ts.isShorthandPropertyAssignment(prop)) {
            siblingKeys.add(prop.name.text)
        }
    }
    return { siblingKeys, hasSpread }
}

function isDelegatedNamespaceValue(init: ts.Expression): boolean {
    return !isFunctionLikeValue(init)
        && (ts.isIdentifier(init) || ts.isPropertyAccessExpression(init) || ts.isCallExpression(init))
}

function recordRpcServerClass(
    node: ts.ClassDeclaration | ts.ClassExpression,
    sf: ts.SourceFile,
    topLevelDefs: Set<string>,
    delegatedCandidates: DelegatedNamespaceCandidate[],
    walkedObjects: Set<ts.ObjectLiteralExpression>,
    walkObjectLiteral: (obj: ts.ObjectLiteralExpression, prefix: string, depth: number, contextText: string) => void,
    extractPickMembers: (expr: ts.Expression, namespacePrefix?: string) => boolean,
): void {
    const className = node.name?.text ?? ''
    const heritage = node.heritageClauses?.map(c => c.getText(sf)).join(' ') ?? ''
    const contextText = `${className} ${heritage}`.trim()
    const siblingKeys = new Set<string>()
    for (const member of node.members) {
        if ((ts.isMethodDeclaration(member) || ts.isPropertyDeclaration(member) || ts.isGetAccessorDeclaration(member)) && member.name) {
            const key = getPropertyNameText(member.name)
            if (key) siblingKeys.add(key)
        }
    }
    for (const member of node.members) {
        if (ts.isMethodDeclaration(member) || ts.isGetAccessorDeclaration(member)) {
            const key = getPropertyNameText(member.name)
            if (key) topLevelDefs.add(key)
        }
        else if (ts.isPropertyDeclaration(member)) {
            const key = getPropertyNameText(member.name)
            if (!key) continue
            topLevelDefs.add(key)
            if (!member.initializer) continue
            const init = unwrapExpr(member.initializer)
            if (ts.isObjectLiteralExpression(init)) {
                walkedObjects.add(init)
                walkObjectLiteral(init, key, 1, contextText)
            }
            else if (!extractPickMembers(init, key) && isDelegatedNamespaceValue(init)) {
                delegatedCandidates.push({ namespace: key, siblingKeys, contextText })
            }
        }
    }
}

function recordRpcServerCall(
    node: ts.CallExpression,
    extractPickMembers: (expr: ts.Expression, namespacePrefix?: string) => boolean,
    topLevelDefs: Set<string>,
    dotPathLiterals: Set<string>,
): void {
    if (extractPickMembers(node) || node.arguments.length < 1) return
    const { excluded, name } = isExcludedIpcCallee(node.expression, NON_RPC_LOG_CALLEES)
    if (excluded) return
    const arg0 = getStringLiteralValue(unwrapExpr(node.arguments[0]))
    if (arg0 === undefined) return
    if (node.arguments.length >= 2 || (name !== undefined && IPC_SINGLE_ARG_VERB_RE.test(name))) {
        topLevelDefs.add(arg0)
        if (arg0.includes('.')) dotPathLiterals.add(arg0)
    }
}

function recordRpcServerDotLiteral(node: ts.StringLiteral | ts.NoSubstitutionTemplateLiteral, dotPathLiterals: Set<string>): void {
    if (!node.text.includes('.')) return
    const parent = node.parent
    if (!parent) return
    if (ts.isCallExpression(parent)) {
        if (!isExcludedIpcCallee(parent.expression, NON_RPC_LOG_CALLEES).excluded) {
            dotPathLiterals.add(node.text)
        }
        return
    }
    if (ts.isPropertyAssignment(parent) || ts.isArrayLiteralExpression(parent) || ts.isBinaryExpression(parent) || ts.isVariableDeclaration(parent)) {
        dotPathLiterals.add(node.text)
    }
}

/**
 * Extract server-side RPC implementation facts (nested object literals, `pick(ns, [...])`,
 * delegated namespace properties like `routes: host.routes`, class methods, switch cases, and RPC registrations).
 */
function extractRpcServerFacts(sf: ts.SourceFile): RpcServerFacts {
    const topLevelDefs = new Set<string>()
    const nestedDefs = new Set<string>()
    const explicitNamespaces = new Set<string>()
    const delegatedCandidates: DelegatedNamespaceCandidate[] = []
    const dotPathLiterals = new Set<string>()
    const pickBareLiterals = new Set<string>()
    const caseLiterals = new Set<string>()

    function extractPickMembers(expr: ts.Expression, namespacePrefix?: string): boolean {
        const cur = unwrapExpr(expr)
        if (!ts.isCallExpression(cur) || cur.arguments.length < 2) return false
        const { name } = getCalleeInfo(cur.expression)
        if (name !== 'pick') return false
        const keys = extractStringArrayArg(cur.arguments[1])
        if (keys.length === 0) return false
        const targetChain = extractAccessChain(cur.arguments[0])
        const inferredNs = namespacePrefix ?? (targetChain.length > 0 ? targetChain[targetChain.length - 1] : undefined)
        for (const k of keys) {
            topLevelDefs.add(k)
            pickBareLiterals.add(k)
            if (inferredNs) nestedDefs.add(`${inferredNs}.${k}`)
        }
        if (namespacePrefix) explicitNamespaces.add(namespacePrefix)
        return true
    }

    function walkObjectLiteral(obj: ts.ObjectLiteralExpression, prefix: string, depth: number, contextText: string): void {
        const { siblingKeys, hasSpread } = collectObjectSiblingKeys(obj)
        if (prefix && !hasSpread) explicitNamespaces.add(prefix)
        if (prefix && hasSpread) delegatedCandidates.push({ namespace: prefix, siblingKeys, contextText })

        for (const prop of obj.properties) {
            if (ts.isMethodDeclaration(prop)) {
                const key = getPropertyNameText(prop.name)
                if (key) (prefix ? nestedDefs : topLevelDefs).add(prefix ? `${prefix}.${key}` : key)
                continue
            }
            if (ts.isShorthandPropertyAssignment(prop)) {
                const key = prop.name.text
                if (!prefix) {
                    topLevelDefs.add(key)
                    if (depth === 0) delegatedCandidates.push({ namespace: key, siblingKeys, contextText })
                }
                else {
                    nestedDefs.add(`${prefix}.${key}`)
                }
                continue
            }
            if (!ts.isPropertyAssignment(prop)) continue
            const key = getPropertyNameText(prop.name)
            if (!key) continue
            const fullKey = prefix ? `${prefix}.${key}` : key
            if (!prefix) topLevelDefs.add(key)
            else nestedDefs.add(fullKey)

            if (depth >= 2) continue
            const init = unwrapExpr(prop.initializer)
            if (ts.isObjectLiteralExpression(init)) {
                walkObjectLiteral(init, fullKey, depth + 1, contextText)
            }
            else if (!extractPickMembers(init, fullKey) && isDelegatedNamespaceValue(init)) {
                delegatedCandidates.push({ namespace: fullKey, siblingKeys, contextText })
            }
        }
    }

    const walkedObjects = new Set<ts.ObjectLiteralExpression>()

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return

        if (ts.isObjectLiteralExpression(node)) {
            if (!walkedObjects.has(node)) {
                walkedObjects.add(node)
                // Only start a top-level object walk if not nested directly as a property value of an already-walked object.
                const wrapped = unwrapParentExpressionWrapper(node)
                const parent = wrapped.parent
                const isDirectChildProp = parent && ts.isPropertyAssignment(parent) && parent.initializer === wrapped
                if (!isDirectChildProp) walkObjectLiteral(node, '', 0, getObjectLiteralContext(node, sf))
            }
        }
        else if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
            recordRpcServerClass(node, sf, topLevelDefs, delegatedCandidates, walkedObjects, walkObjectLiteral, extractPickMembers)
        }
        else if (ts.isCaseClause(node)) {
            const lit = getStringLiteralValue(unwrapExpr(node.expression))
            if (lit !== undefined) {
                topLevelDefs.add(lit)
                caseLiterals.add(lit)
                if (lit.includes('.')) dotPathLiterals.add(lit)
            }
        }
        else if (ts.isCallExpression(node)) {
            recordRpcServerCall(node, extractPickMembers, topLevelDefs, dotPathLiterals)
        }
        else if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
            recordRpcServerDotLiteral(node, dotPathLiterals)
        }

        ts.forEachChild(node, visit)
    }

    visit(sf)
    return {
        topLevelDefs,
        nestedDefs,
        explicitNamespaces,
        delegatedCandidates,
        dotPathLiterals,
        pickBareLiterals,
        caseLiterals,
    }
}

/**
 * Extract server-side event emissions (`events.foo(...)`, `emit('foo', ...)`, `{ type: 'foo', ... }`).
 */
function extractEventServerFacts(sf: ts.SourceFile): EventServerFacts {
    const propertyReads = new Set<string>()
    const discriminantObjects = new Set<string>()
    const emitCallArg0 = new Set<string>()

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return

        if (ts.isPropertyAccessExpression(node)) {
            if (!isAssignmentTarget(node)) {
                propertyReads.add(node.name.text)
            }
        }
        else if (ts.isElementAccessExpression(node) && node.argumentExpression) {
            if (!isAssignmentTarget(node)) {
                const key = getStringLiteralValue(unwrapExpr(node.argumentExpression))
                if (key !== undefined) propertyReads.add(key)
            }
        }
        else if (ts.isPropertyAssignment(node)) {
            const propName = getPropertyNameText(node.name)
            if (propName && EVENT_DISCRIMINANT_KEYS.has(propName)) {
                const val = getStringLiteralValue(unwrapExpr(node.initializer))
                if (val !== undefined) discriminantObjects.add(val)
            }
        }
        else if (ts.isCallExpression(node) && node.arguments.length >= 1) {
            const { receiver, name } = getCalleeInfo(node.expression)
            const excludedReceiver = receiver !== undefined && NON_IPC_RECEIVERS.has(receiver)
            const excludedDirect = receiver === undefined && name !== undefined && NON_RPC_LOG_CALLEES.has(name)
            if (!excludedReceiver && !excludedDirect) {
                const arg0 = getStringLiteralValue(unwrapExpr(node.arguments[0]))
                if (arg0 !== undefined && (name !== undefined && EVENT_EMIT_VERB_RE.test(name))) {
                    emitCallArg0.add(arg0)
                }
            }
        }

        ts.forEachChild(node, visit)
    }

    visit(sf)
    return { propertyReads, discriminantObjects, emitCallArg0 }
}

function recordEventClientBinaryCompare(node: ts.BinaryExpression, out: Set<string>): void {
    const op = node.operatorToken.kind
    if (
        op !== ts.SyntaxKind.EqualsEqualsEqualsToken
        && op !== ts.SyntaxKind.EqualsEqualsToken
        && op !== ts.SyntaxKind.ExclamationEqualsEqualsToken
        && op !== ts.SyntaxKind.ExclamationEqualsToken
    ) {
        return
    }
    const leftLit = getStringLiteralValue(unwrapExpr(node.left))
    const rightLit = getStringLiteralValue(unwrapExpr(node.right))
    if (leftLit !== undefined) out.add(leftLit)
    if (rightLit !== undefined) out.add(rightLit)
}

function recordEventClientHandlerMapKeys(
    node: ts.ObjectLiteralExpression,
    sf: ts.SourceFile,
    handlerMapKeys: Set<string>,
): void {
    const ctx = getObjectLiteralContext(node, sf)
    const isEventHandlerObj = /event|handler|listener|callback|hook|sink/i.test(ctx)
    for (const prop of node.properties) {
        if (ts.isMethodDeclaration(prop)) {
            const key = getPropertyNameText(prop.name)
            if (key) handlerMapKeys.add(key)
        }
        else if (ts.isPropertyAssignment(prop)) {
            const key = getPropertyNameText(prop.name)
            if (key && (isFunctionLikeValue(prop.initializer) || isEventHandlerObj)) {
                handlerMapKeys.add(key)
            }
        }
        else if (ts.isShorthandPropertyAssignment(prop) && isEventHandlerObj) {
            handlerMapKeys.add(prop.name.text)
        }
    }
}

/**
 * Extract client-side event listeners (`case 'foo':`, `e.type === 'foo'`, `on('foo', fn)`,
 * handler map objects `{ foo: (...) => ... }`, and `events.foo` reads).
 */
function extractEventClientFacts(sf: ts.SourceFile): EventClientFacts {
    const caseAndCompareLiterals = new Set<string>()
    const listenerCallArg0 = new Set<string>()
    const handlerMapKeys = new Set<string>()
    const propertyReads = new Set<string>()

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return

        if (ts.isCaseClause(node)) {
            const lit = getStringLiteralValue(unwrapExpr(node.expression))
            if (lit !== undefined) caseAndCompareLiterals.add(lit)
        }
        else if (ts.isBinaryExpression(node)) {
            recordEventClientBinaryCompare(node, caseAndCompareLiterals)
        }
        else if (ts.isCallExpression(node) && node.arguments.length >= 1) {
            const { excluded, name } = isExcludedIpcCallee(node.expression, NON_RPC_LOG_CALLEES)
            if (!excluded && name !== undefined && EVENT_LISTEN_VERB_RE.test(name)) {
                const arg0 = getStringLiteralValue(unwrapExpr(node.arguments[0]))
                if (arg0 !== undefined) listenerCallArg0.add(arg0)
            }
        }
        else if (ts.isObjectLiteralExpression(node)) {
            recordEventClientHandlerMapKeys(node, sf, handlerMapKeys)
        }
        else if (ts.isPropertyAccessExpression(node)) {
            if (!isAssignmentTarget(node)) propertyReads.add(node.name.text)
        }
        else if (ts.isElementAccessExpression(node) && node.argumentExpression) {
            if (!isAssignmentTarget(node)) {
                const key = getStringLiteralValue(unwrapExpr(node.argumentExpression))
                if (key !== undefined) propertyReads.add(key)
            }
        }

        ts.forEachChild(node, visit)
    }

    visit(sf)
    return { caseAndCompareLiterals, listenerCallArg0, handlerMapKeys, propertyReads }
}

/**
 * Extract shared internal non-type imports and defined/called symbols from a parity group member.
 */
function extractParityMemberFacts(
    sf: ts.SourceFile,
    relPath: string,
    rawFile: string,
    facts?: SemanticFacts,
): ParityMemberFacts {
    const importsByModule = new Map<string, Set<string>>()
    const symbolToModule = new Map<string, string>()
    const allSymbols = new Set<string>()

    for (const imp of getFileImports(rawFile, sf, facts).values()) {
        if (imp.isTypeOnly) continue
        if (imp.imported === '*') continue
        if (imp.imported === 'default') {
            allSymbols.add(imp.localName)
            continue
        }
        const canonicalMod = canonicalizeInternalModule(relPath, imp.source)
        allSymbols.add(imp.imported)
        allSymbols.add(imp.localName)
        if (canonicalMod) {
            addToMapSet(importsByModule, canonicalMod, imp.imported)
            if (!symbolToModule.has(imp.imported)) {
                symbolToModule.set(imp.imported, canonicalMod)
            }
        }
    }

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return

        if (ts.isFunctionDeclaration(node) && node.name) {
            allSymbols.add(node.name.text)
        }
        else if (ts.isClassDeclaration(node) && node.name) {
            allSymbols.add(node.name.text)
        }
        else if (ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node)) {
            const key = getPropertyNameText(node.name)
            if (key) allSymbols.add(key)
        }
        else if (ts.isPropertyDeclaration(node)) {
            const key = getPropertyNameText(node.name)
            if (key) allSymbols.add(key)
        }
        else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && hasExportModifier(node.parent.parent)) {
            allSymbols.add(node.name.text)
        }
        else if (ts.isPropertyAccessExpression(node)) {
            allSymbols.add(node.name.text)
        }
        else if (ts.isCallExpression(node)) {
            const { name } = getCalleeInfo(node.expression)
            if (name) allSymbols.add(name)
        }
        else if (ts.isIdentifier(node)) {
            allSymbols.add(node.text)
        }

        ts.forEachChild(node, visit)
    }

    visit(sf)
    return { importsByModule, symbolToModule, allSymbols }
}

function buildDeadFinding(params: {
    kind: DeadContractKind
    contractName: string
    endpoint: string
    endpointKind: ContractEndpointKind
    channelRef: string
    contractFile: string
    line: number
    clientRefs: string[]
    serverRefs: string[]
}): DeadContractEndpoint {
    const {
        kind,
        contractName,
        endpoint,
        endpointKind,
        channelRef,
        contractFile,
        line,
        clientRefs,
        serverRefs,
    } = params

    let detail: string
    let fix: string

    if (kind === 'orphan-contract-endpoint') {
        detail = `Endpoint "${endpoint}" (${endpointKind}, ${channelRef}) is declared in ${contractFile}:${line} but referenced on neither the client nor the server side.`
        fix = `Remove "${endpoint}" from ${contractFile}, or add it to allowUnused if intentionally exposed for external/test consumers.`
    }
    else if (kind === 'dead-client-endpoint') {
        const plural = serverRefs.length === 1 ? '' : 's'
        detail = `Endpoint "${endpoint}" (${endpointKind}, ${channelRef}) is handled/emitted on the server (${serverRefs.length} file${plural}) but never called or listened to on the client.`
        fix = `Add a client caller/listener for "${endpoint}", remove the dead endpoint and its server usage (${serverRefs.slice(0, 3).join(', ')}), or add it to allowUnused.`
    }
    else {
        const plural = clientRefs.length === 1 ? '' : 's'
        detail = `Endpoint "${endpoint}" (${endpointKind}, ${channelRef}) is called/listened to on the client (${clientRefs.length} file${plural}) but never handled or emitted on the server.`
        fix = `Register a server handler/emitter for "${endpoint}" (${channelRef}), or remove the broken client reference (${clientRefs.slice(0, 3).join(', ')}) and contract entry.`
    }

    return {
        kind,
        contractName,
        endpoint,
        endpointKind,
        channelRef,
        contractFile,
        line,
        clientRefs,
        serverRefs,
        detail,
        fix,
    }
}

interface ContractFactCaches {
    getSourceFile: (relPath: string) => ts.SourceFile | null
    getClientReads: (relPath: string) => Set<string>
    getServerFacts: (relPath: string) => ServerFileFacts
    getRpcClientFacts: (relPath: string) => RpcClientFacts
    getRpcServerFacts: (relPath: string) => RpcServerFacts
    getEventClientFacts: (relPath: string) => EventClientFacts
    getEventServerFacts: (relPath: string) => EventServerFacts
}

function createContractFactCaches(
    normalizedContents: ReadonlyMap<string, string>,
    normToRaw: ReadonlyMap<string, string>,
    facts?: SemanticFacts,
): ContractFactCaches {
    const sourceFileCache = new Map<string, ts.SourceFile | null>()
    const clientReadsCache = new Map<string, Set<string>>()
    const serverFactsCache = new Map<string, ServerFileFacts>()
    const rpcClientFactsCache = new Map<string, RpcClientFacts>()
    const rpcServerFactsCache = new Map<string, RpcServerFacts>()
    const eventClientFactsCache = new Map<string, EventClientFacts>()
    const eventServerFactsCache = new Map<string, EventServerFacts>()

    const getSourceFile = (relPath: string): ts.SourceFile | null => {
        const cached = sourceFileCache.get(relPath)
        if (cached !== undefined) return cached
        const content = normalizedContents.get(relPath)
        if (content === undefined) {
            sourceFileCache.set(relPath, null)
            return null
        }
        const sf = getParsedSourceFile(relPath, content)
        sourceFileCache.set(relPath, sf)
        return sf
    }

    const getClientReads = (relPath: string): Set<string> => {
        let cached = clientReadsCache.get(relPath)
        if (!cached) {
            const sf = getSourceFile(relPath)
            cached = sf ? extractClientMemberReads(sf) : new Set<string>()
            clientReadsCache.set(relPath, cached)
        }
        return cached
    }

    const getServerFacts = (relPath: string): ServerFileFacts => {
        let cached = serverFactsCache.get(relPath)
        if (!cached) {
            const sf = getSourceFile(relPath)
            cached = sf
                ? extractServerFileFacts(normToRaw.get(relPath) ?? relPath, sf, facts)
                : {
                    memberReads: new Map(),
                    importedIdentReads: new Set(),
                    stringLiterals: new Set(),
                    endpointCallArg0: new Set(),
                    handlerMaps: [],
                }
            serverFactsCache.set(relPath, cached)
        }
        return cached
    }

    const getRpcClientFacts = (relPath: string): RpcClientFacts => {
        let cached = rpcClientFactsCache.get(relPath)
        if (!cached) {
            const sf = getSourceFile(relPath)
            cached = sf
                ? extractRpcClientFacts(sf)
                : { topLevelReads: new Set(), qualifiedPaths: new Set(), rpcCallLiterals: new Set() }
            rpcClientFactsCache.set(relPath, cached)
        }
        return cached
    }

    const getRpcServerFacts = (relPath: string): RpcServerFacts => {
        let cached = rpcServerFactsCache.get(relPath)
        if (!cached) {
            const sf = getSourceFile(relPath)
            cached = sf
                ? extractRpcServerFacts(sf)
                : {
                    topLevelDefs: new Set(),
                    nestedDefs: new Set(),
                    explicitNamespaces: new Set(),
                    delegatedCandidates: [],
                    dotPathLiterals: new Set(),
                    pickBareLiterals: new Set(),
                    caseLiterals: new Set(),
                }
            rpcServerFactsCache.set(relPath, cached)
        }
        return cached
    }

    const getEventClientFacts = (relPath: string): EventClientFacts => {
        let cached = eventClientFactsCache.get(relPath)
        if (!cached) {
            const sf = getSourceFile(relPath)
            cached = sf
                ? extractEventClientFacts(sf)
                : {
                    caseAndCompareLiterals: new Set(),
                    listenerCallArg0: new Set(),
                    handlerMapKeys: new Set(),
                    propertyReads: new Set(),
                }
            eventClientFactsCache.set(relPath, cached)
        }
        return cached
    }

    const getEventServerFacts = (relPath: string): EventServerFacts => {
        let cached = eventServerFactsCache.get(relPath)
        if (!cached) {
            const sf = getSourceFile(relPath)
            cached = sf
                ? extractEventServerFacts(sf)
                : {
                    propertyReads: new Set(),
                    discriminantObjects: new Set(),
                    emitCallArg0: new Set(),
                }
            eventServerFactsCache.set(relPath, cached)
        }
        return cached
    }

    return {
        getSourceFile,
        getClientReads,
        getServerFacts,
        getRpcClientFacts,
        getRpcServerFacts,
        getEventClientFacts,
        getEventServerFacts,
    }
}

function addAllToSet(target: Set<string>, source?: ReadonlySet<string>): void {
    if (!source) return
    for (const f of source) target.add(f)
}

function classifyDeadContractKind(clientCount: number, serverCount: number): DeadContractKind | undefined {
    if (clientCount === 0 && serverCount === 0) return 'orphan-contract-endpoint'
    if (clientCount === 0 && serverCount > 0) return 'dead-client-endpoint'
    if (clientCount > 0 && serverCount === 0) return 'dead-server-endpoint'
    return undefined
}

interface TableServerIndices {
    memberIndex: Map<string, Set<string>>
    identIndex: Map<string, Set<string>>
    literalIndex: Map<string, Set<string>>
    arg0Index: Map<string, Set<string>>
    handlerKeyIndex: Map<string, Set<string>>
}

function buildTableServerIndices(
    normalizedFiles: readonly string[],
    ignoredList: readonly string[],
    spec: ContractTableSpec,
    caches: ContractFactCaches,
): TableServerIndices {
    const memberIndex = new Map<string, Set<string>>()
    const identIndex = new Map<string, Set<string>>()
    const literalIndex = new Map<string, Set<string>>()
    const arg0Index = new Map<string, Set<string>>()
    const handlerKeyIndex = new Map<string, Set<string>>()

    for (const file of normalizedFiles) {
        if (isSkippedSourceFile(file) || isIgnoredFile(file, ignoredList)) continue
        if (!matchesAnyPrefix(file, spec.serverPrefixes)) continue
        const sfFacts = caches.getServerFacts(file)
        for (const [objName, props] of sfFacts.memberReads) {
            for (const prop of props) addToMapSet(memberIndex, `${objName}.${prop}`, file)
        }
        for (const ident of sfFacts.importedIdentReads) addToMapSet(identIndex, ident, file)
        for (const lit of sfFacts.stringLiterals) addToMapSet(literalIndex, lit, file)
        for (const arg0 of sfFacts.endpointCallArg0) addToMapSet(arg0Index, arg0, file)
        for (const hm of sfFacts.handlerMaps) {
            if (hm.alwaysHandlerMap || hm.contextText.includes(spec.tableExport)) {
                for (const key of hm.keys) addToMapSet(handlerKeyIndex, key, file)
            }
        }
    }

    return { memberIndex, identIndex, literalIndex, arg0Index, handlerKeyIndex }
}

function analyzeContractTableSpec(
    spec: ContractTableSpec,
    normalizedFiles: readonly string[],
    caches: ContractFactCaches,
    coveredRawChannels: Set<string>,
    deadEndpoints: DeadContractEndpoint[],
): { name: string, total: number, dead: number } {
    const contractFile = normalizePath(spec.contractFile)
    const contractSf = caches.getSourceFile(contractFile)
    const endpoints = contractSf ? parseContractTable(contractSf, spec.tableExport) : []
    const allowUnused = new Set(spec.allowUnused ?? [])
    const ignoredList = [contractFile, ...(spec.ignoreFiles ?? [])]

    for (const ep of endpoints) {
        if (ep.resolvedChannel) coveredRawChannels.add(ep.resolvedChannel)
    }

    const clientIndex = new Map<string, Set<string>>()
    for (const file of normalizedFiles) {
        if (isSkippedSourceFile(file) || isIgnoredFile(file, ignoredList)) continue
        if (!matchesAnyPrefix(file, spec.clientPrefixes)) continue
        for (const name of caches.getClientReads(file)) addToMapSet(clientIndex, name, file)
    }

    const serverIdx = buildTableServerIndices(normalizedFiles, ignoredList, spec, caches)

    let deadCount = 0
    for (const ep of endpoints) {
        if (allowUnused.has(ep.endpoint)) continue

        const clientRefs = [...(clientIndex.get(ep.endpoint) ?? [])].sort()
        const serverRefSet = new Set<string>()
        if (ep.channelObjName && ep.channelPropName) {
            addAllToSet(serverRefSet, serverIdx.memberIndex.get(`${ep.channelObjName}.${ep.channelPropName}`))
        }
        addAllToSet(serverRefSet, serverIdx.memberIndex.get(`${spec.tableExport}.${ep.endpoint}`))
        if (ep.channelIdentName) addAllToSet(serverRefSet, serverIdx.identIndex.get(ep.channelIdentName))
        if (ep.resolvedChannel) addAllToSet(serverRefSet, serverIdx.literalIndex.get(ep.resolvedChannel))
        addAllToSet(serverRefSet, serverIdx.arg0Index.get(ep.endpoint))
        addAllToSet(serverRefSet, serverIdx.handlerKeyIndex.get(ep.endpoint))

        const serverRefs = [...serverRefSet].sort()
        const kind = classifyDeadContractKind(clientRefs.length, serverRefs.length)
        if (!kind) continue

        deadCount++
        deadEndpoints.push(buildDeadFinding({
            kind,
            contractName: spec.name,
            endpoint: ep.endpoint,
            endpointKind: ep.endpointKind,
            channelRef: ep.channelRef,
            contractFile,
            line: ep.line,
            clientRefs,
            serverRefs,
        }))
    }

    return { name: spec.name, total: endpoints.length, dead: deadCount }
}

interface RpcServerIndices {
    topIndex: Map<string, Set<string>>
    nestedIndex: Map<string, Set<string>>
    dotLiteralIndex: Map<string, Set<string>>
    delegatedNsIndex: Map<string, Set<string>>
    pickBareIndex: Map<string, Set<string>>
    caseIndex: Map<string, Set<string>>
    explicitNamespaces: Set<string>
}

function recordDelegatedNamespaceCandidates(
    file: string,
    candidates: readonly DelegatedNamespaceCandidate[],
    interfaceTopKeys: ReadonlySet<string>,
    interfaceExport: string,
    delegatedNsIndex: Map<string, Set<string>>,
): void {
    for (const cand of candidates) {
        const topNs = cand.namespace.split('.')[0]
        if (!interfaceTopKeys.has(topNs)) continue
        let matchingSiblings = 0
        for (const sib of cand.siblingKeys) {
            if (interfaceTopKeys.has(sib)) matchingSiblings++
        }
        const ctxMatches = cand.contextText.includes(interfaceExport)
            || SERVER_HANDLER_VAR_RE.test(cand.contextText)
            || /\bimpl\b/i.test(cand.contextText)
        const enoughSiblings = matchingSiblings >= 2 || (interfaceTopKeys.size === 1 && matchingSiblings === 1)
        if (ctxMatches || enoughSiblings) {
            addToMapSet(delegatedNsIndex, cand.namespace, file)
        }
    }
}

function buildRpcServerIndices(
    serverFiles: readonly string[],
    interfaceTopKeys: ReadonlySet<string>,
    interfaceExport: string,
    caches: ContractFactCaches,
): RpcServerIndices {
    const topIndex = new Map<string, Set<string>>()
    const nestedIndex = new Map<string, Set<string>>()
    const dotLiteralIndex = new Map<string, Set<string>>()
    const delegatedNsIndex = new Map<string, Set<string>>()
    const pickBareIndex = new Map<string, Set<string>>()
    const caseIndex = new Map<string, Set<string>>()
    const explicitNamespaces = new Set<string>()

    for (const file of serverFiles) {
        const sfFacts = caches.getRpcServerFacts(file)
        for (const name of sfFacts.topLevelDefs) addToMapSet(topIndex, name, file)
        for (const nested of sfFacts.nestedDefs) addToMapSet(nestedIndex, nested, file)
        for (const lit of sfFacts.dotPathLiterals) addToMapSet(dotLiteralIndex, lit, file)
        for (const k of sfFacts.pickBareLiterals) addToMapSet(pickBareIndex, k, file)
        for (const k of sfFacts.caseLiterals) addToMapSet(caseIndex, k, file)
        for (const ns of sfFacts.explicitNamespaces) explicitNamespaces.add(ns)
        recordDelegatedNamespaceCandidates(file, sfFacts.delegatedCandidates, interfaceTopKeys, interfaceExport, delegatedNsIndex)
    }

    return { topIndex, nestedIndex, dotLiteralIndex, delegatedNsIndex, pickBareIndex, caseIndex, explicitNamespaces }
}

function analyzeRpcModeInterface(
    spec: RpcInterfaceSpec,
    endpoints: readonly ParsedRpcEndpoint[],
    allowUnused: ReadonlySet<string>,
    clientFiles: readonly string[],
    serverFiles: readonly string[],
    caches: ContractFactCaches,
    deadEndpoints: DeadContractEndpoint[],
): number {
    const interfaceTopKeys = new Set<string>()
    for (const ep of endpoints) {
        const top = ep.endpoint.split('.')[0]
        if (top) interfaceTopKeys.add(top)
    }

    const clientTopIndex = new Map<string, Set<string>>()
    const clientQualifiedIndex = new Map<string, Set<string>>()
    const clientLiteralIndex = new Map<string, Set<string>>()
    for (const file of clientFiles) {
        const cf = caches.getRpcClientFacts(file)
        for (const name of cf.topLevelReads) addToMapSet(clientTopIndex, name, file)
        for (const q of cf.qualifiedPaths) addToMapSet(clientQualifiedIndex, q, file)
        for (const lit of cf.rpcCallLiterals) addToMapSet(clientLiteralIndex, lit, file)
    }

    const srv = buildRpcServerIndices(serverFiles, interfaceTopKeys, spec.interfaceExport, caches)

    let deadCount = 0
    for (const ep of endpoints) {
        if (allowUnused.has(ep.endpoint)) continue

        const clientRefSet = new Set<string>()
        const serverRefSet = new Set<string>()
        if (!ep.namespace) {
            addAllToSet(clientRefSet, clientTopIndex.get(ep.endpoint))
            addAllToSet(clientRefSet, clientLiteralIndex.get(ep.endpoint))
            addAllToSet(serverRefSet, srv.topIndex.get(ep.endpoint))
        }
        else {
            addAllToSet(clientRefSet, clientQualifiedIndex.get(ep.endpoint))
            addAllToSet(clientRefSet, clientLiteralIndex.get(ep.endpoint))
            addAllToSet(serverRefSet, srv.nestedIndex.get(ep.endpoint))
            addAllToSet(serverRefSet, srv.dotLiteralIndex.get(ep.endpoint))
            // Only apply namespace delegation or bare pick/case fallback when no server file
            // explicitly enumerated that namespace as an object literal or `pick(ns, [...])`.
            if (!srv.explicitNamespaces.has(ep.namespace)) {
                addAllToSet(serverRefSet, srv.delegatedNsIndex.get(ep.namespace))
                const rootNs = ep.namespace.split('.')[0]
                if (rootNs !== ep.namespace && !srv.explicitNamespaces.has(rootNs)) {
                    addAllToSet(serverRefSet, srv.delegatedNsIndex.get(rootNs))
                }
                addAllToSet(serverRefSet, srv.pickBareIndex.get(ep.leaf))
                addAllToSet(serverRefSet, srv.caseIndex.get(ep.leaf))
            }
        }

        const clientRefs = [...clientRefSet].sort()
        const serverRefs = [...serverRefSet].sort()
        const kind = classifyDeadContractKind(clientRefs.length, serverRefs.length)
        if (!kind) continue

        deadCount++
        deadEndpoints.push(buildDeadFinding({
            kind,
            contractName: spec.name,
            endpoint: ep.endpoint,
            endpointKind: 'call',
            channelRef: `${spec.interfaceExport}.${ep.endpoint}`,
            contractFile: ep.sourceFile,
            line: ep.line,
            clientRefs,
            serverRefs,
        }))
    }
    return deadCount
}

function analyzeEventsModeInterface(
    spec: RpcInterfaceSpec,
    endpoints: readonly ParsedRpcEndpoint[],
    allowUnused: ReadonlySet<string>,
    clientFiles: readonly string[],
    serverFiles: readonly string[],
    caches: ContractFactCaches,
    deadEndpoints: DeadContractEndpoint[],
): number {
    const clientCaseIndex = new Map<string, Set<string>>()
    const clientListenArg0Index = new Map<string, Set<string>>()
    const clientHandlerKeyIndex = new Map<string, Set<string>>()
    const clientPropReadIndex = new Map<string, Set<string>>()

    for (const file of clientFiles) {
        const cf = caches.getEventClientFacts(file)
        for (const v of cf.caseAndCompareLiterals) addToMapSet(clientCaseIndex, v, file)
        for (const v of cf.listenerCallArg0) addToMapSet(clientListenArg0Index, v, file)
        for (const v of cf.handlerMapKeys) addToMapSet(clientHandlerKeyIndex, v, file)
        for (const v of cf.propertyReads) addToMapSet(clientPropReadIndex, v, file)
    }

    const serverPropReadIndex = new Map<string, Set<string>>()
    const serverDiscriminantIndex = new Map<string, Set<string>>()
    const serverEmitArg0Index = new Map<string, Set<string>>()

    for (const file of serverFiles) {
        const sfFacts = caches.getEventServerFacts(file)
        for (const v of sfFacts.propertyReads) addToMapSet(serverPropReadIndex, v, file)
        for (const v of sfFacts.discriminantObjects) addToMapSet(serverDiscriminantIndex, v, file)
        for (const v of sfFacts.emitCallArg0) addToMapSet(serverEmitArg0Index, v, file)
    }

    let deadCount = 0
    for (const ep of endpoints) {
        if (allowUnused.has(ep.endpoint)) continue

        const clientRefSet = new Set<string>()
        const serverRefSet = new Set<string>()
        addAllToSet(clientRefSet, clientCaseIndex.get(ep.endpoint))
        addAllToSet(clientRefSet, clientListenArg0Index.get(ep.endpoint))
        addAllToSet(clientRefSet, clientHandlerKeyIndex.get(ep.endpoint))
        if (!ep.isDiscriminatedUnion) addAllToSet(clientRefSet, clientPropReadIndex.get(ep.endpoint))

        addAllToSet(serverRefSet, serverDiscriminantIndex.get(ep.endpoint))
        addAllToSet(serverRefSet, serverEmitArg0Index.get(ep.endpoint))
        addAllToSet(serverRefSet, serverPropReadIndex.get(ep.endpoint))

        const clientRefs = [...clientRefSet].sort()
        const serverRefs = [...serverRefSet].sort()
        const kind = classifyDeadContractKind(clientRefs.length, serverRefs.length)
        if (!kind) continue

        deadCount++
        deadEndpoints.push(buildDeadFinding({
            kind,
            contractName: spec.name,
            endpoint: ep.endpoint,
            endpointKind: 'push',
            channelRef: `${spec.interfaceExport}.${ep.endpoint}`,
            contractFile: ep.sourceFile,
            line: ep.line,
            clientRefs,
            serverRefs,
        }))
    }
    return deadCount
}

function analyzeRpcInterfaceSpec(
    spec: RpcInterfaceSpec,
    normalizedFiles: readonly string[],
    normalizedContents: ReadonlyMap<string, string>,
    normToRaw: ReadonlyMap<string, string>,
    caches: ContractFactCaches,
    deadEndpoints: DeadContractEndpoint[],
    facts?: SemanticFacts,
): { name: string, total: number, dead: number } {
    const { endpoints } = parseRpcInterface(spec, caches.getSourceFile, normalizedContents, facts, normToRaw)
    const allowUnused = new Set(spec.allowUnused ?? [])
    const allServerPrefixes = [...spec.serverPrefixes, ...(spec.serverFiles ?? [])]
    // Note: Do NOT auto-ignore contractFile/resolvedFile for TS interfaces/type aliases:
    // type declarations are already skipped by `isSkippedAstSubtree`, and real codebases
    // frequently co-locate `export interface HostEvents` with the runtime emitter (`host.ts`).
    const ignoredList = [...(spec.ignoreFiles ?? [])]

    const clientFiles: string[] = []
    const serverFiles: string[] = []
    for (const file of normalizedFiles) {
        if (isSkippedSourceFile(file) || isIgnoredFile(file, ignoredList)) continue
        if (matchesAnyPrefix(file, allServerPrefixes)) serverFiles.push(file)
        else if (matchesAnyPrefix(file, spec.clientPrefixes)) clientFiles.push(file)
    }

    const deadCount = spec.mode === 'rpc'
        ? analyzeRpcModeInterface(spec, endpoints, allowUnused, clientFiles, serverFiles, caches, deadEndpoints)
        : analyzeEventsModeInterface(spec, endpoints, allowUnused, clientFiles, serverFiles, caches, deadEndpoints)

    return { name: spec.name, total: endpoints.length, dead: deadCount }
}

interface RawChannelEntry {
    channel: string
    endpointKind: ContractEndpointKind
    firstFile: string
    firstLine: number
    clientRefs: Set<string>
    serverRefs: Set<string>
}

function discoverExposedIpcBridges(
    normalizedFiles: readonly string[],
    normalizedContents: ReadonlyMap<string, string>,
    normToRaw: ReadonlyMap<string, string>,
    caches: ContractFactCaches,
    facts?: SemanticFacts,
): Set<string> {
    const exposedBridgeNames = new Set<string>()
    for (const file of normalizedFiles) {
        if (isSkippedSourceFile(file)) continue
        const content = normalizedContents.get(file)
        if (!content || !content.includes('exposeInMainWorld')) continue
        const sf = caches.getSourceFile(file)
        if (!sf) continue
        for (const name of extractExposedIpcBridgeNames(normToRaw.get(file) ?? file, sf, facts)) {
            exposedBridgeNames.add(name)
        }
    }
    return exposedBridgeNames
}

function collectRawIpcChannels(
    normalizedFiles: readonly string[],
    exposedBridgeNames: ReadonlySet<string>,
    coveredRawChannels: ReadonlySet<string>,
    caches: ContractFactCaches,
): {
    rawChannels: Map<string, RawChannelEntry>
    secondaryServerByChannel: Map<string, Set<string>>
    devOnlyServerByChannel: Map<string, Set<string>>
} {
    const rawChannels = new Map<string, RawChannelEntry>()
    const secondaryServerByChannel = new Map<string, Set<string>>()
    const devOnlyServerByChannel = new Map<string, Set<string>>()

    for (const file of normalizedFiles) {
        if (isSkippedSourceFile(file)) continue
        const sf = caches.getSourceFile(file)
        if (!sf) continue
        const rawFacts = extractRawElectronIpc(sf, file, exposedBridgeNames)

        for (const occ of rawFacts.primary) {
            if (coveredRawChannels.has(occ.channel)) continue
            if (occ.side === 'server' && occ.devOnly) {
                addToMapSet(devOnlyServerByChannel, occ.channel, occ.file)
                continue
            }
            let entry = rawChannels.get(occ.channel)
            if (!entry) {
                entry = {
                    channel: occ.channel,
                    endpointKind: occ.endpointKind,
                    firstFile: occ.file,
                    firstLine: occ.line,
                    clientRefs: new Set(),
                    serverRefs: new Set(),
                }
                rawChannels.set(occ.channel, entry)
            }
            if (occ.side === 'client') entry.clientRefs.add(occ.file)
            else entry.serverRefs.add(occ.file)
        }

        for (const ch of rawFacts.secondaryServerChannels) {
            if (!coveredRawChannels.has(ch)) addToMapSet(secondaryServerByChannel, ch, file)
        }
    }

    return { rawChannels, secondaryServerByChannel, devOnlyServerByChannel }
}

function analyzeRawElectronIpc(
    normalizedFiles: readonly string[],
    normalizedContents: ReadonlyMap<string, string>,
    normToRaw: ReadonlyMap<string, string>,
    coveredRawChannels: ReadonlySet<string>,
    caches: ContractFactCaches,
    deadEndpoints: DeadContractEndpoint[],
    facts?: SemanticFacts,
): { name: string, total: number, dead: number } | null {
    const exposedBridgeNames = discoverExposedIpcBridges(normalizedFiles, normalizedContents, normToRaw, caches, facts)
    const { rawChannels, secondaryServerByChannel, devOnlyServerByChannel } = collectRawIpcChannels(
        normalizedFiles,
        exposedBridgeNames,
        coveredRawChannels,
        caches,
    )
    if (rawChannels.size === 0) return null

    let rawDead = 0
    for (const entry of rawChannels.values()) {
        // Attach dev-only server handlers/emitters when a client calls/listens on that channel.
        if (entry.serverRefs.size === 0 && entry.clientRefs.size > 0) {
            addAllToSet(entry.serverRefs, devOnlyServerByChannel.get(entry.channel))
        }
        // Attach secondary server emitters (e.g. `wc.postMessage('ch', ...)` / `e.sender.send('ch', ...)`)
        // only when a primary client listener already exists for that channel.
        if (entry.serverRefs.size === 0 && entry.clientRefs.size > 0 && entry.endpointKind === 'push') {
            addAllToSet(entry.serverRefs, secondaryServerByChannel.get(entry.channel))
        }

        const clientRefs = [...entry.clientRefs].sort()
        const serverRefs = [...entry.serverRefs].sort()
        const kind: DeadContractKind | undefined = clientRefs.length === 0 && serverRefs.length > 0
            ? 'dead-client-endpoint'
            : clientRefs.length > 0 && serverRefs.length === 0
                ? 'dead-server-endpoint'
                : undefined
        if (!kind) continue

        rawDead++
        deadEndpoints.push(buildDeadFinding({
            kind,
            contractName: 'electron-raw-ipc',
            endpoint: entry.channel,
            endpointKind: entry.endpointKind,
            channelRef: entry.channel,
            contractFile: entry.firstFile,
            line: entry.firstLine,
            clientRefs,
            serverRefs,
        }))
    }

    return { name: 'electron-raw-ipc', total: rawChannels.size, dead: rawDead }
}

interface ResolvedParityMember {
    id: string
    file: string
    facts: ParityMemberFacts
}

function collectRequiredParityGaps(
    group: ParityGroupSpec,
    resolvedMembers: readonly ResolvedParityMember[],
    coveredSymbols: Set<string>,
    parityGaps: ParityGap[],
): void {
    for (const sym of group.requiredSymbols ?? []) {
        coveredSymbols.add(sym)
        const presentIn: string[] = []
        const missingIn: Array<{ id: string, file: string }> = []
        const moduleVotes = new Map<string, number>()

        for (const m of resolvedMembers) {
            if (m.facts.allSymbols.has(sym)) {
                presentIn.push(m.id)
                const mod = m.facts.symbolToModule.get(sym)
                if (mod) moduleVotes.set(mod, (moduleVotes.get(mod) ?? 0) + 1)
            }
            else {
                missingIn.push({ id: m.id, file: m.file })
            }
        }
        if (missingIn.length === 0) continue

        let sourceModule: string | undefined
        let bestCount = 0
        for (const [mod, count] of moduleVotes) {
            if (count > bestCount) {
                bestCount = count
                sourceModule = mod
            }
        }
        presentIn.sort()
        missingIn.sort((a, b) => a.id.localeCompare(b.id))
        const missingList = missingIn.map(m => `${m.id} (${m.file})`).join(', ')
        parityGaps.push({
            groupName: group.name,
            symbol: sym,
            sourceModule,
            presentIn,
            missingIn,
            detail: `Required contract symbol "${sym}" in parity group "${group.name}" is present in ${presentIn.length}/${resolvedMembers.length} members and missing in: ${missingList}.`,
            fix: sourceModule
                ? `Import and use "${sym}" from "${sourceModule}" (or implement equivalent handling) in: ${missingList}.`
                : `Adopt or implement "${sym}" consistently in: ${missingList}.`,
        })
    }
}

function collectConsensusParityGaps(
    group: ParityGroupSpec,
    resolvedMembers: readonly ResolvedParityMember[],
    coveredSymbols: ReadonlySet<string>,
    parityGaps: ParityGap[],
): void {
    const threshold = group.consensusThreshold ?? 0.65
    const minConsensusCount = Math.max(3, Math.ceil(resolvedMembers.length * threshold))
    if (resolvedMembers.length < 3 || minConsensusCount >= resolvedMembers.length) return

    const moduleImporters = new Map<string, Set<string>>()
    const symbolImporters = new Map<string, { sourceModule: string, symbol: string, members: Set<string> }>()

    for (const m of resolvedMembers) {
        for (const [mod, syms] of m.facts.importsByModule) {
            addToMapSet(moduleImporters, mod, m.id)
            for (const sym of syms) {
                if (GENERIC_PARITY_HELPERS.has(sym) || coveredSymbols.has(sym)) continue
                const key = `${mod}::${sym}`
                let entry = symbolImporters.get(key)
                if (!entry) {
                    entry = { sourceModule: mod, symbol: sym, members: new Set() }
                    symbolImporters.set(key, entry)
                }
                entry.members.add(m.id)
            }
        }
    }

    for (const entry of symbolImporters.values()) {
        const modCount = moduleImporters.get(entry.sourceModule)?.size ?? 0
        if (modCount < 3 || entry.members.size < minConsensusCount || entry.members.size >= resolvedMembers.length) continue

        const presentIn = [...entry.members].sort()
        const missingIn = resolvedMembers
            .filter(m => !entry.members.has(m.id))
            .map(m => ({ id: m.id, file: m.file }))
            .sort((a, b) => a.id.localeCompare(b.id))
        const missingList = missingIn.map(m => `${m.id} (${m.file})`).join(', ')

        parityGaps.push({
            groupName: group.name,
            symbol: entry.symbol,
            sourceModule: entry.sourceModule,
            presentIn,
            missingIn,
            detail: `Shared contract symbol "${entry.symbol}" (from "${entry.sourceModule}") is used by ${presentIn.length}/${resolvedMembers.length} members of "${group.name}" (${presentIn.join(', ')}) but missing in: ${missingList}.`,
            fix: `Verify whether ${missingList} should also import and apply "${entry.symbol}" from "${entry.sourceModule}" to stay consistent with sibling implementations.`,
        })
    }
}

function analyzeParityGroups(
    parityGroups: readonly ParityGroupSpec[],
    normToRaw: ReadonlyMap<string, string>,
    caches: ContractFactCaches,
    facts?: SemanticFacts,
): ParityGap[] {
    const parityGaps: ParityGap[] = []
    for (const group of parityGroups) {
        const resolvedMembers: ResolvedParityMember[] = []
        for (const member of group.members) {
            const normFile = normalizePath(member.file)
            const sf = caches.getSourceFile(normFile)
            if (!sf) continue
            resolvedMembers.push({
                id: member.id,
                file: normFile,
                facts: extractParityMemberFacts(sf, normFile, normToRaw.get(normFile) ?? normFile, facts),
            })
        }
        if (resolvedMembers.length < 2) continue

        const coveredSymbols = new Set<string>()
        collectRequiredParityGaps(group, resolvedMembers, coveredSymbols, parityGaps)
        collectConsensusParityGaps(group, resolvedMembers, coveredSymbols, parityGaps)
    }

    parityGaps.sort((a, b) =>
        a.groupName.localeCompare(b.groupName)
        || a.missingIn.length - b.missingIn.length
        || a.symbol.localeCompare(b.symbol)
        || (a.sourceModule ?? '').localeCompare(b.sourceModule ?? ''),
    )
    return parityGaps
}

export function analyzeContracts(params: {
    files: readonly string[]
    fileContents: ReadonlyMap<string, string>
    config?: ContractGraphConfig
    facts?: SemanticFacts
}): ContractGraphReport {
    const config = params.config ?? {}
    const facts = params.facts
    const tables = config.tables ?? []
    const rpcInterfaces = config.rpcInterfaces ?? []
    const parityGroups = config.parityGroups ?? []
    const scanRawElectronIpc = config.scanRawElectronIpc !== false

    // Normalize file paths and build normalized content lookup.
    const normalizedFiles: string[] = []
    const normalizedContents = new Map<string, string>()
    const normToRaw = new Map<string, string>()
    for (const [rawPath, content] of params.fileContents) {
        const norm = normalizePath(rawPath)
        normalizedContents.set(norm, content)
        normToRaw.set(norm, rawPath)
    }
    const seenFiles = new Set<string>()
    for (const rawPath of params.files) {
        const norm = normalizePath(rawPath)
        if (!seenFiles.has(norm)) {
            seenFiles.add(norm)
            normalizedFiles.push(norm)
        }
    }

    const caches = createContractFactCaches(normalizedContents, normToRaw, facts)
    const deadEndpoints: DeadContractEndpoint[] = []
    const byContract: Array<{ name: string, total: number, dead: number }> = []
    const coveredRawChannels = new Set<string>()

    // 1. Configured Contract Tables
    for (const spec of tables) {
        byContract.push(analyzeContractTableSpec(spec, normalizedFiles, caches, coveredRawChannels, deadEndpoints))
    }

    // 2. Configured TypeScript RPC / Event Interfaces
    for (const spec of rpcInterfaces) {
        byContract.push(analyzeRpcInterfaceSpec(spec, normalizedFiles, normalizedContents, normToRaw, caches, deadEndpoints, facts))
    }

    // 3. Zero-config Raw Electron IPC pairing
    if (scanRawElectronIpc) {
        const rawSummary = analyzeRawElectronIpc(normalizedFiles, normalizedContents, normToRaw, coveredRawChannels, caches, deadEndpoints, facts)
        if (rawSummary) byContract.push(rawSummary)
    }

    // 4. Sibling Implementation Parity Matrix
    const parityGaps = analyzeParityGroups(parityGroups, normToRaw, caches, facts)

    deadEndpoints.sort((a, b) =>
        a.contractName.localeCompare(b.contractName)
        || a.kind.localeCompare(b.kind)
        || a.contractFile.localeCompare(b.contractFile)
        || a.line - b.line
        || a.endpoint.localeCompare(b.endpoint),
    )

    const totalEndpoints = byContract.reduce((sum, c) => sum + c.total, 0)
    return {
        totalEndpoints,
        deadEndpoints,
        byContract,
        parityGaps,
    }
}
