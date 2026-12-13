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

export interface ContractGraphConfig {
    tables?: readonly ContractTableSpec[]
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
}

export const EMPTY_CONTRACT_REPORT: ContractGraphReport = {
    totalEndpoints: 0,
    deadEndpoints: [],
    byContract: [],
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
}

interface RawIpcFileFacts {
    primary: RawIpcOccurrence[]
    /** Secondary server emissions like `wc.postMessage('ch', ...)` or `e.sender.send('ch', ...)`. */
    secondaryServerChannels: Set<string>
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

function scriptKindForFile(relPath: string): ts.ScriptKind {
    if (relPath.endsWith('.tsx')) return ts.ScriptKind.TSX
    if (relPath.endsWith('.jsx')) return ts.ScriptKind.JSX
    if (relPath.endsWith('.js') || relPath.endsWith('.mjs') || relPath.endsWith('.cjs')) return ts.ScriptKind.JS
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

function hasExportModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return !!mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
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

function extractImportAliases(sf: ts.SourceFile): { aliasToOriginal: Map<string, string>, importedLocals: Set<string> } {
    const aliasToOriginal = new Map<string, string>()
    const importedLocals = new Set<string>()
    for (const stmt of sf.statements) {
        if (!ts.isImportDeclaration(stmt) || !stmt.importClause) continue
        if (stmt.importClause.isTypeOnly) continue
        const bindings = stmt.importClause.namedBindings
        if (bindings && ts.isNamedImports(bindings)) {
            for (const el of bindings.elements) {
                if (el.isTypeOnly) continue
                const local = el.name.text
                const original = el.propertyName ? el.propertyName.text : local
                importedLocals.add(local)
                aliasToOriginal.set(local, original)
            }
        }
    }
    return { aliasToOriginal, importedLocals }
}

/**
 * Parse a contract table file (`export const BRIDGE = { ... }`) into structured endpoints.
 * Also resolves channel references against same-file string dictionaries (`export const IPC = { ... }`)
 * and same-file string constants.
 */
function parseContractTable(sf: ts.SourceFile, tableExport: string): ParsedEndpoint[] {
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
            if (isExported) {
                exportedNameToLocal.set(varName, varName)
            }
            const init = unwrapObjectContainer(decl.initializer)
            const strVal = getStringLiteralValue(init)
            if (strVal !== undefined) {
                stringConsts.set(varName, strVal)
                continue
            }
            if (ts.isObjectLiteralExpression(init)) {
                objectLiterals.set(varName, init)
                const strMap = new Map<string, string>()
                for (const prop of init.properties) {
                    if (!ts.isPropertyAssignment(prop)) continue
                    const key = getPropertyNameText(prop.name)
                    if (!key) continue
                    const val = getStringLiteralValue(unwrapExpr(prop.initializer))
                    if (val !== undefined) {
                        strMap.set(key, val)
                    }
                }
                if (strMap.size > 0) {
                    constMaps.set(varName, strMap)
                }
            }
        }
    }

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
            const endpoint = getPropertyNameText(prop.name)
            if (!endpoint || seenEndpoints.has(endpoint)) continue
            const init = unwrapExpr(prop.initializer)
            if (!ts.isArrayLiteralExpression(init) || init.elements.length < 2) continue

            const rawKind = getStringLiteralValue(unwrapExpr(init.elements[0]))
            if (!rawKind) continue
            const endpointKind = normalizeEndpointKind(rawKind)
            if (!endpointKind) continue

            const channelNode = unwrapExpr(init.elements[1])
            const line = sf.getLineAndCharacterOfPosition(prop.getStart(sf)).line + 1

            let channelRef = channelNode.getText(sf)
            let channelObjName: string | undefined
            let channelPropName: string | undefined
            let channelIdentName: string | undefined
            let resolvedChannel: string | undefined

            const literalChannel = getStringLiteralValue(channelNode)
            if (literalChannel !== undefined) {
                channelRef = literalChannel
                resolvedChannel = literalChannel
            }
            else if (ts.isPropertyAccessExpression(channelNode)) {
                channelPropName = channelNode.name.text
                const base = unwrapExpr(channelNode.expression)
                if (ts.isIdentifier(base)) {
                    channelObjName = base.text
                    resolvedChannel = constMaps.get(channelObjName)?.get(channelPropName)
                }
                else if (ts.isPropertyAccessExpression(base)) {
                    channelObjName = base.name.text
                    resolvedChannel = constMaps.get(channelObjName)?.get(channelPropName)
                }
            }
            else if (ts.isElementAccessExpression(channelNode) && channelNode.argumentExpression) {
                const propKey = getStringLiteralValue(unwrapExpr(channelNode.argumentExpression))
                const base = unwrapExpr(channelNode.expression)
                if (propKey !== undefined && ts.isIdentifier(base)) {
                    channelObjName = base.text
                    channelPropName = propKey
                    resolvedChannel = constMaps.get(channelObjName)?.get(channelPropName)
                }
            }
            else if (ts.isIdentifier(channelNode)) {
                channelIdentName = channelNode.text
                resolvedChannel = stringConsts.get(channelIdentName)
            }

            seenEndpoints.add(endpoint)
            endpoints.push({
                endpoint,
                endpointKind,
                line,
                channelRef,
                channelObjName,
                channelPropName,
                channelIdentName,
                resolvedChannel,
            })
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

/**
 * Extract all server-side contract references from a single file:
 *   - Channel dictionary reads (`IPC.fooBar`, `IPC['fooBar']`, `const { fooBar } = IPC`)
 *   - Direct contract table reads (`BRIDGE.foo`)
 *   - Imported channel constant identifier references
 *   - Runtime channel string literals (`'ns:foo-bar'`)
 *   - Helper registration/emission calls passing endpoint name as arg0 (`handle('foo', fn)`)
 *   - Object literal handler maps (`registerBridge({ foo: async () => ... })`)
 */
function extractServerFileFacts(sf: ts.SourceFile): ServerFileFacts {
    const { aliasToOriginal, importedLocals } = extractImportAliases(sf)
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
            if (key !== undefined) {
                recordMemberRead(node.expression, key)
            }
        }
        else if (
            ts.isVariableDeclaration(node)
            && ts.isObjectBindingPattern(node.name)
            && node.initializer
        ) {
            const init = unwrapExpr(node.initializer)
            if (ts.isIdentifier(init) || ts.isPropertyAccessExpression(init)) {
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
        }
        else if (ts.isIdentifier(node)) {
            if (importedLocals.has(node.text)) {
                const parent = node.parent
                const isPropName = parent && (
                    (ts.isPropertyAccessExpression(parent) && parent.name === node)
                    || (ts.isPropertyAssignment(parent) && parent.name === node)
                    || (ts.isMethodDeclaration(parent) && parent.name === node)
                )
                if (!isPropName) {
                    importedIdentReads.add(resolveObjName(node.text))
                }
            }
        }
        else if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
            const parent = node.parent
            if (
                parent
                && (
                    ts.isCallExpression(parent)
                    || ts.isPropertyAssignment(parent)
                    || ts.isVariableDeclaration(parent)
                    || ts.isArrayLiteralExpression(parent)
                    || ts.isBinaryExpression(parent)
                    || ts.isCaseClause(parent)
                    || ts.isComputedPropertyName(parent)
                    || ts.isReturnStatement(parent)
                )
            ) {
                stringLiterals.add(node.text)
            }
        }
        else if (ts.isCallExpression(node)) {
            const { receiver, name } = getCalleeInfo(node.expression)
            const excludedReceiver = receiver !== undefined && NON_IPC_RECEIVERS.has(receiver)
            const excludedDirect = receiver === undefined && name !== undefined && NON_IPC_DIRECT_CALLEES.has(name)
            if (!excludedReceiver && !excludedDirect && node.arguments.length >= 1) {
                const firstArg = getStringLiteralValue(unwrapExpr(node.arguments[0]))
                if (firstArg !== undefined) {
                    if (node.arguments.length >= 2 || (name !== undefined && IPC_SINGLE_ARG_VERB_RE.test(name))) {
                        endpointCallArg0.add(firstArg)
                    }
                }
            }
        }
        else if (ts.isObjectLiteralExpression(node)) {
            const wrapped = unwrapParentExpressionWrapper(node)
            const parent = wrapped.parent
            if (parent && ts.isCallExpression(parent) && parent.arguments.includes(wrapped as ts.Expression)) {
                const { receiver, name } = getCalleeInfo(parent.expression)
                const excludedReceiver = receiver !== undefined && NON_IPC_RECEIVERS.has(receiver)
                const excludedDirect = receiver === undefined && name !== undefined && NON_IPC_DIRECT_CALLEES.has(name)
                if (!excludedReceiver && !excludedDirect) {
                    const isExplicitReg = (name !== undefined && SERVER_HANDLER_CALL_RE.test(name))
                        || (receiver !== undefined && SERVER_HANDLER_VAR_RE.test(receiver))
                    const keys = extractHandlerMapKeys(node, !isExplicitReg)
                    if (keys.size > 0) {
                        handlerMaps.push({
                            keys,
                            contextText: `${receiver ?? ''} ${name ?? ''}`,
                            alwaysHandlerMap: true,
                        })
                    }
                }
            }
            else if (parent && ts.isVariableDeclaration(parent) && parent.initializer === wrapped) {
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

/**
 * Scan a file for zero-config raw Electron IPC calls using string literal channels.
 */
function extractRawElectronIpc(sf: ts.SourceFile, relPath: string): RawIpcFileFacts {
    const primary: RawIpcOccurrence[] = []
    const secondaryServerChannels = new Set<string>()

    function visit(node: ts.Node): void {
        if (isSkippedAstSubtree(node)) return

        if (
            ts.isCallExpression(node)
            && ts.isPropertyAccessExpression(node.expression)
            && node.arguments.length >= 1
        ) {
            const channel = getStringLiteralValue(unwrapExpr(node.arguments[0]))
            if (channel !== undefined) {
                const method = node.expression.name.text
                const receiver = unwrapExpr(node.expression.expression)
                const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1

                if (ts.isIdentifier(receiver) && receiver.text === 'ipcMain') {
                    if (method === 'handle' || method === 'handleOnce') {
                        primary.push({ channel, side: 'server', endpointKind: 'call', file: relPath, line })
                    }
                    else if (method === 'on' || method === 'once') {
                        primary.push({ channel, side: 'server', endpointKind: 'send', file: relPath, line })
                    }
                }
                else if (ts.isIdentifier(receiver) && receiver.text === 'ipcRenderer') {
                    if (method === 'invoke' || method === 'sendSync') {
                        primary.push({ channel, side: 'client', endpointKind: 'call', file: relPath, line })
                    }
                    else if (method === 'send' || method === 'postMessage') {
                        primary.push({ channel, side: 'client', endpointKind: 'send', file: relPath, line })
                    }
                    else if (method === 'on' || method === 'once') {
                        primary.push({ channel, side: 'client', endpointKind: 'push', file: relPath, line })
                    }
                }
                else if (
                    (method === 'send' || method === 'postMessage')
                    && (
                        (ts.isPropertyAccessExpression(receiver) && receiver.name.text === 'webContents')
                        || (ts.isIdentifier(receiver) && receiver.text === 'webContents')
                    )
                ) {
                    primary.push({ channel, side: 'server', endpointKind: 'push', file: relPath, line })
                }
                else if (method === 'send' || method === 'postMessage') {
                    const rootName = ts.isIdentifier(receiver)
                        ? receiver.text
                        : ts.isPropertyAccessExpression(receiver) && ts.isIdentifier(receiver.expression)
                            ? receiver.expression.text
                            : undefined
                    if (!rootName || !DOM_POSTMESSAGE_RECEIVERS.has(rootName)) {
                        secondaryServerChannels.add(channel)
                    }
                }
            }
        }

        ts.forEachChild(node, visit)
    }

    visit(sf)
    return { primary, secondaryServerChannels }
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

export function analyzeContracts(params: {
    files: readonly string[]
    fileContents: ReadonlyMap<string, string>
    config?: ContractGraphConfig
}): ContractGraphReport {
    const config = params.config ?? {}
    const tables = config.tables ?? []
    const scanRawElectronIpc = config.scanRawElectronIpc !== false

    // Normalize file paths and build normalized content lookup.
    const normalizedFiles: string[] = []
    const normalizedContents = new Map<string, string>()
    for (const [rawPath, content] of params.fileContents) {
        normalizedContents.set(normalizePath(rawPath), content)
    }
    const seenFiles = new Set<string>()
    for (const rawPath of params.files) {
        const norm = normalizePath(rawPath)
        if (!seenFiles.has(norm)) {
            seenFiles.add(norm)
            normalizedFiles.push(norm)
        }
    }

    // Lazy per-file AST and fact caches (shared across all tables & raw IPC scan).
    const sourceFileCache = new Map<string, ts.SourceFile | null>()
    const clientReadsCache = new Map<string, Set<string>>()
    const serverFactsCache = new Map<string, ServerFileFacts>()

    function getSourceFile(relPath: string): ts.SourceFile | null {
        const cached = sourceFileCache.get(relPath)
        if (cached !== undefined) return cached
        const content = normalizedContents.get(relPath)
        if (content === undefined) {
            sourceFileCache.set(relPath, null)
            return null
        }
        const sf = ts.createSourceFile(relPath, content, ts.ScriptTarget.Latest, true, scriptKindForFile(relPath))
        sourceFileCache.set(relPath, sf)
        return sf
    }

    function getClientReads(relPath: string): Set<string> {
        let cached = clientReadsCache.get(relPath)
        if (!cached) {
            const sf = getSourceFile(relPath)
            cached = sf ? extractClientMemberReads(sf) : new Set<string>()
            clientReadsCache.set(relPath, cached)
        }
        return cached
    }

    function getServerFacts(relPath: string): ServerFileFacts {
        let cached = serverFactsCache.get(relPath)
        if (!cached) {
            const sf = getSourceFile(relPath)
            cached = sf
                ? extractServerFileFacts(sf)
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

    const deadEndpoints: DeadContractEndpoint[] = []
    const byContract: Array<{ name: string, total: number, dead: number }> = []
    const coveredRawChannels = new Set<string>()

    // 1. Configured Contract Tables
    for (const spec of tables) {
        const contractFile = normalizePath(spec.contractFile)
        const contractSf = getSourceFile(contractFile)
        const endpoints = contractSf ? parseContractTable(contractSf, spec.tableExport) : []
        const allowUnused = new Set(spec.allowUnused ?? [])
        const ignoredList = [contractFile, ...(spec.ignoreFiles ?? [])]

        for (const ep of endpoints) {
            if (ep.resolvedChannel) coveredRawChannels.add(ep.resolvedChannel)
        }

        // Build inverted client index for this table's clientPrefixes.
        const clientIndex = new Map<string, Set<string>>()
        for (const file of normalizedFiles) {
            if (isSkippedSourceFile(file) || isIgnoredFile(file, ignoredList)) continue
            if (!matchesAnyPrefix(file, spec.clientPrefixes)) continue
            const reads = getClientReads(file)
            for (const name of reads) {
                addToMapSet(clientIndex, name, file)
            }
        }

        // Build inverted server indices for this table's serverPrefixes.
        const serverMemberIndex = new Map<string, Set<string>>() // `${objName}.${propName}` -> files
        const serverIdentIndex = new Map<string, Set<string>>() // ident -> files
        const serverLiteralIndex = new Map<string, Set<string>>() // literal -> files
        const serverArg0Index = new Map<string, Set<string>>() // endpointName -> files
        const serverHandlerKeyIndex = new Map<string, Set<string>>() // endpointName -> files

        for (const file of normalizedFiles) {
            if (isSkippedSourceFile(file) || isIgnoredFile(file, ignoredList)) continue
            if (!matchesAnyPrefix(file, spec.serverPrefixes)) continue
            const facts = getServerFacts(file)
            for (const [objName, props] of facts.memberReads) {
                for (const prop of props) {
                    addToMapSet(serverMemberIndex, `${objName}.${prop}`, file)
                }
            }
            for (const ident of facts.importedIdentReads) {
                addToMapSet(serverIdentIndex, ident, file)
            }
            for (const lit of facts.stringLiterals) {
                addToMapSet(serverLiteralIndex, lit, file)
            }
            for (const arg0 of facts.endpointCallArg0) {
                addToMapSet(serverArg0Index, arg0, file)
            }
            for (const hm of facts.handlerMaps) {
                if (hm.alwaysHandlerMap || hm.contextText.includes(spec.tableExport)) {
                    for (const key of hm.keys) {
                        addToMapSet(serverHandlerKeyIndex, key, file)
                    }
                }
            }
        }

        let deadCount = 0
        for (const ep of endpoints) {
            if (allowUnused.has(ep.endpoint)) continue

            const clientRefs = [...(clientIndex.get(ep.endpoint) ?? [])].sort()

            const serverRefSet = new Set<string>()
            const addAll = (set?: Set<string>) => {
                if (!set) return
                for (const f of set) serverRefSet.add(f)
            }

            if (ep.channelObjName && ep.channelPropName) {
                addAll(serverMemberIndex.get(`${ep.channelObjName}.${ep.channelPropName}`))
            }
            addAll(serverMemberIndex.get(`${spec.tableExport}.${ep.endpoint}`))
            if (ep.channelIdentName) {
                addAll(serverIdentIndex.get(ep.channelIdentName))
            }
            if (ep.resolvedChannel) {
                addAll(serverLiteralIndex.get(ep.resolvedChannel))
            }
            addAll(serverArg0Index.get(ep.endpoint))
            addAll(serverHandlerKeyIndex.get(ep.endpoint))

            const serverRefs = [...serverRefSet].sort()

            let kind: DeadContractKind | undefined
            if (clientRefs.length === 0 && serverRefs.length === 0) {
                kind = 'orphan-contract-endpoint'
            }
            else if (clientRefs.length === 0 && serverRefs.length > 0) {
                kind = 'dead-client-endpoint'
            }
            else if (clientRefs.length > 0 && serverRefs.length === 0) {
                kind = 'dead-server-endpoint'
            }

            if (kind) {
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
        }

        byContract.push({
            name: spec.name,
            total: endpoints.length,
            dead: deadCount,
        })
    }

    // 2. Zero-config Raw Electron IPC pairing
    if (scanRawElectronIpc) {
        interface RawChannelEntry {
            channel: string
            endpointKind: ContractEndpointKind
            firstFile: string
            firstLine: number
            clientRefs: Set<string>
            serverRefs: Set<string>
        }

        const rawChannels = new Map<string, RawChannelEntry>()
        const secondaryServerByChannel = new Map<string, Set<string>>()

        for (const file of normalizedFiles) {
            if (isSkippedSourceFile(file)) continue
            const sf = getSourceFile(file)
            if (!sf) continue
            const facts = extractRawElectronIpc(sf, file)

            for (const occ of facts.primary) {
                if (coveredRawChannels.has(occ.channel)) continue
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
                if (occ.side === 'client') {
                    entry.clientRefs.add(occ.file)
                }
                else {
                    entry.serverRefs.add(occ.file)
                }
            }

            for (const ch of facts.secondaryServerChannels) {
                if (coveredRawChannels.has(ch)) continue
                addToMapSet(secondaryServerByChannel, ch, file)
            }
        }

        if (rawChannels.size > 0) {
            let rawDead = 0
            for (const entry of rawChannels.values()) {
                // Attach secondary server emitters (e.g. `wc.postMessage('ch', ...)` / `e.sender.send('ch', ...)`)
                // only when a primary client listener already exists for that channel.
                if (entry.serverRefs.size === 0 && entry.clientRefs.size > 0 && entry.endpointKind === 'push') {
                    const sec = secondaryServerByChannel.get(entry.channel)
                    if (sec) {
                        for (const f of sec) entry.serverRefs.add(f)
                    }
                }

                const clientRefs = [...entry.clientRefs].sort()
                const serverRefs = [...entry.serverRefs].sort()

                let kind: DeadContractKind | undefined
                if (clientRefs.length === 0 && serverRefs.length > 0) {
                    kind = 'dead-client-endpoint'
                }
                else if (clientRefs.length > 0 && serverRefs.length === 0) {
                    kind = 'dead-server-endpoint'
                }

                if (kind) {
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
            }

            byContract.push({
                name: 'electron-raw-ipc',
                total: rawChannels.size,
                dead: rawDead,
            })
        }
    }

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
    }
}
