// Next.js / React Server Components (RSC) & SSR Safety Analyzer.
//
// Zero-FP static analyzer covering four Next.js App Router / RSC / SSR defect classes:
//   1. rsc-client-api-in-server    (renderBugs):    client-only hooks, unguarded browser globals,
//                                                   or interactive HTML event handlers in Server files
//   2. rsc-server-secret-in-client (renderBugs):    direct or transitive runtime imports from `'use client'`
//                                                   files into `server-only`, Node built-ins, or DB/server SDKs
//   3. nextjs-missing-public-env   (renderBugs):    non-`NEXT_PUBLIC_*` / non-`NODE_ENV` `process.env.*`
//                                                   reads inside `'use client'` files in Next.js repos
//   4. ssr-module-mutable-state    (effectHazards): module-level `let` or unbounded `Map`/`Set`/array
//                                                   mutated inside server request handlers / actions / RSCs
//
// Zero-FP Activation Gate:
//   Activates ONLY when the repository actually uses Next.js (`next/...` imports or `next.config.*`)
//   or React Server Components directives (`'use client'` / `'use server'`). Pure Vite / Electron /
//   SPA / Node repositories exit immediately in ~0ms with empty findings.
import path from 'node:path'
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'

export type NextRscRenderBugKind =
    | 'rsc-client-api-in-server'
    | 'rsc-server-secret-in-client'
    | 'nextjs-missing-public-env'

export interface NextRscRenderBug {
    kind: NextRscRenderBugKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type NextRscMemoLeakKind = never

export interface NextRscMemoLeak {
    kind: NextRscMemoLeakKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type NextRscEffectHazardKind =
    | 'ssr-module-mutable-state'

export interface NextRscEffectHazard {
    kind: NextRscEffectHazardKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type NextRscPerfBugKind = never

export interface NextRscPerfBug {
    kind: NextRscPerfBugKind
    file: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export interface EcosystemNextRscFindings {
    renderBugs: NextRscRenderBug[]
    memoLeaks: NextRscMemoLeak[]
    effectHazards: NextRscEffectHazard[]
    perfBugs: NextRscPerfBug[]
}

const SUPPRESSION_COMMENT_RE = /\barchray-ok:/i
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i
const DECLARATION_FILE_RE = /\.d\.[cm]?ts$/i
const CODE_FILE_RE = /\.[cm]?[jt]sx?$/i
const FAST_GATE_RE = /['"]use (?:client|server)['"]|from\s+['"]next(?:\/|['"])|import\s*\(\s*['"]next(?:\/|['"])|import\s+['"]next(?:\/|['"])|require\s*\(\s*['"]next(?:\/|['"])/
const NEXT_CONFIG_RE = /(?:^|\/)next\.config\.[cm]?[jt]s$/i

const APP_ROUTER_SERVER_COMPONENT_RE = /(?:^|\/)(?:src\/)?app\/(?:.*\/)?(page|layout|template|loading|not-found|default|error|global-error)\.[cm]?[jt]sx?$/
const APP_ROUTER_PAGE_OR_LAYOUT_RE = /(?:^|\/)(?:src\/)?app\/(?:.*\/)?(page|layout)\.[cm]?[jt]sx?$/
const APP_ROUTER_ROUTE_HANDLER_RE = /(?:^|\/)(?:src\/)?app\/(?:.*\/)?route\.[cm]?[jt]sx?$/

const REACT_CLIENT_HOOKS = new Set([
    'useState',
    'useEffect',
    'useLayoutEffect',
    'useRef',
    'useReducer',
    'useContext',
    'useSyncExternalStore',
    'useImperativeHandle',
    'useTransition',
    'useOptimistic',
    'useActionState',
    'useFormStatus',
])

const NEXT_CLIENT_NAV_HOOKS = new Set([
    'useRouter',
    'usePathname',
    'useSearchParams',
    'useSelectedLayoutSegment',
    'useSelectedLayoutSegments',
])

const BROWSER_GLOBALS = new Set([
    'window',
    'document',
    'localStorage',
    'sessionStorage',
])

const INTERACTIVE_JSX_EVENTS = new Set([
    'onClick',
    'onChange',
    'onSubmit',
    'onInput',
    'onKeyDown',
    'onKeyUp',
    'onFocus',
    'onBlur',
    'onMouseEnter',
    'onMouseLeave',
])

const FORBIDDEN_CLIENT_PACKAGES = new Set([
    'server-only',
    'node:fs',
    'fs',
    'fs/promises',
    'node:fs/promises',
    'node:child_process',
    'child_process',
    'node:net',
    'node:tls',
    'node:dns',
    'next/headers',
    'next/cache',
    '@prisma/client',
    'prisma',
    'drizzle-orm',
    'pg',
    'mysql2',
    'better-sqlite3',
    'ioredis',
    'mongoose',
])

const FORBIDDEN_CLIENT_PACKAGE_PREFIXES = [
    'node:fs/',
    'fs/',
    'next/headers/',
    'next/cache/',
    '@prisma/client/',
    'prisma/',
    'drizzle-orm/',
    'pg/',
    'mysql2/',
    'better-sqlite3/',
    'ioredis/',
    'mongoose/',
]

const HTTP_ROUTE_METHODS = new Set([
    'GET',
    'POST',
    'PUT',
    'PATCH',
    'DELETE',
    'HEAD',
    'OPTIONS',
])

const ARRAY_MUTATOR_METHODS = new Set([
    'push',
    'unshift',
    'splice',
    'pop',
    'shift',
    'sort',
    'reverse',
    'fill',
    'copyWithin',
])

const SINGLETON_NAME_RE = /(?:client|pool|conn|connection|prisma|redis|driver|sdk|logger|instance|singleton|initialized)$/i

const COMPOUND_ASSIGNMENT_KINDS = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.EqualsToken,
    ts.SyntaxKind.PlusEqualsToken,
    ts.SyntaxKind.MinusEqualsToken,
    ts.SyntaxKind.AsteriskEqualsToken,
    ts.SyntaxKind.SlashEqualsToken,
    ts.SyntaxKind.PercentEqualsToken,
    ts.SyntaxKind.AsteriskAsteriskEqualsToken,
    ts.SyntaxKind.AmpersandEqualsToken,
    ts.SyntaxKind.BarEqualsToken,
    ts.SyntaxKind.CaretEqualsToken,
    ts.SyntaxKind.LessThanLessThanEqualsToken,
    ts.SyntaxKind.GreaterThanGreaterThanEqualsToken,
    ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken,
    ts.SyntaxKind.BarBarEqualsToken,
    ts.SyntaxKind.AmpersandAmpersandEqualsToken,
    ts.SyntaxKind.QuestionQuestionEqualsToken,
])

interface RuntimeImportEdge {
    spec: string
    line: number
    node: ts.Node
    resolvedFile: string | null
    forbiddenPkg: string | null
}

interface ParsedFileInfo {
    rawFile: string
    normFile: string
    sf: ts.SourceFile
    hasUseClient: boolean
    hasUseServer: boolean
    hasNextImport: boolean
    suppressedLines: Set<number>
    runtimeImports: RuntimeImportEdge[]
    namedImports: Map<string, { spec: string, importedName: string }>
    namespaceImports: Map<string, string>
}

interface ModuleMutableDecl {
    name: string
    kind: 'let' | 'map' | 'set' | 'array'
    line: number
}

function emptyFindings(): EcosystemNextRscFindings {
    return {
        renderBugs: [],
        memoLeaks: [],
        effectHazards: [],
        perfBugs: [],
    }
}

function normalizePath(file: string): string {
    let norm = file.replace(/\\/g, '/')
    while (norm.startsWith('./')) norm = norm.slice(2)
    return norm
}

function isAnalyzableCodeFile(normFile: string): boolean {
    if (!CODE_FILE_RE.test(normFile)) return false
    if (DECLARATION_FILE_RE.test(normFile)) return false
    if (TEST_FILE_RE.test(normFile)) return false
    return true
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

function lineOfPos(sf: ts.SourceFile, pos: number): number {
    return sf.getLineAndCharacterOfPosition(pos).line + 1
}

function collectSuppressedLines(sf: ts.SourceFile): Set<number> {
    const suppressed = new Set<number>()
    if (!SUPPRESSION_COMMENT_RE.test(sf.text)) return suppressed
    const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, sf.languageVariant, sf.text)
    while (true) {
        const tok = scanner.scan()
        if (tok === ts.SyntaxKind.EndOfFileToken) break
        if (tok === ts.SyntaxKind.SingleLineCommentTrivia || tok === ts.SyntaxKind.MultiLineCommentTrivia) {
            if (!SUPPRESSION_COMMENT_RE.test(scanner.getTokenText())) continue
            const startLine = lineOfPos(sf, scanner.getTokenPos())
            const endLine = lineOfPos(sf, scanner.getTextPos())
            for (let ln = startLine; ln <= endLine; ln++) suppressed.add(ln)
        }
    }
    return suppressed
}

function isSuppressedAtNode(
    sf: ts.SourceFile,
    node: ts.Node,
    suppressedLines: ReadonlySet<number>,
): boolean {
    if (suppressedLines.size === 0) return false
    const nodeLine = lineOfPos(sf, node.getStart(sf))
    if (suppressedLines.has(nodeLine) || suppressedLines.has(nodeLine - 1)) return true
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (
            ts.isVariableStatement(cur)
            || ts.isExpressionStatement(cur)
            || ts.isReturnStatement(cur)
            || ts.isThrowStatement(cur)
            || ts.isImportDeclaration(cur)
            || ts.isExportDeclaration(cur)
            || ts.isJsxAttribute(cur)
            || ts.isJsxOpeningElement(cur)
            || ts.isJsxSelfClosingElement(cur)
        ) {
            const stmtLine = lineOfPos(sf, cur.getStart(sf))
            if (suppressedLines.has(stmtLine) || suppressedLines.has(stmtLine - 1)) return true
            if (
                ts.isVariableStatement(cur)
                || ts.isExpressionStatement(cur)
                || ts.isReturnStatement(cur)
                || ts.isThrowStatement(cur)
                || ts.isImportDeclaration(cur)
                || ts.isExportDeclaration(cur)
            ) {
                break
            }
        }
        if (ts.isBlock(cur) || ts.isFunctionLike(cur) || ts.isClassLike(cur)) {
            break
        }
        cur = cur.parent
    }
    return false
}

function detectDirectives(sf: ts.SourceFile): { hasUseClient: boolean, hasUseServer: boolean } {
    let hasUseClient = false
    let hasUseServer = false
    for (const stmt of sf.statements) {
        if (ts.isExpressionStatement(stmt) && ts.isStringLiteral(stmt.expression)) {
            const text = stmt.expression.text
            if (text === 'use client') hasUseClient = true
            else if (text === 'use server') hasUseServer = true
            continue
        }
        break
    }
    return { hasUseClient, hasUseServer }
}

function isNextPackageSpec(spec: string): boolean {
    return spec === 'next' || spec.startsWith('next/')
}

function matchForbiddenClientPackage(spec: string): string | null {
    if (FORBIDDEN_CLIENT_PACKAGES.has(spec)) return spec
    for (const prefix of FORBIDDEN_CLIENT_PACKAGE_PREFIXES) {
        if (spec.startsWith(prefix)) return spec
    }
    return null
}

function getStaticStringLiteral(expr: ts.Expression): string | null {
    const u = unwrapExpr(expr)
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) return u.text
    return null
}

function hasTypeOnlyRuntimeSkip(decl: ts.ImportDeclaration): boolean {
    const clause = decl.importClause
    if (!clause) return false // side-effect import `import 'server-only'` is runtime
    if (clause.isTypeOnly) return true
    if (clause.name) return false // default import is runtime
    const bindings = clause.namedBindings
    if (!bindings) return false
    if (ts.isNamespaceImport(bindings)) return false
    if (bindings.elements.length === 0) return true
    return bindings.elements.every(el => el.isTypeOnly)
}

function hasTypeOnlyExportSkip(decl: ts.ExportDeclaration): boolean {
    if (decl.isTypeOnly) return true
    const clause = decl.exportClause
    if (!clause) return false // `export * from '...'` is runtime
    if (ts.isNamespaceExport(clause)) return false
    if (clause.elements.length === 0) return true
    return clause.elements.every(el => el.isTypeOnly)
}

function tryResolveCandidate(base: string, normSet: ReadonlySet<string>): string | null {
    const cleanBase = normalizePath(base)
    const directCandidates: string[] = [
        cleanBase,
        `${cleanBase}.ts`,
        `${cleanBase}.tsx`,
        `${cleanBase}.js`,
        `${cleanBase}.jsx`,
        `${cleanBase}.mjs`,
        `${cleanBase}.cjs`,
        `${cleanBase}/index.ts`,
        `${cleanBase}/index.tsx`,
        `${cleanBase}/index.js`,
        `${cleanBase}/index.jsx`,
        `${cleanBase}/index.mjs`,
        `${cleanBase}/index.cjs`,
    ]
    for (const c of directCandidates) {
        if (normSet.has(c)) return c
    }
    // TypeScript ESM extension remapping (.js -> .ts/.tsx, .mjs -> .mts, .cjs -> .cts)
    const extMatch = cleanBase.match(/^(.*)\.(m|c)?jsx?$/i)
    if (extMatch) {
        const stem = extMatch[1]
        const prefix = extMatch[2] ?? ''
        const remapped = [
            `${stem}.${prefix}ts`,
            `${stem}.${prefix}tsx`,
        ]
        for (const c of remapped) {
            if (normSet.has(c)) return c
        }
    }
    return null
}

function resolveInternalImport(
    fromNorm: string,
    spec: string,
    normSet: ReadonlySet<string>,
): string | null {
    if (spec.startsWith('.')) {
        const dir = path.posix.dirname(fromNorm)
        const joined = path.posix.normalize(path.posix.join(dir, spec))
        return tryResolveCandidate(joined, normSet)
    }
    if (spec.startsWith('@/') || spec.startsWith('~/')) {
        const rest = spec.slice(2)
        // Check monorepo prefixes first if the importing file lives under e.g. apps/web/...
        const segments = fromNorm.split('/')
        const prefixes: string[] = []
        const srcIdx = segments.indexOf('src')
        if (srcIdx > 0) {
            prefixes.push(segments.slice(0, srcIdx).join('/'))
        }
        const appIdx = segments.indexOf('app')
        if (appIdx > 0) {
            const p = segments.slice(0, appIdx).join('/')
            if (!prefixes.includes(p)) prefixes.push(p)
        }
        for (const p of prefixes) {
            const hitSrc = tryResolveCandidate(`${p}/src/${rest}`, normSet)
            if (hitSrc) return hitSrc
            const hitRoot = tryResolveCandidate(`${p}/${rest}`, normSet)
            if (hitRoot) return hitRoot
        }
        const hitSrc = tryResolveCandidate(`src/${rest}`, normSet)
        if (hitSrc) return hitSrc
        const hitRoot = tryResolveCandidate(rest, normSet)
        if (hitRoot) return hitRoot
    }
    return null
}

function isInsideTypeNode(node: ts.Node): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isTypeNode(cur) || ts.isTypeAliasDeclaration(cur) || ts.isInterfaceDeclaration(cur)) {
            return true
        }
        cur = cur.parent
    }
    return false
}

function collectBindingNames(name: ts.BindingName, out: Set<string>): void {
    if (ts.isIdentifier(name)) {
        out.add(name.text)
        return
    }
    if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
        for (const el of name.elements) {
            if (ts.isBindingElement(el)) {
                collectBindingNames(el.name, out)
            }
        }
    }
}

function collectScopeDeclaredNames(scope: ts.Node, out: Set<string>): void {
    if (ts.isFunctionLike(scope)) {
        for (const param of scope.parameters) {
            collectBindingNames(param.name, out)
        }
        if (ts.isFunctionExpression(scope) && scope.name) {
            out.add(scope.name.text)
        }
        return
    }
    if (ts.isCatchClause(scope)) {
        if (scope.variableDeclaration) {
            collectBindingNames(scope.variableDeclaration.name, out)
        }
        return
    }
    if (ts.isForStatement(scope)) {
        if (scope.initializer && ts.isVariableDeclarationList(scope.initializer)) {
            for (const decl of scope.initializer.declarations) {
                collectBindingNames(decl.name, out)
            }
        }
        return
    }
    if (ts.isForOfStatement(scope) || ts.isForInStatement(scope)) {
        if (ts.isVariableDeclarationList(scope.initializer)) {
            for (const decl of scope.initializer.declarations) {
                collectBindingNames(decl.name, out)
            }
        }
        return
    }
    if (ts.isBlock(scope) || ts.isSourceFile(scope)) {
        for (const stmt of scope.statements) {
            if (ts.isVariableStatement(stmt)) {
                for (const decl of stmt.declarationList.declarations) {
                    collectBindingNames(decl.name, out)
                }
            }
            else if (ts.isFunctionDeclaration(stmt) && stmt.name) {
                out.add(stmt.name.text)
            }
            else if (ts.isClassDeclaration(stmt) && stmt.name) {
                out.add(stmt.name.text)
            }
            else if (ts.isImportDeclaration(stmt) && stmt.importClause) {
                if (stmt.importClause.name) out.add(stmt.importClause.name.text)
                const nb = stmt.importClause.namedBindings
                if (nb) {
                    if (ts.isNamespaceImport(nb)) out.add(nb.name.text)
                    else {
                        for (const el of nb.elements) out.add(el.name.text)
                    }
                }
            }
        }
    }
}

function isIdentifierShadowed(ident: ts.Identifier, name: string, includeFileScope: boolean): boolean {
    let cur: ts.Node | undefined = ident.parent
    while (cur) {
        if (ts.isSourceFile(cur) && !includeFileScope) break
        if (
            ts.isBlock(cur)
            || ts.isSourceFile(cur)
            || ts.isFunctionLike(cur)
            || ts.isCatchClause(cur)
            || ts.isForStatement(cur)
            || ts.isForOfStatement(cur)
            || ts.isForInStatement(cur)
        ) {
            const declared = new Set<string>()
            collectScopeDeclaredNames(cur, declared)
            if (declared.has(name)) return true
        }
        cur = cur.parent
    }
    return false
}

function isGlobalIdentifierReference(node: ts.Identifier): boolean {
    const parent = node.parent
    if (!parent) return false
    if (isInsideTypeNode(node)) return false
    if (ts.isTypeOfExpression(parent) && parent.expression === node) return false
    if (ts.isPropertyAccessExpression(parent) && parent.name === node) return false
    if (ts.isPropertyAssignment(parent) && parent.name === node) return false
    if (ts.isMethodDeclaration(parent) && parent.name === node) return false
    if (ts.isPropertyDeclaration(parent) && parent.name === node) return false
    if (ts.isGetAccessorDeclaration(parent) && parent.name === node) return false
    if (ts.isSetAccessorDeclaration(parent) && parent.name === node) return false
    if (ts.isBindingElement(parent) && (parent.name === node || parent.propertyName === node)) return false
    if (ts.isVariableDeclaration(parent) && parent.name === node) return false
    if (ts.isParameter(parent) && parent.name === node) return false
    if (ts.isFunctionDeclaration(parent) && parent.name === node) return false
    if (ts.isFunctionExpression(parent) && parent.name === node) return false
    if (ts.isClassDeclaration(parent) && parent.name === node) return false
    if (ts.isClassExpression(parent) && parent.name === node) return false
    if (ts.isImportClause(parent) && parent.name === node) return false
    if (ts.isImportSpecifier(parent)) return false
    if (ts.isNamespaceImport(parent)) return false
    if (ts.isExportSpecifier(parent)) return false
    if (ts.isLabeledStatement(parent) && parent.label === node) return false
    if (ts.isBreakOrContinueStatement(parent) && parent.label === node) return false
    if (ts.isJsxAttribute(parent) && parent.name === node) return false
    if (ts.isJsxOpeningElement(parent) && parent.tagName === node) return false
    if (ts.isJsxSelfClosingElement(parent) && parent.tagName === node) return false
    if (ts.isJsxClosingElement(parent) && parent.tagName === node) return false
    return true
}

function getNamedOwnerForFn(node: ts.Node): string | null {
    if (ts.isFunctionDeclaration(node)) {
        if (node.name) return node.name.text
        if (hasModifier(node, ts.SyntaxKind.DefaultKeyword)) return 'default'
        return null
    }
    if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
        if (ts.isFunctionExpression(node) && node.name) return node.name.text
        let cur: ts.Node | undefined = node.parent
        while (cur && (ts.isParenthesizedExpression(cur) || ts.isCallExpression(cur) || ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur))) {
            cur = cur.parent
        }
        if (cur && ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) {
            return cur.name.text
        }
        if (cur && ts.isExportAssignment(cur)) return 'default'
    }
    return null
}

function findEnclosingComponentOrFnName(node: ts.Node): string {
    let cur: ts.Node | undefined = node.parent
    let fallback: string | null = null
    while (cur) {
        if (ts.isFunctionLike(cur)) {
            const name = getNamedOwnerForFn(cur)
            if (name) {
                if (/^[A-Z]/.test(name) || HTTP_ROUTE_METHODS.has(name) || name === 'default') {
                    return name
                }
                if (!fallback) fallback = name
            }
        }
        cur = cur.parent
    }
    return fallback ?? '<module>'
}

function findPrimaryExportedComponent(sf: ts.SourceFile): string {
    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
            if (stmt.name) return stmt.name.text
            if (hasModifier(stmt, ts.SyntaxKind.DefaultKeyword)) return 'default'
        }
        if (ts.isVariableStatement(stmt) && hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) {
            for (const decl of stmt.declarationList.declarations) {
                if (ts.isIdentifier(decl.name) && /^[A-Z]/.test(decl.name.text)) {
                    return decl.name.text
                }
            }
        }
    }
    return '<module>'
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return mods ? mods.some(m => m.kind === kind) : false
}

// ─── Environment / Browser Guard Analysis ────────────────────────────────────

function matchTypeofGuardExpr(expr: ts.Expression, targetNames: ReadonlySet<string>): 'defined' | 'undefined' | null {
    const u = unwrapExpr(expr)
    if (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.ExclamationToken) {
        const inner = matchTypeofGuardExpr(u.operand, targetNames)
        if (inner === 'defined') return 'undefined'
        if (inner === 'undefined') return 'defined'
        return null
    }
    if (ts.isBinaryExpression(u)) {
        const op = u.operatorToken.kind
        // `typeof window !== 'undefined'` / `typeof process !== 'undefined'`
        if (
            op === ts.SyntaxKind.ExclamationEqualsEqualsToken
            || op === ts.SyntaxKind.ExclamationEqualsToken
            || op === ts.SyntaxKind.EqualsEqualsEqualsToken
            || op === ts.SyntaxKind.EqualsEqualsToken
        ) {
            const isNotEqual = op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken
            const checkSide = (left: ts.Expression, right: ts.Expression): 'defined' | 'undefined' | null => {
                const ul = unwrapExpr(left)
                const ur = unwrapExpr(right)
                if (!ts.isTypeOfExpression(ul)) return null
                const str = getStaticStringLiteral(ur)
                if (str !== 'undefined') return null
                if (exprMatchesGuardTarget(ul.expression, targetNames)) {
                    return isNotEqual ? 'defined' : 'undefined'
                }
                return null
            }
            return checkSide(u.left, u.right) ?? checkSide(u.right, u.left)
        }
        // `'window' in globalThis` / `'document' in window`
        if (op === ts.SyntaxKind.InKeyword) {
            const key = getStaticStringLiteral(u.left)
            if (key && targetNames.has(key)) return 'defined'
        }
        // Compound `a && b`: if either conjunct requires target defined, truthy means defined
        if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
            const l = matchTypeofGuardExpr(u.left, targetNames)
            if (l === 'defined') return 'defined'
            const r = matchTypeofGuardExpr(u.right, targetNames)
            if (r === 'defined') return 'defined'
            return null
        }
        // Compound `a || b`: if either disjunct checks target undefined, falsy means defined
        if (op === ts.SyntaxKind.BarBarToken) {
            const l = matchTypeofGuardExpr(u.left, targetNames)
            if (l === 'undefined') return 'undefined'
            const r = matchTypeofGuardExpr(u.right, targetNames)
            if (r === 'undefined') return 'undefined'
            return null
        }
    }
    return null
}

function exprMatchesGuardTarget(expr: ts.Expression, targetNames: ReadonlySet<string>): boolean {
    const u = unwrapExpr(expr)
    if (ts.isIdentifier(u)) return targetNames.has(u.text)
    if (ts.isPropertyAccessExpression(u)) {
        // e.g. `globalThis.window`, `process.env`
        if (targetNames.has(u.name.text)) return true
        if (ts.isIdentifier(u.expression) && targetNames.has(u.expression.text)) return true
    }
    return false
}

function statementAlwaysExits(stmt: ts.Statement): boolean {
    if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true
    if (ts.isBlock(stmt)) {
        return stmt.statements.some(s => ts.isReturnStatement(s) || ts.isThrowStatement(s))
    }
    return false
}

function isNodeDescendantOf(node: ts.Node, ancestor: ts.Node): boolean {
    let cur: ts.Node | undefined = node
    while (cur) {
        if (cur === ancestor) return true
        cur = cur.parent
    }
    return false
}

function isGuardedByTypeof(node: ts.Node, targetNames: ReadonlySet<string>): boolean {
    let cur: ts.Node | undefined = node
    while (cur && cur.parent) {
        const parent: ts.Node = cur.parent
        if (ts.isIfStatement(parent)) {
            const g = matchTypeofGuardExpr(parent.expression, targetNames)
            if (g === 'defined' && cur === parent.thenStatement) return true
            if (g === 'undefined' && parent.elseStatement && cur === parent.elseStatement) return true
        }
        else if (ts.isConditionalExpression(parent)) {
            const g = matchTypeofGuardExpr(parent.condition, targetNames)
            if (g === 'defined' && cur === parent.whenTrue) return true
            if (g === 'undefined' && cur === parent.whenFalse) return true
        }
        else if (ts.isBinaryExpression(parent)) {
            if (parent.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken && cur === parent.right) {
                if (matchTypeofGuardExpr(parent.left, targetNames) === 'defined') return true
            }
            if (parent.operatorToken.kind === ts.SyntaxKind.BarBarToken && cur === parent.right) {
                if (matchTypeofGuardExpr(parent.left, targetNames) === 'undefined') return true
            }
        }
        else if (ts.isBlock(parent) || ts.isSourceFile(parent)) {
            // Check prior statements in this block/file for early-return/throw guard:
            // `if (typeof window === 'undefined') return ...`
            for (const stmt of parent.statements) {
                if (stmt === cur || isNodeDescendantOf(cur, stmt)) break
                if (ts.isIfStatement(stmt) && !stmt.elseStatement) {
                    if (
                        matchTypeofGuardExpr(stmt.expression, targetNames) === 'undefined'
                        && statementAlwaysExits(stmt.thenStatement)
                    ) {
                        return true
                    }
                }
            }
        }
        else if (ts.isFunctionLike(parent)) {
            // Stop at function boundaries (a guard outside a callback doesn't guarantee when the callback runs,
            // EXCEPT wait: if a callback is created inside `if (typeof window !== 'undefined')`, it only executes
            // on client too, so actually continuing past function boundary would be permissive; stopping is safer
            // unless we want callbacks inside guarded blocks to be allowed. Continuing past inline callbacks
            // created inside `if (typeof window !== 'undefined')` prevents FP on guarded event listeners!)
            if (ts.isFunctionDeclaration(parent)) break
        }
        cur = parent
    }
    return false
}

// ─── File Parsing & Import Extraction ────────────────────────────────────────

function parseFileInfo(
    rawFile: string,
    normFile: string,
    source: string,
    normSet: ReadonlySet<string>,
): ParsedFileInfo {
    const sf = getParsedSourceFile(rawFile, source)
    const { hasUseClient, hasUseServer } = detectDirectives(sf)
    const suppressedLines = collectSuppressedLines(sf)
    const runtimeImports: RuntimeImportEdge[] = []
    const namedImports = new Map<string, { spec: string, importedName: string }>()
    const namespaceImports = new Map<string, string>()
    let hasNextImport = false

    const recordRuntimeEdge = (spec: string, node: ts.Node) => {
        if (isNextPackageSpec(spec)) hasNextImport = true
        const resolvedFile = resolveInternalImport(normFile, spec, normSet)
        const forbiddenPkg = resolvedFile === null ? matchForbiddenClientPackage(spec) : null
        runtimeImports.push({
            spec,
            line: lineOfPos(sf, node.getStart(sf)),
            node,
            resolvedFile,
            forbiddenPkg,
        })
    }

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const spec = stmt.moduleSpecifier.text
            if (isNextPackageSpec(spec)) hasNextImport = true
            const clause = stmt.importClause
            if (clause && !clause.isTypeOnly) {
                if (clause.name) {
                    namedImports.set(clause.name.text, { spec, importedName: 'default' })
                }
                const nb = clause.namedBindings
                if (nb) {
                    if (ts.isNamespaceImport(nb)) {
                        namespaceImports.set(nb.name.text, spec)
                    }
                    else {
                        for (const el of nb.elements) {
                            if (el.isTypeOnly) continue
                            const importedName = el.propertyName ? el.propertyName.text : el.name.text
                            namedImports.set(el.name.text, { spec, importedName })
                        }
                    }
                }
            }
            if (!hasTypeOnlyRuntimeSkip(stmt)) {
                recordRuntimeEdge(spec, stmt)
            }
        }
        else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const spec = stmt.moduleSpecifier.text
            if (isNextPackageSpec(spec)) hasNextImport = true
            if (!hasTypeOnlyExportSkip(stmt)) {
                recordRuntimeEdge(spec, stmt)
            }
        }
    }

    // Also detect `require('...')` and dynamic `import('...')` calls
    const walkCalls = (n: ts.Node) => {
        if (ts.isTypeNode(n)) return
        if (ts.isCallExpression(n) && n.arguments.length >= 1) {
            const callee = unwrapExpr(n.expression)
            const isDynamicImport = callee.kind === ts.SyntaxKind.ImportKeyword
            const isRequire = ts.isIdentifier(callee) && callee.text === 'require'
            if (isDynamicImport || isRequire) {
                const spec = getStaticStringLiteral(n.arguments[0])
                if (spec) {
                    recordRuntimeEdge(spec, n)
                }
            }
        }
        ts.forEachChild(n, walkCalls)
    }
    walkCalls(sf)

    return {
        rawFile,
        normFile,
        sf,
        hasUseClient,
        hasUseServer,
        hasNextImport,
        suppressedLines,
        runtimeImports,
        namedImports,
        namespaceImports,
    }
}

// ─── Rule 1: rsc-client-api-in-server ────────────────────────────────────────

function analyzeRule1ClientApiInServer(
    info: ParsedFileInfo,
    isNextAppRouterRepo: boolean,
    renderBugs: NextRscRenderBug[],
): void {
    const isAppRouterServerFile = isNextAppRouterRepo
        && APP_ROUTER_SERVER_COMPONENT_RE.test(info.normFile)
        && !info.hasUseClient
    const isConfirmedServerFile = info.hasUseServer || isAppRouterServerFile
    if (!isConfirmedServerFile) return

    const { sf, suppressedLines, namedImports, namespaceImports } = info
    const seen = new Set<string>()

    const emit = (node: ts.Node, symbol: string, detail: string, fix: string) => {
        if (isSuppressedAtNode(sf, node, suppressedLines)) return
        const line = lineOfPos(sf, node.getStart(sf))
        const dedupKey = `${symbol}:${line}`
        if (seen.has(dedupKey)) return
        seen.add(dedupKey)
        renderBugs.push({
            kind: 'rsc-client-api-in-server',
            file: info.rawFile,
            component: findEnclosingComponentOrFnName(node),
            symbol,
            line,
            detail,
            fix,
        })
    }

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n) || ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n)) return

        // 1A. Client-only React hooks & Next.js navigation hooks
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (ts.isIdentifier(callee)) {
                const localName = callee.text
                const imported = namedImports.get(localName)
                if (imported) {
                    const isReactPkg = imported.spec === 'react' || imported.spec === 'react-dom' || imported.spec.startsWith('react/')
                    const isNextNavPkg = imported.spec === 'next/navigation' || imported.spec === 'next/router'
                    if (isReactPkg && REACT_CLIENT_HOOKS.has(imported.importedName)) {
                        emit(
                            n,
                            imported.importedName,
                            `Client-only React hook \`${imported.importedName}()\` is called inside a Server ${info.hasUseServer ? "Action ('use server')" : 'Component'} (${info.rawFile}).`,
                            `Move interactive state/effects into a dedicated Client Component with a leading \`'use client'\` directive, or add \`'use client'\` if this file must run on the client.`,
                        )
                    }
                    else if (isNextNavPkg && NEXT_CLIENT_NAV_HOOKS.has(imported.importedName)) {
                        emit(
                            n,
                            imported.importedName,
                            `Client-only Next.js navigation hook \`${imported.importedName}()\` from \`${imported.spec}\` is called inside a Server ${info.hasUseServer ? "Action ('use server')" : 'Component'}.`,
                            `Extract navigation logic into a \`'use client'\` leaf component, or read route params/searchParams from Server Component props.`,
                        )
                    }
                }
                else if (REACT_CLIENT_HOOKS.has(localName) && !isIdentifierShadowed(callee, localName, true)) {
                    emit(
                        n,
                        localName,
                        `Client-only React hook \`${localName}()\` is called inside a Server ${info.hasUseServer ? "Action ('use server')" : 'Component'} (${info.rawFile}).`,
                        `Move interactive state/effects into a dedicated Client Component with a leading \`'use client'\` directive, or add \`'use client'\` if this file must run on the client.`,
                    )
                }
            }
            else if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
                const objName = callee.expression.text
                const propName = callee.name.text
                const nsSpec = namespaceImports.get(objName) ?? namedImports.get(objName)?.spec
                const isReactNs = nsSpec === 'react' || nsSpec === 'react-dom' || objName === 'React'
                const isNextNavNs = nsSpec === 'next/navigation' || nsSpec === 'next/router'
                if (isReactNs && REACT_CLIENT_HOOKS.has(propName)) {
                    emit(
                        n,
                        propName,
                        `Client-only React hook \`${objName}.${propName}()\` is called inside a Server ${info.hasUseServer ? "Action ('use server')" : 'Component'}.`,
                        `Move interactive state/effects into a dedicated Client Component with a leading \`'use client'\` directive.`,
                    )
                }
                else if (isNextNavNs && NEXT_CLIENT_NAV_HOOKS.has(propName)) {
                    emit(
                        n,
                        propName,
                        `Client-only Next.js navigation hook \`${objName}.${propName}()\` is called inside a Server ${info.hasUseServer ? "Action ('use server')" : 'Component'}.`,
                        `Extract navigation logic into a \`'use client'\` leaf component, or read params/searchParams from Server Component props.`,
                    )
                }
            }
        }

        // 1B. Unguarded browser globals (window, document, localStorage, sessionStorage)
        if (ts.isIdentifier(n) && BROWSER_GLOBALS.has(n.text)) {
            if (isGlobalIdentifierReference(n) && !isIdentifierShadowed(n, n.text, true)) {
                const guardTargets = new Set<string>(['window', n.text])
                if (!isGuardedByTypeof(n, guardTargets)) {
                    emit(
                        n,
                        n.text,
                        `Unguarded browser global \`${n.text}\` accessed in a Server ${info.hasUseServer ? "Action ('use server')" : 'Component'}; throws ReferenceError during SSR/RSC execution.`,
                        `Move browser DOM/storage access into a \`'use client'\` component inside \`useEffect\`, or guard with \`typeof window !== 'undefined'\`.`,
                    )
                }
            }
        }

        // 1C. Interactive event handler props on intrinsic HTML JSX elements
        if (ts.isJsxOpeningElement(n) || ts.isJsxSelfClosingElement(n)) {
            if (ts.isIdentifier(n.tagName) && /^[a-z]/.test(n.tagName.text)) {
                const tag = n.tagName.text
                for (const prop of n.attributes.properties) {
                    if (ts.isJsxAttribute(prop) && ts.isIdentifier(prop.name)) {
                        const attrName = prop.name.text
                        if (INTERACTIVE_JSX_EVENTS.has(attrName)) {
                            emit(
                                prop,
                                `${tag}.${attrName}`,
                                `Interactive event handler \`${attrName}\` on intrinsic \`<${tag}>\` in a Server Component cannot be serialized across the RSC boundary.`,
                                `Extract the interactive \`<${tag}>\` into a small \`'use client'\` component, or use \`<form action={serverAction}>\` for server mutations.`,
                            )
                        }
                    }
                }
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(sf)
}

// ─── Rule 2: rsc-server-secret-in-client ─────────────────────────────────────

function analyzeRule2ServerSecretInClient(
    fileMap: ReadonlyMap<string, ParsedFileInfo>,
    renderBugs: NextRscRenderBug[],
): void {
    for (const clientInfo of fileMap.values()) {
        if (!clientInfo.hasUseClient) continue

        // BFS from clientInfo across runtime imports; stop at `'use server'` modules!
        interface QueueItem {
            file: ParsedFileInfo
            chain: string[]
            rootEdge: RuntimeImportEdge
        }

        const visited = new Set<string>([clientInfo.normFile])
        const reportedPkgs = new Set<string>()
        const queue: QueueItem[] = []

        for (const edge of clientInfo.runtimeImports) {
            if (edge.forbiddenPkg) {
                if (reportedPkgs.has(edge.forbiddenPkg)) continue
                if (isSuppressedAtNode(clientInfo.sf, edge.node, clientInfo.suppressedLines)) continue
                reportedPkgs.add(edge.forbiddenPkg)
                const chainStr = `${clientInfo.rawFile} -> ${edge.forbiddenPkg}`
                renderBugs.push({
                    kind: 'rsc-server-secret-in-client',
                    file: clientInfo.rawFile,
                    component: findPrimaryExportedComponent(clientInfo.sf),
                    symbol: edge.forbiddenPkg,
                    line: edge.line,
                    detail: `\`'use client'\` module directly imports server-only package \`${edge.forbiddenPkg}\` (${chainStr}), leaking server code into the client bundle or breaking the build.`,
                    fix: `Remove the server import from \`${clientInfo.rawFile}\`, use \`import type\` if only types are needed, or invoke a \`'use server'\` Server Action / Route Handler instead.`,
                })
                continue
            }
            if (edge.resolvedFile && !visited.has(edge.resolvedFile)) {
                const target = fileMap.get(edge.resolvedFile)
                if (!target) continue
                // Importing a `'use server'` module from `'use client'` IS valid in RSC (compiled to RPC stub)
                if (target.hasUseServer) continue
                visited.add(edge.resolvedFile)
                queue.push({
                    file: target,
                    chain: [clientInfo.rawFile, target.rawFile],
                    rootEdge: edge,
                })
            }
        }

        let head = 0
        while (head < queue.length) {
            const cur = queue[head++]
            for (const edge of cur.file.runtimeImports) {
                if (edge.forbiddenPkg) {
                    if (reportedPkgs.has(edge.forbiddenPkg)) continue
                    if (isSuppressedAtNode(clientInfo.sf, cur.rootEdge.node, clientInfo.suppressedLines)) continue
                    reportedPkgs.add(edge.forbiddenPkg)
                    const chainStr = `${cur.chain.join(' -> ')} -> ${edge.forbiddenPkg}`
                    renderBugs.push({
                        kind: 'rsc-server-secret-in-client',
                        file: clientInfo.rawFile,
                        component: findPrimaryExportedComponent(clientInfo.sf),
                        symbol: edge.forbiddenPkg,
                        line: cur.rootEdge.line,
                        detail: `\`'use client'\` module transitively imports server-only package \`${edge.forbiddenPkg}\` via runtime import chain: ${chainStr}.`,
                        fix: `Break the runtime import chain from \`${clientInfo.rawFile}\` (use \`import type\` for types, split client-safe helpers out of \`${cur.file.rawFile}\`, or expose server logic via a \`'use server'\` action).`,
                    })
                    continue
                }
                if (edge.resolvedFile && !visited.has(edge.resolvedFile)) {
                    const next = fileMap.get(edge.resolvedFile)
                    if (!next) continue
                    if (next.hasUseServer) continue
                    visited.add(edge.resolvedFile)
                    queue.push({
                        file: next,
                        chain: [...cur.chain, next.rawFile],
                        rootEdge: cur.rootEdge,
                    })
                }
            }
        }
    }
}

// ─── Rule 3: nextjs-missing-public-env ───────────────────────────────────────

function isProcessEnvExpr(expr: ts.Expression): { processIdent: ts.Identifier } | null {
    const u = unwrapExpr(expr)
    if (
        ts.isPropertyAccessExpression(u)
        && u.name.text === 'env'
        && ts.isIdentifier(u.expression)
        && u.expression.text === 'process'
    ) {
        return { processIdent: u.expression }
    }
    return null
}

function isAllowedClientEnvName(name: string): boolean {
    return name === 'NODE_ENV' || name.startsWith('NEXT_PUBLIC_')
}

function analyzeRule3MissingPublicEnv(
    info: ParsedFileInfo,
    repoUsesNextJs: boolean,
    renderBugs: NextRscRenderBug[],
): void {
    if (!repoUsesNextJs || !info.hasUseClient) return

    const { sf, suppressedLines } = info
    const processGuardTargets = new Set(['process'])
    const seen = new Set<string>()

    const emitEnv = (node: ts.Node, envName: string) => {
        if (isAllowedClientEnvName(envName)) return
        if (isSuppressedAtNode(sf, node, suppressedLines)) return
        if (isGuardedByTypeof(node, processGuardTargets)) return
        const line = lineOfPos(sf, node.getStart(sf))
        const key = `${envName}:${line}`
        if (seen.has(key)) return
        seen.add(key)
        renderBugs.push({
            kind: 'nextjs-missing-public-env',
            file: info.rawFile,
            component: findEnclosingComponentOrFnName(node),
            symbol: `process.env.${envName}`,
            line,
            detail: `Client component reads \`process.env.${envName}\` without a \`NEXT_PUBLIC_\` prefix; Next.js only inlines \`NEXT_PUBLIC_*\` and \`NODE_ENV\` into client bundles, so this silently evaluates to \`undefined\` in the browser.`,
            fix: `If non-secret, rename to \`NEXT_PUBLIC_${envName}\`; if sensitive, read \`process.env.${envName}\` only in a Server Component, Server Action, or Route Handler.`,
        })
    }

    const walk = (n: ts.Node) => {
        if (ts.isTypeNode(n) || ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n)) return
        if (ts.isTypeOfExpression(n)) return

        // `process.env.SECRET`
        if (ts.isPropertyAccessExpression(n)) {
            const match = isProcessEnvExpr(n.expression)
            if (match && !isIdentifierShadowed(match.processIdent, 'process', true)) {
                const isAssignLhs = ts.isBinaryExpression(n.parent)
                    && n.parent.left === n
                    && COMPOUND_ASSIGNMENT_KINDS.has(n.parent.operatorToken.kind)
                if (!isAssignLhs) {
                    emitEnv(n, n.name.text)
                }
                return
            }
        }

        // `process.env['SECRET']`
        if (ts.isElementAccessExpression(n) && n.argumentExpression) {
            const match = isProcessEnvExpr(n.expression)
            if (match && !isIdentifierShadowed(match.processIdent, 'process', true)) {
                const envName = getStaticStringLiteral(n.argumentExpression)
                if (envName) {
                    const isAssignLhs = ts.isBinaryExpression(n.parent)
                        && n.parent.left === n
                        && COMPOUND_ASSIGNMENT_KINDS.has(n.parent.operatorToken.kind)
                    if (!isAssignLhs) {
                        emitEnv(n, envName)
                    }
                }
                return
            }
        }

        // `const { API_SECRET, NEXT_PUBLIC_URL } = process.env`
        if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer) {
            const match = isProcessEnvExpr(n.initializer)
            if (match && !isIdentifierShadowed(match.processIdent, 'process', true)) {
                for (const el of n.name.elements) {
                    if (el.dotDotDotToken) continue
                    const propNode = el.propertyName ?? el.name
                    if (ts.isIdentifier(propNode) || ts.isStringLiteral(propNode)) {
                        emitEnv(el, propNode.text)
                    }
                }
                return
            }
        }

        ts.forEachChild(n, walk)
    }

    walk(sf)
}

// ─── Rule 4: ssr-module-mutable-state ────────────────────────────────────────

function classifyModuleMutableInit(
    decl: ts.VariableDeclaration,
    isLetOrVar: boolean,
): 'let' | 'map' | 'set' | 'array' | null {
    if (decl.initializer) {
        // Respect `as const` arrays as immutable constants
        if (
            ts.isAsExpression(decl.initializer)
            && ts.isTypeReferenceNode(decl.initializer.type)
            && ts.isIdentifier(decl.initializer.type.typeName)
            && decl.initializer.type.typeName.text === 'const'
            && !isLetOrVar
        ) {
            return null
        }
        const init = unwrapExpr(decl.initializer)
        if (ts.isNewExpression(init) && ts.isIdentifier(init.expression)) {
            if (init.expression.text === 'Map') return 'map'
            if (init.expression.text === 'Set') return 'set'
            if (init.expression.text === 'Array') return 'array'
            // Custom bounded cache classes (LRUCache, etc.) are not flagged when `const`
            return isLetOrVar ? 'let' : null
        }
        if (ts.isArrayLiteralExpression(init)) {
            return 'array'
        }
    }
    if (isLetOrVar) return 'let'
    return null
}

function collectModuleMutableDecls(sf: ts.SourceFile): Map<string, ModuleMutableDecl> {
    const out = new Map<string, ModuleMutableDecl>()
    for (const stmt of sf.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        const flags = stmt.declarationList.flags
        const isConst = (flags & ts.NodeFlags.Const) !== 0
        const isLetOrVar = !isConst
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name)) continue
            const kind = classifyModuleMutableInit(decl, isLetOrVar)
            if (!kind) continue
            out.set(decl.name.text, {
                name: decl.name.text,
                kind,
                line: lineOfPos(sf, decl.getStart(sf)),
            })
        }
    }
    return out
}

function isCollectionBoundedInFile(sf: ts.SourceFile, varName: string, kind: 'map' | 'set' | 'array'): boolean {
    let hasClear = false
    let hasDelete = false
    let hasSizeBound = false
    let hasFinallyDelete = false
    let hasArrayTrim = false

    const walk = (n: ts.Node, inFinally: boolean) => {
        const nextInFinally = inFinally || (ts.isTryStatement(n) ? false : inFinally)
        if (ts.isTryStatement(n)) {
            walk(n.tryBlock, inFinally)
            if (n.catchClause) walk(n.catchClause, inFinally)
            if (n.finallyBlock) walk(n.finallyBlock, true)
            return
        }
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            if (
                ts.isPropertyAccessExpression(callee)
                && ts.isIdentifier(callee.expression)
                && callee.expression.text === varName
            ) {
                const method = callee.name.text
                if (method === 'clear') hasClear = true
                if (method === 'delete') {
                    hasDelete = true
                    if (inFinally) hasFinallyDelete = true
                }
                if (kind === 'array' && (method === 'shift' || method === 'pop' || method === 'splice')) {
                    hasArrayTrim = true
                }
            }
        }
        // `arr.length = 0`
        if (
            kind === 'array'
            && ts.isBinaryExpression(n)
            && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
            && ts.isPropertyAccessExpression(n.left)
            && ts.isIdentifier(n.left.expression)
            && n.left.expression.text === varName
            && n.left.name.text === 'length'
            && ts.isNumericLiteral(n.right)
            && n.right.text === '0'
        ) {
            hasClear = true
        }
        // `cache.size > MAX`, `cache.size >= 100`, `arr.length > MAX`
        if (ts.isBinaryExpression(n)) {
            const op = n.operatorToken.kind
            if (
                op === ts.SyntaxKind.GreaterThanToken
                || op === ts.SyntaxKind.GreaterThanEqualsToken
                || op === ts.SyntaxKind.LessThanToken
                || op === ts.SyntaxKind.LessThanEqualsToken
            ) {
                const checkProp = (e: ts.Expression) => {
                    const u = unwrapExpr(e)
                    if (
                        ts.isPropertyAccessExpression(u)
                        && ts.isIdentifier(u.expression)
                        && u.expression.text === varName
                        && (u.name.text === 'size' || u.name.text === 'length')
                    ) {
                        hasSizeBound = true
                    }
                }
                checkProp(n.left)
                checkProp(n.right)
            }
        }
        ts.forEachChild(n, child => walk(child, nextInFinally))
    }

    walk(sf, false)

    if (hasClear) return true
    if (kind === 'map' || kind === 'set') {
        if (hasFinallyDelete) return true
        if (hasDelete && hasSizeBound) return true
        if (hasDelete && /\b(?:maxSize|MAX_SIZE|maxEntries|MAX_ENTRIES|ttl|TTL|evict)\b/.test(sf.text)) return true
        return false
    }
    // array
    return hasArrayTrim && (hasSizeBound || /\b(?:maxSize|MAX_SIZE|maxItems|MAX_ITEMS|maxLen|MAX_LEN)\b/.test(sf.text))
}

function isLazySingletonInitAssignment(assignNode: ts.BinaryExpression, varName: string): boolean {
    if (!SINGLETON_NAME_RE.test(varName)) return false
    // `client ??= createClient()` or `client ||= createClient()`
    if (
        assignNode.operatorToken.kind === ts.SyntaxKind.QuestionQuestionEqualsToken
        || assignNode.operatorToken.kind === ts.SyntaxKind.BarBarEqualsToken
    ) {
        return true
    }
    // `if (!client) { client = createClient() }` or `if (client === null)`
    let cur: ts.Node | undefined = assignNode.parent
    while (cur && !ts.isFunctionLike(cur)) {
        if (ts.isIfStatement(cur)) {
            const cond = unwrapExpr(cur.expression)
            if (ts.isPrefixUnaryExpression(cond) && cond.operator === ts.SyntaxKind.ExclamationToken) {
                const operand = unwrapExpr(cond.operand)
                if (ts.isIdentifier(operand) && operand.text === varName) return true
            }
            if (
                ts.isBinaryExpression(cond)
                && (cond.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
                    || cond.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken)
            ) {
                const l = unwrapExpr(cond.left)
                const r = unwrapExpr(cond.right)
                const matchesNullish = (a: ts.Expression, b: ts.Expression) =>
                    ts.isIdentifier(a)
                    && a.text === varName
                    && (b.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(b) && b.text === 'undefined'))
                if (matchesNullish(l, r) || matchesNullish(r, l)) return true
            }
        }
        cur = cur.parent
    }
    return false
}

function unwrapFnFromInitializer(expr: ts.Expression): ts.FunctionLikeDeclaration | null {
    let cur = unwrapExpr(expr)
    for (let depth = 0; depth < 4; depth++) {
        if (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) return cur
        if (ts.isCallExpression(cur) && cur.arguments.length >= 1) {
            // Support wrappers like `export const GET = withAuth(async (req) => ...)`
            for (const arg of cur.arguments) {
                const uArg = unwrapExpr(arg)
                if (ts.isArrowFunction(uArg) || ts.isFunctionExpression(uArg)) {
                    return uArg
                }
            }
            cur = unwrapExpr(cur.arguments[0])
            continue
        }
        break
    }
    return null
}

interface ServerEntrypointFn {
    name: string
    node: ts.FunctionLikeDeclaration
}

interface CollectedServerFns {
    entrypoints: ServerEntrypointFn[]
    topLevelFns: Map<string, ts.FunctionLikeDeclaration>
}

function collectServerEntrypointFns(
    info: ParsedFileInfo,
    isRouteHandler: boolean,
    isPageOrLayout: boolean,
): CollectedServerFns {
    const { sf, hasUseServer } = info
    const out: ServerEntrypointFn[] = []
    const seenNodes = new Set<ts.Node>()

    const addEntry = (name: string, fn: ts.FunctionLikeDeclaration) => {
        if (seenNodes.has(fn)) return
        seenNodes.add(fn)
        out.push({ name, node: fn })
    }

    const topLevelFns = new Map<string, ts.FunctionLikeDeclaration>()
    const reExportedNames = new Set<string>()

    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.body) {
            const name = stmt.name?.text ?? (hasModifier(stmt, ts.SyntaxKind.DefaultKeyword) ? 'default' : null)
            if (name) topLevelFns.set(name, stmt)
            if (hasModifier(stmt, ts.SyntaxKind.ExportKeyword) && name) {
                const isDefault = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword)
                if (
                    (isRouteHandler && HTTP_ROUTE_METHODS.has(name))
                    || hasUseServer
                    || (isPageOrLayout && (isDefault || /^[A-Z]/.test(name)))
                ) {
                    addEntry(name, stmt)
                }
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            const isExported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword)
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const fn = unwrapFnFromInitializer(decl.initializer)
                if (!fn) continue
                const name = decl.name.text
                topLevelFns.set(name, fn)
                if (isExported) {
                    if (
                        (isRouteHandler && HTTP_ROUTE_METHODS.has(name))
                        || hasUseServer
                        || (isPageOrLayout && /^[A-Z]/.test(name))
                    ) {
                        addEntry(name, fn)
                    }
                }
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const u = unwrapExpr(stmt.expression)
            if (ts.isIdentifier(u)) {
                reExportedNames.add(u.text)
            }
            else {
                const fn = unwrapFnFromInitializer(u)
                if (fn && (hasUseServer || isPageOrLayout)) {
                    addEntry('default', fn)
                }
            }
        }
        else if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                const localName = el.propertyName ? el.propertyName.text : el.name.text
                const exportedName = el.name.text
                const fn = topLevelFns.get(localName)
                if (!fn) continue
                if (
                    (isRouteHandler && HTTP_ROUTE_METHODS.has(exportedName))
                    || hasUseServer
                    || (isPageOrLayout && (exportedName === 'default' || /^[A-Z]/.test(exportedName)))
                ) {
                    addEntry(exportedName, fn)
                }
            }
        }
    }

    for (const name of reExportedNames) {
        const fn = topLevelFns.get(name)
        if (fn && (hasUseServer || isPageOrLayout)) {
            addEntry(name, fn)
        }
    }

    return { entrypoints: out, topLevelFns }
}

function analyzeRule4SsrModuleMutableState(
    info: ParsedFileInfo,
    isNextAppRouterRepo: boolean,
    effectHazards: NextRscEffectHazard[],
): void {
    const isRouteHandler = isNextAppRouterRepo && APP_ROUTER_ROUTE_HANDLER_RE.test(info.normFile)
    const isPageOrLayout = isNextAppRouterRepo && APP_ROUTER_PAGE_OR_LAYOUT_RE.test(info.normFile) && !info.hasUseClient
    if (!info.hasUseServer && !isRouteHandler && !isPageOrLayout) return

    const mutableDecls = collectModuleMutableDecls(info.sf)
    if (mutableDecls.size === 0) return

    // Filter out bounded / evicted collections
    const unboundedDecls = new Map<string, ModuleMutableDecl>()
    for (const [name, decl] of mutableDecls) {
        if (decl.kind !== 'let' && isCollectionBoundedInFile(info.sf, name, decl.kind)) {
            continue
        }
        unboundedDecls.set(name, decl)
    }
    if (unboundedDecls.size === 0) return

    const { entrypoints, topLevelFns } = collectServerEntrypointFns(info, isRouteHandler, isPageOrLayout)
    if (entrypoints.length === 0) return

    const { sf, suppressedLines } = info
    const reported = new Set<string>()

    const emitMutation = (
        entryName: string,
        varDecl: ModuleMutableDecl,
        node: ts.Node,
        opDesc: string,
    ) => {
        if (isSuppressedAtNode(sf, node, suppressedLines)) return
        const dedupKey = `${entryName}:${varDecl.name}`
        if (reported.has(dedupKey)) return
        reported.add(dedupKey)

        const kindDesc = varDecl.kind === 'let'
            ? `module-level mutable variable \`let ${varDecl.name}\``
            : varDecl.kind === 'map'
                ? `unbounded module-level \`Map\` \`${varDecl.name}\``
                : varDecl.kind === 'set'
                    ? `unbounded module-level \`Set\` \`${varDecl.name}\``
                    : `unbounded module-level array \`${varDecl.name}\``

        effectHazards.push({
            kind: 'ssr-module-mutable-state',
            file: info.rawFile,
            component: entryName,
            symbol: varDecl.name,
            line: lineOfPos(sf, node.getStart(sf)),
            detail: `Server handler \`${entryName}\` mutates ${kindDesc} (${opDesc}), causing cross-request state leakage across concurrent users and unbounded memory growth in SSR.`,
            fix: `Keep per-request state local to \`${entryName}\` (or pass via React \`cache()\` / request-scoped storage); for cross-request caching, use an external store (Redis) or a bounded TTL/LRU cache keyed safely without cross-request state leakage.`,
        })
    }

    const inspectFnBody = (
        entryName: string,
        fnNode: ts.FunctionLikeDeclaration,
        visitedFns: Set<ts.FunctionLikeDeclaration>,
    ) => {
        if (visitedFns.has(fnNode)) return
        visitedFns.add(fnNode)
        const body = fnNode.body
        if (!body) return

        const walk = (n: ts.Node) => {
            if (ts.isTypeNode(n)) return

            // 1. Direct assignment to `let` variable: `foo = ...`, `foo += ...`
            if (ts.isBinaryExpression(n) && COMPOUND_ASSIGNMENT_KINDS.has(n.operatorToken.kind)) {
                const lhs = unwrapExpr(n.left)
                if (ts.isIdentifier(lhs)) {
                    const decl = unboundedDecls.get(lhs.text)
                    if (decl && !isIdentifierShadowed(lhs, lhs.text, false)) {
                        if (!isLazySingletonInitAssignment(n, lhs.text)) {
                            emitMutation(entryName, decl, n, `\`${lhs.text} ${n.operatorToken.getText(sf)} ...\``)
                        }
                    }
                }
                else if (ts.isElementAccessExpression(lhs)) {
                    const obj = unwrapExpr(lhs.expression)
                    if (ts.isIdentifier(obj)) {
                        const decl = unboundedDecls.get(obj.text)
                        if (decl && decl.kind === 'array' && !isIdentifierShadowed(obj, obj.text, false)) {
                            emitMutation(entryName, decl, n, `\`${obj.text}[...] = ...\``)
                        }
                    }
                }
            }

            // 2. Prefix/postfix increment/decrement: `count++`, `++count`
            if (
                (ts.isPostfixUnaryExpression(n) || ts.isPrefixUnaryExpression(n))
                && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)
            ) {
                const target = unwrapExpr(n.operand)
                if (ts.isIdentifier(target)) {
                    const decl = unboundedDecls.get(target.text)
                    if (decl && !isIdentifierShadowed(target, target.text, false)) {
                        emitMutation(entryName, decl, n, `\`${n.getText(sf)}\``)
                    }
                }
            }

            // 3. Method mutations on Map / Set / Array: `.set()`, `.add()`, `.push()`, etc.
            //    And intra-file helper function calls
            if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
                    const objIdent = callee.expression
                    const method = callee.name.text
                    const decl = unboundedDecls.get(objIdent.text)
                    if (decl && !isIdentifierShadowed(objIdent, objIdent.text, false)) {
                        if (decl.kind === 'map' && method === 'set') {
                            emitMutation(entryName, decl, n, `\`${objIdent.text}.set(...)\``)
                        }
                        else if (decl.kind === 'set' && method === 'add') {
                            emitMutation(entryName, decl, n, `\`${objIdent.text}.add(...)\``)
                        }
                        else if (decl.kind === 'array' && ARRAY_MUTATOR_METHODS.has(method)) {
                            emitMutation(entryName, decl, n, `\`${objIdent.text}.${method}(...)\``)
                        }
                    }
                }
                else if (ts.isIdentifier(callee)) {
                    const helperFn = topLevelFns.get(callee.text)
                    if (helperFn && !isIdentifierShadowed(callee, callee.text, false)) {
                        inspectFnBody(entryName, helperFn, visitedFns)
                    }
                }
            }

            ts.forEachChild(n, walk)
        }

        walk(body)
    }

    for (const entry of entrypoints) {
        inspectFnBody(entry.name, entry.node, new Set())
    }
}

// ─── Main Public Entrypoint ──────────────────────────────────────────────────

export function analyzeNextRscEcosystem(
    sources: ReadonlyMap<string, string>,
): EcosystemNextRscFindings {
    if (sources.size === 0) return emptyFindings()

    // Fast zero-parse activation gate (~0ms for Vite/Electron/SPA/Node repos)
    let maybeNextOrRsc = false
    for (const [rawFile, content] of sources) {
        const norm = normalizePath(rawFile)
        if (!isAnalyzableCodeFile(norm)) continue
        if (FAST_GATE_RE.test(content)) {
            maybeNextOrRsc = true
            break
        }
    }
    if (!maybeNextOrRsc) return emptyFindings()

    // Collect analyzable normalized paths for internal import resolution
    const analyzableEntries: Array<{ rawFile: string, normFile: string, content: string }> = []
    const normSet = new Set<string>()
    let hasNextConfigFile = false
    for (const [rawFile, content] of sources) {
        const normFile = normalizePath(rawFile)
        if (NEXT_CONFIG_RE.test(normFile)) hasNextConfigFile = true
        if (!isAnalyzableCodeFile(normFile)) continue
        normSet.add(normFile)
        analyzableEntries.push({ rawFile, normFile, content })
    }

    // Parse ASTs via shared astPool and verify AST-level activation gate
    const fileMap = new Map<string, ParsedFileInfo>()
    let hasAnyNextImport = false
    let hasAnyRscDirective = false
    let hasAnyAppRouterFile = false

    for (const entry of analyzableEntries) {
        const info = parseFileInfo(entry.rawFile, entry.normFile, entry.content, normSet)
        fileMap.set(entry.normFile, info)
        if (info.hasNextImport) hasAnyNextImport = true
        if (info.hasUseClient || info.hasUseServer) hasAnyRscDirective = true
        if (APP_ROUTER_SERVER_COMPONENT_RE.test(entry.normFile) || APP_ROUTER_ROUTE_HANDLER_RE.test(entry.normFile)) {
            hasAnyAppRouterFile = true
        }
    }

    const isNextAppRouterRepo = hasAnyNextImport || hasAnyRscDirective
    if (!isNextAppRouterRepo) return emptyFindings()

    const repoUsesNextJs = hasAnyNextImport || hasNextConfigFile || (hasAnyRscDirective && hasAnyAppRouterFile)

    const renderBugs: NextRscRenderBug[] = []
    const effectHazards: NextRscEffectHazard[] = []

    // Rule 1, 3, 4: per-file checks
    for (const info of fileMap.values()) {
        analyzeRule1ClientApiInServer(info, isNextAppRouterRepo, renderBugs)
        analyzeRule3MissingPublicEnv(info, repoUsesNextJs, renderBugs)
        analyzeRule4SsrModuleMutableState(info, isNextAppRouterRepo, effectHazards)
    }

    // Rule 2: cross-file client -> server-only runtime import graph
    analyzeRule2ServerSecretInClient(fileMap, renderBugs)

    renderBugs.sort((a, b) =>
        a.file.localeCompare(b.file)
        || a.line - b.line
        || a.kind.localeCompare(b.kind)
        || a.symbol.localeCompare(b.symbol),
    )
    effectHazards.sort((a, b) =>
        a.file.localeCompare(b.file)
        || a.line - b.line
        || a.kind.localeCompare(b.kind)
        || a.symbol.localeCompare(b.symbol),
    )

    return {
        renderBugs,
        memoLeaks: [],
        effectHazards,
        perfBugs: [],
    }
}
