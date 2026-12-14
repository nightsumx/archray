// MobX & Redux/RTK Ecosystem Static Analyzer.
//
// Strictly import-gated, zero-FP static rules for MobX (`mobx`, `mobx-react`,
// `mobx-react-lite`) and Redux / Redux Toolkit (`react-redux`, `@reduxjs/toolkit`,
// `redux`):
//
//   MobX:
//     1. mobx-missing-observer        (renderBugs)    — React component synchronously reads
//                                                        a known MobX observable store during
//                                                        render without `observer(...)` or `<Observer>`.
//     2. mobx-reaction-leak           (effectHazards) — `autorun`, `reaction`, or 2-arg effect
//                                                        `when(pred, effect)` disposer is ignored
//                                                        or not cleaned up in `useEffect`.
//     3. mobx-async-mutation-no-action (renderBugs)   — direct observable mutation after `await`
//                                                        in an async MobX class method or
//                                                        `action(async ...)` outside `runInAction`.
//     4. mobx-computed-side-effect    (renderBugs)    — observable mutation or `fetch(...)` inside
//                                                        a MobX getter or `computed(...)`.
//
//   Redux / RTK:
//     5. redux-unstable-selector              (memoLeaks)  — `useSelector` without `equalityFn`
//                                                             passing an inline or unmemoized named
//                                                             selector returning a fresh allocation.
//     6. redux-state-mutation-outside-reducer (renderBugs) — direct mutation of a value bound from
//                                                             `useSelector(...)` inside a component/hook.
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import { getParsedSourceFile } from './astPool'
import { getFileImports, hasExportModifier, lineOfPos, unwrapExpr } from './astUtils'
import type { SemanticFacts } from './semanticFacts'
import type { StateIrReport } from './stateIr'

// ── Exported Types ───────────────────────────────────────────────────────────

export interface MobxReduxAnalyzeOptions {
    repoRoot?: string
    stateIr?: StateIrReport
    facts?: SemanticFacts
}

export type MobxReduxRenderBugKind =
    | 'mobx-missing-observer'
    | 'mobx-async-mutation-no-action'
    | 'mobx-computed-side-effect'
    | 'redux-state-mutation-outside-reducer'

export interface MobxReduxRenderBug {
    kind: MobxReduxRenderBugKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type MobxReduxMemoLeakKind =
    | 'redux-unstable-selector'

export interface MobxReduxMemoLeak {
    kind: MobxReduxMemoLeakKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type MobxReduxEffectHazardKind =
    | 'mobx-reaction-leak'

export interface MobxReduxEffectHazard {
    kind: MobxReduxEffectHazardKind
    file: string
    component: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export type MobxReduxPerfBugKind = never

export interface MobxReduxPerfBug {
    kind: MobxReduxPerfBugKind
    file: string
    symbol: string
    line: number
    detail: string
    fix: string
}

export interface EcosystemMobxReduxFindings {
    renderBugs: MobxReduxRenderBug[]
    memoLeaks: MobxReduxMemoLeak[]
    effectHazards: MobxReduxEffectHazard[]
    perfBugs: MobxReduxPerfBug[]
}

// ── Constants ────────────────────────────────────────────────────────────────

const CODE_FILE_RE = /\.[cm]?[jt]sx?$/i
const DTS_FILE_RE = /\.d\.[cm]?ts$/i
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i

const MOBX_FAST_RE = /['"](?:mobx|mobx-react|mobx-react-lite)['"]/
const REDUX_FAST_RE = /['"](?:react-redux|@reduxjs\/toolkit(?:\/[^'"]*)?|redux)['"]/

const MOBX_CORE_PKG = 'mobx'
const MOBX_REACT_PKGS = new Set(['mobx-react', 'mobx-react-lite'])
const REACT_REDUX_PKG = 'react-redux'

const SUPPRESSION_COMMENT_RE = /\barchray-ok:/i
const PASCAL_CASE_RE = /^[A-Z][A-Za-z0-9_$]*$/
const EVENT_PROP_RE = /^on[A-Z]/

const FRESH_ARRAY_METHODS = new Set([
    'filter', 'map', 'slice', 'concat', 'flat', 'flatMap', 'toSorted', 'toReversed',
])
const STRING_ONLY_METHODS = new Set([
    'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase', 'toLocaleLowerCase', 'toLocaleUpperCase',
    'join', 'replace', 'replaceAll', 'substring', 'substr', 'padStart', 'padEnd', 'repeat', 'normalize', 'toString',
])
const IN_PLACE_SORT_REVERSE = new Set(['sort', 'reverse'])

const ARRAY_IN_PLACE_MUTATORS = new Set([
    'sort', 'reverse', 'push', 'pop', 'shift', 'unshift', 'splice', 'fill', 'copyWithin',
])
const MOBX_COLLECTION_MUTATORS = new Set([
    'push', 'pop', 'shift', 'unshift', 'splice', 'sort', 'reverse', 'fill', 'copyWithin',
    'replace', 'remove', 'clear', 'set', 'add', 'delete', 'merge',
])
const SYNC_ITER_METHODS = new Set([
    'map', 'filter', 'flatMap', 'reduce', 'reduceRight', 'forEach', 'some', 'every', 'find', 'findIndex',
])

const ASSIGNMENT_OPS = new Set<ts.SyntaxKind>([
    ts.SyntaxKind.EqualsToken,
    ts.SyntaxKind.PlusEqualsToken,
    ts.SyntaxKind.MinusEqualsToken,
    ts.SyntaxKind.AsteriskEqualsToken,
    ts.SyntaxKind.AsteriskAsteriskEqualsToken,
    ts.SyntaxKind.SlashEqualsToken,
    ts.SyntaxKind.PercentEqualsToken,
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

const RESOLVE_EXTS = [
    '.ts', '.tsx', '.js', '.jsx', '.mts', '.mjs', '.cts', '.cjs',
    '/index.ts', '/index.tsx', '/index.js', '/index.jsx',
]

const AUTO_OBSERVER_CONFIG_FILES = [
    'vite.config.ts',
    'vite.config.mts',
    'vite.config.js',
    'vite.config.mjs',
    'vite.config.cjs',
    'babel.config.ts',
    'babel.config.js',
    'babel.config.cjs',
    'babel.config.mjs',
    'babel.config.json',
    '.babelrc',
    '.babelrc.json',
    '.babelrc.js',
    '.babelrc.cjs',
    '.babelrc.mjs',
] as const

const AUTO_OBSERVER_CONFIG_FILE_SET = new Set<string>(AUTO_OBSERVER_CONFIG_FILES)
const MOBX_REACT_OBSERVER_PKG = 'mobx-react-observer/babel-plugin'

// ── Internal Data Structures ─────────────────────────────────────────────────

interface NormalizedFile {
    normKey: string
    originalFile: string
    source: string
}

interface SuppressionInfo {
    inlineLines: Set<number>
    commentOnlyLines: Set<number>
}

interface NamedImportRef {
    source: string
    imported: string
}

interface ReExportRef {
    source: string
    imported: string // '*' for export * from
}

interface FileImports {
    named: Map<string, NamedImportRef>
    defaults: Map<string, string>
    namespaces: Map<string, string>
    reExports: Map<string, ReExportRef>
    exportAll: string[]
    sources: Set<string>
}

interface MobxCoreBindings {
    makeObservable: Set<string>
    makeAutoObservable: Set<string>
    observable: Set<string>
    action: Set<string>
    runInAction: Set<string>
    flow: Set<string>
    computed: Set<string>
    autorun: Set<string>
    reaction: Set<string>
    when: Set<string>
    namespaces: Set<string>
    hasAny: boolean
}

interface MobxReactBindings {
    observer: Set<string>
    observerComponent: Set<string>
    useLocalObservable: Set<string>
    namespaces: Set<string>
    hasAny: boolean
}

interface MobxClassInfo {
    name: string
    node: ts.ClassDeclaration | ts.ClassExpression
    nonObservableFields: Set<string>
    methodNames: Set<string>
    getterNames: Set<string>
}

interface MobxFileFacts {
    normKey: string
    originalFile: string
    sf: ts.SourceFile
    imports: FileImports
    mobxCore: MobxCoreBindings
    mobxReact: MobxReactBindings
    localMobxClasses: Map<string, MobxClassInfo>
    exportedMobxClasses: Set<string> // includes 'default' if default-exported
    localStoreNames: Set<string>
    exportedStoreNames: Set<string> // includes 'default' if default-exported
    localStoreHooks: Set<string>
    exportedStoreHooks: Set<string> // includes 'default' if default-exported
}

// ── Path & AST Utilities ─────────────────────────────────────────────────────

function normalizeFileKey(filePath: string): string {
    let normalized = filePath.replace(/\\/g, '/')
    while (normalized.startsWith('./')) normalized = normalized.slice(2)
    return normalized
}

function isAnalyzableFile(filePath: string): boolean {
    const norm = normalizeFileKey(filePath)
    if (!CODE_FILE_RE.test(norm)) return false
    if (DTS_FILE_RE.test(norm)) return false
    if (TEST_FILE_RE.test(norm)) return false
    return true
}

function makeLineOf(sf: ts.SourceFile): (pos: number) => number {
    return (pos: number) => lineOfPos(sf, pos)
}

function collectSuppressionInfo(sf: ts.SourceFile): SuppressionInfo {
    const inlineLines = new Set<number>()
    const commentOnlyLines = new Set<number>()
    if (!SUPPRESSION_COMMENT_RE.test(sf.text)) {
        return { inlineLines, commentOnlyLines }
    }
    const lines = sf.text.split(/\r?\n/)
    const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, sf.text)
    while (true) {
        const tok = scanner.scan()
        if (tok === ts.SyntaxKind.EndOfFileToken) break
        if (tok === ts.SyntaxKind.SingleLineCommentTrivia || tok === ts.SyntaxKind.MultiLineCommentTrivia) {
            const text = scanner.getTokenText()
            if (!SUPPRESSION_COMMENT_RE.test(text)) continue
            const startLine = lineOfPos(sf, scanner.getTokenPos())
            const endLine = lineOfPos(sf, scanner.getTextPos())
            for (let ln = startLine; ln <= endLine; ln++) {
                inlineLines.add(ln)
                const rawLine = lines[ln - 1] ?? ''
                const trimmed = rawLine.trim()
                if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*') || trimmed.endsWith('*/')) {
                    // Confirm there is no code before `//` or `/*` on this line
                    const stripped = trimmed
                        .replace(/\/\*[\s\S]*?\*\//g, '')
                        .replace(/\/\/.*$/, '')
                        .trim()
                    if (stripped.length === 0) {
                        commentOnlyLines.add(ln)
                    }
                }
            }
        }
    }
    return { inlineLines, commentOnlyLines }
}

function isLineSuppressed(line: number, supp: SuppressionInfo): boolean {
    if (supp.inlineLines.size === 0) return false
    return supp.inlineLines.has(line) || supp.commentOnlyLines.has(line - 1)
}

function isSuppressedAtNode(
    sf: ts.SourceFile,
    node: ts.Node,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
): boolean {
    if (supp.inlineLines.size === 0) return false
    const nodeLine = lineOf(node.getStart(sf))
    if (isLineSuppressed(nodeLine, supp)) return true
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (
            ts.isVariableStatement(cur)
            || ts.isExpressionStatement(cur)
            || ts.isReturnStatement(cur)
            || ts.isThrowStatement(cur)
        ) {
            const stmtLine = lineOf(cur.getStart(sf))
            return isLineSuppressed(stmtLine, supp)
        }
        if (ts.isBlock(cur) || ts.isFunctionLike(cur) || ts.isClassLike(cur)) {
            break
        }
        cur = cur.parent
    }
    return false
}

function createLocalResolver(filesByNorm: ReadonlyMap<string, NormalizedFile>): (fromNorm: string, specifier: string) => string | null {
    const cache = new Map<string, string | null>()

    const tryCandidate = (base: string): string | null => {
        const clean = normalizeFileKey(base)
        if (filesByNorm.has(clean)) return clean
        if (/\.[cm]?js$/i.test(clean)) {
            const stem = clean.replace(/\.[cm]?js$/i, '')
            for (const ext of ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx']) {
                if (filesByNorm.has(stem + ext)) return stem + ext
            }
        }
        for (const ext of RESOLVE_EXTS) {
            if (filesByNorm.has(clean + ext)) return clean + ext
        }
        return null
    }

    return (fromNorm: string, specifier: string): string | null => {
        if (!specifier) return null
        const key = `${fromNorm}\0${specifier}`
        if (cache.has(key)) return cache.get(key)!

        let resolved: string | null = null
        if (specifier.startsWith('.')) {
            const dir = path.posix.dirname(fromNorm)
            const joined = dir === '.' ? specifier : path.posix.join(dir, specifier)
            resolved = tryCandidate(path.posix.normalize(joined))
        }
        else if (specifier.startsWith('@/') || specifier.startsWith('~/')) {
            const rest = specifier.slice(2)
            resolved = tryCandidate(`src/${rest}`) ?? tryCandidate(rest)
        }
        cache.set(key, resolved)
        return resolved
    }
}

function parseFileImports(file: string, sf: ts.SourceFile, facts?: SemanticFacts): FileImports {
    const named = new Map<string, NamedImportRef>()
    const defaults = new Map<string, string>()
    const namespaces = new Map<string, string>()
    const reExports = new Map<string, ReExportRef>()
    const exportAll: string[] = []
    const sources = new Set<string>()

    for (const imp of getFileImports(file, sf, facts).values()) {
        if (imp.isTypeOnly) continue
        sources.add(imp.source)
        if (imp.imported === 'default') {
            defaults.set(imp.localName, imp.source)
        }
        else if (imp.imported === '*') {
            namespaces.set(imp.localName, imp.source)
        }
        else {
            named.set(imp.localName, { source: imp.source, imported: imp.imported })
        }
    }

    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
            if (stmt.isTypeOnly) continue
            const mod = stmt.moduleSpecifier.text
            sources.add(mod)
            if (!stmt.exportClause) {
                exportAll.push(mod)
            }
            else if (ts.isNamedExports(stmt.exportClause)) {
                for (const spec of stmt.exportClause.elements) {
                    if (spec.isTypeOnly) continue
                    const exported = spec.name.text
                    const imported = spec.propertyName ? spec.propertyName.text : exported
                    reExports.set(exported, { source: mod, imported })
                }
            }
        }
    }
    return { named, defaults, namespaces, reExports, exportAll, sources }
}

function hasDefaultModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return mods ? mods.some(m => m.kind === ts.SyntaxKind.DefaultKeyword) : false
}

function hasStaticModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return mods ? mods.some(m => m.kind === ts.SyntaxKind.StaticKeyword) : false
}

// ── Auto-Observer Config Detection (mobx-react-observer/babel-plugin) ────────

interface MobxAutoObserverConfig {
    enabled: boolean
    excludePatterns: string[]
}

function globToRegExp(pattern: string): RegExp {
    let normalized = pattern.replace(/\\/g, '/')
    while (normalized.startsWith('./')) normalized = normalized.slice(2)

    let regex = '^'
    let i = 0
    while (i < normalized.length) {
        const ch = normalized[i]
        if (ch === '*') {
            if (normalized[i + 1] === '*') {
                if (normalized[i + 2] === '/') {
                    regex += '(?:.*/)?'
                    i += 3
                }
                else {
                    regex += '.*'
                    i += 2
                }
            }
            else {
                regex += '[^/]*'
                i += 1
            }
        }
        else if (ch === '?') {
            regex += '[^/]'
            i += 1
        }
        else if (ch === '{') {
            const closeIdx = normalized.indexOf('}', i + 1)
            if (closeIdx > i + 1) {
                const alts = normalized.slice(i + 1, closeIdx).split(',').map(s =>
                    s.replace(/[.+^$()|[\]\\]/g, '\\$&'),
                )
                regex += `(?:${alts.join('|')})`
                i = closeIdx + 1
            }
            else {
                regex += '\\{'
                i += 1
            }
        }
        else if (/[.+^$()|[\]\\]/.test(ch)) {
            regex += `\\${ch}`
            i += 1
        }
        else {
            regex += ch
            i += 1
        }
    }
    regex += '$'
    return new RegExp(regex)
}

function matchesSimpleGlob(normFile: string, pattern: string): boolean {
    const cleanFile = normalizeFileKey(normFile)
    return globToRegExp(pattern).test(cleanFile)
}

function extractStringArrayFromExpr(expr: ts.Expression): string[] {
    const u = unwrapExpr(expr)
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u)) {
        return u.text ? [u.text] : []
    }
    if (ts.isArrayLiteralExpression(u)) {
        const out: string[] = []
        for (const el of u.elements) {
            if (ts.isSpreadElement(el)) continue
            const eu = unwrapExpr(el)
            if (ts.isStringLiteral(eu) || ts.isNoSubstitutionTemplateLiteral(eu)) {
                if (eu.text) out.push(eu.text)
            }
        }
        return out
    }
    return []
}

function extractExcludeFromOptionsObj(obj: ts.ObjectLiteralExpression): string[] {
    for (const prop of obj.properties) {
        if (ts.isPropertyAssignment(prop) && getPropertyKeyName(prop.name) === 'exclude') {
            return extractStringArrayFromExpr(prop.initializer)
        }
    }
    return []
}

function parseAutoObserverJsonConfig(content: string): MobxAutoObserverConfig | null {
    try {
        const parsed = JSON.parse(content) as { plugins?: unknown[] }
        if (!Array.isArray(parsed?.plugins)) return null
        for (const entry of parsed.plugins) {
            if (typeof entry === 'string' && entry === MOBX_REACT_OBSERVER_PKG) {
                return { enabled: true, excludePatterns: [] }
            }
            if (!Array.isArray(entry) || entry[0] !== MOBX_REACT_OBSERVER_PKG) continue
            const opts = entry[1] as { exclude?: unknown } | undefined
            const excludePatterns: string[] = []
            if (typeof opts?.exclude === 'string' && opts.exclude) {
                excludePatterns.push(opts.exclude)
            }
            else if (Array.isArray(opts?.exclude)) {
                for (const item of opts.exclude) {
                    if (typeof item === 'string' && item) excludePatterns.push(item)
                }
            }
            return { enabled: true, excludePatterns }
        }
    }
    catch {
        // Fall through if invalid JSON (e.g. JSON5/comments)
    }
    return null
}

function collectObserverPluginFactories(
    sf: ts.SourceFile,
    initialMentionsPlugin: boolean,
): { pluginFactoryNames: Set<string>, mentionsObserverBabelPlugin: boolean } {
    const pluginFactoryNames = new Set<string>()
    let mentionsObserverBabelPlugin = initialMentionsPlugin

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            if (stmt.moduleSpecifier.text !== MOBX_REACT_OBSERVER_PKG) continue
            mentionsObserverBabelPlugin = true
            const clause = stmt.importClause
            if (clause?.name) pluginFactoryNames.add(clause.name.text)
            if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
                for (const el of clause.namedBindings.elements) pluginFactoryNames.add(el.name.text)
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (!ts.isCallExpression(init) || !init.arguments[0]) continue
                const callee = unwrapExpr(init.expression)
                if (!ts.isIdentifier(callee) || callee.text !== 'require') continue
                const arg0 = unwrapExpr(init.arguments[0])
                if (ts.isStringLiteral(arg0) && arg0.text === MOBX_REACT_OBSERVER_PKG) {
                    mentionsObserverBabelPlugin = true
                    pluginFactoryNames.add(decl.name.text)
                }
            }
        }
    }
    return { pluginFactoryNames, mentionsObserverBabelPlugin }
}

function appendUniqueExcludes(expr: ts.Expression, excludePatterns: string[]): void {
    const obj = unwrapExpr(expr)
    if (!ts.isObjectLiteralExpression(obj)) return
    for (const p of extractExcludeFromOptionsObj(obj)) {
        if (!excludePatterns.includes(p)) excludePatterns.push(p)
    }
}

function inspectAutoObserverNode(
    n: ts.Node,
    pluginFactoryNames: ReadonlySet<string>,
    mentionsObserverBabelPlugin: boolean,
    excludePatterns: string[],
): boolean {
    if (ts.isCallExpression(n)) {
        const callee = unwrapExpr(n.expression)
        const cname = ts.isIdentifier(callee) ? callee.text : null
        if (!cname || (!pluginFactoryNames.has(cname) && !(cname === 'observerPlugin' && mentionsObserverBabelPlugin))) {
            return false
        }
        if (n.arguments[0]) appendUniqueExcludes(n.arguments[0], excludePatterns)
        return true
    }

    if (!ts.isArrayLiteralExpression(n) || n.elements.length === 0) return false

    let enabled = false
    const first = n.elements[0]
    if (!ts.isSpreadElement(first)) {
        const fu = unwrapExpr(first)
        if (ts.isStringLiteral(fu) && fu.text === MOBX_REACT_OBSERVER_PKG) {
            enabled = true
            if (n.elements.length >= 2 && !ts.isSpreadElement(n.elements[1])) {
                appendUniqueExcludes(n.elements[1], excludePatterns)
            }
        }
    }
    for (const el of n.elements) {
        if (ts.isSpreadElement(el)) continue
        const eu = unwrapExpr(el)
        if (ts.isStringLiteral(eu) && eu.text === MOBX_REACT_OBSERVER_PKG) enabled = true
    }
    return enabled
}

function parseAutoObserverConfigText(fileName: string, content: string): MobxAutoObserverConfig | null {
    if (!content.includes('mobx-react-observer') && !content.includes('observerPlugin')) {
        return null
    }
    if (fileName === '.babelrc' || fileName.endsWith('.json')) {
        return parseAutoObserverJsonConfig(content)
    }

    const sf = getParsedSourceFile(fileName, content)
    const { pluginFactoryNames, mentionsObserverBabelPlugin } = collectObserverPluginFactories(
        sf,
        content.includes(MOBX_REACT_OBSERVER_PKG),
    )

    let enabled = false
    const excludePatterns: string[] = []
    const walk = (n: ts.Node) => {
        if (inspectAutoObserverNode(n, pluginFactoryNames, mentionsObserverBabelPlugin, excludePatterns)) {
            enabled = true
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)

    return enabled ? { enabled: true, excludePatterns } : null
}

function detectMobxReactObserverConfig(
    sources: ReadonlyMap<string, string>,
    repoRoot?: string,
): MobxAutoObserverConfig {
    const checked = new Set<string>()

    // 1. Check virtual/in-memory config files provided in `sources`
    for (const [rawFile, content] of sources) {
        const norm = normalizeFileKey(rawFile)
        if (!AUTO_OBSERVER_CONFIG_FILE_SET.has(norm)) continue
        checked.add(norm)
        const cfg = parseAutoObserverConfigText(norm, content)
        if (cfg?.enabled) return cfg
    }

    // 2. Check config files on disk under `repoRoot` if provided
    if (repoRoot) {
        for (const cfgFile of AUTO_OBSERVER_CONFIG_FILES) {
            if (checked.has(cfgFile)) continue
            const fullPath = path.join(repoRoot, cfgFile)
            let content: string
            try {
                content = fs.readFileSync(fullPath, 'utf8')
            }
            catch {
                continue
            }
            const cfg = parseAutoObserverConfigText(cfgFile, content)
            if (cfg?.enabled) return cfg
        }
    }

    return { enabled: false, excludePatterns: [] }
}

function hasAsyncModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return mods ? mods.some(m => m.kind === ts.SyntaxKind.AsyncKeyword) : false
}

function getPropertyKeyName(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name)) {
        return name.text
    }
    return null
}

function collectExportedLocalNames(sf: ts.SourceFile): { named: Set<string>, defaultName: string | null } {
    const named = new Set<string>()
    let defaultName: string | null = null
    for (const stmt of sf.statements) {
        if (ts.isExportDeclaration(stmt) && !stmt.moduleSpecifier && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const spec of stmt.exportClause.elements) {
                if (spec.isTypeOnly) continue
                const local = spec.propertyName ? spec.propertyName.text : spec.name.text
                named.add(local)
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const expr = unwrapExpr(stmt.expression)
            if (ts.isIdentifier(expr)) {
                defaultName = expr.text
            }
        }
    }
    return { named, defaultName }
}

function getNamedOwnerForFn(node: ts.Node): string | null {
    if (ts.isFunctionDeclaration(node) && node.name) return node.name.text
    if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text
    if (ts.isGetAccessorDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text
    if (ts.isClassDeclaration(node) && node.name) return node.name.text
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
        if (ts.isFunctionExpression(node) && node.name) return node.name.text
        let cur: ts.Node | undefined = node.parent
        while (cur && (ts.isParenthesizedExpression(cur) || ts.isCallExpression(cur) || ts.isAsExpression(cur))) {
            if (ts.isCallExpression(cur)) {
                const callee = unwrapExpr(cur.expression)
                const cname = ts.isIdentifier(callee)
                    ? callee.text
                    : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
                if (cname !== 'memo' && cname !== 'forwardRef' && cname !== 'observer') break
            }
            cur = cur.parent
        }
        if (cur && ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) {
            return cur.name.text
        }
        if (cur && ts.isPropertyDeclaration(cur) && ts.isIdentifier(cur.name)) {
            return cur.name.text
        }
    }
    return null
}

function getRootThisOrIdChain(expr: ts.Expression): { root: 'this' | string, parts: string[], hasProp: boolean } | null {
    const parts: string[] = []
    let cur = unwrapExpr(expr)
    while (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) {
        if (ts.isPropertyAccessExpression(cur)) {
            parts.unshift(cur.name.text)
            cur = unwrapExpr(cur.expression)
        }
        else {
            const arg = unwrapExpr(cur.argumentExpression)
            if (ts.isStringLiteral(arg) || ts.isNumericLiteral(arg)) {
                parts.unshift(`[${arg.text}]`)
            }
            else {
                parts.unshift('[...]')
            }
            cur = unwrapExpr(cur.expression)
        }
    }
    if (cur.kind === ts.SyntaxKind.ThisKeyword) {
        return { root: 'this', parts, hasProp: parts.length > 0 }
    }
    if (ts.isIdentifier(cur)) {
        return { root: cur.text, parts, hasProp: parts.length > 0 }
    }
    return null
}

function formatChain(root: string, parts: string[]): string {
    let out = root
    for (const p of parts) {
        out += p.startsWith('[') ? p : `.${p}`
    }
    return out
}

function isDefinitelyStringExpr(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isStringLiteral(u) || ts.isNoSubstitutionTemplateLiteral(u) || ts.isTemplateExpression(u)) {
        return true
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee) && callee.text === 'String') return true
        if (ts.isPropertyAccessExpression(callee) && STRING_ONLY_METHODS.has(callee.name.text)) return true
    }
    return false
}

// ── MobX Binding Extraction ──────────────────────────────────────────────────

function extractMobxCoreBindings(imports: FileImports): MobxCoreBindings {
    const b: MobxCoreBindings = {
        makeObservable: new Set(),
        makeAutoObservable: new Set(),
        observable: new Set(),
        action: new Set(),
        runInAction: new Set(),
        flow: new Set(),
        computed: new Set(),
        autorun: new Set(),
        reaction: new Set(),
        when: new Set(),
        namespaces: new Set(),
        hasAny: false,
    }
    for (const [local, ref] of imports.named) {
        if (ref.source !== MOBX_CORE_PKG) continue
        b.hasAny = true
        switch (ref.imported) {
            case 'makeObservable': b.makeObservable.add(local); break
            case 'makeAutoObservable': b.makeAutoObservable.add(local); break
            case 'observable': b.observable.add(local); break
            case 'action': b.action.add(local); break
            case 'runInAction': b.runInAction.add(local); break
            case 'flow': b.flow.add(local); break
            case 'computed': b.computed.add(local); break
            case 'autorun': b.autorun.add(local); break
            case 'reaction': b.reaction.add(local); break
            case 'when': b.when.add(local); break
        }
    }
    for (const [local, mod] of imports.namespaces) {
        if (mod === MOBX_CORE_PKG) {
            b.namespaces.add(local)
            b.hasAny = true
        }
    }
    return b
}

function extractMobxReactBindings(imports: FileImports): MobxReactBindings {
    const b: MobxReactBindings = {
        observer: new Set(),
        observerComponent: new Set(),
        useLocalObservable: new Set(),
        namespaces: new Set(),
        hasAny: false,
    }
    for (const [local, ref] of imports.named) {
        if (!MOBX_REACT_PKGS.has(ref.source)) continue
        b.hasAny = true
        if (ref.imported === 'observer') b.observer.add(local)
        else if (ref.imported === 'Observer') b.observerComponent.add(local)
        else if (ref.imported === 'useLocalObservable') b.useLocalObservable.add(local)
    }
    for (const [local, mod] of imports.namespaces) {
        if (MOBX_REACT_PKGS.has(mod)) {
            b.namespaces.add(local)
            b.hasAny = true
        }
    }
    return b
}

function matchesMobxCoreCall(
    calleeExpr: ts.Expression,
    directNames: ReadonlySet<string>,
    memberName: string,
    namespaces: ReadonlySet<string>,
): boolean {
    const u = unwrapExpr(calleeExpr)
    if (ts.isIdentifier(u)) return directNames.has(u.text)
    if (ts.isPropertyAccessExpression(u)) {
        const recv = unwrapExpr(u.expression)
        if (ts.isIdentifier(recv) && namespaces.has(recv.text) && u.name.text === memberName) {
            return true
        }
    }
    return false
}

function isObservableCreationCall(expr: ts.Expression, mobxCore: MobxCoreBindings): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    // observable(...) or mobx.observable(...)
    if (matchesMobxCoreCall(callee, mobxCore.observable, 'observable', mobxCore.namespaces)) {
        return true
    }
    // observable.object(...), observable.map(...), observable.set(...), observable.box(...), observable.array(...)
    if (ts.isPropertyAccessExpression(callee)) {
        const recv = unwrapExpr(callee.expression)
        if (matchesMobxCoreCall(recv, mobxCore.observable, 'observable', mobxCore.namespaces)) {
            return true
        }
    }
    return false
}

function isMobxObserverCallee(calleeExpr: ts.Expression, mobxReact: MobxReactBindings): boolean {
    const u = unwrapExpr(calleeExpr)
    if (ts.isIdentifier(u)) return mobxReact.observer.has(u.text)
    if (ts.isPropertyAccessExpression(u)) {
        const recv = unwrapExpr(u.expression)
        return ts.isIdentifier(recv) && mobxReact.namespaces.has(recv.text) && u.name.text === 'observer'
    }
    return false
}

function isUseLocalObservableCall(expr: ts.Expression, mobxReact: MobxReactBindings): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    if (ts.isIdentifier(callee)) return mobxReact.useLocalObservable.has(callee.text)
    if (ts.isPropertyAccessExpression(callee)) {
        const recv = unwrapExpr(callee.expression)
        return ts.isIdentifier(recv) && mobxReact.namespaces.has(recv.text) && callee.name.text === 'useLocalObservable'
    }
    return false
}

function extractMobxClassInfo(
    cls: ts.ClassDeclaration | ts.ClassExpression,
    mobxCore: MobxCoreBindings,
): MobxClassInfo | null {
    if (!mobxCore.hasAny) return null
    let isMobxClass = false
    const nonObservableFields = new Set<string>()
    const methodNames = new Set<string>()
    const getterNames = new Set<string>()

    for (const member of cls.members) {
        if (ts.isMethodDeclaration(member)) {
            const mname = getPropertyKeyName(member.name)
            if (mname) methodNames.add(mname)
        }
        else if (ts.isGetAccessorDeclaration(member)) {
            const gname = getPropertyKeyName(member.name)
            if (gname) getterNames.add(gname)
        }
        // Check legacy @observable decorators if imported from mobx
        if (ts.canHaveDecorators(member)) {
            const decs = ts.getDecorators(member)
            if (decs) {
                for (const dec of decs) {
                    const expr = unwrapExpr(dec.expression)
                    const target = ts.isCallExpression(expr) ? unwrapExpr(expr.expression) : expr
                    if (matchesMobxCoreCall(target, mobxCore.observable, 'observable', mobxCore.namespaces)) {
                        isMobxClass = true
                    }
                }
            }
        }
        if (ts.isConstructorDeclaration(member) && member.body) {
            const walkCtor = (n: ts.Node) => {
                if (n !== member.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
                if (ts.isCallExpression(n)) {
                    const isMakeObs = matchesMobxCoreCall(n.expression, mobxCore.makeObservable, 'makeObservable', mobxCore.namespaces)
                    const isMakeAuto = matchesMobxCoreCall(n.expression, mobxCore.makeAutoObservable, 'makeAutoObservable', mobxCore.namespaces)
                    if ((isMakeObs || isMakeAuto) && n.arguments.length >= 1) {
                        const firstArg = unwrapExpr(n.arguments[0])
                        if (firstArg.kind === ts.SyntaxKind.ThisKeyword) {
                            isMobxClass = true
                            // Parse overrides/annotations object for explicit `field: false`
                            if (n.arguments.length >= 2) {
                                const annotations = unwrapExpr(n.arguments[1])
                                if (ts.isObjectLiteralExpression(annotations)) {
                                    for (const prop of annotations.properties) {
                                        if (ts.isPropertyAssignment(prop)) {
                                            const pname = getPropertyKeyName(prop.name)
                                            const init = unwrapExpr(prop.initializer)
                                            if (pname && init.kind === ts.SyntaxKind.FalseKeyword) {
                                                nonObservableFields.add(pname)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                ts.forEachChild(n, walkCtor)
            }
            walkCtor(member.body)
        }
    }

    if (!isMobxClass) return null
    const name = cls.name?.text ?? '<anonymous>'
    return { name, node: cls, nonObservableFields, methodNames, getterNames }
}

// ── MobX Pass 1 & Pass 2: Store & Class Discovery ───────────────────────────

function isHookReturningStore(
    fn: ts.FunctionLikeDeclarationBase,
    storeNames: ReadonlySet<string>,
    storeContextNames: ReadonlySet<string>,
): boolean {
    if (!fn.body) return false
    const isStoreReturnExpr = (expr: ts.Expression): boolean => {
        const u = unwrapExpr(expr)
        if (ts.isIdentifier(u) && storeNames.has(u.text)) return true
        if (ts.isCallExpression(u)) {
            const callee = unwrapExpr(u.expression)
            const cname = ts.isIdentifier(callee)
                ? callee.text
                : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
            if (cname === 'useContext' && u.arguments.length >= 1) {
                const ctxArg = unwrapExpr(u.arguments[0])
                if (ts.isIdentifier(ctxArg) && storeContextNames.has(ctxArg.text)) return true
            }
        }
        return false
    }

    if (!ts.isBlock(fn.body)) {
        return isStoreReturnExpr(fn.body)
    }

    // Check direct return statements inside block (not nested functions)
    let matched = false
    const localCtxVars = new Set<string>()
    const walk = (n: ts.Node) => {
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            if (isStoreReturnExpr(n.initializer)) {
                localCtxVars.add(n.name.text)
            }
        }
        if (ts.isReturnStatement(n) && n.expression) {
            const u = unwrapExpr(n.expression)
            if (isStoreReturnExpr(u) || (ts.isIdentifier(u) && localCtxVars.has(u.text))) {
                matched = true
            }
        }
        ts.forEachChild(n, walk)
    }
    walk(fn.body)
    return matched
}

function isCreateContextOfStore(
    expr: ts.Expression,
    storeNames: ReadonlySet<string>,
    mobxClassNames: ReadonlySet<string>,
): boolean {
    const u = unwrapExpr(expr)
    if (!ts.isCallExpression(u)) return false
    const callee = unwrapExpr(u.expression)
    const cname = ts.isIdentifier(callee)
        ? callee.text
        : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
    if (cname !== 'createContext') return false
    if (u.arguments.length >= 1) {
        const arg = unwrapExpr(u.arguments[0])
        if (ts.isIdentifier(arg) && storeNames.has(arg.text)) return true
    }
    if (u.typeArguments && u.typeArguments.length >= 1) {
        const typeText = u.typeArguments[0].getText()
        for (const clsName of mobxClassNames) {
            if (new RegExp(`\\b${clsName}\\b`).test(typeText)) return true
        }
    }
    return false
}

function addTrackedSymbol(
    name: string,
    isExported: boolean,
    isDefault: boolean,
    exportedViaList: ReadonlySet<string>,
    defaultName: string | null,
    localSet: Set<string>,
    exportedSet: Set<string>,
): boolean {
    let changed = false
    if (!localSet.has(name)) {
        localSet.add(name)
        changed = true
    }
    if ((isExported || exportedViaList.has(name)) && !exportedSet.has(name)) {
        exportedSet.add(name)
        changed = true
    }
    if ((isDefault || defaultName === name) && !exportedSet.has('default')) {
        exportedSet.add('default')
        changed = true
    }
    return changed
}

function registerMobxClassInfo(
    name: string,
    info: MobxClassInfo,
    isExported: boolean,
    isDefault: boolean,
    exportedViaList: ReadonlySet<string>,
    defaultName: string | null,
    localMobxClasses: Map<string, MobxClassInfo>,
    exportedMobxClasses: Set<string>,
): void {
    info.name = name
    localMobxClasses.set(name, info)
    if (isExported || exportedViaList.has(name)) exportedMobxClasses.add(name)
    if (isDefault || defaultName === name) exportedMobxClasses.add('default')
}

function collectLocalMobxClassesInFile(
    sf: ts.SourceFile,
    mobxCore: MobxCoreBindings,
    exportedViaList: ReadonlySet<string>,
    defaultName: string | null,
    localMobxClasses: Map<string, MobxClassInfo>,
    exportedMobxClasses: Set<string>,
): void {
    for (const stmt of sf.statements) {
        if (ts.isClassDeclaration(stmt)) {
            const info = extractMobxClassInfo(stmt, mobxCore)
            if (!info) continue
            if (stmt.name) {
                registerMobxClassInfo(
                    stmt.name.text,
                    info,
                    hasExportModifier(stmt),
                    hasDefaultModifier(stmt),
                    exportedViaList,
                    defaultName,
                    localMobxClasses,
                    exportedMobxClasses,
                )
            }
            else if (hasDefaultModifier(stmt)) {
                exportedMobxClasses.add('default')
            }
            continue
        }
        if (!ts.isVariableStatement(stmt)) continue
        const isExp = hasExportModifier(stmt)
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
            const init = unwrapExpr(decl.initializer)
            if (!ts.isClassExpression(init)) continue
            const info = extractMobxClassInfo(init, mobxCore)
            if (!info) continue
            registerMobxClassInfo(
                decl.name.text,
                info,
                isExp,
                false,
                exportedViaList,
                defaultName,
                localMobxClasses,
                exportedMobxClasses,
            )
        }
    }
}

function collectLocalMobxStoresInFile(
    sf: ts.SourceFile,
    mobxCore: MobxCoreBindings,
    localMobxClasses: ReadonlyMap<string, MobxClassInfo>,
    exportedViaList: ReadonlySet<string>,
    defaultName: string | null,
    localStoreNames: Set<string>,
    exportedStoreNames: Set<string>,
): void {
    const isLocalStoreInit = (init: ts.Expression): boolean => {
        const u = unwrapExpr(init)
        if (isObservableCreationCall(u, mobxCore)) return true
        if (ts.isNewExpression(u)) {
            const ctor = unwrapExpr(u.expression)
            return ts.isIdentifier(ctor) && localMobxClasses.has(ctor.text)
        }
        return false
    }

    for (const stmt of sf.statements) {
        if (ts.isVariableStatement(stmt)) {
            const isExp = hasExportModifier(stmt)
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer || !isLocalStoreInit(decl.initializer)) continue
                addTrackedSymbol(decl.name.text, isExp, false, exportedViaList, defaultName, localStoreNames, exportedStoreNames)
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals && isLocalStoreInit(stmt.expression)) {
            exportedStoreNames.add('default')
        }
    }
}

function collectStoreContextsInFile(
    sf: ts.SourceFile,
    storeNames: ReadonlySet<string>,
    mobxClassNames: ReadonlySet<string>,
): Set<string> {
    const storeContexts = new Set<string>()
    for (const stmt of sf.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        for (const decl of stmt.declarationList.declarations) {
            if (ts.isIdentifier(decl.name) && decl.initializer
                && isCreateContextOfStore(decl.initializer, storeNames, mobxClassNames)) {
                storeContexts.add(decl.name.text)
            }
        }
    }
    return storeContexts
}

function collectStoreHooksInFile(
    sf: ts.SourceFile,
    storeNames: ReadonlySet<string>,
    mobxClassNames: ReadonlySet<string>,
    exportedViaList: ReadonlySet<string>,
    defaultName: string | null,
    localStoreHooks: Set<string>,
    exportedStoreHooks: Set<string>,
): boolean {
    const storeContexts = collectStoreContextsInFile(sf, storeNames, mobxClassNames)
    let changed = false

    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name && /^use[A-Z]/.test(stmt.name.text)) {
            if (!isHookReturningStore(stmt, storeNames, storeContexts)) continue
            if (addTrackedSymbol(
                stmt.name.text,
                hasExportModifier(stmt),
                hasDefaultModifier(stmt),
                exportedViaList,
                defaultName,
                localStoreHooks,
                exportedStoreHooks,
            )) {
                changed = true
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            const isExp = hasExportModifier(stmt)
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !/^use[A-Z]/.test(decl.name.text) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (!(ts.isArrowFunction(init) || ts.isFunctionExpression(init))) continue
                if (!isHookReturningStore(init, storeNames, storeContexts)) continue
                if (addTrackedSymbol(
                    decl.name.text,
                    isExp,
                    false,
                    exportedViaList,
                    defaultName,
                    localStoreHooks,
                    exportedStoreHooks,
                )) {
                    changed = true
                }
            }
        }
    }
    return changed
}

function collectMobxFileFacts(
    file: NormalizedFile,
    sf: ts.SourceFile,
    imports: FileImports,
): MobxFileFacts {
    const mobxCore = extractMobxCoreBindings(imports)
    const mobxReact = extractMobxReactBindings(imports)
    const localMobxClasses = new Map<string, MobxClassInfo>()
    const exportedMobxClasses = new Set<string>()
    const localStoreNames = new Set<string>()
    const exportedStoreNames = new Set<string>()
    const localStoreHooks = new Set<string>()
    const exportedStoreHooks = new Set<string>()

    if (mobxCore.hasAny) {
        const { named: exportedViaList, defaultName } = collectExportedLocalNames(sf)
        collectLocalMobxClassesInFile(sf, mobxCore, exportedViaList, defaultName, localMobxClasses, exportedMobxClasses)
        collectLocalMobxStoresInFile(sf, mobxCore, localMobxClasses, exportedViaList, defaultName, localStoreNames, exportedStoreNames)
        collectStoreHooksInFile(
            sf,
            localStoreNames,
            new Set(localMobxClasses.keys()),
            exportedViaList,
            defaultName,
            localStoreHooks,
            exportedStoreHooks,
        )
    }

    return {
        normKey: file.normKey,
        originalFile: file.originalFile,
        sf,
        imports,
        mobxCore,
        mobxReact,
        localMobxClasses,
        exportedMobxClasses,
        localStoreNames,
        exportedStoreNames,
        localStoreHooks,
        exportedStoreHooks,
    }
}

function resolveExportedSymbol(
    fileKey: string,
    exportedName: string,
    factsByFile: ReadonlyMap<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
    checkSet: (facts: MobxFileFacts) => ReadonlySet<string>,
    visited = new Set<string>(),
): boolean {
    const visitKey = `${fileKey}\0${exportedName}`
    if (visited.has(visitKey)) return false
    visited.add(visitKey)

    const facts = factsByFile.get(fileKey)
    if (!facts) return false
    if (checkSet(facts).has(exportedName)) return true

    // Follow explicit re-exports: `export { foo } from './bar'`
    const reExp = facts.imports.reExports.get(exportedName)
    if (reExp) {
        const target = resolveLocal(fileKey, reExp.source)
        if (target && resolveExportedSymbol(target, reExp.imported, factsByFile, resolveLocal, checkSet, visited)) {
            return true
        }
    }

    // Follow `export * from './bar'` (not for 'default')
    if (exportedName !== 'default') {
        for (const mod of facts.imports.exportAll) {
            const target = resolveLocal(fileKey, mod)
            if (target && resolveExportedSymbol(target, exportedName, factsByFile, resolveLocal, checkSet, visited)) {
                return true
            }
        }
    }
    return false
}

function collectImportedMobxSymbols(
    facts: MobxFileFacts,
    factsByFile: ReadonlyMap<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
): { classes: Set<string>, stores: Set<string>, hooks: Set<string> } {
    const classes = new Set<string>()
    const stores = new Set<string>()
    const hooks = new Set<string>()

    const recordTarget = (local: string, target: string, exportedName: string) => {
        if (resolveExportedSymbol(target, exportedName, factsByFile, resolveLocal, f => f.exportedMobxClasses)) {
            classes.add(local)
        }
        if (resolveExportedSymbol(target, exportedName, factsByFile, resolveLocal, f => f.exportedStoreNames)) {
            stores.add(local)
        }
        if (resolveExportedSymbol(target, exportedName, factsByFile, resolveLocal, f => f.exportedStoreHooks)) {
            hooks.add(local)
        }
    }

    for (const [local, ref] of facts.imports.named) {
        const target = resolveLocal(facts.normKey, ref.source)
        if (target) recordTarget(local, target, ref.imported)
    }
    for (const [local, mod] of facts.imports.defaults) {
        const target = resolveLocal(facts.normKey, mod)
        if (target) recordTarget(local, target, 'default')
    }

    return { classes, stores, hooks }
}

function propagateInstantiatedStoresInFile(
    facts: MobxFileFacts,
    importedClasses: ReadonlySet<string>,
    importedStores: ReadonlySet<string>,
    exportedViaList: ReadonlySet<string>,
    defaultName: string | null,
    allStoresHere: Set<string>,
): boolean {
    let changed = false

    for (const stmt of facts.sf.statements) {
        if (ts.isVariableStatement(stmt)) {
            const isExp = hasExportModifier(stmt)
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (!ts.isNewExpression(init)) continue
                const ctor = unwrapExpr(init.expression)
                if (!ts.isIdentifier(ctor) || !importedClasses.has(ctor.text)) continue
                allStoresHere.add(decl.name.text)
                if (addTrackedSymbol(
                    decl.name.text,
                    isExp,
                    false,
                    exportedViaList,
                    defaultName,
                    facts.localStoreNames,
                    facts.exportedStoreNames,
                )) {
                    changed = true
                }
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals && !facts.exportedStoreNames.has('default')) {
            const expr = unwrapExpr(stmt.expression)
            const isInstantiatedClass = ts.isNewExpression(expr)
                && ts.isIdentifier(unwrapExpr(expr.expression))
                && importedClasses.has((unwrapExpr(expr.expression) as ts.Identifier).text)
            if (isInstantiatedClass || (ts.isIdentifier(expr) && importedStores.has(expr.text))) {
                facts.exportedStoreNames.add('default')
                changed = true
            }
        }
    }

    for (const name of importedStores) {
        if (exportedViaList.has(name) && !facts.exportedStoreNames.has(name)) {
            facts.exportedStoreNames.add(name)
            changed = true
        }
    }

    return changed
}

function propagateMobxFileOnce(
    facts: MobxFileFacts,
    factsByFile: ReadonlyMap<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
): boolean {
    const { classes: importedClasses, stores: importedStores, hooks: importedHooks } = collectImportedMobxSymbols(
        facts,
        factsByFile,
        resolveLocal,
    )
    if (importedClasses.size === 0 && importedStores.size === 0 && importedHooks.size === 0) return false

    const allStoresHere = new Set<string>([...facts.localStoreNames, ...importedStores])
    const allClassesHere = new Set<string>([...facts.localMobxClasses.keys(), ...importedClasses])
    const { named: exportedViaList, defaultName } = collectExportedLocalNames(facts.sf)

    const storesChanged = propagateInstantiatedStoresInFile(
        facts,
        importedClasses,
        importedStores,
        exportedViaList,
        defaultName,
        allStoresHere,
    )
    const hooksChanged = collectStoreHooksInFile(
        facts.sf,
        allStoresHere,
        allClassesHere,
        exportedViaList,
        defaultName,
        facts.localStoreHooks,
        facts.exportedStoreHooks,
    )
    return storesChanged || hooksChanged
}

function propagateCrossFileMobxStores(
    factsByFile: Map<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
): void {
    // Up to 3 iterations to propagate: class -> singleton -> context/hook -> barrel
    for (let iter = 0; iter < 3; iter++) {
        let changed = false
        for (const facts of factsByFile.values()) {
            if (propagateMobxFileOnce(facts, factsByFile, resolveLocal)) changed = true
        }
        if (!changed) break
    }
}

// ── Rule 1: mobx-missing-observer ────────────────────────────────────────────

function containsJsxInRenderReturn(fn: ts.FunctionLikeDeclarationBase): boolean {
    if (!fn.body) return false
    let found = false
    const checkExpr = (node: ts.Node) => {
        if (found) return
        if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node) || ts.isJsxFragment(node)) {
            found = true
            return
        }
        if (ts.isFunctionLike(node) || ts.isClassLike(node)) return
        ts.forEachChild(node, checkExpr)
    }

    if (!ts.isBlock(fn.body)) {
        checkExpr(fn.body)
        return found
    }
    const walkStmts = (node: ts.Node) => {
        if (found) return
        if (node !== fn.body && (ts.isFunctionLike(node) || ts.isClassLike(node))) return
        if (ts.isReturnStatement(node) && node.expression) {
            checkExpr(node.expression)
            return
        }
        ts.forEachChild(node, walkStmts)
    }
    walkStmts(fn.body)
    return found
}

function collectObserverWrappedComponents(sf: ts.SourceFile, mobxReact: MobxReactBindings): {
    wrappedFnNodes: Set<ts.Node>
    wrappedCompNames: Set<string>
} {
    const wrappedFnNodes = new Set<ts.Node>()
    const wrappedCompNames = new Set<string>()
    if (!mobxReact.hasAny) return { wrappedFnNodes, wrappedCompNames }

    const markWrappedArg = (expr: ts.Expression) => {
        const u = unwrapExpr(expr)
        if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
            wrappedFnNodes.add(u)
            return
        }
        if (ts.isIdentifier(u)) {
            wrappedCompNames.add(u.text)
            return
        }
        // Handle observer(forwardRef(Comp)) / observer(memo(Comp)) / observer(forwardRef(() => ...))
        if (ts.isCallExpression(u) && u.arguments.length >= 1) {
            const innerCallee = unwrapExpr(u.expression)
            const cname = ts.isIdentifier(innerCallee)
                ? innerCallee.text
                : ts.isPropertyAccessExpression(innerCallee) ? innerCallee.name.text : ''
            if (cname === 'forwardRef' || cname === 'memo') {
                markWrappedArg(u.arguments[0])
            }
        }
    }

    const walk = (n: ts.Node) => {
        if (ts.isCallExpression(n) && isMobxObserverCallee(n.expression, mobxReact) && n.arguments.length >= 1) {
            markWrappedArg(n.arguments[0])
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)
    return { wrappedFnNodes, wrappedCompNames }
}

function isObserverJsxElement(node: ts.JsxElement, mobxReact: MobxReactBindings): boolean {
    const tag = node.openingElement.tagName
    if (ts.isIdentifier(tag)) {
        if (mobxReact.observerComponent.has(tag.text)) return true
        // Also recognize `<Observer>` if mobx-react / mobx-react-lite is imported in any way
        if (tag.text === 'Observer' && mobxReact.hasAny) return true
    }
    else if (ts.isPropertyAccessExpression(tag) && ts.isIdentifier(tag.expression)) {
        if (mobxReact.namespaces.has(tag.expression.text) && tag.name.text === 'Observer') return true
    }
    return false
}

function collectParamNames(fn: ts.FunctionLikeDeclarationBase): Set<string> {
    const names = new Set<string>()
    const collectBinding = (name: ts.BindingName) => {
        if (ts.isIdentifier(name)) {
            names.add(name.text)
        }
        else if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
            for (const el of name.elements) {
                if (ts.isBindingElement(el)) collectBinding(el.name)
            }
        }
    }
    for (const p of fn.parameters) collectBinding(p.name)
    return names
}

function isStoreInitInComponent(
    init: ts.Expression,
    knownStoreHooks: ReadonlySet<string>,
    knownMobxClasses: ReadonlySet<string>,
    mobxReact: MobxReactBindings,
): boolean {
    const u = unwrapExpr(init)
    if (isUseLocalObservableCall(u, mobxReact)) return true
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee) && knownStoreHooks.has(callee.text)) return true
        // useMemo(() => new MobxClass(), [])
        const cname = ts.isIdentifier(callee)
            ? callee.text
            : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
        if (cname === 'useMemo' && u.arguments.length >= 1) {
            const factory = unwrapExpr(u.arguments[0])
            if ((ts.isArrowFunction(factory) || ts.isFunctionExpression(factory)) && !ts.isBlock(factory.body)) {
                const ret = unwrapExpr(factory.body)
                if (ts.isNewExpression(ret)) {
                    const ctor = unwrapExpr(ret.expression)
                    if (ts.isIdentifier(ctor) && knownMobxClasses.has(ctor.text)) return true
                }
            }
        }
    }
    return false
}

function extractUseStateMobxStoreName(
    binding: ts.ArrayBindingPattern,
    init: ts.Expression,
    knownMobxClasses: ReadonlySet<string>,
): string | null {
    if (binding.elements.length === 0 || !ts.isCallExpression(init) || init.arguments.length === 0) return null
    const firstEl = binding.elements[0]
    if (!ts.isBindingElement(firstEl) || !ts.isIdentifier(firstEl.name)) return null
    const callee = unwrapExpr(init.expression)
    const cname = ts.isIdentifier(callee)
        ? callee.text
        : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
    if (cname !== 'useState') return null
    const arg = unwrapExpr(init.arguments[0])
    let created: ts.Expression | null = null
    if (ts.isNewExpression(arg)) created = arg
    else if ((ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) && !ts.isBlock(arg.body)) {
        created = unwrapExpr(arg.body)
    }
    if (!created || !ts.isNewExpression(created)) return null
    const ctor = unwrapExpr(created.expression)
    return ts.isIdentifier(ctor) && knownMobxClasses.has(ctor.text) ? firstEl.name.text : null
}

function isSyncMobxRenderCallback(fnNode: ts.ArrowFunction | ts.FunctionExpression): boolean {
    let cur: ts.Node = fnNode
    while (
        cur.parent
        && (ts.isParenthesizedExpression(cur.parent)
            || ts.isAsExpression(cur.parent)
            || ts.isSatisfiesExpression(cur.parent))
    ) {
        cur = cur.parent
    }
    const parent = cur.parent
    if (!parent || !ts.isCallExpression(parent)) return false
    if (parent.expression === cur && !hasAsyncModifier(fnNode)) return true
    if (parent.arguments[0] !== cur) return false
    const callee = unwrapExpr(parent.expression)
    if (ts.isPropertyAccessExpression(callee) && SYNC_ITER_METHODS.has(callee.name.text)) return true
    const cname = ts.isIdentifier(callee)
        ? callee.text
        : ts.isPropertyAccessExpression(callee) && ts.isIdentifier(unwrapExpr(callee.expression)) && (unwrapExpr(callee.expression) as ts.Identifier).text === 'React'
            ? callee.name.text
            : ''
    return cname === 'useMemo' && !hasAsyncModifier(fnNode)
}

function isMobxEventPropHandlerPass(node: ts.Node): boolean {
    let cur: ts.Node | undefined = node.parent
    if (cur && ts.isPropertyAccessExpression(cur) && cur.name.text === 'bind' && cur.parent && ts.isCallExpression(cur.parent)) {
        cur = cur.parent.parent
    }
    while (cur && ts.isParenthesizedExpression(cur)) cur = cur.parent
    if (cur && ts.isJsxExpression(cur) && cur.parent && ts.isJsxAttribute(cur.parent)) {
        const attrName = ts.isIdentifier(cur.parent.name) ? cur.parent.name.text : ''
        return EVENT_PROP_RE.test(attrName)
    }
    return false
}

function matchSyncMobxReadNode(
    n: ts.Node,
    sf: ts.SourceFile,
    activeStores: ReadonlySet<string>,
    shadowed: ReadonlySet<string>,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
): { symbol: string, line: number } | null {
    if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer) {
        const init = unwrapExpr(n.initializer)
        if (!ts.isIdentifier(init) || !activeStores.has(init.text) || shadowed.has(init.text)) return null
        if (isSuppressedAtNode(sf, n, supp, lineOf)) return null
        const firstProp = n.name.elements[0]
        const propLabel = firstProp && ts.isIdentifier(firstProp.name)
            ? `${init.text}.${firstProp.propertyName ? firstProp.propertyName.getText(sf) : firstProp.name.text}`
            : init.text
        return { symbol: propLabel, line: lineOf(n.getStart(sf)) }
    }

    if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
        const recv = unwrapExpr(n.expression)
        if (!ts.isIdentifier(recv) || !activeStores.has(recv.text) || shadowed.has(recv.text)) return null
        if (isMobxEventPropHandlerPass(n)) return null
        if (n.parent && ts.isTypeOfExpression(n.parent)) return null
        if (isSuppressedAtNode(sf, n, supp, lineOf)) return null
        const propText = ts.isPropertyAccessExpression(n)
            ? `.${n.name.text}`
            : `[${n.argumentExpression.getText(sf)}]`
        return { symbol: `${recv.text}${propText}`, line: lineOf(n.getStart(sf)) }
    }

    return null
}

function findSyncMobxReadInComponent(
    sf: ts.SourceFile,
    fn: ts.FunctionLikeDeclarationBase,
    fileStores: ReadonlySet<string>,
    knownStoreHooks: ReadonlySet<string>,
    knownMobxClasses: ReadonlySet<string>,
    mobxReact: MobxReactBindings,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
): { symbol: string, line: number } | null {
    if (!fn.body) return null

    const paramNames = collectParamNames(fn)
    const activeStores = new Set<string>()
    for (const s of fileStores) {
        if (!paramNames.has(s)) activeStores.add(s)
    }

    const shadowedLocals = new Set<string>()
    if (ts.isBlock(fn.body)) {
        const scanLocalDecls = (n: ts.Node) => {
            if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
            if (ts.isVariableDeclaration(n) && n.initializer) {
                const init = unwrapExpr(n.initializer)
                if (ts.isIdentifier(n.name)) {
                    if (isStoreInitInComponent(init, knownStoreHooks, knownMobxClasses, mobxReact)) {
                        activeStores.add(n.name.text)
                    }
                    else if (ts.isIdentifier(init) && activeStores.has(init.text) && n.name.text !== init.text) {
                        activeStores.add(n.name.text)
                    }
                    else if (activeStores.has(n.name.text)) {
                        shadowedLocals.add(n.name.text)
                    }
                }
                else if (ts.isArrayBindingPattern(n.name)) {
                    const stateStore = extractUseStateMobxStoreName(n.name, init, knownMobxClasses)
                    if (stateStore) activeStores.add(stateStore)
                }
            }
            ts.forEachChild(n, scanLocalDecls)
        }
        scanLocalDecls(fn.body)
    }

    for (const s of shadowedLocals) activeStores.delete(s)
    if (activeStores.size === 0) return null

    let hit: { symbol: string, line: number } | null = null

    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (hit || ts.isTypeNode(n) || ts.isClassLike(n)) return
        if (ts.isJsxElement(n) && isObserverJsxElement(n, mobxReact)) return

        if (n !== fn && ts.isFunctionLike(n)) {
            if ((ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && isSyncMobxRenderCallback(n)) {
                const nextShadowed = new Set(shadowed)
                for (const p of collectParamNames(n)) nextShadowed.add(p)
                if (n.body) walk(n.body, nextShadowed)
            }
            return
        }

        const matched = matchSyncMobxReadNode(n, sf, activeStores, shadowed, supp, lineOf)
        if (matched) {
            hit = matched
            return
        }

        ts.forEachChild(n, ch => walk(ch, shadowed))
    }

    walk(fn.body, new Set())
    return hit
}

function unwrapReactWrapperFn(expr: ts.Expression): ts.ArrowFunction | ts.FunctionExpression | null {
    const u = unwrapExpr(expr)
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) return u
    if (ts.isCallExpression(u) && u.arguments.length >= 1) {
        const callee = unwrapExpr(u.expression)
        const cname = ts.isIdentifier(callee)
            ? callee.text
            : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
        if (cname === 'memo' || cname === 'forwardRef') {
            return unwrapReactWrapperFn(u.arguments[0])
        }
    }
    return null
}

function analyzeMobxMissingObserver(
    facts: MobxFileFacts,
    factsByFile: ReadonlyMap<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
    out: MobxReduxRenderBug[],
): void {
    const imported = collectImportedMobxSymbols(facts, factsByFile, resolveLocal)
    const fileStores = new Set<string>([...facts.localStoreNames, ...imported.stores])
    const knownStoreHooks = new Set<string>([...facts.localStoreHooks, ...imported.hooks])
    const knownMobxClasses = new Set<string>([...facts.localMobxClasses.keys(), ...imported.classes])

    if (fileStores.size === 0 && knownStoreHooks.size === 0 && knownMobxClasses.size === 0 && !facts.mobxReact.useLocalObservable.size) {
        return
    }

    const { wrappedFnNodes, wrappedCompNames } = collectObserverWrappedComponents(facts.sf, facts.mobxReact)

    const checkComponent = (name: string, fn: ts.FunctionLikeDeclarationBase, declNode: ts.Node) => {
        if (wrappedFnNodes.has(fn) || wrappedCompNames.has(name)) return
        if (!containsJsxInRenderReturn(fn)) return
        if (isSuppressedAtNode(facts.sf, declNode, supp, lineOf)) return

        const readHit = findSyncMobxReadInComponent(
            facts.sf,
            fn,
            fileStores,
            knownStoreHooks,
            knownMobxClasses,
            facts.mobxReact,
            supp,
            lineOf,
        )
        if (!readHit) return

        out.push({
            kind: 'mobx-missing-observer',
            file: facts.originalFile,
            component: name,
            symbol: readHit.symbol,
            line: readHit.line,
            detail: `Component \`${name}\` reads MobX observable \`${readHit.symbol}\` during render without being wrapped in \`observer(...)\` or \`<Observer>\`; observable updates will not trigger re-renders.`,
            fix: `Wrap \`${name}\` with \`observer(...)\` from \`mobx-react-lite\` (or wrap the reactive JSX subtree in \`<Observer>{() => ...}</Observer>\`).`,
        })
    }

    for (const stmt of facts.sf.statements) {
        if (ts.isFunctionDeclaration(stmt)) {
            const compName = stmt.name?.text ?? (hasDefaultModifier(stmt) ? 'default' : null)
            if (compName && (compName === 'default' || PASCAL_CASE_RE.test(compName))) {
                checkComponent(compName, stmt, stmt)
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !PASCAL_CASE_RE.test(decl.name.text) || !decl.initializer) continue
                const fn = unwrapReactWrapperFn(decl.initializer)
                if (fn) checkComponent(decl.name.text, fn, stmt)
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const fn = unwrapReactWrapperFn(stmt.expression)
            if (fn) {
                const name = ts.isFunctionExpression(fn) && fn.name ? fn.name.text : 'default'
                checkComponent(name, fn, stmt)
            }
        }
    }
}

// ── Rule 2: mobx-reaction-leak ───────────────────────────────────────────────

function getEnclosingEffectCallback(node: ts.Node): { effectName: string, callback: ts.FunctionLikeDeclarationBase } | null {
    // Walk up to nearest enclosing function and check if it is the 1st argument to useEffect / useLayoutEffect
    let cur: ts.Node | undefined = node.parent
    while (cur) {
        if (ts.isFunctionLike(cur)) {
            const parent = cur.parent
            if (parent && ts.isCallExpression(parent) && parent.arguments[0] === cur) {
                const callee = unwrapExpr(parent.expression)
                const cname = ts.isIdentifier(callee)
                    ? callee.text
                    : ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === 'React'
                        ? callee.name.text
                        : ''
                if (cname === 'useEffect' || cname === 'useLayoutEffect') {
                    return { effectName: cname, callback: cur }
                }
            }
            return null
        }
        cur = cur.parent
    }
    return null
}

function isDisposerCleanedUpInEffect(
    disposerVar: string,
    effectBody: ts.Block,
): boolean {
    let cleaned = false
    // Track arrays/containers that hold `disposerVar` (e.g. `const disposers = []; disposers.push(dispose)`)
    const containerVars = new Set<string>([disposerVar])

    const scanContainers = (n: ts.Node) => {
        if (n !== effectBody && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            const init = unwrapExpr(n.initializer)
            if (ts.isArrayLiteralExpression(init)) {
                for (const el of init.elements) {
                    if (ts.isIdentifier(unwrapExpr(el)) && containerVars.has((unwrapExpr(el) as ts.Identifier).text)) {
                        containerVars.add(n.name.text)
                    }
                }
            }
        }
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'push') {
            const recv = unwrapExpr(n.expression.expression)
            if (ts.isIdentifier(recv)) {
                for (const arg of n.arguments) {
                    const u = unwrapExpr(arg)
                    if (ts.isIdentifier(u) && containerVars.has(u.text)) {
                        containerVars.add(recv.text)
                    }
                }
            }
        }
        // Assigned to an outer ref/property: `disposeRef.current = dispose`
        if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
            const rhs = unwrapExpr(n.right)
            if (ts.isIdentifier(rhs) && rhs.text === disposerVar) {
                cleaned = true
            }
        }
        ts.forEachChild(n, scanContainers)
    }
    scanContainers(effectBody)
    if (cleaned) return true

    const containsRef = (node: ts.Node): boolean => {
        let found = false
        const walk = (n: ts.Node) => {
            if (found) return
            if (ts.isIdentifier(n) && containerVars.has(n.text)) {
                // Ignore property names like `obj.dispose`
                if (ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) return
                found = true
                return
            }
            ts.forEachChild(n, walk)
        }
        walk(node)
        return found
    }

    const walkReturns = (n: ts.Node) => {
        if (cleaned) return
        if (n !== effectBody && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isReturnStatement(n) && n.expression && containsRef(n.expression)) {
            cleaned = true
            return
        }
        ts.forEachChild(n, walkReturns)
    }
    walkReturns(effectBody)
    return cleaned
}

function collectReactComponentWrapperTargets(
    sf: ts.SourceFile,
    mobxReact: MobxReactBindings,
): { wrappedFnNodes: Set<ts.Node>, wrappedCompNames: Set<string> } {
    const wrappedFnNodes = new Set<ts.Node>()
    const wrappedCompNames = new Set<string>()

    const isReactCompHoc = (calleeExpr: ts.Expression): boolean => {
        if (isMobxObserverCallee(calleeExpr, mobxReact)) return true
        const u = unwrapExpr(calleeExpr)
        const cname = ts.isIdentifier(u)
            ? u.text
            : ts.isPropertyAccessExpression(u) ? u.name.text : ''
        return cname === 'memo' || cname === 'forwardRef' || cname === 'observer'
    }

    const markWrappedArg = (expr: ts.Expression) => {
        const u = unwrapExpr(expr)
        if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) {
            wrappedFnNodes.add(u)
            return
        }
        if (ts.isIdentifier(u)) {
            wrappedCompNames.add(u.text)
            return
        }
        if (ts.isCallExpression(u) && u.arguments.length >= 1 && isReactCompHoc(u.expression)) {
            markWrappedArg(u.arguments[0])
        }
    }

    const walk = (n: ts.Node) => {
        if (ts.isCallExpression(n) && n.arguments.length >= 1 && isReactCompHoc(n.expression)) {
            markWrappedArg(n.arguments[0])
        }
        ts.forEachChild(n, walk)
    }
    walk(sf)
    return { wrappedFnNodes, wrappedCompNames }
}

function isInsideLeakProneReactionScope(
    node: ts.Node,
    wrappedFnNodes: ReadonlySet<ts.Node>,
    wrappedCompNames: ReadonlySet<string>,
): boolean {
    let cur: ts.Node | undefined = node.parent
    while (cur && !ts.isSourceFile(cur)) {
        // 1. Class constructor, method, accessor, or instance property initializer
        if (
            ts.isConstructorDeclaration(cur)
            || ts.isMethodDeclaration(cur)
            || ts.isGetAccessorDeclaration(cur)
            || ts.isSetAccessorDeclaration(cur)
            || (ts.isPropertyDeclaration(cur) && !hasStaticModifier(cur))
        ) {
            if (ts.isClassLike(cur.parent)) {
                return true
            }
        }

        if (ts.isFunctionDeclaration(cur) || ts.isFunctionExpression(cur) || ts.isArrowFunction(cur)) {
            // 2. Direct `useEffect` / `useLayoutEffect` callback (or nested inside one)
            const p: ts.Node | undefined = cur.parent
            if (p && ts.isCallExpression(p) && p.arguments[0] === cur) {
                const callee = unwrapExpr(p.expression)
                const cname = ts.isIdentifier(callee)
                    ? callee.text
                    : ts.isPropertyAccessExpression(callee) && ts.isIdentifier(unwrapExpr(callee.expression)) && (unwrapExpr(callee.expression) as ts.Identifier).text === 'React'
                        ? callee.name.text
                        : ''
                if (cname === 'useEffect' || cname === 'useLayoutEffect') {
                    return true
                }
            }

            // 3. React component wrapped in `observer(...)` / `memo(...)` / `forwardRef(...)`
            if (wrappedFnNodes.has(cur)) {
                return true
            }
            const fnName = getNamedOwnerForFn(cur)
            if (fnName && wrappedCompNames.has(fnName)) {
                return true
            }

            // 4. React custom hook (`use*`)
            if (fnName && /^use[A-Z]/.test(fnName)) {
                return true
            }

            // 5. React component (PascalCase or default-exported function returning JSX)
            if (fnName && PASCAL_CASE_RE.test(fnName) && containsJsxInRenderReturn(cur)) {
                return true
            }
            if (
                !fnName
                && ((ts.isFunctionDeclaration(cur) && hasDefaultModifier(cur))
                    || ((ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) && p && ts.isExportAssignment(p)))
                && containsJsxInRenderReturn(cur)
            ) {
                return true
            }
        }

        cur = cur.parent
    }
    return false
}

function matchDisposableMobxReactionCall(
    n: ts.CallExpression,
    mobxCore: MobxCoreBindings,
): 'autorun' | 'reaction' | 'when' | null {
    if (matchesMobxCoreCall(n.expression, mobxCore.autorun, 'autorun', mobxCore.namespaces)) return 'autorun'
    if (matchesMobxCoreCall(n.expression, mobxCore.reaction, 'reaction', mobxCore.namespaces)) return 'reaction'
    if (!matchesMobxCoreCall(n.expression, mobxCore.when, 'when', mobxCore.namespaces)) return null

    // Zero-FP: 1-arg Promise form `when(() => cond)` or `when(() => cond, { timeout })`
    if (n.arguments.length < 2) return null
    const secondArg = unwrapExpr(n.arguments[1])
    if (ts.isObjectLiteralExpression(secondArg)) return null

    let p: ts.Node | undefined = n.parent
    while (p && ts.isParenthesizedExpression(p)) p = p.parent
    const isPromiseUse = Boolean(
        p && (
            ts.isAwaitExpression(p)
            || (ts.isPropertyAccessExpression(p) && (p.name.text === 'then' || p.name.text === 'catch' || p.name.text === 'finally'))
        ),
    )
    return isPromiseUse ? null : 'when'
}

function checkMobxReactionCallLeak(
    n: ts.CallExpression,
    apiName: 'autorun' | 'reaction' | 'when',
    owner: string,
    facts: MobxFileFacts,
    wrappedFnNodes: ReadonlySet<ts.Node>,
    wrappedCompNames: ReadonlySet<string>,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
    out: MobxReduxEffectHazard[],
): void {
    const { sf } = facts
    if (isSuppressedAtNode(sf, n, supp, lineOf)) return

    let parent: ts.Node | undefined = n.parent
    while (parent && (ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent) || ts.isNonNullExpression(parent))) {
        parent = parent.parent
    }
    const isBareStatement = Boolean(parent && (ts.isExpressionStatement(parent) || ts.isVoidExpression(parent)))
    const effectCtx = getEnclosingEffectCallback(n)

    if (isBareStatement) {
        if (!effectCtx && !isInsideLeakProneReactionScope(n, wrappedFnNodes, wrappedCompNames)) return
        out.push({
            kind: 'mobx-reaction-leak',
            file: facts.originalFile,
            component: owner,
            symbol: apiName,
            line: lineOf(n.getStart(sf)),
            detail: effectCtx
                ? `\`${apiName}(...)\` inside \`${effectCtx.effectName}\` discards its disposer; the MobX reaction stays subscribed across re-renders and unmount, leaking memory and running stale effects.`
                : `\`${apiName}(...)\` discards its returned disposer; the MobX reaction can never be cleaned up and will leak subscriptions.`,
            fix: effectCtx
                ? `Return the disposer from \`${effectCtx.effectName}\` (\`return ${apiName}(...)\`) or invoke it inside the cleanup function.`
                : `Capture the disposer (\`const dispose = ${apiName}(...)\`) and call \`dispose()\` during teardown/unmount.`,
        })
        return
    }

    if (
        effectCtx
        && parent
        && ts.isVariableDeclaration(parent)
        && ts.isIdentifier(parent.name)
        && effectCtx.callback.body
        && ts.isBlock(effectCtx.callback.body)
        && !isDisposerCleanedUpInEffect(parent.name.text, effectCtx.callback.body)
    ) {
        const varName = parent.name.text
        out.push({
            kind: 'mobx-reaction-leak',
            file: facts.originalFile,
            component: owner,
            symbol: apiName,
            line: lineOf(n.getStart(sf)),
            detail: `\`${apiName}(...)\` disposer \`${varName}\` inside \`${effectCtx.effectName}\` is never invoked or returned in a cleanup function.`,
            fix: `Return \`${varName}\` (or \`() => { ${varName}() }\`) from \`${effectCtx.effectName}\` to dispose the reaction on unmount.`,
        })
    }
}

function analyzeMobxReactionLeaks(
    facts: MobxFileFacts,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
    out: MobxReduxEffectHazard[],
): void {
    const { mobxCore, mobxReact, sf } = facts
    if (!mobxCore.hasAny) return
    const hasReactionApi = mobxCore.autorun.size > 0
        || mobxCore.reaction.size > 0
        || mobxCore.when.size > 0
        || mobxCore.namespaces.size > 0
    if (!hasReactionApi) return

    const { wrappedFnNodes, wrappedCompNames } = collectReactComponentWrapperTargets(sf, mobxReact)

    const walk = (n: ts.Node, owner: string) => {
        const nextOwner = getNamedOwnerForFn(n) ?? owner
        if (ts.isCallExpression(n)) {
            const apiName = matchDisposableMobxReactionCall(n, mobxCore)
            if (apiName) {
                checkMobxReactionCallLeak(n, apiName, nextOwner, facts, wrappedFnNodes, wrappedCompNames, supp, lineOf, out)
            }
        }
        ts.forEachChild(n, ch => walk(ch, nextOwner))
    }

    walk(sf, '<module>')
}

// ── Rule 3: mobx-async-mutation-no-action ────────────────────────────────────

function isMobxActionWrapperCall(node: ts.CallExpression, mobxCore: MobxCoreBindings): boolean {
    return matchesMobxCoreCall(node.expression, mobxCore.runInAction, 'runInAction', mobxCore.namespaces)
        || matchesMobxCoreCall(node.expression, mobxCore.action, 'action', mobxCore.namespaces)
}

function getMutationTargetOnAllowedRoot(
    node: ts.Node,
    allowThis: boolean,
    nonObservableThisFields: ReadonlySet<string>,
    allowedStoreNames: ReadonlySet<string>,
): string | null {
    const checkChain = (expr: ts.Expression): string | null => {
        const chain = getRootThisOrIdChain(expr)
        if (!chain || !chain.hasProp) return null
        if (chain.root === 'this') {
            if (!allowThis) return null
            if (nonObservableThisFields.has(chain.parts[0])) return null
            return formatChain('this', chain.parts)
        }
        if (allowedStoreNames.has(chain.root)) {
            return formatChain(chain.root, chain.parts)
        }
        return null
    }

    // `this.x = ...`, `this.x += ...`, `this.a.b = ...`
    if (ts.isBinaryExpression(node) && ASSIGNMENT_OPS.has(node.operatorToken.kind)) {
        return checkChain(node.left)
    }
    // `this.count++`, `++this.count`
    if ((ts.isPostfixUnaryExpression(node) || ts.isPrefixUnaryExpression(node))
        && (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)) {
        return checkChain(node.operand)
    }
    // `delete this.x`
    if (ts.isDeleteExpression(node)) {
        return checkChain(node.expression)
    }
    // `this.items.push(...)`, `this.map.set(...)`, `this.set.add(...)`
    if (ts.isCallExpression(node)) {
        const callee = unwrapExpr(node.expression)
        if (ts.isPropertyAccessExpression(callee) && MOBX_COLLECTION_MUTATORS.has(callee.name.text)) {
            const recvTarget = checkChain(callee.expression)
            if (recvTarget) {
                return `${recvTarget}.${callee.name.text}()`
            }
        }
    }
    return null
}

function findPostAwaitMobxMutation(
    sf: ts.SourceFile,
    fn: ts.FunctionLikeDeclarationBase,
    mobxCore: MobxCoreBindings,
    allowThis: boolean,
    nonObservableThisFields: ReadonlySet<string>,
    allowedStoreNames: ReadonlySet<string>,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
): { symbol: string, line: number } | null {
    if (!fn.body) return null
    let hit: { symbol: string, line: number } | null = null

    // Evaluates expressions in execution order; returns whether an `await` was encountered
    const scanExpr = (node: ts.Node, seenAwait: boolean): boolean => {
        if (ts.isTypeNode(node)) return seenAwait
        // Do not descend into nested functions/classes
        if (node !== fn && (ts.isFunctionLike(node) || ts.isClassLike(node))) return seenAwait
        // Safe action wrapper: `runInAction(() => ...)` or `action(() => ...)()`
        if (ts.isCallExpression(node) && isMobxActionWrapperCall(node, mobxCore)) {
            return seenAwait
        }
        // `await expr`: evaluate operand first, then mark seenAwait = true
        if (ts.isAwaitExpression(node)) {
            scanExpr(node.expression, seenAwait)
            return true
        }
        // Binary assignment: evaluate RHS BEFORE the assignment itself!
        // This accurately catches `this.user = await fetchUser()`.
        if (ts.isBinaryExpression(node) && ASSIGNMENT_OPS.has(node.operatorToken.kind)) {
            let afterRhs = scanExpr(node.right, seenAwait)
            afterRhs = scanExpr(node.left, afterRhs)
            if (afterRhs && !hit) {
                const target = getMutationTargetOnAllowedRoot(node, allowThis, nonObservableThisFields, allowedStoreNames)
                if (target && !isSuppressedAtNode(sf, node, supp, lineOf)) {
                    hit = { symbol: target, line: lineOf(node.getStart(sf)) }
                }
            }
            return afterRhs
        }

        // Check other mutation expressions (postfix/prefix ++/--, delete, mutating collection call)
        let curAwait = seenAwait
        // For call expressions, arguments evaluate before the call executes
        if (ts.isCallExpression(node)) {
            curAwait = scanExpr(node.expression, curAwait)
            for (const arg of node.arguments) {
                curAwait = scanExpr(arg, curAwait)
            }
            if (curAwait && !hit) {
                const target = getMutationTargetOnAllowedRoot(node, allowThis, nonObservableThisFields, allowedStoreNames)
                if (target && !isSuppressedAtNode(sf, node, supp, lineOf)) {
                    hit = { symbol: target, line: lineOf(node.getStart(sf)) }
                }
            }
            return curAwait
        }

        if ((ts.isPostfixUnaryExpression(node) || ts.isPrefixUnaryExpression(node) || ts.isDeleteExpression(node))) {
            ts.forEachChild(node, ch => {
                curAwait = scanExpr(ch, curAwait)
            })
            if (curAwait && !hit) {
                const target = getMutationTargetOnAllowedRoot(node, allowThis, nonObservableThisFields, allowedStoreNames)
                if (target && !isSuppressedAtNode(sf, node, supp, lineOf)) {
                    hit = { symbol: target, line: lineOf(node.getStart(sf)) }
                }
            }
            return curAwait
        }

        ts.forEachChild(node, ch => {
            curAwait = scanExpr(ch, curAwait)
        })
        return curAwait
    }

    const alwaysTerminates = (stmt: ts.Statement): boolean => {
        if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true
        if (ts.isBlock(stmt)) {
            return stmt.statements.some(alwaysTerminates)
        }
        if (ts.isIfStatement(stmt)) {
            return Boolean(stmt.elseStatement)
                && alwaysTerminates(stmt.thenStatement)
                && alwaysTerminates(stmt.elseStatement!)
        }
        return false
    }

    const scanStmt = (stmt: ts.Statement, seenAwait: boolean): boolean => {
        if (ts.isBlock(stmt)) {
            let cur = seenAwait
            for (const s of stmt.statements) {
                cur = scanStmt(s, cur)
            }
            return cur
        }
        if (ts.isIfStatement(stmt)) {
            const afterCond = scanExpr(stmt.expression, seenAwait)
            const afterThen = scanStmt(stmt.thenStatement, afterCond)
            const afterElse = stmt.elseStatement ? scanStmt(stmt.elseStatement, afterCond) : afterCond
            const thenFallsThrough = !alwaysTerminates(stmt.thenStatement)
            const elseFallsThrough = !stmt.elseStatement || !alwaysTerminates(stmt.elseStatement)
            return (thenFallsThrough && afterThen) || (elseFallsThrough && afterElse)
        }
        if (ts.isTryStatement(stmt)) {
            const afterTry = scanStmt(stmt.tryBlock, seenAwait)
            const afterCatch = stmt.catchClause ? scanStmt(stmt.catchClause.block, afterTry) : afterTry
            const afterFinally = stmt.finallyBlock ? scanStmt(stmt.finallyBlock, afterTry || afterCatch) : (afterTry || afterCatch)
            return afterFinally
        }
        if (ts.isForOfStatement(stmt)) {
            // `for await (...)` itself suspends before body executes
            let cur = seenAwait || Boolean(stmt.awaitModifier)
            cur = scanExpr(stmt.expression, cur)
            const afterBody = scanStmt(stmt.statement, cur)
            return afterBody
        }
        if (ts.isForInStatement(stmt)) {
            const afterExpr = scanExpr(stmt.expression, seenAwait)
            return scanStmt(stmt.statement, afterExpr)
        }
        if (ts.isForStatement(stmt)) {
            let cur = seenAwait
            if (stmt.initializer) cur = scanExpr(stmt.initializer, cur)
            if (stmt.condition) cur = scanExpr(stmt.condition, cur)
            cur = scanStmt(stmt.statement, cur)
            if (stmt.incrementor) cur = scanExpr(stmt.incrementor, cur)
            return cur
        }
        if (ts.isWhileStatement(stmt)) {
            const afterCond = scanExpr(stmt.expression, seenAwait)
            return scanStmt(stmt.statement, afterCond)
        }
        if (ts.isDoStatement(stmt)) {
            const afterBody = scanStmt(stmt.statement, seenAwait)
            return scanExpr(stmt.expression, afterBody)
        }
        if (ts.isSwitchStatement(stmt)) {
            let cur = scanExpr(stmt.expression, seenAwait)
            let anyBranchAwait = cur
            for (const clause of stmt.caseBlock.clauses) {
                let branchAwait = cur
                for (const s of clause.statements) {
                    branchAwait = scanStmt(s, branchAwait)
                }
                anyBranchAwait = anyBranchAwait || branchAwait
            }
            return anyBranchAwait
        }
        return scanExpr(stmt, seenAwait)
    }

    if (ts.isBlock(fn.body)) {
        let cur = false
        for (const s of fn.body.statements) {
            cur = scanStmt(s, cur)
            if (hit) break
        }
    }
    else {
        scanExpr(fn.body, false)
    }
    return hit
}

function extractAsyncMobxMemberFn(
    member: ts.ClassElement,
    mobxCore: MobxCoreBindings,
): { fn: ts.FunctionLikeDeclarationBase, name: string } | null {
    if (ts.isMethodDeclaration(member)) {
        if (member.asteriskToken || !hasAsyncModifier(member)) return null
        return { fn: member, name: getPropertyKeyName(member.name) ?? '<method>' }
    }
    if (ts.isPropertyDeclaration(member) && member.initializer) {
        const init = unwrapExpr(member.initializer)
        if (ts.isCallExpression(init) && matchesMobxCoreCall(init.expression, mobxCore.flow, 'flow', mobxCore.namespaces)) {
            return null
        }
        if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && hasAsyncModifier(init) && !init.asteriskToken) {
            return { fn: init, name: getPropertyKeyName(member.name) ?? '<method>' }
        }
    }
    return null
}

function analyzeMobxAsyncMutations(
    facts: MobxFileFacts,
    factsByFile: ReadonlyMap<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
    out: MobxReduxRenderBug[],
): void {
    const { mobxCore, sf } = facts
    if (!mobxCore.hasAny) return

    const imported = collectImportedMobxSymbols(facts, factsByFile, resolveLocal)
    const storesInScope = new Set<string>([...facts.localStoreNames, ...imported.stores])

    // 1. Async methods and async arrow properties on MobX classes
    for (const clsInfo of facts.localMobxClasses.values()) {
        for (const member of clsInfo.node.members) {
            const asyncMember = extractAsyncMobxMemberFn(member, mobxCore)
            if (!asyncMember || isSuppressedAtNode(sf, member, supp, lineOf)) continue

            const hit = findPostAwaitMobxMutation(
                sf,
                asyncMember.fn,
                mobxCore,
                true,
                clsInfo.nonObservableFields,
                storesInScope,
                supp,
                lineOf,
            )
            if (!hit) continue
            out.push({
                kind: 'mobx-async-mutation-no-action',
                file: facts.originalFile,
                component: clsInfo.name,
                symbol: hit.symbol,
                line: hit.line,
                detail: `Async MobX method \`${clsInfo.name}.${asyncMember.name}\` mutates observable \`${hit.symbol}\` after an \`await\` without \`runInAction\`; MobX actions only cover the synchronous tick before the first \`await\`.`,
                fix: `Wrap post-\`await\` observable mutations in \`runInAction(() => { ... })\`, or convert the method to a MobX \`flow\` generator.`,
            })
        }
    }

    // 2. Standalone `action(async () => ...)` or `action('name', async () => ...)`
    const walk = (n: ts.Node, owner: string) => {
        const nextOwner = getNamedOwnerForFn(n) ?? owner
        if (ts.isCallExpression(n) && matchesMobxCoreCall(n.expression, mobxCore.action, 'action', mobxCore.namespaces)) {
            const fnArg = n.arguments.length >= 2
                ? unwrapExpr(n.arguments[1])
                : n.arguments.length === 1
                    ? unwrapExpr(n.arguments[0])
                    : null
            if (fnArg && (ts.isArrowFunction(fnArg) || ts.isFunctionExpression(fnArg))
                && hasAsyncModifier(fnArg) && !fnArg.asteriskToken
                && !isSuppressedAtNode(sf, n, supp, lineOf)) {
                const hit = findPostAwaitMobxMutation(
                    sf,
                    fnArg,
                    mobxCore,
                    true,
                    new Set(),
                    storesInScope,
                    supp,
                    lineOf,
                )
                if (hit) {
                    out.push({
                        kind: 'mobx-async-mutation-no-action',
                        file: facts.originalFile,
                        component: nextOwner,
                        symbol: hit.symbol,
                        line: hit.line,
                        detail: `Async \`action(...)\` mutates observable \`${hit.symbol}\` after an \`await\` without \`runInAction\`; only synchronous code before the first \`await\` runs inside the action.`,
                        fix: `Wrap post-\`await\` mutations in \`runInAction(() => { ... })\` or use MobX \`flow\`.`,
                    })
                }
            }
        }
        ts.forEachChild(n, ch => walk(ch, nextOwner))
    }
    walk(sf, '<module>')
}

// ── Rule 4: mobx-computed-side-effect ────────────────────────────────────────

function isFetchCall(node: ts.CallExpression): boolean {
    const callee = unwrapExpr(node.expression)
    if (ts.isIdentifier(callee) && callee.text === 'fetch') return true
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'fetch') {
        const recv = unwrapExpr(callee.expression)
        if (ts.isIdentifier(recv) && (recv.text === 'window' || recv.text === 'globalThis' || recv.text === 'self')) {
            return true
        }
    }
    return false
}

function findComputedSideEffect(
    sf: ts.SourceFile,
    body: ts.Node,
    allowThis: boolean,
    nonObservableThisFields: ReadonlySet<string>,
    allowedStoreNames: ReadonlySet<string>,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
): { symbol: string, line: number, isFetch: boolean } | null {
    let hit: { symbol: string, line: number, isFetch: boolean } | null = null

    const isSyncCallback = (fnNode: ts.ArrowFunction | ts.FunctionExpression): boolean => {
        const parent = fnNode.parent
        if (!ts.isCallExpression(parent)) return false
        const callee = unwrapExpr(parent.expression)
        if (ts.isPropertyAccessExpression(callee) && SYNC_ITER_METHODS.has(callee.name.text)) {
            return parent.arguments[0] === fnNode
        }
        return false
    }

    const walk = (n: ts.Node) => {
        if (hit) return
        if (ts.isTypeNode(n)) return
        if (ts.isClassLike(n)) return
        if (n !== body && ts.isFunctionLike(n)) {
            if ((ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && isSyncCallback(n) && n.body) {
                walk(n.body)
            }
            return
        }

        if (ts.isCallExpression(n) && isFetchCall(n)) {
            if (!isSuppressedAtNode(sf, n, supp, lineOf)) {
                hit = { symbol: 'fetch', line: lineOf(n.getStart(sf)), isFetch: true }
                return
            }
        }

        const mutTarget = getMutationTargetOnAllowedRoot(n, allowThis, nonObservableThisFields, allowedStoreNames)
        if (mutTarget && !isSuppressedAtNode(sf, n, supp, lineOf)) {
            hit = { symbol: mutTarget, line: lineOf(n.getStart(sf)), isFetch: false }
            return
        }

        ts.forEachChild(n, walk)
    }

    walk(body)
    return hit
}

function analyzeMobxComputedSideEffects(
    facts: MobxFileFacts,
    factsByFile: ReadonlyMap<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
    out: MobxReduxRenderBug[],
): void {
    const { mobxCore, sf } = facts
    if (!mobxCore.hasAny) return

    const storesInScope = new Set<string>(facts.localStoreNames)
    for (const [local, ref] of facts.imports.named) {
        const target = resolveLocal(facts.normKey, ref.source)
        if (target && resolveExportedSymbol(target, ref.imported, factsByFile, resolveLocal, f => f.exportedStoreNames)) {
            storesInScope.add(local)
        }
    }
    for (const [local, mod] of facts.imports.defaults) {
        const target = resolveLocal(facts.normKey, mod)
        if (target && resolveExportedSymbol(target, 'default', factsByFile, resolveLocal, f => f.exportedStoreNames)) {
            storesInScope.add(local)
        }
    }

    // 1. Getters (`get foo()`) on MobX classes
    for (const clsInfo of facts.localMobxClasses.values()) {
        for (const member of clsInfo.node.members) {
            if (!ts.isGetAccessorDeclaration(member) || !member.body) continue
            const getterName = getPropertyKeyName(member.name) ?? '<getter>'
            if (clsInfo.nonObservableFields.has(getterName)) continue
            if (isSuppressedAtNode(sf, member, supp, lineOf)) continue

            const hit = findComputedSideEffect(
                sf,
                member.body,
                true,
                clsInfo.nonObservableFields,
                storesInScope,
                supp,
                lineOf,
            )
            if (hit) {
                out.push({
                    kind: 'mobx-computed-side-effect',
                    file: facts.originalFile,
                    component: clsInfo.name,
                    symbol: hit.isFetch ? `get ${getterName} -> fetch()` : hit.symbol,
                    line: hit.line,
                    detail: hit.isFetch
                        ? `MobX computed getter \`${clsInfo.name}.${getterName}\` calls \`fetch(...)\`; computed derivations must remain pure and side-effect free.`
                        : `MobX computed getter \`${clsInfo.name}.${getterName}\` mutates \`${hit.symbol}\`; mutating observables during computed evaluation triggers infinite reaction loops or MobX invariant errors.`,
                    fix: `Keep \`get ${getterName}()\` a pure derivation; move mutations or network calls into an action or \`reaction\`/\`autorun\`.`,
                })
            }
        }
    }

    // 2. Standalone `computed(() => ...)`
    if (mobxCore.computed.size > 0 || mobxCore.namespaces.size > 0) {
        const walk = (n: ts.Node, owner: string) => {
            const nextOwner = getNamedOwnerForFn(n) ?? owner
            if (ts.isCallExpression(n)
                && matchesMobxCoreCall(n.expression, mobxCore.computed, 'computed', mobxCore.namespaces)
                && n.arguments.length >= 1) {
                const fnArg = unwrapExpr(n.arguments[0])
                if ((ts.isArrowFunction(fnArg) || ts.isFunctionExpression(fnArg))
                    && !isSuppressedAtNode(sf, n, supp, lineOf)) {
                    const hit = findComputedSideEffect(
                        sf,
                        fnArg.body,
                        true,
                        new Set(),
                        storesInScope,
                        supp,
                        lineOf,
                    )
                    if (hit) {
                        out.push({
                            kind: 'mobx-computed-side-effect',
                            file: facts.originalFile,
                            component: nextOwner,
                            symbol: hit.isFetch ? 'computed -> fetch()' : hit.symbol,
                            line: hit.line,
                            detail: hit.isFetch
                                ? `\`computed(...)\` calls \`fetch(...)\`; MobX computed derivations must be pure and side-effect free.`
                                : `\`computed(...)\` mutates \`${hit.symbol}\`; mutating observables inside a computed derivation causes infinite loops or MobX invariant errors.`,
                            fix: `Remove side effects from \`computed(...)\` and move mutations or network calls into an action or reaction.`,
                        })
                    }
                }
            }
            ts.forEachChild(n, ch => walk(ch, nextOwner))
        }
        walk(sf, '<module>')
    }
}

// ── Redux / RTK Analysis ─────────────────────────────────────────────────────

interface ReduxSelectorDef {
    file: string
    name: string
    reason: string
}

function collectSelectorLocalBindings(body: ts.Block): Map<string, ts.Expression> {
    const bindings = new Map<string, ts.Expression>()
    const walk = (n: ts.Node) => {
        if (n !== body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
            bindings.set(n.name.text, n.initializer)
        }
        ts.forEachChild(n, walk)
    }
    walk(body)
    return bindings
}

function findFreshCallReturnReason(
    call: ts.CallExpression,
    visited: Set<string>,
    findExprReason: (expr: ts.Expression) => string | null,
    resolveNamedSelector?: (name: string) => ReduxSelectorDef | null,
): string | null {
    const callee = unwrapExpr(call.expression)
    if (ts.isPropertyAccessExpression(callee)) {
        const recv = unwrapExpr(callee.expression)
        const method = callee.name.text
        if (ts.isIdentifier(recv) && recv.text === 'Object'
            && (method === 'keys' || method === 'values' || method === 'entries')) {
            return `Object.${method}(...)`
        }
        if (ts.isIdentifier(recv) && recv.text === 'Array' && method === 'from') {
            return 'Array.from(...)'
        }
        if (FRESH_ARRAY_METHODS.has(method)) {
            if ((method === 'slice' || method === 'concat') && isDefinitelyStringExpr(recv)) return null
            return `.${method}(...)`
        }
        if (IN_PLACE_SORT_REVERSE.has(method)) {
            const inner = findExprReason(recv)
            if (inner) return `${inner}.${method}(...)`
        }
        return null
    }
    if (ts.isIdentifier(callee) && resolveNamedSelector && !visited.has(`call:${callee.text}`)) {
        visited.add(`call:${callee.text}`)
        const def = resolveNamedSelector(callee.text)
        visited.delete(`call:${callee.text}`)
        if (def) return `${def.name}(...) returning ${def.reason}`
    }
    return null
}

function findFreshReturnReason(
    expr: ts.Expression,
    localBindings: ReadonlyMap<string, ts.Expression>,
    visited: Set<string>,
    resolveNamedSelector?: (name: string) => ReduxSelectorDef | null,
): string | null {
    const u = unwrapExpr(expr)
    if (ts.isJsxElement(u) || ts.isJsxSelfClosingElement(u) || ts.isJsxFragment(u)) return null

    if (ts.isConditionalExpression(u)) {
        return findFreshReturnReason(u.whenTrue, localBindings, visited, resolveNamedSelector)
            ?? findFreshReturnReason(u.whenFalse, localBindings, visited, resolveNamedSelector)
    }
    if (ts.isBinaryExpression(u)) {
        const op = u.operatorToken.kind
        if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken) {
            return findFreshReturnReason(u.left, localBindings, visited, resolveNamedSelector)
                ?? findFreshReturnReason(u.right, localBindings, visited, resolveNamedSelector)
        }
        if (op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.CommaToken) {
            return findFreshReturnReason(u.right, localBindings, visited, resolveNamedSelector)
        }
        return null
    }
    if (ts.isArrayLiteralExpression(u)) return 'fresh array literal ([...])'
    if (ts.isObjectLiteralExpression(u)) return 'fresh object literal ({...})'
    if (ts.isNewExpression(u)) {
        const ctor = unwrapExpr(u.expression)
        return ts.isIdentifier(ctor) && (ctor.text === 'Set' || ctor.text === 'Map') ? `new ${ctor.text}(...)` : null
    }
    if (ts.isCallExpression(u)) {
        return findFreshCallReturnReason(
            u,
            visited,
            inner => findFreshReturnReason(inner, localBindings, visited, resolveNamedSelector),
            resolveNamedSelector,
        )
    }
    if (ts.isIdentifier(u) && localBindings.has(u.text) && !visited.has(u.text)) {
        visited.add(u.text)
        const res = findFreshReturnReason(localBindings.get(u.text)!, localBindings, visited, resolveNamedSelector)
        visited.delete(u.text)
        return res
    }
    return null
}

function inspectReduxSelectorFn(
    fn: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration,
    resolveNamedSelector?: (name: string) => ReduxSelectorDef | null,
): string | null {
    if (fn.parameters.length === 0 || !fn.body) return null
    if (!ts.isBlock(fn.body)) {
        return findFreshReturnReason(fn.body, new Map(), new Set(), resolveNamedSelector)
    }
    const localBindings = collectSelectorLocalBindings(fn.body)
    let reason: string | null = null
    const walk = (n: ts.Node) => {
        if (reason) return
        if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
        if (ts.isReturnStatement(n) && n.expression) {
            reason = findFreshReturnReason(n.expression, localBindings, new Set(), resolveNamedSelector)
            if (reason) return
        }
        ts.forEachChild(n, walk)
    }
    walk(fn.body)
    return reason
}

function recordPlainSelectorIfUnstable(
    name: string,
    fn: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration,
    originalFile: string,
    isExported: boolean,
    isDefault: boolean,
    exportedViaList: ReadonlySet<string>,
    defaultName: string | null,
    local: Map<string, ReduxSelectorDef>,
    exported: Map<string, ReduxSelectorDef>,
    resolveLocalDef: (name: string) => ReduxSelectorDef | null,
): void {
    const reason = inspectReduxSelectorFn(fn, resolveLocalDef)
    if (!reason) return
    const def: ReduxSelectorDef = { file: originalFile, name, reason }
    local.set(name, def)
    if (isExported || exportedViaList.has(name)) exported.set(name, def)
    if (isDefault || defaultName === name) exported.set('default', def)
}

function extractPlainSelectorsFromFile(
    sf: ts.SourceFile,
    originalFile: string,
): {
    local: Map<string, ReduxSelectorDef>
    exported: Map<string, ReduxSelectorDef>
} {
    const local = new Map<string, ReduxSelectorDef>()
    const exported = new Map<string, ReduxSelectorDef>()
    const { named: exportedViaList, defaultName } = collectExportedLocalNames(sf)
    const resolveLocalDef = (name: string): ReduxSelectorDef | null => local.get(name) ?? null

    for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.name) {
            recordPlainSelectorIfUnstable(
                stmt.name.text,
                stmt,
                originalFile,
                hasExportModifier(stmt),
                hasDefaultModifier(stmt),
                exportedViaList,
                defaultName,
                local,
                exported,
                resolveLocalDef,
            )
        }
        else if (ts.isVariableStatement(stmt)) {
            const isExp = hasExportModifier(stmt)
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                if (!(ts.isArrowFunction(init) || ts.isFunctionExpression(init))) continue
                recordPlainSelectorIfUnstable(
                    decl.name.text,
                    init,
                    originalFile,
                    isExp,
                    false,
                    exportedViaList,
                    defaultName,
                    local,
                    exported,
                    resolveLocalDef,
                )
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const expr = unwrapExpr(stmt.expression)
            if (!(ts.isArrowFunction(expr) || ts.isFunctionExpression(expr))) continue
            const reason = inspectReduxSelectorFn(expr, resolveLocalDef)
            if (reason) exported.set('default', { file: originalFile, name: 'default', reason })
        }
    }

    return { local, exported }
}

function isUseSelectorAliasInit(
    init: ts.Expression,
    directUseSelectorNames: ReadonlySet<string>,
    reactReduxNamespaces: ReadonlySet<string>,
): boolean {
    const u = unwrapExpr(init)
    // `const useAppSelector: TypedUseSelectorHook<RootState> = useSelector`
    if (ts.isIdentifier(u) && directUseSelectorNames.has(u.text)) return true
    // `const useAppSelector = ReactRedux.useSelector`
    if (ts.isPropertyAccessExpression(u) && ts.isIdentifier(u.expression)
        && reactReduxNamespaces.has(u.expression.text) && u.name.text === 'useSelector') {
        return true
    }
    // `const useAppSelector = useSelector.withTypes<RootState>()`
    if (ts.isCallExpression(u) && ts.isPropertyAccessExpression(u.expression)
        && u.expression.name.text === 'withTypes') {
        return isUseSelectorAliasInit(u.expression.expression, directUseSelectorNames, reactReduxNamespaces)
    }
    return false
}

function isClonedCopyInit(expr: ts.Expression): boolean {
    const u = unwrapExpr(expr)
    if (ts.isArrayLiteralExpression(u) || ts.isObjectLiteralExpression(u)) return true
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
        if (ts.isIdentifier(callee) && callee.text === 'structuredClone') return true
        if (ts.isPropertyAccessExpression(callee)) {
            const recv = unwrapExpr(callee.expression)
            const m = callee.name.text
            if (ts.isIdentifier(recv) && recv.text === 'Array' && m === 'from') return true
            if (ts.isIdentifier(recv) && recv.text === 'Object' && m === 'assign'
                && u.arguments.length >= 1 && ts.isObjectLiteralExpression(unwrapExpr(u.arguments[0]))) {
                return true
            }
            if (FRESH_ARRAY_METHODS.has(m)) return true
        }
    }
    return false
}

function collectBoundNamesFromPattern(pattern: ts.BindingName, out: Set<string>): void {
    if (ts.isIdentifier(pattern)) {
        out.add(pattern.text)
    }
    else if (ts.isObjectBindingPattern(pattern) || ts.isArrayBindingPattern(pattern)) {
        for (const el of pattern.elements) {
            if (ts.isBindingElement(el)) {
                collectBoundNamesFromPattern(el.name, out)
            }
        }
    }
}

function isFunctionBoundaryForMutationWalk(n: ts.Node): n is ts.FunctionLikeDeclarationBase {
    return (
        ts.isArrowFunction(n)
        || ts.isFunctionExpression(n)
        || ts.isFunctionDeclaration(n)
        || ts.isMethodDeclaration(n)
        || ts.isGetAccessorDeclaration(n)
        || ts.isSetAccessorDeclaration(n)
    )
}

function collectShadowedBlockSelectorNames(
    block: ts.Block,
    selectorVars: ReadonlySet<string>,
    shadowed: ReadonlySet<string>,
): Set<string> {
    const nextShadowed = new Set(shadowed)
    for (const st of block.statements) {
        if (!ts.isVariableStatement(st)) continue
        for (const d of st.declarationList.declarations) {
            const names = new Set<string>()
            collectBoundNamesFromPattern(d.name, names)
            for (const nm of names) {
                if (selectorVars.has(nm)) nextShadowed.add(nm)
            }
        }
    }
    return nextShadowed
}

type ReduxMutationReporter = (node: ts.Node, symbol: string, rootVar: string) => void

function checkReduxDirectMutationNode(
    n: ts.Node,
    selectorVars: ReadonlySet<string>,
    shadowed: ReadonlySet<string>,
    reportMutation: ReduxMutationReporter,
): void {
    let targetExpr: ts.Expression | null = null
    let prefix = ''
    if (ts.isBinaryExpression(n) && ASSIGNMENT_OPS.has(n.operatorToken.kind)) {
        targetExpr = n.left
    }
    else if ((ts.isPostfixUnaryExpression(n) || ts.isPrefixUnaryExpression(n))
        && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) {
        targetExpr = n.operand
    }
    else if (ts.isDeleteExpression(n)) {
        targetExpr = n.expression
        prefix = 'delete '
    }
    if (!targetExpr) return

    const chain = getRootThisOrIdChain(targetExpr)
    if (chain && chain.root !== 'this' && chain.hasProp && selectorVars.has(chain.root) && !shadowed.has(chain.root)) {
        reportMutation(n, `${prefix}${formatChain(chain.root, chain.parts)}`, chain.root)
    }
}

function checkReduxCallMutationNode(
    n: ts.CallExpression,
    selectorVars: ReadonlySet<string>,
    shadowed: ReadonlySet<string>,
    getUseSelectorCallName: (call: ts.CallExpression) => string | null,
    reportMutation: ReduxMutationReporter,
): void {
    const callee = unwrapExpr(n.expression)
    if (!ts.isPropertyAccessExpression(callee)) return
    const method = callee.name.text

    if (ARRAY_IN_PLACE_MUTATORS.has(method)) {
        const recvExpr = unwrapExpr(callee.expression)
        if (ts.isCallExpression(recvExpr)) {
            const directHook = getUseSelectorCallName(recvExpr)
            if (directHook) reportMutation(n, `${directHook}(...).${method}()`, directHook)
            return
        }
        const recvChain = getRootThisOrIdChain(recvExpr)
        if (recvChain && recvChain.root !== 'this' && selectorVars.has(recvChain.root) && !shadowed.has(recvChain.root)) {
            reportMutation(n, `${formatChain(recvChain.root, recvChain.parts)}.${method}()`, recvChain.root)
        }
        return
    }

    if (method === 'assign' && n.arguments.length >= 2) {
        const recv = unwrapExpr(callee.expression)
        if (!ts.isIdentifier(recv) || recv.text !== 'Object') return
        const targetChain = getRootThisOrIdChain(n.arguments[0])
        if (targetChain && targetChain.root !== 'this' && selectorVars.has(targetChain.root) && !shadowed.has(targetChain.root)) {
            reportMutation(n, `Object.assign(${formatChain(targetChain.root, targetChain.parts)}, ...)`, targetChain.root)
        }
    }
}

function analyzeReduxFile(
    file: NormalizedFile,
    sf: ts.SourceFile,
    imports: FileImports,
    useSelectorHooksInFile: ReadonlySet<string>,
    reactReduxNamespaces: ReadonlySet<string>,
    resolveLocal: (from: string, spec: string) => string | null,
    getSelectorExports: (normKey: string) => { exported: Map<string, ReduxSelectorDef>, imports: FileImports } | null,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
    memoOut: MobxReduxMemoLeak[],
    renderOut: MobxReduxRenderBug[],
): void {
    const localSelectors = extractPlainSelectorsFromFile(sf, file.originalFile).local

    const resolveExportedSelector = (
        targetKey: string,
        exportedName: string,
        visited = new Set<string>(),
    ): ReduxSelectorDef | null => {
        const vkey = `${targetKey}\0${exportedName}`
        if (visited.has(vkey)) return null
        visited.add(vkey)

        const info = getSelectorExports(targetKey)
        if (!info) return null
        const direct = info.exported.get(exportedName)
        if (direct) return direct

        const reExp = info.imports.reExports.get(exportedName)
        if (reExp) {
            const nextTarget = resolveLocal(targetKey, reExp.source)
            if (nextTarget) {
                const hit = resolveExportedSelector(nextTarget, reExp.imported, visited)
                if (hit) return hit
            }
        }
        if (exportedName !== 'default') {
            for (const mod of info.imports.exportAll) {
                const nextTarget = resolveLocal(targetKey, mod)
                if (nextTarget) {
                    const hit = resolveExportedSelector(nextTarget, exportedName, visited)
                    if (hit) return hit
                }
            }
        }
        return null
    }

    const resolveNamedSelectorInFile = (name: string): ReduxSelectorDef | null => {
        const localHit = localSelectors.get(name)
        if (localHit) return localHit
        const namedImport = imports.named.get(name)
        if (namedImport) {
            const target = resolveLocal(file.normKey, namedImport.source)
            if (target) return resolveExportedSelector(target, namedImport.imported)
        }
        const defImport = imports.defaults.get(name)
        if (defImport) {
            const target = resolveLocal(file.normKey, defImport)
            if (target) return resolveExportedSelector(target, 'default')
        }
        return null
    }

    const getUseSelectorCallName = (call: ts.CallExpression): string | null => {
        const callee = unwrapExpr(call.expression)
        if (ts.isIdentifier(callee) && useSelectorHooksInFile.has(callee.text)) {
            return callee.text
        }
        if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)
            && reactReduxNamespaces.has(callee.expression.text) && callee.name.text === 'useSelector') {
            return 'useSelector'
        }
        return null
    }

    // 1. Rule 5: redux-unstable-selector
    const walkSelectors = (n: ts.Node, owner: string) => {
        const nextOwner = getNamedOwnerForFn(n) ?? owner
        if (ts.isCallExpression(n)) {
            const hookName = getUseSelectorCallName(n)
            // Zero-FP: only flag when NO 2nd argument (`equalityFn` / options) is passed
            if (hookName && n.arguments.length === 1 && !isSuppressedAtNode(sf, n, supp, lineOf)) {
                const selArg = unwrapExpr(n.arguments[0])
                if (ts.isArrowFunction(selArg) || ts.isFunctionExpression(selArg)) {
                    const reason = inspectReduxSelectorFn(selArg, resolveNamedSelectorInFile)
                    if (reason) {
                        memoOut.push({
                            kind: 'redux-unstable-selector',
                            file: file.originalFile,
                            component: nextOwner,
                            symbol: hookName,
                            line: lineOf(n.getStart(sf)),
                            detail: `\`${hookName}\` passes an inline selector returning ${reason} without an equality function; every dispatched Redux action creates a new reference and forces \`${nextOwner}\` to re-render.`,
                            fix: `Memoize the derived value with \`createSelector\` from \`@reduxjs/toolkit\`, select a stable slice, or pass \`shallowEqual\` as the second argument to \`${hookName}\`.`,
                        })
                    }
                }
                else if (ts.isIdentifier(selArg)) {
                    const def = resolveNamedSelectorInFile(selArg.text)
                    if (def) {
                        const crossNote = def.file !== file.originalFile ? ` (defined in \`${def.file}\`)` : ''
                        memoOut.push({
                            kind: 'redux-unstable-selector',
                            file: file.originalFile,
                            component: nextOwner,
                            symbol: selArg.text,
                            line: lineOf(n.getStart(sf)),
                            detail: `\`${hookName}(${selArg.text})\` uses an unmemoized derived selector${crossNote} returning ${def.reason} without an equality function; every Redux state update forces \`${nextOwner}\` to re-render.`,
                            fix: `Wrap \`${selArg.text}\` with \`createSelector\` from \`@reduxjs/toolkit\` (or pass \`shallowEqual\` as the second argument to \`${hookName}\`).`,
                        })
                    }
                }
            }
        }
        ts.forEachChild(n, ch => walkSelectors(ch, nextOwner))
    }
    walkSelectors(sf, '<module>')

    // 2. Rule 6: redux-state-mutation-outside-reducer
    const scanFnForReduxMutations = (fn: ts.FunctionLikeDeclarationBase, compName: string) => {
        if (!fn.body || !ts.isBlock(fn.body)) return

        // Step A: find variables bound from `useSelector(...)` in this component/hook
        const selectorVars = new Set<string>()
        const reassignedToClone = new Set<string>()

        const collectBindings = (n: ts.Node) => {
            if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
            if (ts.isVariableDeclaration(n) && n.initializer) {
                const init = unwrapExpr(n.initializer)
                if (ts.isCallExpression(init) && getUseSelectorCallName(init)) {
                    collectBoundNamesFromPattern(n.name, selectorVars)
                }
            }
            ts.forEachChild(n, collectBindings)
        }
        collectBindings(fn.body)

        // Track direct aliases without cloning (e.g. `const list = selected.items`) and detect clone reassignments
        if (selectorVars.size > 0) {
            const trackAliases = (n: ts.Node) => {
                if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
                if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
                    const init = unwrapExpr(n.initializer)
                    if (!isClonedCopyInit(init)) {
                        const chain = getRootThisOrIdChain(init)
                        if (chain && chain.root !== 'this' && selectorVars.has(chain.root)) {
                            selectorVars.add(n.name.text)
                        }
                    }
                }
                if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
                    const lhs = unwrapExpr(n.left)
                    if (ts.isIdentifier(lhs) && selectorVars.has(lhs.text) && isClonedCopyInit(n.right)) {
                        reassignedToClone.add(lhs.text)
                    }
                }
                ts.forEachChild(n, trackAliases)
            }
            trackAliases(fn.body)
            for (const r of reassignedToClone) selectorVars.delete(r)
        }

        // Check if this function calls `useSelector` at all (either bound to a var or chained inline)
        let hasDirectUseSelectorCall = selectorVars.size > 0
        if (!hasDirectUseSelectorCall) {
            const detectInlineCall = (n: ts.Node) => {
                if (hasDirectUseSelectorCall) return
                if (n !== fn.body && (ts.isFunctionLike(n) || ts.isClassLike(n))) return
                if (ts.isCallExpression(n) && getUseSelectorCallName(n)) {
                    hasDirectUseSelectorCall = true
                    return
                }
                ts.forEachChild(n, detectInlineCall)
            }
            detectInlineCall(fn.body)
        }
        if (!hasDirectUseSelectorCall) return

        // Step B: scan component/hook body (including nested event handlers & effects) for direct mutations
        const reportedLines = new Set<number>()

        const reportMutation = (node: ts.Node, symbol: string, rootVar: string) => {
            if (isSuppressedAtNode(sf, node, supp, lineOf)) return
            const line = lineOf(node.getStart(sf))
            if (reportedLines.has(line)) return
            reportedLines.add(line)
            renderOut.push({
                kind: 'redux-state-mutation-outside-reducer',
                file: file.originalFile,
                component: compName,
                symbol,
                line,
                detail: `Directly mutates \`${symbol}\`, which is derived from \`useSelector\` (\`${rootVar}\`); Redux Toolkit freezes state via Immer, throwing \`TypeError: Cannot assign to read only property\` at runtime.`,
                fix: `Clone before mutating (e.g. \`[...${rootVar}].sort()\` or \`{ ...${rootVar}, ... }\`) or dispatch an action to update state inside a reducer.`,
            })
        }

        const walkMutations = (n: ts.Node, shadowed: ReadonlySet<string>) => {
            if (ts.isTypeNode(n)) return

            if (n !== fn && isFunctionBoundaryForMutationWalk(n)) {
                const nextShadowed = new Set(shadowed)
                for (const p of collectParamNames(n)) nextShadowed.add(p)
                if (n.body) walkMutations(n.body, nextShadowed)
                return
            }

            if (ts.isBlock(n) && n !== fn.body) {
                const nextShadowed = collectShadowedBlockSelectorNames(n, selectorVars, shadowed)
                for (const st of n.statements) walkMutations(st, nextShadowed)
                return
            }

            checkReduxDirectMutationNode(n, selectorVars, shadowed, reportMutation)
            if (ts.isCallExpression(n)) {
                checkReduxCallMutationNode(n, selectorVars, shadowed, getUseSelectorCallName, reportMutation)
            }

            ts.forEachChild(n, ch => walkMutations(ch, shadowed))
        }

        walkMutations(fn.body, new Set())
    }

    const walkFns = (n: ts.Node, owner: string) => {
        const nextOwner = getNamedOwnerForFn(n) ?? owner
        if (ts.isFunctionDeclaration(n) || ts.isArrowFunction(n) || ts.isFunctionExpression(n)) {
            scanFnForReduxMutations(n, nextOwner)
        }
        ts.forEachChild(n, ch => walkFns(ch, nextOwner))
    }
    walkFns(sf, '<module>')
}

// ── Main Entrypoint ──────────────────────────────────────────────────────────

interface FileAnalysisCaches {
    getSf: (file: NormalizedFile) => ts.SourceFile
    getImports: (file: NormalizedFile) => FileImports
    getSupp: (file: NormalizedFile) => SuppressionInfo
}

function runMobxAnalysisPipeline(
    sources: ReadonlyMap<string, string>,
    filesByNorm: ReadonlyMap<string, NormalizedFile>,
    stateIrMobxEntities: readonly { file: string, name: string, exported?: boolean }[],
    repoRoot: string | undefined,
    resolveLocal: (from: string, spec: string) => string | null,
    caches: FileAnalysisCaches,
    renderBugs: MobxReduxRenderBug[],
    effectHazards: MobxReduxEffectHazard[],
): void {
    const mobxFactsByFile = new Map<string, MobxFileFacts>()
    let anyConfirmedMobx = stateIrMobxEntities.length > 0

    for (const file of filesByNorm.values()) {
        const sf = caches.getSf(file)
        const imports = caches.getImports(file)
        const facts = collectMobxFileFacts(file, sf, imports)
        if (facts.mobxCore.hasAny || facts.mobxReact.hasAny) anyConfirmedMobx = true
        mobxFactsByFile.set(file.normKey, facts)
    }

    for (const entity of stateIrMobxEntities) {
        const facts = mobxFactsByFile.get(normalizeFileKey(entity.file))
        if (!facts || facts.localMobxClasses.has(entity.name)) continue
        facts.localStoreNames.add(entity.name)
        if (entity.exported) {
            facts.exportedStoreNames.add(entity.name)
            const { defaultName } = collectExportedLocalNames(facts.sf)
            if (defaultName === entity.name) facts.exportedStoreNames.add('default')
        }
    }

    if (!anyConfirmedMobx) return

    propagateCrossFileMobxStores(mobxFactsByFile, resolveLocal)

    const autoObserverCfg = detectMobxReactObserverConfig(sources, repoRoot)
    const shouldCheckMissingObserver = (normKey: string): boolean => {
        if (!autoObserverCfg.enabled) return true
        if (autoObserverCfg.excludePatterns.length === 0) return false
        return autoObserverCfg.excludePatterns.some(pat => matchesSimpleGlob(normKey, pat))
    }

    for (const facts of mobxFactsByFile.values()) {
        const file = filesByNorm.get(facts.normKey)!
        const supp = caches.getSupp(file)
        const lineOf = makeLineOf(facts.sf)

        if (shouldCheckMissingObserver(facts.normKey)) {
            analyzeMobxMissingObserver(facts, mobxFactsByFile, resolveLocal, supp, lineOf, renderBugs)
        }
        if (facts.mobxCore.hasAny) {
            analyzeMobxReactionLeaks(facts, supp, lineOf, effectHazards)
            analyzeMobxAsyncMutations(facts, mobxFactsByFile, resolveLocal, supp, lineOf, renderBugs)
            analyzeMobxComputedSideEffects(facts, mobxFactsByFile, resolveLocal, supp, lineOf, renderBugs)
        }
    }
}

function collectFileReduxSelectorAliases(
    file: NormalizedFile,
    caches: FileAnalysisCaches,
): { directHooks: Set<string>, namespaces: Set<string>, exportedAliases: Set<string> } | null {
    if (!file.source.includes(REACT_REDUX_PKG)) return null
    const imports = caches.getImports(file)
    const directHooks = new Set<string>()
    const namespaces = new Set<string>()
    for (const [local, ref] of imports.named) {
        if (ref.source === REACT_REDUX_PKG && ref.imported === 'useSelector') directHooks.add(local)
    }
    for (const [local, mod] of imports.namespaces) {
        if (mod === REACT_REDUX_PKG) namespaces.add(local)
    }
    if (directHooks.size === 0 && namespaces.size === 0) return null

    const sf = caches.getSf(file)
    const { named: exportedViaList, defaultName } = collectExportedLocalNames(sf)
    const exportedAliases = new Set<string>()

    for (const stmt of sf.statements) {
        if (!ts.isVariableStatement(stmt)) continue
        const isExp = hasExportModifier(stmt)
        for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
            if (!isUseSelectorAliasInit(decl.initializer, directHooks, namespaces)) continue
            addTrackedSymbol(decl.name.text, isExp, false, exportedViaList, defaultName, directHooks, exportedAliases)
        }
    }
    return { directHooks, namespaces, exportedAliases }
}

function collectReduxSelectorAliases(
    filesByNorm: ReadonlyMap<string, NormalizedFile>,
    caches: FileAnalysisCaches,
): {
    directSelectorFiles: Map<string, { directHooks: Set<string>, namespaces: Set<string> }>
    exportedHookAliases: Map<string, Set<string>>
} {
    const directSelectorFiles = new Map<string, { directHooks: Set<string>, namespaces: Set<string> }>()
    const exportedHookAliases = new Map<string, Set<string>>()

    for (const file of filesByNorm.values()) {
        const res = collectFileReduxSelectorAliases(file, caches)
        if (!res) continue
        directSelectorFiles.set(file.normKey, { directHooks: res.directHooks, namespaces: res.namespaces })
        if (res.exportedAliases.size > 0) exportedHookAliases.set(file.normKey, res.exportedAliases)
    }

    return { directSelectorFiles, exportedHookAliases }
}

function runReduxAnalysisPipeline(
    filesByNorm: ReadonlyMap<string, NormalizedFile>,
    resolveLocal: (from: string, spec: string) => string | null,
    caches: FileAnalysisCaches,
    memoLeaks: MobxReduxMemoLeak[],
    renderBugs: MobxReduxRenderBug[],
): void {
    const { directSelectorFiles, exportedHookAliases } = collectReduxSelectorAliases(filesByNorm, caches)

    const selectorExportsCache = new Map<string, { exported: Map<string, ReduxSelectorDef>, imports: FileImports } | null>()
    const getSelectorExports = (normKey: string) => {
        if (selectorExportsCache.has(normKey)) return selectorExportsCache.get(normKey)!
        const f = filesByNorm.get(normKey)
        if (!f) {
            selectorExportsCache.set(normKey, null)
            return null
        }
        const entry = {
            exported: extractPlainSelectorsFromFile(caches.getSf(f), f.originalFile).exported,
            imports: caches.getImports(f),
        }
        selectorExportsCache.set(normKey, entry)
        return entry
    }

    const isExportedHookAlias = (
        targetKey: string,
        exportedName: string,
        visited = new Set<string>(),
    ): boolean => {
        const vkey = `${targetKey}\0${exportedName}`
        if (visited.has(vkey)) return false
        visited.add(vkey)
        if (exportedHookAliases.get(targetKey)?.has(exportedName)) return true
        const targetFile = filesByNorm.get(targetKey)
        if (!targetFile) return false
        const imp = caches.getImports(targetFile)
        const reExp = imp.reExports.get(exportedName)
        if (reExp) {
            const nextTarget = resolveLocal(targetKey, reExp.source)
            if (nextTarget && isExportedHookAlias(nextTarget, reExp.imported, visited)) return true
        }
        if (exportedName !== 'default') {
            for (const mod of imp.exportAll) {
                const nextTarget = resolveLocal(targetKey, mod)
                if (nextTarget && isExportedHookAlias(nextTarget, exportedName, visited)) return true
            }
        }
        return false
    }

    const hasAnyAliases = exportedHookAliases.size > 0
    for (const file of filesByNorm.values()) {
        const directInfo = directSelectorFiles.get(file.normKey)
        if (!directInfo && !hasAnyAliases) continue

        const useSelectorHooksInFile = new Set<string>(directInfo?.directHooks ?? [])
        const reactReduxNamespaces = new Set<string>(directInfo?.namespaces ?? [])

        if (hasAnyAliases) {
            const imp = caches.getImports(file)
            for (const [local, ref] of imp.named) {
                const target = resolveLocal(file.normKey, ref.source)
                if (target && isExportedHookAlias(target, ref.imported)) useSelectorHooksInFile.add(local)
            }
            for (const [local, mod] of imp.defaults) {
                const target = resolveLocal(file.normKey, mod)
                if (target && isExportedHookAlias(target, 'default')) useSelectorHooksInFile.add(local)
            }
        }

        if (useSelectorHooksInFile.size === 0 && reactReduxNamespaces.size === 0) continue

        const sf = caches.getSf(file)
        analyzeReduxFile(
            file,
            sf,
            caches.getImports(file),
            useSelectorHooksInFile,
            reactReduxNamespaces,
            resolveLocal,
            getSelectorExports,
            caches.getSupp(file),
            makeLineOf(sf),
            memoLeaks,
            renderBugs,
        )
    }
}

export function analyzeMobxReduxEcosystem(
    sources: ReadonlyMap<string, string>,
    options?: MobxReduxAnalyzeOptions,
): EcosystemMobxReduxFindings {
    const renderBugs: MobxReduxRenderBug[] = []
    const memoLeaks: MobxReduxMemoLeak[] = []
    const effectHazards: MobxReduxEffectHazard[] = []
    const perfBugs: MobxReduxPerfBug[] = []

    const stateIrMobxEntities = options?.stateIr?.entities.filter(e => e.library === 'mobx') ?? []

    const filesByNorm = new Map<string, NormalizedFile>()
    let hasMobxRepo = stateIrMobxEntities.length > 0
    let hasReduxRepo = false

    for (const [originalFile, source] of sources) {
        if (!isAnalyzableFile(originalFile)) continue
        const normKey = normalizeFileKey(originalFile)
        filesByNorm.set(normKey, { normKey, originalFile, source })
        if (!hasMobxRepo && MOBX_FAST_RE.test(source)) hasMobxRepo = true
        if (!hasReduxRepo && REDUX_FAST_RE.test(source)) hasReduxRepo = true
    }

    if (!hasMobxRepo && !hasReduxRepo) {
        return { renderBugs, memoLeaks, effectHazards, perfBugs }
    }

    const resolveLocal = createLocalResolver(filesByNorm)

    const sfCache = new Map<string, ts.SourceFile>()
    const importsCache = new Map<string, FileImports>()
    const suppCache = new Map<string, SuppressionInfo>()

    const getSf = (file: NormalizedFile): ts.SourceFile => {
        let sf = sfCache.get(file.normKey)
        if (!sf) {
            sf = getParsedSourceFile(file.originalFile, file.source)
            sfCache.set(file.normKey, sf)
        }
        return sf
    }
    const caches: FileAnalysisCaches = {
        getSf,
        getImports: (file: NormalizedFile): FileImports => {
            let imp = importsCache.get(file.normKey)
            if (!imp) {
                imp = parseFileImports(file.originalFile, getSf(file), options?.facts)
                importsCache.set(file.normKey, imp)
            }
            return imp
        },
        getSupp: (file: NormalizedFile): SuppressionInfo => {
            let supp = suppCache.get(file.normKey)
            if (!supp) {
                supp = collectSuppressionInfo(getSf(file))
                suppCache.set(file.normKey, supp)
            }
            return supp
        },
    }

    if (hasMobxRepo) {
        runMobxAnalysisPipeline(
            sources,
            filesByNorm,
            stateIrMobxEntities,
            options?.repoRoot,
            resolveLocal,
            caches,
            renderBugs,
            effectHazards,
        )
    }

    if (hasReduxRepo) {
        runReduxAnalysisPipeline(filesByNorm, resolveLocal, caches, memoLeaks, renderBugs)
    }

    const cmp = (a: { file: string, line: number, symbol: string, kind: string }, b: { file: string, line: number, symbol: string, kind: string }) =>
        a.file.localeCompare(b.file) || a.line - b.line || a.symbol.localeCompare(b.symbol) || a.kind.localeCompare(b.kind)

    renderBugs.sort(cmp)
    memoLeaks.sort(cmp)
    effectHazards.sort(cmp)
    perfBugs.sort(cmp)

    return { renderBugs, memoLeaks, effectHazards, perfBugs }
}
