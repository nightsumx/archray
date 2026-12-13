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
import type { StateIrReport } from './stateIr'

// ── Exported Types ───────────────────────────────────────────────────────────

export interface MobxReduxAnalyzeOptions {
    repoRoot?: string
    stateIr?: StateIrReport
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

function makeLineOf(sf: ts.SourceFile): (pos: number) => number {
    return (pos: number) => sf.getLineAndCharacterOfPosition(pos).line + 1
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
            const startLine = sf.getLineAndCharacterOfPosition(scanner.getTokenPos()).line + 1
            const endLine = sf.getLineAndCharacterOfPosition(scanner.getTextPos()).line + 1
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

function parseFileImports(sf: ts.SourceFile): FileImports {
    const named = new Map<string, NamedImportRef>()
    const defaults = new Map<string, string>()
    const namespaces = new Map<string, string>()
    const reExports = new Map<string, ReExportRef>()
    const exportAll: string[] = []
    const sources = new Set<string>()

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            const clause = stmt.importClause
            if (!clause || clause.isTypeOnly) continue
            const mod = stmt.moduleSpecifier.text
            sources.add(mod)
            if (clause.name) {
                defaults.set(clause.name.text, mod)
            }
            if (clause.namedBindings) {
                if (ts.isNamespaceImport(clause.namedBindings)) {
                    namespaces.set(clause.namedBindings.name.text, mod)
                }
                else if (ts.isNamedImports(clause.namedBindings)) {
                    for (const spec of clause.namedBindings.elements) {
                        if (spec.isTypeOnly) continue
                        const local = spec.name.text
                        const imported = spec.propertyName ? spec.propertyName.text : local
                        named.set(local, { source: mod, imported })
                    }
                }
            }
        }
        else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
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

function hasExportModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return mods ? mods.some(m => m.kind === ts.SyntaxKind.ExportKeyword) : false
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

function parseAutoObserverConfigText(fileName: string, content: string): MobxAutoObserverConfig | null {
    if (!content.includes('mobx-react-observer') && !content.includes('observerPlugin')) {
        return null
    }

    // JSON config (.babelrc, .babelrc.json, babel.config.json)
    if (fileName === '.babelrc' || fileName.endsWith('.json')) {
        try {
            const parsed = JSON.parse(content) as { plugins?: unknown[] }
            if (Array.isArray(parsed?.plugins)) {
                for (const entry of parsed.plugins) {
                    if (typeof entry === 'string' && entry === MOBX_REACT_OBSERVER_PKG) {
                        return { enabled: true, excludePatterns: [] }
                    }
                    if (Array.isArray(entry) && entry[0] === MOBX_REACT_OBSERVER_PKG) {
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
            }
        }
        catch {
            // Fall through if invalid JSON (e.g. JSON5/comments)
        }
        return null
    }

    // JS/TS config (vite.config.*, babel.config.*, .babelrc.js/.cjs/.mjs)
    const sf = getParsedSourceFile(fileName, content)
    const pluginFactoryNames = new Set<string>()
    let mentionsObserverBabelPlugin = content.includes(MOBX_REACT_OBSERVER_PKG)

    for (const stmt of sf.statements) {
        if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
            if (stmt.moduleSpecifier.text === MOBX_REACT_OBSERVER_PKG) {
                mentionsObserverBabelPlugin = true
                const clause = stmt.importClause
                if (clause?.name) pluginFactoryNames.add(clause.name.text)
                if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
                    for (const el of clause.namedBindings.elements) {
                        pluginFactoryNames.add(el.name.text)
                    }
                }
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (ts.isIdentifier(decl.name) && decl.initializer) {
                    const init = unwrapExpr(decl.initializer)
                    if (
                        ts.isCallExpression(init)
                        && ts.isIdentifier(unwrapExpr(init.expression))
                        && (unwrapExpr(init.expression) as ts.Identifier).text === 'require'
                        && init.arguments[0]
                    ) {
                        const arg0 = unwrapExpr(init.arguments[0])
                        if (ts.isStringLiteral(arg0) && arg0.text === MOBX_REACT_OBSERVER_PKG) {
                            mentionsObserverBabelPlugin = true
                            pluginFactoryNames.add(decl.name.text)
                        }
                    }
                }
            }
        }
    }

    let enabled = false
    const excludePatterns: string[] = []

    const walk = (n: ts.Node) => {
        // Case 1: observerPlugin({ exclude: [...] }) or importedAlias(...)
        if (ts.isCallExpression(n)) {
            const callee = unwrapExpr(n.expression)
            const cname = ts.isIdentifier(callee) ? callee.text : null
            if (
                cname
                && (pluginFactoryNames.has(cname) || (cname === 'observerPlugin' && mentionsObserverBabelPlugin))
            ) {
                enabled = true
                if (n.arguments[0]) {
                    const arg0 = unwrapExpr(n.arguments[0])
                    if (ts.isObjectLiteralExpression(arg0)) {
                        for (const p of extractExcludeFromOptionsObj(arg0)) {
                            if (!excludePatterns.includes(p)) excludePatterns.push(p)
                        }
                    }
                }
            }
        }
        // Case 2: Babel plugins array tuple ['mobx-react-observer/babel-plugin', { exclude: [...] }]
        else if (ts.isArrayLiteralExpression(n) && n.elements.length >= 1) {
            const first = n.elements[0]
            if (!ts.isSpreadElement(first)) {
                const fu = unwrapExpr(first)
                if (ts.isStringLiteral(fu) && fu.text === MOBX_REACT_OBSERVER_PKG) {
                    enabled = true
                    if (n.elements.length >= 2 && !ts.isSpreadElement(n.elements[1])) {
                        const opts = unwrapExpr(n.elements[1])
                        if (ts.isObjectLiteralExpression(opts)) {
                            for (const p of extractExcludeFromOptionsObj(opts)) {
                                if (!excludePatterns.includes(p)) excludePatterns.push(p)
                            }
                        }
                    }
                }
            }
            // Case 3: Babel plugins array string element 'mobx-react-observer/babel-plugin'
            for (const el of n.elements) {
                if (ts.isSpreadElement(el)) continue
                const eu = unwrapExpr(el)
                if (ts.isStringLiteral(eu) && eu.text === MOBX_REACT_OBSERVER_PKG) {
                    enabled = true
                }
            }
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

    const { named: exportedViaList, defaultName } = collectExportedLocalNames(sf)

    if (mobxCore.hasAny) {
        // 1. Discover MobX classes in this file
        for (const stmt of sf.statements) {
            if (ts.isClassDeclaration(stmt)) {
                const info = extractMobxClassInfo(stmt, mobxCore)
                if (info) {
                    if (stmt.name) {
                        localMobxClasses.set(stmt.name.text, info)
                        if (hasExportModifier(stmt) || exportedViaList.has(stmt.name.text)) {
                            exportedMobxClasses.add(stmt.name.text)
                        }
                        if (hasDefaultModifier(stmt) || defaultName === stmt.name.text) {
                            exportedMobxClasses.add('default')
                        }
                    }
                    else if (hasDefaultModifier(stmt)) {
                        exportedMobxClasses.add('default')
                    }
                }
            }
            else if (ts.isVariableStatement(stmt)) {
                const isExp = hasExportModifier(stmt)
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && decl.initializer) {
                        const init = unwrapExpr(decl.initializer)
                        if (ts.isClassExpression(init)) {
                            const info = extractMobxClassInfo(init, mobxCore)
                            if (info) {
                                const name = decl.name.text
                                info.name = name
                                localMobxClasses.set(name, info)
                                if (isExp || exportedViaList.has(name)) exportedMobxClasses.add(name)
                                if (defaultName === name) exportedMobxClasses.add('default')
                            }
                        }
                    }
                }
            }
        }

        // 2. Discover MobX store singletons in this file
        const isLocalStoreInit = (init: ts.Expression): boolean => {
            const u = unwrapExpr(init)
            if (isObservableCreationCall(u, mobxCore)) return true
            if (ts.isNewExpression(u)) {
                const ctor = unwrapExpr(u.expression)
                if (ts.isIdentifier(ctor) && localMobxClasses.has(ctor.text)) return true
            }
            return false
        }

        for (const stmt of sf.statements) {
            if (ts.isVariableStatement(stmt)) {
                const isExp = hasExportModifier(stmt)
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && decl.initializer && isLocalStoreInit(decl.initializer)) {
                        const name = decl.name.text
                        localStoreNames.add(name)
                        if (isExp || exportedViaList.has(name)) exportedStoreNames.add(name)
                        if (defaultName === name) exportedStoreNames.add('default')
                    }
                }
            }
            else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
                if (isLocalStoreInit(stmt.expression)) {
                    exportedStoreNames.add('default')
                }
            }
        }

        // 3. Discover store contexts & store hooks in this file
        const storeContexts = new Set<string>()
        const mobxClassNames = new Set(localMobxClasses.keys())
        for (const stmt of sf.statements) {
            if (ts.isVariableStatement(stmt)) {
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && decl.initializer
                        && isCreateContextOfStore(decl.initializer, localStoreNames, mobxClassNames)) {
                        storeContexts.add(decl.name.text)
                    }
                }
            }
        }
        for (const stmt of sf.statements) {
            if (ts.isFunctionDeclaration(stmt) && stmt.name && /^use[A-Z]/.test(stmt.name.text)) {
                if (isHookReturningStore(stmt, localStoreNames, storeContexts)) {
                    const name = stmt.name.text
                    localStoreHooks.add(name)
                    if (hasExportModifier(stmt) || exportedViaList.has(name)) exportedStoreHooks.add(name)
                    if (hasDefaultModifier(stmt) || defaultName === name) exportedStoreHooks.add('default')
                }
            }
            else if (ts.isVariableStatement(stmt)) {
                const isExp = hasExportModifier(stmt)
                for (const decl of stmt.declarationList.declarations) {
                    if (ts.isIdentifier(decl.name) && /^use[A-Z]/.test(decl.name.text) && decl.initializer) {
                        const init = unwrapExpr(decl.initializer)
                        if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init))
                            && isHookReturningStore(init, localStoreNames, storeContexts)) {
                            const name = decl.name.text
                            localStoreHooks.add(name)
                            if (isExp || exportedViaList.has(name)) exportedStoreHooks.add(name)
                            if (defaultName === name) exportedStoreHooks.add('default')
                        }
                    }
                }
            }
        }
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

function propagateCrossFileMobxStores(
    factsByFile: Map<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
): void {
    // Up to 3 iterations to propagate: class -> singleton -> context/hook -> barrel
    for (let iter = 0; iter < 3; iter++) {
        let changed = false
        for (const facts of factsByFile.values()) {
            const importedClasses = new Set<string>()
            const importedStores = new Set<string>()
            const importedHooks = new Set<string>()

            for (const [local, ref] of facts.imports.named) {
                const target = resolveLocal(facts.normKey, ref.source)
                if (!target) continue
                if (resolveExportedSymbol(target, ref.imported, factsByFile, resolveLocal, f => f.exportedMobxClasses)) {
                    importedClasses.add(local)
                }
                if (resolveExportedSymbol(target, ref.imported, factsByFile, resolveLocal, f => f.exportedStoreNames)) {
                    importedStores.add(local)
                }
                if (resolveExportedSymbol(target, ref.imported, factsByFile, resolveLocal, f => f.exportedStoreHooks)) {
                    importedHooks.add(local)
                }
            }
            for (const [local, mod] of facts.imports.defaults) {
                const target = resolveLocal(facts.normKey, mod)
                if (!target) continue
                if (resolveExportedSymbol(target, 'default', factsByFile, resolveLocal, f => f.exportedMobxClasses)) {
                    importedClasses.add(local)
                }
                if (resolveExportedSymbol(target, 'default', factsByFile, resolveLocal, f => f.exportedStoreNames)) {
                    importedStores.add(local)
                }
                if (resolveExportedSymbol(target, 'default', factsByFile, resolveLocal, f => f.exportedStoreHooks)) {
                    importedHooks.add(local)
                }
            }

            if (importedClasses.size === 0 && importedStores.size === 0 && importedHooks.size === 0) continue

            const allStoresHere = new Set<string>([...facts.localStoreNames, ...importedStores])
            const allClassesHere = new Set<string>([...facts.localMobxClasses.keys(), ...importedClasses])
            const { named: exportedViaList, defaultName } = collectExportedLocalNames(facts.sf)

            // Check if this file instantiates an imported MobX class or re-exports an imported store
            for (const stmt of facts.sf.statements) {
                if (ts.isVariableStatement(stmt)) {
                    const isExp = hasExportModifier(stmt)
                    for (const decl of stmt.declarationList.declarations) {
                        if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                        const name = decl.name.text
                        const init = unwrapExpr(decl.initializer)
                        if (ts.isNewExpression(init)) {
                            const ctor = unwrapExpr(init.expression)
                            if (ts.isIdentifier(ctor) && importedClasses.has(ctor.text)) {
                                if (!facts.localStoreNames.has(name)) {
                                    facts.localStoreNames.add(name)
                                    allStoresHere.add(name)
                                    changed = true
                                }
                                if ((isExp || exportedViaList.has(name)) && !facts.exportedStoreNames.has(name)) {
                                    facts.exportedStoreNames.add(name)
                                    changed = true
                                }
                                if (defaultName === name && !facts.exportedStoreNames.has('default')) {
                                    facts.exportedStoreNames.add('default')
                                    changed = true
                                }
                            }
                        }
                    }
                }
                else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
                    const expr = unwrapExpr(stmt.expression)
                    if (ts.isNewExpression(expr)) {
                        const ctor = unwrapExpr(expr.expression)
                        if (ts.isIdentifier(ctor) && importedClasses.has(ctor.text) && !facts.exportedStoreNames.has('default')) {
                            facts.exportedStoreNames.add('default')
                            changed = true
                        }
                    }
                    else if (ts.isIdentifier(expr) && importedStores.has(expr.text) && !facts.exportedStoreNames.has('default')) {
                        facts.exportedStoreNames.add('default')
                        changed = true
                    }
                }
            }

            // Re-exporting an imported store via `export { store }`
            for (const name of importedStores) {
                if (exportedViaList.has(name) && !facts.exportedStoreNames.has(name)) {
                    facts.exportedStoreNames.add(name)
                    changed = true
                }
            }

            // Contexts & hooks wrapping imported stores / classes
            const storeContexts = new Set<string>()
            for (const stmt of facts.sf.statements) {
                if (ts.isVariableStatement(stmt)) {
                    for (const decl of stmt.declarationList.declarations) {
                        if (ts.isIdentifier(decl.name) && decl.initializer
                            && isCreateContextOfStore(decl.initializer, allStoresHere, allClassesHere)) {
                            storeContexts.add(decl.name.text)
                        }
                    }
                }
            }
            for (const stmt of facts.sf.statements) {
                if (ts.isFunctionDeclaration(stmt) && stmt.name && /^use[A-Z]/.test(stmt.name.text)) {
                    if (isHookReturningStore(stmt, allStoresHere, storeContexts)) {
                        const name = stmt.name.text
                        if (!facts.localStoreHooks.has(name)) {
                            facts.localStoreHooks.add(name)
                            changed = true
                        }
                        if ((hasExportModifier(stmt) || exportedViaList.has(name)) && !facts.exportedStoreHooks.has(name)) {
                            facts.exportedStoreHooks.add(name)
                            changed = true
                        }
                        if ((hasDefaultModifier(stmt) || defaultName === name) && !facts.exportedStoreHooks.has('default')) {
                            facts.exportedStoreHooks.add('default')
                            changed = true
                        }
                    }
                }
                else if (ts.isVariableStatement(stmt)) {
                    const isExp = hasExportModifier(stmt)
                    for (const decl of stmt.declarationList.declarations) {
                        if (ts.isIdentifier(decl.name) && /^use[A-Z]/.test(decl.name.text) && decl.initializer) {
                            const init = unwrapExpr(decl.initializer)
                            if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init))
                                && isHookReturningStore(init, allStoresHere, storeContexts)) {
                                const name = decl.name.text
                                if (!facts.localStoreHooks.has(name)) {
                                    facts.localStoreHooks.add(name)
                                    changed = true
                                }
                                if ((isExp || exportedViaList.has(name)) && !facts.exportedStoreHooks.has(name)) {
                                    facts.exportedStoreHooks.add(name)
                                    changed = true
                                }
                                if (defaultName === name && !facts.exportedStoreHooks.has('default')) {
                                    facts.exportedStoreHooks.add('default')
                                    changed = true
                                }
                            }
                        }
                    }
                }
            }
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

    // Track stores visible in component scope (exclude shadowed parameter names)
    const paramNames = collectParamNames(fn)
    const activeStores = new Set<string>()
    for (const s of fileStores) {
        if (!paramNames.has(s)) activeStores.add(s)
    }

    // Collect component-local store bindings: `const store = useUserStore()`, `const [store] = useState(() => new UserStore())`, `useLocalObservable(...)`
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
                else if (ts.isArrayBindingPattern(n.name) && n.name.elements.length >= 1) {
                    // const [store] = useState(() => new UserStore())
                    const firstEl = n.name.elements[0]
                    if (ts.isBindingElement(firstEl) && ts.isIdentifier(firstEl.name) && ts.isCallExpression(init)) {
                        const callee = unwrapExpr(init.expression)
                        const cname = ts.isIdentifier(callee)
                            ? callee.text
                            : ts.isPropertyAccessExpression(callee) ? callee.name.text : ''
                        if (cname === 'useState' && init.arguments.length >= 1) {
                            const arg = unwrapExpr(init.arguments[0])
                            let created: ts.Expression | null = null
                            if (ts.isNewExpression(arg)) created = arg
                            else if ((ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) && !ts.isBlock(arg.body)) {
                                created = unwrapExpr(arg.body)
                            }
                            if (created && ts.isNewExpression(created)) {
                                const ctor = unwrapExpr(created.expression)
                                if (ts.isIdentifier(ctor) && knownMobxClasses.has(ctor.text)) {
                                    activeStores.add(firstEl.name.text)
                                }
                            }
                        }
                    }
                }
            }
            ts.forEachChild(n, scanLocalDecls)
        }
        scanLocalDecls(fn.body)
    }

    for (const s of shadowedLocals) activeStores.delete(s)
    if (activeStores.size === 0) return null

    let hit: { symbol: string, line: number } | null = null

    const isSyncRenderCallback = (fnNode: ts.ArrowFunction | ts.FunctionExpression): boolean => {
        // Walk up through parens/type assertions to find the call site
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
        // Synchronous IIFE: `(() => store.x)()`
        if (parent.expression === cur && !hasAsyncModifier(fnNode)) {
            return true
        }
        if (parent.arguments[0] !== cur) return false
        const callee = unwrapExpr(parent.expression)
        // Synchronous array iteration callbacks: `items.map(...)`, `items.filter(...)`, etc.
        if (ts.isPropertyAccessExpression(callee) && SYNC_ITER_METHODS.has(callee.name.text)) {
            return true
        }
        // React `useMemo(() => ..., deps)` / `React.useMemo(() => ..., deps)` runs synchronously during render!
        const cname = ts.isIdentifier(callee)
            ? callee.text
            : ts.isPropertyAccessExpression(callee) && ts.isIdentifier(unwrapExpr(callee.expression)) && (unwrapExpr(callee.expression) as ts.Identifier).text === 'React'
                ? callee.name.text
                : ''
        if (cname === 'useMemo' && !hasAsyncModifier(fnNode)) {
            return true
        }
        return false
    }

    const isEventPropHandlerPass = (node: ts.Node): boolean => {
        let cur: ts.Node | undefined = node.parent
        // Allow `store.handleClick.bind(store)` inside `onClick={...}`
        if (cur && ts.isPropertyAccessExpression(cur) && cur.name.text === 'bind' && cur.parent && ts.isCallExpression(cur.parent)) {
            cur = cur.parent.parent
        }
        while (cur && ts.isParenthesizedExpression(cur)) cur = cur.parent
        if (cur && ts.isJsxExpression(cur) && cur.parent && ts.isJsxAttribute(cur.parent)) {
            const attrName = ts.isIdentifier(cur.parent.name) ? cur.parent.name.text : ''
            if (EVENT_PROP_RE.test(attrName)) return true
        }
        return false
    }

    const walk = (n: ts.Node, shadowed: ReadonlySet<string>) => {
        if (hit) return

        // Skip type positions completely
        if (ts.isTypeNode(n)) return

        // Skip `<Observer>{() => ...}</Observer>` subtrees
        if (ts.isJsxElement(n) && isObserverJsxElement(n, mobxReact)) return

        // Skip nested classes
        if (ts.isClassLike(n)) return

        // Handle nested functions: descend into synchronous render callbacks
        // (`items.map(...)`, `useMemo(() => ...)`, synchronous IIFEs).
        // Skip event handlers, useEffect, useCallback, helper functions, etc.
        if (n !== fn && ts.isFunctionLike(n)) {
            if ((ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && isSyncRenderCallback(n)) {
                const nextShadowed = new Set(shadowed)
                for (const p of collectParamNames(n)) nextShadowed.add(p)
                if (n.body) walk(n.body, nextShadowed)
            }
            return
        }

        // Check destructuring directly from a known store: `const { name } = userStore`
        if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer) {
            const init = unwrapExpr(n.initializer)
            if (ts.isIdentifier(init) && activeStores.has(init.text) && !shadowed.has(init.text)) {
                const firstProp = n.name.elements[0]
                const propLabel = firstProp && ts.isIdentifier(firstProp.name)
                    ? `${init.text}.${firstProp.propertyName ? firstProp.propertyName.getText(sf) : firstProp.name.text}`
                    : init.text
                if (!isSuppressedAtNode(sf, n, supp, lineOf)) {
                    hit = { symbol: propLabel, line: lineOf(n.getStart(sf)) }
                    return
                }
            }
        }

        // Check property/element access on a known store: `userStore.name` or `userStore[key]`
        if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
            const recv = unwrapExpr(n.expression)
            if (ts.isIdentifier(recv) && activeStores.has(recv.text) && !shadowed.has(recv.text)) {
                // Skip `onClick={userStore.increment}` handler references
                if (isEventPropHandlerPass(n)) return
                // Skip `typeof userStore.x`
                if (n.parent && ts.isTypeOfExpression(n.parent)) return
                if (!isSuppressedAtNode(sf, n, supp, lineOf)) {
                    const propText = ts.isPropertyAccessExpression(n)
                        ? `.${n.name.text}`
                        : `[${n.argumentExpression.getText(sf)}]`
                    hit = {
                        symbol: `${recv.text}${propText}`,
                        line: lineOf(n.getStart(sf)),
                    }
                    return
                }
            }
        }

        ts.forEachChild(n, ch => walk(ch, shadowed))
    }

    walk(fn.body, new Set())
    return hit
}

function analyzeMobxMissingObserver(
    facts: MobxFileFacts,
    factsByFile: ReadonlyMap<string, MobxFileFacts>,
    resolveLocal: (from: string, spec: string) => string | null,
    supp: SuppressionInfo,
    lineOf: (pos: number) => number,
    out: MobxReduxRenderBug[],
): void {
    // Collect all MobX stores, hooks, and classes visible in this file
    const fileStores = new Set<string>(facts.localStoreNames)
    const knownStoreHooks = new Set<string>(facts.localStoreHooks)
    const knownMobxClasses = new Set<string>(facts.localMobxClasses.keys())

    for (const [local, ref] of facts.imports.named) {
        const target = resolveLocal(facts.normKey, ref.source)
        if (!target) continue
        if (resolveExportedSymbol(target, ref.imported, factsByFile, resolveLocal, f => f.exportedStoreNames)) {
            fileStores.add(local)
        }
        if (resolveExportedSymbol(target, ref.imported, factsByFile, resolveLocal, f => f.exportedStoreHooks)) {
            knownStoreHooks.add(local)
        }
        if (resolveExportedSymbol(target, ref.imported, factsByFile, resolveLocal, f => f.exportedMobxClasses)) {
            knownMobxClasses.add(local)
        }
    }
    for (const [local, mod] of facts.imports.defaults) {
        const target = resolveLocal(facts.normKey, mod)
        if (!target) continue
        if (resolveExportedSymbol(target, 'default', factsByFile, resolveLocal, f => f.exportedStoreNames)) {
            fileStores.add(local)
        }
        if (resolveExportedSymbol(target, 'default', factsByFile, resolveLocal, f => f.exportedStoreHooks)) {
            knownStoreHooks.add(local)
        }
        if (resolveExportedSymbol(target, 'default', factsByFile, resolveLocal, f => f.exportedMobxClasses)) {
            knownMobxClasses.add(local)
        }
    }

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

    const unwrapReactWrapperFn = (expr: ts.Expression): ts.ArrowFunction | ts.FunctionExpression | null => {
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

    for (const stmt of facts.sf.statements) {
        if (ts.isFunctionDeclaration(stmt)) {
            const compName = stmt.name?.text ?? (hasDefaultModifier(stmt) ? 'default' : null)
            if (compName && (compName === 'default' || PASCAL_CASE_RE.test(compName))) {
                checkComponent(compName, stmt, stmt)
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
                if (ts.isIdentifier(decl.name) && PASCAL_CASE_RE.test(decl.name.text) && decl.initializer) {
                    const fn = unwrapReactWrapperFn(decl.initializer)
                    if (fn) {
                        checkComponent(decl.name.text, fn, stmt)
                    }
                }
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
            let apiName: 'autorun' | 'reaction' | 'when' | null = null
            if (matchesMobxCoreCall(n.expression, mobxCore.autorun, 'autorun', mobxCore.namespaces)) {
                apiName = 'autorun'
            }
            else if (matchesMobxCoreCall(n.expression, mobxCore.reaction, 'reaction', mobxCore.namespaces)) {
                apiName = 'reaction'
            }
            else if (matchesMobxCoreCall(n.expression, mobxCore.when, 'when', mobxCore.namespaces)) {
                // Zero-FP: 1-arg Promise form `when(() => cond)` or `when(() => cond, { timeout })`
                // does NOT return a disposer that leaks as a reaction — NEVER flag it!
                if (n.arguments.length >= 2) {
                    const secondArg = unwrapExpr(n.arguments[1])
                    if (!ts.isObjectLiteralExpression(secondArg)) {
                        // Also guard against `await when(...)` or `when(...).then(...)`
                        let p: ts.Node | undefined = n.parent
                        while (p && ts.isParenthesizedExpression(p)) p = p.parent
                        const isPromiseUse = Boolean(
                            p && (
                                ts.isAwaitExpression(p)
                                || (ts.isPropertyAccessExpression(p) && (p.name.text === 'then' || p.name.text === 'catch' || p.name.text === 'finally'))
                            ),
                        )
                        if (!isPromiseUse) apiName = 'when'
                    }
                }
            }

            if (apiName && !isSuppressedAtNode(sf, n, supp, lineOf)) {
                // Check how the return value of `autorun`/`reaction`/`when` is used
                let parent: ts.Node | undefined = n.parent
                while (parent && (ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent) || ts.isNonNullExpression(parent))) {
                    parent = parent.parent
                }
                const isBareStatement = Boolean(
                    parent && (ts.isExpressionStatement(parent) || ts.isVoidExpression(parent)),
                )
                const effectCtx = getEnclosingEffectCallback(n)

                if (isBareStatement) {
                    // Only flag discarded disposers inside leak-prone lifecycle scopes
                    // (React component, custom hook `use*`, `useEffect`/`useLayoutEffect`, class method/constructor,
                    // or nested event handler/callback inside one of those). Module top-level & store factories are app-lifetime singletons.
                    if (effectCtx || isInsideLeakProneReactionScope(n, wrappedFnNodes, wrappedCompNames)) {
                        out.push({
                            kind: 'mobx-reaction-leak',
                            file: facts.originalFile,
                            component: nextOwner,
                            symbol: apiName,
                            line: lineOf(n.getStart(sf)),
                            detail: effectCtx
                                ? `\`${apiName}(...)\` inside \`${effectCtx.effectName}\` discards its disposer; the MobX reaction stays subscribed across re-renders and unmount, leaking memory and running stale effects.`
                                : `\`${apiName}(...)\` discards its returned disposer; the MobX reaction can never be cleaned up and will leak subscriptions.`,
                            fix: effectCtx
                                ? `Return the disposer from \`${effectCtx.effectName}\` (\`return ${apiName}(...)\`) or invoke it inside the cleanup function.`
                                : `Capture the disposer (\`const dispose = ${apiName}(...)\`) and call \`dispose()\` during teardown/unmount.`,
                        })
                    }
                }
                else if (
                    effectCtx
                    && parent
                    && ts.isVariableDeclaration(parent)
                    && ts.isIdentifier(parent.name)
                    && effectCtx.callback.body
                    && ts.isBlock(effectCtx.callback.body)
                ) {
                    const varName = parent.name.text
                    if (!isDisposerCleanedUpInEffect(varName, effectCtx.callback.body)) {
                        out.push({
                            kind: 'mobx-reaction-leak',
                            file: facts.originalFile,
                            component: nextOwner,
                            symbol: apiName,
                            line: lineOf(n.getStart(sf)),
                            detail: `\`${apiName}(...)\` disposer \`${varName}\` inside \`${effectCtx.effectName}\` is never invoked or returned in a cleanup function.`,
                            fix: `Return \`${varName}\` (or \`() => { ${varName}() }\`) from \`${effectCtx.effectName}\` to dispose the reaction on unmount.`,
                        })
                    }
                }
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

    // Gather known MobX stores in scope for standalone `action(async () => ...)`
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

    // 1. Async methods and async arrow properties on MobX classes
    for (const clsInfo of facts.localMobxClasses.values()) {
        for (const member of clsInfo.node.members) {
            let asyncFn: ts.FunctionLikeDeclarationBase | null = null
            let memberName = '<method>'

            if (ts.isMethodDeclaration(member)) {
                // Never flag generator methods (used with `flow`)
                if (member.asteriskToken) continue
                if (!hasAsyncModifier(member)) continue
                asyncFn = member
                memberName = getPropertyKeyName(member.name) ?? '<method>'
            }
            else if (ts.isPropertyDeclaration(member) && member.initializer) {
                const init = unwrapExpr(member.initializer)
                // Never flag `flow(...)` wrapped properties
                if (ts.isCallExpression(init) && matchesMobxCoreCall(init.expression, mobxCore.flow, 'flow', mobxCore.namespaces)) {
                    continue
                }
                if ((ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && hasAsyncModifier(init) && !init.asteriskToken) {
                    asyncFn = init
                    memberName = getPropertyKeyName(member.name) ?? '<method>'
                }
            }

            if (!asyncFn) continue
            if (isSuppressedAtNode(sf, member, supp, lineOf)) continue

            const hit = findPostAwaitMobxMutation(
                sf,
                asyncFn,
                mobxCore,
                true,
                clsInfo.nonObservableFields,
                storesInScope,
                supp,
                lineOf,
            )
            if (hit) {
                out.push({
                    kind: 'mobx-async-mutation-no-action',
                    file: facts.originalFile,
                    component: clsInfo.name,
                    symbol: hit.symbol,
                    line: hit.line,
                    detail: `Async MobX method \`${clsInfo.name}.${memberName}\` mutates observable \`${hit.symbol}\` after an \`await\` without \`runInAction\`; MobX actions only cover the synchronous tick before the first \`await\`.`,
                    fix: `Wrap post-\`await\` observable mutations in \`runInAction(() => { ... })\`, or convert the method to a MobX \`flow\` generator.`,
                })
            }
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
        if (ts.isIdentifier(ctor) && (ctor.text === 'Set' || ctor.text === 'Map')) {
            return `new ${ctor.text}(...)`
        }
        return null
    }
    if (ts.isCallExpression(u)) {
        const callee = unwrapExpr(u.expression)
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
                if ((method === 'slice' || method === 'concat') && isDefinitelyStringExpr(recv)) {
                    return null
                }
                return `.${method}(...)`
            }
            if (IN_PLACE_SORT_REVERSE.has(method)) {
                const inner = findFreshReturnReason(recv, localBindings, visited, resolveNamedSelector)
                if (inner) return `${inner}.${method}(...)`
            }
        }
        else if (ts.isIdentifier(callee) && resolveNamedSelector && !visited.has(`call:${callee.text}`)) {
            visited.add(`call:${callee.text}`)
            const def = resolveNamedSelector(callee.text)
            visited.delete(`call:${callee.text}`)
            if (def) return `${def.name}(...) returning ${def.reason}`
        }
        return null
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
            const reason = inspectReduxSelectorFn(stmt, resolveLocalDef)
            if (reason) {
                const def: ReduxSelectorDef = { file: originalFile, name: stmt.name.text, reason }
                local.set(stmt.name.text, def)
                if (hasExportModifier(stmt) || exportedViaList.has(stmt.name.text)) exported.set(stmt.name.text, def)
                if (hasDefaultModifier(stmt) || defaultName === stmt.name.text) exported.set('default', def)
            }
        }
        else if (ts.isVariableStatement(stmt)) {
            const isExp = hasExportModifier(stmt)
            for (const decl of stmt.declarationList.declarations) {
                if (!ts.isIdentifier(decl.name) || !decl.initializer) continue
                const init = unwrapExpr(decl.initializer)
                // Only plain ArrowFunction / FunctionExpression!
                // Any call expression like `createSelector(...)` or `createDraftSafeSelector(...)` is skipped (Zero-FP!).
                if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
                    const reason = inspectReduxSelectorFn(init, resolveLocalDef)
                    if (reason) {
                        const def: ReduxSelectorDef = { file: originalFile, name: decl.name.text, reason }
                        local.set(decl.name.text, def)
                        if (isExp || exportedViaList.has(decl.name.text)) exported.set(decl.name.text, def)
                        if (defaultName === decl.name.text) exported.set('default', def)
                    }
                }
            }
        }
        else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
            const expr = unwrapExpr(stmt.expression)
            if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
                const reason = inspectReduxSelectorFn(expr, resolveLocalDef)
                if (reason) {
                    exported.set('default', { file: originalFile, name: 'default', reason })
                }
            }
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

            if (n !== fn && (
                ts.isArrowFunction(n)
                || ts.isFunctionExpression(n)
                || ts.isFunctionDeclaration(n)
                || ts.isMethodDeclaration(n)
                || ts.isGetAccessorDeclaration(n)
                || ts.isSetAccessorDeclaration(n)
            )) {
                const nextShadowed = new Set(shadowed)
                for (const p of collectParamNames(n)) nextShadowed.add(p)
                if (n.body) walkMutations(n.body, nextShadowed)
                return
            }

            // Respect block-scoped shadowing (`const selected = ...` inside a nested block)
            if (ts.isBlock(n) && n !== fn.body) {
                const nextShadowed = new Set(shadowed)
                for (const st of n.statements) {
                    if (ts.isVariableStatement(st)) {
                        for (const d of st.declarationList.declarations) {
                            const names = new Set<string>()
                            collectBoundNamesFromPattern(d.name, names)
                            for (const nm of names) {
                                if (selectorVars.has(nm)) nextShadowed.add(nm)
                            }
                        }
                    }
                }
                for (const st of n.statements) walkMutations(st, nextShadowed)
                return
            }

            // 1. Property/element assignment: `selected.x = 1`, `selected[0].y = 2`, `selected.count += 1`
            if (ts.isBinaryExpression(n) && ASSIGNMENT_OPS.has(n.operatorToken.kind)) {
                const chain = getRootThisOrIdChain(n.left)
                if (chain && chain.root !== 'this' && chain.hasProp
                    && selectorVars.has(chain.root) && !shadowed.has(chain.root)) {
                    reportMutation(n, formatChain(chain.root, chain.parts), chain.root)
                }
            }

            // 2. Increment/decrement: `selected.count++`, `++selected.count`
            if ((ts.isPostfixUnaryExpression(n) || ts.isPrefixUnaryExpression(n))
                && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) {
                const chain = getRootThisOrIdChain(n.operand)
                if (chain && chain.root !== 'this' && chain.hasProp
                    && selectorVars.has(chain.root) && !shadowed.has(chain.root)) {
                    reportMutation(n, formatChain(chain.root, chain.parts), chain.root)
                }
            }

            // 3. `delete selected.x`
            if (ts.isDeleteExpression(n)) {
                const chain = getRootThisOrIdChain(n.expression)
                if (chain && chain.root !== 'this' && chain.hasProp
                    && selectorVars.has(chain.root) && !shadowed.has(chain.root)) {
                    reportMutation(n, `delete ${formatChain(chain.root, chain.parts)}`, chain.root)
                }
            }

            // 4. In-place array mutating methods: `selected.sort()`, `selected.push(...)`, `selected.items.splice(...)`
            //    and `Object.assign(selected, ...)`
            if (ts.isCallExpression(n)) {
                const callee = unwrapExpr(n.expression)
                if (ts.isPropertyAccessExpression(callee)) {
                    const method = callee.name.text
                    if (ARRAY_IN_PLACE_MUTATORS.has(method)) {
                        const recvExpr = unwrapExpr(callee.expression)
                        if (ts.isCallExpression(recvExpr)) {
                            const directHook = getUseSelectorCallName(recvExpr)
                            if (directHook) {
                                reportMutation(n, `${directHook}(...).${method}()`, directHook)
                            }
                        }
                        else {
                            const recvChain = getRootThisOrIdChain(recvExpr)
                            if (recvChain && recvChain.root !== 'this'
                                && selectorVars.has(recvChain.root) && !shadowed.has(recvChain.root)) {
                                reportMutation(
                                    n,
                                    `${formatChain(recvChain.root, recvChain.parts)}.${method}()`,
                                    recvChain.root,
                                )
                            }
                        }
                    }
                    else if (method === 'assign') {
                        const recv = unwrapExpr(callee.expression)
                        if (ts.isIdentifier(recv) && recv.text === 'Object' && n.arguments.length >= 2) {
                            const targetChain = getRootThisOrIdChain(n.arguments[0])
                            if (targetChain && targetChain.root !== 'this'
                                && selectorVars.has(targetChain.root) && !shadowed.has(targetChain.root)) {
                                reportMutation(
                                    n,
                                    `Object.assign(${formatChain(targetChain.root, targetChain.parts)}, ...)`,
                                    targetChain.root,
                                )
                            }
                        }
                    }
                }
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

export function analyzeMobxReduxEcosystem(
    sources: ReadonlyMap<string, string>,
    options?: MobxReduxAnalyzeOptions,
): EcosystemMobxReduxFindings {
    const renderBugs: MobxReduxRenderBug[] = []
    const memoLeaks: MobxReduxMemoLeak[] = []
    const effectHazards: MobxReduxEffectHazard[] = []
    const perfBugs: MobxReduxPerfBug[] = []

    const stateIrMobxEntities = options?.stateIr?.entities.filter(e => e.library === 'mobx') ?? []

    // Collect analyzable non-test files & perform fast-path repo-level import gating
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

    // Lazy AST + import + suppression caches per file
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
    const getImports = (file: NormalizedFile): FileImports => {
        let imp = importsCache.get(file.normKey)
        if (!imp) {
            imp = parseFileImports(getSf(file))
            importsCache.set(file.normKey, imp)
        }
        return imp
    }
    const getSupp = (file: NormalizedFile): SuppressionInfo => {
        let supp = suppCache.get(file.normKey)
        if (!supp) {
            supp = collectSuppressionInfo(getSf(file))
            suppCache.set(file.normKey, supp)
        }
        return supp
    }

    // ── MobX Pipeline ────────────────────────────────────────────────────────
    if (hasMobxRepo) {
        const mobxFactsByFile = new Map<string, MobxFileFacts>()

        // Parse files into MobX facts; confirm actual AST import from mobx packages (or State IR MobX entities)
        let anyConfirmedMobx = stateIrMobxEntities.length > 0
        for (const file of filesByNorm.values()) {
            const sf = getSf(file)
            const imports = getImports(file)
            const facts = collectMobxFileFacts(file, sf, imports)
            if (facts.mobxCore.hasAny || facts.mobxReact.hasAny) {
                anyConfirmedMobx = true
            }
            mobxFactsByFile.set(file.normKey, facts)
        }

        // Seed MobX stores discovered by Unified State IR (including 1-hop factory wrappers & facades)
        for (const entity of stateIrMobxEntities) {
            const normKey = normalizeFileKey(entity.file)
            const facts = mobxFactsByFile.get(normKey)
            if (!facts) continue
            // MobX classes are tracked in localMobxClasses/exportedMobxClasses, not as store instances themselves
            if (facts.localMobxClasses.has(entity.name)) continue
            facts.localStoreNames.add(entity.name)
            if (entity.exported) {
                facts.exportedStoreNames.add(entity.name)
                const { defaultName } = collectExportedLocalNames(facts.sf)
                if (defaultName === entity.name) {
                    facts.exportedStoreNames.add('default')
                }
            }
        }

        if (anyConfirmedMobx) {
            propagateCrossFileMobxStores(mobxFactsByFile, resolveLocal)

            const autoObserverCfg = detectMobxReactObserverConfig(sources, options?.repoRoot)
            const shouldCheckMissingObserver = (normKey: string): boolean => {
                if (!autoObserverCfg.enabled) return true
                if (autoObserverCfg.excludePatterns.length === 0) return false
                return autoObserverCfg.excludePatterns.some(pat => matchesSimpleGlob(normKey, pat))
            }

            for (const facts of mobxFactsByFile.values()) {
                const file = filesByNorm.get(facts.normKey)!
                const supp = getSupp(file)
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
    }

    // ── Redux / RTK Pipeline ─────────────────────────────────────────────────
    if (hasReduxRepo) {
        // Step 1: Discover `useSelector` imports and exported typed aliases (`useAppSelector`)
        const directSelectorFiles = new Map<string, { directHooks: Set<string>, namespaces: Set<string> }>()
        const exportedHookAliases = new Map<string, Set<string>>() // fileKey -> exported hook names (incl. 'default')

        for (const file of filesByNorm.values()) {
            if (!file.source.includes(REACT_REDUX_PKG)) continue
            const imports = getImports(file)
            const directHooks = new Set<string>()
            const namespaces = new Set<string>()
            for (const [local, ref] of imports.named) {
                if (ref.source === REACT_REDUX_PKG && ref.imported === 'useSelector') {
                    directHooks.add(local)
                }
            }
            for (const [local, mod] of imports.namespaces) {
                if (mod === REACT_REDUX_PKG) namespaces.add(local)
            }
            if (directHooks.size === 0 && namespaces.size === 0) continue

            const sf = getSf(file)
            const { named: exportedViaList, defaultName } = collectExportedLocalNames(sf)
            const exportedAliases = new Set<string>()

            for (const stmt of sf.statements) {
                if (ts.isVariableStatement(stmt)) {
                    const isExp = hasExportModifier(stmt)
                    for (const decl of stmt.declarationList.declarations) {
                        if (ts.isIdentifier(decl.name) && decl.initializer
                            && isUseSelectorAliasInit(decl.initializer, directHooks, namespaces)) {
                            const aliasName = decl.name.text
                            directHooks.add(aliasName)
                            if (isExp || exportedViaList.has(aliasName)) exportedAliases.add(aliasName)
                            if (defaultName === aliasName) exportedAliases.add('default')
                        }
                    }
                }
            }

            directSelectorFiles.set(file.normKey, { directHooks, namespaces })
            if (exportedAliases.size > 0) {
                exportedHookAliases.set(file.normKey, exportedAliases)
            }
        }

        // Lazy cache of exported plain selectors per file (only parsed on-demand when imported)
        const selectorExportsCache = new Map<string, { exported: Map<string, ReduxSelectorDef>, imports: FileImports } | null>()
        const getSelectorExports = (normKey: string) => {
            if (selectorExportsCache.has(normKey)) return selectorExportsCache.get(normKey)!
            const f = filesByNorm.get(normKey)
            if (!f) {
                selectorExportsCache.set(normKey, null)
                return null
            }
            const sf = getSf(f)
            const imp = getImports(f)
            const { exported } = extractPlainSelectorsFromFile(sf, f.originalFile)
            const entry = { exported, imports: imp }
            selectorExportsCache.set(normKey, entry)
            return entry
        }

        // Helper to resolve whether an imported name is an exported `useAppSelector` alias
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
            const imp = getImports(targetFile)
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

        // Step 2: Analyze every file that uses `useSelector` directly or via a typed `useAppSelector` alias
        const hasAnyAliases = exportedHookAliases.size > 0
        for (const file of filesByNorm.values()) {
            const directInfo = directSelectorFiles.get(file.normKey)
            if (!directInfo && !hasAnyAliases) continue

            const useSelectorHooksInFile = new Set<string>(directInfo?.directHooks ?? [])
            const reactReduxNamespaces = new Set<string>(directInfo?.namespaces ?? [])

            if (hasAnyAliases) {
                const imp = getImports(file)
                for (const [local, ref] of imp.named) {
                    const target = resolveLocal(file.normKey, ref.source)
                    if (target && isExportedHookAlias(target, ref.imported)) {
                        useSelectorHooksInFile.add(local)
                    }
                }
                for (const [local, mod] of imp.defaults) {
                    const target = resolveLocal(file.normKey, mod)
                    if (target && isExportedHookAlias(target, 'default')) {
                        useSelectorHooksInFile.add(local)
                    }
                }
            }

            if (useSelectorHooksInFile.size === 0 && reactReduxNamespaces.size === 0) continue

            const sf = getSf(file)
            const imports = getImports(file)
            const supp = getSupp(file)
            const lineOf = makeLineOf(sf)

            analyzeReduxFile(
                file,
                sf,
                imports,
                useSelectorHooksInFile,
                reactReduxNamespaces,
                resolveLocal,
                getSelectorExports,
                supp,
                lineOf,
                memoLeaks,
                renderBugs,
            )
        }
    }

    // Deterministic ordering
    const cmp = (a: { file: string, line: number, symbol: string, kind: string }, b: { file: string, line: number, symbol: string, kind: string }) =>
        a.file.localeCompare(b.file) || a.line - b.line || a.symbol.localeCompare(b.symbol) || a.kind.localeCompare(b.kind)

    renderBugs.sort(cmp)
    memoLeaks.sort(cmp)
    effectHazards.sort(cmp)
    perfBugs.sort(cmp)

    return { renderBugs, memoLeaks, effectHazards, perfBugs }
}
