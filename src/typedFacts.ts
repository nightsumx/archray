// Optional TypeScript TypeChecker enrichment pass (`--typed`).
//
// Zero overhead in default fast AST mode: only runs when explicitly requested via
// `--typed` or `config.typed: true`. Uses `ts.createProgram` from the target repo's
// `tsconfig.json` (if present) to enrich `SemanticFacts.escapes` with type-level
// escapes (e.g. passing a state/store reference into a parameter typed as `any`,
// `unknown`, `object`, or `Record<string, any>` — matching POI `compiler/check.ts` R8).
import * as fs from 'node:fs'
import * as path from 'node:path'
import ts from 'typescript'
import { lineOf, rootIdentName } from './astUtils'
import type { EscapeSite, FileSemanticFacts, SemanticFacts } from './semanticFacts'

export interface TypedEnrichmentStats {
    enabled: boolean
    filesTyped: number
    addedEscapes: number
    tsconfigPath?: string
}

function isOpaqueEscapeType(checker: ts.TypeChecker, type: ts.Type): boolean {
    if (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.NonPrimitive)) {
        return true
    }
    if (type.isUnion()) {
        return type.types.some(t => Boolean(t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)))
    }
    // `Record<string, any>` or `{ [key: string]: any }`
    const strIdx = type.getStringIndexType()
    if (strIdx && (strIdx.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown))) {
        const props = checker.getPropertiesOfType(type)
        if (props.length === 0) return true
    }
    return false
}

function loadCompilerOptions(tsconfigPath: string | undefined): ts.CompilerOptions {
    const defaults: ts.CompilerOptions = {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.ESNext,
        moduleResolution: ts.ModuleResolutionKind.Bundler,
        jsx: ts.JsxEmit.ReactJSX,
        allowJs: true,
        noEmit: true,
        skipLibCheck: true,
    }
    if (!tsconfigPath) return defaults
    const read = ts.readConfigFile(tsconfigPath, f => fs.readFileSync(f, 'utf8'))
    if (read.error || !read.config) return defaults
    const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, path.dirname(tsconfigPath))
    return { ...parsed.options, noEmit: true, skipLibCheck: true }
}

function collectCallArgEscapes(
    node: ts.CallExpression,
    sf: ts.SourceFile,
    rel: string,
    checker: ts.TypeChecker,
    fileFacts: FileSemanticFacts,
    facts: SemanticFacts,
): number {
    const sig = checker.getResolvedSignature(node)
    if (!sig || sig.parameters.length === 0) return 0
    let added = 0
    for (let i = 0; i < node.arguments.length; i++) {
        const arg = node.arguments[i]
        const ident = rootIdentName(arg)
        if (!ident || fileFacts.escapedSymbols.has(ident)) continue

        const param = sig.parameters[Math.min(i, sig.parameters.length - 1)]
        if (!param) continue
        const paramType = checker.getTypeOfSymbolAtLocation(param, node)
        if (!isOpaqueEscapeType(checker, paramType)) continue

        const site: EscapeSite = {
            file: rel,
            line: lineOf(sf, arg),
            symbol: ident,
            reason: 'typed-any-flow',
            detail: `'${ident}' passed to opaque parameter '${param.name}: ${checker.typeToString(paramType)}' escapes static closed-world tracking.`,
        }
        fileFacts.escapedSymbols.add(ident)
        fileFacts.escapes.push(site)
        facts.escapes.push(site)
        let set = facts.escapedByFile.get(rel)
        if (!set) {
            set = new Set()
            facts.escapedByFile.set(rel, set)
        }
        set.add(ident)
        added++
    }
    return added
}

/**
 * Enriches `facts` in-place with type-level escape sites resolved via `ts.TypeChecker`.
 * Safe no-op if `tsconfig.json` is absent or unreadable.
 */
export function enrichWithTypeChecker(
    repoRoot: string,
    sources: ReadonlyMap<string, string>,
    facts: SemanticFacts,
): TypedEnrichmentStats {
    if (!repoRoot || sources.size === 0) {
        return { enabled: false, filesTyped: 0, addedEscapes: 0 }
    }

    const absRoot = path.resolve(repoRoot)
    const tsconfigPath = ts.findConfigFile(absRoot, f => fs.existsSync(f), 'tsconfig.json')
    const compilerOptions = loadCompilerOptions(tsconfigPath)

    const absToRel = new Map<string, string>()
    const rootNames: string[] = []
    for (const rel of sources.keys()) {
        const abs = path.resolve(absRoot, rel)
        absToRel.set(abs, rel)
        if (fs.existsSync(abs)) rootNames.push(abs)
    }
    if (rootNames.length === 0) {
        return { enabled: false, filesTyped: 0, addedEscapes: 0 }
    }

    const program = ts.createProgram({ rootNames, options: compilerOptions })
    const checker = program.getTypeChecker()
    let filesTyped = 0
    let addedEscapes = 0

    for (const sf of program.getSourceFiles()) {
        if (sf.isDeclarationFile) continue
        const rel = absToRel.get(path.resolve(sf.fileName))
        if (!rel) continue
        const fileFacts = facts.files.get(rel)
        if (!fileFacts) continue
        filesTyped++

        const walk = (node: ts.Node): void => {
            if (ts.isCallExpression(node) && node.arguments.length > 0) {
                addedEscapes += collectCallArgEscapes(node, sf, rel, checker, fileFacts, facts)
            }
            ts.forEachChild(node, walk)
        }
        walk(sf)
    }

    facts.typedEnriched = true
    return {
        enabled: true,
        filesTyped,
        addedEscapes,
        ...(tsconfigPath ? { tsconfigPath } : {}),
    }
}
