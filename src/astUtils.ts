// Shared pure TypeScript AST utility kernel for Archray Pass 1 & Pass 2.
//
// Centralizes the canonical implementations of expression unwrapping, line
// lookup, test-path classification, root identifier extraction, React HOC
// unwrapping, and O(1) SemanticFacts import lookup (with standalone fallback)
// so analyzers never copy-paste AST boilerplate or re-scan ImportDeclarations.
import ts from 'typescript'
import type { ImportBinding, SemanticFacts } from './semanticFacts'

/** 1-based line number of a character offset in a SourceFile. */
export function lineOfPos(sf: ts.SourceFile, pos: number): number {
    return sf.getLineAndCharacterOfPosition(pos).line + 1
}

/** 1-based line number of an AST node's non-trivia start position. */
export function lineOf(sf: ts.SourceFile, node: ts.Node): number {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
}

/**
 * Unwraps transparent TypeScript grouping and type-assertion wrappers
 * (`(x)`, `x as T`, `x satisfies T`, `<T>x`, `x!`) down to the underlying expression.
 */
export function unwrapExpr(expr: ts.Expression): ts.Expression {
    let cur = expr
    while (
        ts.isParenthesizedExpression(cur)
        || ts.isAsExpression(cur)
        || ts.isSatisfiesExpression(cur)
        || ts.isTypeAssertionExpression(cur)
        || ts.isNonNullExpression(cur)
    ) {
        cur = cur.expression
    }
    return cur
}

/** Unwraps only surrounding parentheses `(x)` while preserving type assertions. */
export function unwrapParensOnly(expr: ts.Expression): ts.Expression {
    let cur = expr
    while (ts.isParenthesizedExpression(cur)) {
        cur = cur.expression
    }
    return cur
}

/**
 * Extracts the root identifier name (`foo` or `this.foo`) after unwrapping
 * transparent grouping / assertion wrappers.
 */
export function rootIdentName(expr: ts.Expression): string | null {
    const cur = unwrapExpr(expr)
    if (ts.isIdentifier(cur)) return cur.text
    if (ts.isPropertyAccessExpression(cur) && cur.expression.kind === ts.SyntaxKind.ThisKeyword) {
        return `this.${cur.name.text}`
    }
    return null
}

/** Canonical test/fixture/story file classifier shared across analyzers. */
const TEST_FILE_RE = /(?:^|\/)(?:__tests__|__mocks__|fixtures|mocks|stories)\/|\.(?:test|spec|stories|bench|e2e)\.[cm]?[jt]sx?$/i

export function isTestFilePath(filePath: string): boolean {
    const norm = filePath.replace(/\\/g, '/')
    return TEST_FILE_RE.test(norm)
}

/** True if the AST node carries an `export` modifier. */
export function hasExportModifier(node: ts.Node): boolean {
    if (!ts.canHaveModifiers(node)) return false
    const mods = ts.getModifiers(node)
    return Boolean(mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword))
}

/**
 * Extracts top-level import bindings from a SourceFile.
 * Prefer `getFileImports(file, sf, facts)` so Pass 2 reuses Pass 1's cached map.
 */
export function extractFileImports(sf: ts.SourceFile): Map<string, ImportBinding> {
    const imports = new Map<string, ImportBinding>()
    for (const st of sf.statements) {
        if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue
        const spec = st.moduleSpecifier.text
        const clause = st.importClause
        if (!clause) continue
        const line = lineOf(sf, st)
        const clauseTypeOnly = Boolean(clause.isTypeOnly)
        if (clause.name) {
            imports.set(clause.name.text, {
                localName: clause.name.text,
                source: spec,
                imported: 'default',
                isTypeOnly: clauseTypeOnly,
                line,
            })
        }
        if (clause.namedBindings) {
            if (ts.isNamespaceImport(clause.namedBindings)) {
                imports.set(clause.namedBindings.name.text, {
                    localName: clause.namedBindings.name.text,
                    source: spec,
                    imported: '*',
                    isTypeOnly: clauseTypeOnly,
                    line,
                })
            }
            else if (ts.isNamedImports(clause.namedBindings)) {
                for (const el of clause.namedBindings.elements) {
                    imports.set(el.name.text, {
                        localName: el.name.text,
                        source: spec,
                        imported: (el.propertyName ?? el.name).text,
                        isTypeOnly: clauseTypeOnly || Boolean(el.isTypeOnly),
                        line,
                    })
                }
            }
        }
    }
    return imports
}

/**
 * O(1) lookup of a file's parsed import table from Pass 1 `SemanticFacts`,
 * with automatic fallback to `extractFileImports(sf)` for standalone analyzer calls.
 */
export function getFileImports(
    file: string,
    sf: ts.SourceFile,
    facts?: SemanticFacts,
): ReadonlyMap<string, ImportBinding> {
    const cached = facts?.files.get(file)?.imports
    if (cached) return cached
    return extractFileImports(sf)
}

/**
 * Unwraps common React HOC wrappers (`memo`, `forwardRef`, `observer`) around
 * an arrow function or function expression.
 */
export function unwrapReactHocFn(
    expr: ts.Expression,
): { fn: ts.ArrowFunction | ts.FunctionExpression, isHocWrapped: boolean } | null {
    let cur = unwrapExpr(expr)
    let isHocWrapped = false
    for (let depth = 0; depth < 4; depth++) {
        if (ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) {
            return { fn: cur, isHocWrapped }
        }
        if (ts.isCallExpression(cur) && cur.arguments.length >= 1) {
            const callee = unwrapExpr(cur.expression)
            const name = ts.isIdentifier(callee)
                ? callee.text
                : ts.isPropertyAccessExpression(callee)
                    ? callee.name.text
                    : null
            if (name === 'memo' || name === 'forwardRef' || name === 'observer') {
                isHocWrapped = true
                cur = unwrapExpr(cur.arguments[0])
                continue
            }
        }
        break
    }
    return null
}
