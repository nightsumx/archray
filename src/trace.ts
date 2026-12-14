// Shortest import-path tracer (`--trace-path <from> <to>`) and npm dependency usage tracer (`--trace-dep <pkg>`).
import ts from 'typescript'
import type { DepEdge, EdgeKind, FunctionStateGraph } from './graph'

export interface TracePathHop {
    from: string
    to: string
    line: number
    kind: EdgeKind
    spec: string
    symbols: string[]
}

export interface TracePathResult {
    from: string
    to: string
    reachable: boolean
    hops: TracePathHop[]
    runtimeOnlyReachable: boolean
    runtimeHops: TracePathHop[]
}

function bfsPath(
    from: string,
    to: string,
    adj: ReadonlyMap<string, DepEdge[]>,
    fileImportSymbols: FunctionStateGraph['fileImportSymbols'],
    runtimeOnly: boolean,
): TracePathHop[] | null {
    if (from === to) return []
    const visited = new Set<string>([from])
    const prev = new Map<string, { parent: string, edge: DepEdge }>()
    const queue: string[] = [from]
    let head = 0

    while (head < queue.length) {
        const cur = queue[head++]
        const edges = adj.get(cur) ?? []
        for (const e of edges) {
            if (runtimeOnly && e.kind === 'type') continue
            if (visited.has(e.to)) continue
            visited.add(e.to)
            prev.set(e.to, { parent: cur, edge: e })
            if (e.to === to) {
                const hops: TracePathHop[] = []
                let node = to
                while (node !== from) {
                    const step = prev.get(node)!
                    const syms = fileImportSymbols.get(step.parent)?.get(node) ?? []
                    hops.push({
                        from: step.parent,
                        to: node,
                        line: step.edge.line,
                        kind: step.edge.kind,
                        spec: step.edge.spec,
                        symbols: syms,
                    })
                    node = step.parent
                }
                hops.reverse()
                return hops
            }
            queue.push(e.to)
        }
    }
    return null
}

export function traceImportPath(graph: FunctionStateGraph, from: string, to: string): TracePathResult {
    const adj = new Map<string, DepEdge[]>()
    for (const e of graph.fileEdges) {
        if (e.external || e.from === e.to) continue
        let list = adj.get(e.from)
        if (!list) {
            list = []
            adj.set(e.from, list)
        }
        list.push(e)
    }
    // Prefer runtime edges over type edges at the same hop distance
    const kindRank = (k: EdgeKind) => (k === 'value' ? 0 : k === 'reexport' ? 1 : k === 'dynamic' ? 2 : 3)
    for (const list of adj.values()) {
        list.sort((a, b) => kindRank(a.kind) - kindRank(b.kind) || a.to.localeCompare(b.to) || a.line - b.line)
    }

    const runtimeHops = bfsPath(from, to, adj, graph.fileImportSymbols, true)
    const allHops = runtimeHops ?? bfsPath(from, to, adj, graph.fileImportSymbols, false)

    return {
        from,
        to,
        reachable: allHops !== null,
        hops: allHops ?? [],
        runtimeOnlyReachable: runtimeHops !== null,
        runtimeHops: runtimeHops ?? [],
    }
}

export interface DependencyImportSite {
    file: string
    line: number
    spec: string
    kind: EdgeKind
    symbols: string[]
}

export interface DependencyTraceResult {
    pkg: string
    fileCount: number
    siteCount: number
    symbolCounts: { name: string, count: number }[]
    sites: DependencyImportSite[]
}

function matchesPackage(spec: string, pkg: string): boolean {
    return spec === pkg || spec.startsWith(`${pkg}/`)
}

function isTypeOnlyImportClause(clause: ts.ImportClause | undefined): boolean {
    if (!clause) return false
    if (clause.isTypeOnly) return true
    if (clause.name || !clause.namedBindings || !ts.isNamedImports(clause.namedBindings)) return false
    return clause.namedBindings.elements.length > 0 && clause.namedBindings.elements.every(e => e.isTypeOnly)
}

function collectImportClauseSymbols(clause: ts.ImportClause | undefined): string[] {
    const syms: string[] = []
    if (clause?.name) syms.push('default')
    if (clause?.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
            syms.push('*')
        }
        else if (ts.isNamedImports(clause.namedBindings)) {
            for (const el of clause.namedBindings.elements) {
                syms.push((el.propertyName ?? el.name).text)
            }
        }
    }
    if (syms.length === 0) syms.push('<side-effect>')
    return syms.sort()
}

function collectExportClauseSymbols(exportClause: ts.NamedExportBindings | undefined): string[] {
    const syms: string[] = []
    if (!exportClause) {
        syms.push('*')
    }
    else if (ts.isNamedExports(exportClause)) {
        for (const el of exportClause.elements) {
            syms.push((el.propertyName ?? el.name).text)
        }
    }
    return syms.sort()
}

function extractStatementDepSite(
    stmt: ts.Statement,
    rel: string,
    sf: ts.SourceFile,
    pkg: string,
): DependencyImportSite | null {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier) && matchesPackage(stmt.moduleSpecifier.text, pkg)) {
        const clause = stmt.importClause
        return {
            file: rel,
            line: sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1,
            spec: stmt.moduleSpecifier.text,
            kind: isTypeOnlyImportClause(clause) ? 'type' : 'value',
            symbols: collectImportClauseSymbols(clause),
        }
    }
    if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier) && matchesPackage(stmt.moduleSpecifier.text, pkg)) {
        return {
            file: rel,
            line: sf.getLineAndCharacterOfPosition(stmt.getStart(sf)).line + 1,
            spec: stmt.moduleSpecifier.text,
            kind: stmt.isTypeOnly ? 'type' : 'reexport',
            symbols: collectExportClauseSymbols(stmt.exportClause),
        }
    }
    return null
}

function collectDynamicDepSites(
    sf: ts.SourceFile,
    rel: string,
    pkg: string,
    out: DependencyImportSite[],
): void {
    const walkDynamic = (n: ts.Node) => {
        if (
            ts.isCallExpression(n)
            && n.expression.kind === ts.SyntaxKind.ImportKeyword
            && n.arguments[0]
            && ts.isStringLiteral(n.arguments[0])
            && matchesPackage(n.arguments[0].text, pkg)
        ) {
            out.push({
                file: rel,
                line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
                spec: n.arguments[0].text,
                kind: 'dynamic',
                symbols: ['<dynamic>'],
            })
        }
        ts.forEachChild(n, walkDynamic)
    }
    walkDynamic(sf)
}

export function traceDependencyUsage(
    sources: ReadonlyMap<string, string>,
    pkg: string,
): DependencyTraceResult {
    const sites: DependencyImportSite[] = []
    const symCounts = new Map<string, number>()
    const filesHit = new Set<string>()

    const recordSite = (site: DependencyImportSite) => {
        for (const sym of site.symbols) {
            symCounts.set(sym, (symCounts.get(sym) ?? 0) + 1)
        }
        filesHit.add(site.file)
        sites.push(site)
    }

    for (const [rel, text] of [...sources.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        // Fast string pre-filter before TS parsing
        if (!text.includes(pkg)) continue
        const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false)

        for (const s of sf.statements) {
            const site = extractStatementDepSite(s, rel, sf, pkg)
            if (site) recordSite(site)
        }

        const dynSites: DependencyImportSite[] = []
        collectDynamicDepSites(sf, rel, pkg, dynSites)
        for (const site of dynSites) recordSite(site)
    }

    const symbolCounts = [...symCounts.entries()]
        .map(([name, count]) => ({ name, count }))
        .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))

    return {
        pkg,
        fileCount: filesHit.size,
        siteCount: sites.length,
        symbolCounts,
        sites,
    }
}
