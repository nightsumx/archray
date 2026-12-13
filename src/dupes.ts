// Token-level logic clone detector (`mild` mode: preserves identifiers/keywords/operators,
// normalizes literals, strips imports/re-exports and pure TS type/interface declarations).
//
// Performance design:
//   - Fast zero-AST single-pass lexer with proper template-literal nesting
//   - Zero-allocation TypedArray hash chains (head/next Int32Arrays) for O(N) window indexing
//   - Left-maximal extension avoids duplicate work inside long clone runs
//   - Reuses pre-parsed TS SourceFiles when provided to avoid double-parsing (~40-90ms for 840 files)
import ts from 'typescript'

export const MIN_CLONE_TOKENS = 60
export const MIN_CLONE_LINES = 12
const MAX_BUCKET_FANOUT = 16

export interface CloneInstance {
    file: string
    startLine: number
    endLine: number
}

export interface CloneGroup {
    id: string
    tokens: number
    lines: number
    crossFile: boolean
    instances: CloneInstance[]
}

export interface DupeReport {
    groups: CloneGroup[]
    duplicatedLines: number
    filesWithClones: number
}

export const EMPTY_DUPE_REPORT: DupeReport = {
    groups: [],
    duplicatedLines: 0,
    filesWithClones: 0,
}

export interface SkipSpan {
    start: number
    end: number
}

export function collectNonLogicSpans(sf: ts.SourceFile): SkipSpan[] {
    const spans: SkipSpan[] = []
    for (const stmt of sf.statements) {
        if (
            ts.isImportDeclaration(stmt)
            || ts.isImportEqualsDeclaration(stmt)
            || ts.isInterfaceDeclaration(stmt)
            || ts.isTypeAliasDeclaration(stmt)
            || (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier !== undefined)
        ) {
            spans.push({ start: stmt.getStart(sf), end: stmt.end })
            continue
        }
        if (ts.canHaveModifiers(stmt)) {
            const mods = ts.getModifiers(stmt)
            if (mods?.some(m => m.kind === ts.SyntaxKind.DeclareKeyword)) {
                spans.push({ start: stmt.getStart(sf), end: stmt.end })
            }
        }
    }
    return spans
}

const TOK_STR = 1
const TOK_NUM = 2
const TOK_PUNCT_BASE = 16
const TOK_IDENT_BASE = 256

function isIdentStart(c: number): boolean {
    return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36
}

function isIdentPart(c: number): boolean {
    return isIdentStart(c) || (c >= 48 && c <= 57)
}

function isDigit(c: number): boolean {
    return c >= 48 && c <= 57
}

function tokenizeFile(
    text: string,
    fIdx: number,
    skipSpans: readonly SkipSpan[],
    identMap: Map<string, number>,
    nextIdentId: { value: number },
    toks: number[],
    tokFile: number[],
    tokLine: number[],
): void {
    const len = text.length
    let i = 0
    let line = 1
    let skipIdx = 0
    // Track nested template literal brace depths so `${...}` returns to template scanning on matching `}`
    const templateBraceStack: number[] = []

    const advanceTo = (target: number) => {
        while (i < target) {
            if (text.charCodeAt(i) === 10) line++
            i++
        }
    }

    const scanTemplateTail = () => {
        const startLine = line
        while (i < len) {
            const c = text.charCodeAt(i)
            if (c === 92) { // backslash
                if (i + 1 < len && text.charCodeAt(i + 1) === 10) line++
                i += 2
                continue
            }
            if (c === 96) { // closing `
                i++
                toks.push(TOK_STR)
                tokFile.push(fIdx)
                tokLine.push(startLine)
                return
            }
            if (c === 36 && i + 1 < len && text.charCodeAt(i + 1) === 123) { // ${
                i += 2
                toks.push(TOK_STR)
                tokFile.push(fIdx)
                tokLine.push(startLine)
                templateBraceStack.push(0)
                return
            }
            if (c === 10) line++
            i++
        }
        toks.push(TOK_STR)
        tokFile.push(fIdx)
        tokLine.push(startLine)
    }

    while (i < len) {
        while (skipIdx < skipSpans.length && i >= skipSpans[skipIdx].end) skipIdx++
        if (skipIdx < skipSpans.length && i >= skipSpans[skipIdx].start && i < skipSpans[skipIdx].end) {
            advanceTo(skipSpans[skipIdx].end)
            continue
        }

        const c = text.charCodeAt(i)

        // Whitespace
        if (c === 32 || c === 9 || c === 13) {
            i++
            continue
        }
        if (c === 10) {
            line++
            i++
            continue
        }

        // Comments
        if (c === 47 && i + 1 < len) {
            const next = text.charCodeAt(i + 1)
            if (next === 47) { // //
                i += 2
                while (i < len && text.charCodeAt(i) !== 10) i++
                continue
            }
            if (next === 42) { // /* ... */
                i += 2
                while (i + 1 < len && !(text.charCodeAt(i) === 42 && text.charCodeAt(i + 1) === 47)) {
                    if (text.charCodeAt(i) === 10) line++
                    i++
                }
                i = Math.min(len, i + 2)
                continue
            }
        }

        // String literals (' or ")
        if (c === 39 || c === 34) {
            const quote = c
            const startLine = line
            i++
            while (i < len) {
                const ch = text.charCodeAt(i)
                if (ch === 92) {
                    if (i + 1 < len && text.charCodeAt(i + 1) === 10) line++
                    i += 2
                    continue
                }
                if (ch === quote) {
                    i++
                    break
                }
                if (ch === 10) {
                    line++
                    i++
                    break
                }
                i++
            }
            toks.push(TOK_STR)
            tokFile.push(fIdx)
            tokLine.push(startLine)
            continue
        }

        // Template literal (`...`)
        if (c === 96) {
            i++
            scanTemplateTail()
            continue
        }

        // Braces inside template literal `${ ... }`
        if (templateBraceStack.length > 0) {
            if (c === 123) { // {
                templateBraceStack[templateBraceStack.length - 1]++
            }
            else if (c === 125) { // }
                const depth = templateBraceStack[templateBraceStack.length - 1]
                if (depth === 0) {
                    templateBraceStack.pop()
                    i++
                    scanTemplateTail()
                    continue
                }
                templateBraceStack[templateBraceStack.length - 1] = depth - 1
            }
        }

        // Numbers
        if (isDigit(c)) {
            const startLine = line
            i++
            while (i < len) {
                const ch = text.charCodeAt(i)
                if (isIdentPart(ch) || (ch === 46 && i + 1 < len && isDigit(text.charCodeAt(i + 1)))) i++
                else break
            }
            toks.push(TOK_NUM)
            tokFile.push(fIdx)
            tokLine.push(startLine)
            continue
        }

        // Identifiers & keywords
        if (isIdentStart(c)) {
            const start = i
            const startLine = line
            i++
            while (i < len && isIdentPart(text.charCodeAt(i))) i++
            const word = text.slice(start, i)
            let id = identMap.get(word)
            if (id === undefined) {
                id = nextIdentId.value++
                identMap.set(word, id)
            }
            toks.push(id)
            tokFile.push(fIdx)
            tokLine.push(startLine)
            continue
        }

        // Single-char punctuation/operators
        toks.push(TOK_PUNCT_BASE + (c & 0x7f))
        tokFile.push(fIdx)
        tokLine.push(line)
        i++
    }
}

const MOD1 = 1000000007
const BASE1 = 131
const MOD2 = 2097143
const BASE2 = 257

function powMod(base: number, exp: number, mod: number): number {
    let res = 1n
    let b = BigInt(base % mod)
    const m = BigInt(mod)
    let e = exp
    while (e > 0) {
        if (e & 1) res = (res * b) % m
        b = (b * b) % m
        e >>>= 1
    }
    return Number(res)
}

const POW1 = powMod(BASE1, MIN_CLONE_TOKENS - 1, MOD1)
const POW2 = powMod(BASE2, MIN_CLONE_TOKENS - 1, MOD2)

export function detectLogicClones(
    sources: ReadonlyMap<string, string>,
    opts: { minTokens?: number, minLines?: number, skipSpansByFile?: ReadonlyMap<string, SkipSpan[]> } = {},
): DupeReport {
    const minTokens = opts.minTokens ?? MIN_CLONE_TOKENS
    const minLines = opts.minLines ?? MIN_CLONE_LINES
    const pow1 = minTokens === MIN_CLONE_TOKENS ? POW1 : powMod(BASE1, minTokens - 1, MOD1)
    const pow2 = minTokens === MIN_CLONE_TOKENS ? POW2 : powMod(BASE2, minTokens - 1, MOD2)

    const files = [...sources.keys()].sort()
    const toks: number[] = []
    const tokFile: number[] = []
    const tokLine: number[] = []

    const identMap = new Map<string, number>()
    const nextIdentId = { value: TOK_IDENT_BASE }

    for (let fIdx = 0; fIdx < files.length; fIdx++) {
        const rel = files[fIdx]
        const text = sources.get(rel)!
        let skipSpans = opts.skipSpansByFile?.get(rel)
        if (!skipSpans) {
            const sf = ts.createSourceFile(
                rel,
                text,
                ts.ScriptTarget.Latest,
                false,
                rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
            )
            skipSpans = collectNonLogicSpans(sf)
        }
        tokenizeFile(text, fIdx, skipSpans, identMap, nextIdentId, toks, tokFile, tokLine)
        // Unique negative sentinel separating files
        toks.push(-(fIdx + 1))
        tokFile.push(-1)
        tokLine.push(0)
    }

    const total = toks.length
    if (total < minTokens * 2) return EMPTY_DUPE_REPORT

    // Zero-allocation hash chains: power-of-two table sized to ~2x token count (capped at 2^21)
    let tableBits = 14
    while ((1 << tableBits) < total * 2 && tableBits < 21) tableBits++
    const tableSize = 1 << tableBits
    const tableMask = tableSize - 1
    const head = new Int32Array(tableSize).fill(-1)
    const next = new Int32Array(total).fill(-1)
    const winH1 = new Int32Array(total)
    const winH2 = new Int32Array(total)
    const bucketCount = new Uint16Array(tableSize)

    // Pass 1: compute rolling window hashes and link into hash chains
    let h1 = 0
    let h2 = 0
    let runLen = 0
    const candidateBuckets: number[] = []

    for (let i = 0; i < total; i++) {
        const t = toks[i]
        if (t < 0) {
            h1 = 0
            h2 = 0
            runLen = 0
            continue
        }
        if (runLen < minTokens) {
            h1 = (h1 * BASE1 + t) % MOD1
            h2 = (h2 * BASE2 + t) % MOD2
            runLen++
            if (runLen < minTokens) continue
        }
        else {
            const outTok = toks[i - minTokens]
            let rem1 = (h1 - ((outTok % MOD1) * pow1) % MOD1) % MOD1
            if (rem1 < 0) rem1 += MOD1
            h1 = (rem1 * BASE1 + t) % MOD1

            let rem2 = (h2 - ((outTok % MOD2) * pow2) % MOD2) % MOD2
            if (rem2 < 0) rem2 += MOD2
            h2 = (rem2 * BASE2 + t) % MOD2
        }

        const start = i - minTokens + 1
        winH1[start] = h1
        winH2[start] = h2
        const slot = (h1 ^ (h2 * 2654435761)) & tableMask
        const prevCount = bucketCount[slot]
        if (prevCount < 65535) bucketCount[slot] = prevCount + 1
        if (prevCount === 1) candidateBuckets.push(slot)
        next[start] = head[slot]
        head[slot] = start
    }

    // Pass 2: extend left-maximal matches across colliding positions
    interface RawMatch {
        a: number
        b: number
        len: number
        sliceKey: string
    }
    const matches: RawMatch[] = []
    const seenPairs = new Set<string>()

    const countLogicalLines = (start: number, len: number): number => {
        let count = 0
        let last = -1
        for (let k = 0; k < len; k++) {
            const ln = tokLine[start + k]
            if (ln !== last) {
                count++
                last = ln
            }
        }
        return count
    }

    const sliceFingerprint = (start: number, len: number): string => {
        let f1 = 0
        let f2 = 0
        for (let k = 0; k < len; k++) {
            const v = toks[start + k]
            f1 = (Math.imul(f1, 31) + v) | 0
            f2 = (Math.imul(f2, 131) + v) | 0
        }
        return `${len}:${f1 >>> 0}:${f2 >>> 0}`
    }

    const posBuf: number[] = []
    for (let bi = 0; bi < candidateBuckets.length; bi++) {
        const slot = candidateBuckets[bi]
        if (bucketCount[slot] > MAX_BUCKET_FANOUT * 4) continue
        posBuf.length = 0
        for (let p = head[slot]; p !== -1; p = next[p]) posBuf.push(p)
        // `posBuf` is in descending order (head-inserted); reverse so a < b
        posBuf.reverse()

        for (let i = 0; i < posBuf.length; i++) {
            const a = posBuf[i]
            const ah1 = winH1[a]
            const ah2 = winH2[a]
            let matchedInGroup = 0
            for (let j = i + 1; j < posBuf.length; j++) {
                const b = posBuf[j]
                if (winH1[b] !== ah1 || winH2[b] !== ah2) continue
                if (++matchedInGroup > MAX_BUCKET_FANOUT) break
                if (tokFile[a] === tokFile[b] && b - a < minTokens) continue
                // Only process left-maximal pairs
                if (a > 0 && b > 0 && toks[a - 1] >= 0 && toks[a - 1] === toks[b - 1]) continue

                const pk = `${a}:${b}`
                if (seenPairs.has(pk)) continue

                let len = 0
                const sameFile = tokFile[a] === tokFile[b]
                while (
                    a + len < total
                    && b + len < total
                    && toks[a + len] >= 0
                    && toks[a + len] === toks[b + len]
                    && (!sameFile || a + len < b)
                ) {
                    len++
                }
                if (len < minTokens) continue

                const linesA = countLogicalLines(a, len)
                const linesB = countLogicalLines(b, len)
                if (linesA < minLines || linesB < minLines) continue

                seenPairs.add(pk)
                matches.push({ a, b, len, sliceKey: sliceFingerprint(a, len) })
            }
        }
    }

    if (matches.length === 0) return EMPTY_DUPE_REPORT

    // Group matches by exact token slice fingerprint
    const bySlice = new Map<string, { len: number, starts: Set<number> }>()
    for (const m of matches) {
        let g = bySlice.get(m.sliceKey)
        if (!g) {
            g = { len: m.len, starts: new Set() }
            bySlice.set(m.sliceKey, g)
        }
        g.starts.add(m.a)
        g.starts.add(m.b)
    }

    interface CandidateGroup {
        tokens: number
        lines: number
        instances: { fileIdx: number, file: string, startTok: number, endTok: number, startLine: number, endLine: number, logicalLines: number }[]
    }
    const candidates: CandidateGroup[] = []
    for (const { len, starts } of bySlice.values()) {
        const sortedStarts = [...starts].sort((x, y) => x - y)
        const insts: CandidateGroup['instances'] = []
        for (const s of sortedStarts) {
            const fIdx = tokFile[s]
            const prev = insts[insts.length - 1]
            if (prev && prev.fileIdx === fIdx && s < prev.endTok) continue
            const startLine = tokLine[s]
            const endLine = tokLine[s + len - 1]
            const logicalLines = countLogicalLines(s, len)
            if (logicalLines < minLines) continue
            insts.push({
                fileIdx: fIdx,
                file: files[fIdx],
                startTok: s,
                endTok: s + len,
                startLine,
                endLine,
                logicalLines,
            })
        }
        if (insts.length >= 2) {
            const minLogicalLines = Math.min(...insts.map(x => x.logicalLines))
            candidates.push({ tokens: len, lines: minLogicalLines, instances: insts })
        }
    }

    candidates.sort((a, b) => (b.lines * b.instances.length) - (a.lines * a.instances.length) || b.tokens - a.tokens)

    // Filter out groups whose instances are mostly subsumed (>70% overlap) by larger accepted groups
    const acceptedIntervals = new Map<number, { start: number, end: number }[]>()
    const isSubsumed = (fIdx: number, start: number, end: number): boolean => {
        const list = acceptedIntervals.get(fIdx)
        if (!list) return false
        const len = end - start
        for (const iv of list) {
            const ov = Math.min(end, iv.end) - Math.max(start, iv.start)
            if (ov > 0 && ov / len >= 0.7) return true
        }
        return false
    }

    const groups: CloneGroup[] = []
    const dupLineSetByFile = new Map<string, Set<number>>()

    for (const c of candidates) {
        const fresh = c.instances.filter(inst => !isSubsumed(inst.fileIdx, inst.startTok, inst.endTok))
        if (fresh.length < 2) continue

        for (const inst of fresh) {
            let list = acceptedIntervals.get(inst.fileIdx)
            if (!list) {
                list = []
                acceptedIntervals.set(inst.fileIdx, list)
            }
            list.push({ start: inst.startTok, end: inst.endTok })

            let lineSet = dupLineSetByFile.get(inst.file)
            if (!lineSet) {
                lineSet = new Set()
                dupLineSetByFile.set(inst.file, lineSet)
            }
            for (let ln = inst.startLine; ln <= inst.endLine; ln++) lineSet.add(ln)
        }

        const uniqueFiles = new Set(fresh.map(i => i.file))
        groups.push({
            id: `dup-${groups.length + 1}`,
            tokens: c.tokens,
            lines: c.lines,
            crossFile: uniqueFiles.size > 1,
            instances: fresh.map(i => ({
                file: i.file,
                startLine: i.startLine,
                endLine: i.endLine,
            })),
        })
    }

    let duplicatedLines = 0
    for (const s of dupLineSetByFile.values()) duplicatedLines += s.size

    return {
        groups,
        duplicatedLines,
        filesWithClones: dupLineSetByFile.size,
    }
}
