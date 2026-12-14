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

interface TokenizerState {
    text: string
    len: number
    i: number
    line: number
    fIdx: number
    templateBraceStack: number[]
    identMap: Map<string, number>
    nextIdentId: { value: number }
    toks: number[]
    tokFile: number[]
    tokLine: number[]
}

function pushToken(st: TokenizerState, tok: number, startLine: number): void {
    st.toks.push(tok)
    st.tokFile.push(st.fIdx)
    st.tokLine.push(startLine)
}

function advanceTokenizerTo(st: TokenizerState, target: number): void {
    while (st.i < target) {
        if (st.text.charCodeAt(st.i) === 10) st.line++
        st.i++
    }
}

function scanTemplateTail(st: TokenizerState): void {
    const startLine = st.line
    while (st.i < st.len) {
        const c = st.text.charCodeAt(st.i)
        if (c === 92) { // backslash
            if (st.i + 1 < st.len && st.text.charCodeAt(st.i + 1) === 10) st.line++
            st.i += 2
            continue
        }
        if (c === 96) { // closing `
            st.i++
            pushToken(st, TOK_STR, startLine)
            return
        }
        if (c === 36 && st.i + 1 < st.len && st.text.charCodeAt(st.i + 1) === 123) { // ${
            st.i += 2
            pushToken(st, TOK_STR, startLine)
            st.templateBraceStack.push(0)
            return
        }
        if (c === 10) st.line++
        st.i++
    }
    pushToken(st, TOK_STR, startLine)
}

function trySkipComment(st: TokenizerState): boolean {
    if (st.i + 1 >= st.len) return false
    const next = st.text.charCodeAt(st.i + 1)
    if (next === 47) { // //
        st.i += 2
        while (st.i < st.len && st.text.charCodeAt(st.i) !== 10) st.i++
        return true
    }
    if (next === 42) { // /* ... */
        st.i += 2
        while (st.i + 1 < st.len && !(st.text.charCodeAt(st.i) === 42 && st.text.charCodeAt(st.i + 1) === 47)) {
            if (st.text.charCodeAt(st.i) === 10) st.line++
            st.i++
        }
        st.i = Math.min(st.len, st.i + 2)
        return true
    }
    return false
}

function scanQuotedString(st: TokenizerState, quote: number): void {
    const startLine = st.line
    st.i++
    while (st.i < st.len) {
        const ch = st.text.charCodeAt(st.i)
        if (ch === 92) {
            if (st.i + 1 < st.len && st.text.charCodeAt(st.i + 1) === 10) st.line++
            st.i += 2
            continue
        }
        if (ch === quote) {
            st.i++
            break
        }
        if (ch === 10) {
            st.line++
            st.i++
            break
        }
        st.i++
    }
    pushToken(st, TOK_STR, startLine)
}

function handleTemplateBrace(st: TokenizerState, c: number): boolean {
    if (c === 123) { // {
        st.templateBraceStack[st.templateBraceStack.length - 1]++
        return false
    }
    if (c !== 125) return false // }
    const depth = st.templateBraceStack[st.templateBraceStack.length - 1]
    if (depth === 0) {
        st.templateBraceStack.pop()
        st.i++
        scanTemplateTail(st)
        return true
    }
    st.templateBraceStack[st.templateBraceStack.length - 1] = depth - 1
    return false
}

function scanNumberToken(st: TokenizerState): void {
    const startLine = st.line
    st.i++
    while (st.i < st.len) {
        const ch = st.text.charCodeAt(st.i)
        if (isIdentPart(ch) || (ch === 46 && st.i + 1 < st.len && isDigit(st.text.charCodeAt(st.i + 1)))) st.i++
        else break
    }
    pushToken(st, TOK_NUM, startLine)
}

function scanIdentToken(st: TokenizerState): void {
    const start = st.i
    const startLine = st.line
    st.i++
    while (st.i < st.len && isIdentPart(st.text.charCodeAt(st.i))) st.i++
    const word = st.text.slice(start, st.i)
    let id = st.identMap.get(word)
    if (id === undefined) {
        id = st.nextIdentId.value++
        st.identMap.set(word, id)
    }
    pushToken(st, id, startLine)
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
    const st: TokenizerState = {
        text,
        len: text.length,
        i: 0,
        line: 1,
        fIdx,
        templateBraceStack: [],
        identMap,
        nextIdentId,
        toks,
        tokFile,
        tokLine,
    }
    let skipIdx = 0

    while (st.i < st.len) {
        while (skipIdx < skipSpans.length && st.i >= skipSpans[skipIdx].end) skipIdx++
        if (skipIdx < skipSpans.length && st.i >= skipSpans[skipIdx].start && st.i < skipSpans[skipIdx].end) {
            advanceTokenizerTo(st, skipSpans[skipIdx].end)
            continue
        }

        const c = st.text.charCodeAt(st.i)
        if (c === 32 || c === 9 || c === 13) {
            st.i++
            continue
        }
        if (c === 10) {
            st.line++
            st.i++
            continue
        }
        if (c === 47 && trySkipComment(st)) continue
        if (c === 39 || c === 34) {
            scanQuotedString(st, c)
            continue
        }
        if (c === 96) {
            st.i++
            scanTemplateTail(st)
            continue
        }
        if (st.templateBraceStack.length > 0 && handleTemplateBrace(st, c)) continue
        if (isDigit(c)) {
            scanNumberToken(st)
            continue
        }
        if (isIdentStart(c)) {
            scanIdentToken(st)
            continue
        }

        pushToken(st, TOK_PUNCT_BASE + (c & 0x7f), st.line)
        st.i++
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

interface TokenStream {
    toks: number[]
    tokFile: number[]
    tokLine: number[]
}

interface RollingHashBuckets {
    head: Int32Array
    next: Int32Array
    winH1: Int32Array
    winH2: Int32Array
    bucketCount: Uint16Array
    candidateBuckets: number[]
}

interface RawMatch {
    a: number
    b: number
    len: number
    sliceKey: string
}

interface CandidateGroup {
    tokens: number
    lines: number
    instances: { fileIdx: number, file: string, startTok: number, endTok: number, startLine: number, endLine: number, logicalLines: number }[]
}

function tokenizeAllSources(
    sources: ReadonlyMap<string, string>,
    files: readonly string[],
    skipSpansByFile: ReadonlyMap<string, SkipSpan[]> | undefined,
): TokenStream {
    const toks: number[] = []
    const tokFile: number[] = []
    const tokLine: number[] = []
    const identMap = new Map<string, number>()
    const nextIdentId = { value: TOK_IDENT_BASE }

    for (let fIdx = 0; fIdx < files.length; fIdx++) {
        const rel = files[fIdx]
        const text = sources.get(rel)!
        let skipSpans = skipSpansByFile?.get(rel)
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

    return { toks, tokFile, tokLine }
}

function buildHashBuckets(toks: readonly number[], minTokens: number, pow1: number, pow2: number): RollingHashBuckets {
    const total = toks.length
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

    return { head, next, winH1, winH2, bucketCount, candidateBuckets }
}

function countLogicalLines(tokLine: readonly number[], start: number, len: number): number {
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

function sliceFingerprint(toks: readonly number[], start: number, len: number): string {
    let f1 = 0
    let f2 = 0
    for (let k = 0; k < len; k++) {
        const v = toks[start + k]
        f1 = (Math.imul(f1, 31) + v) | 0
        f2 = (Math.imul(f2, 131) + v) | 0
    }
    return `${len}:${f1 >>> 0}:${f2 >>> 0}`
}

function measureMatchLength(
    toks: readonly number[],
    tokFile: readonly number[],
    a: number,
    b: number,
): number {
    const total = toks.length
    const sameFile = tokFile[a] === tokFile[b]
    let len = 0
    while (
        a + len < total
        && b + len < total
        && toks[a + len] >= 0
        && toks[a + len] === toks[b + len]
        && (!sameFile || a + len < b)
    ) {
        len++
    }
    return len
}

function collectMatchesInBucket(
    posBuf: readonly number[],
    stream: TokenStream,
    buckets: RollingHashBuckets,
    minTokens: number,
    minLines: number,
    seenPairs: Set<string>,
    matches: RawMatch[],
): void {
    const { toks, tokFile, tokLine } = stream
    const { winH1, winH2 } = buckets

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

            const len = measureMatchLength(toks, tokFile, a, b)
            if (len < minTokens) continue

            if (countLogicalLines(tokLine, a, len) < minLines || countLogicalLines(tokLine, b, len) < minLines) continue

            seenPairs.add(pk)
            matches.push({ a, b, len, sliceKey: sliceFingerprint(toks, a, len) })
        }
    }
}

function collectRawMatches(
    stream: TokenStream,
    buckets: RollingHashBuckets,
    minTokens: number,
    minLines: number,
): RawMatch[] {
    const matches: RawMatch[] = []
    const seenPairs = new Set<string>()
    const posBuf: number[] = []

    for (let bi = 0; bi < buckets.candidateBuckets.length; bi++) {
        const slot = buckets.candidateBuckets[bi]
        if (buckets.bucketCount[slot] > MAX_BUCKET_FANOUT * 4) continue
        posBuf.length = 0
        for (let p = buckets.head[slot]; p !== -1; p = buckets.next[p]) posBuf.push(p)
        // `posBuf` is in descending order (head-inserted); reverse so a < b
        posBuf.reverse()
        collectMatchesInBucket(posBuf, stream, buckets, minTokens, minLines, seenPairs, matches)
    }

    return matches
}

function buildCandidateGroups(
    matches: readonly RawMatch[],
    files: readonly string[],
    tokFile: readonly number[],
    tokLine: readonly number[],
    minLines: number,
): CandidateGroup[] {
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
            const logicalLines = countLogicalLines(tokLine, s, len)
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
    return candidates
}

function isSubsumedByAccepted(
    acceptedIntervals: ReadonlyMap<number, { start: number, end: number }[]>,
    fIdx: number,
    start: number,
    end: number,
): boolean {
    const list = acceptedIntervals.get(fIdx)
    if (!list) return false
    const len = end - start
    for (const iv of list) {
        const ov = Math.min(end, iv.end) - Math.max(start, iv.start)
        if (ov > 0 && ov / len >= 0.7) return true
    }
    return false
}

function selectAcceptedCloneGroups(candidates: readonly CandidateGroup[]): DupeReport {
    // Filter out groups whose instances are mostly subsumed (>70% overlap) by larger accepted groups
    const acceptedIntervals = new Map<number, { start: number, end: number }[]>()
    const groups: CloneGroup[] = []
    const dupLineSetByFile = new Map<string, Set<number>>()

    for (const c of candidates) {
        const fresh = c.instances.filter(inst => !isSubsumedByAccepted(acceptedIntervals, inst.fileIdx, inst.startTok, inst.endTok))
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

export function detectLogicClones(
    sources: ReadonlyMap<string, string>,
    opts: { minTokens?: number, minLines?: number, skipSpansByFile?: ReadonlyMap<string, SkipSpan[]> } = {},
): DupeReport {
    const minTokens = opts.minTokens ?? MIN_CLONE_TOKENS
    const minLines = opts.minLines ?? MIN_CLONE_LINES
    const pow1 = minTokens === MIN_CLONE_TOKENS ? POW1 : powMod(BASE1, minTokens - 1, MOD1)
    const pow2 = minTokens === MIN_CLONE_TOKENS ? POW2 : powMod(BASE2, minTokens - 1, MOD2)

    const files = [...sources.keys()].sort()
    const stream = tokenizeAllSources(sources, files, opts.skipSpansByFile)
    if (stream.toks.length < minTokens * 2) return EMPTY_DUPE_REPORT

    const buckets = buildHashBuckets(stream.toks, minTokens, pow1, pow2)
    const matches = collectRawMatches(stream, buckets, minTokens, minLines)
    if (matches.length === 0) return EMPTY_DUPE_REPORT

    const candidates = buildCandidateGroups(matches, files, stream.tokFile, stream.tokLine, minLines)
    return selectAcceptedCloneGroups(candidates)
}
