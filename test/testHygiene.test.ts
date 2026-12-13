import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
    analyzeTestHygiene,
    analyzeTestHygieneSource,
    EMPTY_TEST_HYGIENE_REPORT,
    type TestHygieneConfig,
} from '../src/testHygiene'

describe('analyzeTestHygieneSource', () => {
    describe('test-rm-no-retry', () => {
        it('flags rmSync / fs.rmSync / rm / fs.rm / fsp.rm / fs.promises.rm with recursive: true and no maxRetries', () => {
            const src = [
                `import * as fs from 'node:fs'`,
                `import { rmSync } from 'node:fs'`,
                `import * as fsp from 'node:fs/promises'`,
                `import { rm } from 'node:fs/promises'`,
                `afterEach(async () => {`,
                `    rmSync(dir, { recursive: true, force: true })`,
                `    fs.rmSync(dir, { recursive: true })`,
                `    await rm(dir, { recursive: true, force: true })`,
                `    await fs.rm(dir, { recursive: true }, () => {})`,
                `    await fsp.rm(dir, { recursive: true, force: true })`,
                `    await fs.promises.rm(dir, { recursive: true, force: true })`,
                `})`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('test/cleanup.test.ts', src)
            expect(findings).toHaveLength(6)
            expect(findings.every(f => f.kind === 'test-rm-no-retry' && f.severity === 'error')).toBe(true)
            expect(findings.map(f => f.line)).toEqual([6, 7, 8, 9, 10, 11])
        })

        it('flags aliased fs imports and non-retrying cleanup helpers', () => {
            const src = [
                `import { rm as removeTree } from 'node:fs/promises'`,
                `async function cleanupDir(dir: string) {`,
                `    await removeTree(dir, { recursive: true, force: true })`,
                `}`,
                `for (const d of dirs) {`,
                `    rmSync(d, { recursive: true, force: true })`,
                `}`,
                `try {`,
                `    rmSync(singleDir, { recursive: true, force: true })`,
                `} catch {}`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('test/cleanup.test.ts', src)
            expect(findings.map(f => ({ kind: f.kind, line: f.line }))).toEqual([
                { kind: 'test-rm-no-retry', line: 3 },
                { kind: 'test-rm-no-retry', line: 6 },
                { kind: 'test-rm-no-retry', line: 9 },
            ])
        })

        it('exempts maxRetries, spread/variable opts, retry loops, retry helpers, non-recursive, non-fs rm, and archray-ok', () => {
            const src = [
                `import * as fs from 'node:fs'`,
                `import { rmSync } from 'node:fs'`,
                `import { rm } from 'node:fs/promises'`,
                `const RM_OPTS = { recursive: true, force: true, maxRetries: 5 }`,
                `rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })`,
                `rmSync(dir, { force: true })`,
                `rmSync(dir, { recursive: false, force: true })`,
                `rmSync(dir)`,
                `rmSync(dir, RM_OPTS)`,
                `rmSync(dir, { ...RM_OPTS, recursive: true })`,
                `git.rm(file, { recursive: true })`,
                `// archray-ok: linux-only test`,
                `rmSync(dir, { recursive: true, force: true })`,
                `fs.rmSync(dir, { recursive: true }) // archray-ok: intentional`,
                `for (let i = 0; i < 5; i++) {`,
                `    try {`,
                `        rmSync(dir, { recursive: true, force: true })`,
                `        break`,
                `    } catch {}`,
                `}`,
                `async function cleanupDir(d: string) {`,
                `    let attempts = 0`,
                `    while (attempts++ < 5) {`,
                `        const ok = await rm(d, { recursive: true, force: true }).then(() => true).catch(() => false)`,
                `        if (ok) return`,
                `    }`,
                `}`,
                `function rmRetry(d: string, left = 3) {`,
                `    try {`,
                `        rmSync(d, { recursive: true, force: true })`,
                `    } catch {`,
                `        if (left > 0) rmRetry(d, left - 1)`,
                `    }`,
                `}`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('test/safe-rm.test.ts', src)
            expect(findings).toEqual([])
        })

        it('does not flag rm imported from a non-fs module', () => {
            const src = [
                `import { rm } from './helpers/safeCleanup'`,
                `afterEach(() => rm(dir, { recursive: true, force: true }))`,
            ].join('\n')

            expect(analyzeTestHygieneSource('test/custom-rm.test.ts', src)).toEqual([])
        })
    })

    describe('test-git-no-identity', () => {
        it('flags direct child_process git commit invocations without configured identity', () => {
            const src = [
                `import { execFileSync, execSync, spawnSync, execFile } from 'node:child_process'`,
                `import * as cp from 'child_process'`,
                `import { promisify } from 'node:util'`,
                `const execFileAsync = promisify(execFile)`,
                `it('commits', async () => {`,
                `    execFileSync('git', ['commit', '-m', 'init'], { cwd: repo })`,
                `    spawnSync('git', ['-C', repo, 'commit', '-m', 'second'])`,
                `    execSync('git commit -m "third"', { cwd: repo })`,
                `    execSync(\`git -C \${repo} add . && git commit -m "fourth"\`)`,
                `    cp.execFileSync('git', ['commit', '--allow-empty', '-m', 'fifth'])`,
                `    await execFileAsync('git', ['commit', '-m', 'sixth'])`,
                `})`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('test/git-bad.test.ts', src)
            expect(findings).toHaveLength(6)
            expect(findings.every(f => f.kind === 'test-git-no-identity' && f.severity === 'error')).toBe(true)
            expect(findings.map(f => f.line)).toEqual([6, 7, 8, 9, 10, 11])
        })

        it('flags local git wrapper helpers calling commit without identity', () => {
            const src = [
                `import { execFileSync, execSync } from 'node:child_process'`,
                `const git = (cwd: string, ...args: string[]) => execFileSync('git', args, { cwd })`,
                `const gitArr = (cwd: string, args: string[]) => execFileSync('git', args, { cwd })`,
                `const gitShell = (cmd: string) => execSync(\`git \${cmd}\`)`,
                `it('runs helper', () => {`,
                `    git(repo, 'init')`,
                `    git(repo, 'add', '.')`,
                `    git(repo, 'commit', '-qm', 'init')`,
                `    gitArr(repo, ['commit', '-m', 'two'])`,
                `    gitShell('commit -m three')`,
                `})`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('test/git-helper-bad.test.ts', src)
            expect(findings.map(f => ({ kind: f.kind, line: f.line }))).toEqual([
                { kind: 'test-git-no-identity', line: 8 },
                { kind: 'test-git-no-identity', line: 9 },
                { kind: 'test-git-no-identity', line: 10 },
            ])
        })

        it('never triggers without child_process import or on parser/expect fixtures', () => {
            const noCp = [
                `import { commandFamily } from '../src/parser'`,
                `it('classifies git commit', () => {`,
                `    expect(commandFamily('git commit -m x')).toBe('git')`,
                `    git('commit', '-m', 'fixture')`,
                `})`,
            ].join('\n')
            expect(analyzeTestHygieneSource('test/parser.test.ts', noCp)).toEqual([])

            const withUnrelatedCp = [
                `import { execFileSync } from 'node:child_process'`,
                `import { commandFamily } from '../src/parser'`,
                `it('parses git commit and runs node', () => {`,
                `    expect(commandFamily('git commit -m x')).toBe('git')`,
                `    execFileSync('node', ['-e', 'console.log("git commit")'])`,
                `    execFileSync('git', ['log', '--grep', 'commit'])`,
                `    execFileSync('git', ['tag', 'commit'])`,
                `    execFileSync('git', ['status'])`,
                `})`,
            ].join('\n')
            expect(analyzeTestHygieneSource('test/mixed.test.ts', withUnrelatedCp)).toEqual([])
        })

        it('is safe when user.name + user.email, GIT_AUTHOR_NAME/GIT_COMMITTER_NAME, shared git helper, or archray-ok is present', () => {
            const withConfig = [
                `import { execFileSync } from 'node:child_process'`,
                `const git = (cwd: string, ...args: string[]) => execFileSync('git', args, { cwd })`,
                `beforeEach(() => {`,
                `    git(repo, 'init')`,
                `    git(repo, 'config', 'user.name', 'Test')`,
                `    git(repo, 'config', 'user.email', 'test@example.com')`,
                `})`,
                `it('commits', () => { git(repo, 'commit', '-m', 'init') })`,
            ].join('\n')
            expect(analyzeTestHygieneSource('test/git-config.test.ts', withConfig)).toEqual([])

            const withInlineDashC = [
                `import { execFileSync } from 'node:child_process'`,
                `const git = (cwd: string, ...args: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd })`,
                `it('commits', () => { git(repo, 'commit', '-m', 'init') })`,
            ].join('\n')
            expect(analyzeTestHygieneSource('test/git-inline.test.ts', withInlineDashC)).toEqual([])

            const withEnv = [
                `import { execFileSync } from 'node:child_process'`,
                `const env = { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' }`,
                `it('commits', () => { execFileSync('git', ['commit', '-m', 'init'], { cwd: repo, env }) })`,
            ].join('\n')
            expect(analyzeTestHygieneSource('test/git-env.test.ts', withEnv)).toEqual([])

            const withSharedHelper = [
                `import { execFileSync } from 'node:child_process'`,
                `import { initGitRepo } from './helpers/gitHelper'`,
                `it('commits', () => {`,
                `    const repo = initGitRepo()`,
                `    execFileSync('git', ['commit', '--allow-empty', '-m', 'x'], { cwd: repo })`,
                `})`,
            ].join('\n')
            expect(analyzeTestHygieneSource('test/git-shared.test.ts', withSharedHelper)).toEqual([])

            const withArchrayOk = [
                `import { execFileSync } from 'node:child_process'`,
                `it('commits', () => {`,
                `    execFileSync('git', ['commit', '-m', 'init']) // archray-ok: uses fixture GIT_CONFIG_GLOBAL`,
                `})`,
            ].join('\n')
            expect(analyzeTestHygieneSource('test/git-ok.test.ts', withArchrayOk)).toEqual([])
        })

        it('still flags when user.name/user.email only appear in comments or when importing production ./git module', () => {
            const src = [
                `import { execFileSync } from 'node:child_process'`,
                `import { gitCommit } from './git'`,
                `// TODO: set user.name and user.email`,
                `it('commits', () => {`,
                `    execFileSync('git', ['commit', '-m', 'init'])`,
                `    expect(gitCommit).toBeDefined()`,
                `})`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('electron/git.test.ts', src)
            expect(findings).toHaveLength(1)
            expect(findings[0]!.kind).toBe('test-git-no-identity')
            expect(findings[0]!.line).toBe(5)
        })
    })

    describe('test-utc-local-date', () => {
        it('flags bare ISO date-only strings in new Date() and new Date(Date.parse())', () => {
            const src = [
                `it('formats local date', () => {`,
                `    const a = new Date('2026-03-15')`,
                `    const b = new Date(Date.parse('2026-03-15'))`,
                `    const c = new Date(\`2026-03-16\`)`,
                `    expect(a.getDate()).toBe(15)`,
                `    expect(b.getDate()).toBe(15)`,
                `    expect(c.getDate()).toBe(16)`,
                `})`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('test/date.test.ts', src)
            expect(findings).toHaveLength(3)
            expect(findings.every(f => f.kind === 'test-utc-local-date' && f.severity === 'error')).toBe(true)
            expect(findings.map(f => f.line)).toEqual([2, 3, 4])
        })

        it('exempts standalone Date.parse() epoch ms, .getTime()/.valueOf(), explicit time/zone, local Date(y, m, d), UTC methods/options, and archray-ok', () => {
            const src = [
                `it('handles deterministic epoch timestamps', () => {`,
                `    const ts = Date.parse('2024-06-01')`,
                `    expect(ts).toBe(Date.parse('2024-06-01'))`,
                `    expect(new Date('2024-06-01').getTime()).toBe(ts)`,
                `    expect(new Date('2024-06-01').valueOf()).toBe(ts)`,
                `})`,
                `it('handles explicit timestamps and UTC', () => {`,
                `    const a = new Date('2026-03-15T00:00:00Z')`,
                `    const b = new Date('2026-03-15T09:30:00')`,
                `    const c = Date.parse('2026-03-15T00:00:00.000Z')`,
                `    const d = new Date(2026, 2, 15)`,
                `    expect([a, b, c, d]).toHaveLength(4)`,
                `})`,
                `it('uses getUTCDate', () => {`,
                `    const d = new Date('2026-03-15')`,
                `    expect(d.getUTCDate()).toBe(15)`,
                `})`,
                `it('uses toISOString on same statement', () => {`,
                `    expect(new Date('2026-03-15').toISOString()).toContain('2026-03-15')`,
                `})`,
                `it('uses explicit UTC timezone option', () => {`,
                `    const d = new Date('2026-03-15')`,
                `    expect(d.toLocaleDateString('en-US', { timeZone: 'UTC' })).toBe('3/15/2026')`,
                `})`,
                `it('uses archray-ok', () => {`,
                `    const d = new Date('2026-03-15') // archray-ok: testing UTC parsing`,
                `    expect(d.getTime()).toBeGreaterThan(0)`,
                `})`,
            ].join('\n')

            expect(analyzeTestHygieneSource('test/date-safe.test.ts', src)).toEqual([])
        })

        it('does not let UTC in a test title or another test exempt a bare date', () => {
            const src = [
                `it('uses toISOString here', () => {`,
                `    expect(new Date('2026-03-15').toISOString()).toBeTruthy()`,
                `})`,
                `it('handles local date vs UTC', () => {`,
                `    const d = new Date('2026-03-15')`,
                `    expect(d.getDate()).toBe(15)`,
                `})`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('test/date-scope.test.ts', src)
            expect(findings).toHaveLength(1)
            expect(findings[0]!.line).toBe(5)
        })
    })

    describe('test-fixed-sleep', () => {
        it('flags positive numeric literal setTimeout promises inside it/test bodies as advisory by default', () => {
            const src = [
                `it('waits blindly', async () => {`,
                `    await new Promise(r => setTimeout(r, 50))`,
                `})`,
                `test('block executor', async () => {`,
                `    await new Promise<void>((resolve) => {`,
                `        setTimeout(resolve, 1_000)`,
                `    })`,
                `})`,
                `it.concurrent('concise arrow', () => new Promise(r => setTimeout(r, 25)))`,
            ].join('\n')

            const findings = analyzeTestHygieneSource('test/sleep.test.ts', src)
            expect(findings).toHaveLength(3)
            expect(findings.every(f => f.kind === 'test-fixed-sleep' && f.severity === 'advisory')).toBe(true)
            expect(findings.map(f => f.line)).toEqual([2, 5, 9])
        })

        it('respects fixedSleepSeverity: error', () => {
            const src = `it('sleeps', async () => { await new Promise(r => setTimeout(r, 100)) })\n`
            const findings = analyzeTestHygieneSource('test/sleep.test.ts', src, {
                fixedSleepSeverity: 'error',
            })
            expect(findings).toHaveLength(1)
            expect(findings[0]!.severity).toBe('error')
        })

        it('exempts N=0, dynamic N, polling loops, wait helpers, top-level helpers, skipped tests, and archray-ok', () => {
            const src = [
                `const sleep = (ms: number) => new Promise(r => setTimeout(r, 50))`,
                `beforeEach(async () => {`,
                `    await new Promise(r => setTimeout(r, 10))`,
                `})`,
                `it.skip('skipped', async () => {`,
                `    await new Promise(r => setTimeout(r, 100))`,
                `})`,
                `it('safe patterns', async () => {`,
                `    await new Promise(r => setTimeout(r, 0))`,
                `    const ms = 50`,
                `    await new Promise(r => setTimeout(r, ms))`,
                `    while (!ready) {`,
                `        await new Promise(r => setTimeout(r, 20))`,
                `    }`,
                `    for (let i = 0; i < 10; i++) {`,
                `        await new Promise(r => setTimeout(r, 15))`,
                `    }`,
                `    async function waitForReady() {`,
                `        await new Promise(r => setTimeout(r, 25))`,
                `    }`,
                `    const pollStatus = async () => new Promise(r => setTimeout(r, 30))`,
                `    const untilDone = async () => new Promise(r => setTimeout(r, 30))`,
                `    const eventuallyOk = async () => new Promise(r => setTimeout(r, 30))`,
                `    const delayTick = async () => new Promise(r => setTimeout(r, 30))`,
                `    const waitUntilOpen = async () => new Promise(r => setTimeout(r, 30))`,
                `    // archray-ok: testing debounce window`,
                `    await new Promise(r => setTimeout(r, 100))`,
                `    await new Promise(r => setTimeout(r, 200)) // archray-ok: testing real timer`,
                `    await Promise.all([sleep(1), waitForReady(), pollStatus(), untilDone(), eventuallyOk(), delayTick(), waitUntilOpen()])`,
                `})`,
            ].join('\n')

            expect(analyzeTestHygieneSource('test/sleep-safe.test.ts', src)).toEqual([])
        })
    })

    describe('config toggles & ignore rules', () => {
        const allFourSrc = [
            `import { execFileSync } from 'node:child_process'`,
            `import { rmSync } from 'node:fs'`,
            `it('triggers all four', async () => {`,
            `    rmSync(dir, { recursive: true, force: true })`,
            `    execFileSync('git', ['commit', '-m', 'x'])`,
            `    const d = new Date('2026-01-01')`,
            `    await new Promise(r => setTimeout(r, 50))`,
            `    expect(d.getDate()).toBe(1)`,
            `})`,
        ].join('\n')

        it('respects enabled: false and individual check toggles', () => {
            expect(analyzeTestHygieneSource('test/all.test.ts', allFourSrc, { enabled: false })).toEqual([])

            const onlyRm = analyzeTestHygieneSource('test/all.test.ts', allFourSrc, {
                checkGitIdentity: false,
                checkUtcDate: false,
                checkFixedSleep: false,
            })
            expect(onlyRm.map(f => f.kind)).toEqual(['test-rm-no-retry'])

            const noRm = analyzeTestHygieneSource('test/all.test.ts', allFourSrc, {
                checkRmRetry: false,
            })
            expect(noRm.map(f => f.kind)).toEqual([
                'test-git-no-identity',
                'test-utc-local-date',
                'test-fixed-sleep',
            ])
        })

        it('respects ignorePrefixes and ignoreFiles', () => {
            expect(
                analyzeTestHygieneSource('test/legacy/all.test.ts', allFourSrc, {
                    ignorePrefixes: ['test/legacy/'],
                }),
            ).toEqual([])
            expect(
                analyzeTestHygieneSource('test/all.test.ts', allFourSrc, {
                    ignoreFiles: ['test/all.test.ts'],
                }),
            ).toEqual([])
        })
    })
})

describe('analyzeTestHygiene (repo integration)', () => {
    const tmpDirs: string[] = []

    afterEach(() => {
        while (tmpDirs.length > 0) {
            const dir = tmpDirs.pop()!
            fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 25 })
        }
    })

    function makeTempRepo(files: Record<string, string>): string {
        const root = fs.mkdtempSync(path.join(os.tmpdir(), 'archray-test-hygiene-'))
        tmpDirs.push(root)
        for (const [rel, content] of Object.entries(files)) {
            const full = path.join(root, rel)
            fs.mkdirSync(path.dirname(full), { recursive: true })
            fs.writeFileSync(full, content, 'utf8')
        }
        return root
    }

    it('aggregates counts, errorCount, advisoryCount, byKind, and skips ignored files', () => {
        const root = makeTempRepo({
            'test/a.test.ts': [
                `import { rmSync } from 'node:fs'`,
                `it('a', async () => {`,
                `    rmSync('/tmp/x', { recursive: true, force: true })`,
                `    await new Promise(r => setTimeout(r, 40))`,
                `})`,
            ].join('\n'),
            'test/b.test.ts': [
                `import { execFileSync } from 'node:child_process'`,
                `it('b', () => {`,
                `    execFileSync('git', ['commit', '-m', 'init'])`,
                `    const d = new Date('2026-05-01')`,
                `    expect(d.getDate()).toBe(1)`,
                `})`,
            ].join('\n'),
            'test/ignored/c.test.ts': [
                `import { rmSync } from 'node:fs'`,
                `rmSync('/tmp/y', { recursive: true })`,
            ].join('\n'),
        })

        const cfg: TestHygieneConfig = {
            ignorePrefixes: ['test/ignored/'],
        }
        const report = analyzeTestHygiene(
            root,
            ['test/a.test.ts', 'test/b.test.ts', 'test/ignored/c.test.ts'],
            cfg,
        )

        expect(report.filesScanned).toBe(2)
        expect(report.errorCount).toBe(3)
        expect(report.advisoryCount).toBe(1)
        expect(report.byKind).toEqual({
            'test-rm-no-retry': 1,
            'test-git-no-identity': 1,
            'test-utc-local-date': 1,
            'test-fixed-sleep': 1,
        })
        expect(report.findings.map(f => `${f.file}:${f.line}:${f.kind}:${f.severity}`)).toEqual([
            'test/a.test.ts:3:test-rm-no-retry:error',
            'test/a.test.ts:4:test-fixed-sleep:advisory',
            'test/b.test.ts:3:test-git-no-identity:error',
            'test/b.test.ts:4:test-utc-local-date:error',
        ])
    })

    it('auto-discovers test files via listTestFiles when testFiles is omitted', () => {
        const root = makeTempRepo({
            'test/auto.test.ts': `import { rmSync } from 'node:fs'\nrmSync(dir, { recursive: true })\n`,
            'src/helper.ts': `import { rmSync } from 'node:fs'\nrmSync(dir, { recursive: true })\n`,
        })

        const report = analyzeTestHygiene(root)
        expect(report.filesScanned).toBe(1)
        expect(report.errorCount).toBe(1)
        expect(report.byKind['test-rm-no-retry']).toBe(1)
    })

    it('returns empty report when disabled and exports EMPTY_TEST_HYGIENE_REPORT', () => {
        const report = analyzeTestHygiene('/nonexistent', ['test/x.test.ts'], { enabled: false })
        expect(report).toEqual(EMPTY_TEST_HYGIENE_REPORT)
    })
})
