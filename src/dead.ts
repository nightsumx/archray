// Dead-code analyzer backed by Knip v6 (oxc-parser + oxc-resolver, native TS 7 compatible).
// Invoked directly inside `scripts/arch.ts` so architecture, cohesion, and dead code share
// one command, one full-graph death-loop gate, and one optional ratchet baseline.
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'

export interface DeadItem {
    file: string
    name: string
    line?: number
}

export interface DuplicateExportItem {
    file: string
    names: string[]
    line?: number
}

export interface DeadCodeReport {
    unusedFiles: string[]
    unusedDeps: DeadItem[]
    unusedExports: DeadItem[]
    unusedTypes: DeadItem[]
    duplicateExports: DuplicateExportItem[]
    perFile: Record<string, number>
}

export const EMPTY_DEAD_REPORT: DeadCodeReport = {
    unusedFiles: [],
    unusedDeps: [],
    unusedExports: [],
    unusedTypes: [],
    duplicateExports: [],
    perFile: {},
}

interface KnipEntry {
    name: string
    line?: number
}

interface KnipIssue {
    file: string
    files?: KnipEntry[]
    dependencies?: KnipEntry[]
    devDependencies?: KnipEntry[]
    exports?: KnipEntry[]
    types?: KnipEntry[]
    duplicates?: KnipEntry[][]
}

interface KnipJson {
    issues?: KnipIssue[]
}

export function parseKnipJson(raw: string): DeadCodeReport {
    const data = JSON.parse(raw) as KnipJson
    const unusedFiles: string[] = []
    const unusedDeps: DeadItem[] = []
    const unusedExports: DeadItem[] = []
    const unusedTypes: DeadItem[] = []
    const duplicateExports: DuplicateExportItem[] = []
    const perFile: Record<string, number> = {}

    const bump = (file: string, n = 1) => {
        perFile[file] = (perFile[file] ?? 0) + n
    }

    for (const iss of data.issues ?? []) {
        const file = iss.file
        for (const f of iss.files ?? []) {
            unusedFiles.push(f.name)
            bump(f.name)
        }
        for (const d of [...(iss.dependencies ?? []), ...(iss.devDependencies ?? [])]) {
            unusedDeps.push({ file, name: d.name, line: d.line })
            bump(file)
        }
        for (const e of iss.exports ?? []) {
            unusedExports.push({ file, name: e.name, line: e.line })
            bump(file)
        }
        for (const t of iss.types ?? []) {
            unusedTypes.push({ file, name: t.name, line: t.line })
            bump(file)
        }
        for (const group of iss.duplicates ?? []) {
            if (group.length > 0) {
                duplicateExports.push({
                    file,
                    names: group.map(g => g.name).sort(),
                    line: group[0].line,
                })
                bump(file)
            }
        }
    }

    unusedFiles.sort()
    unusedDeps.sort((a, b) => a.file.localeCompare(b.file) || a.name.localeCompare(b.name))
    unusedExports.sort((a, b) => a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0) || a.name.localeCompare(b.name))
    unusedTypes.sort((a, b) => a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0) || a.name.localeCompare(b.name))
    duplicateExports.sort((a, b) => a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0))

    const sortedPerFile = Object.fromEntries(Object.keys(perFile).sort().map(k => [k, perFile[k]]))
    return { unusedFiles, unusedDeps, unusedExports, unusedTypes, duplicateExports, perFile: sortedPerFile }
}

export function runKnip(root: string): DeadCodeReport {
    const bin = path.join(root, 'node_modules', '.bin', process.platform === 'win32' ? 'knip.cmd' : 'knip')
    if (!fs.existsSync(bin) || !fs.existsSync(path.join(root, 'knip.json'))) {
        return EMPTY_DEAD_REPORT
    }
    const res = spawnSync(bin, ['--no-progress', '--cache', '--reporter', 'json'], {
        cwd: root,
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
    })
    const stdout = (res.stdout ?? '').trim()
    if (!stdout.startsWith('{')) {
        throw new Error(`knip failed (exit ${res.status}): ${(res.stderr || stdout).slice(0, 400)}`)
    }
    return parseKnipJson(stdout)
}
