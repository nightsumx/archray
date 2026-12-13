// Atomic synchronous file writes using a per-call unique temporary sibling file and rename().
import { randomUUID } from 'node:crypto'
import * as fs from 'node:fs'

export function writeFileAtomicSync(filePath: string, content: string): void {
    const tmpPath = `${filePath}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`
    try {
        fs.writeFileSync(tmpPath, content)
        fs.renameSync(tmpPath, filePath)
    }
    catch (err) {
        try {
            fs.unlinkSync(tmpPath)
        }
        catch {
            // Best-effort cleanup of temp file
        }
        throw err
    }
}
