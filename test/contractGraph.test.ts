import { describe, expect, it } from 'vitest'
import { analyzeContracts, type ContractTableSpec } from '../src/contractGraph'

function runWithFiles(
    fileMap: Record<string, string>,
    config?: Parameters<typeof analyzeContracts>[0]['config'],
) {
    const files = Object.keys(fileMap)
    const fileContents = new Map<string, string>(Object.entries(fileMap))
    return analyzeContracts({ files, fileContents, config })
}

const DEFAULT_TABLE: ContractTableSpec = {
    name: 'electron-bridge',
    contractFile: 'shared/ipc/channels.ts',
    tableExport: 'BRIDGE',
    clientPrefixes: ['src/', 'remote/web/'],
    serverPrefixes: ['electron/'],
    ignoreFiles: ['electron/preload.ts', 'shared/ipc/bridgeApi.ts'],
}

describe('contractGraph', () => {
    it('reports zero dead endpoints when call, send, push, and answer/ask endpoints are paired', () => {
        const report = runWithFiles(
            {
                'shared/ipc/channels.ts': `
export const IPC = {
    getUser: 'users:get',
    savePrefs: 'prefs:save',
    onStatus: 'status:changed',
    onConfirm: 'dialog:confirm',
    onExport: 'workspace:export',
    ping: 'sys:ping',
    listItems: 'items:list',
} as const

export const BRIDGE = {
    getUser: ['call', IPC.getUser],
    savePrefs: ['send', IPC.savePrefs],
    onStatus: ['push', IPC.onStatus],
    onConfirm: ['answer', IPC.onConfirm],
    onExport: ['ask', IPC.onExport],
    ping: ['call', 'sys:ping'],
    listItems: ['call', IPC.listItems],
} as const
`,
                'electron/preload.ts': `
import { BRIDGE } from '../shared/ipc/channels'
import { ipcRenderer } from 'electron'
export const api = Object.fromEntries(
    Object.entries(BRIDGE).map(([name, [kind, ch]]) => [name, (...args: unknown[]) => ipcRenderer.invoke(ch, ...args)]),
)
`,
                'src/app.ts': `
export async function boot(api: any) {
    const user = await window.bridge.getUser('u1')
    api()['savePrefs']({ dark: true })
    const { onStatus, onConfirm: handleConfirm } = api()
    onStatus(() => {})
    handleConfirm(async () => true)
    window.bridge.onExport(async () => ({ ok: true }))
    await api().ping()
    await api().listItems()
    return user
}
`,
                'electron/main.ts': `
import { IPC as CH } from '../shared/ipc/channels'
import { handle, on } from './ipc/common'

handle('getUser', async () => ({ id: 'u1' }))
on('savePrefs', () => {})

export function emitUpdates(win: any) {
    win.webContents.send(CH.onStatus, 'ready')
    const { onConfirm } = CH
    win.webContents.send(onConfirm, 'req-1')
    win.webContents.send(CH.onExport, 'req-2')
}

export function registerExtra(ipcMain: any, registerBridge: any) {
    ipcMain.handle('sys:ping', () => 'pong')
    registerBridge({
        listItems: async () => [],
    })
}
`,
                'electron/ipc/common.ts': `
import { BRIDGE } from '../../shared/ipc/channels'
export function handle(name: string, fn: any) { return [BRIDGE[name as keyof typeof BRIDGE], fn] }
export function on(name: string, fn: any) { return [BRIDGE[name as keyof typeof BRIDGE], fn] }
`,
            },
            { tables: [DEFAULT_TABLE] },
        )

        expect(report.totalEndpoints).toBe(7)
        expect(report.deadEndpoints).toEqual([])
        expect(report.byContract).toEqual([{ name: 'electron-bridge', total: 7, dead: 0 }])
    })

    it('flags dead-client-endpoint even when a client shim, type interface, or comment defines the method', () => {
        const report = runWithFiles(
            {
                'shared/ipc/channels.ts': `
export const IPC = {
    activeCall: 'app:active',
    machineChanged: 'machines:changed',
} as const

export const BRIDGE = {
    activeCall: ['call', IPC.activeCall],
    onMachineChanged: ['push', IPC.machineChanged],
} as const
`,
                'src/types.ts': `
export interface ClientBridge {
    activeCall(): Promise<void>
    onMachineChanged(cb: () => void): () => void
}
`,
                'remote/web/shim.ts': `
// Fake web shim implementing the bridge interface — NOT a caller!
export const webShim = {
    activeCall: async () => {},
    onMachineChanged() {
        // 'onMachineChanged' in comment & string literal must not count
        const label = 'onMachineChanged'
        return () => label
    },
}

export function patchGlobal(w: any) {
    // Assigning a shim property is a definition, not a read/call
    w.pi.onMachineChanged = () => () => {}
}
`,
                'src/view.ts': `
export function run(api: any) {
    return api.activeCall()
}
`,
                'electron/machines.ts': `
import { IPC } from '../shared/ipc/channels'
import { handle } from './common'

handle('activeCall', async () => {})
export function notify(win: any) {
    win.webContents.send(IPC.machineChanged, { id: 'm1' })
}
`,
            },
            { tables: [DEFAULT_TABLE], scanRawElectronIpc: false },
        )

        expect(report.totalEndpoints).toBe(2)
        expect(report.byContract).toEqual([{ name: 'electron-bridge', total: 2, dead: 1 }])
        expect(report.deadEndpoints).toHaveLength(1)

        const dead = report.deadEndpoints[0]
        expect(dead.kind).toBe('dead-client-endpoint')
        expect(dead.contractName).toBe('electron-bridge')
        expect(dead.endpoint).toBe('onMachineChanged')
        expect(dead.endpointKind).toBe('push')
        expect(dead.channelRef).toBe('IPC.machineChanged')
        expect(dead.contractFile).toBe('shared/ipc/channels.ts')
        expect(dead.line).toBe(9)
        expect(dead.clientRefs).toEqual([])
        expect(dead.serverRefs).toEqual(['electron/machines.ts'])
        expect(dead.detail).toContain('onMachineChanged')
        expect(dead.fix).toContain('electron/machines.ts')
    })

    it('flags dead-server-endpoint when client calls an endpoint never handled or emitted on server', () => {
        const report = runWithFiles(
            {
                'shared/ipc/channels.ts': `
export const IPC = {
    foo: 'ns:foo',
    bar: 'ns:bar',
} as const

export const BRIDGE = {
    foo: ['call', IPC.foo],
    bar: ['call', IPC.bar],
} as const
`,
                'src/panel.ts': `
export async function load(api: () => any) {
    await api().foo()
    await api().bar()
}
`,
                'electron/handlers.ts': `
import { IPC } from '../shared/ipc/channels'
export function setup(ipcMain: any) {
    ipcMain.handle(IPC.bar, () => 'ok')
    // Logging 'foo' or returning a plain data object must NOT count as handling foo
    console.log('foo', { status: 'debug' })
    return { foo: 123 }
}
`,
                'electron/handlers.test.ts': `
import { IPC } from '../shared/ipc/channels'
// Test files must not mask missing production handlers
export const tested = IPC.foo
`,
            },
            { tables: [DEFAULT_TABLE], scanRawElectronIpc: false },
        )

        expect(report.totalEndpoints).toBe(2)
        expect(report.deadEndpoints).toHaveLength(1)

        const dead = report.deadEndpoints[0]
        expect(dead.kind).toBe('dead-server-endpoint')
        expect(dead.endpoint).toBe('foo')
        expect(dead.endpointKind).toBe('call')
        expect(dead.channelRef).toBe('IPC.foo')
        expect(dead.clientRefs).toEqual(['src/panel.ts'])
        expect(dead.serverRefs).toEqual([])
    })

    it('flags orphan-contract-endpoint when used on neither side (ignoring test files)', () => {
        const report = runWithFiles(
            {
                'shared/ipc/channels.ts': `
export const IPC = {
    ghost: 'ns:ghost',
} as const

export const BRIDGE = {
    ghost: ['send', IPC.ghost],
} satisfies Record<string, readonly [string, string]>
`,
                'src/app.test.ts': `
export function testGhost(api: any) {
    api.ghost()
}
`,
                'electron/main.spec.ts': `
import { IPC } from '../shared/ipc/channels'
export const ch = IPC.ghost
`,
            },
            { tables: [DEFAULT_TABLE], scanRawElectronIpc: false },
        )

        expect(report.totalEndpoints).toBe(1)
        expect(report.deadEndpoints).toHaveLength(1)

        const dead = report.deadEndpoints[0]
        expect(dead.kind).toBe('orphan-contract-endpoint')
        expect(dead.endpoint).toBe('ghost')
        expect(dead.endpointKind).toBe('send')
        expect(dead.clientRefs).toEqual([])
        expect(dead.serverRefs).toEqual([])
    })

    it('respects allowUnused and ignoreFiles', () => {
        const spec: ContractTableSpec = {
            ...DEFAULT_TABLE,
            ignoreFiles: ['electron/preload.ts', 'src/debugOnly.ts', 'electron/legacy/'],
            allowUnused: ['externalHook'],
        }

        const report = runWithFiles(
            {
                'shared/ipc/channels.ts': `
export const IPC = {
    externalHook: 'ext:hook',
    ignoredClient: 'dbg:client',
    ignoredServer: 'dbg:server',
} as const

export const BRIDGE = {
    externalHook: ['call', IPC.externalHook],
    ignoredClient: ['call', IPC.ignoredClient],
    ignoredServer: ['call', IPC.ignoredServer],
} as const
`,
                'src/debugOnly.ts': `
export function run(api: any) {
    api.ignoredClient()
}
`,
                'src/real.ts': `
export function run(api: any) {
    api.ignoredServer()
}
`,
                'electron/real.ts': `
import { IPC } from '../shared/ipc/channels'
export function setup(ipcMain: any) {
    ipcMain.handle(IPC.ignoredClient, () => {})
}
`,
                'electron/legacy/old.ts': `
import { IPC } from '../../shared/ipc/channels'
export function setup(ipcMain: any) {
    ipcMain.handle(IPC.ignoredServer, () => {})
}
`,
            },
            { tables: [spec], scanRawElectronIpc: false },
        )

        // externalHook is allowed unused, so only ignoredClient (dead-client) & ignoredServer (dead-server) fail.
        expect(report.totalEndpoints).toBe(3)
        expect(report.byContract).toEqual([{ name: 'electron-bridge', total: 3, dead: 2 }])
        expect(report.deadEndpoints.map(d => [d.endpoint, d.kind])).toEqual([
            ['ignoredClient', 'dead-client-endpoint'],
            ['ignoredServer', 'dead-server-endpoint'],
        ])
    })

    it('detects unpaired raw Electron IPC literal channels with zero config', () => {
        const report = runWithFiles({
            'electron/main.ts': `
import { ipcMain } from 'electron'
ipcMain.handle('paired:call', async () => 42)
ipcMain.handle('zombie:handler', async () => 'never called')
export function setup(win: any, wc: any) {
    win.webContents.send('paired:push', 1)
    win.webContents.send('zombie:push', 2)
    wc.postMessage('lsp:port', null, [])
}
`,
            'src/renderer.ts': `
import { ipcRenderer } from 'electron'
export async function run() {
    await ipcRenderer.invoke('paired:call')
    await ipcRenderer.invoke('missing:handler')
    ipcRenderer.on('paired:push', () => {})
    ipcRenderer.on('lsp:port', () => {})
    // Dynamic channel should produce zero noise
    const dyn = getChannel()
    await ipcRenderer.invoke(dyn)
}
declare function getChannel(): string
`,
        })

        expect(report.byContract).toEqual([{ name: 'electron-raw-ipc', total: 6, dead: 3 }])
        expect(report.totalEndpoints).toBe(6)
        expect(report.deadEndpoints.map(d => ({
            endpoint: d.endpoint,
            kind: d.kind,
            endpointKind: d.endpointKind,
            contractName: d.contractName,
        }))).toEqual([
            {
                endpoint: 'zombie:handler',
                kind: 'dead-client-endpoint',
                endpointKind: 'call',
                contractName: 'electron-raw-ipc',
            },
            {
                endpoint: 'zombie:push',
                kind: 'dead-client-endpoint',
                endpointKind: 'push',
                contractName: 'electron-raw-ipc',
            },
            {
                endpoint: 'missing:handler',
                kind: 'dead-server-endpoint',
                endpointKind: 'call',
                contractName: 'electron-raw-ipc',
            },
        ])
    })

    it('emits zero raw IPC noise when dynamic dispatch is used and respects scanRawElectronIpc=false', () => {
        const dynamicOnly = runWithFiles({
            'electron/preload.ts': `
import { ipcRenderer } from 'electron'
export function call(ch: string, ...args: unknown[]) {
    return ipcRenderer.invoke(ch, ...args)
}
`,
            'electron/main.ts': `
import { ipcMain } from 'electron'
export function bind(ch: string, fn: () => void) {
    ipcMain.handle(ch, fn)
}
`,
        })
        expect(dynamicOnly.totalEndpoints).toBe(0)
        expect(dynamicOnly.deadEndpoints).toEqual([])
        expect(dynamicOnly.byContract).toEqual([])

        const disabled = runWithFiles(
            {
                'electron/main.ts': `
import { ipcMain } from 'electron'
ipcMain.handle('orphan:raw', () => {})
`,
            },
            { scanRawElectronIpc: false },
        )
        expect(disabled.totalEndpoints).toBe(0)
        expect(disabled.deadEndpoints).toEqual([])
    })

    it('handles separate export, Object.freeze, spread sub-tables, and missing contract files gracefully', () => {
        const report = runWithFiles(
            {
                'shared/contracts.ts': `
const CH_A = 'ch:a'
const SUB = {
    alpha: ['call', CH_A],
} as const
const TABLE = Object.freeze({
    ...SUB,
    beta: ['call', 'ch:b'],
})
export { TABLE as RPC_TABLE }
`,
                'client/use.ts': `
export const run = (rpc: any) => [rpc.alpha(), rpc.beta()]
`,
                'server/impl.ts': `
import { CH_A } from '../shared/contracts'
export function setup(reg: any) {
    reg(CH_A, () => 1)
    reg('ch:b', () => 2)
}
`,
            },
            {
                tables: [
                    {
                        name: 'rpc',
                        contractFile: 'shared/contracts.ts',
                        tableExport: 'RPC_TABLE',
                        clientPrefixes: ['client/'],
                        serverPrefixes: ['server/'],
                    },
                    {
                        name: 'missing',
                        contractFile: 'shared/nonexistent.ts',
                        tableExport: 'NOPE',
                        clientPrefixes: ['client/'],
                        serverPrefixes: ['server/'],
                    },
                ],
                scanRawElectronIpc: false,
            },
        )

        expect(report.totalEndpoints).toBe(2)
        expect(report.deadEndpoints).toEqual([])
        expect(report.byContract).toEqual([
            { name: 'rpc', total: 2, dead: 0 },
            { name: 'missing', total: 0, dead: 0 },
        ])
    })
})
