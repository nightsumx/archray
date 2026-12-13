import { describe, expect, it } from 'vitest'
import {
    analyzeContracts,
    EMPTY_CONTRACT_REPORT,
    type ContractTableSpec,
    type ParityGroupSpec,
    type RpcInterfaceSpec,
} from '../src/contractGraph'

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

    it('pairs raw Electron IPC channels through contextBridge.exposeInMainWorld generic bridges while flagging uncalled handlers dead', () => {
        // Put renderer files BEFORE preload to verify two-pass bridge discovery is order-independent.
        const report = runWithFiles({
            'src/auth.ts': `
export async function login() {
    return (window as any).electronAPI.invoke('oauth:google')
}
`,
            'src/tools.ts': `
export async function runTool(name: string, args: unknown) {
    return (window as any).electronAPI.invoke('execute-tool', { name, args })
}
`,
            'src/updater.ts': `
declare const electronAPI: any
export function setupUpdater() {
    window.electronAPI.on('update:ready', () => {})
    window.electronAPI!.invoke('update:quitAndInstall')
    window.electronAPI?.invoke('update:check')
    globalThis.electronAPI.send('telemetry:ping', { ok: true })
    electronAPI.once('app:booted', () => {})
    electronAPI.addListener('app:focus', () => {})
    const api = (window as any).electronAPI
    api?.invoke('settings:load')
    window.ipcRenderer.invoke('window:minimize')
    // Non-existent server handler called through bridge should still be flagged dead-server-endpoint
    window.electronAPI!.invoke('missing:bridge-handler')
}
`,
            'electron/preload/index.ts': `
import { contextBridge, ipcRenderer } from 'electron'

contextBridge.exposeInMainWorld('ipcRenderer', {
    on(...args: any[]) {
        const [channel, listener] = args
        return ipcRenderer.on(channel, (event, ...rest) => listener(event, ...rest))
    },
    invoke(...args: any[]) {
        const [channel, ...omit] = args
        return ipcRenderer.invoke(channel, ...omit)
    },
})

contextBridge.exposeInMainWorld('electronAPI', {
    invoke: (channel: string, ...args: any[]) => ipcRenderer.invoke(channel, ...args),
    send: (channel: string, ...args: any[]) => ipcRenderer.send(channel, ...args),
    on: (channel: string, callback: (...args: any[]) => void) => {
        ipcRenderer.on(channel, (_, ...args) => callback(...args))
    },
    once: (channel: string, callback: (...args: any[]) => void) => {
        ipcRenderer.once(channel, (_, ...args) => callback(...args))
    },
    addListener: (channel: string, callback: (...args: any[]) => void) => {
        ipcRenderer.addListener(channel, (_, ...args) => callback(...args))
    },
    off: (channel: string, callback: (...args: any[]) => void) => {
        ipcRenderer.removeListener(channel, callback)
    },
})

// Non-IPC object exposed on window should NOT be treated as a generic IPC bridge
contextBridge.exposeInMainWorld('appMeta', {
    version: '1.0.0',
    on: (name: string) => name,
})
`,
            'electron/main.ts': `
import { ipcMain } from 'electron'
ipcMain.handle('oauth:google', async () => ({ token: 'abc' }))
ipcMain.handle('execute-tool', async () => ({ ok: true }))
ipcMain.handle('update:quitAndInstall', () => {})
ipcMain.handle('update:check', async () => false)
ipcMain.handle('settings:load', async () => ({}))
ipcMain.handle('window:minimize', () => {})
ipcMain.on('telemetry:ping', () => {})
// Truly dead handlers with ZERO callers anywhere
ipcMain.handle('get-available-tools', async () => [])
ipcMain.handle('select-directory', async () => null)

export function notify(win: any) {
    win.webContents.send('update:ready')
    win.webContents.send('app:booted')
    win.webContents.send('app:focus')
    // Non-IPC appMeta.on('meta:unused') must not pair this push channel
    win.webContents.send('meta:unused')
}
`,
            'src/meta.ts': `
export function checkMeta() {
    return (window as any).appMeta.on('meta:unused')
}
`,
        })

        expect(report.byContract).toEqual([{ name: 'electron-raw-ipc', total: 14, dead: 4 }])
        expect(report.deadEndpoints.map(d => ({
            endpoint: d.endpoint,
            kind: d.kind,
            endpointKind: d.endpointKind,
        }))).toEqual([
            {
                endpoint: 'get-available-tools',
                kind: 'dead-client-endpoint',
                endpointKind: 'call',
            },
            {
                endpoint: 'select-directory',
                kind: 'dead-client-endpoint',
                endpointKind: 'call',
            },
            {
                endpoint: 'meta:unused',
                kind: 'dead-client-endpoint',
                endpointKind: 'push',
            },
            {
                endpoint: 'missing:bridge-handler',
                kind: 'dead-server-endpoint',
                endpointKind: 'call',
            },
        ])
    })

    it('discovers exposed bridge when contextBridge.exposeInMainWorld passes a local variable or helper reference', () => {
        const report = runWithFiles({
            'electron/preload.ts': `
import { contextBridge, ipcRenderer } from 'electron'
const invoke = (ch: string, ...args: unknown[]) => ipcRenderer.invoke(ch, ...args)
const bridgeObj = { invoke }
contextBridge.exposeInMainWorld('bridge', bridgeObj)
`,
            'electron/main.ts': `
import { ipcMain } from 'electron'
ipcMain.handle('db:query', async () => [])
ipcMain.handle('db:dead', async () => [])
`,
            'src/client.ts': `
export function query() {
    const { bridge } = window as any
    return bridge.invoke('db:query')
}
`,
        })

        expect(report.byContract).toEqual([{ name: 'electron-raw-ipc', total: 2, dead: 1 }])
        expect(report.deadEndpoints.map(d => [d.endpoint, d.kind])).toEqual([
            ['db:dead', 'dead-client-endpoint'],
        ])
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

    it('detects dead RPC interface endpoints across nested namespaces, Methods<T, K>, intersections, and mapped types', () => {
        const rpcSpec: RpcInterfaceSpec = {
            name: 'host-api',
            contractFile: 'electron/host/api.ts',
            interfaceExport: 'HostApi',
            mode: 'rpc',
            clientPrefixes: ['electron/'],
            serverPrefixes: ['electron/host/impl.ts'],
            ignoreFiles: ['electron/host/wire.ts'],
            allowUnused: ['acp.cli'],
        }

        const report = runWithFiles(
            {
                'electron/projectOps.ts': `
export function makeOps() {
    return { readFile: () => '' }
}
export type ProjectOps = ReturnType<typeof makeOps>
export interface StaticOps {
    ping: () => Promise<string>
}
`,
                'electron/host/api.ts': `
import type { ProjectOps, StaticOps } from '../projectOps'

type Async<F> = F extends (...args: infer A) => infer R ? (...args: A) => Promise<Awaited<R>> : never
type Methods<T, K extends keyof T> = { [P in K]: Async<T[P]> }

export interface HostApi {
    start: () => Promise<void>
    orphanTop: () => Promise<void>
    ops: { [K in keyof ProjectOps]: Async<ProjectOps[K]> }
    staticOps: { [K in keyof StaticOps]: Async<StaticOps[K]> }
    acp: Methods<any, 'availability' | 'cli' | 'forkSession' | 'renameSession' | 'missingOnServer'> & {
        listSessions: (projects: string[]) => Promise<string[]>
    }
    routes: Methods<any, 'state' | 'shutdown'>
    v1: {
        users: {
            get: (id: string) => Promise<void>
            delete: (id: string) => Promise<void>
        }
    }
}
`,
                'electron/host/wire.ts': `
// Transport glue mentioning endpoints should be ignored
export const debugEndpoints = ['acp.renameSession', 'orphanTop']
`,
                'electron/host/impl.ts': `
import type { HostApi } from './api'

export function createImpl(host: any, pick: any) {
    const impl: Partial<HostApi> = {
        start: () => host.start(),
        staticOps: {
            ping: async () => 'pong',
        },
        acp: {
            availability: () => host.acp.availability(),
            cli: () => host.acp.cli(),
            forkSession: () => host.acp.forkSession(),
            renameSession: (k: string, n: string) => host.acp.renameSession(k, n),
            listSessions: (p: string[]) => host.acp.listSessions(p),
        },
        routes: host.routes,
        v1: {
            users: pick(host.users, ['get', 'delete']),
        },
    }
    return impl
}
`,
                'electron/main.ts': `
export async function boot(api: any, rpc: (path: string, ...args: unknown[]) => Promise<unknown>) {
    await api.start()
    await api.staticOps.ping()
    await api.acp.availability()
    await api.acp?.forkSession()
    const { listSessions } = api.acp
    await listSessions([])
    await api.acp.missingOnServer()
    const routes = api.routes
    await routes.state()
    await rpc('routes.shutdown')
    await api.v1.users.get('u1')
    // Non-caller object literal with renameSession must NOT mask dead-client-endpoint
    const stub = { renameSession: () => {} }
    return stub
}
`,
            },
            { rpcInterfaces: [rpcSpec], scanRawElectronIpc: false },
        )

        // Total endpoints: start, orphanTop, staticOps.ping, acp.{availability,cli,forkSession,renameSession,missingOnServer,listSessions}, routes.{state,shutdown}, v1.users.{get,delete} = 13
        // (ops is an unresolvable ReturnType mapped type and skipped cleanly)
        expect(report.totalEndpoints).toBe(13)
        expect(report.byContract).toEqual([{ name: 'host-api', total: 13, dead: 4 }])
        expect(report.parityGaps).toEqual([])

        expect(report.deadEndpoints.map(d => ({
            endpoint: d.endpoint,
            kind: d.kind,
            endpointKind: d.endpointKind,
            channelRef: d.channelRef,
            clientRefs: d.clientRefs,
            serverRefs: d.serverRefs,
        }))).toEqual([
            {
                endpoint: 'acp.renameSession',
                kind: 'dead-client-endpoint',
                endpointKind: 'call',
                channelRef: 'HostApi.acp.renameSession',
                clientRefs: [],
                serverRefs: ['electron/host/impl.ts'],
            },
            {
                endpoint: 'v1.users.delete',
                kind: 'dead-client-endpoint',
                endpointKind: 'call',
                channelRef: 'HostApi.v1.users.delete',
                clientRefs: [],
                serverRefs: ['electron/host/impl.ts'],
            },
            {
                endpoint: 'acp.missingOnServer',
                kind: 'dead-server-endpoint',
                endpointKind: 'call',
                channelRef: 'HostApi.acp.missingOnServer',
                clientRefs: ['electron/main.ts'],
                serverRefs: [],
            },
            {
                endpoint: 'orphanTop',
                kind: 'orphan-contract-endpoint',
                endpointKind: 'call',
                channelRef: 'HostApi.orphanTop',
                clientRefs: [],
                serverRefs: [],
            },
        ])
    })

    it('detects dead discriminated union HostEvents and re-exported interface HostEvents', () => {
        const unionSpec: RpcInterfaceSpec = {
            name: 'host-union-events',
            contractFile: 'shared/events.ts',
            interfaceExport: 'HostEvents',
            mode: 'events',
            clientPrefixes: ['client/'],
            serverPrefixes: ['server/'],
        }

        const ifaceSpec: RpcInterfaceSpec = {
            name: 'host-iface-events',
            contractFile: 'electron/host/api.ts',
            interfaceExport: 'HostEvents',
            mode: 'events',
            clientPrefixes: ['electron/'],
            serverPrefixes: ['electron/host/'],
        }

        const report = runWithFiles(
            {
                'shared/events.ts': `
export type HostEvents =
    | { type: 'browserCall', id: number }
    | { type: 'sinkSend', channel: string }
    | { type: 'zombieEmitted', payload: string }
    | { type: 'neverEmitted', reason: string }
`,
                'server/emitter.ts': `
export function run(emit: (name: string, payload?: unknown) => void, sendObj: (e: unknown) => void) {
    sendObj({ type: 'browserCall', id: 1 })
    emit('sinkSend', { channel: 'ch' })
    sendObj({ type: 'zombieEmitted', payload: 'nobody listens' })
}
`,
                'client/listener.ts': `
export function handleEvent(e: any, bus: any) {
    switch (e.type) {
        case 'browserCall':
            return 'handled'
        case 'neverEmitted':
            return 'waiting forever'
    }
    if (e.type === 'sinkSend') {
        return 'sink'
    }
    // Constructing an object on client is NOT a listener; bus.on would be
    void bus
    return null
}
`,
                // Also test interface-style HostEvents co-located with emitter and re-exported via api.ts
                'electron/host/api.ts': `
import type { HostEvents } from './host'
export type { HostEvents }
`,
                'electron/host/host.ts': `
export interface HostEvents {
    browserCall: (id: number) => void
    agentsChanged: () => void
}
export function createHost(events: HostEvents) {
    return {
        trigger: () => events.browserCall(1),
    }
}
`,
                'electron/ipc/mainHost.ts': `
import type { HostEvents } from '../host/api'
export function makeEvents(): HostEvents {
    return {
        browserCall: () => {},
        agentsChanged: () => {},
    }
}
`,
            },
            { rpcInterfaces: [unionSpec, ifaceSpec], scanRawElectronIpc: false },
        )

        expect(report.byContract).toEqual([
            { name: 'host-union-events', total: 4, dead: 2 },
            { name: 'host-iface-events', total: 2, dead: 1 },
        ])
        expect(report.deadEndpoints.map(d => ({
            contract: d.contractName,
            endpoint: d.endpoint,
            kind: d.kind,
            endpointKind: d.endpointKind,
            contractFile: d.contractFile,
            clientRefs: d.clientRefs,
            serverRefs: d.serverRefs,
        }))).toEqual([
            {
                contract: 'host-iface-events',
                endpoint: 'agentsChanged',
                kind: 'dead-server-endpoint',
                endpointKind: 'push',
                contractFile: 'electron/host/host.ts',
                clientRefs: ['electron/ipc/mainHost.ts'],
                serverRefs: [],
            },
            {
                contract: 'host-union-events',
                endpoint: 'zombieEmitted',
                kind: 'dead-client-endpoint',
                endpointKind: 'push',
                contractFile: 'shared/events.ts',
                clientRefs: [],
                serverRefs: ['server/emitter.ts'],
            },
            {
                contract: 'host-union-events',
                endpoint: 'neverEmitted',
                kind: 'dead-server-endpoint',
                endpointKind: 'push',
                contractFile: 'shared/events.ts',
                clientRefs: ['client/listener.ts'],
                serverRefs: [],
            },
        ])
    })

    it('detects sibling implementation parity gaps via auto-consensus and requiredSymbols without generic helper noise', () => {
        const group: ParityGroupSpec = {
            name: 'agent-adapters',
            members: [
                { id: 'acp', file: 'electron/acp/agent.ts' },
                { id: 'claude', file: 'electron/native/claudeTui.ts' },
                { id: 'codex', file: 'electron/native/codex.ts' },
                { id: 'opencode', file: 'electron/native/opencode.ts' },
                { id: 'agy', file: 'electron/native/agyTui.ts' },
            ],
            requiredSymbols: ['compact'],
        }

        const report = runWithFiles(
            {
                'electron/acp/agent.ts': `
import path from 'node:path'
import { join } from 'node:path'
import { IPC } from '@shared/ipc'
import { log } from '../util'
import { type AdapterContractFor, assertIdleForCompact, FollowUpQueue } from './adapterContract'
export class AcpAgent {
    compact() { assertIdleForCompact(); return [FollowUpQueue, join('a', 'b'), path.sep, IPC, log] }
}
`,
                'electron/native/claudeTui.ts': `
import { log } from '../util'
import { assertIdleForCompact, FollowUpQueue, SerialLane } from '../acp/adapterContract'
export class ClaudeTuiAgent {
    compact() { assertIdleForCompact(); return [FollowUpQueue, SerialLane, log] }
}
`,
                'electron/native/codex.ts': `
import { log } from '../util'
import { assertIdleForCompact, FollowUpQueue } from '../acp/adapterContract'
export class CodexAgent {
    compact() { assertIdleForCompact(); return [FollowUpQueue, log] }
}
`,
                'electron/native/opencode.ts': `
import { log } from '../util'
import { assertIdleForCompact as checkIdle, FollowUpQueue } from '../acp/adapterContract'
export class OpenCodeAgent {
    compact() { checkIdle(); return [FollowUpQueue, log] }
}
`,
                'electron/native/agyTui.ts': `
import type { assertIdleForCompact } from '../acp/adapterContract'
import { FollowUpQueue, SerialLane } from '../acp/adapterContract'
// Missing runtime assertIdleForCompact AND missing compact() method!
// Also does not import generic helper 'log' — must NOT flag 'log'!
export class AgyTuiAgent {
    send() { return [FollowUpQueue, SerialLane] }
}
`,
            },
            { parityGroups: [group], scanRawElectronIpc: false },
        )

        expect(EMPTY_CONTRACT_REPORT.parityGaps).toEqual([])
        expect(report.deadEndpoints).toEqual([])
        expect(report.parityGaps).toHaveLength(2)

        const bySymbol = new Map(report.parityGaps.map(g => [g.symbol, g]))

        const idleGap = bySymbol.get('assertIdleForCompact')
        expect(idleGap).toBeDefined()
        expect(idleGap!.groupName).toBe('agent-adapters')
        expect(idleGap!.sourceModule).toBe('electron/acp/adapterContract')
        expect(idleGap!.presentIn).toEqual(['acp', 'claude', 'codex', 'opencode'])
        expect(idleGap!.missingIn).toEqual([{ id: 'agy', file: 'electron/native/agyTui.ts' }])
        expect(idleGap!.detail).toContain('4/5')
        expect(idleGap!.fix).toContain('electron/acp/adapterContract')

        const compactGap = bySymbol.get('compact')
        expect(compactGap).toBeDefined()
        expect(compactGap!.presentIn).toEqual(['acp', 'claude', 'codex', 'opencode'])
        expect(compactGap!.missingIn).toEqual([{ id: 'agy', file: 'electron/native/agyTui.ts' }])

        // SerialLane is only in 2/5 (< 4/5 consensus) and `log` is a generic helper — neither should be flagged.
        expect(bySymbol.has('SerialLane')).toBe(false)
        expect(bySymbol.has('log')).toBe(false)
    })

    it('does not treat typed preload APIs or shadowed function params as raw IPC bridges', () => {
        const report = runWithFiles({
            'electron/preload.ts': `
import { contextBridge, ipcRenderer } from 'electron'
const onChannel = (ch: string, cb: (...args: any[]) => void) => ipcRenderer.on(ch, (_e, ...args) => cb(...args))
contextBridge.exposeInMainWorld('pi', {
    onAgentEvent: (cb: any) => onChannel('agent:event', cb),
})
contextBridge.exposeInMainWorld('electronAPI', {
    invoke: (ch: string, ...args: any[]) => ipcRenderer.invoke(ch, ...args),
    on: (ch: string, cb: any) => ipcRenderer.on(ch, cb),
})
`,
            'electron/main.ts': `
import { ipcMain } from 'electron'
ipcMain.handle('ping', () => 'pong')
`,
            'src/renderer.ts': `
export function run() {
    return window.electronAPI.invoke('ping')
}
`,
            'packages/ext/approval.ts': `
export default function (pi: any, electronAPI: any) {
    pi.on('turn_start', () => {})
    electronAPI.on('shadowed_event', () => {})
}
`,
        })

        expect(report.deadEndpoints).toEqual([])
    })

    it('exempts dev-only gated Electron IPC handlers from dead-client-endpoint while keeping unguarded and prod handlers flagged', () => {
        const report = runWithFiles({
            'electron/main/index.ts': `
import { app, ipcMain } from 'electron'
declare const VITE_DEV_SERVER_URL: string | undefined
declare const ELECTRON_RENDERER_URL: string | undefined
declare const isDev: boolean
declare const is: { dev: boolean, prod: boolean }

// Early-return dev guards (all dev-only -> exempt from dead-client-endpoint)
function setupAihandInput() {
    if (!VITE_DEV_SERVER_URL)
        return
    ipcMain.handle('aihand:input', (_e, payload) => payload)
}

function setupPackagedGuard() {
    if (app.isPackaged) return
    ipcMain.handle('dev:packaged-guard', () => true)
}

function setupNodeEnvProdReturn() {
    if (process.env.NODE_ENV === 'production') return
    ipcMain.on('dev:prod-return', () => {})
}

function setupNodeEnvNotDevReturn() {
    if (process.env.NODE_ENV !== 'development') return
    ipcMain.handle('dev:non-dev-return', () => {})
}

function setupIsDevReturn() {
    if (!isDev) return
    ipcMain.handle('dev:isdev-return', () => {})
}

// Enclosed dev-only branches (all dev-only -> exempt)
function setupDevBranches() {
    if (VITE_DEV_SERVER_URL) {
        ipcMain.handle('dev:vite-if', () => {})
    }
    if (ELECTRON_RENDERER_URL) {
        ipcMain.handle('dev:renderer-url-if', () => {})
    }
    if (process.env.NODE_ENV === 'development') {
        ipcMain.handle('dev:node-env-eq', () => {})
    }
    if (process.env.NODE_ENV !== 'production') {
        ipcMain.on('dev:node-env-neq', () => {})
    }
    if (!app.isPackaged) {
        ipcMain.handle('dev:not-packaged', () => {})
    }
    if (isDev) {
        ipcMain.handle('dev:isdev-if', () => {})
        ipcMain.handle('dev:paired-probe', () => 'ok')
    }
    if (is.dev) {
        ipcMain.handle('dev:is-dot-dev', () => {})
    }
    if (app.isPackaged) {
        ipcMain.handle('prod:packaged-only-dead', () => {})
    }
    else {
        ipcMain.handle('dev:in-else', () => {})
    }
}

// Opposite polarity: returns in dev, registers in prod -> STILL checked
function setupAutoUpdater() {
    if (VITE_DEV_SERVER_URL)
        return
    ipcMain.handle('update:quitAndInstall', () => {})
    ipcMain.handle('prod:dead-after-dev-skip', () => {})
}

// Unguarded production handlers -> STILL flagged when uncalled
function setupIPC() {
    ipcMain.handle('get-available-tools', () => [])
    ipcMain.handle('select-directory', () => null)
    setupAihandInput()
    setupPackagedGuard()
    setupNodeEnvProdReturn()
    setupNodeEnvNotDevReturn()
    setupIsDevReturn()
    setupDevBranches()
    setupAutoUpdater()
}
export { setupIPC }
`,
            'src/renderer.ts': `
import { ipcRenderer } from 'electron'
export async function run() {
    await ipcRenderer.invoke('update:quitAndInstall')
    await ipcRenderer.invoke('dev:paired-probe')
}
`,
        })

        expect(report.deadEndpoints.map(d => [d.endpoint, d.kind])).toEqual([
            ['prod:packaged-only-dead', 'dead-client-endpoint'],
            ['prod:dead-after-dev-skip', 'dead-client-endpoint'],
            ['get-available-tools', 'dead-client-endpoint'],
            ['select-directory', 'dead-client-endpoint'],
        ])
    })
})
