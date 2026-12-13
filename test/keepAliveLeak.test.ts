import { describe, expect, it } from 'vitest'
import type { DepEdge } from '../src/graph'
import {
    analyzeKeepAliveLeaks,
    EMPTY_KEEPALIVE_REPORT,
} from '../src/keepAliveLeak'
import { EMPTY_REACT_GRAPH_REPORT } from '../src/reactGraph'

function makeFiles(entries: Record<string, string>): Map<string, string> {
    return new Map(Object.entries(entries))
}

describe('analyzeKeepAliveLeaks', () => {
    it('flags setInterval inside useEffect in a KeepAlive-hosted component', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { KeepAlive } from './KeepAlive'
                import { Panel } from './Panel'
                export function App({ tab }: { tab: string }) {
                    return (
                        <KeepAlive active={tab === 'a'}>
                            <Panel />
                        </KeepAlive>
                    )
                }
            `,
            'src/Panel.tsx': `
                import { useEffect, useState } from 'react'
                export function Panel() {
                    const [tick, setTick] = useState(0)
                    useEffect(() => {
                        const id = setInterval(() => setTick(t => t + 1), 1000)
                        return () => clearInterval(id)
                    }, [])
                    return <div>{tick}</div>
                }
            `,
        })
        const edges: DepEdge[] = [
            { from: 'src/App.tsx', to: 'src/Panel.tsx', spec: './Panel', kind: 'value', line: 3 },
        ]

        const report = analyzeKeepAliveLeaks(files, edges, EMPTY_REACT_GRAPH_REPORT)
        expect(report.keepAliveRoots).toEqual(['Panel (src/Panel.tsx)'])
        expect(report.hostedComponents).toBe(1)
        expect(report.unguardedEffects).toBe(1)
        expect(report.unguardedSubscriptions).toBe(0)
        expect(report.findings).toHaveLength(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'keepalive-unguarded-effect',
            severity: 'error',
            file: 'src/Panel.tsx',
            component: 'Panel',
            resource: 'setInterval',
            keepAliveChain: ['App (KeepAlive)', 'Panel'],
        })
    })

    it('does NOT flag when the hosted component uses useViewActive() or an active prop or document.hidden guard', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { KeepAlive } from './KeepAlive'
                import { HookGatedPanel, PropGatedPanel, PropsObjPanel, DocHiddenPanel } from './Panels'
                export function App({ tab }: { tab: string }) {
                    const isA = tab === 'a'
                    return (
                        <KeepAlive active={isA}>
                            <HookGatedPanel />
                            <PropGatedPanel active={isA} />
                            <PropsObjPanel isVisible={isA} />
                            <DocHiddenPanel />
                        </KeepAlive>
                    )
                }
            `,
            'src/Panels.tsx': `
                import { useEffect } from 'react'
                import { useViewActive } from './KeepAlive'

                export function HookGatedPanel() {
                    const active = useViewActive()
                    useEffect(() => {
                        if (!active) return
                        const id = setInterval(() => {}, 1000)
                        return () => clearInterval(id)
                    }, [active])
                    return <div />
                }

                export function PropGatedPanel({ active }: { active: boolean }) {
                    useEffect(() => {
                        if (!active) return
                        const id = setInterval(() => {}, 1000)
                        return () => clearInterval(id)
                    }, [active])
                    return <div />
                }

                export function PropsObjPanel(props: { isVisible: boolean }) {
                    useEffect(() => {
                        if (!props.isVisible) return
                        window.addEventListener('resize', () => {})
                    }, [props.isVisible])
                    return <div />
                }

                export function DocHiddenPanel() {
                    useEffect(() => {
                        if (document.hidden) return
                        const id = setInterval(() => {}, 5000)
                        return () => clearInterval(id)
                    }, [])
                    return <div />
                }
            `,
        })

        const report = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT)
        expect(report.hostedComponents).toBe(4)
        expect(report.findings).toHaveLength(0)
        expect(report.unguardedEffects).toBe(0)
    })

    it('does NOT flag Child when an ancestor Wrapper gates rendering behind an active check (internal child or children prop)', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { KeepAlive } from './KeepAlive'
                import { InternalGateWrapper, ChildrenGateWrapper, UngatedWrapper } from './Wrappers'
                import { SafeChildA, SafeChildB, LeakyChild } from './Children'

                export function App({ tab }: { tab: string }) {
                    return (
                        <KeepAlive active={tab === 'a'}>
                            <InternalGateWrapper />
                            <ChildrenGateWrapper>
                                <SafeChildB />
                            </ChildrenGateWrapper>
                            <UngatedWrapper />
                        </KeepAlive>
                    )
                }
            `,
            'src/Wrappers.tsx': `
                import type { ReactNode } from 'react'
                import { useViewActive } from './KeepAlive'
                import { SafeChildA, LeakyChild } from './Children'

                export function InternalGateWrapper() {
                    const active = useViewActive()
                    return <div>{active && <SafeChildA />}</div>
                }

                export function ChildrenGateWrapper({ children }: { children: ReactNode }) {
                    const active = useViewActive()
                    if (!active) return null
                    return <div>{children}</div>
                }

                export function UngatedWrapper() {
                    return <div><LeakyChild /></div>
                }
            `,
            'src/Children.tsx': `
                import { useEffect } from 'react'

                export function SafeChildA() {
                    useEffect(() => {
                        const id = setInterval(() => {}, 1000)
                        return () => clearInterval(id)
                    }, [])
                    return <div />
                }

                export function SafeChildB() {
                    useEffect(() => {
                        const id = setInterval(() => {}, 1000)
                        return () => clearInterval(id)
                    }, [])
                    return <div />
                }

                export function LeakyChild() {
                    useEffect(() => {
                        const id = setInterval(() => {}, 1000)
                        return () => clearInterval(id)
                    }, [])
                    return <div />
                }
            `,
        })

        const report = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT)
        expect(report.findings).toHaveLength(1)
        expect(report.findings[0]).toMatchObject({
            component: 'LeakyChild',
            resource: 'setInterval',
            keepAliveChain: ['App (KeepAlive)', 'UngatedWrapper', 'LeakyChild'],
        })
    })

    it('ignores window.addEventListener inside onMouseDown handlers and one-shot listeners', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { KeepAlive } from './KeepAlive'
                import { Resizer } from './Resizer'
                export function App({ open }: { open: boolean }) {
                    return <KeepAlive active={open}><Resizer /></KeepAlive>
                }
            `,
            'src/Resizer.tsx': `
                import { useEffect, useRef } from 'react'
                export function Resizer() {
                    const ref = useRef<HTMLDivElement>(null)

                    const handleMouseDown = () => {
                        const onMove = () => {}
                        window.addEventListener('mousemove', onMove)
                    }

                    useEffect(() => {
                        const el = ref.current
                        if (!el) return
                        const onDown = () => {
                            window.addEventListener('pointermove', () => {})
                        }
                        el.addEventListener('mousedown', onDown)
                        window.addEventListener('load', () => {}, { once: true })
                        return () => el.removeEventListener('mousedown', onDown)
                    }, [])

                    return (
                        <div
                            ref={ref}
                            onMouseDown={() => {
                                window.addEventListener('mouseup', () => {})
                                handleMouseDown()
                            }}
                        />
                    )
                }
            `,
        })

        const report = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT)
        expect(report.hostedComponents).toBe(1)
        expect(report.findings).toHaveLength(0)
    })

    it('classifies global addEventListener and looping requestAnimationFrame as error, and ResizeObserver/MutationObserver/IntersectionObserver as advisory', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { KeepAlive } from './KeepAlive'
                import { EditorPane } from './EditorPane'
                export function App({ open }: { open: boolean }) {
                    return <KeepAlive active={open}><EditorPane /></KeepAlive>
                }
            `,
            'src/EditorPane.tsx': `
                import { useEffect, useLayoutEffect, useRef } from 'react'
                export function EditorPane() {
                    const ref = useRef<HTMLDivElement>(null)

                    useEffect(() => {
                        const el = ref.current
                        if (!el) return
                        const ro = new ResizeObserver(() => {})
                        ro.observe(el)
                        const io = new IntersectionObserver(() => {})
                        io.observe(el)
                        const onKey = (e: KeyboardEvent) => {}
                        document.addEventListener('keydown', onKey)
                        return () => {
                            ro.disconnect()
                            io.disconnect()
                            document.removeEventListener('keydown', onKey)
                        }
                    }, [])

                    useLayoutEffect(() => {
                        let raf = 0
                        const tick = () => {
                            raf = requestAnimationFrame(tick)
                        }
                        raf = requestAnimationFrame(tick)
                        return () => cancelAnimationFrame(raf)
                    }, [])

                    return <div ref={ref} />
                }
            `,
        })

        const report = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT)
        expect(report.unguardedEffects).toBe(2)
        expect(report.unguardedSubscriptions).toBe(0)
        expect(report.findings.map(f => ({ resource: f.resource, severity: f.severity, kind: f.kind }))).toEqual([
            { resource: 'ResizeObserver', severity: 'advisory', kind: 'keepalive-unguarded-effect' },
            { resource: 'IntersectionObserver', severity: 'advisory', kind: 'keepalive-unguarded-effect' },
            { resource: 'document.addEventListener(keydown)', severity: 'error', kind: 'keepalive-unguarded-effect' },
            { resource: 'requestAnimationFrame', severity: 'error', kind: 'keepalive-unguarded-effect' },
        ])
    })

    it('ignores one-shot requestAnimationFrame (focus/scroll/double-rAF) and flags looping requestAnimationFrame variants as error', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { KeepAlive } from './KeepAlive'
                import {
                    OneShotFocusPanel,
                    DoubleRafScrollPanel,
                    LoopingHelperPanel,
                    LoopingIndirectPanel,
                    LoopingInlineNamedPanel,
                } from './RafPanels'
                export function App({ tab }: { tab: string }) {
                    return (
                        <KeepAlive active={tab === 'raf'}>
                            <OneShotFocusPanel />
                            <DoubleRafScrollPanel />
                            <LoopingHelperPanel />
                            <LoopingIndirectPanel />
                            <LoopingInlineNamedPanel />
                        </KeepAlive>
                    )
                }
            `,
            'src/RafPanels.tsx': `
                import { useEffect, useRef } from 'react'

                export function OneShotFocusPanel() {
                    const inputRef = useRef<HTMLInputElement>(null)
                    useEffect(() => {
                        const id = requestAnimationFrame(() => inputRef.current?.focus())
                        return () => cancelAnimationFrame(id)
                    }, [])
                    return <input ref={inputRef} />
                }

                export function DoubleRafScrollPanel() {
                    const boxRef = useRef<HTMLDivElement>(null)
                    useEffect(() => {
                        let raf2 = 0
                        const scrollToBottom = () => {
                            if (boxRef.current) boxRef.current.scrollTop = boxRef.current.scrollHeight
                        }
                        const raf1 = requestAnimationFrame(() => {
                            raf2 = requestAnimationFrame(scrollToBottom)
                        })
                        return () => {
                            cancelAnimationFrame(raf1)
                            cancelAnimationFrame(raf2)
                        }
                    }, [])
                    return <div ref={boxRef} />
                }

                export function LoopingHelperPanel() {
                    useEffect(() => {
                        let frame = 0
                        const tick = () => {
                            frame = requestAnimationFrame(tick)
                        }
                        tick()
                        return () => cancelAnimationFrame(frame)
                    }, [])
                    return <canvas />
                }

                export function LoopingIndirectPanel() {
                    useEffect(() => {
                        let frame = 0
                        const schedule = () => {
                            frame = requestAnimationFrame(() => {
                                schedule()
                            })
                        }
                        schedule()
                        return () => cancelAnimationFrame(frame)
                    }, [])
                    return <canvas />
                }

                export function LoopingInlineNamedPanel() {
                    useEffect(() => {
                        let frame = 0
                        frame = window.requestAnimationFrame(function loop() {
                            frame = window.requestAnimationFrame(loop)
                        })
                        return () => cancelAnimationFrame(frame)
                    }, [])
                    return <canvas />
                }
            `,
        })

        const report = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT)
        expect(report.hostedComponents).toBe(5)
        expect(report.unguardedEffects).toBe(3)
        expect(report.findings.map(f => ({ comp: f.component, resource: f.resource, severity: f.severity }))).toEqual([
            { comp: 'LoopingHelperPanel', resource: 'requestAnimationFrame', severity: 'error' },
            { comp: 'LoopingIndirectPanel', resource: 'requestAnimationFrame', severity: 'error' },
            { comp: 'LoopingInlineNamedPanel', resource: 'requestAnimationFrame', severity: 'error' },
        ])
    })

    it('resolves lazy-loaded components (React.lazy default, React.lazy named, and lazy.ts barrels) inside KeepAlive + Suspense', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { Suspense, lazy } from 'react'
                import { KeepAlive } from './KeepAlive'
                import { IssuesPanel } from './features/Issues/lazy'

                const DefaultLazyPanel = lazy(() => import('./DefaultLazyPanel'))
                const NamedLazyPanel = lazy(() => import('./NamedLazyPanel').then(m => ({ default: m.NamedPanel })))

                export function App({ view }: { view: string }) {
                    return (
                        <>
                            <KeepAlive active={view === 'issues'}>
                                <Suspense fallback={null}>
                                    <IssuesPanel />
                                </Suspense>
                            </KeepAlive>
                            <KeepAlive active={view === 'default'}>
                                <Suspense fallback={null}>
                                    <DefaultLazyPanel />
                                </Suspense>
                            </KeepAlive>
                            <KeepAlive active={view === 'named'}>
                                <Suspense fallback={null}>
                                    <NamedLazyPanel />
                                </Suspense>
                            </KeepAlive>
                        </>
                    )
                }
            `,
            'src/features/Issues/lazy.ts': `
                import { lazyNamed, memoLoader } from './helpers'
                const loadIssues = memoLoader(() => import('./index'))
                export const IssuesPanel = lazyNamed(loadIssues, 'IssuesPanel')
            `,
            'src/features/Issues/index.tsx': `
                import { useEffect } from 'react'
                export function IssuesPanel() {
                    useEffect(() => {
                        const id = setInterval(() => {}, 2000)
                        return () => clearInterval(id)
                    }, [])
                    return <div>Issues</div>
                }
            `,
            'src/DefaultLazyPanel.tsx': `
                import { useEffect } from 'react'
                export default function DefaultPanel() {
                    useEffect(() => {
                        const mo = new MutationObserver(() => {})
                        return () => mo.disconnect()
                    }, [])
                    return <div>Default</div>
                }
            `,
            'src/NamedLazyPanel.tsx': `
                import { useEffect } from 'react'
                export function NamedPanel() {
                    useEffect(() => {
                        window.addEventListener('focus', () => {})
                    }, [])
                    return <div>Named</div>
                }
            `,
        })

        const edges: DepEdge[] = [
            { from: 'src/App.tsx', to: 'src/features/Issues/lazy.ts', spec: './features/Issues/lazy', kind: 'value', line: 4 },
            { from: 'src/features/Issues/lazy.ts', to: 'src/features/Issues/index.tsx', spec: './index', kind: 'dynamic', line: 3 },
            { from: 'src/App.tsx', to: 'src/DefaultLazyPanel.tsx', spec: './DefaultLazyPanel', kind: 'dynamic', line: 6 },
            { from: 'src/App.tsx', to: 'src/NamedLazyPanel.tsx', spec: './NamedLazyPanel', kind: 'dynamic', line: 7 },
        ]

        const report = analyzeKeepAliveLeaks(files, edges, EMPTY_REACT_GRAPH_REPORT)
        expect(report.hostedComponents).toBe(3)
        expect(report.unguardedEffects).toBe(2)
        expect(report.findings.map(f => ({ comp: f.component, resource: f.resource, severity: f.severity }))).toEqual([
            { comp: 'DefaultPanel', resource: 'MutationObserver', severity: 'advisory' },
            { comp: 'IssuesPanel', resource: 'setInterval', severity: 'error' },
            { comp: 'NamedPanel', resource: 'window.addEventListener(focus)', severity: 'error' },
        ])
    })

    it('detects unguarded effects in same-file custom hooks and skips active-gated hooks', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { KeepAlive } from './KeepAlive'
                import { Dashboard } from './Dashboard'
                export function App({ open }: { open: boolean }) {
                    return <KeepAlive active={open}><Dashboard /></KeepAlive>
                }
            `,
            'src/Dashboard.tsx': `
                import { useEffect } from 'react'
                import { useViewActive } from './KeepAlive'

                function useLeakyPoller() {
                    useEffect(() => {
                        const id = setInterval(() => {}, 3000)
                        return () => clearInterval(id)
                    }, [])
                }

                function useSafePoller() {
                    const active = useViewActive()
                    useEffect(() => {
                        if (!active) return
                        const id = setInterval(() => {}, 3000)
                        return () => clearInterval(id)
                    }, [active])
                }

                export function Dashboard() {
                    useLeakyPoller()
                    useSafePoller()
                    return <div>Dashboard</div>
                }
            `,
        })

        const report = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT)
        expect(report.findings).toHaveLength(1)
        expect(report.findings[0]).toMatchObject({
            kind: 'keepalive-unguarded-effect',
            component: 'Dashboard',
            resource: 'setInterval',
        })
        expect(report.findings[0].detail).toContain('useLeakyPoller')
    })

    it('emits advisory keepalive-unguarded-subscription for useSyncExternalStore, hotSubscriptionHooks, and effect .subscribe()', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { Activity } from 'react'
                import { LiveView } from './LiveView'
                export function App({ visible }: { visible: boolean }) {
                    return <Activity mode={visible ? 'visible' : 'hidden'}><LiveView /></Activity>
                }
            `,
            'src/LiveView.tsx': `
                import { useEffect, useSyncExternalStore } from 'react'
                import { useHotFeed, eventBus } from './feed'

                export function LiveView() {
                    const snap = useSyncExternalStore(eventBus.subscribe, eventBus.getSnapshot)
                    const hot = useHotFeed()
                    useEffect(() => {
                        const unsub = eventBus.subscribe(() => {})
                        return unsub
                    }, [])
                    return <div>{snap}{hot}</div>
                }
            `,
        })

        const report = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT, {
            hotSubscriptionHooks: ['useHotFeed'],
        })
        expect(report.unguardedEffects).toBe(0)
        expect(report.unguardedSubscriptions).toBe(3)
        expect(report.findings.every(f => f.severity === 'advisory' && f.kind === 'keepalive-unguarded-subscription')).toBe(true)
        expect(report.findings.map(f => f.resource)).toEqual([
            'useSyncExternalStore',
            'useHotFeed',
            'eventBus.subscribe',
        ])
    })

    it('respects maxDepth, ignoreFiles, enabled=false, and ignores components outside KeepAlive', () => {
        const files = makeFiles({
            'src/App.tsx': `
                import { KeepAlive } from './KeepAlive'
                import { Level1 } from './Deep'
                import { OutsidePanel } from './Outside'
                export function App({ open }: { open: boolean }) {
                    return (
                        <div>
                            <OutsidePanel />
                            <KeepAlive active={open}><Level1 /></KeepAlive>
                        </div>
                    )
                }
            `,
            'src/Deep.tsx': `
                import { useEffect } from 'react'
                export function Level1() { return <Level2 /> }
                function Level2() { return <Level3 /> }
                function Level3() {
                    useEffect(() => {
                        const id = setInterval(() => {}, 1000)
                        return () => clearInterval(id)
                    }, [])
                    return <div />
                }
            `,
            'src/Outside.tsx': `
                import { useEffect } from 'react'
                export function OutsidePanel() {
                    useEffect(() => {
                        const id = setInterval(() => {}, 1000)
                        return () => clearInterval(id)
                    }, [])
                    return <div />
                }
            `,
        })

        expect(analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT, { enabled: false })).toEqual(EMPTY_KEEPALIVE_REPORT)

        // maxDepth: 2 reaches Level1 (1) -> Level2 (2), stopping before Level3 (3)
        const shallow = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT, { maxDepth: 2 })
        expect(shallow.hostedComponents).toBe(2)
        expect(shallow.findings).toHaveLength(0)

        // maxDepth: 3 reaches Level3 and flags it, while never flagging OutsidePanel
        const deep = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT, { maxDepth: 3 })
        expect(deep.hostedComponents).toBe(3)
        expect(deep.findings).toHaveLength(1)
        expect(deep.findings[0].component).toBe('Level3')
        expect(deep.findings[0].keepAliveChain).toEqual(['App (KeepAlive)', 'Level1', 'Level2', 'Level3'])

        // ignoreFiles skips src/Deep.tsx
        const ignored = analyzeKeepAliveLeaks(files, [], EMPTY_REACT_GRAPH_REPORT, { ignoreFiles: ['src/Deep.tsx'] })
        expect(ignored.findings).toHaveLength(0)
    })
})
