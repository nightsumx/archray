# archray

**TypeScript 代码库的架构 X 光机。**

传统 Linter 一次只看一个文件，AI 编程 Agent 一次也只改一个文件——谁都看不到全局依赖图、React Fiber 陷阱、跨文件状态写入、以及悄悄把仓库拖成毛线团的运行时缺陷。

`archray` 在一次共享 AST 解析中透视整个 TypeScript / React 仓库，提供 `L0 -> L1 -> L2 -> L3` 四级渐进下钻与零噪音 CI 门禁。

[English](./README.md)

```text
$ npx archray --fast
archray: 944 files, 8305 symbols, 404 test files (3901ms, fast/no-knip, preset: strict)
PASS: zero architecture & defect violations.
```

## 安装

```bash
npm i -D archray
# 或
bun add -d archray
```

零配置直接试用（自动探测源码根目录并读取 `tsconfig.json` 的路径别名）：

```bash
npx archray
```

## 为什么做 archray

- **默认安静，出事直给**：全绿时只输出 2 行回执；有违规时只打印 `> 0` 的指标并附带前 5 条 `file:line` 精准坐标，不刷屏 35 行全 0 表格，建议型雷达默认折叠（需要时加 `--radar` / `--verbose`）。
- **基于统一 State IR 的 React 生态一等公民**：将 **React 19**（`useState`/`useRef`/`useEffect`）、**Zustand v5**、**Jotai**、**Recoil**、**Valtio**、**TanStack Query**、**SWR**、**MobX**、**Redux / RTK** 以及 **Next.js App Router（RSC / SSR）** 归一化进同一张跨文件 Function–State 图（按 `import` 门控、未用近 0ms 开销）。自动打通跨库响应式反馈环、混用状态库的组件 LCOM4 聚类、不稳定 selector 死循环崩溃、渲染期建 atom/派生环、`queryKey` 漏依赖、漏包 `observer()`、`await` 后未包 `runInAction`、RSC 服务端密钥泄漏进 `'use client'`，并在 `L2`/`L3`/`--guard`/`--distill`/`--rule state-ir` 中直接透视全仓读写面。
- **专抓真实线上炸点，不管代码风格**：所有全局运行时检测器均从真实线上 Bug 提炼——启动期误拉重型依赖、未批处理的状态写入风暴、跨进程/前后端死契约（IPC/RPC 孤儿端点）、异步竞态覆写、阻断进程退出的 keepalive 句柄、事件监听与流生命周期泄漏、原子写与 IO 容错、以及零误报安全红线（`unsafe-basename-join`、`unsafe-shell-spawn`、`unvalidated-open-external`、`hardcoded-secret-fallback`）。
- **为 AI 自主重构闭环设计**：内置改前契约简报（`--guard`）、无实现细节的模块基因蒸馏（`--distill`）、代际晋级门禁（`--compare`）、防糊弄 Diff 审计（`--diff`）、以及零工作区污染的增量变异测试（`--mutation`）。

## 常用命令

```bash
# 四级渐进下钻（L0 -> L1 -> L2 -> L3）
archray                          # L0 极简全局概览（有债退出码为 1）
archray <dir>                    # L1 目录/模块视图
archray <file>                   # L2 单文件函数-状态解剖 + Store 透视
archray <file>:<line>            # L3 符号级反演（调用方、被调方、读写者）
archray <file>::<symbol>         # L3 按符号名反演

# AI 重构与验收闭环
archray --guard <file>           # 改前简报：契约、高危点、克隆兄弟、精确测试命令
archray --distill <dir|file>     # 蒸馏无实现细节的基因规格，用于洁净室重写
archray --compare HEAD <dir> --run-tests  # 代际晋级门禁（PROMOTE / HOLD）
archray --diff [base]            # 防弱化 Diff 审计（抓删断言、放宽 matcher、洗复杂度）
archray --mutation [base|file]   # 零工作区污染的增量变异测试

# 链路追踪与 CI 门禁
archray --rule <name>            # 按单条规则切片（如 state-ir、frontend、ioResilience、lifecycleLeak）
archray --trace-path <A> <B>     # 查两文件间最短依赖链
archray --trace-dep <pkg>        # 查某个 npm 包的全仓引用点
archray --ratchet                # CI 单调不回退门禁
archray --auto-ratchet           # 改善时自动压低基线，回退直接失败
```

### 常用参数

| 参数 | 说明 |
|---|---|
| `--preset balanced\|strict` | 规则严格度档位（默认 `balanced`） |
| `--strict` | 等价于 `--preset strict` |
| `--verbose`, `-v` | 显示完整指标表与架构契约 |
| `--radar` | 显示建议型诊断雷达、React/展开复杂度与逻辑克隆 |
| `--fast` | 跳过 Knip 死代码扫描（仅跑图与 AST 检测器） |
| `--json` | 输出 JSON |
| `--config, -c <path>` | 指定 `archray.config.ts/.js/.json` 路径 |
| `--cwd <dir>` | 指定目标仓库目录 |
| `--no-cache` | 跳过内容哈希 AST 缓存 |

## 检测覆盖

| 维度 | 核心能力 |
|---|---|
| **架构与依赖图** | 进程/区域边界、单向分层、Feature 胶囊隔离、静态/动态循环依赖、符号环、模块环、LCOM4 低内聚容器拆分、多写者共享状态、认知与展开复杂度、高扇出 Hub、过浅目录、逻辑克隆、Knip 死代码 |
| **React 与生态一等公民** | Fiber 渲染树与 Hook/组件内聚度（LCOM4）、渲染期副作用、嵌套组件定义、跨层 Prop Drilling；**Zustand v5** 不稳定 selector 死循环崩溃；**Jotai / Recoil / Valtio**（渲染期建 atom、跨文件派生环、无淘汰 `atomFamily`、Recoil 重复 key、Valtio 读原始 proxy / 改 snapshot / 漏取消订阅）；**TanStack Query / SWR**（渲染期 `new QueryClient`、`queryKey`/`useSWR` 漏依赖、`useEffect` 镜像 data、忽略 `AbortSignal`）；**MobX / Redux RTK**（组件漏包 `observer`、reaction 泄漏、`await` 后无 `runInAction`、computed 副作用、`useSelector` 返回新引用、reducer 外直接改 state）；**Next.js / RSC / SSR**（Server Component 调客户端 Hook/DOM、服务端模块泄漏进 `'use client'` 依赖链、客户端漏 `NEXT_PUBLIC_` 前缀、SSR 模块级可变全局状态） |
| **全局运行时与可靠性** | 启动期重型同步泄漏、状态写入风暴、跨端死 IPC/RPC 契约、异步竞态与缺 `AbortSignal`、未 `unref()` 的定时器/句柄、事件监听与流/Server 生命周期泄漏、原子写与 IO 容错、零误报安全红线 |
| **验证与测试卫生** | 黑盒种子测试可移植性分级、未测 CRAP 热点、低信号/弱化测试、测试脆弱项（`rmSync` 重试、git 身份、时区日期、固定 sleep）、Diff 防糊弄审计、增量变异测试 |

## 两档预设：`balanced` 与 `strict`

- **`balanced`（默认）**：保留全部架构规则、React 致命陷阱、安全/崩溃红线、竞态与泄漏检测，默认关闭 4 项高体量加固类检查（`checkFloatingThen`、`checkModuleCache`、`checkNonUniqueAtomicTmp`、`checkRmRetry`），老仓库接入直接高信噪比。
- **`strict`**：开启全量加固与卫生检查。通过 `--strict` 或在 `archray.config.ts` 中配置 `preset: 'strict'` 启用。

确属有意为之的特例可用行内注释豁免并写明原因：

```ts
// archray-ok: bounded by fixed 3-language grammar set
```

## 自定义架构契约（`archray.config.ts`）

在仓库根目录放置 `archray.config.ts`，声明进程边界、单向分层、禁用外部包与预设档位：

```ts
import { defineConfig } from 'archray'

export default defineConfig({
    preset: 'balanced',
    roots: ['shared', 'src', 'server'],
    baselineFile: '.archray-baseline.json',
    boundaries: [
        { from: 'shared', allow: [] },
        { from: 'client', deny: ['server'] },
        { from: 'server', deny: ['client'] },
    ],
    forbiddenExternalImports: [
        {
            fromPrefix: 'server/headless/',
            packages: ['electron'],
            fix: 'Keep headless runtime free of Electron GUI imports.',
        },
    ],
})
```

## 性能

全局分析器共用单次 `ts.SourceFile` AST 解析池（`astPool`）与跨次内容哈希缓存，运行时唯一外部依赖仅为 `typescript`。在真实 944 文件 / 8,305 符号 / 404 测试文件的 Electron + React 仓库中，`strict` 预设全量 `--fast` 扫描仅需 **~4–8 秒**（兼容 Node.js ≥ 20 与 Bun）。

## License

MIT
