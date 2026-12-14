# archray

**TypeScript 代码库的架构 X 光机与因果门禁引擎。**

传统 Linter 一次只看一个文件，AI 编程 Agent 一次也只改一个文件——谁都看不到全局依赖图、开放世界状态语义、React Fiber 陷阱，以及悄悄把仓库拖成毛线团的运行时缺陷。

`archray` v1.0 通过三段式编译器流水线在单次共享 AST 解析中透视整个 TypeScript / React / Electron / Node 仓库，输出单行因果门禁胶囊条、按影响排序的根因聚类、`L0 -> L1 -> L2 -> L3` 四级渐进下钻与零误报 CI 门禁。

[English](./README.md) · [v1.0 架构规范 (`docs/v1-spec.md`)](./docs/v1-spec.md) · [Agent 开发指南 (`AGENTS.md`)](./AGENTS.md)

```text
$ npx archray --fast --gates --defects-only
Archray Causal Gate Dashboard (3120ms, mode: defects-only)
Gates: 1.closure ○ → 2.topology ✓ → 3.state ✗(2r,1m) → 4.flow ✓ → 5.lifecycle ✓ → 6.boundary ✓  |  7.tests ✓  8.structure ⚠(12)  9.scars ⚠(3)
First fail: 3.state (State Semantics) — 2 root(s), 0 diverged, 1 masked
```

> 五态符号：`✓` 通过 · `✗` 失败（`Nr` 根因、`Nd` 伴生、`Nm` 掩码）· `⚠` 建议/告警 · `◐` 局部掩码 · `○` 跳过。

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

## v1.0 架构：三段式编译器 + 多视图投影

```text
Source Files
  └─► Shared AST Pool（全仓只解析一次，支持内容哈希缓存）
        ├─► Pass 1: SemanticFacts
        │     • 词法作用域与导入绑定、α-规范化表达式指纹 shape()
        │     • R8 开放世界逃逸污点（as-any、展开、动态下标、Reflect、globalThis、export let）
        │     • 词法精确疤痕盘点（as-any、@ts-ignore、eslint-disable、@archray-ignore、empty-catch）
        │     • 可选 --typed TypeScript TypeChecker 增强（捕获类型级 any 逃逸，默认 0 开销）
        ├─► Pass 2: 开放世界语义检查 & 领域分析器
        │     • POI 开放世界语义规则：R11a redundant-const-state、R11b mirrored-derived-state、
        │       zombie-self-write-state、R10 duplicate-derived-formula、R12 identity-wrapper-hook
        │     • 命中 R8 逃逸的实体自动局部掩码（绝不误报 fail，也绝不静默 pass——诚实计数 masked: N）
        │     • 统一 State IR（React 19、Zustand v5、Jotai、Recoil、Valtio、TanStack Query、SWR、MobX、Redux/RTK、Next.js RSC/SSR）
        │     • 全局拓扑与运行时分析器（边界/分层、循环依赖、启动泄漏、异步竞态、生命周期与 IO 容错）
        └─► Pass 3: 纯函数因果 6+3 门禁引擎（零 I/O）
              • 6 道核心缺陷门：1.closure → 2.topology → 3.state → 4.flow → 5.lifecycle → 6.boundary
              • 3 道扩展门：    7.tests   8.structure   9.scars
              • 跨门因果剪枝（roots vs diverged）、按 impact 排序的 RootCluster、firstFail、无效 @archray-ignore 一票否决
              └─► Pass 4: 视图投影 —— L0 因果胶囊条、L1–L3 下钻、--gates、--scars、JSON 与疤痕棘轮
```

### v1.0 核心特性

- **因果优先，告别平铺告警墙**：上游病灶（如 `2.topology` 中的依赖环、`4.flow` 中的 Effect 反馈环）会自动把同文件/同组件的下游伴生告警标为 `diverged`，优先输出 `First fail:` 与按影响排序的 `RootCluster`，让人和 AI 先斩根因。
- **开放世界诚实原则（零误报靠局部掩码）**：面对任意开放世界 TypeScript 仓库，凡是命中 R8 逃逸污点（`as any`、对象展开、动态键访问、`Object.entries`/`Reflect`、`globalThis`、`export let` 或 `--typed` 类型级 `any` 流入）的状态实体，闭世界规则一律执行**局部掩码（`◐`）**并附带精确逃逸原因——绝不误报 `fail`，也绝不粉饰成 `pass`。
- **缺陷、结构复杂度与熵债疤痕三层分离**：核心门（`1..6`）+ `7.tests` 专抓真实线上缺陷；`8.structure` 管复杂度与耦合预算（`--defects-only` 下降为 `⚠ warn`）；`9.scars` 单调追踪所有豁免疤痕，并对过期的无效 `@archray-ignore` 直接判 `fail`。
- **为 AI 自主重构闭环设计**：内置改前契约简报（`--guard`）、无实现细节的模块基因蒸馏（`--distill`）、代际晋级门禁（`--compare`）、防糊弄 Diff 审计（`--diff`）与零工作区污染的增量变异测试（`--mutation`）。

## 常用命令

```bash
# v1.0 因果门禁与疤痕盘点
archray --gates                  # 完整 6+3 因果门禁面板、First fail、根因聚类与 R8 掩码原因
archray --gates --defects-only   # 退出码仅由核心缺陷门（1..6）+ 7.tests + 无效 @archray-ignore 决定
archray --scars                  # 词法精确疤痕盘点 + 无效 @archray-ignore 自检
archray --typed --gates          # 开启可选 ts.TypeChecker 通道，检测类型级 R8 逃逸污点

# 四级渐进下钻（L0 -> L1 -> L2 -> L3）
archray                          # L0 极简全局概览 + 因果胶囊条（有违规退出码为 1）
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
archray --rule <name>            # 按单条规则切片（如 poiSemantic、state-ir、frontend、ioResilience）
archray --trace-path <A> <B>     # 查两文件间最短依赖链
archray --trace-dep <pkg>        # 查某个 npm 包的全仓引用点
archray --ratchet                # CI 单调不回退门禁
archray --auto-ratchet           # 改善时自动压低基线，回退直接失败
```

### 常用参数

| 参数 | 说明 |
|---|---|
| `--gates` | 显示 6+3 因果门禁面板、`First fail:`、按影响排序的 `RootCluster` 与 R8 掩码明细 |
| `--scars` | 显示词法精确的熵债疤痕清单（`as-any`、`ts-suppress`、`lint-suppress`、`archray-ignore`、`empty-catch`），无效 `@archray-ignore` 直接判失败 |
| `--typed` | 按需启用 `tsconfig.json` 的 `ts.TypeChecker` 通道，补齐类型级 R8 逃逸污点 |
| `--defects-only` | 退出码严格由核心缺陷门（`1..6`）+ `7.tests` + `unused-archray-ignore` 决定，`8.structure` 降为建议型 `warn` |
| `--preset balanced\|strict` | 规则严格度档位（默认 `balanced`） |
| `--strict` | 等价于 `--preset strict` |
| `--verbose`, `-v` | 显示完整指标表与架构契约 |
| `--radar` | 显示建议型诊断雷达、React/展开复杂度与逻辑克隆 |
| `--fast` | 跳过 Knip 死代码扫描（`1.closure` 标为 `○ skip`） |
| `--json` | 输出 JSON（包含 `semanticFacts`、`poiSemantic`、`scars` 与 `gates`） |
| `--config, -c <path>` | 指定 `archray.config.ts/.mts/.mjs/.js/.json` 路径 |
| `--cwd <dir>` | 指定目标仓库目录 |
| `--no-cache` | 跳过内容哈希 AST 缓存 |

## 6+3 因果门禁一览

| # | 门禁 | 层级 | 检测覆盖 |
|---|---|---|---|
| **1** | `closure` | 核心 | `deadFiles`、`deadDeps`、`deadExports`、`deadTypes`、`duplicateExports`（`--fast` 下 `○ skip`）与 R8 逃逸污点统计 |
| **2** | `topology` | 核心 | 进程/区域边界、单向分层、Feature 胶囊隔离、跨模块重导出、静态/动态文件环、符号环与模块环、启动期重型泄漏、死 IPC/RPC 契约 |
| **3** | `state` | 核心 | 多写者共享/React 状态、宽 Store 订阅、响应式写入风暴与广播风暴，以及 **POI 开放世界语义检查**（`redundant-const-state`、`mirrored-derived-state`、`zombie-self-write-state`、`duplicate-derived-formula`、`identity-wrapper-hook`）与 R8 局部掩码 |
| **4** | `flow` | 核心 | React Effect 反馈环、Effect 派生状态、渲染/协调 Bug、Memo 稳定性泄漏、Effect 并发与清理隐患、前端性能与分包问题，以及生态专项（**Zustand v5**、**Jotai/Recoil/Valtio**、**TanStack Query/SWR**、**MobX/Redux RTK**、**Next.js RSC/SSR**） |
| **5** | `lifecycle` | 核心 | 监听器/流/Socket/定时器销毁泄漏、Promise 门控毒化、异步陈旧写竞态与缺 `AbortSignal`、KeepAlive 隐藏视图后台泄漏 |
| **6** | `boundary` | 核心 | IO 容错（原子写、`fetch` 超时、`spawn` 错误处理、`JSON.parse`/流防护）与平台/安全红线（`unsafe-basename-join`、`unsafe-shell-spawn`、`unvalidated-open-external`、`hardcoded-secret-fallback`） |
| **7** | `tests` | 扩展 | 测试与 CI 可移植性卫生（`rmSync` 重试、git 身份、本地时区、固定 sleep；0 测试文件时 `○ skip`） |
| **8** | `structure` | 扩展 | `fanOutExcess`、`cognitiveExcess`、`containerSplit`（LCOM4）、`exportSplit`、`reactComponentSplit`（`--defects-only` 下为 `⚠ warn`，完整模式下阻断） |
| **9** | `scars` | 扩展 | 单调追踪显式逃逸口（`as-any`、`ts-suppress`、`lint-suppress`、`archray-ignore`、`empty-catch`）；**无效的 `@archray-ignore` 直接判 `fail`** |

## 预设与行内豁免

- **`balanced`（默认）**：保留全部架构规则、语义缺陷、React 致命陷阱、安全/崩溃红线、竞态与泄漏检测，默认关闭 4 项高体量加固检查（`checkFloatingThen`、`checkModuleCache`、`checkNonUniqueAtomicTmp`、`checkRmRetry`），老仓库接入即获高信噪比。
- **`strict`**：开启全量加固与卫生检查（`--strict` 或 `preset: 'strict'`）。

确属有意为之的特例可用行内注释豁免并说明原因（过期的 `@archray-ignore` 会被第 9 道门自动抓出）：

```ts
// archray-ok: bounded by fixed 3-language grammar set
// @archray-ignore: redundant-const-state — setter injected at runtime via test harness
```

## 自定义架构契约（`archray.config.ts`）

在仓库根目录放置 `archray.config.ts`，声明进程边界、单向分层、禁用外部包与预设档位（可参考 Archray 自身用于自举护航的 [`archray.config.ts`](./archray.config.ts)）：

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

## 性能与文档

全局分析器共用单次 `ts.SourceFile` AST 解析池（`astPool`）与跨次内容哈希缓存，运行时唯一外部依赖仅为 `typescript`。在真实 944 文件 / 8,305 符号 / 404 测试文件的 Electron + React 仓库中，`strict` 预设全量 `--fast` 扫描仅需 **~4–8 秒**（兼容 Node.js ≥ 20 与 Bun）。

- 完整架构规范：[`docs/v1-spec.md`](./docs/v1-spec.md)
- 贡献者与 AI Agent 五大铁律：[`AGENTS.md`](./AGENTS.md)
- Archray 自检架构契约：[`archray.config.ts`](./archray.config.ts)

## License

MIT
