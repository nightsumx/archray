# Archray — Agent Development Guide

> **Authoritative Spec**: Read [docs/v1-spec.md](./docs/v1-spec.md) before designing any new rule, pass, or report projection.

## 定位与核心哲学

Archray 是面向**开放世界** TypeScript / React / Electron / Node 仓库的高密度静态架构 X 光机与因果门禁引擎。它融合两条设计主线：

1. **POI 的低熵语义内核**（唯一编译拓扑、α-规范化表达式指纹、R8 封闭边界逃逸污点、R10–R12 零误报冗余/僵尸状态判定、Veto vs Scar 分离）。
2. **Limn 的因果门禁管道**（严格因果序 `1.closure → 6.boundary` + 扩展 `7.tests / 8.structure / 9.scars`、五态门禁 `pass | warn | fail | masked | skip`、局部子树掩码 `masked`、`firstFail`、因果剪枝 `roots` vs `diverged`、按影响排序的 `RootCluster`）。

---

## 五条不可违背的铁律

### 1. 唯一编译拓扑（严禁重复造 AST 轮子）

```
Source Files
  └─► Shared AST Pool (`src/astPool.ts`, parse once)
        └─► Pass 1: SemanticFacts (`src/semanticFacts.ts`, optional `--typed` via `src/typedFacts.ts`)
              └─► Pass 2: Domain Analyzers (只读消费 SemanticFacts + Graph)
                    └─► Pass 3: Pure Gate Engine (`src/gates.ts`, 零 fs, 因果剪枝 + 局部掩码 + RootCluster)
                          └─► Pass 4: Projections (`src/report.ts` L0 胶囊条 / L1–L3 / JSON / Scar Ratchet)
```

- **任何新分析器**必须通过 `getParsedSourceFile` (`src/astPool.ts`) 复用 AST，严禁直接调用 `ts.createSourceFile`。
- **任何跨分析器共享的语义事实**（词法绑定、导入解析、α-指纹 `shapeExpression`、逃逸污点 `EscapeFacts`、CFG `try/finally`/Abort/Gen 守卫、疤痕 `ScarFacts`）一律沉淀在 `src/semanticFacts.ts`，严禁在多个分析器里各自复制 AST 遍历器。
- **门禁判定层 `src/gates.ts` 保持纯函数**（零 `node:fs` 依赖），输入 `ArchReport`、输出 `GateEvaluation`。

### 2. 开放世界诚实原则（零误报靠局部掩码，不靠静默放行）

- Archray 面对的是任意开放世界仓库，不能假设闭世界。
- 凡是命中 R8 逃逸污点（`as any`/`as unknown`、`{ ...store }` 展开、`store[dynamicKey]` 动态下标、`Object.assign/entries/keys`/`Reflect.*`、`globalThis`/`window`、`export let`、或 `--typed` 模式下的 `typed-any-flow`）的状态实体，依赖闭世界完备性的语义规则（如 `redundant-const-state`、`mirrored-derived-state`、`zombie-self-write-state`）：
  - **绝对不得报误报 `fail`**；
  - **也绝对不得静默标 `pass`**；
  - **必须记入 `masked[]` 并诚实上报 `masked: N` 及逃逸原因**（五态里的 `masked ◐`）。

### 3. 因果优先于平铺症状（`firstFail` + `roots` vs `diverged`）

- 不要再把新规则简单塞进 30+ 行的平铺计数表里。每条规则必须归属唯一因果 Gate（`1.closure` 到 `9.scars`）。
- 上游结构病灶（如 `2.topology` 里的文件/符号环、`4.flow` 里的 `reactEffectCycle`）必然诱发下游症状；`gates.ts` 负责把下游伴生项标记为 `isRoot: false`（`divergedFrom`），L0 报告优先展示 `firstFail` 与按 `impact` 排序的 `RootCluster`，引导 AI 先斩根因。

### 4. 三层分层：Veto 缺陷 vs. Advisory 结构复杂度 vs. Scar 熵债疤痕

- **核心缺陷门（1–6 + 7.tests）**：真缺陷、死锁、竞态、泄漏、环、越界、可证明的冗余/僵尸状态。
- **结构复杂度门（8.structure）**：`fanOutExcess`、`cognitiveExcess`、`LCOM4`、`exportSplit`、`reactComponentSplit`。在 `--defects-only` 模式下降为 `warn` 不阻断零缺陷仓库通过，完整模式下纳入严格门禁。
- **疤痕门（9.scars）**：`as-any`、`@ts-ignore/@ts-expect-error`、`eslint-disable`、`@archray-ignore`、`empty-catch` 走单调棘轮（只能降不能升）；**无效的 `@archray-ignore`（`unused-archray-ignore`）直接判定 `fail`**（自我反思纪律）。

### 5. 新增规则准入流程（零误报铁律）

新增任何一条检测规则，必须同时满足：
1. **归属明确**：写清属于哪个 Gate、为何不是已有规则的重复、哪些逃逸边界会将其 `masked`。
2. **双面单测**：同时写正向用例（必命中）与真实边界负向用例（绝不误报，含 R8 逃逸掩码用例）。
3. **真实仓库回归**：改动完成后必须跑 `bun run prepublishOnly`（全量构建 + `tsc --noEmit` + 全量 vitest），并用真实多仓样本核验 **0 误报** 与 L0 信息密度。外部被扫仓库一律只读，是**探针不是病人**——发现误报只修 Archray 本体。

---

## 常用开发与验证命令

```bash
bun run typecheck       # 严格类型检查
bun run test            # 全量 vitest 单测
bun run build           # 构建 dist + 类型声明
bun run prepublishOnly  # 完整发布前验证（build + typecheck + test）
bun src/bin.ts --fast --gates --defects-only   # 自检（因果门禁面板，零缺陷模式）
bun src/bin.ts --fast --scars                  # 自检（疤痕与无效 ignore 盘点）
```
