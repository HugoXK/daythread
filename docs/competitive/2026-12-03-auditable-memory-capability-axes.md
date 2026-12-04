# 可审计记忆的能力轴对照 — 2026-12-03

范围：Daythread 的「可审计、local-first、个人 agent」定位，与两个参照产品（Obsidian、Logseq）和一个直接相邻威胁（Letta）按能力轴对照。**不列功能清单**，只回答「谁在哪个轴上更强、为什么、我们要不要跟」。

数据来源限于三个官网页面（下文逐条标注）。**未做**：付费页/定价页、动手试用、基准测试、MCP 生态盘点（`web_fetch modelcontextprotocol.io` 与 `docs.logseq.com` 均 fetch failed）。所有评分是「按官网自述 + 能力轴推理」，不是实测，标 `(官网自述)` 的都未验证。

---

## 1. 被对照者

| 产品 | 类型 | 官方自述（逐字摘） |
|---|---|---|
| Obsidian | 参照：local-first 笔记生态 | “Obsidian stores notes privately on your device, so you can access them quickly, even offline. No one else can read them, not even us.”；“Obsidian uses open file formats, so you're never locked in.”；Sync 为 end-to-end encryption，含“one year of version history for every note” ([obsidian.md](https://obsidian.md/)) |
| Logseq | 参照：开源隐私优先知识库 | “A privacy-first, open-source platform for knowledge management and collaboration.” ([github.com/logseq/logseq](https://github.com/logseq/logseq)) — 仅拿到仓库一句话描述，功能未核 |
| Letta | 直接威胁：有状态 agent 记忆平台 | “Platform for stateful agents: AI with advanced memory that can learn and self-improve over time.”；首页研究列表含 “Context Repositories: Git-based Memory — A rebuild of how agent memory works, using programmatic context management and **git-based versioning**.”（2026-02）([letta.com](https://www.letta.com/)、[仓库](https://github.com/letta-ai/letta)) |

## 2. 能力轴评分（1–5，5 最强；括号内是判据）

| 轴 | Daythread | Obsidian | Logseq | Letta |
|---|---|---|---|---|
| 信任（能否自证） | 5 设计意图：stdlib、零依赖、ledger 哈希链，离线可复核 | 3 开源可查，但核心为闭源二进制+同步服务 | 4 开源（仓库自述 open-source） | 2 平台+云 API，自述以能力为主，非可验证性 |
| 首次价值 | 2 demo 级，需读文档 | 5 下载即用 | 3 需配置 | 3 `npm i -g @letta-ai/letta-code` 即用，但要接模型 |
| 组合性 | 3 显式接口+连接器，广度刻意小 | 5 插件生态（“thousands of plugins and our open API”） | 3 插件生态，规模未核 | 4 平台化，模型/工具可插 |
| 隐私 | 5 核心零网络、数据在本地 | 4 本地存储+E2E 同步 | 4 隐私优先（自述） | 1–2 平台型，记忆在服务端（推断，未核） |
| 可逆 | 5 导出+回滚是设计前提 | 4 开放格式+一年版本史 | 3 文件化，未核版本史 | 4 Git-based memory（自述），方向撞我们 |
| 成本 | 5 零依赖、零服务费 | 3 免费但有付费 Sync/Publish | 5 免费开源 | 2–3 平台定价未核 |

> 评分口径：Obsidian/Logseq 在「首次价值/组合性」上显著强于我们，这是现实，不粉饰；我们在「信任/隐私/可逆/成本」四项的结构性优势来自**实现约束**（stdlib、核心零网络），而不是功能多。

## 3. 相邻威胁：Letta 的 git-based memory 打在哪儿

- 它把「记忆版本化」从我们独占的审计叙事，变成平台的一个子特性（2026-02 已公开）。一旦「可回溯记忆」成为 agent 平台的标配，Daythread 的差异化不能停在「我们也有版本」。
- 但它的可逆性服务的是**平台内**的实验回滚；我们服务的是**第三方离线复核**（拿到导出就能独立验证哈希链，不需要信任 Daythread 或 Letta）。这条差异是可辩护的，但必须被证明——目前只有设计意图，缺一份「导出→离线验证」的对外可执行样例。
- 因此建议的护城河不是更多记忆能力，而是**可验证包络（verifiable envelope）**：导出格式 + 独立校验器 + 明确的不变量清单。

## 4. Capability thesis

**主张**：Daythread 的护城河是「可被外部独立验证的本地 agent 记录」，判据是——第三方只拿到导出物和一份不变量清单，就能离线重算出同一条哈希链并给出通过/不通过，全程不需要信任我们。

四检验：
- **用户任务**：需要一个"事后能自证没被改过、也没偷偷联网"的个人 agent；这是审计/合规/信任场景的真实任务，不是功能愿望。
- **复利**：每新增一个工具/连接器，只要纳入同一 ledger 与不变量清单，可验证性就复利增长；不依赖模型能力提升。
- **防御**：平台型对手（Letta 等）能做版本化，但难做「不信任厂商的离线复核」，因为那会削弱其服务端叙事；这是结构性而非努力型防御。
- **边界**：不做记忆智能（抽取/推理质量让给平台），不做插件生态广度；只做「能被别人验证」这一件事。越界即失去成本与信任优势。

止损条件（写死，避免自欺）：
1. 若连续两个版本周期内无法交付「导出→离线验证」的可执行样例，则 thesis 降级为「内部审计工具」，不再对外主张可验证性。
2. 若为了可验证性必须引入第三方依赖或联网校验，则该轴作废（违反核心约束，成本优势同时消失）。
3. 若对手公开提供同等离线校验且不要求其服务，则改为在其格式上做互操作，而不是重复造。

## 5. 对当前队列的含义

- 支持 `#57`（哈希链审计日志 + 可验证导出）继续按 P1 推进：它就是 thesis 的落地点。
- 支持 `#58` 的并行/预算边界卡（A/B/C 三张待建）优先于任何"记忆能力"扩张：预算与步数不透明会直接摧毁可验证叙事。
- 反对现在做「记忆智能/抽取质量」类投入：那是 Letta 的主场，按四检验的「边界」条不成立。

---

Written-by: Daythread Product。证据为三个官网页面（链接见上），无实测；`Not run: 定价页、动手试用、MCP 生态盘点（fetch failed）`。
