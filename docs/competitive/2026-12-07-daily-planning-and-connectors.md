# 每日规划与连接器竞品对照 — 2026-12-07

范围：Today AI、Sunsama、Akiflow、Motion、Reclaim.ai。目标不是抄功能清单，而是回答三个问题：

1. 用户每天打开产品时，第一屏必须回答什么？
2. 连接器在界面里应该长什么样，才让人相信它真的连着外部世界？
3. Daythread 应该学什么、明确不学什么？

数据来源为各产品官网公开页面（链接见文末），**未做**付费试用、移动端实测、API 逆向。评分是「按官网自述 + 界面截图推理」，不是 benchmark。

---

## 1. 五条产品路线

| 产品 | 一句话定位 | 核心仪式 | 连接器角色 |
|---|---|---|---|
| **Today AI** | “Your personal assistant that actually knows you — and acts before you ask.” | 早晨 brief、Memories、主动建议 | 日历/邮件/笔记/文件/消息，作为“生活上下文” |
| **Sunsama** | “Start Calm. Stay Focused. End Confident.” | 每日规划 → timebox → focus → daily shutdown | 把 Asana/Jira/Gmail/Slack 的任务拉进一个今日列表 |
| **Akiflow** | “One app for tasks & calendars powered by AI.” | Universal Inbox → plan → time-block | 双向同步，邮件/Slack 消息一键变任务 |
| **Motion** | “AI Employees” + AI Projects/Tasks/Calendar/Docs | 自动排程 + 项目/任务/文档一体 | 项目工具与日历作为自动排程的输入 |
| **Reclaim.ai** | “#1 AI calendar for work.” | 设定 Focus Time 目标，AI 持续防守日历 | 日历、任务、Slack 状态、会议工具 |

> 结论先行：**Today AI 定义“主动上下文”，Sunsama 定义“每日仪式”，Akiflow 定义“统一收件箱”，Motion/Reclaim 定义“自动排程”。Daythread 不应同时做四个平台，而应把四者压缩成一条“今天”的决策链。**

---

## 2. 第一屏：用户到底需要看到什么

### Today AI

官网首屏同时给出：时间（8:00 Morning Brief）、身体信号（睡眠/HRV/步数/心率恢复）、当天最重要的设计任务、下一次旅行、以及“今天想让我先帮你做什么”的输入框。它不是任务列表，而是**“今天的上下文 + 一个可执行焦点”**。

可学：
- 第一屏必须有一个**具体到可以立刻开始**的焦点，而不是“你有 12 个任务”。
- 上下文（日程、邮件、记忆）要和焦点并置，让用户知道“为什么是这件事”。
- 主动建议是**一句话 + 一个动作**，不是一张建议列表。

不学：
- 健康数据、旅行计划等生活全量上下文，超出 Daythread “可审计个人 agent”的边界。
- “acts before you ask” 的无确认执行；Daythread 的不可逆动作必须过审批。

### Sunsama

首屏是“Today 任务列表 + 右侧日历”。任务可以被拖到日历上 timebox；底部有 daily shutdown。它的核心不是 AI，而是**每天两次仪式**：早上规划、晚上收尾。

可学：
- Today 页面需要明确的“计划 / 执行 / 收尾”三段节奏。
- 日历和任务是同一张画布：用户不需要在两个页面之间猜“今天还剩多少时间”。
- Shutdown review 是留存钩子：今天没做完的事要有一个体面的去处。

不学：
- 强制拖拽 timebox；Daythread 的本地优先 + 键盘/无 JS 路径要求所有操作都能用表单完成。
- 大量第三方任务源的双向写回；Daythread 先把“读”做可信，“写”走审批。

### Akiflow

首屏是 Universal Inbox + One Calendar。任何来源的任务先进入一个收件箱，再被 plan 到日历。它把“捕获”和“规划”分开，避免用户在 12 个 app 之间切换。

可学：
- **统一收件箱**是 Daythread Inbox 的正确抽象：approval / conflict / commitment / task 都是“需要你决策的一件事”。
- 每个条目必须显示来源、类型、下一步动作；不要只显示标题。
- 连接器页面应该像“目录”，而不是配置文件。

不学：
- 以“双向同步所有工具”作为卖点；Daythread 的连接器必须先证明 scope 最小、token 本地加密、每次同步可审计。
- 用 AI 自动给任务归类后直接写回；Daythread 的自动分类只能作为建议。

### Motion / Reclaim

两者都把“日历”当作执行面：任务不是躺在列表里，而是被排进空闲时间。Reclaim 进一步把 Focus Time、Habit、Buffer、Meeting 都做成可自动防守的日历事件。

可学：
- Daythread 的 Today 应该显示“下一个时间块”，而不只是“下个会议”。
- 自动排程必须可解释：为什么放这里、挤掉了什么、用户能否一键撤销。
- “防守时间”比“增加任务”更接近用户的真实痛点。

不学：
- 黑箱自动改日历；Daythread 的写操作必须走 approval + ledger。
- 团队级 workforce analytics；不是个人本地 agent 的核心。

---

## 3. 连接器：从“配置项”变成“可信的产品表面”

五个产品都把连接器放在显眼位置，但成熟度不同：

- **Sunsama/Akiflow**：连接器是任务来源。页面按工具分组，显示 logo、同步方向、最后同步时间；失败时给“Reconnect”。
- **Motion/Reclaim**：连接器是排程输入。Google/Outlook 日历是必选，其他任务工具是可选；OAuth 失败会直接阻断排程并给出修复入口。
- **Today AI**：连接器是“生活上下文”。官网只给类别（calendar、mail、notes、files、messaging、project tools），强调“a growing connector ecosystem”，但没有公开目录细节。

Daythread 当前实现的取舍：

| 维度 | 竞品常见做法 | Daythread 选择 |
|---|---|---|
| 授权 | 浏览器 OAuth，token 存服务端 | 浏览器 OAuth（PKCE + state），token 存本地加密 vault |
| 目录 | 大量 provider，按类别分组 | 10 个真实/demo provider，按 Needs attention / Connected / Available / Demo 分组 |
| 图标 | 第三方 logo/CDN | 内联 SVG 品牌标记，无第三方请求 |
| 同步反馈 | “Last synced 2m ago” | Last sync + Stored + 最近 3 条同步条目 + 一次性 flash |
| 失败处理 | Reconnect 按钮 | Retry sync / Re-authorize / Disconnect，错误原文保留 |
| 权限 | 一次授权拿全部 scope | 每个 connector 声明最小 scope，页面显示 scope 数 |
| 审计 | 少见 | 每次 sync 是 run，连接/断开写 audit |

**关键判断：连接器页面的信任感来自“可验证的细节”，不是 logo 数量。** 用户需要看到：

1. 这个 provider 现在是什么状态（available / connected / error）。
2. 上次同步是什么时候，拉到了什么。
3. 用了哪些 scope，token 在哪里。
4. 失败时下一步点哪里。
5. 如何撤销。

Daythread 的卡片按这五件事组织，logo 只是识别入口。

---

## 4. 对 Daythread 的具体改造

已落地：

- **Today**：左侧“今天的时间线 + 下一个日程”，右侧“Do this next”唯一焦点 + `needs you / open tasks / runs` 三个计数。删除了与 Inbox 重复的建议面板。
- **Inbox**：approval / conflict / commitment / task 四类统一队列；筛选后空状态会说明“当前筛选没有条目”，并给“Show all N open items”。
- **Tasks**：New task → Overdue / Today / Upcoming / Someday / Done；每条任务可展开编辑标题和 due；完成/重开都是一次 POST。
- **Connections**：真实 OAuth 授权、Sync now、Retry、Re-authorize、Disconnect；卡片显示品牌图标、状态、Last sync、Stored、Actions、Scopes、最近 3 条同步条目；未配置 client id 时给可复制命令。
- **视觉**：内联 SVG 图标集（导航 11 项 + 连接器品牌标记）；无第三方字体/CDN；所有 meter 用原生 `<progress>`；390px 无横向溢出。

下一步（按价值排序）：

1. **Timeline 时间块**：把 Today 的 agenda 从“列表”升级为“可用时间 + 已占用时间”，但不做黑箱自动排程。
2. **Shutdown review**：每天结束时把未完成任务、未处理 Inbox、今天的 run 汇总成一页，允许一键顺延或关闭。
3. **连接器详情页**：每个 connector 一个只读详情页，显示 scope、最近 N 条同步记录、失败原因、token 过期时间。
4. **写操作审批**：连接器的 create/send 类 action 必须走 approval，而不是直接调用。
5. **真实 provider 验收**：用真实 Google/Feishu client id 跑通 OAuth → sync → Today 出现真实日程 → 断开后 token 删除。

---

## 5. 明确不做的四件事

1. **不做“全生活上下文”**：健康、旅行、家庭日程不是 Daythread 的核心；接入它们会稀释“可审计个人 agent”的定位。
2. **不做无确认的主动执行**：Today AI 的“acts before you ask”是它的卖点，但不是 Daythread 的安全边界。
3. **不做团队 analytics / workforce dashboard**：Reclaim/Motion 的企业向能力与本地个人 agent 的成本结构冲突。
4. **不做连接器数量竞赛**：先把 Google Calendar / Gmail / Microsoft 365 / Feishu / Lark 的读写路径做可信，再扩目录。

---

## 6. 评分（1–5，按官网自述 + 界面推理）

| 轴 | Today AI | Sunsama | Akiflow | Motion | Reclaim | Daythread |
|---|---|---|---|---|---|---|
| 第一屏焦点 | 5 | 4 | 4 | 4 | 3 | 4 |
| 每日仪式 | 4 | 5 | 4 | 3 | 3 | 3 |
| 统一收件箱 | 3 | 4 | 5 | 3 | 2 | 4 |
| 自动排程 | 3 | 3 | 4 | 5 | 5 | 1（刻意） |
| 连接器可信度 | 2（目录未公开） | 4 | 4 | 3 | 4 | 4 |
| 本地/隐私 | 1 | 1 | 2 | 1 | 2 | 5 |
| 可审计/可撤销 | 1 | 1 | 1 | 1 | 2 | 5 |
| 首次价值 | 4 | 5 | 4 | 4 | 5 | 2 |

> Daythread 的短板不是 UI，而是“首次价值”：新装用户必须先理解 local-first / approval / ledger，才能感受到价值。Demo connector 和 Today 焦点卡是当前的缓解手段，但还需要一个 60 秒内可完成的“第一次同步 → 看到真实日程”路径。

---

## 7. 来源

- Today AI: <https://today.ai/>
- Sunsama: <https://www.sunsama.com/>
- Akiflow: <https://akiflow.com/>
- Motion: <https://www.usemotion.com/>
- Reclaim.ai: <https://reclaim.ai/>

Written-by: Daythread Product。证据为 2026-12-07 抓取的官网公开页面；未做付费试用与移动端实测。
