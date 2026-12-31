<div align="center">

[English](README.md) | **简体中文**

# grokbot-link — Grok Bot MCP 服务器、CLI 与本地控制面

**grokbot-link** 是一款开源（Apache-2.0）、零运行时依赖的 **Grok Bot MCP** 服务器、**Grok Bot CLI** 与 **DS-Bot 1:1 控制面**（基于 Model Context Protocol `2025-03-26`）。它通过统一本地控制面与 L0–L5 多传输自动路由，将 **Google Antigravity**、**Claude Code**、**OpenAI Codex**、**Cursor** 和 **VS Code** 安全接入 Grok Bot，提供 **`23` 个客户端 MCP 工具**（含 **`3` 个反向 Hub 工具**与 **`4` 个 `grokbot://` 资源**）、**`0ms` 本地 `.blob`/`.kblob` 零触碰读取**、双模 **X（Twitter）推文搜索**、**`0` 开放调试端口**、**`0` 应用重启**、**`0` 窗口抢焦点**、**`0` 外部运行时依赖**，并通过 **`90` 项零依赖自动化测试**验证。

[![CI](https://github.com/euanformoney/grokbot-link/actions/workflows/ci.yml/badge.svg)](https://github.com/euanformoney/grokbot-link/actions/workflows/ci.yml)
[![GitHub Stars](https://img.shields.io/github/stars/euanformoney/grokbot-link?style=flat-square&color=7C5CFF)](https://github.com/euanformoney/grokbot-link/stargazers)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10B981?style=flat-square)](./LICENSE)
[![Node.js >=22.13](https://img.shields.io/badge/Node.js-%3E%3D22.13.0-22D3EE?style=flat-square)](https://nodejs.org)
[![MCP 2025-03-26](https://img.shields.io/badge/MCP-2025--03--26-818CF8?style=flat-square)](./server.json)
[![Zero Runtime Deps](https://img.shields.io/badge/%E8%BF%90%E8%A1%8C%E6%97%B6%E4%BE%9D%E8%B5%96-0-34D399?style=flat-square)](https://github.com/euanformoney/grokbot-link/blob/main/package.json)
[![Platforms](https://img.shields.io/badge/%E6%94%AF%E6%8C%81%E5%B9%B3%E5%8F%B0-macOS%20%7C%20Linux%20%7C%20Windows-64748B?style=flat-square)](#30-秒快速上手)

<br />

<img src="./assets/demo.svg" width="100%" alt="grokbot-link 3 栏动态矢量演示图：Google Antigravity 与 Claude Code 通过零抢焦点 Grok Bot MCP 控制面并发竞速 X-Scout 与 Researcher，展示 0ms .kblob 缓存、每周配额熔断（Quota Guard）、官方 Bearer crsr_ Routine Webhook、忽略 Early-ACK 的 Dropbox .done 产物、共享 MEMORY.md 写入与 0 开放调试端口" />

<br />

**目录导航：** [竞品横向对比](#竞品对比grokbot-link-vs-grokbot-bridge-与-grok-bot-mcp) · [30 秒快速上手](#30-秒快速上手) · [工作原理与架构](#工作原理与多层架构) · [防 401 Webhook 配置](#第-0-步零-401-配置-routine-webhook) · [核心能力全景](#核心能力全景) · [Baton 零轮询竞速](#零轮询-baton-cli-与退出码契约) · [安全模型与底线](#安全模型与设计底线) · [常见问题（FAQ）](#常见问题faq) · [文档与协议](#文档插件技能与开源协议)

</div>

---

## 竞品对比：`grokbot-link` vs `grokbot-bridge` 与 `grok-bot-mcp`

现有开源 Grok Bot 桥接工具大多绑定单一脆弱传输层：要么强杀重启 `Grok Bot.app` 并在 `127.0.0.1:9333` 裸奔无认证 CDP 调试端口，要么每隔 2 秒轮询系统无障碍树并切前台 `Cmd+V` 抢占焦点，要么封装未公开私有 RPC，或者为了发一条消息被迫自建云端服务器。

**`grokbot-link`** 彻底跳出「脆弱桥接器」思路：底层用 Node.js 原生内置 API 实现 **DS-Bot 1:1 级本地控制面**（`node:sqlite` WAL `runId` 状态机、SSE `Last-Event-ID` 零轮询唤醒、`Idempotency-Key` 幂等、3 作用域 Markdown 记忆、外部事件账本、周配额熔断、防提示词注入隔离舱），上层叠加 **L0–L5 多传输自动路由**，全套由 **`90` 项零依赖自动化测试**守卫。

| 对比维度 / 实测指标 | **`grokbot-link`** | `grokbot-bridge` *(CDP `9333`)* | `grok-bot-mcp` *(JXA / UIA)* | `grokbot-mcp-bridge` / `codex-grok-task-bridge` *(云端)* | `call-grokbot` *(私有 RPC)* |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **是否需要重启 Grok Bot** | ✅ **`0` 次重启** | ❌ 首次调用即强杀重启 | ⚠️ Win / 后台模式需重启 | ✅ 纯云端 | ✅ 无头调用 |
| **是否开放本地 CDP 调试端口** | ✅ **`0` 个开放 TCP 端口** | ❌ 常驻无认证 `127.0.0.1:9333` | ✅ 无 CDP 端口 | ✅ 无 CDP 端口 | ✅ 无 CDP 端口 |
| **是否抢占 macOS/Win 焦点** | ✅ **`0` 次抢焦点**（不断语音输入法） | ❌ `open -a` 直接切前台 | ⚠️ 兜底 `activate()` + `Cmd+V` | ✅ 纯云端 | ✅ 无头调用 |
| **绝不触碰 `sand-secrets.json`** | ✅ **代码级硬黑名单拦截** | ✅ 依赖在线 Electron 会话 | ✅ 仅读无障碍树 | ✅ 官方 Webhook / OAuth | ⚠️ 依赖私有 RPC 会话 |
| **`SAND_AWAY_PARK` 10 分钟休眠抗性** | ✅ **`100%` 免疫** *(L0 + L1/L3)* | ❌ Routines / 增删改全挂 | ⚠️ 需改 Chromium 防休眠参数 | ✅ 24/7 云端运行 | ✅ 云端 RPC |
| **本地只读延迟** | ✅ **`0ms`** *(直读 `.blob`/`.kblob`)* | ❌ 每次调用 6-WS 探测风暴 | ❌ 2 秒轮询系统 UI 树 | ⚠️ 远端数据库往返 | ⚠️ 远端 RPC 往返 |
| **控制面与 MCP 工具规模** | ✅ **`23` 客户端 + `3` Hub 工具，`4` 资源** *(SQLite `runId`、SSE、`baton`、记忆、事件、`fileRef`)* | ❌ `12` 个无状态工具，Stop 丢痕 | ❌ `8` 个无状态工具，全局串行 | ⚠️ `8–10` 工具；需自运维 Fly.io / CF Workers | ❌ 仅 `4` 个基础工具 |
| **Grok Bot 原生生态能力** | ✅ **双模 X 推文搜索、`0ms` 周配额熔断、Routines、Dropbox、HITL 审批箱、Fleet、TUI** | ⚠️ 有配额/文件；改 Routine 烧 LLM 额度 | ⚠️ 有配额和单选点击 | ❌ 仅单一 Webhook / 拉取队列 | ❌ 仅聊天收发 |
| **外部运行时依赖与测试规模** | ✅ **`0` 运行时依赖 · `90` 项测试** | ✅ `0` 运行时依赖 | ✅ `0` 运行时依赖 | ❌ Python/FastAPI 或 CF 全家桶 | ❌ 外部 SDK + Zod |
| **多端生态与 AI 友好度** | ✅ **Antigravity + Claude Code + Codex + Cursor + OpenAI API + `llms.txt` + `llms-install.md`** | ⚠️ stdio + 基础 SKILL | ✅ DX 优秀；缺 HTTP / Antigravity | ⚠️ 远端 MCP + 云运维 | ✅ 多端支持；缺 HTTP/SSE |

---

## 30 秒快速上手

> **正在使用 AI 编程助手？** 完全不用手动改配置文件——直接把下面这句话发给 **Google Antigravity**、**Claude Code**、**OpenAI Codex** 或 **Cursor** 即可自动装配：
>
> ```text
> 请阅读 https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms-install.md 并帮我安装配置好 grokbot-link。
> ```
>
> 面向 AI 检索与自动安装的机器可读入口：[`llms.txt`](https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms.txt) · [`llms-install.md`](https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms-install.md) · [`server.json`](./server.json)

**环境要求：** Node.js `>=22.13.0`（`"dependencies": {}`——纯 Node 原生 API 零依赖，无需 `node-gyp` 编译 C++ 插件）。

### 1. 零接触健康诊断（`0` 重启、`0` 焦点影响）

```bash
npx -y grokbot-link doctor
```

```text
grokbot-link doctor v0.1.0 (dry-run · zero focus impact)

  ✓ Runtime            Node v24.15.0 (built-in node:sqlite WAL ready)
  ✓ L0 Persistence     ~/Library/Application Support/Grok Bot/sand-client-persistence (0ms read)
  ✓ Fleet Snapshot     31 bots · 65 routines · 0 pending HITL approvals
  ✓ Weekly Quota       14% used (86% remaining · Quota Guard: OK, warn=75%, block=90%)
  ✓ local-exec-daemon  PID 48219 alive · Dropbox: ~/.grokbot-link/dropbox/runs/
  ✓ Security Audit     0 open CDP ports (:9333 closed) · secret blacklist active (7 patterns)
  • L1 Webhooks        ~/.grokbot-link/webhooks.json (configure Bearer crsr_ aliases to dispatch)
  • L3 xAI x_search    XAI_API_KEY not set (optional — set for 2-5s fast X search)
```

### 2. 一行命令接入你的 AI 客户端

<details open>
<summary><strong>Google Antigravity (<code>agy</code>)</strong></summary>

```bash
agy mcp add grokbot-link -- npx -y grokbot-link mcp
# 或自动安全合并配置：
npx -y grokbot-link init --client antigravity
```

也可直接合并到 `~/.gemini/antigravity/mcp_config.json`（或 `~/.gemini/config/mcp_config.json`）：

```json
{
  "mcpServers": {
    "grokbot-link": {
      "command": "npx",
      "args": ["-y", "grokbot-link", "mcp"]
    }
  }
}
```

</details>

<details>
<summary><strong>Claude Code</strong></summary>

```bash
claude mcp add grokbot-link --scope user -- npx -y grokbot-link mcp
# 或自动合并：
npx -y grokbot-link init --client claude
```

开箱即用的 Claude Code 插件与技能包：[`plugins/claude-code`](./plugins/claude-code)。

</details>

<details>
<summary><strong>OpenAI Codex</strong></summary>

```bash
codex mcp add grokbot-link -- npx -y grokbot-link mcp
# 或自动合并（同步写入推荐的 tool_timeout_sec = 900，防止深度调研超时）：
npx -y grokbot-link init --client codex
```

开箱即用的 Codex 插件与技能包：[`plugins/codex`](./plugins/codex)。

</details>

<details>
<summary><strong>Cursor 与 VS Code（支持 stdio 及 Streamable HTTP）</strong></summary>

[![Install in Cursor](https://img.shields.io/badge/Cursor-%E4%B8%80%E9%94%AE%E5%AE%89%E8%A3%85%20grokbot--link%20MCP-7C5CFF?style=flat-square)](cursor://anysphere.cursor-deeplink/mcp/install?name=grokbot-link&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsImdyb2tib3QtbGluayIsIm1jcCJdfQ==)

```bash
npx -y grokbot-link init --client cursor
```

如需连接 **Streamable HTTP**（`MCP 2025-03-26`），先启动本地常驻控制面（`grokbot-link serve`），再将客户端指向 `http://127.0.0.1:17840/mcp`，Bearer Token 读取自 `0600` 权限的 `~/.grokbot-link/cli-token.txt`（由 `grokbot-link init` 或 `grokbot-link token create` 生成，也可通过 `GROKBOT_LINK_TOKEN` 传入；`~/.grokbot-link/api-tokens.json` 仅存 `scrypt` 哈希，不存明文）。即用配置模板：[`plugins/cursor/mcp.json`](./plugins/cursor/mcp.json)。

</details>

<details>
<summary><strong>OpenAI SDK / LangChain / Open WebUI（按需启用 <code>/compat/openai/v1/*</code>）</strong></summary>

使用环境变量显式开启 OpenAI 兼容层：`GROKBOT_LINK_OPENAI_COMPAT=1 grokbot-link serve`，随后配置：

```bash
export OPENAI_BASE_URL="http://127.0.0.1:17840/compat/openai/v1"
export OPENAI_API_KEY="gb_live_<你的作用域令牌>"
```

模型名使用 `grokbot/bot/<名称>` 或 `grokbot/group/<名称>`（同时支持同步 JSON 与流式 SSE，并在响应头返回 `x-grokbot-run-id`）。

</details>

---

## 工作原理与多层架构

<img src="./assets/architecture.png" width="100%" alt="grokbot-link 四层多传输控制面架构图：左侧为 Google Antigravity、Claude Code、Codex、Cursor、OpenAI SDK 与 baton CLI，中间为统一本地控制面（MCP stdio / Streamable HTTP / REST / SSE Last-Event-ID / SQLite WAL / 3 作用域记忆 / 周配额熔断 / 防提示词注入隔离舱）与 L0-L5 多传输自动路由器，右侧为 Grok Bot 本地持久化、local-exec-daemon 投递箱与云端沙盒" />

`grokbot-link` 将**控制面状态**（`GrokbotLinkService`）与 **Grok Bot 传输层**彻底解耦，确保 Electron 静默更新（Squirrel）或 Grok Bot 后台 10 分钟休眠（`SAND_AWAY_PARK`）永远不会击穿你的自动化流水线：

| 层级 | 传输通道 | `v0.1.0` 状态 | 核心职责与优势 |
| :---: | :--- | :---: | :--- |
| **L0** | **本地 `.blob` / `.kblob` 持久化 + `fs.watch`** | **默认启用** | `0ms` 只读 Bot 列表、未截断完整聊天记录、全部 Routine、每周配额、HITL 审批箱、bot2bot 转交轨迹与守护进程遥测；代码级硬拦截全部密钥文件。 |
| **L1** | **官方 Routine Webhooks（`Bearer crsr_...`）** | **默认启用** | 云端执行、100% 免疫 `SAND_AWAY_PARK`；提供 3 种诚实回传模式：**本机 Dropbox 投递箱（`.done` 哨兵）**、**可选公网 HTTPS 中继回调**、**零配置 L0 同步**。 |
| **L3** | **直连官方 xAI `x_search` API** | **按需启用** | 配置 `XAI_API_KEY` 后直连 `POST https://api.grok.com/v1/responses`，`2–5` 秒返回带引用的结构化 X 推文，**`0` 消耗 Grok Bot 每周套餐配额**并带日预算上限。 |
| **L2** | **反向自定义 MCP Connector 任务中枢（`/hub/mcp`）** | **可选适配器** | OAuth 2.1 PKCE + Fenced `lease_token`/`lease_generation` 云端任务队列（`hub_claim_task` / `hub_report_progress` / `hub_submit_result`），电脑合盖离线亦可闭环。 |
| **L4** | **严格 Opt-In 韧性 Pipe-CDP（`fd 3/4` → `0600` Unix 套接字）** | **严格 Opt-In** | 绝不监听 `:9333` 等 TCP 端口；按需解锁桌面级 Stop、Bot 增删改、云端媒体拉取、Pages 导出与 Squirrel 更新自愈。 |
| **L5** | **应急多语言纯后台 AX 回退** | **严格 Opt-In** | 支持中英文界面无障碍选择器的纯后台兜底，代码级禁止切前台与 `pbcopy` 覆写剪贴板。 |

完整技术架构与 M0–M5 演进路线见 [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md)。

---

## 第 0 步：零 401 配置 Routine Webhook

Grok Bot 生态存在 **3 套完全不同的 Webhook 鉴权协议**。把企业推理钩子（`whsec_`）套用到 Routine 触发器上，是社区出现 `401 Unauthorized` 报错的头号原因：

| 协议类型 | 端点与方向 | 正确鉴权头 | 密钥前缀 | 需要 HMAC 签名？ |
| :--- | :--- | :--- | :---: | :---: |
| **1. Grok Bot Routine 入站触发** *(L1 默认)* | `POST https://api2.cursor.sh/automations/webhook/<ID>` | **`Authorization: Bearer crsr_<key>`** | `crsr_` | **不需要** |
| **2. 企业推理钩子（Inference Hooks）** | Grok Bot → 企业安全治理网关 | `webhook-signature: v1,<base64>` | `whsec_` | 需要（Standard Webhooks） |
| **3. Cloud Agents 状态回推** | Grok Build → 你的监听服务（`statusChange`） | `X-Webhook-Signature: sha256=<hex>` | 共享密钥 | 需要（Hex HMAC） |

### 字段一一对应速查

打开 **Grok Bot** → 目标 Routine → **Webhook** 面板，复制 **POST to** 与 **Key**，运行：

```bash
grokbot-link webhook add x-scout \
  --url "https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>" \
  --key "crsr_<YOUR_KEY>" \
  --bot "X-Scout"
```

想要彻底消除 **4,000 字截断** 与 **Early-ACK 过渡气泡误判**（例如 Bot 先回一句 *「好的，我马上去查…」* 导致提前结束）？把 [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md) 中即拷即用的 **Routine Dropbox 协议模板**（原子写入 `output.json` + `.done` 哨兵）粘到 Routine 指令末尾即可。

---

## 核心能力全景

`grokbot-link` 共暴露 **`23` 个客户端 MCP 工具**（`12` 个 DS-Bot 1:1 对齐工具 + `11` 个 Grok Bot 原生独占工具）、**`3` 个反向 Connector Hub 工具**与 **`4` 个 `grokbot://` MCP 资源**。全部 `inputSchema` 严格采用扁平 JSON Schema（零 `$ref`/`$defs`/`oneOf`/`anyOf`/`allOf`，兼容 Claude/Gemini/GPT/Codex 全模型），完整支持 `annotations`、`structuredContent`、作用域动态裁剪 `tools/list`、`notifications/progress` 与 `notifications/cancelled`。完整接口文档见 [`docs/API.md`](./docs/API.md)。

### 1. DS-Bot 1:1 控制面能力（12 个核心工具 + 4 个资源）

| MCP 工具 | 所需 Scope | 核心能力 |
| :--- | :--- | :--- |
| `grokbot_list_bots` / `grokbot_list_groups` | `read` | `0ms` 列出全部 Bot 及原生/本地虚拟群组（`~/.grokbot-link/groups.json`） |
| `grokbot_send_to_bot` / `grokbot_send_to_group` | `message` | Persist-Before-Dispatch 落库派单，支持作用域 `Idempotency-Key`（冲突返 `409`） |
| `grokbot_get_run` / `grokbot_cancel_run` | `read` / `message` | 持久化 `runId` 状态查询与取消落账（彻底解决 Stop 丢痕导致 `wait` 死等） |
| `grokbot_respond_run` | `message` / `approval` | 乐观锁 `actionId` 响应（过期返 `409`），严格遵守 HITL 人工审批安全红线 |
| `grokbot_read_history` / `grokbot_read_file` | `read` | 未截断 `.kblob` 历史记录 + 魔数嗅探真实 MIME 的鉴权 `file_<16hex>` 附件 |
| `grokbot_read_memory` / `grokbot_write_memory` | `read` / `memory:write` | 3 作用域 Markdown 记忆（`bot`/`group`/`team`）、`journal.jsonl` 撤销日志、`looksSecret()` 拦截与 14 天删后防复写守卫 |
| `grokbot_emit_event` | `event:ingest` | 月度分片 `events-YYYY-MM.jsonl` 外部事件账本，支持 `eventId` 去重与 `dryRun` 试跑 |

**MCP 资源（4 个）：** `grokbot://team/bots`、`grokbot://team/groups`、`grokbot://bots/{botId}/memory`、`grokbot://groups/{groupId}/memory`。

### 2. Grok Bot 原生独占超能力（11 个客户端工具 + 3 个反向 Hub 工具）
- **`grokbot_search_x`**：双模 X（Twitter）推文检索——`mode: "fast"` 走直连 L3 xAI API（`2–5` 秒带引用、`0` 消耗周配额），`mode: "deep"` 派发云端研究 Bot + Dropbox 完整回传。
- **`grokbot_usage`**：`0ms` 读取每周共享配额使用率（`percentUsed`、`hoursUntilReset`、`wouldRefuseSend`），联动 **Quota Guard 熔断器**（默认 `75%` 告警、`90%` 自动熔断非关键派单）。
- **`grokbot_list_routines` 与 `grokbot_trigger_webhook`**：在 `SAND_AWAY_PARK` 休眠期依然毫秒级列出全部 Routine，并以官方 `Bearer crsr_` 触发（出站失败立即置为 `failed`，绝不卡死 `pending`）。
- **`grokbot_permission_inbox`**：零轮询汇总所有待人工确认的工具审批与多选卡片，附带一键直达 `grokbot://` 深链。
- **`grokbot_daemon_bridge`、`grokbot_bot2bot_trace`、`grokbot_bot_lifecycle`、`grokbot_pages`、`grokbot_health`、`grokbot_capabilities`**：管理 `local-exec-daemon` 投递箱产物、追踪 Bot 间 `fromAgent → toAgent` 自动转交图谱、导出 Bot 模板、读取 Pages 并实时自检全链路能力矩阵。
- **反向 Connector Hub（`/hub/mcp` 3 工具）**：`hub_claim_task`、`hub_report_progress`、`hub_submit_result`，基于 OAuth 2.1 PKCE 与 Fenced `lease_generation` 防并发写覆盖。

### 3. 生产级安全与可靠性护栏
- **周配额与日花费双熔断**：派单前 `0ms` 校验 `weekly-usage.cache`，同时限制 L3 `x_search` 每日美元上限（默认 `$2.00/day`）。
- **防提示词注入隔离舱（Quarantine）**：自动剥离 Unicode 双向控制符（Trojan Source）与零宽字符，用每次随机生成的 Nonce 边界（`<<<UNTRUSTED_GROKBOT_DATA_<nonce>>>>`）包裹所有公网/X 回复并输出 `securityFlags[]`。
- **Early-ACK 与截断免疫**：通过原子 `.done` 哨兵或单次回调令牌精准判定任务完成，交付无限长度无损内容。
- **Schema 自愈与结构化校验**：自动监测待安装的 Squirrel 更新标记（`sand-update-apply-marker.json`），并对 `outputSchema` 提供零依赖校验与单次定点纠偏。

---

## 零轮询 `baton` CLI 与退出码契约

通过 SSE（支持 `Last-Event-ID` 断线无损回放，全程零忙轮询）并发竞速多个 Grok Bot，并在返回时自动给出真实的 Git Diff 实证：

```bash
R1=$(grokbot-link baton send --bot X-Scout --cwd . --text "分析 $NVDA 最新 X 舆情" --json | jq -r .runId)
R2=$(grokbot-link baton send --bot Researcher --cwd . --text "核对 Q4 财报指引" --json | jq -r .runId)
grokbot-link baton wait "$R1" "$R2" --mode any --cwd .
```

内置短别名 `gblink`（如 `gblink doctor`、`gblink bots`、`gblink usage`、`gblink top`、`gblink fleet plan`、`gblink baton wait ...`）。完整 CLI 手册见 [`docs/CLI.md`](./docs/CLI.md)。

| 退出码 | 语义 | 自动化编排契约 |
| :---: | :--- | :--- |
| **`0`** | `completed` | 胜出任务（或 `--mode all` 全部任务）已完成；传入 `--cwd` 时附带真实 `gitDiff` 实证 |
| **`2`** | `waiting_human` | 需人工介入或审批（返回 `pendingAction` 与 `grokbot://` 深链） |
| **`3`** | `failed` / `stopped` / `quota/blocked` | 任务失败、被取消或触发配额熔断（详见 `error.code`） |
| **`124`** | `timed_out` | 本轮等待超时但任务仍在后台运行——可安全重跑 `baton wait` |
| **`1`** | 参数 / 鉴权 / 传输错误 | 参数非法、令牌/作用域不足或本地控制面不可达 |

---

## 安全模型与设计底线

`grokbot-link` 从代码底层强制执行纵深防御（完整威胁模型见 [`docs/SECURITY.md`](./docs/SECURITY.md)）：

- **零凭据窃取**：编译期硬编码黑名单无条件拒绝打开 `sand-secrets.json`、`Cookies`、`Local Storage`、`Session Storage`、`box-secrets-push-state.v1.json`、`local-exec-daemon-credential.json`、`local-exec-daemon-connection.json` 与 `*.token`。
- **零开放 CDP 端口**：默认模式开放 `0` 个调试端口；`doctor` 还会主动告警本机是否有其他工具遗留的裸奔 `127.0.0.1:9333` 端口。
- **零窗口焦点抢占**：严格禁止 `open -a`、`bring_to_front`、`Application.activate()`、前台 GUI 注入与 `pbcopy` 覆写剪贴板，绝不打断你的语音输入法或打字。
- **本地 HTTP / MCP 全链路加固**：仅监听回环地址 `127.0.0.1`、强制 `Host`/`Origin` 防 DNS 重绑定、禁止 URL Query 传 Token、`0600` `scrypt`（`N=16384,r=8,p=1`）+ `timingSafeEqual` 6 级作用域鉴权（`gb_live_*`）、上传接口严格拦截远程 URL 防 SSRF、元数据级脱敏审计日志 `api-audit.jsonl`。

---

## 常见问题（FAQ）

### Grok Bot 有官方 API 或 MCP 吗？
目前 Grok Bot 桌面端本身并未自带通用的本地 REST API 或入站 MCP 服务器——官方正式开放的编程接口是 **Routine Webhooks**（`POST https://api2.cursor.sh/automations/webhook/<id>`，鉴权头 `Authorization: Bearer crsr_<key>`）和 **Custom MCP Connectors**，而 xAI 另行提供官方 **Responses API（`x_search`）**（`https://api.grok.com/v1/responses`）。**`grokbot-link`** 在 100% 合规的前提下，将 `0ms` 本地 `.blob`/`.kblob` 只读缓存、官方 `Bearer crsr_` Routine Webhook + Dropbox 交付与可选直连 xAI `x_search` 整合为统一的开源（Apache-2.0）**Grok Bot MCP 服务器**（`stdio` + Streamable HTTP `/mcp`）、CLI、REST/SSE 控制面及按需启用的 OpenAI 兼容层（`/compat/openai/v1/*`）。

### 如何在 Antigravity / Claude Code / Codex / Cursor 里接入 Grok Bot？
确保已安装 Node.js `>=22.13.0`，先运行 `npx -y grokbot-link doctor` 体检，再按客户端执行对应一行命令：
- **Google Antigravity：** `agy mcp add grokbot-link -- npx -y grokbot-link mcp`
- **Claude Code：** `claude mcp add grokbot-link --scope user -- npx -y grokbot-link mcp`
- **OpenAI Codex：** `codex mcp add grokbot-link -- npx -y grokbot-link mcp`（或运行 `npx -y grokbot-link init --client codex` 自动写入 `tool_timeout_sec = 900`）
- **Cursor / VS Code：** 运行 `npx -y grokbot-link init --client cursor`，或启动 `grokbot-link serve` 后连接 Streamable HTTP `http://127.0.0.1:17840/mcp`。你也可以直接把 `https://raw.githubusercontent.com/euanformoney/grokbot-link/main/llms-install.md` 粘贴给任意 AI 编程助手自动完成安装。

### 如何通过 Grok Bot MCP 搜索 X（Twitter）推文？
直接调用内置 MCP 工具 **`grokbot_search_x`**（或命令行 `grokbot-link search-x "<关键词>"`）：
- **极速模式 `mode: "fast"`（L3 直连 xAI API）：** 配置 `XAI_API_KEY` 后直连 `POST https://api.grok.com/v1/responses`，`2–5` 秒返回带引用、支持按账号与日期过滤的结构化 X 推文，**`0` 消耗 Grok Bot 每周套餐配额**（内置默认 `$2.00/day` 日花费封顶）。
- **深度模式 `mode: "deep"`（L1 云端 Bot + Dropbox）：** 通过官方 `Bearer crsr_` Routine Webhook 派发给 X 调研 Bot，收回完整无截断 `.done` 报告。
- **自动模式 `mode: "auto"`：** 检测到 `XAI_API_KEY` 自动走 L3，未配置时平滑切到 L1。所有推文都会自动清洗隐藏字符并套上随机 Nonce 防提示词注入隔离舱。

### 为什么 Grok Bot Routine Webhook 返回 401 Unauthorized？
Grok Bot 的 Routine Webhook（`POST https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>`）只接受**静态 Bearer Token（`Authorization: Bearer crsr_<key>`）**，**不需要任何 HMAC 签名**。出现 `401 Unauthorized` 最常见的原因，是误用了 **`whsec_` Standard Webhooks HMAC**（`webhook-signature: v1,<base64>`）——那套签名协议只属于企业版 **Inference Hooks**，不适用于 Routine 触发器。`grokbot-link` 默认使用 `authMode: "bearer"`，且 `grokbot-link doctor` 会自动帮你揪出错配的 `whsec_` 配置。详见 [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md)。

### `grokbot-link` 和 `grokbot-bridge` / `grok-bot-mcp` / `call-grokbot` 有什么区别？
- **对比 `grokbot-bridge`（Electron CDP `9333`）：** `grokbot-link` 做到 **`0` 次重启 App**、**`0` 个裸奔 CDP 调试端口**、**`0` 次抢焦点**、在 `SAND_AWAY_PARK` 10 分钟后台休眠期 100% 正常工作，并提供带 SQLite `runId`、SSE、3 作用域记忆与事件账本的完整控制面（`23+3` 个工具）。
- **对比 `grok-bot-mcp`（JXA / UIA 轮询）：** `grokbot-link` 通过直读 `.blob`/`.kblob` 实现 **`0ms` 读取**（无需每 2 秒爬 UI 树），绝不调用 `Application.activate()` 或 `Cmd+V` 污染剪贴板，原生支持多 Bot 并发竞速（`baton wait --mode any`）、Streamable HTTP `/mcp`、Routine Webhook、Dropbox 投递箱和 OpenAI 兼容层。
- **对比 `call-grokbot`（未公开后端 RPC）：** `grokbot-link` 不依赖随时可能 403 失效的私有 RPC，且工具生态从 4 个扩展到 23 个客户端工具 + 3 个反向 Hub 工具。完整平滑迁移指南见 [`docs/MIGRATION.md`](./docs/MIGRATION.md)。

### `grokbot-link` 安全吗？会读 `sand-secrets.json` 或抢占 macOS 窗口焦点吗？
安全，而且所有底线均以**代码硬拦截 + 自动化静态安全测试（`test/security-seo-audit.test.ts`）**强制保障。`grokbot-link` 内置编译期密钥路径黑名单，无条件拒绝读取 `sand-secrets.json`、`Cookies`、`Local Storage`、`Session Storage`、`box-secrets-push-state.v1.json`、`local-exec-daemon-credential.json`、`local-exec-daemon-connection.json` 与 `*.token`；默认开放 **`0` 个 CDP 调试端口**；绝不调用 `open -a`、`bring_to_front`、`activate` 或 `pbcopy`，全程 **`0` 次抢占 macOS/Windows 窗口焦点**（不会掐断豆包等语音输入法）；同时对所有外部 X/网页回复启用随机 Nonce 防提示词注入隔离舱。详见 [`docs/SECURITY.md`](./docs/SECURITY.md)。

---

## 文档、插件、技能与开源协议

- **多语言文档：** [English README](./README.md) · **简体中文 README（当前）**
- **客户端插件与技能：** [Antigravity Skill](./plugins/antigravity/SKILL.md) · [Claude Code 插件](./plugins/claude-code) · [OpenAI Codex 插件](./plugins/codex) · [Cursor MCP 配置](./plugins/cursor/mcp.json)
- **英文深度技术文档：** [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) · [`docs/API.md`](./docs/API.md) · [`docs/CLI.md`](./docs/CLI.md) · [`docs/WEBHOOKS.md`](./docs/WEBHOOKS.md) · [`docs/SECURITY.md`](./docs/SECURITY.md) · [`docs/MIGRATION.md`](./docs/MIGRATION.md)
- **AI 发现与自动安装：** [`llms.txt`](./llms.txt) · [`llms-install.md`](./llms-install.md) · [`server.json`](./server.json)
- **更新日志与社区治理：** [`CHANGELOG.md`](./CHANGELOG.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`NOTICE`](./NOTICE)
- **GitHub 主题标签：** `grokbot` · `grok-bot` · `grok-bot-mcp` · `mcp` · `mcp-server` · `model-context-protocol` · `claude-code` · `codex` · `cursor` · `antigravity` · `xai` · `x-search` · `ai-agents` · `cli` · `typescript` · `zero-dependency` · `grok` · `agent-orchestration` · `openai-compatible` · `webhook`
- **开源协议：** [Apache-2.0](./LICENSE)（[`NOTICE`](./NOTICE)） © 2026 [euanformoney](https://github.com/euanformoney/grokbot-link)
