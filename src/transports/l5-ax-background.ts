/*
 * Copyright 2026 euanformoney
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * L5 Emergency Pure-Background macOS Accessibility Fallback Adapter (`l5-ax-background`).
 *
 * Drives `/Applications/Grok Bot.app` (`com.anysphere.sand`) strictly in pure-background
 * mode via the `cua-driver` CLI when installed on macOS (`darwin`).
 *
 * HARD SECURITY & ANTI-FOCUS-STEALING GUARDRAILS:
 * - Code-level blocklist AND strict allowlist forbid window-activation/fronting tools
 *   (`bring_to_front`, `focus_window`, `activate_app`, etc.).
 * - Rejects any non-background delivery mode (blocks foreground/desktop/auto modes),
 *   rejects `focus: true`, rejects desktop-scoped targets, and rejects coordinate clicks.
 * - Rejects forbidden host binaries (`open`, `pbcopy`, `pbpaste`, `osascript`, `cliclick`).
 * - Strictly uses AX `set_value` followed by pure-background `type_text` — NEVER clobbers
 *   the macOS clipboard or invokes Cmd+V / Ctrl+V paste shortcuts.
 * - Enforces multi-locale (English + Simplified Chinese) AX Role/attribute selectors and
 *   strict composer target verification before typing or sending.
 * - Gracefully reports `{ available: false }` on non-macOS or when `cua-driver` is absent.
 */

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { assertNotForbiddenSecretPath } from "../core/config.js";
import { AppError, sanitizeErrorMessage } from "../core/errors.js";
import type {
  DispatchRequest,
  DispatchResult,
  TransportAdapter,
  TransportCapabilityEntry,
  TransportKind,
} from "./types.js";

// ---------------------------------------------------------------------------
// Constants & Hard Code-Level Guardrails
// ---------------------------------------------------------------------------

export const GROKBOT_BUNDLE_ID = "com.anysphere.sand";
export const GROKBOT_APP_NAME = "Grok Bot";
export const REQUIRED_DELIVERY_MODE = "background" as const;

/**
 * Code-level blocklist of focus-stealing / desktop-hijacking `cua-driver` tools.
 * Any attempt to invoke these fails closed with HTTP 403 `api/action-not-permitted`.
 */
export const FORBIDDEN_CUA_TOOLS: ReadonlySet<string> = new Set([
  "bring_to_front",
  "focus_window",
  "activate_app",
  "raise_window",
  "set_frontmost",
  "focus_app",
  "activate_window",
  "activate",
  "get_desktop_state",
  "move_cursor",
  "drag",
  "hotkey",
]);

/**
 * Defense-in-depth strict allowlist of `cua-driver` tools permitted in L5 pure-background mode.
 */
export const ALLOWED_CUA_TOOLS: ReadonlySet<string> = new Set([
  "list_windows",
  "list_apps",
  "launch_app",
  "get_window_state",
  "set_value",
  "type_text",
  "click",
  "press_key",
  "end_session",
  "verify_state",
]);

/**
 * Forbidden delivery modes. Only `"background"` is permitted for action tools.
 */
export const FORBIDDEN_DELIVERY_MODES: ReadonlySet<string> = new Set([
  "foreground",
  "desktop",
  "auto",
]);

/**
 * Code-level blocklist of executables that can steal macOS focus or clobber the clipboard.
 */
export const FORBIDDEN_EXECUTABLES: ReadonlySet<string> = new Set([
  "open",
  "pbcopy",
  "pbpaste",
  "osascript",
  "cliclick",
  "xclip",
  "xsel",
  "wl-copy",
  "wl-paste",
  "clip",
]);

const BACKGROUND_REQUIRED_TOOLS: ReadonlySet<string> = new Set([
  "click",
  "type_text",
  "press_key",
]);

const HIGH_RISK_WIDGET_PATTERNS: ReadonlyArray<RegExp> = [
  /\b(allow\s+always|grant\s+permission|approve\s+shell|run\s+command|execute|delete\s+permanently|pay|purchase|confirm\s+payment|sign\s+in|log\s*in|password|2fa|otp|secret|release\s+gpu|stop\s+instance)\b/i,
  /(始终允许|永久允许|授权|允许执行|执行命令|确认支付|付款|密码|验证码|登录|永久删除|释放主机|停机)/u,
];

const DEFAULT_COMMAND_TIMEOUT_MS = 30_000;
const PROBE_TIMEOUT_MS = 5_000;
const DEFAULT_TYPE_CHUNK_SIZE = 1_500;
const L5_CAPABILITIES: readonly string[] = [
  "ax_send_background",
  "ax_open_bot",
  "ax_create_bot",
  "ax_inspect_ui",
  "ax_widget_respond",
];

// ---------------------------------------------------------------------------
// Guardrail Assertions (Fail-Closed)
// ---------------------------------------------------------------------------

function normalizeExecutableName(command: string): string {
  const trimmed = command.trim();
  const base = path.basename(trimmed).toLowerCase();
  return base.endsWith(".exe") ? base.slice(0, -4) : base;
}

/**
 * Validates that a subprocess invocation never runs a forbidden binary (macOS app launcher,
 * clipboard utilities, AppleScript, HID tools) and never opens a remote TCP debug port.
 */
export function assertSafeCommand(
  command: string,
  args: readonly string[],
  allowedBinary?: string,
): void {
  if (!command || typeof command !== "string" || !command.trim()) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "Refused empty subprocess command in L5 AX background adapter.",
    );
  }

  const trimmed = command.trim();
  if (/[\r\n\0]/.test(trimmed)) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "Refused subprocess command containing control characters.",
    );
  }

  const firstToken = trimmed.split(/\s+/)[0] ?? trimmed;
  const bin = normalizeExecutableName(firstToken);
  if (FORBIDDEN_EXECUTABLES.has(bin)) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      `Blocked forbidden focus-stealing or clipboard executable: ${bin}`,
    );
  }
  const baseBin = normalizeExecutableName(trimmed);
  if (FORBIDDEN_EXECUTABLES.has(baseBin)) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      `Blocked forbidden focus-stealing or clipboard executable: ${baseBin}`,
    );
  }

  if (allowedBinary && trimmed !== allowedBinary) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      `Blocked unexpected executable in L5 AX adapter (expected configured cua-driver binary).`,
    );
  }

  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i] ?? "");
    const lower = arg.toLowerCase();
    if (lower.startsWith("--remote-debugging-port")) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        "Blocked forbidden TCP CDP port flag in L5 AX adapter.",
      );
    }
    if (bin === "open" && (arg === "-a" || arg === "-b")) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        "Blocked forbidden macOS foreground app-activation launch flags.",
      );
    }
  }
}

function inspectArgsRecursive(
  value: unknown,
  seen: WeakSet<object>,
  keyPath: string,
): void {
  if (value === null || value === undefined || typeof value !== "object") {
    return;
  }
  if (seen.has(value)) {
    return;
  }
  seen.add(value);

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      inspectArgsRecursive(value[i], seen, `${keyPath}[${i}]`);
    }
    return;
  }

  const record = value as Record<string, unknown>;
  for (const [key, entry] of Object.entries(record)) {
    const lowerKey = key.toLowerCase();
    const childPath = keyPath ? `${keyPath}.${key}` : key;

    // Block forbidden delivery modes (only "background" is permitted)
    if (lowerKey === "delivery_mode" || lowerKey === "deliverymode") {
      const modeStr = typeof entry === "string" ? entry.trim().toLowerCase() : "";
      if (
        FORBIDDEN_DELIVERY_MODES.has(modeStr) ||
        modeStr !== REQUIRED_DELIVERY_MODE
      ) {
        throw new AppError(
          403,
          "api/action-not-permitted",
          `Blocked non-background delivery mode at "${childPath}" (strict pure-background policy).`,
        );
      }
    }

    // Block focus/activation flags
    if (
      (lowerKey === "focus" ||
        lowerKey === "activate" ||
        lowerKey === "raise" ||
        lowerKey === "frontmost" ||
        lowerKey === "bring_to_front" ||
        lowerKey === "bringtofront") &&
      Boolean(entry)
    ) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        `Blocked forbidden focus/activation flag "${childPath}" in pure-background mode.`,
      );
    }

    // Block desktop-scope input
    if (
      lowerKey === "scope" &&
      typeof entry === "string" &&
      entry.trim().toLowerCase() === "desktop"
    ) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        `Blocked desktop-scoped input at "${childPath}" (window AX elements only).`,
      );
    }

    if (
      lowerKey === "target" &&
      entry &&
      typeof entry === "object" &&
      !Array.isArray(entry)
    ) {
      const targetKind = (entry as Record<string, unknown>).kind;
      if (
        typeof targetKind === "string" &&
        targetKind.trim().toLowerCase() === "desktop"
      ) {
        throw new AppError(
          403,
          "api/action-not-permitted",
          `Blocked desktop target at "${childPath}" (strict background window policy).`,
        );
      }
    }

    // Block nested tool calls in steps/scripts if any caller passes them
    if (lowerKey === "tool" && typeof entry === "string") {
      const nestedTool = entry.trim().toLowerCase();
      if (FORBIDDEN_CUA_TOOLS.has(nestedTool) || !ALLOWED_CUA_TOOLS.has(nestedTool)) {
        throw new AppError(
          403,
          "api/action-not-permitted",
          `Blocked forbidden nested cua-driver tool "${nestedTool}" at "${childPath}".`,
        );
      }
    }

    // Block opening any TCP debugging port via launch_app additional_arguments
    if (lowerKey === "additional_arguments" && Array.isArray(entry)) {
      for (const flag of entry) {
        if (
          typeof flag === "string" &&
          flag.trim().toLowerCase().startsWith("--remote-debugging-port")
        ) {
          throw new AppError(
            403,
            "api/action-not-permitted",
            "Blocked TCP remote debugging port argument in launch_app.",
          );
        }
      }
    }

    inspectArgsRecursive(entry, seen, childPath);
  }
}

/**
 * Validates every `cua-driver` tool call against both the code-level blocklist
 * and the strict pure-background allowlist before execution.
 */
export function assertSafeCuaCall(
  tool: string,
  args?: Record<string, unknown>,
): void {
  const normalizedTool = typeof tool === "string" ? tool.trim().toLowerCase() : "";
  if (!normalizedTool) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "Blocked empty cua-driver tool name.",
    );
  }

  if (FORBIDDEN_CUA_TOOLS.has(normalizedTool)) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      `Blocked forbidden focus-stealing cua-driver tool: ${normalizedTool}`,
    );
  }

  if (!ALLOWED_CUA_TOOLS.has(normalizedTool)) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      `Blocked non-allowlisted cua-driver tool: ${normalizedTool}`,
    );
  }

  if (args !== undefined) {
    inspectArgsRecursive(args, new WeakSet<object>(), "");
  }

  if (BACKGROUND_REQUIRED_TOOLS.has(normalizedTool)) {
    if (!args || args.delivery_mode !== REQUIRED_DELIVERY_MODE) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        `Tool "${normalizedTool}" requires explicit background delivery_mode.`,
      );
    }
    if (
      typeof args.element_token !== "string" ||
      args.element_token.trim().length === 0
    ) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        `Tool "${normalizedTool}" requires an AX element_token (raw pixel coordinates are forbidden in L5).`,
      );
    }
    if (args.x !== undefined || args.y !== undefined) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        `Tool "${normalizedTool}" forbids raw pixel x/y coordinates in L5 AX mode.`,
      );
    }
  }

  if (normalizedTool === "set_value") {
    if (
      !args ||
      typeof args.element_token !== "string" ||
      args.element_token.trim().length === 0 ||
      typeof args.value !== "string"
    ) {
      throw new AppError(
        400,
        "api/bad-request",
        `Tool "set_value" requires string element_token and string value.`,
      );
    }
  }

  if (normalizedTool === "press_key" && args) {
    const key = typeof args.key === "string" ? args.key.trim().toLowerCase() : "";
    const rawMods = Array.isArray(args.modifiers)
      ? args.modifiers
      : Array.isArray(args.modifier)
        ? args.modifier
        : [];
    const mods = rawMods.map((m) => String(m).trim().toLowerCase());
    const hasPasteModifier = mods.some(
      (m) => m === "cmd" || m === "command" || m === "meta" || m === "ctrl" || m === "control",
    );
    if (key === "v" && hasPasteModifier) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        "Blocked clipboard paste shortcut in L5 AX mode (strictly AX set_value / background type_text only).",
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Multi-Locale (EN + ZH) Selector Catalog & AX Tree Models
// ---------------------------------------------------------------------------

export type AxLocale = "en" | "zh-CN" | "auto";

export interface AxLocaleSelectorPack {
  locale: "en" | "zh-CN";
  composerKeywords: readonly string[];
  composerPlaceholderPrefixes: readonly string[];
  composerPlaceholderTemplates: ReadonlyArray<{ prefix: string; suffix: string }>;
  botNameFieldLabels: readonly string[];
  sendButtonLabels: readonly string[];
  searchButtonLabels: readonly string[];
  searchFieldHints: readonly string[];
  newBotButtonLabels: readonly string[];
  modalTitleHints: readonly string[];
  modalNameFieldHints: readonly string[];
  modalCreateButtonLabels: readonly string[];
  sidebarExclusionHints: readonly string[];
}

export const LOCALE_SELECTORS: Readonly<Record<"en" | "zh-CN", AxLocaleSelectorPack>> = {
  en: {
    locale: "en",
    composerKeywords: [
      "Prompt",
      "Message",
      "Message input",
      "Type a message",
      "Write a message",
      "Ask anything",
      "Composer",
    ],
    composerPlaceholderPrefixes: [
      "Message ",
      "Ask ",
      "Send a message to ",
      "Chat with ",
      "Reply to ",
      "Talk to ",
    ],
    composerPlaceholderTemplates: [
      { prefix: "Send a message to ", suffix: "" },
      { prefix: "Chat with ", suffix: "" },
      { prefix: "Reply to ", suffix: "" },
      { prefix: "Talk to ", suffix: "" },
      { prefix: "Message ", suffix: "" },
      { prefix: "Ask ", suffix: " anything" },
      { prefix: "Ask ", suffix: "" },
    ],
    botNameFieldLabels: [
      "Bot name",
      "Bot Name",
      "Agent name",
      "Group name",
      "Group Name",
      "Chat name",
      "Name",
    ],
    sendButtonLabels: ["Send", "Send message", "Submit"],
    searchButtonLabels: ["Search", "Search bots", "Find", "Find bot"],
    searchFieldHints: ["Search", "Find", "Filter"],
    newBotButtonLabels: ["New Bot", "Create Bot", "Create new bot", "Add Bot"],
    modalTitleHints: ["Create new Bot", "Create Bot", "New Bot"],
    modalNameFieldHints: [
      "Name your bot",
      "Give your bot a name",
      "Bot name",
      "Enter bot name",
    ],
    modalCreateButtonLabels: ["Create", "Create Bot", "Save"],
    sidebarExclusionHints: [
      "View conversation details",
      "Conversation details",
      "Message actions",
      "Bot settings",
      "Delete",
      "Rename",
      "Info",
      "More options",
    ],
  },
  "zh-CN": {
    locale: "zh-CN",
    composerKeywords: ["提示词", "发消息", "输入消息", "消息输入框", "提问"],
    composerPlaceholderPrefixes: ["给 ", "给", "向 ", "向", "发消息给 ", "发消息给", "与 ", "与"],
    composerPlaceholderTemplates: [
      { prefix: "给 ", suffix: " 发消息" },
      { prefix: "给", suffix: "发消息" },
      { prefix: "向 ", suffix: " 提问" },
      { prefix: "向", suffix: "提问" },
      { prefix: "发消息给 ", suffix: "" },
      { prefix: "发消息给", suffix: "" },
      { prefix: "与 ", suffix: " 对话" },
      { prefix: "与", suffix: "对话" },
    ],
    botNameFieldLabels: [
      "Bot 名称",
      "机器人名称",
      "群名称",
      "群组名称",
      "群聊名称",
      "名称",
    ],
    sendButtonLabels: ["发送", "发送消息", "提交"],
    searchButtonLabels: ["搜索", "搜索 Bot", "查找"],
    searchFieldHints: ["搜索", "查找", "筛选"],
    newBotButtonLabels: ["新建 Bot", "创建新 Bot", "新建机器人", "创建 Bot"],
    modalTitleHints: ["创建新 Bot", "新建 Bot", "创建机器人"],
    modalNameFieldHints: ["给你的 Bot 起个名字", "Bot 名称", "机器人名称", "输入 Bot 名称"],
    modalCreateButtonLabels: ["创建", "创建 Bot", "保存"],
    sidebarExclusionHints: [
      "查看对话详情",
      "对话详情",
      "消息操作",
      "Bot 设置",
      "删除",
      "重命名",
      "更多操作",
    ],
  },
};

function getLocalePacks(locale: AxLocale): readonly AxLocaleSelectorPack[] {
  if (locale === "en") return [LOCALE_SELECTORS.en];
  if (locale === "zh-CN") return [LOCALE_SELECTORS["zh-CN"]];
  return [LOCALE_SELECTORS.en, LOCALE_SELECTORS["zh-CN"]];
}

export interface AxNode {
  indent: number;
  idx: number;
  token: string | null;
  role: string;
  title?: string;
  label?: string;
  placeholder?: string;
  value?: string;
  description?: string;
  enabled: boolean;
  rest: string;
  raw: string;
  parentIdx?: number | null;
}

export interface AxWindowInfo {
  pid: number;
  window_id: number;
  app_name?: string;
  title?: string;
  is_on_screen?: boolean;
  on_current_space?: boolean;
  bounds?: { x?: number; y?: number; width?: number; height?: number };
  layer?: number;
  kind?: string;
}

export interface CuaWindowState {
  snapshot_id?: string;
  ui_tree_revision?: number;
  tree_markdown?: string;
  elements?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface CuaRefusal {
  code: string | null;
  message: string;
  raw: unknown;
}

export interface CuaExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  error?: Error;
}

export type CuaCommandRunner = (
  command: string,
  args: readonly string[],
  options: { timeoutMs: number; signal?: AbortSignal },
) => Promise<CuaExecResult>;

export interface L5AxBackgroundOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  cuaBin?: string;
  locale?: AxLocale;
  /** Default true unless `GROKBOT_L5_AX_DISABLED=1` or explicitly disabled. */
  enabled?: boolean;
  /** Whether to launch Grok Bot silently via `launch_app` if no window is open (default: true). */
  autoLaunchInBackground?: boolean;
  /** Optional macOS TCC read-only check during `probe()` (default: false for instant probes). */
  checkPermissions?: boolean;
  /** Per-CLI invocation timeout in ms (default: 30000). */
  commandTimeoutMs?: number;
  /** Custom async subprocess runner (for tests; STILL verified by `assertSafeCommand`). */
  runner?: CuaCommandRunner;
  /** Optional binary existence check override for tests. */
  binaryExists?: (binPath: string) => boolean;
  /** Optional sleep override for tests. */
  sleepMs?: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** Optional resolver converting bot ID/alias to exact bot name for composer verification. */
  resolveBotName?: (
    botRef: string,
  ) => Promise<{ id: string; name: string } | null> | { id: string; name: string } | null;
}

export interface ComposerVerificationResult {
  verified: boolean;
  method: "composer_placeholder" | "header_and_composer_role" | "mismatch" | "unverified";
  composer: AxNode | null;
  detectedTargetName?: string | null;
  matchedHeader?: AxNode | null;
  reason: string;
}

export interface AxTextInputResult {
  method: "ax_set_value" | "background_type_text";
  chunks: number;
}

export interface AxInspectResult {
  window: AxWindowInfo;
  snapshotId: string | null;
  uiTreeRevision: number | null;
  treeMarkdown: string;
  nodes: AxNode[];
}

export interface AxOpenBotResult {
  botName: string;
  alreadyOpen: boolean;
  verified: boolean;
  via: "already_open" | "sidebar" | "search";
  verification: ComposerVerificationResult;
}

export interface AxSendMessageOptions {
  botName: string;
  text: string;
  signal?: AbortSignal;
}

export interface AxSendMessageResult {
  sent: boolean;
  botName: string;
  chars: number;
  inputMethod: AxTextInputResult["method"];
  submitMethod: "click_send_button" | "press_return";
  verificationMethod: ComposerVerificationResult["method"];
}

export interface AxCreateBotOptions {
  name: string;
  shape?: string;
  color?: string;
  initialPrompt?: string;
  promptFile?: string;
  signal?: AbortSignal;
}

export interface AxCreateBotResult {
  created: boolean;
  botName: string;
  inputMethod: AxTextInputResult["method"];
  initialMessage?: AxSendMessageResult | null;
}

export interface AxRespondWidgetOptions {
  botName: string;
  optionText: string;
  signal?: AbortSignal;
}

export interface AxRespondWidgetResult {
  clicked: boolean;
  botName: string;
  optionText: string;
  matchedLabel: string;
}

// ---------------------------------------------------------------------------
// AX Tree Parsing & Multi-Locale Matching Helpers (Pure & Unit-Testable)
// ---------------------------------------------------------------------------

function extractQuotedAttr(rest: string, attrName: string): string | undefined {
  const re = new RegExp(`${attrName}="((?:[^"\\\\]|\\\\.)*)"`, "u");
  const match = re.exec(rest);
  if (!match) return undefined;
  return match[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\");
}

function extractEqualsValue(rest: string): string | undefined {
  const match = /(?:^|\s)=\s*"((?:[^"\\]|\\.)*)"/u.exec(rest);
  if (!match) return undefined;
  return match[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\");
}

function extractParenthesizedLabel(rest: string): string | undefined {
  // Strip key="value" pairs first so parentheses inside placeholder/value don't confuse label lookup
  const stripped = rest.replace(/[a-zA-Z0-9_-]+="(?:[^"\\]|\\.)*"/gu, "");
  const match = /\(([^()]+)\)/u.exec(stripped);
  return match ? match[1].trim() : undefined;
}

function extractStandaloneQuotedTitle(rest: string): string | undefined {
  // Remove key="value" and = "value" segments first
  const stripped = rest
    .replace(/[a-zA-Z0-9_-]+="(?:[^"\\]|\\.)*"/gu, "")
    .replace(/(?:^|\s)=\s*"(?:[^"\\]|\\.)*"/gu, "");
  const match = /"((?:[^"\\]|\\.)*)"/u.exec(stripped);
  if (!match) return undefined;
  return match[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\");
}

/**
 * Parses `cua-driver` `tree_markdown` lines into structured `AxNode` records.
 */
export function parseTreeMarkdown(state: Pick<CuaWindowState, "snapshot_id" | "tree_markdown">): AxNode[] {
  const snap = typeof state?.snapshot_id === "string" ? state.snapshot_id : "";
  const md = typeof state?.tree_markdown === "string" ? state.tree_markdown : "";
  const nodes: AxNode[] = [];
  const rowRe = /^(\s*)-\s*\[(\d+)\]\s+(\S+)(.*)$/u;

  for (const line of md.split("\n")) {
    const match = rowRe.exec(line);
    if (!match) continue;
    const indent = match[1].length;
    const idx = Number(match[2]);
    const role = match[3];
    const rest = match[4].trim();
    const raw = line.trim();
    const placeholder = extractQuotedAttr(rest, "placeholder");
    const value = extractQuotedAttr(rest, "value") ?? extractEqualsValue(rest);
    const description = extractQuotedAttr(rest, "description");
    const label = extractParenthesizedLabel(rest) ?? extractQuotedAttr(rest, "label");
    const title = extractStandaloneQuotedTitle(rest) ?? extractQuotedAttr(rest, "title");
    const enabled =
      !rest.includes("enabled=false") && !rest.includes("disabled=true");

    nodes.push({
      indent,
      idx,
      token: snap ? `${snap}:${idx}` : null,
      role,
      ...(title !== undefined ? { title } : {}),
      ...(label !== undefined ? { label } : {}),
      ...(placeholder !== undefined ? { placeholder } : {}),
      ...(value !== undefined ? { value } : {}),
      ...(description !== undefined ? { description } : {}),
      enabled,
      rest,
      raw,
    });
  }

  return nodes;
}

/**
 * Parses `get_window_state` output supporting BOTH structured `elements` arrays
 * and `tree_markdown` fallback.
 */
export function parseAxNodes(state: CuaWindowState | null | undefined): AxNode[] {
  if (!state || typeof state !== "object") return [];

  const mdNodes = parseTreeMarkdown(state);
  const rawElements = Array.isArray(state.elements) ? state.elements : [];
  if (rawElements.length === 0) {
    return mdNodes;
  }

  const snap = typeof state.snapshot_id === "string" ? state.snapshot_id : "";
  const mdByIdx = new Map<number, AxNode>();
  for (const n of mdNodes) {
    mdByIdx.set(n.idx, n);
  }

  const out: AxNode[] = [];
  for (let i = 0; i < rawElements.length; i += 1) {
    const el = rawElements[i];
    if (!el || typeof el !== "object") continue;

    const idxVal =
      typeof el.index === "number"
        ? el.index
        : typeof el.idx === "number"
          ? el.idx
          : typeof el.row === "number"
            ? el.row
            : i;
    const mdNode = mdByIdx.get(idxVal);

    const role = String(
      el.role ?? el.ax_role ?? mdNode?.role ?? "AXUnknown",
    );
    const token =
      typeof el.element_token === "string" && el.element_token
        ? el.element_token
        : typeof el.token === "string" && el.token
          ? el.token
          : mdNode?.token ?? (snap ? `${snap}:${idxVal}` : null);
    const title =
      typeof el.title === "string"
        ? el.title
        : mdNode?.title;
    const label =
      typeof el.label === "string"
        ? el.label
        : typeof el.description === "string"
          ? el.description
          : typeof el.ax_description === "string"
            ? el.ax_description
            : mdNode?.label;
    const placeholder =
      typeof el.placeholder === "string"
        ? el.placeholder
        : typeof el.placeholder_value === "string"
          ? el.placeholder_value
          : mdNode?.placeholder;
    const value =
      typeof el.value === "string"
        ? el.value
        : typeof el.ax_value === "string"
          ? el.ax_value
          : mdNode?.value;
    const enabled =
      typeof el.enabled === "boolean"
        ? el.enabled
        : typeof el.disabled === "boolean"
          ? !el.disabled
          : mdNode?.enabled ?? true;
    const parentIdx =
      typeof el.parent_index === "number"
        ? el.parent_index
        : typeof el.parent === "number"
          ? el.parent
          : null;

    const synthesizedParts = [
      `[${idxVal}]`,
      role,
      title ? `"${title}"` : "",
      label ? `(${label})` : "",
      placeholder ? `placeholder="${placeholder}"` : "",
      value ? `value="${value}"` : "",
      enabled ? "" : "enabled=false",
    ].filter(Boolean);

    out.push({
      indent: mdNode?.indent ?? (typeof el.depth === "number" ? el.depth * 2 : 0),
      idx: idxVal,
      token,
      role,
      ...(title !== undefined ? { title } : {}),
      ...(label !== undefined ? { label } : {}),
      ...(placeholder !== undefined ? { placeholder } : {}),
      ...(value !== undefined ? { value } : {}),
      enabled,
      rest: mdNode?.rest ?? synthesizedParts.slice(2).join(" "),
      raw: mdNode?.raw ?? `- ${synthesizedParts.join(" ")}`,
      parentIdx,
    });
  }

  return out;
}

function normalizeText(input: string | undefined | null): string {
  return (input ?? "")
    .trim()
    .replace(/\s+/g, " ")
    .toLowerCase();
}

function stripTrailingEllipsis(input: string): string {
  return input.trim().replace(/(?:\.{3}|…)+$/u, "").trim();
}

export function escapeQueryLiteral(text: string): string {
  return String(text || "").replace(/[|\\()[\]{}.*+?^$]/gu, "");
}

function nodeTextBag(node: AxNode): string[] {
  return [
    node.title,
    node.label,
    node.placeholder,
    node.description,
    node.value,
  ].filter((s): s is string => typeof s === "string" && s.trim().length > 0);
}

function matchesAnyLabel(
  node: AxNode,
  labels: readonly string[],
  mode: "exact" | "contains" = "exact",
): boolean {
  const candidates = nodeTextBag(node).map(normalizeText);
  for (const label of labels) {
    const target = normalizeText(label);
    if (!target) continue;
    for (const candidate of candidates) {
      if (mode === "exact" ? candidate === target : candidate.includes(target)) {
        return true;
      }
    }
    if (
      mode === "exact" &&
      (node.raw.toLowerCase().includes(`(${target})`) ||
        node.raw.toLowerCase().includes(`"${target}"`))
    ) {
      return true;
    }
    if (mode === "contains" && node.raw.toLowerCase().includes(target)) {
      return true;
    }
  }
  return false;
}

/**
 * Extracts a targeted bot or group name from a localized composer placeholder
 * (e.g., `"Message ResearchBot"`, `"Ask X-Scout..."`, `"给 熬鹰资本 发消息"`).
 * Returns `null` when the placeholder is generic (e.g., `"Type a message"`,
 * `"Message group"`, `"Message everyone"`, `"给群聊发消息"`, `"提示词"`) so
 * callers cleanly fall back to active chat header/field verification.
 */
export function extractBotNameFromPlaceholder(
  placeholder: string | undefined | null,
  locale: AxLocale = "auto",
): string | null {
  if (!placeholder || typeof placeholder !== "string") return null;
  const cleaned = stripTrailingEllipsis(placeholder);
  if (!cleaned) return null;

  const genericPlaceholders = new Set([
    "message",
    "a message",
    "type a message",
    "write a message",
    "send a message",
    "prompt",
    "anything",
    "ask anything",
    "message group",
    "message the group",
    "message this group",
    "message group chat",
    "message everyone",
    "message all",
    "message members",
    "message all members",
    "message chat",
    "message the chat",
    "message bots",
    "message the bots",
    "send a message to the group",
    "send a message to group",
    "send a message to this group",
    "send a message to everyone",
    "send a message to all members",
    "send a message to the chat",
    "ask the group",
    "ask group",
    "ask everyone",
    "chat with the group",
    "chat with group",
    "chat with everyone",
    "提示词",
    "消息",
    "输入消息",
    "发消息",
    "发消息到群聊",
    "发消息到群组",
    "发消息到群里",
    "在群里发消息",
    "在群聊发消息",
    "在群聊中发消息",
    "在群中发消息",
    "给群聊发消息",
    "给群组发消息",
    "给群发消息",
    "给本群发消息",
    "给群里发消息",
    "给群成员发消息",
    "给所有人发消息",
    "给全员发消息",
    "向群聊提问",
    "向群组提问",
    "向所有人提问",
    "发消息给群聊",
    "发消息给群组",
    "发消息给所有人",
  ]);
  const genericExtractedTargets = new Set([
    "group",
    "the group",
    "this group",
    "group chat",
    "the group chat",
    "everyone",
    "all",
    "all members",
    "members",
    "the members",
    "chat",
    "the chat",
    "this chat",
    "room",
    "the room",
    "channel",
    "the channel",
    "bots",
    "the bots",
    "all bots",
    "team",
    "the team",
    "群",
    "群聊",
    "群组",
    "本群",
    "当前群",
    "当前群聊",
    "这个群",
    "群里",
    "群内",
    "群成员",
    "所有成员",
    "全部成员",
    "所有人",
    "全员",
    "大家",
    "对话",
    "聊天",
  ]);
  if (genericPlaceholders.has(normalizeText(cleaned))) {
    return null;
  }

  for (const pack of getLocalePacks(locale)) {
    for (const tpl of pack.composerPlaceholderTemplates) {
      const lowerCleaned = cleaned.toLowerCase();
      const lowerPrefix = tpl.prefix.toLowerCase();
      const lowerSuffix = tpl.suffix.toLowerCase();

      if (!lowerCleaned.startsWith(lowerPrefix)) continue;
      if (lowerSuffix && !lowerCleaned.endsWith(lowerSuffix)) continue;

      const start = tpl.prefix.length;
      const end = lowerSuffix ? cleaned.length - tpl.suffix.length : cleaned.length;
      if (end <= start) continue;

      const extracted = stripTrailingEllipsis(cleaned.slice(start, end));
      if (!extracted) continue;
      const extractedNorm = normalizeText(extracted);
      if (
        genericPlaceholders.has(extractedNorm) ||
        genericExtractedTargets.has(extractedNorm)
      ) {
        return null;
      }
      return extracted;
    }
  }

  return null;
}

function isLikelySearchOrModalInput(node: AxNode, locale: AxLocale): boolean {
  if (node.role === "AXSearchField") return true;
  const packs = getLocalePacks(locale);
  for (const pack of packs) {
    if (matchesAnyLabel(node, pack.modalNameFieldHints, "contains")) return true;
    if (matchesAnyLabel(node, pack.botNameFieldLabels, "exact")) return true;
    if (
      node.role === "AXTextField" &&
      matchesAnyLabel(node, pack.searchFieldHints, "exact")
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Locates the chat composer control using multi-locale hints + AX Role fallback (`AXTextArea`).
 */
export function findComposerNode(
  nodes: readonly AxNode[],
  botName?: string,
  locale: AxLocale = "auto",
): AxNode | null {
  const packs = getLocalePacks(locale);
  const targetNorm = botName ? normalizeText(botName) : "";

  const candidates = nodes.filter(
    (n) =>
      n.token &&
      (n.role === "AXTextArea" || n.role === "AXTextField") &&
      !isLikelySearchOrModalInput(n, locale),
  );
  if (candidates.length === 0) return null;

  // Priority 1: AXTextArea whose placeholder explicitly matches target botName
  if (targetNorm) {
    const exactPlaceholderMatch = candidates.find((n) => {
      const extracted = extractBotNameFromPlaceholder(n.placeholder, locale);
      return extracted !== null && normalizeText(extracted) === targetNorm;
    });
    if (exactPlaceholderMatch) return exactPlaceholderMatch;
  }

  // Priority 2: AXTextArea matching any EN/ZH composer keyword or bot-scoped placeholder
  const keywordMatch = candidates.find((n) => {
    if (n.role !== "AXTextArea") return false;
    if (extractBotNameFromPlaceholder(n.placeholder, locale) !== null) return true;
    return packs.some((pack) => matchesAnyLabel(n, pack.composerKeywords, "contains"));
  });
  if (keywordMatch) return keywordMatch;

  // Priority 3: Structural AX Role fallback — enabled AXTextArea in chat pane
  const textAreaFallback = candidates.find(
    (n) => n.role === "AXTextArea" && n.enabled,
  );
  if (textAreaFallback) return textAreaFallback;

  // Priority 4: Any AXTextArea even if enabled state wasn't annotated
  const anyTextArea = candidates.find((n) => n.role === "AXTextArea");
  if (anyTextArea) return anyTextArea;

  // Priority 5: AXTextField matching composer keywords
  return (
    candidates.find((n) =>
      packs.some((pack) => matchesAnyLabel(n, pack.composerKeywords, "contains")),
    ) ?? null
  );
}

function matchesActiveHeaderTitle(
  rawText: string | undefined,
  targetNorm: string,
): boolean {
  const norm = normalizeText(rawText);
  if (!norm || !targetNorm) return false;
  if (norm === targetNorm) return true;
  if (norm.startsWith(`${targetNorm} (`) || norm.startsWith(`${targetNorm} ·`)) {
    return true;
  }
  return false;
}

export function findActiveChatHeaderForBot(
  nodes: readonly AxNode[],
  botName: string,
  locale: AxLocale = "auto",
): AxNode | null {
  const targetNorm = normalizeText(botName);
  if (!targetNorm) return null;
  const packs = getLocalePacks(locale);

  // 1. AXHeading matching exact bot/group name or group header with member count suffix
  //    (e.g., "X Search Squad (4)" or "X推文检索总群 · 4 位成员").
  const heading = nodes.find((n) => {
    if (n.role !== "AXHeading") return false;
    return nodeTextBag(n).some((t) => matchesActiveHeaderTitle(t, targetNorm));
  });
  if (heading) return heading;

  // 2. Editable header Bot/Group Name AXTextField matching exact name or group header suffix
  const botNameField = nodes.find((n) => {
    if (n.role !== "AXTextField") return false;
    const isNameField = packs.some((pack) =>
      matchesAnyLabel(n, pack.botNameFieldLabels, "contains"),
    );
    if (!isNameField) return false;
    return (
      matchesActiveHeaderTitle(n.value, targetNorm) ||
      matchesActiveHeaderTitle(n.title, targetNorm)
    );
  });
  if (botNameField) return botNameField;

  return null;
}

/**
 * STRICT COMPOSER TARGET VERIFICATION BEFORE SENDING.
 *
 * Prevents cross-bot leakage:
 * 1. If the composer placeholder names a DIFFERENT bot, immediately returns `verified: false` (`mismatch`).
 * 2. If the composer placeholder matches `botName` (EN or ZH template), returns `verified: true` (`composer_placeholder`).
 * 3. If the composer uses a generic placeholder, requires an active chat `AXHeading` or Bot Name
 *    `AXTextField` matching exact `botName` (`header_and_composer_role`).
 * 4. Otherwise returns `verified: false` (`unverified`) and refuses to type/send.
 */
export function verifyComposerTarget(
  nodes: readonly AxNode[],
  botName: string,
  locale: AxLocale = "auto",
): ComposerVerificationResult {
  const targetNorm = normalizeText(botName);
  if (!targetNorm) {
    return {
      verified: false,
      method: "unverified",
      composer: null,
      reason: "Target bot name is empty.",
    };
  }

  const composer = findComposerNode(nodes, botName, locale);
  if (!composer) {
    return {
      verified: false,
      method: "unverified",
      composer: null,
      reason: `Composer input (AXTextArea) not found in Grok Bot AX tree for "${botName}".`,
    };
  }

  const placeholderTarget =
    extractBotNameFromPlaceholder(composer.placeholder, locale) ??
    extractBotNameFromPlaceholder(composer.description, locale) ??
    extractBotNameFromPlaceholder(composer.label, locale);
  if (placeholderTarget !== null) {
    if (normalizeText(placeholderTarget) === targetNorm) {
      return {
        verified: true,
        method: "composer_placeholder",
        composer,
        detectedTargetName: placeholderTarget,
        reason: `Composer placeholder verified for "${botName}".`,
      };
    }
    return {
      verified: false,
      method: "mismatch",
      composer,
      detectedTargetName: placeholderTarget,
      reason: `Safety abort: composer placeholder targets "${placeholderTarget}", expected "${botName}".`,
    };
  }

  // Generic placeholder fallback: require explicit active chat header match
  const header = findActiveChatHeaderForBot(nodes, botName, locale);
  if (header) {
    return {
      verified: true,
      method: "header_and_composer_role",
      composer,
      detectedTargetName: botName,
      matchedHeader: header,
      reason: `Active chat header (${header.role}) + composer role verified for "${botName}".`,
    };
  }

  return {
    verified: false,
    method: "unverified",
    composer,
    detectedTargetName: null,
    reason: `Safety abort: could not verify that "${botName}" is the active conversation in Grok Bot.`,
  };
}

/**
 * Finds the sidebar navigation control for a specific bot across EN & ZH locales
 * while excluding conversation-detail / message-action buttons.
 */
export function findSidebarBotButton(
  nodes: readonly AxNode[],
  botName: string,
  locale: AxLocale = "auto",
): AxNode | null {
  const targetNorm = normalizeText(botName);
  if (!targetNorm) return null;

  const packs = getLocalePacks(locale);
  const exclusions = packs.flatMap((p) => p.sidebarExclusionHints).map(normalizeText);
  const sidebarRoles = new Set(["AXButton", "AXRow", "AXCell", "AXLink", "AXMenuItem"]);

  const isExcluded = (node: AxNode): boolean => {
    const rawLower = node.raw.toLowerCase();
    return exclusions.some((hint) => hint && rawLower.includes(hint));
  };

  const clickable = nodes.filter(
    (n) => n.token && sidebarRoles.has(n.role) && !isExcluded(n),
  );

  // Priority 1: Exact label/title match OR "<botName>, <unread badge>" match
  const exact = clickable.find((n) => {
    for (const text of [n.label, n.title, n.description]) {
      const norm = normalizeText(text);
      if (!norm) continue;
      if (norm === targetNorm) return true;
      if (norm.startsWith(`${targetNorm},`) || norm.startsWith(`${targetNorm} (`)) {
        return true;
      }
    }
    const rawLower = n.raw.toLowerCase();
    return (
      rawLower.includes(`(${targetNorm})`) ||
      rawLower.includes(`(${targetNorm},`) ||
      rawLower.includes(`"${targetNorm}"`)
    );
  });
  if (exact) return exact;

  // Priority 2: AXButton containing exact botName token (excluding header actions)
  return (
    clickable.find((n) => {
      if (n.role !== "AXButton") return false;
      const bag = nodeTextBag(n).map(normalizeText);
      return bag.some(
        (t) =>
          t === targetNorm ||
          t.startsWith(`${targetNorm},`) ||
          t.startsWith(`${targetNorm} `),
      );
    }) ?? null
  );
}

export function findSendButton(
  nodes: readonly AxNode[],
  locale: AxLocale = "auto",
): AxNode | null {
  const packs = getLocalePacks(locale);
  const labels = packs.flatMap((p) => p.sendButtonLabels);

  return (
    nodes.find(
      (n) =>
        n.role === "AXButton" &&
        n.token &&
        n.enabled &&
        matchesAnyLabel(n, labels, "exact"),
    ) ?? null
  );
}

export function findSearchButton(
  nodes: readonly AxNode[],
  locale: AxLocale = "auto",
): AxNode | null {
  const packs = getLocalePacks(locale);
  const labels = packs.flatMap((p) => p.searchButtonLabels);

  return (
    nodes.find(
      (n) =>
        n.role === "AXButton" &&
        n.token &&
        n.enabled &&
        matchesAnyLabel(n, labels, "exact"),
    ) ?? null
  );
}

export function findSearchInput(
  nodes: readonly AxNode[],
  locale: AxLocale = "auto",
): AxNode | null {
  const packs = getLocalePacks(locale);
  const botNameLabels = packs.flatMap((p) => p.botNameFieldLabels);
  const searchHints = packs.flatMap((p) => p.searchFieldHints);

  // Priority 1: Native AXSearchField
  const searchField = nodes.find((n) => n.role === "AXSearchField" && n.token);
  if (searchField) return searchField;

  // Priority 2: AXTextField matching search hints (and NOT the Bot Name header input)
  const hinted = nodes.find(
    (n) =>
      n.role === "AXTextField" &&
      n.token &&
      !matchesAnyLabel(n, botNameLabels, "contains") &&
      matchesAnyLabel(n, searchHints, "contains"),
  );
  if (hinted) return hinted;

  // Priority 3: Fallback AXTextField excluding Bot Name & modal name inputs
  const modalHints = packs.flatMap((p) => p.modalNameFieldHints);
  return (
    nodes.find(
      (n) =>
        n.role === "AXTextField" &&
        n.token &&
        !matchesAnyLabel(n, botNameLabels, "contains") &&
        !matchesAnyLabel(n, modalHints, "contains"),
    ) ?? null
  );
}

export function findNewBotButton(
  nodes: readonly AxNode[],
  locale: AxLocale = "auto",
): AxNode | null {
  const packs = getLocalePacks(locale);
  const labels = packs.flatMap((p) => p.newBotButtonLabels);

  return (
    nodes.find(
      (n) =>
        n.role === "AXButton" &&
        n.token &&
        n.enabled &&
        matchesAnyLabel(n, labels, "exact"),
    ) ??
    nodes.find(
      (n) =>
        n.role === "AXButton" &&
        n.token &&
        n.enabled &&
        matchesAnyLabel(n, labels, "contains"),
    ) ??
    null
  );
}

export function findModalBotNameInput(
  nodes: readonly AxNode[],
  locale: AxLocale = "auto",
): AxNode | null {
  const packs = getLocalePacks(locale);
  const hints = packs.flatMap((p) => p.modalNameFieldHints);

  // Priority 1: AXTextField with EN/ZH modal placeholder/label
  const hinted = nodes.find(
    (n) =>
      n.role === "AXTextField" &&
      n.token &&
      matchesAnyLabel(n, hints, "contains"),
  );
  if (hinted) return hinted;

  // Priority 2: AXTextField nested under an AXDialog / AXSheet container
  const dialogIdxs = new Set(
    nodes
      .filter((n) => n.role === "AXDialog" || n.role === "AXSheet")
      .map((n) => n.idx),
  );
  if (dialogIdxs.size > 0) {
    const insideDialog = nodes.find(
      (n) =>
        n.role === "AXTextField" &&
        n.token &&
        n.parentIdx !== null &&
        n.parentIdx !== undefined &&
        dialogIdxs.has(n.parentIdx),
    );
    if (insideDialog) return insideDialog;
  }

  return null;
}

export function findModalCreateButton(
  nodes: readonly AxNode[],
  locale: AxLocale = "auto",
): AxNode | null {
  const packs = getLocalePacks(locale);
  const labels = packs.flatMap((p) => p.modalCreateButtonLabels);
  const newBotLabels = packs.flatMap((p) => p.newBotButtonLabels).map(normalizeText);

  return (
    nodes.find((n) => {
      if (n.role !== "AXButton" || !n.token) return false;
      const bag = nodeTextBag(n).map(normalizeText);
      if (bag.some((t) => newBotLabels.includes(t))) return false;
      return matchesAnyLabel(n, labels, "exact");
    }) ?? null
  );
}

/**
 * Finds a non-high-risk widget choice button matching `optionText`.
 * Explicitly refuses any permission, credential, shell, payment, or destructive label.
 */
export function findSafeWidgetOptionButton(
  nodes: readonly AxNode[],
  optionText: string,
): AxNode | null {
  const targetNorm = normalizeText(optionText);
  if (!targetNorm) return null;

  for (const pattern of HIGH_RISK_WIDGET_PATTERNS) {
    if (pattern.test(optionText)) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        "Refused high-risk permission/credential/destructive action via L5 AX fallback; complete this approval manually in Grok Bot.",
      );
    }
  }

  const candidate =
    nodes.find((n) => {
      if (n.role !== "AXButton" || !n.token || !n.enabled) return false;
      return nodeTextBag(n).some((t) => normalizeText(t) === targetNorm);
    }) ?? null;

  if (!candidate) return null;

  const fullText = `${candidate.title ?? ""} ${candidate.label ?? ""} ${candidate.description ?? ""}`;
  for (const pattern of HIGH_RISK_WIDGET_PATTERNS) {
    if (pattern.test(fullText)) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        "Matched widget button looks like a high-risk approval/secret control; refusing automated click.",
      );
    }
  }

  return candidate;
}

export function extractCuaRefusal(data: unknown): CuaRefusal | null {
  if (!data || typeof data !== "object") return null;
  const obj = data as Record<string, unknown>;
  const errObj = obj.error;
  const refusal = obj.refusal ?? obj.refusal_reason;
  const codeCandidate =
    typeof obj.code === "string"
      ? obj.code
      : errObj && typeof errObj === "object" && typeof (errObj as Record<string, unknown>).code === "string"
        ? String((errObj as Record<string, unknown>).code)
        : null;

  const refusalCodes = new Set([
    "background_unavailable",
    "target_focus_unconfirmed",
    "screen_locked",
    "window_scope_unproven",
    "stale_revision",
    "app_unresponsive",
    "ax_window_unresolved",
    "window_id_not_found",
    "automation_consent_required",
  ]);

  if (errObj || refusal || (codeCandidate && refusalCodes.has(codeCandidate))) {
    const msg =
      typeof errObj === "string"
        ? errObj
        : errObj && typeof errObj === "object" && typeof (errObj as Record<string, unknown>).message === "string"
          ? String((errObj as Record<string, unknown>).message)
          : typeof refusal === "string"
            ? refusal
            : codeCandidate ?? "cua-driver refused action in pure-background mode";
    return {
      code: codeCandidate,
      message: msg,
      raw: data,
    };
  }

  return null;
}

// ---------------------------------------------------------------------------
// Default Async Subprocess Runner & Binary Discovery
// ---------------------------------------------------------------------------

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new AppError(499, "api/cancelled", "L5 AX operation cancelled."));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new AppError(499, "api/cancelled", "L5 AX operation cancelled."));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function defaultCommandRunner(
  command: string,
  args: readonly string[],
  options: { timeoutMs: number; signal?: AbortSignal },
): Promise<CuaExecResult> {
  // Always verify safety even if invoked directly
  assertSafeCommand(command, args);

  return new Promise((resolve) => {
    execFile(
      command,
      [...args],
      {
        encoding: "utf8",
        timeout: options.timeoutMs,
        maxBuffer: 10 * 1024 * 1024,
        windowsHide: true,
        signal: options.signal,
      },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({
            exitCode: 0,
            stdout: stdout ?? "",
            stderr: stderr ?? "",
          });
          return;
        }
        const execErr = err as NodeJS.ErrnoException & { code?: number | string };
        const exitCode = typeof execErr.code === "number" ? execErr.code : 1;
        resolve({
          exitCode,
          stdout: stdout ?? "",
          stderr: stderr ?? execErr.message ?? "",
          error: err,
        });
      },
    );
  });
}

export function resolveCuaDriverBinary(options?: {
  cuaBin?: string;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  binaryExists?: (binPath: string) => boolean;
}): string {
  const env = options?.env ?? process.env;
  const homeDir = options?.homeDir ?? os.homedir();
  const exists = options?.binaryExists ?? fs.existsSync;

  const explicit = options?.cuaBin?.trim() || env.CUA_DRIVER_BIN?.trim();
  if (explicit) {
    assertSafeCommand(explicit, []);
    return explicit;
  }

  const candidates = [
    path.join(homeDir, ".local", "bin", "cua-driver"),
    "/opt/homebrew/bin/cua-driver",
    "/usr/local/bin/cua-driver",
  ];
  for (const candidate of candidates) {
    if (exists(candidate)) {
      return candidate;
    }
  }

  return "cua-driver";
}

function buildCompositeQuery(
  parts: readonly string[],
): string {
  const dedup = new Set<string>();
  for (const raw of parts) {
    const clean = escapeQueryLiteral(raw).trim();
    if (clean) dedup.add(clean);
  }
  return Array.from(dedup).join("|");
}

// ---------------------------------------------------------------------------
// L5AxBackgroundTransport Implementation
// ---------------------------------------------------------------------------

export class L5AxBackgroundTransport implements TransportAdapter {
  readonly kind: TransportKind = "l5-ax-background";
  readonly label = "Emergency Pure-Background macOS AX Fallback (cua-driver)";

  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly homeDir: string;
  private readonly locale: AxLocale;
  private readonly enabled: boolean;
  private readonly autoLaunchInBackground: boolean;
  private readonly checkPermissions: boolean;
  private readonly commandTimeoutMs: number;
  private readonly cuaBin: string;
  private readonly runner: CuaCommandRunner;
  private readonly sleepFn: (ms: number, signal?: AbortSignal) => Promise<void>;
  private readonly resolveBotNameFn?: L5AxBackgroundOptions["resolveBotName"];

  private windowLock: Promise<void> = Promise.resolve();
  private readonly activeSessions = new Set<string>();

  constructor(options: L5AxBackgroundOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.env = options.env ?? process.env;
    this.homeDir = options.homeDir ?? os.homedir();
    this.locale = options.locale ?? "auto";
    this.enabled =
      options.enabled ?? this.env.GROKBOT_L5_AX_DISABLED !== "1";
    this.autoLaunchInBackground = options.autoLaunchInBackground ?? true;
    this.checkPermissions = options.checkPermissions ?? false;
    this.commandTimeoutMs = options.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
    this.runner = options.runner ?? defaultCommandRunner;
    this.sleepFn = options.sleepMs ?? defaultSleep;
    this.resolveBotNameFn = options.resolveBotName;
    this.cuaBin = resolveCuaDriverBinary({
      cuaBin: options.cuaBin,
      env: this.env,
      homeDir: this.homeDir,
      binaryExists: options.binaryExists,
    });
  }

  /**
   * Probes whether the L5 pure-background AX adapter is available on this host.
   * Gracefully returns `{ available: false }` on non-macOS or when `cua-driver` is absent.
   * Never throws and never steals window focus.
   */
  async probe(): Promise<TransportCapabilityEntry> {
    const base: Omit<TransportCapabilityEntry, "available" | "configured" | "status" | "reason" | "capabilities"> = {
      transport: this.kind,
      zeroFocusSteal: true,
      survivesAwayPark: false,
      openDebugPorts: 0,
    };

    if (this.platform !== "darwin") {
      return {
        ...base,
        available: false,
        configured: false,
        status: "unavailable",
        reason: `L5 pure-background AX fallback requires macOS (current platform: ${this.platform}).`,
        capabilities: [],
      };
    }

    if (!this.enabled) {
      return {
        ...base,
        available: false,
        configured: false,
        status: "unconfigured",
        reason: "L5 pure-background AX fallback is disabled by configuration.",
        capabilities: [],
      };
    }

    const version = await this.getCuaDriverVersion();
    if (!version) {
      return {
        ...base,
        available: false,
        configured: false,
        status: "unavailable",
        reason: "cua-driver CLI is not installed or not executable.",
        capabilities: [],
      };
    }

    // Read-only daemon liveness check (`cua-driver status` never starts a daemon or touches UI)
    const statusRes = await this.runCuaCli(["status"], PROBE_TIMEOUT_MS);
    if (statusRes.exitCode !== 0) {
      const details = sanitizeErrorMessage(statusRes.stderr || statusRes.stdout || "daemon not running");
      return {
        ...base,
        available: false,
        configured: true,
        status: "degraded",
        reason: `${version} installed, but cua-driver daemon is not running (${details}).`,
        capabilities: [],
      };
    }

    if (this.checkPermissions) {
      const permRes = await this.runCuaCli(
        ["permissions", "status", "--json"],
        PROBE_TIMEOUT_MS,
      );
      if (permRes.exitCode === 0 && permRes.stdout.trim()) {
        try {
          const parsed = JSON.parse(permRes.stdout) as Record<string, unknown>;
          const ax = parsed.accessibility;
          const axGranted =
            typeof ax === "boolean"
              ? ax
              : ax && typeof ax === "object"
                ? (ax as Record<string, unknown>).granted !== false
                : true;
          if (!axGranted) {
            return {
              ...base,
              available: false,
              configured: true,
              status: "degraded",
              reason: `${version} detected, but macOS Accessibility permission is not granted.`,
              capabilities: [],
            };
          }
        } catch {
          // Non-JSON output: do not crash probe
        }
      }
    }

    return {
      ...base,
      available: true,
      configured: true,
      status: "ready",
      reason: `${version} ready (emergency pure-background EN+ZH AX fallback; zero focus steal, zero clipboard touch).`,
      capabilities: [...L5_CAPABILITIES],
    };
  }

  /**
   * `TransportAdapter.dispatch` implementation for emergency pure-background text delivery.
   */
  async dispatch(req: DispatchRequest): Promise<DispatchResult> {
    if (this.platform !== "darwin") {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "transport/unavailable",
          message: `L5 pure-background AX fallback is only available on macOS (current platform: ${this.platform}).`,
          retryable: false,
        },
      };
    }

    if (!this.enabled) {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "transport/unavailable",
          message: "L5 pure-background AX fallback is disabled.",
          retryable: false,
        },
      };
    }

    if (req.attachments && req.attachments.length > 0) {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "api/action-not-permitted",
          message:
            "L5 pure-background AX fallback supports text messages only (file uploads require L1 webhook/Dropbox to avoid file dialogs or clipboard clobbering).",
          retryable: false,
        },
      };
    }

    let botName = req.botName?.trim() || "";
    if (!botName && req.botId && this.resolveBotNameFn) {
      const resolved = await this.resolveBotNameFn(req.botId);
      if (resolved?.name) {
        botName = resolved.name.trim();
      }
    }
    if (!botName) {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "api/bad-request",
          message:
            "L5 pure-background AX dispatch requires an exact botName for strict composer target verification.",
          retryable: false,
        },
      };
    }

    const text = req.text?.trim() ?? "";
    if (!text) {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "api/bad-request",
          message: "Message text must be non-empty.",
          retryable: false,
        },
      };
    }

    const probeResult = await this.probe();
    if (!probeResult.available) {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "transport/unavailable",
          message: probeResult.reason || "L5 pure-background AX fallback is unavailable.",
          retryable: false,
        },
      };
    }

    try {
      await this.sendMessage({
        botName,
        text,
        signal: req.signal,
      });
      return {
        ok: true,
        runId: req.runId,
        transport: this.kind,
        deliveryMode: "transcript-sync",
        deliveryState: "accepted",
      };
    } catch (err) {
      const code = err instanceof AppError ? err.code : "transport/unavailable";
      const retryable = err instanceof AppError ? err.retryable : false;
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code,
          message: sanitizeErrorMessage(err),
          retryable,
        },
      };
    }
  }

  /**
   * Read-only inspection of the Grok Bot accessibility tree (zero focus steal).
   */
  async inspectUi(options?: {
    query?: string;
    maxElements?: number;
    maxDepth?: number;
    signal?: AbortSignal;
  }): Promise<AxInspectResult> {
    this.assertMacOsReady();
    const sessionId = this.makeSessionId("inspect");
    try {
      const win = await this.findGrokBotWindow(sessionId, options?.signal);
      if (!win) {
        throw new AppError(
          503,
          "transport/unavailable",
          "Grok Bot main window is not currently open.",
        );
      }
      const { state, nodes } = await this.queryTree(
        win.pid,
        win.window_id,
        sessionId,
        options?.query,
        {
          maxElements: Math.max(10, Math.min(options?.maxElements ?? 80, 200)),
          maxDepth: options?.maxDepth,
          signal: options?.signal,
        },
      );
      return {
        window: win,
        snapshotId: typeof state.snapshot_id === "string" ? state.snapshot_id : null,
        uiTreeRevision:
          typeof state.ui_tree_revision === "number" ? state.ui_tree_revision : null,
        treeMarkdown: typeof state.tree_markdown === "string" ? state.tree_markdown : "",
        nodes,
      };
    } finally {
      await this.endSessionSafe(sessionId);
    }
  }

  /**
   * Navigates to `botName` in pure-background mode and verifies the active composer target.
   */
  async openBot(
    botName: string,
    options?: { signal?: AbortSignal },
  ): Promise<AxOpenBotResult> {
    this.assertMacOsReady();
    const trimmed = botName.trim();
    if (!trimmed) {
      throw new AppError(400, "api/bad-request", "botName is required.");
    }

    return this.withWindowLock(options?.signal, async () => {
      const sessionId = this.makeSessionId("open");
      try {
        const win = await this.ensureGrokBotWindow(sessionId, options?.signal);
        return await this.openBotInSession(win, sessionId, trimmed, options?.signal);
      } finally {
        await this.endSessionSafe(sessionId);
      }
    });
  }

  /**
   * Sends a text message to `botName` strictly in pure-background mode:
   * - Verifies active bot target before typing AND again before submitting.
   * - Uses AX `set_value` first, falling back ONLY to pure-background `type_text`.
   * - Never steals focus, never touches the clipboard.
   */
  async sendMessage(options: AxSendMessageOptions): Promise<AxSendMessageResult> {
    this.assertMacOsReady();
    const botName = options.botName.trim();
    const text = options.text.trim();
    if (!botName) {
      throw new AppError(400, "api/bad-request", "botName is required.");
    }
    if (!text) {
      throw new AppError(400, "api/bad-request", "Non-empty message text is required.");
    }

    return this.withWindowLock(options.signal, async () => {
      const sessionId = this.makeSessionId("send");
      try {
        const win = await this.ensureGrokBotWindow(sessionId, options.signal);
        const nav = await this.openBotInSession(win, sessionId, botName, options.signal);
        if (!nav.verified) {
          throw new AppError(
            409,
            "api/action-not-permitted",
            `Safety abort: ${nav.verification.reason}`,
          );
        }

        // Fresh read right before typing to get latest composer token + re-verify target
        const packs = getLocalePacks(this.locale);
        const composerQuery = buildCompositeQuery([
          botName,
          ...packs.flatMap((p) => p.composerKeywords),
          ...packs.flatMap((p) => p.botNameFieldLabels),
          ...packs.flatMap((p) => p.sendButtonLabels),
          "AXTextArea",
          "AXHeading",
        ]);
        const { nodes: preTypeNodes } = await this.queryTree(
          win.pid,
          win.window_id,
          sessionId,
          composerQuery,
          { maxElements: 100, signal: options.signal },
        );

        const preTypeVerify = verifyComposerTarget(preTypeNodes, botName, this.locale);
        if (!preTypeVerify.verified || !preTypeVerify.composer?.token) {
          throw new AppError(
            409,
            "api/action-not-permitted",
            `Safety abort before input: ${preTypeVerify.reason}`,
          );
        }

        const inputRes = await this.inputTextPureBackground(
          preTypeVerify.composer.token,
          text,
          sessionId,
          `composer(${botName})`,
          options.signal,
          {
            pid: win.pid,
            windowId: win.window_id,
            query: composerQuery,
          },
        );
        await this.sleepFn(350, options.signal);

        // Fresh read before submit: verify target STILL matches botName (no concurrent user switch!)
        const { nodes: postTypeNodes } = await this.queryTree(
          win.pid,
          win.window_id,
          sessionId,
          composerQuery,
          { maxElements: 100, signal: options.signal },
        );
        const postTypeVerify = verifyComposerTarget(postTypeNodes, botName, this.locale);
        if (!postTypeVerify.verified || !postTypeVerify.composer?.token) {
          throw new AppError(
            409,
            "api/action-not-permitted",
            `Safety abort before submit: ${postTypeVerify.reason}`,
          );
        }

        const sendBtn = findSendButton(postTypeNodes, this.locale);
        let submitMethod: AxSendMessageResult["submitMethod"];
        if (sendBtn?.token) {
          await this.callCuaOk(
            "click",
            {
              element_token: sendBtn.token,
              delivery_mode: REQUIRED_DELIVERY_MODE,
              session: sessionId,
            },
            "click Send button",
            options.signal,
          );
          submitMethod = "click_send_button";
        } else {
          await this.callCuaOk(
            "press_key",
            {
              element_token: postTypeVerify.composer.token,
              key: "return",
              delivery_mode: REQUIRED_DELIVERY_MODE,
              session: sessionId,
            },
            "press Return on verified composer",
            options.signal,
          );
          submitMethod = "press_return";
        }

        return {
          sent: true,
          botName,
          chars: text.length,
          inputMethod: inputRes.method,
          submitMethod,
          verificationMethod: postTypeVerify.method,
        };
      } finally {
        await this.endSessionSafe(sessionId);
      }
    });
  }

  /**
   * Emergency pure-background Bot creation flow (multi-locale EN + ZH).
   * Uses AX `set_value` / background `type_text` only (never clipboard or foreground).
   */
  async createBot(options: AxCreateBotOptions): Promise<AxCreateBotResult> {
    this.assertMacOsReady();
    const botName = options.name.trim();
    if (!botName) {
      throw new AppError(400, "api/bad-request", "Bot name is required.");
    }

    let initialPrompt = options.initialPrompt?.trim() || "";
    if (!initialPrompt && options.promptFile) {
      assertNotForbiddenSecretPath(options.promptFile);
      initialPrompt = fs.readFileSync(options.promptFile, "utf8").trim();
    }

    const inputMethod = await this.withWindowLock(options.signal, async () => {
      const sessionId = this.makeSessionId("create");
      try {
        const win = await this.ensureGrokBotWindow(sessionId, options.signal);
        const packs = getLocalePacks(this.locale);
        const openModalQuery = buildCompositeQuery([
          ...packs.flatMap((p) => p.newBotButtonLabels),
          ...packs.flatMap((p) => p.modalTitleHints),
          ...packs.flatMap((p) => p.modalNameFieldHints),
          "AXDialog",
          "AXSheet",
        ]);

        const { nodes: initialNodes } = await this.queryTree(
          win.pid,
          win.window_id,
          sessionId,
          openModalQuery,
          { maxElements: 90, signal: options.signal },
        );

        let nameField = findModalBotNameInput(initialNodes, this.locale);
        if (!nameField) {
          const newBotBtn = findNewBotButton(initialNodes, this.locale);
          if (!newBotBtn?.token) {
            throw new AppError(
              503,
              "transport/unavailable",
              "New Bot button not found in Grok Bot AX tree (EN/ZH selectors exhausted).",
            );
          }
          await this.callCuaOk(
            "click",
            {
              element_token: newBotBtn.token,
              delivery_mode: REQUIRED_DELIVERY_MODE,
              session: sessionId,
            },
            "click New Bot button",
            options.signal,
          );
          await this.sleepFn(800, options.signal);
        }

        // Optional shape / color selection
        for (const optionLabel of [options.shape, options.color].filter(
          (v): v is string => typeof v === "string" && v.trim().length > 0,
        )) {
          const { nodes: optNodes } = await this.queryTree(
            win.pid,
            win.window_id,
            sessionId,
            escapeQueryLiteral(optionLabel),
            { maxElements: 50, signal: options.signal },
          );
          const match = optNodes.find(
            (n) =>
              n.token &&
              n.enabled &&
              matchesAnyLabel(n, [optionLabel], "contains"),
          );
          if (match?.token) {
            await this.callCuaOk(
              "click",
              {
                element_token: match.token,
                delivery_mode: REQUIRED_DELIVERY_MODE,
                session: sessionId,
              },
              `select option "${optionLabel}"`,
              options.signal,
            );
            await this.sleepFn(200, options.signal);
          }
        }

        const modalQuery = buildCompositeQuery([
          ...packs.flatMap((p) => p.modalNameFieldHints),
          ...packs.flatMap((p) => p.modalCreateButtonLabels),
          "AXTextField",
          "AXDialog",
          "AXSheet",
        ]);
        const { nodes: modalNodes } = await this.queryTree(
          win.pid,
          win.window_id,
          sessionId,
          modalQuery,
          { maxElements: 80, signal: options.signal },
        );

        nameField = findModalBotNameInput(modalNodes, this.locale);
        if (!nameField?.token) {
          throw new AppError(
            503,
            "transport/unavailable",
            "Create Bot modal name field not found in Grok Bot AX tree.",
          );
        }

        const inputRes = await this.inputTextPureBackground(
          nameField.token,
          botName,
          sessionId,
          "create-bot name field",
          options.signal,
          {
            pid: win.pid,
            windowId: win.window_id,
            query: modalQuery,
          },
        );
        await this.sleepFn(500, options.signal);

        const { nodes: submitNodes } = await this.queryTree(
          win.pid,
          win.window_id,
          sessionId,
          modalQuery,
          { maxElements: 80, signal: options.signal },
        );
        const createBtn = findModalCreateButton(submitNodes, this.locale);
        if (!createBtn?.token) {
          throw new AppError(
            503,
            "transport/unavailable",
            "Create Bot submit button not found in Grok Bot AX tree.",
          );
        }
        if (!createBtn.enabled) {
          throw new AppError(
            503,
            "transport/unavailable",
            "Create button remained disabled after pure-background AX input (Electron controlled input did not register change); refusing foreground escalation.",
          );
        }

        await this.callCuaOk(
          "click",
          {
            element_token: createBtn.token,
            delivery_mode: REQUIRED_DELIVERY_MODE,
            session: sessionId,
          },
          "click Create Bot button",
          options.signal,
        );
        await this.sleepFn(2500, options.signal);
        return inputRes.method;
      } finally {
        await this.endSessionSafe(sessionId);
      }
    });

    let initialMessage: AxSendMessageResult | null = null;
    if (initialPrompt) {
      initialMessage = await this.sendMessage({
        botName,
        text: initialPrompt,
        signal: options.signal,
      });
    }

    return {
      created: true,
      botName,
      inputMethod,
      initialMessage,
    };
  }

  /**
   * Clicks a non-high-risk widget option button inside a verified bot chat.
   * Refuses permission, secret, payment, or destructive buttons.
   */
  async respondWidgetOption(
    options: AxRespondWidgetOptions,
  ): Promise<AxRespondWidgetResult> {
    this.assertMacOsReady();
    const botName = options.botName.trim();
    const optionText = options.optionText.trim();
    if (!botName || !optionText) {
      throw new AppError(
        400,
        "api/bad-request",
        "Both botName and optionText are required.",
      );
    }

    // Fail closed immediately on high-risk option text before touching AX
    findSafeWidgetOptionButton([], optionText);

    return this.withWindowLock(options.signal, async () => {
      const sessionId = this.makeSessionId("widget");
      try {
        const win = await this.ensureGrokBotWindow(sessionId, options.signal);
        const nav = await this.openBotInSession(win, sessionId, botName, options.signal);
        if (!nav.verified) {
          throw new AppError(
            409,
            "api/action-not-permitted",
            `Safety abort before widget click: ${nav.verification.reason}`,
          );
        }

        const { nodes } = await this.queryTree(
          win.pid,
          win.window_id,
          sessionId,
          buildCompositeQuery([optionText, botName, "AXButton", "AXTextArea", "AXHeading"]),
          { maxElements: 100, signal: options.signal },
        );

        const targetCheck = verifyComposerTarget(nodes, botName, this.locale);
        if (!targetCheck.verified) {
          throw new AppError(
            409,
            "api/action-not-permitted",
            `Safety abort: active bot changed before widget response (${targetCheck.reason}).`,
          );
        }

        const button = findSafeWidgetOptionButton(nodes, optionText);
        if (!button?.token) {
          throw new AppError(
            404,
            "not_found",
            `Safe widget option button "${optionText}" not found in "${botName}" chat.`,
          );
        }

        await this.callCuaOk(
          "click",
          {
            element_token: button.token,
            delivery_mode: REQUIRED_DELIVERY_MODE,
            session: sessionId,
          },
          `click widget option "${optionText}"`,
          options.signal,
        );

        return {
          clicked: true,
          botName,
          optionText,
          matchedLabel: button.title ?? button.label ?? optionText,
        };
      } finally {
        await this.endSessionSafe(sessionId);
      }
    });
  }

  /**
   * Best-effort cleanup of any active cua-driver sessions owned by this adapter.
   */
  async close(): Promise<void> {
    const sessions = Array.from(this.activeSessions);
    this.activeSessions.clear();
    await Promise.allSettled(
      sessions.map((sessionId) => this.endSessionSafe(sessionId)),
    );
  }

  // -------------------------------------------------------------------------
  // Internal Pure-Background Helpers
  // -------------------------------------------------------------------------

  private assertMacOsReady(): void {
    if (this.platform !== "darwin") {
      throw new AppError(
        503,
        "transport/unavailable",
        `L5 pure-background AX fallback is only supported on macOS (current platform: ${this.platform}).`,
      );
    }
    if (!this.enabled) {
      throw new AppError(
        503,
        "transport/unavailable",
        "L5 pure-background AX fallback is disabled by configuration.",
      );
    }
  }

  private makeSessionId(prefix: string): string {
    const id = `grokbot-link-l5-${prefix}-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`;
    this.activeSessions.add(id);
    return id;
  }

  private async withWindowLock<T>(
    signal: AbortSignal | undefined,
    fn: () => Promise<T>,
  ): Promise<T> {
    const prev = this.windowLock;
    let release!: () => void;
    this.windowLock = new Promise<void>((resolve) => {
      release = resolve;
    });

    try {
      await prev;
      if (signal?.aborted) {
        throw new AppError(499, "api/cancelled", "L5 AX operation cancelled while queued.");
      }
      return await fn();
    } finally {
      release();
    }
  }

  private async runCuaCli(
    args: readonly string[],
    timeoutMs = this.commandTimeoutMs,
    signal?: AbortSignal,
  ): Promise<CuaExecResult> {
    assertSafeCommand(this.cuaBin, args, this.cuaBin);
    return this.runner(this.cuaBin, args, { timeoutMs, signal });
  }

  private async getCuaDriverVersion(signal?: AbortSignal): Promise<string | null> {
    try {
      const res = await this.runCuaCli(["--version"], PROBE_TIMEOUT_MS, signal);
      if (res.exitCode !== 0) return null;
      const text = (res.stdout || res.stderr || "").trim();
      return text || null;
    } catch {
      return null;
    }
  }

  private async callCuaRaw(
    tool: string,
    args?: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<{ exitCode: number; data: Record<string, unknown>; stderr: string }> {
    // HARD GUARDRAIL: Validate every tool & argument payload before process spawn
    assertSafeCuaCall(tool, args);

    const cliArgs = ["call", tool];
    if (args !== undefined) {
      cliArgs.push(JSON.stringify(args));
    }

    const res = await this.runCuaCli(cliArgs, this.commandTimeoutMs, signal);
    let data: Record<string, unknown> = {};
    const stdout = (res.stdout || "").trim();
    if (stdout) {
      try {
        const parsed = JSON.parse(stdout) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          data = parsed as Record<string, unknown>;
        } else {
          data = { value: parsed };
        }
      } catch {
        data = { raw_stdout: stdout };
      }
    }

    return {
      exitCode: res.exitCode,
      data,
      stderr: (res.stderr || "").trim(),
    };
  }

  private async callCuaOk(
    tool: string,
    args: Record<string, unknown> | undefined,
    desc: string,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const { exitCode, data, stderr } = await this.callCuaRaw(tool, args, signal);
    if (exitCode !== 0) {
      throw new AppError(
        503,
        "transport/unavailable",
        `${desc} failed (exit=${exitCode}): ${sanitizeErrorMessage(stderr || JSON.stringify(data))}`,
      );
    }

    const refusal = extractCuaRefusal(data);
    if (refusal) {
      const codeStr = refusal.code ? ` [${refusal.code}]` : "";
      throw new AppError(
        503,
        "transport/unavailable",
        `${desc} refused in pure-background mode${codeStr} (will NOT steal focus or escalate to foreground): ${sanitizeErrorMessage(refusal.message)}`,
        {
          details: {
            refusalCode: refusal.code,
          },
        },
      );
    }

    return data;
  }

  private async endSessionSafe(sessionId: string): Promise<void> {
    this.activeSessions.delete(sessionId);
    try {
      await this.callCuaRaw("end_session", { session: sessionId });
    } catch {
      // Best-effort cleanup
    }
  }

  private pickMainGrokBotWindow(windows: readonly AxWindowInfo[]): AxWindowInfo | null {
    const candidates = windows.filter((w) => {
      if (!w || typeof w.pid !== "number" || typeof w.window_id !== "number") {
        return false;
      }
      if (w.kind === "window_sharing_indicator" || w.kind === "passive_popup") {
        return false;
      }
      const nameMatch =
        w.app_name === GROKBOT_APP_NAME ||
        (typeof w.app_name === "string" &&
          w.app_name.toLowerCase().includes("grok bot"));
      const height = w.bounds?.height ?? 0;
      return nameMatch && height > 300;
    });

    const onScreen = candidates.find((w) => w.is_on_screen !== false);
    return onScreen ?? candidates[0] ?? null;
  }

  private async findGrokBotWindow(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<AxWindowInfo | null> {
    const { exitCode, data } = await this.callCuaRaw(
      "list_windows",
      { app: GROKBOT_APP_NAME, session: sessionId },
      signal,
    );
    if (exitCode !== 0) return null;
    const windows = Array.isArray(data.windows)
      ? (data.windows as AxWindowInfo[])
      : [];
    return this.pickMainGrokBotWindow(windows);
  }

  private async ensureGrokBotWindow(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<AxWindowInfo> {
    let win = await this.findGrokBotWindow(sessionId, signal);
    if (!win && this.autoLaunchInBackground) {
      // Pure-background launch via cua-driver (NEVER invokes macOS `open` app activation)
      const launchRes = await this.callCuaOk(
        "launch_app",
        { bundle_id: GROKBOT_BUNDLE_ID, session: sessionId },
        "background launch Grok Bot",
        signal,
      );
      if (Array.isArray(launchRes.windows)) {
        win = this.pickMainGrokBotWindow(launchRes.windows as AxWindowInfo[]);
      }
      if (!win) {
        await this.sleepFn(2000, signal);
        win = await this.findGrokBotWindow(sessionId, signal);
      }
    }

    if (!win) {
      throw new AppError(
        503,
        "transport/unavailable",
        "Grok Bot main window not found in Accessibility tree (and will not steal focus to raise it).",
      );
    }

    return win;
  }

  private async queryTree(
    pid: number,
    windowId: number,
    sessionId: string,
    query?: string,
    options?: { maxElements?: number; maxDepth?: number; signal?: AbortSignal },
  ): Promise<{ state: CuaWindowState; nodes: AxNode[] }> {
    const args: Record<string, unknown> = {
      pid,
      window_id: windowId,
      include_screenshot: false,
      tree_format: "both",
      session: sessionId,
      max_elements: options?.maxElements ?? 100,
    };
    if (query) args.query = query;
    if (typeof options?.maxDepth === "number") args.max_depth = options.maxDepth;

    const raw = await this.callCuaOk(
      "get_window_state",
      args,
      `get_window_state(${query ? "filtered" : "full"})`,
      options?.signal,
    );
    const state = raw as CuaWindowState;
    return { state, nodes: parseAxNodes(state) };
  }

  /**
   * Pure-background text input:
   * 1. Attempts pure AX `set_value` first (zero keystrokes, zero clipboard, zero focus).
   * 2. Falls back ONLY to pure-background `click` + `type_text` (chunked if needed).
   * 3. NEVER touches the clipboard and NEVER escalates to foreground.
   */
  private async inputTextPureBackground(
    elementToken: string,
    text: string,
    sessionId: string,
    label: string,
    signal?: AbortSignal,
    verifyReadback?: { pid: number; windowId: number; query: string },
  ): Promise<AxTextInputResult> {
    // Attempt 1: Pure AX `set_value`
    const setRes = await this.callCuaRaw(
      "set_value",
      {
        element_token: elementToken,
        value: text,
        session: sessionId,
      },
      signal,
    );
    if (setRes.exitCode === 0 && !extractCuaRefusal(setRes.data)) {
      const committed = setRes.data.committed;
      const effect = setRes.data.effect;
      // Trust `set_value` when driver explicitly confirms commit (or legacy response without unverifiable flag)
      if (
        committed === "committed" ||
        (committed === undefined &&
          effect !== "unverifiable" &&
          setRes.data.ok !== false)
      ) {
        return { method: "ax_set_value", chunks: 1 };
      }

      // On Electron/web AX surfaces, cua-driver reports `unverifiable` even when AX set_value
      // wrote the full string. Re-observe the AX tree directly before falling back.
      if (verifyReadback) {
        await this.sleepFn(150, signal);
        const { nodes: verifyNodes } = await this.queryTree(
          verifyReadback.pid,
          verifyReadback.windowId,
          sessionId,
          verifyReadback.query,
          { maxElements: 100, signal },
        );
        const trimmed = text.trim();
        const head = trimmed.slice(0, Math.min(40, trimmed.length));
        const tail = trimmed.slice(Math.max(0, trimmed.length - 32));
        const confirmed = verifyNodes.some((n) => {
          const role = (n.role ?? "").toLowerCase();
          if (
            role !== "axtextarea" &&
            role !== "axtextfield" &&
            role !== "axcombobox"
          ) {
            return false;
          }
          const val = (n.value ?? "").trim();
          return (
            val.length > 0 &&
            val.includes(head) &&
            val.includes(tail)
          );
        });
        if (confirmed) {
          return { method: "ax_set_value", chunks: 1 };
        }
      }
    }

    // Attempt 2: Pure-background AX focus click + pure-background `type_text`
    await this.callCuaOk(
      "click",
      {
        element_token: elementToken,
        delivery_mode: REQUIRED_DELIVERY_MODE,
        session: sessionId,
      },
      `background focus ${label}`,
      signal,
    );
    await this.sleepFn(200, signal);

    let chunkSize = DEFAULT_TYPE_CHUNK_SIZE;
    let offset = 0;
    let chunks = 0;

    while (offset < text.length) {
      const slice = text.slice(offset, offset + chunkSize);
      const typeRes = await this.callCuaRaw(
        "type_text",
        {
          element_token: elementToken,
          text: slice,
          delivery_mode: REQUIRED_DELIVERY_MODE,
          session: sessionId,
        },
        signal,
      );

      const safeChunkHint =
        typeof typeRes.data.safe_chunk_size === "number" &&
        typeRes.data.safe_chunk_size > 0 &&
        typeRes.data.safe_chunk_size < slice.length
          ? Math.floor(typeRes.data.safe_chunk_size)
          : null;

      if (
        safeChunkHint !== null &&
        (typeRes.exitCode !== 0 || extractCuaRefusal(typeRes.data) !== null)
      ) {
        chunkSize = safeChunkHint;
        continue;
      }

      if (typeRes.exitCode !== 0) {
        throw new AppError(
          503,
          "transport/unavailable",
          `Pure-background text input failed for ${label} (refusing clipboard or foreground fallback): ${sanitizeErrorMessage(typeRes.stderr || JSON.stringify(typeRes.data))}`,
        );
      }

      const refusal = extractCuaRefusal(typeRes.data);
      if (refusal) {
        const codeStr = refusal.code ? ` [${refusal.code}]` : "";
        throw new AppError(
          503,
          "transport/unavailable",
          `Pure-background text input refused for ${label}${codeStr} (will NOT steal focus or clobber clipboard): ${sanitizeErrorMessage(refusal.message)}`,
          { details: { refusalCode: refusal.code } },
        );
      }

      offset += slice.length;
      chunks += 1;
      if (offset < text.length) {
        await this.sleepFn(60, signal);
      }
    }

    return { method: "background_type_text", chunks };
  }

  private async openBotInSession(
    win: AxWindowInfo,
    sessionId: string,
    botName: string,
    signal?: AbortSignal,
  ): Promise<AxOpenBotResult> {
    const packs = getLocalePacks(this.locale);
    const navQuery = buildCompositeQuery([
      botName,
      ...packs.flatMap((p) => p.composerKeywords),
      ...packs.flatMap((p) => p.botNameFieldLabels),
      ...packs.flatMap((p) => p.searchButtonLabels),
      "AXTextArea",
      "AXHeading",
    ]);

    const { nodes: initialNodes } = await this.queryTree(
      win.pid,
      win.window_id,
      sessionId,
      navQuery,
      { maxElements: 120, signal },
    );

    const initialVerify = verifyComposerTarget(initialNodes, botName, this.locale);
    if (initialVerify.verified) {
      return {
        botName,
        alreadyOpen: true,
        verified: true,
        via: "already_open",
        verification: initialVerify,
      };
    }

    // Route 1: Direct sidebar click
    const sidebarBtn = findSidebarBotButton(initialNodes, botName, this.locale);
    if (sidebarBtn?.token) {
      await this.callCuaOk(
        "click",
        {
          element_token: sidebarBtn.token,
          delivery_mode: REQUIRED_DELIVERY_MODE,
          session: sessionId,
        },
        `select bot "${botName}" from sidebar`,
        signal,
      );
      await this.sleepFn(750, signal);

      const { nodes: afterNodes } = await this.queryTree(
        win.pid,
        win.window_id,
        sessionId,
        navQuery,
        { maxElements: 90, signal },
      );
      const verification = verifyComposerTarget(afterNodes, botName, this.locale);
      return {
        botName,
        alreadyOpen: false,
        verified: verification.verified,
        via: "sidebar",
        verification,
      };
    }

    // Route 2: Sidebar Search (pure background, EN + ZH)
    const searchBtn = findSearchButton(initialNodes, this.locale);
    if (!searchBtn?.token) {
      throw new AppError(
        404,
        "bot/not-found",
        `Bot "${botName}" is not visible in sidebar and Search button was not found in EN/ZH AX tree.`,
      );
    }

    await this.callCuaOk(
      "click",
      {
        element_token: searchBtn.token,
        delivery_mode: REQUIRED_DELIVERY_MODE,
        session: sessionId,
      },
      "click sidebar Search button",
      signal,
    );
    await this.sleepFn(450, signal);

    const searchFieldQuery = buildCompositeQuery([
      ...packs.flatMap((p) => p.searchFieldHints),
      "AXSearchField",
      "AXTextField",
    ]);
    const { nodes: searchNodes } = await this.queryTree(
      win.pid,
      win.window_id,
      sessionId,
      searchFieldQuery,
      { maxElements: 80, signal },
    );
    const searchInput = findSearchInput(searchNodes, this.locale);
    if (!searchInput?.token) {
      throw new AppError(
        503,
        "transport/unavailable",
        `Opened sidebar search, but search input was not found for "${botName}".`,
      );
    }

    await this.inputTextPureBackground(
      searchInput.token,
      botName,
      sessionId,
      "sidebar search input",
      signal,
      {
        pid: win.pid,
        windowId: win.window_id,
        query: searchFieldQuery,
      },
    );
    await this.sleepFn(600, signal);

    const { nodes: resultNodes } = await this.queryTree(
      win.pid,
      win.window_id,
      sessionId,
      escapeQueryLiteral(botName),
      { maxElements: 80, signal },
    );
    const matchedBtn = findSidebarBotButton(resultNodes, botName, this.locale);
    if (!matchedBtn?.token) {
      // Leave search overlay closed cleanly in background
      await this.callCuaRaw(
        "press_key",
        {
          element_token: searchInput.token,
          key: "escape",
          delivery_mode: REQUIRED_DELIVERY_MODE,
          session: sessionId,
        },
        signal,
      );
      throw new AppError(
        404,
        "bot/not-found",
        `Bot "${botName}" was not found in Grok Bot sidebar search results.`,
      );
    }

    await this.callCuaOk(
      "click",
      {
        element_token: matchedBtn.token,
        delivery_mode: REQUIRED_DELIVERY_MODE,
        session: sessionId,
      },
      `select searched bot "${botName}"`,
      signal,
    );
    await this.sleepFn(750, signal);

    const { nodes: finalNodes } = await this.queryTree(
      win.pid,
      win.window_id,
      sessionId,
      navQuery,
      { maxElements: 90, signal },
    );
    const verification = verifyComposerTarget(finalNodes, botName, this.locale);
    return {
      botName,
      alreadyOpen: false,
      verified: verification.verified,
      via: "search",
      verification,
    };
  }
}

export function createL5AxBackgroundTransport(
  options?: L5AxBackgroundOptions,
): L5AxBackgroundTransport {
  return new L5AxBackgroundTransport(options);
}
