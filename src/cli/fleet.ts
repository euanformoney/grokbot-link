/*
 * Copyright 2026 euanformoney
 * Licensed under the Apache License, Version 2.0
 */

/**
 * Declarative Fleet-as-Code CLI (`grokbot-link fleet plan` / `fleet export`).
 *
 * - Zero external runtime dependencies (Node.js 22.13+/24+ built-ins only).
 * - Built-in zero-dep JSON + clean YAML subset parser for `grokbot.yaml`.
 * - Zero-touch, zero-focus-stealing live state reader via L0 `.kblob`/`.blob`
 *   persistence (`roster`, `automations`, `weekly-usage.cache`), virtual groups
 *   (`groups.json`), `~/.grokbot-link/webhooks.json`, and `config.json`.
 * - Terraform-style `+ add` / `~ change` / `- drift` diff output (human & `--json`).
 * - Secret-free fleet exporter (`fleet export`) that strictly excludes webhook
 *   tokens (`crsr_...`, `whsec_...`), Bearer tokens (`gb_live_...`), and API keys.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  assertNotForbiddenSecretPath,
  DEFAULT_CONFIG,
  findWebhookForTarget,
  loadConfig,
  loadWebhooks,
  resolveAllPaths,
  type GrokBotLinkConfig,
  type PathResolveOptions,
} from "../core/config.js";
import { AppError, sanitizeErrorMessage } from "../core/errors.js";
import {
  createL0Persistence,
  type L0PersistenceOptions,
  type L0PersistenceTransport,
} from "../transports/l0-persistence.js";
import type {
  BotRecord,
  GroupRecord,
  RoutineRecord,
  UsageSnapshot,
  WebhookAliasConfig,
  WebhookAuthMode,
} from "../transports/types.js";

// ---------------------------------------------------------------------------
// Public Fleet-as-Code Schema & Plan Types
// ---------------------------------------------------------------------------

export interface FleetControlPlaneSpec {
  host?: string;
  port?: number;
  confirmLan?: boolean;
  dropboxDir?: string;
  callbackBaseUrl?: string;
}

export interface FleetQuotaSpec {
  enabled?: boolean;
  warnAtPercent?: number;
  blockNonCriticalAtPercent?: number;
  maxXSearchSpendUsdPerDay?: number;
}

export interface FleetRateLimitSpec {
  requestsPerMinute?: number;
  maxConcurrentRuns?: number;
  maxSseConnections?: number;
}

export interface FleetXaiSpec {
  enabled?: boolean;
  apiBaseUrl?: string;
  model?: string;
}

export interface FleetBotSpec {
  id?: string;
  name: string;
  role?: string;
  description?: string;
  avatarShape?: string;
  avatarColor?: string;
  webhookAlias?: string;
  private?: boolean;
  isMain?: boolean;
  isHiddenFromSidebar?: boolean;
}

export interface FleetGroupSpec {
  id?: string;
  name: string;
  kind?: "native" | "virtual";
  mode?: "fanout" | "serial" | "native";
  description?: string;
  members: string[];
  workDir?: string;
}

export interface FleetWebhookSpec {
  alias: string;
  botId?: string;
  botName?: string;
  automationId?: string;
  authMode?: WebhookAuthMode;
  url?: string;
  callbackBaseUrl?: string;
  attachDropbox?: boolean;
  description?: string;
}

export interface FleetRoutineSpec {
  id?: string;
  automationId?: string;
  name: string;
  bot: string;
  botId?: string;
  triggerType?: string;
  schedule?: string | null;
  enabled?: boolean;
  webhookAlias?: string;
  description?: string;
}

export interface FleetDocument {
  version: number;
  controlPlane?: FleetControlPlaneSpec;
  quota?: FleetQuotaSpec;
  rateLimit?: FleetRateLimitSpec;
  xai?: FleetXaiSpec;
  bots: FleetBotSpec[];
  groups?: FleetGroupSpec[];
  webhooks: FleetWebhookSpec[];
  routines: FleetRoutineSpec[];
}

export interface ParsedFleetResult {
  document: FleetDocument;
  warnings: string[];
  detectedFormat: "json" | "yaml";
}

export interface LiveFleetSnapshot {
  capturedAt: string;
  config: GrokBotLinkConfig;
  dropboxDir: string;
  bots: BotRecord[];
  groups: GroupRecord[];
  routines: RoutineRecord[];
  webhooks: Record<string, WebhookAliasConfig>;
  usage: UsageSnapshot;
  rosterTotal: number;
  routinesWriterVersion: string | null;
  persistenceDir: string;
}

export type FleetChangeAction = "add" | "change" | "drift";

export type FleetResourceType =
  | "controlPlane"
  | "quota"
  | "rateLimit"
  | "xai"
  | "bot"
  | "group"
  | "webhook"
  | "routine";

export interface FleetFieldDiff {
  field: string;
  desired: unknown;
  actual: unknown;
}

export interface FleetChange {
  action: FleetChangeAction;
  symbol: "+" | "~" | "-";
  resourceType: FleetResourceType;
  key: string;
  name: string;
  bot?: string;
  summary: string;
  diffs: FleetFieldDiff[];
  meta?: Record<string, unknown>;
}

export interface FleetPlanSummary {
  add: number;
  change: number;
  drift: number;
  unchanged: number;
  totalChanges: number;
}

export interface FleetPlanResult {
  ok: true;
  generatedAt: string;
  desiredFile: string | null;
  detectedFormat: "json" | "yaml" | "none";
  initialized: boolean;
  hasChanges: boolean;
  summary: FleetPlanSummary;
  live: {
    bots: number;
    groups: number;
    webhooks: number;
    routines: number;
    usage: {
      source: UsageSnapshot["source"];
      percentUsed: number | null;
      remainingPercent: number | null;
      budgetStatus: UsageSnapshot["budgetStatus"];
      wouldRefuseSend: boolean;
    };
  };
  desired: {
    bots: number;
    groups: number;
    webhooks: number;
    routines: number;
    hasQuotaBudget: boolean;
  };
  warnings: string[];
  hint?: string;
  changes: FleetChange[];
}

export interface FleetRuntimeOptions {
  cwd?: string;
  pathOptions?: PathResolveOptions;
  l0Options?: L0PersistenceOptions;
  l0?: L0PersistenceTransport;
  includeHidden?: boolean;
}

// ---------------------------------------------------------------------------
// Secret Redaction & Path Safety Helpers
// ---------------------------------------------------------------------------

const UNSAFE_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const SECRET_FIELD_NAMES: ReadonlySet<string> = new Set([
  "token",
  "secret",
  "apikey",
  "api_key",
  "password",
  "authorization",
  "bearer",
  "privatekey",
  "private_key",
  "signingsecret",
  "signing_secret",
  "webhooksecret",
  "webhook_secret",
]);

const SECRET_VALUE_PATTERNS: ReadonlyArray<RegExp> = [
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/i,
  /\bgb_live_[a-f0-9]{8}_[A-Za-z0-9_-]{8,}\b/,
  /\bdsb_live_[a-f0-9]{8}_[A-Za-z0-9_-]{8,}\b/,
  /\bcrsr_[A-Za-z0-9._-]{8,}\b/,
  /\bwhsec_[A-Za-z0-9+/=_-]{8,}\b/,
  /\bxai-[A-Za-z0-9_-]{12,}\b/,
  /\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}\b/,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/,
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
];

const SECRET_REPLACEMENTS: ReadonlyArray<[RegExp, string]> = [
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, "$1 [REDACTED]"],
  [/\bgb_live_[a-f0-9]{8}_[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]"],
  [/\bdsb_live_[a-f0-9]{8}_[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]"],
  [/\bcrsr_[A-Za-z0-9._-]{8,}\b/g, "[REDACTED]"],
  [/\bwhsec_[A-Za-z0-9+/=_-]{8,}\b/g, "[REDACTED]"],
  [/\bxai-[A-Za-z0-9_-]{12,}\b/g, "[REDACTED]"],
  [/\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}\b/g, "[REDACTED]"],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "[REDACTED]"],
  [/\bAIza[0-9A-Za-z_-]{20,}\b/g, "[REDACTED]"],
  [/([a-z][a-z0-9+.-]*:\/\/)([^/@\s:]+):([^/@\s]+)@/gi, "$1[REDACTED]:[REDACTED]@"],
  [
    /([?&](?:token|api_key|apikey|key|secret|password|authorization|sig|signature)=)[^&\s]+/gi,
    "$1[REDACTED]",
  ],
];

const SECRET_QUERY_KEYS: ReadonlySet<string> = new Set([
  "token",
  "api_key",
  "apikey",
  "key",
  "secret",
  "password",
  "authorization",
  "sig",
  "signature",
  "access_token",
]);

function looksLikeSecretValue(val: string): boolean {
  for (const pat of SECRET_VALUE_PATTERNS) {
    if (pat.test(val)) return true;
  }
  return false;
}

export function redactSecretsFromText(input: string): string {
  let out = input;
  for (const [pattern, replacement] of SECRET_REPLACEMENTS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

export function sanitizeUrlForFleet(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";
  try {
    const u = new URL(trimmed);
    u.username = "";
    u.password = "";
    const keysToDelete: string[] = [];
    for (const key of u.searchParams.keys()) {
      if (SECRET_QUERY_KEYS.has(key.toLowerCase())) {
        keysToDelete.push(key);
      }
    }
    for (const key of keysToDelete) {
      u.searchParams.delete(key);
    }
    return redactSecretsFromText(u.toString());
  } catch {
    return redactSecretsFromText(trimmed);
  }
}

function shortenHomePath(p: string, homeDir = os.homedir()): string {
  const clean = p.trim();
  if (!clean) return clean;
  const resolved = path.resolve(clean);
  const resolvedHome = path.resolve(homeDir);
  if (resolved === resolvedHome) return "~";
  if (resolved.startsWith(resolvedHome + path.sep)) {
    return `~/${resolved.slice(resolvedHome.length + 1).split(path.sep).join("/")}`;
  }
  return clean;
}

function expandHomePath(p: string, homeDir = os.homedir()): string {
  const trimmed = p.trim();
  if (trimmed === "~") return path.resolve(homeDir);
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return path.resolve(homeDir, trimmed.slice(2));
  }
  return path.resolve(trimmed);
}

// ---------------------------------------------------------------------------
// Zero-Dependency Clean YAML Subset + JSON Parser
// ---------------------------------------------------------------------------

interface YamlLogicalLine {
  lineNo: number;
  indent: number;
  content: string;
}

const BLOCK_SCALAR_RE = /^([|>])([+-])?(?:[1-9])?$/;

function stripInlineComment(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inSingle) {
      if (ch === "'") {
        if (raw[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (inDouble) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "#" && (i === 0 || /\s/.test(raw[i - 1] ?? ""))) {
      return raw.slice(0, i).trimEnd();
    }
  }
  return raw.trimEnd();
}

function isSeqIndicator(content: string): boolean {
  return content === "-" || content.startsWith("- ");
}

function findUnquotedColon(input: string): number {
  let inSingle = false;
  let inDouble = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inSingle) {
      if (ch === "'") {
        if (input[i + 1] === "'") {
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (inDouble) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "[") {
      bracketDepth += 1;
      continue;
    }
    if (ch === "]") {
      bracketDepth = Math.max(0, bracketDepth - 1);
      continue;
    }
    if (ch === "{") {
      braceDepth += 1;
      continue;
    }
    if (ch === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      continue;
    }
    if (
      ch === ":" &&
      bracketDepth === 0 &&
      braceDepth === 0 &&
      (i + 1 === input.length || /\s/.test(input[i + 1] ?? ""))
    ) {
      return i;
    }
  }
  return -1;
}

function parseDoubleQuotedString(raw: string, lineNo: number): string {
  // raw starts and ends with '"'
  let out = "";
  let i = 1;
  const end = raw.length - 1;
  while (i < end) {
    const ch = raw[i];
    if (ch !== "\\") {
      out += ch;
      i += 1;
      continue;
    }
    i += 1;
    if (i >= end) {
      throw new AppError(
        400,
        "api/bad-request",
        `YAML syntax error on line ${lineNo}: unterminated escape sequence.`,
      );
    }
    const esc = raw[i];
    switch (esc) {
      case '"':
        out += '"';
        i += 1;
        break;
      case "\\":
        out += "\\";
        i += 1;
        break;
      case "/":
        out += "/";
        i += 1;
        break;
      case "n":
        out += "\n";
        i += 1;
        break;
      case "r":
        out += "\r";
        i += 1;
        break;
      case "t":
        out += "\t";
        i += 1;
        break;
      case "b":
        out += "\b";
        i += 1;
        break;
      case "f":
        out += "\f";
        i += 1;
        break;
      case "0":
        out += "\0";
        i += 1;
        break;
      case "u": {
        const hex = raw.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          throw new AppError(
            400,
            "api/bad-request",
            `YAML syntax error on line ${lineNo}: invalid \\u escape.`,
          );
        }
        out += String.fromCharCode(parseInt(hex, 16));
        i += 5;
        break;
      }
      default:
        out += esc;
        i += 1;
        break;
    }
  }
  return out;
}

function parseSingleQuotedString(raw: string): string {
  return raw.slice(1, -1).replace(/''/g, "'");
}

function parseKeyToken(rawKey: string, lineNo: number): string {
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new AppError(
      400,
      "api/bad-request",
      `YAML syntax error on line ${lineNo}: empty mapping key.`,
    );
  }
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return parseDoubleQuotedString(trimmed, lineNo);
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return parseSingleQuotedString(trimmed);
  }
  return trimmed;
}

function splitTopLevelCommas(inner: string, lineNo: number): string[] {
  const parts: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    if (inSingle) {
      cur += ch;
      if (ch === "'") {
        if (inner[i + 1] === "'") {
          cur += "'";
          i += 1;
        } else {
          inSingle = false;
        }
      }
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === "\\") {
        if (i + 1 < inner.length) {
          cur += inner[i + 1];
          i += 1;
        }
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      cur += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      cur += ch;
      continue;
    }
    if (ch === "[") bracketDepth += 1;
    else if (ch === "]") bracketDepth -= 1;
    else if (ch === "{") braceDepth += 1;
    else if (ch === "}") braceDepth -= 1;

    if (ch === "," && bracketDepth === 0 && braceDepth === 0) {
      parts.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }

  if (inSingle || inDouble || bracketDepth !== 0 || braceDepth !== 0) {
    throw new AppError(
      400,
      "api/bad-request",
      `YAML syntax error on line ${lineNo}: unclosed quote or flow delimiter.`,
    );
  }

  if (cur.trim().length > 0) {
    parts.push(cur.trim());
  }
  return parts;
}

function parseScalarOrFlow(raw: string, lineNo: number): unknown {
  const trimmed = raw.trim();
  if (trimmed === "") return null;

  // Double-quoted string
  if (trimmed.startsWith('"')) {
    if (!trimmed.endsWith('"') || trimmed.length < 2) {
      throw new AppError(
        400,
        "api/bad-request",
        `YAML syntax error on line ${lineNo}: unterminated double-quoted string.`,
      );
    }
    return parseDoubleQuotedString(trimmed, lineNo);
  }

  // Single-quoted string
  if (trimmed.startsWith("'")) {
    if (!trimmed.endsWith("'") || trimmed.length < 2) {
      throw new AppError(
        400,
        "api/bad-request",
        `YAML syntax error on line ${lineNo}: unterminated single-quoted string.`,
      );
    }
    return parseSingleQuotedString(trimmed);
  }

  // Flow sequence [...]
  if (trimmed.startsWith("[")) {
    if (!trimmed.endsWith("]")) {
      throw new AppError(
        400,
        "api/bad-request",
        `YAML syntax error on line ${lineNo}: unclosed flow array "[".`,
      );
    }
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevelCommas(inner, lineNo).map((part) =>
      parseScalarOrFlow(part, lineNo),
    );
  }

  // Flow mapping {...}
  if (trimmed.startsWith("{")) {
    if (!trimmed.endsWith("}")) {
      throw new AppError(
        400,
        "api/bad-request",
        `YAML syntax error on line ${lineNo}: unclosed flow object "{".`,
      );
    }
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return {};
    const out: Record<string, unknown> = {};
    for (const part of splitTopLevelCommas(inner, lineNo)) {
      const colonIdx = findUnquotedColon(part);
      if (colonIdx === -1) {
        throw new AppError(
          400,
          "api/bad-request",
          `YAML syntax error on line ${lineNo}: expected "key: value" inside flow object.`,
        );
      }
      const key = parseKeyToken(part.slice(0, colonIdx), lineNo);
      if (UNSAFE_OBJECT_KEYS.has(key)) continue;
      const valStr = part.slice(colonIdx + 1).trim();
      out[key] = parseScalarOrFlow(valStr, lineNo);
    }
    return out;
  }

  // Null
  if (
    trimmed === "null" ||
    trimmed === "Null" ||
    trimmed === "NULL" ||
    trimmed === "~"
  ) {
    return null;
  }

  // Booleans (YAML 1.2 strict — avoids yes/no Norway problem)
  if (trimmed === "true" || trimmed === "True" || trimmed === "TRUE") {
    return true;
  }
  if (trimmed === "false" || trimmed === "False" || trimmed === "FALSE") {
    return false;
  }

  // Decimal integer (avoid leading-zero strings like "0123")
  if (/^[+-]?(?:0|[1-9]\d*)$/.test(trimmed)) {
    const n = Number(trimmed);
    if (Number.isSafeInteger(n)) return n;
  }

  // Floating point / scientific notation
  if (
    /^[+-]?(?:0|[1-9]\d*)\.\d+(?:[eE][+-]?\d+)?$/.test(trimmed) ||
    /^[+-]?(?:0|[1-9]\d*)[eE][+-]?\d+$/.test(trimmed)
  ) {
    const n = Number(trimmed);
    if (Number.isFinite(n)) return n;
  }

  return trimmed;
}

function collectBlockScalar(
  rawLines: string[],
  headerLineNo: number,
  parentIndent: number,
  style: "|" | ">",
  chomp: "" | "-" | "+",
): { value: string; lastConsumedLineNo: number } {
  const collected: string[] = [];
  let blockIndent: number | null = null;
  let lastConsumedLineNo = headerLineNo;

  for (let lineNo = headerLineNo + 1; lineNo <= rawLines.length; lineNo += 1) {
    const rawLine = rawLines[lineNo - 1] ?? "";
    if (rawLine.trim().length === 0) {
      collected.push("");
      lastConsumedLineNo = lineNo;
      continue;
    }

    let indent = 0;
    while (indent < rawLine.length && rawLine[indent] === " ") indent += 1;
    if (rawLine[indent] === "\t") {
      throw new AppError(
        400,
        "api/bad-request",
        `YAML syntax error on line ${lineNo}: tabs are not allowed for indentation.`,
      );
    }

    if (indent <= parentIndent) {
      break;
    }
    if (blockIndent === null) {
      blockIndent = indent;
    }
    const strip = Math.min(indent, blockIndent);
    collected.push(rawLine.slice(strip));
    lastConsumedLineNo = lineNo;
  }

  // Separate trailing empty lines for chomp handling
  let trailingEmpty = 0;
  while (collected.length > 0 && collected[collected.length - 1] === "") {
    collected.pop();
    trailingEmpty += 1;
  }

  let body: string;
  if (style === "|") {
    body = collected.join("\n");
  } else {
    // Folded scalar '>': single newlines between non-empty non-indented lines become spaces
    const chunks: string[] = [];
    for (let i = 0; i < collected.length; i += 1) {
      const line = collected[i] ?? "";
      if (i === 0) {
        chunks.push(line);
        continue;
      }
      const prev = collected[i - 1] ?? "";
      if (line === "" || prev === "" || line.startsWith(" ") || prev.startsWith(" ")) {
        chunks.push("\n" + line);
      } else {
        chunks.push(" " + line);
      }
    }
    body = chunks.join("");
  }

  if (chomp === "-") {
    return { value: body, lastConsumedLineNo };
  }
  if (chomp === "+") {
    const suffix = body.length > 0 ? "\n".repeat(1 + trailingEmpty) : "\n".repeat(trailingEmpty);
    return { value: body + suffix, lastConsumedLineNo };
  }
  // Default clip chomp: single trailing newline if non-empty
  return {
    value: body.length > 0 ? `${body}\n` : "",
    lastConsumedLineNo,
  };
}

function advancePastLineNo(
  lines: YamlLogicalLine[],
  startIdx: number,
  lastConsumedLineNo: number,
): number {
  let idx = startIdx;
  while (idx < lines.length && (lines[idx]?.lineNo ?? 0) <= lastConsumedLineNo) {
    idx += 1;
  }
  return idx;
}

/**
 * Zero-dependency parser supporting full JSON and the clean YAML subset
 * used by `grokbot.yaml` (mappings, nested sequences, quoted/plain scalars,
 * flow arrays/objects, comments, and `|` / `>` multiline block scalars).
 */
export function parseYamlSubset(rawText: string): {
  value: unknown;
  detectedFormat: "json" | "yaml";
} {
  const cleaned = rawText.replace(/^\uFEFF/, "");
  const trimmed = cleaned.trim();
  if (!trimmed) {
    return { value: {}, detectedFormat: "yaml" };
  }

  // Fast path: JSON object or array
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return { value: JSON.parse(trimmed), detectedFormat: "json" };
    } catch (err) {
      throw new AppError(
        400,
        "api/invalid-json",
        `Failed to parse JSON fleet document: ${sanitizeErrorMessage(err)}`,
      );
    }
  }

  const rawLines = cleaned.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  const logicalLines: YamlLogicalLine[] = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const rawLine = rawLines[i] ?? "";
    const lineNo = i + 1;
    let indent = 0;
    while (indent < rawLine.length && rawLine[indent] === " ") {
      indent += 1;
    }
    if (rawLine[indent] === "\t") {
      throw new AppError(
        400,
        "api/bad-request",
        `YAML syntax error on line ${lineNo}: tabs are not allowed for indentation.`,
      );
    }

    const stripped = stripInlineComment(rawLine.slice(indent)).trim();
    if (!stripped || stripped === "---" || stripped === "...") {
      continue;
    }
    logicalLines.push({ lineNo, indent, content: stripped });
  }

  if (logicalLines.length === 0) {
    return { value: {}, detectedFormat: "yaml" };
  }

  function parseBlock(
    startIdx: number,
  ): { value: unknown; nextIdx: number } {
    const first = logicalLines[startIdx];
    if (!first) return { value: null, nextIdx: startIdx };
    if (isSeqIndicator(first.content)) {
      return parseSequence(startIdx, first.indent);
    }
    return parseMapping(startIdx, first.indent);
  }

  function parseKeyValuePair(
    lineNo: number,
    entryIndent: number,
    content: string,
    afterIdx: number,
  ): { key: string; value: unknown; nextIdx: number } {
    const colonIdx = findUnquotedColon(content);
    if (colonIdx === -1) {
      throw new AppError(
        400,
        "api/bad-request",
        `YAML syntax error on line ${lineNo}: expected "key: value" mapping entry.`,
      );
    }

    const key = parseKeyToken(content.slice(0, colonIdx), lineNo);
    const valStr = content.slice(colonIdx + 1).trim();

    if (valStr.length > 0) {
      const blockMatch = BLOCK_SCALAR_RE.exec(valStr);
      if (blockMatch) {
        const style = blockMatch[1] as "|" | ">";
        const chomp = (blockMatch[2] ?? "") as "" | "-" | "+";
        const { value, lastConsumedLineNo } = collectBlockScalar(
          rawLines,
          lineNo,
          entryIndent,
          style,
          chomp,
        );
        return {
          key,
          value,
          nextIdx: advancePastLineNo(logicalLines, afterIdx, lastConsumedLineNo),
        };
      }
      return {
        key,
        value: parseScalarOrFlow(valStr, lineNo),
        nextIdx: afterIdx,
      };
    }

    // Empty value -> check for nested block (indented > entryIndent OR compact sequence at entryIndent)
    const next = logicalLines[afterIdx];
    if (
      next &&
      (next.indent > entryIndent ||
        (next.indent === entryIndent && isSeqIndicator(next.content)))
    ) {
      const nested = parseBlock(afterIdx);
      return { key, value: nested.value, nextIdx: nested.nextIdx };
    }

    return { key, value: null, nextIdx: afterIdx };
  }

  function parseMapping(
    startIdx: number,
    mapIndent: number,
    seed?: Record<string, unknown>,
  ): { value: Record<string, unknown>; nextIdx: number } {
    const out: Record<string, unknown> = seed ?? {};
    let idx = startIdx;

    while (idx < logicalLines.length) {
      const line = logicalLines[idx];
      if (!line || line.indent < mapIndent) break;
      if (line.indent > mapIndent) {
        throw new AppError(
          400,
          "api/bad-request",
          `YAML syntax error on line ${line.lineNo}: unexpected indentation (${line.indent}, expected ${mapIndent}).`,
        );
      }
      if (isSeqIndicator(line.content)) {
        break;
      }

      const parsed = parseKeyValuePair(
        line.lineNo,
        mapIndent,
        line.content,
        idx + 1,
      );
      if (!UNSAFE_OBJECT_KEYS.has(parsed.key)) {
        out[parsed.key] = parsed.value;
      }
      idx = parsed.nextIdx;
    }

    return { value: out, nextIdx: idx };
  }

  function parseSequence(
    startIdx: number,
    seqIndent: number,
  ): { value: unknown[]; nextIdx: number } {
    const items: unknown[] = [];
    let idx = startIdx;

    while (idx < logicalLines.length) {
      const line = logicalLines[idx];
      if (!line || line.indent < seqIndent) break;
      if (line.indent > seqIndent) {
        throw new AppError(
          400,
          "api/bad-request",
          `YAML syntax error on line ${line.lineNo}: unexpected sequence indentation (${line.indent}, expected ${seqIndent}).`,
        );
      }
      if (!isSeqIndicator(line.content)) {
        break;
      }

      if (line.content === "-") {
        const next = logicalLines[idx + 1];
        if (next && next.indent > seqIndent) {
          const nested = parseBlock(idx + 1);
          items.push(nested.value);
          idx = nested.nextIdx;
        } else {
          items.push(null);
          idx += 1;
        }
        continue;
      }

      // line.content starts with "- "
      const rawAfterDash = line.content.slice(2);
      const leadingExtra = rawAfterDash.length - rawAfterDash.trimStart().length;
      const itemIndent = seqIndent + 2 + leadingExtra;
      const rest = rawAfterDash.trimStart();

      // Block scalar directly as sequence item
      const blockMatch = BLOCK_SCALAR_RE.exec(rest);
      if (blockMatch) {
        const style = blockMatch[1] as "|" | ">";
        const chomp = (blockMatch[2] ?? "") as "" | "-" | "+";
        const { value, lastConsumedLineNo } = collectBlockScalar(
          rawLines,
          line.lineNo,
          seqIndent,
          style,
          chomp,
        );
        items.push(value);
        idx = advancePastLineNo(logicalLines, idx + 1, lastConsumedLineNo);
        continue;
      }

      // Inline mapping item starting on the same line as `-`: e.g. `- name: "X-Scout"`
      if (!rest.startsWith("{") && !rest.startsWith("[") && findUnquotedColon(rest) !== -1) {
        const obj: Record<string, unknown> = {};
        const firstEntry = parseKeyValuePair(
          line.lineNo,
          itemIndent,
          rest,
          idx + 1,
        );
        if (!UNSAFE_OBJECT_KEYS.has(firstEntry.key)) {
          obj[firstEntry.key] = firstEntry.value;
        }
        idx = firstEntry.nextIdx;

        // Parse any sibling keys belonging to this sequence item's mapping
        const sibling = logicalLines[idx];
        if (sibling && sibling.indent > seqIndent && !isSeqIndicator(sibling.content)) {
          const merged = parseMapping(idx, sibling.indent, obj);
          idx = merged.nextIdx;
        }
        items.push(obj);
        continue;
      }

      // Scalar or flow value item
      items.push(parseScalarOrFlow(rest, line.lineNo));
      idx += 1;
    }

    return { value: items, nextIdx: idx };
  }

  const root = parseBlock(0);
  if (root.nextIdx < logicalLines.length) {
    const trailing = logicalLines[root.nextIdx];
    throw new AppError(
      400,
      "api/bad-request",
      `YAML syntax error on line ${trailing?.lineNo ?? 0}: unexpected trailing content.`,
    );
  }
  return { value: root.value, detectedFormat: "yaml" };
}

// ---------------------------------------------------------------------------
// Fleet Document Normalization & Validation
// ---------------------------------------------------------------------------

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function asOptionalString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  return value.trim();
}

function asOptionalNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  return undefined;
}

function asOptionalBoolean(value: unknown): boolean | undefined {
  if (typeof value === "boolean") return value;
  return undefined;
}

const VALID_AUTH_MODES: ReadonlySet<WebhookAuthMode> = new Set([
  "bearer",
  "standard-webhooks",
  "hmac-hex",
]);

function scrubSecretFieldsAndWarn(
  obj: Record<string, unknown>,
  location: string,
  warnings: string[],
): void {
  for (const [key, value] of Object.entries(obj)) {
    const lk = key.toLowerCase();
    if (SECRET_FIELD_NAMES.has(lk)) {
      if (value !== undefined && value !== null && String(value).trim().length > 0) {
        warnings.push(
          `Security warning: Stripped secret field "${key}" at ${location}. Never store raw tokens/keys in grokbot.yaml; keep secrets in 0600 ~/.grokbot-link/webhooks.json or environment variables.`,
        );
      }
      continue;
    }
    if (typeof value === "string" && looksLikeSecretValue(value)) {
      warnings.push(
        `Security warning: Detected secret-like token pattern in "${location}.${key}" and redacted it. Keep real tokens strictly outside grokbot.yaml.`,
      );
    }
  }
}

function cleanDeclaredText(value: unknown): string | undefined {
  const s = asOptionalString(value);
  if (s === undefined) return undefined;
  return redactSecretsFromText(s);
}

export function parseFleetDocument(
  rawText: string,
  sourceLabel = "grokbot.yaml",
): ParsedFleetResult {
  const { value: parsed, detectedFormat } = parseYamlSubset(rawText);
  const root = asRecord(parsed);
  if (!root) {
    throw new AppError(
      400,
      "api/bad-request",
      `Fleet document "${sourceLabel}" must have a top-level mapping/object.`,
    );
  }

  const warnings: string[] = [];
  scrubSecretFieldsAndWarn(root, "root", warnings);

  const version = asOptionalNumber(root.version) ?? 1;
  if (version !== 1) {
    warnings.push(
      `Fleet document declares version ${version}; grokbot-link currently supports schema version 1 (best-effort diff applied).`,
    );
  }

  // controlPlane
  let controlPlane: FleetControlPlaneSpec | undefined;
  const cpRaw = asRecord(root.controlPlane ?? root.control_plane);
  if (cpRaw) {
    scrubSecretFieldsAndWarn(cpRaw, "controlPlane", warnings);
    const cp: FleetControlPlaneSpec = {};
    const host = cleanDeclaredText(cpRaw.host);
    const port = asOptionalNumber(cpRaw.port);
    const confirmLan = asOptionalBoolean(cpRaw.confirmLan ?? cpRaw.confirm_lan);
    const dropboxDir = cleanDeclaredText(cpRaw.dropboxDir ?? cpRaw.dropbox_dir);
    const callbackBaseUrl = asOptionalString(
      cpRaw.callbackBaseUrl ?? cpRaw.callback_base_url,
    );
    if (host !== undefined) cp.host = host;
    if (port !== undefined) cp.port = port;
    if (confirmLan !== undefined) cp.confirmLan = confirmLan;
    if (dropboxDir !== undefined) cp.dropboxDir = dropboxDir;
    if (callbackBaseUrl !== undefined) {
      cp.callbackBaseUrl = sanitizeUrlForFleet(callbackBaseUrl);
    }
    if (Object.keys(cp).length > 0) controlPlane = cp;
  }

  // quota (also accepts quotaBudget / quotaBudgets)
  let quota: FleetQuotaSpec | undefined;
  const quotaRaw = asRecord(
    root.quota ?? root.quotaBudget ?? root.quotaBudgets ?? root.quota_budget,
  );
  if (quotaRaw) {
    scrubSecretFieldsAndWarn(quotaRaw, "quota", warnings);
    const q: FleetQuotaSpec = {};
    const enabled = asOptionalBoolean(quotaRaw.enabled);
    const warnAtPercent = asOptionalNumber(
      quotaRaw.warnAtPercent ?? quotaRaw.warn_at_percent,
    );
    const blockNonCriticalAtPercent = asOptionalNumber(
      quotaRaw.blockNonCriticalAtPercent ??
        quotaRaw.block_non_critical_at_percent ??
        quotaRaw.blockAtPercent,
    );
    const maxXSearchSpendUsdPerDay = asOptionalNumber(
      quotaRaw.maxXSearchSpendUsdPerDay ??
        quotaRaw.max_x_search_spend_usd_per_day,
    );
    if (enabled !== undefined) q.enabled = enabled;
    if (warnAtPercent !== undefined) q.warnAtPercent = warnAtPercent;
    if (blockNonCriticalAtPercent !== undefined) {
      q.blockNonCriticalAtPercent = blockNonCriticalAtPercent;
    }
    if (maxXSearchSpendUsdPerDay !== undefined) {
      q.maxXSearchSpendUsdPerDay = maxXSearchSpendUsdPerDay;
    }
    if (Object.keys(q).length > 0) quota = q;
  }

  // rateLimit
  let rateLimit: FleetRateLimitSpec | undefined;
  const rlRaw = asRecord(root.rateLimit ?? root.rate_limit);
  if (rlRaw) {
    scrubSecretFieldsAndWarn(rlRaw, "rateLimit", warnings);
    const rl: FleetRateLimitSpec = {};
    const rpm = asOptionalNumber(
      rlRaw.requestsPerMinute ?? rlRaw.requests_per_minute,
    );
    const maxRuns = asOptionalNumber(
      rlRaw.maxConcurrentRuns ?? rlRaw.max_concurrent_runs,
    );
    const maxSse = asOptionalNumber(
      rlRaw.maxSseConnections ?? rlRaw.max_sse_connections,
    );
    if (rpm !== undefined) rl.requestsPerMinute = rpm;
    if (maxRuns !== undefined) rl.maxConcurrentRuns = maxRuns;
    if (maxSse !== undefined) rl.maxSseConnections = maxSse;
    if (Object.keys(rl).length > 0) rateLimit = rl;
  }

  // xai
  let xai: FleetXaiSpec | undefined;
  const xaiRaw = asRecord(root.xai);
  if (xaiRaw) {
    scrubSecretFieldsAndWarn(xaiRaw, "xai", warnings);
    const x: FleetXaiSpec = {};
    const enabled = asOptionalBoolean(xaiRaw.enabled);
    const apiBaseUrl = asOptionalString(
      xaiRaw.apiBaseUrl ?? xaiRaw.api_base_url,
    );
    const model = cleanDeclaredText(xaiRaw.model);
    if (enabled !== undefined) x.enabled = enabled;
    if (apiBaseUrl !== undefined) x.apiBaseUrl = sanitizeUrlForFleet(apiBaseUrl);
    if (model !== undefined) x.model = model;
    if (Object.keys(x).length > 0) xai = x;
  }

  // bots (array or map keyed by bot name)
  const bots: FleetBotSpec[] = [];
  const liftedRoutines: FleetRoutineSpec[] = [];
  const botsRaw = root.bots;
  const botEntries: Array<{ keyHint?: string; raw: unknown; idx: number }> = [];
  if (Array.isArray(botsRaw)) {
    botsRaw.forEach((raw, idx) => botEntries.push({ raw, idx }));
  } else {
    const botsMap = asRecord(botsRaw);
    if (botsMap) {
      Object.entries(botsMap).forEach(([nameKey, raw], idx) =>
        botEntries.push({ keyHint: nameKey, raw, idx }),
      );
    }
  }

  for (const entry of botEntries) {
    const rec = asRecord(entry.raw);
    if (!rec) {
      if (typeof entry.raw === "string" && entry.raw.trim()) {
        bots.push({ name: entry.raw.trim() });
      }
      continue;
    }
    const loc = `bots[${entry.idx}]`;
    scrubSecretFieldsAndWarn(rec, loc, warnings);
    const name = cleanDeclaredText(rec.name) || entry.keyHint?.trim();
    if (!name) {
      warnings.push(`Skipped ${loc}: missing required "name" field.`);
      continue;
    }
    const bot: FleetBotSpec = { name };
    const id = asOptionalString(rec.id);
    const role = cleanDeclaredText(rec.role);
    const description = cleanDeclaredText(rec.description);
    const avatarShape = cleanDeclaredText(rec.avatarShape ?? rec.avatar_shape);
    const avatarColor = cleanDeclaredText(rec.avatarColor ?? rec.avatar_color);
    const webhookAlias = cleanDeclaredText(
      rec.webhookAlias ?? rec.webhook_alias ?? rec.webhook,
    );
    const isPrivate = asOptionalBoolean(rec.private ?? rec.isPrivate);
    const isMain = asOptionalBoolean(rec.isMain ?? rec.is_main);
    const isHidden = asOptionalBoolean(
      rec.isHiddenFromSidebar ?? rec.hidden,
    );

    if (id) bot.id = id;
    if (role !== undefined) bot.role = role;
    if (description !== undefined) bot.description = description;
    if (avatarShape !== undefined) bot.avatarShape = avatarShape;
    if (avatarColor !== undefined) bot.avatarColor = avatarColor;
    if (webhookAlias !== undefined) bot.webhookAlias = webhookAlias;
    if (isPrivate !== undefined) bot.private = isPrivate;
    if (isMain !== undefined) bot.isMain = isMain;
    if (isHidden !== undefined) bot.isHiddenFromSidebar = isHidden;
    bots.push(bot);

    // Support nested inline `routines:` inside a bot block
    if (Array.isArray(rec.routines)) {
      rec.routines.forEach((rRaw, rIdx) => {
        const rRec = asRecord(rRaw);
        if (!rRec) return;
        scrubSecretFieldsAndWarn(rRec, `${loc}.routines[${rIdx}]`, warnings);
        const parsedRoutine = normalizeRoutineSpec(rRec, name, bot.id);
        if (parsedRoutine) liftedRoutines.push(parsedRoutine);
      });
    }
  }

  // groups (optional; array or map)
  let groups: FleetGroupSpec[] | undefined;
  if (root.groups !== undefined) {
    groups = [];
    const groupEntries: Array<{ keyHint?: string; raw: unknown; idx: number }> = [];
    if (Array.isArray(root.groups)) {
      root.groups.forEach((raw, idx) => groupEntries.push({ raw, idx }));
    } else {
      const gMap = asRecord(root.groups);
      if (gMap) {
        Object.entries(gMap).forEach(([nameKey, raw], idx) =>
          groupEntries.push({ keyHint: nameKey, raw, idx }),
        );
      }
    }
    for (const entry of groupEntries) {
      const rec = asRecord(entry.raw);
      if (!rec) continue;
      const loc = `groups[${entry.idx}]`;
      scrubSecretFieldsAndWarn(rec, loc, warnings);
      const name = cleanDeclaredText(rec.name) || entry.keyHint?.trim();
      if (!name) {
        warnings.push(`Skipped ${loc}: missing required "name" field.`);
        continue;
      }
      const membersRaw = Array.isArray(rec.members) ? rec.members : [];
      const members = membersRaw
        .map((m) => {
          if (typeof m === "string") return m.trim();
          const mr = asRecord(m);
          return asOptionalString(mr?.name) ?? asOptionalString(mr?.id) ?? "";
        })
        .filter((s) => s.length > 0);

      const modeRaw = asOptionalString(rec.mode);
      const mode =
        modeRaw === "fanout" || modeRaw === "serial" || modeRaw === "native"
          ? modeRaw
          : undefined;
      const kindRaw = asOptionalString(rec.kind);
      const kind =
        kindRaw === "native" || kindRaw === "virtual" ? kindRaw : undefined;
      const group: FleetGroupSpec = {
        name,
        members,
        ...(asOptionalString(rec.id) ? { id: asOptionalString(rec.id) } : {}),
        ...(kind ? { kind } : {}),
        ...(mode ? { mode } : {}),
        ...(cleanDeclaredText(rec.description) !== undefined
          ? { description: cleanDeclaredText(rec.description) }
          : {}),
        ...(cleanDeclaredText(rec.workDir ?? rec.work_dir) !== undefined
          ? { workDir: cleanDeclaredText(rec.workDir ?? rec.work_dir) }
          : {}),
      };
      groups.push(group);
    }
  }

  // webhooks (array, map keyed by alias, or `{ aliases: { ... } }`)
  const webhooks: FleetWebhookSpec[] = [];
  const webhooksRaw = root.webhooks;
  const whEntries: Array<{ keyHint?: string; raw: unknown; idx: number }> = [];
  if (Array.isArray(webhooksRaw)) {
    webhooksRaw.forEach((raw, idx) => whEntries.push({ raw, idx }));
  } else {
    const whMap = asRecord(webhooksRaw);
    if (whMap) {
      const innerMap = asRecord(whMap.aliases) ?? whMap;
      Object.entries(innerMap).forEach(([aliasKey, raw], idx) =>
        whEntries.push({ keyHint: aliasKey, raw, idx }),
      );
    }
  }

  for (const entry of whEntries) {
    const rec = asRecord(entry.raw);
    if (!rec) continue;
    const loc = `webhooks[${entry.keyHint ?? entry.idx}]`;
    scrubSecretFieldsAndWarn(rec, loc, warnings);
    const alias =
      cleanDeclaredText(rec.alias) ||
      cleanDeclaredText(rec.name) ||
      entry.keyHint?.trim();
    if (!alias) {
      warnings.push(`Skipped ${loc}: missing required "alias" field.`);
      continue;
    }
    const authModeRaw = asOptionalString(rec.authMode ?? rec.auth_mode);
    let authMode: WebhookAuthMode | undefined;
    if (authModeRaw !== undefined) {
      if (VALID_AUTH_MODES.has(authModeRaw as WebhookAuthMode)) {
        authMode = authModeRaw as WebhookAuthMode;
      } else {
        warnings.push(
          `Webhook "${alias}" specifies unrecognized authMode "${authModeRaw}"; expected "bearer", "standard-webhooks", or "hmac-hex".`,
        );
      }
    }
    const wh: FleetWebhookSpec = { alias };
    const botId = asOptionalString(rec.botId ?? rec.bot_id);
    const botName = cleanDeclaredText(rec.botName ?? rec.bot_name ?? rec.bot);
    const automationId = asOptionalString(rec.automationId ?? rec.automation_id);
    const url = asOptionalString(rec.url);
    const callbackBaseUrl = asOptionalString(
      rec.callbackBaseUrl ?? rec.callback_base_url,
    );
    const attachDropbox = asOptionalBoolean(
      rec.attachDropbox ?? rec.attach_dropbox,
    );
    const description = cleanDeclaredText(rec.description);

    if (botId) wh.botId = botId;
    if (botName !== undefined) wh.botName = botName;
    if (automationId) wh.automationId = automationId;
    if (authMode) wh.authMode = authMode;
    if (url !== undefined) wh.url = sanitizeUrlForFleet(url);
    if (callbackBaseUrl !== undefined) {
      wh.callbackBaseUrl = sanitizeUrlForFleet(callbackBaseUrl);
    }
    if (attachDropbox !== undefined) wh.attachDropbox = attachDropbox;
    if (description !== undefined) wh.description = description;
    webhooks.push(wh);
  }

  // routines (array or map) + lifted inline bot routines
  const routines: FleetRoutineSpec[] = [...liftedRoutines];
  const routinesRaw = root.routines;
  const routineEntries: Array<{ keyHint?: string; raw: unknown; idx: number }> = [];
  if (Array.isArray(routinesRaw)) {
    routinesRaw.forEach((raw, idx) => routineEntries.push({ raw, idx }));
  } else {
    const rMap = asRecord(routinesRaw);
    if (rMap) {
      Object.entries(rMap).forEach(([nameKey, raw], idx) =>
        routineEntries.push({ keyHint: nameKey, raw, idx }),
      );
    }
  }

  for (const entry of routineEntries) {
    const rec = asRecord(entry.raw);
    if (!rec) continue;
    const loc = `routines[${entry.keyHint ?? entry.idx}]`;
    scrubSecretFieldsAndWarn(rec, loc, warnings);
    const normalized = normalizeRoutineSpec(rec, undefined, undefined, entry.keyHint);
    if (!normalized) {
      warnings.push(`Skipped ${loc}: missing required "name" or "bot" field.`);
      continue;
    }
    routines.push(normalized);
  }

  const document: FleetDocument = {
    version,
    ...(controlPlane ? { controlPlane } : {}),
    ...(quota ? { quota } : {}),
    ...(rateLimit ? { rateLimit } : {}),
    ...(xai ? { xai } : {}),
    bots,
    ...(groups !== undefined ? { groups } : {}),
    webhooks,
    routines,
  };

  return { document, warnings, detectedFormat };
}

function normalizeRoutineSpec(
  rec: Record<string, unknown>,
  defaultBot?: string,
  defaultBotId?: string,
  nameHint?: string,
): FleetRoutineSpec | null {
  const name = cleanDeclaredText(rec.name) || nameHint?.trim();
  const bot =
    cleanDeclaredText(rec.bot ?? rec.botName ?? rec.bot_name) ||
    asOptionalString(rec.botId ?? rec.bot_id) ||
    defaultBot;
  if (!name || !bot) return null;

  const id = asOptionalString(rec.id);
  const automationId = asOptionalString(rec.automationId ?? rec.automation_id);
  const botId = asOptionalString(rec.botId ?? rec.bot_id) ?? defaultBotId;
  const triggerType = cleanDeclaredText(rec.triggerType ?? rec.trigger_type);
  const scheduleRaw = rec.schedule;
  const schedule =
    scheduleRaw === null
      ? null
      : cleanDeclaredText(scheduleRaw);
  const enabled = asOptionalBoolean(rec.enabled ?? rec.isEnabled ?? rec.is_enabled);
  const webhookAlias = cleanDeclaredText(
    rec.webhookAlias ?? rec.webhook_alias,
  );
  const description = cleanDeclaredText(
    rec.description ?? rec.triggerDescription ?? rec.trigger_description,
  );

  return {
    name,
    bot,
    ...(id ? { id } : {}),
    ...(automationId ? { automationId } : {}),
    ...(botId ? { botId } : {}),
    ...(triggerType !== undefined ? { triggerType } : {}),
    ...(schedule !== undefined ? { schedule } : {}),
    ...(enabled !== undefined ? { enabled } : {}),
    ...(webhookAlias !== undefined ? { webhookAlias } : {}),
    ...(description !== undefined ? { description } : {}),
  };
}

// ---------------------------------------------------------------------------
// Live L0 + Config + Webhooks + Groups Snapshot Loader
// ---------------------------------------------------------------------------

function loadLiveVirtualGroups(groupsFilePath: string): GroupRecord[] {
  assertNotForbiddenSecretPath(groupsFilePath);
  if (!fs.existsSync(groupsFilePath)) return [];
  try {
    const raw = JSON.parse(fs.readFileSync(groupsFilePath, "utf8")) as unknown;
    const doc = asRecord(raw);
    const list = Array.isArray(doc?.groups)
      ? doc.groups
      : Array.isArray(raw)
        ? raw
        : [];
    const out: GroupRecord[] = [];
    for (const item of list) {
      const rec = asRecord(item);
      if (!rec) continue;
      const id = asOptionalString(rec.id);
      const name = asOptionalString(rec.name);
      if (!id || !name) continue;
      const membersRaw = Array.isArray(rec.members) ? rec.members : [];
      const members = membersRaw
        .map((m) => {
          const mr = asRecord(m);
          if (!mr) return null;
          const mid = asOptionalString(mr.id);
          const mname = asOptionalString(mr.name);
          if (!mid && !mname) return null;
          return { id: mid ?? mname ?? "", name: mname ?? mid ?? "" };
        })
        .filter((x): x is { id: string; name: string } => x !== null);

      const mode = rec.mode === "serial" ? "serial" : "fanout";
      out.push({
        id,
        name,
        kind: "virtual",
        members,
        adminId: asOptionalString(rec.adminId) ?? null,
        mode,
        workDir: asOptionalString(rec.workDir) ?? null,
        goal: null,
        description: asOptionalString(rec.description),
        busy: false,
        createdAt: asOptionalString(rec.createdAt),
        updatedAt: asOptionalString(rec.updatedAt),
      });
    }
    return out;
  } catch {
    return [];
  }
}

export function loadLiveFleetSnapshot(
  options: FleetRuntimeOptions = {},
): LiveFleetSnapshot {
  const paths = resolveAllPaths(options.pathOptions);
  const config = loadConfig(options.pathOptions);
  const webhooks = loadWebhooks({
    ...options.pathOptions,
    filePath: paths.webhooksFile,
  });

  const l0 =
    options.l0 ??
    createL0Persistence({
      appSupportDir: paths.grokBotAppSupportDir,
      persistenceDir: paths.grokBotPersistenceDir,
      dotDir: paths.grokBotUserDir,
      warnAtPercent: config.quota.warnAtPercent,
      blockAtPercent: config.quota.blockNonCriticalAtPercent,
      ...options.l0Options,
    });

  const roster = l0.readRoster({
    includeHidden: Boolean(options.includeHidden),
    limit: 500,
  });
  const liveBots = roster.bots.filter((b) => !b.isGroup);

  const nativeGroups = l0.readNativeGroups();
  const virtualGroups = loadLiveVirtualGroups(paths.groupsFile);
  const seenGroupIds = new Set<string>();
  const groups: GroupRecord[] = [];
  for (const g of [...nativeGroups, ...virtualGroups]) {
    if (seenGroupIds.has(g.id)) continue;
    seenGroupIds.add(g.id);
    groups.push(g);
  }

  const routinesResult = l0.readRoutines();
  const usage = l0.readWeeklyUsage({
    warnAtPercent: config.quota.warnAtPercent,
    blockAtPercent: config.quota.blockNonCriticalAtPercent,
  });

  return {
    capturedAt: new Date().toISOString(),
    config,
    dropboxDir: config.dropboxDir ?? paths.dropboxDir,
    bots: liveBots,
    groups,
    routines: routinesResult.routines,
    webhooks,
    usage,
    rosterTotal: roster.total,
    routinesWriterVersion: routinesResult.writerVersion,
    persistenceDir: l0.persistenceDir,
  };
}

// ---------------------------------------------------------------------------
// Secret-Free Fleet Exporter & YAML Serializer
// ---------------------------------------------------------------------------

export function exportFleetDocument(
  live: LiveFleetSnapshot,
  options?: { homeDir?: string },
): FleetDocument {
  const homeDir = options?.homeDir ?? os.homedir();

  // Sort bots: Main bot first, then alphabetical by name, then ID
  const sortedBots = [...live.bots].sort((a, b) => {
    if (a.isMain !== b.isMain) return a.isMain ? -1 : 1;
    const byName = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    if (byName !== 0) return byName;
    return a.id.localeCompare(b.id);
  });

  const botNameById = new Map(sortedBots.map((b) => [b.id, b.name]));

  const bots: FleetBotSpec[] = sortedBots.map((b) => {
    const matchedWh = findWebhookForTarget(live.webhooks, {
      botId: b.id,
      botName: b.name,
    });
    const spec: FleetBotSpec = {
      name: redactSecretsFromText(b.name),
      id: b.id,
    };
    if (b.role && b.role.trim()) {
      spec.role = redactSecretsFromText(b.role.trim());
    }
    if (b.description && b.description.trim()) {
      spec.description = redactSecretsFromText(b.description.trim());
    }
    if (b.avatarShape && b.avatarShape.trim()) {
      spec.avatarShape = b.avatarShape.trim();
    }
    if (b.avatarColor && b.avatarColor.trim()) {
      spec.avatarColor = b.avatarColor.trim();
    }
    if (matchedWh) {
      spec.webhookAlias = matchedWh.alias;
    }
    spec.private = Boolean(b.private);
    if (b.isMain) {
      spec.isMain = true;
    }
    if (b.isHiddenFromSidebar) {
      spec.isHiddenFromSidebar = true;
    }
    return spec;
  });

  const sortedGroups = [...live.groups].sort((a, b) => {
    const byName = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    return byName !== 0 ? byName : a.id.localeCompare(b.id);
  });

  const groups: FleetGroupSpec[] = sortedGroups.map((g) => ({
    name: redactSecretsFromText(g.name),
    id: g.id,
    kind: g.kind,
    mode: g.mode,
    ...(g.description && g.description.trim()
      ? { description: redactSecretsFromText(g.description.trim()) }
      : {}),
    members: g.members.map((m) =>
      redactSecretsFromText(botNameById.get(m.id) ?? m.name ?? m.id),
    ),
    ...(g.workDir && g.workDir.trim()
      ? { workDir: shortenHomePath(g.workDir, homeDir) }
      : {}),
  }));

  // Webhooks — STRICTLY EXCLUDE `token` and sanitize URLs/descriptions
  const sortedWebhooks = Object.values(live.webhooks).sort((a, b) =>
    a.alias.localeCompare(b.alias),
  );
  const webhookByAutomationId = new Map<string, WebhookAliasConfig>();
  for (const wh of sortedWebhooks) {
    if (wh.automationId) {
      webhookByAutomationId.set(wh.automationId, wh);
    }
  }

  const webhooks: FleetWebhookSpec[] = sortedWebhooks.map((wh) => {
    const spec: FleetWebhookSpec = {
      alias: wh.alias,
      authMode: wh.authMode,
      url: sanitizeUrlForFleet(wh.url),
    };
    if (wh.botName && wh.botName.trim()) {
      spec.botName = redactSecretsFromText(wh.botName.trim());
    }
    if (wh.botId && wh.botId.trim()) {
      spec.botId = wh.botId.trim();
    }
    if (wh.automationId && wh.automationId.trim()) {
      spec.automationId = wh.automationId.trim();
    }
    if (wh.callbackBaseUrl && wh.callbackBaseUrl.trim()) {
      spec.callbackBaseUrl = sanitizeUrlForFleet(wh.callbackBaseUrl);
    }
    if (typeof wh.attachDropbox === "boolean") {
      spec.attachDropbox = wh.attachDropbox;
    }
    if (wh.description && wh.description.trim()) {
      spec.description = redactSecretsFromText(wh.description.trim());
    }
    return spec;
  });

  // Routines sorted by (botName, name, automationId)
  const sortedRoutines = [...live.routines].sort((a, b) => {
    const aBot = (botNameById.get(a.botId) ?? a.botName ?? a.botId).toLowerCase();
    const bBot = (botNameById.get(b.botId) ?? b.botName ?? b.botId).toLowerCase();
    const byBot = aBot.localeCompare(bBot);
    if (byBot !== 0) return byBot;
    const byName = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    if (byName !== 0) return byName;
    return (a.automationId || a.id).localeCompare(b.automationId || b.id);
  });

  const routines: FleetRoutineSpec[] = sortedRoutines.map((r) => {
    const resolvedBotName = botNameById.get(r.botId) ?? r.botName ?? r.botId;
    const linkedWh = r.automationId
      ? webhookByAutomationId.get(r.automationId)
      : undefined;
    const spec: FleetRoutineSpec = {
      name: redactSecretsFromText(r.name),
      ...(r.automationId ? { automationId: r.automationId } : r.id ? { id: r.id } : {}),
      bot: redactSecretsFromText(resolvedBotName),
      triggerType: r.triggerType,
      ...(r.schedule && r.schedule.trim() ? { schedule: r.schedule.trim() } : {}),
      enabled: Boolean(r.isEnabled),
      ...(linkedWh ? { webhookAlias: linkedWh.alias } : {}),
      ...(r.triggerDescription && r.triggerDescription.trim()
        ? { description: redactSecretsFromText(r.triggerDescription.trim()) }
        : {}),
    };
    return spec;
  });

  const controlPlane: FleetControlPlaneSpec = {
    host: live.config.host,
    port: live.config.port,
    confirmLan: live.config.confirmLan,
    dropboxDir: shortenHomePath(live.dropboxDir, homeDir),
    ...(live.config.callbackBaseUrl
      ? { callbackBaseUrl: sanitizeUrlForFleet(live.config.callbackBaseUrl) }
      : {}),
  };

  return {
    version: 1,
    controlPlane,
    quota: {
      enabled: live.config.quota.enabled,
      warnAtPercent: live.config.quota.warnAtPercent,
      blockNonCriticalAtPercent: live.config.quota.blockNonCriticalAtPercent,
      maxXSearchSpendUsdPerDay: live.config.quota.maxXSearchSpendUsdPerDay,
    },
    rateLimit: {
      requestsPerMinute: live.config.rateLimit.requestsPerMinute,
      maxConcurrentRuns: live.config.rateLimit.maxConcurrentRuns,
      maxSseConnections: live.config.rateLimit.maxSseConnections,
    },
    xai: {
      enabled: live.config.xai.enabled,
      apiBaseUrl: sanitizeUrlForFleet(live.config.xai.apiBaseUrl),
      model: live.config.xai.model,
    },
    bots,
    groups,
    webhooks,
    routines,
  };
}

function formatYamlScalar(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : "null";
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  return JSON.stringify(value);
}

function renderYamlObjectEntries(
  obj: Record<string, unknown>,
  indent: number,
  out: string[],
): void {
  const pad = " ".repeat(indent);
  for (const [key, val] of Object.entries(obj)) {
    if (val === undefined) continue;
    if (Array.isArray(val)) {
      if (val.length === 0) {
        out.push(`${pad}${key}: []`);
      } else {
        out.push(`${pad}${key}:`);
        renderYamlSequence(val, indent + 2, out);
      }
      continue;
    }
    const rec = asRecord(val);
    if (rec) {
      const entries = Object.entries(rec).filter(([, v]) => v !== undefined);
      if (entries.length === 0) {
        out.push(`${pad}${key}: {}`);
      } else {
        out.push(`${pad}${key}:`);
        renderYamlObjectEntries(rec, indent + 2, out);
      }
      continue;
    }
    out.push(`${pad}${key}: ${formatYamlScalar(val)}`);
  }
}

function renderYamlSequence(
  items: unknown[],
  indent: number,
  out: string[],
): void {
  const pad = " ".repeat(indent);
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    const rec = asRecord(item);
    if (rec) {
      const entries = Object.entries(rec).filter(([, v]) => v !== undefined);
      if (entries.length === 0) {
        out.push(`${pad}- {}`);
        continue;
      }
      const [firstKey, firstVal] = entries[0]!;
      const firstPad = `${pad}- `;
      const subPad = " ".repeat(indent + 2);
      if (Array.isArray(firstVal)) {
        if (firstVal.length === 0) {
          out.push(`${firstPad}${firstKey}: []`);
        } else {
          out.push(`${firstPad}${firstKey}:`);
          renderYamlSequence(firstVal, indent + 4, out);
        }
      } else if (asRecord(firstVal)) {
        out.push(`${firstPad}${firstKey}:`);
        renderYamlObjectEntries(firstVal as Record<string, unknown>, indent + 4, out);
      } else {
        out.push(`${firstPad}${firstKey}: ${formatYamlScalar(firstVal)}`);
      }
      for (let j = 1; j < entries.length; j += 1) {
        const [k, v] = entries[j]!;
        if (Array.isArray(v)) {
          if (v.length === 0) {
            out.push(`${subPad}${k}: []`);
          } else {
            out.push(`${subPad}${k}:`);
            renderYamlSequence(v, indent + 4, out);
          }
        } else if (asRecord(v)) {
          out.push(`${subPad}${k}:`);
          renderYamlObjectEntries(v as Record<string, unknown>, indent + 4, out);
        } else {
          out.push(`${subPad}${k}: ${formatYamlScalar(v)}`);
        }
      }
      if (i + 1 < items.length) {
        out.push("");
      }
    } else {
      out.push(`${pad}- ${formatYamlScalar(item)}`);
    }
  }
}

export function formatFleetYaml(doc: FleetDocument): string {
  const lines: string[] = [
    "# Declarative Fleet-as-Code manifest generated by grokbot-link (Apache-2.0)",
    "# Webhook credentials, API keys, and Bearer tokens are intentionally excluded.",
    "# Keep real secrets strictly in 0600 files under ~/.grokbot-link/ or environment variables.",
    "",
    `version: ${doc.version}`,
  ];

  const sections: Array<[string, unknown]> = [
    ["controlPlane", doc.controlPlane],
    ["quota", doc.quota],
    ["rateLimit", doc.rateLimit],
    ["xai", doc.xai],
    ["bots", doc.bots],
    ["groups", doc.groups],
    ["webhooks", doc.webhooks],
    ["routines", doc.routines],
  ];

  for (const [name, value] of sections) {
    if (value === undefined) continue;
    lines.push("");
    if (Array.isArray(value)) {
      if (value.length === 0) {
        lines.push(`${name}: []`);
      } else {
        lines.push(`${name}:`);
        renderYamlSequence(value, 2, lines);
      }
    } else {
      const rec = asRecord(value);
      if (rec) {
        lines.push(`${name}:`);
        renderYamlObjectEntries(rec, 2, lines);
      }
    }
  }

  return `${lines.join("\n")}\n`;
}

// ---------------------------------------------------------------------------
// Terraform-Style Diff Engine (`computeFleetPlan`)
// ---------------------------------------------------------------------------

function normalizeCompareString(v: string | null | undefined): string {
  return redactSecretsFromText((v ?? "").trim());
}

function compareSectionFields(
  resourceType: "controlPlane" | "quota" | "rateLimit" | "xai",
  desiredObj: Record<string, unknown> | undefined,
  actualObj: Record<string, unknown>,
  changes: FleetChange[],
  counters: { unchanged: number },
  customCompare?: (field: string, desired: unknown, actual: unknown) => boolean,
): void {
  if (!desiredObj) return;
  const diffs: FleetFieldDiff[] = [];
  for (const [field, desiredVal] of Object.entries(desiredObj)) {
    if (desiredVal === undefined) continue;
    const actualVal = actualObj[field];
    const equal = customCompare
      ? customCompare(field, desiredVal, actualVal)
      : deepEqualSimple(desiredVal, actualVal);
    if (!equal) {
      diffs.push({ field, desired: desiredVal, actual: actualVal ?? null });
    }
  }
  if (diffs.length > 0) {
    changes.push({
      action: "change",
      symbol: "~",
      resourceType,
      key: resourceType,
      name: resourceType,
      summary: `update ${diffs.length} ${resourceType} setting${diffs.length === 1 ? "" : "s"}`,
      diffs,
    });
  } else {
    counters.unchanged += 1;
  }
}

function deepEqualSimple(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a === "number" && typeof b === "number") {
    return Math.abs(a - b) < 1e-9;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    return a.every((v, idx) => deepEqualSimple(v, b[idx]));
  }
  return false;
}

export function computeFleetPlan(
  desired: FleetDocument | null,
  live: LiveFleetSnapshot,
  meta?: {
    desiredFile?: string | null;
    detectedFormat?: "json" | "yaml" | "none";
    parseWarnings?: string[];
    homeDir?: string;
  },
): FleetPlanResult {
  const homeDir = meta?.homeDir ?? os.homedir();
  const warnings: string[] = [...(meta?.parseWarnings ?? [])];
  const changes: FleetChange[] = [];
  const counters = { unchanged: 0 };

  // Proactive webhook protocol hygiene check (never reveals raw tokens!)
  for (const wh of Object.values(live.webhooks)) {
    if (wh.authMode === "bearer" && wh.token.startsWith("whsec_")) {
      warnings.push(
        `Webhook alias "${wh.alias}" uses authMode "bearer" (Routine Webhook) but its local token starts with "whsec_" (Enterprise Inference Hook secret). Routine Webhooks require "crsr_..." to avoid HTTP 401 Unauthorized.`,
      );
    }
  }

  const effectiveDesired: FleetDocument = desired ?? {
    version: 1,
    bots: [],
    groups: [],
    webhooks: [],
    routines: [],
  };

  // 1. ControlPlane / Quota / RateLimit / xAI config diffs
  if (desired?.controlPlane) {
    compareSectionFields(
      "controlPlane",
      desired.controlPlane as Record<string, unknown>,
      {
        host: live.config.host,
        port: live.config.port,
        confirmLan: live.config.confirmLan,
        dropboxDir: live.dropboxDir,
        callbackBaseUrl: live.config.callbackBaseUrl
          ? sanitizeUrlForFleet(live.config.callbackBaseUrl)
          : undefined,
      },
      changes,
      counters,
      (field, d, a) => {
        if (field === "dropboxDir" && typeof d === "string" && typeof a === "string") {
          return expandHomePath(d, homeDir) === expandHomePath(a, homeDir);
        }
        if (field === "callbackBaseUrl" && typeof d === "string" && typeof a === "string") {
          return sanitizeUrlForFleet(d) === sanitizeUrlForFleet(a);
        }
        return deepEqualSimple(d, a);
      },
    );
  }

  if (desired?.quota) {
    compareSectionFields(
      "quota",
      desired.quota as Record<string, unknown>,
      live.config.quota as unknown as Record<string, unknown>,
      changes,
      counters,
    );
  }

  if (desired?.rateLimit) {
    compareSectionFields(
      "rateLimit",
      desired.rateLimit as Record<string, unknown>,
      live.config.rateLimit as unknown as Record<string, unknown>,
      changes,
      counters,
    );
  }

  if (desired?.xai) {
    compareSectionFields(
      "xai",
      desired.xai as Record<string, unknown>,
      {
        enabled: live.config.xai.enabled,
        apiBaseUrl: sanitizeUrlForFleet(live.config.xai.apiBaseUrl),
        model: live.config.xai.model,
      },
      changes,
      counters,
    );
  }

  // 2. Bots diff (desired bots vs live L0 roster)
  const matchedBotIds = new Set<string>();
  const liveBotsById = new Map(live.bots.map((b) => [b.id, b]));
  const botNameById = new Map(live.bots.map((b) => [b.id, b.name]));

  const findLiveBot = (spec: FleetBotSpec): BotRecord | null => {
    if (spec.id) {
      const byId = liveBotsById.get(spec.id);
      if (byId && !matchedBotIds.has(byId.id)) return byId;
    }
    const exactName = live.bots.find(
      (b) => !matchedBotIds.has(b.id) && b.name === spec.name,
    );
    if (exactName) return exactName;
    const lower = spec.name.toLowerCase();
    const ciMatches = live.bots.filter(
      (b) => !matchedBotIds.has(b.id) && b.name.toLowerCase() === lower,
    );
    return ciMatches.length === 1 ? ciMatches[0]! : null;
  };

  for (const spec of effectiveDesired.bots) {
    const liveBot = findLiveBot(spec);
    if (!liveBot) {
      const diffs: FleetFieldDiff[] = [
        { field: "name", desired: spec.name, actual: null },
      ];
      if (spec.role !== undefined) diffs.push({ field: "role", desired: spec.role, actual: null });
      if (spec.description !== undefined) {
        diffs.push({ field: "description", desired: spec.description, actual: null });
      }
      if (spec.avatarShape !== undefined) {
        diffs.push({ field: "avatarShape", desired: spec.avatarShape, actual: null });
      }
      if (spec.avatarColor !== undefined) {
        diffs.push({ field: "avatarColor", desired: spec.avatarColor, actual: null });
      }
      if (spec.webhookAlias !== undefined) {
        diffs.push({ field: "webhookAlias", desired: spec.webhookAlias, actual: null });
      }
      if (spec.private !== undefined) {
        diffs.push({ field: "private", desired: spec.private, actual: null });
      }
      changes.push({
        action: "add",
        symbol: "+",
        resourceType: "bot",
        key: `bot.${spec.name}`,
        name: spec.name,
        summary: "declared in fleet file, missing from live L0 roster",
        diffs,
      });
      continue;
    }

    matchedBotIds.add(liveBot.id);
    const diffs: FleetFieldDiff[] = [];

    if (normalizeCompareString(spec.name) !== normalizeCompareString(liveBot.name)) {
      diffs.push({
        field: "name",
        desired: spec.name,
        actual: normalizeCompareString(liveBot.name),
      });
    }
    if (spec.role !== undefined) {
      const actualRole = normalizeCompareString(liveBot.role);
      if (normalizeCompareString(spec.role) !== actualRole) {
        diffs.push({ field: "role", desired: spec.role, actual: actualRole || null });
      }
    }
    if (spec.description !== undefined) {
      const actualDesc = normalizeCompareString(liveBot.description);
      if (normalizeCompareString(spec.description) !== actualDesc) {
        diffs.push({
          field: "description",
          desired: spec.description,
          actual: actualDesc || null,
        });
      }
    }
    if (spec.avatarShape !== undefined) {
      const actualShape = (liveBot.avatarShape ?? "").trim();
      if (spec.avatarShape.trim() !== actualShape) {
        diffs.push({
          field: "avatarShape",
          desired: spec.avatarShape,
          actual: actualShape || null,
        });
      }
    }
    if (spec.avatarColor !== undefined) {
      const actualColor = (liveBot.avatarColor ?? "").trim();
      if (spec.avatarColor.trim().toLowerCase() !== actualColor.toLowerCase()) {
        diffs.push({
          field: "avatarColor",
          desired: spec.avatarColor,
          actual: actualColor || null,
        });
      }
    }
    if (spec.webhookAlias !== undefined) {
      const actualWh =
        findWebhookForTarget(live.webhooks, {
          botId: liveBot.id,
          botName: liveBot.name,
        })?.alias ?? null;
      if (spec.webhookAlias !== actualWh) {
        diffs.push({
          field: "webhookAlias",
          desired: spec.webhookAlias,
          actual: actualWh,
        });
      }
    }
    if (spec.private !== undefined && spec.private !== Boolean(liveBot.private)) {
      diffs.push({
        field: "private",
        desired: spec.private,
        actual: Boolean(liveBot.private),
      });
    }
    if (spec.isMain !== undefined && spec.isMain !== Boolean(liveBot.isMain)) {
      diffs.push({
        field: "isMain",
        desired: spec.isMain,
        actual: Boolean(liveBot.isMain),
      });
    }
    if (
      spec.isHiddenFromSidebar !== undefined &&
      spec.isHiddenFromSidebar !== Boolean(liveBot.isHiddenFromSidebar)
    ) {
      diffs.push({
        field: "isHiddenFromSidebar",
        desired: spec.isHiddenFromSidebar,
        actual: Boolean(liveBot.isHiddenFromSidebar),
      });
    }

    if (diffs.length > 0) {
      changes.push({
        action: "change",
        symbol: "~",
        resourceType: "bot",
        key: `bot.${liveBot.name}`,
        name: liveBot.name,
        summary: `differs on ${diffs.map((d) => d.field).join(", ")}`,
        diffs,
        meta: { botId: liveBot.id },
      });
    } else {
      counters.unchanged += 1;
    }
  }

  for (const liveBot of live.bots) {
    if (matchedBotIds.has(liveBot.id)) continue;
    changes.push({
      action: "drift",
      symbol: "-",
      resourceType: "bot",
      key: `bot.${liveBot.name}`,
      name: liveBot.name,
      summary: "exists in live L0 roster, not declared in fleet file",
      diffs: [],
      meta: {
        botId: liveBot.id,
        isMain: liveBot.isMain,
        private: liveBot.private,
      },
    });
  }

  // 3. Groups diff (native + virtual groups)
  const desiredGroups = effectiveDesired.groups ?? [];
  const matchedGroupIds = new Set<string>();
  const liveGroupsById = new Map(live.groups.map((g) => [g.id, g]));

  const findLiveGroup = (spec: FleetGroupSpec): GroupRecord | null => {
    if (spec.id) {
      const byId = liveGroupsById.get(spec.id);
      if (byId && !matchedGroupIds.has(byId.id)) return byId;
    }
    const exact = live.groups.find(
      (g) => !matchedGroupIds.has(g.id) && g.name === spec.name,
    );
    if (exact) return exact;
    const lower = spec.name.toLowerCase();
    const ci = live.groups.filter(
      (g) => !matchedGroupIds.has(g.id) && g.name.toLowerCase() === lower,
    );
    return ci.length === 1 ? ci[0]! : null;
  };

  for (const spec of desiredGroups) {
    const liveGroup = findLiveGroup(spec);
    if (!liveGroup) {
      changes.push({
        action: "add",
        symbol: "+",
        resourceType: "group",
        key: `group.${spec.name}`,
        name: spec.name,
        summary: "declared in fleet file, missing locally",
        diffs: [
          { field: "name", desired: spec.name, actual: null },
          ...(spec.mode ? [{ field: "mode", desired: spec.mode, actual: null }] : []),
          { field: "members", desired: spec.members, actual: null },
        ],
      });
      continue;
    }

    matchedGroupIds.add(liveGroup.id);
    const diffs: FleetFieldDiff[] = [];
    if (spec.mode !== undefined && spec.mode !== liveGroup.mode) {
      diffs.push({ field: "mode", desired: spec.mode, actual: liveGroup.mode });
    }
    if (spec.kind !== undefined && spec.kind !== liveGroup.kind) {
      diffs.push({ field: "kind", desired: spec.kind, actual: liveGroup.kind });
    }
    if (spec.description !== undefined) {
      const actualDesc = normalizeCompareString(liveGroup.description);
      if (normalizeCompareString(spec.description) !== actualDesc) {
        diffs.push({
          field: "description",
          desired: spec.description,
          actual: actualDesc || null,
        });
      }
    }
    if (spec.workDir !== undefined) {
      const actualWd = liveGroup.workDir ? expandHomePath(liveGroup.workDir, homeDir) : null;
      const desiredWd = expandHomePath(spec.workDir, homeDir);
      if (desiredWd !== actualWd) {
        diffs.push({
          field: "workDir",
          desired: spec.workDir,
          actual: liveGroup.workDir ?? null,
        });
      }
    }
    const actualMembers = liveGroup.members.map((m) =>
      normalizeCompareString(botNameById.get(m.id) ?? m.name ?? m.id),
    );
    const desiredMembers = spec.members.map((m) => normalizeCompareString(m));
    const effectiveMode = spec.mode ?? liveGroup.mode;
    const membersMatch =
      effectiveMode === "serial"
        ? deepEqualSimple(
            desiredMembers.map((s) => s.toLowerCase()),
            actualMembers.map((s) => s.toLowerCase()),
          )
        : deepEqualSimple(
            [...desiredMembers.map((s) => s.toLowerCase())].sort(),
            [...actualMembers.map((s) => s.toLowerCase())].sort(),
          );
    if (!membersMatch) {
      diffs.push({
        field: "members",
        desired: spec.members,
        actual: actualMembers,
      });
    }

    if (diffs.length > 0) {
      changes.push({
        action: "change",
        symbol: "~",
        resourceType: "group",
        key: `group.${liveGroup.name}`,
        name: liveGroup.name,
        summary: `differs on ${diffs.map((d) => d.field).join(", ")}`,
        diffs,
        meta: { groupId: liveGroup.id, kind: liveGroup.kind },
      });
    } else {
      counters.unchanged += 1;
    }
  }

  for (const liveGroup of live.groups) {
    if (matchedGroupIds.has(liveGroup.id)) continue;
    changes.push({
      action: "drift",
      symbol: "-",
      resourceType: "group",
      key: `group.${liveGroup.name}`,
      name: liveGroup.name,
      summary: `exists locally (${liveGroup.kind}), not declared in fleet file`,
      diffs: [],
      meta: { groupId: liveGroup.id, kind: liveGroup.kind },
    });
  }

  // 4. Webhooks diff (desired webhooks vs live webhooks.json — ZERO secrets exposed)
  const matchedWebhookAliases = new Set<string>();
  const liveWebhookList = Object.values(live.webhooks);

  const findLiveWebhook = (alias: string): WebhookAliasConfig | null => {
    if (live.webhooks[alias] && !matchedWebhookAliases.has(alias)) {
      return live.webhooks[alias]!;
    }
    const lower = alias.toLowerCase();
    const ci = liveWebhookList.find(
      (w) => !matchedWebhookAliases.has(w.alias) && w.alias.toLowerCase() === lower,
    );
    return ci ?? null;
  };

  for (const spec of effectiveDesired.webhooks) {
    const liveWh = findLiveWebhook(spec.alias);
    if (!liveWh) {
      const diffs: FleetFieldDiff[] = [
        { field: "alias", desired: spec.alias, actual: null },
      ];
      if (spec.authMode) diffs.push({ field: "authMode", desired: spec.authMode, actual: null });
      if (spec.url) diffs.push({ field: "url", desired: spec.url, actual: null });
      if (spec.botName) diffs.push({ field: "botName", desired: spec.botName, actual: null });
      if (spec.attachDropbox !== undefined) {
        diffs.push({ field: "attachDropbox", desired: spec.attachDropbox, actual: null });
      }
      changes.push({
        action: "add",
        symbol: "+",
        resourceType: "webhook",
        key: `webhook.${spec.alias}`,
        name: spec.alias,
        summary: "declared in fleet file, missing from webhooks.json",
        diffs,
      });
      continue;
    }

    matchedWebhookAliases.add(liveWh.alias);
    const diffs: FleetFieldDiff[] = [];

    if (spec.authMode !== undefined && spec.authMode !== liveWh.authMode) {
      diffs.push({
        field: "authMode",
        desired: spec.authMode,
        actual: liveWh.authMode,
      });
    }
    if (spec.url !== undefined) {
      const actualUrl = sanitizeUrlForFleet(liveWh.url);
      const desiredUrl = sanitizeUrlForFleet(spec.url);
      if (desiredUrl !== actualUrl) {
        diffs.push({ field: "url", desired: desiredUrl, actual: actualUrl });
      }
    }
    if (spec.botId !== undefined && spec.botId !== (liveWh.botId ?? "")) {
      diffs.push({
        field: "botId",
        desired: spec.botId,
        actual: liveWh.botId ?? null,
      });
    }
    if (spec.botName !== undefined) {
      const actualBot = normalizeCompareString(liveWh.botName);
      if (
        normalizeCompareString(spec.botName).toLowerCase() !==
        actualBot.toLowerCase()
      ) {
        diffs.push({
          field: "botName",
          desired: spec.botName,
          actual: actualBot || null,
        });
      }
    }
    if (
      spec.automationId !== undefined &&
      spec.automationId !== (liveWh.automationId ?? "")
    ) {
      diffs.push({
        field: "automationId",
        desired: spec.automationId,
        actual: liveWh.automationId ?? null,
      });
    }
    if (spec.callbackBaseUrl !== undefined) {
      const actualCb = liveWh.callbackBaseUrl
        ? sanitizeUrlForFleet(liveWh.callbackBaseUrl)
        : null;
      const desiredCb = sanitizeUrlForFleet(spec.callbackBaseUrl);
      if (desiredCb !== actualCb) {
        diffs.push({
          field: "callbackBaseUrl",
          desired: desiredCb,
          actual: actualCb,
        });
      }
    }
    if (
      spec.attachDropbox !== undefined &&
      spec.attachDropbox !== Boolean(liveWh.attachDropbox)
    ) {
      diffs.push({
        field: "attachDropbox",
        desired: spec.attachDropbox,
        actual: Boolean(liveWh.attachDropbox),
      });
    }
    if (spec.description !== undefined) {
      const actualDesc = normalizeCompareString(liveWh.description);
      if (normalizeCompareString(spec.description) !== actualDesc) {
        diffs.push({
          field: "description",
          desired: spec.description,
          actual: actualDesc || null,
        });
      }
    }

    if (diffs.length > 0) {
      changes.push({
        action: "change",
        symbol: "~",
        resourceType: "webhook",
        key: `webhook.${liveWh.alias}`,
        name: liveWh.alias,
        summary: `differs on ${diffs.map((d) => d.field).join(", ")}`,
        diffs,
        meta: { hasTokenConfigured: liveWh.token.length > 0 },
      });
    } else {
      counters.unchanged += 1;
    }
  }

  for (const liveWh of liveWebhookList) {
    if (matchedWebhookAliases.has(liveWh.alias)) continue;
    changes.push({
      action: "drift",
      symbol: "-",
      resourceType: "webhook",
      key: `webhook.${liveWh.alias}`,
      name: liveWh.alias,
      summary: "exists in webhooks.json, not declared in fleet file",
      diffs: [],
      meta: {
        authMode: liveWh.authMode,
        hasTokenConfigured: liveWh.token.length > 0,
      },
    });
  }

  // 5. Routines diff (desired routines vs live L0 automations.last-listed)
  const matchedRoutineIndices = new Set<number>();
  const webhookByAutomationId = new Map<string, WebhookAliasConfig>();
  for (const wh of liveWebhookList) {
    if (wh.automationId) webhookByAutomationId.set(wh.automationId, wh);
  }

  const matchesRoutineBot = (spec: FleetRoutineSpec, r: RoutineRecord): boolean => {
    const liveBotName = (botNameById.get(r.botId) ?? r.botName ?? r.botId).toLowerCase();
    const specBotLower = spec.bot.toLowerCase();
    if (spec.botId && spec.botId === r.botId) return true;
    if (spec.bot === r.botId) return true;
    return specBotLower === liveBotName;
  };

  const findLiveRoutineIndex = (spec: FleetRoutineSpec): number => {
    // 1. Match by explicit automationId or id
    if (spec.automationId || spec.id) {
      const targetId = spec.automationId ?? spec.id;
      const idx = live.routines.findIndex(
        (r, i) =>
          !matchedRoutineIndices.has(i) &&
          (r.automationId === targetId || r.id === targetId),
      );
      if (idx !== -1) return idx;
    }
    // 2. Exact (bot, name) match
    const exactIdx = live.routines.findIndex(
      (r, i) =>
        !matchedRoutineIndices.has(i) &&
        matchesRoutineBot(spec, r) &&
        r.name === spec.name,
    );
    if (exactIdx !== -1) return exactIdx;

    // 3. Case-insensitive (bot, name) match
    const lowerName = spec.name.toLowerCase();
    const ciIdx = live.routines.findIndex(
      (r, i) =>
        !matchedRoutineIndices.has(i) &&
        matchesRoutineBot(spec, r) &&
        r.name.toLowerCase() === lowerName,
    );
    return ciIdx;
  };

  for (const spec of effectiveDesired.routines) {
    const liveIdx = findLiveRoutineIndex(spec);
    if (liveIdx === -1) {
      const diffs: FleetFieldDiff[] = [
        { field: "name", desired: spec.name, actual: null },
        { field: "bot", desired: spec.bot, actual: null },
      ];
      if (spec.triggerType) {
        diffs.push({ field: "triggerType", desired: spec.triggerType, actual: null });
      }
      if (spec.schedule !== undefined && spec.schedule !== null) {
        diffs.push({ field: "schedule", desired: spec.schedule, actual: null });
      }
      if (spec.enabled !== undefined) {
        diffs.push({ field: "enabled", desired: spec.enabled, actual: null });
      }
      if (spec.webhookAlias) {
        diffs.push({ field: "webhookAlias", desired: spec.webhookAlias, actual: null });
      }
      changes.push({
        action: "add",
        symbol: "+",
        resourceType: "routine",
        key: `routine.${spec.bot}.${spec.name}`,
        name: spec.name,
        bot: spec.bot,
        summary: "declared in fleet file, missing from live L0 automations",
        diffs,
      });
      continue;
    }

    matchedRoutineIndices.add(liveIdx);
    const liveR = live.routines[liveIdx]!;
    const resolvedBotName = botNameById.get(liveR.botId) ?? liveR.botName ?? liveR.botId;
    const diffs: FleetFieldDiff[] = [];

    if (!matchesRoutineBot(spec, liveR)) {
      diffs.push({ field: "bot", desired: spec.bot, actual: resolvedBotName });
    }
    if (
      spec.triggerType !== undefined &&
      spec.triggerType.toLowerCase() !== liveR.triggerType.toLowerCase()
    ) {
      diffs.push({
        field: "triggerType",
        desired: spec.triggerType,
        actual: liveR.triggerType,
      });
    }
    if (spec.schedule !== undefined) {
      const actualSchedule = (liveR.schedule ?? "").trim() || null;
      const desiredSchedule = (spec.schedule ?? "").trim() || null;
      if (desiredSchedule !== actualSchedule) {
        diffs.push({
          field: "schedule",
          desired: desiredSchedule,
          actual: actualSchedule,
        });
      }
    }
    if (spec.enabled !== undefined && spec.enabled !== Boolean(liveR.isEnabled)) {
      diffs.push({
        field: "enabled",
        desired: spec.enabled,
        actual: Boolean(liveR.isEnabled),
      });
    }
    if (spec.webhookAlias !== undefined) {
      const linkedWh =
        (liveR.automationId ? webhookByAutomationId.get(liveR.automationId) : undefined) ??
        findWebhookForTarget(live.webhooks, {
          alias: spec.webhookAlias,
          botId: liveR.botId,
          botName: resolvedBotName,
        });
      const actualAlias = linkedWh?.alias ?? null;
      if (spec.webhookAlias !== actualAlias) {
        diffs.push({
          field: "webhookAlias",
          desired: spec.webhookAlias,
          actual: actualAlias,
        });
      }
    }
    if (spec.description !== undefined) {
      const actualDesc = normalizeCompareString(liveR.triggerDescription);
      if (normalizeCompareString(spec.description) !== actualDesc) {
        diffs.push({
          field: "description",
          desired: spec.description,
          actual: actualDesc || null,
        });
      }
    }

    if (diffs.length > 0) {
      changes.push({
        action: "change",
        symbol: "~",
        resourceType: "routine",
        key: `routine.${resolvedBotName}.${liveR.name}`,
        name: liveR.name,
        bot: resolvedBotName,
        summary: `differs on ${diffs.map((d) => d.field).join(", ")}`,
        diffs,
        meta: { automationId: liveR.automationId, botId: liveR.botId },
      });
    } else {
      counters.unchanged += 1;
    }
  }

  live.routines.forEach((liveR, idx) => {
    if (matchedRoutineIndices.has(idx)) return;
    const resolvedBotName = botNameById.get(liveR.botId) ?? liveR.botName ?? liveR.botId;
    changes.push({
      action: "drift",
      symbol: "-",
      resourceType: "routine",
      key: `routine.${resolvedBotName}.${liveR.name}`,
      name: liveR.name,
      bot: resolvedBotName,
      summary: "exists in live L0 automations, not declared in fleet file",
      diffs: [],
      meta: {
        automationId: liveR.automationId,
        botId: liveR.botId,
        triggerType: liveR.triggerType,
        enabled: liveR.isEnabled,
      },
    });
  });

  const addCount = changes.filter((c) => c.action === "add").length;
  const changeCount = changes.filter((c) => c.action === "change").length;
  const driftCount = changes.filter((c) => c.action === "drift").length;

  const summary: FleetPlanSummary = {
    add: addCount,
    change: changeCount,
    drift: driftCount,
    unchanged: counters.unchanged,
    totalChanges: addCount + changeCount + driftCount,
  };

  const initialized = desired !== null;
  const hint = !initialized
    ? 'No grokbot.yaml found. Run "grokbot-link fleet export --out grokbot.yaml" to capture your live fleet cleanly without secrets, or pass a file path (e.g., "grokbot-link fleet plan examples/grokbot.example.yaml").'
    : undefined;

  return {
    ok: true,
    generatedAt: new Date().toISOString(),
    desiredFile: meta?.desiredFile ?? null,
    detectedFormat: meta?.detectedFormat ?? (desired ? "yaml" : "none"),
    initialized,
    hasChanges: summary.totalChanges > 0,
    summary,
    live: {
      bots: live.bots.length,
      groups: live.groups.length,
      webhooks: Object.keys(live.webhooks).length,
      routines: live.routines.length,
      usage: {
        source: live.usage.source,
        percentUsed: live.usage.percentUsed,
        remainingPercent: live.usage.remainingPercent,
        budgetStatus: live.usage.budgetStatus,
        wouldRefuseSend: live.usage.wouldRefuseSend,
      },
    },
    desired: {
      bots: effectiveDesired.bots.length,
      groups: (effectiveDesired.groups ?? []).length,
      webhooks: effectiveDesired.webhooks.length,
      routines: effectiveDesired.routines.length,
      hasQuotaBudget: Boolean(desired?.quota),
    },
    warnings,
    ...(hint ? { hint } : {}),
    changes,
  };
}

// ---------------------------------------------------------------------------
// Terraform-Style Human Output Formatter
// ---------------------------------------------------------------------------

function shouldUseColor(noColorFlag?: boolean): boolean {
  if (noColorFlag) return false;
  if (process.env.NO_COLOR !== undefined) return false;
  if (process.env.FORCE_COLOR === "0") return false;
  return Boolean(process.stdout.isTTY);
}

function ansi(code: string, text: string, enabled: boolean): string {
  return enabled ? `\u001b[${code}m${text}\u001b[0m` : text;
}

function formatPlanValue(val: unknown): string {
  if (val === null || val === undefined) return "(none)";
  if (typeof val === "string") return JSON.stringify(val);
  if (Array.isArray(val)) return JSON.stringify(val);
  return String(val);
}

export function formatFleetPlan(
  plan: FleetPlanResult,
  options?: { color?: boolean },
): string {
  const color = options?.color ?? shouldUseColor();
  const lines: string[] = [];

  lines.push(ansi("1", "grokbot-link fleet plan", color));
  lines.push(
    `Source:  ${plan.desiredFile ?? "(no grokbot.yaml found — live L0 inventory)"}`,
  );

  const usageLabel =
    plan.live.usage.percentUsed !== null
      ? `${plan.live.usage.percentUsed.toFixed(1)}% used [${plan.live.usage.budgetStatus}]`
      : `unavailable [${plan.live.usage.budgetStatus}]`;
  lines.push(
    `Live L0: ${plan.live.bots} bots, ${plan.live.groups} groups, ${plan.live.routines} routines, ${plan.live.webhooks} webhooks (weekly quota: ${usageLabel})`,
  );

  if (plan.warnings.length > 0) {
    lines.push("");
    for (const w of plan.warnings) {
      lines.push(ansi("33", `Warning: ${w}`, color));
    }
  }

  if (plan.hint) {
    lines.push("");
    lines.push(ansi("36", `Hint: ${plan.hint}`, color));
  }

  if (!plan.hasChanges) {
    lines.push("");
    lines.push(
      ansi(
        "32",
        `No changes. Live fleet matches ${plan.desiredFile ?? "desired state"} (${plan.summary.unchanged} resource${plan.summary.unchanged === 1 ? "" : "s"} unchanged).`,
        color,
      ),
    );
    return `${lines.join("\n")}\n`;
  }

  lines.push("");
  for (const ch of plan.changes) {
    const colorCode =
      ch.action === "add" ? "32" : ch.action === "change" ? "33" : "31";
    const botCtx = ch.bot ? ` (bot: ${ch.bot})` : "";
    const tag =
      ch.action === "drift"
        ? ` — drift (${ch.summary})`
        : ch.action === "add"
          ? ` — add`
          : ` — change`;
    const header = `${ch.symbol} ${ch.resourceType} "${ch.name}"${botCtx}${tag}`;
    lines.push(ansi(colorCode, header, color));

    for (const d of ch.diffs) {
      if (ch.action === "add") {
        lines.push(`    + ${d.field}: ${formatPlanValue(d.desired)}`);
      } else {
        lines.push(
          `    ~ ${d.field}: ${formatPlanValue(d.actual)} -> ${formatPlanValue(d.desired)}`,
        );
      }
    }
  }

  lines.push("");
  const summaryLine = `Plan: ${ansi("32", `${plan.summary.add} to add`, color)}, ${ansi("33", `${plan.summary.change} to change`, color)}, ${ansi("31", `${plan.summary.drift} drift`, color)} (${plan.summary.unchanged} unchanged).`;
  lines.push(summaryLine);

  return `${lines.join("\n")}\n`;
}

// ---------------------------------------------------------------------------
// Default File Discovery & CLI Entry Point (`runFleetCli`)
// ---------------------------------------------------------------------------

export function discoverDefaultFleetFile(
  options: { cwd?: string; pathOptions?: PathResolveOptions } = {},
): string | null {
  const cwd = options.cwd ?? process.cwd();
  const paths = resolveAllPaths(options.pathOptions);
  const candidates = [
    path.join(cwd, "grokbot.yaml"),
    path.join(cwd, "grokbot.yml"),
    path.join(cwd, "grokbot.json"),
    path.join(paths.linkHome, "grokbot.yaml"),
    path.join(paths.linkHome, "grokbot.yml"),
    path.join(paths.linkHome, "grokbot.json"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

function fleetUsageText(): string {
  return [
    "Usage: grokbot-link fleet <subcommand> [options]",
    "",
    "Declarative Fleet-as-Code for Grok Bot (zero focus stealing, zero secrets exported).",
    "",
    "Subcommands:",
    "  plan [file] [options]    Diff desired grokbot.yaml (or JSON) against live L0",
    "                           roster, automations, webhooks.json, and quota budgets",
    "  export [options]         Export live fleet to clean YAML or JSON without secrets",
    "  help                     Show this help text",
    "",
    "Plan options:",
    "  [file], --file <path>    Fleet YAML/JSON path (default: ./grokbot.yaml)",
    "  --json                   Print structured JSON plan",
    "  --include-hidden         Include sidebar-hidden bots in live L0 snapshot",
    "  --detailed-exitcode      Exit 2 when changes or drift are detected (Terraform style)",
    "  --no-color               Disable ANSI colors",
    "",
    "Export options:",
    "  --out <file>, -o <file>  Write sanitized fleet manifest to file (default: stdout)",
    "  --format <yaml|json>     Output format (default: yaml, or json for *.json / --json)",
    "  --json                   Output JSON (or JSON receipt when combined with --out)",
    "  --include-hidden         Include sidebar-hidden bots in export",
    "",
    "Plan symbols:",
    "  + add     Declared in grokbot.yaml, missing locally",
    "  ~ change  Field drift between grokbot.yaml and live L0/config state",
    "  - drift   Live local resource not declared in grokbot.yaml",
    "",
    "Examples:",
    "  grokbot-link fleet export --out grokbot.yaml",
    "  grokbot-link fleet plan grokbot.yaml",
    "  grokbot-link fleet plan examples/grokbot.example.yaml --json",
  ].join("\n");
}

interface ParsedCliArgs {
  flags: Record<string, string | boolean>;
  positional: string[];
}

function parseFleetArgv(argv: string[]): ParsedCliArgs {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  const VALUE_FLAGS = new Set(["file", "out", "o", "format", "cwd"]);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg === "-h") {
      flags.help = true;
      continue;
    }
    if (arg === "-o") {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("-")) {
        flags.out = next;
        i += 1;
      } else {
        flags.out = true;
      }
      continue;
    }
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 2) {
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      continue;
    }
    const name = arg.slice(2);
    const next = argv[i + 1];
    if (VALUE_FLAGS.has(name) && next !== undefined && !next.startsWith("--")) {
      flags[name] = next;
      i += 1;
    } else {
      flags[name] = true;
    }
  }

  return { flags, positional };
}

function writePublicFileAtomic(filePath: string, content: string): void {
  assertNotForbiddenSecretPath(filePath);
  const abs = path.resolve(filePath);
  const dir = path.dirname(abs);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(
    dir,
    `.${path.basename(abs)}.${process.pid}.${Date.now()}.tmp`,
  );
  try {
    fs.writeFileSync(tmp, content, { encoding: "utf8", mode: 0o644 });
    fs.renameSync(tmp, abs);
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // Ignore temp cleanup failure
    }
    throw err;
  }
}

export async function runFleetCli(
  argv: string[],
  runtimeOptions: FleetRuntimeOptions = {},
): Promise<number> {
  const [sub, ...rest] = argv;
  if (!sub || sub === "help" || sub === "--help" || sub === "-h") {
    process.stdout.write(`${fleetUsageText()}\n`);
    return 0;
  }

  const { flags, positional } = parseFleetArgv(rest);
  if (flags.help === true) {
    process.stdout.write(`${fleetUsageText()}\n`);
    return 0;
  }

  const asJson = flags.json === true;
  const includeHidden = flags["include-hidden"] === true;
  const cwd =
    typeof flags.cwd === "string"
      ? path.resolve(flags.cwd)
      : runtimeOptions.cwd ?? process.cwd();

  const effectiveRuntime: FleetRuntimeOptions = {
    ...runtimeOptions,
    cwd,
    includeHidden: includeHidden || runtimeOptions.includeHidden,
  };

  try {
    if (sub === "plan") {
      const explicitFile =
        typeof flags.file === "string"
          ? flags.file
          : positional[0];

      let targetFile: string | null = null;
      if (explicitFile) {
        const resolved = path.resolve(cwd, explicitFile);
        assertNotForbiddenSecretPath(resolved);
        if (!fs.existsSync(resolved)) {
          throw new AppError(
            404,
            "not_found",
            `Fleet file not found: ${explicitFile}`,
          );
        }
        targetFile = resolved;
      } else {
        targetFile = discoverDefaultFleetFile({
          cwd,
          pathOptions: effectiveRuntime.pathOptions,
        });
        if (targetFile) {
          assertNotForbiddenSecretPath(targetFile);
        }
      }

      const live = loadLiveFleetSnapshot(effectiveRuntime);

      let desiredDoc: FleetDocument | null = null;
      let detectedFormat: "json" | "yaml" | "none" = "none";
      let parseWarnings: string[] = [];

      if (targetFile) {
        const rawText = fs.readFileSync(targetFile, "utf8");
        const parsed = parseFleetDocument(rawText, path.basename(targetFile));
        desiredDoc = parsed.document;
        detectedFormat = parsed.detectedFormat;
        parseWarnings = parsed.warnings;
      }

      const displayPath = targetFile
        ? path.relative(cwd, targetFile) || path.basename(targetFile)
        : null;

      const plan = computeFleetPlan(desiredDoc, live, {
        desiredFile: displayPath,
        detectedFormat,
        parseWarnings,
        homeDir: effectiveRuntime.pathOptions?.homeDir,
      });

      if (asJson) {
        process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
      } else {
        const useColor = shouldUseColor(flags["no-color"] === true);
        process.stdout.write(formatFleetPlan(plan, { color: useColor }));
      }

      if (flags["detailed-exitcode"] === true && plan.hasChanges) {
        return 2;
      }
      return 0;
    }

    if (sub === "export") {
      if (flags.out === true) {
        throw new AppError(
          400,
          "api/bad-request",
          'Flag "--out" requires a target file path (e.g., --out grokbot.yaml).',
        );
      }
      const outPath =
        typeof flags.out === "string"
          ? path.resolve(cwd, flags.out)
          : undefined;
      if (outPath) {
        assertNotForbiddenSecretPath(outPath);
      }

      const formatFlag =
        typeof flags.format === "string"
          ? flags.format.trim().toLowerCase()
          : undefined;
      if (formatFlag && formatFlag !== "yaml" && formatFlag !== "json") {
        throw new AppError(
          400,
          "api/bad-request",
          `Invalid --format "${formatFlag}". Supported formats: yaml, json.`,
        );
      }

      let format: "yaml" | "json";
      if (formatFlag === "yaml" || formatFlag === "json") {
        format = formatFlag;
      } else if (outPath) {
        format = outPath.toLowerCase().endsWith(".json") ? "json" : "yaml";
      } else {
        format = asJson ? "json" : "yaml";
      }

      const live = loadLiveFleetSnapshot(effectiveRuntime);
      const doc = exportFleetDocument(live, {
        homeDir: effectiveRuntime.pathOptions?.homeDir,
      });

      const serialized =
        format === "json"
          ? `${JSON.stringify(doc, null, 2)}\n`
          : formatFleetYaml(doc);

      if (outPath) {
        writePublicFileAtomic(outPath, serialized);
        const relOut = path.relative(cwd, outPath) || path.basename(outPath);
        if (asJson) {
          process.stdout.write(
            `${JSON.stringify(
              {
                ok: true,
                outFile: relOut,
                format,
                secretsExcluded: true,
                counts: {
                  bots: doc.bots.length,
                  groups: (doc.groups ?? []).length,
                  webhooks: doc.webhooks.length,
                  routines: doc.routines.length,
                },
              },
              null,
              2,
            )}\n`,
          );
        } else {
          process.stdout.write(
            `Exported fleet (${doc.bots.length} bots, ${(doc.groups ?? []).length} groups, ${doc.routines.length} routines, ${doc.webhooks.length} webhooks; 0 secrets) to ${relOut} [${format}].\n`,
          );
        }
        return 0;
      }

      process.stdout.write(serialized);
      return 0;
    }

    const msg =
      sub === "apply"
        ? 'Subcommand "fleet apply" is intentionally not auto-executed in zero-focus-steal mode. Use "fleet plan" to inspect drift and configure webhooks via "grokbot-link webhook add".'
        : `Unknown fleet subcommand "${sub}". Use "plan", "export", or "help".`;
    throw new AppError(400, "api/bad-request", msg);
  } catch (err) {
    const safeMsg = sanitizeErrorMessage(err);
    const code = err instanceof AppError ? err.code : "fleet/error";
    if (asJson) {
      process.stdout.write(
        `${JSON.stringify({ ok: false, error: { code, message: safeMsg } }, null, 2)}\n`,
      );
    } else {
      process.stderr.write(`[grokbot-link fleet] Error (${code}): ${safeMsg}\n`);
    }
    return 1;
  }
}

export { DEFAULT_CONFIG };
