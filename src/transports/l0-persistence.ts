/*
 * Copyright 2026 euanformoney
 * Licensed under the Apache License, Version 2.0
 */

import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  watch,
  type FSWatcher,
} from "node:fs";
import { basename, join, normalize, resolve, sep } from "node:path";
import {
  assertNotForbiddenSecretPath,
  isForbiddenSecretPath as coreIsForbiddenSecretPath,
  resolveGrokBotAppSupportDir,
  resolveGrokBotPersistenceDir,
  resolveGrokBotUserDir,
} from "../core/config.js";
import type {
  Bot2BotEdge,
  Bot2BotHandoff,
  Bot2BotTraceResult,
  BotLastEntryPreview,
  BotRecord,
  BotVoiceConfig,
  BudgetStatus,
  DaemonStatus,
  DesktopStatus,
  GroupMemberRef,
  GroupRecord,
  LibraryPinRef,
  PermissionInboxItem,
  RoutineRecord,
  RoutineRunSummary,
  RoutineViewerCapabilities,
  RuntimeTelemetry,
  SendJournalRecord,
  TranscriptAttachment,
  TranscriptEntry,
  TranscriptPermissionCard,
  TranscriptReadOptions,
  TranscriptReadResult,
  TranscriptToolCall,
  TranscriptWidgetCard,
  TransportAdapter,
  TransportCapabilityEntry,
  UpdateMarker,
  UsageSnapshot,
} from "./types.js";

/**
 * Exact non-secret path resolution options for L0 zero-touch persistence.
 */
export interface L0PersistenceOptions {
  appSupportDir?: string;
  persistenceDir?: string;
  dotDir?: string;
  platform?: NodeJS.Platform;
  warnAtPercent?: number;
  blockAtPercent?: number;
}

export interface ParsedBlob {
  key: string;
  data: unknown;
  filePath: string;
  mtimeMs: number;
  format: "kblob" | "blob";
}

export interface ReadRosterOptions {
  filter?: string;
  unreadOnly?: boolean;
  awaitingOnly?: boolean;
  includeHidden?: boolean;
  includeArchived?: boolean;
  groupsOnly?: boolean;
  limit?: number;
}

export interface ReadRosterResult {
  bots: BotRecord[];
  matched: number;
  total: number;
  selectedBotId: string | null;
  activeAccountSlot: string | null;
  sourceFile: string | null;
  persistedAt: string | null;
}

export interface ReadRoutinesOptions {
  botRef?: string;
  enabledOnly?: boolean;
  triggerType?: string;
  includeRuns?: boolean;
}

export interface ReadRoutinesResult {
  total: number;
  matched: number;
  writerVersion: string | null;
  persistedAt: string | null;
  routines: RoutineRecord[];
  source: "local_cache";
}

export interface ReadPermissionInboxOptions {
  botRef?: string;
  includeResolved?: boolean;
}

export interface ReadPermissionInboxResult {
  pendingCount: number;
  totalCount: number;
  items: PermissionInboxItem[];
}

export interface ReadBot2BotTraceOptions {
  botRef?: string;
  sinceIso?: string;
  limit?: number;
}

export interface ReadSendJournalOptions {
  stuckThresholdMs?: number;
}

export interface ReadSendJournalResult {
  records: SendJournalRecord[];
  activeCount: number;
  stuckCount: number;
}

export interface PersistenceWatchEvent {
  eventType: string;
  filename: string | null;
  timestampMs: number;
  reason: "fs_watch" | "safety_check";
}

export interface WatchTranscriptOptions {
  afterSeq?: number;
  afterTimestampMs?: number;
  timeoutSeconds?: number;
  settleMs?: number;
  earlyAckGraceMs?: number;
  safetyIntervalMs?: number;
  signal?: AbortSignal;
  onUpdate?: (entries: TranscriptEntry[]) => void;
}

export interface WatchTranscriptResult {
  status: "replied" | "waiting_human" | "timed_out" | "aborted";
  botId: string;
  botName?: string;
  latestSeq: number;
  replies: TranscriptEntry[];
  pendingCard?: PermissionInboxItem | null;
  note?: string;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const EXTRA_FORBIDDEN_BASENAMES = new Set([
  "secrets.json",
  "cloud-auth.json",
]);

const EARLY_ACK_PATTERNS: RegExp[] = [
  /^(?:sure|ok(?:ay)?|got it|on it|copy that|understood|roger|checking|looking into|let me (?:check|look|search|run|investigate)|i(?:'ll| will) (?:check|look|search|run|investigate|get started)|working on it|one moment|just a (?:moment|sec|second))\b/i,
  /^(?:好的|收到|明白|了解|没问题|我(?:马上去|这就去|来|先去)(?:查|看|搜|处理|跑|确认)|正在(?:查|看|搜|处理|运行)|稍等|请稍等)/u,
];

const RESOLVED_PERMISSION_STATUSES = new Set([
  "approved",
  "allowed",
  "granted",
  "denied",
  "rejected",
  "resolved",
  "expired",
  "cancelled",
  "canceled",
  "completed",
]);

/**
 * Hard security gate: returns true if a path targets any forbidden credential,
 * cookie, web-storage, or token file that grokbot-link strictly refuses to read.
 */
export function isForbiddenSecretPath(filePath: string): boolean {
  if (coreIsForbiddenSecretPath(filePath)) return true;
  const normalized = normalize(String(filePath || ""));
  if (!normalized) return false;
  const base = basename(normalized).toLowerCase();
  if (EXTRA_FORBIDDEN_BASENAMES.has(base)) return true;
  return false;
}

/**
 * Throws a hard 403 AppError if a caller attempts to open a forbidden path.
 */
export function assertAllowedReadPath(filePath: string): void {
  assertNotForbiddenSecretPath(filePath);
  if (isForbiddenSecretPath(filePath)) {
    throw new Error(
      `Security boundary violation: refusing to read forbidden secret path "${basename(filePath)}"`,
    );
  }
}

/**
 * Resolve the platform-default Grok Bot Application Support directory.
 */
export function resolveDefaultAppSupportDir(
  platform: NodeJS.Platform = process.platform,
): string {
  return resolveGrokBotAppSupportDir({ platform });
}

/**
 * Resolve the Grok Bot persistence directory containing `.blob` / `.kblob` files.
 */
export function resolveDefaultPersistenceDir(
  appSupportDir?: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const envOverride = process.env.GROKBOT_PERSISTENCE_DIR?.trim();
  if (envOverride) return resolve(envOverride);
  if (appSupportDir) {
    return join(resolve(appSupportDir), "sand-client-persistence");
  }
  return resolveGrokBotPersistenceDir({ platform });
}

/**
 * Resolve `~/.grokbot` (supporting `GROKBOT_DOT_DIR` and `GROKBOT_USER_DIR` overrides)
 * for local-exec daemon telemetry.
 */
export function resolveDefaultDotDir(): string {
  const dotOverride = process.env.GROKBOT_DOT_DIR?.trim();
  if (dotOverride) return resolve(dotOverride);
  return resolveGrokBotUserDir();
}

/**
 * Decode an unpadded RFC 4648 base32 filename stem (`.blob` key encoding).
 */
export function decodeUnpaddedBase32(input: string): string | null {
  if (!input) return null;
  const clean = input.trim().toUpperCase().replace(/=+$/u, "");
  if (!clean) return null;

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < clean.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]!);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes).toString("utf8");
}

/**
 * Extract only the leading JSON-encoded key string from a `.kblob` payload
 * without parsing the (potentially large) JSON body.
 */
function extractKblobKeyAndBodyOffset(
  raw: string,
): { key: string; bodyStart: number } | null {
  if (!raw || raw[0] !== '"') return null;

  let escaped = false;
  let endQuote = -1;
  for (let i = 1; i < raw.length; i += 1) {
    const ch = raw[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      endQuote = i;
      break;
    }
  }
  if (endQuote === -1) return null;

  const key = JSON.parse(raw.slice(0, endQuote + 1));
  if (typeof key !== "string" || !key) return null;
  return { key, bodyStart: endQuote + 1 };
}

/**
 * Parse a `.kblob` file payload:
 *   Line 1: JSON-encoded key string (`"sand.client.slice...."`)
 *   Remaining bytes: JSON payload (`{"schemaVersion": ..., "value": ...}`)
 */
export function parseKblobContent(
  raw: string,
  filePath: string,
  mtimeMs = 0,
): ParsedBlob | null {
  const header = extractKblobKeyAndBodyOffset(raw);
  if (!header) return null;
  const rest = raw.slice(header.bodyStart).trim();
  const data = rest ? JSON.parse(rest) : null;
  return { key: header.key, data, filePath, mtimeMs, format: "kblob" };
}

/**
 * Safely parse a single `.blob` or `.kblob` file on disk after enforcing the secret blacklist
 * and rejecting symlinks.
 */
export function parseBlobFile(filePath: string): ParsedBlob | null {
  assertAllowedReadPath(filePath);
  const name = basename(filePath);
  let mtimeMs = 0;
  let realPath: string;
  try {
    const lst = lstatSync(filePath);
    if (lst.isSymbolicLink() || !lst.isFile()) return null;
    mtimeMs = lst.mtimeMs;
    realPath = realpathSync(filePath);
  } catch {
    return null;
  }
  assertAllowedReadPath(realPath);

  if (name.endsWith(".kblob")) {
    const raw = readFileSync(realPath, "utf8");
    return parseKblobContent(raw, realPath, mtimeMs);
  }
  if (name.endsWith(".blob")) {
    const stem = name.slice(0, -5);
    const key = decodeUnpaddedBase32(stem);
    if (!key) return null;
    const raw = readFileSync(realPath, "utf8").trim();
    const data = raw ? JSON.parse(raw) : null;
    return { key, data, filePath: realPath, mtimeMs, format: "blob" };
  }
  return null;
}

/**
 * Heuristic check detecting short transitional Early-ACK bubbles
 * (e.g. "On it, checking now...") that should not prematurely settle a watch.
 */
export function isLikelyEarlyAckText(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed || trimmed.length > 220) return false;
  if (trimmed.includes("\n\n") || trimmed.includes("```")) return false;
  return EARLY_ACK_PATTERNS.some((re) => re.test(trimmed));
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null;
}

function asString(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

function nonEmptyString(v: unknown): string | undefined {
  return typeof v === "string" && v.trim().length > 0 ? v : undefined;
}

function asNumber(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

function toIso(ts: unknown): string | null {
  if (typeof ts !== "number" || !Number.isFinite(ts) || ts <= 0) return null;
  try {
    return new Date(ts).toISOString();
  } catch {
    return null;
  }
}

function isPidAlive(pid: unknown): boolean {
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    // EPERM means process exists under another UID/privilege level.
    return code === "EPERM";
  }
}

function extractAgentIdAndName(
  val: unknown,
): { id: string | null; name: string | null } {
  if (typeof val === "string" && val.trim()) {
    return { id: val.trim(), name: null };
  }
  const obj = asRecord(val);
  if (obj) {
    const id = asString(obj.id) ?? asString(obj.agentId) ?? null;
    const name = asString(obj.name) ?? asString(obj.title) ?? null;
    return { id, name };
  }
  return { id: null, name: null };
}

function normalizeWidgetOptions(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item === "string") {
      out.push(item);
    } else {
      const rec = asRecord(item);
      if (rec) {
        const label =
          asString(rec.label) ??
          asString(rec.text) ??
          asString(rec.value) ??
          asString(rec.title);
        if (label) out.push(label);
      }
    }
  }
  return out;
}

function summarizeLastEntry(entry: unknown): BotLastEntryPreview | null {
  if (!entry) return null;
  if (typeof entry === "string") {
    return { text: entry.slice(0, 240) };
  }
  const rec = asRecord(entry);
  if (!rec) return null;
  const msg = asRecord(rec.message);
  const text =
    asString(rec.text) ??
    asString(rec.content) ??
    asString(rec.preview) ??
    asString(msg?.content) ??
    asString(msg?.text);
  const kind = asString(rec.kind) ?? asString(msg?.type);
  const sessionPreview = asString(rec.sessionPreview);
  if (!kind && !text && !sessionPreview) return null;
  return {
    ...(kind ? { kind } : {}),
    ...(text ? { text: text.slice(0, 240) } : {}),
    ...(sessionPreview ? { sessionPreview: sessionPreview.slice(0, 240) } : {}),
  };
}

function buildDeepLink(botId: string, requestId?: string): string {
  const base = `grokbot://bot/${encodeURIComponent(botId)}`;
  if (requestId) {
    return `${base}?requestId=${encodeURIComponent(requestId)}`;
  }
  return base;
}

export function normalizeTranscriptEntry(
  rawEntry: unknown,
  fallbackIndex: number,
): TranscriptEntry {
  const entry = asRecord(rawEntry) ?? {};
  const seq = asNumber(entry.seq);
  const id =
    asString(entry.id) ??
    (seq !== undefined ? `seq_${seq}` : `idx_${fallbackIndex}`);
  const kind = asString(entry.kind) ?? "unknown";
  const timestampMs = asNumber(entry.timestampMs) ?? null;
  const timestamp = toIso(timestampMs);
  const fromAgentInfo = extractAgentIdAndName(
    entry.fromAgent ?? asRecord(entry.message)?.fromAgent,
  );
  const toAgentInfo = extractAgentIdAndName(
    entry.toAgent ?? asRecord(entry.message)?.toAgent,
  );

  const meta: Record<string, unknown> = {};
  if (fromAgentInfo.name) meta.fromAgentName = fromAgentInfo.name;
  if (toAgentInfo.name) meta.toAgentName = toAgentInfo.name;

  const base: TranscriptEntry = {
    id,
    ...(seq !== undefined ? { seq } : {}),
    kind,
    text: "",
    timestamp,
    timestampMs,
    fromAgent: fromAgentInfo.id,
    toAgent: toAgentInfo.id,
    replyTo: asString(entry.replyTo) ?? null,
    batchId: asString(entry.batchId) ?? null,
    clientNonce: asString(entry.clientNonce) ?? null,
    ...(Object.keys(meta).length > 0 ? { metadata: meta } : {}),
  };

  if (kind === "send-message") {
    const msg = asRecord(entry.message) ?? {};
    const msgType = asString(msg.type) ?? "text";

    // Preserve additive group speaker metadata (`author`, `senderBotId`, `authorName`)
    // from either the outer entry or inner `entry.message`, and populate `author` if missing.
    const rawAuthorObj = asRecord(entry.author) ?? asRecord(msg.author);
    const authorField =
      nonEmptyString(entry.author) ?? nonEmptyString(msg.author);
    const senderBotId =
      nonEmptyString(entry.senderBotId) ??
      nonEmptyString(msg.senderBotId) ??
      nonEmptyString(rawAuthorObj?.id) ??
      nonEmptyString(rawAuthorObj?.agentId);
    const authorName =
      nonEmptyString(entry.authorName) ??
      nonEmptyString(msg.authorName) ??
      nonEmptyString(rawAuthorObj?.name) ??
      nonEmptyString(rawAuthorObj?.title);

    const resolvedAuthor =
      authorField ??
      authorName ??
      senderBotId ??
      fromAgentInfo.name ??
      fromAgentInfo.id ??
      undefined;

    const sendMeta: Record<string, unknown> = { ...(base.metadata ?? {}) };
    if (senderBotId) sendMeta.senderBotId = senderBotId;
    if (authorName) sendMeta.authorName = authorName;
    if (authorField) sendMeta.author = authorField;

    const sendBase: TranscriptEntry = {
      ...base,
      ...(resolvedAuthor ? { author: resolvedAuthor } : {}),
      ...(Object.keys(sendMeta).length > 0 ? { metadata: sendMeta } : {}),
    };

    if (msgType === "text") {
      const text = asString(msg.content) ?? asString(msg.text) ?? "";
      const attachments: TranscriptAttachment[] = [];
      if (Array.isArray(msg.images)) {
        for (const img of msg.images) {
          const imgRec = asRecord(img);
          if (imgRec) {
            attachments.push({
              fileName: asString(imgRec.file_name) ?? asString(imgRec.alt),
              filePath:
                asString(imgRec.file_path) ??
                asString(imgRec.source_path) ??
                asString(imgRec.url),
              mimeType: asString(imgRec.mime_type) ?? asString(imgRec.mimeType),
              byteSize: asNumber(imgRec.byteSize) ?? asNumber(imgRec.size),
              width: asNumber(imgRec.width),
              height: asNumber(imgRec.height),
            });
          } else if (typeof img === "string") {
            attachments.push({ filePath: img });
          }
        }
      }
      return {
        ...sendBase,
        role: "assistant",
        messageType: "text",
        text,
        ...(attachments.length > 0 ? { attachments } : {}),
      };
    }

    if (msgType === "widget") {
      const w = asRecord(msg.widget) ?? {};
      const question = asString(w.prompt) ?? asString(w.question) ?? "";
      const options = normalizeWidgetOptions(w.options);
      const widget: TranscriptWidgetCard = {
        requestId: asString(entry.requestId) ?? asString(msg.requestId) ?? id,
        question,
        ...(options ? { options } : {}),
        allowCustom: Boolean(w.allowCustom),
        ...(entry.respondedValue !== undefined
          ? { respondedValue: entry.respondedValue }
          : {}),
        widgetSkipped: Boolean(entry.widgetSkipped),
      };
      const optSuffix =
        options && options.length > 0 ? ` [${options.join(" | ")}]` : "";
      return {
        ...sendBase,
        role: "assistant",
        messageType: "widget",
        text: `[widget] ${question}${optSuffix}`.trim(),
        widget,
      };
    }

    if (
      msgType === "local-tool-permission" ||
      msgType === "mobile-tool-permission"
    ) {
      const ask = asRecord(msg.ask) ?? {};
      const action = asString(ask.action) ?? asString(msg.action) ?? "tool_permission";
      const recipientName = asString(ask.recipientName);
      const target = asString(ask.target) ?? asString(ask.machineLabel);
      const status = asString(ask.status);
      const requestId =
        asString(ask.requestId) ?? asString(entry.requestId) ?? id;
      const summary = [
        action,
        recipientName ? `(${recipientName})` : "",
        target ? `-> ${target}` : "",
      ]
        .filter(Boolean)
        .join(" ");
      const permission: TranscriptPermissionCard = {
        requestId,
        kind: msgType,
        action,
        ...(recipientName ? { recipientName } : {}),
        ...(target ? { target } : {}),
        ...(status ? { status } : {}),
        summary,
      };
      return {
        ...sendBase,
        role: "assistant",
        messageType: msgType,
        text: `[${msgType}] ${summary}`.trim(),
        permission,
        metadata: {
          ...(sendBase.metadata ?? {}),
          ...(asString(ask.machineLabel) ? { machineLabel: ask.machineLabel } : {}),
          ...(asString(ask.machineId) ? { machineId: ask.machineId } : {}),
        },
      };
    }

    if (msgType === "attachment") {
      const fileName =
        asString(msg.file_name) ??
        asString(msg.fileName) ??
        asString(msg.alt);
      const filePath =
        asString(msg.file_path) ??
        asString(msg.source_path) ??
        asString(msg.url);
      const att: TranscriptAttachment = {
        ...(fileName ? { fileName } : {}),
        ...(filePath ? { filePath } : {}),
        ...(asString(msg.mime_type) ?? asString(msg.mimeType)
          ? { mimeType: asString(msg.mime_type) ?? asString(msg.mimeType) }
          : {}),
        ...(asNumber(msg.byteSize) !== undefined
          ? { byteSize: asNumber(msg.byteSize) }
          : {}),
        ...(asNumber(msg.width) !== undefined ? { width: asNumber(msg.width) } : {}),
        ...(asNumber(msg.height) !== undefined ? { height: asNumber(msg.height) } : {}),
      };
      return {
        ...sendBase,
        role: "assistant",
        messageType: "attachment",
        text: `[attachment] ${fileName ?? filePath ?? ""}`.trim(),
        attachments: [att],
      };
    }

    if (msgType === "tool-call" || msgType === "tool-result") {
      const toolCall: TranscriptToolCall = {
        callId: asString(msg.callId) ?? asString(msg.id),
        name: asString(msg.name) ?? asString(msg.toolName) ?? "tool",
        input: msg.input ?? msg.args,
        output: msg.output ?? msg.result,
      };
      return {
        ...sendBase,
        role: "tool",
        messageType: msgType,
        text: `[${msgType}] ${toolCall.name}`,
        toolCall,
      };
    }

    return {
      ...sendBase,
      role: "assistant",
      messageType: msgType,
      text: asString(msg.content) ?? asString(msg.text) ?? JSON.stringify(msg),
    };
  }

  if (kind === "message") {
    const role = asString(entry.role) ?? (entry.author ? "user" : "assistant");
    const rawAuthorObj = asRecord(entry.author);
    const authorField = nonEmptyString(entry.author);
    const senderBotId =
      nonEmptyString(entry.senderBotId) ??
      nonEmptyString(rawAuthorObj?.id) ??
      nonEmptyString(rawAuthorObj?.agentId);
    const authorName =
      nonEmptyString(entry.authorName) ??
      nonEmptyString(rawAuthorObj?.name) ??
      nonEmptyString(rawAuthorObj?.title);
    const author = authorField ?? authorName ?? senderBotId;
    const msgMeta: Record<string, unknown> = { ...(base.metadata ?? {}) };
    if (senderBotId) msgMeta.senderBotId = senderBotId;
    if (authorName) msgMeta.authorName = authorName;
    const text = asString(entry.content) ?? asString(entry.text) ?? "";
    return {
      ...base,
      role,
      ...(author ? { author } : {}),
      ...(Object.keys(msgMeta).length > 0 ? { metadata: msgMeta } : {}),
      messageType: "text",
      text,
      isStreaming: Boolean(entry.isStreaming),
    };
  }

  if (kind === "tool-call" || kind === "tool_call" || kind === "tool-result") {
    const toolCall: TranscriptToolCall = {
      callId: asString(entry.callId) ?? asString(entry.id),
      name: asString(entry.name) ?? asString(entry.toolName) ?? "tool",
      input: entry.input ?? entry.args,
      output: entry.output ?? entry.result,
    };
    return {
      ...base,
      role: "tool",
      messageType: kind === "tool-result" ? "tool-result" : "tool-call",
      text: `[${kind}] ${toolCall.name}`,
      toolCall,
    };
  }

  if (kind === "user-attachment") {
    const fileName = asString(entry.file_name) ?? asString(entry.fileName);
    const filePath = asString(entry.file_path) ?? asString(entry.filePath);
    const att: TranscriptAttachment = {
      ...(fileName ? { fileName } : {}),
      ...(filePath ? { filePath } : {}),
      ...(asString(entry.mime_type) ?? asString(entry.mimeType)
        ? { mimeType: asString(entry.mime_type) ?? asString(entry.mimeType) }
        : {}),
      ...(asNumber(entry.byteSize) !== undefined
        ? { byteSize: asNumber(entry.byteSize) }
        : {}),
      ...(asNumber(entry.width) !== undefined ? { width: asNumber(entry.width) } : {}),
      ...(asNumber(entry.height) !== undefined ? { height: asNumber(entry.height) } : {}),
    };
    return {
      ...base,
      role: "user",
      author: asString(entry.author),
      messageType: "attachment",
      text: `[attachment] ${fileName ?? filePath ?? ""}`.trim(),
      attachments: [att],
    };
  }

  if (kind === "notice") {
    return {
      ...base,
      role: "system",
      text: asString(entry.text) ?? asString(entry.content) ?? "",
    };
  }

  if (kind === "event") {
    const ev = asRecord(entry.event);
    const rawEventType =
      asString(ev?.type) ?? asString(entry.eventType) ?? "event";
    return {
      ...base,
      role: "system",
      rawEventType,
      text: `[event] ${rawEventType}`,
      metadata: {
        ...(base.metadata ?? {}),
        ...(ev ? { event: ev } : {}),
      },
    };
  }

  return {
    ...base,
    text: asString(entry.content) ?? asString(entry.text) ?? "",
  };
}

/**
 * L0 Zero-Touch Local Persistence Engine.
 *
 * Reads Grok Bot's local `.blob` (unpadded base32 filename) and `.kblob`
 * (2-line JSON) slices plus non-secret runtime telemetry in <10ms with
 * zero focus stealing, zero app restarts, zero open debug ports, and
 * full availability during `SAND_AWAY_PARK` sleep.
 */
export class L0PersistenceTransport implements TransportAdapter {
  readonly kind = "l0-persistence" as const;
  readonly label = "L0 Local Persistence (Zero-Touch)";

  readonly appSupportDir: string;
  readonly persistenceDir: string;
  readonly dotDir: string;
  private readonly defaultWarnAtPercent: number;
  private readonly defaultBlockAtPercent: number;
  private readonly keyIndexCache = new Map<
    string,
    { mtimeMs: number; size: number; key: string; format: "kblob" | "blob" }
  >();
  private readonly parsedBlobCache = new Map<
    string,
    { mtimeMs: number; size: number; blob: ParsedBlob }
  >();

  constructor(options: L0PersistenceOptions = {}) {
    const platform = options.platform ?? process.platform;
    this.appSupportDir = options.appSupportDir
      ? resolve(options.appSupportDir)
      : resolveDefaultAppSupportDir(platform);
    this.persistenceDir = options.persistenceDir
      ? resolve(options.persistenceDir)
      : resolveDefaultPersistenceDir(this.appSupportDir, platform);
    this.dotDir = options.dotDir
      ? resolve(options.dotDir)
      : resolveDefaultDotDir();
    this.defaultWarnAtPercent = options.warnAtPercent ?? 75;
    this.defaultBlockAtPercent = options.blockAtPercent ?? 90;
  }

  /**
   * Read a JSON file only after verifying it is not on the secret blacklist and not a symlink.
   */
  private safeReadJson(filePath: string): unknown | null {
    assertAllowedReadPath(filePath);
    if (!existsSync(filePath)) return null;
    try {
      const lst = lstatSync(filePath);
      if (lst.isSymbolicLink() || !lst.isFile()) return null;
      const realPath = realpathSync(filePath);
      assertAllowedReadPath(realPath);
      const raw = readFileSync(realPath, "utf8").trim();
      if (!raw) return null;
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  /**
   * Scan `sand-client-persistence/` skipping any blacklisted files and symlinks,
   * decoding both `.kblob` and `.blob` formats. Uses a stat `(mtimeMs, size)` cache
   * and key-first parsing so non-matching blobs never pay JSON body parse cost.
   */
  scanPersistence(matchFn: (key: string) => boolean): ParsedBlob[] {
    if (!existsSync(this.persistenceDir)) return [];
    let names: string[];
    try {
      names = readdirSync(this.persistenceDir);
    } catch {
      return [];
    }

    const hits: ParsedBlob[] = [];
    for (const name of names) {
      const isKblob = name.endsWith(".kblob");
      const isBlob = !isKblob && name.endsWith(".blob");
      if (!isKblob && !isBlob) continue;
      const fullPath = join(this.persistenceDir, name);
      if (isForbiddenSecretPath(fullPath)) continue;

      try {
        assertAllowedReadPath(fullPath);
        const st = lstatSync(fullPath);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        const mtimeMs = st.mtimeMs;
        const size = st.size;

        // Check full parsed cache first
        const cachedFull = this.parsedBlobCache.get(fullPath);
        if (
          cachedFull &&
          cachedFull.mtimeMs === mtimeMs &&
          cachedFull.size === size
        ) {
          if (matchFn(cachedFull.blob.key)) {
            hits.push(cachedFull.blob);
          }
          continue;
        }

        // Check key-only cache to skip non-matching blobs without reading file
        const cachedKey = this.keyIndexCache.get(fullPath);
        if (
          cachedKey &&
          cachedKey.mtimeMs === mtimeMs &&
          cachedKey.size === size
        ) {
          if (!matchFn(cachedKey.key)) continue;
        }

        const realPath = realpathSync(fullPath);
        assertAllowedReadPath(realPath);

        if (isBlob) {
          const key = decodeUnpaddedBase32(name.slice(0, -5));
          if (!key) continue;
          this.keyIndexCache.set(fullPath, { mtimeMs, size, key, format: "blob" });
          if (!matchFn(key)) continue;
          const raw = readFileSync(realPath, "utf8").trim();
          const data = raw ? JSON.parse(raw) : null;
          const blob: ParsedBlob = {
            key,
            data,
            filePath: realPath,
            mtimeMs,
            format: "blob",
          };
          this.parsedBlobCache.set(fullPath, { mtimeMs, size, blob });
          hits.push(blob);
        } else {
          const raw = readFileSync(realPath, "utf8");
          const header = extractKblobKeyAndBodyOffset(raw);
          if (!header) continue;
          this.keyIndexCache.set(fullPath, {
            mtimeMs,
            size,
            key: header.key,
            format: "kblob",
          });
          if (!matchFn(header.key)) continue;
          const rest = raw.slice(header.bodyStart).trim();
          const data = rest ? JSON.parse(rest) : null;
          const blob: ParsedBlob = {
            key: header.key,
            data,
            filePath: realPath,
            mtimeMs,
            format: "kblob",
          };
          this.parsedBlobCache.set(fullPath, { mtimeMs, size, blob });
          hits.push(blob);
        }
      } catch {
        // Ignore transient mid-write or corrupted local cache blobs.
      }
    }
    return hits;
  }

  private pickBestBlob(hits: ParsedBlob[], activeSlot?: string | null): ParsedBlob | null {
    if (hits.length === 0) return null;
    const encodedSlot = activeSlot ? encodeURIComponent(activeSlot) : null;
    const sorted = [...hits].sort((a, b) => {
      if (activeSlot) {
        const aMatch =
          a.key.includes(activeSlot) ||
          (encodedSlot !== null && a.key.includes(encodedSlot));
        const bMatch =
          b.key.includes(activeSlot) ||
          (encodedSlot !== null && b.key.includes(encodedSlot));
        if (aMatch !== bMatch) return aMatch ? -1 : 1;
      }
      return b.mtimeMs - a.mtimeMs;
    });
    return sorted[0] ?? null;
  }

  readActiveAccountSlot(): string | null {
    const hits = this.scanPersistence((k) =>
      k.endsWith(".client-meta.account-slot"),
    );
    const best = this.pickBestBlob(hits);
    const val = asRecord(best?.data)?.value;
    return typeof val === "string" && val.trim() ? val.trim() : null;
  }

  readSelectedBotId(): string | null {
    const slot = this.readActiveAccountSlot();
    const hits = this.scanPersistence((k) =>
      k.endsWith(".selection.last-agent"),
    );
    const best = this.pickBestBlob(hits, slot);
    const val = asRecord(asRecord(best?.data)?.value);
    return asString(val?.agentId) ?? null;
  }

  private readMainBotId(): string | null {
    const mount = asRecord(
      this.safeReadJson(join(this.appSupportDir, "desktop-mount.json")),
    );
    if (!mount) return null;
    return asString(mount.agentId) ?? asString(mount.mainBotId) ?? null;
  }

  private readPinnedAgentIds(): Set<string> {
    const slot = this.readActiveAccountSlot();
    const hits = this.scanPersistence((k) => k.endsWith(".ui-agent-refs"));
    const best = this.pickBestBlob(hits, slot);
    const val = asRecord(asRecord(best?.data)?.value);
    const ids = val?.pinnedAgentIds;
    if (!Array.isArray(ids)) return new Set();
    return new Set(ids.filter((x): x is string => typeof x === "string"));
  }

  readRoster(options: ReadRosterOptions = {}): ReadRosterResult {
    const activeAccountSlot = this.readActiveAccountSlot();
    const hits = this.scanPersistence(
      (k) => k.endsWith(".roster.last-roster") || k.endsWith("last-roster"),
    );
    const best = this.pickBestBlob(hits, activeAccountSlot);
    const selectedBotId = this.readSelectedBotId();

    if (!best) {
      return {
        bots: [],
        matched: 0,
        total: 0,
        selectedBotId,
        activeAccountSlot,
        sourceFile: null,
        persistedAt: null,
      };
    }

    const mainBotId = this.readMainBotId();
    const pinnedIds = this.readPinnedAgentIds();
    const sendJournal = this.readSendJournal();
    const busyFromJournal = new Set(
      sendJournal.records
        .filter((r) => !r.failedAtMs && r.phase === "dispatching")
        .map((r) => r.agentId),
    );

    const payload = asRecord(asRecord(best.data)?.value) ?? {};
    const rawRows = Array.isArray(payload.rows) ? payload.rows : [];

    type SortableBot = { bot: BotRecord; sortTs: number };
    let mapped: SortableBot[] = rawRows
      .map((item): SortableBot | null => {
        const r = asRecord(item);
        if (!r) return null;
        const id = asString(r.id) ?? "";
        if (!id) return null;
        const name = asString(r.name) ?? asString(r.title) ?? id;
        const lastActivityMs =
          asNumber(r.lastActivityAt) ??
          asNumber(r.localActivityAt) ??
          asNumber(r.updatedAt) ??
          0;
        const visibility = asString(r.visibility);
        const voiceId = asString(r.voiceId);
        const voiceSpeed = asNumber(r.voiceSpeed);
        const voiceLanguage = asString(r.voiceLanguage);
        const voice: BotVoiceConfig | null =
          voiceId || voiceSpeed !== undefined || voiceLanguage
            ? {
                ...(voiceId ? { voiceId } : {}),
                ...(voiceSpeed !== undefined ? { voiceSpeed } : {}),
                ...(voiceLanguage ? { voiceLanguage } : {}),
              }
            : null;
        const memberIds = Array.isArray(r.memberIds)
          ? r.memberIds.filter((x): x is string => typeof x === "string")
          : undefined;

        const bot: BotRecord = {
          id,
          name,
          role: asString(r.role),
          description: asString(r.description) ?? "",
          title: asString(r.title),
          isMain: Boolean(r.isMainBot || (mainBotId && id === mainBotId)),
          isGroup: Boolean(r.isGroup),
          private: visibility === "private" || Boolean(r.isPrivate),
          visibility,
          botType: asString(r.botType),
          harness: asString(r.harness),
          origin: asString(r.origin),
          avatarShape: asString(r.avatarShape),
          avatarColor: asString(r.avatarColor),
          avatarPhoto: asString(r.avatarPhoto) ?? null,
          ...(memberIds ? { memberIds } : {}),
          busy: Boolean(r.isBusy || r.isRunning || busyFromJournal.has(id)),
          activeRunCount: 0,
          awaitingUserResponse: Boolean(r.awaitingUserResponse),
          hasUnread: Boolean(r.hasUnread),
          unreadCount: asNumber(r.unreadCount) ?? 0,
          unreadThreadCount: asNumber(r.unreadThreadCount),
          isSelected: Boolean(selectedBotId && id === selectedBotId),
          isPinned: pinnedIds.has(id),
          isHiddenFromSidebar: Boolean(
            r.isHiddenFromSidebar || r.isRemovedFromSidebar,
          ),
          isRemovedFromSidebar: Boolean(r.isRemovedFromSidebar),
          lastActivityAt: toIso(r.lastActivityAt ?? r.updatedAt),
          localActivityAt: toIso(r.localActivityAt),
          lastViewedAt: toIso(r.lastViewedAt),
          createdAt: toIso(r.createdAt),
          updatedAt: toIso(r.updatedAt),
          lastEntryPreview: summarizeLastEntry(r.lastEntry),
          lastMessageId: asString(r.lastMessageId) ?? null,
          newestEntryId: asString(r.newestEntryId) ?? null,
          voice,
          viewerIsOwner:
            typeof r.viewerIsOwner === "boolean" ? r.viewerIsOwner : undefined,
          capabilities: ["read_roster", "read_history", "watch_transcript"],
          transports: ["l0-persistence"],
          webhookAlias: null,
        };
        return { bot, sortTs: lastActivityMs };
      })
      .filter((x): x is SortableBot => x !== null);

    const total = mapped.length;
    if (!options.includeHidden && !options.includeArchived) {
      mapped = mapped.filter((x) => !x.bot.isHiddenFromSidebar);
    }
    if (options.groupsOnly) {
      mapped = mapped.filter((x) => x.bot.isGroup);
    }
    if (options.unreadOnly) {
      mapped = mapped.filter((x) => x.bot.hasUnread || x.bot.unreadCount > 0);
    }
    if (options.awaitingOnly) {
      mapped = mapped.filter((x) => x.bot.awaitingUserResponse);
    }
    const kw = options.filter?.trim().toLowerCase();
    if (kw) {
      mapped = mapped.filter(
        (x) =>
          x.bot.name.toLowerCase().includes(kw) ||
          x.bot.id.toLowerCase().includes(kw) ||
          (x.bot.description ?? "").toLowerCase().includes(kw),
      );
    }

    mapped.sort((a, b) => b.sortTs - a.sortTs);
    const matched = mapped.length;
    const cap = Math.max(1, Math.min(options.limit ?? 200, 500));
    return {
      bots: mapped.slice(0, cap).map((x) => x.bot),
      matched,
      total,
      selectedBotId,
      activeAccountSlot,
      sourceFile: best.filePath,
      persistedAt: toIso(payload.persistedAt) ?? toIso(best.mtimeMs),
    };
  }

  readNativeGroups(): GroupRecord[] {
    const { bots } = this.readRoster({ includeHidden: true, limit: 500 });
    const nameById = new Map(bots.map((b) => [b.id, b.name]));
    return bots
      .filter((b) => b.isGroup)
      .map((g): GroupRecord => {
        const members: GroupMemberRef[] = (g.memberIds ?? []).map((mid) => ({
          id: mid,
          name: nameById.get(mid) ?? mid,
        }));
        return {
          id: g.id,
          name: g.name,
          kind: "native",
          members,
          adminId: null,
          mode: "native",
          workDir: null,
          goal: null,
          description: g.description,
          busy: g.busy,
          createdAt: g.createdAt ?? undefined,
          updatedAt: g.updatedAt ?? undefined,
        };
      });
  }

  resolveBot(ref?: string): BotRecord | null {
    const { bots, selectedBotId } = this.readRoster({
      includeHidden: true,
      limit: 500,
    });
    const trimmed = (ref ?? "").trim();
    if (!trimmed) {
      if (!selectedBotId) return null;
      return bots.find((b) => b.id === selectedBotId) ?? null;
    }

    const exactId = bots.find((b) => b.id === trimmed);
    if (exactId) return exactId;

    const exactName = bots.find((b) => b.name === trimmed);
    if (exactName) return exactName;

    const lower = trimmed.toLowerCase();
    const ciName = bots.find((b) => b.name.toLowerCase() === lower);
    if (ciName) return ciName;

    const partial = bots.filter(
      (b) =>
        b.name.toLowerCase().includes(lower) ||
        b.id.toLowerCase().startsWith(lower),
    );
    if (partial.length === 1) return partial[0]!;
    if (partial.length > 1) {
      const sample = partial
        .slice(0, 6)
        .map((b) => `${b.name} (${b.id})`)
        .join(", ");
      throw new Error(`Ambiguous bot reference "${trimmed}". Matches: ${sample}`);
    }
    return null;
  }

  findTranscriptBlob(botId: string): ParsedBlob | null {
    const slot = this.readActiveAccountSlot();
    const suffix = `.transcript.replicas.${botId}`;
    const hits = this.scanPersistence((k) => k.endsWith(suffix));
    return this.pickBestBlob(hits, slot);
  }

  readTranscript(
    botRef: string,
    options: TranscriptReadOptions = {},
  ): TranscriptReadResult {
    const resolved = this.resolveBot(botRef);
    const botId = resolved?.id ?? botRef.trim();
    const botName = resolved?.name;

    const blob = this.findTranscriptBlob(botId);
    if (!blob) {
      if (!resolved) {
        throw new Error(
          `Bot "${botRef}" not found in local Grok Bot persistence roster.`,
        );
      }
      return {
        botId,
        botName,
        items: [],
        cursor: null,
        hasMore: false,
        running: Boolean(resolved.busy),
        persistedAt: null,
        epochHint: null,
        source: "local_cache",
      };
    }

    const val = asRecord(asRecord(blob.data)?.value) ?? {};
    const rawEntries = Array.isArray(val.entries) ? val.entries : [];
    const includeToolCalls = Boolean(options.includeToolCalls);
    const includeEvents = Boolean(options.includeEvents);

    let normalized = rawEntries.map((raw, idx) =>
      normalizeTranscriptEntry(raw, idx),
    );

    if (!includeEvents) {
      normalized = normalized.filter((e) => e.kind !== "event");
    }
    if (!includeToolCalls) {
      normalized = normalized.filter(
        (e) =>
          e.kind !== "tool-call" &&
          e.kind !== "tool_call" &&
          e.kind !== "tool-result" &&
          e.messageType !== "tool-call" &&
          e.messageType !== "tool-result",
      );
    }

    const limit = Math.max(1, Math.min(options.limit ?? 40, 200));

    let endExclusive = normalized.length;
    if (options.cursor) {
      const c = options.cursor.trim();
      if (c.startsWith("idx:")) {
        const parsedIdx = Number.parseInt(c.slice(4), 10);
        if (Number.isFinite(parsedIdx) && parsedIdx >= 0) {
          endExclusive = Math.min(parsedIdx, normalized.length);
        }
      } else if (c.startsWith("seq:")) {
        const parsedSeq = Number.parseInt(c.slice(4), 10);
        if (Number.isFinite(parsedSeq)) {
          const found = normalized.findIndex(
            (e) => e.seq !== undefined && e.seq >= parsedSeq,
          );
          if (found !== -1) endExclusive = found;
        }
      }
    }

    const startInclusive = Math.max(0, endExclusive - limit);
    let page = normalized.slice(startInclusive, endExclusive);
    const hasMore = startInclusive > 0;
    const nextCursor = hasMore ? `idx:${startInclusive}` : null;

    // Zero destructive truncation by default! Only truncate if caller explicitly sets maxChars.
    const maxChars =
      typeof options.maxChars === "number" &&
      Number.isFinite(options.maxChars) &&
      options.maxChars > 0
        ? Math.floor(options.maxChars)
        : null;

    if (maxChars !== null) {
      page = page.map((item) => {
        if (item.text.length > maxChars) {
          return {
            ...item,
            fullLength: item.text.length,
            truncated: true,
            text: item.text.slice(0, maxChars),
          };
        }
        return item;
      });
    }

    const sendJournal = this.readSendJournal();
    const hasActiveSend = sendJournal.records.some(
      (r) => r.agentId === botId && !r.failedAtMs && r.phase === "dispatching",
    );
    const hasStreaming = rawEntries.some(
      (e) => Boolean(asRecord(e)?.isStreaming),
    );

    return {
      botId,
      botName,
      items: page,
      cursor: nextCursor,
      hasMore,
      running: hasStreaming || hasActiveSend,
      persistedAt: toIso(val.persistedAt) ?? toIso(blob.mtimeMs),
      epochHint: asNumber(val.epochHint) ?? null,
      source: "local_cache",
    };
  }

  readRoutines(options: ReadRoutinesOptions = {}): ReadRoutinesResult {
    const slot = this.readActiveAccountSlot();
    const hits = this.scanPersistence((k) =>
      k.endsWith(".automations.last-listed"),
    );
    const best = this.pickBestBlob(hits, slot);
    if (!best) {
      return {
        total: 0,
        matched: 0,
        writerVersion: null,
        persistedAt: null,
        routines: [],
        source: "local_cache",
      };
    }

    const { bots } = this.readRoster({ includeHidden: true, limit: 500 });
    const botNameById = new Map(bots.map((b) => [b.id, b.name]));

    let filterBotId: string | null = null;
    if (options.botRef) {
      const resolved = this.resolveBot(options.botRef);
      filterBotId = resolved?.id ?? options.botRef.trim();
    }

    const val = asRecord(asRecord(best.data)?.value) ?? {};
    const writerVersion = asString(val.writerVersion) ?? null;
    const agents = Array.isArray(val.agents) ? val.agents : [];

    const all: RoutineRecord[] = [];
    for (const agentRaw of agents) {
      const agent = asRecord(agentRaw);
      if (!agent) continue;
      const botId = asString(agent.agentId) ?? "";
      if (!botId) continue;
      const automations = Array.isArray(agent.automations)
        ? agent.automations
        : [];
      for (const autoRaw of automations) {
        const auto = asRecord(autoRaw);
        if (!auto) continue;
        const trigger = asRecord(auto.trigger);
        const caps = asRecord(auto.viewerCapabilities);
        const viewerCapabilities: RoutineViewerCapabilities | undefined = caps
          ? {
              canOpen: typeof caps.canOpen === "boolean" ? caps.canOpen : undefined,
              canToggle:
                typeof caps.canToggle === "boolean" ? caps.canToggle : undefined,
              canEdit: typeof caps.canEdit === "boolean" ? caps.canEdit : undefined,
              canDelete:
                typeof caps.canDelete === "boolean" ? caps.canDelete : undefined,
            }
          : undefined;
        const prompt = asString(auto.prompt) ?? null;
        const recentRuns: RoutineRunSummary[] | undefined =
          options.includeRuns && Array.isArray(auto.runs)
            ? auto.runs
                .map((r): RoutineRunSummary | null => {
                  const rec = asRecord(r);
                  if (!rec) return null;
                  return {
                    id: asString(rec.id) ?? asString(rec.runId),
                    status: asString(rec.status),
                    startedAt: toIso(rec.startedAt ?? rec.startedAtMs),
                    finishedAt: toIso(rec.finishedAt ?? rec.finishedAtMs),
                  };
                })
                .filter((x): x is RoutineRunSummary => x !== null)
            : undefined;

        const id = asString(auto.id) ?? asString(auto.automationId) ?? "";
        const automationId = asString(auto.automationId) ?? id;

        all.push({
          id,
          automationId,
          botId,
          botName: botNameById.get(botId) ?? botId,
          name: asString(auto.name) ?? automationId,
          isEnabled: Boolean(auto.isEnabled),
          triggerType: asString(trigger?.type) ?? "unknown",
          schedule: asString(auto.schedule) ?? asString(trigger?.schedule) ?? null,
          triggerDescription: asString(auto.triggerDescription) ?? null,
          promptPreview: prompt ? prompt.slice(0, 240) : null,
          prompt,
          lastRunAt: toIso(auto.lastRunAt),
          nextRunAt: toIso(auto.nextRunAt),
          createdAt: toIso(auto.createdAt),
          expiresAt: toIso(auto.expiresAt),
          provenance: asString(auto.provenance) ?? null,
          ...(viewerCapabilities ? { viewerCapabilities } : {}),
          ...(recentRuns ? { recentRuns } : {}),
        });
      }
    }

    const total = all.length;
    let filtered = all;
    if (filterBotId) {
      filtered = filtered.filter((r) => r.botId === filterBotId);
    }
    if (options.enabledOnly) {
      filtered = filtered.filter((r) => r.isEnabled);
    }
    if (options.triggerType) {
      const targetType = options.triggerType.trim().toLowerCase();
      filtered = filtered.filter(
        (r) => r.triggerType.toLowerCase() === targetType,
      );
    }

    return {
      total,
      matched: filtered.length,
      writerVersion,
      persistedAt: toIso(best.mtimeMs),
      routines: filtered,
      source: "local_cache",
    };
  }

  readWeeklyUsage(options?: {
    warnAtPercent?: number;
    blockAtPercent?: number;
  }): UsageSnapshot {
    const slot = this.readActiveAccountSlot();
    const hits = this.scanPersistence((k) =>
      k.endsWith(".weekly-usage.cache"),
    );
    const best = this.pickBestBlob(hits, slot);
    if (!best) {
      return {
        source: "unavailable",
        planLabel: null,
        unifiedPlanName: null,
        percentUsed: null,
        remainingPercent: null,
        nextResetAt: null,
        nextResetMs: null,
        hoursUntilReset: null,
        wouldRefuseSend: false,
        additionalUsageLimitHasRoom: null,
        prepaidBalanceCents: null,
        onDemand: null,
        isSandTrial: null,
        isTeamSeat: null,
        readAt: null,
        readAtMs: null,
        expiresAt: null,
        expiresAtMs: null,
        stale: true,
        budgetStatus: "unknown",
      };
    }

    const val = asRecord(asRecord(best.data)?.value) ?? {};
    const reading = asRecord(val.reading);
    const usage = asRecord(reading?.usage) ?? asRecord(val.usage) ?? val;

    const percentUsed = asNumber(usage.percentUsed) ?? null;
    const remainingPercent =
      percentUsed !== null
        ? Math.max(0, Math.round((100 - percentUsed) * 100) / 100)
        : null;
    const nextResetMs = asNumber(usage.nextResetMs) ?? null;
    const nextResetAt = toIso(nextResetMs);
    const hoursUntilReset =
      nextResetMs !== null
        ? Math.max(
            0,
            Math.round(((nextResetMs - Date.now()) / 3_600_000) * 100) / 100,
          )
        : null;
    const wouldRefuseSend = Boolean(usage.wouldRefuseSend);
    const additionalUsageLimitHasRoom =
      typeof usage.additionalUsageLimitHasRoom === "boolean"
        ? usage.additionalUsageLimitHasRoom
        : null;
    const prepaidBalanceCents = asNumber(usage.prepaidBalanceCents) ?? null;
    const onDemand =
      typeof usage.onDemand === "boolean" ? usage.onDemand : null;
    const isSandTrial =
      typeof usage.isSandTrial === "boolean" ? usage.isSandTrial : null;
    const isTeamSeat =
      typeof usage.isTeamSeat === "boolean" ? usage.isTeamSeat : null;
    const planLabel =
      asString(usage.grokPlanLabel) ?? asString(usage.unifiedPlanName) ?? null;
    const unifiedPlanName = asString(usage.unifiedPlanName) ?? null;
    const readAtMs = asNumber(reading?.readAtMs) ?? asNumber(val.readAtMs) ?? best.mtimeMs;
    const expiresAtMs = asNumber(val.expiresAtMs) ?? null;
    const stale = expiresAtMs !== null ? Date.now() > expiresAtMs : false;

    const warnAt = options?.warnAtPercent ?? this.defaultWarnAtPercent;
    const blockAt = options?.blockAtPercent ?? this.defaultBlockAtPercent;

    let budgetStatus: BudgetStatus = "unknown";
    if (wouldRefuseSend || (percentUsed !== null && percentUsed >= blockAt)) {
      budgetStatus = "blocked";
    } else if (percentUsed !== null && percentUsed >= warnAt) {
      budgetStatus = "warn";
    } else if (percentUsed !== null) {
      budgetStatus = "ok";
    }

    return {
      source: "cache",
      planLabel,
      unifiedPlanName,
      percentUsed,
      remainingPercent,
      nextResetAt,
      nextResetMs,
      hoursUntilReset,
      wouldRefuseSend,
      additionalUsageLimitHasRoom,
      prepaidBalanceCents,
      onDemand,
      isSandTrial,
      isTeamSeat,
      readAt: toIso(readAtMs),
      readAtMs,
      expiresAt: toIso(expiresAtMs),
      expiresAtMs,
      stale,
      budgetStatus,
    };
  }

  readPermissionInbox(
    options: ReadPermissionInboxOptions = {},
  ): ReadPermissionInboxResult {
    const { bots } = this.readRoster({ includeHidden: true, limit: 500 });
    const botById = new Map(bots.map((b) => [b.id, b]));

    let targetBotId: string | null = null;
    if (options.botRef) {
      const resolved = this.resolveBot(options.botRef);
      targetBotId = resolved?.id ?? options.botRef.trim();
    }

    const items: PermissionInboxItem[] = [];
    const botsWithPendingCard = new Set<string>();

    const transcriptHits = this.scanPersistence((k) =>
      k.includes(".transcript.replicas."),
    );
    const activeSlot = this.readActiveAccountSlot();

    // Group by botId and keep newest blob per bot
    const blobsByBot = new Map<string, ParsedBlob[]>();
    for (const hit of transcriptHits) {
      const idx = hit.key.lastIndexOf(".transcript.replicas.");
      if (idx === -1) continue;
      const bid = hit.key.slice(idx + ".transcript.replicas.".length);
      if (!bid) continue;
      if (targetBotId && bid !== targetBotId) continue;
      const list = blobsByBot.get(bid) ?? [];
      list.push(hit);
      blobsByBot.set(bid, list);
    }

    for (const [botId, blobs] of blobsByBot.entries()) {
      const best = this.pickBestBlob(blobs, activeSlot);
      if (!best) continue;
      const botName = botById.get(botId)?.name ?? botId;
      const val = asRecord(asRecord(best.data)?.value) ?? {};
      const entries = Array.isArray(val.entries) ? val.entries : [];

      for (let i = 0; i < entries.length; i += 1) {
        const norm = normalizeTranscriptEntry(entries[i], i);
        if (norm.widget) {
          const isResolved =
            norm.widget.respondedValue !== undefined ||
            Boolean(norm.widget.widgetSkipped);
          const status = isResolved ? "resolved" : "pending";
          if (status === "pending") botsWithPendingCard.add(botId);
          if (status === "pending" || options.includeResolved) {
            const reqId = norm.widget.requestId ?? norm.id;
            items.push({
              botId,
              botName,
              kind: "widget",
              requestId: reqId,
              seq: norm.seq ?? null,
              timestamp: norm.timestamp ?? null,
              promptOrAction: norm.widget.question || norm.text,
              options: norm.widget.options,
              allowCustom: norm.widget.allowCustom,
              targetMachine: null,
              appRecipient: null,
              status,
              canRespondViaApi: false,
              deepLink: buildDeepLink(botId, reqId),
            });
          }
        } else if (norm.permission) {
          const rawStatus = (norm.permission.status ?? "").toLowerCase();
          const isResolved =
            rawStatus.length > 0 && RESOLVED_PERMISSION_STATUSES.has(rawStatus);
          const status = isResolved ? "resolved" : "pending";
          if (status === "pending") botsWithPendingCard.add(botId);
          if (status === "pending" || options.includeResolved) {
            const reqId = norm.permission.requestId ?? norm.id;
            items.push({
              botId,
              botName,
              kind: norm.permission.kind,
              requestId: reqId,
              seq: norm.seq ?? null,
              timestamp: norm.timestamp ?? null,
              promptOrAction:
                norm.permission.summary ?? norm.permission.action ?? norm.text,
              targetMachine:
                asString(norm.metadata?.machineLabel) ??
                norm.permission.target ??
                null,
              appRecipient: norm.permission.recipientName ?? null,
              status,
              canRespondViaApi: false,
              deepLink: buildDeepLink(botId, reqId),
            });
          }
        }
      }
    }

    // Also include bots marked awaitingUserResponse in roster that have no cached pending card
    for (const bot of bots) {
      if (targetBotId && bot.id !== targetBotId) continue;
      if (bot.awaitingUserResponse && !botsWithPendingCard.has(bot.id)) {
        items.push({
          botId: bot.id,
          botName: bot.name,
          kind: "awaiting_response",
          requestId: `awaiting_${bot.id}`,
          seq: null,
          timestamp: bot.lastActivityAt ?? null,
          promptOrAction:
            bot.lastEntryPreview?.text ?? "Bot is awaiting user response",
          targetMachine: null,
          appRecipient: null,
          status: "pending",
          canRespondViaApi: false,
          deepLink: buildDeepLink(bot.id),
        });
      }
    }

    items.sort((a, b) => {
      if (a.status !== b.status) return a.status === "pending" ? -1 : 1;
      const aTs = a.timestamp ? Date.parse(a.timestamp) : 0;
      const bTs = b.timestamp ? Date.parse(b.timestamp) : 0;
      return bTs - aTs;
    });

    const pendingCount = items.filter((i) => i.status === "pending").length;
    return {
      pendingCount,
      totalCount: items.length,
      items,
    };
  }

  readBot2BotTrace(options: ReadBot2BotTraceOptions = {}): Bot2BotTraceResult {
    const { bots } = this.readRoster({ includeHidden: true, limit: 500 });
    const botNameById = new Map(bots.map((b) => [b.id, b.name]));

    let filterBotId: string | null = null;
    if (options.botRef) {
      const resolved = this.resolveBot(options.botRef);
      filterBotId = resolved?.id ?? options.botRef.trim();
    }
    const sinceMs = options.sinceIso ? Date.parse(options.sinceIso) : 0;
    const validSinceMs = Number.isFinite(sinceMs) && sinceMs > 0 ? sinceMs : 0;

    const activeSlot = this.readActiveAccountSlot();
    const transcriptHits = this.scanPersistence((k) =>
      k.includes(".transcript.replicas."),
    );
    const blobsByBot = new Map<string, ParsedBlob[]>();
    for (const hit of transcriptHits) {
      const idx = hit.key.lastIndexOf(".transcript.replicas.");
      if (idx === -1) continue;
      const bid = hit.key.slice(idx + ".transcript.replicas.".length);
      if (!bid) continue;
      const list = blobsByBot.get(bid) ?? [];
      list.push(hit);
      blobsByBot.set(bid, list);
    }

    const handoffs: Bot2BotHandoff[] = [];
    const edgeMap = new Map<string, Bot2BotEdge>();

    for (const [hostBotId, blobs] of blobsByBot.entries()) {
      const best = this.pickBestBlob(blobs, activeSlot);
      if (!best) continue;
      const val = asRecord(asRecord(best.data)?.value) ?? {};
      const entries = Array.isArray(val.entries) ? val.entries : [];

      for (let i = 0; i < entries.length; i += 1) {
        const norm = normalizeTranscriptEntry(entries[i], i);
        if (!norm.fromAgent && !norm.toAgent) continue;
        const tsMs = norm.timestampMs ?? 0;
        if (validSinceMs > 0 && tsMs > 0 && tsMs < validSinceMs) continue;

        const fromBotId = norm.fromAgent ?? hostBotId;
        const toBotId = norm.toAgent ?? hostBotId;
        if (fromBotId === toBotId) continue;

        if (filterBotId && fromBotId !== filterBotId && toBotId !== filterBotId) {
          continue;
        }

        const fromBotName =
          asString(norm.metadata?.fromAgentName) ??
          botNameById.get(fromBotId) ??
          fromBotId;
        const toBotName =
          asString(norm.metadata?.toAgentName) ??
          botNameById.get(toBotId) ??
          toBotId;

        handoffs.push({
          id: `${hostBotId}:${norm.id}`,
          fromBotId,
          fromBotName,
          toBotId,
          toBotName,
          timestamp: norm.timestamp ?? null,
          preview: norm.text.slice(0, 240),
          entryId: norm.id,
        });

        const edgeKey = `${fromBotId}->${toBotId}`;
        const existing = edgeMap.get(edgeKey);
        if (existing) {
          existing.count += 1;
          if (
            norm.timestamp &&
            (!existing.lastAt || norm.timestamp > existing.lastAt)
          ) {
            existing.lastAt = norm.timestamp;
          }
        } else {
          edgeMap.set(edgeKey, {
            fromBotId,
            fromBotName,
            toBotId,
            toBotName,
            count: 1,
            lastAt: norm.timestamp ?? null,
          });
        }
      }
    }

    handoffs.sort((a, b) => {
      const aTs = a.timestamp ? Date.parse(a.timestamp) : 0;
      const bTs = b.timestamp ? Date.parse(b.timestamp) : 0;
      return bTs - aTs;
    });

    const edges = [...edgeMap.values()].sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      const aTs = a.lastAt ? Date.parse(a.lastAt) : 0;
      const bTs = b.lastAt ? Date.parse(b.lastAt) : 0;
      return bTs - aTs;
    });

    const cap = Math.max(1, Math.min(options.limit ?? 100, 500));
    const gates = this.readExperimentalGates();

    return {
      edges,
      handoffs: handoffs.slice(0, cap),
      bot2botUiEnabled: Boolean(gates.sand_enable_bot2bot_cloud_agent_ui),
    };
  }

  readSendJournal(options: ReadSendJournalOptions = {}): ReadSendJournalResult {
    const slot = this.readActiveAccountSlot();
    const hits = this.scanPersistence((k) => k.endsWith(".send-journal"));
    const best = this.pickBestBlob(hits, slot);
    if (!best) {
      return { records: [], activeCount: 0, stuckCount: 0 };
    }

    const stuckThresholdMs = options.stuckThresholdMs ?? 30_000;
    const val = asRecord(asRecord(best.data)?.value) ?? {};
    const rawRecords = Array.isArray(val.records) ? val.records : [];
    const now = Date.now();

    const records: SendJournalRecord[] = [];
    for (const raw of rawRecords) {
      const rec = asRecord(raw);
      if (!rec) continue;
      const input = asRecord(rec.input);
      const nonce = asString(rec.nonce) ?? "";
      const agentId = asString(rec.agentId) ?? asString(input?.agentId) ?? "";
      if (!nonce && !agentId) continue;

      const createdAtMs = asNumber(rec.createdAtMs) ?? null;
      const firstSentAtMs = asNumber(rec.firstSentAtMs) ?? null;
      const ackTimeoutStartedAtMs = asNumber(rec.ackTimeoutStartedAtMs) ?? null;
      const firstFlushAtMs = asNumber(rec.firstFlushAtMs) ?? null;
      const failedAtMs = asNumber(rec.failedAtMs) ?? null;
      const phase = asString(rec.phase);
      const referenceMs = firstSentAtMs ?? createdAtMs ?? 0;
      const stuck =
        failedAtMs !== null ||
        (phase === "dispatching" &&
          referenceMs > 0 &&
          now - referenceMs > stuckThresholdMs);

      const prompt = asString(input?.prompt);
      const attachmentNames = Array.isArray(input?.attachmentNames)
        ? input.attachmentNames.filter((x): x is string => typeof x === "string")
        : undefined;

      records.push({
        nonce,
        accountSlot: asString(rec.accountSlot),
        agentId,
        promptPreview: prompt ? prompt.slice(0, 160) : undefined,
        attachmentNames,
        phase,
        createdAtMs,
        firstSentAtMs,
        ackTimeoutStartedAtMs,
        firstFlushAtMs,
        failedAtMs,
        stuck,
      });
    }

    const activeCount = records.filter(
      (r) => !r.failedAtMs && r.phase === "dispatching",
    ).length;
    const stuckCount = records.filter((r) => r.stuck).length;
    return { records, activeCount, stuckCount };
  }

  private readExperimentalGates(): Record<string, boolean> {
    const hits = this.scanPersistence((k) =>
      k.endsWith(".experiments.last-latched-gates"),
    );
    const best = this.pickBestBlob(hits);
    const val = asRecord(asRecord(best?.data)?.value);
    const out: Record<string, boolean> = {};
    if (val) {
      for (const [k, v] of Object.entries(val)) {
        if (typeof v === "boolean") out[k] = v;
      }
    }
    return out;
  }

  readDesktopStatus(): DesktopStatus {
    const data = asRecord(
      this.safeReadJson(join(this.appSupportDir, "desktop-status.json")),
    );
    if (!data) {
      return { present: false, pid: null, pidAlive: false };
    }
    const pid = asNumber(data.pid) ?? null;
    const startedAtMs = asNumber(data.startedAtMs) ?? null;
    return {
      present: true,
      version: asNumber(data.version),
      pid,
      pidAlive: isPidAlive(pid),
      appVersion: asString(data.appVersion) ?? null,
      startedAt: toIso(startedAtMs),
      startedAtMs,
      signedIn: typeof data.signedIn === "boolean" ? data.signedIn : null,
    };
  }

  readDaemonStatus(): DaemonStatus {
    const daemonJson = asRecord(
      this.safeReadJson(join(this.dotDir, "local-exec-daemon.json")),
    );
    const supervisorJson = asRecord(
      this.safeReadJson(join(this.dotDir, "local-exec-supervisor.json")),
    );
    const settingsJson = asRecord(
      this.safeReadJson(join(this.dotDir, "settings.json")),
    );
    const grantsJson = asRecord(
      this.safeReadJson(
        join(this.dotDir, "local-tool-standing-grants.v1.json"),
      ),
    );

    const committedUrls = settingsJson?.egressTunnelCommittedBoxUrls;
    const committedSandboxCount = Array.isArray(committedUrls)
      ? committedUrls.length
      : null;

    const rawGrants = grantsJson?.grants;
    const standingGrants = Array.isArray(rawGrants)
      ? rawGrants
          .map((g) => {
            const rec = asRecord(g);
            if (!rec) return null;
            const action = asString(rec.action);
            const scope = asString(rec.scope);
            return action ? (scope ? `${scope}:${action}` : action) : null;
          })
          .filter((x): x is string => x !== null)
      : [];

    if (!daemonJson) {
      return {
        present: false,
        pid: null,
        alive: false,
        committedSandboxCount,
        standingGrants,
        supervisorPid: asNumber(supervisorJson?.pid) ?? null,
      };
    }

    const pid = asNumber(daemonJson.pid) ?? null;
    const servingAtMs = asNumber(daemonJson.servingAt) ?? null;
    return {
      present: true,
      pid,
      alive: isPidAlive(pid),
      startedAt: toIso(daemonJson.startedAt),
      servingAt: toIso(servingAtMs),
      servingAgeMs:
        servingAtMs !== null ? Math.max(0, Date.now() - servingAtMs) : null,
      inflightCount: asNumber(daemonJson.inflightCount) ?? 0,
      generation: asNumber(daemonJson.generation) ?? 0,
      committedSandboxCount,
      standingGrants,
      supervisorPid: asNumber(supervisorJson?.pid) ?? null,
    };
  }

  readUpdateMarker(): UpdateMarker {
    const data = asRecord(
      this.safeReadJson(
        join(this.appSupportDir, "sand-update-apply-marker.json"),
      ),
    );
    if (!data) {
      return { present: false };
    }
    const stagedAtMs = asNumber(data.stagedAtMs) ?? null;
    return {
      present: true,
      phase: asString(data.phase) ?? null,
      mechanism: asString(data.mechanism) ?? null,
      fromVersion: asString(data.fromVersion) ?? null,
      targetVersion: asString(data.targetVersion) ?? null,
      attempt: asNumber(data.attempt) ?? null,
      stagedAt: toIso(stagedAtMs),
      stagedAtMs,
    };
  }

  readRuntimeTelemetry(): RuntimeTelemetry {
    const activeAccountSlot = this.readActiveAccountSlot();
    const selectedAgentId = this.readSelectedBotId();

    const capHits = this.scanPersistence((k) =>
      k.endsWith(".connection.last-host-capabilities"),
    );
    const capBlob = this.pickBestBlob(capHits, activeAccountSlot);
    const capVal = asRecord(asRecord(capBlob?.data)?.value);
    const hostCapabilities = Array.isArray(capVal?.capabilities)
      ? capVal.capabilities.filter((x): x is string => typeof x === "string")
      : [];

    const appCountHits = this.scanPersistence((k) =>
      k.endsWith(".mcp.connected-app-count"),
    );
    const appCountBlob = this.pickBestBlob(appCountHits, activeAccountSlot);
    const appCountVal = asRecord(asRecord(appCountBlob?.data)?.value);
    const connectedAppCount = asNumber(appCountVal?.connectedApps) ?? null;

    const uiHits = this.scanPersistence((k) => k.endsWith(".ui-agent-refs"));
    const uiBlob = this.pickBestBlob(uiHits, activeAccountSlot);
    const uiVal = asRecord(asRecord(uiBlob?.data)?.value);
    const libraryPins: LibraryPinRef[] = [];
    const rawPins = uiVal?.libraryPins;
    if (Array.isArray(rawPins)) {
      for (const p of rawPins) {
        if (typeof p === "string") {
          libraryPins.push({ id: p, pinned: true });
        } else {
          const rec = asRecord(p);
          if (rec && asString(rec.id)) {
            libraryPins.push({
              id: asString(rec.id)!,
              title: asString(rec.title),
              botId: asString(rec.botId) ?? asString(rec.agentId),
              pinned: true,
            });
          }
        }
      }
    } else {
      const pinMap = asRecord(rawPins);
      if (pinMap) {
        for (const [key, val] of Object.entries(pinMap)) {
          if (Array.isArray(val)) {
            for (const item of val) {
              if (typeof item === "string") {
                libraryPins.push({ id: item, botId: key, pinned: true });
              } else {
                const rec = asRecord(item);
                if (rec && asString(rec.id)) {
                  libraryPins.push({
                    id: asString(rec.id)!,
                    title: asString(rec.title),
                    botId: asString(rec.botId) ?? key,
                    pinned: true,
                  });
                }
              }
            }
          } else if (val) {
            const rec = asRecord(val);
            libraryPins.push({
              id: asString(rec?.id) ?? key,
              title: asString(rec?.title),
              botId: asString(rec?.botId) ?? asString(rec?.agentId),
              pinned: true,
            });
          }
        }
      }
    }

    const voiceHits = this.scanPersistence((k) => k.includes(".voice-call."));
    const voiceBlob = this.pickBestBlob(voiceHits, activeAccountSlot);
    const voiceVal = asRecord(asRecord(voiceBlob?.data)?.value);
    const activeVoiceCallAgentId = asString(voiceVal?.agentId) ?? null;

    return {
      desktop: this.readDesktopStatus(),
      daemon: this.readDaemonStatus(),
      updateMarker: this.readUpdateMarker(),
      hostCapabilities,
      connectedAppCount,
      libraryPins,
      activeAccountSlot,
      selectedAgentId,
      activeVoiceCallAgentId,
      experimentalGates: this.readExperimentalGates(),
    };
  }

  /**
   * Watch `sand-client-persistence/` with OS-level `fs.watch` + gentle safety
   * check (zero busy polling). Returns a clean `{ close() }` handle.
   */
  watchPersistenceDir(
    callback: (event: PersistenceWatchEvent) => void,
    options: { safetyIntervalMs?: number; debounceMs?: number } = {},
  ): { close(): void } {
    const debounceMs = Math.max(0, options.debounceMs ?? 80);
    const safetyIntervalMs = Math.max(1000, options.safetyIntervalMs ?? 5000);

    let closed = false;
    let watcher: FSWatcher | null = null;
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    let pendingEvent: PersistenceWatchEvent | null = null;

    const emitDebounced = (ev: PersistenceWatchEvent) => {
      if (closed) return;
      pendingEvent = ev;
      if (debounceMs === 0) {
        callback(ev);
        pendingEvent = null;
        return;
      }
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        debounceTimer = null;
        if (!closed && pendingEvent) {
          const toSend = pendingEvent;
          pendingEvent = null;
          callback(toSend);
        }
      }, debounceMs);
    };

    if (existsSync(this.persistenceDir)) {
      try {
        watcher = watch(
          this.persistenceDir,
          { persistent: false },
          (eventType, filename) => {
            const name = filename ? String(filename) : null;
            if (name && isForbiddenSecretPath(join(this.persistenceDir, name))) {
              return;
            }
            emitDebounced({
              eventType,
              filename: name,
              timestampMs: Date.now(),
              reason: "fs_watch",
            });
          },
        );
        watcher.on("error", () => {
          // Safety interval continues gracefully if OS watcher emits transient error.
        });
      } catch {
        watcher = null;
      }
    }

    const safetyTimer = setInterval(() => {
      if (closed) return;
      callback({
        eventType: "check",
        filename: null,
        timestampMs: Date.now(),
        reason: "safety_check",
      });
    }, safetyIntervalMs);
    safetyTimer.unref();

    return {
      close: () => {
        if (closed) return;
        closed = true;
        if (debounceTimer) clearTimeout(debounceTimer);
        clearInterval(safetyTimer);
        if (watcher) {
          try {
            watcher.close();
          } catch {
            // ignore
          }
        }
      },
    };
  }

  /**
   * Zero-busy-poll transcript watcher waiting for a completed assistant reply
   * (or interactive HITL permission/widget card) after `afterSeq` / `afterTimestampMs`.
   * Includes Early-ACK heuristic grace extension so short transitional bubbles
   * ("On it, checking now...") do not settle prematurely.
   */
  async watchTranscript(
    botRef: string,
    options: WatchTranscriptOptions = {},
  ): Promise<WatchTranscriptResult> {
    const resolved = this.resolveBot(botRef);
    const botId = resolved?.id ?? botRef.trim();
    const botName = resolved?.name;

    const afterSeq = options.afterSeq ?? 0;
    const afterTimestampMs = options.afterTimestampMs ?? 0;
    const timeoutMs = Math.max(
      500,
      Math.min((options.timeoutSeconds ?? 120) * 1000, 1_800_000),
    );
    const settleMs = Math.max(100, options.settleMs ?? 3000);
    const earlyAckGraceMs = Math.max(settleMs, options.earlyAckGraceMs ?? 15_000);
    const safetyIntervalMs = Math.max(500, options.safetyIntervalMs ?? 3000);

    const inspectState = (): {
      latestSeq: number;
      replies: TranscriptEntry[];
      pendingCard: PermissionInboxItem | null;
      streaming: boolean;
    } => {
      const blob = this.findTranscriptBlob(botId);
      if (!blob) {
        return { latestSeq: 0, replies: [], pendingCard: null, streaming: false };
      }
      const val = asRecord(asRecord(blob.data)?.value) ?? {};
      const rawEntries = Array.isArray(val.entries) ? val.entries : [];
      const normalized = rawEntries.map((r, i) => normalizeTranscriptEntry(r, i));

      let latestSeq = 0;
      let streaming = false;
      const replies: TranscriptEntry[] = [];
      let pendingCard: PermissionInboxItem | null = null;

      for (const entry of normalized) {
        if (entry.seq !== undefined && entry.seq > latestSeq) {
          latestSeq = entry.seq;
        }
        if (entry.isStreaming) streaming = true;

        const isAfter =
          afterSeq > 0
            ? entry.seq !== undefined && entry.seq > afterSeq
            : (entry.seq !== undefined && entry.seq > 0) ||
              (afterTimestampMs > 0 &&
                entry.timestampMs !== null &&
                entry.timestampMs !== undefined &&
                entry.timestampMs > afterTimestampMs);

        if (!isAfter) continue;

        if (
          entry.widget &&
          entry.widget.respondedValue === undefined &&
          !entry.widget.widgetSkipped
        ) {
          const reqId = entry.widget.requestId ?? entry.id;
          pendingCard = {
            botId,
            botName: botName ?? botId,
            kind: "widget",
            requestId: reqId,
            seq: entry.seq ?? null,
            timestamp: entry.timestamp ?? null,
            promptOrAction: entry.widget.question || entry.text,
            options: entry.widget.options,
            allowCustom: entry.widget.allowCustom,
            status: "pending",
            canRespondViaApi: false,
            deepLink: buildDeepLink(botId, reqId),
          };
        } else if (entry.permission) {
          const st = (entry.permission.status ?? "").toLowerCase();
          if (!st || !RESOLVED_PERMISSION_STATUSES.has(st)) {
            const reqId = entry.permission.requestId ?? entry.id;
            pendingCard = {
              botId,
              botName: botName ?? botId,
              kind: entry.permission.kind,
              requestId: reqId,
              seq: entry.seq ?? null,
              timestamp: entry.timestamp ?? null,
              promptOrAction:
                entry.permission.summary ?? entry.permission.action ?? entry.text,
              targetMachine:
                asString(entry.metadata?.machineLabel) ??
                entry.permission.target ??
                null,
              appRecipient: entry.permission.recipientName ?? null,
              status: "pending",
              canRespondViaApi: false,
              deepLink: buildDeepLink(botId, reqId),
            };
          }
        }

        if (
          entry.role === "assistant" &&
          !entry.isStreaming &&
          entry.messageType !== "widget" &&
          entry.messageType !== "local-tool-permission" &&
          entry.messageType !== "mobile-tool-permission"
        ) {
          replies.push(entry);
        }
      }

      return { latestSeq, replies, pendingCard, streaming };
    };

    if (options.signal?.aborted) {
      return {
        status: "aborted",
        botId,
        botName,
        latestSeq: afterSeq,
        replies: [],
        note: "Transcript watch aborted before start.",
      };
    }

    const immediate = inspectState();
    if (immediate.pendingCard) {
      return {
        status: "waiting_human",
        botId,
        botName,
        latestSeq: immediate.latestSeq,
        replies: immediate.replies,
        pendingCard: immediate.pendingCard,
      };
    }

    return await new Promise<WatchTranscriptResult>((resolvePromise) => {
      let finished = false;
      let settleTimer: ReturnType<typeof setTimeout> | null = null;
      let deadlineTimer: ReturnType<typeof setTimeout> | null = null;
      let lastReplyCount = 0;

      const dirWatcher = this.watchPersistenceDir(
        () => {
          probe();
        },
        { safetyIntervalMs, debounceMs: 50 },
      );

      const onAbort = () => {
        const snap = inspectState();
        done({
          status: "aborted",
          botId,
          botName,
          latestSeq: snap.latestSeq,
          replies: snap.replies,
          note: "Transcript watch cancelled via AbortSignal.",
        });
      };

      const done = (result: WatchTranscriptResult) => {
        if (finished) return;
        finished = true;
        if (settleTimer) clearTimeout(settleTimer);
        if (deadlineTimer) clearTimeout(deadlineTimer);
        dirWatcher.close();
        if (options.signal) {
          options.signal.removeEventListener("abort", onAbort);
        }
        resolvePromise(result);
      };

      const probe = () => {
        if (finished) return;
        try {
          const snap = inspectState();
          if (snap.pendingCard) {
            done({
              status: "waiting_human",
              botId,
              botName,
              latestSeq: snap.latestSeq,
              replies: snap.replies,
              pendingCard: snap.pendingCard,
            });
            return;
          }

          if (snap.replies.length > 0 && !snap.streaming) {
            if (snap.replies.length !== lastReplyCount) {
              lastReplyCount = snap.replies.length;
              options.onUpdate?.(snap.replies);
            }

            const lastReply = snap.replies[snap.replies.length - 1]!;
            const looksEarlyAck =
              snap.replies.length === 1 && isLikelyEarlyAckText(lastReply.text);
            const waitWindow = looksEarlyAck ? earlyAckGraceMs : settleMs;

            if (settleTimer) clearTimeout(settleTimer);
            settleTimer = setTimeout(() => {
              const finalSnap = inspectState();
              if (finalSnap.pendingCard) {
                done({
                  status: "waiting_human",
                  botId,
                  botName,
                  latestSeq: finalSnap.latestSeq,
                  replies: finalSnap.replies,
                  pendingCard: finalSnap.pendingCard,
                });
                return;
              }
              if (finalSnap.streaming) {
                // Bot resumed streaming; keep waiting until settled.
                return;
              }
              done({
                status: "replied",
                botId,
                botName,
                latestSeq: finalSnap.latestSeq,
                replies: finalSnap.replies,
              });
            }, waitWindow);
          }
        } catch {
          // Ignore transient mid-write read error.
        }
      };

      if (options.signal) {
        options.signal.addEventListener("abort", onAbort, { once: true });
      }

      deadlineTimer = setTimeout(() => {
        const snap = inspectState();
        if (snap.replies.length > 0) {
          done({
            status: "replied",
            botId,
            botName,
            latestSeq: snap.latestSeq,
            replies: snap.replies,
            note: "Settled at timeout boundary with captured assistant reply.",
          });
          return;
        }
        done({
          status: "timed_out",
          botId,
          botName,
          latestSeq: snap.latestSeq,
          replies: [],
          note: "No completed assistant reply appeared in local persistence before timeout.",
        });
      }, timeoutMs);

      // Kick off an immediate probe in case replies already exist on disk.
      probe();
    });
  }

  async probe(): Promise<TransportCapabilityEntry> {
    const exists = existsSync(this.persistenceDir);
    if (!exists) {
      return {
        transport: this.kind,
        available: false,
        configured: false,
        status: "unavailable",
        reason: `Grok Bot persistence directory not found at ${this.persistenceDir}`,
        capabilities: [],
        zeroFocusSteal: true,
        survivesAwayPark: true,
        openDebugPorts: 0,
      };
    }

    const roster = this.readRoster({ includeHidden: true, limit: 1 });
    return {
      transport: this.kind,
      available: true,
      configured: true,
      status: roster.total > 0 ? "ready" : "degraded",
      reason:
        roster.total > 0
          ? `0ms read-only persistence (${roster.total} bots indexed)`
          : "Persistence directory present but no roster cache found yet",
      capabilities: [
        "read_roster",
        "read_groups",
        "read_history",
        "read_routines",
        "read_usage",
        "read_permission_inbox",
        "read_bot2bot_trace",
        "read_send_journal",
        "read_telemetry",
        "watch_transcript",
      ],
      zeroFocusSteal: true,
      survivesAwayPark: true,
      openDebugPorts: 0,
    };
  }
}

export function createL0Persistence(
  options?: L0PersistenceOptions,
): L0PersistenceTransport {
  return new L0PersistenceTransport(options);
}

/**
 * Resolve a safe relative subpath inside a base directory, rejecting path traversal.
 */
export function resolveSafeSubpath(baseDir: string, relativePath: string): string {
  const absBase = resolve(baseDir);
  const absTarget = resolve(absBase, relativePath);
  if (absTarget !== absBase && !absTarget.startsWith(absBase + sep)) {
    throw new Error(`Path traversal rejected: "${relativePath}"`);
  }
  assertAllowedReadPath(absTarget);
  return absTarget;
}
