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
 * Schema Self-Healing & Squirrel Auto-Update Resilience Engine for grokbot-link.
 *
 * Protects L0 persistence readers and opt-in L4 probe caches against frequent
 * Grok Bot Electron updates (e.g., `1.15.1 -> 1.17.0` via Squirrel) by:
 * 1. Watching `sand-update-apply-marker.json`, `desktop-status.json`, and
 *    `connection.last-host-capabilities` using zero-polling `fs.watch`.
 * 2. Maintaining a persisted `(appVersion, asarSha256)` capability & probe cache
 *    that automatically invalidates stale probes on Electron upgrades while
 *    retaining recent version buckets for instant rollback resilience.
 * 3. Providing version-tolerant L0 schema adapters with full unknown-field
 *    preservation across envelope, payload, and item levels.
 * 4. Enforcing graceful per-capability degradation so one drifted slice or
 *    store never bricks unrelated control-plane capabilities.
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  assertNotForbiddenSecretPath,
  isForbiddenSecretPath,
  resolveAllPaths,
  resolveGrokBotAppSupportDir,
  resolveGrokBotPersistenceDir,
  writePrivateFileAtomic,
  type PathResolveOptions,
} from "./config.js";
import { sanitizeErrorMessage } from "./errors.js";
import type { DesktopStatus, UpdateMarker } from "../transports/types.js";

// ---------------------------------------------------------------------------
// RFC 4648 unpadded lowercase Base32 helpers (for .blob slice filenames)
// ---------------------------------------------------------------------------

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
const BASE32_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE32_ALPHABET.length; i += 1) {
  BASE32_LOOKUP[BASE32_ALPHABET.charCodeAt(i)] = i;
}

export function encodeBase32Unpadded(input: string): string {
  const bytes = Buffer.from(input, "utf8");
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function decodeBase32Unpadded(encoded: string): string | null {
  const cleaned = encoded.trim().toLowerCase().replace(/=+$/, "");
  if (!cleaned) return null;
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (let i = 0; i < cleaned.length; i += 1) {
    const code = cleaned.charCodeAt(i);
    if (code >= 128) return null;
    const idx = BASE32_LOOKUP[code];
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

export const HOST_CAPABILITIES_SLICE_KEY =
  "sand.client.slice.connection.last-host-capabilities";
export const HOST_CAPABILITIES_BLOB_FILENAME = `${encodeBase32Unpadded(HOST_CAPABILITIES_SLICE_KEY)}.blob`;

// ---------------------------------------------------------------------------
// Semver parsing & comparison
// ---------------------------------------------------------------------------

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
  raw: string;
}

const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseSemver(
  version: string | null | undefined,
): ParsedSemver | null {
  if (!version || typeof version !== "string") return null;
  const trimmed = version.trim();
  const match = SEMVER_RE.exec(trimmed);
  if (!match) return null;
  return {
    major: Number.parseInt(match[1], 10),
    minor: Number.parseInt(match[2], 10),
    patch: Number.parseInt(match[3], 10),
    prerelease: match[4] ?? null,
    raw: trimmed,
  };
}

function comparePrerelease(a: string | null, b: string | null): -1 | 0 | 1 {
  if (a === b) return 0;
  if (a === null) return 1; // Release > prerelease
  if (b === null) return -1;
  const partsA = a.split(".");
  const partsB = b.split(".");
  const len = Math.max(partsA.length, partsB.length);
  for (let i = 0; i < len; i += 1) {
    const pa = partsA[i];
    const pb = partsB[i];
    if (pa === undefined) return -1;
    if (pb === undefined) return 1;
    const numA = /^\d+$/.test(pa) ? Number.parseInt(pa, 10) : null;
    const numB = /^\d+$/.test(pb) ? Number.parseInt(pb, 10) : null;
    if (numA !== null && numB !== null) {
      if (numA < numB) return -1;
      if (numA > numB) return 1;
    } else if (numA !== null) {
      return -1;
    } else if (numB !== null) {
      return 1;
    } else if (pa < pb) {
      return -1;
    } else if (pa > pb) {
      return 1;
    }
  }
  return 0;
}

export function compareSemver(
  a: string | null | undefined,
  b: string | null | undefined,
): -1 | 0 | 1 | null {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  return comparePrerelease(pa.prerelease, pb.prerelease);
}

// ---------------------------------------------------------------------------
// Version-tolerant L0 Schema Adapters with Unknown-Field Preservation
// ---------------------------------------------------------------------------

export type L0SliceFamily =
  | "roster"
  | "transcript"
  | "automations"
  | "weekly-usage"
  | "host-capabilities"
  | "send-journal"
  | "generic";

export const KNOWN_MAX_SCHEMA_VERSIONS: Readonly<Record<L0SliceFamily, number>> = {
  roster: 2,
  transcript: 2,
  automations: 2,
  "weekly-usage": 3,
  "host-capabilities": 2,
  "send-journal": 2,
  generic: 1,
};

export type SchemaAdapterStatus =
  | "exact"
  | "tolerant_forward"
  | "tolerant_fallback"
  | "degraded";

export interface AdaptedSliceResult<T> {
  sliceFamily: L0SliceFamily;
  schemaVersion: number | null;
  knownMaxSchemaVersion: number;
  adapterVersion: string;
  status: SchemaAdapterStatus;
  data: T;
  /** Unrecognized fields from the slice `value` payload, preserved verbatim. */
  unknownFields: Record<string, unknown>;
  /** Unrecognized fields on the outer `.blob`/`.kblob` envelope, preserved verbatim. */
  envelopeUnknownFields: Record<string, unknown>;
  warnings: string[];
}

export interface AdaptedRosterRow {
  id: string;
  name: string;
  description?: string;
  title?: string;
  isGroup: boolean;
  memberIds?: string[];
  awaitingUserResponse: boolean;
  hasUnread: boolean;
  unreadCount: number;
  avatarShape?: string;
  avatarColor?: string;
  isHiddenFromSidebar?: boolean;
  isRemovedFromSidebar?: boolean;
  lastActivityAt?: string | null;
  unknownFields: Record<string, unknown>;
}

export interface AdaptedRosterData {
  rows: AdaptedRosterRow[];
}

export interface AdaptedTranscriptEntry {
  id: string;
  kind: string;
  messageType?: string;
  role?: string;
  text: string;
  seq?: number;
  timestampMs?: number | null;
  isStreaming?: boolean;
  fromAgent?: string | null;
  toAgent?: string | null;
  unknownFields: Record<string, unknown>;
}

export interface AdaptedTranscriptData {
  entries: AdaptedTranscriptEntry[];
  epochHint: number | null;
  acceptedSequenceHint: number | null;
  persistedAt: string | number | null;
  precedingTimestampMs: number | null;
}

export interface AdaptedAutomationItem {
  id: string;
  automationId: string;
  botId: string;
  name: string;
  isEnabled: boolean;
  triggerType: string;
  schedule?: string | null;
  prompt?: string | null;
  unknownFields: Record<string, unknown>;
}

export interface AdaptedAutomationsData {
  writerVersion: string | null;
  automations: AdaptedAutomationItem[];
}

export interface AdaptedWeeklyUsageData {
  percentUsed: number | null;
  nextResetMs: number | null;
  wouldRefuseSend: boolean;
  additionalUsageLimitHasRoom: boolean | null;
  prepaidBalanceCents: number | null;
  onDemand: boolean | null;
  planLabel: string | null;
  unifiedPlanName: string | null;
  readAtMs: number | null;
  expiresAtMs: number | null;
}

export interface AdaptedHostCapabilitiesData {
  capabilities: string[];
}

export interface AdaptedSendJournalRecord {
  nonce: string;
  agentId: string;
  phase?: string;
  createdAtMs: number | null;
  firstSentAtMs: number | null;
  failedAtMs: number | null;
  unknownFields: Record<string, unknown>;
}

export interface AdaptedSendJournalData {
  records: AdaptedSendJournalRecord[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function pickUnknownFields(
  obj: Record<string, unknown>,
  knownKeys: ReadonlySet<string>,
): Record<string, unknown> {
  const unknown: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(obj)) {
    if (!knownKeys.has(key)) {
      unknown[key] = val;
    }
  }
  return unknown;
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function asBoolean(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

interface UnpackedEnvelope {
  schemaVersion: number | null;
  value: unknown;
  envelopeUnknownFields: Record<string, unknown>;
  hadEnvelope: boolean;
}

function unpackEnvelope(raw: unknown): UnpackedEnvelope {
  if (!isPlainObject(raw)) {
    return {
      schemaVersion: null,
      value: raw,
      envelopeUnknownFields: {},
      hadEnvelope: false,
    };
  }
  if ("value" in raw || "schemaVersion" in raw) {
    const schemaVersion = asNumber(raw.schemaVersion);
    const envelopeUnknownFields = pickUnknownFields(
      raw,
      new Set(["schemaVersion", "value"]),
    );
    return {
      schemaVersion,
      value: "value" in raw ? raw.value : raw,
      envelopeUnknownFields,
      hadEnvelope: true,
    };
  }
  return {
    schemaVersion: null,
    value: raw,
    envelopeUnknownFields: {},
    hadEnvelope: false,
  };
}

function resolveAdapterStatus(
  sliceFamily: L0SliceFamily,
  schemaVersion: number | null,
  hadEnvelope: boolean,
  degraded: boolean,
  usedFallbackPath: boolean,
  warnings: string[],
): SchemaAdapterStatus {
  const maxKnown = KNOWN_MAX_SCHEMA_VERSIONS[sliceFamily];
  if (degraded) {
    return "degraded";
  }
  if (schemaVersion !== null && schemaVersion > maxKnown) {
    warnings.push(
      `Slice "${sliceFamily}" schemaVersion ${schemaVersion} exceeds tested max ${maxKnown}; applied forward-tolerant adapter with unknown-field preservation.`,
    );
    return "tolerant_forward";
  }
  if (!hadEnvelope || usedFallbackPath) {
    return "tolerant_fallback";
  }
  return "exact";
}

export function detectSliceFamilyFromKey(logicalKey: string): L0SliceFamily {
  const lower = logicalKey.toLowerCase();
  if (lower.endsWith("roster.last-roster")) return "roster";
  if (lower.includes(".transcript.replicas.") || lower.startsWith("transcript.replicas.")) {
    return "transcript";
  }
  if (lower.endsWith("automations.last-listed")) return "automations";
  if (lower.endsWith("weekly-usage.cache")) return "weekly-usage";
  if (lower.endsWith("connection.last-host-capabilities")) {
    return "host-capabilities";
  }
  if (lower.endsWith("send-journal")) return "send-journal";
  return "generic";
}

const ROSTER_VALUE_KEYS = new Set(["rows", "agents", "bots", "items"]);
const ROSTER_ROW_KEYS = new Set([
  "id",
  "agentId",
  "name",
  "displayName",
  "description",
  "title",
  "isGroup",
  "group",
  "memberIds",
  "awaitingUserResponse",
  "waitingForUser",
  "hasUnread",
  "unreadCount",
  "avatarShape",
  "avatarColor",
  "isHiddenFromSidebar",
  "isRemovedFromSidebar",
  "lastActivityAt",
]);

export function adaptRosterSlice(
  rawEnvelope: unknown,
): AdaptedSliceResult<AdaptedRosterData> {
  const { schemaVersion, value, envelopeUnknownFields, hadEnvelope } =
    unpackEnvelope(rawEnvelope);
  const warnings: string[] = [];
  let unknownFields: Record<string, unknown> = {};
  let rawRows: unknown[] | null = null;
  let usedFallback = false;

  if (Array.isArray(value)) {
    rawRows = value;
    usedFallback = true;
  } else if (isPlainObject(value)) {
    unknownFields = pickUnknownFields(value, ROSTER_VALUE_KEYS);
    if (Array.isArray(value.rows)) {
      rawRows = value.rows;
    } else if (Array.isArray(value.agents)) {
      rawRows = value.agents;
      usedFallback = true;
      warnings.push('Roster slice used fallback array field "agents".');
    } else if (Array.isArray(value.bots)) {
      rawRows = value.bots;
      usedFallback = true;
      warnings.push('Roster slice used fallback array field "bots".');
    } else if (Array.isArray(value.items)) {
      rawRows = value.items;
      usedFallback = true;
      warnings.push('Roster slice used fallback array field "items".');
    }
  }

  if (!rawRows) {
    warnings.push("Roster slice did not contain a recognizable rows array.");
    return {
      sliceFamily: "roster",
      schemaVersion,
      knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS.roster,
      adapterVersion: "roster-v2-tolerant",
      status: "degraded",
      data: { rows: [] },
      unknownFields,
      envelopeUnknownFields,
      warnings,
    };
  }

  const rows: AdaptedRosterRow[] = [];
  for (let i = 0; i < rawRows.length; i += 1) {
    const item = rawRows[i];
    if (!isPlainObject(item)) continue;
    const id = asString(item.id) ?? asString(item.agentId) ?? `unknown_${i}`;
    const name =
      asString(item.name) ??
      asString(item.displayName) ??
      asString(item.title) ??
      id;
    rows.push({
      id,
      name,
      ...(asString(item.description) !== undefined
        ? { description: asString(item.description) }
        : {}),
      ...(asString(item.title) !== undefined ? { title: asString(item.title) } : {}),
      isGroup: Boolean(asBoolean(item.isGroup) ?? asBoolean(item.group) ?? false),
      ...(Array.isArray(item.memberIds)
        ? {
            memberIds: item.memberIds.filter(
              (m): m is string => typeof m === "string",
            ),
          }
        : {}),
      awaitingUserResponse: Boolean(
        asBoolean(item.awaitingUserResponse) ??
          asBoolean(item.waitingForUser) ??
          false,
      ),
      hasUnread: Boolean(asBoolean(item.hasUnread) ?? false),
      unreadCount: asNumber(item.unreadCount) ?? 0,
      ...(asString(item.avatarShape) ? { avatarShape: asString(item.avatarShape) } : {}),
      ...(asString(item.avatarColor) ? { avatarColor: asString(item.avatarColor) } : {}),
      ...(asBoolean(item.isHiddenFromSidebar) !== undefined
        ? { isHiddenFromSidebar: asBoolean(item.isHiddenFromSidebar) }
        : {}),
      ...(asBoolean(item.isRemovedFromSidebar) !== undefined
        ? { isRemovedFromSidebar: asBoolean(item.isRemovedFromSidebar) }
        : {}),
      ...(item.lastActivityAt !== undefined
        ? {
            lastActivityAt:
              typeof item.lastActivityAt === "string" || item.lastActivityAt === null
                ? item.lastActivityAt
                : String(item.lastActivityAt),
          }
        : {}),
      unknownFields: pickUnknownFields(item, ROSTER_ROW_KEYS),
    });
  }

  const status = resolveAdapterStatus(
    "roster",
    schemaVersion,
    hadEnvelope,
    false,
    usedFallback,
    warnings,
  );
  return {
    sliceFamily: "roster",
    schemaVersion,
    knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS.roster,
    adapterVersion: "roster-v2-tolerant",
    status,
    data: { rows },
    unknownFields,
    envelopeUnknownFields,
    warnings,
  };
}

const TRANSCRIPT_VALUE_KEYS = new Set([
  "entries",
  "messages",
  "items",
  "epochHint",
  "acceptedSequenceHint",
  "persistedAt",
  "precedingTimestampMs",
]);

const TRANSCRIPT_ENTRY_KEYS = new Set([
  "id",
  "entryId",
  "kind",
  "type",
  "messageType",
  "role",
  "text",
  "content",
  "seq",
  "sequence",
  "timestampMs",
  "createdAtMs",
  "isStreaming",
  "fromAgent",
  "toAgent",
  "message",
]);

function extractEntryText(item: Record<string, unknown>): string {
  if (typeof item.text === "string") return item.text;
  if (typeof item.content === "string") return item.content;
  if (isPlainObject(item.message)) {
    if (typeof item.message.text === "string") return item.message.text;
    if (typeof item.message.content === "string") return item.message.content;
  }
  return "";
}

export function adaptTranscriptSlice(
  rawEnvelope: unknown,
): AdaptedSliceResult<AdaptedTranscriptData> {
  const { schemaVersion, value, envelopeUnknownFields, hadEnvelope } =
    unpackEnvelope(rawEnvelope);
  const warnings: string[] = [];
  let unknownFields: Record<string, unknown> = {};
  let rawEntries: unknown[] | null = null;
  let usedFallback = false;

  let epochHint: number | null = null;
  let acceptedSequenceHint: number | null = null;
  let persistedAt: string | number | null = null;
  let precedingTimestampMs: number | null = null;

  if (Array.isArray(value)) {
    rawEntries = value;
    usedFallback = true;
  } else if (isPlainObject(value)) {
    unknownFields = pickUnknownFields(value, TRANSCRIPT_VALUE_KEYS);
    epochHint = asNumber(value.epochHint);
    acceptedSequenceHint = asNumber(value.acceptedSequenceHint);
    persistedAt =
      typeof value.persistedAt === "string" || typeof value.persistedAt === "number"
        ? value.persistedAt
        : null;
    precedingTimestampMs = asNumber(value.precedingTimestampMs);

    if (Array.isArray(value.entries)) {
      rawEntries = value.entries;
    } else if (Array.isArray(value.messages)) {
      rawEntries = value.messages;
      usedFallback = true;
      warnings.push('Transcript slice used fallback array field "messages".');
    } else if (Array.isArray(value.items)) {
      rawEntries = value.items;
      usedFallback = true;
      warnings.push('Transcript slice used fallback array field "items".');
    }
  }

  if (!rawEntries) {
    warnings.push("Transcript slice did not contain an entries array.");
    return {
      sliceFamily: "transcript",
      schemaVersion,
      knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS.transcript,
      adapterVersion: "transcript-v2-tolerant",
      status: "degraded",
      data: {
        entries: [],
        epochHint,
        acceptedSequenceHint,
        persistedAt,
        precedingTimestampMs,
      },
      unknownFields,
      envelopeUnknownFields,
      warnings,
    };
  }

  const entries: AdaptedTranscriptEntry[] = [];
  for (let i = 0; i < rawEntries.length; i += 1) {
    const item = rawEntries[i];
    if (!isPlainObject(item)) continue;
    const nestedMessage = isPlainObject(item.message) ? item.message : undefined;
    const id = asString(item.id) ?? asString(item.entryId) ?? `entry_${i}`;
    const kind = asString(item.kind) ?? asString(item.type) ?? "unknown";
    const messageType =
      asString(item.messageType) ??
      (nestedMessage ? asString(nestedMessage.type) : undefined);
    const role =
      asString(item.role) ??
      (nestedMessage ? asString(nestedMessage.role) : undefined);
    const seq = asNumber(item.seq) ?? asNumber(item.sequence) ?? undefined;
    const timestampMs =
      asNumber(item.timestampMs) ?? asNumber(item.createdAtMs) ?? null;

    entries.push({
      id,
      kind,
      ...(messageType ? { messageType } : {}),
      ...(role ? { role } : {}),
      text: extractEntryText(item),
      ...(seq !== undefined ? { seq } : {}),
      timestampMs,
      ...(asBoolean(item.isStreaming) !== undefined
        ? { isStreaming: asBoolean(item.isStreaming) }
        : {}),
      ...(item.fromAgent !== undefined
        ? { fromAgent: asString(item.fromAgent) ?? null }
        : {}),
      ...(item.toAgent !== undefined
        ? { toAgent: asString(item.toAgent) ?? null }
        : {}),
      unknownFields: pickUnknownFields(item, TRANSCRIPT_ENTRY_KEYS),
    });
  }

  const status = resolveAdapterStatus(
    "transcript",
    schemaVersion,
    hadEnvelope,
    false,
    usedFallback,
    warnings,
  );
  return {
    sliceFamily: "transcript",
    schemaVersion,
    knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS.transcript,
    adapterVersion: "transcript-v2-tolerant",
    status,
    data: {
      entries,
      epochHint,
      acceptedSequenceHint,
      persistedAt,
      precedingTimestampMs,
    },
    unknownFields,
    envelopeUnknownFields,
    warnings,
  };
}

const AUTOMATIONS_VALUE_KEYS = new Set([
  "writerVersion",
  "agents",
  "automations",
  "routines",
]);
const AUTOMATION_ITEM_KEYS = new Set([
  "id",
  "automationId",
  "agentId",
  "botId",
  "name",
  "isEnabled",
  "enabled",
  "trigger",
  "triggerType",
  "schedule",
  "prompt",
]);

function adaptSingleAutomation(
  raw: Record<string, unknown>,
  fallbackBotId: string,
  index: number,
): AdaptedAutomationItem {
  const triggerObj = isPlainObject(raw.trigger) ? raw.trigger : undefined;
  const triggerType =
    (triggerObj ? asString(triggerObj.type) : undefined) ??
    asString(raw.triggerType) ??
    "unknown";
  const schedule =
    (triggerObj ? asString(triggerObj.schedule) : undefined) ??
    asString(raw.schedule) ??
    null;
  const id = asString(raw.id) ?? asString(raw.automationId) ?? `routine_${index}`;
  const automationId = asString(raw.automationId) ?? id;
  const botId =
    asString(raw.agentId) ?? asString(raw.botId) ?? fallbackBotId;
  return {
    id,
    automationId,
    botId,
    name: asString(raw.name) ?? automationId,
    isEnabled: Boolean(
      asBoolean(raw.isEnabled) ?? asBoolean(raw.enabled) ?? false,
    ),
    triggerType,
    schedule,
    prompt: asString(raw.prompt) ?? null,
    unknownFields: pickUnknownFields(raw, AUTOMATION_ITEM_KEYS),
  };
}

export function adaptAutomationsSlice(
  rawEnvelope: unknown,
): AdaptedSliceResult<AdaptedAutomationsData> {
  const { schemaVersion, value, envelopeUnknownFields, hadEnvelope } =
    unpackEnvelope(rawEnvelope);
  const warnings: string[] = [];
  let unknownFields: Record<string, unknown> = {};
  let writerVersion: string | null = null;
  let usedFallback = false;
  const automations: AdaptedAutomationItem[] = [];
  let recognized = false;

  if (isPlainObject(value)) {
    unknownFields = pickUnknownFields(value, AUTOMATIONS_VALUE_KEYS);
    writerVersion = asString(value.writerVersion) ?? null;

    if (Array.isArray(value.agents)) {
      recognized = true;
      for (const agentBlock of value.agents) {
        if (!isPlainObject(agentBlock)) continue;
        const agentId = asString(agentBlock.agentId) ?? asString(agentBlock.botId) ?? "";
        const list = Array.isArray(agentBlock.automations)
          ? agentBlock.automations
          : Array.isArray(agentBlock.routines)
            ? agentBlock.routines
            : [];
        for (let i = 0; i < list.length; i += 1) {
          const item = list[i];
          if (isPlainObject(item)) {
            automations.push(adaptSingleAutomation(item, agentId, i));
          }
        }
      }
    } else if (Array.isArray(value.automations) || Array.isArray(value.routines)) {
      recognized = true;
      usedFallback = true;
      const list = Array.isArray(value.automations)
        ? value.automations
        : (value.routines as unknown[]);
      warnings.push("Automations slice used flat list fallback format.");
      for (let i = 0; i < list.length; i += 1) {
        const item = list[i];
        if (isPlainObject(item)) {
          automations.push(adaptSingleAutomation(item, "", i));
        }
      }
    }
  } else if (Array.isArray(value)) {
    recognized = true;
    usedFallback = true;
    for (let i = 0; i < value.length; i += 1) {
      const item = value[i];
      if (isPlainObject(item)) {
        automations.push(adaptSingleAutomation(item, "", i));
      }
    }
  }

  const status = resolveAdapterStatus(
    "automations",
    schemaVersion,
    hadEnvelope,
    !recognized,
    usedFallback,
    warnings,
  );
  if (!recognized) {
    warnings.push("Automations slice had no recognized agents/automations structure.");
  }

  return {
    sliceFamily: "automations",
    schemaVersion,
    knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS.automations,
    adapterVersion: "automations-v2-tolerant",
    status,
    data: { writerVersion, automations },
    unknownFields,
    envelopeUnknownFields,
    warnings,
  };
}

const WEEKLY_USAGE_KNOWN_KEYS = new Set([
  "kind",
  "selectedTeamId",
  "reading",
  "usage",
  "percentUsed",
  "nextResetMs",
  "wouldRefuseSend",
  "additionalUsageLimitHasRoom",
  "prepaidBalanceCents",
  "onDemand",
  "grokPlanLabel",
  "planLabel",
  "unifiedPlanName",
  "readAtMs",
  "expiresAtMs",
  "hasNonZeroIncludedLimit",
  "isSandTrial",
  "isTeamSeat",
]);

export function adaptWeeklyUsageSlice(
  rawEnvelope: unknown,
): AdaptedSliceResult<AdaptedWeeklyUsageData> {
  const { schemaVersion, value, envelopeUnknownFields, hadEnvelope } =
    unpackEnvelope(rawEnvelope);
  const warnings: string[] = [];

  if (!isPlainObject(value)) {
    warnings.push("Weekly usage slice payload was not an object.");
    return {
      sliceFamily: "weekly-usage",
      schemaVersion,
      knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS["weekly-usage"],
      adapterVersion: "weekly-usage-v3-tolerant",
      status: "degraded",
      data: {
        percentUsed: null,
        nextResetMs: null,
        wouldRefuseSend: false,
        additionalUsageLimitHasRoom: null,
        prepaidBalanceCents: null,
        onDemand: null,
        planLabel: null,
        unifiedPlanName: null,
        readAtMs: null,
        expiresAtMs: null,
      },
      unknownFields: {},
      envelopeUnknownFields,
      warnings,
    };
  }

  const unknownFields = pickUnknownFields(value, WEEKLY_USAGE_KNOWN_KEYS);
  let usageObj: Record<string, unknown> | null = null;
  let usedFallback = false;

  const readingObj = isPlainObject(value.reading) ? value.reading : null;
  if (readingObj && isPlainObject(readingObj.usage)) {
    usageObj = readingObj.usage;
    const extraReading = pickUnknownFields(readingObj, WEEKLY_USAGE_KNOWN_KEYS);
    if (Object.keys(extraReading).length > 0) {
      unknownFields.readingUnknown = extraReading;
    }
  } else if (isPlainObject(value.usage)) {
    usageObj = value.usage;
    usedFallback = true;
    warnings.push('Weekly usage slice resolved via fallback "value.usage" path.');
  } else if (
    "percentUsed" in value ||
    "wouldRefuseSend" in value ||
    "nextResetMs" in value
  ) {
    usageObj = value;
    usedFallback = true;
    warnings.push("Weekly usage slice resolved via flat fallback payload.");
  }

  if (!usageObj) {
    warnings.push("Weekly usage slice did not contain recognizable usage fields.");
    return {
      sliceFamily: "weekly-usage",
      schemaVersion,
      knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS["weekly-usage"],
      adapterVersion: "weekly-usage-v3-tolerant",
      status: "degraded",
      data: {
        percentUsed: null,
        nextResetMs: null,
        wouldRefuseSend: false,
        additionalUsageLimitHasRoom: null,
        prepaidBalanceCents: null,
        onDemand: null,
        planLabel: null,
        unifiedPlanName: null,
        readAtMs: asNumber(value.readAtMs),
        expiresAtMs: asNumber(value.expiresAtMs),
      },
      unknownFields,
      envelopeUnknownFields,
      warnings,
    };
  }

  if (usageObj !== value) {
    const extraUsage = pickUnknownFields(usageObj, WEEKLY_USAGE_KNOWN_KEYS);
    for (const [k, v] of Object.entries(extraUsage)) {
      unknownFields[k] = v;
    }
  }

  const data: AdaptedWeeklyUsageData = {
    percentUsed: asNumber(usageObj.percentUsed),
    nextResetMs: asNumber(usageObj.nextResetMs),
    wouldRefuseSend: Boolean(asBoolean(usageObj.wouldRefuseSend) ?? false),
    additionalUsageLimitHasRoom:
      asBoolean(usageObj.additionalUsageLimitHasRoom) ?? null,
    prepaidBalanceCents: asNumber(usageObj.prepaidBalanceCents),
    onDemand: asBoolean(usageObj.onDemand) ?? null,
    planLabel:
      asString(usageObj.grokPlanLabel) ?? asString(usageObj.planLabel) ?? null,
    unifiedPlanName: asString(usageObj.unifiedPlanName) ?? null,
    readAtMs:
      asNumber(readingObj?.readAtMs) ??
      asNumber(usageObj.readAtMs) ??
      asNumber(value.readAtMs),
    expiresAtMs:
      asNumber(readingObj?.expiresAtMs) ??
      asNumber(usageObj.expiresAtMs) ??
      asNumber(value.expiresAtMs),
  };

  const status = resolveAdapterStatus(
    "weekly-usage",
    schemaVersion,
    hadEnvelope,
    false,
    usedFallback,
    warnings,
  );
  return {
    sliceFamily: "weekly-usage",
    schemaVersion,
    knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS["weekly-usage"],
    adapterVersion: "weekly-usage-v3-tolerant",
    status,
    data,
    unknownFields,
    envelopeUnknownFields,
    warnings,
  };
}

const HOST_CAPS_KNOWN_KEYS = new Set(["capabilities", "flags", "features"]);

export function adaptHostCapabilitiesSlice(
  rawEnvelope: unknown,
): AdaptedSliceResult<AdaptedHostCapabilitiesData> {
  const { schemaVersion, value, envelopeUnknownFields, hadEnvelope } =
    unpackEnvelope(rawEnvelope);
  const warnings: string[] = [];
  let unknownFields: Record<string, unknown> = {};
  let capabilities: string[] | null = null;
  let usedFallback = false;

  if (Array.isArray(value)) {
    capabilities = value.filter((x): x is string => typeof x === "string");
    usedFallback = true;
  } else if (isPlainObject(value)) {
    unknownFields = pickUnknownFields(value, HOST_CAPS_KNOWN_KEYS);
    if (Array.isArray(value.capabilities)) {
      capabilities = value.capabilities.filter(
        (x): x is string => typeof x === "string",
      );
    } else if (isPlainObject(value.capabilities)) {
      // Forward-tolerant map format: { [capName]: true }
      usedFallback = true;
      capabilities = Object.entries(value.capabilities)
        .filter(([, enabled]) => enabled === true)
        .map(([k]) => k);
      warnings.push(
        "Host capabilities slice used boolean-map fallback format.",
      );
    } else if (Array.isArray(value.flags)) {
      usedFallback = true;
      capabilities = value.flags.filter((x): x is string => typeof x === "string");
      warnings.push('Host capabilities slice used fallback "flags" array.');
    } else if (Array.isArray(value.features)) {
      usedFallback = true;
      capabilities = value.features.filter(
        (x): x is string => typeof x === "string",
      );
      warnings.push('Host capabilities slice used fallback "features" array.');
    }
  }

  if (!capabilities) {
    warnings.push("Host capabilities slice did not contain recognizable capability flags.");
    return {
      sliceFamily: "host-capabilities",
      schemaVersion,
      knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS["host-capabilities"],
      adapterVersion: "host-capabilities-v2-tolerant",
      status: "degraded",
      data: { capabilities: [] },
      unknownFields,
      envelopeUnknownFields,
      warnings,
    };
  }

  const deduped = Array.from(new Set(capabilities)).sort();
  const status = resolveAdapterStatus(
    "host-capabilities",
    schemaVersion,
    hadEnvelope,
    false,
    usedFallback,
    warnings,
  );
  return {
    sliceFamily: "host-capabilities",
    schemaVersion,
    knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS["host-capabilities"],
    adapterVersion: "host-capabilities-v2-tolerant",
    status,
    data: { capabilities: deduped },
    unknownFields,
    envelopeUnknownFields,
    warnings,
  };
}

const SEND_JOURNAL_VALUE_KEYS = new Set(["records", "entries", "items"]);
const SEND_JOURNAL_RECORD_KEYS = new Set([
  "nonce",
  "agentId",
  "phase",
  "createdAtMs",
  "firstSentAtMs",
  "failedAtMs",
]);

export function adaptSendJournalSlice(
  rawEnvelope: unknown,
): AdaptedSliceResult<AdaptedSendJournalData> {
  const { schemaVersion, value, envelopeUnknownFields, hadEnvelope } =
    unpackEnvelope(rawEnvelope);
  const warnings: string[] = [];
  let unknownFields: Record<string, unknown> = {};
  let rawRecords: unknown[] | null = null;
  let usedFallback = false;

  if (Array.isArray(value)) {
    rawRecords = value;
    usedFallback = true;
  } else if (isPlainObject(value)) {
    unknownFields = pickUnknownFields(value, SEND_JOURNAL_VALUE_KEYS);
    if (Array.isArray(value.records)) {
      rawRecords = value.records;
    } else if (Array.isArray(value.entries)) {
      rawRecords = value.entries;
      usedFallback = true;
    } else if (Array.isArray(value.items)) {
      rawRecords = value.items;
      usedFallback = true;
    }
  }

  if (!rawRecords) {
    warnings.push("Send journal slice did not contain a records array.");
    return {
      sliceFamily: "send-journal",
      schemaVersion,
      knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS["send-journal"],
      adapterVersion: "send-journal-v2-tolerant",
      status: "degraded",
      data: { records: [] },
      unknownFields,
      envelopeUnknownFields,
      warnings,
    };
  }

  const records: AdaptedSendJournalRecord[] = [];
  for (let i = 0; i < rawRecords.length; i += 1) {
    const item = rawRecords[i];
    if (!isPlainObject(item)) continue;
    records.push({
      nonce: asString(item.nonce) ?? `nonce_${i}`,
      agentId: asString(item.agentId) ?? "",
      ...(asString(item.phase) ? { phase: asString(item.phase) } : {}),
      createdAtMs: asNumber(item.createdAtMs),
      firstSentAtMs: asNumber(item.firstSentAtMs),
      failedAtMs: asNumber(item.failedAtMs),
      unknownFields: pickUnknownFields(item, SEND_JOURNAL_RECORD_KEYS),
    });
  }

  const status = resolveAdapterStatus(
    "send-journal",
    schemaVersion,
    hadEnvelope,
    false,
    usedFallback,
    warnings,
  );
  return {
    sliceFamily: "send-journal",
    schemaVersion,
    knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS["send-journal"],
    adapterVersion: "send-journal-v2-tolerant",
    status,
    data: { records },
    unknownFields,
    envelopeUnknownFields,
    warnings,
  };
}

export function adaptGenericSlice(
  rawEnvelope: unknown,
): AdaptedSliceResult<Record<string, unknown>> {
  const { schemaVersion, value, envelopeUnknownFields, hadEnvelope } =
    unpackEnvelope(rawEnvelope);
  const warnings: string[] = [];
  const data = isPlainObject(value) ? { ...value } : { value };
  const status = resolveAdapterStatus(
    "generic",
    schemaVersion,
    hadEnvelope,
    false,
    !isPlainObject(value),
    warnings,
  );
  return {
    sliceFamily: "generic",
    schemaVersion,
    knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS.generic,
    adapterVersion: "generic-passthrough-v1",
    status,
    data,
    unknownFields: { ...data },
    envelopeUnknownFields,
    warnings,
  };
}

export function adaptL0Slice(
  sliceFamily: L0SliceFamily,
  rawEnvelope: unknown,
): AdaptedSliceResult<unknown> {
  switch (sliceFamily) {
    case "roster":
      return adaptRosterSlice(rawEnvelope);
    case "transcript":
      return adaptTranscriptSlice(rawEnvelope);
    case "automations":
      return adaptAutomationsSlice(rawEnvelope);
    case "weekly-usage":
      return adaptWeeklyUsageSlice(rawEnvelope);
    case "host-capabilities":
      return adaptHostCapabilitiesSlice(rawEnvelope);
    case "send-journal":
      return adaptSendJournalSlice(rawEnvelope);
    case "generic":
    default:
      return adaptGenericSlice(rawEnvelope);
  }
}

// ---------------------------------------------------------------------------
// Local non-secret signal readers (Update Marker, Desktop Status, Capabilities, ASAR)
// ---------------------------------------------------------------------------

export interface SelfHealingPathsOptions extends PathResolveOptions {
  /** Override path to Grok Bot `app.asar` bundle for SHA-256 fingerprinting. */
  asarPath?: string;
  /** Override path for the persisted `(appVersion, asarSha256)` cache JSON file. */
  cacheFile?: string;
}

function readJsonFileSafe(filePath: string): unknown | null {
  assertNotForbiddenSecretPath(filePath);
  if (!fs.existsSync(filePath)) return null;
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    return JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
}

function readKblobPayload(filePath: string): { key: string; payload: unknown } | null {
  assertNotForbiddenSecretPath(filePath);
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const nlIdx = raw.indexOf("\n");
    if (nlIdx === -1) return null;
    const keyLine = raw.slice(0, nlIdx).trim();
    const bodyText = raw.slice(nlIdx + 1).trim();
    const parsedKey = JSON.parse(keyLine);
    if (typeof parsedKey !== "string") return null;
    return {
      key: parsedKey,
      payload: JSON.parse(bodyText) as unknown,
    };
  } catch {
    return null;
  }
}

/**
 * Reads `sand-update-apply-marker.json` from Grok Bot App Support directory.
 * Returns `{ present: false }` gracefully when absent or unreadable.
 */
export function readUpdateApplyMarker(
  options?: SelfHealingPathsOptions,
): UpdateMarker {
  const appSupportDir = resolveGrokBotAppSupportDir(options);
  const markerPath = path.join(appSupportDir, "sand-update-apply-marker.json");
  const parsed = readJsonFileSafe(markerPath);
  if (!isPlainObject(parsed)) {
    return { present: false };
  }
  const stagedAtMs = asNumber(parsed.stagedAtMs);
  return {
    present: true,
    phase: asString(parsed.phase) ?? null,
    mechanism: asString(parsed.mechanism) ?? null,
    fromVersion: asString(parsed.fromVersion) ?? null,
    targetVersion: asString(parsed.targetVersion) ?? null,
    attempt: asNumber(parsed.attempt),
    stagedAtMs,
    stagedAt:
      stagedAtMs !== null ? new Date(stagedAtMs).toISOString() : asString(parsed.stagedAt) ?? null,
  };
}

/**
 * Reads `desktop-status.json` to inspect current Electron `appVersion` & process metadata.
 */
export function readDesktopAppStatus(
  options?: SelfHealingPathsOptions,
): DesktopStatus {
  const appSupportDir = resolveGrokBotAppSupportDir(options);
  const statusPath = path.join(appSupportDir, "desktop-status.json");
  const parsed = readJsonFileSafe(statusPath);
  if (!isPlainObject(parsed)) {
    return { present: false, pidAlive: false };
  }
  const pid = asNumber(parsed.pid);
  let pidAlive = false;
  if (pid !== null && pid > 0) {
    try {
      process.kill(pid, 0);
      pidAlive = true;
    } catch {
      pidAlive = false;
    }
  }
  const startedAtMs = asNumber(parsed.startedAtMs);
  return {
    present: true,
    version: asNumber(parsed.version) ?? undefined,
    pid,
    pidAlive,
    appVersion: asString(parsed.appVersion) ?? null,
    startedAtMs,
    startedAt:
      startedAtMs !== null ? new Date(startedAtMs).toISOString() : null,
    signedIn: asBoolean(parsed.signedIn) ?? null,
  };
}

export interface HostCapabilitiesReadResult {
  present: boolean;
  sourceFile: string | null;
  adapted: AdaptedSliceResult<AdaptedHostCapabilitiesData>;
}

/**
 * Reads `connection.last-host-capabilities` from `sand-client-persistence/`
 * (supports both `.blob` unpadded Base32 filename and `.kblob` fallback).
 */
export function readHostCapabilitiesSlice(
  options?: SelfHealingPathsOptions,
): HostCapabilitiesReadResult {
  const persistenceDir = resolveGrokBotPersistenceDir(options);
  const directBlobPath = path.join(
    persistenceDir,
    HOST_CAPABILITIES_BLOB_FILENAME,
  );

  if (fs.existsSync(directBlobPath)) {
    const raw = readJsonFileSafe(directBlobPath);
    if (raw !== null) {
      return {
        present: true,
        sourceFile: directBlobPath,
        adapted: adaptHostCapabilitiesSlice(raw),
      };
    }
  }

  // Fallback scan in case a future Electron version stores it with an account prefix or .kblob
  if (fs.existsSync(persistenceDir)) {
    try {
      const entries = fs.readdirSync(persistenceDir);
      for (const name of entries) {
        const fullPath = path.join(persistenceDir, name);
        if (isForbiddenSecretPath(fullPath)) continue;

        if (name.endsWith(".blob")) {
          const stem = name.slice(0, -".blob".length);
          const decodedKey = decodeBase32Unpadded(stem);
          if (
            decodedKey &&
            decodedKey.toLowerCase().endsWith("connection.last-host-capabilities")
          ) {
            const raw = readJsonFileSafe(fullPath);
            if (raw !== null) {
              return {
                present: true,
                sourceFile: fullPath,
                adapted: adaptHostCapabilitiesSlice(raw),
              };
            }
          }
        } else if (name.endsWith(".kblob")) {
          const parsed = readKblobPayload(fullPath);
          if (
            parsed &&
            parsed.key.toLowerCase().endsWith("connection.last-host-capabilities")
          ) {
            return {
              present: true,
              sourceFile: fullPath,
              adapted: adaptHostCapabilitiesSlice(parsed.payload),
            };
          }
        }
      }
    } catch {
      // Directory unreadable; fall through gracefully
    }
  }

  return {
    present: false,
    sourceFile: null,
    adapted: {
      sliceFamily: "host-capabilities",
      schemaVersion: null,
      knownMaxSchemaVersion: KNOWN_MAX_SCHEMA_VERSIONS["host-capabilities"],
      adapterVersion: "host-capabilities-v2-tolerant",
      status: "degraded",
      data: { capabilities: [] },
      unknownFields: {},
      envelopeUnknownFields: {},
      warnings: ["connection.last-host-capabilities slice not found on disk."],
    },
  };
}

/**
 * Resolves the local Grok Bot `app.asar` path (if present) without ever launching the app.
 */
export function resolveAppAsarPath(
  options?: SelfHealingPathsOptions,
): string | null {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;

  const candidates: string[] = [];
  if (options?.asarPath && options.asarPath.trim()) {
    candidates.push(path.resolve(options.asarPath.trim()));
  }
  if (env.GROKBOT_APP_ASAR_PATH && env.GROKBOT_APP_ASAR_PATH.trim()) {
    candidates.push(path.resolve(env.GROKBOT_APP_ASAR_PATH.trim()));
  }

  if (candidates.length === 0) {
    if (platform === "darwin") {
      candidates.push("/Applications/Grok Bot.app/Contents/Resources/app.asar");
    } else if (platform === "win32") {
      if (env.LOCALAPPDATA) {
        candidates.push(
          path.join(env.LOCALAPPDATA, "Programs", "Grok Bot", "resources", "app.asar"),
        );
      }
    } else {
      candidates.push("/opt/Grok Bot/resources/app.asar");
      candidates.push("/usr/lib/grok-bot/resources/app.asar");
    }
  }

  for (const candidate of candidates) {
    if (isForbiddenSecretPath(candidate)) continue;
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      // Candidate not present
    }
  }
  return null;
}

/**
 * Streams a file through SHA-256 so large Electron `app.asar` bundles do not
 * spike memory.
 */
export async function computeFileSha256(
  filePath: string,
): Promise<string | null> {
  assertNotForbiddenSecretPath(filePath);
  if (!fs.existsSync(filePath)) return null;
  return new Promise<string | null>((resolve) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", () => resolve(null));
  });
}

/**
 * Synchronous chunked SHA-256 computation using a fixed 256 KiB read buffer.
 */
export function computeFileSha256Sync(filePath: string): string | null {
  assertNotForbiddenSecretPath(filePath);
  let fd: number | null = null;
  try {
    fd = fs.openSync(filePath, "r");
    const hash = crypto.createHash("sha256");
    const buf = Buffer.allocUnsafe(256 * 1024);
    let bytesRead = 0;
    do {
      bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
      if (bytesRead > 0) {
        hash.update(buf.subarray(0, bytesRead));
      }
    } while (bytesRead > 0);
    return hash.digest("hex");
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Capability Cache, Upgrade Detection & Per-Capability Graceful Degradation
// ---------------------------------------------------------------------------

export type CapabilityStatus = "healthy" | "degraded" | "unavailable";

export interface CapabilityHealthEntry {
  capability: string;
  status: CapabilityStatus;
  reason?: string;
  schemaVersion?: number | null;
  adapterStatus?: SchemaAdapterStatus;
  lastVerifiedAt: string;
  degradedSince?: string | null;
  failureCount: number;
  metadata?: Record<string, unknown>;
}

export interface CachedProbeRecord {
  value: unknown;
  cachedAt: string;
}

export interface VersionCacheBucket {
  cacheKey: string;
  appVersion: string | null;
  asarSha256: string | null;
  asarPath?: string | null;
  asarMtimeMs?: number | null;
  asarSize?: number | null;
  hostCapabilities: string[];
  capabilities: Record<string, CapabilityHealthEntry>;
  probes: Record<string, CachedProbeRecord>;
  createdAt: string;
  updatedAt: string;
}

export interface SelfHealingCacheFile {
  version: 1;
  activeKey: string | null;
  lastUpdateMarker: UpdateMarker | null;
  buckets: Record<string, VersionCacheBucket>;
}

export interface UpgradeDetectionResult {
  upgradePending: boolean;
  upgradeApplied: boolean;
  asarChanged: boolean;
  capabilitiesDrifted: boolean;
  currentVersion: string | null;
  cachedVersion: string | null;
  fromVersion: string | null;
  targetVersion: string | null;
  direction: "upgrade" | "downgrade" | "same" | "unknown";
  currentAsarSha256: string | null;
  cachedAsarSha256: string | null;
  addedHostCapabilities: string[];
  removedHostCapabilities: string[];
  updateMarker: UpdateMarker;
  warnings: string[];
  recommendedAction: "none" | "invalidate_probe_cache" | "reverify_capabilities";
}

export interface SelfHealingWatchEvent {
  kind: "update-marker" | "host-capabilities" | "desktop-status";
  filename: string | null;
  detectedAt: string;
  detection: UpgradeDetectionResult;
}

export interface SelfHealingSummary {
  overall: CapabilityStatus;
  activeCacheKey: string | null;
  appVersion: string | null;
  asarSha256: string | null;
  hostCapabilities: string[];
  healthyCount: number;
  degradedCount: number;
  unavailableCount: number;
  capabilities: Record<string, CapabilityHealthEntry>;
  lastDetection: UpgradeDetectionResult | null;
}

export interface SelfHealingEngineOptions extends SelfHealingPathsOptions {
  /** Maximum distinct `(appVersion, asarSha256)` cache buckets retained. Defaults to 10. */
  maxCachedBuckets?: number;
  /** Persist cache changes atomically to disk with `0600` perms. Defaults to true. */
  persistCache?: boolean;
}

export function makeVersionCacheKey(
  appVersion: string | null | undefined,
  asarSha256: string | null | undefined,
): string {
  const v = appVersion?.trim() || "unknown";
  const h = asarSha256?.trim() || "unknown";
  return `${v}::${h}`;
}

export class SelfHealingEngine {
  private readonly options: SelfHealingEngineOptions;
  private readonly cacheFilePath: string;
  private readonly maxCachedBuckets: number;
  private readonly persistCache: boolean;
  private cache: SelfHealingCacheFile;
  private lastDetection: UpgradeDetectionResult | null = null;
  private readonly watchers = new Set<{ close(): void }>();

  constructor(options: SelfHealingEngineOptions = {}) {
    this.options = options;
    const paths = resolveAllPaths(options);
    this.cacheFilePath =
      options.cacheFile ?? path.join(paths.linkHome, "self-healing-cache.json");
    this.maxCachedBuckets = Math.max(1, options.maxCachedBuckets ?? 10);
    this.persistCache = options.persistCache ?? true;
    this.cache = this.loadCache();
  }

  private loadCache(): SelfHealingCacheFile {
    const parsed = readJsonFileSafe(this.cacheFilePath);
    if (
      isPlainObject(parsed) &&
      parsed.version === 1 &&
      isPlainObject(parsed.buckets)
    ) {
      return {
        version: 1,
        activeKey: asString(parsed.activeKey) ?? null,
        lastUpdateMarker: isPlainObject(parsed.lastUpdateMarker)
          ? (parsed.lastUpdateMarker as unknown as UpdateMarker)
          : null,
        buckets: parsed.buckets as Record<string, VersionCacheBucket>,
      };
    }
    return {
      version: 1,
      activeKey: null,
      lastUpdateMarker: null,
      buckets: {},
    };
  }

  private saveCache(): void {
    if (!this.persistCache) return;
    this.pruneBuckets();
    writePrivateFileAtomic(
      this.cacheFilePath,
      `${JSON.stringify(this.cache, null, 2)}\n`,
    );
  }

  private pruneBuckets(): void {
    const keys = Object.keys(this.cache.buckets);
    if (keys.length <= this.maxCachedBuckets) return;
    keys.sort((a, b) => {
      if (a === this.cache.activeKey) return 1;
      if (b === this.cache.activeKey) return -1;
      const ta = this.cache.buckets[a]?.updatedAt ?? "";
      const tb = this.cache.buckets[b]?.updatedAt ?? "";
      return ta.localeCompare(tb);
    });
    const toRemove = keys.length - this.maxCachedBuckets;
    for (let i = 0; i < toRemove; i += 1) {
      const k = keys[i];
      if (k !== this.cache.activeKey) {
        delete this.cache.buckets[k];
      }
    }
  }

  private ensureActiveBucket(): VersionCacheBucket {
    if (this.cache.activeKey && this.cache.buckets[this.cache.activeKey]) {
      return this.cache.buckets[this.cache.activeKey];
    }
    const key = makeVersionCacheKey(null, null);
    const now = new Date().toISOString();
    const bucket: VersionCacheBucket = {
      cacheKey: key,
      appVersion: null,
      asarSha256: null,
      hostCapabilities: [],
      capabilities: {},
      probes: {},
      createdAt: now,
      updatedAt: now,
    };
    this.cache.activeKey = key;
    this.cache.buckets[key] = bucket;
    return bucket;
  }

  private resolveCurrentAsarStat(): {
    asarPath: string | null;
    mtimeMs: number | null;
    size: number | null;
  } {
    const asarPath = resolveAppAsarPath(this.options);
    if (!asarPath) {
      return { asarPath: null, mtimeMs: null, size: null };
    }
    try {
      const stat = fs.statSync(asarPath);
      return { asarPath, mtimeMs: stat.mtimeMs, size: stat.size };
    } catch {
      return { asarPath: null, mtimeMs: null, size: null };
    }
  }

  private applyRefreshSignals(
    desktop: DesktopStatus,
    updateMarker: UpdateMarker,
    hostCapsResult: HostCapabilitiesReadResult,
    asarInfo: {
      asarPath: string | null;
      asarSha256: string | null;
      mtimeMs: number | null;
      size: number | null;
    },
  ): UpgradeDetectionResult {
    const previousBucket = this.cache.activeKey
      ? this.cache.buckets[this.cache.activeKey] ?? null
      : null;

    const currentVersion = desktop.appVersion ?? updateMarker.fromVersion ?? null;
    const cachedVersion = previousBucket?.appVersion ?? null;
    const currentAsarSha256 = asarInfo.asarSha256;
    const cachedAsarSha256 = previousBucket?.asarSha256 ?? null;
    const fromVersion = updateMarker.fromVersion ?? cachedVersion;
    const targetVersion = updateMarker.targetVersion ?? null;

    const newKey = makeVersionCacheKey(currentVersion, currentAsarSha256);
    const warnings: string[] = [];

    // Pending Squirrel / Electron update detection
    let upgradePending = false;
    if (updateMarker.present && targetVersion) {
      const cmpTarget = compareSemver(currentVersion ?? fromVersion, targetVersion);
      const phaseLower = (updateMarker.phase ?? "").toLowerCase();
      if (
        (cmpTarget !== null && cmpTarget < 0) ||
        (cmpTarget === null &&
          (currentVersion ?? fromVersion) !== targetVersion)
      ) {
        if (phaseLower !== "applied" && phaseLower !== "completed") {
          upgradePending = true;
          warnings.push(
            `Grok Bot Electron update pending (${fromVersion ?? "unknown"} -> ${targetVersion}, phase: ${updateMarker.phase ?? "staged"}, mechanism: ${updateMarker.mechanism ?? "squirrel"}).`,
          );
        }
      }
    }

    // Live version transition detection
    let direction: UpgradeDetectionResult["direction"] = "unknown";
    let upgradeApplied = false;
    if (cachedVersion && currentVersion) {
      const cmp = compareSemver(cachedVersion, currentVersion);
      if (cmp === 0 || cachedVersion === currentVersion) {
        direction = "same";
      } else if (cmp === -1) {
        direction = "upgrade";
        upgradeApplied = true;
        warnings.push(
          `Detected Electron upgrade from ${cachedVersion} to ${currentVersion}; switching capability cache bucket.`,
        );
      } else if (cmp === 1) {
        direction = "downgrade";
        upgradeApplied = true;
        warnings.push(
          `Detected Electron version change (downgrade) from ${cachedVersion} to ${currentVersion}.`,
        );
      } else if (cachedVersion !== currentVersion) {
        direction = "upgrade";
        upgradeApplied = true;
        warnings.push(
          `Detected Electron version transition from ${cachedVersion} to ${currentVersion}.`,
        );
      }
    } else if (currentVersion) {
      direction = "same";
    }

    const asarChanged = Boolean(
      cachedAsarSha256 &&
        currentAsarSha256 &&
        cachedAsarSha256 !== currentAsarSha256,
    );
    if (asarChanged) {
      warnings.push(
        "Detected app.asar SHA-256 change; cached renderer probes will be refreshed for the new bundle.",
      );
    }

    // Host capabilities diff
    const nextCaps = hostCapsResult.adapted.data.capabilities;
    const prevCapsSet = new Set(previousBucket?.hostCapabilities ?? []);
    const nextCapsSet = new Set(nextCaps);
    const addedHostCapabilities = previousBucket
      ? nextCaps.filter((c) => !prevCapsSet.has(c))
      : [];
    const removedHostCapabilities = previousBucket
      ? (previousBucket.hostCapabilities ?? []).filter((c) => !nextCapsSet.has(c))
      : [];
    const capabilitiesDrifted =
      addedHostCapabilities.length > 0 || removedHostCapabilities.length > 0;

    if (capabilitiesDrifted) {
      warnings.push(
        `Host capabilities changed (+${addedHostCapabilities.length} / -${removedHostCapabilities.length}).`,
      );
    }

    // Activate or create `(appVersion, asarSha256)` cache bucket
    const now = new Date().toISOString();
    let activeBucket = this.cache.buckets[newKey];
    if (!activeBucket) {
      activeBucket = {
        cacheKey: newKey,
        appVersion: currentVersion,
        asarSha256: currentAsarSha256,
        asarPath: asarInfo.asarPath,
        asarMtimeMs: asarInfo.mtimeMs,
        asarSize: asarInfo.size,
        hostCapabilities: nextCaps,
        capabilities: {},
        probes: {},
        createdAt: now,
        updatedAt: now,
      };
      this.cache.buckets[newKey] = activeBucket;
    } else {
      activeBucket.appVersion = currentVersion;
      activeBucket.asarSha256 = currentAsarSha256;
      activeBucket.asarPath = asarInfo.asarPath;
      activeBucket.asarMtimeMs = asarInfo.mtimeMs;
      activeBucket.asarSize = asarInfo.size;
      if (hostCapsResult.present) {
        activeBucket.hostCapabilities = nextCaps;
      }
      activeBucket.updatedAt = now;
    }

    // Track host-capabilities adapter health without affecting other capabilities
    if (hostCapsResult.present) {
      if (hostCapsResult.adapted.status === "degraded") {
        this.recordCapabilityState(
          activeBucket,
          "l0.host_capabilities",
          "degraded",
          hostCapsResult.adapted.warnings.join("; ") ||
            "Host capabilities slice degraded.",
          {
            schemaVersion: hostCapsResult.adapted.schemaVersion,
            adapterStatus: hostCapsResult.adapted.status,
          },
        );
      } else {
        this.recordCapabilityState(
          activeBucket,
          "l0.host_capabilities",
          "healthy",
          undefined,
          {
            schemaVersion: hostCapsResult.adapted.schemaVersion,
            adapterStatus: hostCapsResult.adapted.status,
            metadata: { count: nextCaps.length },
          },
        );
      }
    }

    this.cache.activeKey = newKey;
    this.cache.lastUpdateMarker = updateMarker;
    this.saveCache();

    let recommendedAction: UpgradeDetectionResult["recommendedAction"] = "none";
    if (upgradeApplied || asarChanged) {
      recommendedAction = "invalidate_probe_cache";
    } else if (capabilitiesDrifted || upgradePending) {
      recommendedAction = "reverify_capabilities";
    }

    const result: UpgradeDetectionResult = {
      upgradePending,
      upgradeApplied,
      asarChanged,
      capabilitiesDrifted,
      currentVersion,
      cachedVersion,
      fromVersion,
      targetVersion,
      direction,
      currentAsarSha256,
      cachedAsarSha256,
      addedHostCapabilities,
      removedHostCapabilities,
      updateMarker,
      warnings,
      recommendedAction,
    };
    this.lastDetection = result;
    return result;
  }

  /**
   * Refreshes update marker, desktop version, host capabilities, and `app.asar`
   * SHA-256 fingerprint (reusing cached digest when mtime & size are unchanged).
   */
  async refresh(opts?: {
    forceAsarRehash?: boolean;
  }): Promise<UpgradeDetectionResult> {
    const desktop = readDesktopAppStatus(this.options);
    const updateMarker = readUpdateApplyMarker(this.options);
    const hostCapsResult = readHostCapabilitiesSlice(this.options);
    const statInfo = this.resolveCurrentAsarStat();

    const active = this.cache.activeKey
      ? this.cache.buckets[this.cache.activeKey]
      : null;

    let asarSha256: string | null = null;
    if (statInfo.asarPath) {
      const canReuse =
        !opts?.forceAsarRehash &&
        active &&
        active.asarSha256 &&
        active.asarPath === statInfo.asarPath &&
        active.asarMtimeMs === statInfo.mtimeMs &&
        active.asarSize === statInfo.size;

      asarSha256 = canReuse
        ? active.asarSha256
        : await computeFileSha256(statInfo.asarPath);
    }

    return this.applyRefreshSignals(desktop, updateMarker, hostCapsResult, {
      ...statInfo,
      asarSha256,
    });
  }

  /**
   * Synchronous refresh variant using chunked sync SHA-256 (with mtime+size shortcut).
   */
  refreshSync(opts?: { forceAsarRehash?: boolean }): UpgradeDetectionResult {
    const desktop = readDesktopAppStatus(this.options);
    const updateMarker = readUpdateApplyMarker(this.options);
    const hostCapsResult = readHostCapabilitiesSlice(this.options);
    const statInfo = this.resolveCurrentAsarStat();

    const active = this.cache.activeKey
      ? this.cache.buckets[this.cache.activeKey]
      : null;

    let asarSha256: string | null = null;
    if (statInfo.asarPath) {
      const canReuse =
        !opts?.forceAsarRehash &&
        active &&
        active.asarSha256 &&
        active.asarPath === statInfo.asarPath &&
        active.asarMtimeMs === statInfo.mtimeMs &&
        active.asarSize === statInfo.size;

      asarSha256 = canReuse
        ? active.asarSha256
        : computeFileSha256Sync(statInfo.asarPath);
    }

    return this.applyRefreshSignals(desktop, updateMarker, hostCapsResult, {
      ...statInfo,
      asarSha256,
    });
  }

  /**
   * Watches `sand-update-apply-marker.json`, `desktop-status.json`, and
   * `connection.last-host-capabilities` using zero-polling `fs.watch`.
   */
  watch(
    onEvent: (event: SelfHealingWatchEvent) => void,
    options?: { debounceMs?: number },
  ): { close(): void } {
    const debounceMs = Math.max(20, options?.debounceMs ?? 150);
    const appSupportDir = resolveGrokBotAppSupportDir(this.options);
    const persistenceDir = resolveGrokBotPersistenceDir(this.options);

    const fsWatchers: fs.FSWatcher[] = [];
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    let pendingKind: SelfHealingWatchEvent["kind"] = "update-marker";
    let pendingFile: string | null = null;
    let closed = false;

    const scheduleEmit = (
      kind: SelfHealingWatchEvent["kind"],
      filename: string | null,
    ) => {
      if (closed) return;
      pendingKind = kind;
      pendingFile = filename;
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        debounceTimer = null;
        if (closed) return;
        void this.refresh()
          .then((detection) => {
            if (closed) return;
            onEvent({
              kind: pendingKind,
              filename: pendingFile,
              detectedAt: new Date().toISOString(),
              detection,
            });
          })
          .catch(() => {
            // Never crash watch loop on transient filesystem errors
          });
      }, debounceMs);
      if (typeof debounceTimer.unref === "function") {
        debounceTimer.unref();
      }
    };

    if (fs.existsSync(appSupportDir)) {
      try {
        const w = fs.watch(
          appSupportDir,
          { persistent: false },
          (_eventType, rawName) => {
            const filename = rawName ? String(rawName) : null;
            if (!filename) {
              scheduleEmit("update-marker", null);
              return;
            }
            const lower = filename.toLowerCase();
            if (lower === "sand-update-apply-marker.json") {
              scheduleEmit("update-marker", filename);
            } else if (lower === "desktop-status.json") {
              scheduleEmit("desktop-status", filename);
            }
          },
        );
        w.on("error", () => {
          // Tolerate directory removal/rename without unhandled error event
        });
        fsWatchers.push(w);
      } catch {
        // Ignore watch failure on unsupported filesystems
      }
    }

    if (fs.existsSync(persistenceDir)) {
      try {
        const w = fs.watch(
          persistenceDir,
          { persistent: false },
          (_eventType, rawName) => {
            const filename = rawName ? String(rawName) : null;
            if (!filename) {
              scheduleEmit("host-capabilities", null);
              return;
            }
            if (
              filename === HOST_CAPABILITIES_BLOB_FILENAME ||
              filename.endsWith(".kblob") ||
              filename.endsWith(".blob")
            ) {
              if (filename.endsWith(".blob") && filename !== HOST_CAPABILITIES_BLOB_FILENAME) {
                const decoded = decodeBase32Unpadded(
                  filename.slice(0, -".blob".length),
                );
                if (
                  !decoded ||
                  !decoded.toLowerCase().endsWith("connection.last-host-capabilities")
                ) {
                  return;
                }
              }
              scheduleEmit("host-capabilities", filename);
            }
          },
        );
        w.on("error", () => {
          // Ignore transient watcher errors
        });
        fsWatchers.push(w);
      } catch {
        // Ignore watch failure
      }
    }

    const handle = {
      close: () => {
        if (closed) return;
        closed = true;
        if (debounceTimer) {
          clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        for (const w of fsWatchers) {
          try {
            w.close();
          } catch {
            // Ignore close errors
          }
        }
        fsWatchers.length = 0;
        this.watchers.delete(handle);
      },
    };
    this.watchers.add(handle);
    return handle;
  }

  private recordCapabilityState(
    bucket: VersionCacheBucket,
    capability: string,
    status: CapabilityStatus,
    reason?: string,
    meta?: {
      schemaVersion?: number | null;
      adapterStatus?: SchemaAdapterStatus;
      metadata?: Record<string, unknown>;
    },
  ): CapabilityHealthEntry {
    const now = new Date().toISOString();
    const prev = bucket.capabilities[capability];
    const cleanReason = reason ? sanitizeErrorMessage(reason) : undefined;

    const entry: CapabilityHealthEntry = {
      capability,
      status,
      ...(cleanReason ? { reason: cleanReason } : {}),
      ...(meta?.schemaVersion !== undefined
        ? { schemaVersion: meta.schemaVersion }
        : prev?.schemaVersion !== undefined
          ? { schemaVersion: prev.schemaVersion }
          : {}),
      ...(meta?.adapterStatus !== undefined
        ? { adapterStatus: meta.adapterStatus }
        : prev?.adapterStatus !== undefined
          ? { adapterStatus: prev.adapterStatus }
          : {}),
      lastVerifiedAt: now,
      degradedSince:
        status === "healthy"
          ? null
          : prev?.degradedSince ?? now,
      failureCount:
        status === "healthy" ? 0 : (prev?.failureCount ?? 0) + 1,
      ...(meta?.metadata ? { metadata: meta.metadata } : {}),
    };

    bucket.capabilities[capability] = entry;
    bucket.updatedAt = now;
    return entry;
  }

  markHealthy(
    capability: string,
    meta?: {
      schemaVersion?: number | null;
      adapterStatus?: SchemaAdapterStatus;
      metadata?: Record<string, unknown>;
    },
  ): CapabilityHealthEntry {
    const bucket = this.ensureActiveBucket();
    const entry = this.recordCapabilityState(
      bucket,
      capability,
      "healthy",
      undefined,
      meta,
    );
    this.saveCache();
    return entry;
  }

  markDegraded(
    capability: string,
    reason: string,
    meta?: {
      schemaVersion?: number | null;
      adapterStatus?: SchemaAdapterStatus;
      metadata?: Record<string, unknown>;
    },
  ): CapabilityHealthEntry {
    const bucket = this.ensureActiveBucket();
    const entry = this.recordCapabilityState(
      bucket,
      capability,
      "degraded",
      reason,
      meta,
    );
    this.saveCache();
    return entry;
  }

  markUnavailable(
    capability: string,
    reason: string,
    meta?: { metadata?: Record<string, unknown> },
  ): CapabilityHealthEntry {
    const bucket = this.ensureActiveBucket();
    const entry = this.recordCapabilityState(
      bucket,
      capability,
      "unavailable",
      reason,
      meta,
    );
    this.saveCache();
    return entry;
  }

  getCapabilityHealth(capability: string): CapabilityHealthEntry | null {
    const bucket = this.getActiveBucket();
    return bucket?.capabilities[capability] ?? null;
  }

  isCapabilityHealthy(capability: string): boolean {
    const health = this.getCapabilityHealth(capability);
    return !health || health.status === "healthy";
  }

  /**
   * Executes a capability operation with isolated per-capability graceful
   * degradation: failures degrade ONLY the specified capability and return
   * the safe fallback value without crashing unrelated capabilities.
   */
  async runWithDegradation<T>(
    capability: string,
    fn: () => T | Promise<T>,
    fallback: T,
  ): Promise<{ ok: boolean; degraded: boolean; value: T; reason?: string }> {
    try {
      const value = await fn();
      this.markHealthy(capability);
      return { ok: true, degraded: false, value };
    } catch (err) {
      const reason = sanitizeErrorMessage(err);
      this.markDegraded(capability, reason);
      return { ok: false, degraded: true, value: fallback, reason };
    }
  }

  /**
   * Runs the version-tolerant L0 schema adapter and records isolated health
   * telemetry for the specified capability.
   */
  adaptAndTrack<T>(
    capability: string,
    sliceFamily: L0SliceFamily,
    rawEnvelope: unknown,
  ): AdaptedSliceResult<T> {
    const adapted = adaptL0Slice(sliceFamily, rawEnvelope) as AdaptedSliceResult<T>;
    if (adapted.status === "degraded") {
      this.markDegraded(
        capability,
        adapted.warnings.join("; ") || `L0 slice "${sliceFamily}" degraded.`,
        {
          schemaVersion: adapted.schemaVersion,
          adapterStatus: adapted.status,
          metadata: { unknownFieldCount: Object.keys(adapted.unknownFields).length },
        },
      );
    } else {
      this.markHealthy(capability, {
        schemaVersion: adapted.schemaVersion,
        adapterStatus: adapted.status,
        metadata: {
          warningCount: adapted.warnings.length,
          unknownFieldCount: Object.keys(adapted.unknownFields).length,
        },
      });
    }
    return adapted;
  }

  /**
   * Reads a cached probe result (e.g., L4 duck-typed store discovery) scoped
   * strictly to the active `(appVersion, asarSha256)` cache bucket.
   */
  getCachedProbe<T>(probeKey: string): T | null {
    const bucket = this.getActiveBucket();
    if (!bucket || !(probeKey in bucket.probes)) return null;
    return bucket.probes[probeKey].value as T;
  }

  /**
   * Stores a probe result scoped strictly to the active `(appVersion, asarSha256)` bucket.
   */
  setCachedProbe<T>(probeKey: string, value: T): void {
    const bucket = this.ensureActiveBucket();
    const now = new Date().toISOString();
    bucket.probes[probeKey] = { value, cachedAt: now };
    bucket.updatedAt = now;
    this.saveCache();
  }

  /**
   * Clears cached probes in the active bucket (e.g., after partial probe failure).
   */
  invalidateActiveProbes(): void {
    const bucket = this.getActiveBucket();
    if (!bucket) return;
    bucket.probes = {};
    bucket.updatedAt = new Date().toISOString();
    this.saveCache();
  }

  getActiveBucket(): VersionCacheBucket | null {
    if (!this.cache.activeKey) return null;
    return this.cache.buckets[this.cache.activeKey] ?? null;
  }

  getCacheSnapshot(): SelfHealingCacheFile {
    return structuredClone(this.cache);
  }

  getSummary(): SelfHealingSummary {
    const bucket = this.getActiveBucket();
    const capabilities = bucket ? { ...bucket.capabilities } : {};
    let healthyCount = 0;
    let degradedCount = 0;
    let unavailableCount = 0;
    for (const entry of Object.values(capabilities)) {
      if (entry.status === "healthy") healthyCount += 1;
      else if (entry.status === "degraded") degradedCount += 1;
      else unavailableCount += 1;
    }

    let overall: CapabilityStatus = "healthy";
    if (unavailableCount > 0 && healthyCount === 0 && degradedCount === 0) {
      overall = "unavailable";
    } else if (degradedCount > 0 || unavailableCount > 0) {
      overall = "degraded";
    }

    return {
      overall,
      activeCacheKey: this.cache.activeKey,
      appVersion: bucket?.appVersion ?? null,
      asarSha256: bucket?.asarSha256 ?? null,
      hostCapabilities: bucket?.hostCapabilities ?? [],
      healthyCount,
      degradedCount,
      unavailableCount,
      capabilities,
      lastDetection: this.lastDetection,
    };
  }

  close(): void {
    for (const watcher of Array.from(this.watchers)) {
      watcher.close();
    }
    this.watchers.clear();
  }
}
