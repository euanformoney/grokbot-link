/*
 * Copyright 2026 euanformoney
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
 * Dry-run read-only diagnostic CLI (`grokbot-link doctor [--fix] [--json]`).
 *
 * Verifies runtime prerequisites, Grok Bot's 22 non-secret `.kblob`/`.blob`
 * persistence slices, `local-exec-daemon` PID liveness, staged Squirrel
 * updates, `webhooks.json` format (catching mistaken `whsec_` secrets on
 * `api2.cursor.sh` Routine Webhooks), unauthenticated `127.0.0.1:9333` CDP
 * exposure, SQLite WAL health, `api-tokens.json` `0600` permissions, stale
 * `api-endpoint.json` files, and `GROKBOT_DROPBOX_DIR` writability.
 *
 * Safety invariants:
 * - Default mode is strictly read-only dry-run (creates/modifies zero files).
 * - `--fix` ONLY repairs safe local grokbot-link directories, file permissions,
 *   SQLite WAL setup, and stale `api-endpoint.json` files.
 * - NEVER touches Grok Bot chats, settings, persistence files, or secrets.
 * - NEVER prints raw Bearer tokens, API keys, or password hashes.
 */

import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_CONFIG,
  ensurePrivateDir,
  isForbiddenSecretPath,
  loadConfig,
  resolveAllPaths,
  type GrokBotLinkConfig,
  type PathResolveOptions,
  type ResolvedPaths,
} from "../core/config.js";
import { ControlPlaneDb } from "../core/db.js";
import { sanitizeErrorMessage } from "../core/errors.js";
import { QuotaGuard } from "../core/quota-guard.js";
import {
  L0PersistenceTransport,
  parseBlobFile,
  type ParsedBlob,
} from "../transports/l0-persistence.js";
import type {
  DaemonStatus,
  DesktopStatus,
  UpdateMarker,
  UsageSnapshot,
  WebhookAuthMode,
} from "../transports/types.js";

export type DoctorSeverity = "ok" | "info" | "warn" | "error";

export type DoctorCategory =
  | "runtime"
  | "grokbot"
  | "security"
  | "webhooks"
  | "storage"
  | "control-plane"
  | "transports";

export interface DoctorCheckResult {
  id: string;
  category: DoctorCategory;
  title: string;
  status: DoctorSeverity;
  summary: string;
  details?: Record<string, unknown>;
  fixable?: boolean;
  fixed?: boolean;
  fixNote?: string;
  remediation?: string;
}

export interface DoctorFixAction {
  checkId: string;
  target: string;
  action: string;
  applied: boolean;
  error?: string;
}

export interface DoctorSummaryCounts {
  ok: number;
  info: number;
  warn: number;
  error: number;
  fixable: number;
  fixed: number;
}

export interface DoctorMetrics {
  nodeVersion: string;
  platform: NodeJS.Platform;
  arch: string;
  durationMs: number;
  botsCount: number;
  groupsCount: number;
  routinesCount: number;
  enabledRoutinesCount: number;
  persistenceFilesCount: number;
  detectedSliceFamilies: number;
  knownSliceFamilies: number;
  usagePercentUsed: number | null;
  usageBudgetStatus: string;
  daemonAlive: boolean;
  updateStaged: boolean;
  cdpPort9333Open: boolean;
  webhookAliasCount: number;
  activeTokenCount: number;
}

export interface DoctorReport {
  ok: boolean;
  dryRun: boolean;
  timestamp: string;
  version: string;
  summary: DoctorSummaryCounts;
  metrics: DoctorMetrics;
  checks: DoctorCheckResult[];
  fixesApplied: DoctorFixAction[];
  safetyGuarantees: {
    readOnlyGrokBot: true;
    secretsTouched: false;
    focusStolen: false;
    openDebugPortsCreated: 0;
  };
}

export interface DoctorOptions {
  fix?: boolean;
  pathOptions?: PathResolveOptions;
  nodeVersion?: string;
  cdpHost?: string;
  cdpPort?: number;
  cdpTimeoutMs?: number;
  skipCdpProbe?: boolean;
}

export interface DoctorCliIo {
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  pathOptions?: PathResolveOptions;
  cdpHost?: string;
  cdpPort?: number;
  skipCdpProbe?: boolean;
}

export interface PersistenceSliceDescriptor {
  id: string;
  ext: "kblob" | "blob" | "marker";
  core: boolean;
  description: string;
}

/**
 * The 22 documented non-secret Grok Bot persistence slice families under
 * `sand-client-persistence/`. Strictly excludes all secret/credential artifacts.
 */
export const KNOWN_PERSISTENCE_SLICES: readonly PersistenceSliceDescriptor[] = [
  { id: "roster.last-roster", ext: "kblob", core: true, description: "Bot roster & unread/awaiting state" },
  { id: "transcript.replicas.*", ext: "kblob", core: true, description: "Per-bot ordered message transcripts" },
  { id: "automations.last-listed", ext: "kblob", core: true, description: "Routines & schedules inventory" },
  { id: "weekly-usage.cache", ext: "kblob", core: true, description: "Shared weekly quota usage cache" },
  { id: "send-journal", ext: "kblob", core: false, description: "In-flight & stuck send journal" },
  { id: "connection.last-host-capabilities", ext: "blob", core: false, description: "Host protocol capability flags" },
  { id: "experiments.last-latched-gates", ext: "blob", core: false, description: "Latched feature gates" },
  { id: "ui-agent-refs", ext: "kblob", core: false, description: "Pinned bots & library page pins" },
  { id: "selection.last-agent", ext: "kblob", core: false, description: "Last selected active bot" },
  { id: "mcp.connected-app-count", ext: "kblob", core: false, description: "Connected MCP app count" },
  { id: "mcp.connect-logos", ext: "blob", core: false, description: "Connector catalog metadata" },
  { id: "voice-call.*", ext: "blob", core: false, description: "Active/recent voice session refs" },
  { id: "composer-drafts.*", ext: "blob", core: false, description: "Unsent composer drafts" },
  { id: "bot.*.export-policy", ext: "kblob", core: false, description: "Per-bot export/sharing policy" },
  { id: "transcript.image-sizes", ext: "kblob", core: false, description: "Cached image geometry index" },
  { id: "client-meta.account-slot", ext: "blob", core: false, description: "Active account slot identifier" },
  { id: "ui-layout", ext: "blob", core: false, description: "Desktop UI layout preferences" },
  { id: "sidebar.last-sections", ext: "blob", core: false, description: "Sidebar section state" },
  { id: "usage.section-offer", ext: "blob", core: false, description: "Usage section offer metadata" },
  { id: "first-run.*", ext: "blob", core: false, description: "First-run onboarding flags" },
  { id: "quick-chat-card.dismissal", ext: "blob", core: false, description: "Quick chat card dismissal state" },
  { id: ".migrated-from-local-storage", ext: "marker", core: false, description: "Persistence migration sentinel" },
];

const EXPECTED_SQLITE_TABLES: readonly string[] = [
  "runs",
  "idempotency_keys",
  "run_events",
  "x_search_spend",
  "callback_tokens",
];

const VALID_WEBHOOK_AUTH_MODES: ReadonlySet<string> = new Set<WebhookAuthMode>([
  "bearer",
  "standard-webhooks",
  "hmac-hex",
]);

const LOOPBACK_URL_HOSTS: ReadonlySet<string> = new Set([
  "127.0.0.1",
  "localhost",
  "::1",
  "[::1]",
]);

const MIN_NODE_MAJOR = 22;
const MIN_NODE_MINOR = 13;
const DEFAULT_CDP_HOST = "127.0.0.1";
const DEFAULT_CDP_PORT = 9333;
const DEFAULT_CDP_TIMEOUT_MS = 350;
const DAEMON_STALE_HEARTBEAT_MS = 10 * 60_000;

function readPackageVersion(): string {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const pkgPath = path.resolve(here, "..", "..", "package.json");
    const parsed = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
      version?: unknown;
    };
    return typeof parsed.version === "string" && parsed.version.trim()
      ? parsed.version.trim()
      : "0.1.0";
  } catch {
    return "0.1.0";
  }
}

function parseSemverTuple(raw: string): [number, number, number] | null {
  const clean = raw.trim().replace(/^v/i, "");
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(clean);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function isNodeVersionSupported(rawVersion: string): boolean {
  const parsed = parseSemverTuple(rawVersion);
  if (!parsed) return false;
  const [major, minor] = parsed;
  if (major > MIN_NODE_MAJOR) return true;
  if (major === MIN_NODE_MAJOR && minor >= MIN_NODE_MINOR) return true;
  return false;
}

function isPidAlive(pid: number | null | undefined): boolean {
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    return code === "EPERM";
  }
}

function isPathInsideOrEqual(candidate: string, ancestor: string): boolean {
  const resolvedCandidate = path.resolve(candidate);
  const resolvedAncestor = path.resolve(ancestor);
  const rel = path.relative(resolvedAncestor, resolvedCandidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Hard safety boundary for `--fix`: refuses any mutation targeting forbidden
 * secret paths or ANY path inside Grok Bot's own directories.
 */
function assertSafeLocalFixTarget(targetPath: string, paths: ResolvedPaths): void {
  if (isForbiddenSecretPath(targetPath)) {
    throw new Error("Refused to modify a forbidden secret path.");
  }
  const protectedDirs = [
    paths.grokBotAppSupportDir,
    paths.grokBotPersistenceDir,
    paths.grokBotUserDir,
  ];
  for (const dir of protectedDirs) {
    if (dir && isPathInsideOrEqual(targetPath, dir)) {
      throw new Error(
        "Refused to modify a path inside Grok Bot's application or persistence directory.",
      );
    }
  }
}

function formatModeOctal(mode: number): string {
  return `0${(mode & 0o777).toString(8).padStart(3, "0")}`;
}

function readPosixMode(targetPath: string): number | null {
  if (process.platform === "win32") return null;
  try {
    return fs.statSync(targetPath).mode & 0o777;
  } catch {
    return null;
  }
}

function applySafeChmod(
  targetPath: string,
  mode: number,
  paths: ResolvedPaths,
): { applied: boolean; error?: string } {
  if (process.platform === "win32") {
    return { applied: false, error: "POSIX chmod skipped on Windows" };
  }
  try {
    assertSafeLocalFixTarget(targetPath, paths);
    fs.chmodSync(targetPath, mode);
    return { applied: true };
  } catch (err) {
    return { applied: false, error: sanitizeErrorMessage(err) };
  }
}

/**
 * Maps a decoded `.blob`/`.kblob` key string onto one of the 22 known
 * non-secret Grok Bot persistence slice families (or returns `null` if unknown).
 */
export function classifyPersistenceSlice(decodedKey: string): string | null {
  if (!decodedKey || typeof decodedKey !== "string") return null;

  let suffix = decodedKey.trim();
  if (suffix === ".migrated-from-local-storage") {
    return ".migrated-from-local-storage";
  }

  if (suffix.startsWith("sand.client.slice.")) {
    suffix = suffix.slice("sand.client.slice.".length);
  }
  if (suffix.startsWith("account.")) {
    const nextDot = suffix.indexOf(".", "account.".length);
    if (nextDot !== -1) {
      suffix = suffix.slice(nextDot + 1);
    }
  }

  const exactMatches: readonly string[] = [
    "roster.last-roster",
    "automations.last-listed",
    "weekly-usage.cache",
    "send-journal",
    "connection.last-host-capabilities",
    "experiments.last-latched-gates",
    "ui-agent-refs",
    "selection.last-agent",
    "mcp.connected-app-count",
    "mcp.connect-logos",
    "transcript.image-sizes",
    "client-meta.account-slot",
    "ui-layout",
    "sidebar.last-sections",
    "usage.section-offer",
    "quick-chat-card.dismissal",
  ];

  for (const exact of exactMatches) {
    if (suffix === exact || suffix.endsWith(`.${exact}`)) {
      return exact;
    }
  }

  if (
    suffix.startsWith("transcript.replicas.") ||
    suffix.includes(".transcript.replicas.")
  ) {
    return "transcript.replicas.*";
  }
  if (suffix.startsWith("voice-call.") || suffix.includes(".voice-call.")) {
    return "voice-call.*";
  }
  if (
    suffix.startsWith("composer-drafts.") ||
    suffix.includes(".composer-drafts.")
  ) {
    return "composer-drafts.*";
  }
  if (suffix.startsWith("first-run.") || suffix.includes(".first-run.")) {
    return "first-run.*";
  }
  if (
    suffix === "bot-templates.export-policy" ||
    suffix.endsWith(".export-policy") ||
    /(?:^|\.)bot\.[^.]+\.export-policy$/.test(suffix)
  ) {
    return "bot.*.export-policy";
  }

  return null;
}

function summarizeUnknownSliceName(decodedKey: string): string {
  let suffix = decodedKey.trim();
  if (suffix.startsWith("sand.client.slice.")) {
    suffix = suffix.slice("sand.client.slice.".length);
  }
  if (suffix.startsWith("account.")) {
    const nextDot = suffix.indexOf(".", "account.".length);
    if (nextDot !== -1) {
      suffix = suffix.slice(nextDot + 1);
    }
  }
  return suffix.slice(0, 64);
}

function classifyTokenPrefix(rawToken: string): string {
  const trimmed = rawToken.trim();
  if (!trimmed) return "empty";
  if (trimmed.startsWith("crsr_")) return "crsr_*";
  if (trimmed.startsWith("whsec_")) return "whsec_*";
  if (trimmed.startsWith("gb_live_")) return "gb_live_*";
  if (trimmed.startsWith("xai-")) return "xai-*";
  return "other";
}

function isPlaceholderToken(rawToken: string): boolean {
  const upper = rawToken.trim().toUpperCase();
  return (
    upper.includes("EXAMPLE") ||
    upper.includes("REPLACE_WITH") ||
    upper.includes("YOUR_KEY") ||
    upper.includes("PLACEHOLDER") ||
    upper === "CHANGEME"
  );
}

function isRoutineWebhookUrl(parsed: URL): boolean {
  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.toLowerCase();
  return (
    host === "api2.cursor.sh" ||
    pathname.includes("/automations/webhook/")
  );
}

async function probeTcpPort(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<{ open: boolean; latencyMs: number; errorCode?: string }> {
  const started = Date.now();
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    const finish = (open: boolean, errorCode?: string) => {
      if (settled) return;
      settled = true;
      try {
        socket.removeAllListeners();
        socket.destroy();
      } catch {
        // Ignore teardown errors
      }
      resolve({
        open,
        latencyMs: Math.max(0, Date.now() - started),
        ...(errorCode ? { errorCode } : {}),
      });
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false, "ETIMEDOUT"));
    socket.once("error", (err: NodeJS.ErrnoException) =>
      finish(false, err.code ?? "ERROR"),
    );

    try {
      socket.connect(port, host);
    } catch (err) {
      finish(false, (err as NodeJS.ErrnoException)?.code ?? "ERROR");
    }
  });
}

function findNearestExistingAncestor(targetPath: string): string | null {
  let current = path.resolve(targetPath);
  while (true) {
    if (fs.existsSync(current)) return current;
    const parent = path.dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

function checkNodeRuntime(nodeVersion: string): DoctorCheckResult {
  const supported = isNodeVersionSupported(nodeVersion);
  let sqliteAvailable = false;
  let sqliteError: string | undefined;

  try {
    const memDb = new DatabaseSync(":memory:");
    const row = memDb.prepare("SELECT sqlite_version() AS ver").get() as
      | { ver?: string }
      | undefined;
    sqliteAvailable = typeof row?.ver === "string" && row.ver.length > 0;
    memDb.close();
  } catch (err) {
    sqliteError = sanitizeErrorMessage(err);
  }

  if (!supported) {
    return {
      id: "node-version",
      category: "runtime",
      title: "Node.js Runtime (>=22.13) & node:sqlite",
      status: "error",
      summary: `Node.js v${nodeVersion} is unsupported; requires >=${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0.`,
      details: {
        detectedVersion: nodeVersion,
        minimumVersion: `${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0`,
        sqliteAvailable,
      },
      remediation: "Upgrade to Node.js 22.13+ or 24+ (LTS) for native node:sqlite support.",
    };
  }

  if (!sqliteAvailable) {
    return {
      id: "node-version",
      category: "runtime",
      title: "Node.js Runtime (>=22.13) & node:sqlite",
      status: "error",
      summary: `Node.js v${nodeVersion} detected, but built-in node:sqlite failed to initialize.`,
      details: {
        detectedVersion: nodeVersion,
        sqliteAvailable: false,
        error: sqliteError ?? "node:sqlite unavailable",
      },
      remediation: "Use an official Node.js >=22.13 build with built-in SQLite enabled.",
    };
  }

  return {
    id: "node-version",
    category: "runtime",
    title: "Node.js Runtime (>=22.13) & node:sqlite",
    status: "ok",
    summary: `Node.js v${nodeVersion} (>=${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0) with native node:sqlite ready.`,
    details: {
      detectedVersion: nodeVersion,
      minimumVersion: `${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0`,
      sqliteAvailable: true,
      platform: process.platform,
      arch: process.arch,
    },
  };
}

interface PersistenceCheckBundle {
  persistenceCheck: DoctorCheckResult;
  quotaCheck: DoctorCheckResult;
  daemonCheck: DoctorCheckResult;
  updateMarkerCheck: DoctorCheckResult;
  metrics: {
    botsCount: number;
    groupsCount: number;
    routinesCount: number;
    enabledRoutinesCount: number;
    persistenceFilesCount: number;
    detectedSliceFamilies: number;
    usagePercentUsed: number | null;
    usageBudgetStatus: string;
    daemonAlive: boolean;
    updateStaged: boolean;
  };
}

function checkGrokBotSurface(
  paths: ResolvedPaths,
  config: GrokBotLinkConfig,
): PersistenceCheckBundle {
  const l0 = new L0PersistenceTransport({
    appSupportDir: paths.grokBotAppSupportDir,
    persistenceDir: paths.grokBotPersistenceDir,
    dotDir: paths.grokBotUserDir,
    warnAtPercent: config.quota.warnAtPercent,
    blockAtPercent: config.quota.blockNonCriticalAtPercent,
  });

  const persistenceDirExists = fs.existsSync(paths.grokBotPersistenceDir);
  let kblobFiles = 0;
  let blobFiles = 0;
  let decodeErrors = 0;
  let skippedForbiddenFiles = 0;
  let hasMigrationMarker = false;
  let transcriptReplicaCount = 0;
  const detectedFamilySet = new Set<string>();
  const unknownFamilies = new Set<string>();

  if (persistenceDirExists) {
    let entries: string[] = [];
    try {
      entries = fs.readdirSync(paths.grokBotPersistenceDir);
    } catch {
      entries = [];
    }

    for (const entry of entries) {
      const fullPath = path.join(paths.grokBotPersistenceDir, entry);
      if (isForbiddenSecretPath(fullPath)) {
        skippedForbiddenFiles += 1;
        continue;
      }
      if (entry === ".migrated-from-local-storage") {
        hasMigrationMarker = true;
        detectedFamilySet.add(".migrated-from-local-storage");
        continue;
      }
      if (!entry.endsWith(".kblob") && !entry.endsWith(".blob")) {
        continue;
      }
      if (entry.endsWith(".kblob")) kblobFiles += 1;
      if (entry.endsWith(".blob")) blobFiles += 1;

      let parsed: ParsedBlob | null = null;
      try {
        parsed = parseBlobFile(fullPath);
      } catch {
        decodeErrors += 1;
        continue;
      }
      if (!parsed) {
        decodeErrors += 1;
        continue;
      }

      const family = classifyPersistenceSlice(parsed.key);
      if (family) {
        detectedFamilySet.add(family);
        if (family === "transcript.replicas.*") {
          transcriptReplicaCount += 1;
        }
      } else {
        unknownFamilies.add(summarizeUnknownSliceName(parsed.key));
      }
    }
  }

  const roster = l0.readRoster({ includeHidden: true, includeArchived: true });
  const routines = l0.readRoutines();
  const usage: UsageSnapshot = l0.readWeeklyUsage();
  const inbox = l0.readPermissionInbox();
  const sendJournal = l0.readSendJournal();
  const desktop: DesktopStatus = l0.readDesktopStatus();
  const daemon: DaemonStatus = l0.readDaemonStatus();
  const updateMarker: UpdateMarker = l0.readUpdateMarker();
  const telemetry = l0.readRuntimeTelemetry();

  const totalBlobFiles = kblobFiles + blobFiles + (hasMigrationMarker ? 1 : 0);
  const groupsCount = roster.bots.filter((b) => b.isGroup).length;
  const enabledRoutinesCount = routines.routines.filter((r) => r.isEnabled).length;
  const awaitingCount = roster.bots.filter((b) => b.awaitingUserResponse).length;

  const missingCoreFamilies = KNOWN_PERSISTENCE_SLICES.filter(
    (s) => s.core && !detectedFamilySet.has(s.id),
  ).map((s) => s.id);

  let persistenceStatus: DoctorSeverity = "ok";
  let persistenceSummary: string;
  let persistenceRemediation: string | undefined;

  if (!persistenceDirExists) {
    persistenceStatus = "warn";
    persistenceSummary = `Grok Bot persistence directory not found at ${paths.grokBotPersistenceDir}.`;
    persistenceRemediation =
      "Install/launch Grok Bot desktop once, or set GROKBOT_PERSISTENCE_DIR if stored in a custom location. L1 webhooks and L3 x_search can still run independently.";
  } else if (kblobFiles + blobFiles === 0) {
    persistenceStatus = "warn";
    persistenceSummary = `Persistence directory exists but contains 0 readable .kblob/.blob files.`;
    persistenceRemediation =
      "Sign in to Grok Bot desktop so local slices populate, or verify GROKBOT_PERSISTENCE_DIR.";
  } else if (missingCoreFamilies.length > 0 && roster.total === 0) {
    persistenceStatus = "warn";
    persistenceSummary = `Decoded ${kblobFiles} .kblob + ${blobFiles} .blob files (${detectedFamilySet.size}/${KNOWN_PERSISTENCE_SLICES.length} non-secret slice families), but core slices are missing: ${missingCoreFamilies.join(", ")}.`;
    persistenceRemediation =
      "Open Grok Bot desktop once to refresh local persistence slices.";
  } else {
    const usageLabel =
      usage.percentUsed !== null ? `${usage.percentUsed.toFixed(1)}% used` : "cache unavailable";
    const extras: string[] = [];
    if (inbox.pendingCount > 0) {
      extras.push(`${inbox.pendingCount} pending inbox`);
    }
    if (sendJournal.stuckCount > 0) {
      extras.push(`${sendJournal.stuckCount} stuck send-journal`);
    }
    if (decodeErrors > 0) {
      extras.push(`${decodeErrors} decode error(s)`);
    }
    const extraSuffix = extras.length > 0 ? ` (${extras.join(", ")})` : "";
    persistenceSummary =
      `Decoded ${detectedFamilySet.size}/${KNOWN_PERSISTENCE_SLICES.length} non-secret slice families (${kblobFiles} .kblob, ${blobFiles} .blob): ` +
      `${roster.total} bots (${groupsCount} groups), ${routines.total} routines (${enabledRoutinesCount} enabled), usage cache ${usageLabel}${extraSuffix}.`;
    if (decodeErrors > 0) {
      persistenceStatus = "warn";
    }
  }

  const persistenceCheck: DoctorCheckResult = {
    id: "grokbot-persistence",
    category: "grokbot",
    title: "Grok Bot Persistence & 22 Non-Secret Slices (L0)",
    status: persistenceStatus,
    summary: persistenceSummary,
    details: {
      persistenceDir: paths.grokBotPersistenceDir,
      exists: persistenceDirExists,
      filesScanned: totalBlobFiles,
      kblobFiles,
      blobFiles,
      hasMigrationMarker,
      decodeErrors,
      skippedForbiddenFiles,
      knownSliceFamilies: KNOWN_PERSISTENCE_SLICES.length,
      detectedSliceFamilies: detectedFamilySet.size,
      detectedFamilies: [...detectedFamilySet].sort(),
      missingCoreFamilies,
      unknownFamilies: [...unknownFamilies].sort(),
      transcriptReplicaCount,
      botsCount: roster.total,
      groupsCount,
      awaitingUserResponseCount: awaitingCount,
      routinesCount: routines.total,
      enabledRoutinesCount,
      routinesWriterVersion: routines.writerVersion,
      permissionInboxPendingCount: inbox.pendingCount,
      sendJournalActiveCount: sendJournal.activeCount,
      sendJournalStuckCount: sendJournal.stuckCount,
      desktopAppVersion: desktop.appVersion ?? null,
      desktopPidAlive: desktop.pidAlive,
      desktopSignedIn: desktop.signedIn ?? null,
      hostCapabilitiesCount: telemetry.hostCapabilities.length,
      connectedAppCount: telemetry.connectedAppCount,
      usageCacheAvailable: usage.source !== "unavailable",
    },
    ...(persistenceRemediation ? { remediation: persistenceRemediation } : {}),
  };

  // Quota guard / weekly-usage.cache check
  const quotaGuard = new QuotaGuard(config.quota);
  const quotaCheckRes = quotaGuard.checkDispatch(usage);
  let quotaStatus: DoctorSeverity = "ok";
  let quotaSummary: string;
  let quotaRemediation: string | undefined;

  if (usage.source === "unavailable") {
    quotaStatus = "info";
    quotaSummary = "Weekly usage cache (weekly-usage.cache) not present yet; QuotaGuard is armed and waiting for usage telemetry.";
  } else if (usage.wouldRefuseSend || quotaCheckRes.budgetStatus === "blocked") {
    quotaStatus = "warn";
    const pct = usage.percentUsed !== null ? `${usage.percentUsed.toFixed(1)}%` : "unknown%";
    const resetText =
      usage.hoursUntilReset !== null ? `, resets in ~${usage.hoursUntilReset.toFixed(1)}h` : "";
    quotaSummary = `Weekly quota ${pct} used (status: blocked, wouldRefuseSend=${usage.wouldRefuseSend}${resetText}). Non-critical dispatches will be circuit-broken.`;
    quotaRemediation =
      "Wait for weekly reset, use critical=true only for urgent runs, or route X queries via L3 x_search API (XAI_API_KEY).";
  } else if (quotaCheckRes.budgetStatus === "warn" || usage.stale) {
    quotaStatus = "warn";
    const pct = usage.percentUsed !== null ? `${usage.percentUsed.toFixed(1)}%` : "unknown%";
    const resetText =
      usage.hoursUntilReset !== null ? `, resets in ~${usage.hoursUntilReset.toFixed(1)}h` : "";
    quotaSummary = `Weekly quota ${pct} used (${usage.stale ? "cache stale" : "above warn threshold"}${resetText}).`;
  } else {
    const pct = usage.percentUsed !== null ? `${usage.percentUsed.toFixed(1)}%` : "unknown%";
    const rem = usage.remainingPercent !== null ? `${usage.remainingPercent.toFixed(1)}% remaining` : "";
    const resetText =
      usage.hoursUntilReset !== null ? `, resets in ~${usage.hoursUntilReset.toFixed(1)}h` : "";
    quotaSummary = `Weekly quota healthy: ${pct} used (${rem}${resetText}${usage.planLabel ? `, plan: ${usage.planLabel}` : ""}).`;
  }

  const quotaCheck: DoctorCheckResult = {
    id: "quota-guard",
    category: "grokbot",
    title: "Weekly Usage Cache & Quota Guard",
    status: quotaStatus,
    summary: quotaSummary,
    details: {
      source: usage.source,
      planLabel: usage.planLabel ?? null,
      percentUsed: usage.percentUsed,
      remainingPercent: usage.remainingPercent,
      hoursUntilReset: usage.hoursUntilReset,
      wouldRefuseSend: usage.wouldRefuseSend,
      prepaidBalanceCents: usage.prepaidBalanceCents ?? null,
      stale: Boolean(usage.stale),
      budgetStatus: quotaCheckRes.budgetStatus,
      warnAtPercent: config.quota.warnAtPercent,
      blockNonCriticalAtPercent: config.quota.blockNonCriticalAtPercent,
      maxXSearchSpendUsdPerDay: config.quota.maxXSearchSpendUsdPerDay,
    },
    ...(quotaRemediation ? { remediation: quotaRemediation } : {}),
  };

  // local-exec-daemon PID liveness check
  let daemonStatus: DoctorSeverity;
  let daemonSummary: string;
  let daemonRemediation: string | undefined;

  if (!daemon.present) {
    daemonStatus = "info";
    daemonSummary = `local-exec-daemon.json not found under ${paths.grokBotUserDir}; local Dropbox handoff inactive until Grok Bot starts its local daemon.`;
    daemonRemediation =
      "Launch Grok Bot desktop (with local execution enabled) if you want cloud bots to write directly to GROKBOT_DROPBOX_DIR.";
  } else if (!daemon.alive) {
    daemonStatus = "warn";
    daemonSummary = `local-exec-daemon PID ${daemon.pid ?? "unknown"} is NOT alive (stale status file).`;
    daemonRemediation =
      "Local-Host Dropbox delivery requires Grok Bot's local-exec-daemon to be running. L0 read-only cache and optional HTTPS callback relay remain available.";
  } else if (
    daemon.servingAgeMs !== null &&
    daemon.servingAgeMs !== undefined &&
    daemon.servingAgeMs > DAEMON_STALE_HEARTBEAT_MS
  ) {
    daemonStatus = "warn";
    daemonSummary = `local-exec-daemon PID ${daemon.pid} is alive, but last heartbeat was ${Math.round(daemon.servingAgeMs / 60_000)}m ago.`;
  } else {
    const ageLabel =
      daemon.servingAgeMs !== null && daemon.servingAgeMs !== undefined
        ? `${Math.round(daemon.servingAgeMs / 1000)}s ago`
        : "unknown";
    daemonSummary =
      `local-exec-daemon alive (PID ${daemon.pid}, heartbeat ${ageLabel}, ` +
      `inflight=${daemon.inflightCount ?? 0}, sandboxes=${daemon.committedSandboxCount ?? 0}, ` +
      `standingGrants=${daemon.standingGrants?.length ?? 0}).`;
    daemonStatus = "ok";
  }

  const daemonCheck: DoctorCheckResult = {
    id: "local-exec-daemon",
    category: "grokbot",
    title: "local-exec-daemon PID Liveness",
    status: daemonStatus,
    summary: daemonSummary,
    details: {
      present: daemon.present,
      pid: daemon.pid ?? null,
      alive: daemon.alive,
      servingAt: daemon.servingAt ?? null,
      servingAgeMs: daemon.servingAgeMs ?? null,
      inflightCount: daemon.inflightCount ?? null,
      committedSandboxCount: daemon.committedSandboxCount ?? null,
      standingGrantsCount: daemon.standingGrants?.length ?? 0,
      supervisorPid: daemon.supervisorPid ?? null,
    },
    ...(daemonRemediation ? { remediation: daemonRemediation } : {}),
  };

  // Squirrel sand-update-apply-marker.json pending update warning
  let updateStatus: DoctorSeverity = "ok";
  let updateSummary = "No pending Squirrel update marker detected.";
  let updateRemediation: string | undefined;

  if (updateMarker.present) {
    updateStatus = "warn";
    const fromV = updateMarker.fromVersion ?? desktop.appVersion ?? "unknown";
    const toV = updateMarker.targetVersion ?? "unknown";
    const mech = updateMarker.mechanism ?? "squirrel";
    const phase = updateMarker.phase ?? "pending";
    updateSummary = `Pending ${mech} update detected (${phase}): Grok Bot ${fromV} -> ${toV} (attempt ${updateMarker.attempt ?? 1}).`;
    updateRemediation =
      "A Grok Bot desktop update is staged and will apply on next app restart. L0 schema-tolerant reads and L1 webhooks remain resilient; avoid relying on brittle DOM/CDP selectors.";
  }

  const updateMarkerCheck: DoctorCheckResult = {
    id: "squirrel-update-marker",
    category: "grokbot",
    title: "Squirrel Auto-Update Marker (sand-update-apply-marker.json)",
    status: updateStatus,
    summary: updateSummary,
    details: {
      present: updateMarker.present,
      phase: updateMarker.phase ?? null,
      mechanism: updateMarker.mechanism ?? null,
      fromVersion: updateMarker.fromVersion ?? null,
      targetVersion: updateMarker.targetVersion ?? null,
      attempt: updateMarker.attempt ?? null,
      stagedAt: updateMarker.stagedAt ?? null,
      runningAppVersion: desktop.appVersion ?? null,
    },
    ...(updateRemediation ? { remediation: updateRemediation } : {}),
  };

  return {
    persistenceCheck,
    quotaCheck,
    daemonCheck,
    updateMarkerCheck,
    metrics: {
      botsCount: roster.total,
      groupsCount,
      routinesCount: routines.total,
      enabledRoutinesCount,
      persistenceFilesCount: totalBlobFiles,
      detectedSliceFamilies: detectedFamilySet.size,
      usagePercentUsed: usage.percentUsed,
      usageBudgetStatus: quotaCheckRes.budgetStatus,
      daemonAlive: daemon.alive,
      updateStaged: updateMarker.present,
    },
  };
}

interface WebhookIssue {
  alias: string;
  severity: "error" | "warn";
  code: string;
  message: string;
}

function checkWebhooksFile(
  paths: ResolvedPaths,
  fix: boolean,
  fixesApplied: DoctorFixAction[],
): { check: DoctorCheckResult; aliasCount: number } {
  const filePath = paths.webhooksFile;
  if (!fs.existsSync(filePath)) {
    return {
      aliasCount: 0,
      check: {
        id: "webhooks-config",
        category: "webhooks",
        title: "Routine Webhooks Configuration (webhooks.json)",
        status: "info",
        summary: `No webhooks.json found at ${filePath} (optional; L0 read-only works without it).`,
        details: { filePath, exists: false, aliasCount: 0 },
        remediation:
          "To enable L1 zero-focus dispatch, run: grokbot-link webhook add <alias> --url https://api2.cursor.sh/automations/webhook/<id> --key crsr_<key>",
      },
    };
  }

  let permMode = readPosixMode(filePath);
  let permLoose = permMode !== null && (permMode & 0o077) !== 0;
  let permFixed = false;
  if (permLoose && fix) {
    const res = applySafeChmod(filePath, 0o600, paths);
    fixesApplied.push({
      checkId: "webhooks-config",
      target: filePath,
      action: "chmod 0600",
      applied: res.applied,
      ...(res.error ? { error: res.error } : {}),
    });
    if (res.applied) {
      permMode = readPosixMode(filePath);
      permLoose = permMode !== null && (permMode & 0o077) !== 0;
      permFixed = !permLoose;
    }
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    return {
      aliasCount: 0,
      check: {
        id: "webhooks-config",
        category: "webhooks",
        title: "Routine Webhooks Configuration (webhooks.json)",
        status: "error",
        summary: `webhooks.json contains malformed JSON: ${sanitizeErrorMessage(err)}`,
        details: {
          filePath,
          exists: true,
          mode: permMode !== null ? formatModeOctal(permMode) : null,
        },
        fixable: false,
        remediation: "Fix JSON syntax in webhooks.json (never auto-overwritten by --fix).",
      },
    };
  }

  if (!parsedRaw || typeof parsedRaw !== "object" || Array.isArray(parsedRaw)) {
    return {
      aliasCount: 0,
      check: {
        id: "webhooks-config",
        category: "webhooks",
        title: "Routine Webhooks Configuration (webhooks.json)",
        status: "error",
        summary: "webhooks.json root must be a JSON object ({ version: 1, aliases: { ... } }).",
        details: { filePath, exists: true },
        fixable: false,
      },
    };
  }

  const rootObj = parsedRaw as Record<string, unknown>;
  const rawMap: Record<string, unknown> =
    "aliases" in rootObj &&
    rootObj.aliases &&
    typeof rootObj.aliases === "object" &&
    !Array.isArray(rootObj.aliases)
      ? (rootObj.aliases as Record<string, unknown>)
      : "webhooks" in rootObj &&
          rootObj.webhooks &&
          typeof rootObj.webhooks === "object" &&
          !Array.isArray(rootObj.webhooks)
        ? (rootObj.webhooks as Record<string, unknown>)
        : rootObj;

  const issues: WebhookIssue[] = [];
  const aliasSummaries: Array<{
    alias: string;
    authMode: string;
    tokenPrefix: string;
    isRoutineUrl: boolean;
    hasCallbackBaseUrl: boolean;
  }> = [];

  for (const [key, entry] of Object.entries(rawMap)) {
    if (key.startsWith("_") || key === "version") continue;
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      issues.push({
        alias: key,
        severity: "error",
        code: "webhook/invalid-entry",
        message: `Alias '${key}' must be an object.`,
      });
      continue;
    }

    const rec = entry as Record<string, unknown>;
    const alias =
      typeof rec.alias === "string" && rec.alias.trim() ? rec.alias.trim() : key;
    const rawUrl = typeof rec.url === "string" ? rec.url.trim() : "";
    const rawToken = typeof rec.token === "string" ? rec.token.trim() : "";
    const rawAuthMode =
      rec.authMode === undefined ? "bearer" : String(rec.authMode).trim();
    const tokenPrefix = classifyTokenPrefix(rawToken);

    let parsedUrl: URL | null = null;
    if (!rawUrl) {
      issues.push({
        alias,
        severity: "error",
        code: "webhook/missing-url",
        message: `Alias '${alias}' is missing a webhook 'url'.`,
      });
    } else {
      try {
        parsedUrl = new URL(rawUrl);
        if (parsedUrl.protocol !== "https:") {
          issues.push({
            alias,
            severity:
              parsedUrl.protocol === "http:" &&
              LOOPBACK_URL_HOSTS.has(parsedUrl.hostname.toLowerCase())
                ? "warn"
                : "error",
            code: "webhook/non-https",
            message: `Alias '${alias}' URL must use https:// (found '${parsedUrl.protocol}').`,
          });
        }
      } catch {
        issues.push({
          alias,
          severity: "error",
          code: "webhook/invalid-url",
          message: `Alias '${alias}' has an invalid URL.`,
        });
      }
    }

    if (!VALID_WEBHOOK_AUTH_MODES.has(rawAuthMode)) {
      issues.push({
        alias,
        severity: "error",
        code: "webhook/invalid-auth-mode",
        message: `Alias '${alias}' has unsupported authMode '${rawAuthMode}' (expected 'bearer', 'standard-webhooks', or 'hmac-hex').`,
      });
    }

    const routineUrl = parsedUrl !== null && isRoutineWebhookUrl(parsedUrl);

    if (!rawToken) {
      issues.push({
        alias,
        severity: "error",
        code: "webhook/missing-token",
        message: `Alias '${alias}' is missing its credential 'token'.`,
      });
    } else if (isPlaceholderToken(rawToken)) {
      issues.push({
        alias,
        severity: "warn",
        code: "webhook/placeholder-token",
        message: `Alias '${alias}' still uses an example placeholder token; replace it with your real crsr_ key.`,
      });
    }

    // Critical 401 guard: catch mistaken whsec_ secrets on Routine / Bearer webhooks!
    if (tokenPrefix === "whsec_*" && (routineUrl || rawAuthMode === "bearer")) {
      issues.push({
        alias,
        severity: "error",
        code: "webhook/mistaken-whsec-on-routine",
        message:
          `Alias '${alias}' uses a 'whsec_*' secret on a Routine/Bearer webhook! ` +
          `Grok Bot Routine Webhooks (api2.cursor.sh/automations/webhook/*) require 'Authorization: Bearer crsr_<key>' (authMode: 'bearer', NO HMAC). ` +
          `'whsec_' belongs to Enterprise Inference Hooks and will fail with 401 Unauthorized.`,
      });
    } else if (routineUrl && rawAuthMode !== "bearer") {
      issues.push({
        alias,
        severity: "error",
        code: "webhook/wrong-auth-mode-for-routine",
        message:
          `Alias '${alias}' targets a Grok Bot Routine endpoint with authMode '${rawAuthMode}'. ` +
          `Set authMode to 'bearer' with a 'crsr_<key>' token (not Standard Webhooks HMAC).`,
      });
    } else if (
      routineUrl &&
      rawAuthMode === "bearer" &&
      rawToken &&
      !isPlaceholderToken(rawToken) &&
      tokenPrefix !== "crsr_*"
    ) {
      issues.push({
        alias,
        severity: "warn",
        code: "webhook/unexpected-routine-token-prefix",
        message:
          `Alias '${alias}' targets api2.cursor.sh Routine endpoint, but token does not start with 'crsr_' (detected '${tokenPrefix}'). Verify key to avoid 401.`,
      });
    } else if (rawAuthMode === "standard-webhooks" && tokenPrefix === "crsr_*") {
      issues.push({
        alias,
        severity: "warn",
        code: "webhook/crsr-on-standard-webhooks",
        message:
          `Alias '${alias}' uses a 'crsr_*' token with authMode 'standard-webhooks'; Routine keys require authMode 'bearer'.`,
      });
    }

    if (typeof rec.callbackBaseUrl === "string" && rec.callbackBaseUrl.trim()) {
      try {
        const cbUrl = new URL(rec.callbackBaseUrl.trim());
        if (cbUrl.protocol !== "https:") {
          issues.push({
            alias,
            severity: "warn",
            code: "webhook/non-https-callback",
            message: `Alias '${alias}' callbackBaseUrl should use https:// for cloud-to-host relay.`,
          });
        }
      } catch {
        issues.push({
          alias,
          severity: "error",
          code: "webhook/invalid-callback-url",
          message: `Alias '${alias}' has an invalid callbackBaseUrl.`,
        });
      }
    }

    aliasSummaries.push({
      alias,
      authMode: rawAuthMode,
      tokenPrefix,
      isRoutineUrl: routineUrl,
      hasCallbackBaseUrl: Boolean(
        typeof rec.callbackBaseUrl === "string" && rec.callbackBaseUrl.trim(),
      ),
    });
  }

  const errorIssues = issues.filter((i) => i.severity === "error");
  const warnIssues = issues.filter((i) => i.severity === "warn");

  let status: DoctorSeverity = "ok";
  if (errorIssues.length > 0) {
    status = "error";
  } else if (warnIssues.length > 0 || permLoose) {
    status = "warn";
  }

  const summaryParts: string[] = [];
  if (errorIssues.length > 0) {
    summaryParts.push(
      `${errorIssues.length} error(s) across ${aliasSummaries.length} webhook alias(es): ${errorIssues[0]!.message}`,
    );
  } else if (warnIssues.length > 0) {
    summaryParts.push(
      `${aliasSummaries.length} webhook alias(es) validated with ${warnIssues.length} warning(s): ${warnIssues[0]!.message}`,
    );
  } else {
    summaryParts.push(
      `${aliasSummaries.length} webhook alias(es) valid (Bearer crsr_ protocol checks passed).`,
    );
  }
  if (permLoose && permMode !== null) {
    summaryParts.push(
      `File permissions are ${formatModeOctal(permMode)} (expected 0600).`,
    );
  }

  return {
    aliasCount: aliasSummaries.length,
    check: {
      id: "webhooks-config",
      category: "webhooks",
      title: "Routine Webhooks Configuration (webhooks.json)",
      status,
      summary: summaryParts.join(" "),
      details: {
        filePath,
        exists: true,
        mode: permMode !== null ? formatModeOctal(permMode) : null,
        aliasCount: aliasSummaries.length,
        aliases: aliasSummaries,
        issues,
      },
      ...(permLoose ? { fixable: true } : {}),
      ...(permFixed ? { fixed: true, fixNote: "Tightened webhooks.json permissions to 0600." } : {}),
      ...(errorIssues.some((i) => i.code === "webhook/mistaken-whsec-on-routine")
        ? {
            remediation:
              "Copy the Routine Webhook Bearer key ('crsr_...') from Grok Bot Routine settings and update the alias with authMode 'bearer'. Do not use Enterprise Inference Hook 'whsec_' secrets on Routine URLs.",
          }
        : permLoose
          ? { remediation: "Run 'grokbot-link doctor --fix' to chmod webhooks.json to 0600." }
          : {}),
    },
  };
}

async function checkInsecureCdpPort(options?: {
  host?: string;
  port?: number;
  timeoutMs?: number;
  skip?: boolean;
}): Promise<{ check: DoctorCheckResult; open: boolean }> {
  const host = options?.host ?? DEFAULT_CDP_HOST;
  const port = options?.port ?? DEFAULT_CDP_PORT;
  const timeoutMs = options?.timeoutMs ?? DEFAULT_CDP_TIMEOUT_MS;

  if (options?.skip) {
    return {
      open: false,
      check: {
        id: "cdp-port-9333",
        category: "security",
        title: `Insecure CDP Port Exposure (${host}:${port})`,
        status: "info",
        summary: `TCP probe skipped for ${host}:${port}.`,
        details: { host, port, skipped: true },
      },
    };
  }

  const probe = await probeTcpPort(host, port, timeoutMs);
  if (probe.open) {
    return {
      open: true,
      check: {
        id: "cdp-port-9333",
        category: "security",
        title: `Insecure CDP Port Exposure (${host}:${port})`,
        status: "warn",
        summary: `WARNING: Unauthenticated CDP debug port ${host}:${port} is OPEN (${probe.latencyMs}ms)! Any local process can attach and control your signed-in Grok Bot session.`,
        details: {
          host,
          port,
          open: true,
          latencyMs: probe.latencyMs,
        },
        remediation:
          "Stop any legacy CDP bridge using --remote-debugging-port=9333 and relaunch Grok Bot normally without TCP debug flags. grokbot-link uses 0 open TCP debug ports by default (L0/L1, or opt-in --remote-debugging-pipe Unix socket).",
      },
    };
  }

  return {
    open: false,
    check: {
      id: "cdp-port-9333",
      category: "security",
      title: `Insecure CDP Port Exposure (${host}:${port})`,
      status: "ok",
      summary: `No unauthenticated CDP debug port listening on ${host}:${port} (0 open debug ports).`,
      details: {
        host,
        port,
        open: false,
        latencyMs: probe.latencyMs,
        probeResult: probe.errorCode ?? "closed",
      },
    },
  };
}

function checkSqliteWalHealth(
  paths: ResolvedPaths,
  fix: boolean,
  fixesApplied: DoctorFixAction[],
): DoctorCheckResult {
  const dbPath = paths.dbFile;
  const exists = fs.existsSync(dbPath);

  if (!exists) {
    if (!fix) {
      return {
        id: "sqlite-wal",
        category: "storage",
        title: "Control-Plane SQLite DB & WAL Health",
        status: "info",
        summary: `Control-plane SQLite database not initialized yet at ${dbPath} (dry-run left filesystem untouched).`,
        details: { dbPath, exists: false, journalMode: null },
        fixable: true,
        remediation:
          "Run 'grokbot-link doctor --fix' or start 'grokbot-link serve' to initialize the SQLite WAL database.",
      };
    }

    try {
      assertSafeLocalFixTarget(dbPath, paths);
      ensurePrivateDir(path.dirname(dbPath));
      const cpDb = new ControlPlaneDb(dbPath);
      cpDb.close();
      applySafeChmod(dbPath, 0o600, paths);
      for (const suffix of ["-wal", "-shm"]) {
        const sidecar = `${dbPath}${suffix}`;
        if (fs.existsSync(sidecar)) {
          applySafeChmod(sidecar, 0o600, paths);
        }
      }
      fixesApplied.push({
        checkId: "sqlite-wal",
        target: dbPath,
        action: "initialize SQLite WAL database and set 0600 permissions",
        applied: true,
      });
    } catch (err) {
      const msg = sanitizeErrorMessage(err);
      fixesApplied.push({
        checkId: "sqlite-wal",
        target: dbPath,
        action: "initialize SQLite WAL database",
        applied: false,
        error: msg,
      });
      return {
        id: "sqlite-wal",
        category: "storage",
        title: "Control-Plane SQLite DB & WAL Health",
        status: "error",
        summary: `Failed to initialize SQLite database: ${msg}`,
        details: { dbPath, exists: false },
      };
    }
  }

  let fixedNow = !exists && fix;
  let permMode = readPosixMode(dbPath);
  let permLoose = permMode !== null && (permMode & 0o077) !== 0;
  if (permLoose && fix) {
    const res = applySafeChmod(dbPath, 0o600, paths);
    fixesApplied.push({
      checkId: "sqlite-wal",
      target: dbPath,
      action: "chmod 0600",
      applied: res.applied,
      ...(res.error ? { error: res.error } : {}),
    });
    if (res.applied) {
      for (const suffix of ["-wal", "-shm"]) {
        const sidecar = `${dbPath}${suffix}`;
        if (fs.existsSync(sidecar)) {
          applySafeChmod(sidecar, 0o600, paths);
        }
      }
      permMode = readPosixMode(dbPath);
      permLoose = permMode !== null && (permMode & 0o077) !== 0;
      fixedNow = true;
    }
  }

  // Strictly read-only inspection first (never mutates DB in dry-run)
  const inspectDbReadOnly = (): {
    journalMode: string | null;
    integrityOk: boolean;
    integrityMessage: string;
    tables: string[];
    missingTables: string[];
    totalRuns: number | null;
    activeRuns: number | null;
    readOnlyBlockedByShm?: boolean;
    error?: string;
  } => {
    let db: DatabaseSync | null = null;
    try {
      db = new DatabaseSync(dbPath, { readOnly: true });
      const jmRow = db.prepare("PRAGMA journal_mode").get() as
        | { journal_mode?: string }
        | undefined;
      const journalMode =
        typeof jmRow?.journal_mode === "string"
          ? jmRow.journal_mode.toLowerCase()
          : null;

      const qcRow = db.prepare("PRAGMA quick_check(1)").get() as
        | Record<string, unknown>
        | undefined;
      const qcVal = qcRow ? String(Object.values(qcRow)[0] ?? "") : "";
      const integrityOk = qcVal.toLowerCase() === "ok";

      const tableRows = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .all() as Array<{ name?: string }>;
      const tables = tableRows
        .map((r) => r.name)
        .filter((n): n is string => typeof n === "string");
      const tableSet = new Set(tables);
      const missingTables = EXPECTED_SQLITE_TABLES.filter((t) => !tableSet.has(t));

      let totalRuns: number | null = null;
      let activeRuns: number | null = null;
      if (tableSet.has("runs")) {
        const totalRow = db
          .prepare("SELECT COUNT(*) AS cnt FROM runs")
          .get() as { cnt?: number } | undefined;
        const activeRow = db
          .prepare(
            "SELECT COUNT(*) AS cnt FROM runs WHERE status IN ('queued', 'running', 'waiting_human')",
          )
          .get() as { cnt?: number } | undefined;
        totalRuns = Number(totalRow?.cnt ?? 0);
        activeRuns = Number(activeRow?.cnt ?? 0);
      }

      return {
        journalMode,
        integrityOk,
        integrityMessage: qcVal || "unknown",
        tables,
        missingTables,
        totalRuns,
        activeRuns,
      };
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      const readOnlyBlockedByShm = /readonly|unable to open/i.test(rawMsg);
      return {
        journalMode: null,
        integrityOk: false,
        integrityMessage: sanitizeErrorMessage(err),
        tables: [],
        missingTables: [...EXPECTED_SQLITE_TABLES],
        totalRuns: null,
        activeRuns: null,
        readOnlyBlockedByShm,
        error: sanitizeErrorMessage(err),
      };
    } finally {
      try {
        db?.close();
      } catch {
        // Ignore close failure
      }
    }
  };

  let inspected = inspectDbReadOnly();

  // Under --fix, repair WAL mode / missing tables / uncheckpointed WAL safely
  const needsSqliteRepair =
    inspected.journalMode !== "wal" ||
    inspected.missingTables.length > 0 ||
    Boolean(inspected.readOnlyBlockedByShm);

  if (fix && needsSqliteRepair && (inspected.integrityOk || inspected.readOnlyBlockedByShm)) {
    try {
      assertSafeLocalFixTarget(dbPath, paths);
      const cpDb = new ControlPlaneDb(dbPath);
      cpDb.close();
      // Safe passive WAL checkpoint
      const rwDb = new DatabaseSync(dbPath);
      try {
        rwDb.exec("PRAGMA journal_mode = WAL; PRAGMA wal_checkpoint(PASSIVE);");
      } finally {
        rwDb.close();
      }
      applySafeChmod(dbPath, 0o600, paths);
      for (const suffix of ["-wal", "-shm"]) {
        const sidecar = `${dbPath}${suffix}`;
        if (fs.existsSync(sidecar)) {
          applySafeChmod(sidecar, 0o600, paths);
        }
      }
      fixesApplied.push({
        checkId: "sqlite-wal",
        target: dbPath,
        action: "enable WAL mode, reconcile schema tables, and run passive WAL checkpoint",
        applied: true,
      });
      fixedNow = true;
      inspected = inspectDbReadOnly();
    } catch (err) {
      fixesApplied.push({
        checkId: "sqlite-wal",
        target: dbPath,
        action: "repair SQLite WAL/schema",
        applied: false,
        error: sanitizeErrorMessage(err),
      });
    }
  }

  const walExists = fs.existsSync(`${dbPath}-wal`);
  const shmExists = fs.existsSync(`${dbPath}-shm`);
  const sizeBytes = (() => {
    try {
      return fs.statSync(dbPath).size;
    } catch {
      return null;
    }
  })();

  if (inspected.error && !inspected.readOnlyBlockedByShm) {
    return {
      id: "sqlite-wal",
      category: "storage",
      title: "Control-Plane SQLite DB & WAL Health",
      status: "error",
      summary: `SQLite health check failed: ${inspected.error}`,
      details: {
        dbPath,
        exists: true,
        sizeBytes,
        walExists,
        shmExists,
        mode: permMode !== null ? formatModeOctal(permMode) : null,
      },
      remediation: "Inspect database file permissions or restore from backup if corrupted.",
    };
  }

  if (inspected.readOnlyBlockedByShm) {
    return {
      id: "sqlite-wal",
      category: "storage",
      title: "Control-Plane SQLite DB & WAL Health",
      status: "warn",
      summary: "SQLite WAL database could not be inspected in read-only mode (uncheckpointed WAL/SHM state).",
      details: {
        dbPath,
        exists: true,
        sizeBytes,
        walExists,
        shmExists,
        mode: permMode !== null ? formatModeOctal(permMode) : null,
      },
      fixable: true,
      remediation: "Run 'grokbot-link doctor --fix' to perform a safe passive WAL checkpoint.",
    };
  }

  if (!inspected.integrityOk) {
    return {
      id: "sqlite-wal",
      category: "storage",
      title: "Control-Plane SQLite DB & WAL Health",
      status: "error",
      summary: `SQLite quick_check failed: ${inspected.integrityMessage}`,
      details: {
        dbPath,
        exists: true,
        journalMode: inspected.journalMode,
        integrity: inspected.integrityMessage,
      },
      remediation: "Back up and recreate control-plane.sqlite (Grok Bot chats are unaffected).",
    };
  }

  const warnings: string[] = [];
  if (inspected.journalMode !== "wal") {
    warnings.push(`journal_mode is '${inspected.journalMode ?? "unknown"}' (expected 'wal')`);
  }
  if (inspected.missingTables.length > 0) {
    warnings.push(`missing tables: ${inspected.missingTables.join(", ")}`);
  }
  if (permLoose && permMode !== null) {
    warnings.push(`permissions ${formatModeOctal(permMode)} (expected 0600)`);
  }

  if (warnings.length > 0) {
    return {
      id: "sqlite-wal",
      category: "storage",
      title: "Control-Plane SQLite DB & WAL Health",
      status: "warn",
      summary: `SQLite integrity ok, but needs attention: ${warnings.join("; ")}.`,
      details: {
        dbPath,
        exists: true,
        sizeBytes,
        journalMode: inspected.journalMode,
        integrity: inspected.integrityMessage,
        missingTables: inspected.missingTables,
        totalRuns: inspected.totalRuns,
        activeRuns: inspected.activeRuns,
        walExists,
        shmExists,
        mode: permMode !== null ? formatModeOctal(permMode) : null,
      },
      fixable: true,
      remediation: "Run 'grokbot-link doctor --fix' to enable WAL mode, ensure schema tables, and set 0600 permissions.",
    };
  }

  return {
    id: "sqlite-wal",
    category: "storage",
    title: "Control-Plane SQLite DB & WAL Health",
    status: "ok",
    summary:
      `SQLite WAL healthy (journal_mode=wal, integrity=ok, ${inspected.tables.length} tables, ` +
      `${inspected.totalRuns ?? 0} runs [${inspected.activeRuns ?? 0} active]).`,
    details: {
      dbPath,
      exists: true,
      sizeBytes,
      journalMode: inspected.journalMode,
      integrity: inspected.integrityMessage,
      tableCount: inspected.tables.length,
      totalRuns: inspected.totalRuns,
      activeRuns: inspected.activeRuns,
      walExists,
      shmExists,
      mode: permMode !== null ? formatModeOctal(permMode) : null,
    },
    ...(fixedNow
      ? { fixed: true, fixNote: "Repaired/initialized SQLite WAL database with 0600 permissions." }
      : {}),
  };
}

function checkApiTokensPerms(
  paths: ResolvedPaths,
  fix: boolean,
  fixesApplied: DoctorFixAction[],
): { check: DoctorCheckResult; activeTokenCount: number } {
  const tokensPath = paths.tokensFile;
  const siblingAuthFiles = [
    path.join(paths.linkHome, "cli-token.txt"),
    path.join(paths.linkHome, "client-auth.json"),
    paths.configFile,
  ];

  const siblingPermIssues: Array<{ file: string; mode: string }> = [];
  let siblingFixed = false;

  for (const file of siblingAuthFiles) {
    if (!fs.existsSync(file)) continue;
    let mode = readPosixMode(file);
    if (mode !== null && (mode & 0o077) !== 0) {
      if (fix) {
        const res = applySafeChmod(file, 0o600, paths);
        fixesApplied.push({
          checkId: "api-tokens-perms",
          target: file,
          action: "chmod 0600",
          applied: res.applied,
          ...(res.error ? { error: res.error } : {}),
        });
        if (res.applied) {
          mode = readPosixMode(file);
          siblingFixed = true;
        }
      }
      if (mode !== null && (mode & 0o077) !== 0) {
        siblingPermIssues.push({ file: path.basename(file), mode: formatModeOctal(mode) });
      }
    }
  }

  if (!fs.existsSync(tokensPath)) {
    const status: DoctorSeverity = siblingPermIssues.length > 0 ? "warn" : "info";
    return {
      activeTokenCount: 0,
      check: {
        id: "api-tokens-perms",
        category: "security",
        title: "API Token Store Permissions (api-tokens.json 0600)",
        status,
        summary:
          siblingPermIssues.length > 0
            ? `api-tokens.json not created yet, but sibling auth files have loose permissions: ${siblingPermIssues.map((i) => `${i.file}=${i.mode}`).join(", ")}.`
            : `api-tokens.json not created yet (will be created with 0600 permissions by 'grokbot-link init' or 'serve').`,
        details: {
          tokensPath,
          exists: false,
          siblingPermIssues,
        },
        ...(siblingPermIssues.length > 0 ? { fixable: true } : {}),
        ...(siblingFixed
          ? { fixed: true, fixNote: "Tightened local auth file permissions to 0600." }
          : {}),
        remediation:
          siblingPermIssues.length > 0
            ? "Run 'grokbot-link doctor --fix' to chmod local auth files to 0600."
            : "Run 'grokbot-link init --client antigravity|claude|codex|cursor' to bootstrap a scoped gb_live_ token.",
      },
    };
  }

  let mode = readPosixMode(tokensPath);
  let modeTooOpen = mode !== null && mode !== 0o600 && (mode & 0o077) !== 0;
  let modeNotExact600 = mode !== null && mode !== 0o600;
  let fixed = siblingFixed;

  if (modeNotExact600 && fix) {
    const res = applySafeChmod(tokensPath, 0o600, paths);
    fixesApplied.push({
      checkId: "api-tokens-perms",
      target: tokensPath,
      action: "chmod 0600",
      applied: res.applied,
      ...(res.error ? { error: res.error } : {}),
    });
    if (res.applied) {
      mode = readPosixMode(tokensPath);
      modeTooOpen = mode !== null && mode !== 0o600 && (mode & 0o077) !== 0;
      modeNotExact600 = mode !== null && mode !== 0o600;
      fixed = true;
    }
  }

  let totalTokens = 0;
  let activeTokens = 0;
  let revokedTokens = 0;
  let expiredTokens = 0;
  let highRiskTokens = 0;
  let parseError: string | undefined;

  try {
    const parsed = JSON.parse(fs.readFileSync(tokensPath, "utf8")) as {
      version?: unknown;
      tokens?: unknown;
    };
    if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.tokens)) {
      parseError = "Expected JSON object with a 'tokens' array.";
    } else {
      const now = Date.now();
      totalTokens = parsed.tokens.length;
      for (const item of parsed.tokens) {
        if (!item || typeof item !== "object") continue;
        const rec = item as Record<string, unknown>;
        const isRevoked = typeof rec.revokedAt === "string" && rec.revokedAt.length > 0;
        const isExpired =
          typeof rec.expiresAt === "string" &&
          rec.expiresAt.length > 0 &&
          Date.parse(rec.expiresAt) <= now;
        if (isRevoked) {
          revokedTokens += 1;
        } else if (isExpired) {
          expiredTokens += 1;
        } else {
          activeTokens += 1;
          const scopes = Array.isArray(rec.scopes) ? rec.scopes : [];
          if (scopes.includes("approval") || scopes.includes("team:manage")) {
            highRiskTokens += 1;
          }
        }
      }
    }
  } catch (err) {
    parseError = sanitizeErrorMessage(err);
  }

  if (parseError) {
    return {
      activeTokenCount: 0,
      check: {
        id: "api-tokens-perms",
        category: "security",
        title: "API Token Store Permissions (api-tokens.json 0600)",
        status: "error",
        summary: `api-tokens.json is unreadable or malformed: ${parseError}`,
        details: {
          tokensPath,
          exists: true,
          mode: mode !== null ? formatModeOctal(mode) : null,
        },
        remediation: "Inspect api-tokens.json syntax or recreate tokens via 'grokbot-link token create'.",
      },
    };
  }

  if (modeTooOpen) {
    return {
      activeTokenCount: activeTokens,
      check: {
        id: "api-tokens-perms",
        category: "security",
        title: "API Token Store Permissions (api-tokens.json 0600)",
        status: "error",
        summary: `api-tokens.json permissions are ${formatModeOctal(mode!)} (group/other accessible; MUST be 0600).`,
        details: {
          tokensPath,
          exists: true,
          mode: formatModeOctal(mode!),
          expectedMode: "0600",
          totalTokens,
          activeTokens,
          revokedTokens,
          expiredTokens,
          highRiskTokens,
          siblingPermIssues,
        },
        fixable: true,
        remediation: "Run 'grokbot-link doctor --fix' (or chmod 600 ~/.grokbot-link/api-tokens.json).",
      },
    };
  }

  if (modeNotExact600 || siblingPermIssues.length > 0) {
    return {
      activeTokenCount: activeTokens,
      check: {
        id: "api-tokens-perms",
        category: "security",
        title: "API Token Store Permissions (api-tokens.json 0600)",
        status: "warn",
        summary:
          `api-tokens.json mode is ${mode !== null ? formatModeOctal(mode) : "n/a"}` +
          (siblingPermIssues.length > 0
            ? `; loose sibling auth files: ${siblingPermIssues.map((i) => `${i.file}=${i.mode}`).join(", ")}`
            : " (expected 0600).") +
          ` ${activeTokens} active token(s).`,
        details: {
          tokensPath,
          exists: true,
          mode: mode !== null ? formatModeOctal(mode) : null,
          expectedMode: "0600",
          totalTokens,
          activeTokens,
          revokedTokens,
          expiredTokens,
          highRiskTokens,
          siblingPermIssues,
        },
        fixable: true,
        remediation: "Run 'grokbot-link doctor --fix' to enforce exact 0600 permissions.",
      },
    };
  }

  const modeNote =
    mode !== null ? `mode ${formatModeOctal(mode)}` : "Windows ACLs";
  return {
    activeTokenCount: activeTokens,
    check: {
      id: "api-tokens-perms",
      category: "security",
      title: "API Token Store Permissions (api-tokens.json 0600)",
      status: "ok",
      summary: `api-tokens.json healthy (${modeNote}, ${activeTokens} active / ${totalTokens} total scrypt-hashed tokens).`,
      details: {
        tokensPath,
        exists: true,
        mode: mode !== null ? formatModeOctal(mode) : null,
        totalTokens,
        activeTokens,
        revokedTokens,
        expiredTokens,
        highRiskTokens,
      },
      ...(fixed ? { fixed: true, fixNote: "Tightened token store permissions to 0600." } : {}),
    },
  };
}

function checkDropboxWritability(
  paths: ResolvedPaths,
  fix: boolean,
  fixesApplied: DoctorFixAction[],
): DoctorCheckResult {
  const dropboxDir = paths.dropboxDir;
  const runsDir = path.join(dropboxDir, "runs");
  const envOverride = Boolean(process.env.GROKBOT_DROPBOX_DIR?.trim());

  let fixed = false;

  if (fix) {
    const needCreate = !fs.existsSync(dropboxDir) || !fs.existsSync(runsDir);
    if (needCreate) {
      try {
        assertSafeLocalFixTarget(dropboxDir, paths);
        assertSafeLocalFixTarget(runsDir, paths);
        ensurePrivateDir(dropboxDir);
        ensurePrivateDir(runsDir);
        fixesApplied.push({
          checkId: "dropbox-writable",
          target: runsDir,
          action: "create GROKBOT_DROPBOX_DIR/runs with 0700 permissions",
          applied: true,
        });
        fixed = true;
      } catch (err) {
        const msg = sanitizeErrorMessage(err);
        fixesApplied.push({
          checkId: "dropbox-writable",
          target: runsDir,
          action: "create GROKBOT_DROPBOX_DIR/runs",
          applied: false,
          error: msg,
        });
        return {
          id: "dropbox-writable",
          category: "storage",
          title: "Artifact Dropbox Writability (GROKBOT_DROPBOX_DIR)",
          status: "error",
          summary: `Failed to prepare GROKBOT_DROPBOX_DIR: ${msg}`,
          details: { dropboxDir, runsDir, envOverride },
        };
      }
    }
  }

  if (!fs.existsSync(dropboxDir)) {
    const ancestor = findNearestExistingAncestor(dropboxDir);
    let parentWritable = false;
    if (ancestor) {
      try {
        fs.accessSync(ancestor, fs.constants.W_OK | fs.constants.X_OK);
        parentWritable = true;
      } catch {
        parentWritable = false;
      }
    }

    if (parentWritable) {
      return {
        id: "dropbox-writable",
        category: "storage",
        title: "Artifact Dropbox Writability (GROKBOT_DROPBOX_DIR)",
        status: "warn",
        summary: `GROKBOT_DROPBOX_DIR (${dropboxDir}) does not exist yet (parent directory is writable).`,
        details: {
          dropboxDir,
          runsDir,
          exists: false,
          runsDirExists: false,
          parentWritable: true,
          envOverride,
        },
        fixable: true,
        remediation: "Run 'grokbot-link doctor --fix' to create the dropbox and runs/ directories.",
      };
    }

    return {
      id: "dropbox-writable",
      category: "storage",
      title: "Artifact Dropbox Writability (GROKBOT_DROPBOX_DIR)",
      status: "error",
      summary: `GROKBOT_DROPBOX_DIR (${dropboxDir}) does not exist and its parent directory is not writable.`,
      details: {
        dropboxDir,
        runsDir,
        exists: false,
        parentWritable: false,
        envOverride,
      },
      fixable: false,
      remediation: "Point GROKBOT_DROPBOX_DIR to a writable local directory.",
    };
  }

  let isDir = false;
  try {
    isDir = fs.statSync(dropboxDir).isDirectory();
  } catch {
    isDir = false;
  }
  if (!isDir) {
    return {
      id: "dropbox-writable",
      category: "storage",
      title: "Artifact Dropbox Writability (GROKBOT_DROPBOX_DIR)",
      status: "error",
      summary: `GROKBOT_DROPBOX_DIR path exists but is NOT a directory: ${dropboxDir}`,
      details: { dropboxDir, exists: true, isDirectory: false, envOverride },
      fixable: false,
      remediation: "Remove the conflicting file or set GROKBOT_DROPBOX_DIR to a directory.",
    };
  }

  let dropboxWritable = false;
  try {
    fs.accessSync(dropboxDir, fs.constants.R_OK | fs.constants.W_OK);
    dropboxWritable = true;
  } catch {
    dropboxWritable = false;
  }

  if (!dropboxWritable) {
    return {
      id: "dropbox-writable",
      category: "storage",
      title: "Artifact Dropbox Writability (GROKBOT_DROPBOX_DIR)",
      status: "error",
      summary: `GROKBOT_DROPBOX_DIR (${dropboxDir}) is not readable/writable by current user.`,
      details: { dropboxDir, exists: true, writable: false, envOverride },
      fixable: false,
      remediation: "Fix ownership/permissions on GROKBOT_DROPBOX_DIR or choose a writable path.",
    };
  }

  const runsExists = fs.existsSync(runsDir);
  let runsWritable = false;
  if (runsExists) {
    try {
      const stat = fs.statSync(runsDir);
      if (stat.isDirectory()) {
        fs.accessSync(runsDir, fs.constants.R_OK | fs.constants.W_OK);
        runsWritable = true;
      }
    } catch {
      runsWritable = false;
    }
  }

  if (runsExists && !runsWritable) {
    return {
      id: "dropbox-writable",
      category: "storage",
      title: "Artifact Dropbox Writability (GROKBOT_DROPBOX_DIR)",
      status: "error",
      summary: `GROKBOT_DROPBOX_DIR/runs (${runsDir}) exists but is not writable.`,
      details: { dropboxDir, runsDir, writable: true, runsWritable: false, envOverride },
      fixable: false,
      remediation: "Fix permissions on the dropbox runs/ subdirectory.",
    };
  }

  return {
    id: "dropbox-writable",
    category: "storage",
    title: "Artifact Dropbox Writability (GROKBOT_DROPBOX_DIR)",
    status: "ok",
    summary: runsExists
      ? `GROKBOT_DROPBOX_DIR writable (${runsDir} ready for atomic .done artifact handoffs).`
      : `GROKBOT_DROPBOX_DIR writable (${dropboxDir}; runs/ will be created on first run or with --fix).`,
    details: {
      dropboxDir,
      runsDir,
      exists: true,
      writable: true,
      runsDirExists: runsExists,
      runsWritable: runsExists ? runsWritable : null,
      envOverride,
    },
    ...(!runsExists ? { fixable: true } : {}),
    ...(fixed ? { fixed: true, fixNote: "Created GROKBOT_DROPBOX_DIR/runs (0700)." } : {}),
  };
}

function checkLocalDirs(
  paths: ResolvedPaths,
  fix: boolean,
  fixesApplied: DoctorFixAction[],
): DoctorCheckResult {
  const localDirs = [
    { label: "linkHome", dir: paths.linkHome },
    { label: "memoryDir", dir: paths.memoryDir },
    { label: "eventsDir", dir: paths.eventsDir },
    { label: "uploadsDir", dir: paths.uploadsDir },
  ];

  const missing: string[] = [];
  const loosePerms: Array<{ label: string; mode: string }> = [];
  let fixedCount = 0;

  for (const item of localDirs) {
    if (!fs.existsSync(item.dir)) {
      if (fix) {
        try {
          assertSafeLocalFixTarget(item.dir, paths);
          ensurePrivateDir(item.dir);
          fixesApplied.push({
            checkId: "local-dirs",
            target: item.dir,
            action: "mkdir 0700",
            applied: true,
          });
          fixedCount += 1;
        } catch (err) {
          fixesApplied.push({
            checkId: "local-dirs",
            target: item.dir,
            action: "mkdir 0700",
            applied: false,
            error: sanitizeErrorMessage(err),
          });
          missing.push(item.label);
        }
      } else {
        missing.push(item.label);
      }
      continue;
    }

    let mode = readPosixMode(item.dir);
    if (mode !== null && (mode & 0o077) !== 0) {
      if (fix) {
        const res = applySafeChmod(item.dir, 0o700, paths);
        fixesApplied.push({
          checkId: "local-dirs",
          target: item.dir,
          action: "chmod 0700",
          applied: res.applied,
          ...(res.error ? { error: res.error } : {}),
        });
        if (res.applied) {
          mode = readPosixMode(item.dir);
          fixedCount += 1;
        }
      }
      if (mode !== null && (mode & 0o077) !== 0) {
        loosePerms.push({ label: item.label, mode: formatModeOctal(mode) });
      }
    }
  }

  if (loosePerms.length > 0) {
    return {
      id: "local-dirs",
      category: "storage",
      title: "Local Control-Plane Directories (0700)",
      status: "warn",
      summary: `Loose permissions on local directories: ${loosePerms.map((p) => `${p.label}=${p.mode}`).join(", ")} (expected 0700).`,
      details: { linkHome: paths.linkHome, missing, loosePerms },
      fixable: true,
      remediation: "Run 'grokbot-link doctor --fix' to tighten local directories to 0700.",
    };
  }

  if (missing.length > 0) {
    return {
      id: "local-dirs",
      category: "storage",
      title: "Local Control-Plane Directories (0700)",
      status: "info",
      summary: `Local directories not yet initialized (${missing.join(", ")}); created automatically on first run or with --fix.`,
      details: { linkHome: paths.linkHome, missing, loosePerms },
      fixable: true,
      remediation: "Run 'grokbot-link doctor --fix' to pre-create local directories with 0700 permissions.",
    };
  }

  return {
    id: "local-dirs",
    category: "storage",
    title: "Local Control-Plane Directories (0700)",
    status: "ok",
    summary: `All local control-plane directories exist under ${paths.linkHome} with private permissions.`,
    details: { linkHome: paths.linkHome, missing: [], loosePerms: [] },
    ...(fixedCount > 0
      ? { fixed: true, fixNote: `Repaired/created ${fixedCount} local directory(s) with 0700 permissions.` }
      : {}),
  };
}

function checkStaleEndpointFile(
  paths: ResolvedPaths,
  fix: boolean,
  fixesApplied: DoctorFixAction[],
): DoctorCheckResult {
  const endpointFile = paths.endpointFile;
  if (!fs.existsSync(endpointFile)) {
    return {
      id: "stale-endpoint",
      category: "control-plane",
      title: "Control-Plane Endpoint Discovery (api-endpoint.json)",
      status: "info",
      summary: "No active api-endpoint.json (control-plane daemon is not currently running).",
      details: { endpointFile, exists: false, running: false },
      remediation: "Start the local control plane with 'grokbot-link serve' when needed.",
    };
  }

  let mode = readPosixMode(endpointFile);
  let permLoose = mode !== null && (mode & 0o077) !== 0;

  let parsed: Record<string, unknown> | null = null;
  let corrupt = false;
  try {
    const raw = JSON.parse(fs.readFileSync(endpointFile, "utf8")) as unknown;
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
      parsed = raw as Record<string, unknown>;
    } else {
      corrupt = true;
    }
  } catch {
    corrupt = true;
  }

  const pid =
    parsed && typeof parsed.pid === "number" ? parsed.pid : null;
  const baseUrl =
    parsed && typeof parsed.baseUrl === "string" ? parsed.baseUrl : null;
  const pidAlive = !corrupt && isPidAlive(pid);

  if (corrupt || !pidAlive) {
    if (fix) {
      try {
        assertSafeLocalFixTarget(endpointFile, paths);
        fs.unlinkSync(endpointFile);
        fixesApplied.push({
          checkId: "stale-endpoint",
          target: endpointFile,
          action: "remove stale/corrupt api-endpoint.json",
          applied: true,
        });
        return {
          id: "stale-endpoint",
          category: "control-plane",
          title: "Control-Plane Endpoint Discovery (api-endpoint.json)",
          status: "ok",
          summary: corrupt
            ? "Removed corrupt api-endpoint.json."
            : `Removed stale api-endpoint.json (dead PID ${pid ?? "unknown"}).`,
          details: { endpointFile, exists: false, removedStalePid: pid },
          fixed: true,
          fixNote: "Removed stale api-endpoint.json.",
        };
      } catch (err) {
        const msg = sanitizeErrorMessage(err);
        fixesApplied.push({
          checkId: "stale-endpoint",
          target: endpointFile,
          action: "remove stale api-endpoint.json",
          applied: false,
          error: msg,
        });
        return {
          id: "stale-endpoint",
          category: "control-plane",
          title: "Control-Plane Endpoint Discovery (api-endpoint.json)",
          status: "error",
          summary: `Failed to remove stale api-endpoint.json: ${msg}`,
          details: { endpointFile, pid, corrupt },
        };
      }
    }

    return {
      id: "stale-endpoint",
      category: "control-plane",
      title: "Control-Plane Endpoint Discovery (api-endpoint.json)",
      status: "warn",
      summary: corrupt
        ? `api-endpoint.json is corrupt (${endpointFile}).`
        : `Stale api-endpoint.json detected: PID ${pid ?? "unknown"} is no longer running.`,
      details: {
        endpointFile,
        exists: true,
        corrupt,
        pid,
        pidAlive: false,
        baseUrl,
      },
      fixable: true,
      remediation: "Run 'grokbot-link doctor --fix' to clean up the stale api-endpoint.json file.",
    };
  }

  let fixedPerms = false;
  if (permLoose && fix) {
    const res = applySafeChmod(endpointFile, 0o600, paths);
    fixesApplied.push({
      checkId: "stale-endpoint",
      target: endpointFile,
      action: "chmod 0600",
      applied: res.applied,
      ...(res.error ? { error: res.error } : {}),
    });
    if (res.applied) {
      mode = readPosixMode(endpointFile);
      permLoose = mode !== null && (mode & 0o077) !== 0;
      fixedPerms = !permLoose;
    }
  }

  let loopbackValid = true;
  if (baseUrl) {
    try {
      const u = new URL(baseUrl);
      loopbackValid = LOOPBACK_URL_HOSTS.has(u.hostname.toLowerCase());
    } catch {
      loopbackValid = false;
    }
  }

  if (permLoose || !loopbackValid) {
    return {
      id: "stale-endpoint",
      category: "control-plane",
      title: "Control-Plane Endpoint Discovery (api-endpoint.json)",
      status: "warn",
      summary: `Control plane active (PID ${pid}, ${baseUrl ?? "unknown URL"}), but ${permLoose ? `permissions are ${formatModeOctal(mode!)} (expected 0600)` : "baseUrl is non-loopback"}.`,
      details: {
        endpointFile,
        exists: true,
        running: true,
        pid,
        baseUrl,
        loopbackValid,
        mode: mode !== null ? formatModeOctal(mode) : null,
      },
      ...(permLoose ? { fixable: true } : {}),
    };
  }

  return {
    id: "stale-endpoint",
    category: "control-plane",
    title: "Control-Plane Endpoint Discovery (api-endpoint.json)",
    status: "ok",
    summary: `Control plane running at ${baseUrl ?? "127.0.0.1"} (PID ${pid}, ${mode !== null ? `mode ${formatModeOctal(mode)}` : "active"}).`,
    details: {
      endpointFile,
      exists: true,
      running: true,
      pid,
      baseUrl,
      mode: mode !== null ? formatModeOctal(mode) : null,
    },
    ...(fixedPerms ? { fixed: true, fixNote: "Tightened api-endpoint.json permissions to 0600." } : {}),
  };
}

function checkOptionalXaiSearch(config: GrokBotLinkConfig): DoctorCheckResult {
  const configured = Boolean(process.env.XAI_API_KEY?.trim());
  if (configured) {
    return {
      id: "xai-search",
      category: "transports",
      title: "Optional L3 Direct xAI x_search API",
      status: "ok",
      summary: `XAI_API_KEY detected (fast 2-5s L3 x_search ready; daily budget cap $${config.quota.maxXSearchSpendUsdPerDay.toFixed(2)}/day).`,
      details: {
        configured: true,
        apiBaseUrl: config.xai.apiBaseUrl,
        dailyCapUsd: config.quota.maxXSearchSpendUsdPerDay,
      },
    };
  }
  return {
    id: "xai-search",
    category: "transports",
    title: "Optional L3 Direct xAI x_search API",
    status: "info",
    summary: "XAI_API_KEY not set (optional; grokbot_search_x falls back to L1 deep research mode).",
    details: {
      configured: false,
      apiBaseUrl: config.xai.apiBaseUrl,
      dailyCapUsd: config.quota.maxXSearchSpendUsdPerDay,
    },
  };
}

/**
 * Runs all diagnostic checks and (only when `options.fix === true`) applies
 * safe local repairs. Never mutates Grok Bot chats, settings, or secrets.
 */
export async function runDoctor(options: DoctorOptions = {}): Promise<DoctorReport> {
  const started = Date.now();
  const fix = Boolean(options.fix);
  const paths = resolveAllPaths(options.pathOptions);
  const nodeVersion = options.nodeVersion ?? process.versions.node;
  const fixesApplied: DoctorFixAction[] = [];

  let config: GrokBotLinkConfig = DEFAULT_CONFIG;
  try {
    config = loadConfig(options.pathOptions);
  } catch {
    config = DEFAULT_CONFIG;
  }

  const checks: DoctorCheckResult[] = [];

  // 1. Node >=22.13 + node:sqlite
  checks.push(checkNodeRuntime(nodeVersion));

  // 2-5. Grok Bot persistence (22 slices), weekly quota, local-exec-daemon, Squirrel update marker
  const grokBotSurface = checkGrokBotSurface(paths, config);
  checks.push(grokBotSurface.persistenceCheck);
  checks.push(grokBotSurface.quotaCheck);
  checks.push(grokBotSurface.daemonCheck);
  checks.push(grokBotSurface.updateMarkerCheck);

  // 6. webhooks.json validation (catches mistaken whsec_ on Routine webhooks)
  const webhooksRes = checkWebhooksFile(paths, fix, fixesApplied);
  checks.push(webhooksRes.check);

  // 7. Insecure unauthenticated 127.0.0.1:9333 CDP port check
  const cdpRes = await checkInsecureCdpPort({
    host: options.cdpHost,
    port: options.cdpPort,
    timeoutMs: options.cdpTimeoutMs,
    skip: options.skipCdpProbe,
  });
  checks.push(cdpRes.check);

  // 8. Local directories (0700)
  checks.push(checkLocalDirs(paths, fix, fixesApplied));

  // 9. SQLite DB WAL health
  checks.push(checkSqliteWalHealth(paths, fix, fixesApplied));

  // 10. api-tokens.json 0600 permissions
  const tokensRes = checkApiTokensPerms(paths, fix, fixesApplied);
  checks.push(tokensRes.check);

  // 11. GROKBOT_DROPBOX_DIR writability
  checks.push(checkDropboxWritability(paths, fix, fixesApplied));

  // 12. Stale api-endpoint.json check
  checks.push(checkStaleEndpointFile(paths, fix, fixesApplied));

  // 13. Optional L3 xAI x_search status
  checks.push(checkOptionalXaiSearch(config));

  const summary: DoctorSummaryCounts = {
    ok: 0,
    info: 0,
    warn: 0,
    error: 0,
    fixable: 0,
    fixed: 0,
  };

  for (const check of checks) {
    summary[check.status] += 1;
    if (check.fixable && !check.fixed) summary.fixable += 1;
    if (check.fixed) summary.fixed += 1;
  }

  return {
    ok: summary.error === 0,
    dryRun: !fix,
    timestamp: new Date().toISOString(),
    version: readPackageVersion(),
    summary,
    metrics: {
      nodeVersion,
      platform: process.platform,
      arch: process.arch,
      durationMs: Math.max(0, Date.now() - started),
      botsCount: grokBotSurface.metrics.botsCount,
      groupsCount: grokBotSurface.metrics.groupsCount,
      routinesCount: grokBotSurface.metrics.routinesCount,
      enabledRoutinesCount: grokBotSurface.metrics.enabledRoutinesCount,
      persistenceFilesCount: grokBotSurface.metrics.persistenceFilesCount,
      detectedSliceFamilies: grokBotSurface.metrics.detectedSliceFamilies,
      knownSliceFamilies: KNOWN_PERSISTENCE_SLICES.length,
      usagePercentUsed: grokBotSurface.metrics.usagePercentUsed,
      usageBudgetStatus: grokBotSurface.metrics.usageBudgetStatus,
      daemonAlive: grokBotSurface.metrics.daemonAlive,
      updateStaged: grokBotSurface.metrics.updateStaged,
      cdpPort9333Open: cdpRes.open,
      webhookAliasCount: webhooksRes.aliasCount,
      activeTokenCount: tokensRes.activeTokenCount,
    },
    checks,
    fixesApplied,
    safetyGuarantees: {
      readOnlyGrokBot: true,
      secretsTouched: false,
      focusStolen: false,
      openDebugPortsCreated: 0,
    },
  };
}

export function formatDoctorReport(
  report: DoctorReport,
  options?: { color?: boolean },
): string {
  const useColor =
    options?.color ??
    (Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);

  const paint = (code: string, text: string): string =>
    useColor ? `\x1b[${code}m${text}\x1b[0m` : text;

  const badge = (status: DoctorSeverity): string => {
    switch (status) {
      case "ok":
        return paint("32;1", "[PASS]");
      case "info":
        return paint("36", "[INFO]");
      case "warn":
        return paint("33;1", "[WARN]");
      case "error":
        return paint("31;1", "[FAIL]");
    }
  };

  const lines: string[] = [];
  const modeLabel = report.dryRun ? "dry-run (read-only)" : "fix mode (safe local repairs)";
  lines.push(
    `${paint("1", `grokbot-link doctor`)} v${report.version} — ${modeLabel} (${report.metrics.durationMs}ms)`,
  );
  lines.push(
    paint(
      "2",
      `Platform: ${report.metrics.platform}/${report.metrics.arch} · Node v${report.metrics.nodeVersion} · Zero focus steal · Zero secret reads`,
    ),
  );
  lines.push("");

  for (const check of report.checks) {
    lines.push(`${badge(check.status)} ${paint("1", check.title)}`);
    lines.push(`       ${check.summary}`);
    if (check.fixed && check.fixNote) {
      lines.push(`       ${paint("32", `Fixed: ${check.fixNote}`)}`);
    } else if (check.remediation && check.status !== "ok") {
      lines.push(`       ${paint("2", `Hint: ${check.remediation}`)}`);
    }
  }

  if (report.fixesApplied.length > 0) {
    lines.push("");
    lines.push(paint("1", "Repairs Applied (safe local files only):"));
    for (const action of report.fixesApplied) {
      const tag = action.applied ? paint("32", "✓") : paint("31", "✗");
      lines.push(
        `  ${tag} [${action.checkId}] ${action.action} (${action.target})${action.error ? ` — ${action.error}` : ""}`,
      );
    }
  }

  lines.push("");
  const statusHeadline = report.ok
    ? paint("32;1", "HEALTHY")
    : paint("31;1", "ISSUES FOUND");
  lines.push(
    `Result: ${statusHeadline} — ${report.summary.ok} ok, ${report.summary.info} info, ${report.summary.warn} warn, ${report.summary.error} error` +
      (report.summary.fixed > 0 ? `, ${report.summary.fixed} fixed` : "") +
      (report.dryRun && report.summary.fixable > 0
        ? ` (${report.summary.fixable} auto-fixable via --fix)`
        : ""),
  );

  return `${lines.join("\n")}\n`;
}

function formatDoctorHelp(): string {
  return [
    "Usage: grokbot-link doctor [options]",
    "",
    "Dry-run read-only diagnostic check for grokbot-link and local Grok Bot runtime.",
    "",
    "Options:",
    "  --fix         Repair ONLY safe local grokbot-link dirs, 0600/0700 perms,",
    "                SQLite WAL database, and stale api-endpoint.json files.",
    "                Never touches Grok Bot chats, persistence, or secrets.",
    "  --json        Print machine-readable JSON report to stdout.",
    "  --strict      Exit with code 1 if any warnings are reported.",
    "  --no-color    Disable ANSI colors in text output.",
    "  -h, --help    Show this help message.",
    "",
    "Exit codes:",
    "  0  Healthy (no errors; warnings allowed unless --strict)",
    "  1  One or more error checks failed (or invalid CLI arguments)",
    "",
  ].join("\n");
}

/**
 * CLI entrypoint for `grokbot-link doctor [--fix] [--json]`.
 */
export async function runDoctorCli(
  argv: string[],
  io: DoctorCliIo = {},
): Promise<number> {
  const stdout = io.stdout ?? ((text: string) => process.stdout.write(text));
  const stderr = io.stderr ?? ((text: string) => process.stderr.write(text));

  let fix = false;
  let asJson = false;
  let strict = false;
  let noColor = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "-h" || arg === "--help") {
      stdout(formatDoctorHelp());
      return 0;
    }
    if (arg === "--fix") {
      fix = true;
      continue;
    }
    if (arg === "--json") {
      asJson = true;
      continue;
    }
    if (arg === "--strict") {
      strict = true;
      continue;
    }
    if (arg === "--no-color") {
      noColor = true;
      continue;
    }
    stderr(`Unknown option for doctor: ${arg}\nRun 'grokbot-link doctor --help' for usage.\n`);
    return 1;
  }

  try {
    const report = await runDoctor({
      fix,
      pathOptions: io.pathOptions,
      cdpHost: io.cdpHost,
      cdpPort: io.cdpPort,
      skipCdpProbe: io.skipCdpProbe,
    });

    if (asJson) {
      stdout(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      stdout(formatDoctorReport(report, { color: noColor ? false : undefined }));
    }

    if (report.summary.error > 0) return 1;
    if (strict && report.summary.warn > 0) return 1;
    return 0;
  } catch (err) {
    stderr(`doctor failed: ${sanitizeErrorMessage(err)}\n`);
    return 1;
  }
}
