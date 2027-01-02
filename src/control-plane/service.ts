/**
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
 * Unified Local Control-Plane Service Core (`GrokbotLinkService`).
 *
 * Every protocol surface — REST `/v1/*`, SSE (`Last-Event-ID`), Streamable HTTP
 * `/mcp` (`2025-03-26`), `stdio` bridge, opt-in OpenAI `/compat/openai/v1/*`,
 * and CLI helpers — shares this single service instance so authentication,
 * private-bot stealth (`404`), Persist-Before-Dispatch SQLite WAL runs,
 * Quota Guard circuit-breaking, Prompt-Injection Quarantine, outputSchema
 * validation, and honest `canRespondViaApi` semantics are enforced identically
 * everywhere.
 */

import fs from "node:fs";
import type { ServerResponse } from "node:http";
import path from "node:path";
import { AuditLogger } from "../core/audit.js";
import {
  TokenAuthManager,
  assertBotAccess,
  assertGroupAccess,
  assertScope,
  canAccessBot,
  canAccessGroup,
  hasScope,
  type AuthPrincipal,
} from "../core/auth.js";
import {
  assertNotForbiddenSecretPath,
  ensurePrivateDir,
  loadConfig,
  loadWebhooks,
  normalizeConfig,
  resolveAllPaths,
  writePrivateFileAtomic,
  type GrokBotLinkConfig,
  type PathResolveOptions,
  type ResolvedPaths,
} from "../core/config.js";
import {
  ACTIVE_RUN_STATUSES,
  ControlPlaneDb,
  TERMINAL_RUN_STATUSES,
  computePayloadFingerprint,
  generateActionId,
  toPublicRunView,
  type CrashRecoveryReport,
  type CrashRecoveryResolution,
  type PendingAction,
  type PendingActionKind,
  type PublicRunView,
  type RunDeliverable,
  type RunOutput,
  type RunOutputMessage,
  type RunStatus,
  type StoredRunRecord,
} from "../core/db.js";
import {
  AppError,
  badRequest,
  conflict,
  forbidden,
  notFound,
  payloadTooLarge,
  sanitizeErrorMessage,
  serviceUnavailable,
  unauthorized,
} from "../core/errors.js";
import { quarantineUntrustedText } from "../core/quarantine.js";
import { QuotaGuard } from "../core/quota-guard.js";
import {
  MAX_SCHEMA_REPAIR_RETRIES,
  buildRepairPrompt,
  validateStructuredOutput,
  type JsonSchema,
  type SchemaValidationError,
} from "../core/schema-validate.js";
import {
  SelfHealingEngine,
  type SelfHealingSummary,
} from "../core/self-healing.js";
import {
  L0PersistenceTransport,
  resolveSafeSubpath,
} from "../transports/l0-persistence.js";
import {
  CALLBACK_MAX_BODY_BYTES,
  L1WebhookTransport,
  computeFileSha256,
  type CallbackPayload,
} from "../transports/l1-webhook.js";
import {
  L2ConnectorHub,
  type HubProgressRecord,
  type HubTaskRecord,
  type HubTaskResult,
  type L2ConnectorHubOptions,
} from "../transports/l2-connector-hub.js";
import { L3XaiSearchTransport } from "../transports/l3-xai-search.js";
import {
  L4PipeCdpAdapter,
  isL4PipeCdpOptedIn,
  type L4PipeCdpOptions,
} from "../transports/l4-pipe-cdp.js";
import {
  L5AxBackgroundTransport,
  type L5AxBackgroundOptions,
} from "../transports/l5-ax-background.js";
import { MultiTransportRouter } from "../transports/router.js";
import type {
  Bot2BotTraceResult,
  BotRecord,
  CapabilityMatrix,
  DaemonStatus,
  DeliveryMode,
  DesktopStatus,
  DispatchAttachmentRef,
  DispatchDeliverable,
  DispatchResult,
  GroupRecord,
  LibraryPinRef,
  PermissionInboxItem,
  RoutineRecord,
  TranscriptEntry,
  TransportKind,
  UpdateMarker,
  UsageSnapshot,
  WebhookAuthMode,
  XSearchRequest,
  XSearchResult,
} from "../transports/types.js";
import { EventLedger, type EventTargetRef } from "./event-ledger.js";
import {
  FILE_LIMITS,
  FileControlPlane,
  sanitizeFilename,
  type FileRefRecord,
  type McpFileReadResult,
} from "./files.js";
import {
  MemoryManager,
  type MemoryEntry,
  type MemoryScopeKind,
} from "./memory.js";
import {
  RunEventHub,
  type SseEventFrame,
  type SseLeaseInfo,
} from "./sse.js";
import {
  VirtualGroupOrchestrator,
  type CreateVirtualGroupInput,
  type MemberDispatchResult,
  type UpdateVirtualGroupInput,
} from "./virtual-groups.js";

// ---------------------------------------------------------------------------
// Public Input / Output Contracts
// ---------------------------------------------------------------------------

export const SERVICE_VERSION = "0.1.0";
const MAX_WAIT_SECONDS = 300;
const MAX_ATTACHMENTS_PER_MESSAGE = 20;
const BACKGROUND_WATCH_TIMEOUT_SECONDS = 1_800;

const OWN_CREDENTIAL_BASENAMES: ReadonlySet<string> = new Set([
  "api-tokens.json",
  "webhooks.json",
  "cli-token.txt",
  "client-auth.json",
]);

export interface GrokbotLinkServiceOptions {
  paths?: PathResolveOptions;
  resolvedPaths?: ResolvedPaths;
  config?: Partial<GrokBotLinkConfig>;
  db?: ControlPlaneDb;
  auth?: TokenAuthManager;
  audit?: AuditLogger;
  quotaGuard?: QuotaGuard;
  sse?: RunEventHub;
  memory?: MemoryManager;
  eventLedger?: EventLedger;
  files?: FileControlPlane;
  virtualGroups?: VirtualGroupOrchestrator;
  router?: MultiTransportRouter;
  l0?: L0PersistenceTransport;
  l1?: L1WebhookTransport;
  l3?: L3XaiSearchTransport;
  l2?: L2ConnectorHub;
  l4?: L4PipeCdpAdapter;
  l5?: L5AxBackgroundTransport;
  selfHealing?: SelfHealingEngine;
  enableL2Hub?: boolean;
  l2Options?: L2ConnectorHubOptions;
  enableL4Cdp?: boolean;
  l4Options?: L4PipeCdpOptions;
  enableL5Ax?: boolean;
  l5Options?: L5AxBackgroundOptions;
  localBaseUrl?: string;
  allowLocalWebhooks?: boolean;
  fetchFn?: typeof fetch;
  /** Optional override for background Dropbox/transcript watcher deadline (seconds). */
  backgroundWatchTimeoutSeconds?: number;
}

export interface AttachmentInput {
  uploadId?: string;
  name?: string;
  data?: string;
}

export interface ListBotsInput {
  includeHidden?: boolean;
  includeArchived?: boolean;
  filter?: string;
  unreadOnly?: boolean;
  awaitingOnly?: boolean;
  limit?: number;
}

export interface ListBotsResult {
  bots: BotRecord[];
  matched: number;
  total: number;
  selectedBotId: string | null;
  persistedAt: string | null;
}

export interface ListGroupsResult {
  groups: GroupRecord[];
}

export interface SendToBotInput {
  bot: string;
  text?: string;
  attachments?: AttachmentInput[];
  mode?: string;
  waitSeconds?: number;
  idempotencyKey?: string;
  transport?: TransportKind;
  outputSchema?: JsonSchema;
  critical?: boolean;
  attachDropbox?: boolean;
  signal?: AbortSignal;
}

export interface SendToGroupInput {
  group: string;
  text?: string;
  attachments?: AttachmentInput[];
  mentions?: string[];
  waitSeconds?: number;
  idempotencyKey?: string;
  critical?: boolean;
  signal?: AbortSignal;
}

export interface GetRunInput {
  includeToolCalls?: boolean;
}

export interface ListRunsInput {
  limit?: number;
  targetId?: string;
  targetKind?: "bot" | "group";
  status?: RunStatus;
}

export interface RespondRunInput {
  runId: string;
  actionId: string;
  choice?: "allow" | "reject";
  answer?: unknown;
  action?: string;
  values?: Record<string, unknown>;
}

export interface ReadHistoryInput {
  kind: "bot" | "group";
  id: string;
  limit?: number;
  cursor?: string;
  includeToolCalls?: boolean;
  maxChars?: number;
}

export interface ReadHistoryResult {
  targetId: string;
  botId?: string;
  botName?: string;
  groupId?: string;
  groupName?: string;
  items: TranscriptEntry[];
  cursor: string | null;
  hasMore: boolean;
  running: boolean;
  persistedAt?: string | null;
  source: "local_cache" | "live";
}

export interface UploadAttachmentInput {
  buffer?: Buffer;
  data?: string;
  filename?: string;
  name?: string;
}

export interface UploadAttachmentResult {
  uploadId: string;
  name: string;
  mime: string;
  size: number;
  sha256: string;
  expiresAt: string;
}

export interface ReadMemoryInput {
  kind: MemoryScopeKind;
  id?: string;
  q?: string;
}

export interface ReadMemoryResult {
  entries: MemoryEntry[];
  topics: string[];
}

export interface WriteMemoryInput {
  action?: "add" | "edit" | "delete";
  kind: MemoryScopeKind;
  id?: string;
  entryId?: string;
  text?: string;
  topic?: string;
  pinned?: boolean;
}

export type WriteMemoryResult =
  | { entry: MemoryEntry; entries?: MemoryEntry[] }
  | { deleted: true; id: string };

export interface ServiceEmitEventInput {
  source: string;
  type: string;
  eventId?: string;
  threadKey?: string;
  title?: string;
  summary?: string;
  payload?: unknown;
  target?: { kind: "bot" | "group"; id: string };
  dryRun?: boolean;
}

export interface ServiceEmitEventResult {
  ledgerEventId: string;
  status: "accepted" | "dry_run" | "duplicate";
  trust: "external_untrusted";
  book: string;
  matchedSubscriptions: string[];
}

export interface SearchXInput extends XSearchRequest {}

export interface GetUsageInput {
  forceLiveRefresh?: boolean;
  includeProjection?: boolean;
}

export interface UsageReportResult extends UsageSnapshot {
  xSearchSpendTodayUsd: number;
  xSearchDailyCapUsd: number;
  quotaGuardEnabled: boolean;
}

export interface ListRoutinesInput {
  bot?: string;
  enabledOnly?: boolean;
  triggerType?: string;
  includeRuns?: boolean;
}

export interface ListRoutinesResult {
  total: number;
  matched: number;
  writerVersion: string | null;
  persistedAt: string | null;
  routines: RoutineRecord[];
  source: "local_cache";
}

export interface TriggerWebhookInput {
  alias: string;
  payload?: Record<string, unknown>;
  text?: string;
  authMode?: WebhookAuthMode;
  idempotencyKey?: string;
  attachDropbox?: boolean;
  waitSeconds?: number;
  outputSchema?: JsonSchema;
  critical?: boolean;
  signal?: AbortSignal;
}

export interface TriggerWebhookResult {
  runId: string;
  webhookId: string;
  alias: string;
  status: RunStatus;
  httpStatus?: number;
  remoteRunUuid: string | null;
  dropboxDir: string | null;
  deliveryMode: DeliveryMode | null;
  deliveryState: string;
  replyText: string | null;
  validatedOutput?: unknown;
  quarantineNonce?: string;
  securityFlags?: string[];
  run: PublicRunView;
}

export interface BotLifecycleInput {
  action: "inspect" | "export_template" | "create" | "update" | "delete";
  bot?: string;
  name?: string;
  description?: string;
  shape?: string;
  color?: string;
  systemPrompt?: string;
  promptFile?: string;
  confirmName?: string;
  signal?: AbortSignal;
}

export interface BotLifecycleResult {
  ok: boolean;
  action: BotLifecycleInput["action"];
  bot: BotRecord | { id: string; name: string; description?: string; isMain?: boolean };
  templateJson?: Record<string, unknown>;
  transportUsed: TransportKind;
}

export interface DaemonBridgeInput {
  action: "status" | "stage_input" | "read_artifact" | "list_artifacts";
  runId?: string;
  localPaths?: string[];
  artifactName?: string;
}

export interface DaemonBridgeArtifactInfo {
  name: string;
  size: number;
  sha256: string;
  fileRef: string;
  mime: string;
}

export interface DaemonBridgeResult {
  ok: boolean;
  action: DaemonBridgeInput["action"];
  daemon: DaemonStatus;
  dropboxDir: string;
  runId?: string;
  stagedPaths?: string[];
  artifacts?: DaemonBridgeArtifactInfo[];
  artifactFileRef?: string;
  artifactName?: string;
  sha256?: string;
  preview?: McpFileReadResult;
  replyText?: string | null;
  validatedOutput?: unknown;
}

export interface PermissionInboxInput {
  bot?: string;
  includeResolved?: boolean;
}

export interface PermissionInboxResult {
  pendingCount: number;
  totalCount: number;
  items: PermissionInboxItem[];
}

export interface Bot2BotTraceInput {
  bot?: string;
  sinceIso?: string;
  limit?: number;
}

export interface PagesInput {
  action: "list" | "read" | "export_markdown";
  bot?: string;
  pageId?: string;
  outFile?: string;
  signal?: AbortSignal;
}

export interface PagesResult {
  ok: boolean;
  action: PagesInput["action"];
  source?: "local_cache" | "live";
  degraded?: boolean;
  reason?: string;
  pages?: Array<{
    id: string;
    title?: string;
    botId?: string | null;
    pinned?: boolean;
    updatedAt?: string | null;
  }>;
  contentMarkdown?: string;
  quarantinedContent?: string;
  quarantineNonce?: string;
  securityFlags?: string[];
  savedPath?: string;
}

export interface HealthStatus {
  ok: boolean;
  version: string;
  startedAt: string;
  uptimeMs: number;
  sqliteWal: boolean;
  persistence: {
    dir: string;
    available: boolean;
    botCount: number;
  };
  desktop: DesktopStatus;
  daemon: DaemonStatus;
  updateMarker: UpdateMarker;
  activeRuns: number;
  activeSseLeases: SseLeaseInfo;
  selfHealing: SelfHealingSummary;
  security: {
    loopbackOnly: boolean;
    zeroFocusSteal: true;
    zeroSecretReads: true;
    openDebugPorts: 0;
  };
}

export interface WebhookCallbackResult {
  ok: true;
  runId: string;
  status: RunStatus;
  run: PublicRunView;
}

export interface SubscribeRunEventsOptions {
  res: ServerResponse;
  lastEventId?: string | null;
}

export interface SubscribeGlobalEventsOptions {
  res: ServerResponse;
  lastEventId?: string | null;
  botId?: string;
  groupId?: string;
  types?: string[];
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

function clampWaitSeconds(raw: number | undefined): number {
  if (raw === undefined || raw === null) return 0;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) {
    throw badRequest(
      `waitSeconds must be a number between 0 and ${MAX_WAIT_SECONDS}.`,
    );
  }
  return Math.min(MAX_WAIT_SECONDS, raw);
}

function isEnvTruthy(value: string | undefined): boolean {
  if (!value) return false;
  const norm = value.trim().toLowerCase();
  return norm === "1" || norm === "true" || norm === "yes";
}

function buildDeepLink(botId: string, requestId?: string): string {
  const base = `grokbot://bot/${encodeURIComponent(botId)}`;
  return requestId ? `${base}?requestId=${encodeURIComponent(requestId)}` : base;
}

function terminalEventNameForStatus(status: RunStatus): string {
  switch (status) {
    case "completed":
      return "run.completed";
    case "failed":
      return "run.failed";
    case "stopped":
      return "run.stopped";
    case "needs_verification":
      return "run.needs_verification";
    default:
      return "run.completed";
  }
}

function formatRespondAnswerText(input: RespondRunInput): string {
  if (input.choice) {
    return `Decision: ${input.choice}`;
  }
  if (typeof input.answer === "string") {
    return input.answer;
  }
  if (Array.isArray(input.answer)) {
    return input.answer.map((v) => String(v)).join(", ");
  }
  if (input.answer && typeof input.answer === "object") {
    const obj = input.answer as { selected?: unknown; custom?: unknown };
    const parts: string[] = [];
    if (Array.isArray(obj.selected) && obj.selected.length > 0) {
      parts.push(obj.selected.map((v) => String(v)).join(", "));
    } else if (typeof obj.selected === "string" && obj.selected.trim()) {
      parts.push(obj.selected.trim());
    }
    if (typeof obj.custom === "string" && obj.custom.trim()) {
      parts.push(obj.custom.trim());
    }
    if (parts.length > 0) return parts.join(" — ");
    return JSON.stringify(input.answer);
  }
  if (input.action) {
    return input.values
      ? `${input.action}: ${JSON.stringify(input.values)}`
      : input.action;
  }
  return "";
}

// ---------------------------------------------------------------------------
// Unified GrokbotLinkService
// ---------------------------------------------------------------------------

export class GrokbotLinkService {
  readonly version = SERVICE_VERSION;
  readonly startedAt: string;
  private readonly startedAtMs: number;

  readonly paths: ResolvedPaths;
  readonly config: GrokBotLinkConfig;
  readonly db: ControlPlaneDb;
  readonly auth: TokenAuthManager;
  readonly audit: AuditLogger;
  readonly quotaGuard: QuotaGuard;
  readonly sse: RunEventHub;
  readonly memory: MemoryManager;
  readonly eventLedger: EventLedger;
  readonly files: FileControlPlane;
  readonly virtualGroups: VirtualGroupOrchestrator;
  readonly router: MultiTransportRouter;
  readonly selfHealing: SelfHealingEngine;

  readonly l2Hub: L2ConnectorHub | null;
  readonly l4Cdp: L4PipeCdpAdapter | null;
  readonly l5Ax: L5AxBackgroundTransport | null;

  private localBaseUrl: string | null;
  private readonly backgroundWatchTimeoutSeconds: number;
  private readonly activeRunWatchers = new Map<string, AbortController>();
  private readonly botDispatchQueues = new Map<string, Promise<unknown>>();
  private closed = false;

  constructor(options: GrokbotLinkServiceOptions = {}) {
    this.startedAtMs = Date.now();
    this.startedAt = new Date(this.startedAtMs).toISOString();

    this.paths = options.resolvedPaths ?? resolveAllPaths(options.paths);
    const diskConfig = loadConfig(options.paths);
    this.config = options.config
      ? normalizeConfig({ ...diskConfig, ...options.config }, options.paths?.env)
      : diskConfig;

    this.localBaseUrl = options.localBaseUrl?.trim() || null;
    this.backgroundWatchTimeoutSeconds = Math.max(
      5,
      options.backgroundWatchTimeoutSeconds ?? BACKGROUND_WATCH_TIMEOUT_SECONDS,
    );

    this.db = options.db ?? new ControlPlaneDb(this.paths.dbFile);

    this.sse =
      options.sse ??
      new RunEventHub({
        maxConnections: this.config.rateLimit.maxSseConnections,
      });

    this.auth =
      options.auth ??
      new TokenAuthManager({
        tokensFilePath: this.paths.tokensFile,
        defaultRateLimitPerMinute: this.config.rateLimit.requestsPerMinute,
        defaultMaxConcurrentRuns: this.config.rateLimit.maxConcurrentRuns,
        onTokenRevoked: (tokenId) => {
          this.sse.revokeTokenStreams(tokenId);
        },
      });

    this.audit =
      options.audit ?? new AuditLogger({ filePath: this.paths.auditFile });

    this.quotaGuard =
      options.quotaGuard ?? new QuotaGuard(this.config.quota, this.db);

    this.memory = options.memory ?? new MemoryManager(this.paths.memoryDir);
    this.eventLedger =
      options.eventLedger ?? new EventLedger(this.paths.eventsDir);
    this.files = options.files ?? new FileControlPlane(this.paths.uploadsDir);
    this.virtualGroups =
      options.virtualGroups ??
      new VirtualGroupOrchestrator(this.paths.groupsFile);

    this.selfHealing =
      options.selfHealing ??
      new SelfHealingEngine({
        ...(options.paths ?? {}),
        env: {
          ...(options.paths?.env ?? process.env),
          GROKBOT_APP_SUPPORT_DIR: this.paths.grokBotAppSupportDir,
          GROKBOT_PERSISTENCE_DIR: this.paths.grokBotPersistenceDir,
          GROKBOT_LINK_HOME: this.paths.linkHome,
        },
      });

    // Optional M3/M4 adapters (strictly opt-in; never active by default)
    const enableL2 =
      options.l2 !== undefined ||
      options.enableL2Hub === true ||
      isEnvTruthy(options.paths?.env?.GROKBOT_LINK_ENABLE_L2_HUB ?? process.env.GROKBOT_LINK_ENABLE_L2_HUB);

    this.l2Hub =
      options.l2 ??
      (enableL2
        ? new L2ConnectorHub({
            enabled: true,
            ...(options.l2Options ?? {}),
            hooks: {
              ...(options.l2Options?.hooks ?? {}),
              onProgress: async (task, entry) => {
                await options.l2Options?.hooks?.onProgress?.(task, entry);
                this.handleL2ProgressHook(task, entry);
              },
              onResult: async (task, result) => {
                await options.l2Options?.hooks?.onResult?.(task, result);
                await this.handleL2ResultHook(task, result);
              },
            },
          })
        : null);

    const enableL4 =
      options.l4 !== undefined ||
      isL4PipeCdpOptedIn(
        options.enableL4Cdp,
        options.paths?.env ?? process.env,
      );

    this.l4Cdp =
      options.l4 ??
      (enableL4
        ? new L4PipeCdpAdapter({
            enabled: true,
            pathOptions: options.paths,
            ...(options.l4Options ?? {}),
          })
        : null);

    const enableL5 =
      options.l5 !== undefined ||
      options.enableL5Ax === true ||
      isEnvTruthy(options.paths?.env?.GROKBOT_LINK_ENABLE_L5_AX ?? process.env.GROKBOT_LINK_ENABLE_L5_AX);

    this.l5Ax =
      options.l5 ??
      (enableL5
        ? new L5AxBackgroundTransport(options.l5Options)
        : null);

    if (options.router) {
      this.router = options.router;
    } else {
      const l0 =
        options.l0 ??
        new L0PersistenceTransport({
          appSupportDir: this.paths.grokBotAppSupportDir,
          persistenceDir: this.paths.grokBotPersistenceDir,
          dotDir: this.paths.grokBotUserDir,
          warnAtPercent: this.config.quota.warnAtPercent,
          blockAtPercent: this.config.quota.blockNonCriticalAtPercent,
        });

      const webhooksPath = this.paths.webhooksFile;
      const l1 =
        options.l1 ??
        new L1WebhookTransport({
          webhooksFilePath: webhooksPath,
          aliases: () => loadWebhooks({ filePath: webhooksPath }),
          dropboxDir: this.config.dropboxDir ?? this.paths.dropboxDir,
          callbackBaseUrl: this.config.callbackBaseUrl,
          localCallbackBaseUrl: this.localBaseUrl ?? undefined,
          persistence: l0,
          allowLocalWebhooks: options.allowLocalWebhooks,
          fetchFn: options.fetchFn,
        });

      const l3 =
        options.l3 ??
        new L3XaiSearchTransport({
          apiBaseUrl: this.config.xai.apiBaseUrl,
          model: this.config.xai.model,
          quotaGuard: this.quotaGuard,
          fetchFn: options.fetchFn,
        });

      this.router = new MultiTransportRouter({
        l0,
        l1,
        l3,
        l2: this.l2Hub ?? undefined,
        l4: this.l4Cdp ?? undefined,
        l5: this.l5Ax ?? undefined,
        quotaGuard: this.quotaGuard,
        config: this.config,
        paths: options.paths,
        localCallbackBaseUrl: this.localBaseUrl ?? undefined,
      });
    }

    // Best-effort startup hygiene: sweep orphaned staged uploads from prior crashes
    try {
      this.files.sweepOrphanUploads();
    } catch {
      // Non-fatal
    }
  }

  setLocalBaseUrl(baseUrl: string | null): void {
    this.localBaseUrl = baseUrl ? baseUrl.replace(/\/+$/u, "") : null;
  }

  getLocalBaseUrl(): string | null {
    return this.localBaseUrl;
  }

  // -------------------------------------------------------------------------
  // Authorization & Target Resolution Helpers
  // -------------------------------------------------------------------------

  private requireScope(
    principal: AuthPrincipal | null,
    scope: Parameters<typeof assertScope>[1],
  ): void {
    if (principal) {
      assertScope(principal, scope);
    }
  }

  private lookupBotForPrincipal(
    principal: AuthPrincipal | null,
    trimmed: string,
  ): BotRecord | null {
    const allBots = this.router.listBots({
      includeHidden: true,
      limit: 500,
    }).bots;

    const exactId = allBots.find((b) => b.id === trimmed);
    if (exactId) return exactId;

    const exactName = allBots.find((b) => b.name === trimmed);
    if (exactName) return exactName;

    const lower = trimmed.toLowerCase();
    const ciName = allBots.find((b) => b.name.toLowerCase() === lower);
    if (ciName) return ciName;

    // Exclude unauthorized private bots before partial matching so private bot
    // existence can never leak through an ambiguity error message.
    const visibleForPartial = allBots.filter(
      (b) =>
        !principal ||
        !b.private ||
        canAccessBot(principal, { id: b.id, private: b.private }),
    );
    const partial = visibleForPartial.filter(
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
      throw badRequest(`Ambiguous bot reference "${trimmed}". Matches: ${sample}`);
    }
    return null;
  }

  private resolveAuthorizedBot(
    principal: AuthPrincipal | null,
    botRef: string,
    options?: { allowWebhookFallback?: boolean },
  ): BotRecord {
    const trimmed = (botRef ?? "").trim();
    if (!trimmed) {
      throw badRequest("Bot ID or name is required.");
    }

    const resolved = this.lookupBotForPrincipal(principal, trimmed);

    if (resolved) {
      if (principal) {
        assertBotAccess(principal, { id: resolved.id, private: resolved.private });
      }
      return resolved;
    }

    if (options?.allowWebhookFallback) {
      const alias = this.router.l1.resolveAlias({
        webhookAlias: trimmed,
        botId: trimmed,
        botName: trimmed,
      });
      if (alias) {
        const synthetic: BotRecord = {
          id: alias.botId ?? alias.alias,
          name: alias.botName ?? alias.alias,
          isMain: false,
          isGroup: false,
          private: false,
          busy: false,
          activeRunCount: 0,
          awaitingUserResponse: false,
          hasUnread: false,
          unreadCount: 0,
          capabilities: ["send_to_bot", "trigger_webhook"],
          transports: ["l1-webhook"],
          webhookAlias: alias.alias,
        };
        if (principal) {
          assertBotAccess(principal, { id: synthetic.id, private: false });
        }
        return synthetic;
      }
    }

    throw notFound("Bot not found.", "bot/not-found");
  }

  private resolveAuthorizedGroup(
    principal: AuthPrincipal | null,
    groupRef: string,
  ): GroupRecord {
    const trimmed = (groupRef ?? "").trim();
    if (!trimmed) {
      throw badRequest("Group ID or name is required.");
    }
    const rosterBots = this.router.listBots({
      includeHidden: true,
      limit: 500,
    }).bots;
    const group = this.virtualGroups.resolveGroup(trimmed, rosterBots);
    if (!group) {
      throw notFound(`Group '${trimmed}' not found.`, "group/not-found");
    }
    if (principal) {
      assertGroupAccess(principal, group);
    }
    return group;
  }

  private assertAuthorizedRun(
    principal: AuthPrincipal | null,
    run: StoredRunRecord | null,
  ): StoredRunRecord {
    if (!run) {
      throw notFound("Run not found.", "run/not-found");
    }
    if (!principal) {
      return run;
    }
    if (run.target.kind === "bot") {
      let liveBot: BotRecord | null = null;
      try {
        liveBot = this.router.resolveBot(run.target.id);
      } catch {
        liveBot = null;
      }
      const isPrivate =
        liveBot?.private ?? Boolean(run.inputMeta?.isPrivate ?? false);
      if (!canAccessBot(principal, { id: run.target.id, private: isPrivate })) {
        if (isPrivate) {
          // Private-bot stealth: never reveal existence
          throw notFound("Run not found.", "run/not-found");
        }
        throw forbidden(
          `Token '${principal.tokenId}' is not authorized to access run '${run.runId}'.`,
          "auth/forbidden",
        );
      }
    } else if (run.target.kind === "group") {
      if (!canAccessGroup(principal, run.target.id)) {
        throw forbidden(
          `Token '${principal.tokenId}' is not authorized to access group run '${run.runId}'.`,
          "auth/forbidden",
        );
      }
    }
    return run;
  }

  private buildAuthorizedBotLookup(
    principal: AuthPrincipal | null,
  ): { allById: Map<string, BotRecord>; isAllowed: (botId: string) => boolean } {
    const allBots = this.router.listBots({
      includeHidden: true,
      limit: 500,
    }).bots;
    const allById = new Map(allBots.map((b) => [b.id, b]));
    const isAllowed = (botId: string): boolean => {
      if (!principal) return true;
      const bot = allById.get(botId);
      if (!bot) {
        return principal.targetScope === "all_public" || principal.botIds.has(botId);
      }
      return canAccessBot(principal, { id: bot.id, private: bot.private });
    };
    return { allById, isAllowed };
  }

  // -------------------------------------------------------------------------
  // Per-Bot Dispatch Queue & Attachment Resolution
  // -------------------------------------------------------------------------

  private enqueueBotDispatch<T>(botId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.botDispatchQueues.get(botId) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(() => fn());
    this.botDispatchQueues.set(botId, next);
    next.finally(() => {
      if (this.botDispatchQueues.get(botId) === next) {
        this.botDispatchQueues.delete(botId);
      }
    });
    return next;
  }

  private resolveMessageAttachments(
    principal: AuthPrincipal | null,
    attachments: AttachmentInput[] | undefined,
  ): {
    refs: DispatchAttachmentRef[];
    fingerprints: string[];
    releaseAll: () => void;
  } {
    if (!attachments || attachments.length === 0) {
      return { refs: [], fingerprints: [], releaseAll: () => {} };
    }
    if (attachments.length > MAX_ATTACHMENTS_PER_MESSAGE) {
      throw badRequest(
        `At most ${MAX_ATTACHMENTS_PER_MESSAGE} attachments are allowed per message.`,
      );
    }

    const tokenId = principal?.tokenId ?? "local";
    const refs: DispatchAttachmentRef[] = [];
    const fingerprints: string[] = [];
    const acquiredUploadIds: string[] = [];
    let totalBytes = 0;

    const releaseAll = () => {
      for (const uid of acquiredUploadIds) {
        this.files.releaseUpload(uid);
      }
      acquiredUploadIds.length = 0;
    };

    try {
      for (const item of attachments) {
        if (!item || typeof item !== "object") {
          throw badRequest("Invalid attachment entry.");
        }
        if (item.uploadId && item.data) {
          throw badRequest(
            "Attachment cannot specify both uploadId and inline data.",
          );
        }

        if (item.uploadId) {
          const rec = this.files.acquireUpload(item.uploadId.trim(), tokenId);
          acquiredUploadIds.push(rec.uploadId);
          totalBytes += rec.size;
          if (totalBytes > FILE_LIMITS.maxFileBytes) {
            throw payloadTooLarge(
              `Combined attachments exceed ${FILE_LIMITS.maxFileBytes} bytes (32 MiB).`,
            );
          }
          refs.push({
            uploadId: rec.uploadId,
            localPath: rec.localPath,
            name: rec.name,
            mime: rec.mime,
            size: rec.size,
            sha256: rec.sha256,
          });
          fingerprints.push(rec.sha256);
        } else if (typeof item.data === "string") {
          const staged = this.files.stageUploadBase64({
            tokenId,
            data: item.data,
            filename: item.name,
          });
          const acquired = this.files.acquireUpload(staged.uploadId, tokenId);
          acquiredUploadIds.push(acquired.uploadId);
          totalBytes += acquired.size;
          if (totalBytes > FILE_LIMITS.maxFileBytes) {
            throw payloadTooLarge(
              `Combined attachments exceed ${FILE_LIMITS.maxFileBytes} bytes (32 MiB).`,
            );
          }
          refs.push({
            uploadId: acquired.uploadId,
            localPath: acquired.localPath,
            name: acquired.name,
            mime: acquired.mime,
            size: acquired.size,
            sha256: acquired.sha256,
          });
          fingerprints.push(acquired.sha256);
        } else {
          throw badRequest(
            "Each attachment must provide either uploadId or inline base64 data.",
          );
        }
      }
    } catch (err) {
      releaseAll();
      throw err;
    }

    return { refs, fingerprints, releaseAll };
  }

  private assertNotOwnOrForbiddenSecretPath(targetPath: string): void {
    assertNotForbiddenSecretPath(targetPath);

    const checkLexicalOwnCreds = (candidate: string): void => {
      const resolved = path.resolve(candidate);
      const base = path.basename(resolved).trim().toLowerCase();
      if (OWN_CREDENTIAL_BASENAMES.has(base)) {
        throw forbidden(
          "Access to control-plane credential or token storage files is strictly forbidden.",
          "api/forbidden-secret-path",
        );
      }
      const exactBlocked = [
        this.paths.tokensFile,
        this.paths.webhooksFile,
        path.join(this.paths.linkHome, "cli-token.txt"),
        path.join(this.paths.linkHome, "client-auth.json"),
      ];
      for (const blocked of exactBlocked) {
        if (resolved === path.resolve(blocked)) {
          throw forbidden(
            "Access to control-plane credential or token storage files is strictly forbidden.",
            "api/forbidden-secret-path",
          );
        }
      }
    };

    checkLexicalOwnCreds(targetPath);

    try {
      const real = fs.realpathSync(targetPath);
      assertNotForbiddenSecretPath(real);
      checkLexicalOwnCreds(real);
    } catch (err) {
      if (err instanceof AppError) throw err;
      // Target may not exist yet; check realpath of its parent directory as well.
      try {
        const realParent = fs.realpathSync(path.dirname(targetPath));
        const combined = path.join(realParent, path.basename(targetPath));
        assertNotForbiddenSecretPath(combined);
        checkLexicalOwnCreds(combined);
      } catch (parentErr) {
        if (parentErr instanceof AppError) throw parentErr;
      }
    }
  }

  /**
   * Resolves a regular, non-symlink file strictly contained within `baseDir`'s
   * canonical realpath. Returns `null` if missing, symlinked, outside `baseDir`,
   * or matching any secret/credential blacklist.
   */
  private resolveContainedRegularFile(
    baseDir: string,
    candidatePath: string,
  ): string | null {
    try {
      if (!candidatePath || !fs.existsSync(baseDir)) return null;
      const baseLstat = fs.lstatSync(baseDir);
      if (!baseLstat.isDirectory() || baseLstat.isSymbolicLink()) return null;
      const realBase = fs.realpathSync(baseDir);

      const resolvedCandidate = path.resolve(candidatePath);
      const lstat = fs.lstatSync(resolvedCandidate);
      if (lstat.isSymbolicLink() || !lstat.isFile()) return null;

      const realCandidate = fs.realpathSync(resolvedCandidate);
      if (!realCandidate.startsWith(realBase + path.sep)) {
        return null;
      }

      this.assertNotOwnOrForbiddenSecretPath(resolvedCandidate);
      this.assertNotOwnOrForbiddenSecretPath(realCandidate);
      return realCandidate;
    } catch {
      return null;
    }
  }

  private assertSafeRegularInputFile(
    rawPath: string,
  ): { realPath: string; size: number } {
    const abs = path.resolve(String(rawPath ?? "").trim());
    this.assertNotOwnOrForbiddenSecretPath(abs);

    let lstat: fs.Stats;
    try {
      lstat = fs.lstatSync(abs);
    } catch {
      throw notFound("Input file not found.", "file/not-found");
    }

    if (lstat.isSymbolicLink()) {
      let realTarget: string;
      try {
        realTarget = fs.realpathSync(abs);
      } catch {
        throw forbidden(
          "Symbolic links are forbidden for local file inputs.",
          "api/forbidden-secret-path",
        );
      }
      this.assertNotOwnOrForbiddenSecretPath(realTarget);
      throw forbidden(
        "Symbolic links are forbidden for local file inputs.",
        "api/forbidden-secret-path",
      );
    }

    const realPath = fs.realpathSync(abs);
    this.assertNotOwnOrForbiddenSecretPath(realPath);

    const stat = fs.statSync(realPath);
    if (!stat.isFile()) {
      throw badRequest("Only regular files are permitted.");
    }
    if (stat.size > FILE_LIMITS.maxFileBytes) {
      throw payloadTooLarge(
        `Input file exceeds ${FILE_LIMITS.maxFileBytes} bytes (32 MiB).`,
      );
    }
    return { realPath, size: stat.size };
  }

  private registerRunDeliverables(
    runId: string,
    deliverables: DispatchDeliverable[] | undefined,
    owner: {
      ownerKind: "bot" | "group" | "dropbox";
      ownerId: string;
      isPrivate: boolean;
      tokenId: string | null;
    },
    options?: { allowExistingFileRefs?: boolean },
  ): RunDeliverable[] {
    if (!deliverables || deliverables.length === 0) return [];
    const runDir = this.router.l1.getDropboxRunDir(runId);
    const out: RunDeliverable[] = [];
    for (const item of deliverables) {
      if (options?.allowExistingFileRefs && item.fileRef) {
        out.push({
          fileRef: item.fileRef,
          name: item.name,
          mime: item.mime ?? "application/octet-stream",
          size: item.size ?? 0,
          ...(item.sha256 ? { sha256: item.sha256 } : {}),
        });
        continue;
      }

      if (!item.localPath) {
        continue;
      }

      // Strictly confine deliverable registration to non-symlink regular files
      // whose realpath resides inside this run's Dropbox directory.
      const safePath = this.resolveContainedRegularFile(runDir, item.localPath);
      if (!safePath) {
        // Silently drop any out-of-sandbox or symlinked localPath (never echo it)
        continue;
      }

      try {
        const registered = this.files.registerFileRef({
          localPath: safePath,
          name: item.name || path.basename(safePath),
          ownerKind: owner.ownerKind,
          ownerId: owner.ownerId,
          isPrivate: owner.isPrivate,
          tokenId: owner.tokenId,
        });
        const sha256 = item.sha256 || computeFileSha256(safePath);
        out.push({
          fileRef: registered.fileRef,
          name: registered.name,
          mime: registered.mime,
          size: registered.size,
          sha256,
        });
      } catch {
        // Skip files rejected by security rules
      }
    }
    return out;
  }

  // -------------------------------------------------------------------------
  // Run Lifecycle Settlement Helpers (Quarantine + outputSchema + SSE)
  // -------------------------------------------------------------------------

  private publishAndPersistRunEvent(
    run: StoredRunRecord,
    event: string,
    data: unknown,
    isTerminal = false,
  ): SseEventFrame {
    try {
      this.db.appendRunEvent(run.runId, event, data);
    } catch {
      // Non-fatal if run was purged
    }
    const isPrivate = Boolean(run.inputMeta?.isPrivate);
    return this.sse.publishRunEvent(run.runId, event, data, {
      botId: run.target.kind === "bot" ? run.target.id : undefined,
      groupId: run.target.kind === "group" ? run.target.id : undefined,
      isPrivate,
      isTerminal,
    });
  }

  private stopBackgroundWatcher(runId: string): void {
    const controller = this.activeRunWatchers.get(runId);
    if (controller) {
      this.activeRunWatchers.delete(runId);
      controller.abort();
    }
  }

  private async settleRunCompleted(
    runId: string,
    payload: {
      rawText: string;
      source: string;
      deliverables?: DispatchDeliverable[];
      validatedOutput?: unknown;
      messages?: RunOutputMessage[];
      transport?: TransportKind | null;
      deliveryMode?: DeliveryMode | null;
      remoteRunUuid?: string | null;
      quarantineNonce?: string;
      securityFlags?: string[];
      repairAttempt?: number;
    },
  ): Promise<StoredRunRecord | null> {
    this.stopBackgroundWatcher(runId);
    const current = this.db.getRun(runId);
    if (!current || TERMINAL_RUN_STATUSES.has(current.status)) {
      return current;
    }

    const q = quarantineUntrustedText(payload.rawText ?? "", {
      source: payload.source,
      nonce: payload.quarantineNonce,
    });
    const combinedFlags = [
      ...new Set([...(payload.securityFlags ?? []), ...q.securityFlags]),
    ];

    // Validate outputSchema when supplied on the run
    let validatedOutput = payload.validatedOutput;
    let schemaErrors: SchemaValidationError[] | null = null;
    const outputSchema = current.inputMeta?.outputSchema as JsonSchema | undefined;

    if (outputSchema && typeof outputSchema === "object") {
      const candidate =
        validatedOutput !== undefined ? validatedOutput : q.cleanedText;
      const check = validateStructuredOutput(candidate, outputSchema);
      if (check.valid) {
        validatedOutput = check.value;
      } else {
        schemaErrors = check.errors;
        const attempt = payload.repairAttempt ?? 0;
        if (attempt < MAX_SCHEMA_REPAIR_RETRIES) {
          const repaired = await this.trySingleSchemaRepair(
            current,
            outputSchema,
            q.cleanedText,
            check.errors,
          );
          if (repaired) {
            validatedOutput = repaired.validatedOutput;
            schemaErrors = null;
          }
        }
      }
    }

    const registeredDeliverables = this.registerRunDeliverables(
      runId,
      payload.deliverables,
      {
        ownerKind: current.target.kind === "group" ? "group" : "bot",
        ownerId: current.target.id,
        isPrivate: Boolean(current.inputMeta?.isPrivate),
        tokenId: current.tokenId,
      },
      { allowExistingFileRefs: payload.source === "group_orchestrator" },
    );

    const messages: RunOutputMessage[] = payload.messages ?? [
      {
        botId: current.target.id,
        name: current.target.name,
        text: q.cleanedText,
        time: Date.now(),
      },
    ];

    const output: RunOutput = {
      text: q.wrappedText,
      truncated: false,
      fullFileRef: registeredDeliverables[0]?.fileRef ?? null,
      messages,
      deliverables: registeredDeliverables,
      quarantineNonce: q.nonce,
      securityFlags:
        schemaErrors && schemaErrors.length > 0
          ? [...combinedFlags, "output_schema_validation_failed"]
          : combinedFlags,
      ...(validatedOutput !== undefined ? { validatedOutput } : {}),
    };

    const updated = this.db.transitionRun(runId, "completed", {
      transport: payload.transport,
      deliveryMode: payload.deliveryMode,
      remoteRunUuid: payload.remoteRunUuid,
      output,
      error: null,
      dispatched: true,
    });

    const view = toPublicRunView(updated);
    this.publishAndPersistRunEvent(
      updated,
      "run.completed",
      {
        runId: updated.runId,
        status: updated.status,
        run: view,
      },
      true,
    );
    return updated;
  }

  private async trySingleSchemaRepair(
    run: StoredRunRecord,
    schema: JsonSchema,
    invalidRawOutput: string,
    errors: SchemaValidationError[],
  ): Promise<{ validatedOutput: unknown } | null> {
    if (run.transport !== "l1-webhook") return null;
    const usage = this.router.getUsage();
    const quotaCheck = this.quotaGuard.checkDispatch(usage);
    if (!quotaCheck.allowed) return null;

    const repairPrompt = buildRepairPrompt({
      schema,
      rawOutput: invalidRawOutput,
      errors,
      originalPrompt: run.inputText,
      attempt: 1,
    });

    this.publishAndPersistRunEvent(run, "progress.heartbeat", {
      runId: run.runId,
      phase: "schema_repair_retry",
      attempt: 1,
      errorCount: errors.length,
    });

    try {
      const repairRes = await this.router.dispatch({
        runId: `${run.runId}_repair1`,
        botId: run.target.id,
        botName: run.target.name,
        webhookAlias:
          typeof run.inputMeta?.webhookAlias === "string"
            ? run.inputMeta.webhookAlias
            : undefined,
        text: repairPrompt,
        outputSchema: schema,
        waitSeconds: 0,
      });
      if (repairRes.ok && repairRes.replyText) {
        const recheck = validateStructuredOutput(repairRes.replyText, schema);
        if (recheck.valid) {
          return { validatedOutput: recheck.value };
        }
      }
    } catch {
      // Never fail a completed run due to repair transport error
    }
    return null;
  }

  private settleRunFailed(
    runId: string,
    error: { code: string; message: string },
    meta?: {
      transport?: TransportKind | null;
      deliveryMode?: DeliveryMode | null;
      remoteRunUuid?: string | null;
      dispatched?: boolean;
    },
  ): StoredRunRecord | null {
    this.stopBackgroundWatcher(runId);
    const current = this.db.getRun(runId);
    if (!current || TERMINAL_RUN_STATUSES.has(current.status)) {
      return current;
    }

    const updated = this.db.transitionRun(runId, "failed", {
      transport: meta?.transport,
      deliveryMode: meta?.deliveryMode,
      remoteRunUuid: meta?.remoteRunUuid,
      dispatched: meta?.dispatched,
      error: {
        code: error.code,
        message: sanitizeErrorMessage(error.message),
      },
    });

    const view = toPublicRunView(updated);
    this.publishAndPersistRunEvent(
      updated,
      "run.failed",
      {
        runId: updated.runId,
        status: updated.status,
        error: view.error,
        run: view,
      },
      true,
    );
    return updated;
  }

  private settleRunWaitingHuman(
    runId: string,
    pendingAction: PendingAction,
    meta?: {
      transport?: TransportKind | null;
      deliveryMode?: DeliveryMode | null;
      remoteRunUuid?: string | null;
    },
  ): StoredRunRecord | null {
    const current = this.db.getRun(runId);
    if (!current || TERMINAL_RUN_STATUSES.has(current.status)) {
      return current;
    }

    const updated = this.db.transitionRun(runId, "waiting_human", {
      transport: meta?.transport,
      deliveryMode: meta?.deliveryMode,
      remoteRunUuid: meta?.remoteRunUuid,
      pendingAction,
      dispatched: true,
    });

    const view = toPublicRunView(updated);
    this.publishAndPersistRunEvent(
      updated,
      "human.required",
      {
        runId: updated.runId,
        status: updated.status,
        pendingAction: view.pendingAction,
        run: view,
      },
      false,
    );
    return updated;
  }

  private startBackgroundSettlement(
    run: StoredRunRecord,
    dispatchResult: DispatchResult,
    baselineSeq: number,
  ): void {
    if (this.closed) return;
    if (dispatchResult.transport === "l2-connector-hub") {
      // L2 hub settles via hooks (onProgress / onResult)
      return;
    }

    const controller = new AbortController();
    this.activeRunWatchers.set(run.runId, controller);

    const deliveryMode = dispatchResult.deliveryMode ?? "transcript-sync";

    if (deliveryMode === "dropbox") {
      void (async () => {
        try {
          const art = await this.router.l1.watchDropboxRun(run.runId, {
            timeoutSeconds: this.backgroundWatchTimeoutSeconds,
            signal: controller.signal,
          });
          if (controller.signal.aborted) return;
          if (art.ok) {
            await this.settleRunCompleted(run.runId, {
              rawText: art.replyText ?? "",
              source: "bot_reply_dropbox",
              deliverables: art.deliverables,
              validatedOutput: art.validatedOutput,
              transport: dispatchResult.transport,
              deliveryMode: "dropbox",
              remoteRunUuid: dispatchResult.remoteRunUuid,
            });
          } else if (art.error?.code !== "api/cancelled") {
            this.settleRunFailed(
              run.runId,
              art.error ?? {
                code: "dropbox/failed",
                message: "Dropbox artifact delivery failed.",
              },
              {
                transport: dispatchResult.transport,
                deliveryMode: "dropbox",
                remoteRunUuid: dispatchResult.remoteRunUuid,
                dispatched: true,
              },
            );
          }
        } catch (err) {
          if (!controller.signal.aborted) {
            this.settleRunFailed(
              run.runId,
              {
                code: "dropbox/watch-error",
                message: err instanceof Error ? err.message : String(err),
              },
              {
                transport: dispatchResult.transport,
                deliveryMode: "dropbox",
                dispatched: true,
              },
            );
          }
        } finally {
          if (this.activeRunWatchers.get(run.runId) === controller) {
            this.activeRunWatchers.delete(run.runId);
          }
        }
      })();
      return;
    }

    const isNativeGroupTarget =
      run.target.kind === "group" &&
      (run.inputMeta?.groupKind === "native" || run.mode === "native");

    if (
      deliveryMode === "transcript-sync" &&
      (run.target.kind === "bot" || isNativeGroupTarget)
    ) {
      void (async () => {
        try {
          const watched = await this.router.l0.watchTranscript(run.target.id, {
            afterSeq: baselineSeq,
            afterTimestampMs: Date.parse(run.createdAt),
            timeoutSeconds: this.backgroundWatchTimeoutSeconds,
            signal: controller.signal,
          });
          if (controller.signal.aborted) return;
          if (watched.status === "replied") {
            const combined = watched.replies.map((r) => r.text).join("\n\n");
            const groupMessages: RunOutputMessage[] | undefined =
              isNativeGroupTarget && watched.replies.length > 0
                ? watched.replies.map((r) => {
                    const senderBotId =
                      typeof r.metadata?.senderBotId === "string" &&
                      r.metadata.senderBotId.trim()
                        ? r.metadata.senderBotId
                        : (r.fromAgent ?? run.target.id);
                    const speakerName =
                      typeof r.metadata?.authorName === "string" &&
                      r.metadata.authorName.trim()
                        ? r.metadata.authorName
                        : (r.author ?? run.target.name);
                    return {
                      botId: senderBotId,
                      name: speakerName,
                      text: quarantineUntrustedText(r.text, {
                        source: "bot_reply_transcript",
                      }).cleanedText,
                      time: r.timestampMs ?? Date.now(),
                    };
                  })
                : undefined;
            await this.settleRunCompleted(run.runId, {
              rawText: combined,
              source: "bot_reply_transcript",
              ...(groupMessages ? { messages: groupMessages } : {}),
              transport: dispatchResult.transport,
              deliveryMode: "transcript-sync",
              remoteRunUuid: dispatchResult.remoteRunUuid,
            });
          } else if (watched.status === "waiting_human" && watched.pendingCard) {
            const card = watched.pendingCard;
            const kind: PendingActionKind =
              card.kind === "local-tool-permission" ||
              card.kind === "mobile-tool-permission"
                ? "approval"
                : card.kind === "widget"
                  ? "view"
                  : "question";
            // Honest M1-M2 semantics: native desktop widget/permission cards
            // are NOT answerable over L0+L1 unless opt-in L5 AX handles non-sensitive widget.
            const canRespondViaApi = false;
            this.settleRunWaitingHuman(
              run.runId,
              {
                kind,
                actionId: card.requestId || generateActionId(),
                botId: run.target.id,
                sessionId: dispatchResult.remoteRunUuid ?? run.runId,
                summary: card.promptOrAction,
                options: card.options,
                allowCustom: card.allowCustom,
                deepLink: card.deepLink,
                canRespondViaApi,
              },
              {
                transport: dispatchResult.transport,
                deliveryMode: "transcript-sync",
                remoteRunUuid: dispatchResult.remoteRunUuid,
              },
            );
          }
        } catch {
          // Leave running / recoverable if persistence directory is absent
        } finally {
          if (this.activeRunWatchers.get(run.runId) === controller) {
            this.activeRunWatchers.delete(run.runId);
          }
        }
      })();
    }
  }

  private handleL2ProgressHook(
    task: HubTaskRecord,
    entry: HubProgressRecord,
  ): void {
    const run = this.db.getRun(task.runId);
    if (!run || TERMINAL_RUN_STATUSES.has(run.status)) return;
    this.publishAndPersistRunEvent(run, "progress.heartbeat", {
      runId: run.runId,
      transport: "l2-connector-hub",
      leaseGeneration: entry.leaseGeneration,
      phase: entry.phase ?? "running",
      percent: entry.percent,
      note: entry.note,
      timestamp: entry.timestamp,
    });
  }

  private async handleL2ResultHook(
    task: HubTaskRecord,
    result: HubTaskResult,
  ): Promise<void> {
    const run = this.db.getRun(task.runId);
    if (!run || TERMINAL_RUN_STATUSES.has(run.status)) return;

    if (result.status === "completed") {
      await this.settleRunCompleted(task.runId, {
        rawText: result.summary,
        source: "l2_connector_hub",
        validatedOutput: result.data,
        deliverables: result.artifacts.map((a) => ({
          name: a.name,
          mime: a.mime,
          size: a.size,
          sha256: a.sha256,
          localPath: a.localPath,
          fileRef: a.fileRef,
        })),
        transport: "l2-connector-hub",
        deliveryMode: "https-callback",
        quarantineNonce: result.quarantineNonce,
        securityFlags: result.securityFlags,
      });
    } else if (result.status === "waiting_human") {
      this.settleRunWaitingHuman(
        task.runId,
        {
          kind: "question",
          actionId: generateActionId(),
          botId: run.target.id,
          sessionId: run.runId,
          summary: result.summary || "Cloud bot requested clarification.",
          canRespondViaApi: true,
        },
        { transport: "l2-connector-hub", deliveryMode: "https-callback" },
      );
    } else if (result.status === "stopped") {
      const { run: stopped } = this.db.cancelRunAtomic(
        task.runId,
        result.summary || "Stopped by cloud connector worker.",
      );
      this.publishAndPersistRunEvent(
        stopped,
        "run.stopped",
        { runId: stopped.runId, status: stopped.status, run: toPublicRunView(stopped) },
        true,
      );
    } else {
      this.settleRunFailed(
        task.runId,
        {
          code: "hub/task-failed",
          message: result.summary || "Cloud connector task failed.",
        },
        { transport: "l2-connector-hub", deliveryMode: "https-callback", dispatched: true },
      );
    }
  }

  // -------------------------------------------------------------------------
  // Category 1 — ALL 12 DS-Bot-Parity Methods
  // -------------------------------------------------------------------------

  /** 1. `grokbot_list_bots` */
  listBots(
    principal: AuthPrincipal | null,
    options: ListBotsInput = {},
  ): ListBotsResult {
    this.requireScope(principal, "read");
    const roster = this.router.listBots({
      includeHidden: options.includeHidden,
      includeArchived: options.includeArchived,
      filter: options.filter,
      unreadOnly: options.unreadOnly,
      awaitingOnly: options.awaitingOnly,
      limit: options.limit,
    });

    // Count active runs per bot from SQLite
    const activeRuns = [
      ...this.db.listRuns({ targetKind: "bot", status: "queued", limit: 200 }),
      ...this.db.listRuns({ targetKind: "bot", status: "running", limit: 200 }),
      ...this.db.listRuns({
        targetKind: "bot",
        status: "waiting_human",
        limit: 200,
      }),
    ];
    const activeCountByBot = new Map<string, number>();
    const waitingByBot = new Set<string>();
    for (const r of activeRuns) {
      activeCountByBot.set(
        r.target.id,
        (activeCountByBot.get(r.target.id) ?? 0) + 1,
      );
      if (r.status === "waiting_human") {
        waitingByBot.add(r.target.id);
      }
    }

    const filtered = roster.bots
      .filter((bot) =>
        principal
          ? canAccessBot(principal, { id: bot.id, private: bot.private })
          : true,
      )
      .map((bot) => {
        const activeRunCount = activeCountByBot.get(bot.id) ?? 0;
        return {
          ...bot,
          activeRunCount,
          busy: bot.busy || activeRunCount > 0,
          awaitingUserResponse:
            bot.awaitingUserResponse || waitingByBot.has(bot.id),
        };
      });

    return {
      bots: filtered,
      matched: filtered.length,
      total: filtered.length,
      selectedBotId:
        roster.selectedBotId &&
        filtered.some((b) => b.id === roster.selectedBotId)
          ? roster.selectedBotId
          : null,
      persistedAt: roster.persistedAt,
    };
  }

  /** 2. `grokbot_list_groups` */
  listGroups(principal: AuthPrincipal | null): ListGroupsResult {
    this.requireScope(principal, "read");
    const { allById, isAllowed } = this.buildAuthorizedBotLookup(principal);
    const combined = this.virtualGroups.listCombinedGroups([
      ...allById.values(),
    ]);

    const visibleGroups = combined
      .filter((g) => (principal ? canAccessGroup(principal, g.id) : true))
      .map((g) => ({
        ...g,
        // Redact unauthorized private members
        members: g.members.filter((m) => isAllowed(m.id)),
      }));

    return { groups: visibleGroups };
  }

  createGroup(
    principal: AuthPrincipal | null,
    input: CreateVirtualGroupInput,
  ): GroupRecord {
    this.requireScope(principal, "team:manage");
    const created = this.virtualGroups.createGroup(input);
    this.sse.publishGlobalEvent(
      "group.updated",
      { action: "created", group: created },
      { groupId: created.id },
    );
    return created;
  }

  updateGroup(
    principal: AuthPrincipal | null,
    groupId: string,
    patch: UpdateVirtualGroupInput,
  ): GroupRecord {
    this.requireScope(principal, "team:manage");
    if (principal) {
      assertGroupAccess(principal, { id: groupId });
    }
    const updated = this.virtualGroups.updateGroup(groupId, patch);
    this.sse.publishGlobalEvent(
      "group.updated",
      { action: "updated", group: updated },
      { groupId: updated.id },
    );
    return updated;
  }

  deleteGroup(
    principal: AuthPrincipal | null,
    groupId: string,
  ): { deleted: boolean; id: string } {
    this.requireScope(principal, "team:manage");
    if (principal) {
      assertGroupAccess(principal, { id: groupId });
    }
    const deleted = this.virtualGroups.deleteGroup(groupId);
    if (!deleted) {
      throw notFound(`Virtual group '${groupId}' not found.`, "group/not-found");
    }
    this.sse.publishGlobalEvent(
      "group.updated",
      { action: "deleted", groupId },
      { groupId },
    );
    return { deleted: true, id: groupId };
  }

  /** 3. `grokbot_send_to_bot` */
  async sendToBot(
    principal: AuthPrincipal | null,
    input: SendToBotInput,
  ): Promise<PublicRunView> {
    this.requireScope(principal, "message");

    if (input.mode !== undefined && input.mode !== "chat") {
      if (input.mode === "task") {
        throw new AppError(
          410,
          "api/bad-request",
          "Mode 'task' is retired; use mode 'chat'.",
        );
      }
      throw badRequest(`Unsupported mode '${input.mode}'; expected 'chat'.`);
    }

    const text = (input.text ?? "").trim();
    const hasAttachments =
      Array.isArray(input.attachments) && input.attachments.length > 0;
    if (!text && !hasAttachments) {
      throw badRequest(
        "Either 'text' or at least one attachment is required.",
      );
    }

    const waitSeconds = clampWaitSeconds(input.waitSeconds);
    const bot = this.resolveAuthorizedBot(principal, input.bot, {
      allowWebhookFallback: true,
    });

    const tokenId = principal?.tokenId ?? "local";
    const resolvedAttachments = this.resolveMessageAttachments(
      principal,
      input.attachments,
    );

    try {
      const payloadFingerprint = computePayloadFingerprint({
        targetKind: "bot",
        targetId: bot.id,
        mode: "chat",
        text,
        attachments: resolvedAttachments.fingerprints,
        transport: input.transport ?? null,
        outputSchema: input.outputSchema ?? null,
      });

      const activeBefore = principal
        ? this.db.countActiveRunsByToken(principal.tokenId)
        : 0;
      if (principal && !input.idempotencyKey) {
        this.auth.assertConcurrentRunSlot(principal, activeBefore);
      }

      // Pre-flight 0ms weekly Quota Guard check (before creating a brand-new run)
      const usage = this.router.getUsage();
      if (!input.idempotencyKey) {
        this.quotaGuard.assertDispatchAllowed(usage, {
          critical: input.critical,
        });
      }

      // Persist-Before-Dispatch atomic SQLite commit
      const { run, replayed } = this.db.createRunAtomic({
        target: { kind: "bot", id: bot.id, name: bot.name },
        mode: "chat",
        tokenId,
        inputText: text,
        inputMeta: {
          isPrivate: bot.private,
          webhookAlias: bot.webhookAlias ?? null,
          attachmentCount: resolvedAttachments.refs.length,
          ...(input.outputSchema ? { outputSchema: input.outputSchema } : {}),
        },
        idempotencyKey: input.idempotencyKey,
        payloadFingerprint,
        quotaSnapshot: usage,
        transport: input.transport ?? null,
      });

      if (replayed) {
        if (waitSeconds > 0 && ACTIVE_RUN_STATUSES.has(run.status)) {
          await this.sse.waitForRunSettlement(
            run.runId,
            waitSeconds * 1000,
            input.signal,
          );
          const refreshed = this.db.getRun(run.runId) ?? run;
          return toPublicRunView(refreshed);
        }
        return toPublicRunView(run);
      }

      // Enforce concurrent run slot & Quota Guard for non-replayed idempotent requests
      if (principal && activeBefore >= principal.maxConcurrentRuns) {
        this.db.releasePreDispatchIdempotency(run.runId);
        this.settleRunFailed(run.runId, {
          code: "api/concurrent-run-limit",
          message: `Concurrent active run limit reached (${principal.maxConcurrentRuns}).`,
        });
        this.auth.assertConcurrentRunSlot(principal, activeBefore);
      }

      const quotaCheck = this.quotaGuard.checkDispatch(usage, {
        critical: input.critical,
      });
      if (!quotaCheck.allowed) {
        this.db.releasePreDispatchIdempotency(run.runId);
        this.settleRunFailed(run.runId, {
          code: "quota/blocked",
          message: quotaCheck.reason ?? "Dispatch blocked by QuotaGuard.",
        });
        this.quotaGuard.assertDispatchAllowed(usage, {
          critical: input.critical,
        });
      }

      // Pre-dispatch abort releases idempotency key cleanly
      if (input.signal?.aborted) {
        this.db.releasePreDispatchIdempotency(run.runId);
        const { run: cancelled } = this.db.cancelRunAtomic(
          run.runId,
          "Client disconnected before dispatch.",
        );
        return toPublicRunView(cancelled);
      }

      // Dispatch serialized per-bot to prevent interleaved writes on the same bot
      await this.enqueueBotDispatch(bot.id, async () => {
        const freshBefore = this.db.getRun(run.runId);
        if (!freshBefore || TERMINAL_RUN_STATUSES.has(freshBefore.status)) {
          return;
        }

        // Capture baseline transcript seq BEFORE sending
        let baselineSeq = 0;
        try {
          const snap = this.router.l0.readTranscript(bot.id, { limit: 1 });
          const last = snap.items[snap.items.length - 1];
          if (last?.seq !== undefined) baselineSeq = last.seq;
        } catch {
          baselineSeq = 0;
        }

        // Issue single-use callback token only for explicit public relay or Local-Host Dropbox mode;
        // omit loopback callbackUrl in Zero-Setup Transcript Sync mode so L0 fs.watch activates cleanly.
        const matchedAlias = bot.webhookAlias
          ? this.router.l1.resolveAlias({ webhookAlias: bot.webhookAlias })
          : this.router.l1.resolveAlias({ botId: bot.id, botName: bot.name });
        const effectiveUseDropbox =
          input.attachDropbox ?? matchedAlias?.attachDropbox ?? false;
        const publicRelayBase =
          matchedAlias?.callbackBaseUrl?.trim() ||
          this.config.callbackBaseUrl?.trim() ||
          null;
        const callbackBase =
          publicRelayBase ?? (effectiveUseDropbox ? this.localBaseUrl : null);
        let callbackUrl: string | undefined;
        let callbackToken: string | undefined;
        if (callbackBase) {
          callbackToken = this.db.issueCallbackToken(run.runId);
          callbackUrl = `${callbackBase.replace(/\/+$/u, "")}/v1/callbacks/${callbackToken}`;
        }

        const dispatchRes = await this.router.dispatch({
          runId: run.runId,
          botId: bot.id,
          botName: bot.name,
          webhookAlias: bot.webhookAlias ?? undefined,
          text,
          attachments:
            resolvedAttachments.refs.length > 0
              ? resolvedAttachments.refs
              : undefined,
          idempotencyKey: input.idempotencyKey,
          attachDropbox: input.attachDropbox,
          callbackUrl,
          callbackToken,
          outputSchema: input.outputSchema,
          preferredTransport: input.transport,
          critical: input.critical,
          waitSeconds: 0,
          signal: input.signal,
        });

        await this.applyDispatchOutcome(run.runId, dispatchRes, baselineSeq);
      });

      if (waitSeconds > 0) {
        const current = this.db.getRun(run.runId);
        if (current && ACTIVE_RUN_STATUSES.has(current.status)) {
          await this.sse.waitForRunSettlement(
            run.runId,
            waitSeconds * 1000,
            input.signal,
          );
        }
      }

      const finalRun = this.db.getRun(run.runId) ?? run;
      return toPublicRunView(finalRun);
    } finally {
      resolvedAttachments.releaseAll();
    }
  }

  private async applyDispatchOutcome(
    runId: string,
    dispatchRes: DispatchResult,
    baselineSeq: number,
  ): Promise<StoredRunRecord | null> {
    const current = this.db.getRun(runId);
    if (!current || TERMINAL_RUN_STATUSES.has(current.status)) {
      return current;
    }

    if (!dispatchRes.ok || dispatchRes.deliveryState === "failed") {
      return this.settleRunFailed(
        runId,
        dispatchRes.error ?? {
          code: "webhook/dispatch-failed",
          message: "Transport dispatch failed.",
        },
        {
          transport: dispatchRes.transport,
          deliveryMode: dispatchRes.deliveryMode ?? null,
          remoteRunUuid: dispatchRes.remoteRunUuid ?? null,
          dispatched: true,
        },
      );
    }

    if (dispatchRes.deliveryState === "stopped") {
      const { run: stopped } = this.db.cancelRunAtomic(
        runId,
        dispatchRes.error?.message ?? "Run stopped by transport.",
      );
      this.publishAndPersistRunEvent(
        stopped,
        "run.stopped",
        { runId: stopped.runId, status: stopped.status, run: toPublicRunView(stopped) },
        true,
      );
      return stopped;
    }

    if (dispatchRes.deliveryState === "completed") {
      return this.settleRunCompleted(runId, {
        rawText: dispatchRes.replyText ?? "",
        source: `bot_reply_${dispatchRes.transport}`,
        deliverables: dispatchRes.deliverables,
        validatedOutput: dispatchRes.validatedOutput,
        transport: dispatchRes.transport,
        deliveryMode: dispatchRes.deliveryMode ?? null,
        remoteRunUuid: dispatchRes.remoteRunUuid ?? null,
        quarantineNonce: dispatchRes.quarantineNonce,
        securityFlags: dispatchRes.securityFlags,
      });
    }

    if (dispatchRes.deliveryState === "waiting_human") {
      return this.settleRunWaitingHuman(
        runId,
        {
          kind: "question",
          actionId: generateActionId(),
          botId: current.target.id,
          sessionId: dispatchRes.remoteRunUuid ?? runId,
          summary:
            dispatchRes.replyText ?? "Bot requested additional input to proceed.",
          deepLink: buildDeepLink(current.target.id),
          canRespondViaApi:
            dispatchRes.transport === "l1-webhook" ||
            dispatchRes.transport === "l2-connector-hub",
        },
        {
          transport: dispatchRes.transport,
          deliveryMode: dispatchRes.deliveryMode ?? null,
          remoteRunUuid: dispatchRes.remoteRunUuid ?? null,
        },
      );
    }

    // Accepted / in-flight
    const running = this.db.markDispatched(runId, {
      transport: dispatchRes.transport,
      deliveryMode: dispatchRes.deliveryMode ?? null,
      remoteRunUuid: dispatchRes.remoteRunUuid ?? null,
    });
    this.publishAndPersistRunEvent(running, "run.started", {
      runId: running.runId,
      status: running.status,
      transport: running.transport,
      deliveryMode: running.deliveryMode,
      remoteRunUuid: running.remoteRunUuid,
      timestamp: running.startedAt ?? new Date().toISOString(),
    });
    this.startBackgroundSettlement(running, dispatchRes, baselineSeq);
    return running;
  }

  /** 4. `grokbot_send_to_group` */
  async sendToGroup(
    principal: AuthPrincipal | null,
    input: SendToGroupInput,
  ): Promise<PublicRunView> {
    this.requireScope(principal, "message");

    const rawText = (input.text ?? "").trim();
    const hasAttachments =
      Array.isArray(input.attachments) && input.attachments.length > 0;
    if (!rawText && !hasAttachments) {
      throw badRequest(
        "Either 'text' or at least one attachment is required.",
      );
    }

    const waitSeconds = clampWaitSeconds(input.waitSeconds);
    const group = this.resolveAuthorizedGroup(principal, input.group);
    const tokenId = principal?.tokenId ?? "local";

    const resolvedAttachments = this.resolveMessageAttachments(
      principal,
      input.attachments,
    );

    try {
      const mentionPrefix =
        input.mentions && input.mentions.length > 0
          ? `${input.mentions.map((m) => (m.startsWith("@") ? m : `@${m}`)).join(" ")} `
          : "";
      const text = `${mentionPrefix}${rawText}`.trim();

      const payloadFingerprint = computePayloadFingerprint({
        targetKind: "group",
        targetId: group.id,
        mode: group.mode,
        text,
        mentions: input.mentions ?? [],
        attachments: resolvedAttachments.fingerprints,
      });

      const activeBefore = principal
        ? this.db.countActiveRunsByToken(principal.tokenId)
        : 0;
      if (principal && !input.idempotencyKey) {
        this.auth.assertConcurrentRunSlot(principal, activeBefore);
      }

      const usage = this.router.getUsage();
      if (!input.idempotencyKey) {
        this.quotaGuard.assertDispatchAllowed(usage, {
          critical: input.critical,
        });
      }

      const { run, replayed } = this.db.createRunAtomic({
        target: { kind: "group", id: group.id, name: group.name },
        mode: group.mode,
        tokenId,
        inputText: text,
        inputMeta: {
          groupKind: group.kind,
          mentions: input.mentions ?? [],
          attachmentCount: resolvedAttachments.refs.length,
        },
        idempotencyKey: input.idempotencyKey,
        payloadFingerprint,
        quotaSnapshot: usage,
      });

      if (replayed) {
        if (waitSeconds > 0 && ACTIVE_RUN_STATUSES.has(run.status)) {
          await this.sse.waitForRunSettlement(
            run.runId,
            waitSeconds * 1000,
            input.signal,
          );
          return toPublicRunView(this.db.getRun(run.runId) ?? run);
        }
        return toPublicRunView(run);
      }

      if (principal && activeBefore >= principal.maxConcurrentRuns) {
        this.db.releasePreDispatchIdempotency(run.runId);
        this.settleRunFailed(run.runId, {
          code: "api/concurrent-run-limit",
          message: `Concurrent active run limit reached (${principal.maxConcurrentRuns}).`,
        });
        this.auth.assertConcurrentRunSlot(principal, activeBefore);
      }

      const quotaCheck = this.quotaGuard.checkDispatch(usage, {
        critical: input.critical,
      });
      if (!quotaCheck.allowed) {
        this.db.releasePreDispatchIdempotency(run.runId);
        this.settleRunFailed(run.runId, {
          code: "quota/blocked",
          message: quotaCheck.reason ?? "Group dispatch blocked by QuotaGuard.",
        });
        this.quotaGuard.assertDispatchAllowed(usage, {
          critical: input.critical,
        });
      }

      if (input.signal?.aborted) {
        this.db.releasePreDispatchIdempotency(run.runId);
        const { run: cancelled } = this.db.cancelRunAtomic(
          run.runId,
          "Client disconnected before group dispatch.",
        );
        return toPublicRunView(cancelled);
      }

      // If native group has a direct L1 webhook alias, dispatch directly
      if (group.kind === "native") {
        const directAlias = this.router.l1.resolveAlias({
          botId: group.id,
          botName: group.name,
        });
        if (directAlias) {
          let baselineSeq = 0;
          try {
            const snap = this.router.l0.readTranscript(group.id, { limit: 1 });
            const last = snap.items[snap.items.length - 1];
            if (last?.seq !== undefined) baselineSeq = last.seq;
          } catch {
            baselineSeq = 0;
          }
          const res = await this.router.dispatch({
            runId: run.runId,
            webhookAlias: directAlias.alias,
            botId: group.id,
            botName: group.name,
            text,
            attachments: resolvedAttachments.refs,
            idempotencyKey: input.idempotencyKey,
            critical: input.critical,
            waitSeconds: 0,
            signal: input.signal,
          });
          await this.applyDispatchOutcome(run.runId, res, baselineSeq);
          if (waitSeconds > 0) {
            const cur = this.db.getRun(run.runId);
            if (cur && ACTIVE_RUN_STATUSES.has(cur.status)) {
              await this.sse.waitForRunSettlement(
                run.runId,
                waitSeconds * 1000,
                input.signal,
              );
            }
          }
          return toPublicRunView(this.db.getRun(run.runId) ?? run);
        }
      }

      // Filter group members by caller authorization
      const { isAllowed } = this.buildAuthorizedBotLookup(principal);
      const authorizedGroup: GroupRecord = {
        ...group,
        members: group.members.filter((m) => isAllowed(m.id)),
      };
      if (authorizedGroup.members.length === 0) {
        this.settleRunFailed(run.runId, {
          code: "auth/forbidden",
          message: "No authorized members available in target group.",
        });
        throw forbidden("No authorized members available in target group.");
      }

      const running = this.db.markDispatched(run.runId, {
        transport: "l1-webhook",
      });
      this.publishAndPersistRunEvent(running, "run.started", {
        runId: running.runId,
        status: running.status,
        groupId: group.id,
        mode: group.mode,
        memberCount: authorizedGroup.members.length,
        timestamp: running.startedAt ?? new Date().toISOString(),
      });

      const controller = new AbortController();
      this.activeRunWatchers.set(run.runId, controller);
      const memberAttachments = resolvedAttachments.refs.map((a) => ({ ...a }));
      const perMemberWait = Math.min(
        60,
        waitSeconds > 0 ? Math.max(5, Math.floor(waitSeconds / Math.max(1, authorizedGroup.members.length))) : 30,
      );

      const groupExecPromise = (async () => {
        try {
          const turn = await this.virtualGroups.executeGroupTurn({
            group: authorizedGroup,
            text,
            mentions: input.mentions,
            memoryManager: this.memory,
            signal: controller.signal,
            dispatchMember: async (req): Promise<MemberDispatchResult> => {
              const memberRunId = `${run.runId}_m${req.stepIndex}`;
              const dRes = await this.router.dispatch({
                runId: memberRunId,
                botId: req.member.id,
                botName: req.member.name,
                text: req.prompt,
                attachments:
                  memberAttachments.length > 0 ? memberAttachments : undefined,
                critical: input.critical,
                waitSeconds: perMemberWait,
                signal: req.signal,
              });

              const memberText =
                dRes.replyText ??
                (dRes.ok
                  ? `Dispatched to ${req.member.name} via ${dRes.transport} (${dRes.deliveryState}).`
                  : "");

              const registered = this.registerRunDeliverables(
                memberRunId,
                dRes.deliverables,
                {
                  ownerKind: "group",
                  ownerId: group.id,
                  isPrivate: false,
                  tokenId,
                },
              );

              const result: MemberDispatchResult = {
                ok: dRes.ok,
                botId: req.member.id,
                botName: req.member.name,
                text: memberText,
                deliverables: registered,
                error: dRes.error,
              };

              const latest = this.db.getRun(run.runId);
              if (latest && !TERMINAL_RUN_STATUSES.has(latest.status)) {
                this.publishAndPersistRunEvent(latest, "group.message", {
                  runId: run.runId,
                  groupId: group.id,
                  botId: req.member.id,
                  botName: req.member.name,
                  ok: result.ok,
                  stepIndex: req.stepIndex,
                  totalSteps: req.totalSteps,
                  text: result.text.slice(0, 2000),
                });
              }
              return result;
            },
          });

          if (controller.signal.aborted) return;

          if (turn.ok) {
            await this.settleRunCompleted(run.runId, {
              rawText: turn.output.text,
              source: "group_orchestrator",
              messages: turn.output.messages,
              deliverables: turn.output.deliverables.map((d) => ({
                name: d.name,
                localPath: d.localPath,
                fileRef: d.fileRef,
                mime: d.mime,
                size: d.size,
                sha256: d.sha256,
              })),
              transport: "l1-webhook",
            });
          } else {
            const firstErr = turn.memberResults.find((r) => r.error)?.error;
            this.settleRunFailed(
              run.runId,
              firstErr ?? {
                code: "group/all-members-failed",
                message: `All ${turn.failedCount} group member dispatches failed.`,
              },
              { transport: "l1-webhook", dispatched: true },
            );
          }
        } catch (err) {
          if (!controller.signal.aborted) {
            this.settleRunFailed(
              run.runId,
              {
                code: "group/orchestration-failed",
                message: err instanceof Error ? err.message : String(err),
              },
              { transport: "l1-webhook", dispatched: true },
            );
          }
        } finally {
          if (this.activeRunWatchers.get(run.runId) === controller) {
            this.activeRunWatchers.delete(run.runId);
          }
        }
      })();

      if (waitSeconds > 0) {
        await Promise.race([
          groupExecPromise,
          this.sse.waitForRunSettlement(
            run.runId,
            waitSeconds * 1000,
            input.signal,
          ),
        ]);
      } else {
        // Keep detached execution errors from going unhandled
        void groupExecPromise;
      }

      return toPublicRunView(this.db.getRun(run.runId) ?? running);
    } finally {
      resolvedAttachments.releaseAll();
    }
  }

  /** 5. `grokbot_get_run` */
  getRun(
    principal: AuthPrincipal | null,
    runId: string,
    _options?: GetRunInput,
  ): PublicRunView {
    this.requireScope(principal, "read");
    const run = this.assertAuthorizedRun(principal, this.db.getRun(runId));
    return toPublicRunView(run);
  }

  listRuns(
    principal: AuthPrincipal | null,
    filters: ListRunsInput = {},
  ): { runs: PublicRunView[] } {
    this.requireScope(principal, "read");
    const rows = this.db.listRuns({
      limit: filters.limit,
      targetId: filters.targetId,
      targetKind: filters.targetKind,
      status: filters.status,
    });

    const { isAllowed } = this.buildAuthorizedBotLookup(principal);
    const visible = rows.filter((r) => {
      if (!principal) return true;
      if (r.target.kind === "bot") {
        const isPrivate = Boolean(r.inputMeta?.isPrivate);
        return (
          isAllowed(r.target.id) &&
          canAccessBot(principal, { id: r.target.id, private: isPrivate })
        );
      }
      return canAccessGroup(principal, r.target.id);
    });

    return { runs: visible.map(toPublicRunView) };
  }

  /** 6. `grokbot_respond_run` (with honest `canRespondViaApi` semantics) */
  async respondRun(
    principal: AuthPrincipal | null,
    input: RespondRunInput,
  ): Promise<PublicRunView> {
    this.requireScope(principal, "card:respond");
    if (!input.runId || !input.runId.trim()) {
      throw badRequest("runId is required.");
    }
    if (!input.actionId || !input.actionId.trim()) {
      throw badRequest("actionId is required.");
    }

    const current = this.assertAuthorizedRun(
      principal,
      this.db.getRun(input.runId.trim()),
    );

    if (current.status !== "waiting_human") {
      throw conflict(
        `Run '${current.runId}' is in status '${current.status}' and is not waiting for human input.`,
        "run/not-waiting",
      );
    }

    const pending = current.pendingAction;
    if (!pending || pending.actionId !== input.actionId.trim()) {
      throw conflict(
        `Stale or mismatched actionId '${input.actionId}' for run '${current.runId}'.`,
        "run/stale-action",
      );
    }

    // Tool approval cards strictly require `approval` scope
    if (pending.kind === "approval") {
      this.requireScope(principal, "approval");
    }

    // Permanent security boundary: secret & browser_hold can NEVER be answered via API
    if (pending.kind === "secret" || pending.kind === "browser_hold") {
      throw forbidden(
        `Pending action '${pending.kind}' cannot be answered via API; complete it directly in Grok Bot.app.`,
        "api/action-not-permitted",
        {
          kind: pending.kind,
          deepLink: pending.deepLink ?? buildDeepLink(current.target.id),
        },
      );
    }

    // Optional L5 widget response only when explicitly opted-in and allowed
    let handledViaL5 = false;
    if (!pending.canRespondViaApi) {
      if (
        pending.kind === "view" &&
        this.l5Ax &&
        typeof input.answer === "string" &&
        input.answer.trim()
      ) {
        const l5Cap = await this.l5Ax.probe();
        if (l5Cap.available) {
          await this.l5Ax.respondWidgetOption({
            botName: current.target.name,
            optionText: input.answer.trim(),
          });
          handledViaL5 = true;
        }
      }
      if (!handledViaL5) {
        throw forbidden(
          `Pending action '${pending.kind}' has canRespondViaApi=false; complete it directly in Grok Bot.app.`,
          "api/action-not-permitted",
          {
            kind: pending.kind,
            deepLink: pending.deepLink ?? buildDeepLink(current.target.id),
          },
        );
      }
    }

    const { run: resumed } = this.db.respondPendingActionAtomic(
      current.runId,
      input.actionId.trim(),
      { allowNonApiOverride: handledViaL5 },
    );

    const responseText = formatRespondAnswerText(input);
    this.publishAndPersistRunEvent(resumed, "run.resumed", {
      runId: resumed.runId,
      actionId: input.actionId.trim(),
      kind: pending.kind,
      status: resumed.status,
      timestamp: new Date().toISOString(),
    });

    // Forward structured question answer to L1 webhook if configured and not already clicked via L5
    if (!handledViaL5 && responseText && resumed.target.kind === "bot") {
      const alias = this.router.l1.resolveAlias({
        botId: resumed.target.id,
        botName: resumed.target.name,
      });
      if (alias) {
        await this.router.dispatch({
          runId: resumed.runId,
          webhookAlias: alias.alias,
          botId: resumed.target.id,
          botName: resumed.target.name,
          text: `[Response to actionId=${pending.actionId}]\n${responseText}`,
          payload: {
            run_id: resumed.runId,
            action_id: pending.actionId,
            response: {
              choice: input.choice,
              answer: input.answer,
              action: input.action,
              values: input.values,
            },
          },
          waitSeconds: 0,
        });
      }
    }

    return toPublicRunView(this.db.getRun(resumed.runId) ?? resumed);
  }

  /** 7. `grokbot_cancel_run` */
  async cancelRun(
    principal: AuthPrincipal | null,
    runId: string,
  ): Promise<PublicRunView> {
    this.requireScope(principal, "message");
    if (!runId || !runId.trim()) {
      throw badRequest("runId is required.");
    }
    const existing = this.assertAuthorizedRun(
      principal,
      this.db.getRun(runId.trim()),
    );

    this.stopBackgroundWatcher(existing.runId);
    const { run: cancelled, alreadyTerminal, wasDispatched } =
      this.db.cancelRunAtomic(existing.runId, "Run cancelled by caller.");

    if (!alreadyTerminal) {
      if (!wasDispatched) {
        this.db.releasePreDispatchIdempotency(existing.runId);
      }
      try {
        await this.router.cancel(
          existing.runId,
          existing.transport ?? undefined,
        );
      } catch {
        // SQLite stopped state is authoritative even if remote cancel is best-effort
      }
      const view = toPublicRunView(cancelled);
      this.publishAndPersistRunEvent(
        cancelled,
        "run.stopped",
        {
          runId: cancelled.runId,
          status: cancelled.status,
          error: view.error,
          run: view,
        },
        true,
      );
    }

    return toPublicRunView(cancelled);
  }

  /** 8. `grokbot_read_history` */
  readHistory(
    principal: AuthPrincipal | null,
    input: ReadHistoryInput,
  ): ReadHistoryResult {
    this.requireScope(principal, "read");
    const limit = Math.max(1, Math.min(200, Math.floor(input.limit ?? 40)));

    if (input.kind === "bot") {
      const bot = this.resolveAuthorizedBot(principal, input.id);
      const history = this.router.readHistory(bot.id, {
        limit,
        cursor: input.cursor,
        includeToolCalls: input.includeToolCalls,
        maxChars: input.maxChars,
      });

      // Auto-register fileRef handles for readable local attachments
      const enrichedItems: TranscriptEntry[] = history.items.map((item) => {
        if (!item.attachments || item.attachments.length === 0) return item;
        const enrichedAttachments = item.attachments.map((att) => {
          if (att.fileRef || !att.filePath) return att;
          try {
            const absAtt = path.resolve(att.filePath);
            this.assertNotOwnOrForbiddenSecretPath(absAtt);
            const attLstat = fs.lstatSync(absAtt);
            if (!attLstat.isSymbolicLink() && attLstat.isFile()) {
              const realAtt = fs.realpathSync(absAtt);
              this.assertNotOwnOrForbiddenSecretPath(realAtt);
              const registered = this.files.registerFileRef({
                localPath: realAtt,
                name: att.fileName,
                ownerKind: "bot",
                ownerId: bot.id,
                isPrivate: bot.private,
                tokenId: principal?.tokenId ?? null,
              });
              return {
                ...att,
                fileRef: registered.fileRef,
                mimeType: att.mimeType ?? registered.mime,
                byteSize: att.byteSize ?? registered.size,
              };
            }
          } catch {
            // Skip forbidden, symlinked, or unreadable local paths
          }
          return att;
        });
        return { ...item, attachments: enrichedAttachments };
      });

      return {
        targetId: bot.id,
        botId: bot.id,
        botName: bot.name,
        items: enrichedItems,
        cursor: history.cursor,
        hasMore: history.hasMore,
        running: history.running || bot.busy,
        persistedAt: history.persistedAt,
        source: history.source,
      };
    }

    if (input.kind === "group") {
      const group = this.resolveAuthorizedGroup(principal, input.id);
      if (group.kind === "native") {
        const history = this.router.readHistory(group.id, {
          limit,
          cursor: input.cursor,
          includeToolCalls: input.includeToolCalls,
          maxChars: input.maxChars,
        });
        return {
          targetId: group.id,
          groupId: group.id,
          groupName: group.name,
          items: history.items,
          cursor: history.cursor,
          hasMore: history.hasMore,
          running: history.running || group.busy,
          persistedAt: history.persistedAt,
          source: history.source,
        };
      }

      // Virtual group history from durable SQLite group runs
      const groupRuns = this.db
        .listRuns({ targetKind: "group", targetId: group.id, limit })
        .reverse();
      const items: TranscriptEntry[] = [];
      for (const r of groupRuns) {
        items.push({
          id: `${r.runId}:in`,
          kind: "message",
          role: "user",
          text: r.inputText,
          timestamp: r.createdAt,
          timestampMs: Date.parse(r.createdAt),
        });
        if (r.output) {
          if (r.output.messages.length > 0) {
            for (let i = 0; i < r.output.messages.length; i += 1) {
              const m = r.output.messages[i];
              items.push({
                id: `${r.runId}:out:${i}`,
                kind: "message",
                role: "assistant",
                author: m.name,
                text: m.text,
                timestamp: new Date(m.time).toISOString(),
                timestampMs: m.time,
              });
            }
          } else if (r.output.text) {
            items.push({
              id: `${r.runId}:out`,
              kind: "message",
              role: "assistant",
              text: r.output.text,
              timestamp: r.finishedAt ?? r.updatedAt,
              timestampMs: Date.parse(r.finishedAt ?? r.updatedAt),
            });
          }
        }
      }

      return {
        targetId: group.id,
        groupId: group.id,
        groupName: group.name,
        items: items.slice(-limit),
        cursor: null,
        hasMore: false,
        running: this.virtualGroups.isGroupBusy(group.id),
        source: "local_cache",
      };
    }

    throw badRequest(`Unsupported history kind '${String(input.kind)}'.`);
  }

  /** 9. `grokbot_read_file` */
  readFile(
    principal: AuthPrincipal | null,
    fileRef: string,
  ): McpFileReadResult {
    this.requireScope(principal, "read");
    if (!fileRef || !fileRef.trim()) {
      throw badRequest("fileRef is required.");
    }
    return this.files.readFileForMcp(fileRef.trim(), principal);
  }

  getFileDownload(
    principal: AuthPrincipal | null,
    fileRef: string,
  ): { record: FileRefRecord; contentDisposition: string } {
    this.requireScope(principal, "read");
    if (!fileRef || !fileRef.trim()) {
      throw badRequest("fileRef is required.");
    }
    return this.files.getFileRefForDownload(fileRef.trim(), principal);
  }

  /** Attachment staging (`POST /v1/uploads`) */
  uploadAttachment(
    principal: AuthPrincipal | null,
    input: UploadAttachmentInput,
  ): UploadAttachmentResult {
    this.requireScope(principal, "message");
    const tokenId = principal?.tokenId ?? "local";
    const filename = input.filename ?? input.name;

    if (input.buffer && Buffer.isBuffer(input.buffer)) {
      const releaseBudget = this.files.reserveInflightBodyBytes(
        input.buffer.length,
      );
      try {
        const rec = this.files.stageUploadBuffer({
          tokenId,
          buffer: input.buffer,
          filename,
        });
        return {
          uploadId: rec.uploadId,
          name: rec.name,
          mime: rec.mime,
          size: rec.size,
          sha256: rec.sha256,
          expiresAt: new Date(rec.expiresAtMs).toISOString(),
        };
      } finally {
        releaseBudget();
      }
    }

    if (typeof input.data === "string") {
      const releaseBudget = this.files.reserveInflightBodyBytes(
        Buffer.byteLength(input.data, "utf8"),
      );
      try {
        const rec = this.files.stageUploadBase64({
          tokenId,
          data: input.data,
          filename,
        });
        return {
          uploadId: rec.uploadId,
          name: rec.name,
          mime: rec.mime,
          size: rec.size,
          sha256: rec.sha256,
          expiresAt: new Date(rec.expiresAtMs).toISOString(),
        };
      } finally {
        releaseBudget();
      }
    }

    throw badRequest(
      "Upload requires either binary buffer or base64 'data' string.",
    );
  }

  /** 10. `grokbot_read_memory` */
  readMemory(
    principal: AuthPrincipal | null,
    input: ReadMemoryInput,
  ): ReadMemoryResult {
    this.requireScope(principal, "memory:read");
    const ref = this.resolveAuthorizedMemoryScope(principal, input.kind, input.id);
    const res = this.memory.readMemory(ref, { q: input.q });
    return {
      entries: res.entries,
      topics: res.topics,
    };
  }

  /** 11. `grokbot_write_memory` */
  writeMemory(
    principal: AuthPrincipal | null,
    input: WriteMemoryInput,
  ): WriteMemoryResult {
    this.requireScope(principal, "memory:write");
    const ref = this.resolveAuthorizedMemoryScope(principal, input.kind, input.id);
    const action = input.action ?? "add";
    const actorTokenId = principal?.tokenId ?? null;

    if (action === "add") {
      if (!input.text || !input.text.trim()) {
        throw badRequest("'text' is required when action is 'add'.");
      }
      return this.memory.addMemory(ref, {
        text: input.text,
        topic: input.topic,
        pinned: input.pinned,
        actorTokenId,
      });
    }

    if (action === "edit") {
      if (!input.entryId || !input.entryId.trim()) {
        throw badRequest("'entryId' is required when action is 'edit'.");
      }
      if (!input.text || !input.text.trim()) {
        throw badRequest("'text' is required when action is 'edit'.");
      }
      return this.memory.editMemory(ref, {
        entryId: input.entryId.trim(),
        text: input.text,
        pinned: input.pinned,
        actorTokenId,
      });
    }

    if (action === "delete") {
      if (!input.entryId || !input.entryId.trim()) {
        throw badRequest("'entryId' is required when action is 'delete'.");
      }
      return this.memory.deleteMemory(ref, {
        entryId: input.entryId.trim(),
        actorTokenId,
      });
    }

    throw badRequest(`Unsupported memory action '${String(action)}'.`);
  }

  private resolveAuthorizedMemoryScope(
    principal: AuthPrincipal | null,
    kind: MemoryScopeKind,
    id?: string,
  ): { kind: MemoryScopeKind; id?: string; isPrivate?: boolean } {
    if (kind === "team") {
      return { kind: "team" };
    }
    if (kind === "bot") {
      if (!id || !id.trim()) {
        throw badRequest("Bot id or name is required for bot memory scope.");
      }
      // Resolve via L0 if present, or authorize literal ID if running without L0 roster
      const bot = this.lookupBotForPrincipal(principal, id.trim());
      if (bot) {
        if (principal) {
          assertBotAccess(principal, { id: bot.id, private: bot.private });
        }
        return { kind: "bot", id: bot.id, isPrivate: bot.private };
      }
      if (principal) {
        assertBotAccess(principal, { id: id.trim(), private: false });
      }
      return { kind: "bot", id: id.trim(), isPrivate: false };
    }
    if (kind === "group") {
      if (!id || !id.trim()) {
        throw badRequest("Group id or name is required for group memory scope.");
      }
      const rosterBots = this.router.listBots({
        includeHidden: true,
        limit: 500,
      }).bots;
      const group = this.virtualGroups.resolveGroup(id.trim(), rosterBots);
      const resolvedId = group?.id ?? id.trim();
      if (principal) {
        assertGroupAccess(principal, { id: resolvedId });
      }
      return { kind: "group", id: resolvedId };
    }
    throw badRequest(`Unsupported memory kind '${String(kind)}'.`);
  }

  /** 12. `grokbot_emit_event` */
  emitEvent(
    principal: AuthPrincipal | null,
    input: ServiceEmitEventInput,
  ): ServiceEmitEventResult {
    this.requireScope(principal, "event:ingest");

    let target: EventTargetRef | undefined;
    if (input.target) {
      if (input.target.kind === "bot") {
        const bot = this.resolveAuthorizedBot(principal, input.target.id, {
          allowWebhookFallback: true,
        });
        target = { kind: "bot", id: bot.id, isPrivate: bot.private };
      } else if (input.target.kind === "group") {
        const group = this.resolveAuthorizedGroup(principal, input.target.id);
        target = { kind: "group", id: group.id };
      } else {
        throw badRequest(
          `Unsupported event target kind '${String(input.target.kind)}'.`,
        );
      }
    }

    const res = this.eventLedger.ingest({
      tokenId: principal?.tokenId ?? "local",
      source: input.source,
      type: input.type,
      eventId: input.eventId,
      threadKey: input.threadKey,
      title: input.title,
      summary: input.summary,
      payload: input.payload,
      target,
      dryRun: input.dryRun,
    });

    if (res.status !== "duplicate") {
      this.sse.publishGlobalEvent("external.event", res.record, {
        botId: target?.kind === "bot" ? target.id : undefined,
        groupId: target?.kind === "group" ? target.id : undefined,
        isPrivate: target?.isPrivate,
      });
    }

    return {
      ledgerEventId: res.ledgerEventId,
      status: res.status,
      trust: res.trust,
      book: res.book,
      matchedSubscriptions: res.matchedSubscriptions,
    };
  }

  // -------------------------------------------------------------------------
  // Category 2 — Grok Bot-Native Methods (M0–M2 + Opt-In L4/L5)
  // -------------------------------------------------------------------------

  /** 13. `grokbot_search_x` */
  async searchX(
    principal: AuthPrincipal | null,
    input: SearchXInput,
  ): Promise<XSearchResult> {
    this.requireScope(principal, "read");
    const mode = input.mode ?? "auto";
    const willUseDeepL1 =
      mode === "deep" || (mode === "auto" && !this.router.l3.isConfigured());

    if (willUseDeepL1 && principal) {
      if (mode === "deep") {
        assertScope(principal, "message");
      } else if (!hasScope(principal, "message")) {
        return {
          ok: false,
          modeUsed: "fast",
          transport: "l3-xai-search",
          available: false,
          reason:
            "XAI_API_KEY is not set and token lacks 'message' scope for deep Bot fallback.",
          query: input.query,
          posts: [],
          citations: [],
          error: {
            code: "transport/unavailable",
            message:
              "Fast L3 x_search requires XAI_API_KEY; deep mode fallback requires 'message' scope.",
          },
        };
      }
      if (input.bot) {
        this.resolveAuthorizedBot(principal, input.bot, {
          allowWebhookFallback: true,
        });
      }
    }

    const result = await this.router.searchX(input);

    // Register local artifact fileRef ONLY if strictly contained in the run's Dropbox dir
    if (result.rawArtifactRef) {
      const safeArtifactPath = result.runId
        ? this.resolveContainedRegularFile(
            this.router.l1.getDropboxRunDir(result.runId),
            result.rawArtifactRef,
          )
        : null;
      if (safeArtifactPath) {
        try {
          const reg = this.files.registerFileRef({
            localPath: safeArtifactPath,
            name: path.basename(safeArtifactPath),
            ownerKind: "dropbox",
            ownerId: result.runId ?? "x_search",
            tokenId: principal?.tokenId ?? null,
          });
          return { ...result, rawArtifactRef: reg.fileRef };
        } catch {
          return { ...result, rawArtifactRef: null };
        }
      }
      return { ...result, rawArtifactRef: null };
    }

    return result;
  }

  /** 14. `grokbot_usage` */
  getUsage(
    principal: AuthPrincipal | null,
    options: GetUsageInput = {},
  ): UsageReportResult {
    this.requireScope(principal, "read");
    const snap = this.router.getUsage();
    const quotaCfg = this.quotaGuard.getConfig();
    const xSearchSpendTodayUsd = this.db.getDailyXSearchSpendUsd();

    let burnRatePerHour = snap.burnRatePerHour ?? null;
    if (
      options.includeProjection &&
      burnRatePerHour === null &&
      snap.percentUsed !== null &&
      snap.hoursUntilReset !== null
    ) {
      const elapsedHours = Math.max(1, 168 - snap.hoursUntilReset);
      burnRatePerHour = Number((snap.percentUsed / elapsedHours).toFixed(4));
    }

    return {
      ...snap,
      burnRatePerHour,
      xSearchSpendTodayUsd,
      xSearchDailyCapUsd: quotaCfg.maxXSearchSpendUsdPerDay,
      quotaGuardEnabled: quotaCfg.enabled,
    };
  }

  /** 15. `grokbot_list_routines` */
  listRoutines(
    principal: AuthPrincipal | null,
    options: ListRoutinesInput = {},
  ): ListRoutinesResult {
    this.requireScope(principal, "read");
    if (options.bot) {
      this.resolveAuthorizedBot(principal, options.bot);
    }
    const raw = this.router.listRoutines({
      botRef: options.bot,
      enabledOnly: options.enabledOnly,
      triggerType: options.triggerType,
      includeRuns: options.includeRuns,
    });

    const { isAllowed } = this.buildAuthorizedBotLookup(principal);
    const filtered = raw.routines.filter((r) => isAllowed(r.botId));

    return {
      total: filtered.length,
      matched: filtered.length,
      writerVersion: raw.writerVersion,
      persistedAt: raw.persistedAt,
      routines: filtered,
      source: raw.source,
    };
  }

  listWebhooks(principal: AuthPrincipal | null): {
    webhooks: Array<
      ReturnType<L1WebhookTransport["listAliases"]>[number]
    >;
  } {
    this.requireScope(principal, "read");
    const { isAllowed } = this.buildAuthorizedBotLookup(principal);
    const all = this.router.l1.listAliases();
    const visible = all.filter((w) => (!w.botId ? true : isAllowed(w.botId)));
    return { webhooks: visible };
  }

  /** 16. `grokbot_trigger_webhook` */
  async triggerWebhook(
    principal: AuthPrincipal | null,
    input: TriggerWebhookInput,
  ): Promise<TriggerWebhookResult> {
    this.requireScope(principal, "message");
    const aliasName = (input.alias ?? "").trim();
    if (!aliasName) {
      throw badRequest("Webhook alias is required.");
    }

    const aliasConfig = this.router.l1.resolveAlias({
      webhookAlias: aliasName,
    });
    if (!aliasConfig) {
      throw notFound(
        `Webhook alias '${aliasName}' not found. Register it with 'grokbot-link webhook add ${aliasName} --url ... --key crsr_...'.`,
        "webhook/not-found",
      );
    }

    if (aliasConfig.botId && principal) {
      let boundBot: BotRecord | null = null;
      try {
        boundBot = this.router.resolveBot(aliasConfig.botId);
      } catch {
        boundBot = null;
      }
      assertBotAccess(principal, {
        id: aliasConfig.botId,
        private: boundBot?.private ?? false,
      });
    }

    const waitSeconds = clampWaitSeconds(input.waitSeconds);
    const tokenId = principal?.tokenId ?? "local";
    const text =
      input.text ??
      (typeof input.payload?.message === "string"
        ? input.payload.message
        : typeof input.payload?.prompt === "string"
          ? input.payload.prompt
          : JSON.stringify(input.payload ?? {}));

    const targetId = aliasConfig.botId ?? aliasConfig.alias;
    const targetName = aliasConfig.botName ?? aliasConfig.alias;

    const payloadFingerprint = computePayloadFingerprint({
      targetKind: "bot",
      targetId,
      mode: "webhook",
      alias: aliasConfig.alias,
      authMode: input.authMode ?? aliasConfig.authMode,
      payload: input.payload ?? {},
      text,
      attachDropbox: input.attachDropbox ?? aliasConfig.attachDropbox ?? false,
      outputSchema: input.outputSchema ?? null,
    });

    const activeBefore = principal
      ? this.db.countActiveRunsByToken(principal.tokenId)
      : 0;
    if (principal && !input.idempotencyKey) {
      this.auth.assertConcurrentRunSlot(principal, activeBefore);
    }

    const usage = this.router.getUsage();
    if (!input.idempotencyKey) {
      this.quotaGuard.assertDispatchAllowed(usage, {
        critical: input.critical,
      });
    }

    const { run, replayed } = this.db.createRunAtomic({
      target: { kind: "bot", id: targetId, name: targetName },
      mode: "webhook",
      tokenId,
      inputText: text,
      inputMeta: {
        webhookAlias: aliasConfig.alias,
        authMode: input.authMode ?? aliasConfig.authMode,
        ...(input.outputSchema ? { outputSchema: input.outputSchema } : {}),
      },
      idempotencyKey: input.idempotencyKey,
      payloadFingerprint,
      quotaSnapshot: usage,
      transport: "l1-webhook",
    });

    if (replayed) {
      if (waitSeconds > 0 && ACTIVE_RUN_STATUSES.has(run.status)) {
        await this.sse.waitForRunSettlement(
          run.runId,
          waitSeconds * 1000,
          input.signal,
        );
      }
      const latest = this.db.getRun(run.runId) ?? run;
      const view = toPublicRunView(latest);
      return {
        runId: view.runId,
        webhookId: aliasConfig.automationId ?? aliasConfig.alias,
        alias: aliasConfig.alias,
        status: view.status,
        remoteRunUuid: latest.remoteRunUuid,
        dropboxDir: null,
        deliveryMode: view.deliveryMode,
        deliveryState: view.status,
        replyText: view.output?.text ?? null,
        validatedOutput: view.output?.validatedOutput,
        quarantineNonce: view.output?.quarantineNonce,
        securityFlags: view.output?.securityFlags,
        run: view,
      };
    }

    if (principal && activeBefore >= principal.maxConcurrentRuns) {
      this.db.releasePreDispatchIdempotency(run.runId);
      this.settleRunFailed(run.runId, {
        code: "api/concurrent-run-limit",
        message: `Concurrent active run limit reached (${principal.maxConcurrentRuns}).`,
      });
      this.auth.assertConcurrentRunSlot(principal, activeBefore);
    }

    const quotaCheck = this.quotaGuard.checkDispatch(usage, {
      critical: input.critical,
    });
    if (!quotaCheck.allowed) {
      this.db.releasePreDispatchIdempotency(run.runId);
      this.settleRunFailed(run.runId, {
        code: "quota/blocked",
        message: quotaCheck.reason ?? "Webhook trigger blocked by QuotaGuard.",
      });
      this.quotaGuard.assertDispatchAllowed(usage, {
        critical: input.critical,
      });
    }

    let baselineSeq = 0;
    if (aliasConfig.botId) {
      try {
        const snap = this.router.l0.readTranscript(aliasConfig.botId, {
          limit: 1,
        });
        const last = snap.items[snap.items.length - 1];
        if (last?.seq !== undefined) baselineSeq = last.seq;
      } catch {
        baselineSeq = 0;
      }
    }

    const effectiveUseDropbox =
      input.attachDropbox ?? aliasConfig.attachDropbox ?? false;
    const publicRelayBase =
      aliasConfig.callbackBaseUrl?.trim() ||
      this.config.callbackBaseUrl?.trim() ||
      null;
    const callbackBase =
      publicRelayBase ?? (effectiveUseDropbox ? this.localBaseUrl : null);
    let callbackUrl: string | undefined;
    let callbackToken: string | undefined;
    if (callbackBase) {
      callbackToken = this.db.issueCallbackToken(run.runId);
      callbackUrl = `${callbackBase.replace(/\/+$/u, "")}/v1/callbacks/${callbackToken}`;
    }

    const dispatchRes = await this.router.triggerWebhook({
      runId: run.runId,
      webhookAlias: aliasConfig.alias,
      botId: aliasConfig.botId,
      botName: aliasConfig.botName,
      text,
      payload: input.payload,
      authMode: input.authMode,
      idempotencyKey: input.idempotencyKey,
      attachDropbox: input.attachDropbox,
      callbackUrl,
      callbackToken,
      outputSchema: input.outputSchema,
      critical: input.critical,
      waitSeconds: 0,
      signal: input.signal,
    });

    await this.applyDispatchOutcome(run.runId, dispatchRes, baselineSeq);

    if (waitSeconds > 0) {
      const cur = this.db.getRun(run.runId);
      if (cur && ACTIVE_RUN_STATUSES.has(cur.status)) {
        await this.sse.waitForRunSettlement(
          run.runId,
          waitSeconds * 1000,
          input.signal,
        );
      }
    }

    const latest = this.db.getRun(run.runId) ?? run;
    const view = toPublicRunView(latest);
    return {
      runId: view.runId,
      webhookId: aliasConfig.automationId ?? aliasConfig.alias,
      alias: aliasConfig.alias,
      status: view.status,
      httpStatus: dispatchRes.httpStatus,
      remoteRunUuid: latest.remoteRunUuid ?? dispatchRes.remoteRunUuid ?? null,
      dropboxDir: dispatchRes.dropboxDir ?? null,
      deliveryMode: view.deliveryMode,
      deliveryState: dispatchRes.deliveryState,
      replyText: view.output?.text ?? dispatchRes.replyText ?? null,
      validatedOutput:
        view.output?.validatedOutput ?? dispatchRes.validatedOutput,
      quarantineNonce:
        view.output?.quarantineNonce ?? dispatchRes.quarantineNonce,
      securityFlags: view.output?.securityFlags ?? dispatchRes.securityFlags,
      run: view,
    };
  }

  /** 17. `grokbot_bot_lifecycle` */
  async botLifecycle(
    principal: AuthPrincipal | null,
    input: BotLifecycleInput,
  ): Promise<BotLifecycleResult> {
    if (input.action === "inspect") {
      this.requireScope(principal, "read");
      if (!input.bot) {
        throw badRequest("'bot' is required for action 'inspect'.");
      }
      const bot = this.resolveAuthorizedBot(principal, input.bot);
      return {
        ok: true,
        action: "inspect",
        bot,
        transportUsed: "l0-persistence",
      };
    }

    if (input.action === "export_template") {
      this.requireScope(principal, "read");
      if (!input.bot) {
        throw badRequest("'bot' is required for action 'export_template'.");
      }
      const bot = this.resolveAuthorizedBot(principal, input.bot);
      const routines = this.router.listRoutines({ botRef: bot.id }).routines;
      const templateJson: Record<string, unknown> = {
        schema: "botTemplateJsonShareV1",
        exportedAt: new Date().toISOString(),
        bot: {
          name: bot.name,
          description: bot.description ?? "",
          role: bot.role ?? null,
          avatarShape: bot.avatarShape ?? null,
          avatarColor: bot.avatarColor ?? null,
          voice: bot.voice ?? null,
          isGroup: bot.isGroup,
        },
        routines: routines.map((r) => ({
          name: r.name,
          isEnabled: r.isEnabled,
          triggerType: r.triggerType,
          schedule: r.schedule ?? null,
          prompt: r.prompt ?? r.promptPreview ?? null,
        })),
      };
      return {
        ok: true,
        action: "export_template",
        bot,
        templateJson,
        transportUsed: "l0-persistence",
      };
    }

    // Mutating CRUD actions require high-risk `team:manage` scope
    this.requireScope(principal, "team:manage");

    let resolvedSystemPrompt = input.systemPrompt;
    if (!resolvedSystemPrompt && input.promptFile) {
      const { realPath } = this.assertSafeRegularInputFile(input.promptFile);
      resolvedSystemPrompt = fs.readFileSync(realPath, "utf8");
    }

    if (input.action === "create") {
      const name = (input.name ?? "").trim();
      if (!name) {
        throw badRequest("'name' is required for action 'create'.");
      }
      if (this.l4Cdp) {
        const cap = await this.l4Cdp.probe();
        if (cap.available) {
          const res = await this.l4Cdp.createBot({
            name,
            description: input.description,
            shape: input.shape,
            color: input.color,
            systemPrompt: resolvedSystemPrompt,
            signal: input.signal,
          });
          return {
            ok: res.ok,
            action: "create",
            bot: res.bot,
            transportUsed: "l4-pipe-cdp",
          };
        }
      }
      if (this.l5Ax) {
        const cap = await this.l5Ax.probe();
        if (cap.available) {
          const res = await this.l5Ax.createBot({
            name,
            shape: input.shape,
            color: input.color,
            initialPrompt: resolvedSystemPrompt,
            signal: input.signal,
          });
          return {
            ok: res.created,
            action: "create",
            bot: { id: res.botName, name: res.botName },
            transportUsed: "l5-ax-background",
          };
        }
      }
      throw serviceUnavailable(
        "Creating a Bot requires opt-in L4 Pipe-CDP (GROKBOT_LINK_ENABLE_L4_CDP=1) or L5 pure-background AX (GROKBOT_LINK_ENABLE_L5_AX=1). Use 'grokbot://new-bot' in Grok Bot.app otherwise.",
        "transport/unavailable",
      );
    }

    if (input.action === "update") {
      if (!input.bot) {
        throw badRequest("'bot' is required for action 'update'.");
      }
      const bot = this.resolveAuthorizedBot(principal, input.bot);
      if (this.l4Cdp) {
        const cap = await this.l4Cdp.probe();
        if (cap.available) {
          const res = await this.l4Cdp.updateBot({
            bot: bot.id,
            name: input.name,
            description: input.description,
            shape: input.shape,
            color: input.color,
            systemPrompt: resolvedSystemPrompt,
            signal: input.signal,
          });
          return {
            ok: res.ok,
            action: "update",
            bot: res.bot,
            transportUsed: "l4-pipe-cdp",
          };
        }
      }
      throw serviceUnavailable(
        "Updating a Bot requires opt-in L4 Pipe-CDP (GROKBOT_LINK_ENABLE_L4_CDP=1).",
        "transport/unavailable",
      );
    }

    if (input.action === "delete") {
      if (!input.bot) {
        throw badRequest("'bot' is required for action 'delete'.");
      }
      const bot = this.resolveAuthorizedBot(principal, input.bot);
      if (bot.isMain) {
        throw forbidden(
          "Deleting the Main Grok Bot is permanently forbidden.",
          "api/action-not-permitted",
        );
      }
      if (!input.confirmName || input.confirmName !== bot.name) {
        throw badRequest(
          `Destructive bot deletion requires exact confirmName='${bot.name}'.`,
        );
      }
      if (this.l4Cdp) {
        const cap = await this.l4Cdp.probe();
        if (cap.available) {
          const res = await this.l4Cdp.deleteBot({
            bot: bot.id,
            confirmName: input.confirmName,
            signal: input.signal,
          });
          return {
            ok: res.ok,
            action: "delete",
            bot: res.bot,
            transportUsed: "l4-pipe-cdp",
          };
        }
      }
      throw serviceUnavailable(
        "Deleting a Bot requires opt-in L4 Pipe-CDP (GROKBOT_LINK_ENABLE_L4_CDP=1).",
        "transport/unavailable",
      );
    }

    throw badRequest(`Unsupported bot lifecycle action '${String(input.action)}'.`);
  }

  /** 18. `grokbot_daemon_bridge` */
  daemonBridge(
    principal: AuthPrincipal | null,
    input: DaemonBridgeInput,
  ): DaemonBridgeResult {
    const daemon = this.router.l0.readDaemonStatus();
    const dropboxDir = this.router.l1.dropboxDir;

    if (input.action === "status") {
      this.requireScope(principal, "read");
      return {
        ok: true,
        action: "status",
        daemon,
        dropboxDir,
      };
    }

    const runId = (input.runId ?? "").trim();
    if (!runId) {
      throw badRequest(`'runId' is required for daemonBridge action '${input.action}'.`);
    }

    // If the run exists in SQLite, verify caller authorization
    const existingRun = this.db.getRun(runId);
    if (existingRun) {
      this.assertAuthorizedRun(principal, existingRun);
    }
    const ownerIsPrivate = Boolean(existingRun?.inputMeta?.isPrivate);
    const ownerTokenId = existingRun?.tokenId ?? principal?.tokenId ?? null;

    if (input.action === "list_artifacts") {
      this.requireScope(principal, "read");
      const runDir = this.router.l1.getDropboxRunDir(runId);
      const artifacts: DaemonBridgeArtifactInfo[] = [];
      if (fs.existsSync(runDir)) {
        let dirValid = false;
        try {
          const dirLstat = fs.lstatSync(runDir);
          dirValid = dirLstat.isDirectory() && !dirLstat.isSymbolicLink();
        } catch {
          dirValid = false;
        }
        if (dirValid) {
          for (const name of fs.readdirSync(runDir)) {
            if (name.startsWith(".") || name.endsWith(".tmp")) continue;
            const safePath = this.resolveContainedRegularFile(
              runDir,
              path.join(runDir, name),
            );
            if (!safePath) continue;
            try {
              const st = fs.statSync(safePath);
              const reg = this.files.registerFileRef({
                localPath: safePath,
                name,
                ownerKind: "dropbox",
                ownerId: runId,
                isPrivate: ownerIsPrivate,
                tokenId: ownerTokenId,
              });
              artifacts.push({
                name,
                size: st.size,
                sha256: computeFileSha256(safePath),
                fileRef: reg.fileRef,
                mime: reg.mime,
              });
            } catch {
              // Skip unreadable or forbidden entries
            }
          }
        }
      }
      return {
        ok: true,
        action: "list_artifacts",
        daemon,
        dropboxDir: runDir,
        runId,
        artifacts,
      };
    }

    if (input.action === "read_artifact") {
      this.requireScope(principal, "read");
      const runDir = this.router.l1.getDropboxRunDir(runId);

      if (input.artifactName && input.artifactName.trim()) {
        let targetPath: string;
        try {
          targetPath = resolveSafeSubpath(runDir, input.artifactName.trim());
        } catch (err) {
          throw badRequest(
            err instanceof Error ? err.message : "Invalid artifact path.",
          );
        }
        this.assertNotOwnOrForbiddenSecretPath(targetPath);
        let targetLstat: fs.Stats;
        try {
          targetLstat = fs.lstatSync(targetPath);
        } catch {
          throw notFound(
            `Artifact '${input.artifactName}' not found for run '${runId}'.`,
            "file/not-found",
          );
        }
        if (targetLstat.isSymbolicLink() || !targetLstat.isFile()) {
          throw forbidden(
            "Symbolic links and non-regular files are forbidden in dropbox artifacts.",
            "api/forbidden-secret-path",
          );
        }
        const safePath = this.resolveContainedRegularFile(runDir, targetPath);
        if (!safePath) {
          throw forbidden(
            "Artifact resolves outside run dropbox directory.",
            "api/forbidden-secret-path",
          );
        }
        const reg = this.files.registerFileRef({
          localPath: safePath,
          name: path.basename(safePath),
          ownerKind: "dropbox",
          ownerId: runId,
          isPrivate: ownerIsPrivate,
          tokenId: ownerTokenId,
        });
        const preview = this.files.readFileForMcp(reg.fileRef, principal);
        return {
          ok: true,
          action: "read_artifact",
          daemon,
          dropboxDir: runDir,
          runId,
          artifactFileRef: reg.fileRef,
          artifactName: reg.name,
          sha256: computeFileSha256(safePath),
          preview,
        };
      }

      const dropboxRes = this.router.l1.readDropboxArtifact(runId);
      if (!dropboxRes.ok || !dropboxRes.outputPath) {
        throw notFound(
          dropboxRes.error?.message ?? `Dropbox artifact not ready for run '${runId}'.`,
          "file/not-found",
        );
      }
      const safeOutputPath = this.resolveContainedRegularFile(
        runDir,
        dropboxRes.outputPath,
      );
      if (!safeOutputPath) {
        throw forbidden(
          "Dropbox output artifact resolves outside run dropbox directory or is a symbolic link.",
          "api/forbidden-secret-path",
        );
      }
      const reg = this.files.registerFileRef({
        localPath: safeOutputPath,
        name: path.basename(safeOutputPath),
        ownerKind: "dropbox",
        ownerId: runId,
        isPrivate: ownerIsPrivate,
        tokenId: ownerTokenId,
      });
      return {
        ok: true,
        action: "read_artifact",
        daemon,
        dropboxDir: dropboxRes.runDir,
        runId,
        artifactFileRef: reg.fileRef,
        artifactName: reg.name,
        sha256: dropboxRes.sha256,
        replyText: dropboxRes.replyText,
        validatedOutput: dropboxRes.validatedOutput,
      };
    }

    if (input.action === "stage_input") {
      this.requireScope(principal, "message");
      if (!Array.isArray(input.localPaths) || input.localPaths.length === 0) {
        throw badRequest("'localPaths' array is required for action 'stage_input'.");
      }
      const runDir = this.router.l1.ensureDropboxRunDir(runId);
      const inputsDir = path.join(runDir, "inputs");
      ensurePrivateDir(inputsDir);

      const stagedPaths: string[] = [];
      for (const rawPath of input.localPaths) {
        const { realPath } = this.assertSafeRegularInputFile(
          String(rawPath ?? ""),
        );
        const safeName = sanitizeFilename(path.basename(realPath), "input.bin");
        const dest = path.join(inputsDir, safeName);
        writePrivateFileAtomic(dest, fs.readFileSync(realPath));
        stagedPaths.push(dest);
      }

      return {
        ok: true,
        action: "stage_input",
        daemon,
        dropboxDir: runDir,
        runId,
        stagedPaths,
      };
    }

    throw badRequest(`Unsupported daemonBridge action '${String(input.action)}'.`);
  }

  /** 19. `grokbot_permission_inbox` */
  getPermissionInbox(
    principal: AuthPrincipal | null,
    options: PermissionInboxInput = {},
  ): PermissionInboxResult {
    this.requireScope(principal, "read");
    if (options.bot) {
      this.resolveAuthorizedBot(principal, options.bot);
    }
    const raw = this.router.getPermissionInbox({
      botRef: options.bot,
      includeResolved: options.includeResolved,
    });

    const { isAllowed } = this.buildAuthorizedBotLookup(principal);
    const items = raw.items.filter((item) => isAllowed(item.botId));
    const pendingCount = items.filter((item) => item.status === "pending").length;

    return {
      pendingCount,
      totalCount: items.length,
      items,
    };
  }

  /** 20. `grokbot_bot2bot_trace` */
  getBot2BotTrace(
    principal: AuthPrincipal | null,
    options: Bot2BotTraceInput = {},
  ): Bot2BotTraceResult {
    this.requireScope(principal, "read");
    if (options.bot) {
      this.resolveAuthorizedBot(principal, options.bot);
    }
    const raw = this.router.getBot2BotTrace({
      botRef: options.bot,
      sinceIso: options.sinceIso,
      limit: options.limit,
    });

    const { isAllowed } = this.buildAuthorizedBotLookup(principal);
    return {
      edges: raw.edges.filter(
        (e) => isAllowed(e.fromBotId) && isAllowed(e.toBotId),
      ),
      handoffs: raw.handoffs.filter(
        (h) => isAllowed(h.fromBotId) && isAllowed(h.toBotId),
      ),
      bot2botUiEnabled: raw.bot2botUiEnabled,
    };
  }

  /** 21. `grokbot_pages` */
  async pages(
    principal: AuthPrincipal | null,
    input: PagesInput,
  ): Promise<PagesResult> {
    this.requireScope(principal, "read");
    let filterBotId: string | null = null;
    if (input.bot) {
      filterBotId = this.resolveAuthorizedBot(principal, input.bot).id;
    }

    if (input.outFile) {
      assertNotForbiddenSecretPath(path.resolve(input.outFile));
    }

    if (this.l4Cdp) {
      const cap = await this.l4Cdp.probe();
      if (cap.available) {
        const res = await this.l4Cdp.readPages({
          action: input.action,
          bot: filterBotId ?? undefined,
          pageId: input.pageId,
          outFile: input.outFile,
          signal: input.signal,
        });
        return {
          ...res,
          source: "live",
        };
      }
    }

    if (input.action === "list") {
      const telemetry = this.router.getRuntimeTelemetry();
      const { isAllowed } = this.buildAuthorizedBotLookup(principal);
      const pins: LibraryPinRef[] = telemetry.libraryPins.filter((p) => {
        if (filterBotId && p.botId && p.botId !== filterBotId) return false;
        if (p.botId && !isAllowed(p.botId)) return false;
        return true;
      });
      return {
        ok: true,
        action: "list",
        source: "local_cache",
        pages: pins.map((p) => ({
          id: p.id,
          title: p.title,
          botId: p.botId ?? null,
          pinned: p.pinned ?? true,
        })),
      };
    }

    return {
      ok: false,
      action: input.action,
      source: "local_cache",
      degraded: true,
      reason:
        "Reading or exporting full Library Page Markdown requires opt-in L4 Pipe-CDP (GROKBOT_LINK_ENABLE_L4_CDP=1). Use action='list' for 0ms L0 pinned page metadata.",
    };
  }

  // -------------------------------------------------------------------------
  // Control-Plane Core Operations: Health, Capabilities, Callbacks, SSE, Recovery
  // -------------------------------------------------------------------------

  getHealth(principal: AuthPrincipal | null = null): HealthStatus {
    this.requireScope(principal, "read");
    const telemetry = this.router.getRuntimeTelemetry();
    const roster = this.router.listBots({ includeHidden: true, limit: 1 });
    const activeRuns =
      this.db.listRuns({ status: "queued", limit: 200 }).length +
      this.db.listRuns({ status: "running", limit: 200 }).length +
      this.db.listRuns({ status: "waiting_human", limit: 200 }).length;

    return {
      ok: true,
      version: this.version,
      startedAt: this.startedAt,
      uptimeMs: Math.max(0, Date.now() - this.startedAtMs),
      sqliteWal: true,
      persistence: {
        dir: this.router.l0.persistenceDir,
        available: fs.existsSync(this.router.l0.persistenceDir),
        botCount: roster.total,
      },
      desktop: telemetry.desktop,
      daemon: telemetry.daemon,
      updateMarker: telemetry.updateMarker,
      activeRuns,
      activeSseLeases: this.sse.getLeaseStatus(),
      selfHealing: this.selfHealing.getSummary(),
      security: {
        loopbackOnly: !this.config.confirmLan,
        zeroFocusSteal: true,
        zeroSecretReads: true,
        openDebugPorts: 0,
      },
    };
  }

  async getCapabilities(
    principal: AuthPrincipal | null = null,
  ): Promise<CapabilityMatrix> {
    this.requireScope(principal, "read");
    return this.router.getCapabilityMatrix();
  }

  /**
   * Handles inbound single-use webhook callbacks (`POST /v1/callbacks/:token`).
   * Enforces 256 KiB payload limit, single-use token verification, runId match,
   * Prompt-Injection Quarantine, outputSchema validation, and SSE wakeup.
   */
  async handleWebhookCallback(
    callbackToken: string,
    rawBody: string | Buffer,
  ): Promise<WebhookCallbackResult> {
    const token = (callbackToken ?? "").trim();
    if (!token) {
      throw unauthorized("Callback token is required.", "auth/unauthorized");
    }

    const buf =
      typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : rawBody;
    if (buf.byteLength > CALLBACK_MAX_BODY_BYTES) {
      throw payloadTooLarge(
        `Callback body (${buf.byteLength} bytes) exceeds 256 KiB limit; use Local-Host Dropbox for large outputs.`,
      );
    }

    let parsed: Record<string, unknown>;
    try {
      const json = JSON.parse(buf.toString("utf8"));
      if (!json || typeof json !== "object" || Array.isArray(json)) {
        throw new Error("Callback payload must be a JSON object.");
      }
      parsed = json as Record<string, unknown>;
    } catch {
      throw badRequest("Malformed JSON callback payload.", "api/invalid-json");
    }

    // Check SQLite single-use callback token first, then L1 in-memory token registry
    let runId: string | null = null;
    const consumed = this.db.consumeCallbackToken(token);
    if (consumed) {
      runId = consumed.runId;
      const bodyRunId =
        typeof parsed.runId === "string"
          ? parsed.runId
          : typeof parsed.run_id === "string"
            ? parsed.run_id
            : null;
      if (bodyRunId && bodyRunId !== runId) {
        throw conflict(
          `Callback run_id '${bodyRunId}' does not match bound run '${runId}'.`,
          "api/bad-request",
        );
      }
    } else {
      const l1Res = this.router.l1.receiveCallback(token, buf);
      if (!l1Res.ok || !l1Res.payload) {
        throw new AppError(
          l1Res.status,
          l1Res.code ?? "not_found",
          l1Res.message,
        );
      }
      runId = l1Res.payload.runId;
    }

    const run = this.db.getRun(runId);
    if (!run) {
      throw notFound(`Run '${runId}' not found.`, "run/not-found");
    }

    const statusRaw = parsed.status;
    const status: CallbackPayload["status"] =
      statusRaw === "failed" ||
      statusRaw === "waiting_human" ||
      statusRaw === "stopped"
        ? statusRaw
        : "completed";

    const replyText =
      typeof parsed.replyText === "string"
        ? parsed.replyText
        : typeof parsed.reply === "string"
          ? parsed.reply
          : typeof parsed.answer === "string"
            ? parsed.answer
            : typeof parsed.text === "string"
              ? parsed.text
              : typeof parsed.summary === "string"
                ? parsed.summary
                : JSON.stringify(parsed);

    const deliverables = Array.isArray(parsed.deliverables)
      ? (parsed.deliverables as DispatchDeliverable[])
      : undefined;

    if (status === "completed") {
      await this.settleRunCompleted(runId, {
        rawText: replyText,
        source: "webhook_callback",
        validatedOutput: parsed.data,
        deliverables,
        deliveryMode: "https-callback",
      });
    } else if (status === "waiting_human") {
      const rawKind =
        typeof parsed.actionKind === "string" ? parsed.actionKind : "question";
      const kind: PendingActionKind =
        rawKind === "approval" ||
        rawKind === "view" ||
        rawKind === "secret" ||
        rawKind === "browser_hold"
          ? rawKind
          : "question";
      this.settleRunWaitingHuman(
        runId,
        {
          kind,
          actionId:
            typeof parsed.actionId === "string" && parsed.actionId.trim()
              ? parsed.actionId.trim()
              : generateActionId(),
          botId: run.target.id,
          sessionId: run.remoteRunUuid ?? run.runId,
          summary: replyText || "Callback requested human input.",
          options: Array.isArray(parsed.options)
            ? parsed.options.map((v) => String(v))
            : undefined,
          deepLink: buildDeepLink(run.target.id),
          canRespondViaApi: kind === "question",
        },
        { deliveryMode: "https-callback" },
      );
    } else if (status === "stopped") {
      this.stopBackgroundWatcher(runId);
      const { run: stopped } = this.db.cancelRunAtomic(
        runId,
        replyText || "Stopped via webhook callback.",
      );
      this.publishAndPersistRunEvent(
        stopped,
        "run.stopped",
        { runId: stopped.runId, status: stopped.status, run: toPublicRunView(stopped) },
        true,
      );
    } else {
      const errObj =
        parsed.error && typeof parsed.error === "object"
          ? (parsed.error as { code?: string; message?: string })
          : undefined;
      this.settleRunFailed(
        runId,
        {
          code: errObj?.code ?? "callback/remote-failed",
          message:
            errObj?.message ??
            (replyText || "Remote execution reported failure via callback."),
        },
        { deliveryMode: "https-callback", dispatched: true },
      );
    }

    const updated = this.db.getRun(runId) ?? run;
    return {
      ok: true,
      runId: updated.runId,
      status: updated.status,
      run: toPublicRunView(updated),
    };
  }

  /**
   * Subscribe an HTTP response to `/v1/runs/:runId/events`.
   * Enforces auth + run visibility BEFORE acquiring an SSE lease slot.
   */
  subscribeRunEvents(
    principal: AuthPrincipal | null,
    runId: string,
    options: SubscribeRunEventsOptions,
  ): { close: () => void } {
    this.requireScope(principal, "read");
    const run = this.assertAuthorizedRun(principal, this.db.getRun(runId));
    const view = toPublicRunView(run);

    const initialTerminalSnapshot = TERMINAL_RUN_STATUSES.has(run.status)
      ? {
          event: terminalEventNameForStatus(run.status),
          data: {
            runId: run.runId,
            status: run.status,
            ...(view.error ? { error: view.error } : {}),
            run: view,
          },
        }
      : null;

    return this.sse.subscribeRun(run.runId, {
      res: options.res,
      tokenId: principal?.tokenId ?? "local",
      lastEventId: options.lastEventId,
      initialTerminalSnapshot,
    });
  }

  /**
   * Subscribe an HTTP response to `/v1/events/stream`.
   * Enforces auth + per-frame target isolation BEFORE acquiring an SSE lease slot.
   */
  subscribeGlobalEvents(
    principal: AuthPrincipal | null,
    options: SubscribeGlobalEventsOptions,
  ): { close: () => void } {
    this.requireScope(principal, "read");
    const allowedTypes =
      options.types && options.types.length > 0 ? new Set(options.types) : null;

    if (options.botId && principal) {
      let bot: BotRecord | null = null;
      try {
        bot = this.router.resolveBot(options.botId);
      } catch {
        bot = null;
      }
      assertBotAccess(principal, {
        id: bot?.id ?? options.botId,
        private: bot?.private ?? false,
      });
    }
    if (options.groupId && principal) {
      assertGroupAccess(principal, { id: options.groupId });
    }

    return this.sse.subscribeGlobal({
      res: options.res,
      tokenId: principal?.tokenId ?? "local",
      lastEventId: options.lastEventId,
      filter: (frame: SseEventFrame) => {
        if (allowedTypes && !allowedTypes.has(frame.event)) return false;
        if (options.botId && frame.botId && frame.botId !== options.botId) {
          return false;
        }
        if (options.groupId && frame.groupId && frame.groupId !== options.groupId) {
          return false;
        }
        if (principal) {
          if (frame.botId) {
            return canAccessBot(principal, {
              id: frame.botId,
              private: Boolean(frame.isPrivate),
            });
          }
          if (frame.groupId) {
            return canAccessGroup(principal, frame.groupId);
          }
        }
        return true;
      },
    });
  }

  /**
   * Honest crash recovery on daemon startup: probes Dropbox artifacts and
   * L0 transcripts before marking interrupted runs completed, kept_waiting,
   * needs_verification, or stopped.
   */
  async reconcileInterruptedRuns(): Promise<CrashRecoveryReport> {
    return this.db.reconcileInterruptedRuns(
      async (run): Promise<CrashRecoveryResolution> => {
        if (!run.dispatched) {
          return {
            status: "stopped",
            error: {
              code: "api/host-restarted",
              message: "Control plane restarted before run was dispatched.",
            },
          };
        }

        if (run.status === "waiting_human" && run.pendingAction) {
          return { status: "keep_waiting" };
        }

        // 1. Check Dropbox .done artifact
        const dropbox = this.router.l1.readDropboxArtifact(run.runId);
        if (dropbox.ok) {
          const q = quarantineUntrustedText(dropbox.replyText ?? "", {
            source: "crash_recovery_dropbox",
          });
          const deliverables = this.registerRunDeliverables(
            run.runId,
            dropbox.deliverables,
            {
              ownerKind: run.target.kind === "group" ? "group" : "bot",
              ownerId: run.target.id,
              isPrivate: Boolean(run.inputMeta?.isPrivate),
              tokenId: run.tokenId,
            },
          );
          return {
            status: "completed",
            output: {
              text: q.wrappedText,
              truncated: false,
              fullFileRef: deliverables[0]?.fileRef ?? null,
              messages: [
                {
                  botId: run.target.id,
                  name: run.target.name,
                  text: q.cleanedText,
                  time: Date.now(),
                },
              ],
              deliverables,
              quarantineNonce: q.nonce,
              securityFlags: q.securityFlags,
              validatedOutput: dropbox.validatedOutput,
            },
          };
        }

        // 2. Check L0 transcript for assistant replies newer than run.createdAt
        const isNativeGroupRun =
          run.target.kind === "group" &&
          (run.inputMeta?.groupKind === "native" || run.mode === "native");
        if (run.target.kind === "bot" || isNativeGroupRun) {
          try {
            const createdMs = Date.parse(run.createdAt);
            const snap = this.router.l0.readTranscript(run.target.id, {
              limit: 20,
            });
            const newerReplies = snap.items.filter(
              (item) =>
                item.role === "assistant" &&
                !item.isStreaming &&
                item.timestampMs != null &&
                item.timestampMs >= createdMs &&
                item.text.trim().length > 0,
            );
            if (newerReplies.length > 0) {
              const combined = newerReplies.map((r) => r.text).join("\n\n");
              const q = quarantineUntrustedText(combined, {
                source: "crash_recovery_transcript",
              });
              const messages: RunOutputMessage[] = isNativeGroupRun
                ? newerReplies.map((r) => {
                    const senderBotId =
                      typeof r.metadata?.senderBotId === "string" &&
                      r.metadata.senderBotId.trim()
                        ? r.metadata.senderBotId
                        : (r.fromAgent ?? run.target.id);
                    const speakerName =
                      typeof r.metadata?.authorName === "string" &&
                      r.metadata.authorName.trim()
                        ? r.metadata.authorName
                        : (r.author ?? run.target.name);
                    return {
                      botId: senderBotId,
                      name: speakerName,
                      text: quarantineUntrustedText(r.text, {
                        source: "crash_recovery_transcript",
                      }).cleanedText,
                      time: r.timestampMs ?? Date.now(),
                    };
                  })
                : [
                    {
                      botId: run.target.id,
                      name: run.target.name,
                      text: q.cleanedText,
                      time: Date.now(),
                    },
                  ];
              return {
                status: "completed",
                output: {
                  text: q.wrappedText,
                  truncated: false,
                  fullFileRef: null,
                  messages,
                  deliverables: [],
                  quarantineNonce: q.nonce,
                  securityFlags: q.securityFlags,
                },
              };
            }
          } catch {
            // Fall through to honest needs_verification
          }
        }

        return {
          status: "needs_verification",
          error: {
            code: "api/host-restarted",
            message:
              "Control plane restarted while run was in flight; delivery status could not be confirmed automatically.",
          },
        };
      },
    );
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    for (const controller of this.activeRunWatchers.values()) {
      controller.abort();
    }
    this.activeRunWatchers.clear();

    this.sse.shutdown();
    this.selfHealing.close();
    await this.router.close();
    this.db.close();
  }

  async shutdown(): Promise<void> {
    return this.close();
  }
}

export function createGrokbotLinkService(
  options?: GrokbotLinkServiceOptions,
): GrokbotLinkService {
  return new GrokbotLinkService(options);
}
