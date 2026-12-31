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
 * L2 Transport Adapter — Reverse Custom MCP Connector Task-Hub (`/hub/mcp`).
 *
 * Enables cloud-hosted Grok Bots (connected via Grok Bot Custom MCP Connectors)
 * to pull queued tasks, report live progress, observe cooperative cancellation
 * (`cancel: true`), and submit structured results even while the user's local
 * machine is asleep or offline (when fronted by a user-configured HTTPS tunnel
 * or relay).
 *
 * Security invariants:
 * - Zero external runtime dependencies (Node.js 22.13+/24+ built-ins only).
 * - OAuth 2.1 with mandatory PKCE (`S256`), RFC 7591 Dynamic Client Registration
 *   (DCR) with approved callback allowlisting, RFC 9728 / RFC 8414 discovery
 *   metadata, and SHA-256 hashed Bearer tokens compared via `timingSafeEqual`.
 * - Monotonic fenced leases (`leaseToken` + `leaseGeneration`) backed by
 *   either in-memory or `node:sqlite` WAL storage; stale or superseded progress
 *   and result submissions are strictly rejected with HTTP `409` (`hub/stale-lease`).
 * - Exposes ONLY the 3 least-privilege reverse task tools (`hub_claim_task`,
 *   `hub_report_progress`, `hub_submit_result`) with strictly flat JSON Schemas.
 *   NEVER exposes host shell execution, filesystem mutation, or local secrets.
 */

import crypto from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createRequire } from "node:module";
import path from "node:path";
import {
  assertNotForbiddenSecretPath,
  ensurePrivateDir,
  isForbiddenSecretPath,
} from "../core/config.js";
import {
  badRequest,
  conflict,
  forbidden,
  notFound,
  payloadTooLarge,
  publicError,
  sanitizeErrorMessage,
  unauthorized,
} from "../core/errors.js";
import { quarantineUntrustedText } from "../core/quarantine.js";
import type {
  DispatchAttachmentRef,
  DispatchDeliverable,
  DispatchRequest,
  DispatchResult,
  TransportAdapter,
  TransportCapabilityEntry,
} from "./types.js";

// ---------------------------------------------------------------------------
// Constants & Public Contracts
// ---------------------------------------------------------------------------

export const HUB_PROTOCOL_VERSION = "2025-03-26";
export const HUB_SERVER_NAME = "grokbot-link-connector-hub";
export const HUB_SERVER_VERSION = "0.1.0";

export const HUB_OAUTH_SCOPES = [
  "hub:claim",
  "hub:progress",
  "hub:submit",
] as const;

export type HubScope = (typeof HUB_OAUTH_SCOPES)[number];

export type HubTaskStatus =
  | "queued"
  | "claimed"
  | "running"
  | "waiting_human"
  | "completed"
  | "failed"
  | "stopped";

export type HubSubmissionStatus =
  | "completed"
  | "failed"
  | "waiting_human"
  | "stopped";

const TERMINAL_TASK_STATUSES: ReadonlySet<HubTaskStatus> = new Set([
  "completed",
  "failed",
  "stopped",
]);

const VALID_SUBMISSION_STATUSES: ReadonlySet<HubSubmissionStatus> = new Set([
  "completed",
  "failed",
  "waiting_human",
  "stopped",
]);

const VALID_HUB_SCOPES: ReadonlySet<string> = new Set(HUB_OAUTH_SCOPES);

const DEFAULT_ALLOWED_HTTPS_HOSTS = ["grok.com", "x.ai", "www.cursor.com"];
const APPROVED_CURSOR_CALLBACK =
  "https://www.cursor.com/agents/mcp/oauth/callback";
const APPROVED_CURSOR_DESKTOP_CALLBACK =
  "cursor://anysphere.cursor-mcp/oauth/callback";

const DEFAULT_LEASE_TTL_MS = 15 * 60_000;
const DEFAULT_MAX_LEASE_TTL_MS = 60 * 60_000;
const DEFAULT_EXECUTION_DEADLINE_MS = 45 * 60_000;
const DEFAULT_MAX_ATTEMPTS = 3;
const DEFAULT_MAX_RESULT_BYTES = 1024 * 1024; // 1 MiB
const DEFAULT_MAX_PROGRESS_ENTRIES = 200;
const DEFAULT_MCP_BODY_LIMIT_BYTES = 1024 * 1024; // 1 MiB
const DEFAULT_OAUTH_BODY_LIMIT_BYTES = 16 * 1024; // 16 KiB
const DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 3600;
const DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 30 * 86_400;
const DEFAULT_AUTH_CODE_TTL_SECONDS = 300;
const DEFAULT_OAUTH_FLOW_TTL_SECONDS = 600;

export interface HubArtifactInput {
  name: string;
  mime?: string;
  size?: number;
  sha256?: string;
  localPath?: string;
  fileRef?: string;
}

export interface HubProgressRecord {
  timestamp: string;
  leaseGeneration: number;
  phase?: string;
  percent?: number;
  note?: string;
}

export interface HubTaskResult {
  status: HubSubmissionStatus;
  summary: string;
  quarantinedSummary: string;
  quarantineNonce: string;
  securityFlags: string[];
  data?: Record<string, unknown>;
  artifacts: HubArtifactInput[];
  submittedAt: string;
  leaseGeneration: number;
}

export interface HubTaskRecord {
  runId: string;
  botName: string;
  botId?: string;
  text: string;
  payload?: Record<string, unknown>;
  attachments?: DispatchAttachmentRef[];
  outputSchema?: Record<string, unknown>;
  status: HubTaskStatus;
  leaseGeneration: number;
  leaseTokenHash: string | null;
  leaseOwner: string | null;
  leaseClaimKey: string | null;
  leaseExpiresAtMs: number | null;
  executionDeadlineAtMs: number | null;
  attempts: number;
  maxAttempts: number;
  cancelRequested: boolean;
  cancelRequestedAtMs: number | null;
  cancelReason: string | null;
  progress: HubProgressRecord[];
  result: HubTaskResult | null;
  createdAtMs: number;
  updatedAtMs: number;
  completedAtMs: number | null;
}

export interface EnqueueHubTaskInput {
  runId: string;
  botName: string;
  botId?: string;
  text: string;
  payload?: Record<string, unknown>;
  attachments?: DispatchAttachmentRef[];
  outputSchema?: Record<string, unknown>;
  maxAttempts?: number;
}

export interface HubClaimTaskInput {
  botName: string;
  workerId?: string;
  leaseTtlSeconds?: number;
  idempotencyKey?: string;
}

export interface HubClaimTaskResult {
  claimed: boolean;
  runId: string | null;
  botName?: string;
  botId?: string;
  text?: string;
  payload?: Record<string, unknown>;
  attachments?: DispatchAttachmentRef[];
  outputSchema?: Record<string, unknown>;
  leaseToken: string | null;
  leaseGeneration: number | null;
  leaseExpiresAt?: string;
  executionDeadlineAt?: string;
  cancel?: boolean;
}

export interface HubReportProgressInput {
  runId: string;
  leaseToken: string;
  leaseGeneration: number;
  phase?: string;
  percent?: number;
  note?: string;
  extendLeaseSeconds?: number;
}

export interface HubReportProgressResult {
  ok: true;
  runId: string;
  status: HubTaskStatus;
  leaseGeneration: number;
  leaseExpiresAt: string;
  cancel: boolean;
  cancelRequested: boolean;
  cancelReason?: string;
}

export interface HubSubmitResultInput {
  runId: string;
  leaseToken: string;
  leaseGeneration: number;
  status: HubSubmissionStatus;
  summary?: string;
  data?: Record<string, unknown>;
  artifacts?: HubArtifactInput[];
}

export interface HubSubmitResultOutput {
  ok: true;
  runId: string;
  status: HubSubmissionStatus;
  leaseGeneration: number;
  quarantined: true;
  quarantineNonce: string;
  securityFlags: string[];
  artifactCount: number;
}

export interface HubAuthPrincipal {
  clientId: string;
  authMethod: "oauth2" | "bearer";
  scopes: Set<HubScope>;
}

export interface StaticHubTokenEntry {
  clientId: string;
  tokenSha256: string;
  scopes?: HubScope[];
  enabled?: boolean;
}

export interface OAuthClientMetadata {
  client_name?: string;
  redirect_uris: string[];
  grant_types?: string[];
  response_types?: string[];
  token_endpoint_auth_method?:
    | "none"
    | "client_secret_post"
    | "client_secret_basic";
  scope?: string;
}

export interface OAuthRegisteredClient {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  tokenEndpointAuthMethod:
    | "none"
    | "client_secret_post"
    | "client_secret_basic";
  clientSecretSha256: string | null;
  scopes: HubScope[];
  createdAtMs: number;
}

export interface OAuthRegistrationResponse {
  client_id: string;
  client_secret?: string;
  client_name: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  token_endpoint_auth_method:
    | "none"
    | "client_secret_post"
    | "client_secret_basic";
  scope: string;
  client_id_issued_at: number;
}

export interface IssueAuthCodeInput {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  scopes?: HubScope[];
  state?: string;
}

export interface ExchangeTokenInput {
  grantType: string;
  code?: string;
  redirectUri?: string;
  clientId?: string;
  clientSecret?: string;
  codeVerifier?: string;
  refreshToken?: string;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  refresh_token: string;
  scope: string;
}

export interface HubMcpToolDefinition {
  name: "hub_claim_task" | "hub_report_progress" | "hub_submit_result";
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: {
    readOnlyHint: boolean;
    destructiveHint: boolean;
    idempotentHint: boolean;
    openWorldHint: boolean;
  };
}

export interface L2ConnectorHubHooks {
  onClaim?: (task: HubTaskRecord) => void | Promise<void>;
  onProgress?: (
    task: HubTaskRecord,
    entry: HubProgressRecord,
  ) => void | Promise<void>;
  onResult?: (
    task: HubTaskRecord,
    result: HubTaskResult,
  ) => void | Promise<void>;
  onCancel?: (task: HubTaskRecord, reason?: string) => void | Promise<void>;
}

export interface L2ConnectorHubOptions {
  enabled?: boolean;
  publicBaseUrl?: string;
  storage?: "memory" | "sqlite";
  dbPath?: string;
  leaseTtlMs?: number;
  maxLeaseTtlMs?: number;
  executionDeadlineMs?: number;
  maxAttempts?: number;
  maxResultBytes?: number;
  maxProgressEntries?: number;
  accessTokenTtlSeconds?: number;
  refreshTokenTtlSeconds?: number;
  authCodeTtlSeconds?: number;
  approvalCode?: string;
  autoApproveLoopback?: boolean;
  allowLoopbackRedirects?: boolean;
  allowedRedirectHosts?: string[];
  staticTokens?: StaticHubTokenEntry[];
  clock?: () => number;
  hooks?: L2ConnectorHubHooks;
}

export type HubHttpHandler = (
  req: IncomingMessage,
  res: ServerResponse,
  url?: URL,
) => Promise<boolean>;

// ---------------------------------------------------------------------------
// Strictly Flat Reverse Cloud-Bot MCP Tool Definitions (ZERO shell tools!)
// ---------------------------------------------------------------------------

export const HUB_MCP_TOOLS: readonly HubMcpToolDefinition[] = Object.freeze([
  {
    name: "hub_claim_task",
    description:
      "Atomically claim the next queued task assigned to a cloud Grok Bot and acquire a fenced lease token and generation.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["botName"],
      properties: {
        botName: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          description:
            "Target Grok Bot name or bot ID claiming the next eligible task.",
        },
        workerId: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          description:
            "Optional cloud sandbox worker identifier for lease auditing.",
        },
        leaseTtlSeconds: {
          type: "integer",
          minimum: 1,
          maximum: 3600,
          description:
            "Optional requested lease duration in seconds (clamped to hub policy).",
        },
        idempotencyKey: {
          type: "string",
          minLength: 4,
          maxLength: 200,
          description: "Optional idempotency key for safe claim retries.",
        },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "hub_report_progress",
    description:
      "Renew an active fenced task lease, record execution progress, and poll cooperative cancellation status (returns cancel: true when cancelled).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["runId", "leaseToken", "leaseGeneration"],
      properties: {
        runId: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          description: "Run identifier returned by hub_claim_task.",
        },
        leaseToken: {
          type: "string",
          minLength: 16,
          maxLength: 256,
          description: "Active fenced lease token issued for this claim.",
        },
        leaseGeneration: {
          type: "integer",
          minimum: 1,
          description:
            "Monotonic lease generation number fenced against stale workers.",
        },
        phase: {
          type: "string",
          minLength: 1,
          maxLength: 100,
          description:
            "Current execution phase (e.g. searching, analyzing, drafting).",
        },
        percent: {
          type: "number",
          minimum: 0,
          maximum: 100,
          description: "Completion percentage from 0 to 100.",
        },
        note: {
          type: "string",
          maxLength: 4000,
          description: "Short human-readable progress update.",
        },
        extendLeaseSeconds: {
          type: "integer",
          minimum: 1,
          maximum: 3600,
          description: "Optional lease extension duration in seconds.",
        },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "hub_submit_result",
    description:
      "Submit final or waiting_human output for a claimed task. Strictly validates fenced leaseToken and leaseGeneration and rejects stale submissions with 409.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["runId", "leaseToken", "leaseGeneration", "status"],
      properties: {
        runId: {
          type: "string",
          minLength: 1,
          maxLength: 128,
          description: "Run identifier returned by hub_claim_task.",
        },
        leaseToken: {
          type: "string",
          minLength: 16,
          maxLength: 256,
          description: "Active fenced lease token issued for this claim.",
        },
        leaseGeneration: {
          type: "integer",
          minimum: 1,
          description:
            "Monotonic lease generation number fenced against stale workers.",
        },
        status: {
          type: "string",
          enum: ["completed", "failed", "waiting_human", "stopped"],
          description: "Final or waiting_human status for the run.",
        },
        summary: {
          type: "string",
          maxLength: 200000,
          description: "Primary textual summary or final answer.",
        },
        data: {
          type: "object",
          description: "Optional structured JSON result payload.",
        },
        artifacts: {
          type: "array",
          maxItems: 50,
          description: "Optional artifact deliverable metadata entries.",
          items: {
            type: "object",
            additionalProperties: false,
            required: ["name"],
            properties: {
              name: {
                type: "string",
                minLength: 1,
                maxLength: 255,
              },
              mime: {
                type: "string",
                maxLength: 128,
              },
              size: {
                type: "integer",
                minimum: 0,
              },
              sha256: {
                type: "string",
                maxLength: 128,
              },
              localPath: {
                type: "string",
                maxLength: 1024,
              },
              fileRef: {
                type: "string",
                maxLength: 128,
              },
            },
          },
        },
      },
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
]);

const TOOL_REQUIRED_SCOPE: Readonly<Record<string, HubScope>> = {
  hub_claim_task: "hub:claim",
  hub_report_progress: "hub:progress",
  hub_submit_result: "hub:submit",
};

// ---------------------------------------------------------------------------
// Cryptographic & PKCE Helpers (Node built-in `node:crypto` only)
// ---------------------------------------------------------------------------

export function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(a, "utf8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf8").digest();
  const equalHashes = crypto.timingSafeEqual(hashA, hashB);
  return equalHashes && a.length === b.length;
}

const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43,128}$/;

export function computePkceS256Challenge(codeVerifier: string): string {
  return crypto
    .createHash("sha256")
    .update(codeVerifier, "ascii")
    .digest("base64url");
}

export function verifyPkceS256(
  codeVerifier: string,
  expectedChallenge: string,
): boolean {
  if (
    typeof codeVerifier !== "string" ||
    typeof expectedChallenge !== "string" ||
    !PKCE_VERIFIER_RE.test(codeVerifier) ||
    !PKCE_CHALLENGE_RE.test(expectedChallenge)
  ) {
    return false;
  }
  const computed = computePkceS256Challenge(codeVerifier);
  return timingSafeEqualStr(computed, expectedChallenge);
}

function mintOpaqueToken(prefix: string, byteLength = 32): string {
  return `${prefix}${crypto.randomBytes(byteLength).toString("base64url")}`;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// ---------------------------------------------------------------------------
// Internal Storage Abstraction (In-Memory & Optional `node:sqlite` WAL)
// ---------------------------------------------------------------------------

interface StoredAuthCode {
  codeSha256: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scopes: HubScope[];
  expiresAtMs: number;
  used: boolean;
}

interface StoredTokenRecord {
  tokenSha256: string;
  kind: "access" | "refresh" | "static";
  clientId: string;
  scopes: HubScope[];
  expiresAtMs: number | null;
  revoked: boolean;
  createdAtMs: number;
}

interface StoredOAuthFlow {
  flowId: string;
  csrfToken: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scopes: HubScope[];
  state?: string;
  expiresAtMs: number;
}

interface ClaimIdempotencyEntry {
  claimKey: string;
  botNameLower: string;
  runId: string;
  leaseGeneration: number;
  createdAtMs: number;
}

interface HubStorage {
  readonly kind: "memory" | "sqlite";
  insertTask(task: HubTaskRecord): void;
  getTask(runId: string): HubTaskRecord | null;
  listTasks(filter?: { status?: HubTaskStatus; botName?: string }): HubTaskRecord[];
  listActiveLeasedTasks(): HubTaskRecord[];
  findNextQueuedTask(botName: string): HubTaskRecord | null;
  casUpdateTask(
    expectedGeneration: number,
    expectedStatus: HubTaskStatus | null,
    expectedTokenHash: string | null | undefined,
    updated: HubTaskRecord,
  ): boolean;
  saveClaimIdempotency(entry: ClaimIdempotencyEntry): void;
  getClaimIdempotency(claimKey: string): ClaimIdempotencyEntry | null;
  saveClient(client: OAuthRegisteredClient): void;
  getClient(clientId: string): OAuthRegisteredClient | null;
  countClients(): number;
  saveFlow(flow: StoredOAuthFlow): void;
  getFlow(flowId: string): StoredOAuthFlow | null;
  deleteFlow(flowId: string): void;
  saveAuthCode(record: StoredAuthCode): void;
  consumeAuthCode(codeSha256: string): StoredAuthCode | null;
  saveToken(record: StoredTokenRecord): void;
  getToken(tokenSha256: string): StoredTokenRecord | null;
  revokeToken(tokenSha256: string): void;
  countActiveTokens(): number;
  pruneExpiredAuth(nowMs: number): void;
  close(): void;
}

function cloneTask(task: HubTaskRecord): HubTaskRecord {
  return {
    ...task,
    ...(task.payload ? { payload: { ...task.payload } } : {}),
    ...(task.attachments
      ? { attachments: task.attachments.map((a) => ({ ...a })) }
      : {}),
    ...(task.outputSchema ? { outputSchema: { ...task.outputSchema } } : {}),
    progress: task.progress.map((p) => ({ ...p })),
    result: task.result
      ? {
          ...task.result,
          securityFlags: [...task.result.securityFlags],
          artifacts: task.result.artifacts.map((a) => ({ ...a })),
          ...(task.result.data ? { data: { ...task.result.data } } : {}),
        }
      : null,
  };
}

function matchesBotName(task: HubTaskRecord, botName: string): boolean {
  const target = botName.trim().toLowerCase();
  if (!target) return false;
  if (target === "*" || task.botName.trim().toLowerCase() === "*") {
    return true;
  }
  if (task.botName.trim().toLowerCase() === target) {
    return true;
  }
  if (task.botId && task.botId.trim().toLowerCase() === target) {
    return true;
  }
  return false;
}

class InMemoryHubStorage implements HubStorage {
  readonly kind = "memory" as const;
  private readonly tasks = new Map<string, HubTaskRecord>();
  private readonly claimKeys = new Map<string, ClaimIdempotencyEntry>();
  private readonly clients = new Map<string, OAuthRegisteredClient>();
  private readonly flows = new Map<string, StoredOAuthFlow>();
  private readonly authCodes = new Map<string, StoredAuthCode>();
  private readonly tokens = new Map<string, StoredTokenRecord>();

  insertTask(task: HubTaskRecord): void {
    if (this.tasks.has(task.runId)) {
      throw conflict(
        `Task ${task.runId} already exists in L2 connector hub.`,
        "hub/duplicate-run",
      );
    }
    this.tasks.set(task.runId, cloneTask(task));
  }

  getTask(runId: string): HubTaskRecord | null {
    const found = this.tasks.get(runId);
    return found ? cloneTask(found) : null;
  }

  listTasks(filter?: {
    status?: HubTaskStatus;
    botName?: string;
  }): HubTaskRecord[] {
    const items: HubTaskRecord[] = [];
    for (const task of this.tasks.values()) {
      if (filter?.status && task.status !== filter.status) continue;
      if (filter?.botName && !matchesBotName(task, filter.botName)) continue;
      items.push(cloneTask(task));
    }
    items.sort((a, b) => a.createdAtMs - b.createdAtMs);
    return items;
  }

  listActiveLeasedTasks(): HubTaskRecord[] {
    const out: HubTaskRecord[] = [];
    for (const task of this.tasks.values()) {
      if (task.status === "claimed" || task.status === "running") {
        out.push(cloneTask(task));
      }
    }
    return out;
  }

  findNextQueuedTask(botName: string): HubTaskRecord | null {
    let best: HubTaskRecord | null = null;
    for (const task of this.tasks.values()) {
      if (task.status !== "queued") continue;
      if (task.attempts >= task.maxAttempts) continue;
      if (!matchesBotName(task, botName)) continue;
      if (!best || task.createdAtMs < best.createdAtMs) {
        best = task;
      }
    }
    return best ? cloneTask(best) : null;
  }

  casUpdateTask(
    expectedGeneration: number,
    expectedStatus: HubTaskStatus | null,
    expectedTokenHash: string | null | undefined,
    updated: HubTaskRecord,
  ): boolean {
    const current = this.tasks.get(updated.runId);
    if (!current) return false;
    if (current.leaseGeneration !== expectedGeneration) return false;
    if (expectedStatus !== null && current.status !== expectedStatus) {
      return false;
    }
    if (
      expectedTokenHash !== undefined &&
      current.leaseTokenHash !== expectedTokenHash
    ) {
      return false;
    }
    this.tasks.set(updated.runId, cloneTask(updated));
    return true;
  }

  saveClaimIdempotency(entry: ClaimIdempotencyEntry): void {
    this.claimKeys.set(entry.claimKey, { ...entry });
  }

  getClaimIdempotency(claimKey: string): ClaimIdempotencyEntry | null {
    const found = this.claimKeys.get(claimKey);
    return found ? { ...found } : null;
  }

  saveClient(client: OAuthRegisteredClient): void {
    this.clients.set(client.clientId, {
      ...client,
      redirectUris: [...client.redirectUris],
      scopes: [...client.scopes],
    });
  }

  getClient(clientId: string): OAuthRegisteredClient | null {
    const found = this.clients.get(clientId);
    if (!found) return null;
    return {
      ...found,
      redirectUris: [...found.redirectUris],
      scopes: [...found.scopes],
    };
  }

  countClients(): number {
    return this.clients.size;
  }

  saveFlow(flow: StoredOAuthFlow): void {
    this.flows.set(flow.flowId, { ...flow, scopes: [...flow.scopes] });
  }

  getFlow(flowId: string): StoredOAuthFlow | null {
    const found = this.flows.get(flowId);
    return found ? { ...found, scopes: [...found.scopes] } : null;
  }

  deleteFlow(flowId: string): void {
    this.flows.delete(flowId);
  }

  saveAuthCode(record: StoredAuthCode): void {
    this.authCodes.set(record.codeSha256, {
      ...record,
      scopes: [...record.scopes],
    });
  }

  consumeAuthCode(codeSha256: string): StoredAuthCode | null {
    const found = this.authCodes.get(codeSha256);
    if (!found || found.used) return null;
    found.used = true;
    return { ...found, scopes: [...found.scopes] };
  }

  saveToken(record: StoredTokenRecord): void {
    this.tokens.set(record.tokenSha256, {
      ...record,
      scopes: [...record.scopes],
    });
  }

  getToken(tokenSha256: string): StoredTokenRecord | null {
    const found = this.tokens.get(tokenSha256);
    return found ? { ...found, scopes: [...found.scopes] } : null;
  }

  revokeToken(tokenSha256: string): void {
    const found = this.tokens.get(tokenSha256);
    if (found) {
      found.revoked = true;
    }
  }

  countActiveTokens(): number {
    let count = 0;
    for (const token of this.tokens.values()) {
      if (!token.revoked) count += 1;
    }
    return count;
  }

  pruneExpiredAuth(nowMs: number): void {
    for (const [id, flow] of this.flows.entries()) {
      if (flow.expiresAtMs <= nowMs) this.flows.delete(id);
    }
    for (const [hash, code] of this.authCodes.entries()) {
      if (code.used || code.expiresAtMs <= nowMs) this.authCodes.delete(hash);
    }
    for (const [hash, token] of this.tokens.entries()) {
      if (
        token.revoked ||
        (token.expiresAtMs !== null && token.expiresAtMs <= nowMs)
      ) {
        this.tokens.delete(hash);
      }
    }
  }

  close(): void {
    // Nothing to close for in-memory storage.
  }
}

interface NodeSqliteStatement {
  run(...params: unknown[]): { changes: number | bigint };
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Array<Record<string, unknown>>;
}

interface NodeSqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): NodeSqliteStatement;
  close(): void;
}

class SqliteHubStorage implements HubStorage {
  readonly kind = "sqlite" as const;
  private readonly db: NodeSqliteDatabase;

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      assertNotForbiddenSecretPath(dbPath);
      ensurePrivateDir(path.dirname(path.resolve(dbPath)));
    }
    const req = createRequire(import.meta.url);
    const sqliteMod = req("node:sqlite") as {
      DatabaseSync: new (location: string) => NodeSqliteDatabase;
    };
    this.db = new sqliteMod.DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.db.exec("PRAGMA synchronous = NORMAL;");
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS hub_tasks (
        run_id TEXT PRIMARY KEY,
        bot_name TEXT NOT NULL,
        bot_id TEXT,
        status TEXT NOT NULL,
        lease_generation INTEGER NOT NULL,
        lease_token_hash TEXT,
        lease_expires_at_ms INTEGER,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        record_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_hub_tasks_status_created
        ON hub_tasks(status, created_at_ms);

      CREATE TABLE IF NOT EXISTS hub_claim_idempotency (
        claim_key TEXT PRIMARY KEY,
        bot_name_lower TEXT NOT NULL,
        run_id TEXT NOT NULL,
        lease_generation INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS hub_oauth_clients (
        client_id TEXT PRIMARY KEY,
        record_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS hub_oauth_flows (
        flow_id TEXT PRIMARY KEY,
        expires_at_ms INTEGER NOT NULL,
        record_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS hub_oauth_codes (
        code_sha256 TEXT PRIMARY KEY,
        expires_at_ms INTEGER NOT NULL,
        used INTEGER NOT NULL DEFAULT 0,
        record_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS hub_oauth_tokens (
        token_sha256 TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        expires_at_ms INTEGER,
        revoked INTEGER NOT NULL DEFAULT 0,
        record_json TEXT NOT NULL
      );
    `);
  }

  insertTask(task: HubTaskRecord): void {
    try {
      this.db
        .prepare(
          `INSERT INTO hub_tasks (
            run_id, bot_name, bot_id, status, lease_generation,
            lease_token_hash, lease_expires_at_ms, created_at_ms, updated_at_ms, record_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          task.runId,
          task.botName,
          task.botId ?? null,
          task.status,
          task.leaseGeneration,
          task.leaseTokenHash,
          task.leaseExpiresAtMs,
          task.createdAtMs,
          task.updatedAtMs,
          JSON.stringify(task),
        );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.toLowerCase().includes("unique")) {
        throw conflict(
          `Task ${task.runId} already exists in L2 connector hub.`,
          "hub/duplicate-run",
        );
      }
      throw err;
    }
  }

  getTask(runId: string): HubTaskRecord | null {
    const row = this.db
      .prepare("SELECT record_json FROM hub_tasks WHERE run_id = ?")
      .get(runId);
    if (!row || typeof row.record_json !== "string") return null;
    return JSON.parse(row.record_json) as HubTaskRecord;
  }

  listTasks(filter?: {
    status?: HubTaskStatus;
    botName?: string;
  }): HubTaskRecord[] {
    const rows = filter?.status
      ? this.db
          .prepare(
            "SELECT record_json FROM hub_tasks WHERE status = ? ORDER BY created_at_ms ASC",
          )
          .all(filter.status)
      : this.db
          .prepare(
            "SELECT record_json FROM hub_tasks ORDER BY created_at_ms ASC",
          )
          .all();

    const out: HubTaskRecord[] = [];
    for (const row of rows) {
      if (typeof row.record_json !== "string") continue;
      const task = JSON.parse(row.record_json) as HubTaskRecord;
      if (filter?.botName && !matchesBotName(task, filter.botName)) continue;
      out.push(task);
    }
    return out;
  }

  listActiveLeasedTasks(): HubTaskRecord[] {
    const rows = this.db
      .prepare(
        "SELECT record_json FROM hub_tasks WHERE status IN ('claimed', 'running')",
      )
      .all();
    return rows
      .filter((row) => typeof row.record_json === "string")
      .map((row) => JSON.parse(String(row.record_json)) as HubTaskRecord);
  }

  findNextQueuedTask(botName: string): HubTaskRecord | null {
    const rows = this.db
      .prepare(
        "SELECT record_json FROM hub_tasks WHERE status = 'queued' ORDER BY created_at_ms ASC",
      )
      .all();
    for (const row of rows) {
      if (typeof row.record_json !== "string") continue;
      const task = JSON.parse(row.record_json) as HubTaskRecord;
      if (task.attempts >= task.maxAttempts) continue;
      if (matchesBotName(task, botName)) {
        return task;
      }
    }
    return null;
  }

  casUpdateTask(
    expectedGeneration: number,
    expectedStatus: HubTaskStatus | null,
    expectedTokenHash: string | null | undefined,
    updated: HubTaskRecord,
  ): boolean {
    const clauses = ["run_id = ?", "lease_generation = ?"];
    const params: unknown[] = [
      updated.status,
      updated.leaseGeneration,
      updated.leaseTokenHash,
      updated.leaseExpiresAtMs,
      updated.updatedAtMs,
      JSON.stringify(updated),
      updated.runId,
      expectedGeneration,
    ];
    if (expectedStatus !== null) {
      clauses.push("status = ?");
      params.push(expectedStatus);
    }
    if (expectedTokenHash !== undefined) {
      if (expectedTokenHash === null) {
        clauses.push("lease_token_hash IS NULL");
      } else {
        clauses.push("lease_token_hash = ?");
        params.push(expectedTokenHash);
      }
    }
    const res = this.db
      .prepare(
        `UPDATE hub_tasks
         SET status = ?, lease_generation = ?, lease_token_hash = ?,
             lease_expires_at_ms = ?, updated_at_ms = ?, record_json = ?
         WHERE ${clauses.join(" AND ")}`,
      )
      .run(...params);
    return Number(res.changes) > 0;
  }

  saveClaimIdempotency(entry: ClaimIdempotencyEntry): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO hub_claim_idempotency
         (claim_key, bot_name_lower, run_id, lease_generation, created_at_ms)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        entry.claimKey,
        entry.botNameLower,
        entry.runId,
        entry.leaseGeneration,
        entry.createdAtMs,
      );
  }

  getClaimIdempotency(claimKey: string): ClaimIdempotencyEntry | null {
    const row = this.db
      .prepare(
        "SELECT claim_key, bot_name_lower, run_id, lease_generation, created_at_ms FROM hub_claim_idempotency WHERE claim_key = ?",
      )
      .get(claimKey);
    if (!row) return null;
    return {
      claimKey: String(row.claim_key),
      botNameLower: String(row.bot_name_lower),
      runId: String(row.run_id),
      leaseGeneration: Number(row.lease_generation),
      createdAtMs: Number(row.created_at_ms),
    };
  }

  saveClient(client: OAuthRegisteredClient): void {
    this.db
      .prepare(
        "INSERT OR REPLACE INTO hub_oauth_clients (client_id, record_json) VALUES (?, ?)",
      )
      .run(client.clientId, JSON.stringify(client));
  }

  getClient(clientId: string): OAuthRegisteredClient | null {
    const row = this.db
      .prepare("SELECT record_json FROM hub_oauth_clients WHERE client_id = ?")
      .get(clientId);
    if (!row || typeof row.record_json !== "string") return null;
    return JSON.parse(row.record_json) as OAuthRegisteredClient;
  }

  countClients(): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM hub_oauth_clients")
      .get();
    return Number(row?.cnt ?? 0);
  }

  saveFlow(flow: StoredOAuthFlow): void {
    this.db
      .prepare(
        "INSERT OR REPLACE INTO hub_oauth_flows (flow_id, expires_at_ms, record_json) VALUES (?, ?, ?)",
      )
      .run(flow.flowId, flow.expiresAtMs, JSON.stringify(flow));
  }

  getFlow(flowId: string): StoredOAuthFlow | null {
    const row = this.db
      .prepare("SELECT record_json FROM hub_oauth_flows WHERE flow_id = ?")
      .get(flowId);
    if (!row || typeof row.record_json !== "string") return null;
    return JSON.parse(row.record_json) as StoredOAuthFlow;
  }

  deleteFlow(flowId: string): void {
    this.db
      .prepare("DELETE FROM hub_oauth_flows WHERE flow_id = ?")
      .run(flowId);
  }

  saveAuthCode(record: StoredAuthCode): void {
    this.db
      .prepare(
        "INSERT OR REPLACE INTO hub_oauth_codes (code_sha256, expires_at_ms, used, record_json) VALUES (?, ?, ?, ?)",
      )
      .run(
        record.codeSha256,
        record.expiresAtMs,
        record.used ? 1 : 0,
        JSON.stringify(record),
      );
  }

  consumeAuthCode(codeSha256: string): StoredAuthCode | null {
    const row = this.db
      .prepare(
        "SELECT record_json FROM hub_oauth_codes WHERE code_sha256 = ? AND used = 0",
      )
      .get(codeSha256);
    if (!row || typeof row.record_json !== "string") return null;
    const res = this.db
      .prepare(
        "UPDATE hub_oauth_codes SET used = 1 WHERE code_sha256 = ? AND used = 0",
      )
      .run(codeSha256);
    if (Number(res.changes) === 0) return null;
    const parsed = JSON.parse(row.record_json) as StoredAuthCode;
    return { ...parsed, used: true };
  }

  saveToken(record: StoredTokenRecord): void {
    this.db
      .prepare(
        "INSERT OR REPLACE INTO hub_oauth_tokens (token_sha256, kind, expires_at_ms, revoked, record_json) VALUES (?, ?, ?, ?, ?)",
      )
      .run(
        record.tokenSha256,
        record.kind,
        record.expiresAtMs,
        record.revoked ? 1 : 0,
        JSON.stringify(record),
      );
  }

  getToken(tokenSha256: string): StoredTokenRecord | null {
    const row = this.db
      .prepare(
        "SELECT revoked, record_json FROM hub_oauth_tokens WHERE token_sha256 = ?",
      )
      .get(tokenSha256);
    if (!row || typeof row.record_json !== "string") return null;
    const parsed = JSON.parse(row.record_json) as StoredTokenRecord;
    return { ...parsed, revoked: Number(row.revoked) !== 0 || parsed.revoked };
  }

  revokeToken(tokenSha256: string): void {
    this.db
      .prepare(
        "UPDATE hub_oauth_tokens SET revoked = 1 WHERE token_sha256 = ?",
      )
      .run(tokenSha256);
  }

  countActiveTokens(): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM hub_oauth_tokens WHERE revoked = 0")
      .get();
    return Number(row?.cnt ?? 0);
  }

  pruneExpiredAuth(nowMs: number): void {
    this.db
      .prepare("DELETE FROM hub_oauth_flows WHERE expires_at_ms <= ?")
      .run(nowMs);
    this.db
      .prepare(
        "DELETE FROM hub_oauth_codes WHERE used = 1 OR expires_at_ms <= ?",
      )
      .run(nowMs);
    this.db
      .prepare(
        "DELETE FROM hub_oauth_tokens WHERE revoked = 1 OR (expires_at_ms IS NOT NULL AND expires_at_ms <= ?)",
      )
      .run(nowMs);
  }

  close(): void {
    this.db.close();
  }
}

// ---------------------------------------------------------------------------
// JSON-RPC & HTTP Helpers
// ---------------------------------------------------------------------------

interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: unknown;
}

interface JsonRpcExecutionResult {
  httpStatus: number;
  body: Record<string, unknown> | null;
  headers?: Record<string, string>;
}

async function readRequestBodyUtf8(
  req: IncomingMessage,
  maxBytes: number,
): Promise<string> {
  const declaredLen = Number(req.headers["content-length"] ?? 0);
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    throw payloadTooLarge(
      `Request body exceeds limit of ${maxBytes} bytes.`,
      "api/payload-too-large",
    );
  }

  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    totalBytes += buf.byteLength;
    if (totalBytes > maxBytes) {
      throw payloadTooLarge(
        `Request body exceeds limit of ${maxBytes} bytes.`,
        "api/payload-too-large",
      );
    }
    chunks.push(buf);
  }

  return Buffer.concat(chunks).toString("utf8");
}

function sendJson(
  res: ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const serialized = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    "X-Content-Type-Options": "nosniff",
    "Content-Length": String(Buffer.byteLength(serialized, "utf8")),
    ...(extraHeaders ?? {}),
  });
  res.end(serialized);
}

function sendHtml(
  res: ServerResponse,
  status: number,
  html: string,
  extraHeaders?: Record<string, string>,
): void {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy":
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "Content-Length": String(Buffer.byteLength(html, "utf8")),
    ...(extraHeaders ?? {}),
  });
  res.end(html);
}

function readCookieValue(req: IncomingMessage, name: string): string {
  const cookieHeader = req.headers.cookie;
  if (!cookieHeader) return "";
  const prefix = `${name}=`;
  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return trimmed.slice(prefix.length);
    }
  }
  return "";
}

function parseScopesList(input: unknown): HubScope[] {
  if (input === undefined || input === null || input === "") {
    return [...HUB_OAUTH_SCOPES];
  }
  const rawList = Array.isArray(input)
    ? input.map((item) => String(item).trim())
    : String(input)
        .split(/\s+/)
        .map((item) => item.trim());
  const filtered = rawList.filter((item) => item.length > 0);
  if (filtered.length === 0) {
    return [...HUB_OAUTH_SCOPES];
  }
  const out: HubScope[] = [];
  const seen = new Set<string>();
  for (const scope of filtered) {
    if (!VALID_HUB_SCOPES.has(scope)) {
      throw badRequest(
        `Unsupported L2 connector hub scope: ${scope}. Allowed scopes: ${HUB_OAUTH_SCOPES.join(", ")}.`,
        "oauth/invalid_scope",
      );
    }
    if (!seen.has(scope)) {
      seen.add(scope);
      out.push(scope as HubScope);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// L2 Reverse Custom MCP Connector Task-Hub Implementation
// ---------------------------------------------------------------------------

export class L2ConnectorHub implements TransportAdapter {
  readonly kind = "l2-connector-hub" as const;
  readonly label = "L2 Reverse Custom MCP Connector Task-Hub";

  private readonly enabled: boolean;
  private readonly publicBaseUrl: string | null;
  private readonly storage: HubStorage;
  private readonly leaseTtlMs: number;
  private readonly maxLeaseTtlMs: number;
  private readonly executionDeadlineMs: number;
  private readonly maxAttempts: number;
  private readonly maxResultBytes: number;
  private readonly maxProgressEntries: number;
  private readonly accessTokenTtlSeconds: number;
  private readonly refreshTokenTtlSeconds: number;
  private readonly authCodeTtlSeconds: number;
  private readonly approvalCode: string | null;
  private readonly autoApproveLoopback: boolean;
  private readonly allowLoopbackRedirects: boolean;
  private readonly allowedRedirectHosts: string[];
  private readonly clock: () => number;
  private readonly hooks: L2ConnectorHubHooks;
  private readonly leaseHmacKey: Buffer;
  private readonly waiters = new Map<string, Set<(task: HubTaskRecord) => void>>();

  constructor(options?: L2ConnectorHubOptions) {
    this.enabled = options?.enabled ?? true;
    this.publicBaseUrl = options?.publicBaseUrl?.trim()
      ? options.publicBaseUrl.trim().replace(/\/+$/, "")
      : null;

    const useSqlite =
      options?.storage === "sqlite" ||
      (options?.storage === undefined && Boolean(options?.dbPath));
    this.storage = useSqlite
      ? new SqliteHubStorage(options?.dbPath ?? ":memory:")
      : new InMemoryHubStorage();

    this.leaseTtlMs = Math.max(1, options?.leaseTtlMs ?? DEFAULT_LEASE_TTL_MS);
    this.maxLeaseTtlMs = Math.max(
      this.leaseTtlMs,
      options?.maxLeaseTtlMs ?? DEFAULT_MAX_LEASE_TTL_MS,
    );
    this.executionDeadlineMs = Math.max(
      this.leaseTtlMs,
      options?.executionDeadlineMs ?? DEFAULT_EXECUTION_DEADLINE_MS,
    );
    this.maxAttempts = Math.max(1, options?.maxAttempts ?? DEFAULT_MAX_ATTEMPTS);
    this.maxResultBytes = Math.max(
      1024,
      options?.maxResultBytes ?? DEFAULT_MAX_RESULT_BYTES,
    );
    this.maxProgressEntries = Math.max(
      10,
      options?.maxProgressEntries ?? DEFAULT_MAX_PROGRESS_ENTRIES,
    );
    this.accessTokenTtlSeconds = Math.max(
      60,
      options?.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
    );
    this.refreshTokenTtlSeconds = Math.max(
      300,
      options?.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS,
    );
    this.authCodeTtlSeconds = Math.max(
      30,
      options?.authCodeTtlSeconds ?? DEFAULT_AUTH_CODE_TTL_SECONDS,
    );
    this.approvalCode = options?.approvalCode?.trim() || null;
    this.autoApproveLoopback = Boolean(options?.autoApproveLoopback ?? false);
    this.allowLoopbackRedirects = options?.allowLoopbackRedirects ?? true;
    this.allowedRedirectHosts = [
      ...new Set(
        (options?.allowedRedirectHosts ?? DEFAULT_ALLOWED_HTTPS_HOSTS).map(
          (h) => h.trim().toLowerCase(),
        ),
      ),
    ];
    this.clock = options?.clock ?? (() => Date.now());
    this.hooks = options?.hooks ?? {};
    this.leaseHmacKey = crypto.randomBytes(32);

    if (options?.staticTokens) {
      for (const entry of options.staticTokens) {
        if (entry.enabled === false) continue;
        this.registerStaticTokenDigest(
          entry.clientId,
          entry.tokenSha256,
          entry.scopes,
        );
      }
    }
  }

  // -------------------------------------------------------------------------
  // TransportAdapter Interface
  // -------------------------------------------------------------------------

  async probe(): Promise<TransportCapabilityEntry> {
    const hasAuth =
      this.storage.countActiveTokens() > 0 ||
      this.storage.countClients() > 0 ||
      Boolean(this.approvalCode);

    if (!this.enabled) {
      return {
        transport: this.kind,
        available: false,
        configured: false,
        status: "unconfigured",
        reason: "L2 Reverse Connector Task-Hub is disabled.",
        capabilities: [],
        zeroFocusSteal: true,
        survivesAwayPark: true,
        openDebugPorts: 0,
      };
    }

    return {
      transport: this.kind,
      available: true,
      configured: hasAuth,
      status: hasAuth ? "ready" : "unconfigured",
      reason: hasAuth
        ? undefined
        : "No OAuth 2.1 client or static connector Bearer token registered yet.",
      capabilities: [
        "dispatch_async",
        "progress_push",
        "cooperative_cancel",
        "fenced_leases",
        "oauth2_pkce_dcr",
        "offline_cloud_closure",
      ],
      zeroFocusSteal: true,
      survivesAwayPark: true,
      openDebugPorts: 0,
    };
  }

  async dispatch(req: DispatchRequest): Promise<DispatchResult> {
    if (!this.enabled) {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "transport/unavailable",
          message: "L2 Reverse Connector Task-Hub is disabled.",
          retryable: false,
        },
      };
    }

    const botName = req.botName?.trim() || req.botId?.trim() || "default";
    this.enqueueTask({
      runId: req.runId,
      botName,
      botId: req.botId,
      text: req.text,
      payload: req.payload,
      attachments: req.attachments,
      outputSchema: req.outputSchema,
    });

    const waitSeconds = req.waitSeconds ?? 0;
    if (waitSeconds > 0) {
      const settled = await this.waitForTask(
        req.runId,
        waitSeconds * 1000,
        req.signal,
      );
      if (settled && settled.result) {
        const deliverables: DispatchDeliverable[] =
          settled.result.artifacts.map((a) => ({
            name: a.name,
            ...(a.localPath ? { localPath: a.localPath } : {}),
            ...(a.fileRef ? { fileRef: a.fileRef } : {}),
            ...(a.mime ? { mime: a.mime } : {}),
            ...(a.size !== undefined ? { size: a.size } : {}),
            ...(a.sha256 ? { sha256: a.sha256 } : {}),
          }));
        return {
          ok:
            settled.result.status === "completed" ||
            settled.result.status === "waiting_human",
          runId: req.runId,
          transport: this.kind,
          deliveryMode: "https-callback",
          deliveryState: settled.result.status,
          replyText: settled.result.summary,
          truncated: false,
          deliverables,
          ...(settled.result.data !== undefined
            ? { validatedOutput: settled.result.data }
            : {}),
          quarantineNonce: settled.result.quarantineNonce,
          securityFlags: settled.result.securityFlags,
        };
      }
      if (settled && settled.status === "stopped") {
        return {
          ok: false,
          runId: req.runId,
          transport: this.kind,
          deliveryMode: "https-callback",
          deliveryState: "stopped",
          error: {
            code: "api/cancelled",
            message: settled.cancelReason ?? "Run was cancelled.",
            retryable: false,
          },
        };
      }
    }

    return {
      ok: true,
      runId: req.runId,
      transport: this.kind,
      deliveryMode: "https-callback",
      deliveryState: "accepted",
    };
  }

  async cancel(runId: string): Promise<{ ok: boolean; note?: string }> {
    const res = this.requestCancel(runId, "Cancelled via control plane.");
    return { ok: res.ok, note: res.note };
  }

  close(): void {
    for (const [runId, set] of this.waiters.entries()) {
      const task = this.storage.getTask(runId);
      if (task) {
        for (const resolve of set) {
          resolve(task);
        }
      }
      set.clear();
    }
    this.waiters.clear();
    this.storage.close();
  }

  // -------------------------------------------------------------------------
  // Fenced Lease Task Queue API
  // -------------------------------------------------------------------------

  enqueueTask(input: EnqueueHubTaskInput): HubTaskRecord {
    const runId = input.runId?.trim();
    const botName = input.botName?.trim();
    if (!runId || runId.length > 128) {
      throw badRequest("runId must be a non-empty string (<= 128 chars).");
    }
    if (!botName || botName.length > 128) {
      throw badRequest("botName must be a non-empty string (<= 128 chars).");
    }
    const now = this.clock();
    const record: HubTaskRecord = {
      runId,
      botName,
      ...(input.botId ? { botId: input.botId.trim() } : {}),
      text: input.text ?? "",
      ...(input.payload ? { payload: { ...input.payload } } : {}),
      ...(input.attachments
        ? { attachments: input.attachments.map((a) => ({ ...a })) }
        : {}),
      ...(input.outputSchema
        ? { outputSchema: { ...input.outputSchema } }
        : {}),
      status: "queued",
      leaseGeneration: 0,
      leaseTokenHash: null,
      leaseOwner: null,
      leaseClaimKey: null,
      leaseExpiresAtMs: null,
      executionDeadlineAtMs: null,
      attempts: 0,
      maxAttempts: Math.max(1, input.maxAttempts ?? this.maxAttempts),
      cancelRequested: false,
      cancelRequestedAtMs: null,
      cancelReason: null,
      progress: [],
      result: null,
      createdAtMs: now,
      updatedAtMs: now,
      completedAtMs: null,
    };
    this.storage.insertTask(record);
    return record;
  }

  getTask(runId: string): HubTaskRecord | null {
    this.reconcileExpiredLeases();
    return this.storage.getTask(runId);
  }

  listTasks(filter?: {
    status?: HubTaskStatus;
    botName?: string;
  }): HubTaskRecord[] {
    this.reconcileExpiredLeases();
    return this.storage.listTasks(filter);
  }

  reconcileExpiredLeases(nowOverrideMs?: number): HubTaskRecord[] {
    const now = nowOverrideMs ?? this.clock();
    const changed: HubTaskRecord[] = [];
    const active = this.storage.listActiveLeasedTasks();

    for (const task of active) {
      const leaseExpired =
        task.leaseExpiresAtMs !== null && task.leaseExpiresAtMs <= now;
      const deadlineExpired =
        task.executionDeadlineAtMs !== null &&
        task.executionDeadlineAtMs <= now;

      if (!leaseExpired && !deadlineExpired) {
        continue;
      }

      const prevGen = task.leaseGeneration;
      const prevStatus = task.status;
      const prevTokenHash = task.leaseTokenHash;

      let nextStatus: HubTaskStatus;
      let completedAtMs: number | null = task.completedAtMs;

      if (task.cancelRequested) {
        nextStatus = "stopped";
        completedAtMs = now;
      } else if (deadlineExpired || task.attempts >= task.maxAttempts) {
        nextStatus = "failed";
        completedAtMs = now;
      } else {
        // Requeue while preserving monotonic leaseGeneration so the next claim
        // advances leaseGeneration by +1 and fences out the expired worker.
        nextStatus = "queued";
      }

      const updated: HubTaskRecord = {
        ...task,
        status: nextStatus,
        leaseTokenHash: null,
        leaseOwner: null,
        leaseClaimKey: null,
        leaseExpiresAtMs: null,
        executionDeadlineAtMs: null,
        updatedAtMs: now,
        completedAtMs,
      };

      if (
        this.storage.casUpdateTask(prevGen, prevStatus, prevTokenHash, updated)
      ) {
        changed.push(updated);
        if (TERMINAL_TASK_STATUSES.has(nextStatus)) {
          this.notifyWaiters(updated);
        }
      }
    }

    this.storage.pruneExpiredAuth(now);
    return changed;
  }

  claimTask(input: HubClaimTaskInput): HubClaimTaskResult {
    const botName =
      typeof input.botName === "string" ? input.botName.trim() : "";
    if (!botName || botName.length > 128) {
      throw badRequest("botName is required and must be <= 128 characters.");
    }

    const now = this.clock();
    this.reconcileExpiredLeases(now);

    const claimKey = input.idempotencyKey?.trim() || null;
    if (claimKey) {
      const prior = this.storage.getClaimIdempotency(claimKey);
      if (prior) {
        if (prior.botNameLower !== botName.toLowerCase()) {
          throw conflict(
            "idempotencyKey was already used for a different botName.",
            "api/idempotency-conflict",
          );
        }
        const existingTask = this.storage.getTask(prior.runId);
        if (
          existingTask &&
          (existingTask.status === "claimed" ||
            existingTask.status === "running") &&
          existingTask.leaseGeneration === prior.leaseGeneration &&
          existingTask.leaseClaimKey === claimKey &&
          existingTask.leaseExpiresAtMs !== null &&
          existingTask.leaseExpiresAtMs > now
        ) {
          const leaseToken = this.deriveIdempotentLeaseToken(
            existingTask.runId,
            existingTask.leaseGeneration,
            claimKey,
          );
          return this.formatClaimResponse(existingTask, leaseToken);
        }
        return {
          claimed: false,
          runId: null,
          leaseToken: null,
          leaseGeneration: null,
        };
      }
    }

    const candidate = this.storage.findNextQueuedTask(botName);
    if (!candidate) {
      return {
        claimed: false,
        runId: null,
        leaseToken: null,
        leaseGeneration: null,
      };
    }

    const prevGen = candidate.leaseGeneration;
    const nextGen = prevGen + 1;
    const requestedTtlMs =
      typeof input.leaseTtlSeconds === "number" &&
      Number.isFinite(input.leaseTtlSeconds)
        ? Math.round(input.leaseTtlSeconds * 1000)
        : this.leaseTtlMs;
    const effectiveTtlMs = Math.max(
      1,
      Math.min(this.maxLeaseTtlMs, requestedTtlMs),
    );

    const leaseToken = claimKey
      ? this.deriveIdempotentLeaseToken(candidate.runId, nextGen, claimKey)
      : this.generateRandomLeaseToken(nextGen);
    const leaseTokenHash = sha256Hex(leaseToken);
    const leaseExpiresAtMs = now + effectiveTtlMs;
    const executionDeadlineAtMs =
      now + Math.max(effectiveTtlMs, this.executionDeadlineMs);

    const updated: HubTaskRecord = {
      ...candidate,
      status: "claimed",
      leaseGeneration: nextGen,
      leaseTokenHash,
      leaseOwner: input.workerId?.trim() || botName,
      leaseClaimKey: claimKey,
      leaseExpiresAtMs,
      executionDeadlineAtMs,
      attempts: candidate.attempts + 1,
      updatedAtMs: now,
    };

    const swapped = this.storage.casUpdateTask(
      prevGen,
      "queued",
      null,
      updated,
    );
    if (!swapped) {
      // Lost race to another worker; return unclaimed so caller can retry cleanly.
      return {
        claimed: false,
        runId: null,
        leaseToken: null,
        leaseGeneration: null,
      };
    }

    if (claimKey) {
      this.storage.saveClaimIdempotency({
        claimKey,
        botNameLower: botName.toLowerCase(),
        runId: updated.runId,
        leaseGeneration: nextGen,
        createdAtMs: now,
      });
    }

    void this.hooks.onClaim?.(updated);
    return this.formatClaimResponse(updated, leaseToken);
  }

  reportProgress(input: HubReportProgressInput): HubReportProgressResult {
    const runId = typeof input.runId === "string" ? input.runId.trim() : "";
    const leaseToken =
      typeof input.leaseToken === "string" ? input.leaseToken.trim() : "";
    if (!runId) {
      throw badRequest("runId is required.");
    }
    if (!leaseToken || leaseToken.length < 16) {
      throw badRequest("leaseToken is required.");
    }
    if (
      typeof input.leaseGeneration !== "number" ||
      !Number.isInteger(input.leaseGeneration) ||
      input.leaseGeneration < 1
    ) {
      throw badRequest("leaseGeneration must be a positive integer.");
    }

    const now = this.clock();
    this.reconcileExpiredLeases(now);

    const task = this.assertActiveFencedLease(
      runId,
      leaseToken,
      input.leaseGeneration,
      now,
    );

    const extendMs =
      typeof input.extendLeaseSeconds === "number" &&
      Number.isFinite(input.extendLeaseSeconds)
        ? Math.max(
            1,
            Math.min(
              this.maxLeaseTtlMs,
              Math.round(input.extendLeaseSeconds * 1000),
            ),
          )
        : this.leaseTtlMs;

    const deadlineMs = task.executionDeadlineAtMs ?? now + this.executionDeadlineMs;
    const renewedExpiryMs = Math.min(now + extendMs, deadlineMs);

    let percent: number | undefined;
    if (input.percent !== undefined) {
      if (
        typeof input.percent !== "number" ||
        !Number.isFinite(input.percent) ||
        input.percent < 0 ||
        input.percent > 100
      ) {
        throw badRequest("percent must be a number between 0 and 100.");
      }
      percent = input.percent;
    }

    const phase =
      typeof input.phase === "string" && input.phase.trim()
        ? input.phase.trim().slice(0, 100)
        : undefined;
    const note =
      typeof input.note === "string" && input.note.trim()
        ? input.note.trim().slice(0, 4000)
        : undefined;

    const entry: HubProgressRecord = {
      timestamp: new Date(now).toISOString(),
      leaseGeneration: task.leaseGeneration,
      ...(phase !== undefined ? { phase } : {}),
      ...(percent !== undefined ? { percent } : {}),
      ...(note !== undefined ? { note } : {}),
    };

    const nextProgress = [...task.progress, entry];
    if (nextProgress.length > this.maxProgressEntries) {
      nextProgress.splice(0, nextProgress.length - this.maxProgressEntries);
    }

    const updated: HubTaskRecord = {
      ...task,
      status: "running",
      leaseExpiresAtMs: renewedExpiryMs,
      progress: nextProgress,
      updatedAtMs: now,
    };

    const swapped = this.storage.casUpdateTask(
      task.leaseGeneration,
      task.status,
      task.leaseTokenHash,
      updated,
    );
    if (!swapped) {
      throw conflict(
        `Lease state for run ${runId} changed concurrently (stale lease_generation ${input.leaseGeneration}).`,
        "hub/stale-lease",
        { runId, receivedGeneration: input.leaseGeneration },
      );
    }

    void this.hooks.onProgress?.(updated, entry);

    return {
      ok: true,
      runId: updated.runId,
      status: updated.status,
      leaseGeneration: updated.leaseGeneration,
      leaseExpiresAt: new Date(renewedExpiryMs).toISOString(),
      cancel: updated.cancelRequested,
      cancelRequested: updated.cancelRequested,
      ...(updated.cancelRequested
        ? {
            cancelReason:
              updated.cancelReason ?? "Cancellation requested by control plane.",
          }
        : {}),
    };
  }

  submitResult(input: HubSubmitResultInput): HubSubmitResultOutput {
    const runId = typeof input.runId === "string" ? input.runId.trim() : "";
    const leaseToken =
      typeof input.leaseToken === "string" ? input.leaseToken.trim() : "";
    if (!runId) {
      throw badRequest("runId is required.");
    }
    if (!leaseToken || leaseToken.length < 16) {
      throw badRequest("leaseToken is required.");
    }
    if (
      typeof input.leaseGeneration !== "number" ||
      !Number.isInteger(input.leaseGeneration) ||
      input.leaseGeneration < 1
    ) {
      throw badRequest("leaseGeneration must be a positive integer.");
    }
    if (!VALID_SUBMISSION_STATUSES.has(input.status)) {
      throw badRequest(
        `Invalid submission status "${String(input.status)}". Allowed: completed, failed, waiting_human, stopped.`,
      );
    }

    const now = this.clock();
    this.reconcileExpiredLeases(now);

    const task = this.assertActiveFencedLease(
      runId,
      leaseToken,
      input.leaseGeneration,
      now,
    );

    if (task.cancelRequested && input.status !== "stopped") {
      throw conflict(
        `Run ${runId} has cooperative cancellation pending; submit status "stopped" to acknowledge.`,
        "hub/cancelled",
        { runId, cancel: true, leaseGeneration: task.leaseGeneration },
      );
    }

    const summary = typeof input.summary === "string" ? input.summary : "";
    const data =
      input.data !== undefined &&
      input.data !== null &&
      typeof input.data === "object" &&
      !Array.isArray(input.data)
        ? (input.data as Record<string, unknown>)
        : undefined;

    const artifacts = this.validateArtifacts(input.artifacts);

    const approxBytes = Buffer.byteLength(
      JSON.stringify({ summary, data, artifacts }),
      "utf8",
    );
    if (approxBytes > this.maxResultBytes) {
      throw payloadTooLarge(
        `Submitted result exceeds maximum size of ${this.maxResultBytes} bytes.`,
        "api/payload-too-large",
      );
    }

    const quarantined = quarantineUntrustedText(summary, {
      source: "l2-connector-hub",
    });

    const submittedAt = new Date(now).toISOString();
    const taskResult: HubTaskResult = {
      status: input.status,
      summary: quarantined.cleanedText,
      quarantinedSummary: quarantined.wrappedText,
      quarantineNonce: quarantined.nonce,
      securityFlags: quarantined.securityFlags,
      ...(data !== undefined ? { data } : {}),
      artifacts,
      submittedAt,
      leaseGeneration: task.leaseGeneration,
    };

    const isTerminal = TERMINAL_TASK_STATUSES.has(input.status);
    const updated: HubTaskRecord = {
      ...task,
      status: input.status,
      // Always revoke active lease token upon terminal submission while
      // keeping monotonic leaseGeneration intact to fence stale replays.
      leaseTokenHash: isTerminal ? null : task.leaseTokenHash,
      leaseExpiresAtMs: isTerminal ? null : task.leaseExpiresAtMs,
      executionDeadlineAtMs: isTerminal ? null : task.executionDeadlineAtMs,
      result: taskResult,
      updatedAtMs: now,
      completedAtMs: isTerminal ? now : task.completedAtMs,
    };

    const swapped = this.storage.casUpdateTask(
      task.leaseGeneration,
      task.status,
      task.leaseTokenHash,
      updated,
    );
    if (!swapped) {
      throw conflict(
        `Lease state for run ${runId} changed concurrently (stale lease_generation ${input.leaseGeneration}).`,
        "hub/stale-lease",
        { runId, receivedGeneration: input.leaseGeneration },
      );
    }

    void this.hooks.onResult?.(updated, taskResult);
    this.notifyWaiters(updated);

    return {
      ok: true,
      runId: updated.runId,
      status: input.status,
      leaseGeneration: task.leaseGeneration,
      quarantined: true,
      quarantineNonce: quarantined.nonce,
      securityFlags: quarantined.securityFlags,
      artifactCount: artifacts.length,
    };
  }

  requestCancel(
    runId: string,
    reason?: string,
  ): { ok: boolean; status?: HubTaskStatus; note: string } {
    const now = this.clock();
    this.reconcileExpiredLeases(now);
    const task = this.storage.getTask(runId);
    if (!task) {
      return { ok: false, note: `Task ${runId} not found in L2 connector hub.` };
    }
    if (TERMINAL_TASK_STATUSES.has(task.status)) {
      return {
        ok: true,
        status: task.status,
        note: `Task ${runId} already in terminal state (${task.status}).`,
      };
    }

    const cancelReason =
      reason?.trim() || "Cancellation requested by control plane.";

    if (task.status === "queued") {
      const updated: HubTaskRecord = {
        ...task,
        status: "stopped",
        cancelRequested: true,
        cancelRequestedAtMs: now,
        cancelReason,
        updatedAtMs: now,
        completedAtMs: now,
      };
      this.storage.casUpdateTask(
        task.leaseGeneration,
        "queued",
        null,
        updated,
      );
      void this.hooks.onCancel?.(updated, cancelReason);
      this.notifyWaiters(updated);
      return {
        ok: true,
        status: "stopped",
        note: "Queued task cancelled immediately before claim.",
      };
    }

    const updated: HubTaskRecord = {
      ...task,
      cancelRequested: true,
      cancelRequestedAtMs: task.cancelRequestedAtMs ?? now,
      cancelReason,
      updatedAtMs: now,
    };
    this.storage.casUpdateTask(
      task.leaseGeneration,
      task.status,
      task.leaseTokenHash,
      updated,
    );
    void this.hooks.onCancel?.(updated, cancelReason);
    return {
      ok: true,
      status: updated.status,
      note: "Cooperative cancellation flag set; cloud worker will receive cancel: true on next hub_report_progress.",
    };
  }

  waitForTask(
    runId: string,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<HubTaskRecord | null> {
    const existing = this.getTask(runId);
    if (!existing) return Promise.resolve(null);
    if (
      TERMINAL_TASK_STATUSES.has(existing.status) ||
      existing.status === "waiting_human"
    ) {
      return Promise.resolve(existing);
    }

    return new Promise((resolve) => {
      let settled = false;
      const done = (task: HubTaskRecord | null): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        const set = this.waiters.get(runId);
        if (set) {
          set.delete(onTaskUpdate);
          if (set.size === 0) this.waiters.delete(runId);
        }
        resolve(task);
      };

      const onTaskUpdate = (task: HubTaskRecord): void => {
        if (
          TERMINAL_TASK_STATUSES.has(task.status) ||
          task.status === "waiting_human"
        ) {
          done(task);
        }
      };

      const onAbort = (): void => {
        done(this.storage.getTask(runId));
      };

      let set = this.waiters.get(runId);
      if (!set) {
        set = new Set();
        this.waiters.set(runId, set);
      }
      set.add(onTaskUpdate);

      if (signal) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }

      const timer = setTimeout(() => {
        this.reconcileExpiredLeases();
        done(this.storage.getTask(runId));
      }, Math.max(1, timeoutMs));
      timer.unref?.();
    });
  }

  // -------------------------------------------------------------------------
  // OAuth 2.1 (PKCE S256 + DCR) & Bearer Token Management
  // -------------------------------------------------------------------------

  validateRedirectUri(rawUri: string): boolean {
    if (typeof rawUri !== "string" || !rawUri.trim()) return false;
    let parsed: URL;
    try {
      parsed = new URL(rawUri);
    } catch {
      return false;
    }

    if (parsed.username || parsed.password || parsed.hash) {
      return false;
    }

    if (rawUri === APPROVED_CURSOR_CALLBACK) return true;
    if (rawUri === APPROVED_CURSOR_DESKTOP_CALLBACK) return true;
    if (parsed.protocol === "grokbot:") return true;

    if (parsed.protocol === "https:") {
      const host = parsed.hostname.toLowerCase();
      return this.allowedRedirectHosts.some(
        (allowed) => host === allowed || host.endsWith(`.${allowed}`),
      );
    }

    if (
      this.allowLoopbackRedirects &&
      parsed.protocol === "http:" &&
      (parsed.hostname === "127.0.0.1" ||
        parsed.hostname === "localhost" ||
        parsed.hostname === "[::1]")
    ) {
      return true;
    }

    return false;
  }

  registerClient(metadata: OAuthClientMetadata): OAuthRegistrationResponse {
    if (!metadata || typeof metadata !== "object") {
      throw badRequest(
        "OAuth client registration body must be an object.",
        "oauth/invalid_client_metadata",
      );
    }
    const redirects = metadata.redirect_uris;
    if (
      !Array.isArray(redirects) ||
      redirects.length < 1 ||
      redirects.length > 10
    ) {
      throw badRequest(
        "redirect_uris must be a non-empty array of 1 to 10 callback URIs.",
        "oauth/invalid_redirect_uri",
      );
    }
    for (const uri of redirects) {
      if (!this.validateRedirectUri(uri)) {
        throw badRequest(
          "OAuth redirect_uri is not on the approved Grok/Cursor HTTPS or loopback allowlist.",
          "oauth/invalid_redirect_uri",
        );
      }
    }

    const authMethod = metadata.token_endpoint_auth_method ?? "none";
    if (
      authMethod !== "none" &&
      authMethod !== "client_secret_post" &&
      authMethod !== "client_secret_basic"
    ) {
      throw badRequest(
        "Unsupported token_endpoint_auth_method.",
        "oauth/invalid_client_metadata",
      );
    }

    const scopes = parseScopesList(metadata.scope);
    const clientName =
      typeof metadata.client_name === "string" && metadata.client_name.trim()
        ? metadata.client_name.trim().slice(0, 120)
        : "Grok Bot Custom Connector";

    const now = this.clock();
    const clientId = `gbl_client_${crypto.randomBytes(12).toString("hex")}`;
    const clientSecret =
      authMethod === "none" ? undefined : mintOpaqueToken("gbl_secret_", 24);

    const record: OAuthRegisteredClient = {
      clientId,
      clientName,
      redirectUris: [...redirects],
      tokenEndpointAuthMethod: authMethod,
      clientSecretSha256: clientSecret ? sha256Hex(clientSecret) : null,
      scopes,
      createdAtMs: now,
    };
    this.storage.saveClient(record);

    return {
      client_id: clientId,
      ...(clientSecret ? { client_secret: clientSecret } : {}),
      client_name: clientName,
      redirect_uris: [...redirects],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: authMethod,
      scope: scopes.join(" "),
      client_id_issued_at: Math.floor(now / 1000),
    };
  }

  issueAuthorizationCode(input: IssueAuthCodeInput): {
    code: string;
    expiresIn: number;
    scopes: HubScope[];
  } {
    const client = this.storage.getClient(input.clientId);
    if (!client) {
      throw badRequest("Unknown OAuth client_id.", "oauth/invalid_client");
    }
    if (!client.redirectUris.includes(input.redirectUri)) {
      throw badRequest(
        "redirect_uri does not match registered client callback.",
        "oauth/invalid_redirect_uri",
      );
    }
    if (input.codeChallengeMethod !== "S256") {
      throw badRequest(
        "OAuth 2.1 requires PKCE with code_challenge_method=S256.",
        "oauth/invalid_request",
      );
    }
    if (
      typeof input.codeChallenge !== "string" ||
      !PKCE_CHALLENGE_RE.test(input.codeChallenge)
    ) {
      throw badRequest(
        "Valid PKCE S256 code_challenge is required.",
        "oauth/invalid_request",
      );
    }

    const requestedScopes = input.scopes
      ? parseScopesList(input.scopes)
      : [...client.scopes];
    const allowedSet = new Set<HubScope>(client.scopes);
    for (const s of requestedScopes) {
      if (!allowedSet.has(s)) {
        throw badRequest(
          `Scope ${s} is not permitted for client ${client.clientId}.`,
          "oauth/invalid_scope",
        );
      }
    }

    const code = mintOpaqueToken("gbl_code_", 24);
    const now = this.clock();
    this.storage.saveAuthCode({
      codeSha256: sha256Hex(code),
      clientId: client.clientId,
      redirectUri: input.redirectUri,
      codeChallenge: input.codeChallenge,
      codeChallengeMethod: "S256",
      scopes: requestedScopes,
      expiresAtMs: now + this.authCodeTtlSeconds * 1000,
      used: false,
    });

    return {
      code,
      expiresIn: this.authCodeTtlSeconds,
      scopes: requestedScopes,
    };
  }

  exchangeToken(input: ExchangeTokenInput): OAuthTokenResponse {
    const now = this.clock();
    this.storage.pruneExpiredAuth(now);

    if (input.grantType === "authorization_code") {
      const code = input.code?.trim() ?? "";
      const redirectUri = input.redirectUri?.trim() ?? "";
      const codeVerifier = input.codeVerifier?.trim() ?? "";
      if (!code || !redirectUri || !codeVerifier) {
        throw badRequest(
          "authorization_code grant requires code, redirect_uri, and PKCE code_verifier.",
          "oauth/invalid_request",
        );
      }

      const stored = this.storage.consumeAuthCode(sha256Hex(code));
      if (!stored || stored.expiresAtMs <= now) {
        throw badRequest(
          "Authorization code is invalid, already used, or expired.",
          "oauth/invalid_grant",
        );
      }

      const clientId = input.clientId?.trim() || stored.clientId;
      if (clientId !== stored.clientId) {
        throw badRequest(
          "client_id mismatch for authorization code.",
          "oauth/invalid_grant",
        );
      }

      const client = this.storage.getClient(stored.clientId);
      if (!client) {
        throw badRequest("Unknown OAuth client.", "oauth/invalid_client");
      }
      this.assertClientAuthentication(client, input.clientSecret);

      if (stored.redirectUri !== redirectUri) {
        throw badRequest(
          "redirect_uri mismatch for authorization code.",
          "oauth/invalid_grant",
        );
      }

      if (!verifyPkceS256(codeVerifier, stored.codeChallenge)) {
        throw badRequest(
          "PKCE S256 code_verifier verification failed.",
          "oauth/invalid_grant",
        );
      }

      return this.mintTokenPair(client.clientId, stored.scopes, now);
    }

    if (input.grantType === "refresh_token") {
      const refreshToken = input.refreshToken?.trim() ?? "";
      if (!refreshToken) {
        throw badRequest(
          "refresh_token grant requires refresh_token.",
          "oauth/invalid_request",
        );
      }
      const tokenHash = sha256Hex(refreshToken);
      const stored = this.storage.getToken(tokenHash);
      if (
        !stored ||
        stored.kind !== "refresh" ||
        stored.revoked ||
        (stored.expiresAtMs !== null && stored.expiresAtMs <= now)
      ) {
        throw badRequest(
          "Refresh token is invalid, revoked, or expired.",
          "oauth/invalid_grant",
        );
      }

      if (input.clientId && input.clientId.trim() !== stored.clientId) {
        throw badRequest(
          "client_id mismatch for refresh token.",
          "oauth/invalid_grant",
        );
      }

      const client = this.storage.getClient(stored.clientId);
      if (client) {
        this.assertClientAuthentication(client, input.clientSecret);
      }

      // Rotate refresh token immediately to prevent replay.
      this.storage.revokeToken(tokenHash);
      return this.mintTokenPair(stored.clientId, stored.scopes, now);
    }

    throw badRequest(
      `Unsupported OAuth grant_type: ${String(input.grantType)}.`,
      "oauth/unsupported_grant_type",
    );
  }

  /**
   * Mints a static Bearer token for connectors that authenticate via custom
   * `Authorization: Bearer <token>` headers rather than OAuth 2.1 interactive flow.
   * Only the SHA-256 digest is persisted.
   */
  issueBearerToken(
    clientId: string,
    scopes: HubScope[] = [...HUB_OAUTH_SCOPES],
  ): { token: string; tokenSha256: string; clientId: string; scopes: HubScope[] } {
    const cleanClient = clientId.trim();
    if (!cleanClient || cleanClient.length > 128) {
      throw badRequest("clientId must be a non-empty string (<= 128 chars).");
    }
    const validatedScopes = parseScopesList(scopes);
    const token = mintOpaqueToken("gbl_hub_", 32);
    const tokenSha256 = sha256Hex(token);
    this.registerStaticTokenDigest(cleanClient, tokenSha256, validatedScopes);
    return {
      token,
      tokenSha256,
      clientId: cleanClient,
      scopes: validatedScopes,
    };
  }

  registerStaticTokenDigest(
    clientId: string,
    tokenSha256: string,
    scopes: HubScope[] = [...HUB_OAUTH_SCOPES],
  ): void {
    const digest = tokenSha256.trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(digest)) {
      throw badRequest(
        "tokenSha256 must be a 64-character lowercase SHA-256 hex digest.",
      );
    }
    const validatedScopes = parseScopesList(scopes);
    this.storage.saveToken({
      tokenSha256: digest,
      kind: "static",
      clientId: clientId.trim() || "grok-connector",
      scopes: validatedScopes,
      expiresAtMs: null,
      revoked: false,
      createdAtMs: this.clock(),
    });
  }

  authenticateBearerToken(rawToken: string): HubAuthPrincipal | null {
    const trimmed = rawToken.trim();
    if (!trimmed) return null;
    const digest = sha256Hex(trimmed);
    const stored = this.storage.getToken(digest);
    if (!stored || stored.revoked || stored.kind === "refresh") {
      return null;
    }
    if (!timingSafeEqualStr(digest, stored.tokenSha256)) {
      return null;
    }
    const now = this.clock();
    if (stored.expiresAtMs !== null && stored.expiresAtMs <= now) {
      return null;
    }
    return {
      clientId: stored.clientId,
      authMethod: stored.kind === "access" ? "oauth2" : "bearer",
      scopes: new Set<HubScope>(stored.scopes),
    };
  }

  getProtectedResourceMetadata(baseUrlOverride?: string): Record<string, unknown> {
    const base = (
      baseUrlOverride ??
      this.publicBaseUrl ??
      "http://127.0.0.1:17840"
    ).replace(/\/+$/, "");
    return {
      resource: `${base}/hub/mcp`,
      authorization_servers: [base],
      scopes_supported: [...HUB_OAUTH_SCOPES],
      bearer_methods_supported: ["header"],
      resource_name: "grokbot-link Reverse Custom MCP Connector Task-Hub",
    };
  }

  getAuthorizationServerMetadata(
    baseUrlOverride?: string,
  ): Record<string, unknown> {
    const base = (
      baseUrlOverride ??
      this.publicBaseUrl ??
      "http://127.0.0.1:17840"
    ).replace(/\/+$/, "");
    return {
      issuer: base,
      authorization_endpoint: `${base}/hub/oauth/authorize`,
      token_endpoint: `${base}/hub/oauth/token`,
      registration_endpoint: `${base}/hub/oauth/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: [
        "none",
        "client_secret_post",
        "client_secret_basic",
      ],
      scopes_supported: [...HUB_OAUTH_SCOPES],
      client_id_metadata_document_supported: true,
    };
  }

  // -------------------------------------------------------------------------
  // Transport-Agnostic MCP JSON-RPC 2.0 Dispatcher
  // -------------------------------------------------------------------------

  async handleMcpRpc(
    rawMessage: unknown,
    principal: HubAuthPrincipal,
  ): Promise<JsonRpcExecutionResult> {
    if (
      !rawMessage ||
      typeof rawMessage !== "object" ||
      Array.isArray(rawMessage)
    ) {
      return {
        httpStatus: 400,
        body: {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Invalid JSON-RPC request object." },
        },
      };
    }

    const req = rawMessage as JsonRpcRequest;
    const id =
      typeof req.id === "string" || typeof req.id === "number" || req.id === null
        ? req.id
        : null;

    if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return {
        httpStatus: 400,
        body: {
          jsonrpc: "2.0",
          id,
          error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." },
        },
      };
    }

    if (
      req.method === "notifications/initialized" ||
      req.method.startsWith("notifications/")
    ) {
      return { httpStatus: 204, body: null };
    }

    if (req.method === "initialize") {
      return {
        httpStatus: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: HUB_PROTOCOL_VERSION,
            capabilities: { tools: {} },
            serverInfo: {
              name: HUB_SERVER_NAME,
              version: HUB_SERVER_VERSION,
            },
          },
        },
      };
    }

    if (req.method === "ping") {
      return {
        httpStatus: 200,
        body: { jsonrpc: "2.0", id, result: {} },
      };
    }

    if (req.method === "tools/list") {
      const visibleTools = HUB_MCP_TOOLS.filter((tool) => {
        const reqScope = TOOL_REQUIRED_SCOPE[tool.name];
        return reqScope ? principal.scopes.has(reqScope) : false;
      });
      return {
        httpStatus: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { tools: visibleTools },
        },
      };
    }

    if (req.method !== "tools/call") {
      return {
        httpStatus: 200,
        body: {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32601,
            message: `Method not found: ${sanitizeErrorMessage(req.method)}`,
          },
        },
      };
    }

    if (
      !req.params ||
      typeof req.params !== "object" ||
      Array.isArray(req.params)
    ) {
      return {
        httpStatus: 400,
        body: {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: "tools/call params must be an object." },
        },
      };
    }

    const params = req.params as { name?: unknown; arguments?: unknown };
    const toolName = typeof params.name === "string" ? params.name.trim() : "";
    if (!toolName) {
      return {
        httpStatus: 400,
        body: {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: "Tool name is required." },
        },
      };
    }

    const args =
      params.arguments === undefined
        ? {}
        : params.arguments &&
            typeof params.arguments === "object" &&
            !Array.isArray(params.arguments)
          ? (params.arguments as Record<string, unknown>)
          : null;
    if (!args) {
      return {
        httpStatus: 400,
        body: {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32602,
            message: "Tool arguments must be a JSON object.",
          },
        },
      };
    }

    try {
      const output = this.invokeReverseTool(toolName, args, principal);
      return {
        httpStatus: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(output) }],
            structuredContent: output,
          },
        },
      };
    } catch (err) {
      const pub = publicError(err);
      const rpcCode =
        pub.status === 409
          ? -32009
          : pub.status === 404
            ? -32601
            : pub.status === 403
              ? -32003
              : pub.status === 400
                ? -32602
                : -32000;
      return {
        httpStatus: pub.status,
        body: {
          jsonrpc: "2.0",
          id,
          error: {
            code: rpcCode,
            message: `${pub.body.error.code}: ${pub.body.error.message}`,
            data: {
              httpStatus: pub.status,
              code: pub.body.error.code,
              ...(pub.body.error.details ? pub.body.error.details : {}),
            },
          },
        },
      };
    }
  }

  // -------------------------------------------------------------------------
  // Node.js HTTP Mount Handler (`server.ts` Integration)
  // -------------------------------------------------------------------------

  async handleHttp(
    req: IncomingMessage,
    res: ServerResponse,
    parsedUrl?: URL,
  ): Promise<boolean> {
    const url =
      parsedUrl ??
      new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
    const pathname = url.pathname;

    const isHubRoute =
      pathname === "/hub/mcp" ||
      pathname === "/hub/health" ||
      pathname === "/hub/oauth/register" ||
      pathname === "/hub/oauth/authorize" ||
      pathname === "/hub/oauth/token" ||
      pathname === "/.well-known/oauth-protected-resource" ||
      pathname === "/.well-known/oauth-protected-resource/hub/mcp" ||
      pathname === "/.well-known/oauth-authorization-server";

    if (!isHubRoute) {
      return false;
    }

    if (!this.enabled) {
      sendJson(res, 404, {
        error: {
          code: "hub/disabled",
          message: "L2 Reverse Connector Task-Hub is disabled.",
        },
      });
      return true;
    }

    // Never accept bearer tokens in URL query parameters.
    if (
      url.searchParams.has("token") ||
      url.searchParams.has("access_token")
    ) {
      sendJson(res, 400, {
        error: {
          code: "api/token-in-query",
          message: "Passing Bearer tokens in URL query parameters is forbidden.",
        },
      });
      return true;
    }

    const requestBaseUrl = this.resolveBaseUrlForRequest(req);

    try {
      if (
        (pathname === "/.well-known/oauth-protected-resource" ||
          pathname === "/.well-known/oauth-protected-resource/hub/mcp") &&
        req.method === "GET"
      ) {
        sendJson(res, 200, this.getProtectedResourceMetadata(requestBaseUrl));
        return true;
      }

      if (
        pathname === "/.well-known/oauth-authorization-server" &&
        req.method === "GET"
      ) {
        sendJson(res, 200, this.getAuthorizationServerMetadata(requestBaseUrl));
        return true;
      }

      if (pathname === "/hub/health" && req.method === "GET") {
        const tasks = this.listTasks();
        sendJson(res, 200, {
          ok: true,
          transport: this.kind,
          storage: this.storage.kind,
          counts: {
            total: tasks.length,
            queued: tasks.filter((t) => t.status === "queued").length,
            active: tasks.filter(
              (t) => t.status === "claimed" || t.status === "running",
            ).length,
            completed: tasks.filter((t) => t.status === "completed").length,
          },
        });
        return true;
      }

      if (pathname === "/hub/oauth/register") {
        if (req.method !== "POST") {
          sendJson(
            res,
            405,
            { error: "method_not_allowed" },
            { Allow: "POST" },
          );
          return true;
        }
        const raw = await readRequestBodyUtf8(
          req,
          DEFAULT_OAUTH_BODY_LIMIT_BYTES,
        );
        const parsed = JSON.parse(raw) as OAuthClientMetadata;
        const registered = this.registerClient(parsed);
        sendJson(res, 201, registered);
        return true;
      }

      if (pathname === "/hub/oauth/authorize") {
        await this.handleOAuthAuthorizeHttp(req, res, url);
        return true;
      }

      if (pathname === "/hub/oauth/token") {
        await this.handleOAuthTokenHttp(req, res);
        return true;
      }

      if (pathname === "/hub/mcp") {
        await this.handleMcpHttp(req, res, requestBaseUrl);
        return true;
      }

      sendJson(res, 405, { error: "method_not_allowed" });
      return true;
    } catch (err) {
      const pub = publicError(err);
      if (pathname.startsWith("/hub/oauth/")) {
        const oauthErr = pub.body.error.code.startsWith("oauth/")
          ? pub.body.error.code.slice(6)
          : "invalid_request";
        sendJson(res, pub.status, {
          error: oauthErr,
          error_description: pub.body.error.message,
        });
        return true;
      }
      sendJson(res, pub.status, pub.body);
      return true;
    }
  }

  // -------------------------------------------------------------------------
  // Private Helpers
  // -------------------------------------------------------------------------

  private resolveBaseUrlForRequest(req: IncomingMessage): string {
    if (this.publicBaseUrl) {
      return this.publicBaseUrl;
    }
    const host = req.headers.host?.trim() || "127.0.0.1:17840";
    return `http://${host}`;
  }

  private assertActiveFencedLease(
    runId: string,
    leaseToken: string,
    leaseGeneration: number,
    nowMs: number,
  ): HubTaskRecord {
    const task = this.storage.getTask(runId);
    if (!task) {
      throw notFound(`Run ${runId} not found in L2 connector hub.`, "run/not-found");
    }

    // Check generation FIRST so stale workers always receive deterministic 409.
    if (task.leaseGeneration !== leaseGeneration) {
      throw conflict(
        `Stale lease_generation for run ${runId}: expected ${task.leaseGeneration}, received ${leaseGeneration}.`,
        "hub/stale-lease",
        {
          runId,
          expectedGeneration: task.leaseGeneration,
          receivedGeneration: leaseGeneration,
          status: task.status,
        },
      );
    }

    if (TERMINAL_TASK_STATUSES.has(task.status)) {
      throw conflict(
        `Run ${runId} is already settled (${task.status}); lease generation ${leaseGeneration} is no longer active.`,
        "hub/stale-lease",
        {
          runId,
          expectedGeneration: task.leaseGeneration,
          receivedGeneration: leaseGeneration,
          status: task.status,
        },
      );
    }

    if (task.status !== "claimed" && task.status !== "running") {
      throw conflict(
        `Run ${runId} is not currently leased (status=${task.status}).`,
        "hub/stale-lease",
        { runId, status: task.status, leaseGeneration: task.leaseGeneration },
      );
    }

    if (
      !task.leaseTokenHash ||
      !timingSafeEqualStr(sha256Hex(leaseToken), task.leaseTokenHash)
    ) {
      throw conflict(
        `Invalid or superseded lease_token for run ${runId}.`,
        "hub/stale-lease",
        { runId, leaseGeneration: task.leaseGeneration },
      );
    }

    if (task.leaseExpiresAtMs !== null && task.leaseExpiresAtMs <= nowMs) {
      throw conflict(
        `Lease expired for run ${runId} (generation ${leaseGeneration}).`,
        "hub/lease-expired",
        { runId, leaseGeneration },
      );
    }

    if (
      task.executionDeadlineAtMs !== null &&
      task.executionDeadlineAtMs <= nowMs
    ) {
      throw conflict(
        `Execution deadline elapsed for run ${runId} (generation ${leaseGeneration}).`,
        "hub/lease-expired",
        { runId, leaseGeneration },
      );
    }

    return task;
  }

  private invokeReverseTool(
    toolName: string,
    args: Record<string, unknown>,
    principal: HubAuthPrincipal,
  ): Record<string, unknown> {
    const requiredScope = TOOL_REQUIRED_SCOPE[toolName];
    if (!requiredScope) {
      throw notFound(
        `Unknown reverse connector tool: ${toolName}. Host shell execution is strictly forbidden.`,
        "not_found",
      );
    }
    if (!principal.scopes.has(requiredScope)) {
      throw forbidden(
        `Connector token lacks required scope "${requiredScope}" for ${toolName}.`,
        "auth/forbidden",
      );
    }

    switch (toolName) {
      case "hub_claim_task":
        return this.claimTask({
          botName: String(args.botName ?? ""),
          ...(typeof args.workerId === "string"
            ? { workerId: args.workerId }
            : {}),
          ...(typeof args.leaseTtlSeconds === "number"
            ? { leaseTtlSeconds: args.leaseTtlSeconds }
            : {}),
          ...(typeof args.idempotencyKey === "string"
            ? { idempotencyKey: args.idempotencyKey }
            : {}),
        }) as unknown as Record<string, unknown>;

      case "hub_report_progress":
        return this.reportProgress({
          runId: String(args.runId ?? ""),
          leaseToken: String(args.leaseToken ?? ""),
          leaseGeneration: args.leaseGeneration as number,
          ...(typeof args.phase === "string" ? { phase: args.phase } : {}),
          ...(typeof args.percent === "number"
            ? { percent: args.percent }
            : {}),
          ...(typeof args.note === "string" ? { note: args.note } : {}),
          ...(typeof args.extendLeaseSeconds === "number"
            ? { extendLeaseSeconds: args.extendLeaseSeconds }
            : {}),
        }) as unknown as Record<string, unknown>;

      case "hub_submit_result":
        return this.submitResult({
          runId: String(args.runId ?? ""),
          leaseToken: String(args.leaseToken ?? ""),
          leaseGeneration: args.leaseGeneration as number,
          status: args.status as HubSubmissionStatus,
          ...(typeof args.summary === "string"
            ? { summary: args.summary }
            : {}),
          ...(args.data &&
          typeof args.data === "object" &&
          !Array.isArray(args.data)
            ? { data: args.data as Record<string, unknown> }
            : {}),
          ...(Array.isArray(args.artifacts)
            ? { artifacts: args.artifacts as HubArtifactInput[] }
            : {}),
        }) as unknown as Record<string, unknown>;

      default:
        throw notFound(`Unknown reverse connector tool: ${toolName}.`);
    }
  }

  private validateArtifacts(raw: unknown): HubArtifactInput[] {
    if (raw === undefined || raw === null) return [];
    if (!Array.isArray(raw)) {
      throw badRequest("artifacts must be an array.");
    }
    if (raw.length > 50) {
      throw badRequest("artifacts cannot exceed 50 items.");
    }
    const out: HubArtifactInput[] = [];
    for (const item of raw) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw badRequest("Each artifact must be an object.");
      }
      const obj = item as Record<string, unknown>;
      const name = typeof obj.name === "string" ? obj.name.trim() : "";
      if (!name || name.length > 255) {
        throw badRequest("Each artifact requires a name (1..255 chars).");
      }
      if (typeof obj.localPath === "string" && obj.localPath.trim()) {
        if (isForbiddenSecretPath(obj.localPath)) {
          throw forbidden(
            "Artifact localPath references a forbidden secret path.",
            "api/forbidden-secret-path",
          );
        }
      }
      out.push({
        name,
        ...(typeof obj.mime === "string" && obj.mime.trim()
          ? { mime: obj.mime.trim().slice(0, 128) }
          : {}),
        ...(typeof obj.size === "number" &&
        Number.isInteger(obj.size) &&
        obj.size >= 0
          ? { size: obj.size }
          : {}),
        ...(typeof obj.sha256 === "string" && obj.sha256.trim()
          ? { sha256: obj.sha256.trim().slice(0, 128) }
          : {}),
        ...(typeof obj.localPath === "string" && obj.localPath.trim()
          ? { localPath: obj.localPath.trim().slice(0, 1024) }
          : {}),
        ...(typeof obj.fileRef === "string" && obj.fileRef.trim()
          ? { fileRef: obj.fileRef.trim().slice(0, 128) }
          : {}),
      });
    }
    return out;
  }

  private formatClaimResponse(
    task: HubTaskRecord,
    leaseToken: string,
  ): HubClaimTaskResult {
    return {
      claimed: true,
      runId: task.runId,
      botName: task.botName,
      ...(task.botId ? { botId: task.botId } : {}),
      text: task.text,
      ...(task.payload ? { payload: task.payload } : {}),
      ...(task.attachments ? { attachments: task.attachments } : {}),
      ...(task.outputSchema ? { outputSchema: task.outputSchema } : {}),
      leaseToken,
      leaseGeneration: task.leaseGeneration,
      ...(task.leaseExpiresAtMs !== null
        ? { leaseExpiresAt: new Date(task.leaseExpiresAtMs).toISOString() }
        : {}),
      ...(task.executionDeadlineAtMs !== null
        ? {
            executionDeadlineAt: new Date(
              task.executionDeadlineAtMs,
            ).toISOString(),
          }
        : {}),
      cancel: task.cancelRequested,
    };
  }

  private generateRandomLeaseToken(generation: number): string {
    return `gbl_lease_${generation}_${crypto.randomBytes(24).toString("base64url")}`;
  }

  private deriveIdempotentLeaseToken(
    runId: string,
    generation: number,
    claimKey: string,
  ): string {
    const mac = crypto
      .createHmac("sha256", this.leaseHmacKey)
      .update(`lease:${runId}:${generation}:${claimKey}`, "utf8")
      .digest("base64url");
    return `gbl_lease_${generation}_${mac}`;
  }

  private assertClientAuthentication(
    client: OAuthRegisteredClient,
    clientSecret?: string,
  ): void {
    if (client.tokenEndpointAuthMethod === "none") {
      return;
    }
    if (!client.clientSecretSha256 || !clientSecret) {
      throw unauthorized(
        "Confidential OAuth client requires valid client_secret.",
        "oauth/invalid_client",
      );
    }
    if (!timingSafeEqualStr(sha256Hex(clientSecret), client.clientSecretSha256)) {
      throw unauthorized(
        "Invalid OAuth client_secret.",
        "oauth/invalid_client",
      );
    }
  }

  private mintTokenPair(
    clientId: string,
    scopes: HubScope[],
    nowMs: number,
  ): OAuthTokenResponse {
    const accessToken = mintOpaqueToken("gbl_hub_", 32);
    const refreshToken = mintOpaqueToken("gbl_ref_", 32);

    this.storage.saveToken({
      tokenSha256: sha256Hex(accessToken),
      kind: "access",
      clientId,
      scopes,
      expiresAtMs: nowMs + this.accessTokenTtlSeconds * 1000,
      revoked: false,
      createdAtMs: nowMs,
    });

    this.storage.saveToken({
      tokenSha256: sha256Hex(refreshToken),
      kind: "refresh",
      clientId,
      scopes,
      expiresAtMs: nowMs + this.refreshTokenTtlSeconds * 1000,
      revoked: false,
      createdAtMs: nowMs,
    });

    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: this.accessTokenTtlSeconds,
      refresh_token: refreshToken,
      scope: scopes.join(" "),
    };
  }

  private notifyWaiters(task: HubTaskRecord): void {
    const set = this.waiters.get(task.runId);
    if (!set) return;
    for (const resolve of [...set]) {
      resolve(task);
    }
  }

  private async handleMcpHttp(
    req: IncomingMessage,
    res: ServerResponse,
    requestBaseUrl: string,
  ): Promise<void> {
    if (req.method === "DELETE") {
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method !== "POST") {
      sendJson(
        res,
        405,
        { error: { code: "api/method-not-allowed", message: "Use POST for /hub/mcp." } },
        { Allow: "POST, DELETE" },
      );
      return;
    }

    const authHeader = req.headers.authorization ?? "";
    const rawToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7).trim()
      : "";
    const principal = rawToken ? this.authenticateBearerToken(rawToken) : null;
    if (!principal) {
      const resourceMetadataUrl = `${requestBaseUrl}/.well-known/oauth-protected-resource`;
      sendJson(
        res,
        401,
        {
          error: {
            code: "auth/unauthorized",
            message: "Valid OAuth 2.1 or Connector Bearer token required.",
          },
        },
        {
          "WWW-Authenticate": `Bearer realm="grokbot-link-hub", resource_metadata="${resourceMetadataUrl}"`,
        },
      );
      return;
    }

    const rawBody = await readRequestBodyUtf8(
      req,
      DEFAULT_MCP_BODY_LIMIT_BYTES,
    );
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      sendJson(res, 400, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error: malformed JSON." },
      });
      return;
    }

    const outcome = await this.handleMcpRpc(parsed, principal);
    if (outcome.httpStatus === 204 || outcome.body === null) {
      res.writeHead(204, outcome.headers);
      res.end();
      return;
    }
    sendJson(res, outcome.httpStatus, outcome.body, outcome.headers);
  }

  private async handleOAuthAuthorizeHttp(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
  ): Promise<void> {
    if (req.method === "GET") {
      const responseType = url.searchParams.get("response_type") ?? "";
      const clientId = url.searchParams.get("client_id") ?? "";
      const redirectUri = url.searchParams.get("redirect_uri") ?? "";
      const codeChallenge = url.searchParams.get("code_challenge") ?? "";
      const codeChallengeMethod =
        url.searchParams.get("code_challenge_method") ?? "";
      const scopeParam = url.searchParams.get("scope") ?? "";
      const state = url.searchParams.get("state") ?? undefined;

      if (responseType !== "code") {
        throw badRequest(
          "OAuth 2.1 only supports response_type=code.",
          "oauth/unsupported_response_type",
        );
      }
      const client = this.storage.getClient(clientId);
      if (!client) {
        throw badRequest("Unknown client_id.", "oauth/invalid_client");
      }
      if (!client.redirectUris.includes(redirectUri)) {
        throw badRequest(
          "redirect_uri is not registered for this client.",
          "oauth/invalid_redirect_uri",
        );
      }
      if (
        codeChallengeMethod !== "S256" ||
        !PKCE_CHALLENGE_RE.test(codeChallenge)
      ) {
        throw badRequest(
          "PKCE S256 code_challenge is mandatory.",
          "oauth/invalid_request",
        );
      }
      const scopes = scopeParam
        ? parseScopesList(scopeParam)
        : [...client.scopes];

      if (this.autoApproveLoopback && redirectUri.startsWith("http://")) {
        const issued = this.issueAuthorizationCode({
          clientId,
          redirectUri,
          codeChallenge,
          codeChallengeMethod: "S256",
          scopes,
          state,
        });
        const target = new URL(redirectUri);
        target.searchParams.set("code", issued.code);
        if (state) target.searchParams.set("state", state);
        res.writeHead(302, {
          Location: target.toString(),
          "Cache-Control": "no-store",
        });
        res.end();
        return;
      }

      const flowId = crypto.randomUUID();
      const csrfToken = crypto.randomBytes(24).toString("base64url");
      const now = this.clock();
      this.storage.saveFlow({
        flowId,
        csrfToken,
        clientId,
        redirectUri,
        codeChallenge,
        codeChallengeMethod: "S256",
        scopes,
        state,
        expiresAtMs: now + DEFAULT_OAUTH_FLOW_TTL_SECONDS * 1000,
      });

      const scopeItems = scopes
        .map((s) => `<li><code>${escapeHtml(s)}</code></li>`)
        .join("");
      const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Authorize grokbot-link Connector Hub</title></head><body><main><h1>Authorize Reverse Connector Task-Hub</h1><p>Client: <strong>${escapeHtml(client.clientName)}</strong></p><p>Requested scopes (no host shell access):</p><ul>${scopeItems}</ul><form method="post" action="/hub/oauth/authorize"><input type="hidden" name="flow_id" value="${escapeHtml(flowId)}"><input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}"><label for="approval_code">Approval Code</label><input id="approval_code" name="approval_code" type="password" autocomplete="off" required><button type="submit">Approve Connector</button></form></main></body></html>`;
      sendHtml(res, 200, html, {
        "Set-Cookie": `gbl_oauth_csrf=${csrfToken}; HttpOnly; SameSite=Lax; Path=/hub/oauth/authorize; Max-Age=${DEFAULT_OAUTH_FLOW_TTL_SECONDS}`,
      });
      return;
    }

    if (req.method === "POST") {
      const raw = await readRequestBodyUtf8(
        req,
        DEFAULT_OAUTH_BODY_LIMIT_BYTES,
      );
      const params = new URLSearchParams(raw);
      const flowId = params.get("flow_id") ?? "";
      const csrf = params.get("csrf_token") ?? "";
      const approval = params.get("approval_code") ?? "";
      const cookieCsrf = readCookieValue(req, "gbl_oauth_csrf");

      const flow = this.storage.getFlow(flowId);
      const now = this.clock();
      if (
        !flow ||
        flow.expiresAtMs <= now ||
        !csrf ||
        !cookieCsrf ||
        !timingSafeEqualStr(csrf, flow.csrfToken) ||
        !timingSafeEqualStr(cookieCsrf, flow.csrfToken)
      ) {
        throw badRequest(
          "OAuth authorization flow expired or CSRF token invalid.",
          "oauth/invalid_request",
        );
      }

      if (
        !this.approvalCode ||
        !timingSafeEqualStr(approval, this.approvalCode)
      ) {
        throw unauthorized(
          "Invalid connector approval code.",
          "oauth/access_denied",
        );
      }

      this.storage.deleteFlow(flowId);
      const issued = this.issueAuthorizationCode({
        clientId: flow.clientId,
        redirectUri: flow.redirectUri,
        codeChallenge: flow.codeChallenge,
        codeChallengeMethod: "S256",
        scopes: flow.scopes,
        state: flow.state,
      });

      const target = new URL(flow.redirectUri);
      target.searchParams.set("code", issued.code);
      if (flow.state) target.searchParams.set("state", flow.state);

      res.writeHead(302, {
        Location: target.toString(),
        "Cache-Control": "no-store",
      });
      res.end();
      return;
    }

    sendJson(
      res,
      405,
      { error: "method_not_allowed" },
      { Allow: "GET, POST" },
    );
  }

  private async handleOAuthTokenHttp(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    if (req.method !== "POST") {
      sendJson(res, 405, { error: "method_not_allowed" }, { Allow: "POST" });
      return;
    }

    const raw = await readRequestBodyUtf8(req, DEFAULT_OAUTH_BODY_LIMIT_BYTES);
    const contentType = (req.headers["content-type"] ?? "").toLowerCase();

    let fields: Record<string, string> = {};
    if (contentType.includes("application/json")) {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === "string") fields[k] = v;
      }
    } else {
      const form = new URLSearchParams(raw);
      for (const [k, v] of form.entries()) {
        fields[k] = v;
      }
    }

    let clientId = fields.client_id;
    let clientSecret = fields.client_secret;
    const authHeader = req.headers.authorization ?? "";
    if (authHeader.startsWith("Basic ")) {
      const decoded = Buffer.from(authHeader.slice(6).trim(), "base64").toString(
        "utf8",
      );
      const sep = decoded.indexOf(":");
      if (sep !== -1) {
        clientId = clientId || decoded.slice(0, sep);
        clientSecret = clientSecret || decoded.slice(sep + 1);
      }
    }

    const tokenResponse = this.exchangeToken({
      grantType: fields.grant_type ?? "",
      code: fields.code,
      redirectUri: fields.redirect_uri,
      clientId,
      clientSecret,
      codeVerifier: fields.code_verifier,
      refreshToken: fields.refresh_token,
    });

    sendJson(res, 200, tokenResponse);
  }
}

export function createL2ConnectorHub(
  options?: L2ConnectorHubOptions,
): L2ConnectorHub {
  return new L2ConnectorHub(options);
}

export function createConnectorHubHandler(
  hubOrOptions?: L2ConnectorHub | L2ConnectorHubOptions,
): HubHttpHandler {
  const hub =
    hubOrOptions instanceof L2ConnectorHub
      ? hubOrOptions
      : new L2ConnectorHub(hubOrOptions);
  return (req: IncomingMessage, res: ServerResponse, url?: URL) =>
    hub.handleHttp(req, res, url);
}
