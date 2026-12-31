/**
 * Durable SQLite WAL control-plane storage built on Node's native `node:sqlite`.
 *
 * Implements:
 * - Persist-Before-Dispatch atomic run & scoped Idempotency-Key commits
 * - Strict run state machine transitions + optimistic `actionId` guard
 * - Honest crash recovery reconciliation helper
 * - Per-run event log, single-use callback tokens, and daily L3 x_search USD spend ledger
 */

import crypto from "node:crypto";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  DeliveryMode,
  TransportKind,
  UsageSnapshot,
} from "../transports/types.js";
import { assertNotForbiddenSecretPath, ensurePrivateDir } from "./config.js";
import {
  AppError,
  badRequest,
  conflict,
  forbidden,
  notFound,
  sanitizeErrorMessage,
} from "./errors.js";
import type { DailySpendStore } from "./quota-guard.js";
import { utcDateKey } from "./quota-guard.js";

export type RunStatus =
  | "queued"
  | "running"
  | "waiting_human"
  | "completed"
  | "stopped"
  | "failed"
  | "needs_verification";

export const TERMINAL_RUN_STATUSES: ReadonlySet<RunStatus> = new Set([
  "completed",
  "stopped",
  "failed",
  "needs_verification",
]);

export const ACTIVE_RUN_STATUSES: ReadonlySet<RunStatus> = new Set([
  "queued",
  "running",
  "waiting_human",
]);

export interface RunTarget {
  kind: "bot" | "group";
  id: string;
  name: string;
}

export interface RunOutputMessage {
  botId: string;
  name: string;
  text: string;
  time: number;
}

export interface RunDeliverable {
  fileRef?: string;
  localPath?: string;
  name: string;
  mime: string;
  size: number;
  sha256?: string;
}

export interface RunOutput {
  text: string;
  truncated: boolean;
  fullFileRef: string | null;
  messages: RunOutputMessage[];
  deliverables: RunDeliverable[];
  quarantineNonce?: string;
  securityFlags?: string[];
  validatedOutput?: unknown;
}

export type PendingActionKind =
  | "approval"
  | "question"
  | "view"
  | "secret"
  | "browser_hold";

export interface PendingAction {
  kind: PendingActionKind;
  actionId: string;
  botId?: string;
  sessionId?: string | null;
  summary: string;
  options?: string[];
  allowCustom?: boolean;
  deepLink?: string | null;
  canRespondViaApi: boolean;
}

export interface RunUsage {
  inputTokens: number;
  cacheReadTokens: number;
  outputTokens: number;
  calls: number;
}

export interface RunError {
  code: string;
  message: string;
}

export interface PublicRunView {
  runId: string;
  target: RunTarget;
  mode: string;
  status: RunStatus;
  transport: TransportKind | null;
  deliveryMode: DeliveryMode | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  sessionId: string | null;
  partId: string | null;
  output: RunOutput | null;
  pendingAction: PendingAction | null;
  usage: RunUsage | null;
  quotaSnapshot: UsageSnapshot | null;
  error: RunError | null;
}

export interface StoredRunRecord {
  runId: string;
  target: RunTarget;
  mode: string;
  status: RunStatus;
  tokenId: string | null;
  transport: TransportKind | null;
  deliveryMode: DeliveryMode | null;
  remoteRunUuid: string | null;
  idempotencyCompositeKey: string | null;
  inputText: string;
  inputMeta: Record<string, unknown> | null;
  output: RunOutput | null;
  pendingAction: PendingAction | null;
  usage: RunUsage | null;
  quotaSnapshot: UsageSnapshot | null;
  error: RunError | null;
  dispatched: boolean;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  updatedAt: string;
}

export interface StoredRunEvent {
  id: number;
  runId: string;
  seq: number;
  eventType: string;
  data: unknown;
  createdAt: string;
}

export interface CreateRunInput {
  runId?: string;
  target: RunTarget;
  mode?: string;
  tokenId?: string | null;
  inputText: string;
  inputMeta?: Record<string, unknown> | null;
  idempotencyKey?: string;
  payloadFingerprint?: string;
  quotaSnapshot?: UsageSnapshot | null;
  transport?: TransportKind | null;
}

export interface CreateRunResult {
  run: StoredRunRecord;
  replayed: boolean;
}

export interface RunTransitionPatch {
  transport?: TransportKind | null;
  deliveryMode?: DeliveryMode | null;
  remoteRunUuid?: string | null;
  output?: RunOutput | null;
  pendingAction?: PendingAction | null;
  usage?: RunUsage | null;
  quotaSnapshot?: UsageSnapshot | null;
  error?: RunError | null;
  dispatched?: boolean;
  expectedActionId?: string;
}

export interface CrashRecoveryResolution {
  status: "completed" | "stopped" | "needs_verification" | "keep_waiting";
  output?: RunOutput | null;
  error?: RunError | null;
}

export interface CrashRecoveryReport {
  scanned: number;
  completed: string[];
  needsVerification: string[];
  stopped: string[];
  keptWaiting: string[];
}

const MAX_IDEMPOTENCY_KEY_LEN = 200;

const ALLOWED_TRANSITIONS: Record<RunStatus, ReadonlySet<RunStatus>> = {
  queued: new Set([
    "running",
    "waiting_human",
    "completed",
    "stopped",
    "failed",
    "needs_verification",
  ]),
  running: new Set([
    "running",
    "waiting_human",
    "completed",
    "stopped",
    "failed",
    "needs_verification",
  ]),
  waiting_human: new Set([
    "running",
    "waiting_human",
    "completed",
    "stopped",
    "failed",
    "needs_verification",
  ]),
  completed: new Set(),
  stopped: new Set(),
  failed: new Set(),
  needs_verification: new Set(),
};

function canonicalizeForHash(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeForHash(item));
  }
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>).sort()) {
    const v = (value as Record<string, unknown>)[key];
    if (v !== undefined) {
      sorted[key] = canonicalizeForHash(v);
    }
  }
  return sorted;
}

export function computePayloadFingerprint(payload: unknown): string {
  const canonical = JSON.stringify(canonicalizeForHash(payload));
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function buildIdempotencyCompositeKey(
  tokenId: string,
  targetKind: string,
  targetId: string,
  key: string,
): string {
  // JSON array encoding is 100% injective and avoids literal NUL (\0) bytes
  // that SQLite C-string TEXT readers truncate on SELECT.
  return JSON.stringify([tokenId, targetKind, targetId, key]);
}

export function generateRunId(): string {
  return `run_${crypto.randomBytes(8).toString("hex")}`;
}

export function generateActionId(): string {
  return `act_${crypto.randomBytes(8).toString("hex")}`;
}

function parseJsonOrNull<T>(raw: unknown): T | null {
  if (typeof raw !== "string" || raw.length === 0) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function rowToStoredRun(row: Record<string, unknown>): StoredRunRecord {
  return {
    runId: String(row.run_id),
    target: {
      kind: row.target_kind === "group" ? "group" : "bot",
      id: String(row.target_id),
      name: String(row.target_name),
    },
    mode: String(row.mode ?? "chat"),
    status: String(row.status) as RunStatus,
    tokenId: row.token_id != null ? String(row.token_id) : null,
    transport: row.transport != null ? (String(row.transport) as TransportKind) : null,
    deliveryMode:
      row.delivery_mode != null ? (String(row.delivery_mode) as DeliveryMode) : null,
    remoteRunUuid:
      row.remote_run_uuid != null ? String(row.remote_run_uuid) : null,
    idempotencyCompositeKey:
      row.idempotency_composite_key != null
        ? String(row.idempotency_composite_key)
        : null,
    inputText: String(row.input_text ?? ""),
    inputMeta: parseJsonOrNull<Record<string, unknown>>(row.input_meta_json),
    output: parseJsonOrNull<RunOutput>(row.output_json),
    pendingAction: parseJsonOrNull<PendingAction>(row.pending_action_json),
    usage: parseJsonOrNull<RunUsage>(row.usage_json),
    quotaSnapshot: parseJsonOrNull<UsageSnapshot>(row.quota_snapshot_json),
    error: parseJsonOrNull<RunError>(row.error_json),
    dispatched: Number(row.dispatched ?? 0) !== 0,
    createdAt: String(row.created_at),
    startedAt: row.started_at != null ? String(row.started_at) : null,
    finishedAt: row.finished_at != null ? String(row.finished_at) : null,
    updatedAt: String(row.updated_at),
  };
}

export function toPublicRunView(record: StoredRunRecord): PublicRunView {
  const sanitizedError: RunError | null = record.error
    ? {
        code: record.error.code,
        message: sanitizeErrorMessage(record.error.message),
      }
    : null;

  return {
    runId: record.runId,
    target: { ...record.target },
    mode: record.mode,
    status: record.status,
    transport: record.transport,
    deliveryMode: record.deliveryMode,
    createdAt: record.createdAt,
    startedAt: record.startedAt,
    finishedAt: record.finishedAt,
    sessionId: record.remoteRunUuid ?? record.runId,
    partId: record.remoteRunUuid ?? null,
    output: record.output ? { ...record.output } : null,
    pendingAction: record.pendingAction ? { ...record.pendingAction } : null,
    usage: record.usage ? { ...record.usage } : null,
    quotaSnapshot: record.quotaSnapshot ? { ...record.quotaSnapshot } : null,
    error: sanitizedError,
  };
}

export class ControlPlaneDb implements DailySpendStore {
  readonly dbPath: string;
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      assertNotForbiddenSecretPath(dbPath);
      ensurePrivateDir(path.dirname(dbPath));
    }
    this.dbPath = dbPath;
    this.db = new DatabaseSync(dbPath);
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS runs (
        run_id TEXT PRIMARY KEY,
        target_kind TEXT NOT NULL,
        target_id TEXT NOT NULL,
        target_name TEXT NOT NULL,
        mode TEXT NOT NULL DEFAULT 'chat',
        status TEXT NOT NULL,
        token_id TEXT,
        transport TEXT,
        delivery_mode TEXT,
        remote_run_uuid TEXT,
        idempotency_composite_key TEXT,
        input_text TEXT NOT NULL,
        input_meta_json TEXT,
        output_json TEXT,
        pending_action_json TEXT,
        usage_json TEXT,
        quota_snapshot_json TEXT,
        error_json TEXT,
        dispatched INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        started_at TEXT,
        finished_at TEXT,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);
      CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target_kind, target_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_runs_token_status ON runs(token_id, status);

      CREATE TABLE IF NOT EXISTS idempotency_keys (
        composite_key TEXT PRIMARY KEY,
        token_id TEXT NOT NULL,
        target_kind TEXT NOT NULL,
        target_id TEXT NOT NULL,
        idem_key TEXT NOT NULL,
        payload_fingerprint TEXT NOT NULL,
        run_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS run_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        data_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(run_id, seq),
        FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_run_events_run_seq ON run_events(run_id, seq);

      CREATE TABLE IF NOT EXISTS x_search_spend (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        date_key TEXT NOT NULL,
        cost_usd REAL NOT NULL,
        query_hash TEXT,
        posts_count INTEGER,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_x_search_spend_date ON x_search_spend(date_key);

      CREATE TABLE IF NOT EXISTS callback_tokens (
        token_hash TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        consumed_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
      );
    `);
  }

  private runInTransaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // Ignore rollback failure if already rolled back
      }
      throw err;
    }
  }

  /**
   * Persist-Before-Dispatch: atomically commits the `runs` row and optional
   * scoped `idempotency_keys` row in one SQLite transaction BEFORE any
   * external dispatch side effect occurs.
   */
  createRunAtomic(input: CreateRunInput): CreateRunResult {
    const tokenId = input.tokenId ?? "local";
    const mode = input.mode ?? "chat";
    let compositeKey: string | null = null;
    let fingerprint: string | null = null;

    if (input.idempotencyKey !== undefined) {
      if (
        typeof input.idempotencyKey !== "string" ||
        input.idempotencyKey.trim().length === 0 ||
        input.idempotencyKey.length > MAX_IDEMPOTENCY_KEY_LEN
      ) {
        throw badRequest(
          `idempotencyKey must be a non-empty string of at most ${MAX_IDEMPOTENCY_KEY_LEN} characters.`,
        );
      }
      compositeKey = buildIdempotencyCompositeKey(
        tokenId,
        input.target.kind,
        input.target.id,
        input.idempotencyKey,
      );
      fingerprint =
        input.payloadFingerprint ??
        computePayloadFingerprint({
          targetKind: input.target.kind,
          targetId: input.target.id,
          mode,
          text: input.inputText,
          meta: input.inputMeta ?? null,
        });
    }

    return this.runInTransaction(() => {
      if (compositeKey && fingerprint) {
        const existingIdem = this.db
          .prepare(
            "SELECT payload_fingerprint, run_id FROM idempotency_keys WHERE composite_key = ?",
          )
          .get(compositeKey) as
          | { payload_fingerprint: string; run_id: string }
          | undefined;

        if (existingIdem) {
          if (existingIdem.payload_fingerprint !== fingerprint) {
            throw conflict(
              "Idempotency-Key was already used with a different request payload.",
              "api/idempotency-conflict",
              { runId: existingIdem.run_id },
            );
          }
          const existingRunRow = this.db
            .prepare("SELECT * FROM runs WHERE run_id = ?")
            .get(existingIdem.run_id) as Record<string, unknown> | undefined;
          if (existingRunRow) {
            return {
              run: rowToStoredRun(existingRunRow),
              replayed: true,
            };
          }
        }
      }

      const runId = input.runId ?? generateRunId();
      const now = new Date().toISOString();

      this.db
        .prepare(
          `INSERT INTO runs (
            run_id, target_kind, target_id, target_name, mode, status,
            token_id, transport, delivery_mode, remote_run_uuid,
            idempotency_composite_key, input_text, input_meta_json,
            output_json, pending_action_json, usage_json, quota_snapshot_json,
            error_json, dispatched, created_at, started_at, finished_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?, NULL, NULL, ?, ?, ?, NULL, NULL, NULL, ?, NULL, 0, ?, NULL, NULL, ?)`,
        )
        .run(
          runId,
          input.target.kind,
          input.target.id,
          input.target.name,
          mode,
          input.tokenId ?? null,
          input.transport ?? null,
          compositeKey,
          input.inputText,
          input.inputMeta ? JSON.stringify(input.inputMeta) : null,
          input.quotaSnapshot ? JSON.stringify(input.quotaSnapshot) : null,
          now,
          now,
        );

      if (compositeKey && fingerprint && input.idempotencyKey) {
        this.db
          .prepare(
            `INSERT INTO idempotency_keys (
              composite_key, token_id, target_kind, target_id,
              idem_key, payload_fingerprint, run_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            compositeKey,
            tokenId,
            input.target.kind,
            input.target.id,
            input.idempotencyKey,
            fingerprint,
            runId,
            now,
          );
      }

      const inserted = this.db
        .prepare("SELECT * FROM runs WHERE run_id = ?")
        .get(runId) as Record<string, unknown>;

      return {
        run: rowToStoredRun(inserted),
        replayed: false,
      };
    });
  }

  /**
   * Releases an idempotency key ONLY if the run has not yet been dispatched.
   */
  releasePreDispatchIdempotency(runId: string): boolean {
    return this.runInTransaction(() => {
      const row = this.db
        .prepare(
          "SELECT dispatched, idempotency_composite_key FROM runs WHERE run_id = ?",
        )
        .get(runId) as
        | { dispatched: number; idempotency_composite_key: string | null }
        | undefined;
      if (!row || row.dispatched !== 0 || !row.idempotency_composite_key) {
        return false;
      }
      this.db
        .prepare(
          "DELETE FROM idempotency_keys WHERE composite_key = ? OR run_id = ?",
        )
        .run(row.idempotency_composite_key, runId);
      this.db
        .prepare(
          "UPDATE runs SET idempotency_composite_key = NULL, updated_at = ? WHERE run_id = ?",
        )
        .run(new Date().toISOString(), runId);
      return true;
    });
  }

  markDispatched(
    runId: string,
    meta?: {
      transport?: TransportKind | null;
      deliveryMode?: DeliveryMode | null;
      remoteRunUuid?: string | null;
    },
  ): StoredRunRecord {
    return this.transitionRun(runId, "running", {
      dispatched: true,
      transport: meta?.transport,
      deliveryMode: meta?.deliveryMode,
      remoteRunUuid: meta?.remoteRunUuid,
    });
  }

  transitionRun(
    runId: string,
    nextStatus: RunStatus,
    patch: RunTransitionPatch = {},
  ): StoredRunRecord {
    return this.runInTransaction(() => {
      const row = this.db
        .prepare("SELECT * FROM runs WHERE run_id = ?")
        .get(runId) as Record<string, unknown> | undefined;
      if (!row) {
        throw notFound(`Run '${runId}' not found.`, "run/not-found");
      }

      const current = rowToStoredRun(row);
      const allowed = ALLOWED_TRANSITIONS[current.status];
      if (!allowed.has(nextStatus)) {
        throw conflict(
          `Cannot transition run '${runId}' from '${current.status}' to '${nextStatus}'.`,
          "run/invalid-transition",
          { currentStatus: current.status, requestedStatus: nextStatus },
        );
      }

      if (patch.expectedActionId !== undefined) {
        if (current.status !== "waiting_human") {
          throw conflict(
            `Run '${runId}' is not waiting for human input.`,
            "run/not-waiting",
            { currentStatus: current.status },
          );
        }
        if (
          !current.pendingAction ||
          current.pendingAction.actionId !== patch.expectedActionId
        ) {
          throw conflict(
            `Stale or mismatched actionId for run '${runId}'.`,
            "run/stale-action",
            {
              expectedActionId: current.pendingAction?.actionId ?? null,
            },
          );
        }
      }

      const now = new Date().toISOString();
      const startedAt =
        current.startedAt ??
        (nextStatus === "running" ||
        nextStatus === "waiting_human" ||
        TERMINAL_RUN_STATUSES.has(nextStatus)
          ? now
          : null);
      const finishedAt = TERMINAL_RUN_STATUSES.has(nextStatus)
        ? (current.finishedAt ?? now)
        : null;

      const nextTransport =
        patch.transport !== undefined ? patch.transport : current.transport;
      const nextDeliveryMode =
        patch.deliveryMode !== undefined
          ? patch.deliveryMode
          : current.deliveryMode;
      const nextRemoteUuid =
        patch.remoteRunUuid !== undefined
          ? patch.remoteRunUuid
          : current.remoteRunUuid;
      const nextOutput =
        patch.output !== undefined ? patch.output : current.output;
      const nextPendingAction =
        patch.pendingAction !== undefined
          ? patch.pendingAction
          : nextStatus === "waiting_human"
            ? current.pendingAction
            : null;
      const nextUsage = patch.usage !== undefined ? patch.usage : current.usage;
      const nextQuota =
        patch.quotaSnapshot !== undefined
          ? patch.quotaSnapshot
          : current.quotaSnapshot;
      const nextError =
        patch.error !== undefined
          ? patch.error
            ? {
                code: patch.error.code,
                message: sanitizeErrorMessage(patch.error.message),
              }
            : null
          : current.error;
      const nextDispatched =
        patch.dispatched !== undefined ? patch.dispatched : current.dispatched;

      this.db
        .prepare(
          `UPDATE runs SET
            status = ?,
            transport = ?,
            delivery_mode = ?,
            remote_run_uuid = ?,
            output_json = ?,
            pending_action_json = ?,
            usage_json = ?,
            quota_snapshot_json = ?,
            error_json = ?,
            dispatched = ?,
            started_at = ?,
            finished_at = ?,
            updated_at = ?
          WHERE run_id = ?`,
        )
        .run(
          nextStatus,
          nextTransport,
          nextDeliveryMode,
          nextRemoteUuid,
          nextOutput ? JSON.stringify(nextOutput) : null,
          nextPendingAction ? JSON.stringify(nextPendingAction) : null,
          nextUsage ? JSON.stringify(nextUsage) : null,
          nextQuota ? JSON.stringify(nextQuota) : null,
          nextError ? JSON.stringify(nextError) : null,
          nextDispatched ? 1 : 0,
          startedAt,
          finishedAt,
          now,
          runId,
        );

      const updated = this.db
        .prepare("SELECT * FROM runs WHERE run_id = ?")
        .get(runId) as Record<string, unknown>;
      return rowToStoredRun(updated);
    });
  }

  /**
   * Optimistic actionId-guarded response transition: `waiting_human` -> `running`.
   */
  respondPendingActionAtomic(
    runId: string,
    actionId: string,
    options?: { allowNonApiOverride?: boolean },
  ): { run: StoredRunRecord; resolvedAction: PendingAction } {
    return this.runInTransaction(() => {
      const row = this.db
        .prepare("SELECT * FROM runs WHERE run_id = ?")
        .get(runId) as Record<string, unknown> | undefined;
      if (!row) {
        throw notFound(`Run '${runId}' not found.`, "run/not-found");
      }
      const current = rowToStoredRun(row);
      if (current.status !== "waiting_human") {
        throw conflict(
          `Run '${runId}' is in status '${current.status}' and is not waiting for input.`,
          "run/not-waiting",
        );
      }
      if (!current.pendingAction || current.pendingAction.actionId !== actionId) {
        throw conflict(
          `Stale or mismatched actionId '${actionId}' for run '${runId}'.`,
          "run/stale-action",
        );
      }
      if (
        !current.pendingAction.canRespondViaApi &&
        !options?.allowNonApiOverride
      ) {
        throw forbidden(
          `Pending action '${current.pendingAction.kind}' cannot be answered via API; complete it directly in Grok Bot.app.`,
          "api/action-not-permitted",
          {
            kind: current.pendingAction.kind,
            deepLink: current.pendingAction.deepLink ?? null,
          },
        );
      }

      const now = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE runs SET status = 'running', pending_action_json = NULL, updated_at = ? WHERE run_id = ?`,
        )
        .run(now, runId);

      const updated = this.db
        .prepare("SELECT * FROM runs WHERE run_id = ?")
        .get(runId) as Record<string, unknown>;

      return {
        run: rowToStoredRun(updated),
        resolvedAction: current.pendingAction,
      };
    });
  }

  /**
   * Idempotent cancel: if already terminal, returns the existing run unchanged.
   * Otherwise transitions atomically to `stopped` with `api/cancelled`.
   */
  cancelRunAtomic(
    runId: string,
    message = "Run cancelled by caller.",
  ): { run: StoredRunRecord; alreadyTerminal: boolean; wasDispatched: boolean } {
    return this.runInTransaction(() => {
      const row = this.db
        .prepare("SELECT * FROM runs WHERE run_id = ?")
        .get(runId) as Record<string, unknown> | undefined;
      if (!row) {
        throw notFound(`Run '${runId}' not found.`, "run/not-found");
      }
      const current = rowToStoredRun(row);
      if (TERMINAL_RUN_STATUSES.has(current.status)) {
        return {
          run: current,
          alreadyTerminal: true,
          wasDispatched: current.dispatched,
        };
      }

      const now = new Date().toISOString();
      const errObj: RunError = {
        code: "api/cancelled",
        message: sanitizeErrorMessage(message),
      };

      this.db
        .prepare(
          `UPDATE runs SET
            status = 'stopped',
            pending_action_json = NULL,
            error_json = ?,
            finished_at = ?,
            updated_at = ?
          WHERE run_id = ?`,
        )
        .run(JSON.stringify(errObj), now, now, runId);

      const updated = this.db
        .prepare("SELECT * FROM runs WHERE run_id = ?")
        .get(runId) as Record<string, unknown>;

      return {
        run: rowToStoredRun(updated),
        alreadyTerminal: false,
        wasDispatched: current.dispatched,
      };
    });
  }

  getRun(runId: string): StoredRunRecord | null {
    const row = this.db
      .prepare("SELECT * FROM runs WHERE run_id = ?")
      .get(runId) as Record<string, unknown> | undefined;
    return row ? rowToStoredRun(row) : null;
  }

  listRuns(filters?: {
    limit?: number;
    targetId?: string;
    targetKind?: "bot" | "group";
    status?: RunStatus;
    tokenId?: string;
  }): StoredRunRecord[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters?.targetKind) {
      clauses.push("target_kind = ?");
      params.push(filters.targetKind);
    }
    if (filters?.targetId) {
      clauses.push("target_id = ?");
      params.push(filters.targetId);
    }
    if (filters?.status) {
      clauses.push("status = ?");
      params.push(filters.status);
    }
    if (filters?.tokenId) {
      clauses.push("token_id = ?");
      params.push(filters.tokenId);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const limit = Math.max(1, Math.min(200, filters?.limit ?? 50));
    params.push(limit);

    const rows = this.db
      .prepare(
        `SELECT * FROM runs ${where} ORDER BY created_at DESC LIMIT ?`,
      )
      .all(...params) as Array<Record<string, unknown>>;

    return rows.map(rowToStoredRun);
  }

  countActiveRunsByToken(tokenId: string): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM runs WHERE token_id = ? AND status IN ('queued', 'running', 'waiting_human')`,
      )
      .get(tokenId) as { cnt: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  appendRunEvent(
    runId: string,
    eventType: string,
    data: unknown,
  ): StoredRunEvent {
    return this.runInTransaction(() => {
      const maxRow = this.db
        .prepare("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM run_events WHERE run_id = ?")
        .get(runId) as { max_seq: number };
      const nextSeq = Number(maxRow.max_seq) + 1;
      const now = new Date().toISOString();
      const info = this.db
        .prepare(
          `INSERT INTO run_events (run_id, seq, event_type, data_json, created_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .run(runId, nextSeq, eventType, JSON.stringify(data ?? {}), now);

      return {
        id: Number(info.lastInsertRowid),
        runId,
        seq: nextSeq,
        eventType,
        data: data ?? {},
        createdAt: now,
      };
    });
  }

  getRunEvents(runId: string, afterSeq = 0, limit = 400): StoredRunEvent[] {
    const safeLimit = Math.max(1, Math.min(1000, limit));
    const rows = this.db
      .prepare(
        `SELECT id, run_id, seq, event_type, data_json, created_at
         FROM run_events
         WHERE run_id = ? AND seq > ?
         ORDER BY seq ASC
         LIMIT ?`,
      )
      .all(runId, afterSeq, safeLimit) as Array<Record<string, unknown>>;

    return rows.map((row) => ({
      id: Number(row.id),
      runId: String(row.run_id),
      seq: Number(row.seq),
      eventType: String(row.event_type),
      data: parseJsonOrNull<unknown>(row.data_json) ?? {},
      createdAt: String(row.created_at),
    }));
  }

  /**
   * Honest crash recovery: inspects every non-terminal run left over after a
   * daemon restart and delegates delivery verification to `probe`.
   */
  async reconcileInterruptedRuns(
    probe: (
      run: StoredRunRecord,
    ) => Promise<CrashRecoveryResolution> | CrashRecoveryResolution,
  ): Promise<CrashRecoveryReport> {
    const rows = this.db
      .prepare(
        `SELECT * FROM runs WHERE status IN ('queued', 'running', 'waiting_human') ORDER BY created_at ASC`,
      )
      .all() as Array<Record<string, unknown>>;

    const activeRuns = rows.map(rowToStoredRun);
    const report: CrashRecoveryReport = {
      scanned: activeRuns.length,
      completed: [],
      needsVerification: [],
      stopped: [],
      keptWaiting: [],
    };

    for (const run of activeRuns) {
      let resolution: CrashRecoveryResolution;
      try {
        resolution = await probe(run);
      } catch {
        resolution = {
          status: run.dispatched ? "needs_verification" : "stopped",
          error: {
            code: "api/host-restarted",
            message: run.dispatched
              ? "Control plane restarted before delivery could be verified."
              : "Control plane restarted before dispatch completed.",
          },
        };
      }

      if (resolution.status === "keep_waiting") {
        report.keptWaiting.push(run.runId);
        continue;
      }

      if (resolution.status === "completed") {
        this.transitionRun(run.runId, "completed", {
          output: resolution.output ?? run.output,
          error: null,
        });
        report.completed.push(run.runId);
      } else if (resolution.status === "needs_verification") {
        this.transitionRun(run.runId, "needs_verification", {
          error: resolution.error ?? {
            code: "api/host-restarted",
            message:
              "Control plane restarted while run was in flight; delivery status requires verification.",
          },
        });
        report.needsVerification.push(run.runId);
      } else {
        this.transitionRun(run.runId, "stopped", {
          error: resolution.error ?? {
            code: "api/host-restarted",
            message: "Control plane restarted before run finished.",
          },
        });
        report.stopped.push(run.runId);
      }
    }

    return report;
  }

  // -------------------------------------------------------------------------
  // Daily L3 x_search USD Spend Tracking (implements DailySpendStore)
  // -------------------------------------------------------------------------

  getDailyXSearchSpendUsd(dateKey = utcDateKey()): number {
    const row = this.db
      .prepare(
        "SELECT COALESCE(SUM(cost_usd), 0) AS total FROM x_search_spend WHERE date_key = ?",
      )
      .get(dateKey) as { total: number } | undefined;
    return Number((row?.total ?? 0).toFixed(6));
  }

  recordXSearchSpend(input: {
    dateKey?: string;
    costUsd: number;
    query?: string;
    postsCount?: number;
  }): number {
    const dateKey = input.dateKey ?? utcDateKey();
    const safeCost = Math.max(
      0,
      Number.isFinite(input.costUsd) ? input.costUsd : 0,
    );
    const queryHash = input.query
      ? crypto.createHash("sha256").update(input.query, "utf8").digest("hex").slice(0, 16)
      : null;
    this.db
      .prepare(
        `INSERT INTO x_search_spend (date_key, cost_usd, query_hash, posts_count, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        dateKey,
        safeCost,
        queryHash,
        input.postsCount ?? null,
        new Date().toISOString(),
      );
    return this.getDailyXSearchSpendUsd(dateKey);
  }

  // -------------------------------------------------------------------------
  // Single-Use L1 Callback Tokens Bound to Run ID
  // -------------------------------------------------------------------------

  issueCallbackToken(runId: string, ttlMs = 30 * 60_000): string {
    const rawToken = `cb_${crypto.randomBytes(24).toString("base64url")}`;
    const tokenHash = crypto
      .createHash("sha256")
      .update(rawToken, "utf8")
      .digest("hex");
    const now = Date.now();
    this.db
      .prepare(
        `INSERT INTO callback_tokens (token_hash, run_id, expires_at, consumed_at, created_at)
         VALUES (?, ?, ?, NULL, ?)`,
      )
      .run(
        tokenHash,
        runId,
        new Date(now + ttlMs).toISOString(),
        new Date(now).toISOString(),
      );
    return rawToken;
  }

  consumeCallbackToken(rawToken: string): { runId: string } | null {
    const tokenHash = crypto
      .createHash("sha256")
      .update(rawToken, "utf8")
      .digest("hex");

    return this.runInTransaction(() => {
      const row = this.db
        .prepare(
          `SELECT run_id, expires_at, consumed_at FROM callback_tokens WHERE token_hash = ?`,
        )
        .get(tokenHash) as
        | { run_id: string; expires_at: string; consumed_at: string | null }
        | undefined;
      if (!row || row.consumed_at !== null) {
        return null;
      }
      if (Date.parse(row.expires_at) < Date.now()) {
        return null;
      }
      this.db
        .prepare(
          "UPDATE callback_tokens SET consumed_at = ? WHERE token_hash = ?",
        )
        .run(new Date().toISOString(), tokenHash);
      return { runId: row.run_id };
    });
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      this.db.close();
    }
  }
}

export function isAppError(err: unknown): err is AppError {
  return err instanceof AppError;
}
