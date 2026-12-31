// SPDX-License-Identifier: Apache-2.0
/**
 * Zero-polling SSE baton & multi-run orchestration CLI for grokbot-link.
 *
 * Achieves 1:1 parity with DS-Bot's `baton` workflow over the local control plane:
 * - Zero external runtime dependencies (Node.js 22.13+/24+ built-ins only)
 * - Never imports `node:sqlite` at runtime (clean stderr on Node 22/24)
 * - Auto-discovers `~/.grokbot-link/api-endpoint.json` (loopback-only) and Bearer token
 * - Zero-polling SSE `/v1/runs/:runId/events` with `Last-Event-ID` reconnect & backoff
 * - Multi-run racing (`--mode any` via `Promise.race` + shared `AbortController`, `--mode all`)
 * - `--cwd <repo>` Git baseline capture (`0600` temp file) & post-run diff evidence
 * - Deterministic exit codes:
 *     0   = completed
 *     2   = waiting_human
 *     3   = failed / stopped / needs_verification / quota-blocked
 *     124 = timed_out (safe to resume with another `wait`)
 *     1   = usage, auth, or transport error
 *
 * Security invariants:
 * - Never reads `sand-secrets.json` or any forbidden secret storage path.
 * - Never prints raw Bearer tokens to stdout, stderr, or error messages.
 * - Zero GUI activation or macOS window focus stealing.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  assertNotForbiddenSecretPath,
  resolveAllPaths,
  resolveLinkHomeDir,
  type PathResolveOptions,
} from "../core/config.js";
import { sanitizeErrorMessage } from "../core/errors.js";
import type {
  PendingAction,
  PublicRunView,
  RunDeliverable,
  RunError,
  RunStatus,
  RunTarget,
  RunUsage,
} from "../core/db.js";
import type { TransportKind } from "../transports/types.js";

export const BATON_EXIT_CODES = {
  COMPLETED: 0,
  ERROR: 1,
  WAITING_HUMAN: 2,
  FAILED_OR_STOPPED: 3,
  TIMED_OUT: 124,
} as const;

export type BatonExitCode =
  (typeof BATON_EXIT_CODES)[keyof typeof BATON_EXIT_CODES];

export const DEFAULT_CLIENT_TOKEN_FILENAME = "cli-token.txt";
export const FALLBACK_CLIENT_AUTH_FILENAME = "client-auth.json";
export const DEFAULT_TIMEOUT_SEC = 1800;
export const DEFAULT_RECONNECT_BASE_MS = 1000;
export const DEFAULT_RECONNECT_MAX_MS = 10_000;
export const MAX_OUTPUT_CHARS = 24_000;

const TERMINAL_STATUSES: ReadonlySet<string> = new Set<RunStatus>([
  "completed",
  "failed",
  "stopped",
  "needs_verification",
]);

const SSE_STOP_EVENTS: ReadonlySet<string> = new Set([
  "human.required",
  "run.completed",
  "run.failed",
  "run.stopped",
  "run.needs_verification",
]);

const MULTI_FLAGS: ReadonlySet<string> = new Set(["attach"]);

const BOOLEAN_FLAGS: ReadonlySet<string> = new Set([
  "json",
  "wait",
  "bots-only",
  "groups-only",
  "include-tool-calls",
  "critical",
  "help",
]);

const LOOPBACK_URL_REGEX =
  /^http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?(?:\/.*)?$/i;

export interface BatonCliIo {
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homeDir?: string;
  tempDir?: string;
  fetchImpl?: typeof fetch;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
}

export interface ParsedFlags {
  flags: Record<string, string | boolean | string[]>;
  positional: string[];
}

export interface GitSnapshot {
  cwd: string;
  repoRoot?: string;
  isGit: boolean;
  branch?: string;
  head?: string | null;
  dirty?: string[];
  capturedAt?: string;
  error?: string;
}

export interface GitEvidence {
  cwd?: string;
  repoRoot?: string;
  isGit: boolean;
  branch?: string;
  headBefore?: string | null;
  headAfter?: string | null;
  newCommits?: string[];
  dirtyCount?: number;
  newlyChangedEntries?: string[];
  allDirtyEntries?: string[];
  diffStat?: string;
  error?: string;
}

export interface SseFrame {
  event: string;
  id: string | null;
  data: unknown;
}

export interface BatonTrace {
  toolCount: number;
  toolCounts: Record<string, number>;
  groupMessages: Array<{ name: string; text: string }>;
  eventCount: number;
}

export interface BatonRunSummary {
  runId: string;
  status: RunStatus | "timed_out" | "aborted";
  lastObservedStatus?: string;
  elapsedSec: number;
  target: RunTarget | null;
  transport?: TransportKind | null;
  sessionId?: string | null;
  outputText?: string;
  outputTruncated?: boolean;
  deliverables?: RunDeliverable[];
  usage?: RunUsage | null;
  error?: RunError | null;
  pendingAction?: PendingAction | null;
  toolSummary?: {
    totalCalls: number;
    byName: Record<string, number>;
  };
  groupMessages?: Array<{ name: string; text: string }>;
  gitEvidence?: GitEvidence;
  nextStep?: string;
  hint?: string;
}

export interface WaitSingleRunOptions {
  timeoutSec?: number;
  cwd?: string;
  signal?: AbortSignal;
  tempDir?: string;
  fetchImpl?: typeof fetch;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
}

export interface WaitMultiRunResult {
  mode: "any" | "all";
  settled?: BatonRunSummary;
  stillPendingRunIds?: string[];
  runs?: BatonRunSummary[];
}

export class BatonApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(sanitizeErrorMessage(message));
    this.name = "BatonApiError";
    this.status = status;
    this.code = code;
  }
}

export class BatonTransientError extends Error {
  readonly transient = true;
  readonly status?: number;

  constructor(message: string, status?: number) {
    super(sanitizeErrorMessage(message));
    this.name = "BatonTransientError";
    this.status = status;
  }
}

export function batonUsage(): string {
  return [
    "Usage: grokbot-link baton <command> [options]",
    "       grokbot-link send [options]          (shortcut for `baton send`)",
    "       grokbot-link wait <runId...> [opts]  (shortcut for `baton wait`)",
    "",
    "Commands:",
    "  send (--bot <id|name> | --group <id|name>) (--text \"...\" | --text-file <path>)",
    "       [--mentions \"A,B\"] [--attach <path>]... [--idempotency-key <key>]",
    "       [--transport <layer>] [--critical] [--cwd <repo>] [--wait] [--timeout <sec>] [--json]",
    "                                          Dispatch async task; returns runId + wait_command (or waits via SSE)",
    "  wait <runId...> [--mode any|all] [--timeout <sec>] [--cwd <repo>] [--json]",
    "                                          Zero-polling SSE wait with Last-Event-ID reconnect",
    "  status <runId> [--include-tool-calls] [--json]",
    "                                          Inspect current Run snapshot",
    "  respond <runId> --action-id <id> [--answer \"...\"] [--choice allow|reject]",
    "          [--action <name>] [--values '<json>'] [--json]",
    "                                          Respond to a waiting_human Run",
    "  cancel <runId> [--json]                 Cancel a queued or active Run",
    "  health [--json]                         Check local control-plane connectivity",
    "  roster [--filter <kw>] [--bots-only] [--groups-only] [--json]",
    "                                          List authorized bots and groups",
    "  history (--bot <id|name> | --group <id|name>) [--limit 20] [--include-tool-calls] [--json]",
    "                                          Read recent conversation history",
    "  memory <read|add> --kind <bot|group|team> [--id <id|name>] [--q \"...\"] [--text \"...\"] [--topic \"...\"] [--json]",
    "                                          Read or append 3-scope Markdown memory",
    "",
    "Global options (place after command):",
    "  --endpoint <url>        Override base URL (default: auto-discover ~/.grokbot-link/api-endpoint.json)",
    "  --token-file <path>     Bearer token file (plain text or JSON { \"token\": \"...\" })",
    "  --json                  Print deterministic structured JSON",
    "",
    "Deterministic exit codes (wait / send --wait / quota-blocked send):",
    "  0    completed",
    "  2    waiting_human (answer/approve via `baton respond` or Grok Bot.app deep link)",
    "  3    failed, stopped, needs_verification, or quota/blocked",
    "  124  timed_out before settlement (safe to re-run `baton wait`)",
    "  1    usage, authentication, or transport error",
  ].join("\n");
}

export function parseBatonFlags(argv: readonly string[]): ParsedFlags {
  const flags: Record<string, string | boolean | string[]> = {};
  const positional: string[] = [];

  const setFlag = (name: string, value: string | boolean): void => {
    if (MULTI_FLAGS.has(name)) {
      const existing = flags[name];
      const list = Array.isArray(existing) ? existing : [];
      if (typeof value === "string") list.push(value);
      flags[name] = list;
      return;
    }
    flags[name] = value;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg === "-h") {
      setFlag("help", true);
      continue;
    }
    if (!arg.startsWith("--") || arg.length <= 2) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 2) {
      const name = arg.slice(2, eq);
      const val = arg.slice(eq + 1);
      if (BOOLEAN_FLAGS.has(name)) {
        setFlag(name, val !== "false" && val !== "0");
      } else {
        setFlag(name, val);
      }
      continue;
    }

    const name = arg.slice(2);
    if (BOOLEAN_FLAGS.has(name)) {
      setFlag(name, true);
      continue;
    }

    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      setFlag(name, true);
    } else {
      setFlag(name, next);
      i += 1;
    }
  }

  return { flags, positional };
}

function getStringFlag(
  flags: ParsedFlags["flags"],
  name: string,
): string | undefined {
  const val = flags[name];
  return typeof val === "string" ? val : undefined;
}

function getBooleanFlag(flags: ParsedFlags["flags"], name: string): boolean {
  return flags[name] === true;
}

function parsePositiveNumberFlag(
  flags: ParsedFlags["flags"],
  name: string,
  fallback: number,
): number {
  const raw = flags[name];
  if (raw === undefined) return fallback;
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new Error(`--${name} requires a positive number.`);
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`--${name} must be a positive number.`);
  }
  return parsed;
}

export function discoverEndpoint(
  explicit?: string,
  options?: PathResolveOptions,
): string {
  const env = options?.env ?? process.env;
  const raw =
    explicit?.trim() ||
    env.GROKBOT_LINK_ENDPOINT?.trim() ||
    env.GROKBOT_LINK_API_ENDPOINT?.trim();

  if (raw) {
    if (!/^https?:\/\//i.test(raw)) {
      throw new Error("Control-plane endpoint URL must start with http:// or https://.");
    }
    return raw.replace(/\/+$/, "");
  }

  const paths = resolveAllPaths(options);
  assertNotForbiddenSecretPath(paths.endpointFile);

  if (fs.existsSync(paths.endpointFile)) {
    try {
      const parsed = JSON.parse(
        fs.readFileSync(paths.endpointFile, "utf8"),
      ) as { baseUrl?: unknown };
      if (
        typeof parsed?.baseUrl === "string" &&
        LOOPBACK_URL_REGEX.test(parsed.baseUrl.trim())
      ) {
        return parsed.baseUrl.trim().replace(/\/+$/, "");
      }
    } catch {
      // Fall through to helpful error below
    }
  }

  throw new Error(
    "Could not discover local grokbot-link control-plane endpoint (api-endpoint.json). Start the daemon with `grokbot-link serve` or pass --endpoint <url>.",
  );
}

function readTokenFromFile(filePath: string): string | null {
  const resolved = path.resolve(filePath);
  assertNotForbiddenSecretPath(resolved);
  if (!fs.existsSync(resolved)) return null;
  const raw = fs.readFileSync(resolved, "utf8").trim();
  if (!raw) return null;
  if (raw.startsWith("{")) {
    try {
      const parsed = JSON.parse(raw) as { token?: unknown };
      if (typeof parsed?.token === "string" && parsed.token.trim().length > 0) {
        return parsed.token.trim();
      }
      return null;
    } catch {
      return null;
    }
  }
  return raw;
}

export function resolveToken(
  tokenFileFlag?: string,
  options?: PathResolveOptions,
): string {
  const env = options?.env ?? process.env;

  if (tokenFileFlag && tokenFileFlag.trim().length > 0) {
    const resolved = path.resolve(tokenFileFlag.trim());
    assertNotForbiddenSecretPath(resolved);
    if (!fs.existsSync(resolved)) {
      throw new Error("Specified --token-file does not exist.");
    }
    const token = readTokenFromFile(resolved);
    if (token) return token;
    throw new Error("Specified --token-file is empty or missing a valid token.");
  }

  const envToken =
    env.GROKBOT_LINK_TOKEN?.trim() || env.GROKBOT_LINK_API_TOKEN?.trim();
  if (envToken) return envToken;

  const linkHome = resolveLinkHomeDir(options);
  const candidates = [
    path.join(linkHome, DEFAULT_CLIENT_TOKEN_FILENAME),
    path.join(linkHome, FALLBACK_CLIENT_AUTH_FILENAME),
  ];

  for (const candidate of candidates) {
    const token = readTokenFromFile(candidate);
    if (token) return token;
  }

  throw new Error(
    "Missing grokbot-link Bearer token. Run `grokbot-link init` or `grokbot-link token create`, pass --token-file <path>, or set GROKBOT_LINK_TOKEN.",
  );
}

interface ApiRequestOptions {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

async function apiRequest<T = unknown>(
  baseUrl: string,
  token: string,
  apiPath: string,
  options: ApiRequestOptions = {},
): Promise<T> {
  const fetchFn = options.fetchImpl ?? fetch;
  const method = options.method ?? "GET";
  const reqHeaders: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    Accept: "application/json",
    ...(options.headers ?? {}),
  };

  let payload: string | undefined;
  if (options.body !== undefined) {
    reqHeaders["Content-Type"] = "application/json";
    payload = JSON.stringify(options.body);
  }

  const res = await fetchFn(`${baseUrl}${apiPath}`, {
    method,
    headers: reqHeaders,
    body: payload,
    signal: options.signal,
  });

  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? (JSON.parse(text) as unknown) : null;
  } catch {
    parsed = { raw: text };
  }

  if (!res.ok) {
    const errObj =
      parsed && typeof parsed === "object" && "error" in parsed
        ? (parsed as { error?: { code?: unknown; message?: unknown } }).error
        : undefined;
    const msg =
      (typeof errObj?.message === "string" && errObj.message) ||
      (parsed &&
      typeof parsed === "object" &&
      "message" in parsed &&
      typeof (parsed as { message?: unknown }).message === "string"
        ? (parsed as { message: string }).message
        : "") ||
      text ||
      `HTTP ${res.status}`;
    const code = typeof errObj?.code === "string" ? errObj.code : undefined;
    throw new BatonApiError(
      `Control-plane ${method} ${apiPath} failed (${res.status}): ${msg}`,
      res.status,
      code,
    );
  }

  return parsed as T;
}

interface UploadResponse {
  uploadId: string;
  name?: string;
  mime?: string;
  size?: number;
}

async function uploadAttachment(
  baseUrl: string,
  token: string,
  filePath: string,
  fetchImpl: typeof fetch = fetch,
): Promise<UploadResponse> {
  const resolved = path.resolve(filePath);
  assertNotForbiddenSecretPath(resolved);
  const info = fs.statSync(resolved);
  if (!info.isFile()) {
    throw new Error("Attachment path is not a regular file.");
  }
  if (info.size === 0) {
    throw new Error("Attachment file is empty.");
  }

  const bytes = fs.readFileSync(resolved);
  const name = path.basename(resolved);
  const res = await fetchImpl(`${baseUrl}/v1/uploads`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/octet-stream",
      "X-Filename-Utf8": encodeURIComponent(name),
    },
    body: bytes,
  });

  const text = await res.text();
  if (!res.ok) {
    let code: string | undefined;
    let msg = text || `HTTP ${res.status}`;
    try {
      const parsed = JSON.parse(text) as {
        error?: { code?: string; message?: string };
      };
      if (parsed?.error?.code) code = parsed.error.code;
      if (parsed?.error?.message) msg = parsed.error.message;
    } catch {
      // Keep raw sanitized text
    }
    throw new BatonApiError(
      `Upload failed (${res.status}) for ${name}: ${msg}`,
      res.status,
      code,
    );
  }

  return JSON.parse(text) as UploadResponse;
}

// ---------------------------------------------------------------------------
// Git workspace baseline (`0600` temp file) & post-run diff evidence
// ---------------------------------------------------------------------------

export function baselinePath(runId: string, tempDir?: string): string {
  const safeId = runId.replace(/[^a-zA-Z0-9_-]/g, "_");
  return path.join(tempDir ?? os.tmpdir(), `grokbot-link-baton-baseline-${safeId}.json`);
}

function writeBaselineFile(filePath: string, snapshot: GitSnapshot): void {
  fs.writeFileSync(filePath, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 });
  if (process.platform !== "win32") {
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      // Best-effort permission lock
    }
  }
}

function runGit(repoDir: string, args: string[]): string {
  return execFileSync("git", ["-C", repoDir, ...args], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  });
}

export function captureGitSnapshot(cwd?: string): GitSnapshot | null {
  if (!cwd) return null;
  const abs = path.isAbsolute(cwd) ? cwd : path.resolve(cwd);
  if (!fs.existsSync(abs)) {
    return { cwd: abs, isGit: false, error: "directory_not_found" };
  }

  try {
    const repoRoot = runGit(abs, ["rev-parse", "--show-toplevel"]).trim();
    let head: string | null = null;
    try {
      head = runGit(repoRoot, ["rev-parse", "--short", "HEAD"]).trim() || null;
    } catch {
      // Unborn branch with no commits yet
      head = null;
    }
    let branch = "HEAD";
    try {
      branch = runGit(repoRoot, ["rev-parse", "--abbrev-ref", "HEAD"]).trim() || "HEAD";
    } catch {
      try {
        branch = runGit(repoRoot, ["symbolic-ref", "--short", "HEAD"]).trim() || "HEAD";
      } catch {
        branch = "HEAD";
      }
    }
    const statusRaw = runGit(repoRoot, ["status", "--porcelain=v1"]);
    const dirty = statusRaw
      .split(/\r?\n/)
      .filter((line) => line.length > 0);

    return {
      cwd: abs,
      repoRoot,
      isGit: true,
      branch,
      head,
      dirty,
      capturedAt: new Date().toISOString(),
    };
  } catch {
    return { cwd: abs, isGit: false };
  }
}

export function buildGitEvidence(
  cwdFlag: string | undefined,
  runId: string,
  options?: { tempDir?: string },
): GitEvidence | null {
  let baseline: GitSnapshot | null = null;
  const bPath = baselinePath(runId, options?.tempDir);
  if (fs.existsSync(bPath)) {
    try {
      baseline = JSON.parse(fs.readFileSync(bPath, "utf8")) as GitSnapshot;
    } catch {
      baseline = null;
    }
  }

  const targetCwd = cwdFlag || baseline?.cwd;
  if (!targetCwd) return null;

  const current = captureGitSnapshot(targetCwd);
  if (!current) return null;
  if (!current.isGit || !current.repoRoot) {
    return {
      cwd: current.cwd,
      isGit: false,
      ...(current.error ? { error: current.error } : {}),
    };
  }

  let diffStat = "";
  try {
    diffStat = runGit(current.repoRoot, ["diff", "--stat"]).trim();
  } catch {
    diffStat = "";
  }

  let newCommits: string[] = [];
  if (
    baseline?.isGit &&
    baseline.head &&
    current.head &&
    baseline.head !== current.head
  ) {
    try {
      const logOut = runGit(current.repoRoot, [
        "log",
        "--oneline",
        `${baseline.head}..${current.head}`,
      ]).trim();
      newCommits = logOut ? logOut.split(/\r?\n/) : [];
    } catch {
      newCommits = [];
    }
    if (!diffStat) {
      try {
        diffStat = runGit(current.repoRoot, [
          "diff",
          "--stat",
          `${baseline.head}..${current.head}`,
        ]).trim();
      } catch {
        // Ignore diff fallback error
      }
    }
  }

  const currentDirty = current.dirty ?? [];
  const prevSet = new Set(baseline?.dirty ?? []);
  const newlyChanged = baseline?.isGit
    ? currentDirty.filter((line) => !prevSet.has(line))
    : currentDirty;

  return {
    repoRoot: current.repoRoot,
    isGit: true,
    branch: current.branch,
    headBefore: baseline?.head ?? null,
    headAfter: current.head ?? null,
    newCommits,
    dirtyCount: currentDirty.length,
    newlyChangedEntries: newlyChanged.slice(0, 80),
    allDirtyEntries: currentDirty.slice(0, 80),
    diffStat: diffStat.slice(0, 4000),
  };
}

function removeBaselineSafely(runId: string, tempDir?: string): void {
  try {
    fs.unlinkSync(baselinePath(runId, tempDir));
  } catch {
    // Best-effort cleanup
  }
}

// ---------------------------------------------------------------------------
// Zero-polling SSE parser & Last-Event-ID subscriber
// ---------------------------------------------------------------------------

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return Promise.resolve();
  return new Promise<void>((resolvePromise) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolvePromise();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolvePromise();
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export async function consumeSse(
  body: ReadableStream<Uint8Array>,
  onEvent: (frame: SseFrame) => void,
  signal?: AbortSignal,
): Promise<void> {
  const reader = body.getReader();
  const onAbort = () => {
    void reader.cancel().catch(() => undefined);
  };
  if (signal) {
    if (signal.aborted) {
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
  }
  const decoder = new TextDecoder();
  let buf = "";
  let eventName = "message";
  let eventId: string | null = null;
  let dataLines: string[] = [];

  const flush = (): void => {
    if (dataLines.length === 0) {
      eventName = "message";
      return;
    }
    const raw = dataLines.join("\n");
    dataLines = [];
    let parsed: unknown = raw;
    try {
      parsed = JSON.parse(raw) as unknown;
    } catch {
      // Keep plain text payload
    }
    onEvent({ event: eventName, id: eventId, data: parsed });
    eventName = "message";
  };

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let idx: number;
      while ((idx = buf.indexOf("\n")) !== -1) {
        let line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        if (line === "") {
          flush();
          continue;
        }
        if (line.startsWith(":")) continue;
        const colon = line.indexOf(":");
        const field = colon === -1 ? line : line.slice(0, colon);
        let val = colon === -1 ? "" : line.slice(colon + 1);
        if (val.startsWith(" ")) val = val.slice(1);
        if (field === "event") eventName = val;
        else if (field === "id") eventId = val;
        else if (field === "data") dataLines.push(val);
      }
    }
    buf += decoder.decode();
    if (buf.length > 0) {
      const trailing = buf.endsWith("\r") ? buf.slice(0, -1) : buf;
      if (trailing.startsWith("data:")) {
        let val = trailing.slice(5);
        if (val.startsWith(" ")) val = val.slice(1);
        dataLines.push(val);
      }
    }
    if (dataLines.length > 0) flush();
  } finally {
    signal?.removeEventListener("abort", onAbort);
    try {
      await reader.cancel();
    } catch {
      // Ignore cancel error on closed/aborted stream
    }
  }
}

function summarizeRun(
  run: PublicRunView,
  trace: BatonTrace,
  elapsedSec: number,
  gitEvidence: GitEvidence | null,
): BatonRunSummary {
  const rawText = typeof run.output?.text === "string" ? run.output.text : "";
  const outputTruncated =
    Boolean(run.output?.truncated) || rawText.length > MAX_OUTPUT_CHARS;
  const outputText =
    rawText.length > MAX_OUTPUT_CHARS
      ? `${rawText.slice(0, MAX_OUTPUT_CHARS)}\n...[truncated ${rawText.length - MAX_OUTPUT_CHARS} chars]`
      : rawText;

  const result: BatonRunSummary = {
    runId: run.runId,
    status: run.status,
    elapsedSec: Number(elapsedSec.toFixed(1)),
    target: run.target ?? null,
    transport: run.transport ?? null,
    sessionId: run.sessionId ?? null,
    outputText,
    outputTruncated,
    deliverables: run.output?.deliverables ?? [],
    usage: run.usage ?? null,
    error: run.error ?? null,
    pendingAction: run.pendingAction ?? null,
    toolSummary: {
      totalCalls: trace.toolCount,
      byName: { ...trace.toolCounts },
    },
  };

  if (trace.groupMessages.length > 0) {
    result.groupMessages = trace.groupMessages.slice(-25);
  } else if (Array.isArray(run.output?.messages) && run.output.messages.length > 0) {
    result.groupMessages = run.output.messages.slice(-25).map((m) => ({
      name: m.name || m.botId || "bot",
      text: String(m.text ?? "").slice(0, 600),
    }));
  }

  if (gitEvidence) {
    result.gitEvidence = gitEvidence;
  }

  if (run.status === "waiting_human" && run.pendingAction?.actionId) {
    if (run.pendingAction.canRespondViaApi) {
      result.nextStep = `grokbot-link baton respond ${run.runId} --action-id ${JSON.stringify(run.pendingAction.actionId)} --answer "..."`;
    } else if (run.pendingAction.deepLink) {
      result.nextStep = `Complete manually in Grok Bot.app: ${run.pendingAction.deepLink}`;
    } else {
      result.nextStep =
        "This waiting_human action cannot be answered via API; complete it directly in Grok Bot.app.";
    }
  }

  return result;
}

function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const name = (err as { name?: unknown }).name;
  return name === "AbortError";
}

export async function waitForSingleRun(
  baseUrl: string,
  token: string,
  runId: string,
  options: WaitSingleRunOptions = {},
): Promise<BatonRunSummary> {
  const timeoutSec = options.timeoutSec ?? DEFAULT_TIMEOUT_SEC;
  const cwd = options.cwd;
  const signal = options.signal;
  const tempDir = options.tempDir;
  const fetchFn = options.fetchImpl ?? fetch;
  const reconnectBaseMs = options.reconnectBaseMs ?? DEFAULT_RECONNECT_BASE_MS;
  const reconnectMaxMs = options.reconnectMaxMs ?? DEFAULT_RECONNECT_MAX_MS;

  const startedMs = Date.now();
  const deadlineMs = startedMs + timeoutSec * 1000;
  const trace: BatonTrace = {
    toolCount: 0,
    toolCounts: Object.create(null) as Record<string, number>,
    groupMessages: [],
    eventCount: 0,
  };

  let lastEventId: string | null = null;
  let reconnectMs = reconnectBaseMs;

  const checkSnapshot = async (
    reqSignal?: AbortSignal,
  ): Promise<PublicRunView | null> => {
    const run = await apiRequest<PublicRunView>(
      baseUrl,
      token,
      `/v1/runs/${encodeURIComponent(runId)}`,
      { signal: reqSignal, fetchImpl: fetchFn },
    );
    if (TERMINAL_STATUSES.has(run.status) || run.status === "waiting_human") {
      return run;
    }
    return null;
  };

  const finalizeSettled = (run: PublicRunView): BatonRunSummary => {
    const isTerminal = TERMINAL_STATUSES.has(run.status);
    const evidence = isTerminal
      ? buildGitEvidence(cwd, runId, { tempDir })
      : null;
    if (isTerminal) {
      removeBaselineSafely(runId, tempDir);
    }
    return summarizeRun(
      run,
      trace,
      (Date.now() - startedMs) / 1000,
      evidence,
    );
  };

  if (signal?.aborted) {
    return {
      runId,
      status: "aborted",
      elapsedSec: 0,
      target: null,
    };
  }

  // Fast check: run may already be terminal or waiting_human before opening SSE
  let initial: PublicRunView | null = null;
  try {
    initial = await checkSnapshot(signal);
  } catch (err) {
    if (signal?.aborted || isAbortError(err)) {
      return {
        runId,
        status: "aborted",
        elapsedSec: Number(((Date.now() - startedMs) / 1000).toFixed(1)),
        target: null,
      };
    }
    throw err;
  }

  if (initial) {
    return finalizeSettled(initial);
  }

  while (!signal?.aborted) {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      const latest = await apiRequest<PublicRunView>(
        baseUrl,
        token,
        `/v1/runs/${encodeURIComponent(runId)}`,
        { fetchImpl: fetchFn },
      ).catch(
        (): Partial<PublicRunView> => ({
          runId,
          status: "running",
          target: undefined,
        }),
      );

      return {
        runId,
        status: "timed_out",
        lastObservedStatus: latest.status ?? "running",
        elapsedSec: Number(((Date.now() - startedMs) / 1000).toFixed(1)),
        target: latest.target ?? null,
        toolSummary: {
          totalCalls: trace.toolCount,
          byName: { ...trace.toolCounts },
        },
        hint: `Run is still ${latest.status ?? "running"}. Re-run \`grokbot-link baton wait ${runId}\` to continue without losing progress.`,
      };
    }

    const reqCtrl = new AbortController();
    const onParentAbort = () => reqCtrl.abort();
    signal?.addEventListener("abort", onParentAbort, { once: true });
    const timer = setTimeout(() => reqCtrl.abort(), remainingMs);
    timer.unref?.();

    let hitStopCondition = false;
    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${token}`,
        Accept: "text/event-stream",
      };
      if (lastEventId) {
        headers["Last-Event-ID"] = lastEventId;
      }

      const res = await fetchFn(
        `${baseUrl}/v1/runs/${encodeURIComponent(runId)}/events`,
        {
          method: "GET",
          headers,
          signal: reqCtrl.signal,
        },
      );

      if (!res.ok) {
        const detail = await res.text().catch(() => "");
        if (res.status === 401 || res.status === 403 || res.status === 404) {
          throw new BatonApiError(
            `SSE subscribe failed (${res.status}): ${detail || res.statusText}`,
            res.status,
          );
        }
        throw new BatonTransientError(
          `SSE transient HTTP ${res.status}: ${detail || res.statusText}`,
          res.status,
        );
      }

      if (!res.body) {
        throw new BatonTransientError("SSE response contained no readable body.");
      }

      reconnectMs = reconnectBaseMs;

      await consumeSse(
        res.body,
        ({ event, id, data }) => {
          if (id) lastEventId = id;
          trace.eventCount += 1;

          const payload =
            data && typeof data === "object"
              ? (data as Record<string, unknown>)
              : null;

          if (event === "tool.call") {
            trace.toolCount += 1;
            const name =
              typeof payload?.name === "string" && payload.name.trim()
                ? payload.name
                : "unknown";
            trace.toolCounts[name] = (trace.toolCounts[name] ?? 0) + 1;
          } else if (event === "group.message") {
            const msg =
              payload?.message && typeof payload.message === "object"
                ? (payload.message as Record<string, unknown>)
                : payload;
            if (msg) {
              trace.groupMessages.push({
                name: String(msg.name ?? msg.botName ?? msg.botId ?? "bot"),
                text: String(msg.text ?? "").slice(0, 600),
              });
            }
          } else if (SSE_STOP_EVENTS.has(event)) {
            hitStopCondition = true;
            reqCtrl.abort();
          }
        },
        reqCtrl.signal,
      );
    } catch (error) {
      if (signal?.aborted) {
        return {
          runId,
          status: "aborted",
          elapsedSec: Number(((Date.now() - startedMs) / 1000).toFixed(1)),
          target: null,
        };
      }
      if (error instanceof BatonApiError) {
        throw error;
      }
      const transient =
        error instanceof BatonTransientError ||
        hitStopCondition ||
        reqCtrl.signal.aborted ||
        isAbortError(error) ||
        error instanceof TypeError;
      if (!transient) {
        throw error;
      }
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onParentAbort);
    }

    if (signal?.aborted) {
      return {
        runId,
        status: "aborted",
        elapsedSec: Number(((Date.now() - startedMs) / 1000).toFixed(1)),
        target: null,
      };
    }

    // Authoritative snapshot check after SSE close or stop-condition abort
    try {
      const settled = await checkSnapshot(signal);
      if (settled) {
        return finalizeSettled(settled);
      }
    } catch (err) {
      if (signal?.aborted || isAbortError(err)) {
        return {
          runId,
          status: "aborted",
          elapsedSec: Number(((Date.now() - startedMs) / 1000).toFixed(1)),
          target: null,
        };
      }
      if (err instanceof BatonApiError && (err.status === 401 || err.status === 403 || err.status === 404)) {
        throw err;
      }
      // Transient snapshot failure during daemon restart -> fall through to backoff reconnect
    }

    const waitMs = Math.min(reconnectMs, Math.max(0, deadlineMs - Date.now()));
    if (waitMs > 0) {
      await sleep(waitMs, signal);
    }
    reconnectMs = Math.min(reconnectMaxMs, reconnectMs * 2);
  }

  return {
    runId,
    status: "aborted",
    elapsedSec: Number(((Date.now() - startedMs) / 1000).toFixed(1)),
    target: null,
  };
}

export async function waitForRuns(
  baseUrl: string,
  token: string,
  runIds: readonly string[],
  options: {
    mode: "any" | "all";
    timeoutSec?: number;
    cwd?: string;
    tempDir?: string;
    fetchImpl?: typeof fetch;
    reconnectBaseMs?: number;
    reconnectMaxMs?: number;
  },
): Promise<WaitMultiRunResult> {
  const uniqueIds = [...new Set(runIds)];

  if (options.mode === "all") {
    const runs = await Promise.all(
      uniqueIds.map((id) =>
        waitForSingleRun(baseUrl, token, id, {
          timeoutSec: options.timeoutSec,
          cwd: options.cwd,
          tempDir: options.tempDir,
          fetchImpl: options.fetchImpl,
          reconnectBaseMs: options.reconnectBaseMs,
          reconnectMaxMs: options.reconnectMaxMs,
        }),
      ),
    );
    return { mode: "all", runs };
  }

  // `--mode any`: race all runs via Promise.race with a shared AbortController
  // so losing SSE leases are aborted immediately when the first run settles.
  const groupCtrl = new AbortController();
  const racers = uniqueIds.map((id) =>
    waitForSingleRun(baseUrl, token, id, {
      timeoutSec: options.timeoutSec,
      cwd: options.cwd,
      signal: groupCtrl.signal,
      tempDir: options.tempDir,
      fetchImpl: options.fetchImpl,
      reconnectBaseMs: options.reconnectBaseMs,
      reconnectMaxMs: options.reconnectMaxMs,
    }),
  );

  // Prevent unhandled rejections from sibling promises after the winner settles
  for (const p of racers) {
    p.catch(() => undefined);
  }

  try {
    const winner = await Promise.race(racers);
    groupCtrl.abort();
    const stillPendingRunIds = uniqueIds.filter((id) => id !== winner.runId);
    return {
      mode: "any",
      settled: winner,
      stillPendingRunIds,
    };
  } finally {
    groupCtrl.abort();
  }
}

export function exitCodeForSummary(summary: BatonRunSummary): BatonExitCode {
  if (summary.status === "completed") return BATON_EXIT_CODES.COMPLETED;
  if (summary.status === "waiting_human") return BATON_EXIT_CODES.WAITING_HUMAN;
  if (summary.status === "timed_out") return BATON_EXIT_CODES.TIMED_OUT;
  return BATON_EXIT_CODES.FAILED_OR_STOPPED;
}

export function exitCodeForMultiAll(
  summaries: readonly BatonRunSummary[],
): BatonExitCode {
  if (summaries.some((s) => s.status === "waiting_human")) {
    return BATON_EXIT_CODES.WAITING_HUMAN;
  }
  if (summaries.some((s) => s.status === "timed_out")) {
    return BATON_EXIT_CODES.TIMED_OUT;
  }
  if (summaries.every((s) => s.status === "completed")) {
    return BATON_EXIT_CODES.COMPLETED;
  }
  return BATON_EXIT_CODES.FAILED_OR_STOPPED;
}

export function formatReadableSummary(s: BatonRunSummary): string {
  const lines: string[] = [];
  const targetLabel = s.target
    ? `${s.target.kind}:${s.target.name || s.target.id}`
    : "unknown";
  const transportTag = s.transport ? `, ${s.transport}` : "";
  lines.push(
    `[${s.status}] ${s.runId} (${targetLabel}${transportTag}, ${s.elapsedSec ?? 0}s)`,
  );

  if (s.toolSummary && s.toolSummary.totalCalls > 0) {
    const breakdown = Object.entries(s.toolSummary.byName)
      .map(([k, v]) => `${k}x${v}`)
      .join(", ");
    lines.push(`Tools: ${s.toolSummary.totalCalls} calls (${breakdown})`);
  }

  if (s.usage) {
    lines.push(
      `Usage: in=${s.usage.inputTokens ?? 0} cache=${s.usage.cacheReadTokens ?? 0} out=${s.usage.outputTokens ?? 0} calls=${s.usage.calls ?? 0}`,
    );
  }

  if (s.pendingAction) {
    lines.push(
      `WAITING_HUMAN (${s.pendingAction.kind}) actionId=${s.pendingAction.actionId} canRespondViaApi=${String(s.pendingAction.canRespondViaApi)}: ${s.pendingAction.summary ?? ""}`,
    );
    if (s.nextStep) lines.push(`Next: ${s.nextStep}`);
  }

  if (s.error) {
    lines.push(
      `Error: ${s.error.code ?? ""} ${s.error.message ?? JSON.stringify(s.error)}`.trim(),
    );
  }

  if (s.hint) {
    lines.push(`Hint: ${s.hint}`);
  }

  if (s.deliverables && s.deliverables.length > 0) {
    lines.push(
      `Deliverables: ${s.deliverables
        .map((d) => `${d.name ?? d.fileRef ?? "file"} (${d.fileRef ?? d.localPath ?? ""})`)
        .join(", ")}`,
    );
  }

  if (s.gitEvidence && s.gitEvidence.isGit) {
    lines.push(
      `Git (${s.gitEvidence.branch ?? "HEAD"} ${s.gitEvidence.headBefore ?? "?"} -> ${s.gitEvidence.headAfter ?? "?"}): ${s.gitEvidence.newlyChangedEntries?.length ?? 0} newly changed, ${s.gitEvidence.dirtyCount ?? 0} dirty`,
    );
    if (s.gitEvidence.newCommits && s.gitEvidence.newCommits.length > 0) {
      lines.push(`Commits: ${s.gitEvidence.newCommits.join(" | ")}`);
    }
    if (
      s.gitEvidence.newlyChangedEntries &&
      s.gitEvidence.newlyChangedEntries.length > 0
    ) {
      lines.push(s.gitEvidence.newlyChangedEntries.join("\n"));
    }
    if (s.gitEvidence.diffStat) {
      lines.push(s.gitEvidence.diffStat);
    }
  }

  if (s.groupMessages && s.groupMessages.length > 0) {
    lines.push("--- Group Replies ---");
    for (const m of s.groupMessages) {
      lines.push(`${m.name}: ${m.text}`);
    }
  }

  if (s.outputText) {
    lines.push("--- Output ---");
    lines.push(s.outputText);
  }

  return lines.join("\n");
}

function quoteShellArg(part: string): string {
  return /[\s"'\\$`]/.test(part) ? JSON.stringify(part) : part;
}

// ---------------------------------------------------------------------------
// Main CLI Entrypoint (`runBatonCli`)
// ---------------------------------------------------------------------------

export async function runBatonCli(
  rawArgv: readonly string[],
  io?: BatonCliIo,
): Promise<number> {
  const stdoutWrite =
    io?.stdout ?? ((chunk: string) => process.stdout.write(chunk));
  const stderrWrite =
    io?.stderr ?? ((chunk: string) => process.stderr.write(chunk));
  const out = (line: string) => stdoutWrite(`${line}\n`);
  const errOut = (line: string) => stderrWrite(`${line}\n`);

  const pathOptions: PathResolveOptions = {
    env: io?.env ?? process.env,
    platform: io?.platform ?? process.platform,
    homeDir: io?.homeDir ?? os.homedir(),
  };
  const fetchFn = io?.fetchImpl ?? fetch;

  const argv =
    rawArgv[0] === "baton" ? rawArgv.slice(1) : [...rawArgv];
  const [command, ...rest] = argv;

  if (!command) {
    out(batonUsage());
    return BATON_EXIT_CODES.ERROR;
  }

  if (command === "-h" || command === "--help" || command === "help") {
    out(batonUsage());
    return BATON_EXIT_CODES.COMPLETED;
  }

  const { flags, positional } = parseBatonFlags(rest);
  if (getBooleanFlag(flags, "help")) {
    out(batonUsage());
    return BATON_EXIT_CODES.COMPLETED;
  }

  const asJson = getBooleanFlag(flags, "json");

  try {
    const endpointFlag = getStringFlag(flags, "endpoint");
    const tokenFileFlag = getStringFlag(flags, "token-file");
    const baseUrl = discoverEndpoint(endpointFlag, pathOptions);
    const token = resolveToken(tokenFileFlag, pathOptions);

    if (command === "health") {
      const data = await apiRequest<Record<string, unknown>>(
        baseUrl,
        token,
        "/v1/health",
        { fetchImpl: fetchFn },
      );
      out(JSON.stringify({ baseUrl, ...data }, null, 2));
      return BATON_EXIT_CODES.COMPLETED;
    }

    if (command === "roster") {
      const filter = (getStringFlag(flags, "filter") ?? "").trim().toLowerCase();
      const result: {
        bots?: Array<Record<string, unknown>>;
        groups?: Array<Record<string, unknown>>;
      } = {};

      if (!getBooleanFlag(flags, "groups-only")) {
        const res = await apiRequest<{ bots?: Array<Record<string, unknown>> }>(
          baseUrl,
          token,
          "/v1/bots",
          { fetchImpl: fetchFn },
        );
        const bots = Array.isArray(res?.bots) ? res.bots : [];
        result.bots = bots
          .filter(
            (b) =>
              !filter ||
              `${String(b.name ?? "")} ${String(b.role ?? "")} ${String(b.id ?? "")}`
                .toLowerCase()
                .includes(filter),
          )
          .map((b) => ({
            id: b.id,
            name: b.name,
            role: b.role ?? "",
            isMain: Boolean(b.isMain),
            busy: Boolean(b.busy),
            awaitingUserResponse: Boolean(b.awaitingUserResponse),
            transports: Array.isArray(b.transports) ? b.transports : [],
            webhookAlias: b.webhookAlias ?? null,
          }));
      }

      if (!getBooleanFlag(flags, "bots-only")) {
        const res = await apiRequest<{
          groups?: Array<Record<string, unknown>>;
        }>(baseUrl, token, "/v1/groups", { fetchImpl: fetchFn });
        const groups = Array.isArray(res?.groups) ? res.groups : [];
        result.groups = groups
          .filter((g) => {
            if (!filter) return true;
            const memberNames = Array.isArray(g.members)
              ? g.members
                  .map((m) =>
                    typeof m === "object" && m && "name" in m
                      ? String((m as { name?: unknown }).name ?? "")
                      : String(m ?? ""),
                  )
                  .join(" ")
              : "";
            return `${String(g.name ?? "")} ${String(g.id ?? "")} ${memberNames}`
              .toLowerCase()
              .includes(filter);
          })
          .map((g) => ({
            id: g.id,
            name: g.name,
            kind: g.kind ?? "virtual",
            mode: g.mode ?? "fanout",
            busy: Boolean(g.busy),
            members: Array.isArray(g.members)
              ? g.members.map((m) =>
                  typeof m === "object" && m && "name" in m
                    ? String((m as { name?: unknown }).name ?? "")
                    : String(m ?? ""),
                )
              : [],
            workDir: g.workDir ?? null,
            goal: g.goal ?? null,
          }));
      }

      if (asJson) {
        out(JSON.stringify(result, null, 2));
      } else {
        if (result.bots) {
          out(`=== Bots (${result.bots.length}) ===`);
          for (const b of result.bots) {
            const transports = Array.isArray(b.transports)
              ? b.transports.join(",")
              : "";
            out(
              `${b.isMain ? "[MAIN] " : ""}${String(b.name)}\t(${transports || "l0"})\t${b.busy ? "BUSY" : "idle"}\t${String(b.role ?? "")}`,
            );
          }
        }
        if (result.groups) {
          out(`=== Groups (${result.groups.length}) ===`);
          for (const g of result.groups) {
            const members = Array.isArray(g.members) ? g.members.join(", ") : "";
            out(
              `${String(g.name)}\t[${String(g.mode)}]\t${g.busy ? "BUSY" : "idle"}\tmembers: ${members}`,
            );
          }
        }
      }
      return BATON_EXIT_CODES.COMPLETED;
    }

    if (command === "send") {
      const bot = getStringFlag(flags, "bot");
      const group = getStringFlag(flags, "group");
      if ((!bot && !group) || (bot && group)) {
        throw new Error(
          "send requires exactly one of --bot <id|name> or --group <id|name>.",
        );
      }

      let text = getStringFlag(flags, "text") ?? "";
      const textFile = getStringFlag(flags, "text-file");
      if (textFile) {
        const resolvedTextFile = path.resolve(textFile);
        assertNotForbiddenSecretPath(resolvedTextFile);
        text = fs.readFileSync(resolvedTextFile, "utf8");
      }

      const rawAttach = flags.attach;
      const attachPaths = Array.isArray(rawAttach) ? rawAttach : [];
      if (!text.trim() && attachPaths.length === 0) {
        throw new Error("send requires --text, --text-file, or --attach.");
      }

      const cwd = getStringFlag(flags, "cwd");
      const preSnapshot = cwd ? captureGitSnapshot(cwd) : null;

      const attachments: Array<{ uploadId: string }> = [];
      for (const filePath of attachPaths) {
        const uploaded = await uploadAttachment(
          baseUrl,
          token,
          filePath,
          fetchFn,
        );
        attachments.push({ uploadId: uploaded.uploadId });
      }

      const apiPath = bot
        ? `/v1/bots/${encodeURIComponent(bot)}/messages`
        : `/v1/groups/${encodeURIComponent(group!)}/messages`;

      const headers: Record<string, string> = {};
      const idempotencyKey = getStringFlag(flags, "idempotency-key");
      if (idempotencyKey) {
        headers["Idempotency-Key"] = idempotencyKey;
      }

      const transport = getStringFlag(flags, "transport");
      const mentionsRaw = getStringFlag(flags, "mentions");
      const mentions =
        group && mentionsRaw
          ? mentionsRaw
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : undefined;

      const body: Record<string, unknown> = {
        text,
        waitSeconds: 0,
        ...(attachments.length > 0 ? { attachments } : {}),
        ...(idempotencyKey ? { idempotencyKey } : {}),
        ...(transport ? { transport } : {}),
        ...(getBooleanFlag(flags, "critical") ? { critical: true } : {}),
        ...(mentions && mentions.length > 0 ? { mentions } : {}),
      };

      const run = await apiRequest<PublicRunView>(baseUrl, token, apiPath, {
        method: "POST",
        body,
        headers,
        fetchImpl: fetchFn,
      });

      if (preSnapshot && run?.runId) {
        try {
          writeBaselineFile(baselinePath(run.runId, io?.tempDir), preSnapshot);
        } catch {
          // Best-effort baseline capture
        }
      }

      if (getBooleanFlag(flags, "wait")) {
        const timeoutSec = parsePositiveNumberFlag(
          flags,
          "timeout",
          DEFAULT_TIMEOUT_SEC,
        );
        const summary = await waitForSingleRun(baseUrl, token, run.runId, {
          timeoutSec,
          cwd,
          tempDir: io?.tempDir,
          fetchImpl: fetchFn,
          reconnectBaseMs: io?.reconnectBaseMs,
          reconnectMaxMs: io?.reconnectMaxMs,
        });
        out(
          asJson
            ? JSON.stringify(summary, null, 2)
            : formatReadableSummary(summary),
        );
        return exitCodeForSummary(summary);
      }

      // If the run already failed synchronously (e.g., quota/blocked or immediate dispatch failure)
      if (
        run.status === "failed" ||
        run.status === "stopped" ||
        run.status === "needs_verification"
      ) {
        const evidence = buildGitEvidence(cwd, run.runId, {
          tempDir: io?.tempDir,
        });
        removeBaselineSafely(run.runId, io?.tempDir);
        const payload = {
          runId: run.runId,
          status: run.status,
          target: run.target,
          error: run.error ?? null,
          ...(evidence ? { gitEvidence: evidence } : {}),
        };
        out(JSON.stringify(payload, null, 2));
        return BATON_EXIT_CODES.FAILED_OR_STOPPED;
      }

      const waitCmdParts = [
        "grokbot-link",
        "baton",
        "wait",
        run.runId,
        ...(cwd ? ["--cwd", path.resolve(cwd)] : []),
        ...(endpointFlag ? ["--endpoint", endpointFlag] : []),
        ...(tokenFileFlag ? ["--token-file", path.resolve(tokenFileFlag)] : []),
        "--json",
      ];

      const payload = {
        runId: run.runId,
        status: run.status,
        target: run.target,
        transport: run.transport ?? null,
        wait_command: waitCmdParts.map(quoteShellArg).join(" "),
      };
      out(JSON.stringify(payload, null, 2));
      return BATON_EXIT_CODES.COMPLETED;
    }

    if (command === "wait") {
      if (positional.length === 0) {
        throw new Error("wait requires at least one <runId>.");
      }

      const modeFlag = getStringFlag(flags, "mode");
      if (modeFlag !== undefined && modeFlag !== "any" && modeFlag !== "all") {
        throw new Error("--mode must be 'any' or 'all'.");
      }
      const mode: "any" | "all" = modeFlag === "all" ? "all" : "any";
      const timeoutSec = parsePositiveNumberFlag(
        flags,
        "timeout",
        DEFAULT_TIMEOUT_SEC,
      );
      const cwd = getStringFlag(flags, "cwd");

      if (positional.length === 1) {
        const summary = await waitForSingleRun(
          baseUrl,
          token,
          positional[0],
          {
            timeoutSec,
            cwd,
            tempDir: io?.tempDir,
            fetchImpl: fetchFn,
            reconnectBaseMs: io?.reconnectBaseMs,
            reconnectMaxMs: io?.reconnectMaxMs,
          },
        );
        out(
          asJson
            ? JSON.stringify(summary, null, 2)
            : formatReadableSummary(summary),
        );
        return exitCodeForSummary(summary);
      }

      const multi = await waitForRuns(baseUrl, token, positional, {
        mode,
        timeoutSec,
        cwd,
        tempDir: io?.tempDir,
        fetchImpl: fetchFn,
        reconnectBaseMs: io?.reconnectBaseMs,
        reconnectMaxMs: io?.reconnectMaxMs,
      });

      if (multi.mode === "all") {
        const runs = multi.runs ?? [];
        out(
          asJson
            ? JSON.stringify({ mode: "all", runs }, null, 2)
            : runs.map(formatReadableSummary).join("\n\n"),
        );
        return exitCodeForMultiAll(runs);
      }

      const winner = multi.settled!;
      const remaining = multi.stillPendingRunIds ?? [];
      out(
        asJson
          ? JSON.stringify(
              { mode: "any", settled: winner, stillPendingRunIds: remaining },
              null,
              2,
            )
          : `${formatReadableSummary(winner)}\n\nRemaining runIds: ${remaining.join(", ")}`,
      );
      return exitCodeForSummary(winner);
    }

    if (command === "status") {
      const runId = positional[0];
      if (!runId) {
        throw new Error("status requires <runId>.");
      }
      const includeToolCalls = getBooleanFlag(flags, "include-tool-calls");
      const query = includeToolCalls ? "?includeToolCalls=true" : "";
      const run = await apiRequest<PublicRunView>(
        baseUrl,
        token,
        `/v1/runs/${encodeURIComponent(runId)}${query}`,
        { fetchImpl: fetchFn },
      );
      out(JSON.stringify(run, null, 2));
      return BATON_EXIT_CODES.COMPLETED;
    }

    if (command === "respond") {
      const runId = positional[0];
      const actionId = getStringFlag(flags, "action-id");
      if (!runId || !actionId) {
        throw new Error("respond requires <runId> and --action-id <id>.");
      }

      let values: Record<string, unknown> | undefined;
      const valuesRaw = getStringFlag(flags, "values");
      if (valuesRaw) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(valuesRaw);
        } catch {
          throw new Error("--values must be valid JSON object text.");
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("--values must be a JSON object.");
        }
        values = parsed as Record<string, unknown>;
      }

      const choice = getStringFlag(flags, "choice");
      const answer = getStringFlag(flags, "answer");
      const action = getStringFlag(flags, "action");

      const body: Record<string, unknown> = {
        actionId,
        ...(choice !== undefined ? { choice } : {}),
        ...(answer !== undefined ? { answer } : {}),
        ...(action !== undefined ? { action } : {}),
        ...(values !== undefined ? { values } : {}),
      };

      const run = await apiRequest<PublicRunView>(
        baseUrl,
        token,
        `/v1/runs/${encodeURIComponent(runId)}/respond`,
        { method: "POST", body, fetchImpl: fetchFn },
      );
      out(JSON.stringify(run, null, 2));
      return BATON_EXIT_CODES.COMPLETED;
    }

    if (command === "cancel") {
      const runId = positional[0];
      if (!runId) {
        throw new Error("cancel requires <runId>.");
      }
      const run = await apiRequest<PublicRunView>(
        baseUrl,
        token,
        `/v1/runs/${encodeURIComponent(runId)}/cancel`,
        { method: "POST", fetchImpl: fetchFn },
      );
      out(JSON.stringify(run, null, 2));
      return BATON_EXIT_CODES.COMPLETED;
    }

    if (command === "history") {
      const bot = getStringFlag(flags, "bot");
      const group = getStringFlag(flags, "group");
      if ((!bot && !group) || (bot && group)) {
        throw new Error("history requires exactly one of --bot or --group.");
      }
      const limit = Math.min(
        200,
        Math.floor(parsePositiveNumberFlag(flags, "limit", 20)),
      );
      const includeToolCalls = getBooleanFlag(flags, "include-tool-calls");
      const qs = `limit=${limit}${includeToolCalls ? "&includeToolCalls=true" : ""}`;
      const apiPath = bot
        ? `/v1/bots/${encodeURIComponent(bot)}/history?${qs}`
        : `/v1/groups/${encodeURIComponent(group!)}/history?${qs}`;

      const data = await apiRequest<unknown>(baseUrl, token, apiPath, {
        fetchImpl: fetchFn,
      });
      out(JSON.stringify(data, null, 2));
      return BATON_EXIT_CODES.COMPLETED;
    }

    if (command === "memory") {
      const action = positional[0];
      const kind = getStringFlag(flags, "kind");
      if (
        (action !== "read" && action !== "add") ||
        (kind !== "bot" && kind !== "group" && kind !== "team")
      ) {
        throw new Error(
          "memory requires <read|add> and --kind <bot|group|team>.",
        );
      }
      const id = getStringFlag(flags, "id");
      if (kind !== "team" && !id) {
        throw new Error(`memory --kind ${kind} requires --id <botOrGroup>.`);
      }

      const basePath =
        kind === "team"
          ? "/v1/team/memory"
          : `/v1/${kind === "bot" ? "bots" : "groups"}/${encodeURIComponent(id!)}/memory`;

      if (action === "read") {
        const q = getStringFlag(flags, "q");
        const query = q ? `?q=${encodeURIComponent(q)}` : "";
        const data = await apiRequest<unknown>(
          baseUrl,
          token,
          `${basePath}${query}`,
          { fetchImpl: fetchFn },
        );
        out(JSON.stringify(data, null, 2));
        return BATON_EXIT_CODES.COMPLETED;
      }

      const text = getStringFlag(flags, "text") ?? "";
      if (!text.trim()) {
        throw new Error('memory add requires --text "...".');
      }
      const topic = getStringFlag(flags, "topic");
      const data = await apiRequest<unknown>(baseUrl, token, basePath, {
        method: "POST",
        body: { text, ...(topic ? { topic } : {}) },
        fetchImpl: fetchFn,
      });
      out(JSON.stringify(data, null, 2));
      return BATON_EXIT_CODES.COMPLETED;
    }

    throw new Error(
      `Unknown baton command "${command}". Run \`grokbot-link baton --help\` for usage.`,
    );
  } catch (err) {
    // Quota-blocked dispatches map deterministically to exit code 3
    if (err instanceof BatonApiError && err.code === "quota/blocked") {
      if (asJson) {
        out(
          JSON.stringify(
            {
              status: "failed",
              error: {
                code: "quota/blocked",
                message: sanitizeErrorMessage(err.message),
              },
            },
            null,
            2,
          ),
        );
      } else {
        errOut(`[grokbot-link baton] [quota/blocked] ${sanitizeErrorMessage(err.message)}`);
      }
      return BATON_EXIT_CODES.FAILED_OR_STOPPED;
    }

    errOut(`[grokbot-link baton] ${sanitizeErrorMessage(err)}`);
    return BATON_EXIT_CODES.ERROR;
  }
}
