/*
 * Copyright 2026 euanformoney
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * L4 Opt-In Resilient Pipe-CDP Transport Adapter for grokbot-link.
 *
 * Security-first design:
 * - STRICTLY OPT-IN (disabled by default; never activates unless explicitly enabled).
 * - ZERO TCP debugging ports: never spawns or connects to an unauthenticated localhost
 *   TCP debug port. Strictly bridges Chromium `--remote-debugging-pipe` (inherited
 *   fd 3/4 NUL-framed anonymous pipes) to a `0700`-dir / `0600`-file Unix Domain Socket
 *   via an explicit user opt-in managed launcher helper.
 * - ZERO focus stealing and ZERO unsolicited app restarts: never invokes OS GUI
 *   launchers or kills an active interactive desktop session.
 * - Persistent pooled CDP client with flattened target sessions, a single daemon-scoped
 *   Runtime binding cleaned up via `Runtime.removeBinding` on teardown, overlay target
 *   filtering (`element-pick-overlay.html` ignored), method-signature duck-typed store
 *   probing, `(appVersion, asarSha256)` probe caching, and `SAND_AWAY_PARK` pre-checks.
 */

import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import {
  assertNotForbiddenSecretPath,
  ensurePrivateDir,
  resolveGrokBotAppSupportDir,
  resolveLinkHomeDir,
  writePrivateFileAtomic,
  type PathResolveOptions,
} from "../core/config.js";
import { AppError, sanitizeErrorMessage } from "../core/errors.js";
import { quarantineUntrustedText } from "../core/quarantine.js";
import type {
  DispatchRequest,
  DispatchResult,
  TransportAdapter,
  TransportCapabilityEntry,
} from "./types.js";

// ---------------------------------------------------------------------------
// Constants & Guardrails
// ---------------------------------------------------------------------------

export const L4_PIPE_CDP_OPT_IN_ENV = "GROKBOT_LINK_ENABLE_L4_CDP";
export const L4_PIPE_CDP_SOCKET_ENV = "GROKBOT_LINK_L4_SOCKET";
export const DEFAULT_PIPE_CDP_SOCKET_SUBDIR = "run";
export const DEFAULT_PIPE_CDP_SOCKET_FILENAME = "pipe-cdp.sock";
export const DEFAULT_PROBE_CACHE_SUBDIR = "cache";
export const DEFAULT_PROBE_CACHE_FILENAME = "l4-probe-cache.json";

const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 20_000;
const DEFAULT_DOWNLOAD_MAX_BYTES = 32 * 1024 * 1024;
const HARD_DOWNLOAD_MAX_BYTES = 100 * 1024 * 1024;
const MAX_FRAME_BUFFER_BYTES = 160 * 1024 * 1024;
const BINDING_CLEANUP_TIMEOUT_MS = 2_000;

/**
 * Target URL patterns explicitly ignored during CDP target selection.
 * Prevents overlay windows (such as `element-pick-overlay.html` introduced in
 * Grok Bot 1.11.x) or auxiliary pages from hijacking renderer attachment.
 */
export const OVERLAY_TARGET_PATTERNS: ReadonlyArray<RegExp> = [
  /element-pick-overlay\.html/i,
  /spotlight[-_]?overlay/i,
  /\/overlay(?:\/|\.html|\?|$)/i,
  /^(?:devtools|chrome-extension|chrome|about):/i,
];

const FORBIDDEN_TCP_URI_RE = /^(?:https?|wss?|tcp):\/\//i;
const FORBIDDEN_HOST_PORT_RE = /^(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]):\d+$/i;

// ---------------------------------------------------------------------------
// Exported Interfaces
// ---------------------------------------------------------------------------

export interface CdpTargetInfo {
  targetId: string;
  type: string;
  title: string;
  url: string;
  attached?: boolean;
}

export interface CdpMessage {
  id?: number;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: { code?: number; message: string; data?: unknown };
  sessionId?: string;
}

export interface PipeCdpWireTransport {
  sendFrame(frame: Buffer): void;
  onData(listener: (chunk: Buffer) => void): () => void;
  onClose(listener: (err?: Error) => void): () => void;
  close(): void;
  readonly isOpen: boolean;
}

export interface L4CapabilitySet {
  roster: boolean;
  transcript: boolean;
  send: boolean;
  stop: boolean;
  download: boolean;
  pages: boolean;
  boxPhase: boolean;
  botCrud: boolean;
}

export interface DuckTypedStoreHints {
  anchorSelector: string | null;
  rosterKey?: string | null;
  transcriptKey?: string | null;
  sendJournalKey?: string | null;
  filesKey?: string | null;
  boxPhaseKey?: string | null;
  pagesKey?: string | null;
  hasAccountSlot?: boolean;
}

export interface DuckTypedStoreProbe {
  anchorSelector: string | null;
  capabilities: L4CapabilitySet;
  hints: DuckTypedStoreHints;
  discoveredAt: string;
}

export interface AppFingerprint {
  appVersion: string;
  asarSha256: string;
  cacheKey: string;
  stagedUpdate?: {
    fromVersion?: string | null;
    targetVersion?: string | null;
    phase?: string | null;
  } | null;
}

export interface L4ProbeCacheEntry {
  version: 1;
  fingerprint: AppFingerprint;
  probe: DuckTypedStoreProbe;
  cachedAt: string;
}

export interface BoxPhaseCheckResult {
  phase: string | null;
  awayParked: boolean;
  reason: string | null;
}

export interface L4BotProfile {
  id: string;
  name: string;
  description: string;
  isMain: boolean;
  hidden: boolean;
  running: boolean;
  needsInput: boolean;
  unread: number;
  runningSessionIds: string[];
  lastActivity: string | null;
  preview: string | null;
}

export interface L4StopResult {
  ok: boolean;
  botId: string;
  botName: string;
  stopped: boolean;
  interruptedSessions: number;
}

export interface L4DownloadRequest {
  bot: string;
  remotePath?: string;
  fileKeys?: string[];
  outDir: string;
  maxBytes?: number;
  signal?: AbortSignal;
}

export interface L4DownloadedFile {
  name: string;
  remotePath: string;
  localPath: string;
  bytes: number;
  sha256: string;
}

export interface L4DownloadResult {
  ok: boolean;
  botId: string;
  botName: string;
  savedFiles: L4DownloadedFile[];
  failures: Array<{ remotePath?: string; key?: string; error: string }>;
}

export interface L4PagesRequest {
  action?: "list" | "read" | "export_markdown";
  bot?: string;
  pageId?: string;
  outFile?: string;
  signal?: AbortSignal;
}

export interface L4PageSummary {
  id: string;
  title: string;
  botId?: string | null;
  pinned?: boolean;
  updatedAt?: string | null;
}

export interface L4PagesResult {
  ok: boolean;
  action: "list" | "read" | "export_markdown";
  degraded?: boolean;
  reason?: string;
  pages?: L4PageSummary[];
  contentMarkdown?: string;
  quarantinedContent?: string;
  quarantineNonce?: string;
  securityFlags?: string[];
  savedPath?: string;
}

export interface L4CreateBotInput {
  name: string;
  description?: string;
  shape?: string;
  color?: string;
  systemPrompt?: string;
  signal?: AbortSignal;
}

export interface L4UpdateBotInput {
  bot: string;
  name?: string;
  description?: string;
  shape?: string;
  color?: string;
  systemPrompt?: string;
  signal?: AbortSignal;
}

export interface L4DeleteBotInput {
  bot: string;
  /** Required exact bot name confirmation for destructive deletion. */
  confirmName: string;
  signal?: AbortSignal;
}

export interface L4BotLifecycleResult {
  ok: boolean;
  action: "create" | "update" | "delete";
  bot: {
    id: string;
    name: string;
    description?: string;
    isMain?: boolean;
    hidden?: boolean;
    running?: boolean;
  };
  transportUsed: "l4-pipe-cdp";
}

export interface ManagedLauncherOptions {
  /** Must be explicitly true to acknowledge opt-in Pipe-CDP activation. */
  optInConfirmed: boolean;
  /** Must be explicitly true (or enabled via env) to launch. */
  enabled?: boolean;
  socketPath?: string;
  appBinaryPath?: string;
  extraArgs?: string[];
  pathOptions?: PathResolveOptions;
  /** Optional pre-created fd 3/4 streams (used for deterministic testing). */
  pipeStreams?: { writeToApp: Writable; readFromApp: Readable };
}

export interface L4PipeCdpOptions {
  /**
   * Explicit opt-in flag. Defaults to `false` unless `GROKBOT_LINK_ENABLE_L4_CDP=1`.
   */
  enabled?: boolean;
  socketPath?: string;
  pathOptions?: PathResolveOptions;
  appBinaryPath?: string;
  appAsarPath?: string;
  connectTimeoutMs?: number;
  requestTimeoutMs?: number;
  /** Skip POSIX socket permission check (only for synthetic tests / non-POSIX). */
  skipSocketPermissionCheck?: boolean;
  /** Dependency-injection hook for custom wire transport in tests. */
  transportFactory?: () => Promise<PipeCdpWireTransport>;
  /** Dependency-injection hook for deterministic app fingerprinting in tests. */
  fingerprintProvider?: () => Promise<AppFingerprint>;
}

// ---------------------------------------------------------------------------
// Path & Opt-In Resolution
// ---------------------------------------------------------------------------

export function isL4PipeCdpOptedIn(
  explicitEnabled?: boolean,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (typeof explicitEnabled === "boolean") {
    return explicitEnabled;
  }
  const raw = env[L4_PIPE_CDP_OPT_IN_ENV]?.trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes";
}

export function resolvePipeCdpSocketPath(
  options?: PathResolveOptions & { socketPath?: string },
): string {
  const env = options?.env ?? process.env;
  const candidate =
    options?.socketPath?.trim() ||
    env[L4_PIPE_CDP_SOCKET_ENV]?.trim() ||
    path.join(
      resolveLinkHomeDir(options),
      DEFAULT_PIPE_CDP_SOCKET_SUBDIR,
      DEFAULT_PIPE_CDP_SOCKET_FILENAME,
    );

  assertSafeUnixSocketTarget(candidate);
  return candidate;
}

export function resolveProbeCachePath(options?: PathResolveOptions): string {
  const cachePath = path.join(
    resolveLinkHomeDir(options),
    DEFAULT_PROBE_CACHE_SUBDIR,
    DEFAULT_PROBE_CACHE_FILENAME,
  );
  assertNotForbiddenSecretPath(cachePath);
  return cachePath;
}

export function resolveDefaultGrokBotBinaryPath(
  platform: NodeJS.Platform = process.platform,
): string | null {
  if (platform === "darwin") {
    return "/Applications/Grok Bot.app/Contents/MacOS/Grok Bot";
  }
  if (platform === "linux") {
    return "/opt/Grok Bot/grok-bot";
  }
  return null;
}

export function resolveDefaultGrokBotAsarPath(
  platform: NodeJS.Platform = process.platform,
): string | null {
  if (platform === "darwin") {
    return "/Applications/Grok Bot.app/Contents/Resources/app.asar";
  }
  if (platform === "linux") {
    return "/opt/Grok Bot/resources/app.asar";
  }
  return null;
}

/**
 * Ensures the L4 transport target is strictly a local Unix Domain Socket
 * (or Windows named pipe) and NEVER an unauthenticated TCP host/port URI.
 */
export function assertSafeUnixSocketTarget(socketPath: string): void {
  if (!socketPath || typeof socketPath !== "string") {
    throw new AppError(400, "api/bad-request", "L4 Pipe-CDP socket path is required.");
  }
  const trimmed = socketPath.trim();
  if (FORBIDDEN_TCP_URI_RE.test(trimmed) || FORBIDDEN_HOST_PORT_RE.test(trimmed)) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "L4 Pipe-CDP strictly forbids TCP debug endpoints. Use a 0600 Unix Domain Socket bridged to --remote-debugging-pipe.",
    );
  }
  assertNotForbiddenSecretPath(trimmed);
}

/**
 * Verifies that the Unix socket directory is `0700` (or stricter) and the socket
 * itself is a real owner-only `0600` socket (not a symlink or world/group-accessible).
 */
export function verifyPipeSocketSecurity(socketPath: string): void {
  assertSafeUnixSocketTarget(socketPath);
  if (process.platform === "win32") {
    return;
  }

  const dir = path.dirname(socketPath);
  let dirStat: fs.Stats;
  try {
    dirStat = fs.lstatSync(dir);
  } catch {
    throw new AppError(
      503,
      "transport/unavailable",
      "L4 Pipe-CDP socket directory does not exist. Start the opt-in managed pipe launcher first.",
    );
  }

  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "L4 Pipe-CDP socket parent directory must be a real non-symlink directory.",
    );
  }

  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  if (uid !== null && dirStat.uid !== uid) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "L4 Pipe-CDP socket directory must be owned by the current user.",
    );
  }

  if ((dirStat.mode & 0o077) !== 0) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "L4 Pipe-CDP socket directory permissions are too permissive; expected 0700.",
    );
  }

  let sockStat: fs.Stats;
  try {
    sockStat = fs.lstatSync(socketPath);
  } catch {
    throw new AppError(
      503,
      "transport/unavailable",
      "L4 Pipe-CDP Unix socket is not present. Start the opt-in managed pipe launcher first.",
    );
  }

  if (sockStat.isSymbolicLink() || !sockStat.isSocket()) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "L4 Pipe-CDP socket path must be a real Unix Domain Socket (non-symlink).",
    );
  }

  if (uid !== null && sockStat.uid !== uid) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "L4 Pipe-CDP Unix socket must be owned by the current user.",
    );
  }

  if ((sockStat.mode & 0o077) !== 0) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "L4 Pipe-CDP Unix socket permissions are too permissive; expected 0600.",
    );
  }
}

// ---------------------------------------------------------------------------
// NUL-Delimited (`\0`) Pipe-CDP Framing
// ---------------------------------------------------------------------------

const NUL_BYTE = Buffer.from([0x00]);

export function encodePipeCdpFrame(message: CdpMessage | Record<string, unknown>): Buffer {
  const payload = Buffer.from(JSON.stringify(message), "utf8");
  return Buffer.concat([payload, NUL_BYTE]);
}

export class PipeCdpFrameDecoder {
  private chunks: Buffer[] = [];
  private totalBytes = 0;

  push(chunk: Buffer, onMessage: (msg: CdpMessage) => void): void {
    if (chunk.length === 0) return;
    if (this.totalBytes + chunk.length > MAX_FRAME_BUFFER_BYTES) {
      this.reset();
      throw new AppError(
        413,
        "api/payload-too-large",
        "Pipe-CDP frame exceeded maximum safe buffer size.",
      );
    }

    this.chunks.push(chunk);
    this.totalBytes += chunk.length;

    let combined = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks, this.totalBytes);
    let offset = 0;

    while (offset < combined.length) {
      const nulIndex = combined.indexOf(0x00, offset);
      if (nulIndex === -1) break;

      const slice = combined.subarray(offset, nulIndex);
      offset = nulIndex + 1;
      if (slice.length === 0) continue;

      const raw = slice.toString("utf8").trim();
      if (!raw) continue;

      try {
        const parsed = JSON.parse(raw) as CdpMessage;
        if (parsed && typeof parsed === "object") {
          onMessage(parsed);
        }
      } catch {
        // Ignore malformed frame fragments safely without crashing the bridge
      }
    }

    if (offset > 0) {
      if (offset >= combined.length) {
        this.chunks = [];
        this.totalBytes = 0;
      } else {
        const remainder = Buffer.from(combined.subarray(offset));
        this.chunks = [remainder];
        this.totalBytes = remainder.length;
      }
    }
  }

  reset(): void {
    this.chunks = [];
    this.totalBytes = 0;
  }
}

// ---------------------------------------------------------------------------
// Target Filtering (Overlay Exclusion)
// ---------------------------------------------------------------------------

export function isIgnoredOverlayTarget(target: Pick<CdpTargetInfo, "type" | "url">): boolean {
  if (!target || target.type !== "page") {
    return true;
  }
  const url = (target.url ?? "").trim();
  if (!url) {
    return true;
  }
  for (const pattern of OVERLAY_TARGET_PATTERNS) {
    if (pattern.test(url)) {
      return true;
    }
  }
  return false;
}

export function rankCandidateTargets(targets: CdpTargetInfo[]): CdpTargetInfo[] {
  const eligible = targets.filter((t) => !isIgnoredOverlayTarget(t));
  const rendererMain: CdpTargetInfo[] = [];
  const asarPages: CdpTargetInfo[] = [];
  const others: CdpTargetInfo[] = [];

  for (const t of eligible) {
    if (/\/renderer\/index\.html/i.test(t.url)) {
      rendererMain.push(t);
    } else if (/app\.asar/i.test(t.url)) {
      asarPages.push(t);
    } else {
      others.push(t);
    }
  }

  return [...rendererMain, ...asarPages, ...others];
}

// ---------------------------------------------------------------------------
// Managed Opt-In Pipe-CDP -> 0600 Unix Socket Bridge
// ---------------------------------------------------------------------------

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === "EPERM";
  }
}

function readActiveDesktopPid(pathOptions?: PathResolveOptions): number | null {
  const appSupportDir = resolveGrokBotAppSupportDir(pathOptions);
  const statusFile = path.join(appSupportDir, "desktop-status.json");
  assertNotForbiddenSecretPath(statusFile);
  if (!fs.existsSync(statusFile)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(statusFile, "utf8")) as {
      pid?: unknown;
    };
    const pid = typeof parsed.pid === "number" ? parsed.pid : null;
    return pid !== null && isPidAlive(pid) ? pid : null;
  } catch {
    return null;
  }
}

function readLocalMainBotId(pathOptions?: PathResolveOptions): string | null {
  const appSupportDir = resolveGrokBotAppSupportDir(pathOptions);
  const mountFile = path.join(appSupportDir, "desktop-mount.json");
  assertNotForbiddenSecretPath(mountFile);
  if (!fs.existsSync(mountFile)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(mountFile, "utf8")) as {
      agentId?: unknown;
      isMainBot?: unknown;
    };
    if (typeof parsed.agentId === "string" && parsed.agentId.trim()) {
      return parsed.agentId.trim();
    }
    return null;
  } catch {
    return null;
  }
}

interface BridgeClientState {
  socket: net.Socket;
  decoder: PipeCdpFrameDecoder;
}

/**
 * Bridges Chromium's inherited fd 3/4 `--remote-debugging-pipe` anonymous streams
 * to a local `0700`-directory / `0600`-file Unix Domain Socket with zero TCP ports.
 *
 * Multiplexes CDP request IDs safely across concurrent local clients and fans out
 * CDP events without opening any network interface.
 */
export class PipeCdpSocketBridge {
  readonly socketPath: string;
  private server: net.Server | null = null;
  private child: ChildProcess | null = null;
  private writeToApp: Writable | null = null;
  private readFromApp: Readable | null = null;
  private appDecoder = new PipeCdpFrameDecoder();
  private clients = new Set<BridgeClientState>();
  private nextUpstreamId = 1;
  private inflight = new Map<
    number,
    { client: BridgeClientState; clientMsgId: number }
  >();
  private closed = false;

  constructor(socketPath: string) {
    assertSafeUnixSocketTarget(socketPath);
    this.socketPath = socketPath;
  }

  get isRunning(): boolean {
    return !this.closed && this.server !== null;
  }

  get childPid(): number | null {
    return this.child?.pid ?? null;
  }

  async startWithStreams(streams: {
    writeToApp: Writable;
    readFromApp: Readable;
    child?: ChildProcess | null;
  }): Promise<void> {
    if (this.server) return;
    this.closed = false;
    this.writeToApp = streams.writeToApp;
    this.readFromApp = streams.readFromApp;
    this.child = streams.child ?? null;

    const dir = path.dirname(this.socketPath);
    ensurePrivateDir(dir);

    if (process.platform !== "win32" && fs.existsSync(this.socketPath)) {
      const st = fs.lstatSync(this.socketPath);
      if (st.isSymbolicLink() || !st.isSocket()) {
        throw new AppError(
          403,
          "api/action-not-permitted",
          "Refusing to remove non-socket file at L4 Pipe-CDP socket path.",
        );
      }
      fs.unlinkSync(this.socketPath);
    }

    this.readFromApp.on("data", (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      try {
        this.appDecoder.push(buf, (msg) => this.handleAppMessage(msg));
      } catch {
        // Ignore oversized/corrupt frames safely
      }
    });

    this.readFromApp.on("close", () => {
      void this.close();
    });

    this.server = net.createServer((socket) => this.handleClientConnection(socket));

    await new Promise<void>((resolve, reject) => {
      const srv = this.server!;
      const onError = (err: Error) => {
        srv.removeListener("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        srv.removeListener("error", onError);
        if (process.platform !== "win32") {
          try {
            fs.chmodSync(this.socketPath, 0o600);
          } catch (chmodErr) {
            reject(chmodErr);
            return;
          }
        }
        resolve();
      };
      srv.once("error", onError);
      srv.once("listening", onListening);
      srv.listen(this.socketPath);
    });
  }

  private handleClientConnection(socket: net.Socket): void {
    const client: BridgeClientState = {
      socket,
      decoder: new PipeCdpFrameDecoder(),
    };
    this.clients.add(client);

    socket.on("data", (chunk: Buffer) => {
      try {
        client.decoder.push(chunk, (msg) => this.forwardClientMessage(client, msg));
      } catch {
        socket.destroy();
      }
    });

    const cleanup = () => {
      this.clients.delete(client);
      client.decoder.reset();
      for (const [upstreamId, entry] of this.inflight.entries()) {
        if (entry.client === client) {
          this.inflight.delete(upstreamId);
        }
      }
    };

    socket.on("close", cleanup);
    socket.on("error", cleanup);
  }

  private forwardClientMessage(client: BridgeClientState, msg: CdpMessage): void {
    if (!this.writeToApp || this.writeToApp.destroyed || this.closed) {
      return;
    }

    if (typeof msg.id === "number") {
      const upstreamId = this.nextUpstreamId++;
      this.inflight.set(upstreamId, { client, clientMsgId: msg.id });
      const rewritten: CdpMessage = { ...msg, id: upstreamId };
      this.writeToApp.write(encodePipeCdpFrame(rewritten));
      return;
    }

    this.writeToApp.write(encodePipeCdpFrame(msg));
  }

  private handleAppMessage(msg: CdpMessage): void {
    if (typeof msg.id === "number") {
      const target = this.inflight.get(msg.id);
      if (!target) return;
      this.inflight.delete(msg.id);
      if (!target.client.socket.destroyed) {
        const restored: CdpMessage = { ...msg, id: target.clientMsgId };
        target.client.socket.write(encodePipeCdpFrame(restored));
      }
      return;
    }

    // Event broadcast to all active local clients
    const frame = encodePipeCdpFrame(msg);
    for (const client of this.clients) {
      if (!client.socket.destroyed) {
        client.socket.write(frame);
      }
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    for (const client of this.clients) {
      try {
        client.socket.destroy();
      } catch {
        // Ignore teardown socket errors
      }
    }
    this.clients.clear();
    this.inflight.clear();
    this.appDecoder.reset();

    const srv = this.server;
    this.server = null;
    if (srv) {
      await new Promise<void>((resolve) => {
        srv.close(() => resolve());
      });
    }

    if (process.platform !== "win32" && fs.existsSync(this.socketPath)) {
      try {
        const st = fs.lstatSync(this.socketPath);
        if (st.isSocket()) {
          fs.unlinkSync(this.socketPath);
        }
      } catch {
        // Ignore cleanup errors
      }
    }

    if (this.child && !this.child.killed) {
      try {
        this.child.kill("SIGTERM");
      } catch {
        // Ignore child signal errors
      }
    }
    this.child = null;
    this.writeToApp = null;
    this.readFromApp = null;
  }
}

/**
 * Explicit opt-in managed launcher helper that spawns Grok Bot directly with
 * `--remote-debugging-pipe` (fd 3/4 anonymous pipe) and bridges it to a `0600`
 * Unix Domain Socket inside a `0700` directory.
 *
 * Hard safety invariants:
 * - Requires explicit `optInConfirmed: true` AND `enabled: true` (or opt-in env).
 * - Rejects any `--remote-debugging-port` flag in `extraArgs`.
 * - Refuses to kill or restart an already-running interactive Grok Bot session.
 * - Never invokes OS GUI launchers or steals focus.
 */
export async function launchManagedPipeBridge(
  options: ManagedLauncherOptions,
): Promise<PipeCdpSocketBridge> {
  if (!options.optInConfirmed) {
    throw new AppError(
      403,
      "api/action-not-permitted",
      "L4 Pipe-CDP managed launcher requires explicit optInConfirmed: true.",
    );
  }
  if (!isL4PipeCdpOptedIn(options.enabled, options.pathOptions?.env)) {
    throw new AppError(
      503,
      "transport/unavailable",
      `L4 Pipe-CDP is disabled by default. Opt in via enabled: true or ${L4_PIPE_CDP_OPT_IN_ENV}=1.`,
    );
  }

  const extraArgs = options.extraArgs ?? [];
  for (const arg of extraArgs) {
    if (/remote-debugging-port/i.test(arg)) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        "TCP remote debugging port arguments are strictly forbidden. L4 uses --remote-debugging-pipe only.",
      );
    }
  }

  const socketPath = resolvePipeCdpSocketPath({
    ...options.pathOptions,
    socketPath: options.socketPath,
  });

  const bridge = new PipeCdpSocketBridge(socketPath);

  if (options.pipeStreams) {
    await bridge.startWithStreams({
      writeToApp: options.pipeStreams.writeToApp,
      readFromApp: options.pipeStreams.readFromApp,
    });
    return bridge;
  }

  const activePid = readActiveDesktopPid(options.pathOptions);
  if (activePid !== null) {
    throw new AppError(
      409,
      "transport/unavailable",
      "An active Grok Bot desktop session is already running. Close it manually before launching the opt-in managed Pipe-CDP bridge — grokbot-link never kills or steals focus from an active session.",
    );
  }

  const binaryPath =
    options.appBinaryPath?.trim() || resolveDefaultGrokBotBinaryPath();
  if (!binaryPath || !fs.existsSync(binaryPath)) {
    throw new AppError(
      503,
      "transport/unavailable",
      "Grok Bot executable binary was not found for managed Pipe-CDP launch.",
    );
  }

  const spawnArgs = ["--remote-debugging-pipe", ...extraArgs];
  const child = spawn(binaryPath, spawnArgs, {
    stdio: ["ignore", "pipe", "pipe", "pipe", "pipe"],
    detached: false,
    windowsHide: true,
  });

  const fd3 = child.stdio[3] as Writable | null;
  const fd4 = child.stdio[4] as Readable | null;
  if (!fd3 || !fd4) {
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
    throw new AppError(
      500,
      "internal/error",
      "Failed to inherit fd 3/4 anonymous pipes for Chromium --remote-debugging-pipe.",
    );
  }

  await bridge.startWithStreams({
    writeToApp: fd3,
    readFromApp: fd4,
    child,
  });
  return bridge;
}

/**
 * Generates a background service template (macOS launchd plist or Linux systemd unit)
 * for users who explicitly opt into running the Pipe-CDP bridge without TCP ports.
 */
export function generateManagedPipeLauncherSpec(options?: {
  platform?: "darwin" | "linux";
  socketPath?: string;
  nodePath?: string;
  cliPath?: string;
  pathOptions?: PathResolveOptions;
}): { platform: "darwin" | "linux"; filename: string; content: string } {
  const platform =
    options?.platform ?? (process.platform === "darwin" ? "darwin" : "linux");
  const socketPath = resolvePipeCdpSocketPath({
    ...options?.pathOptions,
    socketPath: options?.socketPath,
  });
  const nodePath = options?.nodePath ?? process.execPath;
  const cliPath = options?.cliPath ?? "grokbot-link";

  if (platform === "darwin") {
    const content = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.github.euanformoney.grokbot-link.pipe-cdp</string>
  <key>ProgramArguments</key>
  <array>
    <string>${nodePath}</string>
    <string>${cliPath}</string>
    <string>serve</string>
    <string>--enable-l4-pipe-cdp</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>${L4_PIPE_CDP_OPT_IN_ENV}</key>
    <string>1</string>
    <key>${L4_PIPE_CDP_SOCKET_ENV}</key>
    <string>${socketPath}</string>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
  <key>RunAtLoad</key>
  <false/>
</dict>
</plist>
`;
    return {
      platform: "darwin",
      filename: "io.github.euanformoney.grokbot-link.pipe-cdp.plist",
      content,
    };
  }

  const content = `[Unit]
Description=grokbot-link Opt-In Pipe-CDP Unix Socket Bridge
After=graphical-session.target

[Service]
Type=simple
Environment=${L4_PIPE_CDP_OPT_IN_ENV}=1
Environment=${L4_PIPE_CDP_SOCKET_ENV}=${socketPath}
ExecStart=${nodePath} ${cliPath} serve --enable-l4-pipe-cdp
UMask=0077
Restart=on-failure

[Install]
WantedBy=default.target
`;
  return {
    platform: "linux",
    filename: "grokbot-link-pipe-cdp.service",
    content,
  };
}

// ---------------------------------------------------------------------------
// App Fingerprint & (appVersion, asarSha256) Probe Cache
// ---------------------------------------------------------------------------

interface AsarHashMemo {
  asarPath: string;
  mtimeMs: number;
  size: number;
  sha256: string;
}

let lastAsarHashMemo: AsarHashMemo | null = null;

async function computeFileSha256(filePath: string): Promise<string> {
  assertNotForbiddenSecretPath(filePath);
  return new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function readVersionFromInfoPlist(asarPath: string): string | null {
  const plistPath = path.resolve(path.dirname(asarPath), "..", "Info.plist");
  assertNotForbiddenSecretPath(plistPath);
  if (!fs.existsSync(plistPath)) return null;
  try {
    const text = fs.readFileSync(plistPath, "utf8");
    const match =
      /<key>CFBundleShortVersionString<\/key>\s*<string>([^<]+)<\/string>/i.exec(
        text,
      );
    return match?.[1]?.trim() || null;
  } catch {
    return null;
  }
}

export async function computeAppFingerprint(options?: {
  pathOptions?: PathResolveOptions;
  appAsarPath?: string;
}): Promise<AppFingerprint> {
  const appSupportDir = resolveGrokBotAppSupportDir(options?.pathOptions);
  const statusPath = path.join(appSupportDir, "desktop-status.json");
  const markerPath = path.join(appSupportDir, "sand-update-apply-marker.json");
  assertNotForbiddenSecretPath(statusPath);
  assertNotForbiddenSecretPath(markerPath);

  let appVersion = "unknown";
  if (fs.existsSync(statusPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(statusPath, "utf8")) as {
        appVersion?: unknown;
      };
      if (typeof parsed.appVersion === "string" && parsed.appVersion.trim()) {
        appVersion = parsed.appVersion.trim();
      }
    } catch {
      // Ignore malformed status file
    }
  }

  let stagedUpdate: AppFingerprint["stagedUpdate"] = null;
  if (fs.existsSync(markerPath)) {
    try {
      const marker = JSON.parse(fs.readFileSync(markerPath, "utf8")) as {
        fromVersion?: unknown;
        targetVersion?: unknown;
        phase?: unknown;
      };
      stagedUpdate = {
        fromVersion:
          typeof marker.fromVersion === "string" ? marker.fromVersion : null,
        targetVersion:
          typeof marker.targetVersion === "string" ? marker.targetVersion : null,
        phase: typeof marker.phase === "string" ? marker.phase : null,
      };
    } catch {
      // Ignore malformed update marker
    }
  }

  const asarPath =
    options?.appAsarPath?.trim() || resolveDefaultGrokBotAsarPath();
  let asarSha256 = "no-asar";

  if (asarPath && fs.existsSync(asarPath)) {
    try {
      const st = fs.statSync(asarPath);
      if (st.isFile()) {
        if (
          lastAsarHashMemo &&
          lastAsarHashMemo.asarPath === asarPath &&
          lastAsarHashMemo.mtimeMs === st.mtimeMs &&
          lastAsarHashMemo.size === st.size
        ) {
          asarSha256 = lastAsarHashMemo.sha256;
        } else {
          asarSha256 = await computeFileSha256(asarPath);
          lastAsarHashMemo = {
            asarPath,
            mtimeMs: st.mtimeMs,
            size: st.size,
            sha256: asarSha256,
          };
        }
        if (appVersion === "unknown") {
          const plistVer = readVersionFromInfoPlist(asarPath);
          if (plistVer) appVersion = plistVer;
        }
      }
    } catch {
      asarSha256 = "unreadable-asar";
    }
  }

  return {
    appVersion,
    asarSha256,
    cacheKey: `${appVersion}:${asarSha256}`,
    stagedUpdate,
  };
}

interface ProbeCacheFileDoc {
  version: 1;
  entries: Record<string, L4ProbeCacheEntry>;
}

export function loadProbeCacheEntry(
  cacheKey: string,
  pathOptions?: PathResolveOptions,
): L4ProbeCacheEntry | null {
  const filePath = resolveProbeCachePath(pathOptions);
  if (!fs.existsSync(filePath)) return null;
  try {
    const doc = JSON.parse(fs.readFileSync(filePath, "utf8")) as ProbeCacheFileDoc;
    if (!doc || doc.version !== 1 || !doc.entries || typeof doc.entries !== "object") {
      return null;
    }
    return doc.entries[cacheKey] ?? null;
  } catch {
    return null;
  }
}

export function saveProbeCacheEntry(
  entry: L4ProbeCacheEntry,
  pathOptions?: PathResolveOptions,
): void {
  const filePath = resolveProbeCachePath(pathOptions);
  let doc: ProbeCacheFileDoc = { version: 1, entries: {} };
  if (fs.existsSync(filePath)) {
    try {
      const existing = JSON.parse(
        fs.readFileSync(filePath, "utf8"),
      ) as ProbeCacheFileDoc;
      if (
        existing &&
        existing.version === 1 &&
        existing.entries &&
        typeof existing.entries === "object"
      ) {
        doc = existing;
      }
    } catch {
      doc = { version: 1, entries: {} };
    }
  }

  // Keep cache bounded to the latest 12 (appVersion, asarSha256) pairs
  const keys = Object.keys(doc.entries);
  if (keys.length >= 12 && !(entry.fingerprint.cacheKey in doc.entries)) {
    keys.sort((a, b) =>
      (doc.entries[a]?.cachedAt ?? "").localeCompare(
        doc.entries[b]?.cachedAt ?? "",
      ),
    );
    for (const staleKey of keys.slice(0, keys.length - 11)) {
      delete doc.entries[staleKey];
    }
  }

  doc.entries[entry.fingerprint.cacheKey] = entry;
  writePrivateFileAtomic(filePath, `${JSON.stringify(doc, null, 2)}\n`);
}

// ---------------------------------------------------------------------------
// Persistent Pooled Pipe-CDP Client + Single Daemon-Scoped Binding
// ---------------------------------------------------------------------------

function createUnixSocketTransport(
  socketPath: string,
  connectTimeoutMs: number,
  skipPermissionCheck: boolean,
): Promise<PipeCdpWireTransport> {
  if (!skipPermissionCheck) {
    verifyPipeSocketSecurity(socketPath);
  } else {
    assertSafeUnixSocketTarget(socketPath);
  }

  return new Promise<PipeCdpWireTransport>((resolve, reject) => {
    const socket = net.createConnection({ path: socketPath });
    let settled = false;
    let isOpen = false;
    const dataListeners = new Set<(chunk: Buffer) => void>();
    const closeListeners = new Set<(err?: Error) => void>();

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(
        new AppError(
          503,
          "transport/unavailable",
          "Timed out connecting to L4 Pipe-CDP Unix Domain Socket.",
        ),
      );
    }, connectTimeoutMs);

    socket.once("connect", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      isOpen = true;

      const transport: PipeCdpWireTransport = {
        sendFrame(frame: Buffer): void {
          if (!isOpen || socket.destroyed) {
            throw new AppError(
              503,
              "transport/unavailable",
              "L4 Pipe-CDP Unix socket is closed.",
            );
          }
          socket.write(frame);
        },
        onData(listener: (chunk: Buffer) => void): () => void {
          dataListeners.add(listener);
          return () => dataListeners.delete(listener);
        },
        onClose(listener: (err?: Error) => void): () => void {
          closeListeners.add(listener);
          return () => closeListeners.delete(listener);
        },
        close(): void {
          isOpen = false;
          if (!socket.destroyed) {
            socket.end();
            socket.destroy();
          }
        },
        get isOpen(): boolean {
          return isOpen && !socket.destroyed;
        },
      };

      resolve(transport);
    });

    socket.on("data", (chunk: Buffer) => {
      for (const listener of dataListeners) {
        listener(chunk);
      }
    });

    const emitClose = (err?: Error) => {
      isOpen = false;
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(
          new AppError(
            503,
            "transport/unavailable",
            `Unable to connect to L4 Pipe-CDP Unix socket: ${sanitizeErrorMessage(err ?? "connection failed")}`,
          ),
        );
        return;
      }
      for (const listener of closeListeners) {
        listener(err);
      }
    };

    socket.on("error", (err) => emitClose(err));
    socket.on("close", () => emitClose());
  });
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
  cleanupAbort?: () => void;
}

export class PooledPipeCdpClient {
  private readonly socketPath: string;
  private readonly connectTimeoutMs: number;
  private readonly requestTimeoutMs: number;
  private readonly skipSocketPermissionCheck: boolean;
  private readonly transportFactory?: () => Promise<PipeCdpWireTransport>;

  private transport: PipeCdpWireTransport | null = null;
  private unsubData: (() => void) | null = null;
  private unsubClose: (() => void) | null = null;
  private decoder = new PipeCdpFrameDecoder();
  private connectInflight: Promise<void> | null = null;

  private nextId = 1;
  private pending = new Map<number, PendingRpc>();

  private activeTargetId: string | null = null;
  private activeSessionId: string | null = null;
  private attachInflight: Promise<string> | null = null;

  /** Single daemon-scoped Runtime binding reused across all subscriptions. */
  readonly daemonBindingName: string;
  private bindingInstalledOnSession: string | null = null;
  private bindingSubscribers = new Map<string, Set<(data: unknown) => void>>();

  constructor(options: {
    socketPath: string;
    connectTimeoutMs?: number;
    requestTimeoutMs?: number;
    skipSocketPermissionCheck?: boolean;
    transportFactory?: () => Promise<PipeCdpWireTransport>;
    daemonId?: string;
  }) {
    this.socketPath = options.socketPath;
    this.connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.skipSocketPermissionCheck = options.skipSocketPermissionCheck ?? false;
    this.transportFactory = options.transportFactory;
    const suffix = options.daemonId ?? crypto.randomBytes(6).toString("hex");
    this.daemonBindingName = `__grokbot_link_daemon_${suffix}`;
  }

  get isConnected(): boolean {
    return this.transport?.isOpen === true;
  }

  get currentTargetId(): string | null {
    return this.activeTargetId;
  }

  get currentSessionId(): string | null {
    return this.activeSessionId;
  }

  get hasActiveBinding(): boolean {
    return (
      this.bindingInstalledOnSession !== null &&
      this.bindingInstalledOnSession === this.activeSessionId
    );
  }

  async ensureConnected(): Promise<void> {
    if (this.transport?.isOpen) return;
    if (this.connectInflight) {
      await this.connectInflight;
      return;
    }

    this.connectInflight = (async () => {
      const wire = this.transportFactory
        ? await this.transportFactory()
        : await createUnixSocketTransport(
            this.socketPath,
            this.connectTimeoutMs,
            this.skipSocketPermissionCheck,
          );

      this.transport = wire;
      this.decoder.reset();

      this.unsubData = wire.onData((chunk) => {
        try {
          this.decoder.push(chunk, (msg) => this.handleIncomingMessage(msg));
        } catch (err) {
          this.handleDisconnect(err instanceof Error ? err : new Error(String(err)));
        }
      });

      this.unsubClose = wire.onClose((err) => {
        this.handleDisconnect(err);
      });
    })();

    try {
      await this.connectInflight;
    } finally {
      this.connectInflight = null;
    }
  }

  private handleDisconnect(err?: Error): void {
    if (this.unsubData) {
      this.unsubData();
      this.unsubData = null;
    }
    if (this.unsubClose) {
      this.unsubClose();
      this.unsubClose = null;
    }
    this.transport = null;
    this.activeTargetId = null;
    this.activeSessionId = null;
    this.bindingInstalledOnSession = null;
    this.decoder.reset();

    const reason = err
      ? `L4 Pipe-CDP disconnected: ${sanitizeErrorMessage(err)}`
      : "L4 Pipe-CDP connection closed.";
    for (const [id, req] of this.pending.entries()) {
      clearTimeout(req.timer);
      req.cleanupAbort?.();
      req.reject(new AppError(503, "transport/unavailable", reason));
      this.pending.delete(id);
    }
  }

  private handleIncomingMessage(msg: CdpMessage): void {
    if (typeof msg.id === "number") {
      const req = this.pending.get(msg.id);
      if (!req) return;
      this.pending.delete(msg.id);
      clearTimeout(req.timer);
      req.cleanupAbort?.();

      if (msg.error) {
        req.reject(
          new AppError(
            502,
            "transport/unavailable",
            `CDP error: ${sanitizeErrorMessage(msg.error.message)}`,
          ),
        );
      } else {
        req.resolve(msg.result);
      }
      return;
    }

    // Handle CDP events
    if (msg.method === "Target.detachedFromTarget") {
      const detachedSession = msg.params?.sessionId;
      if (detachedSession && detachedSession === this.activeSessionId) {
        this.activeSessionId = null;
        this.activeTargetId = null;
        this.bindingInstalledOnSession = null;
      }
      return;
    }

    if (msg.method === "Target.targetDestroyed") {
      const destroyedTarget = msg.params?.targetId;
      if (destroyedTarget && destroyedTarget === this.activeTargetId) {
        this.activeSessionId = null;
        this.activeTargetId = null;
        this.bindingInstalledOnSession = null;
      }
      return;
    }

    if (msg.method === "Runtime.bindingCalled") {
      const name = msg.params?.name;
      const payload = msg.params?.payload;
      if (name !== this.daemonBindingName || typeof payload !== "string") {
        return;
      }
      let parsed: { channel?: string; data?: unknown } = {
        channel: "*",
        data: payload,
      };
      try {
        const obj = JSON.parse(payload) as { channel?: unknown; data?: unknown };
        if (obj && typeof obj === "object" && typeof obj.channel === "string") {
          parsed = { channel: obj.channel, data: obj.data };
        }
      } catch {
        // Keep raw string payload under wildcard channel
      }

      const channel = parsed.channel ?? "*";
      const exactSubs = this.bindingSubscribers.get(channel);
      if (exactSubs) {
        for (const cb of exactSubs) {
          try {
            cb(parsed.data);
          } catch {
            // Isolate subscriber callback errors
          }
        }
      }
      const wildcardSubs = this.bindingSubscribers.get("*");
      if (wildcardSubs && channel !== "*") {
        for (const cb of wildcardSubs) {
          try {
            cb(parsed);
          } catch {
            // Isolate wildcard callback errors
          }
        }
      }
    }
  }

  async send<T = unknown>(
    method: string,
    params: Record<string, unknown> = {},
    options?: { sessionId?: string; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<T> {
    if (options?.signal?.aborted) {
      throw new AppError(499, "api/cancelled", "L4 Pipe-CDP request was cancelled.");
    }
    await this.ensureConnected();
    if (!this.transport?.isOpen) {
      throw new AppError(503, "transport/unavailable", "L4 Pipe-CDP socket is not connected.");
    }

    const id = this.nextId++;
    const timeoutMs = options?.timeoutMs ?? this.requestTimeoutMs;
    const message: CdpMessage = {
      id,
      method,
      params,
      ...(options?.sessionId ? { sessionId: options.sessionId } : {}),
    };

    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        const entry = this.pending.get(id);
        if (!entry) return;
        this.pending.delete(id);
        entry.cleanupAbort?.();
        reject(
          new AppError(
            504,
            "transport/unavailable",
            `L4 Pipe-CDP command "${method}" timed out after ${timeoutMs}ms.`,
          ),
        );
      }, timeoutMs);

      let cleanupAbort: (() => void) | undefined;
      if (options?.signal) {
        const onAbort = () => {
          const entry = this.pending.get(id);
          if (!entry) return;
          this.pending.delete(id);
          clearTimeout(entry.timer);
          reject(new AppError(499, "api/cancelled", `L4 Pipe-CDP command "${method}" cancelled.`));
        };
        options.signal.addEventListener("abort", onAbort, { once: true });
        cleanupAbort = () => options.signal?.removeEventListener("abort", onAbort);
      }

      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        timer,
        cleanupAbort,
      });

      try {
        this.transport!.sendFrame(encodePipeCdpFrame(message));
      } catch (err) {
        this.pending.delete(id);
        clearTimeout(timer);
        cleanupAbort?.();
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async listTargets(signal?: AbortSignal): Promise<CdpTargetInfo[]> {
    const res = await this.send<{ targetInfos?: CdpTargetInfo[] }>(
      "Target.getTargets",
      {},
      { signal },
    );
    return Array.isArray(res?.targetInfos) ? res.targetInfos : [];
  }

  /**
   * Selects the main Grok Bot page target (strictly ignoring overlay windows like
   * `element-pick-overlay.html`), attaches a persistent flattened session, and reuses it.
   */
  async ensureMainSession(signal?: AbortSignal): Promise<string> {
    if (this.activeSessionId && this.transport?.isOpen) {
      return this.activeSessionId;
    }
    if (this.attachInflight) {
      return this.attachInflight;
    }

    this.attachInflight = (async () => {
      const targets = await this.listTargets(signal);
      const candidates = rankCandidateTargets(targets);
      if (candidates.length === 0) {
        throw new AppError(
          503,
          "transport/unavailable",
          "No eligible Grok Bot main page target found on Pipe-CDP (overlay targets are excluded).",
        );
      }

      let bestTarget: CdpTargetInfo | null = null;
      let bestSessionId: string | null = null;
      let bestScore = -1;

      for (const candidate of candidates.slice(0, 6)) {
        let candidateSessionId: string | null = null;
        try {
          const attached = await this.send<{ sessionId?: string }>(
            "Target.attachToTarget",
            { targetId: candidate.targetId, flatten: true },
            { signal, timeoutMs: 4_000 },
          );
          if (!attached?.sessionId) continue;
          candidateSessionId = attached.sessionId;

          const score = await this.probeTargetReadinessScore(
            candidateSessionId,
            signal,
          );
          if (score > bestScore) {
            if (bestSessionId) {
              await this.send(
                "Target.detachFromTarget",
                { sessionId: bestSessionId },
                { timeoutMs: 2_000 },
              ).catch(() => {});
            }
            bestScore = score;
            bestTarget = candidate;
            bestSessionId = candidateSessionId;
            candidateSessionId = null;
          }
          if (bestScore >= 1000) {
            break;
          }
        } catch {
          // Candidate unreachable or closed — proceed to next candidate
        } finally {
          if (candidateSessionId) {
            await this.send(
              "Target.detachFromTarget",
              { sessionId: candidateSessionId },
              { timeoutMs: 2_000 },
            ).catch(() => {});
          }
        }
      }

      if (!bestTarget || !bestSessionId) {
        throw new AppError(
          503,
          "transport/unavailable",
          "Failed to attach to a ready Grok Bot renderer window over Pipe-CDP.",
        );
      }

      this.activeTargetId = bestTarget.targetId;
      this.activeSessionId = bestSessionId;
      return bestSessionId;
    })();

    try {
      return await this.attachInflight;
    } finally {
      this.attachInflight = null;
    }
  }

  private async probeTargetReadinessScore(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<number> {
    const expr = `(() => {
      try {
        const href = String((typeof location !== "undefined" && location.href) || "");
        if (/element-pick-overlay\\.html|spotlight[-_]?overlay/i.test(href)) return -1;
        const agentNodes = document.querySelectorAll("[data-agent-id]").length;
        const buttons = document.querySelectorAll("button").length;
        const hasReact = Array.from(document.querySelectorAll("[data-agent-id], main, button, #root > *"))
          .slice(0, 8)
          .some((el) => Object.keys(el).some((k) => k.startsWith("__reactFiber") || k.startsWith("__reactInternalInstance")));
        return (agentNodes > 0 ? 1000 : 0) + (hasReact ? 100 : 0) + Math.min(buttons, 50);
      } catch {
        return -1;
      }
    })()`;

    const res = await this.evaluateOnSession<number>(sessionId, expr, {
      signal,
      timeoutMs: 3_000,
    });
    return typeof res === "number" ? res : -1;
  }

  async evaluateOnSession<T = unknown>(
    sessionId: string,
    expression: string,
    options?: { timeoutMs?: number; signal?: AbortSignal },
  ): Promise<T> {
    const r = await this.send<{
      result?: { value?: T };
      exceptionDetails?: {
        text?: string;
        exception?: { description?: string; value?: unknown };
      };
    }>(
      "Runtime.evaluate",
      {
        expression,
        awaitPromise: true,
        returnByValue: true,
      },
      {
        sessionId,
        timeoutMs: options?.timeoutMs,
        signal: options?.signal,
      },
    );

    if (r?.exceptionDetails) {
      const desc =
        r.exceptionDetails.exception?.description ||
        (typeof r.exceptionDetails.exception?.value === "string"
          ? r.exceptionDetails.exception.value
          : null) ||
        r.exceptionDetails.text ||
        "Renderer evaluation error";
      throw new AppError(502, "transport/unavailable", sanitizeErrorMessage(desc));
    }

    return r?.result?.value as T;
  }

  async evaluate<T = unknown>(
    expression: string,
    options?: { timeoutMs?: number; signal?: AbortSignal },
  ): Promise<T> {
    const sessionId = await this.ensureMainSession(options?.signal);
    return this.evaluateOnSession<T>(sessionId, expression, options);
  }

  async callFunction<T = unknown>(
    fnSource: string,
    args: unknown[],
    options?: { timeoutMs?: number; signal?: AbortSignal },
  ): Promise<T> {
    return this.evaluate<T>(`(${fnSource})(...${JSON.stringify(args)})`, options);
  }

  /**
   * Installs at most ONE daemon-scoped Runtime binding on the attached session
   * (eliminating per-call binding leaks) and registers a channel listener.
   */
  async subscribeDaemonBinding(
    channel: string,
    handler: (data: unknown) => void,
    signal?: AbortSignal,
  ): Promise<() => void> {
    const sessionId = await this.ensureMainSession(signal);

    if (this.bindingInstalledOnSession !== sessionId) {
      await this.send("Runtime.enable", {}, { sessionId, signal });
      await this.send(
        "Runtime.addBinding",
        { name: this.daemonBindingName },
        { sessionId, signal },
      );
      this.bindingInstalledOnSession = sessionId;
    }

    let bucket = this.bindingSubscribers.get(channel);
    if (!bucket) {
      bucket = new Set();
      this.bindingSubscribers.set(channel, bucket);
    }
    bucket.add(handler);

    return () => {
      const set = this.bindingSubscribers.get(channel);
      if (set) {
        set.delete(handler);
        if (set.size === 0) {
          this.bindingSubscribers.delete(channel);
        }
      }
    };
  }

  /**
   * Explicitly removes the single daemon-scoped Runtime binding via
   * `Runtime.removeBinding` and tears down any page-side cleanup hooks.
   */
  async removeDaemonBinding(): Promise<void> {
    const sessionId = this.bindingInstalledOnSession;
    this.bindingSubscribers.clear();
    if (!sessionId || !this.transport?.isOpen) {
      this.bindingInstalledOnSession = null;
      return;
    }

    try {
      await this.evaluateOnSession(
        sessionId,
        `(() => {
          try {
            if (typeof window.__grokbotLinkTeardown === "function") {
              window.__grokbotLinkTeardown();
              delete window.__grokbotLinkTeardown;
            }
          } catch {}
          return true;
        })()`,
        { timeoutMs: BINDING_CLEANUP_TIMEOUT_MS },
      ).catch(() => {});

      await this.send(
        "Runtime.removeBinding",
        { name: this.daemonBindingName },
        { sessionId, timeoutMs: BINDING_CLEANUP_TIMEOUT_MS },
      );
    } finally {
      this.bindingInstalledOnSession = null;
    }
  }

  async close(): Promise<void> {
    const sessionId = this.activeSessionId;
    if (this.transport?.isOpen) {
      await this.removeDaemonBinding().catch(() => {});
      if (sessionId) {
        await this.send(
          "Target.detachFromTarget",
          { sessionId },
          { timeoutMs: BINDING_CLEANUP_TIMEOUT_MS },
        ).catch(() => {});
      }
    }

    const wire = this.transport;
    this.handleDisconnect();
    if (wire) {
      try {
        wire.close();
      } catch {
        // Ignore wire close error
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Page-Side Duck-Typed Store Discovery (Zero Hardcoded Brittle Paths)
// ---------------------------------------------------------------------------

/**
 * Builds the page-side duck-typed store resolver script.
 * Walks React fiber trees from multiple resilient DOM anchors and discovers
 * internal capabilities strictly by behavioral method signatures rather than
 * hardcoded CSS classes or brittle store names.
 */
function buildDuckTypedLibrarySource(hints?: DuckTypedStoreHints | null): string {
  const hintJson = JSON.stringify(hints ?? {});
  return `
    const __HINTS = ${hintJson};
    const __KNOWN_PHASES = new Set(["settled", "connecting", "waking", "creating", "following", "asleep", "away"]);

    const __getAnchorNodes = () => {
      const selectors = [];
      if (__HINTS && typeof __HINTS.anchorSelector === "string" && __HINTS.anchorSelector) {
        selectors.push(__HINTS.anchorSelector);
      }
      for (const s of ["[data-agent-id]", "main", "[role='main']", "[role='navigation']", "[role='listbox']", "button", "#root > *"]) {
        if (!selectors.includes(s)) selectors.push(s);
      }
      const found = [];
      for (const sel of selectors) {
        try {
          const el = document.querySelector(sel);
          if (el) found.push({ selector: sel, el });
        } catch {}
      }
      if (document.body && document.body.firstElementChild) {
        found.push({ selector: "body > *", el: document.body.firstElementChild });
      }
      return found;
    };

    const __isRosterStore = (obj) =>
      !!(obj && typeof obj === "object" && (
        (typeof obj.createAgent === "function" && typeof obj.updateAgent === "function") ||
        (typeof obj.interruptAgentRun === "function" && obj.snapshots && typeof obj.snapshots.get === "function")
      ));

    const __isTranscriptStore = (obj) =>
      !!(obj && typeof obj === "object" && typeof obj.snapshotsFor === "function" && typeof obj.observeEntries === "function");

    const __isSendJournalStore = (obj) =>
      !!(obj && typeof obj === "object" && typeof obj.sendPrompt === "function");

    const __isFilesStore = (obj) =>
      !!(obj && typeof obj === "object" && typeof obj.readAttachmentBytes === "function");

    const __isBoxPhaseStore = (obj) => {
      if (!obj || typeof obj !== "object" || !obj.snapshots || typeof obj.snapshots.get !== "function") return false;
      try {
        const val = obj.snapshots.get();
        if (typeof val === "string") return __KNOWN_PHASES.has(val);
        if (val && typeof val === "object") {
          if (typeof val.phase === "string" && __KNOWN_PHASES.has(val.phase)) return true;
          if (typeof val.sandBoxBlockReason === "string") return true;
        }
      } catch {}
      return false;
    };

    const __hasPagesShape = (snap) => {
      if (!snap || typeof snap !== "object") return false;
      if (Array.isArray(snap.pages)) return true;
      if (snap.pagesById && typeof snap.pagesById.values === "function") return true;
      if (Array.isArray(snap.documents)) return true;
      return false;
    };

    const __isPagesStore = (obj) => {
      if (!obj || typeof obj !== "object") return false;
      if (typeof obj.listPages === "function" || typeof obj.getPage === "function" || typeof obj.readPage === "function") return true;
      if (obj.snapshots && typeof obj.snapshots.get === "function") {
        try { return __hasPagesShape(obj.snapshots.get()); } catch { return false; }
      }
      return false;
    };

    const __discoverStores = () => {
      const discovered = {
        anchorSelector: null,
        roster: null,
        transcript: null,
        sendJournal: null,
        files: null,
        boxPhase: null,
        pages: null,
        accountSlot: null,
        hints: {
          anchorSelector: null,
          rosterKey: null,
          transcriptKey: null,
          sendJournalKey: null,
          filesKey: null,
          boxPhaseKey: null,
          pagesKey: null,
          hasAccountSlot: false,
        },
      };

      const seen = new WeakSet();
      const inspectObject = (root, selector, depth) => {
        if (!root || typeof root !== "object" || seen.has(root)) return;
        seen.add(root);

        if (!discovered.accountSlot && typeof root.accountSlot === "string" && root.accountSlot.length > 0) {
          discovered.accountSlot = root.accountSlot;
          discovered.hints.hasAccountSlot = true;
          if (!discovered.anchorSelector) discovered.anchorSelector = selector;
        }

        const checkCandidate = (cand, keyName) => {
          if (!cand || typeof cand !== "object") return;
          if (!discovered.roster && __isRosterStore(cand)) {
            discovered.roster = cand;
            discovered.hints.rosterKey = keyName;
            if (!discovered.anchorSelector) discovered.anchorSelector = selector;
          }
          if (!discovered.transcript && __isTranscriptStore(cand)) {
            discovered.transcript = cand;
            discovered.hints.transcriptKey = keyName;
            if (!discovered.anchorSelector) discovered.anchorSelector = selector;
          }
          if (!discovered.sendJournal && __isSendJournalStore(cand)) {
            discovered.sendJournal = cand;
            discovered.hints.sendJournalKey = keyName;
            if (!discovered.anchorSelector) discovered.anchorSelector = selector;
          }
          if (!discovered.files && __isFilesStore(cand)) {
            discovered.files = cand;
            discovered.hints.filesKey = keyName;
            if (!discovered.anchorSelector) discovered.anchorSelector = selector;
          }
          if (!discovered.boxPhase && __isBoxPhaseStore(cand)) {
            discovered.boxPhase = cand;
            discovered.hints.boxPhaseKey = keyName;
            if (!discovered.anchorSelector) discovered.anchorSelector = selector;
          }
          if (!discovered.pages && __isPagesStore(cand)) {
            discovered.pages = cand;
            discovered.hints.pagesKey = keyName;
            if (!discovered.anchorSelector) discovered.anchorSelector = selector;
          }
        };

        checkCandidate(root, null);

        if (depth <= 0) return;

        // Fast-path hinted keys first before scanning remaining keys
        const hintKeys = [
          __HINTS.rosterKey,
          __HINTS.transcriptKey,
          __HINTS.sendJournalKey,
          __HINTS.filesKey,
          __HINTS.boxPhaseKey,
          __HINTS.pagesKey,
        ].filter((k) => typeof k === "string" && k);

        let ownKeys = [];
        try { ownKeys = Object.keys(root); } catch { ownKeys = []; }
        const orderedKeys = [...new Set([...hintKeys, ...ownKeys])];

        for (const k of orderedKeys) {
          if (k.startsWith("_")) continue;
          let child;
          try { child = root[k]; } catch { continue; }
          if (!child || typeof child !== "object") continue;
          checkCandidate(child, k);
          if (depth > 1) inspectObject(child, selector, depth - 1);
        }
      };

      for (const { selector, el } of __getAnchorNodes()) {
        let fiberKey = null;
        try {
          fiberKey = Object.keys(el).find((k) => k.startsWith("__reactFiber") || k.startsWith("__reactInternalInstance")) || null;
        } catch {}
        for (let f = fiberKey ? el[fiberKey] : null; f; f = f.return) {
          const val = f.memoizedProps && f.memoizedProps.value;
          if (val && typeof val === "object") {
            inspectObject(val, selector, 2);
          }
        }
        if (discovered.roster && discovered.transcript && discovered.files && discovered.boxPhase && discovered.accountSlot) {
          break;
        }
      }

      if (!discovered.files && typeof window !== "undefined" && window.desktop && window.desktop.local && typeof window.desktop.local.readAttachmentBytes === "function") {
        discovered.files = window.desktop.local;
        discovered.hints.filesKey = "window.desktop.local";
      }

      discovered.hints.anchorSelector = discovered.anchorSelector;
      return discovered;
    };

    const __formatPageError = (e) => {
      const f = e && e.failure;
      if (f && f.code === "sand-box-blocked" && /PARK/i.test(String(f.sandBoxBlockReason || ""))) {
        return { code: "SAND_AWAY_PARK", message: "Grok Bot cloud computer is away-parked (" + f.sandBoxBlockReason + ")." };
      }
      if (f && f.code) {
        return { code: String(f.code), message: String(f.code) + (e.message && e.message !== f.code ? ": " + e.message : "") };
      }
      return { code: "PAGE_ERROR", message: String((e && e.message) || e) };
    };

    const __readBoxPhase = (stores) => {
      if (!stores.boxPhase || !stores.boxPhase.snapshots || typeof stores.boxPhase.snapshots.get !== "function") {
        return { phase: null, awayParked: false, reason: null };
      }
      try {
        const raw = stores.boxPhase.snapshots.get();
        if (typeof raw === "string") {
          return {
            phase: raw,
            awayParked: raw === "away",
            reason: raw === "away" ? "SAND_AWAY_PARK" : null,
          };
        }
        if (raw && typeof raw === "object") {
          const phase = typeof raw.phase === "string" ? raw.phase : (typeof raw.status === "string" ? raw.status : null);
          const blockReason = typeof raw.sandBoxBlockReason === "string" ? raw.sandBoxBlockReason : null;
          const awayParked = phase === "away" || (blockReason !== null && /PARK/i.test(blockReason));
          return {
            phase,
            awayParked,
            reason: blockReason || (awayParked ? "SAND_AWAY_PARK" : null),
          };
        }
      } catch {}
      return { phase: null, awayParked: false, reason: null };
    };

    const __listRosterRows = (roster) => {
      if (!roster || !roster.snapshots || typeof roster.snapshots.get !== "function") return [];
      const snap = roster.snapshots.get();
      if (snap && snap.agents && Array.isArray(snap.agents.rows)) {
        return snap.agents.rows;
      }
      if (snap && snap.agentsById && typeof snap.agentsById.values === "function") {
        return Array.from(snap.agentsById.values());
      }
      if (Array.isArray(snap && snap.rows)) {
        return snap.rows;
      }
      return [];
    };

    const __rowById = (roster, id) => {
      if (!roster || !roster.snapshots || typeof roster.snapshots.get !== "function") return null;
      const snap = roster.snapshots.get();
      if (snap && snap.agentsById && typeof snap.agentsById.get === "function") {
        return snap.agentsById.get(id) || null;
      }
      return __listRosterRows(roster).find((r) => r && r.id === id) || null;
    };

    const __toBotProfile = (r) => ({
      id: String(r.id),
      name: String(r.name || ""),
      description: String(r.description || ""),
      isMain: Boolean(r.isMainBot || r.isMain || r.botType === "main"),
      hidden: Boolean(r.isHiddenFromSidebar),
      running: Boolean(r.isRunning || r.isRunningTurn || r.isComposingMessage),
      needsInput: r.awaitingUserResponse != null,
      unread: typeof r.unreadCount === "number" ? r.unreadCount : 0,
      runningSessionIds: Array.isArray(r.runningSessionIds) ? r.runningSessionIds.map(String) : [],
      lastActivity: typeof r.lastActivityAt === "number" && r.lastActivityAt > 0 ? new Date(r.lastActivityAt).toISOString() : null,
      preview: typeof r.lastMessagePreview === "string" ? r.lastMessagePreview : null,
    });
  `;
}

// ---------------------------------------------------------------------------
// File Write Helpers (Safe Exclusive Write, Zero Overwrite)
// ---------------------------------------------------------------------------

function sanitizeFilename(rawName: string): string {
  const base = path.basename(rawName || "download.bin").replace(
    /[\x00-\x1f/\\<>:"|?*]/g,
    "_",
  );
  if (!base || base === "." || base === "..") {
    return "download.bin";
  }
  return base;
}

async function writeExclusiveFile(
  outDir: string,
  rawName: string,
  data: Buffer,
): Promise<string> {
  assertNotForbiddenSecretPath(outDir);
  await fsp.mkdir(outDir, { recursive: true });

  const safeName = sanitizeFilename(rawName);
  const ext = path.extname(safeName);
  const stem = safeName.slice(0, safeName.length - ext.length) || "file";

  for (let n = 0; n < 10_000; n++) {
    const candidateName = n === 0 ? safeName : `${stem} (${n})${ext}`;
    const targetPath = path.join(outDir, candidateName);
    assertNotForbiddenSecretPath(targetPath);

    try {
      const fh = await fsp.open(targetPath, "wx", 0o600);
      try {
        await fh.writeFile(data);
      } finally {
        await fh.close();
      }
      return targetPath;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
        continue;
      }
      throw err;
    }
  }

  throw new AppError(500, "internal/error", "Could not allocate unique download filename.");
}

// ---------------------------------------------------------------------------
// L4 Opt-In Resilient Pipe-CDP Transport Adapter
// ---------------------------------------------------------------------------

export class L4PipeCdpAdapter implements TransportAdapter {
  readonly kind = "l4-pipe-cdp" as const;
  readonly label = "Opt-In Resilient Pipe-CDP";

  private readonly enabled: boolean;
  private readonly socketPath: string;
  private readonly pathOptions?: PathResolveOptions;
  private readonly appAsarPath?: string;
  private readonly fingerprintProvider?: () => Promise<AppFingerprint>;
  private readonly client: PooledPipeCdpClient;

  private activeProbe: DuckTypedStoreProbe | null = null;
  private activeFingerprint: AppFingerprint | null = null;
  private readonly runToBotMap = new Map<string, string>();

  constructor(options: L4PipeCdpOptions = {}) {
    this.pathOptions = options.pathOptions;
    this.enabled = isL4PipeCdpOptedIn(options.enabled, options.pathOptions?.env);
    this.socketPath = resolvePipeCdpSocketPath({
      ...options.pathOptions,
      socketPath: options.socketPath,
    });
    this.appAsarPath = options.appAsarPath;
    this.fingerprintProvider = options.fingerprintProvider;
    this.client = new PooledPipeCdpClient({
      socketPath: this.socketPath,
      connectTimeoutMs: options.connectTimeoutMs,
      requestTimeoutMs: options.requestTimeoutMs,
      skipSocketPermissionCheck: options.skipSocketPermissionCheck,
      transportFactory: options.transportFactory,
    });
  }

  get isEnabled(): boolean {
    return this.enabled;
  }

  get configuredSocketPath(): string {
    return this.socketPath;
  }

  get pooledClient(): PooledPipeCdpClient {
    return this.client;
  }

  private assertEnabled(): void {
    if (!this.enabled) {
      throw new AppError(
        503,
        "transport/unavailable",
        `L4 Pipe-CDP transport is strictly opt-in and disabled by default. Enable explicitly via ${L4_PIPE_CDP_OPT_IN_ENV}=1 or enabled: true.`,
      );
    }
  }

  private async getFingerprint(): Promise<AppFingerprint> {
    if (this.fingerprintProvider) {
      return this.fingerprintProvider();
    }
    return computeAppFingerprint({
      pathOptions: this.pathOptions,
      appAsarPath: this.appAsarPath,
    });
  }

  /**
   * Probes renderer capabilities via duck-typed method signatures and caches
   * hints under `(appVersion, asarSha256)` so Electron updates auto-invalidate stale probes.
   */
  async probeStores(options?: {
    forceRefresh?: boolean;
    signal?: AbortSignal;
  }): Promise<{ fingerprint: AppFingerprint; probe: DuckTypedStoreProbe; fromCache: boolean }> {
    this.assertEnabled();
    const fingerprint = await this.getFingerprint();

    if (
      !options?.forceRefresh &&
      this.activeProbe &&
      this.activeFingerprint?.cacheKey === fingerprint.cacheKey
    ) {
      return { fingerprint, probe: this.activeProbe, fromCache: true };
    }

    const cachedEntry = !options?.forceRefresh
      ? loadProbeCacheEntry(fingerprint.cacheKey, this.pathOptions)
      : null;

    const hints = cachedEntry?.probe.hints ?? null;
    const lib = buildDuckTypedLibrarySource(hints);
    const expr = `(() => {
      ${lib}
      const s = __discoverStores();
      const cap = {
        roster: Boolean(s.roster),
        transcript: Boolean(s.transcript),
        send: Boolean(s.sendJournal),
        stop: Boolean(s.roster && typeof s.roster.interruptAgentRun === "function"),
        download: Boolean(s.files && s.accountSlot),
        pages: Boolean(s.pages),
        boxPhase: Boolean(s.boxPhase),
        botCrud: Boolean(
          s.roster &&
          typeof s.roster.createAgent === "function" &&
          typeof s.roster.updateAgent === "function" &&
          typeof s.roster.deleteAgents === "function"
        ),
      };
      return {
        anchorSelector: s.anchorSelector,
        capabilities: cap,
        hints: s.hints,
        discoveredAt: new Date().toISOString(),
      };
    })()`;

    const probe = await this.client.evaluate<DuckTypedStoreProbe>(expr, {
      signal: options?.signal,
    });

    this.activeFingerprint = fingerprint;
    this.activeProbe = probe;

    saveProbeCacheEntry(
      {
        version: 1,
        fingerprint,
        probe,
        cachedAt: new Date().toISOString(),
      },
      this.pathOptions,
    );

    return { fingerprint, probe, fromCache: Boolean(cachedEntry) };
  }

  private async getCurrentHints(signal?: AbortSignal): Promise<DuckTypedStoreHints | null> {
    if (this.activeProbe) {
      return this.activeProbe.hints;
    }
    const { probe } = await this.probeStores({ signal });
    return probe.hints;
  }

  async probe(): Promise<TransportCapabilityEntry> {
    if (!this.enabled) {
      return {
        transport: "l4-pipe-cdp",
        available: false,
        configured: false,
        status: "unconfigured",
        reason: `L4 Pipe-CDP is strictly opt-in and disabled by default (set ${L4_PIPE_CDP_OPT_IN_ENV}=1 and launch the managed 0600 Unix socket bridge to enable).`,
        capabilities: [],
        zeroFocusSteal: true,
        survivesAwayPark: false,
        openDebugPorts: 0,
      };
    }

    try {
      const { fingerprint, probe } = await this.probeStores();
      const boxPhase = await this.getBoxPhase();
      const capabilities: string[] = [];
      if (probe.capabilities.roster) capabilities.push("list_bots");
      if (probe.capabilities.stop) capabilities.push("stop_live");
      if (probe.capabilities.download) capabilities.push("download_attachments");
      if (probe.capabilities.pages) capabilities.push("read_pages");
      if (probe.capabilities.botCrud) capabilities.push("bot_crud");
      if (probe.capabilities.send) capabilities.push("send_live");

      const notes: string[] = [];
      if (boxPhase.awayParked) {
        notes.push("SAND_AWAY_PARK active (cloud-computer writes unavailable until awake)");
      }
      if (fingerprint.stagedUpdate?.targetVersion) {
        notes.push(
          `Squirrel update staged (${fingerprint.stagedUpdate.fromVersion ?? fingerprint.appVersion} -> ${fingerprint.stagedUpdate.targetVersion})`,
        );
      }

      const healthy = capabilities.length > 0;
      return {
        transport: "l4-pipe-cdp",
        available: healthy,
        configured: true,
        status: !healthy ? "unavailable" : boxPhase.awayParked ? "degraded" : "ready",
        reason: notes.length > 0 ? notes.join("; ") : undefined,
        capabilities,
        zeroFocusSteal: true,
        survivesAwayPark: false,
        openDebugPorts: 0,
      };
    } catch (err) {
      return {
        transport: "l4-pipe-cdp",
        available: false,
        configured: true,
        status: "unavailable",
        reason: sanitizeErrorMessage(err),
        capabilities: [],
        zeroFocusSteal: true,
        survivesAwayPark: false,
        openDebugPorts: 0,
      };
    }
  }

  /**
   * Non-invasive `SAND_AWAY_PARK` pre-check.
   */
  async getBoxPhase(signal?: AbortSignal): Promise<BoxPhaseCheckResult> {
    this.assertEnabled();
    const hints = this.activeProbe?.hints ?? null;
    const lib = buildDuckTypedLibrarySource(hints);
    const expr = `(() => {
      ${lib}
      const s = __discoverStores();
      return __readBoxPhase(s);
    })()`;
    const result = await this.client.evaluate<BoxPhaseCheckResult>(expr, { signal });
    return (
      result ?? {
        phase: null,
        awayParked: false,
        reason: null,
      }
    );
  }

  async assertNotAwayParked(operation: string, signal?: AbortSignal): Promise<BoxPhaseCheckResult> {
    const phase = await this.getBoxPhase(signal);
    if (phase.awayParked) {
      throw new AppError(
        503,
        "transport/unavailable",
        `Cannot execute "${operation}" over L4 Pipe-CDP: Grok Bot cloud computer is away-parked (${phase.reason ?? "SAND_AWAY_PARK"}). Use L0/L1/L2 transports or wait until the user next interacts with Grok Bot — grokbot-link never steals focus to unpark.`,
        {
          details: {
            operation,
            phase: phase.phase,
            reason: phase.reason ?? "SAND_AWAY_PARK",
          },
          retryable: false,
        },
      );
    }
    return phase;
  }

  async listBots(signal?: AbortSignal): Promise<L4BotProfile[]> {
    this.assertEnabled();
    const hints = await this.getCurrentHints(signal);
    const lib = buildDuckTypedLibrarySource(hints);
    const expr = `(() => {
      ${lib}
      const s = __discoverStores();
      if (!s.roster) return { error: { code: "NO_ROSTER", message: "Duck-typed roster store unavailable in current app version." } };
      const bots = __listRosterRows(s.roster)
        .filter((r) => r && !r.isGroup)
        .map(__toBotProfile);
      return { value: bots };
    })()`;

    const res = await this.client.evaluate<{
      value?: L4BotProfile[];
      error?: { code: string; message: string };
    }>(expr, { signal });

    if (res?.error) {
      throw new AppError(503, "transport/unavailable", res.error.message);
    }

    const localMainId = readLocalMainBotId(this.pathOptions);
    const bots = Array.isArray(res?.value) ? res.value : [];
    return bots.map((b) => ({
      ...b,
      isMain: b.isMain || (localMainId !== null && b.id === localMainId),
    }));
  }

  private resolveBotFromList(
    bots: L4BotProfile[],
    query: string,
    opts?: { exactOnly?: boolean },
  ): L4BotProfile {
    const trimmed = query.trim();
    const lower = trimmed.toLowerCase();
    const exact = bots.filter(
      (b) => b.id === trimmed || b.name.trim().toLowerCase() === lower,
    );
    if (exact.length === 1) return exact[0];
    if (exact.length > 1) {
      throw new AppError(
        409,
        "api/bad-request",
        `Ambiguous bot reference "${trimmed}" matches multiple bots; specify the exact bot ID.`,
      );
    }
    if (!opts?.exactOnly) {
      const partial = bots.filter((b) =>
        b.name.trim().toLowerCase().startsWith(lower),
      );
      if (partial.length === 1) return partial[0];
    }
    throw new AppError(404, "bot/not-found", `Bot "${trimmed}" not found.`);
  }

  /**
   * Interrupts active running session(s) on a Bot via duck-typed `interruptAgentRun`.
   */
  async stop(botQuery: string, signal?: AbortSignal): Promise<L4StopResult> {
    this.assertEnabled();
    const bots = await this.listBots(signal);
    const bot = this.resolveBotFromList(bots, botQuery);

    const hints = await this.getCurrentHints(signal);
    const lib = buildDuckTypedLibrarySource(hints);
    const fn = `async (botId) => {
      ${lib}
      const s = __discoverStores();
      if (!s.roster || typeof s.roster.interruptAgentRun !== "function") {
        return { error: { code: "CAPABILITY_UNAVAILABLE", message: "Stop capability unavailable in current Grok Bot version." } };
      }
      const row = __rowById(s.roster, botId);
      const isBusy = Boolean(row && (row.isRunning || row.isRunningTurn || row.isComposingMessage));
      if (!isBusy) {
        return { value: { stopped: false, interruptedSessions: 0 } };
      }
      const sessions = Array.isArray(row.runningSessionIds) ? row.runningSessionIds : [];
      try {
        if (sessions.length === 0) {
          await s.roster.interruptAgentRun({ agentId: botId });
          return { value: { stopped: true, interruptedSessions: 1 } };
        }
        await Promise.allSettled(sessions.map((sid) => s.roster.interruptAgentRun({ agentId: botId, sessionId: sid })));
        return { value: { stopped: true, interruptedSessions: sessions.length } };
      } catch (e) {
        return { error: __formatPageError(e) };
      }
    }`;

    const res = await this.client.callFunction<{
      value?: { stopped: boolean; interruptedSessions: number };
      error?: { code: string; message: string };
    }>(fn, [bot.id], { signal });

    if (res?.error) {
      throw new AppError(502, "transport/unavailable", res.error.message);
    }

    return {
      ok: true,
      botId: bot.id,
      botName: bot.name,
      stopped: Boolean(res?.value?.stopped),
      interruptedSessions: res?.value?.interruptedSessions ?? 0,
    };
  }

  /**
   * Downloads cloud sandbox attachment bytes from a Bot using duck-typed
   * `readAttachmentBytes` + `accountSlot`, enforcing `SAND_AWAY_PARK` pre-check,
   * byte limits, secret-path guards, and non-clobbering exclusive writes.
   */
  async download(req: L4DownloadRequest): Promise<L4DownloadResult> {
    this.assertEnabled();
    assertNotForbiddenSecretPath(req.outDir);
    await this.assertNotAwayParked("download", req.signal);

    const bots = await this.listBots(req.signal);
    const bot = this.resolveBotFromList(bots, req.bot);
    const maxBytes = Math.min(
      HARD_DOWNLOAD_MAX_BYTES,
      Math.max(1024, req.maxBytes ?? DEFAULT_DOWNLOAD_MAX_BYTES),
    );

    const hints = await this.getCurrentHints(req.signal);
    const lib = buildDuckTypedLibrarySource(hints);

    const targets: Array<{ remotePath: string; name: string; key?: string }> = [];
    if (req.remotePath && req.remotePath.trim()) {
      const rp = req.remotePath.trim();
      targets.push({ remotePath: rp, name: path.basename(rp) || "attachment.bin" });
    } else {
      // Discover file attachments from transcript via duck-typed transcript store
      const discoverFn = `async (botId, filterKeys) => {
        ${lib}
        const s = __discoverStores();
        if (!s.transcript) return { error: { code: "NO_TRANSCRIPT", message: "Transcript store unavailable." } };
        const release = s.transcript.observeEntries(botId, () => {});
        try {
          const snap = () => s.transcript.snapshotsFor(botId).get();
          if (snap().loadState !== "ready" && typeof s.transcript.load === "function") {
            s.transcript.load(botId);
            const t0 = Date.now();
            while (snap().loadState !== "ready" && Date.now() - t0 < 12000) {
              if (snap().failure) return { error: __formatPageError(snap().failure) };
              await new Promise((r) => setTimeout(r, 150));
            }
          }
          const entries = Array.isArray(snap().entries) ? snap().entries : [];
          const files = [];
          for (const e of entries) {
            if (Array.isArray(filterKeys) && filterKeys.length > 0 && !filterKeys.includes(e.id)) continue;
            if (e.kind === "user-attachment" && typeof e.file_path === "string") {
              files.push({ key: e.id, remotePath: e.file_path, name: e.file_name || e.file_path.split("/").pop() || "file" });
            } else if (e.kind === "send-message" && e.message && e.message.type === "attachment" && typeof e.message.url === "string" && e.message.url.startsWith("file://")) {
              const p = decodeURIComponent(e.message.url.slice(7));
              files.push({ key: e.id, remotePath: p, name: e.message.file_name || p.split("/").pop() || "file" });
            }
          }
          return { value: filterKeys && filterKeys.length > 0 ? files : files.slice(-1) };
        } finally {
          if (typeof release === "function") release();
        }
      }`;

      const discovered = await this.client.callFunction<{
        value?: Array<{ key?: string; remotePath: string; name: string }>;
        error?: { code: string; message: string };
      }>(discoverFn, [bot.id, req.fileKeys ?? null], { signal: req.signal });

      if (discovered?.error) {
        throw new AppError(502, "transport/unavailable", discovered.error.message);
      }
      if (Array.isArray(discovered?.value)) {
        targets.push(...discovered.value);
      }
    }

    if (targets.length === 0) {
      throw new AppError(404, "file/not-found", "No downloadable files found for the specified bot.");
    }

    const readBytesFn = `async (botId, remotePath, limitBytes) => {
      ${lib}
      const s = __discoverStores();
      if (!s.files || !s.accountSlot) {
        return { error: { code: "NO_FILE_READER", message: "Duck-typed attachment reader or accountSlot unavailable in this app version." } };
      }
      try {
        const res = await s.files.readAttachmentBytes({
          path: remotePath,
          agentId: botId,
          maxBytes: limitBytes,
          viewSlot: s.accountSlot,
        });
        if (!res || res.kind !== "bytes" || !res.bytes) {
          return { error: { code: "READ_FAILED", message: "File reader returned non-byte result (" + String(res && res.kind) + ")." } };
        }
        const bytes = res.bytes instanceof Uint8Array ? res.bytes : new Uint8Array(res.bytes);
        if (bytes.length > limitBytes) {
          return { error: { code: "FILE_TOO_LARGE", message: "Attachment exceeds configured maxBytes limit." } };
        }
        let bin = "";
        for (let i = 0; i < bytes.length; i += 0x8000) {
          bin += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + 0x8000)));
        }
        return { value: { base64: btoa(bin), bytes: bytes.length } };
      } catch (e) {
        return { error: __formatPageError(e) };
      }
    }`;

    const savedFiles: L4DownloadedFile[] = [];
    const failures: Array<{ remotePath?: string; key?: string; error: string }> = [];

    for (const item of targets) {
      try {
        const r = await this.client.callFunction<{
          value?: { base64: string; bytes: number };
          error?: { code: string; message: string };
        }>(readBytesFn, [bot.id, item.remotePath, maxBytes], {
          signal: req.signal,
          timeoutMs: 60_000,
        });

        if (r?.error || !r?.value?.base64) {
          failures.push({
            remotePath: item.remotePath,
            key: item.key,
            error: r?.error?.message ?? "Empty attachment response",
          });
          continue;
        }

        const buf = Buffer.from(r.value.base64, "base64");
        if (buf.length > maxBytes) {
          failures.push({
            remotePath: item.remotePath,
            key: item.key,
            error: `Downloaded file (${buf.length} bytes) exceeds maxBytes (${maxBytes}).`,
          });
          continue;
        }

        const localPath = await writeExclusiveFile(req.outDir, item.name, buf);
        const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
        savedFiles.push({
          name: path.basename(localPath),
          remotePath: item.remotePath,
          localPath,
          bytes: buf.length,
          sha256,
        });
      } catch (err) {
        failures.push({
          remotePath: item.remotePath,
          key: item.key,
          error: sanitizeErrorMessage(err),
        });
      }
    }

    return {
      ok: savedFiles.length > 0 && failures.length === 0,
      botId: bot.id,
      botName: bot.name,
      savedFiles,
      failures,
    };
  }

  /**
   * Lists, reads, or exports Grok Bot Library Pages via duck-typed store discovery,
   * quarantining untrusted page content and degrading gracefully if the pages
   * store schema shifts across app updates.
   */
  async readPages(req: L4PagesRequest = {}): Promise<L4PagesResult> {
    this.assertEnabled();
    const action = req.action ?? (req.pageId ? "read" : "list");
    if (req.outFile) {
      assertNotForbiddenSecretPath(req.outFile);
    }

    await this.assertNotAwayParked("readPages", req.signal);

    let botIdFilter: string | null = null;
    if (req.bot) {
      const bots = await this.listBots(req.signal);
      botIdFilter = this.resolveBotFromList(bots, req.bot).id;
    }

    const hints = await this.getCurrentHints(req.signal);
    const lib = buildDuckTypedLibrarySource(hints);
    const fn = `async (op, botId, pageId) => {
      ${lib}
      const s = __discoverStores();
      if (!s.pages) {
        return { degraded: true, reason: "Library pages store not exposed by this Grok Bot renderer version." };
      }
      try {
        if (op === "list") {
          let raw = [];
          if (typeof s.pages.listPages === "function") {
            raw = await s.pages.listPages(botId ? { agentId: botId } : {});
          } else if (s.pages.snapshots && typeof s.pages.snapshots.get === "function") {
            const snap = s.pages.snapshots.get();
            if (Array.isArray(snap && snap.pages)) raw = snap.pages;
            else if (snap && snap.pagesById && typeof snap.pagesById.values === "function") raw = Array.from(snap.pagesById.values());
            else if (Array.isArray(snap && snap.documents)) raw = snap.documents;
          }
          const normalized = (Array.isArray(raw) ? raw : [])
            .filter((p) => p && (!botId || p.agentId === botId || p.botId === botId))
            .map((p) => ({
              id: String(p.id || p.pageId || ""),
              title: String(p.title || p.name || "Untitled Page"),
              botId: p.agentId || p.botId || null,
              pinned: Boolean(p.pinned || p.isPinned),
              updatedAt: typeof p.updatedAt === "number" ? new Date(p.updatedAt).toISOString() : (typeof p.updatedAt === "string" ? p.updatedAt : null),
            }))
            .filter((p) => p.id);
          return { value: { pages: normalized } };
        }

        if (!pageId) {
          return { error: { code: "BAD_REQUEST", message: "pageId is required for read/export_markdown." } };
        }
        let doc = null;
        if (typeof s.pages.readPage === "function") {
          doc = await s.pages.readPage({ pageId, agentId: botId || undefined });
        } else if (typeof s.pages.getPage === "function") {
          doc = await s.pages.getPage(pageId);
        } else if (s.pages.snapshots && typeof s.pages.snapshots.get === "function") {
          const snap = s.pages.snapshots.get();
          if (snap && snap.pagesById && typeof snap.pagesById.get === "function") {
            doc = snap.pagesById.get(pageId) || null;
          } else if (Array.isArray(snap && snap.pages)) {
            doc = snap.pages.find((p) => p && (p.id === pageId || p.pageId === pageId)) || null;
          }
        }
        if (!doc) {
          return { error: { code: "NOT_FOUND", message: "Page not found: " + pageId } };
        }
        const markdown = typeof doc === "string"
          ? doc
          : String(doc.markdown || doc.contentMarkdown || doc.content || doc.body || "");
        return { value: { markdown } };
      } catch (e) {
        return { error: __formatPageError(e) };
      }
    }`;

    const res = await this.client.callFunction<{
      degraded?: boolean;
      reason?: string;
      value?: { pages?: L4PageSummary[]; markdown?: string };
      error?: { code: string; message: string };
    }>(fn, [action, botIdFilter, req.pageId ?? null], { signal: req.signal });

    if (res?.degraded) {
      return {
        ok: false,
        action,
        degraded: true,
        reason: res.reason ?? "Pages capability degraded on current Grok Bot version.",
        pages: [],
      };
    }

    if (res?.error) {
      const status =
        res.error.code === "NOT_FOUND"
          ? 404
          : res.error.code === "BAD_REQUEST"
            ? 400
            : 502;
      throw new AppError(status, "transport/unavailable", res.error.message);
    }

    if (action === "list") {
      return {
        ok: true,
        action,
        pages: res?.value?.pages ?? [],
      };
    }

    const markdown = res?.value?.markdown ?? "";
    const quarantined = quarantineUntrustedText(markdown, {
      source: "grokbot_page",
    });

    let savedPath: string | undefined;
    if (action === "export_markdown" && req.outFile) {
      assertNotForbiddenSecretPath(req.outFile);
      const absOut = path.resolve(req.outFile);
      writePrivateFileAtomic(absOut, quarantined.cleanedText);
      savedPath = absOut;
    }

    return {
      ok: true,
      action,
      contentMarkdown: quarantined.cleanedText,
      quarantinedContent: quarantined.wrappedText,
      quarantineNonce: quarantined.nonce,
      securityFlags: quarantined.securityFlags,
      ...(savedPath ? { savedPath } : {}),
    };
  }

  /**
   * Creates a new Bot via duck-typed `roster.createAgent`.
   */
  async createBot(input: L4CreateBotInput): Promise<L4BotLifecycleResult> {
    this.assertEnabled();
    const name = input.name?.trim();
    if (!name) {
      throw new AppError(400, "api/bad-request", "Bot name is required.");
    }

    const existing = await this.listBots(input.signal).catch(() => []);
    if (existing.some((b) => b.name.trim().toLowerCase() === name.toLowerCase())) {
      throw new AppError(409, "api/bad-request", `A Bot named "${name}" already exists.`);
    }

    const hints = await this.getCurrentHints(input.signal);
    const lib = buildDuckTypedLibrarySource(hints);
    const fn = `async (arg) => {
      ${lib}
      const s = __discoverStores();
      if (!s.roster || typeof s.roster.createAgent !== "function") {
        return { error: { code: "CAPABILITY_UNAVAILABLE", message: "createBot capability unavailable in this Grok Bot version." } };
      }
      try {
        const payload = {
          name: arg.name,
          description: arg.description || "",
          origin: "user",
          isKickstartRequested: false,
          ...(arg.shape ? { avatarShape: arg.shape } : {}),
          ...(arg.color ? { avatarColor: arg.color } : {}),
          ...(arg.systemPrompt ? { instructions: arg.systemPrompt } : {}),
        };
        const res = await s.roster.createAgent(payload);
        const agent = (res && res.agent) || res;
        if (!agent || !agent.id) {
          return { error: { code: "CREATE_FAILED", message: "Renderer returned invalid bot payload after createAgent." } };
        }
        return { value: __toBotProfile(agent) };
      } catch (e) {
        return { error: __formatPageError(e) };
      }
    }`;

    const res = await this.client.callFunction<{
      value?: L4BotProfile;
      error?: { code: string; message: string };
    }>(
      fn,
      [
        {
          name,
          description: input.description?.trim() ?? "",
          shape: input.shape?.trim(),
          color: input.color?.trim(),
          systemPrompt: input.systemPrompt,
        },
      ],
      { signal: input.signal },
    );

    if (res?.error || !res?.value) {
      throw new AppError(
        res?.error?.code === "SAND_AWAY_PARK" ? 503 : 502,
        "transport/unavailable",
        res?.error?.message ?? "Failed to create Bot.",
      );
    }

    return {
      ok: true,
      action: "create",
      bot: {
        id: res.value.id,
        name: res.value.name,
        description: res.value.description,
        isMain: res.value.isMain,
        hidden: res.value.hidden,
        running: res.value.running,
      },
      transportUsed: "l4-pipe-cdp",
    };
  }

  /**
   * Updates an existing Bot via duck-typed `roster.updateAgent` (with `SAND_AWAY_PARK` pre-check).
   */
  async updateBot(input: L4UpdateBotInput): Promise<L4BotLifecycleResult> {
    this.assertEnabled();
    await this.assertNotAwayParked("updateBot", input.signal);

    const bots = await this.listBots(input.signal);
    const current = this.resolveBotFromList(bots, input.bot);

    const nextName = input.name?.trim() || current.name;
    const nextDescription =
      input.description !== undefined ? input.description.trim() : current.description;

    const hints = await this.getCurrentHints(input.signal);
    const lib = buildDuckTypedLibrarySource(hints);
    const fn = `async (arg) => {
      ${lib}
      const s = __discoverStores();
      if (!s.roster || typeof s.roster.updateAgent !== "function") {
        return { error: { code: "CAPABILITY_UNAVAILABLE", message: "updateBot capability unavailable in this Grok Bot version." } };
      }
      const phase = __readBoxPhase(s);
      if (phase.awayParked) {
        return { error: { code: "SAND_AWAY_PARK", message: "Grok Bot cloud computer is away-parked (SAND_AWAY_PARK)." } };
      }
      try {
        const patch = {
          name: arg.name,
          description: arg.description,
          ...(arg.shape ? { avatarShape: arg.shape } : {}),
          ...(arg.color ? { avatarColor: arg.color } : {}),
          ...(arg.systemPrompt ? { instructions: arg.systemPrompt } : {}),
        };
        await s.roster.updateAgent(arg.id, patch);
        const row = __rowById(s.roster, arg.id);
        return { value: row ? __toBotProfile(row) : { id: arg.id, name: arg.name, description: arg.description, isMain: arg.isMain, hidden: false, running: false } };
      } catch (e) {
        return { error: __formatPageError(e) };
      }
    }`;

    const res = await this.client.callFunction<{
      value?: L4BotProfile;
      error?: { code: string; message: string };
    }>(
      fn,
      [
        {
          id: current.id,
          name: nextName,
          description: nextDescription,
          isMain: current.isMain,
          shape: input.shape?.trim(),
          color: input.color?.trim(),
          systemPrompt: input.systemPrompt,
        },
      ],
      { signal: input.signal },
    );

    if (res?.error || !res?.value) {
      throw new AppError(
        res?.error?.code === "SAND_AWAY_PARK" ? 503 : 502,
        "transport/unavailable",
        res?.error?.message ?? "Failed to update Bot.",
      );
    }

    return {
      ok: true,
      action: "update",
      bot: {
        id: res.value.id,
        name: res.value.name,
        description: res.value.description,
        isMain: res.value.isMain,
        hidden: res.value.hidden,
        running: res.value.running,
      },
      transportUsed: "l4-pipe-cdp",
    };
  }

  /**
   * Permanently deletes a Bot.
   *
   * Strict safety protections:
   * - Requires exact `confirmName` matching the target Bot's exact name.
   * - Disallows prefix/fuzzy matching on target lookup.
   * - Protects the Main Bot from deletion (both pre-check and Electron refusal check).
   * - Performs `SAND_AWAY_PARK` pre-check before mutating cloud state.
   */
  async deleteBot(input: L4DeleteBotInput): Promise<L4BotLifecycleResult> {
    this.assertEnabled();

    if (!input.confirmName || !input.confirmName.trim()) {
      throw new AppError(
        400,
        "api/bad-request",
        "Destructive deleteBot requires an explicit confirmName matching the Bot's exact name.",
      );
    }

    const bots = await this.listBots(input.signal);
    const target = this.resolveBotFromList(bots, input.bot, { exactOnly: true });

    if (input.confirmName.trim() !== target.name.trim()) {
      throw new AppError(
        400,
        "api/bad-request",
        `confirmName mismatch: expected exact Bot name "${target.name}".`,
      );
    }

    if (target.isMain) {
      throw new AppError(
        403,
        "api/action-not-permitted",
        `Refusing to delete Main Bot "${target.name}". Select a different Main Bot in Grok Bot before deleting.`,
      );
    }

    await this.assertNotAwayParked("deleteBot", input.signal);

    const hints = await this.getCurrentHints(input.signal);
    const lib = buildDuckTypedLibrarySource(hints);
    const fn = `async (botId) => {
      ${lib}
      const s = __discoverStores();
      if (!s.roster || typeof s.roster.deleteAgents !== "function") {
        return { error: { code: "CAPABILITY_UNAVAILABLE", message: "deleteBot capability unavailable in this Grok Bot version." } };
      }
      const row = __rowById(s.roster, botId);
      if (row && (row.isMainBot || row.isMain || row.botType === "main")) {
        return { error: { code: "MAIN_BOT_PROTECTED", message: "Main Bot cannot be deleted." } };
      }
      const phase = __readBoxPhase(s);
      if (phase.awayParked) {
        return { error: { code: "SAND_AWAY_PARK", message: "Grok Bot cloud computer is away-parked (SAND_AWAY_PARK)." } };
      }
      try {
        const res = await s.roster.deleteAgents([botId]);
        const refused = Array.isArray(res && res.refusedAgentIds) ? res.refusedAgentIds : [];
        const failed = Array.isArray(res && res.failedAgentIds) ? res.failedAgentIds : [];
        if (refused.includes(botId)) {
          return { error: { code: "MAIN_BOT_PROTECTED", message: "Grok Bot refused to delete this Bot (Main Bot protection)." } };
        }
        if (failed.includes(botId)) {
          return { error: { code: "DELETE_FAILED", message: "Grok Bot failed to delete this Bot." } };
        }
        return { value: true };
      } catch (e) {
        return { error: __formatPageError(e) };
      }
    }`;

    const res = await this.client.callFunction<{
      value?: boolean;
      error?: { code: string; message: string };
    }>(fn, [target.id], { signal: input.signal });

    if (res?.error) {
      const status =
        res.error.code === "MAIN_BOT_PROTECTED"
          ? 403
          : res.error.code === "SAND_AWAY_PARK"
            ? 503
            : 502;
      const code =
        res.error.code === "MAIN_BOT_PROTECTED"
          ? "api/action-not-permitted"
          : "transport/unavailable";
      throw new AppError(status, code, res.error.message);
    }

    return {
      ok: true,
      action: "delete",
      bot: {
        id: target.id,
        name: target.name,
        isMain: false,
      },
      transportUsed: "l4-pipe-cdp",
    };
  }

  /**
   * Dispatches a prompt through the duck-typed sendJournal store when L4 is explicitly
   * opted in and selected. Runs `SAND_AWAY_PARK` pre-check first.
   */
  async dispatch(req: DispatchRequest): Promise<DispatchResult> {
    if (!this.enabled) {
      return {
        ok: false,
        runId: req.runId,
        transport: "l4-pipe-cdp",
        deliveryState: "failed",
        error: {
          code: "transport/unavailable",
          message: `L4 Pipe-CDP is strictly opt-in and disabled by default (set ${L4_PIPE_CDP_OPT_IN_ENV}=1).`,
          retryable: false,
        },
      };
    }

    const botRef = req.botId || req.botName;
    if (!botRef) {
      return {
        ok: false,
        runId: req.runId,
        transport: "l4-pipe-cdp",
        deliveryState: "failed",
        error: {
          code: "api/bad-request",
          message: "botId or botName is required for L4 Pipe-CDP dispatch.",
          retryable: false,
        },
      };
    }

    try {
      await this.assertNotAwayParked("dispatch", req.signal);
      const bots = await this.listBots(req.signal);
      const bot = this.resolveBotFromList(bots, botRef);

      const hints = await this.getCurrentHints(req.signal);
      const lib = buildDuckTypedLibrarySource(hints);
      const fn = `async (botId, promptText) => {
        ${lib}
        const s = __discoverStores();
        if (!s.sendJournal || typeof s.sendJournal.sendPrompt !== "function") {
          return { error: { code: "NO_SEND_JOURNAL", message: "Send queue store unavailable in this Grok Bot version." } };
        }
        try {
          let assignedNonce = null;
          await s.sendJournal.sendPrompt({
            agentId: botId,
            prompt: promptText,
            attachments: [],
            onNonceAssigned: (n) => { assignedNonce = (n && n.nonce) || null; },
          });
          return { value: { nonce: assignedNonce } };
        } catch (e) {
          return { error: __formatPageError(e) };
        }
      }`;

      const res = await this.client.callFunction<{
        value?: { nonce: string | null };
        error?: { code: string; message: string };
      }>(fn, [bot.id, req.text.trim()], { signal: req.signal });

      if (res?.error) {
        return {
          ok: false,
          runId: req.runId,
          transport: "l4-pipe-cdp",
          deliveryState: "failed",
          error: {
            code: res.error.code === "SAND_AWAY_PARK" ? "transport/unavailable" : "transport/unavailable",
            message: res.error.message,
            retryable: false,
          },
        };
      }

      this.runToBotMap.set(req.runId, bot.id);
      return {
        ok: true,
        runId: req.runId,
        transport: "l4-pipe-cdp",
        deliveryMode: "transcript-sync",
        deliveryState: "accepted",
        remoteRunUuid: res?.value?.nonce ?? null,
      };
    } catch (err) {
      return {
        ok: false,
        runId: req.runId,
        transport: "l4-pipe-cdp",
        deliveryState: "failed",
        error: {
          code: err instanceof AppError ? err.code : "transport/unavailable",
          message: sanitizeErrorMessage(err),
          retryable: false,
        },
      };
    }
  }

  /**
   * Cancels an in-flight run associated with `runId` (or directly matching a bot ID).
   */
  async cancel(runId: string): Promise<{ ok: boolean; note?: string }> {
    if (!this.enabled) {
      return {
        ok: false,
        note: "L4 Pipe-CDP is disabled by default.",
      };
    }

    const mappedBotId = this.runToBotMap.get(runId) ?? runId;
    try {
      const result = await this.stop(mappedBotId);
      this.runToBotMap.delete(runId);
      return {
        ok: true,
        note: result.stopped
          ? `Interrupted ${result.interruptedSessions} active session(s) for ${result.botName}.`
          : `Bot ${result.botName} was not actively running.`,
      };
    } catch (err) {
      return {
        ok: false,
        note: sanitizeErrorMessage(err),
      };
    }
  }

  /**
   * Tears down the pooled Pipe-CDP client cleanly, ensuring `Runtime.removeBinding`
   * is executed before detaching and closing the Unix Domain Socket.
   */
  async close(): Promise<void> {
    this.runToBotMap.clear();
    await this.client.close();
  }
}

export function createL4PipeCdpAdapter(
  options?: L4PipeCdpOptions,
): L4PipeCdpAdapter {
  return new L4PipeCdpAdapter(options);
}
