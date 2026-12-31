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
 * Ultra-thin, zero-dependency MCP 2025-03-26 JSON-RPC `stdio` bridge for
 * `grokbot-link`.
 *
 * Design invariants:
 * - Thin-proxy mode (default) NEVER imports `node:sqlite`, `db.ts`, `service.ts`,
 *   or `server.ts`, eliminating Node 22/24 `ExperimentalWarning` stderr noise.
 * - Auto-discovers `~/.grokbot-link/api-endpoint.json` (loopback-only) and can
 *   headlessly auto-start the local control plane daemon (`bin/cli.js serve`)
 *   with `stdio: "ignore"` and zero macOS focus stealing.
 * - Supports explicit `--direct` in-process MCP fallback via lazy dynamic
 *   `import("./service.js")` + `import("./mcp-http.js")`.
 */

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_LOCAL_SCOPES,
  TokenAuthManager,
  type AuthPrincipal,
} from "../core/auth.js";
import {
  assertNotForbiddenSecretPath,
  resolveAllPaths,
  writePrivateFileAtomic,
  type PathResolveOptions,
} from "../core/config.js";
import { sanitizeErrorMessage } from "../core/errors.js";
import type {
  GrokbotLinkService,
  GrokbotLinkServiceOptions,
} from "./service.js";

const DEFAULT_CLIENT_TOKEN_FILENAME = "cli-token.txt";
const FALLBACK_CLIENT_AUTH_FILENAME = "client-auth.json";
const DEFAULT_STARTUP_TIMEOUT_MS = 8_000;
const HEALTH_PROBE_TIMEOUT_MS = 1_500;
const LOOPBACK_AUTHORITY_REGEX =
  /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/i;

export interface DiscoveredEndpoint {
  baseUrl: string;
  mcpUrl: string;
  file?: string;
  pid?: number;
  instanceId?: string;
  explicit: boolean;
}

export interface EndpointDiscoveryOptions {
  endpoint?: string;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
  endpointFilePath?: string;
}

export interface TokenResolveOptions {
  token?: string;
  tokenFile?: string;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
}

export interface ResolvedToken {
  token: string;
  source: string;
}

export interface HealthProbeResult {
  reachable: boolean;
  authorized: boolean;
  status?: number;
}

export interface McpStdioOptions {
  endpoint?: string;
  token?: string;
  tokenFile?: string;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
  /** Run MCP dispatcher directly in-process (dynamically loads service + mcp-http). */
  direct?: boolean;
  /** Auto-start local control plane daemon if not running (default: true unless explicit endpoint). */
  autoStart?: boolean;
  /** Fall back to direct in-process MCP handler if daemon auto-start fails (default: false). */
  fallbackToDirect?: boolean;
  /** Max milliseconds to wait for auto-started daemon health check (default: 8000). */
  startupTimeoutMs?: number;
  /** Optional custom streams (defaults to process.stdin / process.stdout / process.stderr). */
  input?: Readable;
  output?: Writable;
  stderr?: Writable;
  /** Optional custom fetch implementation for tests. */
  fetchFn?: typeof fetch;
  /** Optional pre-built service for direct in-process mode (caller retains ownership). */
  service?: GrokbotLinkService;
  /** Optional service constructor options when creating an in-process service. */
  serviceOptions?: GrokbotLinkServiceOptions;
  /** Optional principal override for direct in-process mode. */
  principal?: AuthPrincipal | null;
  /** Override path to `bin/cli.js` used by daemon auto-start. */
  cliEntryPath?: string;
}

export interface ParsedMcpStdioArgs {
  endpoint?: string;
  tokenFile?: string;
  homeDir?: string;
  direct: boolean;
  autoStart: boolean;
  fallbackToDirect: boolean;
  startupTimeoutMs?: number;
  help: boolean;
  error?: string;
}

interface EndpointFileShape {
  version?: number;
  pid?: number;
  instanceId?: string;
  baseUrl?: string;
  mcpUrl?: string;
  startedAt?: string;
}

// ---------------------------------------------------------------------------
// Loopback Validation & Endpoint / Token Discovery (Zero node:sqlite)
// ---------------------------------------------------------------------------

export function isLoopbackHost(authority: string): boolean {
  if (!authority || typeof authority !== "string") return false;
  return LOOPBACK_AUTHORITY_REGEX.test(authority.trim());
}

export function validateLoopbackEndpointUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Invalid control-plane endpoint URL.");
  }

  const authorityMatch = /^http:\/\/([^/\\?#]+)/i.exec(trimmed);
  const authority = authorityMatch?.[1] ?? "";
  if (
    parsed.protocol !== "http:" ||
    !authority ||
    !isLoopbackHost(authority) ||
    parsed.username !== "" ||
    parsed.password !== ""
  ) {
    throw new Error(
      "Control-plane endpoint must use HTTP on a loopback host (127.0.0.1, localhost, or [::1]) without embedded credentials.",
    );
  }
  return trimmed.replace(/\/+$/, "");
}

function buildPathResolveOptions(opts?: {
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
}): PathResolveOptions {
  const baseEnv = opts?.env ?? process.env;
  if (opts?.homeDir && opts.homeDir.trim()) {
    return {
      env: {
        ...baseEnv,
        GROKBOT_LINK_HOME: path.resolve(opts.homeDir.trim()),
      },
    };
  }
  return { env: baseEnv };
}

export function isPidAlive(pid: number | null | undefined): boolean {
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === "EPERM";
  }
}

export function discoverEndpoint(
  options?: EndpointDiscoveryOptions,
): DiscoveredEndpoint | null {
  const env = options?.env ?? process.env;
  const explicitRaw =
    options?.endpoint?.trim() ||
    env.GROKBOT_LINK_ENDPOINT?.trim() ||
    env.GROKBOT_LINK_API_ENDPOINT?.trim();

  if (explicitRaw) {
    const baseUrl = validateLoopbackEndpointUrl(explicitRaw);
    const mcpUrl = baseUrl.endsWith("/mcp") ? baseUrl : `${baseUrl}/mcp`;
    const normalizedBase = baseUrl.endsWith("/mcp")
      ? baseUrl.slice(0, -4)
      : baseUrl;
    return {
      baseUrl: normalizedBase,
      mcpUrl,
      explicit: true,
    };
  }

  const paths = resolveAllPaths(
    buildPathResolveOptions({ homeDir: options?.homeDir, env }),
  );
  const endpointFile = options?.endpointFilePath ?? paths.endpointFile;
  assertNotForbiddenSecretPath(endpointFile);

  if (!fs.existsSync(endpointFile)) {
    return null;
  }

  let parsed: EndpointFileShape;
  try {
    parsed = JSON.parse(
      fs.readFileSync(endpointFile, "utf8"),
    ) as EndpointFileShape;
  } catch {
    return null;
  }

  if (typeof parsed?.baseUrl !== "string" || !parsed.baseUrl.trim()) {
    return null;
  }

  let baseUrl: string;
  let mcpUrl: string;
  try {
    baseUrl = validateLoopbackEndpointUrl(parsed.baseUrl);
    mcpUrl =
      typeof parsed.mcpUrl === "string" && parsed.mcpUrl.trim()
        ? validateLoopbackEndpointUrl(parsed.mcpUrl)
        : `${baseUrl}/mcp`;
  } catch {
    return null;
  }

  return {
    baseUrl,
    mcpUrl,
    file: endpointFile,
    ...(typeof parsed.pid === "number" ? { pid: parsed.pid } : {}),
    ...(typeof parsed.instanceId === "string"
      ? { instanceId: parsed.instanceId }
      : {}),
    explicit: false,
  };
}

export function readTokenFromFile(filePath: string): string {
  const resolved = path.resolve(filePath);
  assertNotForbiddenSecretPath(resolved);
  const raw = fs.readFileSync(resolved, "utf8").trim();
  if (!raw) return "";
  if (raw.startsWith("{")) {
    try {
      const parsed = JSON.parse(raw) as { token?: unknown };
      if (typeof parsed?.token === "string") {
        return parsed.token.trim();
      }
    } catch {
      // Fall through to plain text check
    }
  }
  return raw;
}

export function resolveToken(
  options?: TokenResolveOptions,
): ResolvedToken | null {
  if (options?.token && options.token.trim()) {
    return { token: options.token.trim(), source: "option" };
  }

  if (options?.tokenFile && options.tokenFile.trim()) {
    const token = readTokenFromFile(options.tokenFile.trim());
    if (!token) {
      throw new Error("Token file is empty or does not contain a valid token.");
    }
    return { token, source: "token-file" };
  }

  const env = options?.env ?? process.env;
  const envPrimary = env.GROKBOT_LINK_TOKEN?.trim();
  if (envPrimary) {
    return { token: envPrimary, source: "env:GROKBOT_LINK_TOKEN" };
  }
  const envFallback = env.GROKBOT_LINK_API_TOKEN?.trim();
  if (envFallback) {
    return { token: envFallback, source: "env:GROKBOT_LINK_API_TOKEN" };
  }

  const paths = resolveAllPaths(
    buildPathResolveOptions({ homeDir: options?.homeDir, env }),
  );
  const candidates: Array<{ file: string; label: string }> = [
    {
      file: path.join(paths.linkHome, DEFAULT_CLIENT_TOKEN_FILENAME),
      label: DEFAULT_CLIENT_TOKEN_FILENAME,
    },
    {
      file: path.join(paths.linkHome, FALLBACK_CLIENT_AUTH_FILENAME),
      label: FALLBACK_CLIENT_AUTH_FILENAME,
    },
  ];

  for (const candidate of candidates) {
    if (!fs.existsSync(candidate.file)) continue;
    try {
      const token = readTokenFromFile(candidate.file);
      if (token) {
        return { token, source: candidate.label };
      }
    } catch {
      // Ignore unreadable fallback candidate and continue
    }
  }

  return null;
}

/**
 * Resolves an existing client token or — if no active tokens exist in
 * `api-tokens.json` yet (brand-new local installation) — atomically mints a
 * default local token (`0600` `cli-token.txt`) without importing `node:sqlite`.
 */
export function ensureLocalClientToken(
  options?: TokenResolveOptions,
): (ResolvedToken & { created: boolean }) | null {
  const existing = resolveToken(options);
  if (existing) {
    return { ...existing, created: false };
  }

  const paths = resolveAllPaths(
    buildPathResolveOptions({ homeDir: options?.homeDir, env: options?.env }),
  );
  const auth = new TokenAuthManager({ tokensFilePath: paths.tokensFile });
  const minted = auth.ensureBootstrapToken("mcp-stdio-local");
  if (!minted) {
    return null;
  }

  const clientTokenPath = path.join(
    paths.linkHome,
    DEFAULT_CLIENT_TOKEN_FILENAME,
  );
  writePrivateFileAtomic(clientTokenPath, `${minted.token}\n`);
  return {
    token: minted.token,
    source: DEFAULT_CLIENT_TOKEN_FILENAME,
    created: true,
  };
}

export async function probeEndpointHealth(
  endpoint: DiscoveredEndpoint,
  options?: { token?: string; timeoutMs?: number; fetchFn?: typeof fetch },
): Promise<HealthProbeResult> {
  const fetchFn = options?.fetchFn ?? globalThis.fetch;
  const timeoutMs = Math.max(200, options?.timeoutMs ?? HEALTH_PROBE_TIMEOUT_MS);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();

  try {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (options?.token) {
      headers.Authorization = `Bearer ${options.token}`;
    }

    const res = await fetchFn(`${endpoint.baseUrl}/v1/health`, {
      method: "GET",
      headers,
      signal: controller.signal,
    });
    await res.body?.cancel().catch(() => {});

    if (res.ok) {
      return { reachable: true, authorized: true, status: res.status };
    }
    if (res.status === 401 || res.status === 403) {
      const wwwAuth = res.headers.get("www-authenticate") ?? "";
      const isControlPlane = wwwAuth.toLowerCase().includes("grokbot-link");
      return {
        reachable: isControlPlane || res.status === 401,
        authorized: false,
        status: res.status,
      };
    }
    return { reachable: false, authorized: false, status: res.status };
  } catch {
    return { reachable: false, authorized: false };
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// Headless Local Control-Plane Daemon Auto-Start (Zero Focus Stealing)
// ---------------------------------------------------------------------------

function defaultCliEntryPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, "..", "..", "bin", "cli.js");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolveDone) => {
    const timer = setTimeout(resolveDone, ms);
    timer.unref?.();
  });
}

async function spawnAndAwaitDaemon(params: {
  cliEntryPath: string;
  extraArgs: string[];
  homeDir?: string;
  env: NodeJS.ProcessEnv;
  token?: string;
  timeoutMs: number;
  fetchFn?: typeof fetch;
}): Promise<{ endpoint: DiscoveredEndpoint | null; exitedEarly: boolean }> {
  const childEnv: NodeJS.ProcessEnv = { ...params.env };
  if (params.homeDir && params.homeDir.trim()) {
    childEnv.GROKBOT_LINK_HOME = path.resolve(params.homeDir.trim());
  }

  let exitedEarly = false;
  const child = spawn(
    process.execPath,
    [params.cliEntryPath, "serve", ...params.extraArgs],
    {
      detached: true,
      stdio: "ignore",
      env: childEnv,
      windowsHide: true,
    },
  );

  const expectedPid = child.pid;
  child.once("exit", () => {
    exitedEarly = true;
  });
  child.once("error", () => {
    exitedEarly = true;
  });
  child.unref();

  const deadline = Date.now() + params.timeoutMs;
  while (Date.now() < deadline) {
    const candidate = discoverEndpoint({
      homeDir: params.homeDir,
      env: childEnv,
    });
    if (
      candidate &&
      (expectedPid === undefined ||
        candidate.pid === expectedPid ||
        isPidAlive(candidate.pid))
    ) {
      const probe = await probeEndpointHealth(candidate, {
        token: params.token,
        timeoutMs: Math.min(1_000, Math.max(250, deadline - Date.now())),
        fetchFn: params.fetchFn,
      });
      if (probe.reachable) {
        return { endpoint: candidate, exitedEarly: false };
      }
    }

    if (exitedEarly) {
      return { endpoint: null, exitedEarly: true };
    }
    await sleep(80);
  }

  return { endpoint: null, exitedEarly };
}

export async function autoStartDaemon(options?: {
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
  cliEntryPath?: string;
  timeoutMs?: number;
  token?: string;
  fetchFn?: typeof fetch;
}): Promise<DiscoveredEndpoint> {
  const cliEntryPath = options?.cliEntryPath ?? defaultCliEntryPath();
  if (!fs.existsSync(cliEntryPath)) {
    throw new Error(
      "Cannot auto-start control plane daemon: CLI entry point is missing.",
    );
  }

  const env = options?.env ?? process.env;
  const totalTimeoutMs = Math.max(
    1_000,
    options?.timeoutMs ?? DEFAULT_STARTUP_TIMEOUT_MS,
  );
  const explicitPortSet = Boolean(env.GROKBOT_LINK_PORT?.trim());

  const firstAttemptTimeout = explicitPortSet
    ? totalTimeoutMs
    : Math.max(1_500, Math.floor(totalTimeoutMs * 0.6));

  const first = await spawnAndAwaitDaemon({
    cliEntryPath,
    extraArgs: [],
    homeDir: options?.homeDir,
    env,
    token: options?.token,
    timeoutMs: firstAttemptTimeout,
    fetchFn: options?.fetchFn,
  });
  if (first.endpoint) {
    return first.endpoint;
  }

  // If default port (17840) was occupied by another instance in a different
  // GROKBOT_LINK_HOME, retry once on an ephemeral loopback port (`--port 0`).
  if (first.exitedEarly && !explicitPortSet) {
    const remaining = Math.max(1_500, totalTimeoutMs - firstAttemptTimeout);
    const second = await spawnAndAwaitDaemon({
      cliEntryPath,
      extraArgs: ["--port", "0"],
      homeDir: options?.homeDir,
      env,
      token: options?.token,
      timeoutMs: remaining,
      fetchFn: options?.fetchFn,
    });
    if (second.endpoint) {
      return second.endpoint;
    }
  }

  throw new Error(
    "Timed out waiting for local grokbot-link control plane daemon to start. Run `grokbot-link doctor` or `grokbot-link serve` to inspect.",
  );
}

// ---------------------------------------------------------------------------
// SSE Response Parsing (for Streamable HTTP /mcp text/event-stream replies)
// ---------------------------------------------------------------------------

export function parseSseChunk(
  block: string,
  onEvent: (event: string, data: unknown) => void,
): void {
  let eventName = "message";
  const dataLines: string[] = [];

  for (const line of block.split(/\r?\n/u)) {
    if (line.startsWith(":")) continue;
    if (line.startsWith("event:")) {
      eventName = line.slice(6).trim() || "message";
    } else if (line.startsWith("data:")) {
      dataLines.push(line.slice(5).replace(/^ /u, ""));
    }
  }

  const payload = dataLines.join("\n").trim();
  if (!payload || payload === "[DONE]") return;
  try {
    onEvent(eventName, JSON.parse(payload));
  } catch {
    // Ignore non-JSON SSE control frames
  }
}

export async function readSseMessages(
  body: ReadableStream<Uint8Array>,
  onEvent: (event: string, data: unknown) => void,
): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let match: RegExpExecArray | null;
      while ((match = /\r?\n\r?\n/u.exec(buffer)) !== null) {
        parseSseChunk(buffer.slice(0, match.index), onEvent);
        buffer = buffer.slice(match.index + match[0].length);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      parseSseChunk(buffer, onEvent);
    }
  } finally {
    reader.releaseLock();
  }
}

// ---------------------------------------------------------------------------
// JSON-RPC Line Helpers
// ---------------------------------------------------------------------------

interface RpcEnvelopeLike {
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

function extractRpcId(parsed: unknown): string | number | null | undefined {
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const id = (parsed as RpcEnvelopeLike).id;
    if (
      id === null ||
      typeof id === "string" ||
      (typeof id === "number" && Number.isFinite(id))
    ) {
      return id;
    }
  }
  return undefined;
}

function isRpcInitialize(parsed: unknown): boolean {
  if (Array.isArray(parsed)) {
    return parsed.some(
      (item) =>
        Boolean(item) &&
        typeof item === "object" &&
        (item as RpcEnvelopeLike).method === "initialize",
    );
  }
  return (
    Boolean(parsed) &&
    typeof parsed === "object" &&
    (parsed as RpcEnvelopeLike).method === "initialize"
  );
}

function isRpcCancelNotification(parsed: unknown): boolean {
  return (
    Boolean(parsed) &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    (parsed as RpcEnvelopeLike).method === "notifications/cancelled"
  );
}

function writeJsonLine(output: Writable, payload: unknown): void {
  if (output.destroyed || !output.writable) return;
  output.write(`${JSON.stringify(payload)}\n`);
}

function writeRpcError(
  output: Writable,
  id: string | number | null | undefined,
  code: number,
  message: string,
): void {
  if (id === undefined) return;
  writeJsonLine(output, {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message: sanitizeErrorMessage(message),
    },
  });
}

// ---------------------------------------------------------------------------
// Mode 1: Ultra-Thin Zero-SQLite HTTP Proxy (`stdio` <-> `POST /mcp`)
// ---------------------------------------------------------------------------

export interface McpStdioProxyOptions {
  endpoint: DiscoveredEndpoint;
  token: string;
  input?: Readable;
  output?: Writable;
  stderr?: Writable;
  fetchFn?: typeof fetch;
  /** Optional reconnect callback invoked once on network ECONNREFUSED. */
  reconnect?: () => Promise<DiscoveredEndpoint | null>;
}

export async function runMcpStdioProxy(
  options: McpStdioProxyOptions,
): Promise<number> {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const fetchFn = options.fetchFn ?? globalThis.fetch;

  let activeEndpoint = options.endpoint;
  let sessionId: string | undefined;
  let initInFlight: Promise<void> | null = null;
  const inFlight = new Set<Promise<void>>();

  async function postToMcp(raw: string): Promise<Response> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${options.token}`,
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (sessionId) {
      headers["Mcp-Session-Id"] = sessionId;
    }

    try {
      return await fetchFn(activeEndpoint.mcpUrl, {
        method: "POST",
        headers,
        body: raw,
      });
    } catch (firstErr) {
      if (!options.reconnect) {
        throw firstErr;
      }
      const nextEndpoint = await options.reconnect().catch(() => null);
      if (!nextEndpoint) {
        throw firstErr;
      }
      activeEndpoint = nextEndpoint;
      return await fetchFn(activeEndpoint.mcpUrl, {
        method: "POST",
        headers,
        body: raw,
      });
    }
  }

  async function handleLine(raw: string): Promise<void> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      writeJsonLine(output, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    const id = extractRpcId(parsed);
    const isInit = isRpcInitialize(parsed);
    const isCancel = isRpcCancelNotification(parsed);

    if (!isInit && !isCancel && initInFlight) {
      await initInFlight;
    }

    let response: Response;
    try {
      response = await postToMcp(raw);
    } catch (err) {
      writeRpcError(
        output,
        id,
        -32603,
        err instanceof Error ? err.message : String(err),
      );
      return;
    }

    const returnedSession = response.headers.get("mcp-session-id")?.trim();
    if (returnedSession) {
      sessionId = returnedSession;
    }

    if (response.status === 202 || response.status === 204) {
      await response.body?.cancel().catch(() => {});
      return;
    }

    if (!response.ok) {
      const detail = (await response.text().catch(() => "")).trim();
      let errorMessage = detail || `MCP HTTP ${response.status}`;
      if (detail) {
        try {
          const maybeJson = JSON.parse(detail) as {
            jsonrpc?: unknown;
            error?: { code?: unknown; message?: unknown };
          };
          if (maybeJson && maybeJson.jsonrpc === "2.0") {
            writeJsonLine(output, maybeJson);
            return;
          }
          if (
            maybeJson &&
            typeof maybeJson.error === "object" &&
            maybeJson.error !== null &&
            typeof maybeJson.error.message === "string"
          ) {
            const errCode =
              typeof maybeJson.error.code === "string"
                ? `${maybeJson.error.code}: `
                : "";
            errorMessage = `${errCode}${maybeJson.error.message}`;
          }
        } catch {
          // Non-JSON error body; fall through to standard JSON-RPC error
        }
      }
      writeRpcError(output, id, -32603, errorMessage);
      return;
    }

    const contentType = response.headers.get("content-type") ?? "";
    if (contentType.includes("text/event-stream") && response.body !== null) {
      await readSseMessages(response.body, (_event, msg) => {
        writeJsonLine(output, msg);
      });
      return;
    }

    const text = (await response.text()).trim();
    if (!text) return;
    try {
      const data = JSON.parse(text) as unknown;
      writeJsonLine(output, data);
    } catch {
      writeRpcError(output, id, -32603, "Invalid MCP JSON response.");
    }
  }

  return await new Promise<number>((resolveExit) => {
    const rl = createInterface({ input, crlfDelay: Infinity });
    let closed = false;

    const finish = async (): Promise<void> => {
      if (closed) return;
      closed = true;
      await Promise.allSettled(inFlight);

      if (sessionId) {
        const cleanupSid = sessionId;
        sessionId = undefined;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 1_000);
        timer.unref?.();
        await fetchFn(activeEndpoint.mcpUrl, {
          method: "DELETE",
          headers: {
            Authorization: `Bearer ${options.token}`,
            "Mcp-Session-Id": cleanupSid,
          },
          signal: controller.signal,
        })
          .then((r) => r.body?.cancel().catch(() => {}))
          .catch(() => {})
          .finally(() => clearTimeout(timer));
      }

      resolveExit(0);
    };

    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;

      let startsInit = false;
      try {
        startsInit = isRpcInitialize(JSON.parse(trimmed));
      } catch {
        // Malformed JSON handled inside handleLine
      }

      const task = handleLine(trimmed).finally(() => {
        inFlight.delete(task);
        if (initInFlight === task) {
          initInFlight = null;
        }
      });
      if (startsInit) {
        initInFlight = task;
      }
      inFlight.add(task);
    });

    rl.on("close", () => {
      void finish();
    });
  });
}

// ---------------------------------------------------------------------------
// Mode 2: Explicit Direct In-Process MCP Fallback (Lazy Dynamic Imports)
// ---------------------------------------------------------------------------

function createDefaultLocalPrincipal(): AuthPrincipal {
  return {
    tokenId: "local_stdio",
    name: "mcp-stdio-direct",
    scopes: new Set(DEFAULT_LOCAL_SCOPES),
    targetScope: "all_public",
    botIds: new Set(),
    groupIds: new Set(),
    privateBotIds: new Set(),
    rateLimitPerMinute: 1_000,
    maxConcurrentRuns: 16,
    expiresAt: null,
  };
}

export async function runMcpStdioDirect(
  options?: McpStdioOptions,
): Promise<number> {
  const input = options?.input ?? process.stdin;
  const output = options?.output ?? process.stdout;
  const stderr = options?.stderr ?? process.stderr;

  // Lazy dynamic imports keep `node:sqlite` completely unloaded in thin-proxy mode.
  const [{ createGrokbotLinkService }, { createMcpDispatcher }] =
    await Promise.all([import("./service.js"), import("./mcp-http.js")]);

  const ownsService = !options?.service;
  const pathOpts = buildPathResolveOptions({
    homeDir: options?.homeDir,
    env: options?.env,
  });
  const service =
    options?.service ??
    createGrokbotLinkService({
      ...options?.serviceOptions,
      paths: options?.serviceOptions?.paths ?? pathOpts,
    });

  let principal: AuthPrincipal | null;
  if (options?.principal !== undefined) {
    principal = options.principal;
  } else {
    let resolvedToken: ResolvedToken | null = null;
    try {
      resolvedToken = resolveToken({
        token: options?.token,
        tokenFile: options?.tokenFile,
        homeDir: options?.homeDir,
        env: options?.env,
      });
    } catch (err) {
      stderr.write(
        `grokbot-link mcp: ${sanitizeErrorMessage(err)}\n`,
      );
      if (ownsService) await service.close();
      return 1;
    }

    if (resolvedToken) {
      try {
        principal = service.auth.verifyBearerToken(resolvedToken.token);
      } catch (err) {
        stderr.write(
          `grokbot-link mcp: ${sanitizeErrorMessage(err)}\n`,
        );
        if (ownsService) await service.close();
        return 1;
      }
    } else {
      principal = createDefaultLocalPrincipal();
    }
  }

  const dispatcher = createMcpDispatcher(service);
  const sessionId = `stdio_${crypto.randomBytes(8).toString("hex")}`;
  const inFlight = new Set<Promise<void>>();
  let initInFlight: Promise<void> | null = null;

  async function handleDirectLine(raw: string): Promise<void> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      writeJsonLine(output, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    const id = extractRpcId(parsed);
    const isInit = isRpcInitialize(parsed);
    const isCancel = isRpcCancelNotification(parsed);

    if (!isInit && !isCancel && initInFlight) {
      await initInFlight;
    }

    try {
      const response = await dispatcher.processMessage(principal, parsed, {
        sessionId,
      });
      if (response !== null && response !== undefined) {
        writeJsonLine(output, response);
      }
    } catch (err) {
      writeRpcError(
        output,
        id,
        -32603,
        err instanceof Error ? err.message : String(err),
      );
    }
  }

  return await new Promise<number>((resolveExit) => {
    const rl = createInterface({ input, crlfDelay: Infinity });
    let closed = false;

    const finish = async (): Promise<void> => {
      if (closed) return;
      closed = true;
      await Promise.allSettled(inFlight);
      dispatcher.cancelSession(sessionId);
      if (ownsService) {
        await service.close().catch(() => {});
      }
      resolveExit(0);
    };

    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;

      let startsInit = false;
      try {
        startsInit = isRpcInitialize(JSON.parse(trimmed));
      } catch {
        // Handled in handleDirectLine
      }

      const task = handleDirectLine(trimmed).finally(() => {
        inFlight.delete(task);
        if (initInFlight === task) {
          initInFlight = null;
        }
      });
      if (startsInit) {
        initInFlight = task;
      }
      inFlight.add(task);
    });

    rl.on("close", () => {
      void finish();
    });
  });
}

// ---------------------------------------------------------------------------
// Top-Level Orchestrator (`runMcpStdio`) & CLI (`runMcpStdioCli`)
// ---------------------------------------------------------------------------

function isDirectEnvEnabled(env: NodeJS.ProcessEnv): boolean {
  const raw = env.GROKBOT_LINK_MCP_DIRECT?.trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes";
}

export async function runMcpStdio(
  options?: McpStdioOptions,
): Promise<number> {
  const env = options?.env ?? process.env;
  const stderr = options?.stderr ?? process.stderr;
  const direct = options?.direct ?? isDirectEnvEnabled(env);

  if (direct) {
    return await runMcpStdioDirect(options);
  }

  let discovered: DiscoveredEndpoint | null;
  try {
    discovered = discoverEndpoint({
      endpoint: options?.endpoint,
      homeDir: options?.homeDir,
      env,
    });
  } catch (err) {
    stderr.write(`grokbot-link mcp: ${sanitizeErrorMessage(err)}\n`);
    return 1;
  }

  const autoStartAllowed =
    options?.autoStart ?? !(discovered?.explicit === true);

  let resolvedToken: (ResolvedToken & { created?: boolean }) | null;
  try {
    resolvedToken = discovered?.explicit
      ? resolveToken({
          token: options?.token,
          tokenFile: options?.tokenFile,
          homeDir: options?.homeDir,
          env,
        })
      : ensureLocalClientToken({
          token: options?.token,
          tokenFile: options?.tokenFile,
          homeDir: options?.homeDir,
          env,
        });
  } catch (err) {
    stderr.write(`grokbot-link mcp: ${sanitizeErrorMessage(err)}\n`);
    return 1;
  }

  if (!resolvedToken) {
    stderr.write(
      "grokbot-link mcp: missing API token. Run `grokbot-link init` or set GROKBOT_LINK_TOKEN / --token-file <path>.\n",
    );
    return 1;
  }

  let activeEndpoint: DiscoveredEndpoint | null = null;
  if (discovered) {
    const pidOk =
      discovered.explicit ||
      discovered.pid === undefined ||
      isPidAlive(discovered.pid);
    if (pidOk) {
      const probe = await probeEndpointHealth(discovered, {
        token: resolvedToken.token,
        fetchFn: options?.fetchFn,
      });
      if (probe.reachable) {
        if (!probe.authorized) {
          stderr.write(
            "grokbot-link mcp: local control plane rejected the API token (401/403). Check GROKBOT_LINK_TOKEN or re-run `grokbot-link init`.\n",
          );
          return 1;
        }
        activeEndpoint = discovered;
      }
    }
  }

  if (!activeEndpoint) {
    if (autoStartAllowed) {
      try {
        activeEndpoint = await autoStartDaemon({
          homeDir: options?.homeDir,
          env,
          cliEntryPath: options?.cliEntryPath,
          timeoutMs: options?.startupTimeoutMs,
          token: resolvedToken.token,
          fetchFn: options?.fetchFn,
        });
      } catch (err) {
        if (options?.fallbackToDirect) {
          return await runMcpStdioDirect({
            ...options,
            token: resolvedToken.token,
          });
        }
        stderr.write(`grokbot-link mcp: ${sanitizeErrorMessage(err)}\n`);
        return 1;
      }
    } else if (options?.fallbackToDirect) {
      return await runMcpStdioDirect({
        ...options,
        token: resolvedToken.token,
      });
    } else {
      stderr.write(
        discovered?.explicit
          ? "grokbot-link mcp: configured control-plane endpoint is unreachable.\n"
          : "grokbot-link mcp: local control plane is not running. Start it with `grokbot-link serve`, omit `--no-autostart`, or pass `--direct`.\n",
      );
      return 1;
    }
  }

  const reconnect = autoStartAllowed
    ? async (): Promise<DiscoveredEndpoint | null> => {
        const rediscovered = discoverEndpoint({
          endpoint: options?.endpoint,
          homeDir: options?.homeDir,
          env,
        });
        if (rediscovered) {
          const probe = await probeEndpointHealth(rediscovered, {
            token: resolvedToken.token,
            fetchFn: options?.fetchFn,
          });
          if (probe.reachable && probe.authorized) {
            return rediscovered;
          }
        }
        try {
          return await autoStartDaemon({
            homeDir: options?.homeDir,
            env,
            cliEntryPath: options?.cliEntryPath,
            timeoutMs: options?.startupTimeoutMs,
            token: resolvedToken.token,
            fetchFn: options?.fetchFn,
          });
        } catch {
          return null;
        }
      }
    : undefined;

  return await runMcpStdioProxy({
    endpoint: activeEndpoint,
    token: resolvedToken.token,
    input: options?.input,
    output: options?.output,
    stderr,
    fetchFn: options?.fetchFn,
    reconnect,
  });
}

export function mcpStdioUsage(): string {
  return [
    "Usage: grokbot-link mcp [options]",
    "",
    "Ultra-thin zero-dependency MCP 2025-03-26 JSON-RPC stdio server.",
    "Auto-discovers ~/.grokbot-link/api-endpoint.json (or auto-starts the local",
    "control plane daemon) without loading node:sqlite in thin-proxy mode.",
    "",
    "Options:",
    "  --endpoint <url>        Override loopback control-plane URL",
    "  --token-file <path>     Read Bearer token from file (default: GROKBOT_LINK_TOKEN or cli-token.txt)",
    "  --home <dir>            Override GROKBOT_LINK_HOME state directory",
    "  --direct                Run MCP handler directly in-process (no HTTP daemon)",
    "  --fallback-direct       Fall back to in-process MCP if daemon auto-start fails",
    "  --no-autostart          Fail if local control plane is not already running",
    "  --timeout <ms>          Daemon auto-start timeout in milliseconds (default: 8000)",
    "  --help, -h              Show this help message",
  ].join("\n");
}

export function parseMcpStdioArgs(argv: string[]): ParsedMcpStdioArgs {
  const result: ParsedMcpStdioArgs = {
    direct: false,
    autoStart: true,
    fallbackToDirect: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      result.help = true;
      continue;
    }
    if (arg === "--direct") {
      result.direct = true;
      continue;
    }
    if (arg === "--no-autostart") {
      result.autoStart = false;
      continue;
    }
    if (arg === "--fallback-direct") {
      result.fallbackToDirect = true;
      continue;
    }
    if (arg.startsWith("--endpoint=")) {
      result.endpoint = arg.slice("--endpoint=".length);
      continue;
    }
    if (arg === "--endpoint") {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        result.error = "--endpoint requires a loopback HTTP URL.";
        return result;
      }
      result.endpoint = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--token-file=")) {
      result.tokenFile = arg.slice("--token-file=".length);
      continue;
    }
    if (arg === "--token-file") {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        result.error = "--token-file requires a file path.";
        return result;
      }
      result.tokenFile = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--home=")) {
      result.homeDir = arg.slice("--home=".length);
      continue;
    }
    if (arg === "--home") {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        result.error = "--home requires a directory path.";
        return result;
      }
      result.homeDir = next;
      i += 1;
      continue;
    }
    if (arg.startsWith("--timeout=")) {
      const ms = Number(arg.slice("--timeout=".length));
      if (!Number.isFinite(ms) || ms <= 0) {
        result.error = "--timeout must be a positive number of milliseconds.";
        return result;
      }
      result.startupTimeoutMs = ms;
      continue;
    }
    if (arg === "--timeout") {
      const next = argv[i + 1];
      const ms = Number(next);
      if (!next || !Number.isFinite(ms) || ms <= 0) {
        result.error = "--timeout must be a positive number of milliseconds.";
        return result;
      }
      result.startupTimeoutMs = ms;
      i += 1;
      continue;
    }

    result.error = `Unknown option '${arg}'. Run \`grokbot-link mcp --help\` for usage.`;
    return result;
  }

  return result;
}

export async function runMcpStdioCli(
  argv: string[],
  io?: {
    input?: Readable;
    output?: Writable;
    stderr?: Writable;
    env?: NodeJS.ProcessEnv;
  },
): Promise<number> {
  const output = io?.output ?? process.stdout;
  const stderr = io?.stderr ?? process.stderr;
  const parsed = parseMcpStdioArgs(argv);

  if (parsed.error) {
    stderr.write(`grokbot-link mcp: ${parsed.error}\n`);
    return 1;
  }

  if (parsed.help) {
    output.write(`${mcpStdioUsage()}\n`);
    return 0;
  }

  return await runMcpStdio({
    endpoint: parsed.endpoint,
    tokenFile: parsed.tokenFile,
    homeDir: parsed.homeDir,
    env: io?.env,
    direct: parsed.direct || undefined,
    autoStart: parsed.autoStart ? undefined : false,
    fallbackToDirect: parsed.fallbackToDirect,
    startupTimeoutMs: parsed.startupTimeoutMs,
    input: io?.input,
    output,
    stderr,
  });
}
