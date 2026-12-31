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
 * Unified Local Control-Plane HTTP Server (`127.0.0.1:17840` by default).
 *
 * Responsibilities:
 * - Loopback-only binding by default (`confirmLan: true` required for LAN bind)
 * - Atomic `0600` `api-endpoint.json` discovery file write & ownership-fenced cleanup
 * - DNS-rebinding protection (`Origin` + loopback `Host` header rejection)
 * - Query-string token rejection (`401 api/token-in-query`)
 * - Scoped `scrypt` Bearer authentication + per-token sliding-window rate limits
 * - Metadata-only redacted request audit logging (`api-audit.jsonl`)
 * - Mounting:
 *     - `/v1/*` REST + SSE routes (`routes-rest.ts`)
 *     - `/v1/callbacks/:token` single-use callback receiver (`routes-rest.ts`)
 *     - `/mcp` Streamable HTTP MCP `2025-03-26` (`mcp-http.ts`)
 *     - Opt-in `/compat/openai/v1/*` OpenAI compatibility layer (`openai-compat.ts`)
 *     - Opt-in `/hub/mcp` & OAuth 2.1 Reverse Connector Task-Hub (`l2-connector-hub.ts`)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http, {
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import {
  assertLoopbackHeaders,
  assertNoQueryToken,
  extractBearerToken,
  type AuthPrincipal,
} from "../core/auth.js";
import {
  assertNotForbiddenSecretPath,
  writePrivateFileAtomic,
  type PathResolveOptions,
} from "../core/config.js";
import { badRequest, forbidden, notFound, unauthorized } from "../core/errors.js";
import {
  L2ConnectorHub,
  createConnectorHubHandler,
  type HubHttpHandler,
  type L2ConnectorHubOptions,
} from "../transports/l2-connector-hub.js";
import { createMcpHttpHandler, type McpHttpHandler } from "./mcp-http.js";
import {
  createOpenAiCompatHandler,
  isOpenAiCompatEnabledByEnv,
  type OpenAiCompatHandler,
  type OpenAiCompatOptions,
} from "./openai-compat.js";
import {
  createRestRoutes,
  sendError,
  type AuthenticatedRouteHandler,
  type RequestAuditMeta,
} from "./routes-rest.js";
import {
  GrokbotLinkService,
  type GrokbotLinkServiceOptions,
} from "./service.js";

// ---------------------------------------------------------------------------
// Constants & Public Contracts
// ---------------------------------------------------------------------------

export const DEFAULT_CONTROL_PLANE_HOST = "127.0.0.1";
export const DEFAULT_CONTROL_PLANE_PORT = 17840;

const LOOPBACK_BIND_HOSTS: ReadonlySet<string> = new Set([
  "127.0.0.1",
  "localhost",
  "::1",
  "[::1]",
]);

const LOOPBACK_HOST_HEADER_RE =
  /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/i;

export interface ApiEndpointRecord {
  version: 1;
  pid: number;
  instanceId: string;
  baseUrl: string;
  mcpUrl: string;
  openaiUrl?: string | null;
  hubMcpUrl?: string | null;
  startedAt: string;
}

export interface ControlPlaneServerInfo {
  running: boolean;
  host: string;
  port: number | null;
  baseUrl: string | null;
  mcpUrl: string | null;
  openaiUrl: string | null;
  hubMcpUrl: string | null;
  endpointPath: string;
  instanceId: string;
  startedAt: string | null;
  openaiCompatEnabled: boolean;
  connectorHubEnabled: boolean;
  lanExposed: boolean;
}

export interface ControlPlaneServerOptions {
  /** Existing shared service instance; if omitted, a new one is constructed. */
  service?: GrokbotLinkService;
  /** Options used when constructing an internal `GrokbotLinkService`. */
  serviceOptions?: GrokbotLinkServiceOptions;
  /** Optional path overrides forwarded to internal `GrokbotLinkService`. */
  paths?: PathResolveOptions;
  /** Listen host (default: config.host / `127.0.0.1`). */
  host?: string;
  /** Listen port (default: config.port / `17840`; pass `0` for ephemeral test port). */
  port?: number;
  /** Must be explicitly `true` to bind a non-loopback host. */
  confirmLan?: boolean;
  /** Override `api-endpoint.json` path (default: `service.paths.endpointFile`). */
  endpointPath?: string;
  /** Whether to write/remove atomic `0600` `api-endpoint.json` (default: `true`). */
  writeEndpointFile?: boolean;
  /** Whether to run honest crash recovery on `start()` (default: `true`). */
  reconcileOnStart?: boolean;
  /** Opt-in flag for `/compat/openai/v1/*` (default: `GROKBOT_LINK_OPENAI_COMPAT` env). */
  enableOpenAiCompat?: boolean;
  /** Extra options for the OpenAI compatibility handler. */
  openAiCompatOptions?: Omit<OpenAiCompatOptions, "enabled">;
  /** Opt-in flag for `/hub/mcp` Reverse Connector Hub (default: `GROKBOT_LINK_ENABLE_L2_HUB` env or `service.l2Hub`). */
  enableConnectorHub?: boolean;
  /** Explicit L2 Connector Hub instance to mount at `/hub/mcp`. */
  connectorHub?: L2ConnectorHub;
  /** Options used if constructing an internal `L2ConnectorHub`. */
  connectorHubOptions?: L2ConnectorHubOptions;
  /** Optional custom `/mcp` handler override (defaults to `createMcpHttpHandler(service)`). */
  mcpHandler?: AuthenticatedRouteHandler;
  /** Optional custom `/compat/openai/v1/*` handler override. */
  openaiHandler?: AuthenticatedRouteHandler;
  /** Optional custom `/hub/mcp` handler override. */
  hubHandler?: HubHttpHandler;
  /** Optional environment map for env-based opt-in checks. */
  env?: NodeJS.ProcessEnv;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return LOOPBACK_BIND_HOSTS.has(normalized);
}

function isEnvTruthy(value: string | undefined): boolean {
  if (!value) return false;
  const norm = value.trim().toLowerCase();
  return norm === "1" || norm === "true" || norm === "yes" || norm === "on";
}

function formatHostForUrl(host: string): string {
  const trimmed = host.trim();
  if (trimmed.includes(":") && !trimmed.startsWith("[")) {
    return `[${trimmed}]`;
  }
  return trimmed;
}

function parseCallbackRelayHost(callbackBaseUrl: string | undefined): string | null {
  if (!callbackBaseUrl || !callbackBaseUrl.trim()) return null;
  try {
    return new URL(callbackBaseUrl.trim()).host.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Safely reads an existing `api-endpoint.json` discovery file (returns null if
 * absent, unreadable, or malformed).
 */
export function readEndpointFile(endpointPath: string): ApiEndpointRecord | null {
  assertNotForbiddenSecretPath(endpointPath);
  if (!fs.existsSync(endpointPath)) return null;
  try {
    const parsed = JSON.parse(
      fs.readFileSync(endpointPath, "utf8"),
    ) as Partial<ApiEndpointRecord>;
    if (
      parsed &&
      parsed.version === 1 &&
      typeof parsed.pid === "number" &&
      typeof parsed.instanceId === "string" &&
      typeof parsed.baseUrl === "string" &&
      typeof parsed.mcpUrl === "string"
    ) {
      return parsed as ApiEndpointRecord;
    }
    return null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// ControlPlaneServer
// ---------------------------------------------------------------------------

export class ControlPlaneServer {
  readonly service: GrokbotLinkService;
  readonly endpointPath: string;
  readonly instanceId: string;
  readonly connectorHub: L2ConnectorHub | null;

  private readonly ownsService: boolean;
  private readonly ownsConnectorHub: boolean;
  private readonly configuredHost: string;
  private readonly configuredPort: number;
  private readonly confirmLan: boolean;
  private readonly writeEndpointFileEnabled: boolean;
  private readonly reconcileOnStart: boolean;
  private readonly openaiCompatEnabled: boolean;
  private readonly connectorHubEnabled: boolean;

  private readonly restRoutes: ReturnType<typeof createRestRoutes>;
  private readonly mcpHandler: AuthenticatedRouteHandler | McpHttpHandler;
  private readonly openaiHandler: AuthenticatedRouteHandler | OpenAiCompatHandler;
  private readonly hubHandler: HubHttpHandler | null;

  private httpServer: Server | null = null;
  private boundHost: string | null = null;
  private boundPort: number | null = null;
  private startedAtIso: string | null = null;
  private exitCleanupHook: (() => void) | null = null;
  private startingPromise: Promise<ControlPlaneServerInfo> | null = null;

  constructor(options: ControlPlaneServerOptions = {}) {
    const env = options.env ?? options.paths?.env ?? process.env;

    if (options.service) {
      this.service = options.service;
      this.ownsService = false;
    } else {
      this.service = new GrokbotLinkService({
        ...(options.serviceOptions ?? {}),
        ...(options.paths ? { paths: options.paths } : {}),
        ...(options.enableConnectorHub !== undefined
          ? { enableL2Hub: options.enableConnectorHub }
          : {}),
      });
      this.ownsService = true;
    }

    this.configuredHost = (
      options.host ??
      this.service.config.host ??
      DEFAULT_CONTROL_PLANE_HOST
    ).trim();
    this.configuredPort =
      options.port !== undefined
        ? options.port
        : (this.service.config.port ?? DEFAULT_CONTROL_PLANE_PORT);
    this.confirmLan = Boolean(
      options.confirmLan ?? this.service.config.confirmLan ?? false,
    );

    if (!isLoopbackHost(this.configuredHost) && !this.confirmLan) {
      throw badRequest(
        `Refusing to bind non-loopback host '${this.configuredHost}' without confirmLan: true.`,
        "api/host-forbidden",
      );
    }

    this.endpointPath = options.endpointPath ?? this.service.paths.endpointFile;
    assertNotForbiddenSecretPath(this.endpointPath);
    this.writeEndpointFileEnabled = options.writeEndpointFile !== false;
    this.reconcileOnStart = options.reconcileOnStart !== false;
    this.instanceId = `inst_${crypto.randomBytes(6).toString("hex")}`;

    this.openaiCompatEnabled =
      options.enableOpenAiCompat !== undefined
        ? Boolean(options.enableOpenAiCompat)
        : isOpenAiCompatEnabledByEnv(env);

    // Resolve optional L2 Reverse Connector Hub
    const envHubEnabled = isEnvTruthy(env.GROKBOT_LINK_ENABLE_L2_HUB);
    if (options.connectorHub) {
      this.connectorHub = options.connectorHub;
      this.ownsConnectorHub = false;
      this.connectorHubEnabled = options.enableConnectorHub !== false;
    } else if (this.service.l2Hub) {
      this.connectorHub = this.service.l2Hub;
      this.ownsConnectorHub = false;
      this.connectorHubEnabled = options.enableConnectorHub !== false;
    } else if (options.enableConnectorHub === true || envHubEnabled) {
      this.connectorHub = new L2ConnectorHub({
        enabled: true,
        ...(options.connectorHubOptions ?? {}),
      });
      this.ownsConnectorHub = true;
      this.connectorHubEnabled = true;
    } else {
      this.connectorHub = null;
      this.ownsConnectorHub = false;
      this.connectorHubEnabled = false;
    }

    this.restRoutes = createRestRoutes(this.service);
    this.mcpHandler =
      options.mcpHandler ?? createMcpHttpHandler(this.service);
    this.openaiHandler =
      options.openaiHandler ??
      createOpenAiCompatHandler(this.service, {
        ...(options.openAiCompatOptions ?? {}),
        enabled: this.openaiCompatEnabled,
        env,
      });
    this.hubHandler =
      options.hubHandler ??
      (this.connectorHub
        ? createConnectorHubHandler(this.connectorHub)
        : null);
  }

  get server(): Server | null {
    return this.httpServer;
  }

  get isRunning(): boolean {
    return this.httpServer !== null && this.boundPort !== null;
  }

  get host(): string {
    return this.boundHost ?? this.configuredHost;
  }

  get port(): number {
    return this.boundPort ?? this.configuredPort;
  }

  get startedAt(): string | null {
    return this.startedAtIso;
  }

  get baseUrl(): string | null {
    if (!this.isRunning || this.boundPort === null) return null;
    return `http://${formatHostForUrl(this.host)}:${this.boundPort}`;
  }

  get mcpUrl(): string | null {
    const base = this.baseUrl;
    return base ? `${base}/mcp` : null;
  }

  get openaiUrl(): string | null {
    const base = this.baseUrl;
    return base && this.openaiCompatEnabled
      ? `${base}/compat/openai/v1`
      : null;
  }

  get hubMcpUrl(): string | null {
    const base = this.baseUrl;
    return base && this.connectorHubEnabled ? `${base}/hub/mcp` : null;
  }

  getInfo(): ControlPlaneServerInfo {
    return {
      running: this.isRunning,
      host: this.host,
      port: this.isRunning ? this.boundPort : null,
      baseUrl: this.baseUrl,
      mcpUrl: this.mcpUrl,
      openaiUrl: this.openaiUrl,
      hubMcpUrl: this.hubMcpUrl,
      endpointPath: this.endpointPath,
      instanceId: this.instanceId,
      startedAt: this.startedAtIso,
      openaiCompatEnabled: this.openaiCompatEnabled,
      connectorHubEnabled: this.connectorHubEnabled,
      lanExposed: !isLoopbackHost(this.host),
    };
  }

  // -------------------------------------------------------------------------
  // Atomic 0600 `api-endpoint.json` Lifecycle
  // -------------------------------------------------------------------------

  private writeOwnEndpointFile(baseUrl: string): void {
    if (!this.writeEndpointFileEnabled) return;
    const record: ApiEndpointRecord = {
      version: 1,
      pid: process.pid,
      instanceId: this.instanceId,
      baseUrl,
      mcpUrl: `${baseUrl}/mcp`,
      ...(this.openaiCompatEnabled
        ? { openaiUrl: `${baseUrl}/compat/openai/v1` }
        : {}),
      ...(this.connectorHubEnabled ? { hubMcpUrl: `${baseUrl}/hub/mcp` } : {}),
      startedAt: this.startedAtIso ?? new Date().toISOString(),
    };
    writePrivateFileAtomic(
      this.endpointPath,
      `${JSON.stringify(record, null, 2)}\n`,
    );
  }

  private removeOwnEndpointFile(): void {
    if (!this.writeEndpointFileEnabled) return;
    try {
      const current = readEndpointFile(this.endpointPath);
      if (
        current &&
        current.pid === process.pid &&
        current.instanceId === this.instanceId
      ) {
        fs.unlinkSync(this.endpointPath);
      }
    } catch {
      // Absent or already cleaned up
    }
  }

  // -------------------------------------------------------------------------
  // Request Pipeline
  // -------------------------------------------------------------------------

  private assertCallbackRequestHeaders(req: IncomingMessage): void {
    const originHeader = req.headers.origin;
    if (originHeader !== undefined && String(originHeader).trim().length > 0) {
      throw forbidden(
        "Browser Origin header is forbidden on callback endpoints.",
        "api/origin-forbidden",
      );
    }

    assertNoQueryToken(req.url);

    if (!this.confirmLan) {
      const rawHost = req.headers.host;
      const host = (Array.isArray(rawHost) ? rawHost[0] : rawHost)?.trim() ?? "";
      const relayHost = parseCallbackRelayHost(
        this.service.config.callbackBaseUrl,
      );
      const isLoopback = LOOPBACK_HOST_HEADER_RE.test(host);
      const isAllowedRelay =
        relayHost !== null && host.toLowerCase() === relayHost;
      if (!host || (!isLoopback && !isAllowedRelay)) {
        throw forbidden(
          "Non-loopback Host header rejected (DNS-rebinding protection).",
          "api/host-forbidden",
        );
      }
    }
  }

  private async handleRequest(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const startedMs = Date.now();
    const audit: RequestAuditMeta = {};
    let principalForAudit: AuthPrincipal | null = null;
    let parsedPath = req.url?.split("?")[0] ?? "/";

    res.once("finish", () => {
      try {
        this.service.audit.log({
          method: req.method ?? "GET",
          path: parsedPath,
          tokenId: principalForAudit?.tokenId ?? null,
          tokenName: principalForAudit?.name ?? null,
          action: audit.action,
          targetKind: audit.targetKind ?? null,
          targetId: audit.targetId ?? null,
          targetName: audit.targetName ?? null,
          status: res.statusCode || 500,
          runId: audit.runId ?? null,
          durationMs: Date.now() - startedMs,
          errorCode: audit.errorCode ?? null,
        });
      } catch {
        // Never allow audit logging failure to crash the HTTP server
      }
    });

    try {
      let url: URL;
      try {
        const hostHeader = Array.isArray(req.headers.host)
          ? req.headers.host[0]
          : req.headers.host;
        url = new URL(req.url ?? "/", `http://${hostHeader || "127.0.0.1"}`);
      } catch {
        throw badRequest("Malformed request URL or Host header.");
      }
      parsedPath = url.pathname;

      // 1. Optional L2 Reverse Connector Task-Hub (`/hub/*` & `/.well-known/oauth-*`).
      // Mounted BEFORE `gb_live_` Bearer auth because L2 runs its own OAuth 2.1
      // PKCE / DCR / Connector Bearer authentication.
      if (this.hubHandler) {
        const handledByHub = await this.hubHandler(req, res, url);
        if (handledByHub) {
          if (!audit.action) audit.action = `hub:${url.pathname}`;
          return;
        }
      }

      // 2. Single-use token-bound webhook callback (`POST /v1/callbacks/:token`).
      if (url.pathname.startsWith("/v1/callbacks/")) {
        this.assertCallbackRequestHeaders(req);
        if (await this.restRoutes.handleCallback(req, res, url, audit)) {
          return;
        }
      }

      // 3. Transport hardening: DNS-rebinding (`Origin` + `Host`) & query-token ban.
      assertLoopbackHeaders(req, { allowLan: this.confirmLan });
      assertNoQueryToken(req.url);

      // 4. Scoped `scrypt` Bearer authentication.
      const rawToken = extractBearerToken(req);
      if (!rawToken) {
        throw unauthorized(
          "Missing Authorization: Bearer <token> header.",
          "auth/unauthorized",
        );
      }
      const principal = this.service.auth.verifyBearerToken(rawToken);
      principalForAudit = principal;

      // 5. Per-token sliding-window rate limiting (`120 req/min` default).
      const rate = this.service.auth.checkRateLimit(
        principal.tokenId,
        principal.rateLimitPerMinute,
      );
      res.setHeader("X-RateLimit-Limit", String(rate.limit));
      res.setHeader("X-RateLimit-Remaining", String(rate.remaining));

      // 6. Authenticated route mounts: `/v1/*`, `/mcp`, optional `/compat/openai/v1/*`.
      if (await this.restRoutes.handleV1(req, res, url, principal, audit)) {
        return;
      }
      if (await this.mcpHandler(req, res, url, principal, audit)) {
        return;
      }
      if (await this.openaiHandler(req, res, url, principal, audit)) {
        return;
      }

      throw notFound(
        `Unknown API route: ${(req.method ?? "GET").toUpperCase()} ${url.pathname}`,
        "not_found",
      );
    } catch (err) {
      if (!res.headersSent) {
        sendError(res, err, audit);
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  }

  // -------------------------------------------------------------------------
  // Start / Stop Lifecycle
  // -------------------------------------------------------------------------

  async start(): Promise<ControlPlaneServerInfo> {
    if (this.isRunning) {
      return this.getInfo();
    }
    if (this.startingPromise) {
      return this.startingPromise;
    }

    this.startingPromise = (async () => {
      if (this.reconcileOnStart) {
        try {
          await this.service.reconcileInterruptedRuns();
        } catch {
          // Non-fatal: server still boots cleanly
        }
      }

      const srv = http.createServer((req, res) => {
        void this.handleRequest(req, res);
      });

      // Reasonable HTTP hardening timeouts (keepAlive & headers timeout;
      // requestTimeout disabled so long-lived SSE streams stay open cleanly).
      srv.headersTimeout = 30_000;
      srv.keepAliveTimeout = 60_000;
      srv.requestTimeout = 0;

      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error) => {
          srv.removeListener("listening", onListening);
          reject(err);
        };
        const onListening = () => {
          srv.removeListener("error", onError);
          resolve();
        };
        srv.once("error", onError);
        srv.once("listening", onListening);
        srv.listen(this.configuredPort, this.configuredHost);
      });

      const addr = srv.address() as AddressInfo | null;
      if (!addr || typeof addr !== "object") {
        await new Promise<void>((resolve) => srv.close(() => resolve()));
        throw new Error("Control plane server failed to obtain bound address.");
      }

      this.httpServer = srv;
      this.boundHost = this.configuredHost;
      this.boundPort = addr.port;
      this.startedAtIso = new Date().toISOString();

      const activeBaseUrl = this.baseUrl!;
      this.service.setLocalBaseUrl(activeBaseUrl);
      this.writeOwnEndpointFile(activeBaseUrl);

      if (!this.exitCleanupHook) {
        this.exitCleanupHook = () => this.removeOwnEndpointFile();
        process.once("exit", this.exitCleanupHook);
      }

      return this.getInfo();
    })();

    try {
      return await this.startingPromise;
    } finally {
      this.startingPromise = null;
    }
  }

  async stop(options?: { closeService?: boolean }): Promise<void> {
    if (this.startingPromise) {
      try {
        await this.startingPromise;
      } catch {
        // Ignore failed start during shutdown
      }
    }

    if (this.exitCleanupHook) {
      process.removeListener("exit", this.exitCleanupHook);
      this.exitCleanupHook = null;
    }

    // Notify active SSE subscribers and close streams before closing the socket
    this.service.sse.shutdown();
    this.service.setLocalBaseUrl(null);
    this.removeOwnEndpointFile();

    const srv = this.httpServer;
    this.httpServer = null;
    this.boundHost = null;
    this.boundPort = null;
    this.startedAtIso = null;

    if (srv) {
      await new Promise<void>((resolve) => {
        try {
          srv.closeAllConnections?.();
          srv.close(() => resolve());
        } catch {
          resolve();
        }
      });
    }

    if (this.ownsConnectorHub && this.connectorHub) {
      await this.connectorHub.close();
    }

    const shouldCloseService = options?.closeService ?? this.ownsService;
    if (shouldCloseService) {
      await this.service.close();
    }
  }

  async close(options?: { closeService?: boolean }): Promise<void> {
    return this.stop(options);
  }
}

export function createControlPlaneServer(
  options?: ControlPlaneServerOptions,
): ControlPlaneServer {
  return new ControlPlaneServer(options);
}

export async function startControlPlaneServer(
  options?: ControlPlaneServerOptions,
): Promise<ControlPlaneServer> {
  const server = createControlPlaneServer(options);
  await server.start();
  return server;
}
