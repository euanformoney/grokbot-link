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
 * Unified `/v1/*` REST + SSE route handlers for the grokbot-link local control plane.
 *
 * Every endpoint delegates business logic, authorization, private-bot stealth,
 * SQLite Persist-Before-Dispatch, Quota Guard, and Prompt-Injection Quarantine
 * to the single shared `GrokbotLinkService` instance.
 */

import fs from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AuthPrincipal } from "../core/auth.js";
import { TERMINAL_RUN_STATUSES, type RunStatus } from "../core/db.js";
import {
  AppError,
  badRequest,
  notFound,
  payloadTooLarge,
  publicError,
} from "../core/errors.js";
import type { JsonSchema } from "../core/schema-validate.js";
import { CALLBACK_MAX_BODY_BYTES } from "../transports/l1-webhook.js";
import type { TransportKind, WebhookAuthMode } from "../transports/types.js";
import { FILE_LIMITS } from "./files.js";
import type { MemoryScopeKind } from "./memory.js";
import type {
  AttachmentInput,
  BotLifecycleInput,
  DaemonBridgeInput,
  GrokbotLinkService,
  PagesInput,
} from "./service.js";

// ---------------------------------------------------------------------------
// Shared HTTP Helper Types & Constants
// ---------------------------------------------------------------------------

/** Mutable metadata populated by route handlers for metadata-only `api-audit.jsonl`. */
export interface RequestAuditMeta {
  action?: string;
  targetKind?: string | null;
  targetId?: string | null;
  targetName?: string | null;
  runId?: string | null;
  errorCode?: string | null;
}

export type AuthenticatedRouteHandler = (
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  principal: AuthPrincipal,
  audit?: RequestAuditMeta,
) => Promise<boolean>;

export type UnauthenticatedRouteHandler = (
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  audit?: RequestAuditMeta,
) => Promise<boolean>;

export interface RestRouteHandlers {
  /** Handles `POST /v1/callbacks/:token` (authenticated by single-use callback token). */
  handleCallback: UnauthenticatedRouteHandler;
  /** Handles all Bearer-authenticated `/v1/*` REST & SSE routes. */
  handleV1: AuthenticatedRouteHandler;
}

/** Standard JSON body limit for metadata/control endpoints (4 MiB). */
export const DEFAULT_JSON_BODY_MAX_BYTES = 4 * 1024 * 1024;
/** Expanded JSON body limit for message/upload endpoints supporting inline base64 up to 32 MiB raw (~48 MiB JSON). */
export const INLINE_ATTACHMENT_JSON_MAX_BYTES = 48 * 1024 * 1024;

const VALID_RUN_STATUSES: ReadonlySet<string> = new Set<RunStatus>([
  "queued",
  "running",
  "waiting_human",
  "completed",
  "stopped",
  "failed",
  "needs_verification",
]);

const VALID_MEMORY_KINDS: ReadonlySet<string> = new Set<MemoryScopeKind>([
  "bot",
  "group",
  "team",
]);

// ---------------------------------------------------------------------------
// HTTP Serialization & Body Parsing Primitives
// ---------------------------------------------------------------------------

export function sendJson(
  res: ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  if (res.headersSent || res.writableEnded) return;
  const body = JSON.stringify(payload);
  const bytes = Buffer.byteLength(body, "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(bytes),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...(extraHeaders ?? {}),
  });
  res.end(body);
}

export function sendError(
  res: ServerResponse,
  err: unknown,
  audit?: RequestAuditMeta,
  extraHeaders?: Record<string, string>,
): void {
  const pub = publicError(err);
  if (audit && !audit.errorCode) {
    audit.errorCode = pub.body.error.code;
  }
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
  if (pub.status === 401 && !headers["WWW-Authenticate"]) {
    headers["WWW-Authenticate"] = 'Bearer realm="grokbot-link"';
  }
  if (pub.status === 429 && !headers["Retry-After"]) {
    const retryAfterMs = pub.body.error.details?.retryAfterMs;
    if (typeof retryAfterMs === "number" && Number.isFinite(retryAfterMs) && retryAfterMs > 0) {
      headers["Retry-After"] = String(Math.max(1, Math.ceil(retryAfterMs / 1000)));
    }
  }
  sendJson(res, pub.status, pub.body, headers);
}

function sendMethodNotAllowed(
  res: ServerResponse,
  allowed: string[],
  audit?: RequestAuditMeta,
): void {
  const allowHeader = allowed.join(", ");
  sendError(
    res,
    new AppError(
      405,
      "api/method-not-allowed",
      `HTTP method not allowed. Allowed: ${allowHeader}.`,
    ),
    audit,
    { Allow: allowHeader },
  );
}

export function getSingleHeader(
  req: IncomingMessage,
  name: string,
): string | undefined {
  const raw = req.headers[name.toLowerCase()];
  if (Array.isArray(raw)) return raw[0];
  return typeof raw === "string" ? raw : undefined;
}

export function readRawBody(
  req: IncomingMessage,
  maxBytes: number,
  reserveBudget?: (bytes: number) => () => void,
): Promise<Buffer> {
  const contentLengthHeader = getSingleHeader(req, "content-length");
  let declaredBytes = 0;
  if (contentLengthHeader !== undefined) {
    const parsedLen = Number(contentLengthHeader.trim());
    if (!Number.isInteger(parsedLen) || parsedLen < 0) {
      return Promise.reject(badRequest("Invalid Content-Length header."));
    }
    if (parsedLen > maxBytes) {
      return Promise.reject(
        payloadTooLarge(`Request body exceeds maximum size of ${maxBytes} bytes.`),
      );
    }
    declaredBytes = parsedLen;
  }

  let releaseBudget: (() => void) | null = null;
  if (reserveBudget && declaredBytes > 0) {
    try {
      releaseBudget = reserveBudget(declaredBytes);
    } catch (err) {
      return Promise.reject(err);
    }
  }

  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let received = 0;
    let settled = false;

    const cleanup = () => {
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.removeListener("aborted", onAborted);
      if (releaseBudget) {
        const fn = releaseBudget;
        releaseBudget = null;
        fn();
      }
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onData = (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      received += buf.length;
      if (received > maxBytes) {
        fail(
          payloadTooLarge(
            `Request body exceeds maximum size of ${maxBytes} bytes.`,
          ),
        );
        req.resume();
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, received));
    };

    const onError = (err: Error) => {
      fail(err);
    };

    const onAborted = () => {
      fail(badRequest("Request body stream aborted by client."));
    };

    req.on("data", onData);
    req.once("end", onEnd);
    req.once("error", onError);
    req.once("aborted", onAborted);
  });
}

export async function readJsonBody(
  req: IncomingMessage,
  options?: {
    maxBytes?: number;
    allowEmpty?: boolean;
    reserveBudget?: (bytes: number) => () => void;
  },
): Promise<Record<string, unknown>> {
  const maxBytes = options?.maxBytes ?? DEFAULT_JSON_BODY_MAX_BYTES;
  const buf = await readRawBody(req, maxBytes, options?.reserveBudget);
  const text = buf.toString("utf8").trim();
  if (!text) {
    if (options?.allowEmpty !== false) return {};
    throw badRequest("JSON request body is required.", "api/invalid-json");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw badRequest("Malformed JSON request payload.", "api/invalid-json");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw badRequest("JSON request body must be an object.", "api/bad-request");
  }
  return parsed as Record<string, unknown>;
}

function decodeSegment(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw badRequest("Malformed percent-encoding in URL path.");
  }
}

function parseBoolParam(raw: string | null): boolean | undefined {
  if (raw === null || raw === "") return undefined;
  const lower = raw.trim().toLowerCase();
  if (lower === "1" || lower === "true" || lower === "yes") return true;
  if (lower === "0" || lower === "false" || lower === "no") return false;
  throw badRequest(`Invalid boolean query parameter value '${raw}'.`);
}

function parseIntParam(
  raw: string | null,
  name: string,
  min: number,
  max: number,
): number | undefined {
  if (raw === null || raw === "") return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw badRequest(
      `Query parameter '${name}' must be an integer between ${min} and ${max}.`,
    );
  }
  return n;
}

function parseOptionalString(value: unknown, fieldName: string): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") {
    throw badRequest(`Field '${fieldName}' must be a string.`);
  }
  return value;
}

function parseOptionalBoolean(value: unknown, fieldName: string): boolean | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "boolean") {
    throw badRequest(`Field '${fieldName}' must be a boolean.`);
  }
  return value;
}

function parseOptionalNumber(value: unknown, fieldName: string): number | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw badRequest(`Field '${fieldName}' must be a finite number.`);
  }
  return value;
}

function parseOptionalStringArray(
  value: unknown,
  fieldName: string,
): string[] | undefined {
  if (value === undefined || value === null) return undefined;
  if (!Array.isArray(value)) {
    throw badRequest(`Field '${fieldName}' must be an array of strings.`);
  }
  return value.map((item) => {
    if (typeof item !== "string") {
      throw badRequest(`All elements in '${fieldName}' must be strings.`);
    }
    return item;
  });
}

function parseOptionalObject(
  value: unknown,
  fieldName: string,
): Record<string, unknown> | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "object" || Array.isArray(value)) {
    throw badRequest(`Field '${fieldName}' must be a JSON object.`);
  }
  return value as Record<string, unknown>;
}

function resolveIdempotencyKey(
  req: IncomingMessage,
  body: Record<string, unknown>,
): string | undefined {
  const headerVal = getSingleHeader(req, "idempotency-key")?.trim();
  const bodyVal = parseOptionalString(body.idempotencyKey, "idempotencyKey")?.trim();
  if (headerVal && bodyVal && headerVal !== bodyVal) {
    throw badRequest(
      "Conflicting Idempotency-Key header and body.idempotencyKey values.",
    );
  }
  return headerVal || bodyVal || undefined;
}

function wantsSseStream(
  req: IncomingMessage,
  body: Record<string, unknown>,
): boolean {
  if (body.stream === true) return true;
  const accept = getSingleHeader(req, "accept") ?? "";
  return accept.toLowerCase().includes("text/event-stream");
}

function createResponseDisconnectController(res: ServerResponse): {
  signal: AbortSignal;
  cleanup: () => void;
} {
  const controller = new AbortController();
  const onClose = () => {
    // On Node 22+, `res` emits 'close' after finish too; only treat as client abort
    // if the response was NOT cleanly finished.
    if (!res.writableEnded) {
      controller.abort();
    }
  };
  res.once("close", onClose);
  return {
    signal: controller.signal,
    cleanup: () => {
      res.removeListener("close", onClose);
    },
  };
}

function resolveUploadFilenameHeader(req: IncomingMessage): string | undefined {
  const utf8Header = getSingleHeader(req, "x-filename-utf8")?.trim();
  if (utf8Header) {
    try {
      return decodeURIComponent(utf8Header);
    } catch {
      return utf8Header;
    }
  }
  const plainHeader = getSingleHeader(req, "x-filename")?.trim();
  return plainHeader || undefined;
}

function statusForRunDispatch(status: RunStatus): number {
  return TERMINAL_RUN_STATUSES.has(status) || status === "waiting_human"
    ? 200
    : 202;
}

// ---------------------------------------------------------------------------
// Route Factory
// ---------------------------------------------------------------------------

export function createRestRoutes(
  service: GrokbotLinkService,
): RestRouteHandlers {
  const reserveBudget = (bytes: number) =>
    service.files.reserveInflightBodyBytes(bytes);

  /**
   * Unauthenticated (single-use token bound) webhook callback receiver:
   * `POST /v1/callbacks/:token`
   */
  const handleCallback: UnauthenticatedRouteHandler = async (
    req,
    res,
    url,
    audit,
  ): Promise<boolean> => {
    const match = /^\/v1\/callbacks\/([^/]+)\/?$/.exec(url.pathname);
    if (!match) return false;

    if (audit) {
      audit.action = "callback.receive";
    }

    if (req.method !== "POST") {
      sendMethodNotAllowed(res, ["POST"], audit);
      return true;
    }

    const token = decodeSegment(match[1]);
    const rawBody = await readRawBody(req, CALLBACK_MAX_BODY_BYTES);
    const result = await service.handleWebhookCallback(token, rawBody);

    if (audit) {
      audit.runId = result.runId;
      audit.targetKind = result.run.target.kind;
      audit.targetId = result.run.target.id;
      audit.targetName = result.run.target.name;
    }

    sendJson(res, 200, result);
    return true;
  };

  /**
   * Helper for 3-scope memory CRUD routes:
   * - `GET /v1/<scope>/memory`
   * - `POST /v1/<scope>/memory`
   * - `PATCH /v1/<scope>/memory/:entryId`
   * - `DELETE /v1/<scope>/memory/:entryId`
   */
  async function handleMemoryScopeRoute(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    principal: AuthPrincipal,
    kind: MemoryScopeKind,
    targetId: string | undefined,
    entryId: string | undefined,
    audit?: RequestAuditMeta,
  ): Promise<boolean> {
    if (audit) {
      audit.targetKind = kind;
      audit.targetId = targetId ?? null;
    }

    if (!entryId) {
      if (req.method === "GET") {
        if (audit) audit.action = "memory.read";
        const q = url.searchParams.get("q") ?? undefined;
        const result = service.readMemory(principal, { kind, id: targetId, q });
        sendJson(res, 200, result);
        return true;
      }
      if (req.method === "POST") {
        if (audit) audit.action = "memory.add";
        const body = await readJsonBody(req);
        const result = service.writeMemory(principal, {
          action: "add",
          kind,
          id: targetId,
          text: parseOptionalString(body.text, "text"),
          topic: parseOptionalString(body.topic, "topic"),
          pinned: parseOptionalBoolean(body.pinned, "pinned"),
        });
        sendJson(res, 201, result);
        return true;
      }
      sendMethodNotAllowed(res, ["GET", "POST"], audit);
      return true;
    }

    if (req.method === "PATCH") {
      if (audit) audit.action = "memory.edit";
      const body = await readJsonBody(req);
      const result = service.writeMemory(principal, {
        action: "edit",
        kind,
        id: targetId,
        entryId,
        text: parseOptionalString(body.text, "text"),
        pinned: parseOptionalBoolean(body.pinned, "pinned"),
      });
      sendJson(res, 200, result);
      return true;
    }

    if (req.method === "DELETE") {
      if (audit) audit.action = "memory.delete";
      const result = service.writeMemory(principal, {
        action: "delete",
        kind,
        id: targetId,
        entryId,
      });
      sendJson(res, 200, result);
      return true;
    }

    sendMethodNotAllowed(res, ["PATCH", "DELETE"], audit);
    return true;
  }

  /**
   * Bearer-authenticated `/v1/*` REST & SSE routes.
   */
  const handleV1: AuthenticatedRouteHandler = async (
    req,
    res,
    url,
    principal,
    audit,
  ): Promise<boolean> => {
    const pathname = url.pathname;
    if (!pathname.startsWith("/v1/")) {
      return false;
    }

    const method = (req.method ?? "GET").toUpperCase();

    // -----------------------------------------------------------------------
    // 1. Health & Capabilities
    // -----------------------------------------------------------------------

    if (pathname === "/v1/health") {
      if (audit) audit.action = "health";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const health = service.getHealth(principal);
      sendJson(res, 200, health);
      return true;
    }

    if (pathname === "/v1/capabilities") {
      if (audit) audit.action = "capabilities";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const caps = await service.getCapabilities(principal);
      sendJson(res, 200, caps);
      return true;
    }

    // -----------------------------------------------------------------------
    // 2. Bots (`/v1/bots`, `/v1/bots/:id`, history, messages, memory, template)
    // -----------------------------------------------------------------------

    if (pathname === "/v1/bots") {
      if (method === "GET") {
        if (audit) audit.action = "bots.list";
        const result = service.listBots(principal, {
          includeHidden: parseBoolParam(url.searchParams.get("includeHidden")),
          includeArchived: parseBoolParam(url.searchParams.get("includeArchived")),
          filter: url.searchParams.get("filter") ?? undefined,
          unreadOnly: parseBoolParam(url.searchParams.get("unreadOnly")),
          awaitingOnly: parseBoolParam(url.searchParams.get("awaitingOnly")),
          limit: parseIntParam(url.searchParams.get("limit"), "limit", 1, 500),
        });
        sendJson(res, 200, result);
        return true;
      }
      if (method === "POST") {
        if (audit) audit.action = "bots.create";
        const body = await readJsonBody(req);
        const { signal, cleanup } = createResponseDisconnectController(res);
        try {
          const result = await service.botLifecycle(principal, {
            action: "create",
            name: parseOptionalString(body.name, "name"),
            description: parseOptionalString(body.description, "description"),
            shape: parseOptionalString(body.shape, "shape"),
            color: parseOptionalString(body.color, "color"),
            systemPrompt: parseOptionalString(body.systemPrompt, "systemPrompt"),
            promptFile: parseOptionalString(body.promptFile, "promptFile"),
            signal,
          });
          if (audit) {
            audit.targetKind = "bot";
            audit.targetId = result.bot.id;
            audit.targetName = result.bot.name;
          }
          sendJson(res, 201, result);
        } finally {
          cleanup();
        }
        return true;
      }
      sendMethodNotAllowed(res, ["GET", "POST"], audit);
      return true;
    }

    const botSubMatch = /^\/v1\/bots\/([^/]+)(?:\/([^/]+)(?:\/([^/]+))?)?\/?$/.exec(
      pathname,
    );
    if (botSubMatch) {
      const botId = decodeSegment(botSubMatch[1]);
      const sub = botSubMatch[2] ? decodeSegment(botSubMatch[2]) : undefined;
      const sub2 = botSubMatch[3] ? decodeSegment(botSubMatch[3]) : undefined;

      if (!sub) {
        if (audit) {
          audit.targetKind = "bot";
          audit.targetId = botId;
        }
        if (method === "GET") {
          if (audit) audit.action = "bots.inspect";
          const result = await service.botLifecycle(principal, {
            action: "inspect",
            bot: botId,
          });
          if (audit) {
            audit.targetId = result.bot.id;
            audit.targetName = result.bot.name;
          }
          sendJson(res, 200, { bot: result.bot, transportUsed: result.transportUsed });
          return true;
        }
        if (method === "PATCH") {
          if (audit) audit.action = "bots.update";
          const body = await readJsonBody(req);
          const { signal, cleanup } = createResponseDisconnectController(res);
          try {
            const result = await service.botLifecycle(principal, {
              action: "update",
              bot: botId,
              name: parseOptionalString(body.name, "name"),
              description: parseOptionalString(body.description, "description"),
              shape: parseOptionalString(body.shape, "shape"),
              color: parseOptionalString(body.color, "color"),
              systemPrompt: parseOptionalString(body.systemPrompt, "systemPrompt"),
              promptFile: parseOptionalString(body.promptFile, "promptFile"),
              signal,
            });
            if (audit) {
              audit.targetId = result.bot.id;
              audit.targetName = result.bot.name;
            }
            sendJson(res, 200, result);
          } finally {
            cleanup();
          }
          return true;
        }
        if (method === "DELETE") {
          if (audit) audit.action = "bots.delete";
          const body = await readJsonBody(req, { allowEmpty: true });
          const confirmName =
            parseOptionalString(body.confirmName, "confirmName") ??
            url.searchParams.get("confirmName") ??
            undefined;
          const { signal, cleanup } = createResponseDisconnectController(res);
          try {
            const result = await service.botLifecycle(principal, {
              action: "delete",
              bot: botId,
              confirmName,
              signal,
            });
            sendJson(res, 200, result);
          } finally {
            cleanup();
          }
          return true;
        }
        sendMethodNotAllowed(res, ["GET", "PATCH", "DELETE"], audit);
        return true;
      }

      if (sub === "template" && !sub2) {
        if (audit) {
          audit.action = "bots.export_template";
          audit.targetKind = "bot";
          audit.targetId = botId;
        }
        if (method !== "GET") {
          sendMethodNotAllowed(res, ["GET"], audit);
          return true;
        }
        const result = await service.botLifecycle(principal, {
          action: "export_template",
          bot: botId,
        });
        sendJson(res, 200, result);
        return true;
      }

      if (sub === "lifecycle" && !sub2) {
        if (audit) {
          audit.action = "bots.lifecycle";
          audit.targetKind = "bot";
          audit.targetId = botId;
        }
        if (method !== "POST") {
          sendMethodNotAllowed(res, ["POST"], audit);
          return true;
        }
        const body = await readJsonBody(req);
        const action = parseOptionalString(body.action, "action") as
          | BotLifecycleInput["action"]
          | undefined;
        if (!action) {
          throw badRequest("Field 'action' is required.");
        }
        const { signal, cleanup } = createResponseDisconnectController(res);
        try {
          const result = await service.botLifecycle(principal, {
            action,
            bot: botId,
            name: parseOptionalString(body.name, "name"),
            description: parseOptionalString(body.description, "description"),
            shape: parseOptionalString(body.shape, "shape"),
            color: parseOptionalString(body.color, "color"),
            systemPrompt: parseOptionalString(body.systemPrompt, "systemPrompt"),
            promptFile: parseOptionalString(body.promptFile, "promptFile"),
            confirmName: parseOptionalString(body.confirmName, "confirmName"),
            signal,
          });
          sendJson(res, 200, result);
        } finally {
          cleanup();
        }
        return true;
      }

      if (sub === "history" && !sub2) {
        if (audit) {
          audit.action = "bots.history";
          audit.targetKind = "bot";
          audit.targetId = botId;
        }
        if (method !== "GET") {
          sendMethodNotAllowed(res, ["GET"], audit);
          return true;
        }
        const limit =
          parseIntParam(url.searchParams.get("limit"), "limit", 1, 200) ?? 60;
        const cursor = url.searchParams.get("cursor") ?? undefined;
        const includeToolCalls = parseBoolParam(
          url.searchParams.get("includeToolCalls"),
        );
        const maxChars = parseIntParam(
          url.searchParams.get("maxChars"),
          "maxChars",
          1,
          5_000_000,
        );
        const result = service.readHistory(principal, {
          kind: "bot",
          id: botId,
          limit,
          cursor,
          includeToolCalls,
          maxChars,
        });
        if (audit) {
          audit.targetId = result.targetId;
          audit.targetName = result.botName ?? null;
        }
        sendJson(res, 200, result);
        return true;
      }

      if (sub === "messages" && !sub2) {
        if (audit) {
          audit.action = "bots.send_message";
          audit.targetKind = "bot";
          audit.targetId = botId;
        }
        if (method !== "POST") {
          sendMethodNotAllowed(res, ["POST"], audit);
          return true;
        }
        const body = await readJsonBody(req, {
          maxBytes: INLINE_ATTACHMENT_JSON_MAX_BYTES,
          reserveBudget,
        });
        const idempotencyKey = resolveIdempotencyKey(req, body);
        const stream = wantsSseStream(req, body);
        const waitSeconds = stream
          ? 0
          : parseOptionalNumber(body.waitSeconds, "waitSeconds");

        const attachments = Array.isArray(body.attachments)
          ? (body.attachments as AttachmentInput[])
          : body.attachments === undefined
            ? undefined
            : (() => {
                throw badRequest("Field 'attachments' must be an array.");
              })();

        const outputSchema = parseOptionalObject(
          body.outputSchema,
          "outputSchema",
        ) as JsonSchema | undefined;

        const { signal, cleanup } = createResponseDisconnectController(res);
        try {
          const run = await service.sendToBot(principal, {
            bot: botId,
            text: parseOptionalString(body.text, "text"),
            attachments,
            mode: parseOptionalString(body.mode, "mode"),
            waitSeconds,
            idempotencyKey,
            transport: parseOptionalString(body.transport, "transport") as
              | TransportKind
              | undefined,
            outputSchema,
            critical: parseOptionalBoolean(body.critical, "critical"),
            attachDropbox: parseOptionalBoolean(body.attachDropbox, "attachDropbox"),
            signal,
          });

          if (audit) {
            audit.runId = run.runId;
            audit.targetId = run.target.id;
            audit.targetName = run.target.name;
          }

          if (stream) {
            const lastEventId = getSingleHeader(req, "last-event-id") ?? null;
            service.subscribeRunEvents(principal, run.runId, {
              res,
              lastEventId,
            });
            return true;
          }

          sendJson(res, statusForRunDispatch(run.status), run);
        } finally {
          cleanup();
        }
        return true;
      }

      if (sub === "memory") {
        return handleMemoryScopeRoute(
          req,
          res,
          url,
          principal,
          "bot",
          botId,
          sub2,
          audit,
        );
      }
    }

    // -----------------------------------------------------------------------
    // 3. Groups (`/v1/groups`, `/v1/groups/:id`, history, messages, memory)
    // -----------------------------------------------------------------------

    if (pathname === "/v1/groups") {
      if (method === "GET") {
        if (audit) audit.action = "groups.list";
        const result = service.listGroups(principal);
        sendJson(res, 200, result);
        return true;
      }
      if (method === "POST") {
        if (audit) audit.action = "groups.create";
        const body = await readJsonBody(req);
        const name = parseOptionalString(body.name, "name") ?? "";
        if (!Array.isArray(body.members)) {
          throw badRequest("Field 'members' must be an array.");
        }
        const members = body.members.map((m) => {
          if (typeof m === "string") {
            return { id: m, name: m };
          }
          if (m && typeof m === "object" && !Array.isArray(m)) {
            const obj = m as Record<string, unknown>;
            const id = parseOptionalString(obj.id, "members[].id") ?? "";
            const mName = parseOptionalString(obj.name, "members[].name") ?? id;
            return { id, name: mName };
          }
          throw badRequest("Each group member must be a string or { id, name } object.");
        });
        const mode = parseOptionalString(body.mode, "mode");
        if (mode !== undefined && mode !== "fanout" && mode !== "serial") {
          throw badRequest("Field 'mode' must be 'fanout' or 'serial'.");
        }
        const created = service.createGroup(principal, {
          id: parseOptionalString(body.id, "id"),
          name,
          members,
          mode,
          adminId:
            body.adminId === null
              ? null
              : parseOptionalString(body.adminId, "adminId"),
          workDir:
            body.workDir === null
              ? null
              : parseOptionalString(body.workDir, "workDir"),
          description: parseOptionalString(body.description, "description"),
        });
        if (audit) {
          audit.targetKind = "group";
          audit.targetId = created.id;
          audit.targetName = created.name;
        }
        sendJson(res, 201, { group: created });
        return true;
      }
      sendMethodNotAllowed(res, ["GET", "POST"], audit);
      return true;
    }

    const groupSubMatch =
      /^\/v1\/groups\/([^/]+)(?:\/([^/]+)(?:\/([^/]+))?)?\/?$/.exec(pathname);
    if (groupSubMatch) {
      const groupId = decodeSegment(groupSubMatch[1]);
      const sub = groupSubMatch[2] ? decodeSegment(groupSubMatch[2]) : undefined;
      const sub2 = groupSubMatch[3] ? decodeSegment(groupSubMatch[3]) : undefined;

      if (!sub) {
        if (audit) {
          audit.targetKind = "group";
          audit.targetId = groupId;
        }
        if (method === "GET") {
          if (audit) audit.action = "groups.get";
          const all = service.listGroups(principal).groups;
          const found =
            all.find((g) => g.id === groupId) ??
            all.find((g) => g.name.toLowerCase() === groupId.toLowerCase());
          if (!found) {
            throw notFound(`Group '${groupId}' not found.`, "group/not-found");
          }
          if (audit) {
            audit.targetId = found.id;
            audit.targetName = found.name;
          }
          sendJson(res, 200, { group: found });
          return true;
        }
        if (method === "PATCH") {
          if (audit) audit.action = "groups.update";
          const body = await readJsonBody(req);
          const mode = parseOptionalString(body.mode, "mode");
          if (mode !== undefined && mode !== "fanout" && mode !== "serial") {
            throw badRequest("Field 'mode' must be 'fanout' or 'serial'.");
          }
          let members: Array<{ id: string; name: string }> | undefined;
          if (body.members !== undefined) {
            if (!Array.isArray(body.members)) {
              throw badRequest("Field 'members' must be an array.");
            }
            members = body.members.map((m) => {
              if (typeof m === "string") return { id: m, name: m };
              if (m && typeof m === "object" && !Array.isArray(m)) {
                const obj = m as Record<string, unknown>;
                const id = parseOptionalString(obj.id, "members[].id") ?? "";
                const mName = parseOptionalString(obj.name, "members[].name") ?? id;
                return { id, name: mName };
              }
              throw badRequest("Invalid group member item.");
            });
          }
          const updated = service.updateGroup(principal, groupId, {
            name: parseOptionalString(body.name, "name"),
            members,
            mode,
            adminId:
              body.adminId === null
                ? null
                : parseOptionalString(body.adminId, "adminId"),
            workDir:
              body.workDir === null
                ? null
                : parseOptionalString(body.workDir, "workDir"),
            description: parseOptionalString(body.description, "description"),
          });
          if (audit) {
            audit.targetId = updated.id;
            audit.targetName = updated.name;
          }
          sendJson(res, 200, { group: updated });
          return true;
        }
        if (method === "DELETE") {
          if (audit) audit.action = "groups.delete";
          const deleted = service.deleteGroup(principal, groupId);
          sendJson(res, 200, deleted);
          return true;
        }
        sendMethodNotAllowed(res, ["GET", "PATCH", "DELETE"], audit);
        return true;
      }

      if (sub === "history" && !sub2) {
        if (audit) {
          audit.action = "groups.history";
          audit.targetKind = "group";
          audit.targetId = groupId;
        }
        if (method !== "GET") {
          sendMethodNotAllowed(res, ["GET"], audit);
          return true;
        }
        const limit =
          parseIntParam(url.searchParams.get("limit"), "limit", 1, 200) ?? 60;
        const cursor = url.searchParams.get("cursor") ?? undefined;
        const includeToolCalls = parseBoolParam(
          url.searchParams.get("includeToolCalls"),
        );
        const result = service.readHistory(principal, {
          kind: "group",
          id: groupId,
          limit,
          cursor,
          includeToolCalls,
        });
        if (audit) {
          audit.targetId = result.targetId;
          audit.targetName = result.groupName ?? null;
        }
        sendJson(res, 200, result);
        return true;
      }

      if (sub === "messages" && !sub2) {
        if (audit) {
          audit.action = "groups.send_message";
          audit.targetKind = "group";
          audit.targetId = groupId;
        }
        if (method !== "POST") {
          sendMethodNotAllowed(res, ["POST"], audit);
          return true;
        }
        const body = await readJsonBody(req, {
          maxBytes: INLINE_ATTACHMENT_JSON_MAX_BYTES,
          reserveBudget,
        });
        const idempotencyKey = resolveIdempotencyKey(req, body);
        const stream = wantsSseStream(req, body);
        const waitSeconds = stream
          ? 0
          : parseOptionalNumber(body.waitSeconds, "waitSeconds");

        const attachments = Array.isArray(body.attachments)
          ? (body.attachments as AttachmentInput[])
          : body.attachments === undefined
            ? undefined
            : (() => {
                throw badRequest("Field 'attachments' must be an array.");
              })();

        const { signal, cleanup } = createResponseDisconnectController(res);
        try {
          const run = await service.sendToGroup(principal, {
            group: groupId,
            text: parseOptionalString(body.text, "text"),
            attachments,
            mentions: parseOptionalStringArray(body.mentions, "mentions"),
            waitSeconds,
            idempotencyKey,
            critical: parseOptionalBoolean(body.critical, "critical"),
            signal,
          });

          if (audit) {
            audit.runId = run.runId;
            audit.targetId = run.target.id;
            audit.targetName = run.target.name;
          }

          if (stream) {
            const lastEventId = getSingleHeader(req, "last-event-id") ?? null;
            service.subscribeRunEvents(principal, run.runId, {
              res,
              lastEventId,
            });
            return true;
          }

          sendJson(res, statusForRunDispatch(run.status), run);
        } finally {
          cleanup();
        }
        return true;
      }

      if (sub === "memory") {
        return handleMemoryScopeRoute(
          req,
          res,
          url,
          principal,
          "group",
          groupId,
          sub2,
          audit,
        );
      }
    }

    // -----------------------------------------------------------------------
    // 4. Team Memory & Top-Level `/v1/memory`
    // -----------------------------------------------------------------------

    const teamMemMatch = /^\/v1\/team\/memory(?:\/([^/]+))?\/?$/.exec(pathname);
    if (teamMemMatch) {
      const entryId = teamMemMatch[1] ? decodeSegment(teamMemMatch[1]) : undefined;
      return handleMemoryScopeRoute(
        req,
        res,
        url,
        principal,
        "team",
        undefined,
        entryId,
        audit,
      );
    }

    if (pathname === "/v1/memory") {
      if (method === "GET") {
        if (audit) audit.action = "memory.read";
        const kindRaw = (url.searchParams.get("kind") ?? "team").trim();
        if (!VALID_MEMORY_KINDS.has(kindRaw)) {
          throw badRequest("Query parameter 'kind' must be 'bot', 'group', or 'team'.");
        }
        const kind = kindRaw as MemoryScopeKind;
        const id = url.searchParams.get("id") ?? undefined;
        const q = url.searchParams.get("q") ?? undefined;
        const result = service.readMemory(principal, { kind, id, q });
        sendJson(res, 200, result);
        return true;
      }
      if (method === "POST") {
        if (audit) audit.action = "memory.write";
        const body = await readJsonBody(req);
        const kindRaw = parseOptionalString(body.kind, "kind") ?? "team";
        if (!VALID_MEMORY_KINDS.has(kindRaw)) {
          throw badRequest("Field 'kind' must be 'bot', 'group', or 'team'.");
        }
        const actionRaw = parseOptionalString(body.action, "action") ?? "add";
        if (actionRaw !== "add" && actionRaw !== "edit" && actionRaw !== "delete") {
          throw badRequest("Field 'action' must be 'add', 'edit', or 'delete'.");
        }
        const result = service.writeMemory(principal, {
          action: actionRaw,
          kind: kindRaw as MemoryScopeKind,
          id: parseOptionalString(body.id, "id"),
          entryId: parseOptionalString(body.entryId, "entryId"),
          text: parseOptionalString(body.text, "text"),
          topic: parseOptionalString(body.topic, "topic"),
          pinned: parseOptionalBoolean(body.pinned, "pinned"),
        });
        sendJson(res, actionRaw === "add" ? 201 : 200, result);
        return true;
      }
      sendMethodNotAllowed(res, ["GET", "POST"], audit);
      return true;
    }

    // -----------------------------------------------------------------------
    // 5. Runs (`/v1/runs`, `/v1/runs/:id`, `/events`, `/respond`, `/cancel`)
    // -----------------------------------------------------------------------

    if (pathname === "/v1/runs") {
      if (audit) audit.action = "runs.list";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const limit = parseIntParam(url.searchParams.get("limit"), "limit", 1, 200);
      const targetId = url.searchParams.get("targetId") ?? undefined;
      const targetKindRaw = url.searchParams.get("targetKind");
      if (
        targetKindRaw !== null &&
        targetKindRaw !== "" &&
        targetKindRaw !== "bot" &&
        targetKindRaw !== "group"
      ) {
        throw badRequest("Query parameter 'targetKind' must be 'bot' or 'group'.");
      }
      const statusRaw = url.searchParams.get("status");
      if (statusRaw !== null && statusRaw !== "" && !VALID_RUN_STATUSES.has(statusRaw)) {
        throw badRequest(`Unsupported run status filter '${statusRaw}'.`);
      }

      const result = service.listRuns(principal, {
        limit,
        targetId,
        targetKind:
          targetKindRaw === "bot" || targetKindRaw === "group"
            ? targetKindRaw
            : undefined,
        status: statusRaw ? (statusRaw as RunStatus) : undefined,
      });
      sendJson(res, 200, result);
      return true;
    }

    const runSubMatch = /^\/v1\/runs\/([^/]+)(?:\/([^/]+))?\/?$/.exec(pathname);
    if (runSubMatch) {
      const runId = decodeSegment(runSubMatch[1]);
      const sub = runSubMatch[2] ? decodeSegment(runSubMatch[2]) : undefined;
      if (audit) audit.runId = runId;

      if (!sub) {
        if (audit) audit.action = "runs.get";
        if (method !== "GET") {
          sendMethodNotAllowed(res, ["GET"], audit);
          return true;
        }
        const includeToolCalls = parseBoolParam(
          url.searchParams.get("includeToolCalls"),
        );
        const run = service.getRun(principal, runId, { includeToolCalls });
        if (audit) {
          audit.targetKind = run.target.kind;
          audit.targetId = run.target.id;
          audit.targetName = run.target.name;
        }
        sendJson(res, 200, run);
        return true;
      }

      if (sub === "events") {
        if (audit) audit.action = "runs.events_sse";
        if (method !== "GET") {
          sendMethodNotAllowed(res, ["GET"], audit);
          return true;
        }
        const lastEventId = getSingleHeader(req, "last-event-id") ?? null;
        service.subscribeRunEvents(principal, runId, { res, lastEventId });
        return true;
      }

      if (sub === "respond") {
        if (audit) audit.action = "runs.respond";
        if (method !== "POST") {
          sendMethodNotAllowed(res, ["POST"], audit);
          return true;
        }
        const body = await readJsonBody(req);
        const choiceRaw = parseOptionalString(body.choice, "choice");
        if (
          choiceRaw !== undefined &&
          choiceRaw !== "allow" &&
          choiceRaw !== "reject"
        ) {
          throw badRequest("Field 'choice' must be 'allow' or 'reject'.");
        }
        const run = await service.respondRun(principal, {
          runId,
          actionId: parseOptionalString(body.actionId, "actionId") ?? "",
          choice: choiceRaw,
          answer: body.answer,
          action: parseOptionalString(body.action, "action"),
          values: parseOptionalObject(body.values, "values"),
        });
        if (audit) {
          audit.targetKind = run.target.kind;
          audit.targetId = run.target.id;
          audit.targetName = run.target.name;
        }
        sendJson(res, 200, run);
        return true;
      }

      if (sub === "cancel") {
        if (audit) audit.action = "runs.cancel";
        if (method !== "POST") {
          sendMethodNotAllowed(res, ["POST"], audit);
          return true;
        }
        const run = await service.cancelRun(principal, runId);
        if (audit) {
          audit.targetKind = run.target.kind;
          audit.targetId = run.target.id;
          audit.targetName = run.target.name;
        }
        sendJson(res, 200, run);
        return true;
      }
    }

    // -----------------------------------------------------------------------
    // 6. Global SSE Stream & External Untrusted Event Ledger (`/v1/events/*`)
    // -----------------------------------------------------------------------

    if (pathname === "/v1/events/stream") {
      if (audit) audit.action = "events.stream_sse";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const lastEventId = getSingleHeader(req, "last-event-id") ?? null;
      const botId = url.searchParams.get("botId")?.trim() || undefined;
      const groupId = url.searchParams.get("groupId")?.trim() || undefined;
      const typesRaw = url.searchParams.get("types")?.trim();
      const types = typesRaw
        ? typesRaw
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean)
        : undefined;

      service.subscribeGlobalEvents(principal, {
        res,
        lastEventId,
        botId,
        groupId,
        types,
      });
      return true;
    }

    if (pathname === "/v1/events") {
      if (method === "POST") {
        if (audit) audit.action = "events.ingest";
        const body = await readJsonBody(req);
        let target: { kind: "bot" | "group"; id: string } | undefined;
        if (body.target !== undefined && body.target !== null) {
          const tObj = parseOptionalObject(body.target, "target")!;
          const tKind = parseOptionalString(tObj.kind, "target.kind");
          const tId = parseOptionalString(tObj.id, "target.id");
          if ((tKind !== "bot" && tKind !== "group") || !tId) {
            throw badRequest(
              "Field 'target' requires kind ('bot' | 'group') and non-empty id.",
            );
          }
          target = { kind: tKind, id: tId };
        }

        const result = service.emitEvent(principal, {
          source: parseOptionalString(body.source, "source") ?? "",
          type: parseOptionalString(body.type, "type") ?? "",
          eventId: parseOptionalString(body.eventId, "eventId"),
          threadKey: parseOptionalString(body.threadKey, "threadKey"),
          title: parseOptionalString(body.title, "title"),
          summary: parseOptionalString(body.summary, "summary"),
          payload: body.payload,
          target,
          dryRun: parseOptionalBoolean(body.dryRun, "dryRun"),
        });

        if (audit && target) {
          audit.targetKind = target.kind;
          audit.targetId = target.id;
        }
        sendJson(res, result.status === "duplicate" ? 200 : 202, result);
        return true;
      }
      if (method === "GET") {
        if (audit) audit.action = "events.list";
        if (!principal.scopes.has("read")) {
          throw new AppError(
            403,
            "auth/forbidden",
            `Token '${principal.tokenId}' lacks required scope 'read'.`,
          );
        }
        const limit =
          parseIntParam(url.searchParams.get("limit"), "limit", 1, 500) ?? 50;
        const events = service.eventLedger.listRecent({ limit });
        sendJson(res, 200, { events });
        return true;
      }
      sendMethodNotAllowed(res, ["GET", "POST"], audit);
      return true;
    }

    // -----------------------------------------------------------------------
    // 7. Uploads & Auth-Scoped File Downloads (`/v1/uploads`, `/v1/files/:ref`)
    // -----------------------------------------------------------------------

    if (pathname === "/v1/uploads") {
      if (audit) audit.action = "uploads.create";
      if (method !== "POST") {
        sendMethodNotAllowed(res, ["POST"], audit);
        return true;
      }

      const contentType = (getSingleHeader(req, "content-type") ?? "")
        .split(";")[0]
        .trim()
        .toLowerCase();

      if (contentType === "application/json") {
        const body = await readJsonBody(req, {
          maxBytes: INLINE_ATTACHMENT_JSON_MAX_BYTES,
          reserveBudget,
        });
        const data = parseOptionalString(body.data, "data");
        const filename =
          parseOptionalString(body.filename, "filename") ??
          parseOptionalString(body.name, "name") ??
          resolveUploadFilenameHeader(req);
        const result = service.uploadAttachment(principal, { data, filename });
        sendJson(res, 201, result);
        return true;
      }

      // Raw binary upload (`application/octet-stream` or any non-JSON binary content type)
      const buffer = await readRawBody(
        req,
        FILE_LIMITS.maxFileBytes,
        reserveBudget,
      );
      const filename = resolveUploadFilenameHeader(req);
      const result = service.uploadAttachment(principal, { buffer, filename });
      sendJson(res, 201, result);
      return true;
    }

    const fileMatch = /^\/v1\/files\/([^/]+)\/?$/.exec(pathname);
    if (fileMatch) {
      if (audit) audit.action = "files.download";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const fileRef = decodeSegment(fileMatch[1]);
      const { record, contentDisposition } = service.getFileDownload(
        principal,
        fileRef,
      );
      const stat = fs.statSync(record.localPath);

      res.writeHead(200, {
        "Content-Type": record.mime,
        "Content-Length": String(stat.size),
        "Content-Disposition": contentDisposition,
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
      });

      await new Promise<void>((resolve, reject) => {
        const stream = fs.createReadStream(record.localPath);
        stream.once("error", (err) => {
          if (!res.headersSent) {
            reject(err);
          } else {
            res.destroy(err);
            resolve();
          }
        });
        res.once("finish", () => resolve());
        res.once("close", () => {
          stream.destroy();
          resolve();
        });
        stream.pipe(res);
      });
      return true;
    }

    // -----------------------------------------------------------------------
    // 8. Webhooks (`/v1/webhooks`, `/v1/webhooks/:alias/trigger`)
    // -----------------------------------------------------------------------

    if (pathname === "/v1/webhooks") {
      if (audit) audit.action = "webhooks.list";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const result = service.listWebhooks(principal);
      sendJson(res, 200, result);
      return true;
    }

    const webhookTriggerMatch = /^\/v1\/webhooks\/([^/]+)\/trigger\/?$/.exec(
      pathname,
    );
    if (webhookTriggerMatch) {
      if (audit) audit.action = "webhooks.trigger";
      if (method !== "POST") {
        sendMethodNotAllowed(res, ["POST"], audit);
        return true;
      }
      const alias = decodeSegment(webhookTriggerMatch[1]);
      const body = await readJsonBody(req);
      const idempotencyKey = resolveIdempotencyKey(req, body);
      const authMode = parseOptionalString(body.authMode, "authMode") as
        | WebhookAuthMode
        | undefined;
      if (
        authMode !== undefined &&
        authMode !== "bearer" &&
        authMode !== "standard-webhooks" &&
        authMode !== "hmac-hex"
      ) {
        throw badRequest(
          "Field 'authMode' must be 'bearer', 'standard-webhooks', or 'hmac-hex'.",
        );
      }
      const outputSchema = parseOptionalObject(
        body.outputSchema,
        "outputSchema",
      ) as JsonSchema | undefined;

      const { signal, cleanup } = createResponseDisconnectController(res);
      try {
        const result = await service.triggerWebhook(principal, {
          alias,
          payload: parseOptionalObject(body.payload, "payload"),
          text: parseOptionalString(body.text, "text"),
          authMode,
          idempotencyKey,
          attachDropbox: parseOptionalBoolean(body.attachDropbox, "attachDropbox"),
          waitSeconds: parseOptionalNumber(body.waitSeconds, "waitSeconds"),
          outputSchema,
          critical: parseOptionalBoolean(body.critical, "critical"),
          signal,
        });
        if (audit) {
          audit.runId = result.runId;
          audit.targetKind = result.run.target.kind;
          audit.targetId = result.run.target.id;
          audit.targetName = result.run.target.name;
        }
        sendJson(res, statusForRunDispatch(result.status), result);
      } finally {
        cleanup();
      }
      return true;
    }

    // -----------------------------------------------------------------------
    // 9. Grok Bot-Native Routes (`search/x`, `usage`, `routines`, `inbox`, `trace`, `pages`, `daemon`)
    // -----------------------------------------------------------------------

    if (pathname === "/v1/search/x") {
      if (audit) audit.action = "search.x";
      if (method !== "POST") {
        sendMethodNotAllowed(res, ["POST"], audit);
        return true;
      }
      const body = await readJsonBody(req);
      const query = parseOptionalString(body.query, "query") ?? "";
      if (!query.trim()) {
        throw badRequest("Field 'query' is required.");
      }
      const mode = parseOptionalString(body.mode, "mode");
      if (mode !== undefined && mode !== "auto" && mode !== "fast" && mode !== "deep") {
        throw badRequest("Field 'mode' must be 'auto', 'fast', or 'deep'.");
      }
      const { signal, cleanup } = createResponseDisconnectController(res);
      try {
        const result = await service.searchX(principal, {
          query,
          mode,
          bot: parseOptionalString(body.bot, "bot"),
          allowedHandles: parseOptionalStringArray(
            body.allowedHandles,
            "allowedHandles",
          ),
          excludedHandles: parseOptionalStringArray(
            body.excludedHandles,
            "excludedHandles",
          ),
          fromDate: parseOptionalString(body.fromDate, "fromDate"),
          toDate: parseOptionalString(body.toDate, "toDate"),
          limit: parseOptionalNumber(body.limit, "limit"),
          includeQuotes: parseOptionalBoolean(body.includeQuotes, "includeQuotes"),
          outputSchema: parseOptionalObject(body.outputSchema, "outputSchema"),
          signal,
        });
        if (audit && result.runId) {
          audit.runId = result.runId;
        }
        sendJson(res, 200, result);
      } finally {
        cleanup();
      }
      return true;
    }

    if (pathname === "/v1/usage") {
      if (audit) audit.action = "usage";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const result = service.getUsage(principal, {
        forceLiveRefresh: parseBoolParam(url.searchParams.get("forceLiveRefresh")),
        includeProjection: parseBoolParam(url.searchParams.get("includeProjection")),
      });
      sendJson(res, 200, result);
      return true;
    }

    if (pathname === "/v1/routines") {
      if (audit) audit.action = "routines.list";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const result = service.listRoutines(principal, {
        bot: url.searchParams.get("bot") ?? undefined,
        enabledOnly: parseBoolParam(url.searchParams.get("enabledOnly")),
        triggerType: url.searchParams.get("triggerType") ?? undefined,
        includeRuns: parseBoolParam(url.searchParams.get("includeRuns")),
      });
      sendJson(res, 200, result);
      return true;
    }

    if (pathname === "/v1/inbox") {
      if (audit) audit.action = "inbox.list";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const result = service.getPermissionInbox(principal, {
        bot: url.searchParams.get("bot") ?? undefined,
        includeResolved: parseBoolParam(url.searchParams.get("includeResolved")),
      });
      sendJson(res, 200, result);
      return true;
    }

    if (pathname === "/v1/trace") {
      if (audit) audit.action = "trace.bot2bot";
      if (method !== "GET") {
        sendMethodNotAllowed(res, ["GET"], audit);
        return true;
      }
      const result = service.getBot2BotTrace(principal, {
        bot: url.searchParams.get("bot") ?? undefined,
        sinceIso: url.searchParams.get("sinceIso") ?? undefined,
        limit: parseIntParam(url.searchParams.get("limit"), "limit", 1, 500),
      });
      sendJson(res, 200, result);
      return true;
    }

    if (pathname === "/v1/pages") {
      if (method === "GET") {
        if (audit) audit.action = "pages.list";
        const result = await service.pages(principal, {
          action: "list",
          bot: url.searchParams.get("bot") ?? undefined,
        });
        sendJson(res, 200, result);
        return true;
      }
      if (method === "POST") {
        if (audit) audit.action = "pages.action";
        const body = await readJsonBody(req);
        const action = parseOptionalString(body.action, "action") as
          | PagesInput["action"]
          | undefined;
        if (action !== "list" && action !== "read" && action !== "export_markdown") {
          throw badRequest("Field 'action' must be 'list', 'read', or 'export_markdown'.");
        }
        const { signal, cleanup } = createResponseDisconnectController(res);
        try {
          const result = await service.pages(principal, {
            action,
            bot: parseOptionalString(body.bot, "bot"),
            pageId: parseOptionalString(body.pageId, "pageId"),
            outFile: parseOptionalString(body.outFile, "outFile"),
            signal,
          });
          sendJson(res, 200, result);
        } finally {
          cleanup();
        }
        return true;
      }
      sendMethodNotAllowed(res, ["GET", "POST"], audit);
      return true;
    }

    if (pathname === "/v1/daemon") {
      if (method === "GET") {
        if (audit) audit.action = "daemon.status";
        const result = service.daemonBridge(principal, { action: "status" });
        sendJson(res, 200, result);
        return true;
      }
      if (method === "POST") {
        if (audit) audit.action = "daemon.bridge";
        const body = await readJsonBody(req);
        const action = parseOptionalString(body.action, "action") as
          | DaemonBridgeInput["action"]
          | undefined;
        if (
          action !== "status" &&
          action !== "stage_input" &&
          action !== "read_artifact" &&
          action !== "list_artifacts"
        ) {
          throw badRequest(
            "Field 'action' must be 'status', 'stage_input', 'read_artifact', or 'list_artifacts'.",
          );
        }
        const result = service.daemonBridge(principal, {
          action,
          runId: parseOptionalString(body.runId, "runId"),
          localPaths: parseOptionalStringArray(body.localPaths, "localPaths"),
          artifactName: parseOptionalString(body.artifactName, "artifactName"),
        });
        sendJson(res, 200, result);
        return true;
      }
      sendMethodNotAllowed(res, ["GET", "POST"], audit);
      return true;
    }

    return false;
  };

  return {
    handleCallback,
    handleV1,
  };
}
