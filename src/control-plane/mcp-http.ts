/**
 * Copyright 2026 euanformoney
 * SPDX-License-Identifier: Apache-2.0
 *
 * MCP 2025-03-26 Streamable HTTP endpoint (`/mcp`) and transport-agnostic
 * JSON-RPC 2.0 dispatcher for the grokbot-link Unified Local Control Plane.
 *
 * Shares the exact same `GrokbotLinkService`, scoped `AuthPrincipal`, error
 * sanitization (`publicError` / `sanitizeErrorMessage`), and audit metadata
 * contract as `/v1/*` REST routes and `mcp-stdio.ts`.
 */

import crypto from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AuthPrincipal, EffectiveScopeCheck } from "../core/auth.js";
import { hasScope } from "../core/auth.js";
import type { PublicRunView } from "../core/db.js";
import { TERMINAL_RUN_STATUSES } from "../core/db.js";
import {
  AppError,
  badRequest,
  forbidden,
  notFound,
  payloadTooLarge,
  publicError,
  sanitizeErrorMessage,
} from "../core/errors.js";
import type { JsonSchema } from "../core/schema-validate.js";
import type { TransportKind, WebhookAuthMode } from "../transports/types.js";
import type { MemoryScopeKind } from "./memory.js";
import type {
  AttachmentInput,
  BotLifecycleInput,
  DaemonBridgeInput,
  GrokbotLinkService,
  PagesInput,
  TriggerWebhookResult,
} from "./service.js";
import { SERVICE_VERSION } from "./service.js";
import type {
  McpResourceDescriptor,
  McpResourceTemplateDescriptor,
} from "./mcp-tools.js";
import {
  assertAllToolSchemasFlat,
  filterToolsForScopes,
  isToolScopeAuthorized,
  LEGACY_TOOL_ALIASES,
  MCP_PROTOCOL_VERSION,
  MCP_RESOURCE_TEMPLATES,
  MCP_TOOL_BY_NAME,
} from "./mcp-tools.js";

const DEFAULT_JSON_BODY_LIMIT_BYTES = 1 * 1024 * 1024; // 1 MiB
const MULTIMODAL_JSON_BODY_LIMIT_BYTES = 48 * 1024 * 1024; // 48 MiB (accommodates 32 MiB base64 attachments)
const MAX_BATCH_SIZE = 64;
const MAX_LEGACY_SEND_ENTRIES = 1_024;

// Fail fast at module initialization if any tool schema ever introduces a forbidden keyword.
assertAllToolSchemasFlat();

export interface McpAuditSink {
  action?: string;
  targetKind?: string | null;
  targetId?: string | null;
  targetName?: string | null;
  runId?: string | null;
  errorCode?: string | null;
}

export interface McpDispatchOptions {
  audit?: McpAuditSink;
  signal?: AbortSignal;
  sessionId?: string;
}

export interface McpHttpDeps {
  service: GrokbotLinkService;
  serverName?: string;
  serverVersion?: string;
}

export interface McpToolContentText {
  type: "text";
  text: string;
}

export interface McpToolContentImage {
  type: "image";
  data: string;
  mimeType: string;
}

export type McpToolContentBlock = McpToolContentText | McpToolContentImage;

export interface McpToolSuccessResult {
  content: McpToolContentBlock[];
  structuredContent: Record<string, unknown>;
}

export interface McpToolErrorResult {
  isError: true;
  content: McpToolContentText[];
}

export type McpToolCallResult = McpToolSuccessResult | McpToolErrorResult;

interface JsonRpcRequestLike {
  jsonrpc?: unknown;
  id?: unknown;
  method?: unknown;
  params?: unknown;
}

interface JsonRpcSuccessResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result: unknown;
}

interface JsonRpcErrorResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  error: {
    code: number;
    message: string;
    data?: unknown;
  };
}

type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

interface InFlightEntry {
  controller: AbortController;
  tokenId: string;
  sessionId: string | null;
  requestKey: string;
  runId?: string;
}

export interface McpDispatcher {
  processMessage(
    principal: AuthPrincipal | null,
    message: unknown,
    options?: McpDispatchOptions,
  ): Promise<unknown | null>;
  cancelRequest(
    requestId: string | number,
    options?: { sessionId?: string; tokenId?: string },
  ): boolean;
  cancelSession(sessionId: string): number;
  getInFlightCount(): number;
}

export type McpHttpHandler = ((
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  principal: AuthPrincipal | null,
  audit?: McpAuditSink,
) => Promise<boolean>) & {
  dispatcher: McpDispatcher;
};

function isGrokbotLinkService(
  value: GrokbotLinkService | McpHttpDeps,
): value is GrokbotLinkService {
  return (
    typeof value === "object" &&
    value !== null &&
    "listBots" in value &&
    typeof (value as GrokbotLinkService).listBots === "function"
  );
}

function normalizeDeps(serviceOrDeps: GrokbotLinkService | McpHttpDeps): {
  service: GrokbotLinkService;
  serverName: string;
  serverVersion: string;
} {
  if (isGrokbotLinkService(serviceOrDeps)) {
    return {
      service: serviceOrDeps,
      serverName: "grokbot-link",
      serverVersion: serviceOrDeps.version || SERVICE_VERSION,
    };
  }
  return {
    service: serviceOrDeps.service,
    serverName: serviceOrDeps.serverName ?? "grokbot-link",
    serverVersion:
      serviceOrDeps.serverVersion ??
      serviceOrDeps.service.version ??
      SERVICE_VERSION,
  };
}

function rpcResult(
  id: string | number | null,
  result: unknown,
): JsonRpcSuccessResponse {
  return { jsonrpc: "2.0", id, result };
}

function rpcError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcErrorResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  };
}

function isValidRpcId(id: unknown): id is string | number | null {
  return (
    id === null ||
    typeof id === "string" ||
    (typeof id === "number" && Number.isFinite(id))
  );
}

function toRecord(value: unknown, fieldName: string): Record<string, unknown> {
  if (value === undefined || value === null) {
    return {};
  }
  if (typeof value !== "object" || Array.isArray(value)) {
    throw badRequest(`'${fieldName}' must be a JSON object.`);
  }
  return value as Record<string, unknown>;
}

function requireNonEmptyString(
  args: Record<string, unknown>,
  key: string,
): string {
  const val = args[key];
  if (typeof val !== "string" || val.trim().length === 0) {
    throw badRequest(`'${key}' must be a non-empty string.`);
  }
  return val.trim();
}

function optionalString(
  args: Record<string, unknown>,
  key: string,
): string | undefined {
  const val = args[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== "string") {
    throw badRequest(`'${key}' must be a string.`);
  }
  return val;
}

function optionalNumber(
  args: Record<string, unknown>,
  key: string,
): number | undefined {
  const val = args[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== "number" || !Number.isFinite(val)) {
    throw badRequest(`'${key}' must be a finite number.`);
  }
  return val;
}

function optionalBoolean(
  args: Record<string, unknown>,
  key: string,
): boolean | undefined {
  const val = args[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== "boolean") {
    throw badRequest(`'${key}' must be a boolean.`);
  }
  return val;
}

function optionalStringArray(
  args: Record<string, unknown>,
  key: string,
): string[] | undefined {
  const val = args[key];
  if (val === undefined || val === null) return undefined;
  if (!Array.isArray(val) || !val.every((item) => typeof item === "string")) {
    throw badRequest(`'${key}' must be an array of strings.`);
  }
  return val as string[];
}

function optionalPlainObject(
  args: Record<string, unknown>,
  key: string,
): Record<string, unknown> | undefined {
  const val = args[key];
  if (val === undefined || val === null) return undefined;
  if (typeof val !== "object" || Array.isArray(val)) {
    throw badRequest(`'${key}' must be a JSON object.`);
  }
  return val as Record<string, unknown>;
}

function optionalAttachments(
  args: Record<string, unknown>,
): AttachmentInput[] | undefined {
  const val = args.attachments;
  if (val === undefined || val === null) return undefined;
  if (!Array.isArray(val)) {
    throw badRequest("'attachments' must be an array.");
  }
  const out: AttachmentInput[] = [];
  for (const item of val) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw badRequest("Each item in 'attachments' must be a JSON object.");
    }
    const rec = item as Record<string, unknown>;
    out.push({
      ...(typeof rec.uploadId === "string" ? { uploadId: rec.uploadId } : {}),
      ...(typeof rec.name === "string" ? { name: rec.name } : {}),
      ...(typeof rec.data === "string" ? { data: rec.data } : {}),
    });
  }
  return out;
}

/**
 * Defense-in-depth scrubbing of Run error messages before leaving the MCP boundary.
 */
function sanitizePublicRun(run: PublicRunView): PublicRunView {
  if (!run.error) return run;
  return {
    ...run,
    error: {
      code: run.error.code,
      message: sanitizeErrorMessage(run.error.message),
    },
  };
}

function sanitizeTriggerWebhookResult(
  result: TriggerWebhookResult,
): TriggerWebhookResult {
  return {
    ...result,
    run: sanitizePublicRun(result.run),
  };
}

function toolOk(data: Record<string, unknown>): McpToolSuccessResult {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
  };
}

function toolErr(error: unknown, audit?: McpAuditSink): McpToolErrorResult {
  const safe = publicError(error);
  if (audit) {
    audit.errorCode = safe.body.error.code;
  }
  return {
    isError: true,
    content: [{ type: "text", text: JSON.stringify(safe.body) }],
  };
}

function principalHasScope(
  principal: AuthPrincipal | null,
  scope: string,
): boolean {
  if (!principal) return true;
  return hasScope(principal, scope as EffectiveScopeCheck);
}

function makeInFlightMapKey(
  tokenId: string,
  sessionId: string | null,
  requestId: string | number,
): string {
  return JSON.stringify([tokenId, sessionId ?? "", typeof requestId, String(requestId)]);
}

function linkAbortSignals(
  parent: AbortSignal | undefined,
  child: AbortController,
): () => void {
  if (!parent) return () => {};
  if (parent.aborted) {
    child.abort(parent.reason);
    return () => {};
  }
  const onAbort = () => child.abort(parent.reason);
  parent.addEventListener("abort", onAbort, { once: true });
  return () => {
    parent.removeEventListener("abort", onAbort);
  };
}

/**
 * Creates a transport-agnostic MCP 2025-03-26 JSON-RPC dispatcher backed by
 * `GrokbotLinkService`. Maintains stateful `notifications/cancelled` tracking
 * across concurrent requests and sessions.
 */
export function createMcpDispatcher(
  serviceOrDeps: GrokbotLinkService | McpHttpDeps,
): McpDispatcher {
  const { service, serverName, serverVersion } = normalizeDeps(serviceOrDeps);
  const inFlight = new Map<string, InFlightEntry>();
  const legacySends = new Map<string, { runId: string }>();
  let legacyAfter = 0;

  function listAllowedTools(principal: AuthPrincipal | null) {
    return filterToolsForScopes((scope) => principalHasScope(principal, scope));
  }

  function listResources(
    principal: AuthPrincipal | null,
  ): McpResourceDescriptor[] {
    if (!principalHasScope(principal, "read")) {
      return [];
    }
    const { bots } = service.listBots(principal, { limit: 500 });
    const { groups } = service.listGroups(principal);
    const canReadMemory = principalHasScope(principal, "memory:read");

    const resources: McpResourceDescriptor[] = [
      {
        uri: "grokbot://team/bots",
        name: "Authorized Bots",
        description: "Authorized Grok Bots snapshot from L0 local persistence.",
        mimeType: "application/json",
      },
      {
        uri: "grokbot://team/groups",
        name: "Authorized Groups",
        description: "Authorized native and virtual Grok Bot groups.",
        mimeType: "application/json",
      },
    ];

    if (canReadMemory) {
      for (const bot of bots) {
        resources.push({
          uri: `grokbot://bots/${encodeURIComponent(bot.id)}/memory`,
          name: `${bot.name} memory`,
          description: `3-scope Markdown memory entries for bot ${bot.name}.`,
          mimeType: "application/json",
        });
      }
      for (const group of groups) {
        resources.push({
          uri: `grokbot://groups/${encodeURIComponent(group.id)}/memory`,
          name: `${group.name} memory`,
          description: `3-scope Markdown memory entries for group ${group.name}.`,
          mimeType: "application/json",
        });
      }
    }

    return resources;
  }

  function listResourceTemplates(
    principal: AuthPrincipal | null,
  ): McpResourceTemplateDescriptor[] {
    if (!principalHasScope(principal, "read")) {
      return [];
    }
    const canReadMemory = principalHasScope(principal, "memory:read");
    return MCP_RESOURCE_TEMPLATES.filter((tpl) => {
      if (tpl.uriTemplate.endsWith("/memory")) {
        return canReadMemory;
      }
      return true;
    });
  }

  function readResource(principal: AuthPrincipal | null, uri: unknown) {
    if (!principalHasScope(principal, "read")) {
      throw forbidden(
        'The "read" scope is required to read MCP resources.',
        "auth/forbidden",
        { requiredScope: "read" },
      );
    }
    const raw = typeof uri === "string" ? uri.trim() : "";
    if (!raw) {
      throw badRequest("Resource 'uri' is required.");
    }

    if (raw === "grokbot://team/bots") {
      const data = service.listBots(principal, { limit: 500 });
      return {
        contents: [
          {
            uri: raw,
            mimeType: "application/json",
            text: JSON.stringify(data, null, 2),
          },
        ],
      };
    }

    if (raw === "grokbot://team/groups") {
      const data = service.listGroups(principal);
      return {
        contents: [
          {
            uri: raw,
            mimeType: "application/json",
            text: JSON.stringify(data, null, 2),
          },
        ],
      };
    }

    const botMatch = /^grokbot:\/\/bots\/([^/]+)\/memory$/.exec(raw);
    if (botMatch) {
      if (!principalHasScope(principal, "memory:read")) {
        throw forbidden(
          'Memory resource access requires "read" or "memory:write" scope.',
          "auth/forbidden",
          { requiredScope: "memory:read" },
        );
      }
      const botId = decodeURIComponent(botMatch[1]);
      const data = service.readMemory(principal, { kind: "bot", id: botId });
      return {
        contents: [
          {
            uri: raw,
            mimeType: "application/json",
            text: JSON.stringify(data, null, 2),
          },
        ],
      };
    }

    const groupMatch = /^grokbot:\/\/groups\/([^/]+)\/memory$/.exec(raw);
    if (groupMatch) {
      if (!principalHasScope(principal, "memory:read")) {
        throw forbidden(
          'Memory resource access requires "read" or "memory:write" scope.',
          "auth/forbidden",
          { requiredScope: "memory:read" },
        );
      }
      const groupId = decodeURIComponent(groupMatch[1]);
      const data = service.readMemory(principal, {
        kind: "group",
        id: groupId,
      });
      return {
        contents: [
          {
            uri: raw,
            mimeType: "application/json",
            text: JSON.stringify(data, null, 2),
          },
        ],
      };
    }

    throw notFound(`Unknown MCP resource URI: ${raw}`, "mcp/resource-not-found");
  }

  async function callTool(
    principal: AuthPrincipal | null,
    rawName: string,
    rawArgs: unknown,
    audit: McpAuditSink | undefined,
    signal: AbortSignal,
    inFlightEntry?: InFlightEntry,
  ): Promise<McpToolSuccessResult> {
    if (signal.aborted) {
      throw new AppError(499, "api/cancelled", "Request was cancelled by client.");
    }

    const args = toRecord(rawArgs, "arguments");
    const tokenKey = principal?.tokenId ?? "local";

    // Hidden backward-compatibility aliases matching DS-Bot
    if (rawName === "send_to_bot" || rawName === "send_to_group") {
      const mapped =
        rawName === "send_to_bot"
          ? "grokbot_send_to_bot"
          : "grokbot_send_to_group";
      const result = await callTool(
        principal,
        mapped,
        args,
        audit,
        signal,
        inFlightEntry,
      );
      const run = result.structuredContent as unknown as PublicRunView;
      const after = (legacyAfter = Math.max(Date.now(), legacyAfter + 1));
      const key = JSON.stringify([tokenKey, after]);
      legacySends.set(key, { runId: run.runId });
      if (legacySends.size > MAX_LEGACY_SEND_ENTRIES) {
        const oldest = legacySends.keys().next().value;
        if (oldest) legacySends.delete(oldest);
      }
      return toolOk({ sent: true, after, runId: run.runId });
    }

    if (rawName === "wait_for_reply") {
      if (!principalHasScope(principal, "read")) {
        throw forbidden("Waiting requires 'read' scope.", "auth/forbidden", {
          requiredScope: "read",
        });
      }
      const saved =
        args.after !== undefined
          ? legacySends.get(JSON.stringify([tokenKey, args.after]))
          : undefined;
      const runId =
        typeof args.runId === "string" && args.runId.trim()
          ? args.runId.trim()
          : saved?.runId;
      if (!runId) {
        throw badRequest(
          "Unknown legacy wait handle; pass runId returned by send_to_bot or grokbot_send_to_bot.",
          "mcp/legacy-handle-expired",
        );
      }
      const timeoutSec = Math.min(
        300,
        Math.max(0, Number(args.timeout ?? 50) || 0),
      );
      if (audit) {
        audit.action = "mcp:wait_for_reply";
        audit.runId = runId;
      }
      let run = service.getRun(principal, runId);
      if (!TERMINAL_RUN_STATUSES.has(run.status) && run.status !== "waiting_human" && timeoutSec > 0) {
        await service.sse.waitForRunSettlement(runId, timeoutSec * 1000, signal);
        if (signal.aborted) {
          throw new AppError(499, "api/cancelled", "Request was cancelled by client.");
        }
        run = service.getRun(principal, runId);
      }
      const safeRun = sanitizePublicRun(run);
      return toolOk({
        done: TERMINAL_RUN_STATUSES.has(safeRun.status),
        working: safeRun.status === "queued" || safeRun.status === "running",
        status: safeRun.status,
        messages: safeRun.output?.messages ?? [],
        text: safeRun.output?.text ?? "",
        after: args.after ?? null,
        runId: safeRun.runId,
      });
    }

    const canonicalName = LEGACY_TOOL_ALIASES[rawName] ?? rawName;
    const spec = MCP_TOOL_BY_NAME.get(canonicalName);
    if (!spec) {
      throw notFound(`Unknown MCP tool '${rawName}'.`, "mcp/unknown-tool");
    }

    if (
      !isToolScopeAuthorized(spec, (scope) =>
        principalHasScope(principal, scope),
      )
    ) {
      throw forbidden(
        `Tool '${spec.name}' is not authorized for this token.`,
        "auth/forbidden",
        { requiredScope: spec.scope },
      );
    }

    if (audit) {
      audit.action = `mcp:${spec.name}`;
    }

    switch (spec.name) {
      // ---------------------------------------------------------------------
      // Category 1 — 12 DS-Bot 1:1 Parity Tools
      // ---------------------------------------------------------------------
      case "grokbot_list_bots": {
        const res = service.listBots(principal, {
          includeHidden: optionalBoolean(args, "includeHidden"),
          includeArchived: optionalBoolean(args, "includeArchived"),
          filter: optionalString(args, "filter"),
          unreadOnly: optionalBoolean(args, "unreadOnly"),
          awaitingOnly: optionalBoolean(args, "awaitingOnly"),
          limit: optionalNumber(args, "limit"),
        });
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_list_groups": {
        const res = service.listGroups(principal);
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_send_to_bot": {
        const bot = requireNonEmptyString(args, "bot");
        const run = await service.sendToBot(principal, {
          bot,
          text: optionalString(args, "text"),
          attachments: optionalAttachments(args),
          mode: optionalString(args, "mode"),
          waitSeconds: optionalNumber(args, "waitSeconds"),
          idempotencyKey: optionalString(args, "idempotencyKey"),
          transport: optionalString(args, "transport") as
            | TransportKind
            | undefined,
          outputSchema: optionalPlainObject(args, "outputSchema") as
            | JsonSchema
            | undefined,
          critical: optionalBoolean(args, "critical"),
          attachDropbox: optionalBoolean(args, "attachDropbox"),
          signal,
        });
        const safeRun = sanitizePublicRun(run);
        if (inFlightEntry) inFlightEntry.runId = safeRun.runId;
        if (audit) {
          audit.targetKind = "bot";
          audit.targetId = safeRun.target.id;
          audit.targetName = safeRun.target.name;
          audit.runId = safeRun.runId;
        }
        return toolOk(safeRun as unknown as Record<string, unknown>);
      }

      case "grokbot_send_to_group": {
        const group = requireNonEmptyString(args, "group");
        const run = await service.sendToGroup(principal, {
          group,
          text: optionalString(args, "text"),
          attachments: optionalAttachments(args),
          mentions: optionalStringArray(args, "mentions"),
          waitSeconds: optionalNumber(args, "waitSeconds"),
          idempotencyKey: optionalString(args, "idempotencyKey"),
          signal,
        });
        const safeRun = sanitizePublicRun(run);
        if (inFlightEntry) inFlightEntry.runId = safeRun.runId;
        if (audit) {
          audit.targetKind = "group";
          audit.targetId = safeRun.target.id;
          audit.targetName = safeRun.target.name;
          audit.runId = safeRun.runId;
        }
        return toolOk(safeRun as unknown as Record<string, unknown>);
      }

      case "grokbot_get_run": {
        const runId = requireNonEmptyString(args, "runId");
        const run = service.getRun(principal, runId, {
          includeToolCalls: optionalBoolean(args, "includeToolCalls"),
        });
        const safeRun = sanitizePublicRun(run);
        if (audit) {
          audit.runId = safeRun.runId;
          audit.targetKind = safeRun.target.kind;
          audit.targetId = safeRun.target.id;
          audit.targetName = safeRun.target.name;
        }
        return toolOk(safeRun as unknown as Record<string, unknown>);
      }

      case "grokbot_respond_run": {
        const runId = requireNonEmptyString(args, "runId");
        const actionId = requireNonEmptyString(args, "actionId");
        const choice = optionalString(args, "choice");
        if (choice !== undefined && choice !== "allow" && choice !== "reject") {
          throw badRequest("'choice' must be 'allow' or 'reject'.");
        }
        const run = await service.respondRun(principal, {
          runId,
          actionId,
          choice,
          answer: args.answer,
          action: optionalString(args, "action"),
          values: optionalPlainObject(args, "values"),
        });
        const safeRun = sanitizePublicRun(run);
        if (audit) {
          audit.runId = safeRun.runId;
          audit.targetKind = safeRun.target.kind;
          audit.targetId = safeRun.target.id;
        }
        return toolOk(safeRun as unknown as Record<string, unknown>);
      }

      case "grokbot_cancel_run": {
        const runId = requireNonEmptyString(args, "runId");
        const run = await service.cancelRun(principal, runId);
        const safeRun = sanitizePublicRun(run);
        if (audit) {
          audit.runId = safeRun.runId;
          audit.targetKind = safeRun.target.kind;
          audit.targetId = safeRun.target.id;
        }
        return toolOk(safeRun as unknown as Record<string, unknown>);
      }

      case "grokbot_read_history": {
        const kind = requireNonEmptyString(args, "kind");
        if (kind !== "bot" && kind !== "group") {
          throw badRequest("'kind' must be 'bot' or 'group'.");
        }
        const id = requireNonEmptyString(args, "id");
        const hist = service.readHistory(principal, {
          kind,
          id,
          limit: optionalNumber(args, "limit") ?? 40,
          cursor: optionalString(args, "cursor"),
          includeToolCalls: optionalBoolean(args, "includeToolCalls"),
        });
        if (audit) {
          audit.targetKind = kind;
          audit.targetId = hist.targetId;
          audit.targetName = hist.botName ?? hist.groupName ?? null;
        }
        return toolOk(hist as unknown as Record<string, unknown>);
      }

      case "grokbot_read_file": {
        const fileRef = requireNonEmptyString(args, "fileRef");
        const result = service.readFile(principal, fileRef);
        if (result.kind === "image") {
          const meta = {
            fileRef: result.fileRef,
            name: result.name,
            mime: result.mime,
            size: result.size,
          };
          return {
            content: [
              {
                type: "image",
                data: result.base64,
                mimeType: result.mime,
              },
              {
                type: "text",
                text: JSON.stringify(meta, null, 2),
              },
            ],
            structuredContent: meta,
          };
        }
        if (result.kind === "text") {
          const structured = {
            fileRef: result.fileRef,
            name: result.name,
            mime: result.mime,
            size: result.size,
            text: result.text,
          };
          return {
            content: [{ type: "text", text: result.text }],
            structuredContent: structured,
          };
        }
        return toolOk({
          fileRef: result.fileRef,
          name: result.name,
          mime: result.mime,
          size: result.size,
          downloadPath: result.downloadPath,
          note: result.note,
        });
      }

      case "grokbot_read_memory": {
        const kind = requireNonEmptyString(args, "kind");
        if (kind !== "bot" && kind !== "group" && kind !== "team") {
          throw badRequest("'kind' must be 'bot', 'group', or 'team'.");
        }
        const res = service.readMemory(principal, {
          kind: kind as MemoryScopeKind,
          id: optionalString(args, "id"),
          q: optionalString(args, "q"),
        });
        if (audit) {
          audit.targetKind = kind;
          audit.targetId = optionalString(args, "id") ?? null;
        }
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_write_memory": {
        const kind = requireNonEmptyString(args, "kind");
        if (kind !== "bot" && kind !== "group" && kind !== "team") {
          throw badRequest("'kind' must be 'bot', 'group', or 'team'.");
        }
        const action = optionalString(args, "action") ?? "add";
        if (action !== "add" && action !== "edit" && action !== "delete") {
          throw badRequest("'action' must be 'add', 'edit', or 'delete'.");
        }
        const res = service.writeMemory(principal, {
          action,
          kind: kind as MemoryScopeKind,
          id: optionalString(args, "id"),
          entryId: optionalString(args, "entryId"),
          text: optionalString(args, "text"),
          topic: optionalString(args, "topic"),
          pinned: optionalBoolean(args, "pinned"),
        });
        if (audit) {
          audit.targetKind = kind;
          audit.targetId = optionalString(args, "id") ?? null;
        }
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_emit_event": {
        const source = requireNonEmptyString(args, "source");
        const type = requireNonEmptyString(args, "type");
        const targetObj = optionalPlainObject(args, "target");
        let target: { kind: "bot" | "group"; id: string } | undefined;
        if (targetObj) {
          const targetKind = requireNonEmptyString(targetObj, "kind");
          if (targetKind !== "bot" && targetKind !== "group") {
            throw badRequest("'target.kind' must be 'bot' or 'group'.");
          }
          target = {
            kind: targetKind,
            id: requireNonEmptyString(targetObj, "id"),
          };
        }
        const res = service.emitEvent(principal, {
          source,
          type,
          eventId: optionalString(args, "eventId"),
          threadKey: optionalString(args, "threadKey"),
          title: optionalString(args, "title"),
          summary: optionalString(args, "summary"),
          payload: args.payload,
          target,
          dryRun: optionalBoolean(args, "dryRun"),
        });
        if (audit && target) {
          audit.targetKind = target.kind;
          audit.targetId = target.id;
        }
        return toolOk(res as unknown as Record<string, unknown>);
      }

      // ---------------------------------------------------------------------
      // Category 2 — 11 Grok Bot-Native Tools
      // ---------------------------------------------------------------------
      case "grokbot_search_x": {
        const query = requireNonEmptyString(args, "query");
        const mode = optionalString(args, "mode");
        if (
          mode !== undefined &&
          mode !== "auto" &&
          mode !== "fast" &&
          mode !== "deep"
        ) {
          throw badRequest("'mode' must be 'auto', 'fast', or 'deep'.");
        }
        const res = await service.searchX(principal, {
          query,
          mode,
          bot: optionalString(args, "bot"),
          allowedHandles: optionalStringArray(args, "allowedHandles"),
          excludedHandles: optionalStringArray(args, "excludedHandles"),
          fromDate: optionalString(args, "fromDate"),
          toDate: optionalString(args, "toDate"),
          limit: optionalNumber(args, "limit"),
          includeQuotes: optionalBoolean(args, "includeQuotes"),
          outputSchema: optionalPlainObject(args, "outputSchema"),
          signal,
        });
        if (audit && res.runId) {
          audit.runId = res.runId;
        }
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_usage": {
        const res = service.getUsage(principal, {
          forceLiveRefresh: optionalBoolean(args, "forceLiveRefresh"),
          includeProjection: optionalBoolean(args, "includeProjection"),
        });
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_list_routines": {
        const res = service.listRoutines(principal, {
          bot: optionalString(args, "bot"),
          enabledOnly: optionalBoolean(args, "enabledOnly"),
          triggerType: optionalString(args, "triggerType"),
          includeRuns: optionalBoolean(args, "includeRuns"),
        });
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_trigger_webhook": {
        const alias = requireNonEmptyString(args, "alias");
        const authMode = optionalString(args, "authMode");
        if (
          authMode !== undefined &&
          authMode !== "bearer" &&
          authMode !== "standard-webhooks" &&
          authMode !== "hmac-hex"
        ) {
          throw badRequest(
            "'authMode' must be 'bearer', 'standard-webhooks', or 'hmac-hex'.",
          );
        }
        const res = await service.triggerWebhook(principal, {
          alias,
          payload: optionalPlainObject(args, "payload"),
          text: optionalString(args, "text"),
          authMode: authMode as WebhookAuthMode | undefined,
          idempotencyKey: optionalString(args, "idempotencyKey"),
          attachDropbox: optionalBoolean(args, "attachDropbox"),
          waitSeconds: optionalNumber(args, "waitSeconds"),
          outputSchema: optionalPlainObject(args, "outputSchema") as
            | JsonSchema
            | undefined,
          critical: optionalBoolean(args, "critical"),
          signal,
        });
        const safeRes = sanitizeTriggerWebhookResult(res);
        if (inFlightEntry) inFlightEntry.runId = safeRes.runId;
        if (audit) {
          audit.runId = safeRes.runId;
          audit.targetKind = safeRes.run.target.kind;
          audit.targetId = safeRes.run.target.id;
          audit.targetName = safeRes.run.target.name;
        }
        return toolOk(safeRes as unknown as Record<string, unknown>);
      }

      case "grokbot_bot_lifecycle": {
        const action = requireNonEmptyString(args, "action");
        if (
          action !== "inspect" &&
          action !== "export_template" &&
          action !== "create" &&
          action !== "update" &&
          action !== "delete"
        ) {
          throw badRequest(
            "'action' must be one of inspect, export_template, create, update, delete.",
          );
        }
        const res = await service.botLifecycle(principal, {
          action: action as BotLifecycleInput["action"],
          bot: optionalString(args, "bot"),
          name: optionalString(args, "name"),
          description: optionalString(args, "description"),
          shape: optionalString(args, "shape"),
          color: optionalString(args, "color"),
          systemPrompt: optionalString(args, "systemPrompt"),
          promptFile: optionalString(args, "promptFile"),
          confirmName: optionalString(args, "confirmName"),
          signal,
        });
        if (audit && res.bot) {
          audit.targetKind = "bot";
          audit.targetId = res.bot.id;
          audit.targetName = res.bot.name;
        }
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_daemon_bridge": {
        const action = requireNonEmptyString(args, "action");
        if (
          action !== "status" &&
          action !== "stage_input" &&
          action !== "read_artifact" &&
          action !== "list_artifacts"
        ) {
          throw badRequest(
            "'action' must be one of status, stage_input, read_artifact, list_artifacts.",
          );
        }
        const res = service.daemonBridge(principal, {
          action: action as DaemonBridgeInput["action"],
          runId: optionalString(args, "runId"),
          localPaths: optionalStringArray(args, "localPaths"),
          artifactName: optionalString(args, "artifactName"),
        });
        if (audit && res.runId) {
          audit.runId = res.runId;
        }
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_permission_inbox": {
        const res = service.getPermissionInbox(principal, {
          bot: optionalString(args, "bot"),
          includeResolved: optionalBoolean(args, "includeResolved"),
        });
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_bot2bot_trace": {
        const res = service.getBot2BotTrace(principal, {
          bot: optionalString(args, "bot"),
          sinceIso: optionalString(args, "sinceIso"),
          limit: optionalNumber(args, "limit"),
        });
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_health": {
        const res = service.getHealth(principal);
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_capabilities": {
        const res = await service.getCapabilities(principal);
        return toolOk(res as unknown as Record<string, unknown>);
      }

      case "grokbot_pages": {
        const action = requireNonEmptyString(args, "action");
        if (
          action !== "list" &&
          action !== "read" &&
          action !== "export_markdown"
        ) {
          throw badRequest(
            "'action' must be one of list, read, export_markdown.",
          );
        }
        const res = await service.pages(principal, {
          action: action as PagesInput["action"],
          bot: optionalString(args, "bot"),
          pageId: optionalString(args, "pageId"),
          outFile: optionalString(args, "outFile"),
          signal,
        });
        return toolOk(res as unknown as Record<string, unknown>);
      }
    }
  }

  function cancelRequest(
    requestId: string | number,
    options?: { sessionId?: string; tokenId?: string },
  ): boolean {
    const tokenId = options?.tokenId;
    const sessionId = options?.sessionId ?? null;

    // 1. Exact key match (tokenId + sessionId + requestId)
    if (tokenId !== undefined) {
      const exactKey = makeInFlightMapKey(tokenId, sessionId, requestId);
      const exact = inFlight.get(exactKey);
      if (exact) {
        exact.controller.abort(new Error("MCP notifications/cancelled"));
        return true;
      }
    }

    // 2. Fallback match scoped by tokenId (or sessionId) + requestId string
    const targetIdStr = String(requestId);
    let cancelled = false;
    for (const entry of inFlight.values()) {
      if (tokenId !== undefined && entry.tokenId !== tokenId) continue;
      if (
        sessionId !== null &&
        entry.sessionId !== null &&
        entry.sessionId !== sessionId
      ) {
        continue;
      }
      if (entry.requestKey === targetIdStr) {
        entry.controller.abort(new Error("MCP notifications/cancelled"));
        cancelled = true;
      }
    }
    return cancelled;
  }

  function cancelSession(sessionId: string): number {
    let count = 0;
    for (const entry of inFlight.values()) {
      if (entry.sessionId === sessionId) {
        entry.controller.abort(new Error("MCP session closed"));
        count += 1;
      }
    }
    return count;
  }

  async function processSingleMessage(
    principal: AuthPrincipal | null,
    raw: unknown,
    options: McpDispatchOptions,
  ): Promise<JsonRpcResponse | null> {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return rpcError(null, -32600, "Invalid JSON-RPC request.");
    }

    const msg = raw as JsonRpcRequestLike;
    const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
    const rpcId = hasId && isValidRpcId(msg.id) ? msg.id : null;

    if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return rpcError(rpcId, -32600, "Invalid JSON-RPC 2.0 request envelope.");
    }

    if (hasId && !isValidRpcId(msg.id)) {
      return rpcError(null, -32600, "JSON-RPC 'id' must be a string, number, or null.");
    }

    const isNotification = !hasId;
    const method = msg.method;
    const params =
      msg.params !== undefined &&
      msg.params !== null &&
      typeof msg.params === "object" &&
      !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : {};

    const tokenId = principal?.tokenId ?? "local";
    const sessionId = options.sessionId ?? null;

    // Handle MCP cancellation notification immediately
    if (method === "notifications/cancelled") {
      const targetReqId = params.requestId;
      if (
        typeof targetReqId === "string" ||
        (typeof targetReqId === "number" && Number.isFinite(targetReqId))
      ) {
        cancelRequest(targetReqId, {
          sessionId: sessionId ?? undefined,
          tokenId,
        });
      }
      if (options.audit) {
        options.audit.action = "mcp:notifications/cancelled";
      }
      return null;
    }

    if (
      method === "notifications/initialized" ||
      method.startsWith("notifications/")
    ) {
      return null;
    }

    if (method === "initialize") {
      if (options.audit) {
        options.audit.action = "mcp:initialize";
      }
      return isNotification
        ? null
        : rpcResult(rpcId, {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
            serverInfo: {
              name: serverName,
              version: serverVersion,
            },
            instructions:
              "Unified local control plane for Grok Bot (zero focus stealing, zero secret reads, flat JSON Schemas).",
          });
    }

    if (method === "ping") {
      return isNotification ? null : rpcResult(rpcId, {});
    }

    if (method === "tools/list") {
      if (options.audit) {
        options.audit.action = "mcp:tools/list";
      }
      return isNotification
        ? null
        : rpcResult(rpcId, {
            tools: listAllowedTools(principal),
          });
    }

    if (method === "tools/call") {
      const controller = new AbortController();
      const unlink = linkAbortSignals(options.signal, controller);
      let mapKey: string | null = null;
      let entry: InFlightEntry | undefined;

      if (rpcId !== null) {
        mapKey = makeInFlightMapKey(tokenId, sessionId, rpcId);
        entry = {
          controller,
          tokenId,
          sessionId,
          requestKey: String(rpcId),
        };
        inFlight.set(mapKey, entry);
      }

      try {
        const toolName =
          typeof params.name === "string" ? params.name.trim() : "";
        if (!toolName) {
          throw badRequest("Tool 'name' is required.");
        }
        const result = await callTool(
          principal,
          toolName,
          params.arguments,
          options.audit,
          controller.signal,
          entry,
        );
        return isNotification ? null : rpcResult(rpcId, result);
      } catch (err) {
        if (controller.signal.aborted) {
          const cancelledErr = new AppError(
            499,
            "api/cancelled",
            "MCP tool call was cancelled.",
          );
          return isNotification
            ? null
            : rpcResult(rpcId, toolErr(cancelledErr, options.audit));
        }
        return isNotification
          ? null
          : rpcResult(rpcId, toolErr(err, options.audit));
      } finally {
        unlink();
        if (mapKey) {
          inFlight.delete(mapKey);
        }
      }
    }

    if (method === "resources/list") {
      if (options.audit) {
        options.audit.action = "mcp:resources/list";
      }
      try {
        return isNotification
          ? null
          : rpcResult(rpcId, {
              resources: listResources(principal),
            });
      } catch (err) {
        const safe = publicError(err);
        if (options.audit) options.audit.errorCode = safe.body.error.code;
        return isNotification
          ? null
          : rpcError(rpcId, -32002, safe.body.error.message, {
              code: safe.body.error.code,
            });
      }
    }

    if (method === "resources/templates/list") {
      if (options.audit) {
        options.audit.action = "mcp:resources/templates/list";
      }
      try {
        return isNotification
          ? null
          : rpcResult(rpcId, {
              resourceTemplates: listResourceTemplates(principal),
            });
      } catch (err) {
        const safe = publicError(err);
        if (options.audit) options.audit.errorCode = safe.body.error.code;
        return isNotification
          ? null
          : rpcError(rpcId, -32002, safe.body.error.message, {
              code: safe.body.error.code,
            });
      }
    }

    if (method === "resources/read") {
      if (options.audit) {
        options.audit.action = "mcp:resources/read";
      }
      try {
        const result = readResource(principal, params.uri);
        return isNotification ? null : rpcResult(rpcId, result);
      } catch (err) {
        const safe = publicError(err);
        if (options.audit) options.audit.errorCode = safe.body.error.code;
        return isNotification
          ? null
          : rpcError(rpcId, -32002, safe.body.error.message, {
              code: safe.body.error.code,
            });
      }
    }

    return isNotification
      ? null
      : rpcError(rpcId, -32601, `Method not found: ${method}`);
  }

  async function processMessage(
    principal: AuthPrincipal | null,
    message: unknown,
    options: McpDispatchOptions = {},
  ): Promise<unknown | null> {
    if (Array.isArray(message)) {
      if (message.length === 0) {
        return rpcError(null, -32600, "Empty JSON-RPC batch is invalid.");
      }
      if (message.length > MAX_BATCH_SIZE) {
        return rpcError(
          null,
          -32600,
          `JSON-RPC batch exceeds maximum size of ${MAX_BATCH_SIZE}.`,
        );
      }
      const results = await Promise.all(
        message.map((item) => processSingleMessage(principal, item, options)),
      );
      const responses = results.filter(
        (res): res is JsonRpcResponse => res !== null,
      );
      return responses.length > 0 ? responses : null;
    }

    return processSingleMessage(principal, message, options);
  }

  return {
    processMessage,
    cancelRequest,
    cancelSession,
    getInFlightCount: () => inFlight.size,
  };
}

const defaultDispatchers = new WeakMap<GrokbotLinkService, McpDispatcher>();

function getOrCreateDispatcher(service: GrokbotLinkService): McpDispatcher {
  let dispatcher = defaultDispatchers.get(service);
  if (!dispatcher) {
    dispatcher = createMcpDispatcher(service);
    defaultDispatchers.set(service, dispatcher);
  }
  return dispatcher;
}

/**
 * Transport-agnostic MCP JSON-RPC 2.0 helper for `mcp-stdio.ts` `--direct`
 * mode and unit tests. Shares a per-service stateful dispatcher so
 * `notifications/cancelled` works cleanly across sequential/concurrent calls.
 */
export async function handleMcpJsonRpc(
  service: GrokbotLinkService,
  principal: AuthPrincipal | null,
  message: unknown,
  options?: McpDispatchOptions,
): Promise<unknown | null> {
  const dispatcher = getOrCreateDispatcher(service);
  return dispatcher.processMessage(principal, message, options);
}

async function readJsonBodyWithLimit(
  req: IncomingMessage,
  maxBytes: number,
): Promise<unknown> {
  const contentLengthHeader = req.headers["content-length"];
  if (contentLengthHeader) {
    const declared = Number(
      Array.isArray(contentLengthHeader)
        ? contentLengthHeader[0]
        : contentLengthHeader,
    );
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw payloadTooLarge(
        `MCP JSON-RPC payload exceeds limit of ${maxBytes} bytes.`,
      );
    }
  }

  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        req.pause();
        fail(
          payloadTooLarge(
            `MCP JSON-RPC payload exceeds limit of ${maxBytes} bytes.`,
          ),
        );
        return;
      }
      chunks.push(buf);
    });

    req.on("error", (err) => fail(err));

    req.on("aborted", () => {
      fail(new AppError(499, "api/cancelled", "Client aborted HTTP request."));
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      const rawText = Buffer.concat(chunks, totalBytes).toString("utf8").trim();
      if (!rawText) {
        reject(new SyntaxError("Unexpected end of JSON input"));
        return;
      }
      try {
        resolve(JSON.parse(rawText));
      } catch (err) {
        reject(err);
      }
    });
  });
}

function writeJsonResponse(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": String(Buffer.byteLength(payload, "utf8")),
    ...extraHeaders,
  });
  res.end(payload);
}

function extractSessionIdHeader(req: IncomingMessage): string | undefined {
  const raw = req.headers["mcp-session-id"];
  const val = Array.isArray(raw) ? raw[0] : raw;
  const trimmed = val?.trim();
  return trimmed && trimmed.length > 0 ? trimmed.slice(0, 128) : undefined;
}

function isInitializeMessage(msg: unknown): boolean {
  if (Array.isArray(msg)) {
    return msg.some(
      (item) =>
        item &&
        typeof item === "object" &&
        (item as JsonRpcRequestLike).method === "initialize",
    );
  }
  return (
    Boolean(msg) &&
    typeof msg === "object" &&
    (msg as JsonRpcRequestLike).method === "initialize"
  );
}

/**
 * Creates the Streamable HTTP `/mcp` handler for mounting inside
 * `src/control-plane/server.ts`.
 *
 * Returns `false` if `url.pathname !== "/mcp"` so non-MCP routes fall through.
 */
export function createMcpHttpHandler(
  serviceOrDeps: GrokbotLinkService | McpHttpDeps,
): McpHttpHandler {
  const deps = normalizeDeps(serviceOrDeps);
  const dispatcher = createMcpDispatcher(deps);

  const handler = async (
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    principal: AuthPrincipal | null,
    audit?: McpAuditSink,
  ): Promise<boolean> => {
    if (url.pathname !== "/mcp") {
      return false;
    }

    const method = (req.method ?? "GET").toUpperCase();
    const incomingSessionId = extractSessionIdHeader(req);

    if (method === "DELETE") {
      if (incomingSessionId) {
        dispatcher.cancelSession(incomingSessionId);
      }
      if (audit) {
        audit.action = "mcp:session-delete";
      }
      res.writeHead(204, { "Cache-Control": "no-store" });
      res.end();
      return true;
    }

    if (method !== "POST") {
      writeJsonResponse(
        res,
        405,
        {
          error: {
            code: "api/method-not-allowed",
            message: "Use POST for MCP 2025-03-26 Streamable HTTP requests.",
          },
        },
        { Allow: "POST, DELETE" },
      );
      return true;
    }

    const maxBytes = principalHasScope(principal, "message")
      ? MULTIMODAL_JSON_BODY_LIMIT_BYTES
      : DEFAULT_JSON_BODY_LIMIT_BYTES;

    const releaseBudget = deps.service.files.reserveInflightBodyBytes(
      Math.min(
        maxBytes,
        Math.max(
          0,
          Number(req.headers["content-length"] ?? 0) || 64 * 1024,
        ),
      ),
    );

    let parsed: unknown;
    try {
      parsed = await readJsonBodyWithLimit(req, maxBytes);
    } catch (err) {
      releaseBudget();
      if (err instanceof AppError) {
        const safe = publicError(err);
        if (audit) audit.errorCode = safe.body.error.code;
        writeJsonResponse(res, safe.status, safe.body);
        return true;
      }
      if (err instanceof SyntaxError) {
        if (audit) audit.errorCode = "api/invalid-json";
        writeJsonResponse(
          res,
          400,
          rpcError(null, -32700, "Parse error: malformed JSON request body."),
        );
        return true;
      }
      const safe = publicError(err);
      if (audit) audit.errorCode = safe.body.error.code;
      writeJsonResponse(res, safe.status, safe.body);
      return true;
    }

    const requestAbort = new AbortController();
    const onClose = () => {
      if (!res.writableEnded) {
        requestAbort.abort(new Error("HTTP connection closed"));
      }
    };
    req.on("aborted", onClose);
    res.on("close", onClose);

    const sessionId =
      incomingSessionId ??
      (isInitializeMessage(parsed)
        ? `mcp_${crypto.randomBytes(12).toString("hex")}`
        : undefined);

    try {
      const response = await dispatcher.processMessage(principal, parsed, {
        audit,
        signal: requestAbort.signal,
        sessionId,
      });

      if (res.writableEnded) {
        return true;
      }

      const extraHeaders: Record<string, string> = {};
      if (sessionId) {
        extraHeaders["Mcp-Session-Id"] = sessionId;
      }

      if (response === null) {
        res.writeHead(202, {
          "Cache-Control": "no-store",
          ...extraHeaders,
        });
        res.end();
        return true;
      }

      writeJsonResponse(res, 200, response, extraHeaders);
      return true;
    } finally {
      releaseBudget();
      req.off("aborted", onClose);
      res.off("close", onClose);
    }
  };

  return Object.assign(handler, { dispatcher });
}
