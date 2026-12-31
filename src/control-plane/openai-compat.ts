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
 * Opt-in OpenAI-compatible HTTP adapter (`/compat/openai/v1/*`) backed by the
 * shared `GrokbotLinkService`, `RunEventHub` 64-slot SSE lease pool, scoped
 * auth, private-bot stealth (`404`), Quota Guard, and SSRF protections.
 *
 * Endpoints:
 * - `GET  /compat/openai/v1/models`
 * - `GET  /compat/openai/v1/models/:model`
 * - `POST /compat/openai/v1/chat/completions` (non-streaming JSON & streaming SSE)
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import { assertScope, type AuthPrincipal } from "../core/auth.js";
import {
  TERMINAL_RUN_STATUSES,
  toPublicRunView,
  type PublicRunView,
  type StoredRunRecord,
} from "../core/db.js";
import {
  AppError,
  badRequest,
  notFound,
  payloadTooLarge,
} from "../core/errors.js";
import type { JsonSchema } from "../core/schema-validate.js";
import type { FileControlPlane } from "./files.js";
import type { AttachmentInput, GrokbotLinkService } from "./service.js";
import type { SseEventFrame, StreamLeaseHandle } from "./sse.js";

export const OPENAI_COMPAT_PREFIX = "/compat/openai/v1/";
export const OPENAI_BOT_MODEL_PREFIX = "grokbot/bot/";
export const OPENAI_GROUP_MODEL_PREFIX = "grokbot/group/";
export const DEFAULT_OPENAI_SYNC_WAIT_SECONDS = 180;
export const DEFAULT_OPENAI_MAX_BODY_BYTES = 48 * 1024 * 1024; // 48 MiB (covers base64 32 MiB attachments)

const REMOTE_URL_RE = /^(?:https?|ftp|file|gopher|ws|wss):\/\//i;
const DATA_BASE64_URL_RE = /^data:([^;,]+)?;base64,(.+)$/is;

export interface OpenAiModelTarget {
  kind: "bot" | "group";
  ref: string;
}

export interface OpenAiExtractedInput {
  text: string;
  attachments: AttachmentInput[];
}

export interface OpenAiAuditMeta {
  action?: string;
  targetKind?: string | null;
  targetId?: string | null;
  targetName?: string | null;
  runId?: string | null;
}

export interface OpenAiCompatOptions {
  /**
   * Explicitly enable or disable `/compat/openai/v1/*`.
   * When omitted, checks `GROKBOT_LINK_OPENAI_COMPAT` (`1` / `true` / `yes` / `on`).
   */
  enabled?: boolean | (() => boolean);
  /** Environment variables used for the default opt-in check. */
  env?: NodeJS.ProcessEnv;
  /** Default synchronous wait timeout in seconds when `stream !== true` (clamped 0..300). */
  defaultSyncWaitSeconds?: number;
  /** Maximum accepted JSON request body size in bytes (default: 48 MiB). */
  maxBodyBytes?: number;
}

export type OpenAiCompatHandler = (
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  principal: AuthPrincipal | null,
  audit?: OpenAiAuditMeta,
) => Promise<boolean>;

interface OpenAiModelObject {
  id: string;
  object: "model";
  created: number;
  owned_by: "grokbot-link";
  metadata: Record<string, unknown>;
}

interface OpenAiChatCompletionChunk {
  id: string;
  object: "chat.completion.chunk";
  created: number;
  model: string;
  choices: Array<{
    index: number;
    delta: {
      role?: "assistant";
      content?: string;
    };
    finish_reason: "stop" | null;
  }>;
}

function noopErrorListener(): void {
  // Absorb late EPIPE/ECONNRESET on torn-down SSE sockets so the host never crashes.
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Returns true if `GROKBOT_LINK_OPENAI_COMPAT` opts in to OpenAI compatibility.
 */
export function isOpenAiCompatEnabledByEnv(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const raw = env.GROKBOT_LINK_OPENAI_COMPAT;
  if (!raw) return false;
  const normalized = raw.trim().toLowerCase();
  return (
    normalized === "1" ||
    normalized === "true" ||
    normalized === "yes" ||
    normalized === "on"
  );
}

/**
 * Parses `grokbot/bot/<id|name>` or `grokbot/group/<id|name>`.
 */
export function parseOpenAiModelTarget(
  model: unknown,
): OpenAiModelTarget | null {
  if (typeof model !== "string") return null;
  const raw = model.trim();
  if (raw.startsWith(OPENAI_BOT_MODEL_PREFIX)) {
    const ref = raw.slice(OPENAI_BOT_MODEL_PREFIX.length).trim();
    return ref.length > 0 ? { kind: "bot", ref } : null;
  }
  if (raw.startsWith(OPENAI_GROUP_MODEL_PREFIX)) {
    const ref = raw.slice(OPENAI_GROUP_MODEL_PREFIX.length).trim();
    return ref.length > 0 ? { kind: "group", ref } : null;
  }
  return null;
}

/**
 * Extracts text and SSRF-safe base64 image attachments from the latest `user`
 * entry in an OpenAI `messages[]` array.
 */
export function extractOpenAiUserInput(
  messages: unknown,
): OpenAiExtractedInput {
  if (!Array.isArray(messages)) {
    throw badRequest("'messages' must be a non-empty array.");
  }

  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const msg = messages[i];
    if (!isPlainObject(msg) || msg.role !== "user") continue;

    if (typeof msg.content === "string") {
      return { text: msg.content.trim(), attachments: [] };
    }

    if (Array.isArray(msg.content)) {
      const texts: string[] = [];
      const attachments: AttachmentInput[] = [];

      for (const part of msg.content) {
        if (!isPlainObject(part)) continue;
        const partType = typeof part.type === "string" ? part.type : "";

        if (
          (partType === "text" || partType === "input_text") &&
          typeof part.text === "string"
        ) {
          texts.push(part.text);
          continue;
        }

        if (partType === "image_url" || partType === "input_image") {
          let rawUrl: string | null = null;
          if (typeof part.image_url === "string") {
            rawUrl = part.image_url;
          } else if (
            isPlainObject(part.image_url) &&
            typeof part.image_url.url === "string"
          ) {
            rawUrl = part.image_url.url;
          } else if (typeof part.url === "string") {
            rawUrl = part.url;
          }

          if (rawUrl === null || rawUrl.trim() === "") {
            throw badRequest(
              "image_url content part must contain a non-empty data URL.",
            );
          }

          const trimmedUrl = rawUrl.trim();
          if (REMOTE_URL_RE.test(trimmedUrl)) {
            throw badRequest(
              "Remote URLs are forbidden in image_url (SSRF protection). Pass a base64 data:<mime>;base64,... URL instead.",
              "api/ssrf-blocked",
            );
          }
          if (!DATA_BASE64_URL_RE.test(trimmedUrl)) {
            throw badRequest(
              "image_url must be a valid base64 data:<mime>;base64,... URL.",
            );
          }

          const name =
            typeof part.name === "string" && part.name.trim() !== ""
              ? part.name.trim()
              : undefined;

          attachments.push({
            data: trimmedUrl,
            ...(name ? { name } : {}),
          });
          continue;
        }

        throw badRequest(
          `Unsupported content part type '${partType}'; supported types are 'text' and 'image_url'.`,
        );
      }

      return { text: texts.join("\n").trim(), attachments };
    }
  }

  return { text: "", attachments: [] };
}

/**
 * Formats a structured human-readable pause notice when a run enters `waiting_human`.
 */
export function formatWaitingHumanNotice(
  run: Pick<PublicRunView, "runId" | "pendingAction">,
): string {
  const action = run.pendingAction;
  if (!action) {
    return `[Grok Bot paused (waiting_human). Run ID: ${run.runId}]`;
  }
  const parts: string[] = [
    `[Grok Bot paused (waiting_human · ${action.kind}): ${action.summary}`,
  ];
  parts.push(`actionId: ${action.actionId}`);
  if (action.deepLink) {
    parts.push(`deepLink: ${action.deepLink}`);
  }
  parts.push(`runId: ${run.runId}]`);
  return parts.join(" | ");
}

function clampWaitSeconds(raw: unknown, fallback: number): number {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return Math.min(300, Math.max(0, Math.floor(raw)));
  }
  if (typeof raw === "string" && raw.trim() !== "") {
    const parsed = Number(raw.trim());
    if (Number.isFinite(parsed)) {
      return Math.min(300, Math.max(0, Math.floor(parsed)));
    }
  }
  return Math.min(300, Math.max(0, Math.floor(fallback)));
}

function getSingleHeader(
  req: IncomingMessage,
  name: string,
): string | undefined {
  const val = req.headers[name.toLowerCase()];
  if (typeof val === "string") return val.trim() || undefined;
  if (Array.isArray(val) && val.length > 0) {
    return val[0]?.trim() || undefined;
  }
  return undefined;
}

function sendJsonResponse(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(payload, "utf8").toString(),
    ...extraHeaders,
  });
  res.end(payload);
}

async function readJsonBody(
  req: IncomingMessage,
  maxBytes: number,
  files: FileControlPlane,
): Promise<Record<string, unknown>> {
  const declaredLenHeader = getSingleHeader(req, "content-length");
  if (declaredLenHeader !== undefined) {
    const declared = Number(declaredLenHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw payloadTooLarge(
        `Request body exceeds maximum size of ${maxBytes} bytes.`,
      );
    }
  }

  const chunks: Buffer[] = [];
  let totalBytes = 0;
  const releasers: Array<() => void> = [];

  try {
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        throw payloadTooLarge(
          `Request body exceeds maximum size of ${maxBytes} bytes.`,
        );
      }
      releasers.push(files.reserveInflightBodyBytes(buf.length));
      chunks.push(buf);
    }

    const rawText = Buffer.concat(chunks, totalBytes).toString("utf8").trim();
    if (!rawText) {
      throw badRequest("Request body must be a JSON object.", "api/invalid-json");
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      throw badRequest("Malformed JSON request payload.", "api/invalid-json");
    }

    if (!isPlainObject(parsed)) {
      throw badRequest("Request body must be a JSON object.");
    }
    return parsed;
  } finally {
    for (const release of releasers) {
      release();
    }
  }
}

function createResponseAbortController(res: ServerResponse): {
  signal: AbortSignal;
  cleanup: () => void;
} {
  const controller = new AbortController();
  // Watch `res` close (NOT `req` close, because a consumed POST request stream
  // naturally emits `close` while the HTTP response is still open).
  const onClose = () => {
    if (!res.writableFinished && !controller.signal.aborted) {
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

function extractOutputSchemaFromResponseFormat(
  responseFormat: unknown,
): JsonSchema | undefined {
  if (!isPlainObject(responseFormat)) return undefined;
  if (responseFormat.type !== "json_schema") return undefined;
  const jsonSchema = responseFormat.json_schema;
  if (!isPlainObject(jsonSchema) || !isPlainObject(jsonSchema.schema)) {
    throw badRequest(
      "response_format with type 'json_schema' requires json_schema.schema object.",
    );
  }
  return jsonSchema.schema as JsonSchema;
}

function extractRunFromEventData(
  data: unknown,
  fallbackDbRun: () => StoredRunRecord | null,
): PublicRunView | null {
  if (isPlainObject(data) && isPlainObject(data.run)) {
    return data.run as unknown as PublicRunView;
  }
  const stored = fallbackDbRun();
  return stored ? toPublicRunView(stored) : null;
}

function extractOutputTextFromEvent(
  data: unknown,
  runView: PublicRunView | null,
): string {
  if (runView?.output?.text) return runView.output.text;
  if (isPlainObject(data) && isPlainObject(data.output)) {
    if (typeof data.output.text === "string") {
      return data.output.text;
    }
  }
  return "";
}

function buildModelsList(
  service: GrokbotLinkService,
  principal: AuthPrincipal | null,
): OpenAiModelObject[] {
  const { bots } = service.listBots(principal);
  const { groups } = service.listGroups(principal);
  const now = Math.floor(Date.now() / 1000);

  const botModels: OpenAiModelObject[] = bots.map((bot) => ({
    id: `${OPENAI_BOT_MODEL_PREFIX}${bot.id}`,
    object: "model",
    created: now,
    owned_by: "grokbot-link",
    metadata: {
      kind: "bot",
      id: bot.id,
      name: bot.name,
      alias: `${OPENAI_BOT_MODEL_PREFIX}${bot.name}`,
      role: bot.role ?? null,
      isMain: bot.isMain,
      busy: bot.busy,
      transports: bot.transports,
    },
  }));

  const groupModels: OpenAiModelObject[] = groups.map((group) => ({
    id: `${OPENAI_GROUP_MODEL_PREFIX}${group.id}`,
    object: "model",
    created: now,
    owned_by: "grokbot-link",
    metadata: {
      kind: "group",
      id: group.id,
      name: group.name,
      alias: `${OPENAI_GROUP_MODEL_PREFIX}${group.name}`,
      groupKind: group.kind,
      mode: group.mode,
      memberCount: group.members.length,
      busy: group.busy,
    },
  }));

  return [...botModels, ...groupModels];
}

function buildChatCompletionChunk(
  chatId: string,
  created: number,
  modelId: string,
  delta: { role?: "assistant"; content?: string },
  finishReason: "stop" | null = null,
): string {
  const chunk: OpenAiChatCompletionChunk = {
    id: chatId,
    object: "chat.completion.chunk",
    created,
    model: modelId,
    choices: [
      {
        index: 0,
        delta,
        finish_reason: finishReason,
      },
    ],
  };
  return `data: ${JSON.stringify(chunk)}\n\n`;
}

/**
 * Creates the opt-in OpenAI-compatible HTTP route handler for `/compat/openai/v1/*`.
 *
 * Mount inside `server.ts` after `gb_live_` Bearer auth + rate limiting.
 * Returns `true` when the request path starts with `/compat/openai/v1/` and was
 * handled; returns `false` otherwise so other routers can inspect the request.
 */
export function createOpenAiCompatHandler(
  service: GrokbotLinkService,
  options: OpenAiCompatOptions = {},
): OpenAiCompatHandler {
  const maxBodyBytes = Math.max(
    1024,
    options.maxBodyBytes ?? DEFAULT_OPENAI_MAX_BODY_BYTES,
  );
  const defaultSyncWaitSec = clampWaitSeconds(
    options.defaultSyncWaitSeconds,
    DEFAULT_OPENAI_SYNC_WAIT_SECONDS,
  );

  const isEnabled = (): boolean => {
    if (typeof options.enabled === "function") return Boolean(options.enabled());
    if (typeof options.enabled === "boolean") return options.enabled;
    return isOpenAiCompatEnabledByEnv(options.env);
  };

  return async function handleOpenAiCompat(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    principal: AuthPrincipal | null,
    audit?: OpenAiAuditMeta,
  ): Promise<boolean> {
    if (!url.pathname.startsWith(OPENAI_COMPAT_PREFIX)) {
      return false;
    }

    if (!isEnabled()) {
      throw new AppError(
        404,
        "api/compat-disabled",
        "OpenAI compatibility layer is disabled. Start with --openai-compat or set GROKBOT_LINK_OPENAI_COMPAT=1.",
      );
    }

    const method = (req.method ?? "GET").toUpperCase();
    const rawSub = url.pathname.slice(OPENAI_COMPAT_PREFIX.length);
    const sub = rawSub.endsWith("/") && rawSub.length > 1 ? rawSub.slice(0, -1) : rawSub;

    // -----------------------------------------------------------------------
    // GET /compat/openai/v1/models
    // -----------------------------------------------------------------------
    if (sub === "models") {
      if (method !== "GET") {
        throw new AppError(405, "api/bad-request", "Method not allowed; expected GET.");
      }
      if (audit) audit.action = "openai.models.list";
      const data = buildModelsList(service, principal);
      sendJsonResponse(res, 200, { object: "list", data });
      return true;
    }

    // -----------------------------------------------------------------------
    // GET /compat/openai/v1/models/:model
    // -----------------------------------------------------------------------
    if (sub.startsWith("models/")) {
      if (method !== "GET") {
        throw new AppError(405, "api/bad-request", "Method not allowed; expected GET.");
      }
      if (audit) audit.action = "openai.models.get";
      let requestedId = sub.slice("models/".length);
      try {
        requestedId = decodeURIComponent(requestedId);
      } catch {
        // Keep raw if malformed percent-encoding
      }
      const target = parseOpenAiModelTarget(requestedId);
      if (!target) {
        throw notFound(`Model '${requestedId}' not found.`, "not_found");
      }
      const models = buildModelsList(service, principal);
      const lowerRef = target.ref.toLowerCase();
      const matched = models.find((m) => {
        if (m.metadata.kind !== target.kind) return false;
        const id = String(m.metadata.id ?? "");
        const name = String(m.metadata.name ?? "");
        return id === target.ref || name === target.ref || name.toLowerCase() === lowerRef;
      });
      if (!matched) {
        throw notFound(`Model '${requestedId}' not found.`, "not_found");
      }
      sendJsonResponse(res, 200, matched);
      return true;
    }

    // -----------------------------------------------------------------------
    // POST /compat/openai/v1/chat/completions
    // -----------------------------------------------------------------------
    if (sub === "chat/completions") {
      if (method !== "POST") {
        throw new AppError(405, "api/bad-request", "Method not allowed; expected POST.");
      }
      if (audit) audit.action = "openai.chat.completions";
      if (principal) {
        assertScope(principal, "message");
      }

      const body = await readJsonBody(req, maxBodyBytes, service.files);
      const target = parseOpenAiModelTarget(body.model);
      if (!target) {
        throw badRequest(
          'model must be "grokbot/bot/<id|name>" or "grokbot/group/<id|name>".',
        );
      }

      const { text, attachments } = extractOpenAiUserInput(body.messages);
      if (text === "" && attachments.length === 0) {
        throw badRequest(
          "messages must contain at least one non-empty user message.",
        );
      }

      const outputSchema = extractOutputSchemaFromResponseFormat(
        body.response_format,
      );
      const idempotencyKey = getSingleHeader(req, "idempotency-key");
      const wantsStream = body.stream === true;
      const waitHeader = getSingleHeader(req, "x-grokbot-wait-seconds");
      const waitSeconds = wantsStream
        ? 0
        : clampWaitSeconds(waitHeader, defaultSyncWaitSec);
      const created = Math.floor(Date.now() / 1000);
      const abort = createResponseAbortController(res);

      let run: PublicRunView;
      try {
        run =
          target.kind === "bot"
            ? await service.sendToBot(principal, {
                bot: target.ref,
                text,
                attachments: attachments.length > 0 ? attachments : undefined,
                mode: "chat",
                waitSeconds,
                idempotencyKey,
                outputSchema,
                signal: abort.signal,
              })
            : await service.sendToGroup(principal, {
                group: target.ref,
                text,
                attachments: attachments.length > 0 ? attachments : undefined,
                waitSeconds,
                idempotencyKey,
                signal: abort.signal,
              });
      } finally {
        abort.cleanup();
      }

      if (audit) {
        audit.targetKind = run.target.kind;
        audit.targetId = run.target.id;
        audit.targetName = run.target.name;
        audit.runId = run.runId;
      }

      const canonicalModelId = `${
        run.target.kind === "bot"
          ? OPENAI_BOT_MODEL_PREFIX
          : OPENAI_GROUP_MODEL_PREFIX
      }${run.target.id}`;
      const chatId = `chatcmpl-${run.runId}`;

      // ---------------------------------------------------------------------
      // Streaming SSE mode (`stream: true`)
      // ---------------------------------------------------------------------
      if (wantsStream) {
        if (res.writableEnded || res.destroyed) {
          return true;
        }

        const tokenId = principal?.tokenId ?? "local";
        let unsub: (() => void) | null = null;
        let lease: StreamLeaseHandle | null = null;
        let finished = false;
        let sawDelta = false;
        let lastProcessedSeq = 0;

        const detachListener = () => {
          if (unsub) {
            const fn = unsub;
            unsub = null;
            fn();
          }
        };

        const finishStream = (emitDone: boolean) => {
          if (finished) return;
          finished = true;
          detachListener();
          if (emitDone && lease && !res.writableEnded && !res.destroyed) {
            lease.writeRaw("data: [DONE]\n\n");
          }
          lease?.close();
        };

        // Acquire shared 64-slot SSE lease BEFORE writing response headers so
        // 429 api/sse-connection-limit returns a clean JSON error (and after
        // auth/target/payload checks so 400/403/404 always take precedence).
        lease = service.sse.acquireStreamLease(res, tokenId, () => {
          finished = true;
          detachListener();
        });

        res.on("error", noopErrorListener);

        const writeChunk = (
          delta: { role?: "assistant"; content?: string },
          finishReason: "stop" | null = null,
        ): boolean => {
          if (finished || !lease || res.writableEnded || res.destroyed) {
            return false;
          }
          return lease.writeRaw(
            buildChatCompletionChunk(
              chatId,
              created,
              canonicalModelId,
              delta,
              finishReason,
            ),
          );
        };

        const handleRunFrame = (frame: SseEventFrame): void => {
          if (finished) return;
          if (frame.seq <= lastProcessedSeq) return;
          lastProcessedSeq = frame.seq;

          const data = frame.data;
          if (frame.event === "delta" && isPlainObject(data)) {
            const deltaText =
              typeof data.text === "string"
                ? data.text
                : typeof data.delta === "string"
                  ? data.delta
                  : null;
            if (deltaText !== null && deltaText.length > 0) {
              sawDelta = true;
              writeChunk({ content: deltaText });
            }
            return;
          }

          if (frame.event === "group.message" && isPlainObject(data)) {
            let speaker: string | null = null;
            let msgText: string | null = null;
            if (typeof data.text === "string") {
              speaker =
                typeof data.botName === "string" && data.botName.trim()
                  ? data.botName.trim()
                  : typeof data.botId === "string"
                    ? data.botId
                    : "Bot";
              msgText = data.text;
            } else if (
              isPlainObject(data.message) &&
              typeof data.message.text === "string"
            ) {
              speaker =
                typeof data.message.name === "string" && data.message.name.trim()
                  ? data.message.name.trim()
                  : "Bot";
              msgText = data.message.text;
            }
            if (speaker !== null && msgText !== null) {
              sawDelta = true;
              writeChunk({ content: `${speaker}: ${msgText}\n\n` });
            }
            return;
          }

          if (frame.event === "human.required") {
            const runView = extractRunFromEventData(data, () =>
              service.db.getRun(run.runId),
            );
            const notice = formatWaitingHumanNotice(
              runView ?? { runId: run.runId, pendingAction: run.pendingAction },
            );
            writeChunk({ content: `${sawDelta ? "\n\n" : ""}${notice}` }, "stop");
            finishStream(true);
            return;
          }

          if (
            frame.event === "run.completed" ||
            frame.event === "run.failed" ||
            frame.event === "run.stopped" ||
            frame.event === "run.needs_verification"
          ) {
            const runView = extractRunFromEventData(data, () =>
              service.db.getRun(run.runId),
            );
            const finalText = extractOutputTextFromEvent(data, runView);
            if (!sawDelta && finalText.length > 0) {
              writeChunk({ content: finalText });
            } else if (
              !sawDelta &&
              frame.event === "run.failed" &&
              runView?.error
            ) {
              writeChunk({
                content: `[Grok Bot run failed (${runView.error.code}): ${runView.error.message}]`,
              });
            }
            writeChunk({}, "stop");
            finishStream(true);
          }
        };

        // Subscribe BEFORE writing headers / replaying history so no live frame is missed.
        unsub = service.sse.addRunListener(run.runId, handleRunFrame);

        try {
          res.writeHead(200, {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache, no-transform",
            Connection: "keep-alive",
            "X-Accel-Buffering": "no",
            "x-grokbot-run-id": run.runId,
            "x-grokbot-status": run.status,
          });
          res.flushHeaders?.();
        } catch (err) {
          finishStream(false);
          throw err;
        }

        // Initial assistant role frame per OpenAI streaming spec.
        if (!writeChunk({ role: "assistant" })) {
          finishStream(false);
          return true;
        }

        // Replay any events already emitted during dispatch before listener attached.
        const history = service.sse.getRunHistory(run.runId, 0);
        for (const frame of history) {
          if (finished) break;
          handleRunFrame(frame);
        }

        // If the run was already terminal or waiting_human (e.g. instant replay or
        // evicted ring buffer) and replay did not already finish the stream, settle now.
        if (!finished) {
          const latestStored = service.db.getRun(run.runId);
          const latestView = latestStored ? toPublicRunView(latestStored) : run;

          if (latestView.status === "waiting_human") {
            const notice = formatWaitingHumanNotice(latestView);
            const prefixText =
              !sawDelta && latestView.output?.text
                ? `${latestView.output.text}\n\n`
                : sawDelta
                  ? "\n\n"
                  : "";
            writeChunk({ content: `${prefixText}${notice}` }, "stop");
            finishStream(true);
          } else if (TERMINAL_RUN_STATUSES.has(latestView.status)) {
            if (!sawDelta && latestView.output?.text) {
              writeChunk({ content: latestView.output.text });
            } else if (
              !sawDelta &&
              latestView.status === "failed" &&
              latestView.error
            ) {
              writeChunk({
                content: `[Grok Bot run failed (${latestView.error.code}): ${latestView.error.message}]`,
              });
            }
            writeChunk({}, "stop");
            finishStream(true);
          }
        }

        return true;
      }

      // ---------------------------------------------------------------------
      // Non-streaming JSON mode (`stream: false` / omitted)
      // ---------------------------------------------------------------------
      if (run.status === "failed") {
        res.setHeader("x-grokbot-run-id", run.runId);
        res.setHeader("x-grokbot-status", run.status);
        throw new AppError(
          502,
          run.error?.code ?? "bot/turn-failed",
          run.error?.message ?? "Bot run failed.",
        );
      }

      let content: string;
      if (run.status === "waiting_human") {
        const notice = formatWaitingHumanNotice(run);
        content = run.output?.text ? `${run.output.text}\n\n${notice}` : notice;
      } else if (run.status === "queued" || run.status === "running") {
        content =
          run.output?.text ||
          `[Grok Bot run still in progress (${run.status}). Stream or inspect runId: ${run.runId}]`;
      } else {
        content = run.output?.text ?? "";
      }

      const promptTokens = run.usage?.inputTokens ?? 0;
      const completionTokens = run.usage?.outputTokens ?? 0;

      sendJsonResponse(
        res,
        200,
        {
          id: chatId,
          object: "chat.completion",
          created,
          model: canonicalModelId,
          choices: [
            {
              index: 0,
              message: {
                role: "assistant",
                content,
              },
              finish_reason: "stop",
            },
          ],
          usage: {
            prompt_tokens: promptTokens,
            completion_tokens: completionTokens,
            total_tokens: promptTokens + completionTokens,
          },
        },
        {
          "x-grokbot-run-id": run.runId,
          "x-grokbot-status": run.status,
        },
      );
      return true;
    }

    throw notFound(
      `Unknown OpenAI compatibility endpoint '${url.pathname}'.`,
      "not_found",
    );
  };
}
