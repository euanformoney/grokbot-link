/*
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
 * End-to-end integration test suite for the `grokbot-link` Unified Local Control Plane.
 *
 * Spins up real ephemeral `127.0.0.1:0` HTTP control-plane instances backed by
 * isolated synthetic persistence fixtures (`./fixtures/sanitized-persistence.ts`)
 * and local mock Routine Webhook servers — NEVER touching `~/.grokbot` or any
 * real user secrets.
 *
 * Covers:
 * 1. Control-plane lifecycle, atomic `0600` `api-endpoint.json`, transport hardening,
 *    and full REST `/v1/*` surface (reads, writes, callbacks, Dropbox `.done`,
 *    fail-fast 500, idempotency, uploads/files, 3-scope memory, event ledger, groups).
 * 2. SSE `Last-Event-ID` zero-miss replay (per-run & global) and shared lease pool
 *    accounting (`429 api/sse-connection-limit` + reclamation + auth precedence).
 * 3. Streamable HTTP `/mcp` (`2025-03-26`): `initialize`, `Mcp-Session-Id`, `DELETE`,
 *    `GET` 405, `-32700`, `tools/list` strict flat-schema audit (ZERO `$ref`/`$defs`/
 *    `oneOf`/`anyOf`/`allOf`/`const`), scope filtering, `tools/call` `structuredContent`,
 *    `grokbot://` resources, and JSON-RPC batching.
 * 4. `stdio` JSON-RPC bridge: real subprocess `bin/cli.js mcp --no-autostart` from
 *    external CWD asserting 0 bytes stderr (no `node:sqlite` ExperimentalWarning) plus
 *    in-process `--direct` fallback.
 * 5. Opt-in OpenAI compatibility layer (`/compat/openai/v1/models` and
 *    `/compat/openai/v1/chat/completions` sync JSON, streaming SSE, disabled `404`, SSRF block).
 * 6. `baton` CLI end-to-end deterministic exit codes (`0`, `2`, `3`, `124`, `1`),
 *    `--cwd` real Git diff evidence, and `--mode any` / `--mode all` racing.
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http, { type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  BATON_EXIT_CODES,
  runBatonCli,
  type BatonCliIo,
} from "../dist/cli/baton.js";
import { runMcpStdio } from "../dist/control-plane/mcp-stdio.js";
import {
  FORBIDDEN_SCHEMA_KEYWORDS,
  MCP_PROTOCOL_VERSION,
  MCP_TOOL_SPECS,
} from "../dist/control-plane/mcp-tools.js";
import {
  readEndpointFile,
  startControlPlaneServer,
  type ControlPlaneServer,
} from "../dist/control-plane/server.js";
import {
  ALL_TOKEN_SCOPES,
  type TokenScope,
} from "../dist/core/auth.js";
import {
  saveWebhooks,
  writePrivateFileAtomic,
} from "../dist/core/config.js";
import {
  createSanitizedPersistenceFixture,
  writeKblobFile,
  type SanitizedFixtureOptions,
  type SanitizedPersistenceFixture,
} from "./fixtures/sanitized-persistence.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const CLI_ENTRY = path.join(REPO_ROOT, "bin", "cli.js");

const SYNTH_XSCOUT_KEY = "crsr_synth_xscout_0001";
const SYNTH_RESEARCHER_KEY = "crsr_synth_researcher_0002";
const SYNTH_FAIL_KEY = "crsr_synth_fail_0003";

// ---------------------------------------------------------------------------
// Generic Test Helpers
// ---------------------------------------------------------------------------

interface RecordedWebhookCall {
  path: string;
  method: string;
  authorization: string | undefined;
  headers: http.IncomingHttpHeaders;
  body: Record<string, unknown>;
  runId: string | null;
  callbackUrl: string | null;
  dropboxDir: string | null;
}

type MockWebhookBehavior =
  | { kind: "hold" }
  | { kind: "http-error"; status: number; body?: unknown }
  | {
      kind: "callback";
      delayMs?: number;
      payload: Record<string, unknown>;
    }
  | {
      kind: "dropbox";
      delayMs?: number;
      outputJson: Record<string, unknown>;
      extraFile?: { name: string; content: string };
    };

interface MockWebhookServer {
  server: Server;
  baseUrl: string;
  calls: RecordedWebhookCall[];
  setHandler(fn: ((call: RecordedWebhookCall) => MockWebhookBehavior) | null): void;
  clearCalls(): void;
  close(): Promise<void>;
}

function sha256File(filePath: string): string {
  return crypto
    .createHash("sha256")
    .update(fs.readFileSync(filePath))
    .digest("hex");
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

async function waitForCondition(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs = 5_000,
  intervalMs = 20,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await delay(intervalMs);
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition.`);
}

async function readStreamText(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function startMockWebhookServer(): Promise<MockWebhookServer> {
  const calls: RecordedWebhookCall[] = [];
  let customHandler: ((call: RecordedWebhookCall) => MockWebhookBehavior) | null =
    null;
  const pendingTimers = new Set<NodeJS.Timeout>();

  const defaultBehavior = (call: RecordedWebhookCall): MockWebhookBehavior => {
    if (call.path.includes("/fail")) {
      return {
        kind: "http-error",
        status: 500,
        body: { error: "synthetic_upstream_500" },
      };
    }

    const promptText = String(call.body.message ?? call.body.prompt ?? "");
    if (promptText.includes("[HOLD]")) {
      return { kind: "hold" };
    }
    if (promptText.includes("[WAIT_HUMAN]")) {
      return {
        kind: "callback",
        delayMs: 25,
        payload: {
          status: "waiting_human",
          actionKind: "question",
          actionId: "act_e2e_question_01",
          replyText: "Select deployment target environment?",
          options: ["staging", "production"],
        },
      };
    }
    if (promptText.includes("[FAIL_CALLBACK]")) {
      return {
        kind: "callback",
        delayMs: 25,
        payload: {
          status: "failed",
          error: {
            code: "mock/callback-failed",
            message: "Synthetic remote execution failure.",
          },
        },
      };
    }
    if (promptText.includes("[DROPBOX_LONG]")) {
      const longText = [
        "DROPBOX_E2E_START",
        ...Array.from(
          { length: 95 },
          (_, i) =>
            `[Chunk ${String(i + 1).padStart(3, "0")}] Untruncated Dropbox artifact body verifying >8,500 chars delivery over atomic .done sentinel.`,
        ),
        "DROPBOX_E2E_END",
      ].join("\n");
      return {
        kind: "dropbox",
        delayMs: 30,
        outputJson: {
          run_id: call.runId,
          status: "completed",
          replyText: longText,
          data: { status: "ok", chunkCount: 95 },
        },
        extraFile: {
          name: "evidence.txt",
          content: "Synthetic artifact file content for RFC 6266 download check.\n",
        },
      };
    }

    return {
      kind: "callback",
      delayMs: 25,
      payload: {
        status: "completed",
        replyText: `Synthetic reply from ${call.path} for run ${call.runId ?? "unknown"}`,
        data: { echoed: true, path: call.path },
      },
    };
  };

  const server = http.createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const raw = await readStreamText(req);
      let body: Record<string, unknown> = {};
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          body = parsed as Record<string, unknown>;
        }
      } catch {
        // ignore non-JSON body
      }

      const authHeader = Array.isArray(req.headers.authorization)
        ? req.headers.authorization[0]
        : req.headers.authorization;

      const call: RecordedWebhookCall = {
        path: req.url ?? "/",
        method: req.method ?? "POST",
        authorization: authHeader,
        headers: { ...req.headers },
        body,
        runId: typeof body.run_id === "string" ? body.run_id : null,
        callbackUrl:
          typeof body.callback_url === "string" ? body.callback_url : null,
        dropboxDir:
          typeof body.dropbox_dir === "string" ? body.dropbox_dir : null,
      };
      calls.push(call);

      const behavior = (customHandler ?? defaultBehavior)(call);

      if (behavior.kind === "http-error") {
        const payload = JSON.stringify(behavior.body ?? { error: "mock_error" });
        res.writeHead(behavior.status, {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(payload)),
        });
        res.end(payload);
        return;
      }

      const acceptedPayload = JSON.stringify({
        ok: true,
        run_uuid: `remote_${call.runId ?? crypto.randomBytes(4).toString("hex")}`,
      });
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(acceptedPayload)),
      });
      res.end(acceptedPayload);

      if (behavior.kind === "callback" && call.callbackUrl) {
        const targetUrl = call.callbackUrl;
        const cbPayload = {
          ...(call.runId ? { run_id: call.runId } : {}),
          ...behavior.payload,
        };
        const t = setTimeout(() => {
          pendingTimers.delete(t);
          void fetch(targetUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(cbPayload),
          })
            .then((r) => r.body?.cancel().catch(() => {}))
            .catch(() => {});
        }, behavior.delayMs ?? 20);
        t.unref?.();
        pendingTimers.add(t);
      } else if (behavior.kind === "dropbox" && call.dropboxDir) {
        const dir = call.dropboxDir;
        const t = setTimeout(() => {
          pendingTimers.delete(t);
          try {
            fs.mkdirSync(dir, { recursive: true });
            if (behavior.extraFile) {
              fs.writeFileSync(
                path.join(dir, behavior.extraFile.name),
                behavior.extraFile.content,
                "utf8",
              );
            }
            const outPath = path.join(dir, "output.json");
            fs.writeFileSync(
              outPath,
              `${JSON.stringify(behavior.outputJson, null, 2)}\n`,
              "utf8",
            );
            const sha = sha256File(outPath);
            const doneTmp = path.join(dir, ".done.tmp");
            fs.writeFileSync(
              doneTmp,
              `${JSON.stringify({
                status: "completed",
                outputFile: "output.json",
                sha256: sha,
              })}\n`,
              "utf8",
            );
            fs.renameSync(doneTmp, path.join(dir, ".done"));
          } catch {
            // Directory may already be cleaned up on teardown
          }
        }, behavior.delayMs ?? 25);
        t.unref?.();
        pendingTimers.add(t);
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    server,
    baseUrl,
    calls,
    setHandler(fn) {
      customHandler = fn;
    },
    clearCalls() {
      calls.length = 0;
    },
    async close() {
      for (const t of pendingTimers) {
        clearTimeout(t);
      }
      pendingTimers.clear();
      await new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    },
  };
}

interface ControlPlaneHarness {
  fixture: SanitizedPersistenceFixture;
  linkHome: string;
  env: NodeJS.ProcessEnv;
  webhookMock: MockWebhookServer;
  server: ControlPlaneServer;
  baseUrl: string;
  mcpUrl: string;
  fullToken: string;
  fullTokenKeyId: string;
  readOnlyToken: string;
  clientTokenPath: string;
  cleanup(): Promise<void>;
}

async function createControlPlaneHarness(options?: {
  fixture?: SanitizedFixtureOptions;
  enableOpenAiCompat?: boolean;
  maxSseConnections?: number;
  maxConcurrentRuns?: number;
  requestsPerMinute?: number;
}): Promise<ControlPlaneHarness> {
  const fixture = createSanitizedPersistenceFixture(options?.fixture);
  const linkHome = fs.mkdtempSync(path.join(os.tmpdir(), "grokbot-link-e2e-"));
  const dropboxDir = path.join(linkHome, "dropbox");
  const webhooksFile = path.join(linkHome, "webhooks.json");
  const webhookMock = await startMockWebhookServer();

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GROKBOT_LINK_HOME: linkHome,
    GROKBOT_APP_SUPPORT_DIR: fixture.appSupportDir,
    GROKBOT_PERSISTENCE_DIR: fixture.persistenceDir,
    GROKBOT_USER_DIR: fixture.dotDir,
    GROKBOT_DROPBOX_DIR: dropboxDir,
    GROKBOT_WEBHOOKS_FILE: webhooksFile,
    GROKBOT_ALLOW_LOCAL_WEBHOOKS: "1",
    GROKBOT_LINK_OPENAI_COMPAT: options?.enableOpenAiCompat ? "1" : "0",
  };
  delete env.GROKBOT_LINK_TOKEN;
  delete env.GROKBOT_LINK_API_TOKEN;
  delete env.GROKBOT_LINK_ENDPOINT;
  delete env.GROKBOT_LINK_API_ENDPOINT;
  delete env.XAI_API_KEY;

  saveWebhooks(
    {
      "x-scout": {
        alias: "x-scout",
        url: `${webhookMock.baseUrl}/hook/x-scout`,
        token: SYNTH_XSCOUT_KEY,
        authMode: "bearer",
        botId: fixture.botIds.scout,
        botName: "X-Scout",
        attachDropbox: true,
        description: "Synthetic Routine Webhook for X-Scout",
      },
      researcher: {
        alias: "researcher",
        url: `${webhookMock.baseUrl}/hook/researcher`,
        token: SYNTH_RESEARCHER_KEY,
        authMode: "bearer",
        botId: fixture.botIds.researcher,
        botName: "Deep Researcher",
        attachDropbox: true,
        description: "Synthetic Routine Webhook for Deep Researcher",
      },
      "main-fail": {
        alias: "main-fail",
        url: `${webhookMock.baseUrl}/hook/fail`,
        token: SYNTH_FAIL_KEY,
        authMode: "bearer",
        botId: fixture.botIds.main,
        botName: "Main Assistant",
        attachDropbox: true,
        description: "Synthetic failing webhook to verify kinopeee #18 fix",
      },
    },
    { filePath: webhooksFile },
  );

  const server = await startControlPlaneServer({
    host: "127.0.0.1",
    port: 0,
    enableOpenAiCompat: options?.enableOpenAiCompat ?? true,
    paths: { env },
    env,
    serviceOptions: {
      allowLocalWebhooks: true,
      backgroundWatchTimeoutSeconds: 15,
      config: {
        dropboxDir,
        rateLimit: {
          requestsPerMinute: options?.requestsPerMinute ?? 600,
          maxConcurrentRuns: options?.maxConcurrentRuns ?? 24,
          maxSseConnections: options?.maxSseConnections ?? 64,
        },
      },
    },
  });

  const fullMinted = server.service.auth.createToken({
    name: "e2e-full",
    scopes: [...ALL_TOKEN_SCOPES] as TokenScope[],
    confirmHighRisk: true,
    rateLimitPerMinute: options?.requestsPerMinute ?? 600,
    maxConcurrentRuns: options?.maxConcurrentRuns ?? 24,
  });

  const readOnlyMinted = server.service.auth.createToken({
    name: "e2e-readonly",
    scopes: ["read"],
    rateLimitPerMinute: options?.requestsPerMinute ?? 600,
  });

  const clientTokenPath = path.join(linkHome, "cli-token.txt");
  writePrivateFileAtomic(clientTokenPath, `${fullMinted.token}\n`);

  const baseUrl = server.baseUrl!;
  const mcpUrl = server.mcpUrl!;

  return {
    fixture,
    linkHome,
    env,
    webhookMock,
    server,
    baseUrl,
    mcpUrl,
    fullToken: fullMinted.token,
    fullTokenKeyId: fullMinted.record.keyId,
    readOnlyToken: readOnlyMinted.token,
    clientTokenPath,
    async cleanup() {
      await server.stop({ closeService: true }).catch(() => {});
      await webhookMock.close().catch(() => {});
      fixture.cleanup();
      fs.rmSync(linkHome, { recursive: true, force: true });
    },
  };
}

// ---------------------------------------------------------------------------
// HTTP & SSE Client Helpers
// ---------------------------------------------------------------------------

async function jsonRequest(
  url: string,
  options: {
    method?: string;
    token?: string;
    headers?: Record<string, string>;
    body?: unknown;
  } = {},
): Promise<{
  status: number;
  headers: Headers;
  text: string;
  json: Record<string, unknown> | unknown[] | null;
}> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(options.headers ?? {}),
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  let rawBody: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
    rawBody =
      typeof options.body === "string"
        ? options.body
        : JSON.stringify(options.body);
  }
  const res = await fetch(url, {
    method: options.method ?? "GET",
    headers,
    body: rawBody,
  });
  const text = await res.text();
  let json: Record<string, unknown> | unknown[] | null = null;
  if (text.trim()) {
    try {
      json = JSON.parse(text) as Record<string, unknown> | unknown[];
    } catch {
      json = null;
    }
  }
  return { status: res.status, headers: res.headers, text, json };
}

function rawHttpRequest(options: {
  port: number;
  path: string;
  method?: string;
  headers?: Record<string, string>;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: options.port,
        path: options.path,
        method: options.method ?? "GET",
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.once("error", reject);
    req.end();
  });
}

interface ParsedSseEvent {
  id: string | null;
  event: string;
  data: unknown;
  rawData: string;
}

interface LiveSseConnection {
  status: number;
  headers: http.IncomingHttpHeaders;
  events: ParsedSseEvent[];
  waitForEvents(count: number, timeoutMs?: number): Promise<ParsedSseEvent[]>;
  waitForClose(timeoutMs?: number): Promise<void>;
  close(): void;
}

function openSseStream(
  urlStr: string,
  headers: Record<string, string>,
): Promise<LiveSseConnection> {
  const parsed = new URL(urlStr);
  return new Promise((resolve, reject) => {
    const events: ParsedSseEvent[] = [];
    const waiters: Array<{
      count: number;
      resolve: (evts: ParsedSseEvent[]) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
    }> = [];
    const closeWaiters: Array<() => void> = [];
    let closed = false;
    let buffer = "";

    const notifyWaiters = () => {
      for (let i = waiters.length - 1; i >= 0; i -= 1) {
        if (events.length >= waiters[i].count) {
          const w = waiters.splice(i, 1)[0];
          clearTimeout(w.timer);
          w.resolve([...events]);
        }
      }
    };

    const flushBlock = (block: string) => {
      let id: string | null = null;
      let event = "message";
      const dataLines: string[] = [];
      for (const line of block.split(/\r?\n/u)) {
        if (!line || line.startsWith(":")) continue;
        if (line.startsWith("id:")) {
          id = line.slice(3).trim();
        } else if (line.startsWith("event:")) {
          event = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).replace(/^ /u, ""));
        }
      }
      if (dataLines.length === 0) return;
      const rawData = dataLines.join("\n");
      let data: unknown = rawData;
      try {
        data = JSON.parse(rawData);
      } catch {
        // Keep string (e.g. "[DONE]")
      }
      events.push({ id, event, data, rawData });
      notifyWaiters();
    };

    const req = http.request(
      {
        host: parsed.hostname,
        port: Number(parsed.port),
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        headers: {
          Accept: "text/event-stream",
          ...headers,
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;

        res.on("data", (chunk: Buffer | string) => {
          buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
          let match: RegExpExecArray | null;
          while ((match = /\r?\n\r?\n/u.exec(buffer)) !== null) {
            flushBlock(buffer.slice(0, match.index));
            buffer = buffer.slice(match.index + match[0].length);
          }
        });

        const markClosed = () => {
          if (closed) return;
          closed = true;
          if (buffer.trim()) {
            flushBlock(buffer);
            buffer = "";
          }
          for (const w of waiters.splice(0, waiters.length)) {
            clearTimeout(w.timer);
            if (events.length >= w.count) {
              w.resolve([...events]);
            } else {
              w.reject(
                new Error(
                  `SSE stream closed after ${events.length} events (wanted ${w.count}).`,
                ),
              );
            }
          }
          for (const fn of closeWaiters.splice(0, closeWaiters.length)) {
            fn();
          }
        };

        res.once("end", markClosed);
        res.once("close", markClosed);

        resolve({
          status,
          headers: res.headers,
          events,
          waitForEvents(count: number, timeoutMs = 4_000): Promise<ParsedSseEvent[]> {
            if (events.length >= count) {
              return Promise.resolve([...events]);
            }
            if (closed) {
              return Promise.reject(
                new Error(
                  `SSE stream already closed with ${events.length} events (wanted ${count}).`,
                ),
              );
            }
            return new Promise((resWait, rejWait) => {
              const timer = setTimeout(() => {
                const idx = waiters.findIndex((w) => w.timer === timer);
                if (idx !== -1) waiters.splice(idx, 1);
                rejWait(
                  new Error(
                    `Timed out waiting for ${count} SSE events (received ${events.length}).`,
                  ),
                );
              }, timeoutMs);
              timer.unref?.();
              waiters.push({ count, resolve: resWait, reject: rejWait, timer });
            });
          },
          waitForClose(timeoutMs = 4_000): Promise<void> {
            if (closed) return Promise.resolve();
            return new Promise((resClose, rejClose) => {
              const timer = setTimeout(() => {
                rejClose(new Error("Timed out waiting for SSE stream to close."));
              }, timeoutMs);
              timer.unref?.();
              closeWaiters.push(() => {
                clearTimeout(timer);
                resClose();
              });
            });
          },
          close() {
            res.destroy();
            req.destroy();
          },
        });
      },
    );

    req.once("error", (err) => {
      if (!closed) {
        reject(err);
      }
    });
    req.end();
  });
}

function assertStrictlyFlatJsonSchema(
  schema: unknown,
  toolName: string,
  pathPrefix = "$",
): void {
  assert.ok(
    schema && typeof schema === "object" && !Array.isArray(schema),
    `${toolName} (${pathPrefix}): schema node must be a plain object`,
  );
  const forbidden = new Set<string>(FORBIDDEN_SCHEMA_KEYWORDS);

  const visit = (
    node: unknown,
    loc: string,
    inPropertiesMap = false,
  ): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      node.forEach((item, idx) => visit(item, `${loc}[${idx}]`, false));
      return;
    }
    const obj = node as Record<string, unknown>;
    for (const [key, val] of Object.entries(obj)) {
      if (!inPropertiesMap) {
        assert.equal(
          forbidden.has(key),
          false,
          `${toolName} (${loc}): forbidden JSON Schema keyword "${key}" found`,
        );
        if (key === "type") {
          assert.equal(
            typeof val,
            "string",
            `${toolName} (${loc}.type): union array types are forbidden in flat schema`,
          );
        }
      }
      if (val && typeof val === "object") {
        visit(val, `${loc}.${key}`, !inPropertiesMap && key === "properties");
      }
    }
  };

  visit(schema, pathPrefix);
}

async function runBatonCaptured(
  argv: string[],
  io: Partial<BatonCliIo> = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = "";
  let stderr = "";
  const code = await runBatonCli(argv, {
    ...io,
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
  });
  return { code, stdout, stderr };
}

function createTempGitRepo(): { dir: string; cleanup(): void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "grokbot-link-git-e2e-"));
  const gitEnv: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: "Synthetic Tester",
    GIT_AUTHOR_EMAIL: "synthetic@example.invalid",
    GIT_COMMITTER_NAME: "Synthetic Tester",
    GIT_COMMITTER_EMAIL: "synthetic@example.invalid",
  };
  execFileSync("git", ["init", "-q"], { cwd: dir, env: gitEnv });
  fs.writeFileSync(path.join(dir, "README.md"), "# Synthetic Repo\n", "utf8");
  execFileSync("git", ["add", "README.md"], { cwd: dir, env: gitEnv });
  execFileSync("git", ["commit", "-q", "-m", "initial synthetic commit"], {
    cwd: dir,
    env: gitEnv,
  });
  return {
    dir,
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

// ===========================================================================
// Suite 1: Control-Plane Lifecycle, Hardening & REST `/v1/*`
// ===========================================================================

describe("Control Plane E2E — Lifecycle, Hardening & REST /v1/*", () => {
  let h: ControlPlaneHarness;

  before(async () => {
    h = await createControlPlaneHarness({ enableOpenAiCompat: true });
  });

  after(async () => {
    await h.cleanup();
  });

  it("binds ephemeral 127.0.0.1:0, writes 0600 api-endpoint.json, and enforces transport hardening", async () => {
    assert.ok(h.server.isRunning);
    assert.equal(h.server.host, "127.0.0.1");
    assert.ok(h.server.port > 0);
    assert.equal(h.baseUrl, `http://127.0.0.1:${h.server.port}`);

    // Atomic 0600 discovery record
    const endpointRec = readEndpointFile(h.server.endpointPath);
    assert.ok(endpointRec);
    assert.equal(endpointRec.version, 1);
    assert.equal(endpointRec.pid, process.pid);
    assert.equal(endpointRec.baseUrl, h.baseUrl);
    assert.equal(endpointRec.mcpUrl, `${h.baseUrl}/mcp`);
    assert.equal(endpointRec.openaiUrl, `${h.baseUrl}/compat/openai/v1`);
    if (process.platform !== "win32") {
      const mode = fs.statSync(h.server.endpointPath).mode & 0o777;
      assert.equal(mode, 0o600, "api-endpoint.json must be 0600");
    }

    // Missing Bearer auth -> 401 with WWW-Authenticate
    const noAuth = await jsonRequest(`${h.baseUrl}/v1/health`);
    assert.equal(noAuth.status, 401);
    assert.match(
      noAuth.headers.get("www-authenticate") ?? "",
      /Bearer realm="grokbot-link"/,
    );

    // Query-string token -> 401 api/token-in-query
    const queryTok = await jsonRequest(
      `${h.baseUrl}/v1/health?token=${encodeURIComponent(h.fullToken)}`,
      { token: h.fullToken },
    );
    assert.equal(queryTok.status, 401);
    assert.equal(
      (queryTok.json as { error?: { code?: string } })?.error?.code,
      "api/token-in-query",
    );

    // Browser Origin header -> 403 api/origin-forbidden
    const badOrigin = await jsonRequest(`${h.baseUrl}/v1/health`, {
      token: h.fullToken,
      headers: { Origin: "https://evil.example" },
    });
    assert.equal(badOrigin.status, 403);
    assert.equal(
      (badOrigin.json as { error?: { code?: string } })?.error?.code,
      "api/origin-forbidden",
    );

    // DNS-rebinding non-loopback Host header -> 403 api/host-forbidden
    const badHost = await rawHttpRequest({
      port: h.server.port,
      path: "/v1/health",
      headers: {
        Host: "attacker.example:17840",
        Authorization: `Bearer ${h.fullToken}`,
      },
    });
    assert.equal(badHost.status, 403);
    const badHostJson = JSON.parse(badHost.body) as {
      error?: { code?: string };
    };
    assert.equal(badHostJson.error?.code, "api/host-forbidden");

    // Valid authenticated health request emits rate-limit headers
    const okHealth = await jsonRequest(`${h.baseUrl}/v1/health`, {
      token: h.fullToken,
    });
    assert.equal(okHealth.status, 200);
    assert.ok(Number(okHealth.headers.get("x-ratelimit-limit")) > 0);
    assert.ok(okHealth.headers.get("x-ratelimit-remaining") !== null);

    // Metadata-only audit log never leaks raw Bearer tokens or query strings
    const auditFile = h.server.service.paths.auditFile;
    assert.ok(fs.existsSync(auditFile));
    const auditText = fs.readFileSync(auditFile, "utf8");
    assert.equal(auditText.includes(h.fullToken), false);
    assert.equal(auditText.includes("?token="), false);
  });

  it("serves all REST /v1/* L0 read surfaces, stealth 404 private bots, and untruncated history", async () => {
    const health = await jsonRequest(`${h.baseUrl}/v1/health`, {
      token: h.fullToken,
    });
    assert.equal(health.status, 200);
    const healthObj = health.json as Record<string, unknown>;
    assert.equal(healthObj.ok, true);
    assert.equal(typeof healthObj.version, "string");

    const caps = await jsonRequest(`${h.baseUrl}/v1/capabilities`, {
      token: h.fullToken,
    });
    assert.equal(caps.status, 200);
    const capsObj = caps.json as {
      transports: Record<string, { status: string; openDebugPorts: number }>;
    };
    assert.equal(capsObj.transports["l0-persistence"].status, "ready");
    assert.equal(capsObj.transports["l1-webhook"].status, "ready");
    for (const entry of Object.values(capsObj.transports)) {
      assert.equal(entry.openDebugPorts, 0);
    }

    // Bots list hides unauthorized private bot
    const botsRes = await jsonRequest(`${h.baseUrl}/v1/bots`, {
      token: h.fullToken,
    });
    assert.equal(botsRes.status, 200);
    const botsList = (botsRes.json as { bots: Array<{ id: string; name: string }> })
      .bots;
    const botIds = botsList.map((b) => b.id);
    assert.ok(botIds.includes(h.fixture.botIds.main));
    assert.ok(botIds.includes(h.fixture.botIds.scout));
    assert.ok(botIds.includes(h.fixture.botIds.researcher));
    assert.equal(
      botIds.includes(h.fixture.botIds.privateVault),
      false,
      "Unauthorized private bot must be hidden from /v1/bots",
    );

    // Private-bot stealth 404 identical to missing bot
    const privBotRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/${h.fixture.botIds.privateVault}`,
      { token: h.fullToken },
    );
    const missingBotRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/bot-nonexistent-9999`,
      { token: h.fullToken },
    );
    assert.equal(privBotRes.status, 404);
    assert.equal(missingBotRes.status, 404);
    assert.deepEqual(privBotRes.json, missingBotRes.json);

    // Untruncated >10k-char history read
    const histRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/${h.fixture.botIds.scout}/history?limit=50`,
      { token: h.fullToken },
    );
    assert.equal(histRes.status, 200);
    const histItems = (
      histRes.json as { items: Array<{ text: string; truncated?: boolean }> }
    ).items;
    const longItem = histItems.find((i) => i.text.includes("BEGIN_LONG_REPORT"));
    assert.ok(longItem, "Expected synthetic >10k-char transcript item");
    assert.ok(longItem.text.length > 10_000);
    assert.ok(longItem.text.includes("MID_CHECKPOINT_5000"));
    assert.ok(longItem.text.includes("END_LONG_REPORT_COMPLETE"));
    assert.notEqual(longItem.truncated, true);

    // Usage, routines, inbox, trace, webhooks, daemon, pages
    const usage = await jsonRequest(`${h.baseUrl}/v1/usage`, {
      token: h.fullToken,
    });
    assert.equal(usage.status, 200);
    assert.equal((usage.json as { percentUsed: number }).percentUsed, 42.5);
    assert.equal((usage.json as { budgetStatus: string }).budgetStatus, "ok");

    const routines = await jsonRequest(
      `${h.baseUrl}/v1/routines?enabledOnly=true`,
      { token: h.fullToken },
    );
    assert.equal(routines.status, 200);
    const routineArr = (
      routines.json as { routines: Array<{ isEnabled: boolean }> }
    ).routines;
    assert.ok(routineArr.length >= 1);
    assert.ok(routineArr.every((r) => r.isEnabled));

    const inbox = await jsonRequest(`${h.baseUrl}/v1/inbox`, {
      token: h.fullToken,
    });
    assert.equal(inbox.status, 200);
    const inboxItems = (
      inbox.json as { items: Array<{ deepLink: string; canRespondViaApi: boolean }> }
    ).items;
    assert.ok(inboxItems.length >= 2);
    assert.ok(inboxItems.every((i) => i.deepLink.startsWith("grokbot://")));
    assert.ok(inboxItems.every((i) => i.canRespondViaApi === false));

    const trace = await jsonRequest(`${h.baseUrl}/v1/trace`, {
      token: h.fullToken,
    });
    assert.equal(trace.status, 200);
    assert.ok(
      ((trace.json as { edges: unknown[] }).edges?.length ?? 0) >= 2,
      "Expected bot2bot handoff edges",
    );

    const webhooks = await jsonRequest(`${h.baseUrl}/v1/webhooks`, {
      token: h.fullToken,
    });
    assert.equal(webhooks.status, 200);
    assert.equal(
      webhooks.text.includes(SYNTH_XSCOUT_KEY),
      false,
      "GET /v1/webhooks must never leak raw crsr_ tokens",
    );

    const daemon = await jsonRequest(`${h.baseUrl}/v1/daemon`, {
      token: h.fullToken,
    });
    assert.equal(daemon.status, 200);

    const pages = await jsonRequest(`${h.baseUrl}/v1/pages`, {
      token: h.fullToken,
    });
    assert.equal(pages.status, 200);
  });

  it("handles REST /v1/* dispatch, Bearer crsr_ webhook auth, idempotency, Dropbox .done, fail-fast 500, respond/cancel, uploads, files, memory, events, and groups", async () => {
    h.webhookMock.clearCalls();

    // 1. Send message to X-Scout with Idempotency-Key & waitSeconds=5 (callback settlement)
    const sendRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/${h.fixture.botIds.scout}/messages`,
      {
        method: "POST",
        token: h.fullToken,
        headers: { "Idempotency-Key": "e2e-rest-idem-01" },
        body: { text: "Summarize recent MCP discussions", waitSeconds: 5 },
      },
    );
    assert.equal(sendRes.status, 200);
    const run1 = sendRes.json as {
      runId: string;
      status: string;
      output?: { text?: string; quarantineNonce?: string };
    };
    assert.equal(run1.status, "completed");
    assert.ok(run1.output?.quarantineNonce);
    assert.ok(
      run1.output?.text?.includes(
        `UNTRUSTED_GROKBOT_DATA_${run1.output.quarantineNonce}`,
      ),
      "Bot reply must be wrapped in random-nonce quarantine envelope",
    );

    // Verify exact official Routine Webhook header: Authorization: Bearer crsr_..., ZERO HMAC headers
    assert.equal(h.webhookMock.calls.length, 1);
    const hookCall = h.webhookMock.calls[0];
    assert.equal(hookCall.authorization, `Bearer ${SYNTH_XSCOUT_KEY}`);
    assert.equal(hookCall.headers["webhook-signature"], undefined);
    assert.equal(hookCall.headers["x-webhook-signature"], undefined);
    assert.equal(hookCall.runId, run1.runId);
    assert.ok(hookCall.callbackUrl?.startsWith(`${h.baseUrl}/v1/callbacks/`));

    // Idempotency replay returns identical runId with zero duplicate outbound POSTs
    const replayRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/${h.fixture.botIds.scout}/messages`,
      {
        method: "POST",
        token: h.fullToken,
        headers: { "Idempotency-Key": "e2e-rest-idem-01" },
        body: { text: "Summarize recent MCP discussions", waitSeconds: 5 },
      },
    );
    assert.equal(replayRes.status, 200);
    assert.equal((replayRes.json as { runId: string }).runId, run1.runId);
    assert.equal(h.webhookMock.calls.length, 1);

    // Mismatched payload with same Idempotency-Key -> 409 api/idempotency-conflict
    const conflictRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/${h.fixture.botIds.scout}/messages`,
      {
        method: "POST",
        token: h.fullToken,
        headers: { "Idempotency-Key": "e2e-rest-idem-01" },
        body: { text: "Different payload under reused key", waitSeconds: 0 },
      },
    );
    assert.equal(conflictRes.status, 409);
    assert.equal(
      (conflictRes.json as { error?: { code?: string } })?.error?.code,
      "api/idempotency-conflict",
    );

    // 2. Trigger webhook with Dropbox .done sentinel (>8,500 chars untruncated + deliverable fileRef download)
    const dropboxRes = await jsonRequest(
      `${h.baseUrl}/v1/webhooks/x-scout/trigger`,
      {
        method: "POST",
        token: h.fullToken,
        body: {
          text: "[DROPBOX_LONG] Write full report",
          attachDropbox: true,
          waitSeconds: 5,
        },
      },
    );
    assert.equal(dropboxRes.status, 200);
    const dbxBody = dropboxRes.json as {
      runId: string;
      status: string;
      run: {
        output?: {
          text?: string;
          deliverables?: Array<{ name: string; fileRef?: string }>;
        };
      };
    };
    assert.equal(dbxBody.status, "completed");
    assert.ok((dbxBody.run.output?.text?.length ?? 0) > 8_500);
    assert.ok(dbxBody.run.output?.text?.includes("DROPBOX_E2E_START"));
    assert.ok(dbxBody.run.output?.text?.includes("DROPBOX_E2E_END"));

    const evidenceDeliv = dbxBody.run.output?.deliverables?.find(
      (d) => d.name === "evidence.txt",
    );
    assert.ok(evidenceDeliv?.fileRef, "Dropbox deliverable must be registered as fileRef");
    const dlRes = await fetch(`${h.baseUrl}/v1/files/${evidenceDeliv.fileRef}`, {
      headers: { Authorization: `Bearer ${h.fullToken}` },
    });
    assert.equal(dlRes.status, 200);
    assert.match(
      dlRes.headers.get("content-disposition") ?? "",
      /attachment;\s*filename="evidence\.txt"/,
    );
    assert.equal(
      await dlRes.text(),
      "Synthetic artifact file content for RFC 6266 download check.\n",
    );

    // 3. Outbound webhook HTTP 500 transitions immediately to failed (kinopeee #18 fix)
    const failRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/${h.fixture.botIds.main}/messages`,
      {
        method: "POST",
        token: h.fullToken,
        body: { text: "Trigger failing webhook", waitSeconds: 0 },
      },
    );
    assert.equal(failRes.status, 200);
    assert.equal((failRes.json as { status: string }).status, "failed");

    // 4. waiting_human -> stale actionId 409 -> valid actionId resume -> cancel -> stopped
    const waitHumanRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/${h.fixture.botIds.scout}/messages`,
      {
        method: "POST",
        token: h.fullToken,
        body: { text: "[WAIT_HUMAN] Ask operator", waitSeconds: 5 },
      },
    );
    assert.equal(waitHumanRes.status, 200);
    const whRun = waitHumanRes.json as {
      runId: string;
      status: string;
      pendingAction?: { actionId: string };
    };
    assert.equal(whRun.status, "waiting_human");
    assert.equal(whRun.pendingAction?.actionId, "act_e2e_question_01");

    const staleResp = await jsonRequest(
      `${h.baseUrl}/v1/runs/${whRun.runId}/respond`,
      {
        method: "POST",
        token: h.fullToken,
        body: { actionId: "act_wrong_999", answer: "staging" },
      },
    );
    assert.equal(staleResp.status, 409);
    assert.equal(
      (staleResp.json as { error?: { code?: string } })?.error?.code,
      "run/stale-action",
    );

    const validResp = await jsonRequest(
      `${h.baseUrl}/v1/runs/${whRun.runId}/respond`,
      {
        method: "POST",
        token: h.fullToken,
        body: { actionId: "act_e2e_question_01", answer: "staging" },
      },
    );
    assert.equal(validResp.status, 200);
    assert.equal((validResp.json as { status: string }).status, "running");

    const cancelResp = await jsonRequest(
      `${h.baseUrl}/v1/runs/${whRun.runId}/cancel`,
      { method: "POST", token: h.fullToken },
    );
    assert.equal(cancelResp.status, 200);
    assert.equal((cancelResp.json as { status: string }).status, "stopped");

    // 5. Uploads (binary X-Filename-Utf8 + SSRF remote URL rejection)
    const uploadBin = await fetch(`${h.baseUrl}/v1/uploads`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${h.fullToken}`,
        "Content-Type": "application/octet-stream",
        "X-Filename-Utf8": encodeURIComponent("notes-测试.txt"),
      },
      body: Buffer.from("hello upload control plane", "utf8"),
    });
    assert.equal(uploadBin.status, 201);
    const uploadJson = (await uploadBin.json()) as {
      uploadId: string;
      mime: string;
      size: number;
    };
    assert.ok(uploadJson.uploadId.startsWith("upl_"));
    assert.equal(uploadJson.size, 26);

    const ssrfUpload = await jsonRequest(`${h.baseUrl}/v1/uploads`, {
      method: "POST",
      token: h.fullToken,
      body: { data: "https://169.254.169.254/latest/meta-data/", filename: "ssrf.txt" },
    });
    assert.equal(ssrfUpload.status, 400);
    assert.equal(
      (ssrfUpload.json as { error?: { code?: string } })?.error?.code,
      "api/ssrf-blocked",
    );

    // 6. 3-scope Memory CRUD (team scope)
    const memAdd = await jsonRequest(`${h.baseUrl}/v1/team/memory`, {
      method: "POST",
      token: h.fullToken,
      body: { text: "Always verify zero runtime dependencies in CI." },
    });
    assert.equal(memAdd.status, 201);
    const entryId = (memAdd.json as { entry: { id: string } }).entry.id;
    assert.match(entryId, /^mem_[a-f0-9]{16}$/);

    const memRead = await jsonRequest(
      `${h.baseUrl}/v1/team/memory?q=zero%20runtime`,
      { token: h.fullToken },
    );
    assert.equal(memRead.status, 200);
    assert.equal(
      (memRead.json as { entries: Array<{ id: string }> }).entries.some(
        (e) => e.id === entryId,
      ),
      true,
    );

    const memEdit = await jsonRequest(
      `${h.baseUrl}/v1/team/memory/${entryId}`,
      {
        method: "PATCH",
        token: h.fullToken,
        body: { text: "Always verify zero runtime dependencies in CI and releases." },
      },
    );
    assert.equal(memEdit.status, 200);
    const editedEntryId = (memEdit.json as { entry: { id: string } }).entry.id;
    assert.match(editedEntryId, /^mem_[a-f0-9]{16}$/);
    assert.notEqual(editedEntryId, entryId);

    const memDel = await jsonRequest(
      `${h.baseUrl}/v1/team/memory/${editedEntryId}`,
      { method: "DELETE", token: h.fullToken },
    );
    assert.equal(memDel.status, 200);

    // 7. External untrusted Event Ledger (202 accepted, 200 duplicate, dryRun)
    const ev1 = await jsonRequest(`${h.baseUrl}/v1/events`, {
      method: "POST",
      token: h.fullToken,
      body: {
        source: "ci-e2e",
        type: "build.finished",
        eventId: "evt-e2e-001",
        title: "Build green",
        dryRun: true,
        payload: { commit: "abc123" },
      },
    });
    assert.equal(ev1.status, 202);
    assert.equal((ev1.json as { trust: string }).trust, "external_untrusted");
    assert.equal((ev1.json as { status: string }).status, "dry_run");

    const evDup = await jsonRequest(`${h.baseUrl}/v1/events`, {
      method: "POST",
      token: h.fullToken,
      body: {
        source: "ci-e2e",
        type: "build.finished",
        eventId: "evt-e2e-001",
        dryRun: true,
      },
    });
    assert.equal(evDup.status, 200);
    assert.equal((evDup.json as { status: string }).status, "duplicate");

    // 8. Virtual Group CRUD
    const grpCreate = await jsonRequest(`${h.baseUrl}/v1/groups`, {
      method: "POST",
      token: h.fullToken,
      body: {
        name: "E2E Council",
        mode: "fanout",
        members: [
          { id: h.fixture.botIds.scout, name: "X-Scout" },
          { id: h.fixture.botIds.researcher, name: "Deep Researcher" },
        ],
      },
    });
    assert.equal(grpCreate.status, 201);
    const createdGroupId = (grpCreate.json as { group: { id: string } }).group.id;

    const grpList = await jsonRequest(`${h.baseUrl}/v1/groups`, {
      token: h.fullToken,
    });
    assert.equal(grpList.status, 200);
    assert.ok(
      (grpList.json as { groups: Array<{ id: string }> }).groups.some(
        (g) => g.id === createdGroupId,
      ),
    );

    const grpDel = await jsonRequest(
      `${h.baseUrl}/v1/groups/${createdGroupId}`,
      { method: "DELETE", token: h.fullToken },
    );
    assert.equal(grpDel.status, 200);
  });
});

// ===========================================================================
// Suite 2: SSE `Last-Event-ID` Zero-Miss Replay & Lease Accounting
// ===========================================================================

describe("Control Plane E2E — SSE Last-Event-ID Replay & Lease Accounting", () => {
  let h: ControlPlaneHarness;

  before(async () => {
    h = await createControlPlaneHarness({
      enableOpenAiCompat: false,
      maxSseConnections: 2,
    });
  });

  after(async () => {
    await h.cleanup();
  });

  it("replays all missed per-run SSE frames with Last-Event-ID without loss or duplication", async () => {
    h.webhookMock.clearCalls();

    // Dispatch a held run so we control intermediate events & final callback deterministically
    const sendRes = await jsonRequest(
      `${h.baseUrl}/v1/bots/${h.fixture.botIds.scout}/messages`,
      {
        method: "POST",
        token: h.fullToken,
        body: { text: "[HOLD] SSE zero-miss replay run", waitSeconds: 0 },
      },
    );
    assert.equal(sendRes.status, 202);
    const runId = (sendRes.json as { runId: string }).runId;
    const hookCall = h.webhookMock.calls.find((c) => c.runId === runId);
    assert.ok(hookCall?.callbackUrl, "Expected callback_url on held run");

    // Subscriber #1 opens stream, receives initial run.started (seq 1) + first live delta (seq 2)
    const sse1 = await openSseStream(
      `${h.baseUrl}/v1/runs/${runId}/events`,
      { Authorization: `Bearer ${h.fullToken}` },
    );
    assert.equal(sse1.status, 200);
    assert.match(String(sse1.headers["content-type"] ?? ""), /text\/event-stream/);

    await sse1.waitForEvents(1);
    h.server.service.sse.publishRunEvent(
      runId,
      "delta",
      { text: "part-1 " },
      { botId: h.fixture.botIds.scout },
    );
    const initialEvents = await sse1.waitForEvents(2);
    assert.equal(initialEvents[0].event, "run.started");
    assert.equal(initialEvents[1].event, "delta");
    const lastSeenId = initialEvents[1].id!;
    assert.equal(lastSeenId, `${runId}:2`);

    // Disconnect subscriber #1 cleanly and verify lease drops to 0
    sse1.close();
    await waitForCondition(
      () => h.server.service.sse.getLeaseStatus().active === 0,
    );

    // Emit 2 more events + settle via HTTP callback while NO subscriber is connected
    h.server.service.sse.publishRunEvent(
      runId,
      "delta",
      { text: "part-2 " },
      { botId: h.fixture.botIds.scout },
    );
    h.server.service.sse.publishRunEvent(
      runId,
      "progress.heartbeat",
      { phase: "synthesizing", percent: 85 },
      { botId: h.fixture.botIds.scout },
    );
    const cbRes = await jsonRequest(hookCall.callbackUrl, {
      method: "POST",
      body: {
        run_id: runId,
        status: "completed",
        replyText: "part-1 part-2 final complete",
      },
    });
    assert.equal(cbRes.status, 200);

    // Reconnect Subscriber #2 with Last-Event-ID = `${runId}:2` -> must receive seqs 3, 4, 5 only!
    const sse2 = await openSseStream(
      `${h.baseUrl}/v1/runs/${runId}/events`,
      {
        Authorization: `Bearer ${h.fullToken}`,
        "Last-Event-ID": lastSeenId,
      },
    );
    assert.equal(sse2.status, 200);
    await sse2.waitForClose();

    assert.equal(
      sse2.events.length,
      3,
      `Expected exactly 3 missed frames (seqs 3,4,5), got ${sse2.events.length}`,
    );
    assert.deepEqual(
      sse2.events.map((e) => e.id),
      [`${runId}:3`, `${runId}:4`, `${runId}:5`],
    );
    assert.deepEqual(
      sse2.events.map((e) => e.event),
      ["delta", "progress.heartbeat", "run.completed"],
    );

    // Lease must return to 0 after terminal stream close
    await waitForCondition(
      () => h.server.service.sse.getLeaseStatus().active === 0,
    );
  });

  it("enforces global SSE Last-Event-ID replay, private-bot isolation, and 64/N-slot lease pool accounting", async () => {
    // Emit a public global event and a private-bot global event
    const pubFrame1 = h.server.service.sse.publishGlobalEvent(
      "custom.public",
      { seqTag: "first" },
      { botId: h.fixture.botIds.scout, isPrivate: false },
    );
    h.server.service.sse.publishGlobalEvent(
      "custom.private",
      { secret: "private-only" },
      { botId: h.fixture.botIds.privateVault, isPrivate: true },
    );
    const pubFrame2 = h.server.service.sse.publishGlobalEvent(
      "custom.public",
      { seqTag: "second" },
      { botId: h.fixture.botIds.scout, isPrivate: false },
    );

    // Lease #1: connect to /v1/events/stream with Last-Event-ID = pubFrame1.id
    const s1 = await openSseStream(`${h.baseUrl}/v1/events/stream`, {
      Authorization: `Bearer ${h.fullToken}`,
      "Last-Event-ID": pubFrame1.id,
    });
    assert.equal(s1.status, 200);
    // Expect hello + pubFrame2 (private frame strictly filtered out!)
    const s1Events = await s1.waitForEvents(2);
    assert.equal(s1Events[0].event, "hello");
    assert.equal(s1Events[1].id, pubFrame2.id);
    assert.equal(
      s1Events.some((e) => e.event === "custom.private"),
      false,
      "Unauthorized private-bot frames must never replay onto global SSE",
    );

    // Lease #2 fills the 2-slot test lease pool
    const s2 = await openSseStream(`${h.baseUrl}/v1/events/stream`, {
      Authorization: `Bearer ${h.fullToken}`,
    });
    assert.equal(s2.status, 200);
    await s2.waitForEvents(1);

    // Verify /v1/health reports active=2, limit=2
    const healthFull = await jsonRequest(`${h.baseUrl}/v1/health`, {
      token: h.fullToken,
    });
    assert.deepEqual(
      (healthFull.json as { activeSseLeases: { active: number; limit: number } })
        .activeSseLeases,
      { active: 2, limit: 2 },
    );

    // Auth & 404 validation MUST take precedence BEFORE 429 lease limit!
    const unauthThird = await jsonRequest(`${h.baseUrl}/v1/events/stream`);
    assert.equal(unauthThird.status, 401);

    const missingRunThird = await jsonRequest(
      `${h.baseUrl}/v1/runs/run_does_not_exist/events`,
      { token: h.fullToken },
    );
    assert.equal(missingRunThird.status, 404);

    // Valid 3rd SSE subscription must fail cleanly with 429 api/sse-connection-limit
    const limitHit = await jsonRequest(`${h.baseUrl}/v1/events/stream`, {
      token: h.fullToken,
    });
    assert.equal(limitHit.status, 429);
    assert.equal(
      (limitHit.json as { error?: { code?: string } })?.error?.code,
      "api/sse-connection-limit",
    );

    // Closing s1 reclaims its lease so a new connection succeeds
    s1.close();
    await waitForCondition(
      () => h.server.service.sse.getLeaseStatus().active === 1,
    );

    const s3 = await openSseStream(`${h.baseUrl}/v1/events/stream`, {
      Authorization: `Bearer ${h.fullToken}`,
    });
    assert.equal(s3.status, 200);
    await s3.waitForEvents(1);
    assert.equal(h.server.service.sse.getLeaseStatus().active, 2);

    // Close remaining streams and verify 0 leaked leases
    s2.close();
    s3.close();
    await waitForCondition(
      () => h.server.service.sse.getLeaseStatus().active === 0,
    );
  });
});

// ===========================================================================
// Suite 3: Streamable HTTP `/mcp` (`2025-03-26`)
// ===========================================================================

describe("Control Plane E2E — Streamable HTTP /mcp", () => {
  let h: ControlPlaneHarness;

  before(async () => {
    h = await createControlPlaneHarness({ enableOpenAiCompat: false });
  });

  after(async () => {
    await h.cleanup();
  });

  it("handles initialize, Mcp-Session-Id, 202 notification, 405 GET, -32700 parse error, and DELETE 204", async () => {
    const initRes = await jsonRequest(h.mcpUrl, {
      method: "POST",
      token: h.fullToken,
      body: {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          clientInfo: { name: "e2e-test", version: "1.0.0" },
        },
      },
    });
    assert.equal(initRes.status, 200);
    const sessionId = initRes.headers.get("mcp-session-id");
    assert.ok(sessionId && sessionId.length > 0, "Expected Mcp-Session-Id header");

    const initRpc = initRes.json as {
      jsonrpc: string;
      id: number;
      result: {
        protocolVersion: string;
        serverInfo: { name: string };
        capabilities: { tools?: unknown; resources?: unknown };
      };
    };
    assert.equal(initRpc.jsonrpc, "2.0");
    assert.equal(initRpc.id, 1);
    assert.equal(initRpc.result.protocolVersion, MCP_PROTOCOL_VERSION);
    assert.equal(initRpc.result.serverInfo.name, "grokbot-link");
    assert.ok(initRpc.result.capabilities.tools);
    assert.ok(initRpc.result.capabilities.resources);

    // Notification returns 202 Accepted
    const notifRes = await jsonRequest(h.mcpUrl, {
      method: "POST",
      token: h.fullToken,
      headers: { "Mcp-Session-Id": sessionId },
      body: { jsonrpc: "2.0", method: "notifications/initialized" },
    });
    assert.equal(notifRes.status, 202);

    // GET /mcp -> 405 Allow: POST, DELETE
    const getRes = await jsonRequest(h.mcpUrl, {
      method: "GET",
      token: h.fullToken,
    });
    assert.equal(getRes.status, 405);
    assert.equal(getRes.headers.get("allow"), "POST, DELETE");

    // Malformed JSON -> 400 with JSON-RPC -32700
    const badJsonRes = await jsonRequest(h.mcpUrl, {
      method: "POST",
      token: h.fullToken,
      body: "{not valid json",
    });
    assert.equal(badJsonRes.status, 400);
    assert.equal(
      (badJsonRes.json as { error?: { code?: number } })?.error?.code,
      -32700,
    );

    // DELETE /mcp -> 204
    const delRes = await fetch(h.mcpUrl, {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${h.fullToken}`,
        "Mcp-Session-Id": sessionId,
      },
    });
    assert.equal(delRes.status, 204);
  });

  it("verifies tools/list returns ALL 23 flat schemas with ZERO $ref/$defs/oneOf/anyOf/allOf/const and enforces scope filtering", async () => {
    const listRes = await jsonRequest(h.mcpUrl, {
      method: "POST",
      token: h.fullToken,
      body: { jsonrpc: "2.0", id: "list-full", method: "tools/list", params: {} },
    });
    assert.equal(listRes.status, 200);
    const tools = (
      listRes.json as {
        result: {
          tools: Array<{
            name: string;
            description: string;
            inputSchema: Record<string, unknown>;
            annotations: Record<string, unknown>;
          }>;
        };
      }
    ).result.tools;

    assert.equal(
      tools.length,
      MCP_TOOL_SPECS.length,
      `Expected all ${MCP_TOOL_SPECS.length} MCP tools for full-scope token`,
    );

    // Deep flat-schema audit across EVERY single returned tool schema!
    for (const tool of tools) {
      assert.equal(tool.inputSchema.type, "object");
      assert.equal(tool.inputSchema.additionalProperties, false);
      assertStrictlyFlatJsonSchema(tool.inputSchema, tool.name);

      assert.equal(typeof tool.annotations.readOnlyHint, "boolean");
      assert.equal(typeof tool.annotations.destructiveHint, "boolean");
      assert.equal(typeof tool.annotations.idempotentHint, "boolean");
      assert.equal(typeof tool.annotations.openWorldHint, "boolean");
    }

    // Dynamic scope filtering for read-only token
    const roListRes = await jsonRequest(h.mcpUrl, {
      method: "POST",
      token: h.readOnlyToken,
      body: { jsonrpc: "2.0", id: "list-ro", method: "tools/list", params: {} },
    });
    assert.equal(roListRes.status, 200);
    const roNames = new Set(
      (
        roListRes.json as { result: { tools: Array<{ name: string }> } }
      ).result.tools.map((t) => t.name),
    );
    assert.ok(roNames.has("grokbot_list_bots"));
    assert.ok(roNames.has("grokbot_usage"));
    assert.ok(roNames.has("grokbot_read_memory"));
    assert.equal(roNames.has("grokbot_send_to_bot"), false);
    assert.equal(roNames.has("grokbot_send_to_group"), false);
    assert.equal(roNames.has("grokbot_cancel_run"), false);
    assert.equal(roNames.has("grokbot_trigger_webhook"), false);
    assert.equal(roNames.has("grokbot_write_memory"), false);
    assert.equal(roNames.has("grokbot_emit_event"), false);
    assert.equal(roNames.has("grokbot_respond_run"), false);
  });

  it("executes tools/call returning structuredContent, reads MCP resources, and handles JSON-RPC batches", async () => {
    const callTool = async (
      id: number,
      name: string,
      args: Record<string, unknown> = {},
    ) => {
      const res = await jsonRequest(h.mcpUrl, {
        method: "POST",
        token: h.fullToken,
        body: {
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name, arguments: args },
        },
      });
      assert.equal(res.status, 200);
      return (
        res.json as {
          result: {
            isError?: boolean;
            content: Array<{ type: string; text?: string }>;
            structuredContent?: Record<string, unknown>;
          };
        }
      ).result;
    };

    // 1. grokbot_list_bots -> structuredContent.bots
    const botsCall = await callTool(10, "grokbot_list_bots");
    assert.notEqual(botsCall.isError, true);
    assert.ok(Array.isArray(botsCall.content));
    assert.ok(botsCall.structuredContent);
    assert.ok(
      Array.isArray(botsCall.structuredContent.bots) &&
        botsCall.structuredContent.bots.length >= 3,
    );

    // 2. grokbot_usage -> structuredContent.percentUsed
    const usageCall = await callTool(11, "grokbot_usage");
    assert.notEqual(usageCall.isError, true);
    assert.equal(usageCall.structuredContent?.percentUsed, 42.5);

    // 3. grokbot_write_memory + grokbot_read_memory
    const memWrite = await callTool(12, "grokbot_write_memory", {
      action: "add",
      kind: "bot",
      id: h.fixture.botIds.scout,
      text: "Track zero-dependency MCP releases weekly.",
    });
    assert.notEqual(memWrite.isError, true);
    assert.ok(memWrite.structuredContent?.entry);

    const memRead = await callTool(13, "grokbot_read_memory", {
      kind: "bot",
      id: h.fixture.botIds.scout,
      q: "zero-dependency",
    });
    assert.notEqual(memRead.isError, true);
    assert.equal(
      (memRead.structuredContent?.entries as unknown[])?.length,
      1,
    );

    // 4. grokbot_send_to_bot (callback settle) + grokbot_get_run
    const sendCall = await callTool(14, "grokbot_send_to_bot", {
      bot: "X-Scout",
      text: "MCP E2E tool dispatch",
      waitSeconds: 5,
    });
    assert.notEqual(sendCall.isError, true);
    assert.equal(sendCall.structuredContent?.status, "completed");
    const runId = String(sendCall.structuredContent?.runId ?? "");
    assert.ok(runId.startsWith("run_"));

    const getRunCall = await callTool(15, "grokbot_get_run", { runId });
    assert.notEqual(getRunCall.isError, true);
    assert.equal(getRunCall.structuredContent?.runId, runId);
    assert.equal(getRunCall.structuredContent?.status, "completed");

    // 5. MCP resources/list & resources/read
    const resList = await jsonRequest(h.mcpUrl, {
      method: "POST",
      token: h.fullToken,
      body: { jsonrpc: "2.0", id: 16, method: "resources/list", params: {} },
    });
    assert.equal(resList.status, 200);
    const uris = (
      resList.json as { result: { resources: Array<{ uri: string }> } }
    ).result.resources.map((r) => r.uri);
    assert.ok(uris.includes("grokbot://team/bots"));
    assert.ok(uris.includes("grokbot://team/groups"));
    assert.ok(uris.includes(`grokbot://bots/${h.fixture.botIds.scout}/memory`));

    const readBotsRes = await jsonRequest(h.mcpUrl, {
      method: "POST",
      token: h.fullToken,
      body: {
        jsonrpc: "2.0",
        id: 17,
        method: "resources/read",
        params: { uri: "grokbot://team/bots" },
      },
    });
    assert.equal(readBotsRes.status, 200);
    const contents = (
      readBotsRes.json as { result: { contents: Array<{ text: string }> } }
    ).result.contents;
    assert.equal(contents.length, 1);
    const parsedBotsResource = JSON.parse(contents[0].text) as {
      bots: unknown[];
    };
    assert.ok(parsedBotsResource.bots.length >= 3);

    // 6. JSON-RPC 2.0 batch request
    const batchRes = await jsonRequest(h.mcpUrl, {
      method: "POST",
      token: h.fullToken,
      body: [
        { jsonrpc: "2.0", id: "b1", method: "ping" },
        { jsonrpc: "2.0", id: "b2", method: "tools/call", params: { name: "grokbot_health", arguments: {} } },
      ],
    });
    assert.equal(batchRes.status, 200);
    assert.ok(Array.isArray(batchRes.json));
    assert.equal(batchRes.json.length, 2);
  });
});

// ===========================================================================
// Suite 4: `stdio` JSON-RPC Bridge (Subprocess Thin Proxy + Direct Mode)
// ===========================================================================

describe("Control Plane E2E — stdio JSON-RPC Bridge", () => {
  let h: ControlPlaneHarness;

  before(async () => {
    h = await createControlPlaneHarness({ enableOpenAiCompat: false });
  });

  after(async () => {
    await h.cleanup();
  });

  it("bridges JSON-RPC over real subprocess `bin/cli.js mcp` from external CWD with 0 bytes stderr", async () => {
    const child = spawn(
      process.execPath,
      [
        CLI_ENTRY,
        "mcp",
        "--endpoint",
        h.baseUrl,
        "--token-file",
        h.clientTokenPath,
        "--no-autostart",
      ],
      {
        cwd: os.tmpdir(),
        env: h.env,
        stdio: ["pipe", "pipe", "pipe"],
      },
    );

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    child.stdout.on("data", (c: Buffer) => stdoutChunks.push(c));
    child.stderr.on("data", (c: Buffer) => stderrChunks.push(c));

    const linesToSend = [
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          clientInfo: { name: "stdio-e2e", version: "0.1.0" },
        },
      }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "grokbot_list_bots", arguments: {} },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "grokbot_usage", arguments: {} },
      }),
      "{malformed-json-line",
    ];

    child.stdin.write(`${linesToSend.join("\n")}\n`);
    child.stdin.end();

    const exitCode = await new Promise<number | null>((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code) => resolve(code));
    });

    const stderrText = Buffer.concat(stderrChunks).toString("utf8");
    const stdoutText = Buffer.concat(stdoutChunks).toString("utf8").trim();

    assert.equal(exitCode, 0, `Unexpected stdio exit code; stderr=${stderrText}`);
    assert.equal(
      stderrText,
      "",
      `Thin-proxy stdio mode must emit 0 bytes on stderr (no node:sqlite ExperimentalWarning), got: ${stderrText}`,
    );

    const responses = stdoutText
      .split(/\r?\n/u)
      .filter(Boolean)
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    // 5 responses expected (notifications/initialized produces no response)
    assert.equal(responses.length, 5);

    const byId = new Map<string, Record<string, unknown>>();
    for (const resp of responses) {
      byId.set(String(resp.id), resp);
    }

    const initResp = byId.get("1") as {
      result?: { protocolVersion?: string; serverInfo?: { name?: string } };
    };
    assert.equal(initResp?.result?.protocolVersion, MCP_PROTOCOL_VERSION);
    assert.equal(initResp?.result?.serverInfo?.name, "grokbot-link");

    const toolsResp = byId.get("2") as {
      result?: { tools?: Array<{ name: string; inputSchema: unknown }> };
    };
    assert.equal(toolsResp?.result?.tools?.length, MCP_TOOL_SPECS.length);
    for (const t of toolsResp.result!.tools!) {
      assertStrictlyFlatJsonSchema(t.inputSchema, t.name);
    }

    const botsResp = byId.get("3") as {
      result?: { structuredContent?: { bots?: unknown[] } };
    };
    assert.ok((botsResp?.result?.structuredContent?.bots?.length ?? 0) >= 3);

    const usageResp = byId.get("4") as {
      result?: { structuredContent?: { percentUsed?: number } };
    };
    assert.equal(usageResp?.result?.structuredContent?.percentUsed, 42.5);

    const parseErr = byId.get("null") as { error?: { code?: number } };
    assert.equal(parseErr?.error?.code, -32700);
  });

  it("supports direct in-process stdio fallback via runMcpStdio({ direct: true })", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const stderr = new PassThrough();

    let outStr = "";
    let errStr = "";
    output.on("data", (c: Buffer) => {
      outStr += c.toString("utf8");
    });
    stderr.on("data", (c: Buffer) => {
      errStr += c.toString("utf8");
    });

    const runPromise = runMcpStdio({
      direct: true,
      service: h.server.service,
      token: h.fullToken,
      input,
      output,
      stderr,
    });

    input.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: "d1", method: "initialize", params: { protocolVersion: MCP_PROTOCOL_VERSION } })}\n`,
    );
    input.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: "d2", method: "tools/call", params: { name: "grokbot_health", arguments: {} } })}\n`,
    );
    input.end();

    const code = await runPromise;
    assert.equal(code, 0, `Direct stdio failed: ${errStr}`);
    const msgs = outStr
      .trim()
      .split(/\r?\n/u)
      .filter(Boolean)
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    assert.equal(msgs.length, 2);
    const healthResp = msgs.find((m) => m.id === "d2") as {
      result?: { structuredContent?: { ok?: boolean } };
    };
    assert.equal(healthResp?.result?.structuredContent?.ok, true);
  });
});

// ===========================================================================
// Suite 5: OpenAI Compatibility Layer (`/compat/openai/v1/*`)
// ===========================================================================

describe("Control Plane E2E — OpenAI /compat/openai/v1/*", () => {
  let hEnabled: ControlPlaneHarness;
  let hDisabled: ControlPlaneHarness;

  before(async () => {
    hEnabled = await createControlPlaneHarness({ enableOpenAiCompat: true });
    hDisabled = await createControlPlaneHarness({ enableOpenAiCompat: false });
  });

  after(async () => {
    await hEnabled.cleanup();
    await hDisabled.cleanup();
  });

  it("returns 404 api/compat-disabled when opt-in flag is off", async () => {
    const modelsRes = await jsonRequest(
      `${hDisabled.baseUrl}/compat/openai/v1/models`,
      { token: hDisabled.fullToken },
    );
    assert.equal(modelsRes.status, 404);
    assert.equal(
      (modelsRes.json as { error?: { code?: string } })?.error?.code,
      "api/compat-disabled",
    );

    const chatRes = await jsonRequest(
      `${hDisabled.baseUrl}/compat/openai/v1/chat/completions`,
      {
        method: "POST",
        token: hDisabled.fullToken,
        body: {
          model: `grokbot/bot/${hDisabled.fixture.botIds.scout}`,
          messages: [{ role: "user", content: "hi" }],
        },
      },
    );
    assert.equal(chatRes.status, 404);
    assert.equal(
      (chatRes.json as { error?: { code?: string } })?.error?.code,
      "api/compat-disabled",
    );
  });

  it("serves /models, sync JSON & streaming SSE /chat/completions, x-grokbot-run-id, and SSRF protection", async () => {
    // 1. GET /compat/openai/v1/models
    const modelsRes = await jsonRequest(
      `${hEnabled.baseUrl}/compat/openai/v1/models`,
      { token: hEnabled.fullToken },
    );
    assert.equal(modelsRes.status, 200);
    const modelsData = (
      modelsRes.json as { object: string; data: Array<{ id: string }> }
    ).data;
    assert.equal((modelsRes.json as { object: string }).object, "list");
    assert.ok(
      modelsData.some(
        (m) => m.id === `grokbot/bot/${hEnabled.fixture.botIds.scout}`,
      ),
    );
    assert.equal(
      modelsData.some(
        (m) => m.id === `grokbot/bot/${hEnabled.fixture.botIds.privateVault}`,
      ),
      false,
      "Private bots must not appear in /compat/openai/v1/models",
    );

    // 2. GET /compat/openai/v1/models/:model by bot name
    const oneModel = await jsonRequest(
      `${hEnabled.baseUrl}/compat/openai/v1/models/${encodeURIComponent("grokbot/bot/X-Scout")}`,
      { token: hEnabled.fullToken },
    );
    assert.equal(oneModel.status, 200);
    assert.equal(
      (oneModel.json as { id: string }).id,
      `grokbot/bot/${hEnabled.fixture.botIds.scout}`,
    );

    // 3. Non-streaming POST /compat/openai/v1/chat/completions
    const syncRes = await jsonRequest(
      `${hEnabled.baseUrl}/compat/openai/v1/chat/completions`,
      {
        method: "POST",
        token: hEnabled.fullToken,
        headers: { "x-grokbot-wait-seconds": "5" },
        body: {
          model: "grokbot/bot/X-Scout",
          stream: false,
          messages: [
            { role: "system", content: "Be concise." },
            { role: "user", content: "OpenAI sync completion check" },
          ],
        },
      },
    );
    assert.equal(syncRes.status, 200);
    const syncRunId = syncRes.headers.get("x-grokbot-run-id");
    assert.ok(syncRunId && syncRunId.startsWith("run_"));
    assert.equal(syncRes.headers.get("x-grokbot-status"), "completed");

    const syncJson = syncRes.json as {
      id: string;
      object: string;
      model: string;
      choices: Array<{
        index: number;
        message: { role: string; content: string };
        finish_reason: string;
      }>;
    };
    assert.equal(syncJson.id, `chatcmpl-${syncRunId}`);
    assert.equal(syncJson.object, "chat.completion");
    assert.equal(
      syncJson.model,
      `grokbot/bot/${hEnabled.fixture.botIds.scout}`,
    );
    assert.equal(syncJson.choices[0].message.role, "assistant");
    assert.equal(syncJson.choices[0].finish_reason, "stop");
    assert.ok(
      syncJson.choices[0].message.content.includes("Synthetic reply from /hook/x-scout"),
    );

    // 4. Streaming SSE POST /compat/openai/v1/chat/completions (`stream: true`)
    const streamRes = await fetch(
      `${hEnabled.baseUrl}/compat/openai/v1/chat/completions`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${hEnabled.fullToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          model: "grokbot/bot/X-Scout",
          stream: true,
          messages: [{ role: "user", content: "OpenAI SSE streaming check" }],
        }),
      },
    );
    assert.equal(streamRes.status, 200);
    assert.match(
      streamRes.headers.get("content-type") ?? "",
      /text\/event-stream/,
    );
    const streamRunId = streamRes.headers.get("x-grokbot-run-id");
    assert.ok(streamRunId && streamRunId.startsWith("run_"));

    const rawSse = await streamRes.text();
    const dataLines = rawSse
      .split(/\r?\n/u)
      .filter((l) => l.startsWith("data:"))
      .map((l) => l.slice(5).trim());
    assert.ok(dataLines.length >= 3, `Expected >=3 SSE data lines, got ${dataLines.length}`);
    assert.equal(dataLines[dataLines.length - 1], "[DONE]");

    const chunks = dataLines
      .slice(0, -1)
      .map(
        (line) =>
          JSON.parse(line) as {
            object: string;
            choices: Array<{
              delta: { role?: string; content?: string };
              finish_reason: string | null;
            }>;
          },
      );
    assert.ok(chunks.every((c) => c.object === "chat.completion.chunk"));
    assert.equal(chunks[0].choices[0].delta.role, "assistant");
    const combinedContent = chunks
      .map((c) => c.choices[0].delta.content ?? "")
      .join("");
    assert.ok(combinedContent.includes("Synthetic reply from /hook/x-scout"));
    assert.equal(chunks[chunks.length - 1].choices[0].finish_reason, "stop");

    // Verify 0 leaked SSE leases after streaming completion
    await waitForCondition(
      () => hEnabled.server.service.sse.getLeaseStatus().active === 0,
    );

    // 5. Remote image_url SSRF rejection (400 api/ssrf-blocked)
    const ssrfRes = await jsonRequest(
      `${hEnabled.baseUrl}/compat/openai/v1/chat/completions`,
      {
        method: "POST",
        token: hEnabled.fullToken,
        body: {
          model: "grokbot/bot/X-Scout",
          messages: [
            {
              role: "user",
              content: [
                { type: "text", text: "Check image" },
                {
                  type: "image_url",
                  image_url: { url: "https://169.254.169.254/latest/meta-data/" },
                },
              ],
            },
          ],
        },
      },
    );
    assert.equal(ssrfRes.status, 400);
    assert.equal(
      (ssrfRes.json as { error?: { code?: string } })?.error?.code,
      "api/ssrf-blocked",
    );
  });
});

// ===========================================================================
// Suite 6: `baton` CLI & Deterministic Exit Codes (`0 / 2 / 3 / 124 / 1`)
// ===========================================================================

describe("Control Plane E2E — baton CLI Exit Codes (0 / 2 / 3 / 124 / 1)", () => {
  let h: ControlPlaneHarness;
  let hQuotaBlocked: ControlPlaneHarness;
  let tempBaselineDir: string;

  before(async () => {
    h = await createControlPlaneHarness({ enableOpenAiCompat: false });
    hQuotaBlocked = await createControlPlaneHarness({
      enableOpenAiCompat: false,
      fixture: { usagePercentUsed: 95 },
    });
    tempBaselineDir = fs.mkdtempSync(
      path.join(os.tmpdir(), "grokbot-link-baton-e2e-"),
    );
  });

  after(async () => {
    await h.cleanup();
    await hQuotaBlocked.cleanup();
    fs.rmSync(tempBaselineDir, { recursive: true, force: true });
  });

  it("exit 0 (completed) with --cwd Git diff evidence + real bin/cli.js baton subprocess", async () => {
    const repo = createTempGitRepo();
    try {
      const io: Partial<BatonCliIo> = {
        env: h.env,
        tempDir: tempBaselineDir,
        reconnectBaseMs: 50,
        reconnectMaxMs: 150,
      };

      // Dispatch held run with --cwd to capture Git baseline first
      const sendRes = await runBatonCaptured(
        [
          "send",
          "--bot",
          "X-Scout",
          "--text",
          "[HOLD] Baton Git evidence check",
          "--cwd",
          repo.dir,
          "--json",
        ],
        io,
      );
      assert.equal(sendRes.code, BATON_EXIT_CODES.COMPLETED);
      const sent = JSON.parse(sendRes.stdout) as {
        runId: string;
        wait_command: string;
      };
      assert.ok(sent.runId.startsWith("run_"));
      assert.ok(sent.wait_command.includes(`baton wait ${sent.runId}`));

      // Mutate Git repo with 1 new commit + 1 untracked dirty file while run is active
      const gitEnv: NodeJS.ProcessEnv = {
        ...process.env,
        GIT_AUTHOR_NAME: "Synthetic Tester",
        GIT_AUTHOR_EMAIL: "synthetic@example.invalid",
        GIT_COMMITTER_NAME: "Synthetic Tester",
        GIT_COMMITTER_EMAIL: "synthetic@example.invalid",
      };
      fs.writeFileSync(path.join(repo.dir, "feature.txt"), "hello\n", "utf8");
      execFileSync("git", ["add", "feature.txt"], { cwd: repo.dir, env: gitEnv });
      execFileSync("git", ["commit", "-q", "-m", "synthetic feature commit"], {
        cwd: repo.dir,
        env: gitEnv,
      });
      fs.writeFileSync(path.join(repo.dir, "untracked.tmp"), "dirty\n", "utf8");

      // Settle the run via callback while baton wait listens over SSE
      const hookCall = h.webhookMock.calls.find((c) => c.runId === sent.runId);
      assert.ok(hookCall?.callbackUrl);
      const settleTimer = setTimeout(() => {
        void fetch(hookCall.callbackUrl!, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            run_id: sent.runId,
            status: "completed",
            replyText: "Feature committed and verified.",
          }),
        }).then((r) => r.body?.cancel().catch(() => {}));
      }, 40);
      settleTimer.unref?.();

      const waitRes = await runBatonCaptured(
        ["wait", sent.runId, "--cwd", repo.dir, "--timeout", "5", "--json"],
        io,
      );
      assert.equal(waitRes.code, BATON_EXIT_CODES.COMPLETED);
      const summary = JSON.parse(waitRes.stdout) as {
        status: string;
        outputText?: string;
        gitEvidence?: {
          isGit: boolean;
          headBefore?: string;
          headAfter?: string;
          newCommits?: string[];
          newlyChangedEntries?: string[];
        };
      };
      assert.equal(summary.status, "completed");
      assert.ok(summary.outputText?.includes("Feature committed and verified."));
      assert.equal(summary.gitEvidence?.isGit, true);
      assert.notEqual(
        summary.gitEvidence?.headBefore,
        summary.gitEvidence?.headAfter,
      );
      assert.equal(summary.gitEvidence?.newCommits?.length, 1);
      assert.ok(
        summary.gitEvidence?.newlyChangedEntries?.some((e) =>
          e.includes("untracked.tmp"),
        ),
      );

      // Also verify real subprocess `node bin/cli.js baton health --json` returns exit 0
      const proc = spawn(
        process.execPath,
        [CLI_ENTRY, "baton", "health", "--json"],
        { cwd: os.tmpdir(), env: h.env, stdio: ["ignore", "pipe", "pipe"] },
      );
      const outBufs: Buffer[] = [];
      const errBufs: Buffer[] = [];
      proc.stdout.on("data", (c: Buffer) => outBufs.push(c));
      proc.stderr.on("data", (c: Buffer) => errBufs.push(c));
      const procCode = await new Promise<number | null>((resolve) => {
        proc.once("close", resolve);
      });
      assert.equal(
        procCode,
        0,
        `bin/cli.js baton health failed: ${Buffer.concat(errBufs).toString("utf8")}`,
      );
      const healthJson = JSON.parse(
        Buffer.concat(outBufs).toString("utf8"),
      ) as { ok: boolean; baseUrl: string };
      assert.equal(healthJson.ok, true);
      assert.equal(healthJson.baseUrl, h.baseUrl);
    } finally {
      repo.cleanup();
    }
  });

  it("exit 2 (waiting_human) and recovery via baton respond", async () => {
    const io: Partial<BatonCliIo> = {
      env: h.env,
      tempDir: tempBaselineDir,
      reconnectBaseMs: 50,
      reconnectMaxMs: 150,
    };

    const waitHuman = await runBatonCaptured(
      [
        "send",
        "--bot",
        "X-Scout",
        "--text",
        "[WAIT_HUMAN] Needs human selection",
        "--wait",
        "--timeout",
        "5",
        "--json",
      ],
      io,
    );
    assert.equal(waitHuman.code, BATON_EXIT_CODES.WAITING_HUMAN);
    const summary = JSON.parse(waitHuman.stdout) as {
      runId: string;
      status: string;
      pendingAction?: { actionId: string };
    };
    assert.equal(summary.status, "waiting_human");
    assert.equal(summary.pendingAction?.actionId, "act_e2e_question_01");

    const respondRes = await runBatonCaptured(
      [
        "respond",
        summary.runId,
        "--action-id",
        "act_e2e_question_01",
        "--answer",
        "staging",
        "--json",
      ],
      io,
    );
    assert.equal(respondRes.code, BATON_EXIT_CODES.COMPLETED);

    const cancelRes = await runBatonCaptured(
      ["cancel", summary.runId, "--json"],
      io,
    );
    assert.equal(cancelRes.code, BATON_EXIT_CODES.COMPLETED);
  });

  it("exit 3 (failed, stopped, immediate 500, and quota/blocked)", async () => {
    const io: Partial<BatonCliIo> = {
      env: h.env,
      tempDir: tempBaselineDir,
      reconnectBaseMs: 50,
      reconnectMaxMs: 150,
    };

    // (a) Callback-reported failure -> exit 3
    const cbFail = await runBatonCaptured(
      [
        "send",
        "--bot",
        "X-Scout",
        "--text",
        "[FAIL_CALLBACK] Trigger callback error",
        "--wait",
        "--timeout",
        "5",
        "--json",
      ],
      io,
    );
    assert.equal(cbFail.code, BATON_EXIT_CODES.FAILED_OR_STOPPED);
    assert.equal((JSON.parse(cbFail.stdout) as { status: string }).status, "failed");

    // (b) Immediate outbound webhook 500 -> exit 3 even without --wait
    const syncFail = await runBatonCaptured(
      [
        "send",
        "--bot",
        "Main Assistant",
        "--text",
        "Trigger 500 webhook",
        "--json",
      ],
      io,
    );
    assert.equal(syncFail.code, BATON_EXIT_CODES.FAILED_OR_STOPPED);
    assert.equal((JSON.parse(syncFail.stdout) as { status: string }).status, "failed");

    // (c) Cancelled/stopped run -> baton wait exits 3
    const heldSend = await runBatonCaptured(
      ["send", "--bot", "X-Scout", "--text", "[HOLD] Will cancel", "--json"],
      io,
    );
    assert.equal(heldSend.code, 0);
    const heldId = (JSON.parse(heldSend.stdout) as { runId: string }).runId;
    await runBatonCaptured(["cancel", heldId, "--json"], io);
    const stoppedWait = await runBatonCaptured(
      ["wait", heldId, "--timeout", "5", "--json"],
      io,
    );
    assert.equal(stoppedWait.code, BATON_EXIT_CODES.FAILED_OR_STOPPED);
    assert.equal(
      (JSON.parse(stoppedWait.stdout) as { status: string }).status,
      "stopped",
    );

    // (d) Quota Guard 95% >= 90% block -> exit 3 (quota/blocked)
    const quotaBlockedRes = await runBatonCaptured(
      [
        "send",
        "--bot",
        "X-Scout",
        "--text",
        "Non-critical dispatch under 95% quota",
        "--json",
      ],
      {
        env: hQuotaBlocked.env,
        tempDir: tempBaselineDir,
      },
    );
    assert.equal(quotaBlockedRes.code, BATON_EXIT_CODES.FAILED_OR_STOPPED);
    const qbJson = JSON.parse(quotaBlockedRes.stdout) as {
      error?: { code?: string };
    };
    assert.equal(qbJson.error?.code, "quota/blocked");
  });

  it("exit 124 (timed_out) plus --mode any race & --mode all precedence", async () => {
    const io: Partial<BatonCliIo> = {
      env: h.env,
      tempDir: tempBaselineDir,
      reconnectBaseMs: 50,
      reconnectMaxMs: 150,
    };

    // Single held run with short timeout -> exit 124 (safe to resume!)
    const held = await runBatonCaptured(
      ["send", "--bot", "X-Scout", "--text", "[HOLD] Timeout check", "--json"],
      io,
    );
    assert.equal(held.code, 0);
    const heldRunId = (JSON.parse(held.stdout) as { runId: string }).runId;

    const timedOut = await runBatonCaptured(
      ["wait", heldRunId, "--timeout", "0.35", "--json"],
      io,
    );
    assert.equal(timedOut.code, BATON_EXIT_CODES.TIMED_OUT);
    assert.equal(
      (JSON.parse(timedOut.stdout) as { status: string }).status,
      "timed_out",
    );

    // Multi-run --mode any: fast run wins, losing sibling SSE lease is aborted cleanly
    const fast = await runBatonCaptured(
      ["send", "--bot", "Deep Researcher", "--text", "Fast race winner", "--json"],
      io,
    );
    assert.equal(fast.code, 0);
    const fastRunId = (JSON.parse(fast.stdout) as { runId: string }).runId;

    const raceAny = await runBatonCaptured(
      ["wait", fastRunId, heldRunId, "--mode", "any", "--timeout", "5", "--json"],
      io,
    );
    assert.equal(raceAny.code, BATON_EXIT_CODES.COMPLETED);
    const raceAnyJson = JSON.parse(raceAny.stdout) as {
      mode: string;
      settled: { runId: string; status: string };
      stillPendingRunIds: string[];
    };
    assert.equal(raceAnyJson.mode, "any");
    assert.equal(raceAnyJson.settled.runId, fastRunId);
    assert.equal(raceAnyJson.settled.status, "completed");
    assert.deepEqual(raceAnyJson.stillPendingRunIds, [heldRunId]);

    // Verify losing sibling SSE lease was aborted cleanly
    await waitForCondition(
      () => h.server.service.sse.getLeaseStatus().active === 0,
    );

    // Multi-run --mode all precedence (`2 > 124 > 3 > 0`): completed + waiting_human -> exit 2
    const wh = await runBatonCaptured(
      ["send", "--bot", "X-Scout", "--text", "[WAIT_HUMAN] Mode all check", "--json"],
      io,
    );
    assert.equal(wh.code, 0);
    const whRunId = (JSON.parse(wh.stdout) as { runId: string }).runId;

    const raceAll = await runBatonCaptured(
      ["wait", fastRunId, whRunId, "--mode", "all", "--timeout", "5", "--json"],
      io,
    );
    assert.equal(raceAll.code, BATON_EXIT_CODES.WAITING_HUMAN);
    const raceAllJson = JSON.parse(raceAll.stdout) as {
      mode: string;
      runs: Array<{ runId: string; status: string }>;
    };
    assert.equal(raceAllJson.mode, "all");
    assert.equal(raceAllJson.runs.length, 2);

    // Clean up held & waiting runs
    await runBatonCaptured(["cancel", heldRunId, "--json"], io);
    await runBatonCaptured(["cancel", whRunId, "--json"], io);
  });

  it("exit 1 (usage, auth, and unreachable transport errors) without leaking Bearer token", async () => {
    // Usage error: missing --bot / --group
    const usageErr = await runBatonCaptured(["send", "--text", "no target"], {
      env: h.env,
    });
    assert.equal(usageErr.code, BATON_EXIT_CODES.ERROR);

    // Auth error: invalid Bearer token -> exit 1 & never echoes raw token
    const badSecret = "gb_live_deadbeef_invalidsecretvalue1234567890abcdef";
    const authErr = await runBatonCaptured(["health"], {
      env: { ...h.env, GROKBOT_LINK_TOKEN: badSecret },
    });
    assert.equal(authErr.code, BATON_EXIT_CODES.ERROR);
    assert.equal(authErr.stderr.includes(badSecret), false);
    assert.equal(authErr.stdout.includes(badSecret), false);

    // Transport error: unreachable loopback endpoint -> exit 1
    const netErr = await runBatonCaptured(
      ["health", "--endpoint", "http://127.0.0.1:1"],
      { env: h.env },
    );
    assert.equal(netErr.code, BATON_EXIT_CODES.ERROR);
  });
});

// ===========================================================================
// Suite 7: Native Group Transcript-Sync Settlement & Virtual Group Isolation
// ===========================================================================

describe("Control Plane E2E — Native Group transcript-sync Settlement", () => {
  let h: ControlPlaneHarness;

  before(async () => {
    h = await createControlPlaneHarness({ enableOpenAiCompat: false });
    // Register a direct L1 webhook alias for the native group with `attachDropbox: false`
    // so dispatch returns `deliveryMode: "transcript-sync"` and settles via L0 `watchTranscript`.
    const webhooksFile = h.env.GROKBOT_WEBHOOKS_FILE!;
    const existing = h.server.service.router.l1.loadAliases();
    saveWebhooks(
      {
        ...existing,
        "alpha-squad": {
          alias: "alpha-squad",
          url: `${h.webhookMock.baseUrl}/hook/alpha-squad`,
          token: "crsr_synth_native_group_0004",
          authMode: "bearer",
          botId: h.fixture.botIds.group,
          botName: "Alpha Squad",
          attachDropbox: false,
          description: "Synthetic Routine Webhook for native group Alpha Squad",
        },
      },
      { filePath: webhooksFile },
    );
  });

  after(async () => {
    await h.cleanup();
  });

  it("settles native group transcript-sync runs via L0 watchTranscript with speaker metadata, while virtual groups stay unchanged", async () => {
    const groupTranscriptKey = `sand.client.slice.account.${h.fixture.encodedAccountSlot}.transcript.replicas.${h.fixture.botIds.group}`;
    // Seed baseline seq=1 before dispatching
    writeKblobFile(h.fixture.persistenceDir, groupTranscriptKey, {
      schemaVersion: 1,
      value: {
        epochHint: 1,
        persistedAt: Date.now() - 2_000,
        entries: [
          {
            id: "grp-seed-1",
            seq: 1,
            kind: "message",
            role: "user",
            author: "operator",
            content: "Initial group greeting.",
            timestampMs: Date.now() - 2_000,
          },
        ],
      },
    });

    // Hold webhook HTTP response at 200 accepted (no callback/dropbox) so transcript-sync must settle it
    const sendRes = await jsonRequest(
      `${h.baseUrl}/v1/groups/${h.fixture.botIds.group}/messages`,
      {
        method: "POST",
        token: h.fullToken,
        body: {
          text: "[HOLD] Summarize native group thread via transcript-sync",
          waitSeconds: 0,
        },
      },
    );
    assert.equal(sendRes.status, 202);
    const created = sendRes.json as {
      runId: string;
      status: string;
      target: { kind: string; id: string };
      deliveryMode: string;
    };
    assert.equal(created.target.kind, "group");
    assert.equal(created.target.id, h.fixture.botIds.group);
    assert.equal(created.status, "running");
    assert.equal(created.deliveryMode, "transcript-sync");

    // Simulate Grok Bot writing a native group speaker reply into local L0 persistence
    setTimeout(() => {
      writeKblobFile(h.fixture.persistenceDir, groupTranscriptKey, {
        schemaVersion: 1,
        value: {
          epochHint: 2,
          persistedAt: Date.now(),
          entries: [
            {
              id: "grp-seed-1",
              seq: 1,
              kind: "message",
              role: "user",
              author: "operator",
              content: "Initial group greeting.",
              timestampMs: Date.now() - 2_000,
            },
            {
              id: "grp-reply-2",
              seq: 2,
              kind: "send-message",
              senderBotId: h.fixture.botIds.scout,
              authorName: "X-Scout",
              timestampMs: Date.now(),
              message: {
                type: "text",
                content: "NATIVE_GROUP_TRANSCRIPT_SETTLED: Alpha Squad reply ready.",
              },
            },
          ],
        },
      });
    }, 100);

    // Wait for background L0 transcript watcher to settle the native group run
    let settledRun: {
      status: string;
      output?: {
        text: string;
        messages: Array<{ botId: string; name: string; text: string }>;
      };
    } | null = null;
    await waitForCondition(async () => {
      const poll = await jsonRequest(`${h.baseUrl}/v1/runs/${created.runId}`, {
        token: h.fullToken,
      });
      if (poll.status === 200 && poll.json && !Array.isArray(poll.json)) {
        const view = poll.json as {
          status: string;
          output?: {
            text: string;
            messages: Array<{ botId: string; name: string; text: string }>;
          };
        };
        if (view.status === "completed") {
          settledRun = view;
          return true;
        }
      }
      return false;
    }, 8_000);

    assert.ok(settledRun);
    assert.match(settledRun!.output!.text, /NATIVE_GROUP_TRANSCRIPT_SETTLED/);
    assert.equal(settledRun!.output!.messages.length, 1);
    assert.equal(settledRun!.output!.messages[0]!.botId, h.fixture.botIds.scout);
    assert.equal(settledRun!.output!.messages[0]!.name, "X-Scout");

    // Verify virtual group fanout dispatch still executes unchanged via group_orchestrator
    const vCreate = await jsonRequest(`${h.baseUrl}/v1/groups`, {
      method: "POST",
      token: h.fullToken,
      body: {
        name: "Virtual Sync Check",
        mode: "fanout",
        members: [
          { id: h.fixture.botIds.scout, name: "X-Scout" },
          { id: h.fixture.botIds.researcher, name: "Deep Researcher" },
        ],
      },
    });
    assert.equal(vCreate.status, 201);
    const vGroupId = (vCreate.json as { group: { id: string } }).group.id;

    const vSend = await jsonRequest(`${h.baseUrl}/v1/groups/${vGroupId}/messages`, {
      method: "POST",
      token: h.fullToken,
      body: { text: "[DROPBOX_LONG] Virtual fanout sanity check", waitSeconds: 5 },
    });
    assert.ok(vSend.status === 200 || vSend.status === 202);
    const vRun = vSend.json as {
      status: string;
      output?: { messages: Array<{ botId: string; name: string; text: string }> };
    };
    assert.equal(vRun.status, "completed");
    assert.equal(vRun.output?.messages.length, 2);

    await jsonRequest(`${h.baseUrl}/v1/groups/${vGroupId}`, {
      method: "DELETE",
      token: h.fullToken,
    });
  });
});
