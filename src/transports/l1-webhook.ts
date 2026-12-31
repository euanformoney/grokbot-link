/*
 * Copyright 2026 euanformoney
 * Licensed under the Apache License, Version 2.0
 */

import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import { lookup } from "node:dns/promises";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  watch,
  type FSWatcher,
} from "node:fs";
import { isIP } from "node:net";
import { basename, join, resolve, sep } from "node:path";
import {
  assertNotForbiddenSecretPath,
  resolveDropboxDir,
  resolveWebhooksFilePath,
} from "../core/config.js";
import { quarantineUntrustedText } from "../core/quarantine.js";
import type { L0PersistenceTransport } from "./l0-persistence.js";
import type {
  DeliveryMode,
  DispatchDeliverable,
  DispatchRequest,
  DispatchResult,
  TransportAdapter,
  TransportCapabilityEntry,
  WebhookAliasConfig,
  WebhookAuthMode,
} from "./types.js";

/** Maximum inbound HTTP callback body size (256 KiB). Larger payloads must use Dropbox artifacts. */
export const CALLBACK_MAX_BODY_BYTES = 256 * 1024;

export interface L1WebhookOptions {
  /** Path to `webhooks.json` alias map (defaults to `GROKBOT_WEBHOOKS_FILE` or `~/.grokbot-link/webhooks.json`). */
  webhooksFilePath?: string;
  /** Optional static or dynamic alias provider (overrides disk file if supplied). */
  aliases?: Record<string, WebhookAliasConfig> | (() => Record<string, WebhookAliasConfig>);
  /** Dropbox base directory (defaults to `GROKBOT_DROPBOX_DIR` or `~/.grokbot-link/dropbox`). */
  dropboxDir?: string;
  /** Optional public HTTPS callback relay base URL (e.g. Cloudflare Tunnel / Tailscale Funnel). */
  callbackBaseUrl?: string;
  /** Optional local-host callback base URL for `local-exec-daemon` host-side curl (e.g. `http://127.0.0.1:17840`). */
  localCallbackBaseUrl?: string;
  /** Optional L0 persistence instance for Zero-Setup Transcript Sync fallback. */
  persistence?: L0PersistenceTransport;
  /** Outbound webhook HTTP timeout in milliseconds (default 15_000). */
  requestTimeoutMs?: number;
  /** Explicitly allow http://localhost / 127.0.0.1 outbound webhooks in automated test harnesses. */
  allowLocalWebhooks?: boolean;
  /** Custom fetch implementation for unit testing. */
  fetchFn?: typeof fetch;
}

export interface CallbackPayload {
  runId: string;
  status?: "completed" | "failed" | "waiting_human" | "stopped";
  replyText?: string;
  data?: unknown;
  deliverables?: DispatchDeliverable[];
  error?: { code: string; message: string };
}

export interface DropboxDoneSentinel {
  sha256?: string;
  outputFile?: string;
  status?: "completed" | "failed" | "waiting_human";
  error?: string;
}

export interface DropboxArtifactReadResult {
  ok: boolean;
  runDir: string;
  outputPath: string | null;
  replyText: string | null;
  validatedOutput?: unknown;
  deliverables: DispatchDeliverable[];
  sha256?: string;
  error?: { code: string; message: string };
}

interface PendingCallbackEntry {
  runId: string;
  tokenHash: Buffer;
  createdAtMs: number;
  expiresAtMs: number;
  consumed: boolean;
  resolve: (payload: CallbackPayload) => void;
}

export function resolveDefaultWebhooksFile(): string {
  return resolveWebhooksFilePath();
}

export function resolveDefaultDropboxDir(): string {
  return resolveDropboxDir();
}

const FORBIDDEN_LINK_CREDENTIAL_FILES = new Set([
  "api-tokens.json",
  "webhooks.json",
  "cli-token.txt",
  "client-auth.json",
]);

function isOwnCredentialPath(filePath: string): boolean {
  const base = basename(filePath).trim().toLowerCase();
  return FORBIDDEN_LINK_CREDENTIAL_FILES.has(base);
}

/**
 * Enforce strict non-symlink, secret-blacklist, and optional directory-containment
 * checks before reading or hashing any Dropbox/artifact file.
 */
function assertSafeLocalFile(
  filePath: string,
  options?: { containedInRealDir?: string },
): { realPath: string; size: number } {
  assertNotForbiddenSecretPath(filePath);
  if (isOwnCredentialPath(filePath)) {
    throw new Error(
      `Security boundary violation: refusing to read credential file "${basename(filePath)}".`,
    );
  }

  const lst = lstatSync(filePath);
  if (lst.isSymbolicLink()) {
    throw new Error(
      `Security boundary violation: refusing to follow symlink "${basename(filePath)}".`,
    );
  }
  if (!lst.isFile()) {
    throw new Error(
      `Security boundary violation: expected regular file for "${basename(filePath)}".`,
    );
  }

  const realPath = realpathSync(filePath);
  assertNotForbiddenSecretPath(realPath);
  if (isOwnCredentialPath(realPath)) {
    throw new Error(
      `Security boundary violation: refusing to read credential file "${basename(realPath)}".`,
    );
  }

  if (options?.containedInRealDir) {
    const baseDir = options.containedInRealDir.endsWith(sep)
      ? options.containedInRealDir
      : `${options.containedInRealDir}${sep}`;
    if (!realPath.startsWith(baseDir)) {
      throw new Error(
        `Security boundary violation: file "${basename(filePath)}" escapes Dropbox run directory.`,
      );
    }
  }

  return { realPath, size: lst.size };
}

/**
 * Compute SHA-256 hex digest of a local regular file after enforcing secret-path,
 * non-symlink, and optional directory-containment checks.
 */
export function computeFileSha256(
  filePath: string,
  options?: { containedInDir?: string },
): string {
  const containedInRealDir = options?.containedInDir
    ? realpathSync(options.containedInDir)
    : undefined;
  const { realPath } = assertSafeLocalFile(filePath, { containedInRealDir });
  const buf = readFileSync(realPath);
  return createHash("sha256").update(buf).digest("hex");
}

/**
 * Verify a local artifact file's SHA-256 digest using constant-time comparison.
 */
export function verifyArtifactSha256(
  filePath: string,
  expectedHex: string,
  options?: { containedInDir?: string },
): { valid: boolean; actual: string } {
  const actual = computeFileSha256(filePath, options).toLowerCase();
  const expected = expectedHex.trim().toLowerCase().replace(/^sha256:/u, "");
  if (actual.length !== expected.length) {
    return { valid: false, actual };
  }
  const valid = timingSafeEqual(
    Buffer.from(actual, "utf8"),
    Buffer.from(expected, "utf8"),
  );
  return { valid, actual };
}

/**
 * Return true if an IPv4 or IPv6 literal belongs to loopback, private, link-local,
 * CGNAT, ULA, multicast, or cloud metadata address ranges.
 */
export function isBlockedIpAddress(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase().replace(/^\[|\]$/gu, "");
  const version = isIP(ip);
  if (version === 0) return true;

  if (version === 4) {
    const parts = ip.split(".").map((p) => Number.parseInt(p, 10));
    if (parts.length !== 4 || parts.some((n) => !Number.isFinite(n))) return true;
    const [a, b] = parts as [number, number, number, number];
    if (a === 0) return true; // 0.0.0.0/8 unspecified
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a === 192 && b === 0) return true; // 192.0.0.0/24 / 192.0.2.0/24
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmark
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  // IPv6 checks
  if (ip === "::" || ip === "::1") return true;
  if (ip.startsWith("::ffff:")) {
    return isBlockedIpAddress(ip.slice("::ffff:".length));
  }
  const firstHextet = ip.split(":")[0] || "0";
  const num = Number.parseInt(firstHextet, 16);
  if (!Number.isFinite(num)) return true;
  // fc00::/7 Unique local address
  if ((num & 0xfe00) === 0xfc00) return true;
  // fe80::/10 Link-local
  if ((num & 0xffc0) === 0xfe80) return true;
  // ff00::/8 Multicast
  if ((num & 0xff00) === 0xff00) return true;
  return false;
}

function isLocalhostHostname(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/gu, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

function isTestLocalAllowed(explicit?: boolean): boolean {
  if (explicit === true) return true;
  const envVal =
    process.env.GROKBOT_ALLOW_LOCAL_WEBHOOKS ??
    process.env.GROKBOT_LINK_TEST_ALLOW_LOCAL_WEBHOOK;
  return envVal === "1" || envVal === "true";
}

/**
 * Fail-closed SSRF validation for outbound webhook URLs.
 * - Requires HTTPS for remote webhooks.
 * - Blocks private, loopback, link-local, metadata, and unresolvable hosts.
 * - Loopback HTTP is permitted ONLY when explicitly enabled in test mode.
 */
export async function validateOutboundWebhookUrl(
  rawUrl: string,
  options: { allowLocalWebhooks?: boolean } = {},
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid webhook URL: "${rawUrl}"`);
  }

  const allowLocal = isTestLocalAllowed(options.allowLocalWebhooks);
  const host = parsed.hostname.toLowerCase();

  if (parsed.username || parsed.password) {
    throw new Error("Webhook URL must not contain embedded credentials.");
  }

  if (allowLocal && isLocalhostHostname(host)) {
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Unsupported webhook protocol "${parsed.protocol}"`);
    }
    return parsed;
  }

  if (parsed.protocol !== "https:") {
    throw new Error(
      `Fail-closed SSRF policy: remote webhook URL must use HTTPS (got "${parsed.protocol}").`,
    );
  }

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal"
  ) {
    throw new Error(`Fail-closed SSRF policy: blocked hostname "${host}".`);
  }

  const bareHost = host.replace(/^\[|\]$/gu, "");
  if (isIP(bareHost) !== 0) {
    if (isBlockedIpAddress(bareHost)) {
      throw new Error(`Fail-closed SSRF policy: blocked IP address "${bareHost}".`);
    }
    return parsed;
  }

  let resolved: Array<{ address: string; family: number }>;
  try {
    resolved = await lookup(bareHost, { all: true, verbatim: true });
  } catch (err) {
    throw new Error(
      `Fail-closed SSRF policy: DNS resolution failed for "${bareHost}": ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (!resolved || resolved.length === 0) {
    throw new Error(
      `Fail-closed SSRF policy: DNS returned zero records for "${bareHost}".`,
    );
  }

  for (const record of resolved) {
    if (isBlockedIpAddress(record.address)) {
      throw new Error(
        `Fail-closed SSRF policy: hostname "${bareHost}" resolved to blocked IP "${record.address}".`,
      );
    }
  }

  return parsed;
}

/**
 * Build an instruction suffix instructing a Grok Bot Routine to deliver
 * untruncated structured results via the Local-Host Dropbox (`.done` sentinel)
 * and/or HTTPS callback URL, making completion 100% immune to Early-ACK bubbles
 * and chat truncation.
 */
export function buildDropboxProtocolNote(params: {
  runId: string;
  dropboxRunDir?: string;
  callbackUrl?: string;
  outputSchema?: Record<string, unknown>;
}): string {
  const lines: string[] = [
    "---",
    `[grokbot-link delivery contract | run_id=${params.runId}]`,
  ];

  if (params.dropboxRunDir) {
    const outputFile = join(params.dropboxRunDir, "output.json");
    const doneFile = join(params.dropboxRunDir, ".done");
    lines.push(
      `1. Write your COMPLETE, untruncated final result atomically to "${outputFile}" as JSON: {"runId":"${params.runId}","status":"completed","replyText":"...","data":...}.`,
      `2. Only AFTER "${outputFile}" is completely written, create the sentinel file "${doneFile}" (optionally containing {"sha256":"<sha256-of-output.json>","outputFile":"output.json"}).`,
      "3. Do NOT create the .done sentinel during intermediate progress updates.",
    );
  }

  if (params.callbackUrl) {
    lines.push(
      `Callback relay: POST final JSON (<=256 KiB, echoing "run_id":"${params.runId}") to ${params.callbackUrl} once complete.`,
    );
  }

  if (params.outputSchema) {
    lines.push(
      `Required JSON output schema: ${JSON.stringify(params.outputSchema)}`,
    );
  }

  lines.push("---");
  return lines.join("\n");
}

/**
 * Build outbound HTTP headers for each official Grok webhook auth profile.
 * Default for Grok Bot Routines is `authMode: "bearer"` (`Authorization: Bearer crsr_<key>`, NO HMAC!).
 */
export function buildOutboundWebhookHeaders(params: {
  authMode: WebhookAuthMode;
  token: string;
  rawBody: string;
  idempotencyKey?: string;
  requestId: string;
}): Record<string, string> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "user-agent": "grokbot-link/0.1.0",
  };

  if (params.idempotencyKey) {
    headers["idempotency-key"] = params.idempotencyKey;
  }

  if (params.authMode === "bearer") {
    // Official Grok Bot Routine Webhook: Authorization: Bearer crsr_<key>, NO HMAC!
    const clean = params.token.replace(/^Bearer\s+/iu, "").trim();
    headers.authorization = `Bearer ${clean}`;
    return headers;
  }

  if (params.authMode === "standard-webhooks") {
    // Enterprise Inference Hooks / Standard Webhooks (`whsec_...`)
    const msgId = `msg_${params.requestId.replace(/[^a-zA-Z0-9_-]/gu, "")}`;
    const timestampSec = String(Math.floor(Date.now() / 1000));
    const keyBytes = params.token.startsWith("whsec_")
      ? Buffer.from(params.token.slice("whsec_".length), "base64")
      : Buffer.from(params.token, "utf8");
    const sig = createHmac("sha256", keyBytes)
      .update(`${msgId}.${timestampSec}.${params.rawBody}`, "utf8")
      .digest("base64");
    headers["webhook-id"] = msgId;
    headers["webhook-timestamp"] = timestampSec;
    headers["webhook-signature"] = `v1,${sig}`;
    return headers;
  }

  // hmac-hex (Cloud Agents outbound format)
  const hexSig = createHmac("sha256", Buffer.from(params.token, "utf8"))
    .update(params.rawBody, "utf8")
    .digest("hex");
  headers["x-webhook-id"] = params.requestId;
  headers["x-webhook-signature"] = `sha256=${hexSig}`;
  return headers;
}

/**
 * Normalize a webhooks.json entry into a typed WebhookAliasConfig.
 */
function normalizeAliasEntry(
  alias: string,
  raw: unknown,
): WebhookAliasConfig | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const url = typeof r.url === "string" ? r.url.trim() : "";
  const token =
    typeof r.token === "string"
      ? r.token.trim()
      : typeof r.bearerToken === "string"
        ? r.bearerToken.trim()
        : typeof r.key === "string"
          ? r.key.trim()
          : typeof r.secret === "string"
            ? r.secret.trim()
            : "";
  if (!url) return null;

  let authMode: WebhookAuthMode = "bearer";
  if (
    r.authMode === "bearer" ||
    r.authMode === "standard-webhooks" ||
    r.authMode === "hmac-hex"
  ) {
    authMode = r.authMode;
  } else if (token.startsWith("whsec_") && !r.bearerToken) {
    authMode = "standard-webhooks";
  }

  return {
    alias,
    url,
    token,
    authMode,
    botId: typeof r.botId === "string" ? r.botId : undefined,
    botName: typeof r.botName === "string" ? r.botName : undefined,
    automationId:
      typeof r.automationId === "string" ? r.automationId : undefined,
    callbackBaseUrl:
      typeof r.callbackBaseUrl === "string" ? r.callbackBaseUrl : undefined,
    attachDropbox:
      typeof r.attachDropbox === "boolean" ? r.attachDropbox : undefined,
    description: typeof r.description === "string" ? r.description : undefined,
    createdAt: typeof r.createdAt === "string" ? r.createdAt : undefined,
    updatedAt: typeof r.updatedAt === "string" ? r.updatedAt : undefined,
  };
}

/**
 * L1 Official Routine Webhook Transport (`POST https://api2.cursor.sh/automations/webhook/<id>`).
 *
 * Uses `Authorization: Bearer crsr_<key>` by default (fixing legacy `whsec_` 401 bugs),
 * immediately fails the Run on outbound errors (fixing `kinopeee #18`), and supports
 * 3 honest return delivery modes:
 *   (a) Local-Host Dropbox (`<GROKBOT_DROPBOX_DIR>/runs/<runId>/output.json` + `.done`)
 *   (b) Optional Public HTTPS Callback Relay (`callbackBaseUrl` + single-use token)
 *   (c) Zero-Setup Transcript Sync (L0 `fs.watch` fallback with Early-ACK guard)
 */
export class L1WebhookTransport implements TransportAdapter {
  readonly kind = "l1-webhook" as const;
  readonly label = "L1 Official Routine Webhooks (Bearer crsr_)";

  readonly webhooksFilePath: string;
  readonly dropboxDir: string;
  private readonly aliasSource?:
    | Record<string, WebhookAliasConfig>
    | (() => Record<string, WebhookAliasConfig>);
  private readonly defaultCallbackBaseUrl?: string;
  private readonly localCallbackBaseUrl?: string;
  private readonly persistence?: L0PersistenceTransport;
  private readonly requestTimeoutMs: number;
  private readonly allowLocalWebhooks?: boolean;
  private readonly fetchFn: typeof fetch;
  private readonly pendingCallbacks = new Map<string, PendingCallbackEntry>();

  constructor(options: L1WebhookOptions = {}) {
    this.webhooksFilePath = options.webhooksFilePath
      ? resolve(options.webhooksFilePath)
      : resolveDefaultWebhooksFile();
    this.dropboxDir = options.dropboxDir
      ? resolve(options.dropboxDir)
      : resolveDefaultDropboxDir();
    this.aliasSource = options.aliases;
    this.defaultCallbackBaseUrl = options.callbackBaseUrl?.trim() || undefined;
    this.localCallbackBaseUrl =
      options.localCallbackBaseUrl?.trim() || undefined;
    this.persistence = options.persistence;
    this.requestTimeoutMs = Math.max(1000, options.requestTimeoutMs ?? 15_000);
    this.allowLocalWebhooks = options.allowLocalWebhooks;
    this.fetchFn = options.fetchFn ?? fetch;
  }

  loadAliases(): Record<string, WebhookAliasConfig> {
    if (typeof this.aliasSource === "function") {
      return this.aliasSource();
    }
    if (this.aliasSource) {
      return { ...this.aliasSource };
    }
    assertNotForbiddenSecretPath(this.webhooksFilePath);
    if (!existsSync(this.webhooksFilePath)) return {};
    try {
      const parsed = JSON.parse(readFileSync(this.webhooksFilePath, "utf8"));
      let rawMap: Record<string, unknown>;
      if (
        parsed &&
        typeof parsed === "object" &&
        "aliases" in parsed &&
        parsed.aliases &&
        typeof parsed.aliases === "object" &&
        !Array.isArray(parsed.aliases)
      ) {
        rawMap = parsed.aliases as Record<string, unknown>;
      } else if (
        parsed &&
        typeof parsed === "object" &&
        "webhooks" in parsed &&
        parsed.webhooks &&
        typeof parsed.webhooks === "object" &&
        !Array.isArray(parsed.webhooks)
      ) {
        rawMap = parsed.webhooks as Record<string, unknown>;
      } else if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        rawMap = parsed as Record<string, unknown>;
      } else {
        return {};
      }
      const out: Record<string, WebhookAliasConfig> = {};
      for (const [alias, rawEntry] of Object.entries(rawMap)) {
        if (alias.startsWith("_")) continue;
        const norm = normalizeAliasEntry(alias, rawEntry);
        if (norm) out[norm.alias] = norm;
      }
      return out;
    } catch {
      return {};
    }
  }

  listAliases(): Array<Omit<WebhookAliasConfig, "token"> & { hasToken: boolean; tokenPrefix?: string }> {
    return Object.values(this.loadAliases()).map((entry) => {
      const { token, ...safe } = entry;
      return {
        ...safe,
        hasToken: Boolean(token),
        tokenPrefix: token ? token.slice(0, 5) : undefined,
      };
    });
  }

  resolveAlias(params: {
    webhookAlias?: string;
    botId?: string;
    botName?: string;
  }): WebhookAliasConfig | null {
    const aliases = this.loadAliases();
    if (params.webhookAlias) {
      const exact = aliases[params.webhookAlias.trim()];
      if (exact) return exact;
      const lower = params.webhookAlias.trim().toLowerCase();
      const ci = Object.values(aliases).find(
        (a) => a.alias.toLowerCase() === lower,
      );
      if (ci) return ci;
    }
    if (params.botId) {
      const byId = Object.values(aliases).find(
        (a) => a.botId && a.botId === params.botId,
      );
      if (byId) return byId;
    }
    if (params.botName) {
      const lower = params.botName.trim().toLowerCase();
      const byName = Object.values(aliases).find(
        (a) =>
          (a.botName && a.botName.toLowerCase() === lower) ||
          a.alias.toLowerCase() === lower,
      );
      if (byName) return byName;
    }
    return null;
  }

  getDropboxRunDir(runId: string): string {
    const safeRunId = runId.replace(/[^a-zA-Z0-9._-]/gu, "_");
    return join(this.dropboxDir, "runs", safeRunId);
  }

  ensureDropboxRunDir(runId: string): string {
    const dir = this.getDropboxRunDir(runId);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    return dir;
  }

  /**
   * Register a single-use cryptographic callback token bound strictly to `runId`.
   */
  registerCallbackToken(
    runId: string,
    ttlMs = 3_600_000,
  ): {
    token: string;
    promise: Promise<CallbackPayload>;
    cancel: () => void;
  } {
    const token = `cb_${randomBytes(24).toString("hex")}`;
    const tokenHash = createHash("sha256").update(token, "utf8").digest();

    let resolveFn!: (payload: CallbackPayload) => void;
    const promise = new Promise<CallbackPayload>((res) => {
      resolveFn = res;
    });

    const entry: PendingCallbackEntry = {
      runId,
      tokenHash,
      createdAtMs: Date.now(),
      expiresAtMs: Date.now() + ttlMs,
      consumed: false,
      resolve: resolveFn,
    };
    this.pendingCallbacks.set(token, entry);

    const cancel = () => {
      this.pendingCallbacks.delete(token);
    };

    return { token, promise, cancel };
  }

  /**
   * Process an inbound HTTP callback delivery (local-host or public HTTPS relay).
   * Enforces the `256 KiB` body limit, single-use token verification, and `runId` binding.
   */
  receiveCallback(
    callbackToken: string,
    rawBody: string | Buffer,
  ): { ok: boolean; status: number; code?: string; message: string; payload?: CallbackPayload } {
    const buf =
      typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : rawBody;
    if (buf.byteLength > CALLBACK_MAX_BODY_BYTES) {
      return {
        ok: false,
        status: 413,
        code: "callback/payload-too-large",
        message: `Callback body (${buf.byteLength} bytes) exceeds 256 KiB limit; use Dropbox artifact delivery for large outputs.`,
      };
    }

    const entry = this.pendingCallbacks.get(callbackToken);
    if (!entry) {
      return {
        ok: false,
        status: 404,
        code: "callback/unknown-token",
        message: "Unknown or expired callback token.",
      };
    }

    const incomingHash = createHash("sha256")
      .update(callbackToken, "utf8")
      .digest();
    if (!timingSafeEqual(incomingHash, entry.tokenHash)) {
      return {
        ok: false,
        status: 401,
        code: "callback/invalid-token",
        message: "Invalid callback token.",
      };
    }

    if (Date.now() > entry.expiresAtMs) {
      this.pendingCallbacks.delete(callbackToken);
      return {
        ok: false,
        status: 410,
        code: "callback/expired",
        message: "Callback token expired.",
      };
    }

    if (entry.consumed) {
      return {
        ok: false,
        status: 409,
        code: "callback/already-consumed",
        message: "Callback token has already been used.",
      };
    }

    let parsed: Record<string, unknown>;
    try {
      const json = JSON.parse(buf.toString("utf8"));
      if (!json || typeof json !== "object" || Array.isArray(json)) {
        throw new Error("Body must be a JSON object");
      }
      parsed = json as Record<string, unknown>;
    } catch (err) {
      return {
        ok: false,
        status: 400,
        code: "callback/invalid-json",
        message: `Invalid JSON callback payload: ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }

    const bodyRunId =
      typeof parsed.runId === "string"
        ? parsed.runId
        : typeof parsed.run_id === "string"
          ? parsed.run_id
          : null;
    if (bodyRunId && bodyRunId !== entry.runId) {
      return {
        ok: false,
        status: 409,
        code: "callback/run-mismatch",
        message: `Callback run_id "${bodyRunId}" does not match bound run "${entry.runId}".`,
      };
    }

    entry.consumed = true;
    this.pendingCallbacks.delete(callbackToken);

    const replyText =
      typeof parsed.replyText === "string"
        ? parsed.replyText
        : typeof parsed.reply === "string"
          ? parsed.reply
          : typeof parsed.answer === "string"
            ? parsed.answer
            : typeof parsed.text === "string"
              ? parsed.text
              : typeof parsed.summary === "string"
                ? parsed.summary
                : JSON.stringify(parsed);

    const statusRaw = parsed.status;
    const status: CallbackPayload["status"] =
      statusRaw === "failed" ||
      statusRaw === "waiting_human" ||
      statusRaw === "stopped"
        ? statusRaw
        : "completed";

    const payload: CallbackPayload = {
      runId: entry.runId,
      status,
      replyText,
      data: parsed.data ?? parsed,
      deliverables: Array.isArray(parsed.deliverables)
        ? (parsed.deliverables as DispatchDeliverable[])
        : undefined,
      error:
        parsed.error && typeof parsed.error === "object"
          ? (parsed.error as { code: string; message: string })
          : undefined,
    };

    entry.resolve(payload);
    return {
      ok: true,
      status: 200,
      message: "Callback accepted.",
      payload,
    };
  }

  /**
   * Read and verify a completed Local-Host Dropbox artifact directory (`output.json` + `.done`).
   * Strictly enforces secret-path blacklisting, rejects symlinks (`lstatSync`), and verifies
   * `realpathSync` containment inside the run's Dropbox directory for all files read/hashed.
   */
  readDropboxArtifact(runId: string): DropboxArtifactReadResult {
    const runDir = this.getDropboxRunDir(runId);
    if (!existsSync(runDir)) {
      return {
        ok: false,
        runDir,
        outputPath: null,
        replyText: null,
        deliverables: [],
        error: {
          code: "dropbox/not-ready",
          message: `Dropbox run directory not present at ${runDir}`,
        },
      };
    }

    let realRunDir: string;
    try {
      assertNotForbiddenSecretPath(runDir);
      const dirStat = lstatSync(runDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        throw new Error("Dropbox run directory must be a non-symlink directory.");
      }
      realRunDir = realpathSync(runDir);
      assertNotForbiddenSecretPath(realRunDir);
      if (existsSync(this.dropboxDir)) {
        const realDropboxRoot = realpathSync(this.dropboxDir);
        const rootPrefix = realDropboxRoot.endsWith(sep)
          ? realDropboxRoot
          : `${realDropboxRoot}${sep}`;
        if (!realRunDir.startsWith(rootPrefix)) {
          throw new Error("Dropbox run directory escapes configured dropbox root.");
        }
      }
    } catch (err) {
      return {
        ok: false,
        runDir,
        outputPath: null,
        replyText: null,
        deliverables: [],
        error: {
          code: "dropbox/unsafe-path",
          message: err instanceof Error ? err.message : String(err),
        },
      };
    }

    const donePath = join(realRunDir, ".done");
    if (!existsSync(donePath)) {
      return {
        ok: false,
        runDir: realRunDir,
        outputPath: null,
        replyText: null,
        deliverables: [],
        error: {
          code: "dropbox/not-ready",
          message: `Sentinel ".done" not present in ${realRunDir}`,
        },
      };
    }

    let safeDonePath: string;
    try {
      safeDonePath = assertSafeLocalFile(donePath, {
        containedInRealDir: realRunDir,
      }).realPath;
    } catch (err) {
      return {
        ok: false,
        runDir: realRunDir,
        outputPath: null,
        replyText: null,
        deliverables: [],
        error: {
          code: "dropbox/unsafe-path",
          message: err instanceof Error ? err.message : String(err),
        },
      };
    }

    let sentinel: DropboxDoneSentinel = {};
    try {
      const doneRaw = readFileSync(safeDonePath, "utf8").trim();
      if (doneRaw.startsWith("{")) {
        sentinel = JSON.parse(doneRaw) as DropboxDoneSentinel;
      }
    } catch {
      // Plain/empty sentinel file is valid.
    }

    if (sentinel.status === "failed") {
      return {
        ok: false,
        runDir: realRunDir,
        outputPath: null,
        replyText: null,
        deliverables: [],
        error: {
          code: "dropbox/remote-failed",
          message: sentinel.error || "Remote bot marked dropbox run as failed.",
        },
      };
    }

    // Validate attacker-influenced sentinel.outputFile before touching the filesystem
    const candidateNames: string[] = [];
    if (typeof sentinel.outputFile === "string" && sentinel.outputFile.trim()) {
      const requested = sentinel.outputFile.trim();
      if (
        requested.includes("/") ||
        requested.includes("\\") ||
        requested.includes("..") ||
        requested.startsWith(".")
      ) {
        return {
          ok: false,
          runDir: realRunDir,
          outputPath: null,
          replyText: null,
          deliverables: [],
          error: {
            code: "dropbox/unsafe-path",
            message: `Rejected unsafe sentinel outputFile "${requested}".`,
          },
        };
      }
      candidateNames.push(requested);
    }
    candidateNames.push("output.json", "output.md", "output.txt");

    let safeOutputPath: string | null = null;
    for (const name of candidateNames) {
      const candidate = join(realRunDir, name);
      if (!existsSync(candidate)) continue;
      try {
        safeOutputPath = assertSafeLocalFile(candidate, {
          containedInRealDir: realRunDir,
        }).realPath;
        break;
      } catch (err) {
        return {
          ok: false,
          runDir: realRunDir,
          outputPath: null,
          replyText: null,
          deliverables: [],
          error: {
            code: "dropbox/unsafe-path",
            message: err instanceof Error ? err.message : String(err),
          },
        };
      }
    }

    if (!safeOutputPath) {
      return {
        ok: false,
        runDir: realRunDir,
        outputPath: null,
        replyText: null,
        deliverables: [],
        error: {
          code: "dropbox/missing-output",
          message: `Sentinel ".done" appeared, but no output file found in ${realRunDir}`,
        },
      };
    }

    const actualSha = computeFileSha256(safeOutputPath, {
      containedInDir: realRunDir,
    });
    if (sentinel.sha256) {
      const check = verifyArtifactSha256(safeOutputPath, sentinel.sha256, {
        containedInDir: realRunDir,
      });
      if (!check.valid) {
        return {
          ok: false,
          runDir: realRunDir,
          outputPath: safeOutputPath,
          replyText: null,
          deliverables: [],
          sha256: check.actual,
          error: {
            code: "dropbox/sha256-mismatch",
            message: `Artifact SHA-256 verification failed for ${basename(safeOutputPath)} (expected ${sentinel.sha256}, got ${check.actual}).`,
          },
        };
      }
    }

    const rawText = readFileSync(safeOutputPath, "utf8");
    let replyText = rawText;
    let validatedOutput: unknown = undefined;

    if (safeOutputPath.endsWith(".json")) {
      try {
        const parsed = JSON.parse(rawText) as Record<string, unknown>;
        validatedOutput = parsed.data ?? parsed;
        if (typeof parsed.replyText === "string") {
          replyText = parsed.replyText;
        } else if (typeof parsed.reply === "string") {
          replyText = parsed.reply;
        } else if (typeof parsed.text === "string") {
          replyText = parsed.text;
        } else if (typeof parsed.summary === "string") {
          replyText = parsed.summary;
        } else {
          replyText = rawText;
        }
      } catch {
        // Keep rawText if file is non-JSON text
      }
    }

    // Enumerate deliverables in realRunDir (excluding dotfiles, .tmp, symlinks, and forbidden paths)
    const deliverables: DispatchDeliverable[] = [];
    try {
      for (const name of readdirSync(realRunDir)) {
        if (name.startsWith(".") || name.endsWith(".tmp")) continue;
        const full = join(realRunDir, name);
        try {
          const safe = assertSafeLocalFile(full, {
            containedInRealDir: realRunDir,
          });
          deliverables.push({
            name,
            localPath: safe.realPath,
            mime: name.endsWith(".json")
              ? "application/json"
              : name.endsWith(".md")
                ? "text/markdown"
                : "application/octet-stream",
            size: safe.size,
            sha256: computeFileSha256(safe.realPath, {
              containedInDir: realRunDir,
            }),
          });
        } catch {
          // Skip symlinks, non-files, forbidden paths, or entries escaping realRunDir
        }
      }
    } catch {
      // ignore listing errors
    }

    return {
      ok: true,
      runDir: realRunDir,
      outputPath: safeOutputPath,
      replyText,
      validatedOutput,
      deliverables,
      sha256: actualSha,
    };
  }

  /**
   * Watch a Local-Host Dropbox run directory using `fs.watch` + gentle safety check
   * until the atomic `.done` sentinel appears (100% immune to Early-ACK bubbles
   * and 4,000-char chat truncation).
   */
  async watchDropboxRun(
    runId: string,
    options: { timeoutSeconds?: number; signal?: AbortSignal } = {},
  ): Promise<DropboxArtifactReadResult> {
    const runDir = this.ensureDropboxRunDir(runId);
    const donePath = join(runDir, ".done");
    const timeoutMs = Math.max(
      500,
      Math.min((options.timeoutSeconds ?? 120) * 1000, 1_800_000),
    );

    if (existsSync(donePath)) {
      return this.readDropboxArtifact(runId);
    }

    if (options.signal?.aborted) {
      return {
        ok: false,
        runDir,
        outputPath: null,
        replyText: null,
        deliverables: [],
        error: { code: "api/cancelled", message: "Dropbox wait cancelled." },
      };
    }

    return await new Promise<DropboxArtifactReadResult>((resolvePromise) => {
      let settled = false;
      let watcher: FSWatcher | null = null;
      let safetyTimer: ReturnType<typeof setInterval> | null = null;
      let deadlineTimer: ReturnType<typeof setTimeout> | null = null;

      const onAbort = () => {
        finish({
          ok: false,
          runDir,
          outputPath: null,
          replyText: null,
          deliverables: [],
          error: { code: "api/cancelled", message: "Dropbox wait cancelled." },
        });
      };

      const finish = (res: DropboxArtifactReadResult) => {
        if (settled) return;
        settled = true;
        if (safetyTimer) clearInterval(safetyTimer);
        if (deadlineTimer) clearTimeout(deadlineTimer);
        if (watcher) {
          try {
            watcher.close();
          } catch {
            // ignore
          }
        }
        if (options.signal) {
          options.signal.removeEventListener("abort", onAbort);
        }
        resolvePromise(res);
      };

      const check = () => {
        if (settled) return;
        if (existsSync(donePath)) {
          finish(this.readDropboxArtifact(runId));
        }
      };

      try {
        watcher = watch(runDir, { persistent: false }, () => check());
        watcher.on("error", () => {
          // safetyTimer handles fallback
        });
      } catch {
        watcher = null;
      }

      safetyTimer = setInterval(check, 2000);
      safetyTimer.unref();

      if (options.signal) {
        options.signal.addEventListener("abort", onAbort, { once: true });
      }

      deadlineTimer = setTimeout(() => {
        finish({
          ok: false,
          runDir,
          outputPath: null,
          replyText: null,
          deliverables: [],
          error: {
            code: "dropbox/timeout",
            message: `Timed out waiting for Dropbox ".done" sentinel in ${runDir}.`,
          },
        });
      }, timeoutMs);

      check();
    });
  }

  /**
   * Dispatch a Run to an official Grok Bot Routine Webhook.
   *
   * Fixes `kinopeee #18`: ANY outbound failure (SSRF rejection, missing token,
   * network error, timeout, or non-2xx HTTP status) returns `ok: false, deliveryState: "failed"`
   * immediately so the SQLite Run transitions straight to `failed`.
   */
  async dispatch(req: DispatchRequest): Promise<DispatchResult> {
    const aliasConfig = this.resolveAlias({
      webhookAlias: req.webhookAlias,
      botId: req.botId,
      botName: req.botName,
    });

    if (!aliasConfig) {
      const target = req.webhookAlias || req.botName || req.botId || "unknown";
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "webhook/alias-not-configured",
          message: `No webhook alias configured for "${target}". Run \`grokbot-link doctor\` or add one with \`grokbot-link webhook add <alias> --url https://api2.cursor.sh/automations/webhook/<id> --key crsr_<key>\`.`,
          retryable: false,
        },
      };
    }

    const authMode: WebhookAuthMode = req.authMode ?? aliasConfig.authMode ?? "bearer";
    if (!aliasConfig.token) {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "webhook/missing-token",
          message: `Webhook alias "${aliasConfig.alias}" is missing its credential token (expected Bearer crsr_<key> for Routine Webhooks).`,
          retryable: false,
        },
      };
    }

    // Fail-closed outbound URL validation (blocks SSRF)
    let targetUrl: URL;
    try {
      targetUrl = await validateOutboundWebhookUrl(aliasConfig.url, {
        allowLocalWebhooks: this.allowLocalWebhooks,
      });
    } catch (err) {
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryState: "failed",
        error: {
          code: "webhook/ssrf-blocked",
          message: err instanceof Error ? err.message : String(err),
          retryable: false,
        },
      };
    }

    // Choose honest return delivery mode
    const useDropbox = req.attachDropbox ?? aliasConfig.attachDropbox ?? false;
    const relayBase = aliasConfig.callbackBaseUrl ?? this.defaultCallbackBaseUrl;

    let deliveryMode: DeliveryMode = "transcript-sync";
    let dropboxRunDir: string | null = null;
    let callbackUrl: string | undefined = req.callbackUrl;
    let callbackHandle: ReturnType<L1WebhookTransport["registerCallbackToken"]> | null =
      null;

    if (useDropbox) {
      deliveryMode = "dropbox";
      dropboxRunDir = this.ensureDropboxRunDir(req.runId);
      if (!callbackUrl && this.localCallbackBaseUrl) {
        callbackHandle = this.registerCallbackToken(req.runId);
        callbackUrl = `${this.localCallbackBaseUrl.replace(/\/+$/u, "")}/v1/callbacks/${callbackHandle.token}`;
      }
    } else if (callbackUrl || relayBase) {
      deliveryMode = "https-callback";
      if (!callbackUrl && relayBase) {
        callbackHandle = this.registerCallbackToken(req.runId);
        callbackUrl = `${relayBase.replace(/\/+$/u, "")}/v1/callbacks/${callbackHandle.token}`;
      }
    }

    // Capture baseline transcript seq for transcript-sync fallback BEFORE dispatch
    let baselineSeq = 0;
    const syncBotRef = req.botId ?? aliasConfig.botId ?? req.botName ?? aliasConfig.botName;
    if (deliveryMode === "transcript-sync" && this.persistence && syncBotRef) {
      try {
        const snap = this.persistence.readTranscript(syncBotRef, { limit: 1 });
        const last = snap.items[snap.items.length - 1];
        if (last?.seq !== undefined) baselineSeq = last.seq;
      } catch {
        // Bot may not have a cached transcript yet
      }
    }

    // Build payload
    const requestId = `req_${randomUUID().slice(0, 12)}`;
    const basePayload: Record<string, unknown> = {
      ...(req.payload ?? {}),
      run_id: req.runId,
      request_id: requestId,
    };

    const protocolSuffix =
      dropboxRunDir || callbackUrl || req.outputSchema
        ? buildDropboxProtocolNote({
            runId: req.runId,
            dropboxRunDir: dropboxRunDir ?? undefined,
            callbackUrl,
            outputSchema: req.outputSchema,
          })
        : "";

    const fullText = protocolSuffix
      ? `${req.text}\n\n${protocolSuffix}`
      : req.text;

    if (basePayload.message === undefined) {
      basePayload.message = fullText;
    }
    if (basePayload.prompt === undefined) {
      basePayload.prompt = fullText;
    }
    if (dropboxRunDir) {
      basePayload.dropbox_dir = dropboxRunDir;
      basePayload.dropbox_output_path = join(dropboxRunDir, "output.json");
      basePayload.dropbox_done_path = join(dropboxRunDir, ".done");
    }
    if (callbackUrl) {
      basePayload.callback_url = callbackUrl;
    }
    if (req.attachments && req.attachments.length > 0) {
      basePayload.attachments = req.attachments;
    }

    const rawBody = JSON.stringify(basePayload);
    const headers = buildOutboundWebhookHeaders({
      authMode,
      token: aliasConfig.token,
      rawBody,
      idempotencyKey: req.idempotencyKey,
      requestId,
    });

    // Execute outbound POST with fail-fast timeout & redirect: "manual"
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.requestTimeoutMs);
    const onExternalAbort = () => controller.abort();
    req.signal?.addEventListener("abort", onExternalAbort, { once: true });

    let res: Response;
    let resText = "";
    try {
      res = await this.fetchFn(targetUrl.toString(), {
        method: "POST",
        headers,
        body: rawBody,
        redirect: "manual",
        signal: controller.signal,
      });
      resText = await res.text();
    } catch (err) {
      clearTimeout(timer);
      req.signal?.removeEventListener("abort", onExternalAbort);
      callbackHandle?.cancel();
      const aborted = controller.signal.aborted;
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryMode,
        deliveryState: "failed",
        dropboxDir: dropboxRunDir,
        error: {
          code: aborted ? "webhook/timeout" : "webhook/network-error",
          message: `Outbound webhook POST to "${aliasConfig.alias}" failed: ${
            err instanceof Error ? err.message : String(err)
          }`,
          retryable: true,
        },
      };
    } finally {
      clearTimeout(timer);
      req.signal?.removeEventListener("abort", onExternalAbort);
    }

    // Reject redirects (SSRF defense) and any non-2xx HTTP status (kinopeee #18 fix!)
    if (res.status >= 300 && res.status < 400) {
      callbackHandle?.cancel();
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryMode,
        deliveryState: "failed",
        httpStatus: res.status,
        dropboxDir: dropboxRunDir,
        error: {
          code: "webhook/redirect-blocked",
          message: `Outbound webhook returned redirect HTTP ${res.status}; redirects are blocked by fail-closed SSRF policy.`,
          retryable: false,
        },
      };
    }

    if (!res.ok) {
      callbackHandle?.cancel();
      const rateLimited =
        res.status === 429 ||
        /rate limit exceeded/iu.test(resText);
      const authHint =
        res.status === 401
          ? " Verify your Routine Webhook uses `Authorization: Bearer crsr_<key>` (not `whsec_` Enterprise Inference Hook HMAC)."
          : "";
      return {
        ok: false,
        runId: req.runId,
        transport: this.kind,
        deliveryMode,
        deliveryState: "failed",
        httpStatus: res.status,
        dropboxDir: dropboxRunDir,
        error: {
          code: rateLimited
            ? "webhook/rate-limited"
            : res.status === 401 || res.status === 403
              ? "webhook/unauthorized"
              : "webhook/http-error",
          message: `Webhook "${aliasConfig.alias}" returned HTTP ${res.status}: ${resText.slice(0, 300)}.${authHint}`,
          retryable: rateLimited || res.status >= 500,
        },
      };
    }

    let remoteRunUuid: string | null = null;
    try {
      const parsed = JSON.parse(resText) as Record<string, unknown>;
      remoteRunUuid =
        (typeof parsed.runUuid === "string" && parsed.runUuid) ||
        (typeof parsed.backgroundComposerId === "string" &&
          parsed.backgroundComposerId) ||
        (typeof parsed.run_id === "string" && parsed.run_id) ||
        null;
    } catch {
      // Non-JSON 200 ACK is acceptable
    }

    // Async dispatch (waitSeconds <= 0) returns accepted immediately
    const waitSeconds = req.waitSeconds ?? 0;
    if (waitSeconds <= 0) {
      return {
        ok: true,
        runId: req.runId,
        transport: this.kind,
        deliveryMode,
        deliveryState: "accepted",
        httpStatus: res.status,
        remoteRunUuid,
        dropboxDir: dropboxRunDir,
        dropboxOutputPath: dropboxRunDir
          ? join(dropboxRunDir, "output.json")
          : null,
      };
    }

    // Synchronous wait requested: await whichever honest return mode is active
    if (deliveryMode === "dropbox") {
      if (callbackHandle) {
        const dropboxAbort = new AbortController();
        const forwardAbort = () => dropboxAbort.abort();
        if (req.signal?.aborted) {
          dropboxAbort.abort();
        } else {
          req.signal?.addEventListener("abort", forwardAbort, { once: true });
        }

        const dropboxWait = this.watchDropboxRun(req.runId, {
          timeoutSeconds: waitSeconds,
          signal: dropboxAbort.signal,
        });

        try {
          const winner = await Promise.race([
            dropboxWait.then((d) => ({ kind: "dropbox" as const, d })),
            callbackHandle.promise.then((c) => ({ kind: "callback" as const, c })),
          ]);
          if (winner.kind === "callback") {
            dropboxAbort.abort();
            const q = winner.c.replyText
              ? quarantineUntrustedText(winner.c.replyText, {
                  source: "l1_callback",
                })
              : null;
            return {
              ok: winner.c.status !== "failed",
              runId: req.runId,
              transport: this.kind,
              deliveryMode: "dropbox",
              deliveryState: winner.c.status ?? "completed",
              httpStatus: res.status,
              remoteRunUuid,
              dropboxDir: dropboxRunDir,
              replyText: q ? q.cleanedText : (winner.c.replyText ?? null),
              truncated: false,
              deliverables: winner.c.deliverables,
              validatedOutput: winner.c.data,
              ...(q
                ? {
                    quarantineNonce: q.nonce,
                    securityFlags: q.securityFlags,
                  }
                : {}),
              error: winner.c.error,
            };
          }
          callbackHandle.cancel();
          const q = winner.d.replyText
            ? quarantineUntrustedText(winner.d.replyText, {
                source: "l1_dropbox",
              })
            : null;
          return {
            ok: winner.d.ok,
            runId: req.runId,
            transport: this.kind,
            deliveryMode: "dropbox",
            deliveryState: winner.d.ok ? "completed" : "failed",
            httpStatus: res.status,
            remoteRunUuid,
            dropboxDir: dropboxRunDir,
            dropboxOutputPath: winner.d.outputPath,
            replyText: q ? q.cleanedText : winner.d.replyText,
            truncated: false,
            deliverables: winner.d.deliverables,
            validatedOutput: winner.d.validatedOutput,
            ...(q
              ? {
                  quarantineNonce: q.nonce,
                  securityFlags: q.securityFlags,
                }
              : {}),
            error: winner.d.error,
          };
        } finally {
          req.signal?.removeEventListener("abort", forwardAbort);
        }
      }

      const art = await this.watchDropboxRun(req.runId, {
        timeoutSeconds: waitSeconds,
        signal: req.signal,
      });
      const q = art.replyText
        ? quarantineUntrustedText(art.replyText, { source: "l1_dropbox" })
        : null;
      return {
        ok: art.ok,
        runId: req.runId,
        transport: this.kind,
        deliveryMode: "dropbox",
        deliveryState: art.ok ? "completed" : "failed",
        httpStatus: res.status,
        remoteRunUuid,
        dropboxDir: dropboxRunDir,
        dropboxOutputPath: art.outputPath,
        replyText: q ? q.cleanedText : art.replyText,
        truncated: false,
        deliverables: art.deliverables,
        validatedOutput: art.validatedOutput,
        ...(q
          ? {
              quarantineNonce: q.nonce,
              securityFlags: q.securityFlags,
            }
          : {}),
        error: art.error,
      };
    }

    if (deliveryMode === "https-callback" && callbackHandle) {
      const timeoutMs = Math.max(500, waitSeconds * 1000);
      const outcome = await new Promise<CallbackPayload | null>((resolveWait) => {
        const t = setTimeout(() => {
          callbackHandle?.cancel();
          resolveWait(null);
        }, timeoutMs);
        const onAbort = () => {
          clearTimeout(t);
          callbackHandle?.cancel();
          resolveWait(null);
        };
        req.signal?.addEventListener("abort", onAbort, { once: true });
        callbackHandle!.promise.then((payload) => {
          clearTimeout(t);
          req.signal?.removeEventListener("abort", onAbort);
          resolveWait(payload);
        });
      });

      if (!outcome) {
        return {
          ok: true,
          runId: req.runId,
          transport: this.kind,
          deliveryMode: "https-callback",
          deliveryState: req.signal?.aborted ? "stopped" : "accepted",
          httpStatus: res.status,
          remoteRunUuid,
        };
      }

      const q = outcome.replyText
        ? quarantineUntrustedText(outcome.replyText, {
            source: "l1_https_callback",
          })
        : null;
      return {
        ok: outcome.status !== "failed",
        runId: req.runId,
        transport: this.kind,
        deliveryMode: "https-callback",
        deliveryState: outcome.status ?? "completed",
        httpStatus: res.status,
        remoteRunUuid,
        replyText: q ? q.cleanedText : (outcome.replyText ?? null),
        truncated: false,
        deliverables: outcome.deliverables,
        validatedOutput: outcome.data,
        ...(q
          ? {
              quarantineNonce: q.nonce,
              securityFlags: q.securityFlags,
            }
          : {}),
        error: outcome.error,
      };
    }

    // Zero-Setup Transcript Sync fallback via L0 fs.watch
    if (this.persistence && syncBotRef) {
      const watched = await this.persistence.watchTranscript(syncBotRef, {
        afterSeq: baselineSeq,
        timeoutSeconds: waitSeconds,
        signal: req.signal,
      });

      if (watched.status === "replied") {
        const combined = watched.replies.map((r) => r.text).join("\n\n");
        const q = quarantineUntrustedText(combined, {
          source: "l1_transcript_sync",
        });
        return {
          ok: true,
          runId: req.runId,
          transport: this.kind,
          deliveryMode: "transcript-sync",
          deliveryState: "completed",
          httpStatus: res.status,
          remoteRunUuid,
          replyText: q.cleanedText,
          truncated: false,
          quarantineNonce: q.nonce,
          securityFlags: q.securityFlags,
        };
      }
      if (watched.status === "waiting_human") {
        return {
          ok: true,
          runId: req.runId,
          transport: this.kind,
          deliveryMode: "transcript-sync",
          deliveryState: "waiting_human",
          httpStatus: res.status,
          remoteRunUuid,
          replyText: watched.pendingCard?.promptOrAction ?? null,
        };
      }
      if (watched.status === "aborted") {
        return {
          ok: false,
          runId: req.runId,
          transport: this.kind,
          deliveryMode: "transcript-sync",
          deliveryState: "stopped",
          httpStatus: res.status,
          remoteRunUuid,
        };
      }
    }

    return {
      ok: true,
      runId: req.runId,
      transport: this.kind,
      deliveryMode,
      deliveryState: "accepted",
      httpStatus: res.status,
      remoteRunUuid,
      dropboxDir: dropboxRunDir,
    };
  }

  async probe(): Promise<TransportCapabilityEntry> {
    const aliases = Object.values(this.loadAliases());
    const valid = aliases.filter((a) => Boolean(a.url && a.token));
    const configured = valid.length > 0;
    return {
      transport: this.kind,
      available: configured,
      configured,
      status: configured ? "ready" : "unconfigured",
      reason: configured
        ? `${valid.length} Routine Webhook alias(es) configured (Bearer crsr_ default)`
        : `No webhook aliases configured in ${this.webhooksFilePath}`,
      capabilities: configured
        ? [
            "send_to_bot",
            "trigger_webhook",
            "dropbox_delivery",
            "https_callback_relay",
            "transcript_sync",
            "search_x_deep",
          ]
        : [],
      zeroFocusSteal: true,
      survivesAwayPark: true,
      openDebugPorts: 0,
    };
  }

  close(): void {
    this.pendingCallbacks.clear();
  }
}

export function createL1WebhookTransport(
  options?: L1WebhookOptions,
): L1WebhookTransport {
  return new L1WebhookTransport(options);
}
