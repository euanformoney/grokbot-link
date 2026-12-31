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
 * Multi-mode webhook authentication header builder & verifier for grokbot-link.
 *
 * Supports all three official Grok Bot / Grok Build webhook protocols using
 * Node.js built-in `node:crypto` + constant-time `timingSafeEqual`:
 *
 * 1. `bearer` (DEFAULT for Grok Bot Routine inbound webhooks):
 *    `Authorization: Bearer crsr_<key>` targeting
 *    `POST https://api2.cursor.sh/automations/webhook/<id>` (no HMAC signature).
 * 2. `standard-webhooks` (Grok Bot Enterprise Inference Hooks):
 *    `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64_hmac_sha256>`
 *    signed with `whsec_<base64>` secret over `{webhook-id}.{webhook-timestamp}.{raw_body}`.
 * 3. `hmac-hex` (Grok Build Cloud Agents outbound `statusChange` webhooks):
 *    `X-Webhook-Signature: sha256=<hex_hmac_sha256>`, `X-Webhook-ID`,
 *    `X-Webhook-Event` signed with UTF-8 shared secret over `{raw_body}`.
 */

import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import type { WebhookAuthMode } from "./types.js";

export type WebhookHeadersInput =
  | Headers
  | Record<string, string | string[] | undefined>;

export interface BuildWebhookHeadersOptions {
  /** Protocol mode. Defaults to `"bearer"` (official Routine Webhooks). */
  authMode?: WebhookAuthMode;
  /** Shared secret or Bearer key (`crsr_...`, `whsec_...`, or raw UTF-8 secret). */
  secret?: string;
  /** Alias for `secret` matching `WebhookAliasConfig.token`. */
  token?: string;
  /** Raw request body bytes/string (required for HMAC signing modes). */
  payload?: string | Buffer;
  /** Explicit message/delivery ID (auto-generated when omitted). */
  webhookId?: string;
  /** Explicit Unix timestamp in seconds (defaults to current time). */
  timestamp?: number | string;
  /** Event name for `hmac-hex` mode (defaults to `"statusChange"`). */
  event?: string;
  /** Optional `Idempotency-Key` header (supported on Project Routine webhooks). */
  idempotencyKey?: string;
  /** Content-Type header value, or `false` to omit. Defaults to `"application/json"`. */
  contentType?: string | false;
  /** Optional User-Agent header value (e.g. `"Cursor-Agent-Webhook/1.0"`). */
  userAgent?: string;
}

export interface BuiltWebhookHeaders {
  authMode: WebhookAuthMode;
  headers: Record<string, string>;
  webhookId?: string;
  timestamp?: string;
  signature?: string;
  event?: string;
}

export interface VerifyWebhookHeadersOptions {
  /** Protocol mode. Defaults to `"bearer"`. */
  authMode?: WebhookAuthMode;
  headers: WebhookHeadersInput;
  /** Expected secret or Bearer key. */
  secret?: string;
  /** Alias for `secret`. */
  token?: string;
  /** Raw request body bytes/string (required for HMAC modes). */
  payload?: string | Buffer;
  /**
   * Maximum allowed timestamp skew in seconds for replay protection.
   * Defaults to `300` (5 minutes) for `standard-webhooks`. Set `0` to disable.
   */
  toleranceSeconds?: number;
  /** Override current wall-clock time in ms (for deterministic testing). */
  nowMs?: number;
}

export interface WebhookVerificationResult {
  valid: boolean;
  authMode: WebhookAuthMode;
  reason?: string;
  webhookId?: string;
  timestamp?: number;
  event?: string;
}

export interface WebhookAuthDiagnostic {
  ok: boolean;
  authMode: WebhookAuthMode;
  detectedSecretKind: "crsr_bearer" | "whsec_standard" | "generic" | "empty";
  warnings: string[];
  errors: string[];
}

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
const WHSEC_PREFIX = "whsec_";
const CRSR_PREFIX = "crsr_";
const SHA256_PREFIX = "sha256=";
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const INT_SECONDS_RE = /^\d+$/;

/**
 * Constant-time equality comparison backed by `node:crypto` `timingSafeEqual`.
 * Never throws `RangeError` on mismatched lengths and avoids leaking length
 * through an early short-circuit before digest comparison.
 */
export function constantTimeEqual(
  a: string | Buffer,
  b: string | Buffer,
): boolean {
  const bufA = Buffer.isBuffer(a) ? a : Buffer.from(a, "utf8");
  const bufB = Buffer.isBuffer(b) ? b : Buffer.from(b, "utf8");
  const hashA = createHash("sha256").update(bufA).digest();
  const hashB = createHash("sha256").update(bufB).digest();
  const digestsMatch = timingSafeEqual(hashA, hashB);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB) && digestsMatch;
}

/**
 * Case-insensitive header reader supporting Web `Headers` and Node `IncomingHttpHeaders`.
 */
export function getHeaderValue(
  headers: WebhookHeadersInput,
  name: string,
): string | undefined {
  if (!headers) return undefined;
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    const value = headers.get(name);
    return value === null ? undefined : value;
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== target) continue;
    if (Array.isArray(v)) {
      return v.length > 0 ? v.join(", ") : undefined;
    }
    return typeof v === "string" ? v : undefined;
  }
  return undefined;
}

/**
 * Normalizes a Bearer token by trimming whitespace and stripping any accidental
 * leading `"Bearer "` prefix so headers never emit `"Bearer Bearer ..."`.
 */
export function normalizeBearerToken(raw: string): string {
  const trimmed = raw.trim();
  if (/^bearer\s+/i.test(trimmed)) {
    return trimmed.replace(/^bearer\s+/i, "").trim();
  }
  return trimmed;
}

function resolveSecretValue(options: {
  secret?: string;
  token?: string;
}): string {
  const raw = options.secret ?? options.token ?? "";
  return raw.trim();
}

function toPayloadBuffer(payload: string | Buffer | undefined): Buffer {
  if (payload === undefined) {
    return Buffer.alloc(0);
  }
  return Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
}

function resolveUnixTimestampSeconds(
  timestamp: number | string | undefined,
): string {
  if (timestamp === undefined) {
    return String(Math.floor(Date.now() / 1000));
  }
  const normalized =
    typeof timestamp === "number"
      ? String(Math.floor(timestamp))
      : timestamp.trim();
  if (!INT_SECONDS_RE.test(normalized)) {
    throw new Error("Webhook timestamp must be a non-negative Unix epoch in seconds.");
  }
  return normalized;
}

/**
 * Decodes a Standard Webhooks signing secret into raw HMAC key bytes.
 * Per the Standard Webhooks specification, secrets prefixed with `whsec_`
 * are Base64-decoded after stripping the `whsec_` prefix. Secrets without
 * `whsec_` are treated as raw UTF-8 bytes.
 */
export function decodeStandardWebhookKey(secret: string): Buffer {
  const trimmed = secret.trim();
  if (!trimmed) {
    throw new Error("Standard Webhooks signing secret must not be empty.");
  }
  if (trimmed.startsWith(WHSEC_PREFIX)) {
    const b64 = trimmed.slice(WHSEC_PREFIX.length);
    if (!b64) {
      throw new Error("Standard Webhooks whsec_ secret payload must not be empty.");
    }
    const decoded = Buffer.from(b64, "base64");
    if (decoded.length === 0) {
      throw new Error("Standard Webhooks whsec_ secret is not valid base64.");
    }
    return decoded;
  }
  return Buffer.from(trimmed, "utf8");
}

/**
 * Computes the Standard Webhooks `v1,<base64>` HMAC-SHA256 signature over
 * `{webhookId}.{timestamp}.{rawBody}`.
 */
export function computeStandardWebhookSignature(
  payload: string | Buffer,
  secret: string,
  webhookId: string,
  timestamp: number | string,
): string {
  const key = decodeStandardWebhookKey(secret);
  const ts = resolveUnixTimestampSeconds(timestamp);
  const payloadBuf = toPayloadBuffer(payload);
  const digest = createHmac("sha256", key)
    .update(`${webhookId}.${ts}.`, "utf8")
    .update(payloadBuf)
    .digest("base64");
  return `v1,${digest}`;
}

/**
 * Computes the Cloud Agents `sha256=<hex>` HMAC-SHA256 signature over `{rawBody}`.
 */
export function computeHmacHexSignature(
  payload: string | Buffer,
  secret: string,
): string {
  const trimmed = secret.trim();
  if (!trimmed) {
    throw new Error("HMAC-Hex webhook secret must not be empty.");
  }
  const payloadBuf = toPayloadBuffer(payload);
  const hex = createHmac("sha256", Buffer.from(trimmed, "utf8"))
    .update(payloadBuf)
    .digest("hex");
  return `${SHA256_PREFIX}${hex}`;
}

/**
 * Builds headers for Grok Bot Routine inbound webhooks (`authMode: "bearer"`).
 */
export function buildBearerHeaders(
  token: string,
  options?: {
    idempotencyKey?: string;
    contentType?: string | false;
    userAgent?: string;
  },
): Record<string, string> {
  const cleanToken = normalizeBearerToken(token);
  if (!cleanToken) {
    throw new Error("Bearer webhook token must not be empty.");
  }
  const headers: Record<string, string> = {
    Authorization: `Bearer ${cleanToken}`,
  };
  if (options?.contentType !== false) {
    headers["Content-Type"] = options?.contentType ?? "application/json";
  }
  if (options?.idempotencyKey && options.idempotencyKey.trim()) {
    headers["Idempotency-Key"] = options.idempotencyKey.trim();
  }
  if (options?.userAgent && options.userAgent.trim()) {
    headers["User-Agent"] = options.userAgent.trim();
  }
  return headers;
}

/**
 * Builds signed headers for Standard Webhooks / Enterprise Inference Hooks
 * (`authMode: "standard-webhooks"`).
 */
export function signStandardWebhook(
  payload: string | Buffer,
  secret: string,
  options?: {
    webhookId?: string;
    timestamp?: number | string;
    idempotencyKey?: string;
    contentType?: string | false;
    userAgent?: string;
  },
): BuiltWebhookHeaders {
  const webhookId =
    options?.webhookId?.trim() || `msg_${randomBytes(16).toString("hex")}`;
  const timestamp = resolveUnixTimestampSeconds(options?.timestamp);
  const signature = computeStandardWebhookSignature(
    payload,
    secret,
    webhookId,
    timestamp,
  );
  const headers: Record<string, string> = {
    "webhook-id": webhookId,
    "webhook-timestamp": timestamp,
    "webhook-signature": signature,
  };
  if (options?.contentType !== false) {
    headers["Content-Type"] = options?.contentType ?? "application/json";
  }
  if (options?.idempotencyKey && options.idempotencyKey.trim()) {
    headers["Idempotency-Key"] = options.idempotencyKey.trim();
  }
  if (options?.userAgent && options.userAgent.trim()) {
    headers["User-Agent"] = options.userAgent.trim();
  }
  return {
    authMode: "standard-webhooks",
    headers,
    webhookId,
    timestamp,
    signature,
  };
}

/**
 * Builds signed headers for Grok Build Cloud Agents outbound webhooks
 * (`authMode: "hmac-hex"`).
 */
export function signHmacHexWebhook(
  payload: string | Buffer,
  secret: string,
  options?: {
    webhookId?: string;
    event?: string;
    timestamp?: number | string;
    idempotencyKey?: string;
    contentType?: string | false;
    userAgent?: string;
  },
): BuiltWebhookHeaders {
  const webhookId = options?.webhookId?.trim() || randomUUID();
  const event = options?.event?.trim() || "statusChange";
  const signature = computeHmacHexSignature(payload, secret);
  const headers: Record<string, string> = {
    "X-Webhook-Signature": signature,
    "X-Webhook-ID": webhookId,
    "X-Webhook-Event": event,
  };
  let timestamp: string | undefined;
  if (options?.timestamp !== undefined) {
    timestamp = resolveUnixTimestampSeconds(options.timestamp);
    headers["X-Webhook-Timestamp"] = timestamp;
  }
  if (options?.contentType !== false) {
    headers["Content-Type"] = options?.contentType ?? "application/json";
  }
  if (options?.idempotencyKey && options.idempotencyKey.trim()) {
    headers["Idempotency-Key"] = options.idempotencyKey.trim();
  }
  if (options?.userAgent && options.userAgent.trim()) {
    headers["User-Agent"] = options.userAgent.trim();
  }
  return {
    authMode: "hmac-hex",
    headers,
    webhookId,
    ...(timestamp ? { timestamp } : {}),
    signature,
    event,
  };
}

/**
 * Unified multi-mode webhook header builder.
 * Defaults to `authMode: "bearer"` matching official Grok Bot Routine Webhooks.
 */
export function buildWebhookHeaders(
  options: BuildWebhookHeadersOptions,
): BuiltWebhookHeaders {
  const authMode: WebhookAuthMode = options.authMode ?? "bearer";
  const secret = resolveSecretValue(options);

  switch (authMode) {
    case "bearer": {
      const headers = buildBearerHeaders(secret, {
        idempotencyKey: options.idempotencyKey,
        contentType: options.contentType,
        userAgent: options.userAgent,
      });
      return {
        authMode: "bearer",
        headers,
      };
    }
    case "standard-webhooks": {
      return signStandardWebhook(options.payload ?? "", secret, {
        webhookId: options.webhookId,
        timestamp: options.timestamp,
        idempotencyKey: options.idempotencyKey,
        contentType: options.contentType,
        userAgent: options.userAgent,
      });
    }
    case "hmac-hex": {
      return signHmacHexWebhook(options.payload ?? "", secret, {
        webhookId: options.webhookId,
        event: options.event,
        timestamp: options.timestamp,
        idempotencyKey: options.idempotencyKey,
        contentType: options.contentType,
        userAgent: options.userAgent,
      });
    }
    default: {
      const exhaustive: never = authMode;
      throw new Error(`Unsupported webhook auth mode: ${String(exhaustive)}`);
    }
  }
}

/**
 * Verifies an incoming `Authorization: Bearer <token>` header in constant time.
 */
export function verifyBearerWebhook(
  headers: WebhookHeadersInput,
  expectedToken: string,
): WebhookVerificationResult {
  const expected = normalizeBearerToken(expectedToken);
  if (!expected) {
    return {
      valid: false,
      authMode: "bearer",
      reason: "missing_expected_secret",
    };
  }

  const authHeader = getHeaderValue(headers, "authorization");
  if (!authHeader) {
    return {
      valid: false,
      authMode: "bearer",
      reason: "missing_authorization_header",
    };
  }

  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  if (!match) {
    return {
      valid: false,
      authMode: "bearer",
      reason: "invalid_bearer_format",
    };
  }

  const presented = match[1];
  if (!constantTimeEqual(presented, expected)) {
    return {
      valid: false,
      authMode: "bearer",
      reason: "token_mismatch",
    };
  }

  return {
    valid: true,
    authMode: "bearer",
  };
}

/**
 * Verifies an incoming Standard Webhooks request (`webhook-id`,
 * `webhook-timestamp`, `webhook-signature: v1,<base64>`) with replay-window
 * enforcement and key-rotation multi-signature support.
 */
export function verifyStandardWebhook(
  payload: string | Buffer,
  headers: WebhookHeadersInput,
  secret: string,
  options?: {
    toleranceSeconds?: number;
    nowMs?: number;
  },
): WebhookVerificationResult {
  const trimmedSecret = secret.trim();
  if (!trimmedSecret) {
    return {
      valid: false,
      authMode: "standard-webhooks",
      reason: "missing_expected_secret",
    };
  }

  const webhookId = getHeaderValue(headers, "webhook-id")?.trim();
  if (!webhookId) {
    return {
      valid: false,
      authMode: "standard-webhooks",
      reason: "missing_webhook_id",
    };
  }

  const timestampRaw = getHeaderValue(headers, "webhook-timestamp")?.trim();
  if (!timestampRaw || !INT_SECONDS_RE.test(timestampRaw)) {
    return {
      valid: false,
      authMode: "standard-webhooks",
      reason: "invalid_webhook_timestamp",
      webhookId,
    };
  }
  const timestamp = Number.parseInt(timestampRaw, 10);

  const toleranceSeconds =
    options?.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
  if (toleranceSeconds > 0) {
    const nowSec = Math.floor((options?.nowMs ?? Date.now()) / 1000);
    if (Math.abs(nowSec - timestamp) > toleranceSeconds) {
      return {
        valid: false,
        authMode: "standard-webhooks",
        reason: "timestamp_out_of_tolerance",
        webhookId,
        timestamp,
      };
    }
  }

  const signatureHeader = getHeaderValue(headers, "webhook-signature")?.trim();
  if (!signatureHeader) {
    return {
      valid: false,
      authMode: "standard-webhooks",
      reason: "missing_webhook_signature",
      webhookId,
      timestamp,
    };
  }

  let expectedKey: Buffer;
  try {
    expectedKey = decodeStandardWebhookKey(trimmedSecret);
  } catch {
    return {
      valid: false,
      authMode: "standard-webhooks",
      reason: "invalid_signing_secret",
      webhookId,
      timestamp,
    };
  }

  const payloadBuf = toPayloadBuffer(payload);
  const expectedDigest = createHmac("sha256", expectedKey)
    .update(`${webhookId}.${timestampRaw}.`, "utf8")
    .update(payloadBuf)
    .digest();
  const expectedB64 = expectedDigest.toString("base64");

  const candidates = signatureHeader.split(/\s+/).filter(Boolean);
  let sawV1 = false;
  for (const candidate of candidates) {
    const commaIdx = candidate.indexOf(",");
    if (commaIdx === -1) continue;
    const version = candidate.slice(0, commaIdx);
    const sigB64 = candidate.slice(commaIdx + 1);
    if (version !== "v1" || !sigB64) continue;
    sawV1 = true;

    const decodedCandidate = Buffer.from(sigB64, "base64");
    const rawMatch =
      decodedCandidate.length === expectedDigest.length &&
      timingSafeEqual(decodedCandidate, expectedDigest);
    const canonicalMatch = constantTimeEqual(sigB64, expectedB64);

    if (rawMatch && canonicalMatch) {
      return {
        valid: true,
        authMode: "standard-webhooks",
        webhookId,
        timestamp,
      };
    }
  }

  return {
    valid: false,
    authMode: "standard-webhooks",
    reason: sawV1 ? "signature_mismatch" : "no_v1_signature",
    webhookId,
    timestamp,
  };
}

/**
 * Verifies an incoming Cloud Agents outbound webhook (`X-Webhook-Signature: sha256=<hex>`)
 * using constant-time HMAC-SHA256 digest comparison.
 */
export function verifyHmacHexWebhook(
  payload: string | Buffer,
  headers: WebhookHeadersInput,
  secret: string,
  options?: {
    toleranceSeconds?: number;
    nowMs?: number;
  },
): WebhookVerificationResult {
  const trimmedSecret = secret.trim();
  if (!trimmedSecret) {
    return {
      valid: false,
      authMode: "hmac-hex",
      reason: "missing_expected_secret",
    };
  }

  const webhookId = getHeaderValue(headers, "x-webhook-id")?.trim();
  const event = getHeaderValue(headers, "x-webhook-event")?.trim();

  const timestampRaw = getHeaderValue(headers, "x-webhook-timestamp")?.trim();
  let timestamp: number | undefined;
  if (timestampRaw !== undefined && timestampRaw.length > 0) {
    if (!INT_SECONDS_RE.test(timestampRaw)) {
      return {
        valid: false,
        authMode: "hmac-hex",
        reason: "invalid_webhook_timestamp",
        ...(webhookId ? { webhookId } : {}),
        ...(event ? { event } : {}),
      };
    }
    timestamp = Number.parseInt(timestampRaw, 10);
    const toleranceSeconds = options?.toleranceSeconds ?? 0;
    if (toleranceSeconds > 0) {
      const nowSec = Math.floor((options?.nowMs ?? Date.now()) / 1000);
      if (Math.abs(nowSec - timestamp) > toleranceSeconds) {
        return {
          valid: false,
          authMode: "hmac-hex",
          reason: "timestamp_out_of_tolerance",
          ...(webhookId ? { webhookId } : {}),
          ...(event ? { event } : {}),
          timestamp,
        };
      }
    }
  }

  const signatureHeader = getHeaderValue(headers, "x-webhook-signature")?.trim();
  if (!signatureHeader) {
    return {
      valid: false,
      authMode: "hmac-hex",
      reason: "missing_webhook_signature",
      ...(webhookId ? { webhookId } : {}),
      ...(event ? { event } : {}),
      ...(timestamp !== undefined ? { timestamp } : {}),
    };
  }

  if (!signatureHeader.toLowerCase().startsWith(SHA256_PREFIX)) {
    return {
      valid: false,
      authMode: "hmac-hex",
      reason: "invalid_signature_prefix",
      ...(webhookId ? { webhookId } : {}),
      ...(event ? { event } : {}),
      ...(timestamp !== undefined ? { timestamp } : {}),
    };
  }

  const presentedHex = signatureHeader.slice(SHA256_PREFIX.length).trim();
  if (!HEX_64_RE.test(presentedHex)) {
    return {
      valid: false,
      authMode: "hmac-hex",
      reason: "invalid_signature_hex",
      ...(webhookId ? { webhookId } : {}),
      ...(event ? { event } : {}),
      ...(timestamp !== undefined ? { timestamp } : {}),
    };
  }

  const expectedDigest = createHmac("sha256", Buffer.from(trimmedSecret, "utf8"))
    .update(toPayloadBuffer(payload))
    .digest();
  const presentedDigest = Buffer.from(presentedHex, "hex");

  if (
    presentedDigest.length !== expectedDigest.length ||
    !timingSafeEqual(presentedDigest, expectedDigest)
  ) {
    return {
      valid: false,
      authMode: "hmac-hex",
      reason: "signature_mismatch",
      ...(webhookId ? { webhookId } : {}),
      ...(event ? { event } : {}),
      ...(timestamp !== undefined ? { timestamp } : {}),
    };
  }

  return {
    valid: true,
    authMode: "hmac-hex",
    ...(webhookId ? { webhookId } : {}),
    ...(event ? { event } : {}),
    ...(timestamp !== undefined ? { timestamp } : {}),
  };
}

/**
 * Unified multi-mode webhook verification entry point.
 */
export function verifyWebhookHeaders(
  options: VerifyWebhookHeadersOptions,
): WebhookVerificationResult {
  const authMode: WebhookAuthMode = options.authMode ?? "bearer";
  const secret = resolveSecretValue(options);

  switch (authMode) {
    case "bearer":
      return verifyBearerWebhook(options.headers, secret);
    case "standard-webhooks":
      return verifyStandardWebhook(options.payload ?? "", options.headers, secret, {
        toleranceSeconds: options.toleranceSeconds,
        nowMs: options.nowMs,
      });
    case "hmac-hex":
      return verifyHmacHexWebhook(options.payload ?? "", options.headers, secret, {
        toleranceSeconds: options.toleranceSeconds,
        nowMs: options.nowMs,
      });
    default: {
      const exhaustive: never = authMode;
      return {
        valid: false,
        authMode: exhaustive,
        reason: "unsupported_auth_mode",
      };
    }
  }
}

/**
 * Validates a webhook alias configuration against the three official Grok Bot
 * webhook specs, catching the common `whsec_` vs `crsr_` 401 misconfiguration.
 */
export function diagnoseWebhookAuthConfig(
  authMode: WebhookAuthMode,
  secretOrToken: string,
  url?: string,
): WebhookAuthDiagnostic {
  const raw = secretOrToken ?? "";
  const trimmed = normalizeBearerToken(raw);
  const warnings: string[] = [];
  const errors: string[] = [];

  let detectedSecretKind: WebhookAuthDiagnostic["detectedSecretKind"] = "generic";
  if (!trimmed) {
    detectedSecretKind = "empty";
    errors.push("Webhook credential/secret is empty.");
  } else if (trimmed.startsWith(CRSR_PREFIX)) {
    detectedSecretKind = "crsr_bearer";
  } else if (trimmed.startsWith(WHSEC_PREFIX)) {
    detectedSecretKind = "whsec_standard";
  }

  if (/[\r\n]/.test(raw)) {
    errors.push("Webhook credential contains newline characters.");
  }

  const isRoutineEndpoint =
    typeof url === "string" &&
    /api2\.cursor\.sh\/automations\/webhook\//i.test(url);

  if (authMode === "bearer" && detectedSecretKind === "whsec_standard") {
    errors.push(
      "Secret starts with `whsec_` (Enterprise Inference Hooks / Standard Webhooks), not a Grok Bot Routine key (`crsr_...`). Routine Webhooks expect `Authorization: Bearer crsr_<key>` and return HTTP 401 with a `whsec_` secret.",
    );
  }

  if (authMode === "standard-webhooks" && detectedSecretKind === "crsr_bearer") {
    errors.push(
      "Key starts with `crsr_` (Grok Bot Routine Bearer token), not a `whsec_` Standard Webhooks signing secret. Switch `authMode` to `bearer`.",
    );
  }

  if (authMode === "hmac-hex" && detectedSecretKind === "crsr_bearer") {
    warnings.push(
      "Key starts with `crsr_`, which is normally used with `authMode: \"bearer\"` for Grok Bot Routine Webhooks rather than `hmac-hex`.",
    );
  }

  if (isRoutineEndpoint && authMode !== "bearer") {
    errors.push(
      `Routine endpoint (${url}) requires authMode "bearer" with \`Authorization: Bearer crsr_<key>\`, not "${authMode}".`,
    );
  }

  if (authMode === "standard-webhooks" && detectedSecretKind === "whsec_standard") {
    try {
      decodeStandardWebhookKey(trimmed);
    } catch {
      errors.push("Standard Webhooks `whsec_` secret contains invalid base64 data.");
    }
  }

  return {
    ok: errors.length === 0,
    authMode,
    detectedSecretKind,
    warnings,
    errors,
  };
}
