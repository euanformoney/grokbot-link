/**
 * Structured application errors and public error sanitization.
 *
 * Never exposes raw stack traces, local secrets, Bearer/crsr_/whsec_ tokens,
 * or absolute filesystem paths in public API/MCP error responses.
 */

export type KnownErrorCode =
  | "api/bad-request"
  | "api/invalid-json"
  | "api/payload-too-large"
  | "api/payload-budget-exceeded"
  | "api/idempotency-conflict"
  | "api/rate-limited"
  | "api/concurrent-run-limit"
  | "api/sse-connection-limit"
  | "api/origin-forbidden"
  | "api/host-forbidden"
  | "api/token-in-query"
  | "api/cancelled"
  | "api/host-restarted"
  | "api/action-not-permitted"
  | "api/ssrf-blocked"
  | "api/forbidden-secret-path"
  | "auth/unauthorized"
  | "auth/forbidden"
  | "auth/token-expired"
  | "auth/token-revoked"
  | "auth/high-risk-confirm-required"
  | "run/not-found"
  | "run/stale-action"
  | "run/not-waiting"
  | "run/invalid-transition"
  | "bot/not-found"
  | "group/not-found"
  | "file/not-found"
  | "memory/not-found"
  | "memory/secret-rejected"
  | "memory/readd-blocked"
  | "memory/limit-exceeded"
  | "webhook/not-found"
  | "webhook/dispatch-failed"
  | "transport/unavailable"
  | "quota/blocked"
  | "not_found"
  | "internal/error";

export interface PublicErrorBody {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
}

export interface PublicErrorResult {
  status: number;
  body: PublicErrorBody;
}

export interface AppErrorOptions {
  details?: Record<string, unknown>;
  retryable?: boolean;
  cause?: unknown;
}

export class AppError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;
  readonly retryable: boolean;

  constructor(
    status: number,
    code: KnownErrorCode | string,
    message: string,
    options?: AppErrorOptions,
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "AppError";
    this.status = status;
    this.code = code;
    this.details = options?.details;
    this.retryable = options?.retryable ?? false;
  }
}

const SECRET_PATTERNS: ReadonlyArray<[RegExp, string]> = [
  // Authorization headers & bearer tokens
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, "$1 [REDACTED]"],
  // Project / Grok Bot / xAI / provider API keys
  [/\bgb_live_[a-f0-9]{8}_[A-Za-z0-9_-]{8,}\b/g, "gb_live_[REDACTED]"],
  [/\bdsb_live_[a-f0-9]{8}_[A-Za-z0-9_-]{8,}\b/g, "dsb_live_[REDACTED]"],
  [/\bcrsr_[A-Za-z0-9._-]{8,}\b/g, "crsr_[REDACTED]"],
  [/\bwhsec_[A-Za-z0-9+/=_-]{8,}\b/g, "whsec_[REDACTED]"],
  [/\bxai-[A-Za-z0-9_-]{12,}\b/g, "xai-[REDACTED]"],
  [/\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}\b/g, "sk-[REDACTED]"],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "gh_[REDACTED]"],
  [/\bAIza[0-9A-Za-z_-]{20,}\b/g, "AIza[REDACTED]"],
  // Embedded URL credentials: https://user:pass@host
  [/([a-z][a-z0-9+.-]*:\/\/)([^/@\s:]+):([^/@\s]+)@/gi, "$1[REDACTED]:[REDACTED]@"],
  // Key-value query/header secret leaks
  [
    /([?&](?:token|api_key|apikey|key|secret|password|authorization)=)[^&\s]+/gi,
    "$1[REDACTED]",
  ],
  // Absolute POSIX paths (macOS / Linux)
  [
    /(?:\/(?:Users|home|private|var|tmp|etc|opt|Applications|Library)\/[^\s'",:;)}\]]+)/g,
    "<path>",
  ],
  // Absolute Windows paths
  [/\b[A-Za-z]:\\(?:[^\s'",:;)}\]]+)/g, "<path>"],
];

const MAX_SANITIZED_LEN = 500;

export function sanitizeErrorMessage(input: unknown): string {
  let raw: string;
  if (typeof input === "string") {
    raw = input;
  } else if (input instanceof Error) {
    raw = input.message || input.name || "Unexpected error";
  } else if (input == null) {
    raw = "Unexpected error";
  } else {
    raw = String(input);
  }

  // Strip stack trace frames if concatenated into message
  const firstStackIdx = raw.indexOf("\n    at ");
  if (firstStackIdx !== -1) {
    raw = raw.slice(0, firstStackIdx);
  }

  let sanitized = raw.replace(/[\r\n]+/g, " ").trim();
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    sanitized = sanitized.replace(pattern, replacement);
  }

  if (sanitized.length === 0) {
    return "Unexpected error";
  }
  if (sanitized.length > MAX_SANITIZED_LEN) {
    return `${sanitized.slice(0, MAX_SANITIZED_LEN - 3)}...`;
  }
  return sanitized;
}

function sanitizeDetails(
  details: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (!details) return undefined;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(details)) {
    const lk = k.toLowerCase();
    if (
      lk.includes("token") ||
      lk.includes("secret") ||
      lk.includes("password") ||
      lk.includes("apikey") ||
      lk.includes("api_key") ||
      lk === "authorization"
    ) {
      out[k] = "[REDACTED]";
      continue;
    }
    if (typeof v === "string") {
      out[k] = sanitizeErrorMessage(v);
    } else if (
      typeof v === "number" ||
      typeof v === "boolean" ||
      v === null
    ) {
      out[k] = v;
    } else if (Array.isArray(v)) {
      out[k] = v.map((item) =>
        typeof item === "string" ? sanitizeErrorMessage(item) : item,
      );
    } else if (typeof v === "object") {
      out[k] = sanitizeDetails(v as Record<string, unknown>);
    }
  }
  return out;
}

export function publicError(err: unknown): PublicErrorResult {
  if (err instanceof AppError) {
    const details = sanitizeDetails(err.details);
    return {
      status: err.status,
      body: {
        error: {
          code: err.code,
          message: sanitizeErrorMessage(err.message),
          ...(details ? { details } : {}),
        },
      },
    };
  }

  if (
    err instanceof SyntaxError &&
    typeof err.message === "string" &&
    err.message.toLowerCase().includes("json")
  ) {
    return {
      status: 400,
      body: {
        error: {
          code: "api/invalid-json",
          message: "Malformed JSON request payload.",
        },
      },
    };
  }

  return {
    status: 500,
    body: {
      error: {
        code: "internal/error",
        message: "Internal server error.",
      },
    },
  };
}

export function badRequest(
  message: string,
  code: KnownErrorCode | string = "api/bad-request",
  details?: Record<string, unknown>,
): AppError {
  return new AppError(400, code, message, { details });
}

export function unauthorized(
  message = "Authentication required.",
  code: KnownErrorCode | string = "auth/unauthorized",
): AppError {
  return new AppError(401, code, message);
}

export function forbidden(
  message = "Forbidden.",
  code: KnownErrorCode | string = "auth/forbidden",
  details?: Record<string, unknown>,
): AppError {
  return new AppError(403, code, message, { details });
}

export function notFound(
  message = "Resource not found.",
  code: KnownErrorCode | string = "not_found",
): AppError {
  return new AppError(404, code, message);
}

export function conflict(
  message: string,
  code: KnownErrorCode | string = "api/idempotency-conflict",
  details?: Record<string, unknown>,
): AppError {
  return new AppError(409, code, message, { details });
}

export function payloadTooLarge(
  message: string,
  code: KnownErrorCode | string = "api/payload-too-large",
): AppError {
  return new AppError(413, code, message);
}

export function tooManyRequests(
  message: string,
  code: KnownErrorCode | string = "api/rate-limited",
  details?: Record<string, unknown>,
): AppError {
  return new AppError(429, code, message, { details, retryable: true });
}

export function quotaBlocked(
  message: string,
  details?: Record<string, unknown>,
): AppError {
  return new AppError(429, "quota/blocked", message, { details, retryable: false });
}

export function serviceUnavailable(
  message: string,
  code: KnownErrorCode | string = "transport/unavailable",
  details?: Record<string, unknown>,
): AppError {
  return new AppError(503, code, message, { details, retryable: true });
}
