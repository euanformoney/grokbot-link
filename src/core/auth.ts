/**
 * Security-hardened scoped Bearer token authentication, DNS-rebinding guards,
 * per-token sliding-window rate limiting, and concurrent run slot accounting.
 *
 * Token format: `gb_live_<keyId8hex>_<256bitBase64url>`
 * Storage: `0600` `api-tokens.json` using scrypt (N=16384, r=8, p=1) + timingSafeEqual.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import type { IncomingMessage } from "node:http";
import {
  assertNotForbiddenSecretPath,
  writePrivateFileAtomic,
} from "./config.js";
import {
  badRequest,
  forbidden,
  notFound,
  tooManyRequests,
  unauthorized,
} from "./errors.js";

export type TokenScope =
  | "read"
  | "message"
  | "event:ingest"
  | "memory:write"
  | "approval"
  | "team:manage";

export type EffectiveScopeCheck =
  | TokenScope
  | "memory:read"
  | "card:respond";

export const ALL_TOKEN_SCOPES: readonly TokenScope[] = [
  "read",
  "message",
  "event:ingest",
  "memory:write",
  "approval",
  "team:manage",
];

export const HIGH_RISK_SCOPES: ReadonlySet<TokenScope> = new Set([
  "approval",
  "team:manage",
]);

export const DEFAULT_LOCAL_SCOPES: readonly TokenScope[] = [
  "read",
  "message",
  "event:ingest",
  "memory:write",
];

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 32;
const TOKEN_PREFIX = "gb_live_";
const TOKEN_REGEX = /^gb_live_([a-f0-9]{8})_([A-Za-z0-9_-]{32,128})$/;

const QUERY_TOKEN_PARAMS = new Set([
  "token",
  "api_key",
  "apikey",
  "access_token",
  "auth",
  "authorization",
  "bearer",
]);

const LOOPBACK_HOST_REGEX =
  /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/i;

export type TargetScopeMode = "all_public" | "selected";

export interface StoredTokenRecord {
  keyId: string;
  name: string;
  saltHex: string;
  hashHex: string;
  scrypt: { N: number; r: number; p: number; keylen: number };
  scopes: TokenScope[];
  targetScope: TargetScopeMode;
  botIds: string[];
  groupIds: string[];
  privateBotIds: string[];
  rateLimitPerMinute?: number;
  maxConcurrentRuns?: number;
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
}

export interface PublicTokenRecord {
  keyId: string;
  name: string;
  scopes: TokenScope[];
  targetScope: TargetScopeMode;
  botIds: string[];
  groupIds: string[];
  privateBotIds: string[];
  rateLimitPerMinute?: number;
  maxConcurrentRuns?: number;
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
}

export interface AuthPrincipal {
  tokenId: string;
  name: string;
  scopes: ReadonlySet<TokenScope>;
  targetScope: TargetScopeMode;
  botIds: ReadonlySet<string>;
  groupIds: ReadonlySet<string>;
  privateBotIds: ReadonlySet<string>;
  rateLimitPerMinute: number;
  maxConcurrentRuns: number;
  expiresAt: string | null;
}

export interface CreateTokenInput {
  name: string;
  scopes?: Array<TokenScope | "events:write">;
  targetScope?: TargetScopeMode;
  botIds?: string[];
  groupIds?: string[];
  privateBotIds?: string[];
  confirmHighRisk?: boolean;
  confirmPrivate?: boolean;
  expiresInDays?: number | null;
  rateLimitPerMinute?: number;
  maxConcurrentRuns?: number;
}

interface TokenStoreFile {
  version: 1;
  tokens: StoredTokenRecord[];
}

export function normalizeScopes(
  raw: Array<string> | undefined,
): TokenScope[] {
  const input = raw && raw.length > 0 ? raw : [...DEFAULT_LOCAL_SCOPES];
  const valid = new Set<TokenScope>();
  const allowedSet = new Set<string>(ALL_TOKEN_SCOPES);

  for (const item of input) {
    const normalized = item === "events:write" ? "event:ingest" : item;
    if (!allowedSet.has(normalized)) {
      throw badRequest(`Unsupported token scope '${item}'.`);
    }
    valid.add(normalized as TokenScope);
  }
  return [...valid];
}

export function hasScope(
  principal: AuthPrincipal,
  required: EffectiveScopeCheck,
): boolean {
  if (required === "memory:read") {
    return (
      principal.scopes.has("read") || principal.scopes.has("memory:write")
    );
  }
  if (required === "card:respond") {
    return (
      principal.scopes.has("message") || principal.scopes.has("approval")
    );
  }
  return principal.scopes.has(required);
}

export function assertScope(
  principal: AuthPrincipal,
  required: EffectiveScopeCheck,
): void {
  if (!hasScope(principal, required)) {
    throw forbidden(
      `Token '${principal.tokenId}' lacks required scope '${required}'.`,
      "auth/forbidden",
      { requiredScope: required },
    );
  }
}

export function canAccessBot(
  principal: AuthPrincipal,
  bot: { id: string; private?: boolean },
): boolean {
  if (bot.private) {
    return principal.privateBotIds.has(bot.id);
  }
  if (principal.targetScope === "all_public") {
    return true;
  }
  return principal.botIds.has(bot.id);
}

export function canAccessGroup(
  principal: AuthPrincipal,
  groupId: string,
): boolean {
  if (principal.targetScope === "all_public") {
    return true;
  }
  return principal.groupIds.has(groupId);
}

/**
 * Enforces bot visibility with private-bot stealth:
 * - Missing bot OR unauthorized private bot -> identical 404 `bot/not-found`
 *   (never leaks whether a private bot ID exists).
 * - Unauthorized public bot under `selected` scope -> 403 `auth/forbidden`.
 */
export function assertBotAccess(
  principal: AuthPrincipal,
  bot: { id: string; private?: boolean } | null | undefined,
): void {
  if (!bot) {
    throw notFound("Bot not found.", "bot/not-found");
  }
  if (!canAccessBot(principal, bot)) {
    if (bot.private) {
      throw notFound("Bot not found.", "bot/not-found");
    }
    throw forbidden(
      `Token '${principal.tokenId}' is not authorized to access bot '${bot.id}'.`,
      "auth/forbidden",
    );
  }
}

export function assertGroupAccess(
  principal: AuthPrincipal,
  group: { id: string } | null | undefined,
): void {
  if (!group) {
    throw notFound("Group not found.", "group/not-found");
  }
  if (!canAccessGroup(principal, group.id)) {
    throw forbidden(
      `Token '${principal.tokenId}' is not authorized to access group '${group.id}'.`,
      "auth/forbidden",
    );
  }
}

/**
 * DNS-rebinding & cross-origin browser guard:
 * - Always rejects requests carrying a browser `Origin` header.
 * - When bound to loopback (default), rejects any non-loopback `Host` header.
 */
export function assertLoopbackHeaders(
  req: Pick<IncomingMessage, "headers">,
  options?: { allowLan?: boolean },
): void {
  const originHeader = req.headers.origin;
  if (originHeader !== undefined && String(originHeader).trim().length > 0) {
    throw forbidden(
      "Browser Origin header is forbidden on the local control plane.",
      "api/origin-forbidden",
    );
  }

  if (!options?.allowLan) {
    const rawHost = req.headers.host;
    const host = Array.isArray(rawHost) ? rawHost[0] : rawHost;
    if (!host || !LOOPBACK_HOST_REGEX.test(host.trim())) {
      throw forbidden(
        "Non-loopback Host header rejected (DNS-rebinding protection).",
        "api/host-forbidden",
      );
    }
  }
}

/**
 * Rejects any authentication credential passed in URL query strings.
 */
export function assertNoQueryToken(rawUrl: string | undefined): void {
  if (!rawUrl || !rawUrl.includes("?")) return;
  const queryPart = rawUrl.slice(rawUrl.indexOf("?") + 1);
  const params = new URLSearchParams(queryPart);
  for (const key of params.keys()) {
    if (QUERY_TOKEN_PARAMS.has(key.toLowerCase())) {
      throw unauthorized(
        "Passing authentication tokens in URL query parameters is forbidden. Use Authorization: Bearer <token>.",
        "api/token-in-query",
      );
    }
  }
}

export function extractBearerToken(
  req: Pick<IncomingMessage, "headers">,
): string | null {
  const auth = req.headers.authorization;
  const header = Array.isArray(auth) ? auth[0] : auth;
  if (!header) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? match[1].trim() : null;
}

function hashSecretScrypt(secret: string, salt: Buffer): Buffer {
  return crypto.scryptSync(secret, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
}

function toPublicTokenRecord(record: StoredTokenRecord): PublicTokenRecord {
  return {
    keyId: record.keyId,
    name: record.name,
    scopes: [...record.scopes],
    targetScope: record.targetScope,
    botIds: [...record.botIds],
    groupIds: [...record.groupIds],
    privateBotIds: [...record.privateBotIds],
    ...(record.rateLimitPerMinute !== undefined
      ? { rateLimitPerMinute: record.rateLimitPerMinute }
      : {}),
    ...(record.maxConcurrentRuns !== undefined
      ? { maxConcurrentRuns: record.maxConcurrentRuns }
      : {}),
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    revokedAt: record.revokedAt,
  };
}

export interface TokenAuthManagerOptions {
  tokensFilePath: string;
  defaultRateLimitPerMinute?: number;
  defaultMaxConcurrentRuns?: number;
  onTokenRevoked?: (tokenId: string) => void;
}

interface VerifiedCacheEntry {
  secretSha256Hex: string;
  principal: AuthPrincipal;
  expiresAtMs: number;
}

export class TokenAuthManager {
  readonly tokensFilePath: string;
  private readonly defaultRateLimitPerMinute: number;
  private readonly defaultMaxConcurrentRuns: number;
  private readonly onTokenRevoked?: (tokenId: string) => void;
  private readonly rateWindows = new Map<string, number[]>();
  private readonly verifyCache = new Map<string, VerifiedCacheEntry>();
  private tokensCache: StoredTokenRecord[] | null = null;
  private tokensMtimeMs = 0;

  constructor(options: TokenAuthManagerOptions) {
    assertNotForbiddenSecretPath(options.tokensFilePath);
    this.tokensFilePath = options.tokensFilePath;
    this.defaultRateLimitPerMinute = Math.max(
      1,
      options.defaultRateLimitPerMinute ?? 120,
    );
    this.defaultMaxConcurrentRuns = Math.max(
      1,
      options.defaultMaxConcurrentRuns ?? 4,
    );
    this.onTokenRevoked = options.onTokenRevoked;
  }

  private loadRecords(): StoredTokenRecord[] {
    if (!fs.existsSync(this.tokensFilePath)) {
      this.tokensCache = [];
      this.tokensMtimeMs = 0;
      return [];
    }
    const stat = fs.statSync(this.tokensFilePath);
    if (this.tokensCache !== null && stat.mtimeMs === this.tokensMtimeMs) {
      return this.tokensCache;
    }
    const parsed = JSON.parse(
      fs.readFileSync(this.tokensFilePath, "utf8"),
    ) as TokenStoreFile;
    const records = Array.isArray(parsed?.tokens) ? parsed.tokens : [];
    this.tokensCache = records;
    this.tokensMtimeMs = stat.mtimeMs;
    this.verifyCache.clear();
    return records;
  }

  private saveRecords(records: StoredTokenRecord[]): void {
    const doc: TokenStoreFile = {
      version: 1,
      tokens: records,
    };
    writePrivateFileAtomic(
      this.tokensFilePath,
      `${JSON.stringify(doc, null, 2)}\n`,
    );
    this.tokensCache = records;
    try {
      this.tokensMtimeMs = fs.statSync(this.tokensFilePath).mtimeMs;
    } catch {
      this.tokensMtimeMs = Date.now();
    }
    this.verifyCache.clear();
  }

  createToken(
    input: CreateTokenInput,
  ): { token: string; record: PublicTokenRecord } {
    const name = (input.name ?? "").trim();
    if (!name || name.length > 80) {
      throw badRequest("Token name must be between 1 and 80 characters.");
    }

    const scopes = normalizeScopes(input.scopes);
    const hasHighRisk = scopes.some((s) => HIGH_RISK_SCOPES.has(s));
    if (hasHighRisk && !input.confirmHighRisk) {
      throw badRequest(
        "Granting high-risk scopes ('approval' or 'team:manage') requires confirmHighRisk: true.",
        "auth/high-risk-confirm-required",
      );
    }

    const privateBotIds = [...new Set(input.privateBotIds ?? [])];
    if (privateBotIds.length > 0 && !input.confirmPrivate) {
      throw badRequest(
        "Granting access to private bots requires confirmPrivate: true.",
        "auth/high-risk-confirm-required",
      );
    }

    const keyId = crypto.randomBytes(4).toString("hex");
    const secret = crypto.randomBytes(32).toString("base64url");
    const salt = crypto.randomBytes(16);
    const derived = hashSecretScrypt(secret, salt);

    const now = new Date();
    const expiresAt =
      typeof input.expiresInDays === "number" && input.expiresInDays > 0
        ? new Date(
            now.getTime() + input.expiresInDays * 24 * 60 * 60_000,
          ).toISOString()
        : null;

    const stored: StoredTokenRecord = {
      keyId,
      name,
      saltHex: salt.toString("hex"),
      hashHex: derived.toString("hex"),
      scrypt: {
        N: SCRYPT_N,
        r: SCRYPT_R,
        p: SCRYPT_P,
        keylen: SCRYPT_KEYLEN,
      },
      scopes,
      targetScope: input.targetScope ?? "all_public",
      botIds: [...new Set(input.botIds ?? [])],
      groupIds: [...new Set(input.groupIds ?? [])],
      privateBotIds,
      ...(input.rateLimitPerMinute !== undefined
        ? { rateLimitPerMinute: input.rateLimitPerMinute }
        : {}),
      ...(input.maxConcurrentRuns !== undefined
        ? { maxConcurrentRuns: input.maxConcurrentRuns }
        : {}),
      createdAt: now.toISOString(),
      expiresAt,
      revokedAt: null,
    };

    const existing = this.loadRecords();
    this.saveRecords([...existing, stored]);

    const token = `${TOKEN_PREFIX}${keyId}_${secret}`;
    return {
      token,
      record: toPublicTokenRecord(stored),
    };
  }

  listTokens(): PublicTokenRecord[] {
    return this.loadRecords().map(toPublicTokenRecord);
  }

  revokeToken(keyId: string): boolean {
    const records = this.loadRecords();
    const target = records.find((r) => r.keyId === keyId);
    if (!target) return false;
    if (!target.revokedAt) {
      target.revokedAt = new Date().toISOString();
      this.saveRecords(records);
      this.onTokenRevoked?.(keyId);
    }
    return true;
  }

  verifyBearerToken(rawToken: string): AuthPrincipal {
    const match = TOKEN_REGEX.exec(rawToken.trim());
    if (!match) {
      throw unauthorized("Invalid Bearer token format.");
    }
    const [, keyId, secret] = match;

    const records = this.loadRecords();
    const record = records.find((r) => r.keyId === keyId);
    if (!record) {
      throw unauthorized("Unknown API token.");
    }
    if (record.revokedAt) {
      throw unauthorized("API token has been revoked.", "auth/token-revoked");
    }
    if (record.expiresAt && Date.parse(record.expiresAt) <= Date.now()) {
      throw unauthorized("API token has expired.", "auth/token-expired");
    }

    const secretSha = crypto
      .createHash("sha256")
      .update(secret, "utf8")
      .digest("hex");
    const cached = this.verifyCache.get(keyId);
    if (
      cached &&
      cached.expiresAtMs > Date.now() &&
      cached.secretSha256Hex.length === secretSha.length &&
      crypto.timingSafeEqual(
        Buffer.from(cached.secretSha256Hex, "utf8"),
        Buffer.from(secretSha, "utf8"),
      )
    ) {
      return cached.principal;
    }

    const salt = Buffer.from(record.saltHex, "hex");
    const expectedHash = Buffer.from(record.hashHex, "hex");
    const actualHash = crypto.scryptSync(
      secret,
      salt,
      record.scrypt?.keylen ?? SCRYPT_KEYLEN,
      {
        N: record.scrypt?.N ?? SCRYPT_N,
        r: record.scrypt?.r ?? SCRYPT_R,
        p: record.scrypt?.p ?? SCRYPT_P,
      },
    );

    if (
      actualHash.length !== expectedHash.length ||
      !crypto.timingSafeEqual(actualHash, expectedHash)
    ) {
      throw unauthorized("Invalid API token.");
    }

    const principal: AuthPrincipal = {
      tokenId: record.keyId,
      name: record.name,
      scopes: new Set(record.scopes),
      targetScope: record.targetScope,
      botIds: new Set(record.botIds),
      groupIds: new Set(record.groupIds),
      privateBotIds: new Set(record.privateBotIds),
      rateLimitPerMinute:
        record.rateLimitPerMinute ?? this.defaultRateLimitPerMinute,
      maxConcurrentRuns:
        record.maxConcurrentRuns ?? this.defaultMaxConcurrentRuns,
      expiresAt: record.expiresAt,
    };

    if (this.verifyCache.size >= 1024) {
      const oldestKey = this.verifyCache.keys().next().value;
      if (oldestKey) this.verifyCache.delete(oldestKey);
    }
    this.verifyCache.set(keyId, {
      secretSha256Hex: secretSha,
      principal,
      expiresAtMs: Date.now() + 30_000,
    });

    return principal;
  }

  /**
   * Sliding-window per-token rate limiter (default 120 req/min).
   */
  checkRateLimit(
    tokenId: string,
    limitPerMinute = this.defaultRateLimitPerMinute,
    nowMs = Date.now(),
  ): { remaining: number; limit: number; resetMs: number } {
    const windowMs = 60_000;
    const cutoff = nowMs - windowMs;
    const existing = this.rateWindows.get(tokenId) ?? [];
    const recent = existing.filter((ts) => ts > cutoff);

    if (recent.length >= limitPerMinute) {
      const resetMs = recent[0] + windowMs - nowMs;
      this.rateWindows.set(tokenId, recent);
      throw tooManyRequests(
        `Rate limit exceeded (${limitPerMinute} requests/min).`,
        "api/rate-limited",
        { retryAfterMs: Math.max(100, resetMs), limit: limitPerMinute },
      );
    }

    recent.push(nowMs);
    this.rateWindows.set(tokenId, recent);
    return {
      remaining: Math.max(0, limitPerMinute - recent.length),
      limit: limitPerMinute,
      resetMs: recent.length > 0 ? recent[0] + windowMs - nowMs : windowMs,
    };
  }

  assertConcurrentRunSlot(
    principal: AuthPrincipal,
    activeRunsForToken: number,
  ): void {
    if (activeRunsForToken >= principal.maxConcurrentRuns) {
      throw tooManyRequests(
        `Concurrent active run limit reached (${principal.maxConcurrentRuns}) for token '${principal.tokenId}'.`,
        "api/concurrent-run-limit",
        {
          activeRuns: activeRunsForToken,
          maxConcurrentRuns: principal.maxConcurrentRuns,
        },
      );
    }
  }

  /**
   * End-to-end HTTP authentication & security header verification.
   */
  authenticateHttpRequest(
    req: Pick<IncomingMessage, "headers" | "url">,
    options?: { allowLan?: boolean; skipRateLimit?: boolean },
  ): AuthPrincipal {
    assertLoopbackHeaders(req, { allowLan: options?.allowLan });
    assertNoQueryToken(req.url);

    const rawToken = extractBearerToken(req);
    if (!rawToken) {
      throw unauthorized(
        "Missing Authorization: Bearer <token> header.",
        "auth/unauthorized",
      );
    }

    const principal = this.verifyBearerToken(rawToken);
    if (!options?.skipRateLimit) {
      this.checkRateLimit(principal.tokenId, principal.rateLimitPerMinute);
    }
    return principal;
  }

  /**
   * Creates an initial local default token if no active (unrevoked, unexpired)
   * tokens exist on disk yet. Returns null if an active token already exists.
   */
  ensureBootstrapToken(
    name = "local-default",
  ): { token: string; record: PublicTokenRecord } | null {
    const now = Date.now();
    const active = this.loadRecords().some(
      (r) =>
        !r.revokedAt &&
        (!r.expiresAt || Date.parse(r.expiresAt) > now),
    );
    if (active) return null;
    return this.createToken({
      name,
      scopes: [...DEFAULT_LOCAL_SCOPES],
      targetScope: "all_public",
    });
  }
}
