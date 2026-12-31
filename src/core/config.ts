/**
 * Cross-platform path resolution, hardcoded secret path blacklist,
 * 0600 config persistence, and webhook alias storage for grokbot-link.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { AppError } from "./errors.js";
import type { WebhookAliasConfig, WebhookAuthMode } from "../transports/types.js";

/**
 * HARDCODED SECRET PATH BLACKLIST.
 * grokbot-link MUST NEVER open, read, parse, copy, or export any of these
 * Grok Bot desktop credential or browser-session storage artifacts.
 */
export const FORBIDDEN_SECRET_BASENAMES: ReadonlySet<string> = new Set([
  "sand-secrets.json",
  "secrets.json",
  "cloud-auth.json",
  "cookies",
  "cookies-journal",
  "cookies-wal",
  "cookies-shm",
  "local storage",
  "session storage",
  "box-secrets-push-state.v1.json",
  "local-exec-daemon-credential.json",
  "local-exec-daemon-connection.json",
]);

function isForbiddenSecretPathLexical(targetPath: string): boolean {
  if (!targetPath || typeof targetPath !== "string") {
    return false;
  }

  const normalized = targetPath.replace(/\\/g, "/");
  const segments = normalized
    .split("/")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);

  for (const seg of segments) {
    if (FORBIDDEN_SECRET_BASENAMES.has(seg)) {
      return true;
    }
    if (seg.endsWith(".token")) {
      return true;
    }
    if (seg.startsWith("sand-secrets")) {
      return true;
    }
    if (seg.endsWith("-credential.json") || seg.endsWith("-credentials.json")) {
      return true;
    }
  }

  const base = path.basename(normalized).trim().toLowerCase();
  if (FORBIDDEN_SECRET_BASENAMES.has(base) || base.endsWith(".token")) {
    return true;
  }

  return false;
}

/**
 * Resolves the real filesystem path (following symlinks) for an existing target
 * or, if the target does not yet exist, its nearest existing ancestor joined
 * with the remaining relative tail.
 */
function resolveRealPathBestEffort(targetPath: string): string | null {
  const abs = path.resolve(targetPath);
  try {
    return fs.realpathSync(abs);
  } catch {
    // Target may not exist yet — walk up to nearest existing ancestor to catch symlinked parent dirs
    const tail: string[] = [];
    let current = abs;
    for (let depth = 0; depth < 64; depth += 1) {
      const parent = path.dirname(current);
      if (parent === current) break;
      tail.unshift(path.basename(current));
      current = parent;
      try {
        const realAncestor = fs.realpathSync(current);
        return path.join(realAncestor, ...tail);
      } catch {
        // Keep walking up
      }
    }
    return null;
  }
}

/**
 * Returns true if the given path (either lexically OR after symlink resolution)
 * points to or inside any forbidden secret/credential file or directory
 * belonging to Grok Bot or token storage.
 */
export function isForbiddenSecretPath(targetPath: string): boolean {
  if (!targetPath || typeof targetPath !== "string") {
    return false;
  }
  if (isForbiddenSecretPathLexical(targetPath)) {
    return true;
  }
  const resolved = resolveRealPathBestEffort(targetPath);
  if (resolved && isForbiddenSecretPathLexical(resolved)) {
    return true;
  }
  return false;
}

/**
 * Throws a 403 AppError if `targetPath` matches the hardcoded secret blacklist.
 */
export function assertNotForbiddenSecretPath(targetPath: string): void {
  if (isForbiddenSecretPath(targetPath)) {
    throw new AppError(
      403,
      "api/forbidden-secret-path",
      "Access to Grok Bot credential, cookie, or secret storage files is strictly forbidden.",
    );
  }
}

export interface PathResolveOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
}

export function resolveGrokBotAppSupportDir(
  options?: PathResolveOptions,
): string {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;
  const homeDir = options?.homeDir ?? os.homedir();

  if (env.GROKBOT_APP_SUPPORT_DIR && env.GROKBOT_APP_SUPPORT_DIR.trim()) {
    return path.resolve(env.GROKBOT_APP_SUPPORT_DIR.trim());
  }

  switch (platform) {
    case "darwin":
      return path.join(homeDir, "Library", "Application Support", "Grok Bot");
    case "win32": {
      const appData =
        env.APPDATA && env.APPDATA.trim()
          ? env.APPDATA.trim()
          : path.join(homeDir, "AppData", "Roaming");
      return path.join(appData, "Grok Bot");
    }
    default: {
      const xdgConfig =
        env.XDG_CONFIG_HOME && env.XDG_CONFIG_HOME.trim()
          ? env.XDG_CONFIG_HOME.trim()
          : path.join(homeDir, ".config");
      return path.join(xdgConfig, "Grok Bot");
    }
  }
}

export function resolveGrokBotPersistenceDir(
  options?: PathResolveOptions,
): string {
  const env = options?.env ?? process.env;
  if (env.GROKBOT_PERSISTENCE_DIR && env.GROKBOT_PERSISTENCE_DIR.trim()) {
    return path.resolve(env.GROKBOT_PERSISTENCE_DIR.trim());
  }
  return path.join(
    resolveGrokBotAppSupportDir(options),
    "sand-client-persistence",
  );
}

export function resolveGrokBotUserDir(options?: PathResolveOptions): string {
  const env = options?.env ?? process.env;
  const homeDir = options?.homeDir ?? os.homedir();
  if (env.GROKBOT_USER_DIR && env.GROKBOT_USER_DIR.trim()) {
    return path.resolve(env.GROKBOT_USER_DIR.trim());
  }
  return path.join(homeDir, ".grokbot");
}

export function resolveLinkHomeDir(options?: PathResolveOptions): string {
  const env = options?.env ?? process.env;
  const homeDir = options?.homeDir ?? os.homedir();
  if (env.GROKBOT_LINK_HOME && env.GROKBOT_LINK_HOME.trim()) {
    return path.resolve(env.GROKBOT_LINK_HOME.trim());
  }
  return path.join(homeDir, ".grokbot-link");
}

export function resolveDropboxDir(options?: PathResolveOptions): string {
  const env = options?.env ?? process.env;
  if (env.GROKBOT_DROPBOX_DIR && env.GROKBOT_DROPBOX_DIR.trim()) {
    return path.resolve(env.GROKBOT_DROPBOX_DIR.trim());
  }
  return path.join(resolveLinkHomeDir(options), "dropbox");
}

export function resolveWebhooksFilePath(options?: PathResolveOptions): string {
  const env = options?.env ?? process.env;
  if (env.GROKBOT_WEBHOOKS_FILE && env.GROKBOT_WEBHOOKS_FILE.trim()) {
    return path.resolve(env.GROKBOT_WEBHOOKS_FILE.trim());
  }
  return path.join(resolveLinkHomeDir(options), "webhooks.json");
}

export interface ResolvedPaths {
  linkHome: string;
  configFile: string;
  dbFile: string;
  tokensFile: string;
  endpointFile: string;
  auditFile: string;
  webhooksFile: string;
  groupsFile: string;
  memoryDir: string;
  eventsDir: string;
  uploadsDir: string;
  dropboxDir: string;
  grokBotAppSupportDir: string;
  grokBotPersistenceDir: string;
  grokBotUserDir: string;
}

export function resolveAllPaths(options?: PathResolveOptions): ResolvedPaths {
  const linkHome = resolveLinkHomeDir(options);
  return {
    linkHome,
    configFile: path.join(linkHome, "config.json"),
    dbFile: path.join(linkHome, "control-plane.sqlite"),
    tokensFile: path.join(linkHome, "api-tokens.json"),
    endpointFile: path.join(linkHome, "api-endpoint.json"),
    auditFile: path.join(linkHome, "api-audit.jsonl"),
    webhooksFile: resolveWebhooksFilePath(options),
    groupsFile: path.join(linkHome, "groups.json"),
    memoryDir: path.join(linkHome, "memory"),
    eventsDir: path.join(linkHome, "events"),
    uploadsDir: path.join(linkHome, "uploads"),
    dropboxDir: resolveDropboxDir(options),
    grokBotAppSupportDir: resolveGrokBotAppSupportDir(options),
    grokBotPersistenceDir: resolveGrokBotPersistenceDir(options),
    grokBotUserDir: resolveGrokBotUserDir(options),
  };
}

export interface QuotaConfig {
  enabled: boolean;
  warnAtPercent: number;
  blockNonCriticalAtPercent: number;
  maxXSearchSpendUsdPerDay: number;
}

export interface RateLimitConfig {
  requestsPerMinute: number;
  maxConcurrentRuns: number;
  maxSseConnections: number;
}

export interface XaiConfig {
  enabled: boolean;
  apiBaseUrl: string;
  model: string;
}

export interface GrokBotLinkConfig {
  version: 1;
  host: string;
  port: number;
  confirmLan: boolean;
  dropboxDir?: string;
  callbackBaseUrl?: string;
  quota: QuotaConfig;
  rateLimit: RateLimitConfig;
  xai: XaiConfig;
}

export const DEFAULT_CONFIG: GrokBotLinkConfig = {
  version: 1,
  host: "127.0.0.1",
  port: 17840,
  confirmLan: false,
  quota: {
    enabled: true,
    warnAtPercent: 75,
    blockNonCriticalAtPercent: 90,
    maxXSearchSpendUsdPerDay: 2.0,
  },
  rateLimit: {
    requestsPerMinute: 120,
    maxConcurrentRuns: 4,
    maxSseConnections: 64,
  },
  xai: {
    enabled: true,
    apiBaseUrl: "https://api.grok.com/v1/responses",
    model: "grok-4-1-fast-non-reasoning",
  },
};

export function ensurePrivateDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") {
    try {
      fs.chmodSync(dirPath, 0o700);
    } catch {
      // Ignore chmod errors on virtual/restricted filesystems
    }
  }
}

/**
 * Atomically writes a private file with 0600 permissions (owner read/write only).
 */
export function writePrivateFileAtomic(
  filePath: string,
  content: string | Buffer,
): void {
  assertNotForbiddenSecretPath(filePath);
  const dir = path.dirname(filePath);
  ensurePrivateDir(dir);

  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`,
  );
  try {
    fs.writeFileSync(tmpPath, content, { mode: 0o600 });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(tmpPath, 0o600);
      } catch {
        // Best-effort permission lock
      }
    }
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup errors
    }
    throw err;
  }
}

function clampNumber(
  value: unknown,
  fallback: number,
  min: number,
  max: number,
): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, value));
}

export function normalizeConfig(
  raw: Partial<GrokBotLinkConfig> | null | undefined,
  env: NodeJS.ProcessEnv = process.env,
): GrokBotLinkConfig {
  const src = raw ?? {};
  const quotaSrc: Partial<QuotaConfig> = src.quota ?? {};
  const rateSrc: Partial<RateLimitConfig> = src.rateLimit ?? {};
  const xaiSrc: Partial<XaiConfig> = src.xai ?? {};

  const envPort = env.GROKBOT_LINK_PORT ? Number(env.GROKBOT_LINK_PORT) : undefined;
  const envHost = env.GROKBOT_LINK_HOST?.trim();
  const envXaiBase = env.XAI_API_BASE_URL?.trim();

  return {
    version: 1,
    host: envHost || (typeof src.host === "string" && src.host.trim() ? src.host.trim() : DEFAULT_CONFIG.host),
    port: clampNumber(
      envPort !== undefined && Number.isFinite(envPort) ? envPort : src.port,
      DEFAULT_CONFIG.port,
      0,
      65535,
    ),
    confirmLan: Boolean(src.confirmLan ?? DEFAULT_CONFIG.confirmLan),
    ...(typeof src.dropboxDir === "string" && src.dropboxDir.trim()
      ? { dropboxDir: src.dropboxDir.trim() }
      : {}),
    ...(typeof src.callbackBaseUrl === "string" && src.callbackBaseUrl.trim()
      ? { callbackBaseUrl: src.callbackBaseUrl.trim() }
      : {}),
    quota: {
      enabled: quotaSrc.enabled ?? DEFAULT_CONFIG.quota.enabled,
      warnAtPercent: clampNumber(
        quotaSrc.warnAtPercent,
        DEFAULT_CONFIG.quota.warnAtPercent,
        1,
        100,
      ),
      blockNonCriticalAtPercent: clampNumber(
        quotaSrc.blockNonCriticalAtPercent,
        DEFAULT_CONFIG.quota.blockNonCriticalAtPercent,
        1,
        100,
      ),
      maxXSearchSpendUsdPerDay: clampNumber(
        quotaSrc.maxXSearchSpendUsdPerDay,
        DEFAULT_CONFIG.quota.maxXSearchSpendUsdPerDay,
        0,
        1000,
      ),
    },
    rateLimit: {
      requestsPerMinute: clampNumber(
        rateSrc.requestsPerMinute,
        DEFAULT_CONFIG.rateLimit.requestsPerMinute,
        1,
        10000,
      ),
      maxConcurrentRuns: clampNumber(
        rateSrc.maxConcurrentRuns,
        DEFAULT_CONFIG.rateLimit.maxConcurrentRuns,
        1,
        128,
      ),
      maxSseConnections: clampNumber(
        rateSrc.maxSseConnections,
        DEFAULT_CONFIG.rateLimit.maxSseConnections,
        1,
        4096,
      ),
    },
    xai: {
      enabled: xaiSrc.enabled ?? DEFAULT_CONFIG.xai.enabled,
      apiBaseUrl:
        envXaiBase ||
        (typeof xaiSrc.apiBaseUrl === "string" && xaiSrc.apiBaseUrl.trim()
          ? xaiSrc.apiBaseUrl.trim()
          : DEFAULT_CONFIG.xai.apiBaseUrl),
      model:
        typeof xaiSrc.model === "string" && xaiSrc.model.trim()
          ? xaiSrc.model.trim()
          : DEFAULT_CONFIG.xai.model,
    },
  };
}

export function loadConfig(options?: PathResolveOptions): GrokBotLinkConfig {
  const paths = resolveAllPaths(options);
  assertNotForbiddenSecretPath(paths.configFile);
  if (!fs.existsSync(paths.configFile)) {
    return normalizeConfig(undefined, options?.env);
  }
  const rawText = fs.readFileSync(paths.configFile, "utf8");
  const parsed = JSON.parse(rawText) as Partial<GrokBotLinkConfig>;
  return normalizeConfig(parsed, options?.env);
}

export function saveConfig(
  config: Partial<GrokBotLinkConfig>,
  options?: PathResolveOptions,
): GrokBotLinkConfig {
  const paths = resolveAllPaths(options);
  const normalized = normalizeConfig(config, options?.env);
  writePrivateFileAtomic(
    paths.configFile,
    `${JSON.stringify(normalized, null, 2)}\n`,
  );
  return normalized;
}

// ---------------------------------------------------------------------------
// Webhook Alias Store (~/.grokbot-link/webhooks.json, 0600 perms)
// ---------------------------------------------------------------------------

export interface WebhookStoreFile {
  version: 1;
  aliases: Record<string, WebhookAliasConfig>;
}

const VALID_AUTH_MODES: ReadonlySet<WebhookAuthMode> = new Set([
  "bearer",
  "standard-webhooks",
  "hmac-hex",
]);

function normalizeWebhookAlias(
  aliasKey: string,
  raw: Partial<WebhookAliasConfig>,
): WebhookAliasConfig {
  const authMode: WebhookAuthMode =
    raw.authMode && VALID_AUTH_MODES.has(raw.authMode)
      ? raw.authMode
      : "bearer";

  return {
    alias: (raw.alias && raw.alias.trim()) || aliasKey.trim(),
    url: (raw.url ?? "").trim(),
    token: (raw.token ?? "").trim(),
    authMode,
    ...(raw.botId ? { botId: raw.botId.trim() } : {}),
    ...(raw.botName ? { botName: raw.botName.trim() } : {}),
    ...(raw.automationId ? { automationId: raw.automationId.trim() } : {}),
    ...(raw.callbackBaseUrl
      ? { callbackBaseUrl: raw.callbackBaseUrl.trim() }
      : {}),
    ...(typeof raw.attachDropbox === "boolean"
      ? { attachDropbox: raw.attachDropbox }
      : {}),
    ...(raw.description ? { description: raw.description.trim() } : {}),
    ...(raw.createdAt ? { createdAt: raw.createdAt } : {}),
    ...(raw.updatedAt ? { updatedAt: raw.updatedAt } : {}),
  };
}

export function loadWebhooks(
  options?: PathResolveOptions & { filePath?: string },
): Record<string, WebhookAliasConfig> {
  const filePath = options?.filePath ?? resolveWebhooksFilePath(options);
  assertNotForbiddenSecretPath(filePath);
  if (!fs.existsSync(filePath)) {
    return {};
  }
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8")) as
    | WebhookStoreFile
    | Record<string, Partial<WebhookAliasConfig>>;

  const sourceMap: Record<string, Partial<WebhookAliasConfig>> =
    raw &&
    typeof raw === "object" &&
    "aliases" in raw &&
    raw.aliases &&
    typeof raw.aliases === "object"
      ? (raw.aliases as Record<string, Partial<WebhookAliasConfig>>)
      : (raw as Record<string, Partial<WebhookAliasConfig>>);

  const out: Record<string, WebhookAliasConfig> = {};
  for (const [key, entry] of Object.entries(sourceMap)) {
    if (!entry || typeof entry !== "object") continue;
    const normalized = normalizeWebhookAlias(key, entry);
    if (normalized.alias && normalized.url) {
      out[normalized.alias] = normalized;
    }
  }
  return out;
}

export function saveWebhooks(
  aliases: Record<string, WebhookAliasConfig>,
  options?: PathResolveOptions & { filePath?: string },
): void {
  const filePath = options?.filePath ?? resolveWebhooksFilePath(options);
  const normalized: Record<string, WebhookAliasConfig> = {};
  for (const [key, entry] of Object.entries(aliases)) {
    const clean = normalizeWebhookAlias(key, entry);
    normalized[clean.alias] = clean;
  }
  const doc: WebhookStoreFile = {
    version: 1,
    aliases: normalized,
  };
  writePrivateFileAtomic(filePath, `${JSON.stringify(doc, null, 2)}\n`);
}

export function upsertWebhookAlias(
  input: Omit<WebhookAliasConfig, "authMode"> & { authMode?: WebhookAuthMode },
  options?: PathResolveOptions & { filePath?: string },
): WebhookAliasConfig {
  if (!input.alias || !input.alias.trim()) {
    throw new AppError(400, "api/bad-request", "Webhook alias name is required.");
  }
  if (!input.url || !input.url.trim()) {
    throw new AppError(400, "api/bad-request", "Webhook URL is required.");
  }
  const aliases = loadWebhooks(options);
  const now = new Date().toISOString();
  const existing = aliases[input.alias.trim()];
  const normalized = normalizeWebhookAlias(input.alias.trim(), {
    ...input,
    authMode: input.authMode ?? "bearer",
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  });
  aliases[normalized.alias] = normalized;
  saveWebhooks(aliases, options);
  return normalized;
}

export function removeWebhookAlias(
  alias: string,
  options?: PathResolveOptions & { filePath?: string },
): boolean {
  const aliases = loadWebhooks(options);
  if (!(alias in aliases)) return false;
  delete aliases[alias];
  saveWebhooks(aliases, options);
  return true;
}

export function findWebhookForTarget(
  aliases: Record<string, WebhookAliasConfig>,
  ref: { alias?: string; botId?: string; botName?: string },
): WebhookAliasConfig | null {
  if (ref.alias && aliases[ref.alias]) {
    return aliases[ref.alias];
  }
  const all = Object.values(aliases);
  if (ref.botId) {
    const byId = all.find((item) => item.botId === ref.botId);
    if (byId) return byId;
  }
  if (ref.botName) {
    const targetLower = ref.botName.trim().toLowerCase();
    const byName = all.find(
      (item) =>
        item.botName?.toLowerCase() === targetLower ||
        item.alias.toLowerCase() === targetLower,
    );
    if (byName) return byName;
  }
  return null;
}
