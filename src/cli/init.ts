// SPDX-License-Identifier: Apache-2.0
/**
 * Setup & administration CLI commands for grokbot-link:
 * - `init`: bootstrap ~/.grokbot-link (0700/0600), mint initial scoped gb_live_
 *   Bearer token without printing raw secrets, and output or safely merge MCP
 *   configs for Antigravity, Claude Code, Codex, Cursor, and VS Code.
 * - `token`: create, list, and revoke scrypt-hashed scoped Bearer tokens (0600).
 * - `webhook`: add, list, validate, and remove Routine Webhook aliases with
 *   strict `Bearer crsr_...` vs `whsec_` anti-401 validation and SSRF guards.
 * - `service`: generate clean background macOS LaunchAgent plists and Linux
 *   systemd user units for `grokbot-link serve`, plus read-only status checks.
 *
 * Security invariants:
 * - Zero external runtime dependencies (Node 22.13+/24+ built-ins only).
 * - Zero GUI activation or window focus stealing.
 * - Never accesses forbidden Grok Bot desktop secret files.
 * - Never prints raw Bearer tokens or webhook keys to stdout or stderr.
 */

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ALL_TOKEN_SCOPES,
  DEFAULT_LOCAL_SCOPES,
  HIGH_RISK_SCOPES,
  TokenAuthManager,
  normalizeScopes,
  type PublicTokenRecord,
  type TargetScopeMode,
  type TokenScope,
} from "../core/auth.js";
import {
  DEFAULT_CONFIG,
  assertNotForbiddenSecretPath,
  ensurePrivateDir,
  loadConfig,
  loadWebhooks,
  removeWebhookAlias,
  resolveAllPaths,
  resolveLinkHomeDir,
  saveConfig,
  upsertWebhookAlias,
  writePrivateFileAtomic,
  type PathResolveOptions,
} from "../core/config.js";
import { AppError, sanitizeErrorMessage } from "../core/errors.js";
import type {
  WebhookAliasConfig,
  WebhookAuthMode,
} from "../transports/types.js";

export const DEFAULT_CLIENT_TOKEN_FILENAME = "cli-token.txt";
export const LEGACY_CLIENT_AUTH_FILENAME = "client-auth.json";
export const DEFAULT_LAUNCHD_LABEL = "com.euanformoney.grokbot-link";
export const DEFAULT_SYSTEMD_UNIT_NAME = "grokbot-link.service";
export const DEFAULT_CODEX_STARTUP_TIMEOUT_SEC = 30;
export const DEFAULT_CODEX_TOOL_TIMEOUT_SEC = 900;

export type SupportedClient =
  | "antigravity"
  | "claude"
  | "codex"
  | "cursor"
  | "vscode";

export type McpTransportMode = "stdio" | "http";
export type ServicePlatform = "macos" | "linux";

export interface CliIo {
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  homeDir?: string;
  cwd?: string;
}

interface ResolvedIo {
  out: (line?: string) => void;
  err: (line?: string) => void;
  pathOptions: PathResolveOptions;
  platform: NodeJS.Platform;
  homeDir: string;
  env: NodeJS.ProcessEnv;
}

function resolveIo(io?: CliIo): ResolvedIo {
  const env = io?.env ?? process.env;
  const platform = io?.platform ?? process.platform;
  const homeDir = io?.homeDir ?? os.homedir();
  const stdoutWrite =
    io?.stdout ?? ((chunk: string) => process.stdout.write(chunk));
  const stderrWrite =
    io?.stderr ?? ((chunk: string) => process.stderr.write(chunk));

  return {
    out: (line = "") => stdoutWrite(`${line}\n`),
    err: (line = "") => stderrWrite(`${line}\n`),
    pathOptions: { env, platform, homeDir },
    platform,
    homeDir,
    env,
  };
}

export function resolveClientTokenFilePath(
  options?: PathResolveOptions,
): string {
  return path.join(resolveLinkHomeDir(options), DEFAULT_CLIENT_TOKEN_FILENAME);
}

/**
 * Masks sensitive credentials so raw Bearer tokens or webhook keys are NEVER
 * written to stdout, stderr, JSON reports, or service templates.
 */
export function maskSecret(raw: string): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "***";

  const gbMatch = /^(gb_live_[a-f0-9]{8})_.+$/.exec(trimmed);
  if (gbMatch) {
    return `${gbMatch[1]}_***`;
  }

  if (trimmed.startsWith("crsr_")) {
    const tail = trimmed.length > 12 ? trimmed.slice(-4) : "";
    return tail ? `crsr_***${tail}` : "crsr_***";
  }

  if (trimmed.startsWith("whsec_")) {
    return "whsec_***";
  }

  if (trimmed.length >= 12) {
    return `${trimmed.slice(0, 4)}***${trimmed.slice(-2)}`;
  }

  return "***";
}

function saveClientTokenFile(
  token: string,
  filePath: string,
  meta?: {
    tokenId: string;
    name: string;
    scopes: TokenScope[];
    createdAt: string;
  },
): void {
  assertNotForbiddenSecretPath(filePath);
  if (filePath.toLowerCase().endsWith(".json")) {
    const payload = {
      version: 1,
      tokenId: meta?.tokenId ?? null,
      name: meta?.name ?? "local-default",
      scopes: meta?.scopes ?? [...DEFAULT_LOCAL_SCOPES],
      token: token.trim(),
      createdAt: meta?.createdAt ?? new Date().toISOString(),
    };
    writePrivateFileAtomic(filePath, `${JSON.stringify(payload, null, 2)}\n`);
    return;
  }
  writePrivateFileAtomic(filePath, `${token.trim()}\n`);
}

function isTokenRecordActive(
  record: PublicTokenRecord,
  nowMs = Date.now(),
): boolean {
  if (record.revokedAt) return false;
  if (record.expiresAt && Date.parse(record.expiresAt) <= nowMs) return false;
  return true;
}

function resolveDefaultCliEntryPath(): string {
  try {
    const currentFile = fileURLToPath(import.meta.url);
    // dist/cli/init.js -> ../../bin/cli.js (also works for src/cli/init.ts)
    return path.resolve(path.dirname(currentFile), "..", "..", "bin", "cli.js");
  } catch {
    return path.resolve("bin", "cli.js");
  }
}

// ---------------------------------------------------------------------------
// Zero-dep CLI Argument Parsing
// ---------------------------------------------------------------------------

interface ParsedArgs {
  positionals: string[];
  flags: Map<string, string | boolean>;
  multiFlags: Map<string, string[]>;
}

function parseCliArgs(
  argv: readonly string[],
  booleanFlags: ReadonlySet<string>,
): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();
  const multiFlags = new Map<string, string[]>();

  let afterDoubleDash = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (afterDoubleDash) {
      positionals.push(arg);
      continue;
    }
    if (arg === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (arg === "-h" || arg === "--help") {
      flags.set("help", true);
      continue;
    }
    if (arg.startsWith("--")) {
      const body = arg.slice(2);
      const eqIdx = body.indexOf("=");
      if (eqIdx !== -1) {
        const key = body.slice(0, eqIdx).trim();
        const val = body.slice(eqIdx + 1);
        if (booleanFlags.has(key)) {
          flags.set(key, val !== "false" && val !== "0");
        } else {
          flags.set(key, val);
          const list = multiFlags.get(key) ?? [];
          list.push(val);
          multiFlags.set(key, list);
        }
        continue;
      }

      const key = body.trim();
      if (booleanFlags.has(key)) {
        flags.set(key, true);
        continue;
      }
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) {
        throw new AppError(
          400,
          "api/bad-request",
          `Flag '--${key}' requires a value.`,
        );
      }
      i += 1;
      flags.set(key, next);
      const list = multiFlags.get(key) ?? [];
      list.push(next);
      multiFlags.set(key, list);
      continue;
    }

    positionals.push(arg);
  }

  return { positionals, flags, multiFlags };
}

function getStringFlag(
  parsed: ParsedArgs,
  ...names: string[]
): string | undefined {
  for (const name of names) {
    const val = parsed.flags.get(name);
    if (typeof val === "string") return val;
  }
  return undefined;
}

function getBoolFlag(parsed: ParsedArgs, ...names: string[]): boolean {
  for (const name of names) {
    if (parsed.flags.get(name) === true) return true;
  }
  return false;
}

function parsePositiveInt(
  raw: string | undefined,
  flagName: string,
  min: number,
  max: number,
): number | undefined {
  if (raw === undefined) return undefined;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new AppError(
      400,
      "api/bad-request",
      `Flag '--${flagName}' must be an integer between ${min} and ${max}.`,
    );
  }
  return num;
}

function parseCsvList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

// ---------------------------------------------------------------------------
// 1. Client MCP Config Generation & Safe Merging (`init`)
// ---------------------------------------------------------------------------

export function normalizeClientName(raw: string): SupportedClient {
  const cleaned = raw.trim().toLowerCase();
  switch (cleaned) {
    case "antigravity":
    case "agy":
    case "google-antigravity":
      return "antigravity";
    case "claude":
    case "claude-code":
    case "claudecode":
      return "claude";
    case "codex":
    case "openai-codex":
      return "codex";
    case "cursor":
      return "cursor";
    case "vscode":
    case "vs-code":
    case "code":
      return "vscode";
    default:
      throw new AppError(
        400,
        "api/bad-request",
        `Unsupported client '${raw}'. Expected one of: antigravity, claude, codex, cursor, vscode.`,
      );
  }
}

export function resolveClientConfigPath(
  client: SupportedClient,
  options?: PathResolveOptions,
): string {
  const homeDir = options?.homeDir ?? os.homedir();
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;

  switch (client) {
    case "antigravity":
      return path.join(homeDir, ".gemini", "antigravity", "mcp_config.json");
    case "claude":
      return path.join(homeDir, ".claude.json");
    case "codex":
      return path.join(homeDir, ".codex", "config.toml");
    case "cursor":
      return path.join(homeDir, ".cursor", "mcp.json");
    case "vscode":
      if (platform === "darwin") {
        return path.join(
          homeDir,
          "Library",
          "Application Support",
          "Code",
          "User",
          "mcp.json",
        );
      }
      if (platform === "win32") {
        const appData =
          env.APPDATA && env.APPDATA.trim()
            ? env.APPDATA.trim()
            : path.join(homeDir, "AppData", "Roaming");
        return path.join(appData, "Code", "User", "mcp.json");
      }
      return path.join(
        env.XDG_CONFIG_HOME?.trim() || path.join(homeDir, ".config"),
        "Code",
        "User",
        "mcp.json",
      );
  }
}

export interface BuildClientMcpConfigOptions {
  client: SupportedClient;
  transport?: McpTransportMode;
  command?: string;
  args?: string[];
  local?: boolean;
  host?: string;
  port?: number;
  startupTimeoutSec?: number;
  toolTimeoutSec?: number;
  configPathOverride?: string;
  pathOptions?: PathResolveOptions;
}

export interface ClientMcpSnippet {
  client: SupportedClient;
  transport: McpTransportMode;
  format: "json" | "toml";
  targetPath: string;
  serverName: "grokbot-link";
  cliOneLiner: string | null;
  snippetText: string;
  entry: Record<string, unknown>;
  containerKey?: "mcpServers" | "servers";
  notes: string[];
}

function tomlQuote(value: string): string {
  return JSON.stringify(value);
}

export function buildClientMcpConfig(
  options: BuildClientMcpConfigOptions,
): ClientMcpSnippet {
  const client = options.client;
  const transport: McpTransportMode = options.transport ?? "stdio";
  const host = options.host ?? DEFAULT_CONFIG.host;
  const port = options.port ?? DEFAULT_CONFIG.port;
  const mcpUrl = `http://${host}:${port}/mcp`;
  const startupTimeoutSec =
    options.startupTimeoutSec ?? DEFAULT_CODEX_STARTUP_TIMEOUT_SEC;
  const toolTimeoutSec =
    options.toolTimeoutSec ?? DEFAULT_CODEX_TOOL_TIMEOUT_SEC;

  const command = options.command
    ? options.command
    : options.local
      ? process.execPath
      : "npx";
  const args = options.args
    ? [...options.args]
    : options.local
      ? [resolveDefaultCliEntryPath(), "mcp"]
      : ["-y", "grokbot-link", "mcp"];

  const targetPath = options.configPathOverride
    ? path.resolve(options.configPathOverride)
    : resolveClientConfigPath(client, options.pathOptions);

  const stdioCommandSuffix = [command, ...args].join(" ");
  const notes: string[] = [];

  if (client === "codex") {
    const lines: string[] = ["[mcp_servers.grokbot-link]"];
    let entry: Record<string, unknown>;
    if (transport === "http") {
      entry = {
        url: mcpUrl,
        bearer_token_env_var: "GROKBOT_LINK_TOKEN",
        startup_timeout_sec: startupTimeoutSec,
        tool_timeout_sec: toolTimeoutSec,
      };
      lines.push(`url = ${tomlQuote(mcpUrl)}`);
      lines.push(`bearer_token_env_var = "GROKBOT_LINK_TOKEN"`);
      lines.push(`startup_timeout_sec = ${startupTimeoutSec}`);
      lines.push(`tool_timeout_sec = ${toolTimeoutSec}`);
      notes.push(
        "Start the local daemon via `grokbot-link serve` and export GROKBOT_LINK_TOKEN from ~/.grokbot-link/cli-token.txt.",
      );
    } else {
      entry = {
        command,
        args,
        startup_timeout_sec: startupTimeoutSec,
        tool_timeout_sec: toolTimeoutSec,
      };
      lines.push(`command = ${tomlQuote(command)}`);
      lines.push(`args = [${args.map(tomlQuote).join(", ")}]`);
      lines.push(`startup_timeout_sec = ${startupTimeoutSec}`);
      lines.push(`tool_timeout_sec = ${toolTimeoutSec}`);
      notes.push(
        "stdio mode auto-discovers ~/.grokbot-link/api-endpoint.json and ~/.grokbot-link/cli-token.txt with zero secrets in config.toml.",
      );
    }

    return {
      client,
      transport,
      format: "toml",
      targetPath,
      serverName: "grokbot-link",
      cliOneLiner:
        transport === "stdio"
          ? `codex mcp add grokbot-link -- ${stdioCommandSuffix}`
          : null,
      snippetText: `${lines.join("\n")}\n`,
      entry,
      notes,
    };
  }

  let entry: Record<string, unknown>;
  let containerKey: "mcpServers" | "servers" = "mcpServers";
  let cliOneLiner: string | null = null;

  if (client === "antigravity") {
    cliOneLiner =
      transport === "stdio"
        ? `agy mcp add grokbot-link -- ${stdioCommandSuffix}`
        : null;
    entry =
      transport === "http"
        ? {
            serverUrl: mcpUrl,
            headers: {
              Authorization: "Bearer ${GROKBOT_LINK_TOKEN}",
            },
          }
        : {
            command,
            args,
          };
  } else if (client === "claude") {
    cliOneLiner =
      transport === "stdio"
        ? `claude mcp add grokbot-link --scope user -- ${stdioCommandSuffix}`
        : `claude mcp add --transport http --scope user grokbot-link ${mcpUrl}`;
    entry =
      transport === "http"
        ? {
            type: "http",
            url: mcpUrl,
            headers: {
              Authorization: "Bearer ${GROKBOT_LINK_TOKEN}",
            },
          }
        : {
            type: "stdio",
            command,
            args,
          };
  } else if (client === "cursor") {
    entry =
      transport === "http"
        ? {
            type: "http",
            url: mcpUrl,
            headers: {
              Authorization: "Bearer ${env:GROKBOT_LINK_TOKEN}",
            },
          }
        : {
            type: "stdio",
            command,
            args,
          };
  } else {
    // vscode
    containerKey = "servers";
    entry =
      transport === "http"
        ? {
            type: "http",
            url: mcpUrl,
            headers: {
              Authorization: "Bearer ${env:GROKBOT_LINK_TOKEN}",
            },
          }
        : {
            type: "stdio",
            command,
            args,
          };
  }

  if (transport === "http") {
    notes.push(
      `Start the local control plane with \`grokbot-link serve\` and export GROKBOT_LINK_TOKEN from your 0600 cli-token.txt file.`,
    );
  } else {
    notes.push(
      "stdio mode auto-discovers ~/.grokbot-link/api-endpoint.json and ~/.grokbot-link/cli-token.txt (no raw token stored in client config).",
    );
  }

  const doc = {
    [containerKey]: {
      "grokbot-link": entry,
    },
  };

  return {
    client,
    transport,
    format: "json",
    targetPath,
    serverName: "grokbot-link",
    cliOneLiner,
    snippetText: `${JSON.stringify(doc, null, 2)}\n`,
    entry,
    containerKey,
    notes,
  };
}

/**
 * Safely merges a single `grokbot-link` MCP server entry into an existing
 * JSON client config without modifying or deleting any other servers or keys.
 */
export function mergeJsonMcpConfig(
  existingText: string | null,
  containerKey: "mcpServers" | "servers",
  serverName: string,
  entry: Record<string, unknown>,
): string {
  let root: Record<string, unknown> = {};
  if (existingText !== null && existingText.trim().length > 0) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(existingText);
    } catch {
      throw new AppError(
        400,
        "api/invalid-json",
        "Existing client JSON config is malformed. Fix it manually before running `init --write`.",
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new AppError(
        400,
        "api/bad-request",
        "Existing client JSON config root must be a JSON object.",
      );
    }
    root = { ...(parsed as Record<string, unknown>) };
  }

  const rawContainer = root[containerKey];
  if (
    rawContainer !== undefined &&
    (rawContainer === null ||
      typeof rawContainer !== "object" ||
      Array.isArray(rawContainer))
  ) {
    throw new AppError(
      400,
      "api/bad-request",
      `Existing '${containerKey}' field in client JSON config is not an object.`,
    );
  }

  const servers: Record<string, unknown> = rawContainer
    ? { ...(rawContainer as Record<string, unknown>) }
    : {};
  servers[serverName] = entry;
  root[containerKey] = servers;
  return `${JSON.stringify(root, null, 2)}\n`;
}

/**
 * Safely inserts or replaces ONLY the `[mcp_servers.grokbot-link]` section in
 * Codex's `config.toml`, preserving all unrelated sections and comments.
 */
export function mergeCodexTomlConfig(
  existingText: string | null,
  sectionText: string,
): string {
  const cleanSection = `${sectionText.trimEnd()}\n`;
  if (!existingText || existingText.trim().length === 0) {
    return cleanSection;
  }

  const lines = existingText.split(/\r?\n/);
  const headerPattern =
    /^\s*\[\s*mcp_servers\.(?:grokbot-link|"grokbot-link"|'grokbot-link')\s*\]\s*(?:#.*)?$/;
  const anyTableHeader = /^\s*\[/;

  let startIdx = -1;
  let endIdx = lines.length;
  for (let i = 0; i < lines.length; i += 1) {
    if (startIdx === -1) {
      if (headerPattern.test(lines[i])) {
        startIdx = i;
      }
    } else if (anyTableHeader.test(lines[i])) {
      endIdx = i;
      break;
    }
  }

  if (startIdx !== -1) {
    const before = lines.slice(0, startIdx);
    const after = lines.slice(endIdx);
    const sectionLines = cleanSection.trimEnd().split("\n");
    const merged = [
      ...before,
      ...sectionLines,
      ...(after.length > 0 && after[0].trim() !== "" ? [""] : []),
      ...after,
    ];
    return `${merged.join("\n").replace(/\n{3,}$/g, "\n")}\n`;
  }

  const trimmedExisting = existingText.replace(/\s+$/, "");
  return `${trimmedExisting}\n\n${cleanSection}`;
}

function writeClientConfigAtomic(targetPath: string, content: string): void {
  assertNotForbiddenSecretPath(targetPath);
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.${process.pid}.${Date.now()}.tmp`,
  );
  try {
    let mode = 0o600;
    if (fs.existsSync(targetPath)) {
      try {
        mode = fs.statSync(targetPath).mode & 0o777;
      } catch {
        mode = 0o600;
      }
    }
    fs.writeFileSync(tmpPath, content, { mode });
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup errors
    }
    throw err;
  }
}

export interface InitTokenSummary {
  status: "created" | "existing" | "skipped";
  keyId?: string;
  name?: string;
  scopes?: TokenScope[];
  maskedToken?: string;
  tokenFile: string;
  tokensStoreFile: string;
  permissions: "0600";
  activeTokenCount: number;
}

export interface InitResult {
  ok: true;
  linkHome: string;
  configFile: string;
  dropboxDir: string;
  token: InitTokenSummary;
  written: boolean;
  clients: Array<ClientMcpSnippet & { wroteFile: boolean }>;
}

function printInitHelp(io: ResolvedIo): void {
  io.out(
    [
      "Usage: grokbot-link init [options]",
      "",
      "Bootstrap ~/.grokbot-link (0700/0600), generate an initial scoped gb_live_ Bearer",
      "token saved to 0600 cli-token.txt (never printed raw), and output or merge MCP configs.",
      "",
      "Options:",
      "  --client <name>       Target client: antigravity | claude | codex | cursor | vscode | all",
      "  --write               Safely merge grokbot-link into the target client's config file",
      "  --transport <mode>    MCP transport: stdio (default) | http (Streamable HTTP /mcp)",
      "  --config-path <path>  Override target client config file path (requires single --client)",
      "  --local               Point stdio config to local Node + bin/cli.js instead of npx",
      "  --command <cmd>       Custom stdio executable (default: npx)",
      "  --port <port>         Control plane port for HTTP snippets (default: 17840)",
      "  --timeout <sec>       Codex tool_timeout_sec (default: 900)",
      "  --token-name <name>   Label for initial token (default: local-default)",
      "  --scopes <csv>        Token scopes (default: read,message,event:ingest,memory:write)",
      "  --confirm-high-risk   Required when requesting approval or team:manage scopes",
      "  --rotate-token        Mint a fresh scoped token and update 0600 cli-token.txt",
      "  --no-token            Skip token bootstrap",
      "  --json                Output machine-readable JSON (never includes raw secrets)",
      "  -h, --help            Show this help message",
      "",
      "Examples:",
      "  grokbot-link init --client antigravity",
      "  grokbot-link init --client claude --write",
      "  grokbot-link init --client codex --transport http",
      "  grokbot-link init --client cursor --write",
    ].join("\n"),
  );
}

export async function runInitCli(
  argv: string[],
  cliIo?: CliIo,
): Promise<number> {
  const io = resolveIo(cliIo);
  try {
    const parsed = parseCliArgs(
      argv,
      new Set([
        "help",
        "write",
        "local",
        "confirm-high-risk",
        "rotate-token",
        "no-token",
        "json",
      ]),
    );

    if (getBoolFlag(parsed, "help")) {
      printInitHelp(io);
      return 0;
    }

    const jsonOutput = getBoolFlag(parsed, "json");
    const shouldWrite = getBoolFlag(parsed, "write");
    const useLocal = getBoolFlag(parsed, "local");
    const confirmHighRisk = getBoolFlag(parsed, "confirm-high-risk");
    const rotateToken = getBoolFlag(parsed, "rotate-token");
    const skipToken = getBoolFlag(parsed, "no-token");

    const rawClient = getStringFlag(parsed, "client") ?? parsed.positionals[0];
    const configPathOverride = getStringFlag(parsed, "config-path");
    const commandOverride = getStringFlag(parsed, "command");
    const rawTransport = (
      getStringFlag(parsed, "transport") ?? "stdio"
    ).toLowerCase();
    if (rawTransport !== "stdio" && rawTransport !== "http") {
      throw new AppError(
        400,
        "api/bad-request",
        `Invalid --transport '${rawTransport}'. Expected 'stdio' or 'http'.`,
      );
    }
    const transport: McpTransportMode = rawTransport;

    const clientList: SupportedClient[] =
      !rawClient || rawClient.trim().toLowerCase() === "all"
        ? ["antigravity", "claude", "codex", "cursor"]
        : [normalizeClientName(rawClient)];

    if (configPathOverride && clientList.length > 1) {
      throw new AppError(
        400,
        "api/bad-request",
        "Flag '--config-path' requires a single specific '--client'.",
      );
    }

    if (shouldWrite && (!rawClient || rawClient.trim().toLowerCase() === "all")) {
      throw new AppError(
        400,
        "api/bad-request",
        "Flag '--write' requires an explicit '--client' (antigravity | claude | codex | cursor | vscode).",
      );
    }

    const paths = resolveAllPaths(io.pathOptions);
    ensurePrivateDir(paths.linkHome);
    ensurePrivateDir(path.join(paths.dropboxDir, "runs"));
    ensurePrivateDir(paths.memoryDir);
    ensurePrivateDir(paths.eventsDir);
    ensurePrivateDir(paths.uploadsDir);

    const existingConfig = loadConfig(io.pathOptions);
    const portFlag = parsePositiveInt(
      getStringFlag(parsed, "port"),
      "port",
      1,
      65535,
    );
    const effectivePort = portFlag ?? existingConfig.port;
    const toolTimeoutSec =
      parsePositiveInt(getStringFlag(parsed, "timeout"), "timeout", 30, 3600) ??
      DEFAULT_CODEX_TOOL_TIMEOUT_SEC;

    if (!fs.existsSync(paths.configFile) || portFlag !== undefined) {
      saveConfig(
        {
          ...existingConfig,
          port: effectivePort,
        },
        io.pathOptions,
      );
    }

    // Bootstrap scoped gb_live_ Bearer token (stored 0600, NEVER printed raw)
    const tokenFile = resolveClientTokenFilePath(io.pathOptions);
    const auth = new TokenAuthManager({ tokensFilePath: paths.tokensFile });
    const tokenName = (
      getStringFlag(parsed, "token-name") ?? "local-default"
    ).trim();
    const rawScopes = parseCsvList(getStringFlag(parsed, "scopes"));
    const requestedScopes =
      rawScopes.length > 0 ? normalizeScopes(rawScopes) : undefined;

    let tokenSummary: InitTokenSummary;
    if (skipToken) {
      const activeCount = auth
        .listTokens()
        .filter((t) => isTokenRecordActive(t)).length;
      tokenSummary = {
        status: "skipped",
        tokenFile,
        tokensStoreFile: paths.tokensFile,
        permissions: "0600",
        activeTokenCount: activeCount,
      };
    } else {
      const activeTokens = auth
        .listTokens()
        .filter((t) => isTokenRecordActive(t));
      const needsCreate = rotateToken || activeTokens.length === 0;

      if (needsCreate) {
        const scopesToMint = requestedScopes ?? [...DEFAULT_LOCAL_SCOPES];
        const created = auth.createToken({
          name: tokenName,
          scopes: scopesToMint,
          targetScope: "all_public",
          confirmHighRisk,
        });
        saveClientTokenFile(created.token, tokenFile, {
          tokenId: created.record.keyId,
          name: created.record.name,
          scopes: created.record.scopes,
          createdAt: created.record.createdAt,
        });
        const newActiveCount = auth
          .listTokens()
          .filter((t) => isTokenRecordActive(t)).length;
        tokenSummary = {
          status: "created",
          keyId: created.record.keyId,
          name: created.record.name,
          scopes: created.record.scopes,
          maskedToken: maskSecret(created.token),
          tokenFile,
          tokensStoreFile: paths.tokensFile,
          permissions: "0600",
          activeTokenCount: newActiveCount,
        };
      } else {
        const latest = activeTokens[activeTokens.length - 1];
        tokenSummary = {
          status: "existing",
          keyId: latest.keyId,
          name: latest.name,
          scopes: latest.scopes,
          maskedToken: `gb_live_${latest.keyId}_***`,
          tokenFile,
          tokensStoreFile: paths.tokensFile,
          permissions: "0600",
          activeTokenCount: activeTokens.length,
        };
      }
    }

    // Build (and optionally write) MCP client snippets
    const clientsResult: Array<ClientMcpSnippet & { wroteFile: boolean }> = [];
    for (const client of clientList) {
      const snippet = buildClientMcpConfig({
        client,
        transport,
        local: useLocal,
        command: commandOverride,
        host: existingConfig.host,
        port: effectivePort,
        toolTimeoutSec,
        configPathOverride,
        pathOptions: io.pathOptions,
      });

      let wroteFile = false;
      if (shouldWrite) {
        assertNotForbiddenSecretPath(snippet.targetPath);
        const existingContent = fs.existsSync(snippet.targetPath)
          ? fs.readFileSync(snippet.targetPath, "utf8")
          : null;

        const merged =
          snippet.format === "toml"
            ? mergeCodexTomlConfig(existingContent, snippet.snippetText)
            : mergeJsonMcpConfig(
                existingContent,
                snippet.containerKey ?? "mcpServers",
                snippet.serverName,
                snippet.entry,
              );

        writeClientConfigAtomic(snippet.targetPath, merged);
        wroteFile = true;
      }

      clientsResult.push({
        ...snippet,
        wroteFile,
      });
    }

    const result: InitResult = {
      ok: true,
      linkHome: paths.linkHome,
      configFile: paths.configFile,
      dropboxDir: paths.dropboxDir,
      token: tokenSummary,
      written: shouldWrite,
      clients: clientsResult,
    };

    if (jsonOutput) {
      io.out(JSON.stringify(result, null, 2));
      return 0;
    }

    io.out("grokbot-link init");
    io.out("");
    io.out(`  Home dir     ${paths.linkHome} (0700)`);
    io.out(`  Config       ${paths.configFile} (0600)`);
    io.out(`  Dropbox      ${path.join(paths.dropboxDir, "runs")}`);
    if (tokenSummary.status === "created") {
      io.out(
        `  Token        created ${tokenSummary.maskedToken} [${tokenSummary.scopes?.join(", ")}]`,
      );
      io.out(`  Token file   ${tokenSummary.tokenFile} (0600, raw secret never printed)`);
    } else if (tokenSummary.status === "existing") {
      io.out(
        `  Token        reusing active ${tokenSummary.maskedToken} (${tokenSummary.activeTokenCount} active; pass --rotate-token to mint a new one)`,
      );
      io.out(`  Token store  ${tokenSummary.tokensStoreFile} (0600)`);
    } else {
      io.out("  Token        skipped (--no-token)");
    }

    for (const item of clientsResult) {
      io.out("");
      io.out(
        `── ${item.client.toUpperCase()} (${item.transport}) ${item.wroteFile ? "[MERGED]" : "[COPY-PASTE]"} ──`,
      );
      io.out(`Target file: ${item.targetPath}`);
      if (item.cliOneLiner) {
        io.out(`Quick CLI:   ${item.cliOneLiner}`);
      }
      io.out("");
      io.out(item.snippetText.trimEnd());
      for (const note of item.notes) {
        io.out(`Note: ${note}`);
      }
      if (!item.wroteFile) {
        io.out(
          `Tip:  Re-run with \`--client ${item.client} --write\` to safely merge this entry automatically.`,
        );
      }
    }

    return 0;
  } catch (err) {
    io.err(`Error: ${sanitizeErrorMessage(err)}`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// 2. Scoped Bearer Token Management (`token`)
// ---------------------------------------------------------------------------

function printTokenHelp(io: ResolvedIo): void {
  io.out(
    [
      "Usage: grokbot-link token <create|list|revoke> [options]",
      "",
      "Manage scrypt-hashed scoped Bearer tokens stored in 0600 ~/.grokbot-link/api-tokens.json.",
      "Raw Bearer secrets are written only to 0600 files and are NEVER printed to stdout.",
      "",
      "Subcommands:",
      "  create [name]         Mint a new scoped gb_live_ token and save it to a 0600 file",
      "    --name <name>           Token label (default: client)",
      "    --scopes <csv>          read,message,event:ingest,memory:write,approval,team:manage",
      "    --target-scope <mode>   all_public (default) | selected",
      "    --bot-ids <csv>         Allowed bot IDs (for --target-scope selected)",
      "    --group-ids <csv>       Allowed group IDs (for --target-scope selected)",
      "    --private-bot-ids <csv> Private bot IDs (requires --confirm-private)",
      "    --confirm-high-risk     Required for approval or team:manage scopes",
      "    --confirm-private       Required when granting --private-bot-ids",
      "    --expires-days <n>      Optional expiration in days (1..3650)",
      "    --rate-limit <n>        Requests per minute (1..10000)",
      "    --max-concurrent <n>    Max concurrent runs (1..128)",
      "    --out <path>            Write 0600 token file to custom path (.txt or .json)",
      "    --set-default           Also update ~/.grokbot-link/cli-token.txt (0600)",
      "    --json                  Machine-readable output (masked token only)",
      "",
      "  list [--active-only] [--json]",
      "                        List all tokens with status, scopes, and keyId (no hashes/secrets)",
      "",
      "  revoke <keyId> [--json]",
      "                        Revoke an active token by its 8-hex keyId",
    ].join("\n"),
  );
}

function normalizeKeyIdInput(raw: string): string {
  const trimmed = raw.trim();
  const match = /^gb_live_([a-f0-9]{8})(?:_.*)?$/i.exec(trimmed);
  if (match) {
    return match[1].toLowerCase();
  }
  return trimmed.toLowerCase();
}

export async function runTokenCli(
  argv: string[],
  cliIo?: CliIo,
): Promise<number> {
  const io = resolveIo(cliIo);
  try {
    const sub = argv[0];
    if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
      printTokenHelp(io);
      return 0;
    }

    const rest = argv.slice(1);
    const paths = resolveAllPaths(io.pathOptions);
    const auth = new TokenAuthManager({ tokensFilePath: paths.tokensFile });

    if (sub === "create") {
      const parsed = parseCliArgs(
        rest,
        new Set([
          "help",
          "confirm-high-risk",
          "confirm-private",
          "set-default",
          "json",
        ]),
      );
      if (getBoolFlag(parsed, "help")) {
        printTokenHelp(io);
        return 0;
      }

      const name = (
        getStringFlag(parsed, "name") ??
        parsed.positionals[0] ??
        "client"
      ).trim();
      const rawScopes = parseCsvList(getStringFlag(parsed, "scopes"));
      const scopes =
        rawScopes.length > 0
          ? normalizeScopes(rawScopes)
          : [...DEFAULT_LOCAL_SCOPES];
      const rawTargetScope = (
        getStringFlag(parsed, "target-scope") ?? "all_public"
      ).trim();
      if (rawTargetScope !== "all_public" && rawTargetScope !== "selected") {
        throw new AppError(
          400,
          "api/bad-request",
          `Invalid --target-scope '${rawTargetScope}'. Expected 'all_public' or 'selected'.`,
        );
      }
      const targetScope: TargetScopeMode = rawTargetScope;

      const botIds = parseCsvList(getStringFlag(parsed, "bot-ids"));
      const groupIds = parseCsvList(getStringFlag(parsed, "group-ids"));
      const privateBotIds = parseCsvList(
        getStringFlag(parsed, "private-bot-ids"),
      );
      const confirmHighRisk = getBoolFlag(parsed, "confirm-high-risk");
      const confirmPrivate = getBoolFlag(parsed, "confirm-private");
      const setDefault = getBoolFlag(parsed, "set-default");
      const jsonOutput = getBoolFlag(parsed, "json");

      const expiresInDays = parsePositiveInt(
        getStringFlag(parsed, "expires-days"),
        "expires-days",
        1,
        3650,
      );
      const rateLimitPerMinute = parsePositiveInt(
        getStringFlag(parsed, "rate-limit"),
        "rate-limit",
        1,
        10000,
      );
      const maxConcurrentRuns = parsePositiveInt(
        getStringFlag(parsed, "max-concurrent"),
        "max-concurrent",
        1,
        128,
      );

      const outFlag = getStringFlag(parsed, "out");
      const defaultTokenFile = resolveClientTokenFilePath(io.pathOptions);
      if (outFlag) {
        assertNotForbiddenSecretPath(path.resolve(outFlag));
      }

      const created = auth.createToken({
        name,
        scopes,
        targetScope,
        botIds,
        groupIds,
        privateBotIds,
        confirmHighRisk,
        confirmPrivate,
        expiresInDays: expiresInDays ?? null,
        rateLimitPerMinute,
        maxConcurrentRuns,
      });

      const savedTo = outFlag
        ? path.resolve(outFlag)
        : setDefault || !fs.existsSync(defaultTokenFile)
          ? defaultTokenFile
          : path.join(
              paths.linkHome,
              "client-tokens",
              `${created.record.keyId}.txt`,
            );

      saveClientTokenFile(created.token, savedTo, {
        tokenId: created.record.keyId,
        name: created.record.name,
        scopes: created.record.scopes,
        createdAt: created.record.createdAt,
      });

      if (setDefault && savedTo !== defaultTokenFile) {
        saveClientTokenFile(created.token, defaultTokenFile, {
          tokenId: created.record.keyId,
          name: created.record.name,
          scopes: created.record.scopes,
          createdAt: created.record.createdAt,
        });
      }

      const summary = {
        ok: true,
        keyId: created.record.keyId,
        name: created.record.name,
        scopes: created.record.scopes,
        highRisk: created.record.scopes.some((s) => HIGH_RISK_SCOPES.has(s)),
        targetScope: created.record.targetScope,
        maskedToken: maskSecret(created.token),
        savedTo,
        defaultTokenFile:
          setDefault || savedTo === defaultTokenFile ? defaultTokenFile : null,
        tokensStoreFile: paths.tokensFile,
        permissions: "0600",
        createdAt: created.record.createdAt,
        expiresAt: created.record.expiresAt,
      };

      if (jsonOutput) {
        io.out(JSON.stringify(summary, null, 2));
      } else {
        io.out(`Created scoped token ${summary.maskedToken} (keyId: ${summary.keyId})`);
        io.out(`  Name:         ${summary.name}`);
        io.out(`  Scopes:       ${summary.scopes.join(", ")}`);
        io.out(`  Target scope: ${summary.targetScope}`);
        io.out(`  Saved to:     ${summary.savedTo} (0600, raw token never printed)`);
        if (summary.expiresAt) {
          io.out(`  Expires at:   ${summary.expiresAt}`);
        }
      }
      return 0;
    }

    if (sub === "list" || sub === "ls") {
      const parsed = parseCliArgs(
        rest,
        new Set(["help", "active-only", "json"]),
      );
      if (getBoolFlag(parsed, "help")) {
        printTokenHelp(io);
        return 0;
      }
      const activeOnly = getBoolFlag(parsed, "active-only");
      const jsonOutput = getBoolFlag(parsed, "json");
      const nowMs = Date.now();

      const items = auth
        .listTokens()
        .map((record) => {
          const status = record.revokedAt
            ? "revoked"
            : record.expiresAt && Date.parse(record.expiresAt) <= nowMs
              ? "expired"
              : "active";
          return {
            keyId: record.keyId,
            maskedToken: `gb_live_${record.keyId}_***`,
            name: record.name,
            status,
            scopes: record.scopes,
            targetScope: record.targetScope,
            createdAt: record.createdAt,
            expiresAt: record.expiresAt,
            revokedAt: record.revokedAt,
          };
        })
        .filter((item) => (!activeOnly ? true : item.status === "active"));

      if (jsonOutput) {
        io.out(
          JSON.stringify(
            {
              ok: true,
              tokensStoreFile: paths.tokensFile,
              availableScopes: ALL_TOKEN_SCOPES,
              total: items.length,
              tokens: items,
            },
            null,
            2,
          ),
        );
        return 0;
      }

      if (items.length === 0) {
        io.out(
          "No API tokens found. Run `grokbot-link init` or `grokbot-link token create`.",
        );
        return 0;
      }

      io.out(
        `KEY_ID    STATUS   NAME                  SCOPES`,
      );
      for (const item of items) {
        const keyCol = item.keyId.padEnd(9);
        const statusCol = item.status.padEnd(8);
        const nameCol = item.name.slice(0, 20).padEnd(21);
        io.out(`${keyCol} ${statusCol} ${nameCol} ${item.scopes.join(",")}`);
      }
      return 0;
    }

    if (sub === "revoke" || sub === "rm" || sub === "delete") {
      const parsed = parseCliArgs(rest, new Set(["help", "json"]));
      if (getBoolFlag(parsed, "help")) {
        printTokenHelp(io);
        return 0;
      }
      const rawKeyId = getStringFlag(parsed, "key-id", "id") ?? parsed.positionals[0];
      if (!rawKeyId) {
        throw new AppError(
          400,
          "api/bad-request",
          "Token keyId is required. Usage: grokbot-link token revoke <keyId>",
        );
      }
      const keyId = normalizeKeyIdInput(rawKeyId);
      const revoked = auth.revokeToken(keyId);
      const jsonOutput = getBoolFlag(parsed, "json");

      if (!revoked) {
        if (jsonOutput) {
          io.out(
            JSON.stringify({ ok: false, keyId, error: "Token not found." }, null, 2),
          );
        } else {
          io.err(`Token '${keyId}' not found.`);
        }
        return 1;
      }

      if (jsonOutput) {
        io.out(JSON.stringify({ ok: true, keyId, revoked: true }, null, 2));
      } else {
        io.out(`Revoked token '${keyId}'.`);
      }
      return 0;
    }

    throw new AppError(
      400,
      "api/bad-request",
      `Unknown token subcommand '${sub}'. Expected: create, list, revoke.`,
    );
  } catch (err) {
    io.err(`Error: ${sanitizeErrorMessage(err)}`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// 3. Routine Webhook Alias Management & Validation (`webhook`)
// ---------------------------------------------------------------------------

const ALIAS_NAME_REGEX = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const CURSOR_WEBHOOK_HOST = "api2.cursor.sh";
const CURSOR_WEBHOOK_PATH_REGEX =
  /^\/automations\/webhook\/([A-Za-z0-9._-]+)\/?$/;
const CRSR_KEY_REGEX = /^crsr_[A-Za-z0-9._-]{8,}$/;
const WHSEC_KEY_REGEX = /^whsec_([A-Za-z0-9+/=_-]{16,})$/;

function isBlockedPrivateOrLoopbackHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host === "metadata.google.internal" ||
    host === "metadata"
  ) {
    return true;
  }

  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    const parts = host.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }

  if (ipVersion === 6) {
    if (host === "::1" || host === "::") return true;
    if (host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd")) {
      return true;
    }
    if (host.startsWith("::ffff:")) {
      const mapped = host.slice("::ffff:".length);
      return isBlockedPrivateOrLoopbackHost(mapped);
    }
    return false;
  }

  return false;
}

export interface WebhookValidationInput {
  alias: string;
  url: string;
  key: string;
  authMode?: WebhookAuthMode;
  callbackBaseUrl?: string;
  allowInsecureLocal?: boolean;
}

export interface WebhookValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  normalizedKey: string;
  normalizedAuthMode: WebhookAuthMode;
  extractedAutomationId?: string;
}

/**
 * Validates Grok Bot webhook configuration offline with strict anti-401 checks:
 * - Default Routine Webhooks (`authMode: "bearer"`) MUST use `crsr_...` sent as
 *   `Authorization: Bearer crsr_...` (explicitly rejecting mistaken `whsec_` keys!).
 * - Fail-closed HTTPS + anti-SSRF host checks on both webhook URL and callbackBaseUrl.
 */
export function validateWebhookConfig(
  input: WebhookValidationInput,
): WebhookValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  const alias = (input.alias ?? "").trim();
  if (!alias || !ALIAS_NAME_REGEX.test(alias)) {
    errors.push(
      "Alias must be 1-64 chars matching [A-Za-z0-9._-] and start with an alphanumeric character.",
    );
  }

  const authMode: WebhookAuthMode = input.authMode ?? "bearer";
  if (
    authMode !== "bearer" &&
    authMode !== "standard-webhooks" &&
    authMode !== "hmac-hex"
  ) {
    errors.push(
      `Unsupported authMode '${String(authMode)}'. Expected: bearer | standard-webhooks | hmac-hex.`,
    );
  }

  // Normalize accidental "Authorization: Bearer ..." or "Bearer ..." paste
  let normalizedKey = (input.key ?? "").trim();
  if (authMode === "bearer") {
    const authPrefixMatch =
      /^(?:authorization\s*:\s*)?bearer\s+(.+)$/i.exec(normalizedKey);
    if (authPrefixMatch) {
      normalizedKey = authPrefixMatch[1].trim();
      warnings.push(
        "Stripped leading 'Bearer ' prefix from --key; grokbot-link adds 'Authorization: Bearer <key>' automatically.",
      );
    }
  }

  // Validate URL
  let parsedUrl: URL | null = null;
  let extractedAutomationId: string | undefined;
  const rawUrl = (input.url ?? "").trim();
  if (!rawUrl) {
    errors.push("Webhook --url is required.");
  } else {
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      errors.push("Webhook --url is not a valid URL.");
    }
  }

  if (parsedUrl) {
    if (parsedUrl.username || parsedUrl.password) {
      errors.push("Webhook --url must not contain embedded username/password credentials.");
    }
    const isHttps = parsedUrl.protocol === "https:";
    const isHttp = parsedUrl.protocol === "http:";
    if (!isHttps && !(input.allowInsecureLocal && isHttp)) {
      errors.push(
        "Webhook --url must use https:// (fail-closed transport security).",
      );
    }
    if (
      !input.allowInsecureLocal &&
      isBlockedPrivateOrLoopbackHost(parsedUrl.hostname)
    ) {
      errors.push(
        "Webhook --url targets a private, loopback, or metadata address (SSRF protection).",
      );
    }

    const hostLower = parsedUrl.hostname.toLowerCase();
    if (hostLower === CURSOR_WEBHOOK_HOST) {
      const pathMatch = CURSOR_WEBHOOK_PATH_REGEX.exec(parsedUrl.pathname);
      if (!pathMatch) {
        errors.push(
          "Cursor Routine Webhook URL must match https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>.",
        );
      } else {
        extractedAutomationId = pathMatch[1];
      }
      if (authMode !== "bearer") {
        warnings.push(
          "api2.cursor.sh Routine Webhooks require authMode 'bearer' (Authorization: Bearer crsr_...); using another mode will return 401 Unauthorized.",
        );
      }
    } else if (authMode === "bearer" && !input.allowInsecureLocal) {
      warnings.push(
        `Webhook host '${parsedUrl.hostname}' is not '${CURSOR_WEBHOOK_HOST}'. Official Grok Bot Routine Webhooks use https://api2.cursor.sh/automations/webhook/<AUTOMATION_ID>.`,
      );
    }
  }

  // Validate key according to authMode
  if (!normalizedKey) {
    errors.push(
      "Webhook credential is required (--key crsr_... for Routine Webhooks).",
    );
  } else if (/[\r\n\t\s]/.test(normalizedKey)) {
    errors.push("Webhook key must not contain whitespace or control characters.");
  } else if (authMode === "bearer") {
    if (normalizedKey.startsWith("whsec_")) {
      errors.push(
        "Invalid Routine Webhook key: 'whsec_...' is a Standard Webhooks signing secret for Enterprise Inference Hooks, NOT a Grok Bot Routine trigger key (causes 401 Unauthorized on api2.cursor.sh). Copy the 'crsr_...' Key from Grok Bot Routine -> Webhook (sent as 'Authorization: Bearer crsr_...'), or pass '--auth-mode standard-webhooks' for Enterprise Inference Hooks.",
      );
    } else if (!CRSR_KEY_REGEX.test(normalizedKey)) {
      errors.push(
        "Invalid Routine Webhook key format. Official Grok Bot Routine Webhooks require a 'crsr_...' key (sent as 'Authorization: Bearer crsr_<key>', min 8 chars after 'crsr_').",
      );
    }
  } else if (authMode === "standard-webhooks") {
    const whMatch = WHSEC_KEY_REGEX.exec(normalizedKey);
    if (!whMatch) {
      errors.push(
        "Standard Webhooks signing secret must start with 'whsec_' followed by base64 key material.",
      );
    }
  } else if (authMode === "hmac-hex") {
    if (normalizedKey.length < 8) {
      errors.push("HMAC-SHA256 shared secret must be at least 8 characters long.");
    }
  }

  // Optional callbackBaseUrl validation
  if (input.callbackBaseUrl && input.callbackBaseUrl.trim().length > 0) {
    try {
      const cbUrl = new URL(input.callbackBaseUrl.trim());
      if (cbUrl.username || cbUrl.password) {
        errors.push("Callback base URL must not contain embedded credentials.");
      }
      if (
        cbUrl.protocol !== "https:" &&
        !(input.allowInsecureLocal && cbUrl.protocol === "http:")
      ) {
        errors.push(
          "Callback base URL (--callback-base-url) must use https://.",
        );
      }
      if (
        !input.allowInsecureLocal &&
        isBlockedPrivateOrLoopbackHost(cbUrl.hostname)
      ) {
        errors.push(
          "Callback base URL must be a public HTTPS relay (cloud Grok Bot sandboxes cannot reach 127.0.0.1).",
        );
      }
    } catch {
      errors.push("Invalid --callback-base-url URL.");
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    normalizedKey,
    normalizedAuthMode: authMode,
    ...(extractedAutomationId ? { extractedAutomationId } : {}),
  };
}

export interface SanitizedWebhookRecord {
  alias: string;
  url: string;
  authMode: WebhookAuthMode;
  maskedKey: string;
  botId?: string;
  botName?: string;
  automationId?: string;
  callbackBaseUrl?: string;
  attachDropbox?: boolean;
  description?: string;
  createdAt?: string;
  updatedAt?: string;
}

function sanitizeWebhookForOutput(
  entry: WebhookAliasConfig,
): SanitizedWebhookRecord {
  return {
    alias: entry.alias,
    url: entry.url,
    authMode: entry.authMode,
    maskedKey: maskSecret(entry.token),
    ...(entry.botId ? { botId: entry.botId } : {}),
    ...(entry.botName ? { botName: entry.botName } : {}),
    ...(entry.automationId ? { automationId: entry.automationId } : {}),
    ...(entry.callbackBaseUrl ? { callbackBaseUrl: entry.callbackBaseUrl } : {}),
    ...(entry.attachDropbox !== undefined
      ? { attachDropbox: entry.attachDropbox }
      : {}),
    ...(entry.description ? { description: entry.description } : {}),
    ...(entry.createdAt ? { createdAt: entry.createdAt } : {}),
    ...(entry.updatedAt ? { updatedAt: entry.updatedAt } : {}),
  };
}

function printWebhookHelp(io: ResolvedIo): void {
  io.out(
    [
      "Usage: grokbot-link webhook <add|list|validate|remove> [options]",
      "",
      "Manage official Grok Bot Routine Webhooks in 0600 ~/.grokbot-link/webhooks.json.",
      "Default Routine Webhooks use 'Authorization: Bearer crsr_<key>' (NO HMAC).",
      "Raw keys are never printed to stdout.",
      "",
      "Subcommands:",
      "  add <alias> --url <url> --key <crsr_...> [options]",
      "    --url <url>                Routine POST URL (https://api2.cursor.sh/automations/webhook/<ID>)",
      "    --key <crsr_...>           Routine key (aliases: --bearer-token, --token, --secret)",
      "    --auth-mode <mode>         bearer (default) | standard-webhooks | hmac-hex",
      "    --bot <name>               Associated Grok Bot display name (alias: --bot-name)",
      "    --bot-id <id>              Associated Grok Bot ID",
      "    --automation-id <id>       Override Routine automation ID (auto-parsed from URL)",
      "    --callback-base-url <url>  Optional public HTTPS callback relay base URL",
      "    --dropbox / --no-dropbox   Attach Local-Host Dropbox protocol note (default: true)",
      "    --description <text>       Optional human note",
      "    --json                     Machine-readable output (key always masked)",
      "",
      "  list [--json]                List configured aliases (keys always masked)",
      "  validate [alias] [--json]    Offline protocol & anti-401 check on saved aliases",
      "  remove <alias> [--json]      Delete a webhook alias (aliases: rm, delete)",
    ].join("\n"),
  );
}

export async function runWebhookCli(
  argv: string[],
  cliIo?: CliIo,
): Promise<number> {
  const io = resolveIo(cliIo);
  try {
    const sub = argv[0];
    if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
      printWebhookHelp(io);
      return 0;
    }

    const rest = argv.slice(1);
    const paths = resolveAllPaths(io.pathOptions);

    if (sub === "add" || sub === "set") {
      const parsed = parseCliArgs(
        rest,
        new Set([
          "help",
          "dropbox",
          "no-dropbox",
          "allow-insecure-local",
          "json",
        ]),
      );
      if (getBoolFlag(parsed, "help")) {
        printWebhookHelp(io);
        return 0;
      }

      const alias = (
        getStringFlag(parsed, "alias") ??
        parsed.positionals[0] ??
        ""
      ).trim();
      const url = (getStringFlag(parsed, "url") ?? "").trim();
      const rawKey = (
        getStringFlag(parsed, "key", "bearer-token", "token", "secret") ?? ""
      ).trim();
      const rawAuthMode = (
        getStringFlag(parsed, "auth-mode") ?? "bearer"
      ).trim() as WebhookAuthMode;
      const botName = getStringFlag(parsed, "bot", "bot-name");
      const botId = getStringFlag(parsed, "bot-id");
      const automationIdFlag = getStringFlag(parsed, "automation-id");
      const callbackBaseUrl = getStringFlag(parsed, "callback-base-url");
      const description = getStringFlag(parsed, "description");
      const allowInsecureLocal = getBoolFlag(parsed, "allow-insecure-local");
      const jsonOutput = getBoolFlag(parsed, "json");

      const attachDropbox = getBoolFlag(parsed, "no-dropbox")
        ? false
        : getBoolFlag(parsed, "dropbox")
          ? true
          : rawAuthMode === "bearer"
            ? true
            : undefined;

      const validation = validateWebhookConfig({
        alias,
        url,
        key: rawKey,
        authMode: rawAuthMode,
        callbackBaseUrl,
        allowInsecureLocal,
      });

      if (!validation.valid) {
        if (jsonOutput) {
          io.out(
            JSON.stringify(
              {
                ok: false,
                alias: alias || null,
                errors: validation.errors,
                warnings: validation.warnings,
              },
              null,
              2,
            ),
          );
        } else {
          for (const e of validation.errors) {
            io.err(`Error: ${e}`);
          }
          for (const w of validation.warnings) {
            io.err(`Warning: ${w}`);
          }
        }
        return 1;
      }

      const saved = upsertWebhookAlias(
        {
          alias,
          url,
          token: validation.normalizedKey,
          authMode: validation.normalizedAuthMode,
          ...(botId ? { botId } : {}),
          ...(botName ? { botName } : {}),
          ...(automationIdFlag || validation.extractedAutomationId
            ? {
                automationId:
                  automationIdFlag ?? validation.extractedAutomationId,
              }
            : {}),
          ...(callbackBaseUrl ? { callbackBaseUrl } : {}),
          ...(attachDropbox !== undefined ? { attachDropbox } : {}),
          ...(description ? { description } : {}),
        },
        io.pathOptions,
      );

      const safeRecord = sanitizeWebhookForOutput(saved);
      if (jsonOutput) {
        io.out(
          JSON.stringify(
            {
              ok: true,
              savedTo: paths.webhooksFile,
              permissions: "0600",
              webhook: safeRecord,
              warnings: validation.warnings,
            },
            null,
            2,
          ),
        );
      } else {
        io.out(
          `Saved webhook alias '${saved.alias}' (${saved.authMode} · ${maskSecret(saved.token)})`,
        );
        io.out(`  URL:     ${saved.url}`);
        if (saved.botName) io.out(`  Bot:     ${saved.botName}`);
        if (saved.automationId) {
          io.out(`  Routine: ${saved.automationId}`);
        }
        io.out(`  File:    ${paths.webhooksFile} (0600, raw key never printed)`);
        for (const w of validation.warnings) {
          io.out(`  Warning: ${w}`);
        }
      }
      return 0;
    }

    if (sub === "list" || sub === "ls") {
      const parsed = parseCliArgs(rest, new Set(["help", "json"]));
      if (getBoolFlag(parsed, "help")) {
        printWebhookHelp(io);
        return 0;
      }
      const jsonOutput = getBoolFlag(parsed, "json");
      const aliases = Object.values(loadWebhooks(io.pathOptions)).sort((a, b) =>
        a.alias.localeCompare(b.alias),
      );

      const sanitized = aliases.map((entry) => {
        const check = validateWebhookConfig({
          alias: entry.alias,
          url: entry.url,
          key: entry.token,
          authMode: entry.authMode,
          callbackBaseUrl: entry.callbackBaseUrl,
        });
        return {
          ...sanitizeWebhookForOutput(entry),
          valid: check.valid,
          errors: check.errors,
          warnings: check.warnings,
        };
      });

      if (jsonOutput) {
        io.out(
          JSON.stringify(
            {
              ok: true,
              webhooksFile: paths.webhooksFile,
              total: sanitized.length,
              webhooks: sanitized,
            },
            null,
            2,
          ),
        );
        return 0;
      }

      if (sanitized.length === 0) {
        io.out(
          "No webhook aliases configured. Add one with: grokbot-link webhook add <alias> --url <url> --key <crsr_...>",
        );
        return 0;
      }

      io.out("ALIAS              AUTH     KEY           BOT             URL");
      for (const item of sanitized) {
        const aliasCol = String(item.alias).slice(0, 17).padEnd(18);
        const authCol = String(item.authMode).slice(0, 7).padEnd(8);
        const keyCol = String(item.maskedKey).slice(0, 12).padEnd(13);
        const botCol = String(item.botName ?? "-").slice(0, 14).padEnd(15);
        io.out(`${aliasCol} ${authCol} ${keyCol} ${botCol} ${String(item.url)}`);
        for (const e of item.errors as string[]) {
          io.out(`  ! ${e}`);
        }
      }
      return 0;
    }

    if (sub === "validate" || sub === "check") {
      const parsed = parseCliArgs(rest, new Set(["help", "json"]));
      if (getBoolFlag(parsed, "help")) {
        printWebhookHelp(io);
        return 0;
      }
      const jsonOutput = getBoolFlag(parsed, "json");
      const targetAlias = parsed.positionals[0]?.trim();
      const all = loadWebhooks(io.pathOptions);

      const selected = targetAlias
        ? all[targetAlias]
          ? [all[targetAlias]]
          : []
        : Object.values(all).sort((a, b) => a.alias.localeCompare(b.alias));

      if (targetAlias && selected.length === 0) {
        const msg = `Webhook alias '${targetAlias}' not found.`;
        if (jsonOutput) {
          io.out(JSON.stringify({ ok: false, error: msg }, null, 2));
        } else {
          io.err(`Error: ${msg}`);
        }
        return 1;
      }

      const results = selected.map((entry) => {
        const check = validateWebhookConfig({
          alias: entry.alias,
          url: entry.url,
          key: entry.token,
          authMode: entry.authMode,
          callbackBaseUrl: entry.callbackBaseUrl,
        });
        return {
          alias: entry.alias,
          authMode: entry.authMode,
          maskedKey: maskSecret(entry.token),
          valid: check.valid,
          errors: check.errors,
          warnings: check.warnings,
        };
      });

      const allValid = results.every((r) => r.valid);
      if (jsonOutput) {
        io.out(
          JSON.stringify(
            {
              ok: allValid,
              checked: results.length,
              results,
            },
            null,
            2,
          ),
        );
      } else if (results.length === 0) {
        io.out("No webhook aliases configured to validate.");
      } else {
        for (const r of results) {
          const mark = r.valid ? "✓" : "✗";
          io.out(`  ${mark} ${r.alias} (${r.authMode} · ${r.maskedKey})`);
          for (const e of r.errors) io.out(`      ERROR: ${e}`);
          for (const w of r.warnings) io.out(`      WARN:  ${w}`);
        }
      }
      return allValid ? 0 : 1;
    }

    if (sub === "remove" || sub === "rm" || sub === "delete") {
      const parsed = parseCliArgs(rest, new Set(["help", "json"]));
      if (getBoolFlag(parsed, "help")) {
        printWebhookHelp(io);
        return 0;
      }
      const alias = (
        getStringFlag(parsed, "alias") ??
        parsed.positionals[0] ??
        ""
      ).trim();
      if (!alias) {
        throw new AppError(
          400,
          "api/bad-request",
          "Webhook alias is required. Usage: grokbot-link webhook remove <alias>",
        );
      }
      const removed = removeWebhookAlias(alias, io.pathOptions);
      const jsonOutput = getBoolFlag(parsed, "json");
      if (!removed) {
        if (jsonOutput) {
          io.out(
            JSON.stringify({ ok: false, alias, error: "Alias not found." }, null, 2),
          );
        } else {
          io.err(`Webhook alias '${alias}' not found.`);
        }
        return 1;
      }
      if (jsonOutput) {
        io.out(JSON.stringify({ ok: true, alias, removed: true }, null, 2));
      } else {
        io.out(`Removed webhook alias '${alias}'.`);
      }
      return 0;
    }

    throw new AppError(
      400,
      "api/bad-request",
      `Unknown webhook subcommand '${sub}'. Expected: add, list, validate, remove.`,
    );
  } catch (err) {
    io.err(`Error: ${sanitizeErrorMessage(err)}`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// 4. Background Daemon Service Templates & Status (`service`)
// ---------------------------------------------------------------------------

function escapeXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function systemdQuoteArg(arg: string): string {
  if (/^[A-Za-z0-9_./:@=-]+$/.test(arg)) {
    return arg;
  }
  return `"${arg.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

export interface ServiceTemplateOptions {
  platform?: ServicePlatform;
  label?: string;
  unitName?: string;
  host?: string;
  port?: number;
  openaiCompat?: boolean;
  nodePath?: string;
  cliPath?: string;
  linkHome?: string;
  logDir?: string;
  pathOptions?: PathResolveOptions;
}

export interface ServiceTemplateResult {
  platform: ServicePlatform;
  format: "launchd-plist" | "systemd-unit";
  labelOrUnit: string;
  suggestedPath: string;
  content: string;
  installCommands: string[];
  uninstallCommands: string[];
  zeroFocusStealing: true;
}

export function generateLaunchAgentPlist(
  options: ServiceTemplateOptions,
): ServiceTemplateResult {
  const pathOpts = options.pathOptions;
  const homeDir = pathOpts?.homeDir ?? os.homedir();
  const linkHome = options.linkHome ?? resolveLinkHomeDir(pathOpts);
  const logDir = options.logDir ?? path.join(linkHome, "logs");
  const label = (options.label ?? DEFAULT_LAUNCHD_LABEL).trim();
  const host = (options.host ?? DEFAULT_CONFIG.host).trim();
  const port = options.port ?? DEFAULT_CONFIG.port;
  const nodePath = options.nodePath ?? process.execPath;
  const cliPath = options.cliPath ?? resolveDefaultCliEntryPath();

  const suggestedPath = path.join(
    homeDir,
    "Library",
    "LaunchAgents",
    `${label}.plist`,
  );

  const programArgs = [
    nodePath,
    cliPath,
    "serve",
    "--host",
    host,
    "--port",
    String(port),
  ];

  const envPath =
    pathOpts?.env?.PATH ||
    "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

  const plist = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`,
    `<plist version="1.0">`,
    `<dict>`,
    `  <key>Label</key>`,
    `  <string>${escapeXml(label)}</string>`,
    `  <key>ProgramArguments</key>`,
    `  <array>`,
    ...programArgs.map((arg) => `    <string>${escapeXml(arg)}</string>`),
    `  </array>`,
    `  <key>ProcessType</key>`,
    `  <string>Background</string>`,
    `  <key>RunAtLoad</key>`,
    `  <true/>`,
    `  <key>KeepAlive</key>`,
    `  <dict>`,
    `    <key>SuccessfulExit</key>`,
    `    <false/>`,
    `  </dict>`,
    `  <key>ThrottleInterval</key>`,
    `  <integer>10</integer>`,
    `  <key>WorkingDirectory</key>`,
    `  <string>${escapeXml(linkHome)}</string>`,
    `  <key>StandardOutPath</key>`,
    `  <string>${escapeXml(path.join(logDir, "service.out.log"))}</string>`,
    `  <key>StandardErrorPath</key>`,
    `  <string>${escapeXml(path.join(logDir, "service.err.log"))}</string>`,
    `  <key>EnvironmentVariables</key>`,
    `  <dict>`,
    `    <key>PATH</key>`,
    `    <string>${escapeXml(envPath)}</string>`,
    `    <key>GROKBOT_LINK_HOME</key>`,
    `    <string>${escapeXml(linkHome)}</string>`,
    `    <key>GROKBOT_LINK_HOST</key>`,
    `    <string>${escapeXml(host)}</string>`,
    `    <key>GROKBOT_LINK_PORT</key>`,
    `    <string>${escapeXml(String(port))}</string>`,
    ...(options.openaiCompat
      ? [
          `    <key>GROKBOT_LINK_OPENAI_COMPAT</key>`,
          `    <string>1</string>`,
        ]
      : []),
    `  </dict>`,
    `</dict>`,
    `</plist>`,
    "",
  ].join("\n");

  return {
    platform: "macos",
    format: "launchd-plist",
    labelOrUnit: label,
    suggestedPath,
    content: plist,
    installCommands: [
      `mkdir -p "${logDir}" "${path.dirname(suggestedPath)}"`,
      `launchctl bootstrap gui/$(id -u) "${suggestedPath}"`,
    ],
    uninstallCommands: [
      `launchctl bootout gui/$(id -u)/${label}`,
    ],
    zeroFocusStealing: true,
  };
}

export function generateSystemdUnit(
  options: ServiceTemplateOptions,
): ServiceTemplateResult {
  const pathOpts = options.pathOptions;
  const homeDir = pathOpts?.homeDir ?? os.homedir();
  const env = pathOpts?.env ?? process.env;
  const linkHome = options.linkHome ?? resolveLinkHomeDir(pathOpts);
  const unitName = (options.unitName ?? DEFAULT_SYSTEMD_UNIT_NAME).trim();
  const host = (options.host ?? DEFAULT_CONFIG.host).trim();
  const port = options.port ?? DEFAULT_CONFIG.port;
  const nodePath = options.nodePath ?? process.execPath;
  const cliPath = options.cliPath ?? resolveDefaultCliEntryPath();

  const xdgConfig = env.XDG_CONFIG_HOME?.trim() || path.join(homeDir, ".config");
  const suggestedPath = path.join(xdgConfig, "systemd", "user", unitName);

  const execStart = [
    nodePath,
    cliPath,
    "serve",
    "--host",
    host,
    "--port",
    String(port),
  ]
    .map(systemdQuoteArg)
    .join(" ");

  const unit = [
    "[Unit]",
    "Description=grokbot-link local MCP and REST control plane",
    "Documentation=https://github.com/euanformoney/grokbot-link",
    "After=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    `WorkingDirectory=${systemdQuoteArg(linkHome)}`,
    `ExecStart=${execStart}`,
    "Restart=on-failure",
    "RestartSec=5",
    "UMask=0077",
    "NoNewPrivileges=true",
    "PrivateTmp=true",
    `Environment="GROKBOT_LINK_HOME=${linkHome.replace(/"/g, '\\"')}"`,
    `Environment="GROKBOT_LINK_HOST=${host.replace(/"/g, '\\"')}"`,
    `Environment="GROKBOT_LINK_PORT=${port}"`,
    ...(options.openaiCompat
      ? [`Environment="GROKBOT_LINK_OPENAI_COMPAT=1"`]
      : []),
    "",
    "[Install]",
    "WantedBy=default.target",
    "",
  ].join("\n");

  return {
    platform: "linux",
    format: "systemd-unit",
    labelOrUnit: unitName,
    suggestedPath,
    content: unit,
    installCommands: [
      `mkdir -p "${path.dirname(suggestedPath)}"`,
      "systemctl --user daemon-reload",
      `systemctl --user enable --now ${unitName}`,
    ],
    uninstallCommands: [
      `systemctl --user disable --now ${unitName}`,
    ],
    zeroFocusStealing: true,
  };
}

export function generateServiceTemplate(
  options: ServiceTemplateOptions = {},
): ServiceTemplateResult {
  const effectivePlatform: ServicePlatform =
    options.platform ??
    ((options.pathOptions?.platform ?? process.platform) === "darwin"
      ? "macos"
      : "linux");

  if (effectivePlatform === "macos") {
    return generateLaunchAgentPlist(options);
  }
  return generateSystemdUnit(options);
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === "EPERM";
  }
}

function printServiceHelp(io: ResolvedIo): void {
  io.out(
    [
      "Usage: grokbot-link service <template|status> [options]",
      "",
      "Generate clean headless background service definitions for `grokbot-link serve`",
      "(zero GUI launch, zero window focus stealing).",
      "",
      "Subcommands:",
      "  template [options]    Print a macOS LaunchAgent plist or Linux systemd user unit",
      "    --platform <os>       macos | linux | auto (default: auto)",
      "    --label <label>       macOS LaunchAgent label (default: com.euanformoney.grokbot-link)",
      "    --unit <name>         Linux systemd unit name (default: grokbot-link.service)",
      "    --host <host>         Bind host (default from config: 127.0.0.1)",
      "    --port <port>         Bind port (default from config: 17840)",
      "    --openai-compat       Set GROKBOT_LINK_OPENAI_COMPAT=1 in service environment",
      "    --node <path>         Path to node executable (default: current process.execPath)",
      "    --cli <path>          Path to grokbot-link bin/cli.js",
      "    --log-dir <dir>       macOS log directory (default: ~/.grokbot-link/logs)",
      "    --write               Write template file to suggested user service path (or --out)",
      "    --out <path>          Custom output path when used with --write",
      "    --json                Output template + install instructions as JSON",
      "",
      "  status [--json]       Read-only check of api-endpoint.json PID & installed service files",
    ].join("\n"),
  );
}

function normalizeServicePlatform(
  raw: string | undefined,
  hostPlatform: NodeJS.Platform,
): ServicePlatform {
  const cleaned = (raw ?? "auto").trim().toLowerCase();
  if (cleaned === "auto") {
    return hostPlatform === "darwin" ? "macos" : "linux";
  }
  if (cleaned === "macos" || cleaned === "darwin" || cleaned === "launchd" || cleaned === "plist") {
    return "macos";
  }
  if (cleaned === "linux" || cleaned === "systemd") {
    return "linux";
  }
  throw new AppError(
    400,
    "api/bad-request",
    `Unsupported --platform '${raw}'. Expected: macos, linux, or auto.`,
  );
}

export async function runServiceCli(
  argv: string[],
  cliIo?: CliIo,
): Promise<number> {
  const io = resolveIo(cliIo);
  try {
    const sub = argv[0];
    if (!sub || sub === "-h" || sub === "--help" || sub === "help") {
      printServiceHelp(io);
      return 0;
    }

    const rest = argv.slice(1);
    const paths = resolveAllPaths(io.pathOptions);
    const cfg = loadConfig(io.pathOptions);

    if (sub === "template" || sub === "print") {
      const parsed = parseCliArgs(
        rest,
        new Set(["help", "write", "openai-compat", "json"]),
      );
      if (getBoolFlag(parsed, "help")) {
        printServiceHelp(io);
        return 0;
      }

      const rawPlatform =
        getStringFlag(parsed, "platform") ?? parsed.positionals[0];
      const platform = normalizeServicePlatform(rawPlatform, io.platform);
      const host = (getStringFlag(parsed, "host") ?? cfg.host).trim();
      const port =
        parsePositiveInt(getStringFlag(parsed, "port"), "port", 1, 65535) ??
        cfg.port;
      const openaiCompat = getBoolFlag(parsed, "openai-compat");
      const label = getStringFlag(parsed, "label");
      const unitName = getStringFlag(parsed, "unit");
      const nodePath = getStringFlag(parsed, "node");
      const cliPath = getStringFlag(parsed, "cli");
      const logDir = getStringFlag(parsed, "log-dir");
      const shouldWrite = getBoolFlag(parsed, "write");
      const outOverride = getStringFlag(parsed, "out");
      const jsonOutput = getBoolFlag(parsed, "json");

      const tpl = generateServiceTemplate({
        platform,
        host,
        port,
        openaiCompat,
        label,
        unitName,
        nodePath,
        cliPath,
        linkHome: paths.linkHome,
        logDir,
        pathOptions: io.pathOptions,
      });

      let writtenPath: string | null = null;
      if (shouldWrite) {
        const dest = outOverride ? path.resolve(outOverride) : tpl.suggestedPath;
        assertNotForbiddenSecretPath(dest);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        if (platform === "macos") {
          ensurePrivateDir(logDir ?? path.join(paths.linkHome, "logs"));
        }
        writeClientConfigAtomic(dest, tpl.content);
        writtenPath = dest;
      }

      if (jsonOutput) {
        io.out(
          JSON.stringify(
            {
              ok: true,
              ...tpl,
              written: writtenPath !== null,
              writtenPath,
            },
            null,
            2,
          ),
        );
        return 0;
      }

      // Print clean raw template directly so users can redirect stdout to a file
      // (e.g., `grokbot-link service template --platform macos > ~/Library/LaunchAgents/...`)
      if (writtenPath) {
        io.out(`Wrote ${tpl.format} to ${writtenPath}`);
        io.out("");
        io.out("Next steps:");
        for (const cmd of tpl.installCommands) {
          io.out(`  ${cmd}`);
        }
      } else {
        io.out(tpl.content.trimEnd());
      }
      return 0;
    }

    if (sub === "status") {
      const parsed = parseCliArgs(rest, new Set(["help", "json"]));
      if (getBoolFlag(parsed, "help")) {
        printServiceHelp(io);
        return 0;
      }
      const jsonOutput = getBoolFlag(parsed, "json");

      interface EndpointFileSnapshot {
        pid?: number;
        baseUrl?: string;
        mcpUrl?: string;
        startedAt?: string;
        version?: number;
      }
      let endpoint: EndpointFileSnapshot | null = null;
      let pidAlive = false;

      if (fs.existsSync(paths.endpointFile)) {
        try {
          endpoint = JSON.parse(
            fs.readFileSync(paths.endpointFile, "utf8"),
          ) as EndpointFileSnapshot;
          if (typeof endpoint?.pid === "number") {
            pidAlive = isPidAlive(endpoint.pid);
          }
        } catch {
          endpoint = null;
        }
      }

      const macPlistPath = generateLaunchAgentPlist({
        pathOptions: io.pathOptions,
      }).suggestedPath;
      const linuxUnitPath = generateSystemdUnit({
        pathOptions: io.pathOptions,
      }).suggestedPath;

      const statusObj = {
        ok: true,
        running: pidAlive,
        endpointFile: paths.endpointFile,
        endpointPresent: fs.existsSync(paths.endpointFile),
        pid: endpoint?.pid ?? null,
        baseUrl: endpoint?.baseUrl ?? null,
        mcpUrl: endpoint?.mcpUrl ?? null,
        startedAt: endpoint?.startedAt ?? null,
        serviceFiles: {
          macosLaunchAgent: {
            path: macPlistPath,
            installed: fs.existsSync(macPlistPath),
          },
          linuxSystemdUser: {
            path: linuxUnitPath,
            installed: fs.existsSync(linuxUnitPath),
          },
        },
      };

      if (jsonOutput) {
        io.out(JSON.stringify(statusObj, null, 2));
      } else {
        io.out("grokbot-link service status");
        io.out(
          `  Daemon:        ${statusObj.running ? `running (PID ${statusObj.pid})` : "stopped"}`,
        );
        if (statusObj.baseUrl) {
          io.out(`  Base URL:      ${statusObj.baseUrl}`);
        }
        if (statusObj.mcpUrl) {
          io.out(`  MCP URL:       ${statusObj.mcpUrl}`);
        }
        if (statusObj.endpointPresent && !statusObj.running) {
          io.out(
            `  Note:          stale api-endpoint.json detected (run \`grokbot-link doctor --fix\`)`,
          );
        }
        const activeTemplate =
          io.platform === "darwin"
            ? statusObj.serviceFiles.macosLaunchAgent
            : statusObj.serviceFiles.linuxSystemdUser;
        io.out(
          `  Service unit:  ${activeTemplate.installed ? `installed (${activeTemplate.path})` : `not installed (run \`grokbot-link service template\`)`}`,
        );
      }
      return 0;
    }

    throw new AppError(
      400,
      "api/bad-request",
      `Unknown service subcommand '${sub}'. Expected: template, status.`,
    );
  } catch (err) {
    io.err(`Error: ${sanitizeErrorMessage(err)}`);
    return 1;
  }
}

// ---------------------------------------------------------------------------
// Unified Setup Dispatcher
// ---------------------------------------------------------------------------

export async function runSetupCli(
  command: "init" | "token" | "webhook" | "service",
  argv: string[],
  cliIo?: CliIo,
): Promise<number> {
  switch (command) {
    case "init":
      return runInitCli(argv, cliIo);
    case "token":
      return runTokenCli(argv, cliIo);
    case "webhook":
      return runWebhookCli(argv, cliIo);
    case "service":
      return runServiceCli(argv, cliIo);
  }
}
