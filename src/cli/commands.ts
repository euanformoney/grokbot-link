/*
 * Copyright 2026 euanformoney
 * Licensed under the Apache License, Version 2.0
 */

/**
 * Direct fast CLI command handlers for `grokbot-link` (`gblink`):
 * - Instant 0ms L0 read commands: `bots`, `routines`, `usage`, `inbox`, `trace`
 * - Dual-mode X intelligence: `search-x`
 * - Local control-plane data commands: `memory`, `events`, `groups`
 * - Control-plane HTTP + SSE + MCP daemon: `serve`
 * - Metadata & help: `version`, `help`
 *
 * Design invariants:
 * - Zero external runtime dependencies (Node.js 22.13+/24+ built-ins only)
 * - Lazy-imports SQLite / HTTP server ONLY in commands that need them so read-only
 *   L0 commands execute in <15ms with clean stderr on Node 22 & 24
 * - All commands support `--json` and East-Asian-width-aligned tabular output
 * - Zero focus stealing, never reads credential storage, never prints raw tokens
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EventLedger } from "../control-plane/event-ledger.js";
import {
  MemoryManager,
  type MemoryScopeKind,
  type MemoryScopeRef,
} from "../control-plane/memory.js";
import { VirtualGroupOrchestrator } from "../control-plane/virtual-groups.js";
import {
  loadConfig,
  resolveAllPaths,
  type PathResolveOptions,
} from "../core/config.js";
import { sanitizeErrorMessage } from "../core/errors.js";
import { QuotaGuard, utcDateKey } from "../core/quota-guard.js";
import { MultiTransportRouter } from "../transports/router.js";
import type { GroupMemberRef } from "../transports/types.js";
import { consumeSse, discoverEndpoint, resolveToken } from "./baton.js";
import { renderQuotaBar, stripAnsi, visualWidth } from "./top.js";

export interface CliCommandIo {
  stdout?: (chunk: string) => void;
  stderr?: (chunk: string) => void;
  paths?: PathResolveOptions;
  env?: NodeJS.ProcessEnv;
}

interface ParsedCliArgs {
  flags: Record<string, string | boolean>;
  positional: string[];
}

const KNOWN_BOOLEAN_FLAGS: ReadonlySet<string> = new Set([
  "json",
  "help",
  "h",
  "version",
  "v",
  "no-color",
  "include-hidden",
  "include-archived",
  "unread-only",
  "awaiting-only",
  "groups-only",
  "enabled-only",
  "enabled",
  "include-runs",
  "include-resolved",
  "include-quotes",
  "pinned",
  "force",
  "dry-run",
  "openai-compat",
  "hub",
  "confirm-lan",
]);

function parseCliArgs(argv: string[]): ParsedCliArgs {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? "";
    if (arg === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg === "-h") {
      flags.help = true;
      continue;
    }
    if (arg === "-v") {
      flags.version = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }

    const eqIdx = arg.indexOf("=");
    if (eqIdx > 2) {
      const name = arg.slice(2, eqIdx);
      flags[name] = arg.slice(eqIdx + 1);
      continue;
    }

    const name = arg.slice(2);
    if (KNOWN_BOOLEAN_FLAGS.has(name)) {
      flags[name] = true;
      continue;
    }

    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      flags[name] = true;
    } else {
      flags[name] = next;
      i += 1;
    }
  }

  return { flags, positional };
}

function getStringFlag(
  flags: Record<string, string | boolean>,
  ...names: string[]
): string | undefined {
  for (const name of names) {
    const v = flags[name];
    if (typeof v === "string" && v.trim().length > 0) {
      return v.trim();
    }
  }
  return undefined;
}

function getNumberFlag(
  flags: Record<string, string | boolean>,
  ...names: string[]
): number | undefined {
  const raw = getStringFlag(flags, ...names);
  if (raw === undefined) return undefined;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Invalid numeric value "${raw}" for --${names[0]}.`);
  }
  return parsed;
}

function getBoolFlag(
  flags: Record<string, string | boolean>,
  ...names: string[]
): boolean {
  for (const name of names) {
    if (flags[name] === true) return true;
    if (typeof flags[name] === "string") {
      const lower = (flags[name] as string).trim().toLowerCase();
      if (lower === "true" || lower === "1" || lower === "yes") return true;
    }
  }
  return false;
}

function splitCsvFlag(raw: string | undefined): string[] | undefined {
  if (!raw) return undefined;
  const parts = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return parts.length > 0 ? parts : undefined;
}

// ---------------------------------------------------------------------------
// Clean East-Asian-width-aware tabular formatting helpers
// ---------------------------------------------------------------------------

function clipCell(text: string, maxCols: number): string {
  const clean = text.replace(/[\r\n\t]+/g, " ").trim();
  if (visualWidth(clean) <= maxCols) return clean;
  if (maxCols <= 1) return "…";
  let out = "";
  let used = 0;
  for (const ch of stripAnsi(clean)) {
    const w = visualWidth(ch);
    if (used + w > maxCols - 1) break;
    out += ch;
    used += w;
  }
  return `${out}…`;
}

function padCell(text: string, cols: number): string {
  const w = visualWidth(text);
  if (w >= cols) return text;
  return `${text}${" ".repeat(cols - w)}`;
}

interface TableColumn {
  header: string;
  maxWidth: number;
}

function renderTable(columns: TableColumn[], rows: string[][]): string {
  const widths = columns.map((col, idx) => {
    let w = visualWidth(col.header);
    for (const row of rows) {
      const cell = clipCell(row[idx] ?? "", col.maxWidth);
      const cw = visualWidth(cell);
      if (cw > w) w = cw;
    }
    return Math.min(col.maxWidth, w);
  });

  const headerLine = columns
    .map((col, idx) => padCell(col.header, widths[idx]!))
    .join("  ")
    .trimEnd();
  const dividerLine = widths.map((w) => "─".repeat(w)).join("  ");
  const bodyLines = rows.map((row) =>
    columns
      .map((col, idx) => {
        const clipped = clipCell(row[idx] ?? "", col.maxWidth);
        return idx === columns.length - 1
          ? clipped
          : padCell(clipped, widths[idx]!);
      })
      .join("  ")
      .trimEnd(),
  );

  return [headerLine, dividerLine, ...bodyLines].join("\n");
}

function formatShortTime(iso: string | null | undefined): string {
  if (!iso) return "-";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso.slice(0, 16);
  const diffSec = Math.floor((Date.now() - ts) / 1000);
  if (diffSec >= 0 && diffSec < 60) return `${diffSec}s ago`;
  if (diffSec >= 0 && diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec >= 0 && diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  if (diffSec < 0 && Math.abs(diffSec) < 86400) {
    const mins = Math.ceil(Math.abs(diffSec) / 60);
    return mins < 60 ? `in ${mins}m` : `in ${Math.round(mins / 60)}h`;
  }
  return iso.replace("T", " ").slice(0, 16);
}

function writeOut(io: CliCommandIo | undefined, text: string): void {
  const writer = io?.stdout ?? ((s: string) => process.stdout.write(s));
  writer(text.endsWith("\n") ? text : `${text}\n`);
}

function writeErr(io: CliCommandIo | undefined, text: string): void {
  const writer = io?.stderr ?? ((s: string) => process.stderr.write(s));
  writer(text.endsWith("\n") ? text : `${text}\n`);
}

function readPackageMeta(): {
  name: string;
  version: string;
  license: string;
  description: string;
} {
  const fallback = {
    name: "grokbot-link",
    version: "0.1.0",
    license: "Apache-2.0",
    description:
      "Zero-dependency, zero-focus-stealing CLI and MCP control plane for Grok Bot.",
  };
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.resolve(here, "../../package.json"),
      path.resolve(here, "../../../package.json"),
    ];
    for (const candidate of candidates) {
      if (!fs.existsSync(candidate)) continue;
      const parsed = JSON.parse(fs.readFileSync(candidate, "utf8")) as Partial<
        typeof fallback
      >;
      return {
        name: parsed.name ?? fallback.name,
        version: parsed.version ?? fallback.version,
        license: parsed.license ?? fallback.license,
        description: parsed.description ?? fallback.description,
      };
    }
  } catch {
    // Use fallback metadata if package.json cannot be located
  }
  return fallback;
}

function createFastRouter(io?: CliCommandIo): MultiTransportRouter {
  const pathOpts: PathResolveOptions | undefined =
    io?.paths ?? (io?.env ? { env: io.env } : undefined);
  return new MultiTransportRouter({ paths: pathOpts });
}

// ---------------------------------------------------------------------------
// 1. `bots` — 0ms L0 roster inspection
// ---------------------------------------------------------------------------

export async function cmdBots(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags } = parseCliArgs(argv);
  if (getBoolFlag(flags, "help")) {
    writeOut(
      io,
      [
        "Usage: grokbot-link bots [options]",
        "",
        "Inspect local Grok Bot roster in 0ms (read-only L0 persistence, sleep-proof).",
        "",
        "Options:",
        "  --filter <keyword>   Filter bots by name, ID, or description",
        "  --include-hidden     Include hidden/archived sidebar bots",
        "  --unread-only        Only show bots with unread messages",
        "  --awaiting-only      Only show bots awaiting user response",
        "  --groups-only        Only show native Grok Bot groups",
        "  --limit <n>          Maximum bots to return (default: 200)",
        "  --json               Output machine-readable JSON",
      ].join("\n"),
    );
    return 0;
  }

  const asJson = getBoolFlag(flags, "json");
  const router = createFastRouter(io);
  const result = router.listBots({
    filter: getStringFlag(flags, "filter"),
    includeHidden: getBoolFlag(flags, "include-hidden", "include-archived"),
    unreadOnly: getBoolFlag(flags, "unread-only"),
    awaitingOnly: getBoolFlag(flags, "awaiting-only"),
    groupsOnly: getBoolFlag(flags, "groups-only"),
    limit: getNumberFlag(flags, "limit"),
  });

  if (asJson) {
    writeOut(io, JSON.stringify(result, null, 2));
    return 0;
  }

  if (result.bots.length === 0) {
    writeOut(
      io,
      `No bots matched (total in local persistence: ${result.total}).`,
    );
    return 0;
  }

  const rows = result.bots.map((b) => {
    const badges: string[] = [];
    if (b.isMain) badges.push("MAIN");
    if (b.isGroup) badges.push("GROUP");
    if (b.private) badges.push("PRIV");
    if (b.busy) badges.push("BUSY");
    if (b.awaitingUserResponse) badges.push("HITL");
    if (b.unreadCount > 0) badges.push(`unread:${b.unreadCount}`);
    else if (b.hasUnread) badges.push("unread");
    if (badges.length === 0) badges.push("idle");

    const transportShort = b.transports
      .map((t) => t.split("-")[0]!.toUpperCase())
      .join(",");

    return [
      b.name,
      b.id.slice(0, 14),
      badges.join(" "),
      transportShort || "L0",
      b.webhookAlias ?? "-",
      formatShortTime(b.lastActivityAt),
    ];
  });

  const table = renderTable(
    [
      { header: "NAME", maxWidth: 26 },
      { header: "ID", maxWidth: 16 },
      { header: "STATE", maxWidth: 22 },
      { header: "LAYERS", maxWidth: 10 },
      { header: "WEBHOOK", maxWidth: 16 },
      { header: "ACTIVITY", maxWidth: 16 },
    ],
    rows,
  );
  writeOut(
    io,
    `Bots: ${result.matched}/${result.total} (L0 local cache · 0 focus steals)\n\n${table}`,
  );
  return 0;
}

// ---------------------------------------------------------------------------
// 2. `routines` — 0ms L0 routines list (immune to SAND_AWAY_PARK)
// ---------------------------------------------------------------------------

export async function cmdRoutines(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags } = parseCliArgs(argv);
  if (getBoolFlag(flags, "help")) {
    writeOut(
      io,
      [
        "Usage: grokbot-link routines [options]",
        "",
        "List all scheduled, webhook, Gmail, and group Routines from local L0 cache.",
        "Works even when Grok Bot is parked (SAND_AWAY_PARK) or closed.",
        "",
        "Options:",
        "  --bot <id|name>      Filter routines belonging to a specific bot",
        "  --enabled-only       Only list enabled routines (alias: --enabled)",
        "  --trigger <type>     Filter by trigger type (cron|webhook|gmail|group)",
        "  --include-runs       Include recent run history summaries in JSON output",
        "  --json               Output machine-readable JSON",
      ].join("\n"),
    );
    return 0;
  }

  const asJson = getBoolFlag(flags, "json");
  const router = createFastRouter(io);
  const result = router.listRoutines({
    botRef: getStringFlag(flags, "bot"),
    enabledOnly: getBoolFlag(flags, "enabled-only", "enabled"),
    triggerType: getStringFlag(flags, "trigger", "trigger-type"),
    includeRuns: getBoolFlag(flags, "include-runs"),
  });

  if (asJson) {
    writeOut(io, JSON.stringify(result, null, 2));
    return 0;
  }

  if (result.routines.length === 0) {
    writeOut(
      io,
      `No routines matched (total in local cache: ${result.total}).`,
    );
    return 0;
  }

  const rows = result.routines.map((r) => [
    r.isEnabled ? "ON" : "OFF",
    r.name,
    r.botName ?? r.botId.slice(0, 14),
    r.triggerType,
    r.schedule ?? r.triggerDescription ?? "-",
    formatShortTime(r.lastRunAt),
    formatShortTime(r.nextRunAt),
  ]);

  const table = renderTable(
    [
      { header: "ON", maxWidth: 4 },
      { header: "NAME", maxWidth: 28 },
      { header: "BOT", maxWidth: 20 },
      { header: "TRIGGER", maxWidth: 10 },
      { header: "SCHEDULE", maxWidth: 20 },
      { header: "LAST RUN", maxWidth: 14 },
      { header: "NEXT RUN", maxWidth: 14 },
    ],
    rows,
  );
  const enabledCount = result.routines.filter((r) => r.isEnabled).length;
  writeOut(
    io,
    `Routines: ${result.matched}/${result.total} (${enabledCount} enabled · source: ${result.source})\n\n${table}`,
  );
  return 0;
}

// ---------------------------------------------------------------------------
// 3. `usage` — 0ms weekly quota sentinel & L3 daily spend
// ---------------------------------------------------------------------------

export async function cmdUsage(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags } = parseCliArgs(argv);
  if (getBoolFlag(flags, "help")) {
    writeOut(
      io,
      [
        "Usage: grokbot-link usage [options]",
        "",
        "Inspect shared weekly Grok Bot plan quota, reset countdown, and Quota Guard status.",
        "",
        "Options:",
        "  --no-color           Disable ANSI colors in progress bar",
        "  --json               Output machine-readable JSON",
      ].join("\n"),
    );
    return 0;
  }

  const asJson = getBoolFlag(flags, "json");
  const pathOpts: PathResolveOptions | undefined =
    io?.paths ?? (io?.env ? { env: io.env } : undefined);
  const paths = resolveAllPaths(pathOpts);
  const config = loadConfig(pathOpts);
  const router = createFastRouter(io);
  const usage = router.getUsage();

  let xSearchSpendTodayUsd = 0;
  if (fs.existsSync(paths.dbFile)) {
    try {
      const { ControlPlaneDb } = await import("../core/db.js");
      const db = new ControlPlaneDb(paths.dbFile);
      try {
        xSearchSpendTodayUsd = db.getDailyXSearchSpendUsd(utcDateKey());
      } finally {
        db.close();
      }
    } catch {
      // Non-fatal if DB unavailable
    }
  }

  if (asJson) {
    // Keep UsageSnapshot properties at top level so `.percentUsed` works directly.
    writeOut(
      io,
      JSON.stringify(
        {
          ...usage,
          quotaConfig: config.quota,
          xSearchSpendTodayUsd,
        },
        null,
        2,
      ),
    );
    return 0;
  }

  const env = io?.env ?? process.env;
  const color =
    !getBoolFlag(flags, "no-color") &&
    !env.NO_COLOR &&
    env.TERM !== "dumb" &&
    Boolean(process.stdout.isTTY);

  const bar = renderQuotaBar(usage.percentUsed, {
    width: 30,
    warnAt: config.quota.warnAtPercent,
    blockAt: config.quota.blockNonCriticalAtPercent,
    wouldRefuseSend: usage.wouldRefuseSend,
    color,
  });

  const rows: string[][] = [
    ["Plan", usage.planLabel ?? usage.unifiedPlanName ?? "Unknown"],
    ["Progress", bar],
    [
      "Remaining",
      usage.remainingPercent !== null
        ? `${usage.remainingPercent.toFixed(2)}%`
        : "n/a",
    ],
    [
      "Next Reset",
      usage.nextResetAt
        ? `${usage.nextResetAt} (${usage.hoursUntilReset?.toFixed(1) ?? "?"}h)`
        : "n/a",
    ],
    [
      "Budget Status",
      `${usage.budgetStatus.toUpperCase()} (warn >=${config.quota.warnAtPercent}%, block >=${config.quota.blockNonCriticalAtPercent}%)`,
    ],
    ["Would Refuse Send", usage.wouldRefuseSend ? "YES" : "no"],
    [
      "Prepaid Balance",
      typeof usage.prepaidBalanceCents === "number"
        ? `$${(usage.prepaidBalanceCents / 100).toFixed(2)}`
        : "n/a",
    ],
    [
      "L3 x_search Spend",
      `$${xSearchSpendTodayUsd.toFixed(4)} / $${config.quota.maxXSearchSpendUsdPerDay.toFixed(2)} USD today`,
    ],
    [
      "Cache Source",
      `${usage.source}${usage.stale ? " (stale)" : ""}${usage.readAt ? ` · read ${formatShortTime(usage.readAt)}` : ""}`,
    ],
  ];

  const table = renderTable(
    [
      { header: "METRIC", maxWidth: 20 },
      { header: "VALUE", maxWidth: 72 },
    ],
    rows,
  );
  writeOut(io, table);
  return 0;
}

// ---------------------------------------------------------------------------
// 4. `inbox` — 0ms HITL approval & widget inbox
// ---------------------------------------------------------------------------

export async function cmdInbox(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags } = parseCliArgs(argv);
  if (getBoolFlag(flags, "help")) {
    writeOut(
      io,
      [
        "Usage: grokbot-link inbox [options]",
        "",
        "List pending human-in-the-loop (HITL) permission approvals and widget prompts.",
        "",
        "Options:",
        "  --bot <id|name>      Filter inbox items for a specific bot",
        "  --include-resolved   Include already-resolved cards",
        "  --json               Output machine-readable JSON",
      ].join("\n"),
    );
    return 0;
  }

  const asJson = getBoolFlag(flags, "json");
  const router = createFastRouter(io);
  const result = router.getPermissionInbox({
    botRef: getStringFlag(flags, "bot"),
    includeResolved: getBoolFlag(flags, "include-resolved"),
  });

  if (asJson) {
    writeOut(io, JSON.stringify(result, null, 2));
    return 0;
  }

  if (result.items.length === 0) {
    writeOut(io, "Permission inbox is empty (0 pending items).");
    return 0;
  }

  const rows = result.items.map((item) => [
    item.status.toUpperCase(),
    item.botName,
    item.kind,
    item.canRespondViaApi ? "api" : "app",
    item.promptOrAction,
    item.deepLink,
  ]);

  const table = renderTable(
    [
      { header: "STATUS", maxWidth: 10 },
      { header: "BOT", maxWidth: 20 },
      { header: "KIND", maxWidth: 22 },
      { header: "MODE", maxWidth: 5 },
      { header: "PROMPT / ACTION", maxWidth: 30 },
      { header: "DEEP LINK", maxWidth: 42 },
    ],
    rows,
  );
  writeOut(
    io,
    `Permission Inbox: ${result.pendingCount} pending (${result.totalCount} shown)\n\n${table}`,
  );
  return 0;
}

// ---------------------------------------------------------------------------
// 5. `trace` — 0ms bot-to-bot handoff graph
// ---------------------------------------------------------------------------

export async function cmdTrace(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags } = parseCliArgs(argv);
  if (getBoolFlag(flags, "help")) {
    writeOut(
      io,
      [
        "Usage: grokbot-link trace [options]",
        "",
        "Inspect bot-to-bot (fromAgent -> toAgent) handoff edges across local transcripts.",
        "",
        "Options:",
        "  --bot <id|name>      Filter edges/handoffs involving a specific bot",
        "  --since <ISO-8601>   Only include handoffs at or after timestamp",
        "  --limit <n>          Maximum handoff records to return (default: 50)",
        "  --json               Output machine-readable JSON",
      ].join("\n"),
    );
    return 0;
  }

  const asJson = getBoolFlag(flags, "json");
  const router = createFastRouter(io);
  const result = router.getBot2BotTrace({
    botRef: getStringFlag(flags, "bot"),
    sinceIso: getStringFlag(flags, "since"),
    limit: getNumberFlag(flags, "limit") ?? 50,
  });

  if (asJson) {
    writeOut(
      io,
      JSON.stringify(
        {
          edgeCount: result.edges.length,
          handoffCount: result.handoffs.length,
          bot2botUiEnabled: Boolean(result.bot2botUiEnabled),
          edges: result.edges,
          handoffs: result.handoffs,
        },
        null,
        2,
      ),
    );
    return 0;
  }

  if (result.edges.length === 0) {
    writeOut(io, "No bot-to-bot handoff edges detected in local transcripts.");
    return 0;
  }

  const edgeRows = result.edges.map((e) => [
    e.fromBotName || e.fromBotId,
    e.toBotName || e.toBotId,
    String(e.count),
    formatShortTime(e.lastAt),
  ]);
  const edgeTable = renderTable(
    [
      { header: "FROM BOT", maxWidth: 26 },
      { header: "TO BOT", maxWidth: 26 },
      { header: "COUNT", maxWidth: 7 },
      { header: "LAST HANDOFF", maxWidth: 18 },
    ],
    edgeRows,
  );

  const sections = [
    `Bot-to-Bot Trace: ${result.edges.length} edges · ${result.handoffs.length} handoffs\n\n${edgeTable}`,
  ];

  if (result.handoffs.length > 0) {
    const handoffRows = result.handoffs.slice(0, 10).map((h) => [
      formatShortTime(h.timestamp),
      `${h.fromBotName} -> ${h.toBotName}`,
      h.preview || "-",
    ]);
    const handoffTable = renderTable(
      [
        { header: "TIME", maxWidth: 16 },
        { header: "ROUTE", maxWidth: 34 },
        { header: "PREVIEW", maxWidth: 44 },
      ],
      handoffRows,
    );
    sections.push(`\nRecent Handoffs (showing ${handoffRows.length}/${result.handoffs.length}):\n\n${handoffTable}`);
  }

  writeOut(io, sections.join("\n"));
  return 0;
}

// ---------------------------------------------------------------------------
// 6. `search-x` — Dual-mode X (Twitter) intelligence (L3 fast / L1 deep)
// ---------------------------------------------------------------------------

export async function cmdSearchX(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags, positional } = parseCliArgs(argv);
  if (getBoolFlag(flags, "help")) {
    writeOut(
      io,
      [
        'Usage: grokbot-link search-x "<query>" [options]',
        "",
        "Dual-mode X (Twitter) intelligence: L3 fast xAI x_search API (2-5s, 0 bot quota)",
        "or L1 deep cloud Grok Bot Routine Webhook research.",
        "",
        "Options:",
        "  --mode <auto|fast|deep>   Search mode (default: auto)",
        "  --bot <id|name>           Target bot / webhook alias for deep mode",
        "  --allow <h1,h2>           Restrict search to comma-separated X handles",
        "  --exclude <h1,h2>         Exclude comma-separated X handles",
        "  --from <YYYY-MM-DD>       Start date filter",
        "  --to <YYYY-MM-DD>         End date filter",
        "  --limit <n>               Maximum posts to return (default: 15)",
        "  --include-quotes          Include quoted post context",
        "  --json                    Output machine-readable JSON",
      ].join("\n"),
    );
    return 0;
  }

  const query =
    getStringFlag(flags, "query") ?? positional.join(" ").trim();
  if (!query) {
    writeErr(io, '[grokbot-link search-x] Missing query. Usage: grokbot-link search-x "<query>" [--mode auto|fast|deep]');
    return 1;
  }

  const rawMode = (getStringFlag(flags, "mode") ?? "auto").toLowerCase();
  if (rawMode !== "auto" && rawMode !== "fast" && rawMode !== "deep") {
    writeErr(io, `[grokbot-link search-x] Invalid --mode "${rawMode}". Expected auto, fast, or deep.`);
    return 1;
  }

  const pathOpts: PathResolveOptions | undefined =
    io?.paths ?? (io?.env ? { env: io.env } : undefined);
  const paths = resolveAllPaths(pathOpts);
  const config = loadConfig(pathOpts);
  const env = io?.env ?? process.env;
  const asJson = getBoolFlag(flags, "json");

  let dbHandle: { close(): void } | null = null;
  let quotaGuard = new QuotaGuard(config.quota);

  // Use durable SQLite spend tracking whenever L3 may execute or DB exists.
  const willUseL3 =
    rawMode === "fast" || (rawMode === "auto" && Boolean(env.XAI_API_KEY?.trim()));
  if (willUseL3 || fs.existsSync(paths.dbFile)) {
    try {
      const { ControlPlaneDb } = await import("../core/db.js");
      const db = new ControlPlaneDb(paths.dbFile);
      dbHandle = db;
      quotaGuard = new QuotaGuard(config.quota, db);
    } catch {
      // Fallback to in-memory spend tracking
    }
  }

  try {
    const router = new MultiTransportRouter({
      config,
      paths: pathOpts,
      quotaGuard,
    });

    const result = await router.searchX({
      query,
      mode: rawMode,
      bot: getStringFlag(flags, "bot"),
      allowedHandles: splitCsvFlag(
        getStringFlag(flags, "allow", "allowed-handles"),
      ),
      excludedHandles: splitCsvFlag(
        getStringFlag(flags, "exclude", "excluded-handles"),
      ),
      fromDate: getStringFlag(flags, "from", "from-date"),
      toDate: getStringFlag(flags, "to", "to-date"),
      limit: getNumberFlag(flags, "limit") ?? 15,
      includeQuotes: getBoolFlag(flags, "include-quotes"),
    });

    if (asJson) {
      writeOut(io, JSON.stringify(result, null, 2));
    } else if (!result.ok) {
      writeErr(
        io,
        `[grokbot-link search-x] ${result.error?.code ?? "error"}: ${result.error?.message ?? result.reason ?? "X search failed."}`,
      );
    } else {
      const headerParts = [
        `X Search (${result.modeUsed} · ${result.transport})`,
        ...(result.costEstimateUsd !== undefined
          ? [`est $${result.costEstimateUsd.toFixed(4)}`]
          : []),
        ...(result.runId ? [`runId=${result.runId}`] : []),
      ];
      const out: string[] = [headerParts.join(" · ")];

      if (result.securityFlags && result.securityFlags.length > 0) {
        out.push(
          `! Quarantine flags detected: ${result.securityFlags.join(", ")} (nonce=${result.quarantineNonce ?? "-"})`,
        );
      }
      if (result.summary) {
        out.push("", result.summary);
      }
      if (result.posts.length > 0) {
        const rows = result.posts.map((p) => [
          p.authorHandle ? `@${p.authorHandle}` : "-",
          formatShortTime(p.createdAt),
          p.text,
          p.url ?? "-",
        ]);
        out.push(
          "",
          renderTable(
            [
              { header: "AUTHOR", maxWidth: 18 },
              { header: "TIME", maxWidth: 14 },
              { header: "POST", maxWidth: 48 },
              { header: "URL", maxWidth: 42 },
            ],
            rows,
          ),
        );
      }
      if (result.citations.length > 0) {
        out.push("", "Citations:");
        for (const cit of result.citations.slice(0, 10)) {
          out.push(`  - ${cit.title ? `${cit.title}: ` : ""}${cit.url}`);
        }
      }
      writeOut(io, out.join("\n"));
    }

    if (result.ok) return 0;
    if (result.error?.code === "quota/blocked") return 3;
    return 1;
  } finally {
    dbHandle?.close();
  }
}

// ---------------------------------------------------------------------------
// 7. `memory` — 3-scope Markdown memory (`bot` | `group` | `team`)
// ---------------------------------------------------------------------------

function resolveMemoryTargetId(
  kind: MemoryScopeKind,
  rawId: string | undefined,
  io?: CliCommandIo,
): string | undefined {
  if (kind === "team") return undefined;
  if (!rawId) {
    throw new Error(`--kind ${kind} requires --id <${kind}IdOrName>.`);
  }
  const pathOpts: PathResolveOptions | undefined =
    io?.paths ?? (io?.env ? { env: io.env } : undefined);
  const paths = resolveAllPaths(pathOpts);
  const router = createFastRouter(io);

  if (kind === "bot") {
    try {
      const resolved = router.resolveBot(rawId);
      if (resolved) return resolved.id;
    } catch {
      // Keep raw ID if ambiguous or persistence absent
    }
    return rawId;
  }

  const vgroups = new VirtualGroupOrchestrator(paths.groupsFile);
  const roster = router.listBots({ includeHidden: true, limit: 500 });
  const resolvedGroup = vgroups.resolveGroup(rawId, roster.bots);
  return resolvedGroup?.id ?? rawId;
}

export async function cmdMemory(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags, positional } = parseCliArgs(argv);
  const action = (positional[0] ?? "read").toLowerCase();

  if (getBoolFlag(flags, "help") || action === "help") {
    writeOut(
      io,
      [
        "Usage: grokbot-link memory <read|add|edit|delete|journal> --kind <bot|group|team> [options]",
        "",
        "Manage 3-scope plain Markdown memory (bot 8k / group 12k / team 4k) with",
        "secret guard, reversible journal.jsonl, and 14-day delete-readd protection.",
        "",
        "Options:",
        "  --kind <bot|group|team>   Memory scope (required)",
        "  --id <id|name>            Bot or group ID/name (required for bot/group)",
        "  --q <query>               Case-insensitive search filter (for read)",
        "  --text <fact>             Fact text <= 300 chars (for add/edit)",
        "  --topic <slug>            Optional [[topic]].md file (for add)",
        "  --entry-id <mem_...>      Deterministic entry ID (for edit/delete)",
        "  --pinned                  Pin entry (for add/edit)",
        "  --force                   Bypass 14-day delete-readd guard (for add)",
        "  --limit <n>               Max journal entries (for journal, default 50)",
        "  --json                    Output machine-readable JSON",
      ].join("\n"),
    );
    return 0;
  }

  const kindRaw = getStringFlag(flags, "kind")?.toLowerCase();
  if (kindRaw !== "bot" && kindRaw !== "group" && kindRaw !== "team") {
    writeErr(
      io,
      "[grokbot-link memory] Missing or invalid --kind. Expected bot, group, or team.",
    );
    return 1;
  }

  const pathOpts: PathResolveOptions | undefined =
    io?.paths ?? (io?.env ? { env: io.env } : undefined);
  const paths = resolveAllPaths(pathOpts);
  const manager = new MemoryManager(paths.memoryDir);
  const asJson = getBoolFlag(flags, "json");

  const resolvedId = resolveMemoryTargetId(
    kindRaw,
    getStringFlag(flags, "id"),
    io,
  );
  const scopeRef: MemoryScopeRef = { kind: kindRaw, id: resolvedId };

  if (action === "read" || action === "list") {
    const res = manager.readMemory(scopeRef, { q: getStringFlag(flags, "q") });
    if (asJson) {
      writeOut(
        io,
        JSON.stringify(
          {
            scope: kindRaw,
            targetId: resolvedId ?? null,
            topics: res.topics,
            count: res.entries.length,
            entries: res.entries,
          },
          null,
          2,
        ),
      );
      return 0;
    }
    if (res.entries.length === 0) {
      writeOut(
        io,
        `No memory entries found for ${kindRaw}${resolvedId ? `:${resolvedId}` : ""}.`,
      );
      return 0;
    }
    const rows = res.entries.map((e) => [
      e.id,
      e.topic ?? "MEMORY",
      e.pinned ? "*" : "",
      e.added,
      e.text,
    ]);
    const table = renderTable(
      [
        { header: "ID", maxWidth: 20 },
        { header: "TOPIC", maxWidth: 16 },
        { header: "PIN", maxWidth: 3 },
        { header: "ADDED", maxWidth: 10 },
        { header: "TEXT", maxWidth: 64 },
      ],
      rows,
    );
    writeOut(
      io,
      `Memory (${kindRaw}${resolvedId ? `:${resolvedId}` : ""}): ${res.entries.length} entries\n\n${table}`,
    );
    return 0;
  }

  if (action === "add") {
    const text =
      getStringFlag(flags, "text") ?? positional.slice(1).join(" ").trim();
    if (!text) {
      writeErr(io, '[grokbot-link memory] add requires --text "<fact>".');
      return 1;
    }
    const res = manager.addMemory(scopeRef, {
      text,
      topic: getStringFlag(flags, "topic"),
      pinned: getBoolFlag(flags, "pinned"),
      force: getBoolFlag(flags, "force"),
      source: "cli",
    });
    if (asJson) {
      writeOut(io, JSON.stringify({ ok: true, entry: res.entry }, null, 2));
    } else {
      writeOut(
        io,
        `Added ${res.entry.id} (${res.entry.topic ?? "MEMORY"}): ${res.entry.text}`,
      );
    }
    return 0;
  }

  if (action === "edit") {
    const entryId = getStringFlag(flags, "entry-id", "entry");
    const text = getStringFlag(flags, "text");
    if (!entryId || !text) {
      writeErr(
        io,
        '[grokbot-link memory] edit requires --entry-id <mem_...> and --text "<updated>".',
      );
      return 1;
    }
    const res = manager.editMemory(scopeRef, {
      entryId,
      text,
      ...(flags.pinned !== undefined ? { pinned: getBoolFlag(flags, "pinned") } : {}),
    });
    if (asJson) {
      writeOut(io, JSON.stringify({ ok: true, entry: res.entry }, null, 2));
    } else {
      writeOut(
        io,
        `Updated ${entryId} -> ${res.entry.id}: ${res.entry.text}`,
      );
    }
    return 0;
  }

  if (action === "delete" || action === "rm" || action === "remove") {
    const entryId =
      getStringFlag(flags, "entry-id", "entry") ?? positional[1];
    if (!entryId) {
      writeErr(
        io,
        "[grokbot-link memory] delete requires --entry-id <mem_...>.",
      );
      return 1;
    }
    const res = manager.deleteMemory(scopeRef, { entryId });
    if (asJson) {
      writeOut(io, JSON.stringify({ ok: true, ...res }, null, 2));
    } else {
      writeOut(io, `Deleted memory entry ${res.id}.`);
    }
    return 0;
  }

  if (action === "journal") {
    const records = manager.readJournal(
      scopeRef,
      getNumberFlag(flags, "limit") ?? 50,
    );
    if (asJson) {
      writeOut(io, JSON.stringify({ count: records.length, records }, null, 2));
      return 0;
    }
    if (records.length === 0) {
      writeOut(io, "Memory journal is empty.");
      return 0;
    }
    const rows = records.map((r) => [
      formatShortTime(r.time),
      r.action.toUpperCase(),
      r.entryId,
      r.topic ?? "MEMORY",
      r.after ?? r.before ?? "-",
    ]);
    writeOut(
      io,
      renderTable(
        [
          { header: "TIME", maxWidth: 16 },
          { header: "ACTION", maxWidth: 8 },
          { header: "ENTRY ID", maxWidth: 20 },
          { header: "TOPIC", maxWidth: 14 },
          { header: "TEXT", maxWidth: 50 },
        ],
        rows,
      ),
    );
    return 0;
  }

  writeErr(
    io,
    `[grokbot-link memory] Unknown subcommand "${action}". Expected read, add, edit, delete, or journal.`,
  );
  return 1;
}

// ---------------------------------------------------------------------------
// 8. `events` — Untrusted event ledger (`emit`, `list`, `tail`)
// ---------------------------------------------------------------------------

export async function cmdEvents(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags, positional } = parseCliArgs(argv);
  const action = (positional[0] ?? "list").toLowerCase();

  if (getBoolFlag(flags, "help") || action === "help") {
    writeOut(
      io,
      [
        "Usage: grokbot-link events <emit|list|tail> [options]",
        "",
        "Ingest or inspect monthly sharded external untrusted events, or tail live SSE.",
        "",
        "Subcommands:",
        "  emit   --source <src> --type <type> [--event-id <id>] [--thread-key <k>]",
        "         [--title <t>] [--summary <s>] [--payload <json>] [--bot <id|name>]",
        "         [--group <id|name>] [--dry-run] [--json]",
        "  list   [--book <events-YYYY-MM.jsonl>] [--bot <id|name>] [--limit 50] [--json]",
        "  tail   [--endpoint <url>] [--token-file <path>] [--bot <id>] [--group <id>]",
        "         [--types <a,b>] [--last-event-id <id>] [--json]",
      ].join("\n"),
    );
    return 0;
  }

  const pathOpts: PathResolveOptions | undefined =
    io?.paths ?? (io?.env ? { env: io.env } : undefined);
  const paths = resolveAllPaths(pathOpts);
  const asJson = getBoolFlag(flags, "json");

  if (action === "emit") {
    const source = getStringFlag(flags, "source");
    const type = getStringFlag(flags, "type");
    if (!source || !type) {
      writeErr(
        io,
        "[grokbot-link events] emit requires --source <src> and --type <type>.",
      );
      return 1;
    }

    let payload: unknown = undefined;
    const rawPayload = getStringFlag(flags, "payload");
    if (rawPayload !== undefined) {
      try {
        payload = JSON.parse(rawPayload);
      } catch {
        writeErr(io, "[grokbot-link events] --payload must be valid JSON.");
        return 1;
      }
    }

    let target:
      | { kind: "bot" | "group"; id: string; isPrivate?: boolean }
      | undefined;
    const botFlag = getStringFlag(flags, "bot");
    const groupFlag = getStringFlag(flags, "group");
    if (botFlag && groupFlag) {
      writeErr(
        io,
        "[grokbot-link events] Specify at most one of --bot or --group.",
      );
      return 1;
    }
    if (botFlag) {
      const router = createFastRouter(io);
      let resolved = null;
      try {
        resolved = router.resolveBot(botFlag);
      } catch {
        resolved = null;
      }
      target = {
        kind: "bot",
        id: resolved?.id ?? botFlag,
        isPrivate: resolved?.private ?? false,
      };
    } else if (groupFlag) {
      const vgroups = new VirtualGroupOrchestrator(paths.groupsFile);
      const router = createFastRouter(io);
      const roster = router.listBots({ includeHidden: true, limit: 500 });
      const resolved = vgroups.resolveGroup(groupFlag, roster.bots);
      target = {
        kind: "group",
        id: resolved?.id ?? groupFlag,
      };
    }

    const ledger = new EventLedger(paths.eventsDir);
    const result = ledger.ingest({
      source,
      type,
      eventId: getStringFlag(flags, "event-id"),
      threadKey: getStringFlag(flags, "thread-key"),
      title: getStringFlag(flags, "title"),
      summary: getStringFlag(flags, "summary"),
      payload,
      target,
      dryRun: getBoolFlag(flags, "dry-run"),
    });

    if (asJson) {
      writeOut(io, JSON.stringify(result, null, 2));
    } else {
      writeOut(
        io,
        `Event ${result.ledgerEventId} [${result.status}] (trust=${result.trust}, book=${result.book})`,
      );
    }
    return 0;
  }

  if (action === "list") {
    const ledger = new EventLedger(paths.eventsDir);
    let privateBotId: string | undefined;
    const botFlag = getStringFlag(flags, "bot");
    if (botFlag) {
      const router = createFastRouter(io);
      try {
        const resolved = router.resolveBot(botFlag);
        privateBotId = resolved?.id ?? botFlag;
      } catch {
        privateBotId = botFlag;
      }
    }
    const records = ledger.listRecent({
      book: getStringFlag(flags, "book"),
      privateBotId,
      limit: getNumberFlag(flags, "limit") ?? 50,
    });

    if (asJson) {
      writeOut(io, JSON.stringify({ count: records.length, events: records }, null, 2));
      return 0;
    }
    if (records.length === 0) {
      writeOut(io, "No events recorded in the selected ledger book.");
      return 0;
    }

    const rows = records.map((e) => [
      e.ledgerEventId,
      formatShortTime(e.time),
      e.source,
      e.type,
      e.dryRun ? "dry_run" : "accepted",
      e.title ?? e.summary ?? "-",
    ]);
    writeOut(
      io,
      renderTable(
        [
          { header: "EVENT ID", maxWidth: 16 },
          { header: "TIME", maxWidth: 16 },
          { header: "SOURCE", maxWidth: 16 },
          { header: "TYPE", maxWidth: 20 },
          { header: "STATUS", maxWidth: 10 },
          { header: "TITLE / SUMMARY", maxWidth: 40 },
        ],
        rows,
      ),
    );
    return 0;
  }

  if (action === "tail" || action === "stream") {
    const env = io?.env ?? process.env;
    const baseUrl = discoverEndpoint(getStringFlag(flags, "endpoint"), { env });
    const token = resolveToken(getStringFlag(flags, "token-file"), { env });
    const queryParams = new URLSearchParams();
    const botId = getStringFlag(flags, "bot");
    const groupId = getStringFlag(flags, "group");
    const types = getStringFlag(flags, "types");
    if (botId) queryParams.set("botId", botId);
    if (groupId) queryParams.set("groupId", groupId);
    if (types) queryParams.set("types", types);

    const qs = queryParams.toString();
    const streamUrl = `${baseUrl}/v1/events/stream${qs ? `?${qs}` : ""}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      Accept: "text/event-stream",
    };
    const lastId = getStringFlag(flags, "last-event-id");
    if (lastId) headers["Last-Event-ID"] = lastId;

    const ctrl = new AbortController();
    const onStop = () => ctrl.abort();
    process.once("SIGINT", onStop);
    process.once("SIGTERM", onStop);

    try {
      const res = await fetch(streamUrl, {
        method: "GET",
        headers,
        signal: ctrl.signal,
      });
      if (!res.ok) {
        const detail = await res.text().catch(() => "");
        writeErr(
          io,
          `[grokbot-link events] SSE stream failed (HTTP ${res.status}): ${sanitizeErrorMessage(detail)}`,
        );
        return 1;
      }
      if (!res.body) {
        writeErr(io, "[grokbot-link events] SSE response contained no body.");
        return 1;
      }
      await consumeSse(res.body, (frame) => {
        if (asJson) {
          writeOut(io, JSON.stringify(frame));
        } else {
          const ts = new Date().toISOString().slice(11, 19);
          const payloadStr =
            typeof frame.data === "string"
              ? frame.data
              : JSON.stringify(frame.data);
          writeOut(
            io,
            `[${ts}] ${frame.id ? `#${frame.id} ` : ""}${frame.event}: ${payloadStr}`,
          );
        }
      });
      return 0;
    } catch (err) {
      if (ctrl.signal.aborted) return 0;
      writeErr(io, `[grokbot-link events] ${sanitizeErrorMessage(err)}`);
      return 1;
    } finally {
      process.off("SIGINT", onStop);
      process.off("SIGTERM", onStop);
    }
  }

  writeErr(
    io,
    `[grokbot-link events] Unknown subcommand "${action}". Expected emit, list, or tail.`,
  );
  return 1;
}

// ---------------------------------------------------------------------------
// 9. `groups` — Native + local virtual multi-bot groups
// ---------------------------------------------------------------------------

export async function cmdGroups(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags, positional } = parseCliArgs(argv);
  const action = (positional[0] ?? "list").toLowerCase();

  if (getBoolFlag(flags, "help") || action === "help") {
    writeOut(
      io,
      [
        "Usage: grokbot-link groups <list|create|delete> [options]",
        "",
        "List native Grok Bot groups and manage local virtual multi-bot groups.",
        "",
        "Subcommands:",
        "  list     [--json]",
        "  create   --name <name> --members <bot1,bot2,...> [--mode fanout|serial]",
        "           [--work-dir <dir>] [--description <desc>] [--json]",
        "  delete   <groupIdOrName> [--json]",
      ].join("\n"),
    );
    return 0;
  }

  const pathOpts: PathResolveOptions | undefined =
    io?.paths ?? (io?.env ? { env: io.env } : undefined);
  const paths = resolveAllPaths(pathOpts);
  const router = createFastRouter(io);
  const vgroups = new VirtualGroupOrchestrator(paths.groupsFile);
  const asJson = getBoolFlag(flags, "json");

  if (action === "list") {
    const roster = router.listBots({ includeHidden: true, limit: 500 });
    const groups = vgroups.listCombinedGroups(roster.bots);

    if (asJson) {
      writeOut(io, JSON.stringify({ total: groups.length, groups }, null, 2));
      return 0;
    }
    if (groups.length === 0) {
      writeOut(
        io,
        'No native or virtual groups found. Create one with `grokbot-link groups create --name "Squad" --members "BotA,BotB"`.',
      );
      return 0;
    }

    const rows = groups.map((g) => [
      g.kind.toUpperCase(),
      g.name,
      g.id,
      g.mode,
      g.busy ? "BUSY" : "idle",
      g.members.map((m) => m.name).join(", ") || "-",
    ]);
    const table = renderTable(
      [
        { header: "KIND", maxWidth: 8 },
        { header: "NAME", maxWidth: 24 },
        { header: "ID", maxWidth: 20 },
        { header: "MODE", maxWidth: 8 },
        { header: "STATE", maxWidth: 6 },
        { header: "MEMBERS", maxWidth: 44 },
      ],
      rows,
    );
    writeOut(io, `Groups: ${groups.length}\n\n${table}`);
    return 0;
  }

  if (action === "create") {
    const name = getStringFlag(flags, "name");
    const memberNames = splitCsvFlag(getStringFlag(flags, "members"));
    if (!name || !memberNames || memberNames.length === 0) {
      writeErr(
        io,
        '[grokbot-link groups] create requires --name "<name>" and --members "<bot1,bot2>".',
      );
      return 1;
    }

    const modeRaw = (getStringFlag(flags, "mode") ?? "fanout").toLowerCase();
    if (modeRaw !== "fanout" && modeRaw !== "serial") {
      writeErr(
        io,
        `[grokbot-link groups] Invalid --mode "${modeRaw}". Expected fanout or serial.`,
      );
      return 1;
    }

    const members: GroupMemberRef[] = memberNames.map((ref) => {
      try {
        const resolved = router.resolveBot(ref);
        if (resolved) return { id: resolved.id, name: resolved.name };
      } catch {
        // Use raw ref if unresolved
      }
      return { id: ref, name: ref };
    });

    const created = vgroups.createGroup({
      name,
      members,
      mode: modeRaw,
      workDir: getStringFlag(flags, "work-dir"),
      description: getStringFlag(flags, "description"),
    });

    if (asJson) {
      writeOut(io, JSON.stringify({ ok: true, group: created }, null, 2));
    } else {
      writeOut(
        io,
        `Created virtual group "${created.name}" (${created.id}, mode=${created.mode}, members=${created.members.map((m) => m.name).join(", ")}).`,
      );
    }
    return 0;
  }

  if (action === "delete" || action === "rm" || action === "remove") {
    const ref = getStringFlag(flags, "id") ?? positional[1];
    if (!ref) {
      writeErr(
        io,
        "[grokbot-link groups] delete requires <groupIdOrName>.",
      );
      return 1;
    }
    const existing = vgroups.resolveGroup(ref, []);
    const targetId = existing?.id ?? ref;
    const deleted = vgroups.deleteGroup(targetId);
    if (!deleted) {
      writeErr(
        io,
        `[grokbot-link groups] Virtual group "${ref}" not found.`,
      );
      return 1;
    }
    if (asJson) {
      writeOut(io, JSON.stringify({ ok: true, deleted: true, id: targetId }, null, 2));
    } else {
      writeOut(io, `Deleted virtual group ${targetId}.`);
    }
    return 0;
  }

  writeErr(
    io,
    `[grokbot-link groups] Unknown subcommand "${action}". Expected list, create, or delete.`,
  );
  return 1;
}

// ---------------------------------------------------------------------------
// 10. `serve` — Unified local HTTP + SSE + Streamable HTTP /mcp control plane
// ---------------------------------------------------------------------------

export async function cmdServe(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags } = parseCliArgs(argv);
  if (getBoolFlag(flags, "help")) {
    writeOut(
      io,
      [
        "Usage: grokbot-link serve [options]",
        "",
        "Start the unified local control-plane server (REST /v1/*, SSE, Streamable HTTP /mcp).",
        "Binds strictly to 127.0.0.1 by default with scrypt Bearer auth & DNS-rebinding guards.",
        "",
        "Options:",
        "  --host <ip>        Bind host (default: 127.0.0.1)",
        "  --port <num>       Bind port (default: 17840, 0 for ephemeral port)",
        "  --openai-compat    Enable opt-in /compat/openai/v1/* endpoints",
        "  --hub              Enable opt-in L2 Reverse Connector Task-Hub (/hub/mcp)",
        "  --confirm-lan      Explicit confirmation required for non-loopback --host",
        "  --json             Emit startup metadata as JSON (never prints tokens)",
      ].join("\n"),
    );
    return 0;
  }

  const host = getStringFlag(flags, "host");
  const port = getNumberFlag(flags, "port");
  const confirmLan = getBoolFlag(flags, "confirm-lan");
  const enableOpenAiCompat = flags["openai-compat"] !== undefined
    ? getBoolFlag(flags, "openai-compat")
    : undefined;
  const enableConnectorHub = flags.hub !== undefined
    ? getBoolFlag(flags, "hub")
    : undefined;
  const asJson = getBoolFlag(flags, "json");

  const pathOpts: PathResolveOptions | undefined =
    io?.paths ?? (io?.env ? { env: io.env } : undefined);

  const { startControlPlaneServer } = await import("../control-plane/server.js");

  const server = await startControlPlaneServer({
    ...(pathOpts ? { paths: pathOpts } : {}),
    ...(io?.env ? { env: io.env } : {}),
    ...(host ? { host } : {}),
    ...(port !== undefined ? { port } : {}),
    ...(confirmLan ? { confirmLan: true } : {}),
    ...(enableOpenAiCompat !== undefined ? { enableOpenAiCompat } : {}),
    ...(enableConnectorHub !== undefined ? { enableConnectorHub } : {}),
  });

  const info = server.getInfo();
  if (asJson) {
    writeOut(io, JSON.stringify({ event: "server.started", ...info }, null, 2));
  } else {
    const rows: string[][] = [
      ["Base URL", info.baseUrl ?? "-"],
      ["MCP Streamable HTTP", info.mcpUrl ?? "-"],
      [
        "OpenAI Compat",
        info.openaiCompatEnabled ? (info.openaiUrl ?? "enabled") : "disabled (use --openai-compat)",
      ],
      [
        "L2 Connector Hub",
        info.connectorHubEnabled ? (info.hubMcpUrl ?? "enabled") : "disabled (use --hub)",
      ],
      ["Discovery File", `${info.endpointPath} (0600)`],
      ["PID", String(process.pid)],
    ];
    const table = renderTable(
      [
        { header: "ENDPOINT", maxWidth: 22 },
        { header: "VALUE", maxWidth: 72 },
      ],
      rows,
    );
    writeOut(
      io,
      `grokbot-link control plane listening (0 focus steals · 0 open debug ports)\n\n${table}\n\nPress Ctrl+C to stop cleanly.`,
    );
  }

  return await new Promise<number>((resolveExit) => {
    let stopping = false;
    const shutdown = () => {
      if (stopping) return;
      stopping = true;
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);
      void server.stop().finally(() => resolveExit(0));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });
}

// ---------------------------------------------------------------------------
// 11. `version`
// ---------------------------------------------------------------------------

export async function cmdVersion(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags } = parseCliArgs(argv);
  const meta = readPackageMeta();
  const payload = {
    name: meta.name,
    version: meta.version,
    license: meta.license,
    node: process.version,
    platform: process.platform,
    arch: process.arch,
  };

  if (getBoolFlag(flags, "json")) {
    writeOut(io, JSON.stringify(payload, null, 2));
  } else {
    writeOut(
      io,
      `${meta.name} v${meta.version} (Node ${process.version}, ${meta.license})`,
    );
  }
  return 0;
}

// ---------------------------------------------------------------------------
// 12. `help`
// ---------------------------------------------------------------------------

export interface CliCommandSummary {
  name: string;
  layer: string;
  description: string;
}

export const CLI_COMMAND_CATALOG: ReadonlyArray<CliCommandSummary> = [
  {
    name: "doctor",
    layer: "L0 + Config",
    description: "Read-only health, security (9333 scan), Squirrel update, and webhook audit",
  },
  {
    name: "init",
    layer: "Setup",
    description: "Auto-configure Antigravity, Claude Code, Codex, or Cursor + mint 0600 token",
  },
  {
    name: "token",
    layer: "Auth",
    description: "Create, list, and revoke scrypt-hashed gb_live_* scoped Bearer tokens",
  },
  {
    name: "webhook",
    layer: "L1 Config",
    description: "Add, list, validate, and remove Bearer crsr_... Routine Webhook aliases",
  },
  {
    name: "service",
    layer: "OS Daemon",
    description: "Print zero-focus macOS LaunchAgent plist or Linux systemd user unit",
  },
  {
    name: "serve",
    layer: "Control Plane",
    description: "Start loopback HTTP + SSE + Streamable HTTP /mcp (+ opt-in OpenAI/Hub)",
  },
  {
    name: "mcp",
    layer: "MCP stdio",
    description: "Zero-dep JSON-RPC stdio MCP bridge (auto-discovers or starts daemon)",
  },
  {
    name: "baton",
    layer: "REST + SSE",
    description: "Zero-polling send/wait (--mode any|all), Git diff proof, exit codes 0/2/3/124/1",
  },
  {
    name: "send",
    layer: "REST + SSE",
    description: "Shortcut for `baton send`",
  },
  {
    name: "wait",
    layer: "REST + SSE",
    description: "Shortcut for `baton wait`",
  },
  {
    name: "bots",
    layer: "L0 (0ms)",
    description: "List bots, unread/busy/HITL flags, active layers, and webhook aliases",
  },
  {
    name: "routines",
    layer: "L0 (0ms)",
    description: "List all Routines (immune to SAND_AWAY_PARK background sleep)",
  },
  {
    name: "usage",
    layer: "L0 (0ms)",
    description: "Inspect shared weekly Grok Bot quota, reset countdown, and Quota Guard",
  },
  {
    name: "inbox",
    layer: "L0 (0ms)",
    description: "List pending HITL approval & widget cards with grokbot:// deep links",
  },
  {
    name: "trace",
    layer: "L0 (0ms)",
    description: "Inspect bot-to-bot (fromAgent -> toAgent) handoff graph",
  },
  {
    name: "search-x",
    layer: "L3 / L1",
    description: "Dual-mode X (Twitter) intelligence (fast xAI API or deep cloud Bot)",
  },
  {
    name: "memory",
    layer: "Control Plane",
    description: "Read, add, edit, delete, or audit 3-scope Markdown memory (bot/group/team)",
  },
  {
    name: "events",
    layer: "Control Plane",
    description: "Emit/list monthly sharded untrusted events or tail live SSE stream",
  },
  {
    name: "groups",
    layer: "Control Plane",
    description: "List native & virtual groups, or create/delete local virtual groups",
  },
  {
    name: "fleet",
    layer: "L0 + YAML",
    description: "Declarative Fleet-as-Code plan & sanitized export against grokbot.yaml",
  },
  {
    name: "top",
    layer: "L0 + TUI",
    description: "Zero-dep ANSI live telemetry dashboard (quota bar, runs, L0-L5, inbox, trace)",
  },
  {
    name: "version",
    layer: "Meta",
    description: "Show installed grokbot-link version and runtime info",
  },
  {
    name: "help",
    layer: "Meta",
    description: "Show CLI usage or help for a specific subcommand",
  },
];

export async function cmdHelp(
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const { flags, positional } = parseCliArgs(argv);
  const meta = readPackageMeta();

  const topic = positional[0]?.toLowerCase();
  if (topic && topic !== "help") {
    const directMap: Record<
      string,
      (args: string[], cmdIo?: CliCommandIo) => Promise<number>
    > = {
      bots: cmdBots,
      routines: cmdRoutines,
      usage: cmdUsage,
      inbox: cmdInbox,
      trace: cmdTrace,
      "search-x": cmdSearchX,
      memory: cmdMemory,
      events: cmdEvents,
      groups: cmdGroups,
      serve: cmdServe,
    };
    const handler = directMap[topic];
    if (handler) {
      return handler(["--help"], io);
    }
  }

  if (getBoolFlag(flags, "json")) {
    writeOut(
      io,
      JSON.stringify(
        {
          name: meta.name,
          aliases: ["gblink"],
          version: meta.version,
          license: meta.license,
          commands: CLI_COMMAND_CATALOG,
          exitCodes: {
            "0": "completed / healthy",
            "2": "waiting_human (requires human input or approval)",
            "3": "failed, stopped, or quota/blocked",
            "124": "timed_out (safe to re-run wait)",
            "1": "usage, auth, or transport error",
          },
        },
        null,
        2,
      ),
    );
    return 0;
  }

  const table = renderTable(
    [
      { header: "COMMAND", maxWidth: 12 },
      { header: "LAYER", maxWidth: 14 },
      { header: "DESCRIPTION", maxWidth: 74 },
    ],
    CLI_COMMAND_CATALOG.map((c) => [c.name, c.layer, c.description]),
  );

  writeOut(
    io,
    [
      `${meta.name} v${meta.version} (alias: gblink) — ${meta.license}`,
      "Zero-dependency, zero-focus-stealing CLI & MCP control plane for Grok Bot.",
      "",
      "Usage: grokbot-link <command> [options]",
      "",
      table,
      "",
      "Global Options:",
      "  --json                 Emit machine-readable JSON output",
      "  --endpoint <url>       Override control-plane base URL",
      "  --token-file <path>    Path to Bearer token file (default: cli-token.txt)",
      "  -h, --help             Show help for any command",
      "  -v, --version          Show installed version",
      "",
      "Deterministic Exit Codes (baton wait / send --wait):",
      "  0    completed         2    waiting_human       3    failed / stopped / quota-blocked",
      "  124  timed_out         1    usage / auth / transport error",
      "",
      "Run `grokbot-link <command> --help` for detailed flags.",
    ].join("\n"),
  );
  return 0;
}

// ---------------------------------------------------------------------------
// Unified Command Dispatcher for `bin/cli.js`
// ---------------------------------------------------------------------------

export async function runCommandCli(
  command: string,
  argv: string[],
  io?: CliCommandIo,
): Promise<number> {
  const normalized = (command || "help").trim().toLowerCase();
  try {
    switch (normalized) {
      case "bots":
        return await cmdBots(argv, io);
      case "routines":
        return await cmdRoutines(argv, io);
      case "usage":
        return await cmdUsage(argv, io);
      case "inbox":
        return await cmdInbox(argv, io);
      case "trace":
        return await cmdTrace(argv, io);
      case "search-x":
        return await cmdSearchX(argv, io);
      case "memory":
        return await cmdMemory(argv, io);
      case "events":
        return await cmdEvents(argv, io);
      case "groups":
        return await cmdGroups(argv, io);
      case "serve":
        return await cmdServe(argv, io);
      case "version":
      case "--version":
      case "-v":
        return await cmdVersion(argv, io);
      case "help":
      case "--help":
      case "-h":
        return await cmdHelp(argv, io);
      default:
        writeErr(
          io,
          `[grokbot-link] Unknown command "${command}". Run \`grokbot-link help\` for available commands.`,
        );
        return 1;
    }
  } catch (err) {
    writeErr(io, `[grokbot-link ${normalized}] ${sanitizeErrorMessage(err)}`);
    return 1;
  }
}
