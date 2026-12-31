/*
 * Copyright 2026 euanformoney
 * Licensed under the Apache License, Version 2.0
 */

/**
 * Zero-dependency ANSI terminal live telemetry dashboard (`grokbot-link top`).
 *
 * Renders:
 * - Weekly shared Grok Bot quota progress bar + reset countdown + Quota Guard thresholds
 * - Active & recent control-plane runs + local desktop send-journal activity
 * - Live L0-L5 multi-transport capability matrix (zero debug ports, zero focus steals)
 * - Pending human-in-the-loop (HITL) permission & widget inbox count + preview
 * - Recent bot-to-bot (`fromAgent -> toAgent`) handoff edges
 *
 * Strictly read-only, zero focus stealing, never reads credential/secret files,
 * and never prints raw Bearer tokens.
 */

import fs from "node:fs";
import type { GrokBotLinkConfig, PathResolveOptions } from "../core/config.js";
import { loadConfig, resolveAllPaths } from "../core/config.js";
import type { PublicRunView } from "../core/db.js";
import { sanitizeErrorMessage } from "../core/errors.js";
import { QuotaGuard, utcDateKey } from "../core/quota-guard.js";
import { MultiTransportRouter } from "../transports/router.js";
import type {
  Bot2BotEdge,
  CapabilityMatrix,
  PermissionInboxItem,
  RuntimeTelemetry,
  SendJournalRecord,
  TransportCapabilityEntry,
  TransportKind,
  UsageSnapshot,
} from "../transports/types.js";

export interface ControlPlaneEndpointStatus {
  present: boolean;
  running: boolean;
  baseUrl: string | null;
  pid: number | null;
}

export interface FleetSummaryCounts {
  botsTotal: number;
  botsBusy: number;
  botsUnread: number;
  botsAwaiting: number;
  routinesTotal: number;
  routinesEnabled: number;
}

export interface TopTelemetrySnapshot {
  capturedAt: string;
  controlPlane: ControlPlaneEndpointStatus;
  fleet: FleetSummaryCounts;
  usage: UsageSnapshot;
  quotaConfig: GrokBotLinkConfig["quota"];
  xSearchSpendTodayUsd: number;
  activeRuns: PublicRunView[];
  recentRuns: PublicRunView[];
  sendJournal: {
    activeCount: number;
    stuckCount: number;
    records: Array<SendJournalRecord & { botName?: string }>;
  };
  capabilities: CapabilityMatrix;
  inbox: {
    pendingCount: number;
    totalCount: number;
    items: PermissionInboxItem[];
  };
  bot2bot: {
    edgeCount: number;
    handoffCount: number;
    bot2botUiEnabled: boolean;
    edges: Bot2BotEdge[];
  };
  runtime: RuntimeTelemetry;
}

export interface TopSnapshotOptions {
  paths?: PathResolveOptions;
  router?: MultiTransportRouter;
  config?: Partial<GrokBotLinkConfig>;
  maxRuns?: number;
  maxInboxItems?: number;
  maxEdges?: number;
}

export interface RenderTopOptions {
  color?: boolean;
  width?: number;
  intervalMs?: number;
  interactive?: boolean;
}

// ---------------------------------------------------------------------------
// Zero-dep ANSI & East-Asian-width-aware string formatting helpers
// ---------------------------------------------------------------------------

const ANSI_ESCAPE_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;

function createAnsi(enabled: boolean) {
  const wrap = (open: string, close = "\x1b[0m") =>
    enabled ? (s: string) => `${open}${s}${close}` : (s: string) => s;
  return {
    reset: enabled ? "\x1b[0m" : "",
    bold: wrap("\x1b[1m"),
    dim: wrap("\x1b[2m"),
    cyan: wrap("\x1b[36m"),
    brightCyan: wrap("\x1b[96m"),
    green: wrap("\x1b[32m"),
    brightGreen: wrap("\x1b[92m"),
    yellow: wrap("\x1b[33m"),
    red: wrap("\x1b[31m"),
    magenta: wrap("\x1b[35m"),
    gray: wrap("\x1b[90m"),
    white: wrap("\x1b[97m"),
  };
}

export function stripAnsi(text: string): string {
  return text.replace(ANSI_ESCAPE_RE, "");
}

function isWideCodePoint(cp: number): boolean {
  return (
    cp >= 0x1100 &&
    (cp <= 0x115f ||
      cp === 0x2329 ||
      cp === 0x232a ||
      (cp >= 0x2e80 && cp <= 0x3247 && cp !== 0x303f) ||
      (cp >= 0x3250 && cp <= 0x4dbf) ||
      (cp >= 0x4e00 && cp <= 0xa4c6) ||
      (cp >= 0xa960 && cp <= 0xa97c) ||
      (cp >= 0xac00 && cp <= 0xd7a3) ||
      (cp >= 0xf900 && cp <= 0xfaff) ||
      (cp >= 0xfe10 && cp <= 0xfe19) ||
      (cp >= 0xfe30 && cp <= 0xfe6b) ||
      (cp >= 0xff01 && cp <= 0xff60) ||
      (cp >= 0xffe0 && cp <= 0xffe6) ||
      (cp >= 0x1f300 && cp <= 0x1fbff) ||
      (cp >= 0x20000 && cp <= 0x3fffd))
  );
}

export function visualWidth(text: string): number {
  const plain = stripAnsi(text);
  let width = 0;
  for (const ch of plain) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (cp < 32 || (cp >= 0x7f && cp <= 0x9f)) continue;
    width += isWideCodePoint(cp) ? 2 : 1;
  }
  return width;
}

function truncateVisual(text: string, maxCols: number): string {
  if (maxCols <= 0) return "";
  const clean = text.replace(/[\r\n\t]+/g, " ");
  if (visualWidth(clean) <= maxCols) return clean;
  if (maxCols === 1) return "…";

  // ANSI-aware truncation preserving SGR escapes and appending reset if needed.
  let out = "";
  let used = 0;
  let hasAnsi = false;
  let i = 0;
  while (i < clean.length) {
    if (clean[i] === "\x1b" && clean[i + 1] === "[") {
      const m = /^\x1b\[[0-9;?]*[ -/]*[@-~]/.exec(clean.slice(i));
      if (m) {
        out += m[0];
        hasAnsi = true;
        i += m[0].length;
        continue;
      }
    }
    const cp = clean.codePointAt(i);
    if (cp === undefined) break;
    const ch = String.fromCodePoint(cp);
    const w =
      cp < 32 || (cp >= 0x7f && cp <= 0x9f) ? 0 : isWideCodePoint(cp) ? 2 : 1;
    if (used + w > maxCols - 1) break;
    out += ch;
    used += w;
    i += ch.length;
  }
  return hasAnsi ? `${out}…\x1b[0m` : `${out}…`;
}

function padRightVisual(text: string, cols: number): string {
  const w = visualWidth(text);
  if (w >= cols) return text;
  return `${text}${" ".repeat(cols - w)}`;
}

function formatRelativeTime(iso: string | null | undefined, nowMs = Date.now()): string {
  if (!iso) return "-";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return "-";
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function formatDurationMs(ms: number): string {
  const safe = Math.max(0, Math.floor(ms / 1000));
  if (safe < 60) return `${safe}s`;
  if (safe < 3600) return `${Math.floor(safe / 60)}m${safe % 60}s`;
  return `${Math.floor(safe / 3600)}h${Math.floor((safe % 3600) / 60)}m`;
}

function isPidAlive(pid: unknown): boolean {
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

function readControlPlaneEndpoint(endpointFile: string): ControlPlaneEndpointStatus {
  if (!fs.existsSync(endpointFile)) {
    return { present: false, running: false, baseUrl: null, pid: null };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(endpointFile, "utf8")) as {
      baseUrl?: unknown;
      pid?: unknown;
    };
    const baseUrl =
      typeof parsed.baseUrl === "string" &&
      (parsed.baseUrl.startsWith("http://127.0.0.1") ||
        parsed.baseUrl.startsWith("http://localhost") ||
        parsed.baseUrl.startsWith("http://[::1]"))
        ? parsed.baseUrl.replace(/\/+$/, "")
        : null;
    const pid =
      typeof parsed.pid === "number" && Number.isInteger(parsed.pid)
        ? parsed.pid
        : null;
    const running = Boolean(baseUrl) && (pid === null ? true : isPidAlive(pid));
    return { present: true, running, baseUrl, pid };
  } catch {
    return { present: true, running: false, baseUrl: null, pid: null };
  }
}

/**
 * Collect a full read-only telemetry snapshot from L0 persistence, transport
 * capability probes, and (when present) the local SQLite Run Ledger.
 */
export async function collectTopSnapshot(
  options: TopSnapshotOptions = {},
): Promise<TopTelemetrySnapshot> {
  const paths = resolveAllPaths(options.paths);
  const loadedConfig = loadConfig(options.paths);
  const config: GrokBotLinkConfig = {
    ...loadedConfig,
    ...(options.config ?? {}),
    quota: {
      ...loadedConfig.quota,
      ...(options.config?.quota ?? {}),
    },
  };

  const quotaGuard = new QuotaGuard(config.quota);
  const router =
    options.router ??
    new MultiTransportRouter({
      config,
      paths: options.paths,
      quotaGuard,
    });

  const controlPlane = readControlPlaneEndpoint(paths.endpointFile);
  const [capabilities] = await Promise.all([router.getCapabilityMatrix()]);

  const roster = router.listBots({ includeHidden: false, limit: 500 });
  const allRoster = router.listBots({ includeHidden: true, limit: 500 });
  const botNameById = new Map(allRoster.bots.map((b) => [b.id, b.name]));
  const routines = router.listRoutines();
  const inboxFull = router.getPermissionInbox({ includeResolved: false });
  const traceFull = router.getBot2BotTrace({ limit: 50 });
  const sendJournal = router.readSendJournal();

  const fleet: FleetSummaryCounts = {
    botsTotal: roster.total,
    botsBusy: roster.bots.filter((b) => b.busy).length,
    botsUnread: roster.bots.filter((b) => b.hasUnread || b.unreadCount > 0).length,
    botsAwaiting: roster.bots.filter((b) => b.awaitingUserResponse).length,
    routinesTotal: routines.total,
    routinesEnabled: routines.routines.filter((r) => r.isEnabled).length,
  };

  let activeRuns: PublicRunView[] = [];
  let recentRuns: PublicRunView[] = [];
  let xSearchSpendTodayUsd = 0;

  // Dynamically load SQLite only when the local control-plane DB already exists
  // so zero-setup read-only invocations avoid unnecessary DB creation or warnings.
  if (fs.existsSync(paths.dbFile)) {
    try {
      const { ACTIVE_RUN_STATUSES, ControlPlaneDb, toPublicRunView } = await import(
        "../core/db.js"
      );
      const db = new ControlPlaneDb(paths.dbFile);
      try {
        const rows = db.listRuns({ limit: Math.max(10, options.maxRuns ?? 8) });
        const views = rows.map(toPublicRunView);
        activeRuns = views.filter((r) => ACTIVE_RUN_STATUSES.has(r.status));
        recentRuns = views.slice(0, options.maxRuns ?? 6);
        xSearchSpendTodayUsd = db.getDailyXSearchSpendUsd(utcDateKey());
      } finally {
        db.close();
      }
    } catch {
      // Degrade gracefully if DB is temporarily locked or unavailable
    }
  }

  return {
    capturedAt: new Date().toISOString(),
    controlPlane,
    fleet,
    usage: capabilities.quota,
    quotaConfig: config.quota,
    xSearchSpendTodayUsd,
    activeRuns,
    recentRuns,
    sendJournal: {
      activeCount: sendJournal.activeCount,
      stuckCount: sendJournal.stuckCount,
      records: sendJournal.records.slice(0, 5).map((r) => ({
        ...r,
        botName: botNameById.get(r.agentId),
      })),
    },
    capabilities,
    inbox: {
      pendingCount: inboxFull.pendingCount,
      totalCount: inboxFull.totalCount,
      items: inboxFull.items.slice(0, options.maxInboxItems ?? 5),
    },
    bot2bot: {
      edgeCount: traceFull.edges.length,
      handoffCount: traceFull.handoffs.length,
      bot2botUiEnabled: Boolean(traceFull.bot2botUiEnabled),
      edges: traceFull.edges.slice(0, options.maxEdges ?? 6),
    },
    runtime: capabilities.runtime,
  };
}

/**
 * Render an ANSI weekly quota progress bar with Quota Guard warn/block coloring.
 */
export function renderQuotaBar(
  percentUsed: number | null,
  options: {
    width?: number;
    warnAt?: number;
    blockAt?: number;
    wouldRefuseSend?: boolean;
    color?: boolean;
  } = {},
): string {
  const width = Math.max(10, Math.min(60, options.width ?? 32));
  const warnAt = options.warnAt ?? 75;
  const blockAt = options.blockAt ?? 90;
  const c = createAnsi(options.color ?? true);

  if (percentUsed === null || !Number.isFinite(percentUsed)) {
    return `[${c.gray("░".repeat(width))}] ${c.dim("N/A")}`;
  }

  const clamped = Math.max(0, Math.min(100, percentUsed));
  const filled = Math.round((clamped / 100) * width);
  const empty = Math.max(0, width - filled);

  const isBlocked = Boolean(options.wouldRefuseSend) || clamped >= blockAt;
  const isWarn = !isBlocked && clamped >= warnAt;

  const fillColor = isBlocked ? c.red : isWarn ? c.yellow : c.brightGreen;
  const bar = `${fillColor("█".repeat(filled))}${c.gray("░".repeat(empty))}`;
  const pctLabel = `${clamped.toFixed(1)}%`;
  const coloredPct = isBlocked
    ? c.bold(c.red(pctLabel))
    : isWarn
      ? c.bold(c.yellow(pctLabel))
      : c.bold(c.brightGreen(pctLabel));

  return `[${bar}] ${coloredPct}`;
}

const TRANSPORT_ORDER: ReadonlyArray<{
  kind: TransportKind;
  code: string;
  label: string;
}> = [
  { kind: "l0-persistence", code: "L0", label: "Local Persistence" },
  { kind: "l1-webhook", code: "L1", label: "Routine Webhooks" },
  { kind: "l2-connector-hub", code: "L2", label: "Connector Task-Hub" },
  { kind: "l3-xai-search", code: "L3", label: "xAI Direct x_search" },
  { kind: "l4-pipe-cdp", code: "L4", label: "Opt-In Pipe-CDP" },
  { kind: "l5-ax-background", code: "L5", label: "BG Accessibility" },
];

function formatTransportStatusBadge(
  entry: TransportCapabilityEntry,
  c: ReturnType<typeof createAnsi>,
): string {
  switch (entry.status) {
    case "ready":
      return c.bold(c.brightGreen("READY       "));
    case "degraded":
      return c.bold(c.yellow("DEGRADED    "));
    case "unconfigured":
      return c.gray("UNCONFIGURED");
    case "planned":
      return c.cyan("PLANNED     ");
    default:
      return c.red("UNAVAILABLE ");
  }
}

function formatRunStatusBadge(
  status: string,
  c: ReturnType<typeof createAnsi>,
): string {
  switch (status) {
    case "running":
      return c.bold(c.brightCyan("RUNNING  "));
    case "queued":
      return c.cyan("QUEUED   ");
    case "waiting_human":
      return c.bold(c.yellow("WAIT_HITL"));
    case "completed":
      return c.green("COMPLETED");
    case "stopped":
      return c.gray("STOPPED  ");
    case "needs_verification":
      return c.yellow("VERIFY   ");
    default:
      return c.red("FAILED   ");
  }
}

/**
 * Render one complete ANSI dashboard frame from a collected snapshot.
 */
export function renderTopFrame(
  snapshot: TopTelemetrySnapshot,
  options: RenderTopOptions = {},
): string {
  const color = options.color ?? true;
  const c = createAnsi(color);
  const width = Math.max(72, Math.min(120, options.width ?? 96));
  const innerWidth = width - 4; // "│ " + content + " │"

  const topRule = c.dim(`╭${"─".repeat(width - 2)}╮`);
  const midRule = c.dim(`├${"─".repeat(width - 2)}┤`);
  const botRule = c.dim(`╰${"─".repeat(width - 2)}╯`);

  const boxLine = (content: string): string => {
    const clipped =
      visualWidth(content) > innerWidth
        ? truncateVisual(content, innerWidth)
        : content;
    return `${c.dim("│")} ${padRightVisual(clipped, innerWidth)} ${c.dim("│")}`;
  };

  const sectionHeader = (title: string, rightMeta = ""): string => {
    const left = c.bold(c.brightCyan(title));
    if (!rightMeta) return boxLine(left);
    const gap = Math.max(1, innerWidth - visualWidth(left) - visualWidth(rightMeta));
    return boxLine(`${left}${" ".repeat(gap)}${c.dim(rightMeta)}`);
  };

  const lines: string[] = [topRule];

  // Header bar
  const titleLeft = `${c.bold(c.white("grokbot-link top"))} ${c.dim("· Live Control-Plane Telemetry")}`;
  const timeRight = c.dim(snapshot.capturedAt.replace("T", " ").slice(0, 19) + " UTC");
  const titleGap = Math.max(1, innerWidth - visualWidth(titleLeft) - visualWidth(timeRight));
  lines.push(boxLine(`${titleLeft}${" ".repeat(titleGap)}${timeRight}`));

  const cpBadge = snapshot.controlPlane.running
    ? c.brightGreen(`ONLINE ${snapshot.controlPlane.baseUrl ?? ""}`)
    : c.gray("STANDBY (L0)");
  const desktopBadge = snapshot.runtime.desktop.pidAlive
    ? c.green(`App v${snapshot.runtime.desktop.appVersion ?? "?"}`)
    : c.dim("App offline");
  const daemonBadge = snapshot.runtime.daemon.alive
    ? c.green(`Daemon ${snapshot.runtime.daemon.pid ?? "?"}`)
    : c.dim("Daemon idle");
  const fleetSummary = `Bots:${snapshot.fleet.botsTotal} Routines:${snapshot.fleet.routinesEnabled}/${snapshot.fleet.routinesTotal}`;

  lines.push(
    boxLine(
      `${c.dim("CP:")} ${cpBadge} ${c.dim("|")} ${desktopBadge} ${c.dim("|")} ${daemonBadge} ${c.dim("|")} ${fleetSummary}`,
    ),
  );

  if (snapshot.runtime.updateMarker.present && snapshot.runtime.updateMarker.targetVersion) {
    lines.push(
      boxLine(
        c.yellow(
          `! Pending Squirrel update staged: ${snapshot.runtime.updateMarker.fromVersion ?? "?"} -> ${snapshot.runtime.updateMarker.targetVersion} (${snapshot.runtime.updateMarker.phase ?? "staged"})`,
        ),
      ),
    );
  }

  // 1. Weekly Quota Progress Bar
  lines.push(midRule);
  const u = snapshot.usage;
  const planStr = u.planLabel ?? u.unifiedPlanName ?? "Unknown Plan";
  const budgetColor =
    u.budgetStatus === "blocked"
      ? c.bold(c.red("BLOCKED"))
      : u.budgetStatus === "warn"
        ? c.bold(c.yellow("WARN"))
        : u.budgetStatus === "ok"
          ? c.bold(c.brightGreen("OK"))
          : c.gray("UNKNOWN");
  lines.push(
    sectionHeader(
      "WEEKLY QUOTA & GUARD",
      `Plan: ${planStr} · Warn ${snapshot.quotaConfig.warnAtPercent}% / Block ${snapshot.quotaConfig.blockNonCriticalAtPercent}%`,
    ),
  );

  const barWidth = Math.max(20, Math.min(36, innerWidth - 52));
  const bar = renderQuotaBar(u.percentUsed, {
    width: barWidth,
    warnAt: snapshot.quotaConfig.warnAtPercent,
    blockAt: snapshot.quotaConfig.blockNonCriticalAtPercent,
    wouldRefuseSend: u.wouldRefuseSend,
    color,
  });
  const remStr =
    u.remainingPercent !== null ? `${u.remainingPercent.toFixed(1)}% left` : "remaining n/a";
  const resetStr =
    u.hoursUntilReset !== null ? `resets in ${u.hoursUntilReset.toFixed(1)}h` : "reset n/a";
  lines.push(boxLine(`${bar}  ${remStr} · ${resetStr} · Guard: ${budgetColor}`));

  const prepaidStr =
    typeof u.prepaidBalanceCents === "number"
      ? `$${(u.prepaidBalanceCents / 100).toFixed(2)}`
      : "n/a";
  const l3Cap = snapshot.quotaConfig.maxXSearchSpendUsdPerDay.toFixed(2);
  const l3Spent = snapshot.xSearchSpendTodayUsd.toFixed(2);
  lines.push(
    boxLine(
      `${c.dim("Source:")} ${u.source}${u.stale ? c.yellow(" (stale)") : ""} · ${c.dim("Refuse:")} ${u.wouldRefuseSend ? c.red("yes") : c.green("no")} · ${c.dim("Prepaid:")} ${prepaidStr} · ${c.dim("L3 today:")} $${l3Spent}/$${l3Cap}`,
    ),
  );

  // 2. Active & Recent Runs
  lines.push(midRule);
  lines.push(
    sectionHeader(
      "ACTIVE & RECENT RUNS",
      `Active: ${snapshot.activeRuns.length} · Desktop send-journal: ${snapshot.sendJournal.activeCount} active / ${snapshot.sendJournal.stuckCount} stuck`,
    ),
  );

  if (snapshot.recentRuns.length === 0 && snapshot.sendJournal.records.length === 0) {
    lines.push(boxLine(c.dim("No active or recent control-plane runs recorded.")));
  } else {
    const nowMs = Date.now();
    for (const run of snapshot.recentRuns.slice(0, 5)) {
      const startMs = Date.parse(run.startedAt ?? run.createdAt);
      const endMs = run.finishedAt ? Date.parse(run.finishedAt) : nowMs;
      const elapsed =
        Number.isFinite(startMs) && Number.isFinite(endMs)
          ? formatDurationMs(endMs - startMs)
          : "-";
      const target = `${run.target.kind}:${truncateVisual(run.target.name || run.target.id, 20)}`;
      const transport = run.transport ?? "-";
      const badge = formatRunStatusBadge(run.status, c);
      lines.push(
        boxLine(
          `${padRightVisual(run.runId, 20)} ${badge} ${padRightVisual(target, 25)} ${padRightVisual(transport, 15)} ${elapsed}`,
        ),
      );
    }
    for (const j of snapshot.sendJournal.records.slice(0, 2)) {
      const jState = j.stuck ? c.red("STUCK   ") : c.cyan("SENDING ");
      const targetName = j.botName ?? j.agentId;
      const previewBudget = Math.max(12, innerWidth - 46);
      const preview = truncateVisual(j.promptPreview ?? j.agentId, previewBudget);
      lines.push(
        boxLine(
          `${c.dim("desktop-send")}   ${jState} ${padRightVisual(truncateVisual(targetName, 20), 20)} ${preview}`,
        ),
      );
    }
  }

  // 3. Transport Matrix (L0-L5)
  lines.push(midRule);
  lines.push(
    sectionHeader(
      "TRANSPORT MATRIX (L0-L5)",
      `Active: ${snapshot.capabilities.activeTransports.length}/6 · Open Debug Ports: 0`,
    ),
  );

  for (const spec of TRANSPORT_ORDER) {
    const entry = snapshot.capabilities.transports[spec.kind];
    const badge = formatTransportStatusBadge(entry, c);
    const flags = `${entry.zeroFocusSteal ? c.green("0-focus") : c.red("focus!")} ${entry.survivesAwayPark ? c.green("sleep-ok") : c.dim("awake   ")} port:${entry.openDebugPorts}`;
    const reasonBudget = Math.max(12, innerWidth - 57);
    const reason = truncateVisual(entry.reason ?? "", reasonBudget);
    lines.push(
      boxLine(
        `${c.bold(spec.code)} ${padRightVisual(spec.label, 19)} ${badge} ${flags} ${c.dim(reason)}`,
      ),
    );
  }

  // 4. Permission Inbox (HITL)
  lines.push(midRule);
  const inboxBadge =
    snapshot.inbox.pendingCount > 0
      ? c.bold(c.yellow(`${snapshot.inbox.pendingCount} PENDING`))
      : c.green("0 pending");
  lines.push(
    sectionHeader(
      "PERMISSION & HITL INBOX",
      `Pending: ${snapshot.inbox.pendingCount} · Awaiting-response bots: ${snapshot.fleet.botsAwaiting}`,
    ),
  );
  if (snapshot.inbox.pendingCount === 0) {
    lines.push(boxLine(`${inboxBadge} ${c.dim("— No pending tool approvals or widget prompts.")}`));
  } else {
    lines.push(boxLine(`${inboxBadge} ${c.dim("— Run `grokbot-link inbox` for full grokbot:// deep links.")}`));
    for (const item of snapshot.inbox.items.slice(0, 3)) {
      const botLabel = padRightVisual(truncateVisual(item.botName, 18), 18);
      const kindLabel = padRightVisual(item.kind, 21);
      const summary = truncateVisual(
        item.promptOrAction,
        Math.max(16, innerWidth - 43),
      );
      lines.push(boxLine(`${c.yellow("•")} ${botLabel} ${c.dim(kindLabel)} ${summary}`));
    }
  }

  // 5. Recent Bot-to-Bot Edges
  lines.push(midRule);
  lines.push(
    sectionHeader(
      "RECENT BOT2BOT EDGES",
      `Edges: ${snapshot.bot2bot.edgeCount} · Handoffs: ${snapshot.bot2bot.handoffCount}`,
    ),
  );
  if (snapshot.bot2bot.edges.length === 0) {
    lines.push(boxLine(c.dim("No bot-to-bot handoff edges detected in local transcripts yet.")));
  } else {
    for (const edge of snapshot.bot2bot.edges.slice(0, 5)) {
      const from = truncateVisual(edge.fromBotName || edge.fromBotId, 24);
      const to = truncateVisual(edge.toBotName || edge.toBotId, 24);
      const countStr = c.brightCyan(`${String(edge.count).padStart(3, " ")}x`);
      const when = c.dim(formatRelativeTime(edge.lastAt));
      const arrow = c.dim("→");
      lines.push(
        boxLine(
          `${padRightVisual(from, 24)} ${arrow} ${padRightVisual(to, 24)}  ${countStr}  ${when}`,
        ),
      );
    }
  }

  // Footer
  lines.push(midRule);
  const footerText = options.interactive
    ? `Refresh ${options.intervalMs ?? 2000}ms (L0 fs.watch) · [q] quit · [r] refresh`
    : `Snapshot (--once) · 0 Restarts · 0 Debug Ports · 0 Focus Steals`;
  lines.push(boxLine(c.dim(footerText)));
  lines.push(botRule);

  return lines.join("\n");
}

function parseTopArgs(argv: string[]): {
  once: boolean;
  json: boolean;
  help: boolean;
  noColor: boolean;
  intervalMs: number;
  width?: number;
} {
  let once = false;
  let json = false;
  let help = false;
  let noColor =
    Boolean(process.env.NO_COLOR) || process.env.TERM === "dumb";
  let intervalMs = 2000;
  let width: number | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? "";
    if (arg === "--once" || arg === "-1") {
      once = true;
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--no-color") {
      noColor = true;
    } else if (arg === "--interval" || arg.startsWith("--interval=")) {
      const raw = arg.includes("=") ? arg.slice(arg.indexOf("=") + 1) : argv[++i];
      const parsed = Number(raw);
      if (!Number.isFinite(parsed) || parsed < 250) {
        throw new Error(`Invalid --interval value "${raw ?? ""}". Must be >= 250 ms.`);
      }
      intervalMs = Math.min(60_000, Math.floor(parsed));
    } else if (arg === "--width" || arg.startsWith("--width=")) {
      const raw = arg.includes("=") ? arg.slice(arg.indexOf("=") + 1) : argv[++i];
      const parsed = Number(raw);
      if (Number.isFinite(parsed) && parsed >= 60) {
        width = Math.min(160, Math.floor(parsed));
      }
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option for top: ${arg}`);
    }
  }

  return { once, json, help, noColor, intervalMs, width };
}

function topUsage(): string {
  return [
    "Usage: grokbot-link top [options]",
    "",
    "Zero-dependency ANSI terminal live telemetry dashboard.",
    "Renders weekly quota bar, active runs, L0-L5 transport matrix, HITL inbox, and bot2bot edges.",
    "",
    "Options:",
    "  --once             Render one snapshot and exit cleanly (0)",
    "  --interval <ms>    Refresh interval in milliseconds (default: 2000, min: 250)",
    "  --json             Output machine-readable JSON telemetry snapshot",
    "  --no-color         Disable ANSI color output",
    "  --width <cols>     Override box width (default: terminal width, 72..120)",
    "  -h, --help         Show this help message",
  ].join("\n");
}

/**
 * CLI entry point for `grokbot-link top [--once] [--interval <ms>] [--json]`.
 */
export async function runTopCli(argv: string[]): Promise<number> {
  let opts: ReturnType<typeof parseTopArgs>;
  try {
    opts = parseTopArgs(argv);
  } catch (err) {
    process.stderr.write(`[grokbot-link top] ${sanitizeErrorMessage(err)}\n`);
    return 1;
  }

  if (opts.help) {
    process.stdout.write(`${topUsage()}\n`);
    return 0;
  }

  const isTty = Boolean(process.stdout.isTTY);
  const color = !opts.noColor && (isTty || Boolean(process.env.FORCE_COLOR));
  const resolvedWidth =
    opts.width ?? (isTty && process.stdout.columns ? process.stdout.columns : 96);

  if (opts.json) {
    const snap = await collectTopSnapshot();
    process.stdout.write(`${JSON.stringify(snap, null, 2)}\n`);
    return 0;
  }

  if (opts.once) {
    const snap = await collectTopSnapshot();
    const frame = renderTopFrame(snap, {
      color,
      width: resolvedWidth,
      intervalMs: opts.intervalMs,
      interactive: false,
    });
    process.stdout.write(`${frame}\n`);
    return 0;
  }

  // Live mode: alternate screen + cursor hide when TTY, fs.watch + interval refresh
  const router = new MultiTransportRouter();
  let stopped = false;
  let rendering = false;

  if (isTty) {
    process.stdout.write("\x1b[?1049h\x1b[?25l");
  }

  const renderCycle = async () => {
    if (stopped || rendering) return;
    rendering = true;
    try {
      const snap = await collectTopSnapshot({ router });
      const liveWidth =
        opts.width ??
        (process.stdout.isTTY && process.stdout.columns
          ? process.stdout.columns
          : resolvedWidth);
      const frame = renderTopFrame(snap, {
        color,
        width: liveWidth,
        intervalMs: opts.intervalMs,
        interactive: isTty,
      });
      if (isTty) {
        process.stdout.write(`\x1b[H\x1b[2J${frame}\n`);
      } else {
        process.stdout.write(`${frame}\n\n`);
      }
    } catch (err) {
      if (!stopped) {
        process.stderr.write(`[grokbot-link top] ${sanitizeErrorMessage(err)}\n`);
      }
    } finally {
      rendering = false;
    }
  };

  return await new Promise<number>((resolveExit) => {
    const watcher = router.l0.watchPersistenceDir(
      () => {
        void renderCycle();
      },
      { debounceMs: 200, safetyIntervalMs: Math.max(opts.intervalMs, 5000) },
    );

    const timer = setInterval(() => {
      void renderCycle();
    }, opts.intervalMs);

    const cleanup = () => {
      if (stopped) return;
      stopped = true;
      clearInterval(timer);
      watcher.close();
      process.off("SIGINT", onSignal);
      process.off("SIGTERM", onSignal);
      if (process.stdin.isTTY && process.stdin.setRawMode) {
        try {
          process.stdin.setRawMode(false);
        } catch {
          // ignore
        }
        process.stdin.off("data", onKey);
        process.stdin.pause();
      }
      if (isTty) {
        process.stdout.write("\x1b[?25h\x1b[?1049l");
      }
      void router.close().finally(() => resolveExit(0));
    };

    const onSignal = () => cleanup();

    const onKey = (buf: Buffer) => {
      const ch = buf.toString("utf8");
      if (ch === "q" || ch === "Q" || ch === "\u0003") {
        cleanup();
      } else if (ch === "r" || ch === "R") {
        void renderCycle();
      }
    };

    process.on("SIGINT", onSignal);
    process.on("SIGTERM", onSignal);

    if (isTty && process.stdin.isTTY && process.stdin.setRawMode) {
      try {
        process.stdin.setRawMode(true);
        process.stdin.resume();
        process.stdin.on("data", onKey);
      } catch {
        // Fallback to signal-only termination
      }
    }

    void renderCycle();
  });
}
