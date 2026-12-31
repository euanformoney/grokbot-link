/*
 * Copyright 2026 euanformoney
 * Licensed under the Apache License, Version 2.0
 */

import { randomUUID } from "node:crypto";
import type { GrokBotLinkConfig, PathResolveOptions } from "../core/config.js";
import { loadConfig, resolveAllPaths } from "../core/config.js";
import { quarantineUntrustedText } from "../core/quarantine.js";
import { QuotaGuard } from "../core/quota-guard.js";
import {
  L0PersistenceTransport,
  type ReadBot2BotTraceOptions,
  type ReadPermissionInboxOptions,
  type ReadPermissionInboxResult,
  type ReadRosterOptions,
  type ReadRosterResult,
  type ReadRoutinesOptions,
  type ReadRoutinesResult,
  type ReadSendJournalOptions,
  type ReadSendJournalResult,
} from "./l0-persistence.js";
import { L1WebhookTransport } from "./l1-webhook.js";
import {
  L3XaiSearchTransport,
  parseResponsesXSearchBody,
} from "./l3-xai-search.js";
import type {
  Bot2BotTraceResult,
  BotRecord,
  CapabilityMatrix,
  DispatchRequest,
  DispatchResult,
  GroupRecord,
  RuntimeTelemetry,
  TranscriptReadOptions,
  TranscriptReadResult,
  TransportAdapter,
  TransportCapabilityEntry,
  TransportKind,
  UsageSnapshot,
  XSearchRequest,
  XSearchResult,
} from "./types.js";

export interface MultiTransportRouterOptions {
  l0?: L0PersistenceTransport;
  l1?: L1WebhookTransport;
  l3?: L3XaiSearchTransport;
  /** Optional M3/M4 adapters (L2 Connector Hub, L4 Pipe CDP, L5 Pure-BG AX). */
  l2?: TransportAdapter;
  l4?: TransportAdapter;
  l5?: TransportAdapter;
  quotaGuard?: QuotaGuard;
  config?: Partial<GrokBotLinkConfig>;
  paths?: PathResolveOptions;
  /** Local-host callback URL passed to L1 for local-exec-daemon callbacks. */
  localCallbackBaseUrl?: string;
}

const DEFAULT_FUTURE_ENTRIES: Record<
  "l2-connector-hub" | "l4-pipe-cdp" | "l5-ax-background",
  TransportCapabilityEntry
> = {
  "l2-connector-hub": {
    transport: "l2-connector-hub",
    available: false,
    configured: false,
    status: "unconfigured",
    reason:
      "Optional Reverse Custom MCP Connector Task-Hub (/hub/mcp) is not enabled.",
    capabilities: [],
    zeroFocusSteal: true,
    survivesAwayPark: true,
    openDebugPorts: 0,
  },
  "l4-pipe-cdp": {
    transport: "l4-pipe-cdp",
    available: false,
    configured: false,
    status: "unconfigured",
    reason:
      "Opt-in Resilient Pipe-CDP (--remote-debugging-pipe -> 0600 Unix socket) is disabled by default; zero open debug ports.",
    capabilities: [],
    zeroFocusSteal: true,
    survivesAwayPark: false,
    openDebugPorts: 0,
  },
  "l5-ax-background": {
    transport: "l5-ax-background",
    available: false,
    configured: false,
    status: "unconfigured",
    reason:
      "Emergency pure-background macOS Accessibility fallback is not active.",
    capabilities: [],
    zeroFocusSteal: true,
    survivesAwayPark: false,
    openDebugPorts: 0,
  },
};

/**
 * Multi-Transport Auto-Router across L0 (0ms local persistence), L1 (official
 * Routine Webhooks with `Bearer crsr_`), L3 (direct xAI Responses `x_search`),
 * and optional pluggable M3/M4 adapters (L2 / L4 / L5).
 *
 * Enforces QuotaGuard pre-flight checks before every outbound dispatch and
 * computes a live CapabilityMatrix for control-plane health & diagnostics.
 */
export class MultiTransportRouter {
  readonly l0: L0PersistenceTransport;
  readonly l1: L1WebhookTransport;
  readonly l3: L3XaiSearchTransport;
  readonly quotaGuard: QuotaGuard;

  private readonly adapters = new Map<TransportKind, TransportAdapter>();

  constructor(options: MultiTransportRouterOptions = {}) {
    const paths = resolveAllPaths(options.paths);
    const loadedConfig = options.config
      ? { ...loadConfig(options.paths), ...options.config }
      : loadConfig(options.paths);

    this.quotaGuard =
      options.quotaGuard ?? new QuotaGuard(loadedConfig.quota);

    this.l0 =
      options.l0 ??
      new L0PersistenceTransport({
        appSupportDir: paths.grokBotAppSupportDir,
        persistenceDir: paths.grokBotPersistenceDir,
        dotDir: paths.grokBotUserDir,
        warnAtPercent: loadedConfig.quota.warnAtPercent,
        blockAtPercent: loadedConfig.quota.blockNonCriticalAtPercent,
      });

    this.l1 =
      options.l1 ??
      new L1WebhookTransport({
        webhooksFilePath: paths.webhooksFile,
        dropboxDir: loadedConfig.dropboxDir ?? paths.dropboxDir,
        callbackBaseUrl: loadedConfig.callbackBaseUrl,
        localCallbackBaseUrl: options.localCallbackBaseUrl,
        persistence: this.l0,
      });

    this.l3 =
      options.l3 ??
      new L3XaiSearchTransport({
        apiBaseUrl: loadedConfig.xai.apiBaseUrl,
        model: loadedConfig.xai.model,
        quotaGuard: this.quotaGuard,
      });

    this.adapters.set("l0-persistence", this.l0);
    this.adapters.set("l1-webhook", this.l1);
    this.adapters.set("l3-xai-search", this.l3);

    if (options.l2) this.adapters.set("l2-connector-hub", options.l2);
    if (options.l4) this.adapters.set("l4-pipe-cdp", options.l4);
    if (options.l5) this.adapters.set("l5-ax-background", options.l5);
  }

  /**
   * Register or replace an optional transport adapter (e.g., L2 / L4 / L5).
   */
  registerAdapter(adapter: TransportAdapter): void {
    this.adapters.set(adapter.kind, adapter);
  }

  getAdapter(kind: TransportKind): TransportAdapter | undefined {
    return this.adapters.get(kind);
  }

  /**
   * Compute live CapabilityMatrix across L0, L1, L3, and honest status for L2/L4/L5.
   */
  async getCapabilityMatrix(): Promise<CapabilityMatrix> {
    const [l0Cap, l1Cap, l3Cap, l2Cap, l4Cap, l5Cap] = await Promise.all([
      this.l0.probe(),
      this.l1.probe(),
      this.l3.probe(),
      this.adapters.get("l2-connector-hub")?.probe() ??
        Promise.resolve(DEFAULT_FUTURE_ENTRIES["l2-connector-hub"]),
      this.adapters.get("l4-pipe-cdp")?.probe() ??
        Promise.resolve(DEFAULT_FUTURE_ENTRIES["l4-pipe-cdp"]),
      this.adapters.get("l5-ax-background")?.probe() ??
        Promise.resolve(DEFAULT_FUTURE_ENTRIES["l5-ax-background"]),
    ]);

    const transports: Record<TransportKind, TransportCapabilityEntry> = {
      "l0-persistence": l0Cap,
      "l1-webhook": l1Cap,
      "l2-connector-hub": l2Cap,
      "l3-xai-search": l3Cap,
      "l4-pipe-cdp": l4Cap,
      "l5-ax-background": l5Cap,
    };

    const activeTransports = (
      Object.values(transports) as TransportCapabilityEntry[]
    )
      .filter((t) => t.available)
      .map((t) => t.transport);

    const preferredReadTransport: TransportKind | null = l0Cap.available
      ? "l0-persistence"
      : l4Cap.available
        ? "l4-pipe-cdp"
        : null;

    const preferredSendTransport: TransportKind | null = l1Cap.available
      ? "l1-webhook"
      : l2Cap.available
        ? "l2-connector-hub"
        : l4Cap.available
          ? "l4-pipe-cdp"
          : l5Cap.available
            ? "l5-ax-background"
            : null;

    const preferredXSearchTransport: TransportKind | null = l3Cap.available
      ? "l3-xai-search"
      : l1Cap.available
        ? "l1-webhook"
        : l4Cap.available
          ? "l4-pipe-cdp"
          : null;

    const quota = this.getUsage();
    const runtime = this.getRuntimeTelemetry();

    return {
      generatedAt: new Date().toISOString(),
      transports,
      activeTransports,
      preferredReadTransport,
      preferredSendTransport,
      preferredXSearchTransport,
      quota,
      runtime,
    };
  }

  // -------------------------------------------------------------------------
  // L0 Zero-Touch 0ms Read Routing
  // -------------------------------------------------------------------------

  private enrichBotWithTransports(bot: BotRecord): BotRecord {
    const alias = this.l1.resolveAlias({ botId: bot.id, botName: bot.name });
    const transports = new Set<TransportKind>(bot.transports);
    const capabilities = new Set<string>(bot.capabilities);

    if (alias) {
      transports.add("l1-webhook");
      capabilities.add("send_to_bot");
      capabilities.add("trigger_webhook");
    }
    if (this.adapters.has("l2-connector-hub")) {
      transports.add("l2-connector-hub");
    }
    if (this.adapters.has("l4-pipe-cdp")) {
      transports.add("l4-pipe-cdp");
    }
    if (this.adapters.has("l5-ax-background")) {
      transports.add("l5-ax-background");
    }

    return {
      ...bot,
      webhookAlias: alias?.alias ?? null,
      transports: [...transports],
      capabilities: [...capabilities],
    };
  }

  listBots(options?: ReadRosterOptions): ReadRosterResult {
    const res = this.l0.readRoster(options);
    return {
      ...res,
      bots: res.bots.map((b) => this.enrichBotWithTransports(b)),
    };
  }

  resolveBot(ref?: string): BotRecord | null {
    const bot = this.l0.resolveBot(ref);
    return bot ? this.enrichBotWithTransports(bot) : null;
  }

  listNativeGroups(): GroupRecord[] {
    return this.l0.readNativeGroups();
  }

  readHistory(
    botRef: string,
    options?: TranscriptReadOptions,
  ): TranscriptReadResult {
    return this.l0.readTranscript(botRef, options);
  }

  getUsage(): UsageSnapshot {
    const cfg = this.quotaGuard.getConfig();
    const snap = this.l0.readWeeklyUsage({
      warnAtPercent: cfg.warnAtPercent,
      blockAtPercent: cfg.blockNonCriticalAtPercent,
    });
    return {
      ...snap,
      budgetStatus: this.quotaGuard.classifyUsage(snap),
    };
  }

  listRoutines(options?: ReadRoutinesOptions): ReadRoutinesResult {
    return this.l0.readRoutines(options);
  }

  getPermissionInbox(
    options?: ReadPermissionInboxOptions,
  ): ReadPermissionInboxResult {
    return this.l0.readPermissionInbox(options);
  }

  getBot2BotTrace(options?: ReadBot2BotTraceOptions): Bot2BotTraceResult {
    return this.l0.readBot2BotTrace(options);
  }

  readSendJournal(options?: ReadSendJournalOptions): ReadSendJournalResult {
    return this.l0.readSendJournal(options);
  }

  getRuntimeTelemetry(): RuntimeTelemetry {
    return this.l0.readRuntimeTelemetry();
  }

  // -------------------------------------------------------------------------
  // Write / Dispatch Routing (with QuotaGuard Pre-Flight Check)
  // -------------------------------------------------------------------------

  async dispatch(req: DispatchRequest): Promise<DispatchResult> {
    // 1. Pre-flight weekly QuotaGuard check (0ms local cache)
    const usage = this.getUsage();
    const quotaCheck = this.quotaGuard.checkDispatch(usage, {
      critical: req.critical,
    });
    if (!quotaCheck.allowed) {
      return {
        ok: false,
        runId: req.runId,
        transport: req.preferredTransport ?? "l1-webhook",
        deliveryState: "failed",
        error: {
          code: "quota/blocked",
          message: quotaCheck.reason ?? "Dispatch blocked by QuotaGuard.",
          retryable: false,
        },
      };
    }

    // 2. Best-effort bot resolution so webhook alias matching works by ID or name
    let enrichedReq: DispatchRequest = req;
    if (!req.webhookAlias && (req.botId || req.botName)) {
      try {
        const resolved = this.l0.resolveBot(req.botId ?? req.botName);
        if (resolved) {
          enrichedReq = {
            ...req,
            botId: req.botId ?? resolved.id,
            botName: req.botName ?? resolved.name,
          };
        }
      } catch {
        // Proceed with caller-provided identifiers
      }
    }

    // 3. Explicit preferred transport routing
    if (enrichedReq.preferredTransport) {
      const adapter = this.adapters.get(enrichedReq.preferredTransport);
      if (!adapter || !adapter.dispatch) {
        return {
          ok: false,
          runId: enrichedReq.runId,
          transport: enrichedReq.preferredTransport,
          deliveryState: "failed",
          error: {
            code: "transport/unavailable",
            message: `Preferred transport "${enrichedReq.preferredTransport}" is not registered or does not support dispatch. Run \`grokbot-link doctor\` to inspect available transports.`,
            retryable: false,
          },
        };
      }
      return this.postProcessDispatch(await adapter.dispatch(enrichedReq));
    }

    // 4. Auto-route: L1 Routine Webhook first if alias matches
    const matchedAlias = this.l1.resolveAlias({
      webhookAlias: enrichedReq.webhookAlias,
      botId: enrichedReq.botId,
      botName: enrichedReq.botName,
    });
    if (matchedAlias) {
      const result = await this.l1.dispatch({
        ...enrichedReq,
        webhookAlias: matchedAlias.alias,
      });
      return this.postProcessDispatch(result);
    }

    // 5. Fallback to optional registered M3/M4 write transports if available
    const fallbackOrder: TransportKind[] = [
      "l2-connector-hub",
      "l4-pipe-cdp",
      "l5-ax-background",
    ];
    for (const kind of fallbackOrder) {
      const adapter = this.adapters.get(kind);
      if (!adapter?.dispatch) continue;
      const cap = await adapter.probe();
      if (cap.available) {
        return this.postProcessDispatch(await adapter.dispatch(enrichedReq));
      }
    }

    // 6. Honest, actionable error guiding the user to configure an L1 Routine Webhook
    const targetLabel =
      enrichedReq.webhookAlias ??
      enrichedReq.botName ??
      enrichedReq.botId ??
      "target bot";
    return {
      ok: false,
      runId: enrichedReq.runId,
      transport: "l1-webhook",
      deliveryState: "failed",
      error: {
        code: "transport/no-send-route",
        message: `No webhook alias is configured for "${targetLabel}", and no optional L2/L4/L5 send transport is active. Run \`grokbot-link doctor\` to inspect your setup, or bind a Grok Bot Routine Webhook with \`grokbot-link webhook add ${targetLabel.toLowerCase().replace(/[^a-z0-9_-]+/gu, "-")} --url https://api2.cursor.sh/automations/webhook/<id> --key crsr_<key> --bot "${targetLabel}"\`.`,
        retryable: false,
      },
    };
  }

  private postProcessDispatch(result: DispatchResult): DispatchResult {
    if (result.replyText && !result.quarantineNonce) {
      const q = quarantineUntrustedText(result.replyText, {
        source: result.transport,
      });
      return {
        ...result,
        replyText: q.cleanedText,
        quarantineNonce: q.nonce,
        securityFlags: q.securityFlags,
      };
    }
    return result;
  }

  /**
   * Convenience wrapper for `grokbot_trigger_webhook` routing explicitly through L1
   * with QuotaGuard pre-flight enforcement.
   */
  async triggerWebhook(
    req: DispatchRequest & { webhookAlias: string },
  ): Promise<DispatchResult> {
    return this.dispatch({
      ...req,
      preferredTransport: "l1-webhook",
    });
  }

  // -------------------------------------------------------------------------
  // Dual-Mode X Search Routing (L3 fast API / L1 deep Routine Webhook)
  // -------------------------------------------------------------------------

  async searchX(req: XSearchRequest): Promise<XSearchResult> {
    const mode = req.mode ?? "auto";

    if (mode === "fast") {
      return this.l3.searchX(req);
    }

    if (mode === "auto" && this.l3.isConfigured()) {
      return this.l3.searchX(req);
    }

    if (mode === "deep" || mode === "auto") {
      const deepResult = await this.searchXViaL1Deep(req);
      if (deepResult.ok || mode === "deep") {
        return deepResult;
      }
      // In auto mode when neither L3 nor L1 is configured, report clear dual guidance
      return {
        ok: false,
        modeUsed: "fast",
        transport: "l3-xai-search",
        available: false,
        reason: "Neither XAI_API_KEY (L3 fast) nor an L1 Routine Webhook alias (deep) is configured",
        query: req.query,
        posts: [],
        citations: [],
        error: {
          code: "transport/unavailable",
          message:
            'X search requires either XAI_API_KEY for fast L3 x_search (`export XAI_API_KEY=...`) OR a configured Grok Bot Routine Webhook alias for deep mode. Run `grokbot-link doctor` for setup guidance.',
        },
      };
    }

    return this.l3.searchX(req);
  }

  private async searchXViaL1Deep(req: XSearchRequest): Promise<XSearchResult> {
    const aliases = this.l1.loadAliases();
    const targetAlias =
      (req.bot
        ? this.l1.resolveAlias({
            webhookAlias: req.bot,
            botId: req.bot,
            botName: req.bot,
          })
        : null) ??
      this.l1.resolveAlias({ webhookAlias: "x-search" }) ??
      this.l1.resolveAlias({ webhookAlias: "x-scout" }) ??
      Object.values(aliases)[0] ??
      null;

    if (!targetAlias) {
      return {
        ok: false,
        modeUsed: "deep",
        transport: "l1-webhook",
        available: false,
        reason: "No L1 Routine Webhook alias configured for deep X search",
        query: req.query,
        posts: [],
        citations: [],
        error: {
          code: "webhook/alias-not-configured",
          message:
            'Deep X search requires a configured Grok Bot Routine Webhook alias. Run `grokbot-link doctor` or add one with `grokbot-link webhook add x-scout --url https://api2.cursor.sh/automations/webhook/<id> --key crsr_<key>`.',
        },
      };
    }

    const runId = `run_x_${randomUUID().slice(0, 12)}`;
    const filterNotes: string[] = [];
    if (req.allowedHandles?.length) {
      filterNotes.push(`Allowed handles: ${req.allowedHandles.join(", ")}`);
    }
    if (req.excludedHandles?.length) {
      filterNotes.push(`Excluded handles: ${req.excludedHandles.join(", ")}`);
    }
    if (req.fromDate) filterNotes.push(`From date: ${req.fromDate}`);
    if (req.toDate) filterNotes.push(`To date: ${req.toDate}`);
    if (req.limit) filterNotes.push(`Max posts: ${req.limit}`);
    if (req.includeQuotes) filterNotes.push("Include quoted posts.");

    const prompt = [
      `Deep X (Twitter) research query: ${req.query}`,
      ...(filterNotes.length > 0 ? [`Filters: ${filterNotes.join(" | ")}`] : []),
      'Return JSON with {"summary": string, "posts": [{"id","url","authorHandle","createdAt","text","metrics","mediaUrls"}], "citations": [{"title","url"}]}.',
    ].join("\n");

    const dispatchRes = await this.dispatch({
      runId,
      webhookAlias: targetAlias.alias,
      botId: targetAlias.botId,
      botName: targetAlias.botName,
      text: prompt,
      attachDropbox: true,
      outputSchema: req.outputSchema,
      waitSeconds: 0,
      signal: req.signal,
    });

    if (!dispatchRes.ok) {
      return {
        ok: false,
        modeUsed: "deep",
        transport: "l1-webhook",
        available: true,
        query: req.query,
        posts: [],
        citations: [],
        runId,
        error: dispatchRes.error ?? {
          code: "webhook/dispatch-failed",
          message: "Failed to dispatch deep X search Routine Webhook.",
        },
      };
    }

    if (dispatchRes.replyText) {
      const parsed = parseResponsesXSearchBody(
        { output_text: dispatchRes.replyText },
        req.limit ?? 20,
      );
      const q = quarantineUntrustedText(dispatchRes.replyText, {
        source: "x_search_l1_deep",
      });
      return {
        ok: true,
        modeUsed: "deep",
        transport: "l1-webhook",
        available: true,
        query: req.query,
        summary: parsed.summary,
        posts: parsed.posts,
        citations: parsed.citations,
        quarantinedText: q.wrappedText,
        quarantineNonce: q.nonce,
        securityFlags: q.securityFlags,
        rawArtifactRef: dispatchRes.dropboxOutputPath ?? null,
        runId,
      };
    }

    return {
      ok: true,
      modeUsed: "deep",
      transport: "l1-webhook",
      available: true,
      query: req.query,
      summary: `Dispatched deep X search to Routine Webhook "${targetAlias.alias}" (runId=${runId}). Await completion via baton wait or SSE.`,
      posts: [],
      citations: [],
      rawArtifactRef: dispatchRes.dropboxOutputPath ?? null,
      runId,
    };
  }

  async cancel(
    runId: string,
    transport?: TransportKind,
  ): Promise<{ ok: boolean; note?: string }> {
    if (transport) {
      const adapter = this.adapters.get(transport);
      if (adapter?.cancel) {
        return adapter.cancel(runId);
      }
    }
    for (const kind of ["l4-pipe-cdp", "l2-connector-hub"] as const) {
      const adapter = this.adapters.get(kind);
      if (adapter?.cancel) {
        const res = await adapter.cancel(runId);
        if (res.ok) return res;
      }
    }
    return {
      ok: true,
      note: "Run marked stopped in control-plane ledger (remote L1 Routine Webhook runs cannot be interrupted without optional L2/L4).",
    };
  }

  async close(): Promise<void> {
    for (const adapter of this.adapters.values()) {
      await adapter.close?.();
    }
  }
}

export function createMultiTransportRouter(
  options?: MultiTransportRouterOptions,
): MultiTransportRouter {
  return new MultiTransportRouter(options);
}
