/**
 * Weekly Quota Guard & L3 x_search Daily USD Budget Circuit-Breaker.
 *
 * Prevents runaway coding-agent loops from exhausting Grok Bot's shared weekly
 * plan quota or overspending direct xAI x_search API dollars.
 */

import type { BudgetStatus, UsageSnapshot } from "../transports/types.js";
import type { QuotaConfig } from "./config.js";
import { DEFAULT_CONFIG } from "./config.js";
import { quotaBlocked } from "./errors.js";

export interface DailySpendStore {
  getDailyXSearchSpendUsd(dateKey: string): number;
  recordXSearchSpend(input: {
    dateKey: string;
    costUsd: number;
    query?: string;
    postsCount?: number;
  }): number;
}

class InMemorySpendStore implements DailySpendStore {
  private readonly totals = new Map<string, number>();

  getDailyXSearchSpendUsd(dateKey: string): number {
    return this.totals.get(dateKey) ?? 0;
  }

  recordXSearchSpend(input: {
    dateKey: string;
    costUsd: number;
  }): number {
    const next =
      (this.totals.get(input.dateKey) ?? 0) + Math.max(0, input.costUsd);
    this.totals.set(input.dateKey, next);
    return next;
  }
}

export interface QuotaCheckResult {
  allowed: boolean;
  budgetStatus: BudgetStatus;
  warnings: string[];
  reason?: string;
  percentUsed: number | null;
  remainingPercent: number | null;
  hoursUntilReset: number | null;
  wouldRefuseSend: boolean;
}

export interface XSearchBudgetCheck {
  allowed: boolean;
  dateKey: string;
  spentTodayUsd: number;
  estimatedCostUsd: number;
  projectedUsd: number;
  dailyCapUsd: number;
  remainingUsd: number;
  warning?: string;
  reason?: string;
}

export function utcDateKey(date = new Date()): string {
  return date.toISOString().slice(0, 10);
}

export class QuotaGuard {
  private readonly config: QuotaConfig;
  private readonly spendStore: DailySpendStore;

  constructor(config?: Partial<QuotaConfig>, spendStore?: DailySpendStore) {
    this.config = {
      enabled: config?.enabled ?? DEFAULT_CONFIG.quota.enabled,
      warnAtPercent: config?.warnAtPercent ?? DEFAULT_CONFIG.quota.warnAtPercent,
      blockNonCriticalAtPercent:
        config?.blockNonCriticalAtPercent ??
        DEFAULT_CONFIG.quota.blockNonCriticalAtPercent,
      maxXSearchSpendUsdPerDay:
        config?.maxXSearchSpendUsdPerDay ??
        DEFAULT_CONFIG.quota.maxXSearchSpendUsdPerDay,
    };
    this.spendStore = spendStore ?? new InMemorySpendStore();
  }

  getConfig(): QuotaConfig {
    return { ...this.config };
  }

  classifyUsage(snapshot: UsageSnapshot): BudgetStatus {
    if (snapshot.wouldRefuseSend) {
      return "blocked";
    }
    if (snapshot.percentUsed === null || !Number.isFinite(snapshot.percentUsed)) {
      return "unknown";
    }
    if (snapshot.percentUsed >= this.config.blockNonCriticalAtPercent) {
      return "blocked";
    }
    if (snapshot.percentUsed >= this.config.warnAtPercent) {
      return "warn";
    }
    return "ok";
  }

  checkDispatch(
    snapshot: UsageSnapshot,
    options?: { critical?: boolean },
  ): QuotaCheckResult {
    const budgetStatus = this.classifyUsage(snapshot);
    const warnings: string[] = [];

    if (!this.config.enabled) {
      return {
        allowed: true,
        budgetStatus,
        warnings,
        percentUsed: snapshot.percentUsed,
        remainingPercent: snapshot.remainingPercent,
        hoursUntilReset: snapshot.hoursUntilReset,
        wouldRefuseSend: snapshot.wouldRefuseSend,
      };
    }

    if (snapshot.wouldRefuseSend) {
      const resetNote =
        snapshot.hoursUntilReset !== null
          ? ` Resets in ~${snapshot.hoursUntilReset.toFixed(1)}h.`
          : "";
      return {
        allowed: false,
        budgetStatus: "blocked",
        warnings,
        reason: `Grok Bot weekly quota exhausted (wouldRefuseSend=true).${resetNote}`,
        percentUsed: snapshot.percentUsed,
        remainingPercent: snapshot.remainingPercent,
        hoursUntilReset: snapshot.hoursUntilReset,
        wouldRefuseSend: true,
      };
    }

    if (
      snapshot.percentUsed !== null &&
      snapshot.percentUsed >= this.config.blockNonCriticalAtPercent
    ) {
      if (!options?.critical) {
        const resetNote =
          snapshot.hoursUntilReset !== null
            ? ` Resets in ~${snapshot.hoursUntilReset.toFixed(1)}h.`
            : "";
        return {
          allowed: false,
          budgetStatus: "blocked",
          warnings,
          reason: `Weekly quota at ${snapshot.percentUsed.toFixed(1)}% (threshold ${this.config.blockNonCriticalAtPercent}%). Non-critical dispatch blocked by QuotaGuard.${resetNote}`,
          percentUsed: snapshot.percentUsed,
          remainingPercent: snapshot.remainingPercent,
          hoursUntilReset: snapshot.hoursUntilReset,
          wouldRefuseSend: false,
        };
      }
      warnings.push(
        `Weekly quota at ${snapshot.percentUsed.toFixed(1)}% (>= ${this.config.blockNonCriticalAtPercent}%); allowed only because critical=true.`,
      );
    } else if (
      snapshot.percentUsed !== null &&
      snapshot.percentUsed >= this.config.warnAtPercent
    ) {
      warnings.push(
        `Weekly quota warning: ${snapshot.percentUsed.toFixed(1)}% used (warn threshold ${this.config.warnAtPercent}%).`,
      );
    }

    if (snapshot.stale) {
      warnings.push("Weekly usage cache is stale; values are best-effort.");
    }

    return {
      allowed: true,
      budgetStatus,
      warnings,
      percentUsed: snapshot.percentUsed,
      remainingPercent: snapshot.remainingPercent,
      hoursUntilReset: snapshot.hoursUntilReset,
      wouldRefuseSend: snapshot.wouldRefuseSend,
    };
  }

  assertDispatchAllowed(
    snapshot: UsageSnapshot,
    options?: { critical?: boolean },
  ): QuotaCheckResult {
    const result = this.checkDispatch(snapshot, options);
    if (!result.allowed) {
      throw quotaBlocked(result.reason ?? "Weekly quota limit reached.", {
        budgetStatus: result.budgetStatus,
        percentUsed: result.percentUsed,
        remainingPercent: result.remainingPercent,
        hoursUntilReset: result.hoursUntilReset,
        wouldRefuseSend: result.wouldRefuseSend,
      });
    }
    return result;
  }

  checkXSearchBudget(
    estimatedCostUsd: number,
    dateKey = utcDateKey(),
  ): XSearchBudgetCheck {
    const safeEstimate = Math.max(0, Number.isFinite(estimatedCostUsd) ? estimatedCostUsd : 0);
    const spentTodayUsd = this.spendStore.getDailyXSearchSpendUsd(dateKey);
    const dailyCapUsd = this.config.maxXSearchSpendUsdPerDay;
    const projectedUsd = Number((spentTodayUsd + safeEstimate).toFixed(6));
    const remainingUsd = Number(Math.max(0, dailyCapUsd - spentTodayUsd).toFixed(6));

    if (!this.config.enabled) {
      return {
        allowed: true,
        dateKey,
        spentTodayUsd,
        estimatedCostUsd: safeEstimate,
        projectedUsd,
        dailyCapUsd,
        remainingUsd,
      };
    }

    if (projectedUsd > dailyCapUsd) {
      return {
        allowed: false,
        dateKey,
        spentTodayUsd,
        estimatedCostUsd: safeEstimate,
        projectedUsd,
        dailyCapUsd,
        remainingUsd,
        reason: `Daily L3 x_search USD budget exceeded: spent $${spentTodayUsd.toFixed(4)} + est $${safeEstimate.toFixed(4)} > cap $${dailyCapUsd.toFixed(2)}/day.`,
      };
    }

    const warning =
      dailyCapUsd > 0 && projectedUsd >= dailyCapUsd * 0.8
        ? `Approaching daily L3 x_search budget ($${projectedUsd.toFixed(4)} / $${dailyCapUsd.toFixed(2)}).`
        : undefined;

    return {
      allowed: true,
      dateKey,
      spentTodayUsd,
      estimatedCostUsd: safeEstimate,
      projectedUsd,
      dailyCapUsd,
      remainingUsd,
      ...(warning ? { warning } : {}),
    };
  }

  assertXSearchAllowed(
    estimatedCostUsd: number,
    dateKey = utcDateKey(),
  ): XSearchBudgetCheck {
    const check = this.checkXSearchBudget(estimatedCostUsd, dateKey);
    if (!check.allowed) {
      throw quotaBlocked(
        check.reason ?? "Daily L3 x_search budget exceeded.",
        {
          dateKey: check.dateKey,
          spentTodayUsd: check.spentTodayUsd,
          estimatedCostUsd: check.estimatedCostUsd,
          dailyCapUsd: check.dailyCapUsd,
        },
      );
    }
    return check;
  }

  recordXSearchSpend(
    costUsd: number,
    meta?: { query?: string; postsCount?: number; dateKey?: string },
  ): number {
    const dateKey = meta?.dateKey ?? utcDateKey();
    return this.spendStore.recordXSearchSpend({
      dateKey,
      costUsd: Math.max(0, Number.isFinite(costUsd) ? costUsd : 0),
      query: meta?.query,
      postsCount: meta?.postsCount,
    });
  }
}
