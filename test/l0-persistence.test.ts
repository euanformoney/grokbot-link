/*
 * Copyright 2026 euanformoney
 * Licensed under the Apache License, Version 2.0
 */

import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

import {
  L0PersistenceTransport,
  assertAllowedReadPath,
  createL0Persistence,
  decodeUnpaddedBase32,
  isForbiddenSecretPath,
  isLikelyEarlyAckText,
  normalizeTranscriptEntry,
  parseBlobFile,
  parseKblobContent,
  resolveSafeSubpath,
} from "../dist/transports/l0-persistence.js";
import {
  assertNotForbiddenSecretPath,
  isForbiddenSecretPath as coreIsForbiddenSecretPath,
} from "../dist/core/config.js";
import {
  appendTranscriptEntry,
  createSanitizedPersistenceFixture,
  encodeUnpaddedBase32,
  writeBlobFile,
  writeForbiddenSecretTraps,
  writeKblobFile,
  type SanitizedPersistenceFixture,
} from "./fixtures/sanitized-persistence.ts";

const activeFixtures: SanitizedPersistenceFixture[] = [];

function trackFixture(
  options?: Parameters<typeof createSanitizedPersistenceFixture>[0],
): SanitizedPersistenceFixture {
  const fx = createSanitizedPersistenceFixture(options);
  activeFixtures.push(fx);
  return fx;
}

afterEach(() => {
  while (activeFixtures.length > 0) {
    activeFixtures.pop()?.cleanup();
  }
});

describe("L0 wire-format decoding (.blob unpadded base32 & .kblob 2-line JSON)", () => {
  it("decodes unpadded RFC 4648 base32 stems and rejects malformed inputs", () => {
    const keys = [
      "sand.client.slice.client-meta.account-slot",
      "sand.client.slice.connection.last-host-capabilities",
      "sand.client.slice.experiments.last-latched-gates",
      "sand.client.slice.voice-call.vc-synth-01",
      "a",
      "ab",
      "abc",
      "abcd",
      "abcde",
    ];
    for (const key of keys) {
      const encoded = encodeUnpaddedBase32(key);
      assert.equal(encoded.includes("="), false, "fixture encoder must be unpadded");
      assert.equal(decodeUnpaddedBase32(encoded), key);
      assert.equal(decodeUnpaddedBase32(encoded.toUpperCase()), key);
      // Also tolerates optional trailing '=' padding
      assert.equal(decodeUnpaddedBase32(`${encoded}===`), key);
    }

    assert.equal(decodeUnpaddedBase32(""), null);
    assert.equal(decodeUnpaddedBase32("   "), null);
    assert.equal(decodeUnpaddedBase32("0189!@#"), null);
  });

  it("parses 2-line .kblob payloads including escaped quotes in key line", () => {
    const key = 'sand.client.slice.account.acct_1.custom\\"quoted\\key';
    const raw = `${JSON.stringify(key)}\n${JSON.stringify({ schemaVersion: 2, value: { ok: true } })}\n`;
    const parsed = parseKblobContent(raw, "/synthetic/sample.kblob", 123456);
    assert.ok(parsed);
    assert.equal(parsed.format, "kblob");
    assert.equal(parsed.key, key);
    assert.equal(parsed.mtimeMs, 123456);
    assert.deepEqual(parsed.data, { schemaVersion: 2, value: { ok: true } });

    assert.equal(parseKblobContent("", "/synthetic/empty.kblob"), null);
    assert.equal(parseKblobContent("not-quoted\n{}", "/synthetic/bad.kblob"), null);
    assert.equal(parseKblobContent('"unterminated', "/synthetic/bad2.kblob"), null);
  });

  it("reads .blob and .kblob files via parseBlobFile and resolves active account slot over newer stale slot", () => {
    const fx = trackFixture({ includeStaleAccountSlot: true });

    const parsedBlob = parseBlobFile(fx.files.hostCapabilitiesBlob);
    assert.ok(parsedBlob);
    assert.equal(parsedBlob.format, "blob");
    assert.equal(
      parsedBlob.key,
      "sand.client.slice.connection.last-host-capabilities",
    );
    assert.ok(parsedBlob.mtimeMs > 0);

    const parsedKblob = parseBlobFile(fx.files.rosterKblob);
    assert.ok(parsedKblob);
    assert.equal(parsedKblob.format, "kblob");
    assert.equal(
      parsedKblob.key,
      `sand.client.slice.account.${fx.encodedAccountSlot}.roster.last-roster`,
    );

    // Non-blob extension returns null
    assert.equal(
      parseBlobFile(join(fx.persistenceDir, ".migrated-from-local-storage")),
      null,
    );

    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    assert.equal(l0.readActiveAccountSlot(), fx.accountSlot);
    const roster = l0.readRoster({ includeHidden: true });
    assert.equal(roster.activeAccountSlot, fx.accountSlot);
    // Must pick active slot roster (6 bots), NOT stale slot (1 bot with newer mtime)
    assert.equal(roster.total, 6);
    assert.equal(
      roster.bots.some((b) => b.id === "bot-stale-9999"),
      false,
    );
  });
});

describe("L0 roster, groups, and bot resolution", () => {
  it("reads roster metadata, filters, native groups, and resolves bots accurately", () => {
    const fx = trackFixture();
    const l0 = new L0PersistenceTransport({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    const visible = l0.readRoster();
    assert.equal(visible.total, 6);
    assert.equal(visible.matched, 5, "hidden bot excluded by default");
    assert.equal(visible.selectedBotId, fx.botIds.main);

    const mainBot = visible.bots.find((b) => b.id === fx.botIds.main);
    assert.ok(mainBot);
    assert.equal(mainBot.isMain, true);
    assert.equal(mainBot.isSelected, true);
    assert.equal(mainBot.isPinned, true);
    assert.deepEqual(mainBot.voice, {
      voiceId: "voice-synth-en",
      voiceSpeed: 1.05,
      voiceLanguage: "en-US",
    });

    const scout = visible.bots.find((b) => b.id === fx.botIds.scout);
    assert.ok(scout);
    assert.equal(scout.awaitingUserResponse, true);
    assert.equal(scout.hasUnread, true);
    assert.equal(scout.unreadCount, 3);
    assert.equal(scout.isPinned, true);
    assert.equal(scout.busy, true, "active send-journal marks bot busy");

    const researcher = visible.bots.find((b) => b.id === fx.botIds.researcher);
    assert.ok(researcher);
    assert.equal(researcher.busy, true, "fresh dispatching send-journal marks bot busy");

    const priv = visible.bots.find((b) => b.id === fx.botIds.privateVault);
    assert.ok(priv);
    assert.equal(priv.private, true);

    // Filter options
    assert.equal(l0.readRoster({ includeHidden: true }).matched, 6);
    assert.equal(l0.readRoster({ unreadOnly: true }).matched, 2);
    assert.equal(l0.readRoster({ awaitingOnly: true }).matched, 2);
    assert.equal(l0.readRoster({ groupsOnly: true }).matched, 1);
    assert.equal(l0.readRoster({ filter: "signal tracker" }).matched, 1);

    // Native groups
    const groups = l0.readNativeGroups();
    assert.equal(groups.length, 1);
    assert.equal(groups[0]!.id, fx.botIds.group);
    assert.equal(groups[0]!.kind, "native");
    assert.deepEqual(groups[0]!.members, [
      { id: fx.botIds.scout, name: "X-Scout" },
      { id: fx.botIds.researcher, name: "Deep Researcher" },
    ]);

    // Bot resolution
    assert.equal(l0.resolveBot(fx.botIds.scout)?.id, fx.botIds.scout);
    assert.equal(l0.resolveBot("X-Scout")?.id, fx.botIds.scout);
    assert.equal(l0.resolveBot("x-scout")?.id, fx.botIds.scout);
    assert.equal(l0.resolveBot("Deep Res")?.id, fx.botIds.researcher);
    assert.equal(l0.resolveBot("")?.id, fx.botIds.main);
    assert.equal(l0.resolveBot("nonexistent-bot-xyz"), null);
    assert.throws(
      () => l0.resolveBot("bot-"),
      /Ambiguous bot reference/i,
    );
  });
});

describe("L0 full non-truncated transcript reads, HITL cards, and pagination", () => {
  it("preserves full >10,000-char replies without truncation by default and decodes all entry kinds", () => {
    const fx = trackFixture();
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    assert.ok(
      fx.longReplyText.length > 10_000,
      `expected >10,000 chars, got ${fx.longReplyText.length}`,
    );

    // Default read: hides tool-call, tool-result, and event entries
    const res = l0.readTranscript("X-Scout", { limit: 50 });
    assert.equal(res.botId, fx.botIds.scout);
    assert.equal(res.botName, "X-Scout");
    assert.equal(res.source, "local_cache");
    assert.equal(res.epochHint, 14);
    assert.equal(res.hasMore, false);
    assert.equal(res.cursor, null);
    // 13 total entries - 2 tool entries - 1 event entry = 10 entries
    assert.equal(res.items.length, 10);

    // Verify full non-truncated >10,000-char text
    const longItem = res.items.find((e) => e.id === "entry-6");
    assert.ok(longItem);
    assert.equal(longItem.text.length, fx.longReplyText.length);
    assert.equal(longItem.text, fx.longReplyText);
    assert.equal(longItem.truncated, undefined);
    assert.ok(longItem.text.includes("BEGIN_LONG_REPORT"));
    assert.ok(longItem.text.includes("MID_CHECKPOINT_5000"));
    assert.ok(longItem.text.includes("END_LONG_REPORT_COMPLETE"));
    assert.equal(longItem.attachments?.length, 1);
    assert.equal(longItem.attachments?.[0]?.fileName, "signal-chart.png");
    assert.equal(longItem.attachments?.[0]?.width, 1280);

    // Verify widget entry
    const pendingWidget = res.items.find((e) => e.id === "entry-7");
    assert.ok(pendingWidget?.widget);
    assert.equal(pendingWidget.messageType, "widget");
    assert.equal(pendingWidget.widget.requestId, "wid-pending-01");
    assert.equal(pendingWidget.widget.question, "Run an expanded 7-day thread sweep?");
    assert.deepEqual(pendingWidget.widget.options, [
      "Yes, 7-day sweep",
      "No, keep 24h digest",
    ]);
    assert.equal(pendingWidget.widget.allowCustom, true);
    assert.equal(pendingWidget.widget.respondedValue, undefined);

    // Verify local-tool-permission entry
    const pendingPerm = res.items.find((e) => e.id === "entry-9");
    assert.ok(pendingPerm?.permission);
    assert.equal(pendingPerm.messageType, "local-tool-permission");
    assert.equal(pendingPerm.permission.kind, "local-tool-permission");
    assert.equal(pendingPerm.permission.requestId, "perm-local-pending-01");
    assert.equal(pendingPerm.permission.action, "run_host_shell");
    assert.equal(pendingPerm.permission.recipientName, "Local Exec Daemon");
    assert.equal(pendingPerm.permission.status, "pending");
    assert.equal(pendingPerm.metadata?.machineLabel, "Synthetic Mac Studio");

    // Verify fromAgent / toAgent handoff entry
    const handoff = res.items.find((e) => e.id === "entry-12");
    assert.ok(handoff);
    assert.equal(handoff.fromAgent, fx.botIds.scout);
    assert.equal(handoff.toAgent, fx.botIds.researcher);

    // Explicit soft maxChars truncation only when caller opts in
    const softTrunc = l0.readTranscript("X-Scout", { limit: 50, maxChars: 600 });
    const truncLong = softTrunc.items.find((e) => e.id === "entry-6");
    assert.ok(truncLong);
    assert.equal(truncLong.text.length, 600);
    assert.equal(truncLong.truncated, true);
    assert.equal(truncLong.fullLength, fx.longReplyText.length);

    // Opt-in tool calls and events
    const withAll = l0.readTranscript("X-Scout", {
      limit: 50,
      includeToolCalls: true,
      includeEvents: true,
    });
    assert.equal(withAll.items.length, 13);
    assert.ok(withAll.items.some((e) => e.messageType === "tool-call" && e.toolCall?.name === "x_search"));
    assert.ok(withAll.items.some((e) => e.messageType === "tool-result"));
    assert.ok(withAll.items.some((e) => e.kind === "event" && e.rawEventType === "automation-changed"));
  });

  it("paginates backwards cleanly with opaque cursor without dropping or duplicating entries", () => {
    const fx = trackFixture();
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    const full = l0.readTranscript("X-Scout", { limit: 50 });
    const collectedIds: string[] = [];
    let cursor: string | undefined;
    let pages = 0;

    while (true) {
      const page = l0.readTranscript("X-Scout", { limit: 3, cursor });
      pages += 1;
      collectedIds.unshift(...page.items.map((e) => e.id));
      if (!page.hasMore) {
        assert.equal(page.cursor, null);
        break;
      }
      assert.ok(page.cursor);
      cursor = page.cursor;
      assert.ok(pages <= 10, "pagination loop safety guard");
    }

    assert.equal(pages, 4);
    assert.deepEqual(
      collectedIds,
      full.items.map((e) => e.id),
    );

    // Known bot without a cached transcript returns empty result cleanly
    const noTranscript = l0.readTranscript("Private Ops");
    assert.equal(noTranscript.botId, fx.botIds.privateVault);
    assert.deepEqual(noTranscript.items, []);
    assert.equal(noTranscript.hasMore, false);
    assert.equal(noTranscript.source, "local_cache");

    // Unknown bot reference throws descriptive error
    assert.throws(
      () => l0.readTranscript("does-not-exist-bot"),
      /not found in local Grok Bot persistence roster/i,
    );
  });
});

describe("L0 routines, weekly usage, permission inbox, bot2bot trace, send journal & runtime telemetry", () => {
  it("reads routines, filters by bot/enabled/triggerType, and exposes run summaries", () => {
    const fx = trackFixture();
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    const all = l0.readRoutines({ includeRuns: true });
    assert.equal(all.source, "local_cache");
    assert.equal(all.writerVersion, "1.15.1");
    assert.equal(all.total, 3);
    assert.equal(all.matched, 3);

    const webhookRoutine = all.routines.find((r) => r.id === "auto-synth-01");
    assert.ok(webhookRoutine);
    assert.equal(webhookRoutine.botName, "X-Scout");
    assert.equal(webhookRoutine.triggerType, "webhook");
    assert.equal(webhookRoutine.isEnabled, true);
    assert.equal(webhookRoutine.recentRuns?.length, 1);
    assert.equal(webhookRoutine.recentRuns?.[0]?.status, "completed");

    assert.equal(l0.readRoutines({ enabledOnly: true }).matched, 2);
    assert.equal(l0.readRoutines({ triggerType: "cron" }).matched, 1);
    assert.equal(l0.readRoutines({ botRef: "Deep Researcher" }).matched, 1);
  });

  it("reads weekly-usage.cache across ok, warn, blocked, stale, and missing states", () => {
    const fxOk = trackFixture({ usagePercentUsed: 42.5 });
    const l0Ok = createL0Persistence({
      appSupportDir: fxOk.appSupportDir,
      persistenceDir: fxOk.persistenceDir,
      dotDir: fxOk.dotDir,
    });
    const okUsage = l0Ok.readWeeklyUsage();
    assert.equal(okUsage.source, "cache");
    assert.equal(okUsage.percentUsed, 42.5);
    assert.equal(okUsage.remainingPercent, 57.5);
    assert.equal(okUsage.planLabel, "SuperGrok Synthetic");
    assert.equal(okUsage.prepaidBalanceCents, 1500);
    assert.equal(okUsage.wouldRefuseSend, false);
    assert.equal(okUsage.budgetStatus, "ok");
    assert.equal(okUsage.stale, false);
    assert.ok((okUsage.hoursUntilReset ?? 0) > 40);

    const fxWarn = trackFixture({ usagePercentUsed: 78 });
    const warnUsage = createL0Persistence({
      appSupportDir: fxWarn.appSupportDir,
      persistenceDir: fxWarn.persistenceDir,
      dotDir: fxWarn.dotDir,
    }).readWeeklyUsage();
    assert.equal(warnUsage.budgetStatus, "warn");

    const fxBlocked = trackFixture({
      usagePercentUsed: 60,
      usageWouldRefuseSend: true,
      usageExpired: true,
    });
    const blockedUsage = createL0Persistence({
      appSupportDir: fxBlocked.appSupportDir,
      persistenceDir: fxBlocked.persistenceDir,
      dotDir: fxBlocked.dotDir,
    }).readWeeklyUsage();
    assert.equal(blockedUsage.wouldRefuseSend, true);
    assert.equal(blockedUsage.budgetStatus, "blocked");
    assert.equal(blockedUsage.stale, true);

    const fxMissing = trackFixture({ omitUsageCache: true });
    const missingUsage = createL0Persistence({
      appSupportDir: fxMissing.appSupportDir,
      persistenceDir: fxMissing.persistenceDir,
      dotDir: fxMissing.dotDir,
    }).readWeeklyUsage();
    assert.equal(missingUsage.source, "unavailable");
    assert.equal(missingUsage.budgetStatus, "unknown");
    assert.equal(missingUsage.percentUsed, null);
  });

  it("aggregates HITL permission inbox, bot2bot traces, send-journal, and full runtime telemetry", () => {
    const fx = trackFixture();
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    // Permission inbox (pending only by default)
    const inbox = l0.readPermissionInbox();
    // Pending: wid-pending-01, perm-local-pending-01, perm-mobile-pending-01, awaiting_response for Private Ops
    assert.equal(inbox.pendingCount, 4);
    assert.equal(inbox.totalCount, 4);
    for (const item of inbox.items) {
      assert.equal(item.status, "pending");
      assert.equal(item.canRespondViaApi, false);
      assert.ok(item.deepLink.startsWith("grokbot://bot/"));
    }
    assert.ok(inbox.items.some((i) => i.kind === "widget" && i.requestId === "wid-pending-01"));
    assert.ok(
      inbox.items.some(
        (i) =>
          i.kind === "local-tool-permission" &&
          i.requestId === "perm-local-pending-01" &&
          i.targetMachine === "Synthetic Mac Studio",
      ),
    );
    assert.ok(inbox.items.some((i) => i.kind === "mobile-tool-permission"));
    assert.ok(
      inbox.items.some(
        (i) => i.kind === "awaiting_response" && i.botId === fx.botIds.privateVault,
      ),
    );

    const inboxAll = l0.readPermissionInbox({ includeResolved: true });
    assert.equal(inboxAll.pendingCount, 4);
    assert.equal(inboxAll.totalCount, 6, "includes 2 resolved cards");

    const scoutInbox = l0.readPermissionInbox({ botRef: "X-Scout" });
    assert.equal(scoutInbox.pendingCount, 2);
    assert.ok(scoutInbox.items.every((i) => i.botId === fx.botIds.scout));

    // Bot2Bot trace
    const trace = l0.readBot2BotTrace();
    assert.equal(trace.bot2botUiEnabled, true);
    assert.equal(trace.handoffs.length, 3);
    assert.equal(trace.edges.length, 2);
    const scoutToRes = trace.edges.find(
      (e) => e.fromBotId === fx.botIds.scout && e.toBotId === fx.botIds.researcher,
    );
    assert.ok(scoutToRes);
    assert.equal(scoutToRes.count, 2);
    assert.equal(scoutToRes.fromBotName, "X-Scout");
    assert.equal(scoutToRes.toBotName, "Deep Researcher");

    const resToMain = trace.edges.find(
      (e) => e.fromBotId === fx.botIds.researcher && e.toBotId === fx.botIds.main,
    );
    assert.ok(resToMain);
    assert.equal(resToMain.count, 1);

    const mainOnlyTrace = l0.readBot2BotTrace({ botRef: "Main Assistant" });
    assert.equal(mainOnlyTrace.handoffs.length, 1);
    assert.equal(mainOnlyTrace.edges.length, 1);

    const recentTrace = l0.readBot2BotTrace({
      sinceIso: new Date(fx.nowMs - 40_000).toISOString(),
    });
    assert.equal(recentTrace.handoffs.length, 1);
    assert.equal(recentTrace.handoffs[0]!.toBotId, fx.botIds.main);

    // Send journal
    const journal = l0.readSendJournal({ stuckThresholdMs: 30_000 });
    assert.equal(journal.records.length, 3);
    assert.equal(journal.activeCount, 2);
    assert.equal(journal.stuckCount, 2);
    assert.equal(
      journal.records.find((r) => r.nonce === "nonce-active-01")?.stuck,
      false,
    );
    assert.equal(
      journal.records.find((r) => r.nonce === "nonce-stuck-02")?.stuck,
      true,
    );
    assert.equal(
      journal.records.find((r) => r.nonce === "nonce-failed-03")?.stuck,
      true,
    );

    // Runtime telemetry (desktop-status.json, local-exec-daemon.json, sand-update-apply-marker.json, capabilities)
    const telemetry = l0.readRuntimeTelemetry();
    assert.equal(telemetry.desktop.present, true);
    assert.equal(telemetry.desktop.pid, process.pid);
    assert.equal(telemetry.desktop.pidAlive, true);
    assert.equal(telemetry.desktop.appVersion, "1.15.1");
    assert.equal(telemetry.desktop.signedIn, true);

    assert.equal(telemetry.daemon.present, true);
    assert.equal(telemetry.daemon.pid, process.pid);
    assert.equal(telemetry.daemon.alive, true);
    assert.equal(telemetry.daemon.inflightCount, 2);
    assert.equal(telemetry.daemon.generation, 7);
    assert.equal(telemetry.daemon.committedSandboxCount, 2);
    assert.deepEqual(telemetry.daemon.standingGrants, [
      "mac:read_notes",
      "host:shell",
    ]);

    assert.equal(telemetry.updateMarker.present, true);
    assert.equal(telemetry.updateMarker.phase, "staged");
    assert.equal(telemetry.updateMarker.mechanism, "squirrel");
    assert.equal(telemetry.updateMarker.fromVersion, "1.15.1");
    assert.equal(telemetry.updateMarker.targetVersion, "1.17.0");
    assert.equal(telemetry.updateMarker.attempt, 1);

    assert.equal(telemetry.hostCapabilities.length, 7);
    assert.ok(telemetry.hostCapabilities.includes("orderedReplicasV1"));
    assert.ok(telemetry.hostCapabilities.includes("botTemplateJsonShareV1"));
    assert.equal(telemetry.connectedAppCount, 4);
    assert.equal(telemetry.libraryPins.length, 2);
    assert.equal(telemetry.activeVoiceCallAgentId, fx.botIds.main);
    assert.equal(telemetry.experimentalGates?.sand_enable_bot2bot_cloud_agent_ui, true);
  });
});

describe("L0 fs.watch live reactivity, Early-ACK grace, and HITL preemption", () => {
  it("detects new persistence writes via fs.watch while suppressing forbidden secret filenames", async () => {
    const fx = trackFixture();
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    const observed: Array<{ filename: string | null; reason: string }> = [];
    const seenValid = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error("Timed out waiting for fs.watch event")),
        5_000,
      );
      const handle = l0.watchPersistenceDir(
        (ev) => {
          observed.push({ filename: ev.filename, reason: ev.reason });
          if (ev.reason === "fs_watch" && ev.filename?.endsWith(".blob")) {
            clearTimeout(timer);
            handle.close();
            resolve();
          }
        },
        { debounceMs: 20, safetyIntervalMs: 5_000 },
      );

      // First touch a forbidden secret file inside persistenceDir (must be suppressed)
      setTimeout(() => {
        writeFileSync(
          join(fx.persistenceDir, "leak-attempt.token"),
          "SHOULD_BE_IGNORED",
          "utf8",
        );
      }, 30);

      // Then write a legitimate .blob file
      setTimeout(() => {
        writeBlobFile(
          fx.persistenceDir,
          "sand.client.slice.watch-probe",
          { schemaVersion: 1, value: { ok: true } },
        );
      }, 100);
    });

    await seenValid;
    assert.equal(
      observed.some((e) => e.filename?.endsWith(".token")),
      false,
      "fs.watch must never emit events for forbidden .token files",
    );
    assert.equal(
      observed.some((e) => e.reason === "fs_watch" && e.filename?.endsWith(".blob")),
      true,
    );
  });

  it("watchTranscript wakes via fs.watch, ignores Early-ACK bubble until final reply, and supports HITL & AbortSignal", async () => {
    const fx = trackFixture();
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    assert.equal(isLikelyEarlyAckText("On it, checking now..."), true);
    assert.equal(isLikelyEarlyAckText("好的，我马上去查一下"), true);
    assert.equal(
      isLikelyEarlyAckText("Here is the complete 5-section report.\n\nSection 1..."),
      false,
    );

    // 1. Early-ACK grace test: seq 3 is Early-ACK, seq 4 arrives after settleMs (120ms) but before earlyAckGraceMs (1500ms)
    const updates: number[] = [];
    const watchPromise = l0.watchTranscript(fx.botIds.main, {
      afterSeq: 2,
      timeoutSeconds: 8,
      settleMs: 120,
      earlyAckGraceMs: 1_500,
      safetyIntervalMs: 500,
      onUpdate: (entries) => updates.push(entries.length),
    });

    setTimeout(() => {
      appendTranscriptEntry(fx, fx.botIds.main, {
        id: "main-3",
        seq: 3,
        kind: "send-message",
        timestampMs: Date.now(),
        message: {
          type: "text",
          content: "On it, checking now...",
        },
      });
    }, 60);

    setTimeout(() => {
      appendTranscriptEntry(fx, fx.botIds.main, {
        id: "main-4",
        seq: 4,
        kind: "send-message",
        timestampMs: Date.now(),
        message: {
          type: "text",
          content:
            "FINAL_SUBSTANTIVE_ANSWER: Completed full verification without early-ACK truncation.",
        },
      });
    }, 280);

    const settled = await watchPromise;
    assert.equal(settled.status, "replied");
    assert.equal(settled.latestSeq, 4);
    assert.equal(settled.replies.length, 2);
    assert.ok(
      settled.replies[1]!.text.includes("FINAL_SUBSTANTIVE_ANSWER"),
      "must wait through Early-ACK grace window and capture substantive final reply",
    );
    assert.ok(updates.length >= 1);

    // 2. HITL local-tool-permission card preemption
    const hitlPromise = l0.watchTranscript(fx.botIds.main, {
      afterSeq: 4,
      timeoutSeconds: 5,
      settleMs: 120,
      safetyIntervalMs: 500,
    });

    setTimeout(() => {
      appendTranscriptEntry(fx, fx.botIds.main, {
        id: "main-5",
        seq: 5,
        kind: "send-message",
        timestampMs: Date.now(),
        message: {
          type: "local-tool-permission",
          ask: {
            requestId: "perm-live-watch-1",
            action: "run_shell",
            recipientName: "Host Shell",
            status: "pending",
          },
        },
      });
    }, 60);

    const hitlRes = await hitlPromise;
    assert.equal(hitlRes.status, "waiting_human");
    assert.equal(hitlRes.pendingCard?.requestId, "perm-live-watch-1");
    assert.equal(hitlRes.pendingCard?.canRespondViaApi, false);
    assert.ok(hitlRes.pendingCard?.deepLink.startsWith("grokbot://bot/"));

    // 3. AbortSignal cancellation
    const ac = new AbortController();
    const abortPromise = l0.watchTranscript(fx.botIds.main, {
      afterSeq: 5,
      timeoutSeconds: 10,
      settleMs: 100,
      safetyIntervalMs: 1_000,
      signal: ac.signal,
    });
    setTimeout(() => ac.abort(), 50);
    const aborted = await abortPromise;
    assert.equal(aborted.status, "aborted");

    // 4. Timeout when no new entry arrives
    const timedOut = await l0.watchTranscript(fx.botIds.main, {
      afterSeq: 5,
      timeoutSeconds: 0.5,
      settleMs: 100,
      safetyIntervalMs: 500,
    });
    assert.equal(timedOut.status, "timed_out");
    assert.deepEqual(timedOut.replies, []);
  });
});

describe("L0 SAND_AWAY_PARK & offline desktop resilience", () => {
  it("reads roster, routines, transcripts, usage, inbox, and traces cleanly with zero desktop/daemon/CDP running", async () => {
    const fx = trackFixture({ offlineParked: true });
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    const t0 = performance.now();
    const cap = await l0.probe();
    const roster = l0.readRoster();
    const routines = l0.readRoutines();
    const transcript = l0.readTranscript("X-Scout");
    const usage = l0.readWeeklyUsage();
    const inbox = l0.readPermissionInbox();
    const trace = l0.readBot2BotTrace();
    const telemetry = l0.readRuntimeTelemetry();
    const elapsedMs = performance.now() - t0;

    // Zero focus steals, zero open debug ports, survives SAND_AWAY_PARK
    assert.equal(cap.available, true);
    assert.equal(cap.status, "ready");
    assert.equal(cap.zeroFocusSteal, true);
    assert.equal(cap.survivesAwayPark, true);
    assert.equal(cap.openDebugPorts, 0);

    // Desktop & daemon are completely absent/offline
    assert.equal(telemetry.desktop.present, false);
    assert.equal(telemetry.desktop.pidAlive, false);
    assert.equal(telemetry.daemon.present, false);
    assert.equal(telemetry.daemon.alive, false);
    assert.equal(telemetry.updateMarker.present, true);

    // All read-only L0 operations still succeed 100% during SAND_AWAY_PARK!
    assert.equal(roster.total, 6);
    assert.equal(routines.total, 3);
    assert.equal(routines.source, "local_cache");
    assert.equal(
      transcript.items.find((e) => e.id === "entry-6")?.text.length,
      fx.longReplyText.length,
    );
    assert.equal(usage.percentUsed, 42.5);
    assert.equal(inbox.pendingCount, 4);
    assert.equal(trace.edges.length, 2);
    assert.ok(
      elapsedMs < 5_000,
      `L0 offline reads should not block on missing desktop/network, took ${elapsedMs}ms`,
    );
  });

  it("handles stale dead-PID desktop/daemon telemetry and missing persistence directories gracefully", async () => {
    const fxStale = trackFixture({
      offlineParked: true,
      desktopPid: 999_999,
      daemonPid: 999_998,
    });
    const l0Stale = createL0Persistence({
      appSupportDir: fxStale.appSupportDir,
      persistenceDir: fxStale.persistenceDir,
      dotDir: fxStale.dotDir,
    });

    const telemetry = l0Stale.readRuntimeTelemetry();
    assert.equal(telemetry.desktop.present, true);
    assert.equal(telemetry.desktop.pid, 999_999);
    assert.equal(telemetry.desktop.pidAlive, false);
    assert.equal(telemetry.desktop.signedIn, false);
    assert.equal(telemetry.daemon.present, true);
    assert.equal(telemetry.daemon.pid, 999_998);
    assert.equal(telemetry.daemon.alive, false);
    assert.equal(l0Stale.readRoutines().total, 3);

    const missingDir = join(fxStale.rootDir, "nonexistent-persistence");
    const l0Missing = createL0Persistence({
      appSupportDir: join(fxStale.rootDir, "nonexistent-app-support"),
      persistenceDir: missingDir,
      dotDir: join(fxStale.rootDir, "nonexistent-dot"),
    });
    const missingCap = await l0Missing.probe();
    assert.equal(missingCap.available, false);
    assert.equal(missingCap.status, "unavailable");
    assert.equal(missingCap.zeroFocusSteal, true);
    assert.equal(missingCap.survivesAwayPark, true);
    assert.equal(missingCap.openDebugPorts, 0);
    assert.equal(l0Missing.readRoster().total, 0);
    assert.equal(l0Missing.readRoutines().total, 0);
    assert.equal(l0Missing.readWeeklyUsage().source, "unavailable");
  });
});

describe("L0 strict refusal to read forbidden secret paths", () => {
  it("blocks sand-secrets.json, Cookies, web storage, daemon credentials, *.token, and traversal paths", () => {
    const fx = trackFixture();
    const traps = writeForbiddenSecretTraps(fx);
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    // 1. Direct predicate & assertion checks on both L0 and core/config
    for (const secretPath of traps.allPaths) {
      assert.equal(
        isForbiddenSecretPath(secretPath),
        true,
        `L0 must classify ${secretPath} as forbidden`,
      );
      assert.throws(
        () => assertAllowedReadPath(secretPath),
        /forbidden|secret/i,
        `assertAllowedReadPath must throw for ${secretPath}`,
      );
      assert.throws(
        () => parseBlobFile(secretPath),
        /forbidden|secret/i,
        `parseBlobFile must strictly refuse ${secretPath}`,
      );
    }

    // Core config blacklist alignment on the canonical secret paths
    const coreBlacklisted = [
      traps.sandSecrets,
      traps.cookies,
      traps.cookiesJournal,
      traps.localStorageLog,
      traps.sessionStorageLog,
      traps.boxSecretsPushState,
      traps.daemonCredential,
      traps.daemonConnection,
      traps.persistenceToken,
      traps.nestedToken,
      join(fx.appSupportDir, "SAND-SECRETS.JSON"),
      join(fx.appSupportDir, "COOKIES"),
      join(fx.appSupportDir, "Auth.TOKEN"),
    ];
    for (const p of coreBlacklisted) {
      assert.equal(coreIsForbiddenSecretPath(p), true, `core must block ${p}`);
      assert.throws(() => assertNotForbiddenSecretPath(p), /forbidden/i);
    }

    // 2. Path traversal and direct secret subpaths blocked by resolveSafeSubpath
    assert.throws(
      () => resolveSafeSubpath(fx.persistenceDir, "../sand-secrets.json"),
      /Path traversal rejected/i,
    );
    assert.throws(
      () => resolveSafeSubpath(fx.appSupportDir, "sand-secrets.json"),
      /forbidden|secret/i,
    );
    assert.throws(
      () => resolveSafeSubpath(fx.appSupportDir, "Cookies"),
      /forbidden|secret/i,
    );
    assert.throws(
      () => resolveSafeSubpath(fx.persistenceDir, "session.token"),
      /forbidden|secret/i,
    );

    // 3. Even if a file is named with a blacklisted prefix inside persistenceDir
    //    (e.g., sand-secrets.json.kblob), scanPersistence skips it and NEVER leaks traps
    writeKblobFile(
      fx.persistenceDir,
      "sand.client.slice.decoy",
      { schemaVersion: 1, value: { secret: traps.sentinel } },
      { filename: "sand-secrets.kblob" },
    );

    const allScanned = l0.scanPersistence(() => true);
    const snapshotDump = JSON.stringify({
      scanned: allScanned,
      roster: l0.readRoster({ includeHidden: true }),
      routines: l0.readRoutines({ includeRuns: true }),
      usage: l0.readWeeklyUsage(),
      inbox: l0.readPermissionInbox({ includeResolved: true }),
      trace: l0.readBot2BotTrace(),
      journal: l0.readSendJournal(),
      telemetry: l0.readRuntimeTelemetry(),
    });

    assert.equal(
      snapshotDump.includes(traps.sentinel),
      false,
      "Zero forbidden decoy secret bytes may ever be read or leaked by L0",
    );
  });
});

describe("L0 native group speaker metadata preservation", () => {
  it("preserves author, senderBotId, and authorName from entry or entry.message without breaking single-bot entries", () => {
    // 1. Speaker metadata on outer entry (missing `author` -> populated from authorName)
    const fromEntry = normalizeTranscriptEntry(
      {
        id: "grp-msg-1",
        seq: 1,
        kind: "send-message",
        senderBotId: "bot-xscout-0002",
        authorName: "X-Scout",
        timestampMs: 1_760_000_001_000,
        message: {
          type: "text",
          content: "First group speaker reply.",
        },
      },
      0,
    );
    assert.equal(fromEntry.role, "assistant");
    assert.equal(fromEntry.author, "X-Scout");
    assert.equal(fromEntry.metadata?.senderBotId, "bot-xscout-0002");
    assert.equal(fromEntry.metadata?.authorName, "X-Scout");
    assert.equal(fromEntry.text, "First group speaker reply.");

    // 2. Speaker metadata nested on `entry.message` (with explicit `author`)
    const fromInnerMessage = normalizeTranscriptEntry(
      {
        id: "grp-msg-2",
        seq: 2,
        kind: "send-message",
        timestampMs: 1_760_000_002_000,
        message: {
          type: "text",
          author: "Deep Researcher",
          senderBotId: "bot-research-0003",
          authorName: "Deep Researcher",
          content: "Second group speaker reply.",
        },
      },
      1,
    );
    assert.equal(fromInnerMessage.author, "Deep Researcher");
    assert.equal(fromInnerMessage.metadata?.senderBotId, "bot-research-0003");
    assert.equal(fromInnerMessage.metadata?.authorName, "Deep Researcher");
    assert.equal(fromInnerMessage.metadata?.author, "Deep Researcher");

    // 3. Only `senderBotId` present -> populates `author` from `senderBotId`
    const senderIdOnly = normalizeTranscriptEntry(
      {
        id: "grp-msg-3",
        seq: 3,
        kind: "send-message",
        senderBotId: "bot-worker-09",
        message: {
          type: "text",
          content: "Reply identified by bot id only.",
        },
      },
      2,
    );
    assert.equal(senderIdOnly.author, "bot-worker-09");
    assert.equal(senderIdOnly.metadata?.senderBotId, "bot-worker-09");
    assert.equal(senderIdOnly.metadata?.authorName, undefined);

    // 4. Permission card in group retains BOTH speaker metadata and machine metadata
    const groupPerm = normalizeTranscriptEntry(
      {
        id: "grp-msg-4",
        seq: 4,
        kind: "send-message",
        senderBotId: "bot-xscout-0002",
        authorName: "X-Scout",
        message: {
          type: "local-tool-permission",
          ask: {
            requestId: "perm-grp-1",
            action: "run_shell",
            machineLabel: "Lab Mac",
            machineId: "mach-01",
            status: "pending",
          },
        },
      },
      3,
    );
    assert.equal(groupPerm.author, "X-Scout");
    assert.equal(groupPerm.metadata?.senderBotId, "bot-xscout-0002");
    assert.equal(groupPerm.metadata?.authorName, "X-Scout");
    assert.equal(groupPerm.metadata?.machineLabel, "Lab Mac");
    assert.equal(groupPerm.metadata?.machineId, "mach-01");

    // 5. Plain single-bot send-message without speaker fields remains additive-clean
    const plainSingleBot = normalizeTranscriptEntry(
      {
        id: "single-1",
        seq: 1,
        kind: "send-message",
        message: {
          type: "text",
          content: "Standard single-bot reply.",
        },
      },
      0,
    );
    assert.equal(plainSingleBot.author, undefined);
    assert.equal(plainSingleBot.metadata, undefined);
  });

  it("reads and watches native group transcript .kblob with preserved speaker metadata", async () => {
    const fx = trackFixture();
    const l0 = createL0Persistence({
      appSupportDir: fx.appSupportDir,
      persistenceDir: fx.persistenceDir,
      dotDir: fx.dotDir,
    });

    const groupTranscriptKey = `sand.client.slice.account.${fx.encodedAccountSlot}.transcript.replicas.${fx.botIds.group}`;
    writeKblobFile(fx.persistenceDir, groupTranscriptKey, {
      schemaVersion: 1,
      value: {
        epochHint: 1,
        persistedAt: fx.nowMs - 5_000,
        entries: [
          {
            id: "grp-1",
            seq: 1,
            kind: "message",
            role: "user",
            author: "operator",
            content: "Compare latest AI launches.",
            timestampMs: fx.nowMs - 5_000,
          },
          {
            id: "grp-2",
            seq: 2,
            kind: "send-message",
            senderBotId: fx.botIds.scout,
            authorName: "X-Scout",
            timestampMs: fx.nowMs - 4_000,
            message: {
              type: "text",
              content: "X-Scout findings ready.",
            },
          },
        ],
      },
    });

    const history = l0.readTranscript(fx.botIds.group, { limit: 10 });
    assert.equal(history.botId, fx.botIds.group);
    assert.equal(history.botName, "Alpha Squad");
    assert.equal(history.items.length, 2);
    assert.equal(history.items[1]!.author, "X-Scout");
    assert.equal(history.items[1]!.metadata?.senderBotId, fx.botIds.scout);
    assert.equal(history.items[1]!.metadata?.authorName, "X-Scout");

    // Live watchTranscript on native group captures subsequent speaker reply
    const watchPromise = l0.watchTranscript(fx.botIds.group, {
      afterSeq: 2,
      timeoutSeconds: 5,
      settleMs: 120,
      safetyIntervalMs: 500,
    });

    setTimeout(() => {
      writeKblobFile(fx.persistenceDir, groupTranscriptKey, {
        schemaVersion: 1,
        value: {
          epochHint: 2,
          persistedAt: Date.now(),
          entries: [
            {
              id: "grp-1",
              seq: 1,
              kind: "message",
              role: "user",
              author: "operator",
              content: "Compare latest AI launches.",
              timestampMs: fx.nowMs - 5_000,
            },
            {
              id: "grp-2",
              seq: 2,
              kind: "send-message",
              senderBotId: fx.botIds.scout,
              authorName: "X-Scout",
              timestampMs: fx.nowMs - 4_000,
              message: {
                type: "text",
                content: "X-Scout findings ready.",
              },
            },
            {
              id: "grp-3",
              seq: 3,
              kind: "send-message",
              timestampMs: Date.now(),
              message: {
                type: "text",
                senderBotId: fx.botIds.researcher,
                authorName: "Deep Researcher",
                content: "Deep Researcher synthesis complete.",
              },
            },
          ],
        },
      });
    }, 80);

    const watched = await watchPromise;
    assert.equal(watched.status, "replied");
    assert.equal(watched.replies.length, 1);
    assert.equal(watched.replies[0]!.author, "Deep Researcher");
    assert.equal(watched.replies[0]!.metadata?.senderBotId, fx.botIds.researcher);
    assert.equal(watched.replies[0]!.metadata?.authorName, "Deep Researcher");
  });
});
