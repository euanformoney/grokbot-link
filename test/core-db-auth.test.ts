/*
 * Copyright 2026 euanformoney
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, it } from "node:test";

import {
  ALL_TOKEN_SCOPES,
  DEFAULT_LOCAL_SCOPES,
  TokenAuthManager,
  assertBotAccess,
  assertGroupAccess,
  assertLoopbackHeaders,
  assertNoQueryToken,
  assertScope,
  canAccessBot,
  canAccessGroup,
  extractBearerToken,
  hasScope,
  normalizeScopes,
} from "../dist/core/auth.js";
import type { AuthPrincipal, TokenScope } from "../dist/core/auth.js";
import {
  ACTIVE_RUN_STATUSES,
  ControlPlaneDb,
  TERMINAL_RUN_STATUSES,
  buildIdempotencyCompositeKey,
  computePayloadFingerprint,
  generateActionId,
  generateRunId,
  toPublicRunView,
} from "../dist/core/db.js";
import type { PendingAction, RunStatus } from "../dist/core/db.js";
import { AppError, publicError } from "../dist/core/errors.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "grokbot-link-test-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

function assertAppError(
  fn: () => unknown,
  expectedStatus: number,
  expectedCode: string,
): AppError {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  assert.ok(
    caught instanceof AppError,
    `Expected AppError(${expectedStatus}, ${expectedCode}), got: ${String(caught)}`,
  );
  assert.equal(caught.status, expectedStatus);
  assert.equal(caught.code, expectedCode);
  return caught;
}

// ============================================================================
// Suite 1: SQLite WAL ControlPlaneDb (src/core/db.ts)
// ============================================================================

describe("core/db.ts — ControlPlaneDb (SQLite WAL)", () => {
  it("initializes file-backed SQLite in WAL mode, sets private dir perms, and blocks forbidden secret paths", () => {
    const root = makeTempDir();
    const dbDir = path.join(root, "private-state");
    const dbPath = path.join(dbDir, "control-plane.sqlite");

    const db = new ControlPlaneDb(dbPath);
    try {
      assert.ok(fs.existsSync(dbPath));
      if (process.platform !== "win32") {
        const dirMode = fs.statSync(dbDir).mode & 0o777;
        assert.equal(dirMode, 0o700);
      }

      // Inspect PRAGMA journal_mode directly via a second SQLite handle
      const inspector = new DatabaseSync(dbPath);
      try {
        const row = inspector.prepare("PRAGMA journal_mode").get() as {
          journal_mode: string;
        };
        assert.equal(row.journal_mode.toLowerCase(), "wal");
      } finally {
        inspector.close();
      }
    } finally {
      db.close();
    }

    // Forbidden secret path guard
    assertAppError(
      () => new ControlPlaneDb(path.join(root, "sand-secrets.json")),
      403,
      "api/forbidden-secret-path",
    );
    assertAppError(
      () => new ControlPlaneDb(path.join(root, "client.token")),
      403,
      "api/forbidden-secret-path",
    );
    assertAppError(
      () => new ControlPlaneDb(path.join(root, "Cookies")),
      403,
      "api/forbidden-secret-path",
    );

    // In-memory DB works cleanly
    const memDb = new ControlPlaneDb(":memory:");
    try {
      const { run } = memDb.createRunAtomic({
        target: { kind: "bot", id: "bot_mem", name: "MemoryBot" },
        inputText: "hello",
      });
      assert.equal(run.status, "queued");
    } finally {
      memDb.close();
    }
  });

  it("enforces Persist-Before-Dispatch atomicity and pre- vs post-dispatch idempotency release", () => {
    const root = makeTempDir();
    const dbPath = path.join(root, "control-plane.sqlite");

    const db1 = new ControlPlaneDb(dbPath);
    let persistedRunId = "";
    try {
      assert.match(generateRunId(), /^run_[a-f0-9]{16}$/);
      assert.match(generateActionId(), /^act_[a-f0-9]{16}$/);

      const created = db1.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Researcher" },
        mode: "chat",
        tokenId: "tok_a",
        inputText: "Summarize X trends",
        inputMeta: { priority: "normal", tags: ["x", "ai"] },
        idempotencyKey: "idem-pbd-001",
        transport: "l1-webhook",
      });

      assert.equal(created.replayed, false);
      assert.match(created.run.runId, /^run_[a-f0-9]{16}$/);
      assert.equal(created.run.status, "queued");
      assert.equal(created.run.dispatched, false);
      assert.equal(created.run.startedAt, null);
      assert.equal(created.run.finishedAt, null);
      assert.equal(created.run.transport, "l1-webhook");
      assert.deepEqual(created.run.inputMeta, {
        priority: "normal",
        tags: ["x", "ai"],
      });
      persistedRunId = created.run.runId;
    } finally {
      db1.close();
    }

    // Reopen fresh DB handle to confirm durability BEFORE dispatch
    const db2 = new ControlPlaneDb(dbPath);
    try {
      const reloaded = db2.getRun(persistedRunId);
      assert.ok(reloaded);
      assert.equal(reloaded.status, "queued");
      assert.equal(reloaded.dispatched, false);
      assert.equal(
        reloaded.idempotencyCompositeKey,
        buildIdempotencyCompositeKey("tok_a", "bot", "bot_1", "idem-pbd-001"),
      );

      // Before dispatch: releasePreDispatchIdempotency succeeds
      assert.equal(db2.releasePreDispatchIdempotency(persistedRunId), true);
      assert.equal(db2.releasePreDispatchIdempotency(persistedRunId), false);
      assert.equal(db2.releasePreDispatchIdempotency("run_missing"), false);

      // Reusing the released key with a DIFFERENT payload now creates a fresh run
      const second = db2.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Researcher" },
        mode: "chat",
        tokenId: "tok_a",
        inputText: "Different prompt after pre-dispatch release",
        idempotencyKey: "idem-pbd-001",
      });
      assert.equal(second.replayed, false);
      assert.notEqual(second.run.runId, persistedRunId);

      // Mark dispatched -> transitions to running & locks idempotency key permanently
      const dispatched = db2.markDispatched(second.run.runId, {
        transport: "l1-webhook",
        deliveryMode: "dropbox",
        remoteRunUuid: "remote-uuid-42",
      });
      assert.equal(dispatched.status, "running");
      assert.equal(dispatched.dispatched, true);
      assert.equal(dispatched.transport, "l1-webhook");
      assert.equal(dispatched.deliveryMode, "dropbox");
      assert.equal(dispatched.remoteRunUuid, "remote-uuid-42");
      assert.ok(dispatched.startedAt !== null);
      assert.equal(dispatched.finishedAt, null);

      // Post-dispatch release MUST fail and keep the idempotency key bound
      assert.equal(db2.releasePreDispatchIdempotency(second.run.runId), false);

      const replay = db2.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Researcher" },
        mode: "chat",
        tokenId: "tok_a",
        inputText: "Different prompt after pre-dispatch release",
        idempotencyKey: "idem-pbd-001",
      });
      assert.equal(replay.replayed, true);
      assert.equal(replay.run.runId, second.run.runId);
    } finally {
      db2.close();
    }
  });

  it("enforces scoped Idempotency-Key replay, canonical payload hashing, 409 mismatch, and scope isolation", () => {
    const root = makeTempDir();
    const dbPath = path.join(root, "idem.sqlite");
    const db = new ControlPlaneDb(dbPath);

    try {
      // Canonical fingerprint is invariant to object key insertion order
      const fp1 = computePayloadFingerprint({ b: 2, a: { y: 1, x: 0 } });
      const fp2 = computePayloadFingerprint({ a: { x: 0, y: 1 }, b: 2 });
      assert.equal(fp1, fp2);
      assert.match(fp1, /^[a-f0-9]{64}$/);

      const compositeKey = buildIdempotencyCompositeKey(
        "tok1",
        "bot",
        "bot_1",
        "k1",
      );
      assert.equal(compositeKey, JSON.stringify(["tok1", "bot", "bot_1", "k1"]));
      assert.equal(compositeKey.includes("\0"), false);

      // Embedded NUL bytes or delimiters remain SQLite-TEXT safe and injective
      const withNul = buildIdempotencyCompositeKey(
        "tok1",
        "bot",
        "bot_1",
        "k\0with:delims",
      );
      assert.equal(withNul.includes("\0"), false);
      assert.notEqual(
        withNul,
        buildIdempotencyCompositeKey("tok1", "bot", "bot_1", "k"),
      );

      // Invalid Idempotency-Key values -> 400
      assertAppError(
        () =>
          db.createRunAtomic({
            target: { kind: "bot", id: "bot_1", name: "Bot1" },
            inputText: "hi",
            idempotencyKey: "",
          }),
        400,
        "api/bad-request",
      );
      assertAppError(
        () =>
          db.createRunAtomic({
            target: { kind: "bot", id: "bot_1", name: "Bot1" },
            inputText: "hi",
            idempotencyKey: "   ",
          }),
        400,
        "api/bad-request",
      );
      assertAppError(
        () =>
          db.createRunAtomic({
            target: { kind: "bot", id: "bot_1", name: "Bot1" },
            inputText: "hi",
            idempotencyKey: "x".repeat(201),
          }),
        400,
        "api/bad-request",
      );

      // Initial creation
      const first = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Bot1" },
        mode: "chat",
        tokenId: "tok_alpha",
        inputText: "Run report",
        inputMeta: { z: 1, a: { d: 4, c: 3 } },
        idempotencyKey: "req-100",
      });
      assert.equal(first.replayed, false);

      // Exact replay with reordered nested keys -> replayed: true, same runId
      const replay = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Bot1" },
        mode: "chat",
        tokenId: "tok_alpha",
        inputText: "Run report",
        inputMeta: { a: { c: 3, d: 4 }, z: 1 },
        idempotencyKey: "req-100",
      });
      assert.equal(replay.replayed, true);
      assert.equal(replay.run.runId, first.run.runId);

      // Same scope + different inputText -> 409 api/idempotency-conflict
      const textMismatch = assertAppError(
        () =>
          db.createRunAtomic({
            target: { kind: "bot", id: "bot_1", name: "Bot1" },
            mode: "chat",
            tokenId: "tok_alpha",
            inputText: "Run DIFFERENT report",
            inputMeta: { z: 1, a: { d: 4, c: 3 } },
            idempotencyKey: "req-100",
          }),
        409,
        "api/idempotency-conflict",
      );
      assert.equal(textMismatch.details?.runId, first.run.runId);

      // Same scope + different mode -> 409 api/idempotency-conflict
      assertAppError(
        () =>
          db.createRunAtomic({
            target: { kind: "bot", id: "bot_1", name: "Bot1" },
            mode: "search",
            tokenId: "tok_alpha",
            inputText: "Run report",
            inputMeta: { z: 1, a: { d: 4, c: 3 } },
            idempotencyKey: "req-100",
          }),
        409,
        "api/idempotency-conflict",
      );

      // Scope isolation: different tokenId with same key -> fresh run
      const diffToken = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Bot1" },
        mode: "chat",
        tokenId: "tok_beta",
        inputText: "Different prompt for token beta",
        idempotencyKey: "req-100",
      });
      assert.equal(diffToken.replayed, false);
      assert.notEqual(diffToken.run.runId, first.run.runId);

      // Scope isolation: different target.id with same key & token -> fresh run
      const diffTargetId = db.createRunAtomic({
        target: { kind: "bot", id: "bot_2", name: "Bot2" },
        mode: "chat",
        tokenId: "tok_alpha",
        inputText: "Different prompt for bot 2",
        idempotencyKey: "req-100",
      });
      assert.equal(diffTargetId.replayed, false);
      assert.notEqual(diffTargetId.run.runId, first.run.runId);

      // Scope isolation: different target.kind ("group" vs "bot") with same id -> fresh run
      const diffTargetKind = db.createRunAtomic({
        target: { kind: "group", id: "bot_1", name: "Group1" },
        mode: "chat",
        tokenId: "tok_alpha",
        inputText: "Different prompt for group",
        idempotencyKey: "req-100",
      });
      assert.equal(diffTargetKind.replayed, false);
      assert.notEqual(diffTargetKind.run.runId, first.run.runId);
    } finally {
      db.close();
    }

    // Reopen and confirm idempotency replay & 409 conflict persist across restarts
    const dbReopened = new ControlPlaneDb(dbPath);
    try {
      const replayed = dbReopened.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Bot1" },
        mode: "chat",
        tokenId: "tok_alpha",
        inputText: "Run report",
        inputMeta: { z: 1, a: { d: 4, c: 3 } },
        idempotencyKey: "req-100",
      });
      assert.equal(replayed.replayed, true);

      assertAppError(
        () =>
          dbReopened.createRunAtomic({
            target: { kind: "bot", id: "bot_1", name: "Bot1" },
            mode: "chat",
            tokenId: "tok_alpha",
            inputText: "Tampered after restart",
            idempotencyKey: "req-100",
          }),
        409,
        "api/idempotency-conflict",
      );
    } finally {
      dbReopened.close();
    }
  });

  it("enforces all run state transitions, terminal immutability, actionId guard, cancel idempotency, and error redaction", () => {
    const db = new ControlPlaneDb(":memory:");
    try {
      assert.deepEqual(
        [...ACTIVE_RUN_STATUSES].sort(),
        ["queued", "running", "waiting_human"],
      );
      assert.deepEqual(
        [...TERMINAL_RUN_STATUSES].sort(),
        ["completed", "failed", "needs_verification", "stopped"],
      );

      // Missing runId -> 404
      assertAppError(
        () => db.transitionRun("run_nonexistent", "running"),
        404,
        "run/not-found",
      );
      assertAppError(
        () => db.respondPendingActionAtomic("run_nonexistent", "act_1"),
        404,
        "run/not-found",
      );
      assertAppError(
        () => db.cancelRunAtomic("run_nonexistent"),
        404,
        "run/not-found",
      );

      // Full lifecycle: queued -> running -> running -> waiting_human -> running -> completed
      const { run: r1 } = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Scout" },
        tokenId: "tok_1",
        inputText: "Investigate incident",
      });

      const r1Running = db.transitionRun(r1.runId, "running", {
        dispatched: true,
        transport: "l1-webhook",
      });
      assert.equal(r1Running.status, "running");
      assert.ok(r1Running.startedAt !== null);
      assert.equal(r1Running.finishedAt, null);

      // running -> running in-place update
      const r1Updated = db.transitionRun(r1.runId, "running", {
        remoteRunUuid: "rem-99",
      });
      assert.equal(r1Updated.status, "running");
      assert.equal(r1Updated.remoteRunUuid, "rem-99");

      // expectedActionId on non-waiting run -> 409 run/not-waiting
      assertAppError(
        () =>
          db.transitionRun(r1.runId, "running", {
            expectedActionId: "act_any",
          }),
        409,
        "run/not-waiting",
      );
      assertAppError(
        () => db.respondPendingActionAtomic(r1.runId, "act_any"),
        409,
        "run/not-waiting",
      );

      // running -> waiting_human with non-API action first (secret / native card)
      const nonApiAction: PendingAction = {
        kind: "secret",
        actionId: "act_secret_001",
        summary: "Provide API credential in desktop app",
        deepLink: "grokbot://bot/bot_1",
        canRespondViaApi: false,
      };
      const r1WaitingSecret = db.transitionRun(r1.runId, "waiting_human", {
        pendingAction: nonApiAction,
      });
      assert.equal(r1WaitingSecret.status, "waiting_human");
      assert.deepEqual(r1WaitingSecret.pendingAction, nonApiAction);

      // Stale actionId rejected with 409 run/stale-action
      assertAppError(
        () => db.respondPendingActionAtomic(r1.runId, "act_wrong"),
        409,
        "run/stale-action",
      );
      assertAppError(
        () =>
          db.transitionRun(r1.runId, "running", {
            expectedActionId: "act_wrong",
          }),
        409,
        "run/stale-action",
      );

      // canRespondViaApi: false rejected with 403 api/action-not-permitted
      const notPermitted = assertAppError(
        () => db.respondPendingActionAtomic(r1.runId, "act_secret_001"),
        403,
        "api/action-not-permitted",
      );
      assert.equal(notPermitted.details?.kind, "secret");
      assert.equal(notPermitted.details?.deepLink, "grokbot://bot/bot_1");

      // waiting_human -> waiting_human with an API-respondable question card
      const apiQuestion: PendingAction = {
        kind: "question",
        actionId: "act_q_002",
        summary: "Which region?",
        options: ["us-east", "eu-west"],
        allowCustom: false,
        canRespondViaApi: true,
      };
      const r1WaitingQ = db.transitionRun(r1.runId, "waiting_human", {
        pendingAction: apiQuestion,
      });
      assert.equal(r1WaitingQ.pendingAction?.actionId, "act_q_002");

      // respondPendingActionAtomic succeeds with matching actionId
      const responded = db.respondPendingActionAtomic(r1.runId, "act_q_002");
      assert.equal(responded.run.status, "running");
      assert.equal(responded.run.pendingAction, null);
      assert.equal(responded.resolvedAction.actionId, "act_q_002");

      // Complete the run
      const r1Done = db.transitionRun(r1.runId, "completed", {
        output: {
          text: "Final report",
          truncated: false,
          fullFileRef: null,
          messages: [
            { botId: "bot_1", name: "Scout", text: "Final report", time: 1700000000000 },
          ],
          deliverables: [],
        },
        usage: {
          inputTokens: 120,
          cacheReadTokens: 40,
          outputTokens: 85,
          calls: 2,
        },
      });
      assert.equal(r1Done.status, "completed");
      assert.ok(r1Done.finishedAt !== null);
      assert.equal(r1Done.output?.text, "Final report");

      // Verify toPublicRunView projection omits private fields & maps sessionId/partId
      const pub = toPublicRunView(r1Done);
      assert.equal(pub.runId, r1.runId);
      assert.equal(pub.sessionId, "rem-99");
      assert.equal(pub.partId, "rem-99");
      assert.equal("tokenId" in pub, false);
      assert.equal("idempotencyCompositeKey" in pub, false);
      assert.equal("inputText" in pub, false);
      assert.equal("dispatched" in pub, false);

      // Verify allowNonApiOverride permits transitioning a non-API pendingAction when explicitly overridden
      const { run: rOverride } = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Scout" },
        inputText: "override test",
      });
      db.transitionRun(rOverride.runId, "waiting_human", {
        pendingAction: nonApiAction,
      });
      const overridden = db.respondPendingActionAtomic(
        rOverride.runId,
        "act_secret_001",
        { allowNonApiOverride: true },
      );
      assert.equal(overridden.run.status, "running");

      // Verify error sanitization on failed transition (tokens + absolute paths redacted)
      const { run: rFail } = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Scout" },
        inputText: "fail test",
      });
      const failedRun = db.transitionRun(rFail.runId, "failed", {
        error: {
          code: "webhook/dispatch-failed",
          message:
            "Bearer crsr_secret1234567890 failed reading /Users/alice/.grokbot/file.json with gb_live_deadbeef_abcdefghijklmnopqrstuvwxyz012345",
        },
      });
      assert.equal(failedRun.status, "failed");
      assert.ok(failedRun.error);
      assert.ok(!failedRun.error.message.includes("crsr_secret1234567890"));
      assert.ok(!failedRun.error.message.includes("/Users/alice"));
      assert.ok(!failedRun.error.message.includes("gb_live_deadbeef_"));

      // Verify ALL 4 terminal states reject transitions to EVERY status with 409 run/invalid-transition
      const { run: rStop } = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Scout" },
        inputText: "stop test",
      });
      db.transitionRun(rStop.runId, "stopped");

      const { run: rVerify } = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Scout" },
        inputText: "verify test",
      });
      db.transitionRun(rVerify.runId, "needs_verification");

      const allStatuses: RunStatus[] = [
        "queued",
        "running",
        "waiting_human",
        "completed",
        "stopped",
        "failed",
        "needs_verification",
      ];
      for (const terminalRunId of [r1.runId, rFail.runId, rStop.runId, rVerify.runId]) {
        for (const nextStatus of allStatuses) {
          assertAppError(
            () => db.transitionRun(terminalRunId, nextStatus),
            409,
            "run/invalid-transition",
          );
        }
      }

      // cancelRunAtomic: queued (undispatched), waiting_human (dispatched), and terminal idempotency
      const { run: rCancelQueued } = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Scout" },
        inputText: "cancel queued",
      });
      const c1 = db.cancelRunAtomic(rCancelQueued.runId, "Cancelled by user");
      assert.equal(c1.alreadyTerminal, false);
      assert.equal(c1.wasDispatched, false);
      assert.equal(c1.run.status, "stopped");
      assert.equal(c1.run.error?.code, "api/cancelled");
      assert.ok(c1.run.finishedAt !== null);

      // Second cancel on already stopped run -> idempotent
      const c1Again = db.cancelRunAtomic(rCancelQueued.runId, "Different message");
      assert.equal(c1Again.alreadyTerminal, true);
      assert.equal(c1Again.run.status, "stopped");
      assert.equal(c1Again.run.error?.message, "Cancelled by user");

      // Cancel on already completed run -> idempotent, preserves completed status & output
      const cDone = db.cancelRunAtomic(r1.runId);
      assert.equal(cDone.alreadyTerminal, true);
      assert.equal(cDone.run.status, "completed");
      assert.equal(cDone.run.output?.text, "Final report");

      // Cancel on waiting_human dispatched run -> clears pendingAction
      const { run: rCancelWait } = db.createRunAtomic({
        target: { kind: "bot", id: "bot_1", name: "Scout" },
        inputText: "cancel waiting",
      });
      db.markDispatched(rCancelWait.runId, { transport: "l1-webhook" });
      db.transitionRun(rCancelWait.runId, "waiting_human", {
        pendingAction: apiQuestion,
      });
      const cWait = db.cancelRunAtomic(rCancelWait.runId);
      assert.equal(cWait.alreadyTerminal, false);
      assert.equal(cWait.wasDispatched, true);
      assert.equal(cWait.run.status, "stopped");
      assert.equal(cWait.run.pendingAction, null);
    } finally {
      db.close();
    }
  });

  it("performs honest crash recovery across SQLite WAL reopen for all probe outcomes and probe failures", async () => {
    const root = makeTempDir();
    const dbPath = path.join(root, "crash-recovery.sqlite");

    let runAlreadyDone = "";
    let runRecoverComplete = "";
    let runNeedsVerify = "";
    let runStopped = "";
    let runKeepWaiting = "";
    let runThrowDispatched = "";
    let runThrowUndispatched = "";

    const dbBeforeCrash = new ControlPlaneDb(dbPath);
    try {
      runAlreadyDone = dbBeforeCrash.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "Bot1" },
        inputText: "done before crash",
      }).run.runId;
      dbBeforeCrash.transitionRun(runAlreadyDone, "completed", {
        output: {
          text: "already finished",
          truncated: false,
          fullFileRef: null,
          messages: [],
          deliverables: [],
        },
      });

      runRecoverComplete = dbBeforeCrash.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "Bot1" },
        inputText: "finished on disk while down",
      }).run.runId;
      dbBeforeCrash.markDispatched(runRecoverComplete, { transport: "l1-webhook" });

      runNeedsVerify = dbBeforeCrash.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "Bot1" },
        inputText: "in-flight unknown outcome",
      }).run.runId;
      dbBeforeCrash.markDispatched(runNeedsVerify, { transport: "l1-webhook" });

      runStopped = dbBeforeCrash.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "Bot1" },
        inputText: "queued never dispatched",
      }).run.runId;

      runKeepWaiting = dbBeforeCrash.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "Bot1" },
        inputText: "still waiting for user card",
      }).run.runId;
      dbBeforeCrash.markDispatched(runKeepWaiting, { transport: "l1-webhook" });
      dbBeforeCrash.transitionRun(runKeepWaiting, "waiting_human", {
        pendingAction: {
          kind: "question",
          actionId: "act_keep_1",
          summary: "Confirm deployment?",
          canRespondViaApi: true,
        },
      });

      runThrowDispatched = dbBeforeCrash.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "Bot1" },
        inputText: "probe throws after dispatch",
      }).run.runId;
      dbBeforeCrash.markDispatched(runThrowDispatched, { transport: "l1-webhook" });

      runThrowUndispatched = dbBeforeCrash.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "Bot1" },
        inputText: "probe throws before dispatch",
      }).run.runId;
    } finally {
      dbBeforeCrash.close();
    }

    // Reopen fresh instance simulating daemon restart
    const dbAfterRestart = new ControlPlaneDb(dbPath);
    try {
      const report = await dbAfterRestart.reconcileInterruptedRuns(async (run) => {
        switch (run.runId) {
          case runRecoverComplete:
            return {
              status: "completed",
              output: {
                text: "Recovered from dropbox .done artifact",
                truncated: false,
                fullFileRef: null,
                messages: [],
                deliverables: [],
              },
            };
          case runNeedsVerify:
            return { status: "needs_verification" };
          case runStopped:
            return { status: "stopped" };
          case runKeepWaiting:
            return { status: "keep_waiting" };
          case runThrowDispatched:
          case runThrowUndispatched:
            throw new Error("Simulated L0/dropbox probe I/O error");
          default:
            throw new Error(`Unexpected run scanned: ${run.runId}`);
        }
      });

      assert.equal(report.scanned, 6);
      assert.deepEqual(report.completed, [runRecoverComplete]);
      assert.deepEqual(report.needsVerification, [
        runNeedsVerify,
        runThrowDispatched,
      ]);
      assert.deepEqual(report.stopped, [runStopped, runThrowUndispatched]);
      assert.deepEqual(report.keptWaiting, [runKeepWaiting]);

      // Verify persisted states after reconciliation
      assert.equal(dbAfterRestart.getRun(runAlreadyDone)?.status, "completed");
      assert.equal(
        dbAfterRestart.getRun(runAlreadyDone)?.output?.text,
        "already finished",
      );

      const recComp = dbAfterRestart.getRun(runRecoverComplete);
      assert.equal(recComp?.status, "completed");
      assert.equal(recComp?.output?.text, "Recovered from dropbox .done artifact");
      assert.equal(recComp?.error, null);

      const recNv = dbAfterRestart.getRun(runNeedsVerify);
      assert.equal(recNv?.status, "needs_verification");
      assert.equal(recNv?.error?.code, "api/host-restarted");

      const recThrowDisp = dbAfterRestart.getRun(runThrowDispatched);
      assert.equal(recThrowDisp?.status, "needs_verification");
      assert.equal(recThrowDisp?.error?.code, "api/host-restarted");

      const recThrowUndisp = dbAfterRestart.getRun(runThrowUndispatched);
      assert.equal(recThrowUndisp?.status, "stopped");
      assert.equal(recThrowUndisp?.error?.code, "api/host-restarted");

      const recKeep = dbAfterRestart.getRun(runKeepWaiting);
      assert.equal(recKeep?.status, "waiting_human");
      assert.equal(recKeep?.pendingAction?.actionId, "act_keep_1");
    } finally {
      dbAfterRestart.close();
    }
  });

  it("supports run filters, active-run counts, run events replay, daily x_search spend, and single-use hashed callback tokens", () => {
    const root = makeTempDir();
    const dbPath = path.join(root, "auxiliary.sqlite");
    const db = new ControlPlaneDb(dbPath);
    try {
      const r1 = db.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "B1" },
        tokenId: "tok_1",
        inputText: "msg 1",
      }).run;
      const r2 = db.createRunAtomic({
        target: { kind: "group", id: "g1", name: "G1" },
        tokenId: "tok_1",
        inputText: "msg 2",
      }).run;
      const r3 = db.createRunAtomic({
        target: { kind: "bot", id: "b1", name: "B1" },
        tokenId: "tok_2",
        inputText: "msg 3",
      }).run;

      assert.equal(db.countActiveRunsByToken("tok_1"), 2);
      assert.equal(db.countActiveRunsByToken("tok_2"), 1);

      db.transitionRun(r1.runId, "completed");
      assert.equal(db.countActiveRunsByToken("tok_1"), 1);

      assert.equal(db.listRuns({ tokenId: "tok_1" }).length, 2);
      assert.equal(db.listRuns({ targetKind: "group", targetId: "g1" }).length, 1);
      assert.equal(db.listRuns({ status: "completed" }).length, 1);
      assert.equal(db.listRuns({ limit: 2 }).length, 2);

      // Run events monotonic seq & afterSeq cursor
      const e1 = db.appendRunEvent(r2.runId, "run.queued", { step: 1 });
      const e2 = db.appendRunEvent(r2.runId, "run.progress", { pct: 50 });
      const e3 = db.appendRunEvent(r2.runId, "run.completed", { ok: true });
      assert.deepEqual(
        [e1.seq, e2.seq, e3.seq],
        [1, 2, 3],
      );
      const replayFrom1 = db.getRunEvents(r2.runId, 1, 10);
      assert.equal(replayFrom1.length, 2);
      assert.deepEqual(
        replayFrom1.map((e) => e.eventType),
        ["run.progress", "run.completed"],
      );

      // Daily x_search USD spend ledger
      assert.equal(db.getDailyXSearchSpendUsd("2026-12-31"), 0);
      const s1 = db.recordXSearchSpend({
        dateKey: "2026-12-31",
        costUsd: 0.125,
        query: "grokbot",
        postsCount: 25,
      });
      assert.equal(s1, 0.125);
      const s2 = db.recordXSearchSpend({
        dateKey: "2026-12-31",
        costUsd: 0.375,
        query: "mcp",
        postsCount: 75,
      });
      assert.equal(s2, 0.5);
      assert.equal(db.getDailyXSearchSpendUsd("2026-12-30"), 0);

      // Single-use callback tokens
      const rawCb = db.issueCallbackToken(r3.runId, 60_000);
      assert.match(rawCb, /^cb_[A-Za-z0-9_-]+$/);

      // Verify raw token is NOT persisted in plaintext in SQLite
      const inspector = new DatabaseSync(dbPath);
      try {
        const stored = inspector
          .prepare("SELECT token_hash FROM callback_tokens WHERE run_id = ?")
          .get(r3.runId) as { token_hash: string };
        assert.notEqual(stored.token_hash, rawCb);
        assert.equal(
          stored.token_hash,
          crypto.createHash("sha256").update(rawCb, "utf8").digest("hex"),
        );
      } finally {
        inspector.close();
      }

      assert.deepEqual(db.consumeCallbackToken(rawCb), { runId: r3.runId });
      // Replay of same callback token returns null
      assert.equal(db.consumeCallbackToken(rawCb), null);
      assert.equal(db.consumeCallbackToken("cb_unknown_token"), null);

      // Expired callback token returns null
      const expiredCb = db.issueCallbackToken(r3.runId, -1000);
      assert.equal(db.consumeCallbackToken(expiredCb), null);
    } finally {
      db.close();
    }
  });
});

// ============================================================================
// Suite 2: TokenAuthManager & Security Guards (src/core/auth.ts)
// ============================================================================

describe("core/auth.ts — TokenAuthManager & Security Guards", () => {
  it("generates gb_live_ tokens, stores scrypt hashes (never plaintext) with 0600 perms, and verifies via scrypt", () => {
    const root = makeTempDir();
    const tokenDir = path.join(root, "auth-store");
    const tokensFile = path.join(tokenDir, "api-tokens.json");

    // Constructor refuses forbidden secret paths
    assertAppError(
      () => new TokenAuthManager({ tokensFilePath: path.join(root, "sand-secrets.json") }),
      403,
      "api/forbidden-secret-path",
    );
    assertAppError(
      () => new TokenAuthManager({ tokensFilePath: path.join(root, "bad.token") }),
      403,
      "api/forbidden-secret-path",
    );

    const auth = new TokenAuthManager({ tokensFilePath: tokensFile });

    // Invalid names -> 400
    assertAppError(() => auth.createToken({ name: "" }), 400, "api/bad-request");
    assertAppError(
      () => auth.createToken({ name: "a".repeat(81) }),
      400,
      "api/bad-request",
    );

    const { token, record } = auth.createToken({
      name: "ci-runner",
      expiresInDays: 7,
      rateLimitPerMinute: 60,
      maxConcurrentRuns: 2,
    });

    // Token format: gb_live_<8hex>_<256-bit base64url (43 chars)>
    const match = /^gb_live_([a-f0-9]{8})_([A-Za-z0-9_-]{43})$/.exec(token);
    assert.ok(match, `Unexpected token format: ${token}`);
    const [, keyId, secret] = match;
    assert.equal(record.keyId, keyId);
    assert.equal(record.name, "ci-runner");
    assert.deepEqual(record.scopes, [...DEFAULT_LOCAL_SCOPES]);
    assert.equal(record.targetScope, "all_public");
    assert.ok(record.expiresAt !== null && Date.parse(record.expiresAt) > Date.now());
    assert.equal("saltHex" in record, false);
    assert.equal("hashHex" in record, false);

    // File permissions: 0600 on api-tokens.json and 0700 on parent dir (POSIX)
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(tokensFile).mode & 0o777, 0o600);
      assert.equal(fs.statSync(tokenDir).mode & 0o777, 0o700);
    }

    // On-disk payload must contain scrypt hash/salt and NEVER the raw token or secret
    const rawDisk = fs.readFileSync(tokensFile, "utf8");
    assert.ok(!rawDisk.includes(token));
    assert.ok(!rawDisk.includes(secret));
    const parsed = JSON.parse(rawDisk) as {
      version: number;
      tokens: Array<{
        keyId: string;
        saltHex: string;
        hashHex: string;
        scrypt: { N: number; r: number; p: number; keylen: number };
      }>;
    };
    assert.equal(parsed.version, 1);
    assert.equal(parsed.tokens.length, 1);
    const stored = parsed.tokens[0];
    assert.deepEqual(stored.scrypt, { N: 16384, r: 8, p: 1, keylen: 32 });
    assert.match(stored.saltHex, /^[a-f0-9]{32}$/);
    assert.match(stored.hashHex, /^[a-f0-9]{64}$/);

    // Independently verify scrypt derivation matches stored hashHex
    const expectedDerived = crypto
      .scryptSync(secret, Buffer.from(stored.saltHex, "hex"), 32, {
        N: 16384,
        r: 8,
        p: 1,
      })
      .toString("hex");
    assert.equal(stored.hashHex, expectedDerived);

    // Verify from a brand-new TokenAuthManager instance (cold scrypt path)
    const freshAuth = new TokenAuthManager({ tokensFilePath: tokensFile });
    const principal = freshAuth.verifyBearerToken(token);
    assert.equal(principal.tokenId, keyId);
    assert.equal(principal.name, "ci-runner");
    assert.equal(principal.rateLimitPerMinute, 60);
    assert.equal(principal.maxConcurrentRuns, 2);

    // Second verify hits cache cleanly
    const cachedPrincipal = freshAuth.verifyBearerToken(token);
    assert.equal(cachedPrincipal.tokenId, keyId);

    // Tampered secret MUST fail even while valid secret is cached
    const flippedLast = secret.endsWith("A") ? "B" : "A";
    const tampered = `gb_live_${keyId}_${secret.slice(0, -1)}${flippedLast}`;
    assertAppError(
      () => freshAuth.verifyBearerToken(tampered),
      401,
      "auth/unauthorized",
    );

    // Unknown keyId and malformed strings -> 401
    assertAppError(
      () => freshAuth.verifyBearerToken(`gb_live_00000000_${secret}`),
      401,
      "auth/unauthorized",
    );
    assertAppError(
      () => freshAuth.verifyBearerToken("dsb_live_12345678_" + secret),
      401,
      "auth/unauthorized",
    );
    assertAppError(
      () => freshAuth.verifyBearerToken("not-a-token"),
      401,
      "auth/unauthorized",
    );

    // listTokens redacts cryptographic fields
    const listed = freshAuth.listTokens();
    assert.equal(listed.length, 1);
    assert.equal("hashHex" in listed[0], false);
    assert.equal("saltHex" in listed[0], false);
  });

  it("handles revocation (with cache invalidation + callback), expiry, and bootstrap token lifecycle", () => {
    const root = makeTempDir();
    const tokensFile = path.join(root, "api-tokens.json");
    const revokedIds: string[] = [];

    const auth = new TokenAuthManager({
      tokensFilePath: tokensFile,
      onTokenRevoked: (id) => revokedIds.push(id),
    });

    // Bootstrap creates one token when empty, then returns null while active
    const boot1 = auth.ensureBootstrapToken("local-init");
    assert.ok(boot1 !== null);
    assert.equal(auth.ensureBootstrapToken("local-init"), null);

    // Warm the verify cache
    const p = auth.verifyBearerToken(boot1.token);
    assert.equal(p.tokenId, boot1.record.keyId);

    // Revoking unknown token returns false
    assert.equal(auth.revokeToken("ffffffff"), false);

    // Revoke active token -> callback fires, cache cleared, verify throws auth/token-revoked
    assert.equal(auth.revokeToken(boot1.record.keyId), true);
    assert.deepEqual(revokedIds, [boot1.record.keyId]);
    assertAppError(
      () => auth.verifyBearerToken(boot1.token),
      401,
      "auth/token-revoked",
    );

    // Bootstrap now mints a replacement since no active token remains
    const boot2 = auth.ensureBootstrapToken("local-replacement");
    assert.ok(boot2 !== null);
    assert.notEqual(boot2.record.keyId, boot1.record.keyId);

    // Simulate expired token by rewriting expiresAt to the past
    const doc = JSON.parse(fs.readFileSync(tokensFile, "utf8")) as {
      version: 1;
      tokens: Array<{ keyId: string; expiresAt: string | null }>;
    };
    const target = doc.tokens.find((t) => t.keyId === boot2.record.keyId);
    assert.ok(target);
    target.expiresAt = new Date(Date.now() - 60_000).toISOString();
    fs.writeFileSync(tokensFile, JSON.stringify(doc, null, 2), { mode: 0o600 });

    const reloaded = new TokenAuthManager({ tokensFilePath: tokensFile });
    assertAppError(
      () => reloaded.verifyBearerToken(boot2.token),
      401,
      "auth/token-expired",
    );
  });

  it("enforces all 6 scopes, events:write alias, high-risk confirmation gates, and derived scope checks", () => {
    const root = makeTempDir();
    const auth = new TokenAuthManager({
      tokensFilePath: path.join(root, "api-tokens.json"),
    });

    assert.deepEqual(ALL_TOKEN_SCOPES, [
      "read",
      "message",
      "event:ingest",
      "memory:write",
      "approval",
      "team:manage",
    ]);

    // Scope normalization & alias
    assert.deepEqual(normalizeScopes(["events:write", "read"]), [
      "event:ingest",
      "read",
    ]);
    assert.deepEqual(normalizeScopes(undefined), [...DEFAULT_LOCAL_SCOPES]);
    assertAppError(
      () => normalizeScopes(["read", "admin:root"]),
      400,
      "api/bad-request",
    );

    // High-risk scopes require confirmHighRisk: true
    assertAppError(
      () => auth.createToken({ name: "no-confirm-approval", scopes: ["approval"] }),
      400,
      "auth/high-risk-confirm-required",
    );
    assertAppError(
      () => auth.createToken({ name: "no-confirm-manage", scopes: ["team:manage"] }),
      400,
      "auth/high-risk-confirm-required",
    );

    // Test strict isolation of each of the 6 canonical scopes
    const principals = new Map<TokenScope, AuthPrincipal>();
    for (const scope of ALL_TOKEN_SCOPES) {
      const { token } = auth.createToken({
        name: `only-${scope}`,
        scopes: [scope],
        confirmHighRisk: scope === "approval" || scope === "team:manage",
      });
      principals.set(scope, auth.verifyBearerToken(token));
    }

    for (const granted of ALL_TOKEN_SCOPES) {
      const principal = principals.get(granted);
      assert.ok(principal);
      for (const required of ALL_TOKEN_SCOPES) {
        if (granted === required) {
          assert.equal(hasScope(principal, required), true);
          assert.doesNotThrow(() => assertScope(principal, required));
        } else {
          assert.equal(hasScope(principal, required), false);
          const err = assertAppError(
            () => assertScope(principal, required),
            403,
            "auth/forbidden",
          );
          assert.equal(err.details?.requiredScope, required);
        }
      }
    }

    // Derived effective scopes: memory:read (read | memory:write) & card:respond (message | approval)
    assert.equal(hasScope(principals.get("read")!, "memory:read"), true);
    assert.equal(hasScope(principals.get("memory:write")!, "memory:read"), true);
    assert.equal(hasScope(principals.get("message")!, "memory:read"), false);
    assertAppError(
      () => assertScope(principals.get("message")!, "memory:read"),
      403,
      "auth/forbidden",
    );

    assert.equal(hasScope(principals.get("message")!, "card:respond"), true);
    assert.equal(hasScope(principals.get("approval")!, "card:respond"), true);
    assert.equal(hasScope(principals.get("read")!, "card:respond"), false);
    assertAppError(
      () => assertScope(principals.get("read")!, "card:respond"),
      403,
      "auth/forbidden",
    );
  });

  it("enforces private-bot 404 non-leakage (identical error to nonexistent bot) and target isolation", () => {
    const root = makeTempDir();
    const auth = new TokenAuthManager({
      tokensFilePath: path.join(root, "api-tokens.json"),
    });

    // Private bot access requires confirmPrivate: true
    assertAppError(
      () =>
        auth.createToken({
          name: "priv-without-confirm",
          privateBotIds: ["bot_priv_1"],
        }),
      400,
      "auth/high-risk-confirm-required",
    );

    const { token: pubAllTok } = auth.createToken({
      name: "all-public-token",
      targetScope: "all_public",
    });
    const pubAll = auth.verifyBearerToken(pubAllTok);

    const { token: selectedTok } = auth.createToken({
      name: "selected-with-private",
      targetScope: "selected",
      botIds: ["bot_pub_a"],
      groupIds: ["grp_a"],
      privateBotIds: ["bot_priv_allowed"],
      confirmPrivate: true,
    });
    const selected = auth.verifyBearerToken(selectedTok);

    // Public bot checks
    assert.equal(canAccessBot(pubAll, { id: "bot_pub_a", private: false }), true);
    assert.doesNotThrow(() =>
      assertBotAccess(pubAll, { id: "bot_pub_a", private: false }),
    );
    assert.equal(canAccessBot(selected, { id: "bot_pub_a", private: false }), true);
    assert.equal(canAccessBot(selected, { id: "bot_pub_b", private: false }), false);
    // Disallowed public bot under `selected` -> 403 auth/forbidden
    assertAppError(
      () => assertBotAccess(selected, { id: "bot_pub_b", private: false }),
      403,
      "auth/forbidden",
    );

    // Private bot non-leakage: unauthorized private bot MUST produce the EXACT same 404 as null/missing
    const errMissing = assertAppError(
      () => assertBotAccess(pubAll, null),
      404,
      "bot/not-found",
    );
    const errPrivAllPub = assertAppError(
      () => assertBotAccess(pubAll, { id: "bot_priv_secret", private: true }),
      404,
      "bot/not-found",
    );
    const errPrivSelected = assertAppError(
      () => assertBotAccess(selected, { id: "bot_priv_secret", private: true }),
      404,
      "bot/not-found",
    );

    // Zero existence oracle: serialized HTTP publicError payloads are byte-for-byte identical
    assert.deepEqual(publicError(errPrivAllPub), publicError(errMissing));
    assert.deepEqual(publicError(errPrivSelected), publicError(errMissing));

    // Explicitly confirmed privateBotId is accessible
    assert.equal(
      canAccessBot(selected, { id: "bot_priv_allowed", private: true }),
      true,
    );
    assert.doesNotThrow(() =>
      assertBotAccess(selected, { id: "bot_priv_allowed", private: true }),
    );

    // Flipping a previously public bot to private immediately revokes access with stealth 404
    assert.equal(canAccessBot(pubAll, { id: "bot_pub_a", private: true }), false);
    assertAppError(
      () => assertBotAccess(pubAll, { id: "bot_pub_a", private: true }),
      404,
      "bot/not-found",
    );
    assertAppError(
      () => assertBotAccess(selected, { id: "bot_pub_a", private: true }),
      404,
      "bot/not-found",
    );

    // Group target isolation
    assert.equal(canAccessGroup(pubAll, "grp_any"), true);
    assert.equal(canAccessGroup(selected, "grp_a"), true);
    assert.equal(canAccessGroup(selected, "grp_b"), false);
    assert.doesNotThrow(() => assertGroupAccess(selected, { id: "grp_a" }));
    assertAppError(
      () => assertGroupAccess(selected, { id: "grp_b" }),
      403,
      "auth/forbidden",
    );
    assertAppError(
      () => assertGroupAccess(selected, null),
      404,
      "group/not-found",
    );
  });

  it("rejects browser Origin headers and non-loopback Host headers (DNS-rebinding protection)", () => {
    // Valid loopback Host headers without Origin pass
    for (const host of [
      "127.0.0.1",
      "127.0.0.1:17840",
      "localhost",
      "LOCALHOST:17840",
      "[::1]",
      "[::1]:17840",
    ]) {
      assert.doesNotThrow(() => assertLoopbackHeaders({ headers: { host } }));
    }

    // Any browser Origin header is ALWAYS forbidden (even on loopback or allowLan)
    for (const origin of [
      "https://evil.example",
      "http://localhost:3000",
      "http://127.0.0.1:17840",
      "null",
    ]) {
      assertAppError(
        () =>
          assertLoopbackHeaders({
            headers: { host: "127.0.0.1:17840", origin },
          }),
        403,
        "api/origin-forbidden",
      );
      assertAppError(
        () =>
          assertLoopbackHeaders(
            { headers: { host: "192.168.1.20:17840", origin } },
            { allowLan: true },
          ),
        403,
        "api/origin-forbidden",
      );
    }

    // Missing Host or non-loopback / DNS-rebinding Host headers rejected
    for (const badHost of [
      undefined,
      "",
      "evil.com",
      "evil.com:17840",
      "127.0.0.1.evil.com:17840",
      "localhost.attacker.test:17840",
      "0.0.0.0:17840",
      "192.168.1.50:17840",
      "169.254.169.254",
    ]) {
      assertAppError(
        () =>
          assertLoopbackHeaders({
            headers: badHost === undefined ? {} : { host: badHost },
          }),
        403,
        "api/host-forbidden",
      );
    }

    // allowLan permits non-loopback Host when Origin is absent
    assert.doesNotThrow(() =>
      assertLoopbackHeaders(
        { headers: { host: "192.168.1.50:17840" } },
        { allowLan: true },
      ),
    );
  });

  it("rejects authentication credentials in URL query parameters and parses Authorization Bearer headers", () => {
    // All forbidden query token parameter names (case-insensitive)
    for (const param of [
      "token",
      "TOKEN",
      "api_key",
      "apikey",
      "access_token",
      "auth",
      "authorization",
      "bearer",
    ]) {
      assertAppError(
        () => assertNoQueryToken(`/v1/bots?limit=10&${param}=gb_live_deadbeef_secret`),
        401,
        "api/token-in-query",
      );
    }

    // Safe URLs without credential params pass
    assert.doesNotThrow(() => assertNoQueryToken(undefined));
    assert.doesNotThrow(() => assertNoQueryToken("/v1/bots"));
    assert.doesNotThrow(() =>
      assertNoQueryToken("/v1/runs?limit=25&status=running&cursor=abc"),
    );

    // Bearer header extraction
    assert.equal(
      extractBearerToken({ headers: { authorization: "Bearer gb_live_abc" } }),
      "gb_live_abc",
    );
    assert.equal(
      extractBearerToken({ headers: { authorization: "bearer   tok_xyz  " } }),
      "tok_xyz",
    );
    assert.equal(
      extractBearerToken({ headers: { authorization: "Basic dXNlcjpwYXNz" } }),
      null,
    );
    assert.equal(extractBearerToken({ headers: {} }), null);
  });

  it("enforces deterministic per-token sliding-window rate limits, concurrent run limits, and end-to-end HTTP auth", () => {
    const root = makeTempDir();
    const auth = new TokenAuthManager({
      tokensFilePath: path.join(root, "api-tokens.json"),
      defaultRateLimitPerMinute: 3,
      defaultMaxConcurrentRuns: 2,
    });

    // Sliding window: 3 requests/min
    const t0 = 1_700_000_000_000;
    assert.equal(auth.checkRateLimit("tok_a", 3, t0).remaining, 2);
    assert.equal(auth.checkRateLimit("tok_a", 3, t0 + 10_000).remaining, 1);
    assert.equal(auth.checkRateLimit("tok_a", 3, t0 + 20_000).remaining, 0);

    // 4th request inside the 60s window throws 429 api/rate-limited
    const rateErr = assertAppError(
      () => auth.checkRateLimit("tok_a", 3, t0 + 30_000),
      429,
      "api/rate-limited",
    );
    assert.equal(rateErr.retryable, true);
    assert.equal(rateErr.details?.limit, 3);
    assert.equal(rateErr.details?.retryAfterMs, 30_000);

    // Independent token bucket is unaffected
    assert.equal(auth.checkRateLimit("tok_b", 3, t0 + 30_000).remaining, 2);

    // Once t0 expires at t0 + 60_000 (cutoff = t0, keeps strictly > cutoff), slot reopens
    const reopened = auth.checkRateLimit("tok_a", 3, t0 + 60_000);
    assert.equal(reopened.remaining, 0);

    // Still full at t0 + 65_000 (window contains t0+10k, t0+20k, t0+60k)
    assertAppError(
      () => auth.checkRateLimit("tok_a", 3, t0 + 65_000),
      429,
      "api/rate-limited",
    );

    // At t0 + 80_001, t0+10k & t0+20k have both slid out (only t0+60k remains)
    const afterSlide = auth.checkRateLimit("tok_a", 3, t0 + 80_001);
    assert.equal(afterSlide.remaining, 1);

    // End-to-end authenticateHttpRequest & concurrent run slot enforcement
    const { token } = auth.createToken({
      name: "http-client",
      rateLimitPerMinute: 2,
      maxConcurrentRuns: 2,
    });

    // Rejects query token even when valid Bearer header is also present
    assertAppError(
      () =>
        auth.authenticateHttpRequest({
          url: "/v1/bots?token=leak",
          headers: {
            host: "127.0.0.1:17840",
            authorization: `Bearer ${token}`,
          },
        }),
      401,
      "api/token-in-query",
    );

    // Rejects missing Authorization header
    assertAppError(
      () =>
        auth.authenticateHttpRequest({
          url: "/v1/bots",
          headers: { host: "127.0.0.1:17840" },
        }),
      401,
      "auth/unauthorized",
    );

    // Rejects Origin header before auth
    assertAppError(
      () =>
        auth.authenticateHttpRequest({
          url: "/v1/bots",
          headers: {
            host: "127.0.0.1:17840",
            origin: "https://attacker.example",
            authorization: `Bearer ${token}`,
          },
        }),
      403,
      "api/origin-forbidden",
    );

    // Succeeds twice under token's 2 req/min rate limit, then 3rd hits 429
    const p1 = auth.authenticateHttpRequest({
      url: "/v1/bots",
      headers: {
        host: "127.0.0.1:17840",
        authorization: `Bearer ${token}`,
      },
    });
    const p2 = auth.authenticateHttpRequest({
      url: "/v1/bots",
      headers: {
        host: "localhost:17840",
        authorization: `Bearer ${token}`,
      },
    });
    assert.equal(p1.tokenId, p2.tokenId);

    assertAppError(
      () =>
        auth.authenticateHttpRequest({
          url: "/v1/bots",
          headers: {
            host: "127.0.0.1:17840",
            authorization: `Bearer ${token}`,
          },
        }),
      429,
      "api/rate-limited",
    );

    // skipRateLimit bypasses rate window check while still verifying Bearer + headers
    const pSkipped = auth.authenticateHttpRequest(
      {
        url: "/v1/health",
        headers: {
          host: "[::1]:17840",
          authorization: `Bearer ${token}`,
        },
      },
      { skipRateLimit: true },
    );
    assert.equal(pSkipped.tokenId, p1.tokenId);

    // Concurrent run slot accounting
    assert.doesNotThrow(() => auth.assertConcurrentRunSlot(p1, 0));
    assert.doesNotThrow(() => auth.assertConcurrentRunSlot(p1, 1));
    const slotErr = assertAppError(
      () => auth.assertConcurrentRunSlot(p1, 2),
      429,
      "api/concurrent-run-limit",
    );
    assert.equal(slotErr.details?.activeRuns, 2);
    assert.equal(slotErr.details?.maxConcurrentRuns, 2);
  });
});
