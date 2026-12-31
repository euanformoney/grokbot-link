/**
 * Zero-polling Server-Sent Events (SSE) hub with:
 * - Per-run 400-event ring buffer & 30s post-terminal grace retention
 * - Global 500-event ring buffer (`/v1/events/stream`)
 * - `Last-Event-ID` lossless replay
 * - 20s `: keepalive\n\n` heartbeats
 * - Shared 64-slot SSE lease pool (`429 api/sse-connection-limit` before headers)
 * - Slow-consumer backpressure cut (2 MiB) + 1500ms destroy grace + live token revocation
 */

import type { ServerResponse } from "node:http";
import { tooManyRequests } from "../core/errors.js";

export interface SseEventFrame {
  id: string;
  seq: number;
  event: string;
  data: unknown;
  time: string;
  runId?: string;
  botId?: string;
  groupId?: string;
  isPrivate?: boolean;
}

export interface SseLeaseInfo {
  active: number;
  limit: number;
}

export interface SseSubscriptionOptions {
  res: ServerResponse;
  tokenId: string;
  lastEventId?: string | null;
  filter?: (frame: SseEventFrame) => boolean;
  /**
   * If a run's ring buffer was already evicted after terminal grace, pass its
   * terminal snapshot so late subscribers receive one deterministic terminal frame.
   */
  initialTerminalSnapshot?: { event: string; data: unknown } | null;
}

export interface RunEventHubOptions {
  maxConnections?: number;
  perRunRingSize?: number;
  globalRingSize?: number;
  terminalGraceMs?: number;
  keepaliveMs?: number;
  maxBackpressureBytes?: number;
}

interface ActiveSseClient {
  id: string;
  tokenId: string;
  res: ServerResponse;
  mode: "run" | "global" | "raw";
  runId: string | null;
  filter?: (frame: SseEventFrame) => boolean;
  onClose?: () => void;
  onCloseCalled: boolean;
  closed: boolean;
  close: () => void;
}

export interface StreamLeaseHandle {
  writeRaw: (chunk: string) => boolean;
  close: () => void;
}

interface RunRingState {
  nextSeq: number;
  frames: SseEventFrame[];
  terminal: boolean;
  terminalEvent: SseEventFrame | null;
  evictTimer: NodeJS.Timeout | null;
}

interface InProcessWaiter {
  resolve: (frame: SseEventFrame | null) => void;
  cleanup: () => void;
}

const DEFAULT_MAX_CONNECTIONS = 64;
const DEFAULT_PER_RUN_RING = 400;
const DEFAULT_GLOBAL_RING = 500;
const DEFAULT_TERMINAL_GRACE_MS = 30_000;
const DEFAULT_KEEPALIVE_MS = 20_000;
const DEFAULT_MAX_BACKPRESSURE_BYTES = 2 * 1024 * 1024; // 2 MiB
const END_DESTROY_GRACE_MS = 1_500;

function formatSseFrame(frame: {
  id?: string;
  event: string;
  data: unknown;
}): string {
  const payload = JSON.stringify(frame.data ?? {});
  const lines: string[] = [];
  if (frame.id) {
    lines.push(`id: ${frame.id}`);
  }
  lines.push(`event: ${frame.event}`);
  for (const part of payload.split("\n")) {
    lines.push(`data: ${part}`);
  }
  return `${lines.join("\n")}\n\n`;
}

function parseLastEventSeq(
  lastEventId: string | null | undefined,
  expectedPrefix: string,
): number {
  if (!lastEventId) return 0;
  const trimmed = lastEventId.trim();
  if (!trimmed) return 0;
  if (trimmed.startsWith(`${expectedPrefix}:`)) {
    const n = Number(trimmed.slice(expectedPrefix.length + 1));
    return Number.isInteger(n) && n >= 0 ? n : 0;
  }
  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx !== -1) {
    const n = Number(trimmed.slice(colonIdx + 1));
    return Number.isInteger(n) && n >= 0 ? n : 0;
  }
  const n = Number(trimmed);
  return Number.isInteger(n) && n >= 0 ? n : 0;
}

export class RunEventHub {
  private readonly maxConnections: number;
  private readonly perRunRingSize: number;
  private readonly globalRingSize: number;
  private readonly terminalGraceMs: number;
  private readonly keepaliveMs: number;
  private readonly maxBackpressureBytes: number;

  private readonly clients = new Set<ActiveSseClient>();
  private readonly runRings = new Map<string, RunRingState>();
  private readonly globalFrames: SseEventFrame[] = [];
  private readonly runWaiters = new Map<string, Set<InProcessWaiter>>();
  private readonly runListeners = new Map<
    string,
    Set<(frame: SseEventFrame) => void>
  >();
  private globalNextSeq = 1;
  private clientCounter = 0;
  private keepaliveTimer: NodeJS.Timeout | null = null;

  constructor(options?: RunEventHubOptions) {
    this.maxConnections = Math.max(
      1,
      Math.min(4096, options?.maxConnections ?? DEFAULT_MAX_CONNECTIONS),
    );
    this.perRunRingSize = Math.max(
      10,
      options?.perRunRingSize ?? DEFAULT_PER_RUN_RING,
    );
    this.globalRingSize = Math.max(
      10,
      options?.globalRingSize ?? DEFAULT_GLOBAL_RING,
    );
    this.terminalGraceMs = Math.max(
      100,
      options?.terminalGraceMs ?? DEFAULT_TERMINAL_GRACE_MS,
    );
    this.keepaliveMs = Math.max(
      1_000,
      options?.keepaliveMs ?? DEFAULT_KEEPALIVE_MS,
    );
    this.maxBackpressureBytes = Math.max(
      64 * 1024,
      options?.maxBackpressureBytes ?? DEFAULT_MAX_BACKPRESSURE_BYTES,
    );
  }

  getLeaseStatus(): SseLeaseInfo {
    return {
      active: this.clients.size,
      limit: this.maxConnections,
    };
  }

  private assertLeaseAvailable(): void {
    if (this.clients.size >= this.maxConnections) {
      throw tooManyRequests(
        `SSE connection lease pool exhausted (${this.clients.size}/${this.maxConnections}).`,
        "api/sse-connection-limit",
        { active: this.clients.size, limit: this.maxConnections },
      );
    }
  }

  private ensureKeepaliveTimer(): void {
    if (this.keepaliveTimer || this.clients.size === 0) return;
    this.keepaliveTimer = setInterval(() => {
      for (const client of [...this.clients]) {
        this.writeRaw(client, ": keepalive\n\n");
      }
    }, this.keepaliveMs);
    this.keepaliveTimer.unref();
  }

  private stopKeepaliveIfIdle(): void {
    if (this.clients.size === 0 && this.keepaliveTimer) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
  }

  private endSocketSafely(res: ServerResponse): void {
    if (res.destroyed || res.writableEnded) return;
    try {
      res.end();
    } catch {
      try {
        res.destroy();
      } catch {
        // Ignore destroy failure
      }
      return;
    }
    const timer = setTimeout(() => {
      if (!res.destroyed) {
        try {
          res.destroy();
        } catch {
          // Ignore destroy failure
        }
      }
    }, END_DESTROY_GRACE_MS);
    timer.unref();
  }

  private invokeOnClose(client: ActiveSseClient): void {
    if (client.onCloseCalled) return;
    client.onCloseCalled = true;
    try {
      client.onClose?.();
    } catch {
      // Ignore cleanup callback errors
    }
  }

  private writeRaw(client: ActiveSseClient, chunk: string): boolean {
    if (client.closed || client.res.destroyed || client.res.writableEnded) {
      client.close();
      return false;
    }
    if (client.res.writableLength > this.maxBackpressureBytes) {
      // Slow consumer defense: hard-destroy socket and reclaim lease
      client.closed = true;
      this.clients.delete(client);
      this.stopKeepaliveIfIdle();
      this.invokeOnClose(client);
      try {
        client.res.destroy();
      } catch {
        // Ignore destroy failure
      }
      return false;
    }
    try {
      client.res.write(chunk);
      return true;
    } catch {
      client.close();
      return false;
    }
  }

  private getOrCreateRunRing(runId: string): RunRingState {
    let ring = this.runRings.get(runId);
    if (!ring) {
      ring = {
        nextSeq: 1,
        frames: [],
        terminal: false,
        terminalEvent: null,
        evictTimer: null,
      };
      this.runRings.set(runId, ring);
    }
    return ring;
  }

  publishRunEvent(
    runId: string,
    event: string,
    data: unknown,
    meta?: {
      botId?: string;
      groupId?: string;
      isPrivate?: boolean;
      isTerminal?: boolean;
    },
  ): SseEventFrame {
    const ring = this.getOrCreateRunRing(runId);
    const seq = ring.nextSeq;
    ring.nextSeq += 1;

    const frame: SseEventFrame = {
      id: `${runId}:${seq}`,
      seq,
      event,
      data,
      time: new Date().toISOString(),
      runId,
      ...(meta?.botId ? { botId: meta.botId } : {}),
      ...(meta?.groupId ? { groupId: meta.groupId } : {}),
      ...(meta?.isPrivate !== undefined ? { isPrivate: meta.isPrivate } : {}),
    };

    ring.frames.push(frame);
    if (ring.frames.length > this.perRunRingSize) {
      ring.frames.splice(0, ring.frames.length - this.perRunRingSize);
    }

    const isTerminal =
      meta?.isTerminal ??
      (event === "run.completed" ||
        event === "run.failed" ||
        event === "run.stopped" ||
        event === "run.needs_verification");

    if (isTerminal) {
      ring.terminal = true;
      ring.terminalEvent = frame;
      if (ring.evictTimer) {
        clearTimeout(ring.evictTimer);
      }
      ring.evictTimer = setTimeout(() => {
        this.runRings.delete(runId);
      }, this.terminalGraceMs);
      ring.evictTimer.unref();
    }

    const serialized = formatSseFrame(frame);
    for (const client of [...this.clients]) {
      if (client.mode !== "run" || client.runId !== runId) continue;
      if (client.filter && !client.filter(frame)) continue;
      this.writeRaw(client, serialized);
      if (isTerminal) {
        client.close();
      }
    }

    const listeners = this.runListeners.get(runId);
    if (listeners) {
      for (const listener of [...listeners]) {
        try {
          listener(frame);
        } catch {
          // Isolate listener errors
        }
      }
    }

    // Fan out run lifecycle events onto global stream as well
    this.publishGlobalEvent(event, data, {
      runId,
      botId: meta?.botId,
      groupId: meta?.groupId,
      isPrivate: meta?.isPrivate,
    });

    // Wake in-process waiters on terminal or waiting_human events
    if (isTerminal || event === "human.required") {
      const waiters = this.runWaiters.get(runId);
      if (waiters) {
        this.runWaiters.delete(runId);
        for (const waiter of waiters) {
          waiter.cleanup();
          waiter.resolve(frame);
        }
      }
    }

    return frame;
  }

  publishGlobalEvent(
    event: string,
    data: unknown,
    meta?: {
      runId?: string;
      botId?: string;
      groupId?: string;
      isPrivate?: boolean;
    },
  ): SseEventFrame {
    const seq = this.globalNextSeq;
    this.globalNextSeq += 1;
    const frame: SseEventFrame = {
      id: `global:${seq}`,
      seq,
      event,
      data,
      time: new Date().toISOString(),
      ...(meta?.runId ? { runId: meta.runId } : {}),
      ...(meta?.botId ? { botId: meta.botId } : {}),
      ...(meta?.groupId ? { groupId: meta.groupId } : {}),
      ...(meta?.isPrivate !== undefined ? { isPrivate: meta.isPrivate } : {}),
    };

    this.globalFrames.push(frame);
    if (this.globalFrames.length > this.globalRingSize) {
      this.globalFrames.splice(
        0,
        this.globalFrames.length - this.globalRingSize,
      );
    }

    const serialized = formatSseFrame(frame);
    for (const client of [...this.clients]) {
      if (client.mode !== "global") continue;
      if (client.filter && !client.filter(frame)) continue;
      this.writeRaw(client, serialized);
    }

    return frame;
  }

  getRunHistory(runId: string, afterSeq = 0): SseEventFrame[] {
    const ring = this.runRings.get(runId);
    if (!ring) return [];
    return ring.frames.filter((f) => f.seq > afterSeq);
  }

  getGlobalHistory(afterSeq = 0): SseEventFrame[] {
    return this.globalFrames.filter((f) => f.seq > afterSeq);
  }

  /**
   * Subscribes an HTTP response to `/v1/runs/:runId/events`.
   * Caller MUST validate auth & run access BEFORE calling this method so
   * 400/403/404 always take precedence over 429 lease limits.
   */
  subscribeRun(
    runId: string,
    options: SseSubscriptionOptions,
  ): { close: () => void } {
    this.assertLeaseAvailable();

    const { res } = options;
    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.flushHeaders?.();

    const client = this.registerClient("run", runId, options);
    const afterSeq = parseLastEventSeq(options.lastEventId, runId);
    const ring = this.runRings.get(runId);

    if (ring) {
      const missed = ring.frames.filter(
        (f) => f.seq > afterSeq && (!options.filter || options.filter(f)),
      );
      for (const frame of missed) {
        if (!this.writeRaw(client, formatSseFrame(frame))) {
          return { close: client.close };
        }
      }
      if (ring.terminal) {
        if (
          missed.length === 0 &&
          ring.terminalEvent &&
          (!options.filter || options.filter(ring.terminalEvent))
        ) {
          this.writeRaw(client, formatSseFrame(ring.terminalEvent));
        }
        client.close();
        return { close: client.close };
      }
    } else if (options.initialTerminalSnapshot) {
      this.writeRaw(
        client,
        formatSseFrame({
          id: `${runId}:terminal`,
          event: options.initialTerminalSnapshot.event,
          data: options.initialTerminalSnapshot.data,
        }),
      );
      client.close();
      return { close: client.close };
    }

    return { close: client.close };
  }

  /**
   * Subscribes an HTTP response to `/v1/events/stream`.
   */
  subscribeGlobal(options: SseSubscriptionOptions): { close: () => void } {
    this.assertLeaseAvailable();

    const { res } = options;
    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    res.flushHeaders?.();

    const client = this.registerClient("global", null, options);
    const afterSeq = parseLastEventSeq(options.lastEventId, "global");

    this.writeRaw(
      client,
      formatSseFrame({
        event: "hello",
        data: {
          stream: "global",
          activeLeases: this.clients.size,
          leaseLimit: this.maxConnections,
          time: new Date().toISOString(),
        },
      }),
    );

    if (afterSeq > 0) {
      const missed = this.globalFrames.filter(
        (f) => f.seq > afterSeq && (!options.filter || options.filter(f)),
      );
      for (const frame of missed) {
        if (!this.writeRaw(client, formatSseFrame(frame))) {
          return { close: client.close };
        }
      }
    }

    return { close: client.close };
  }

  /**
   * Registers an in-process listener invoked on every `publishRunEvent` for `runId`.
   * Returns an idempotent unsubscribe function.
   */
  addRunListener(
    runId: string,
    listener: (frame: SseEventFrame) => void,
  ): () => void {
    let set = this.runListeners.get(runId);
    if (!set) {
      set = new Set();
      this.runListeners.set(runId, set);
    }
    set.add(listener);
    return () => {
      const current = this.runListeners.get(runId);
      if (!current) return;
      current.delete(listener);
      if (current.size === 0) {
        this.runListeners.delete(runId);
      }
    };
  }

  /**
   * Acquires a shared SSE lease for custom streaming formats (e.g. OpenAI-compatible
   * `/compat/openai/v1/chat/completions` `stream: true`) while inheriting the 64-slot
   * lease cap, 20s keepalive, 2 MiB slow-consumer cutoff, live token revocation,
   * and clean shutdown. Caller writes HTTP response headers after this succeeds.
   */
  acquireStreamLease(
    res: ServerResponse,
    tokenId: string,
    onClose?: () => void,
  ): StreamLeaseHandle {
    this.assertLeaseAvailable();
    const client = this.registerClient("raw", null, {
      res,
      tokenId,
      onClose,
    });
    return {
      writeRaw: (chunk: string) => this.writeRaw(client, chunk),
      close: () => client.close(),
    };
  }

  private registerClient(
    mode: "run" | "global" | "raw",
    runId: string | null,
    options: Pick<SseSubscriptionOptions, "res" | "tokenId" | "filter"> & {
      onClose?: () => void;
    },
  ): ActiveSseClient {
    this.clientCounter += 1;
    const id = `sse_${this.clientCounter}`;

    const client: ActiveSseClient = {
      id,
      tokenId: options.tokenId,
      res: options.res,
      mode,
      runId,
      filter: options.filter,
      onClose: options.onClose,
      onCloseCalled: false,
      closed: false,
      close: () => {
        if (client.closed) return;
        client.closed = true;
        this.clients.delete(client);
        this.stopKeepaliveIfIdle();
        this.invokeOnClose(client);
        this.endSocketSafely(client.res);
      },
    };

    this.clients.add(client);
    this.ensureKeepaliveTimer();

    options.res.on("close", () => {
      if (!client.closed) {
        client.closed = true;
        this.clients.delete(client);
        this.stopKeepaliveIfIdle();
        this.invokeOnClose(client);
      }
    });

    return client;
  }

  /**
   * Immediately severs all active SSE streams belonging to a revoked token.
   */
  revokeTokenStreams(tokenId: string): number {
    let closedCount = 0;
    for (const client of [...this.clients]) {
      if (client.tokenId === tokenId) {
        client.closed = true;
        this.clients.delete(client);
        this.invokeOnClose(client);
        try {
          client.res.destroy();
        } catch {
          // Ignore destroy failure
        }
        closedCount += 1;
      }
    }
    this.stopKeepaliveIfIdle();
    return closedCount;
  }

  /**
   * Zero-polling in-process waiter for `waitSeconds > 0` sync API/MCP calls.
   */
  waitForRunSettlement(
    runId: string,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<SseEventFrame | null> {
    const ring = this.runRings.get(runId);
    if (ring?.terminal && ring.terminalEvent) {
      return Promise.resolve(ring.terminalEvent);
    }
    if (timeoutMs <= 0 || signal?.aborted) {
      return Promise.resolve(null);
    }

    return new Promise<SseEventFrame | null>((resolve) => {
      let settled = false;
      const done = (frame: SseEventFrame | null) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(frame);
      };

      const timer = setTimeout(() => done(null), timeoutMs);
      timer.unref();

      const onAbort = () => done(null);
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }

      const cleanup = () => {
        clearTimeout(timer);
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
        const set = this.runWaiters.get(runId);
        if (set) {
          set.delete(waiter);
          if (set.size === 0) this.runWaiters.delete(runId);
        }
      };

      const waiter: InProcessWaiter = { resolve: done, cleanup };
      let set = this.runWaiters.get(runId);
      if (!set) {
        set = new Set();
        this.runWaiters.set(runId, set);
      }
      set.add(waiter);
    });
  }

  shutdown(): void {
    for (const client of [...this.clients]) {
      if (client.mode !== "raw") {
        this.writeRaw(
          client,
          formatSseFrame({
            event: "shutdown",
            data: { reason: "control-plane-shutdown" },
          }),
        );
      }
      client.close();
    }
    for (const ring of this.runRings.values()) {
      if (ring.evictTimer) clearTimeout(ring.evictTimer);
    }
    this.runRings.clear();
    this.runListeners.clear();
    for (const waiters of this.runWaiters.values()) {
      for (const w of waiters) {
        w.cleanup();
        w.resolve(null);
      }
    }
    this.runWaiters.clear();
    this.stopKeepaliveIfIdle();
  }
}
