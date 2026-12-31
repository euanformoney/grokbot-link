/**
 * Monthly sharded external untrusted event ledger (`POST /v1/events`, `grokbot_emit_event`).
 *
 * Security & durability properties:
 * - Mandatory `trust: "external_untrusted"` stamp on every ingested event
 * - Monthly sharded JSONL books: `events-YYYY-MM.jsonl` (public) and
 *   `events-priv-<botId>-YYYY-MM.jsonl` (private bots, preventing metadata leakage)
 * - Dual-layer `(tokenId, book, source, eventId)` deduplication (4,000-entry LRU + book scan)
 * - Safe `dryRun: true` staging mode
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { assertNotForbiddenSecretPath, ensurePrivateDir } from "../core/config.js";
import { badRequest } from "../core/errors.js";

export interface EventTargetRef {
  kind: "bot" | "group";
  id: string;
  isPrivate?: boolean;
}

export interface EmitEventInput {
  tokenId?: string;
  source: string;
  type: string;
  eventId?: string;
  threadKey?: string;
  title?: string;
  summary?: string;
  payload?: unknown;
  target?: EventTargetRef;
  dryRun?: boolean;
}

export interface LedgerEventRecord {
  ledgerEventId: string;
  trust: "external_untrusted";
  time: string;
  book: string;
  tokenId: string;
  source: string;
  type: string;
  eventId: string | null;
  threadKey: string | null;
  title: string | null;
  summary: string | null;
  payload: unknown;
  target: { kind: "bot" | "group"; id: string } | null;
  dryRun: boolean;
}

export interface EmitEventResult {
  ledgerEventId: string;
  status: "accepted" | "dry_run" | "duplicate";
  trust: "external_untrusted";
  book: string;
  matchedSubscriptions: string[];
  record: LedgerEventRecord;
}

const MAX_DEDUPE_LRU = 4_000;

function sanitizeIdSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 80);
}

function monthKey(date = new Date()): string {
  return date.toISOString().slice(0, 7); // YYYY-MM
}

export class EventLedger {
  readonly eventsDir: string;
  private readonly dedupeLru = new Map<string, LedgerEventRecord>();

  constructor(eventsDir: string) {
    assertNotForbiddenSecretPath(eventsDir);
    this.eventsDir = eventsDir;
    ensurePrivateDir(this.eventsDir);
  }

  resolveBookName(target?: EventTargetRef, date = new Date()): string {
    const ym = monthKey(date);
    if (target?.kind === "bot" && target.isPrivate && target.id) {
      return `events-priv-${sanitizeIdSegment(target.id)}-${ym}.jsonl`;
    }
    return `events-${ym}.jsonl`;
  }

  private buildDedupeKey(
    tokenId: string,
    book: string,
    source: string,
    eventId: string,
  ): string {
    return `${tokenId}\0${book}\0${source}\0${eventId}`;
  }

  private rememberDedupe(key: string, record: LedgerEventRecord): void {
    if (this.dedupeLru.has(key)) {
      this.dedupeLru.delete(key);
    } else if (this.dedupeLru.size >= MAX_DEDUPE_LRU) {
      const oldest = this.dedupeLru.keys().next().value;
      if (oldest) this.dedupeLru.delete(oldest);
    }
    this.dedupeLru.set(key, record);
  }

  private findDuplicateOnDisk(
    bookPath: string,
    tokenId: string,
    source: string,
    eventId: string,
  ): LedgerEventRecord | null {
    if (!fs.existsSync(bookPath)) return null;
    const content = fs.readFileSync(bookPath, "utf8");
    const lines = content.split("\n");
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        const rec = JSON.parse(line) as LedgerEventRecord;
        if (
          rec.tokenId === tokenId &&
          rec.source === source &&
          rec.eventId === eventId
        ) {
          return rec;
        }
      } catch {
        // Ignore corrupted line
      }
    }
    return null;
  }

  ingest(input: EmitEventInput): EmitEventResult {
    const source = (input.source ?? "").trim();
    const type = (input.type ?? "").trim();
    if (!source || source.length > 120) {
      throw badRequest("Event 'source' is required (1..120 chars).");
    }
    if (!type || type.length > 120) {
      throw badRequest("Event 'type' is required (1..120 chars).");
    }

    const tokenId = (input.tokenId ?? "local").trim() || "local";
    const eventId =
      typeof input.eventId === "string" && input.eventId.trim().length > 0
        ? input.eventId.trim().slice(0, 200)
        : null;
    const now = new Date();
    const book = this.resolveBookName(input.target, now);
    const bookPath = path.join(this.eventsDir, book);
    assertNotForbiddenSecretPath(bookPath);

    if (eventId) {
      const dedupeKey = this.buildDedupeKey(tokenId, book, source, eventId);
      const cached = this.dedupeLru.get(dedupeKey);
      if (cached) {
        return {
          ledgerEventId: cached.ledgerEventId,
          status: "duplicate",
          trust: "external_untrusted",
          book,
          matchedSubscriptions: [],
          record: cached,
        };
      }
      const onDisk = this.findDuplicateOnDisk(
        bookPath,
        tokenId,
        source,
        eventId,
      );
      if (onDisk) {
        this.rememberDedupe(dedupeKey, onDisk);
        return {
          ledgerEventId: onDisk.ledgerEventId,
          status: "duplicate",
          trust: "external_untrusted",
          book,
          matchedSubscriptions: [],
          record: onDisk,
        };
      }
    }

    const dryRun = Boolean(input.dryRun);
    const ledgerEventId = `ev_${crypto.randomBytes(6).toString("hex")}`;
    const record: LedgerEventRecord = {
      ledgerEventId,
      trust: "external_untrusted",
      time: now.toISOString(),
      book,
      tokenId,
      source,
      type,
      eventId,
      threadKey: input.threadKey ? input.threadKey.trim().slice(0, 200) : null,
      title: input.title ? input.title.trim().slice(0, 300) : null,
      summary: input.summary ? input.summary.trim().slice(0, 2_000) : null,
      payload: input.payload ?? null,
      target: input.target
        ? { kind: input.target.kind, id: input.target.id }
        : null,
      dryRun,
    };

    ensurePrivateDir(this.eventsDir);
    fs.appendFileSync(bookPath, `${JSON.stringify(record)}\n`, { mode: 0o600 });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(bookPath, 0o600);
      } catch {
        // Best-effort permission lock
      }
    }

    if (eventId) {
      const dedupeKey = this.buildDedupeKey(tokenId, book, source, eventId);
      this.rememberDedupe(dedupeKey, record);
    }

    return {
      ledgerEventId,
      status: dryRun ? "dry_run" : "accepted",
      trust: "external_untrusted",
      book,
      matchedSubscriptions: [],
      record,
    };
  }

  listRecent(options?: {
    book?: string;
    privateBotId?: string;
    limit?: number;
  }): LedgerEventRecord[] {
    const book =
      options?.book ??
      this.resolveBookName(
        options?.privateBotId
          ? { kind: "bot", id: options.privateBotId, isPrivate: true }
          : undefined,
      );
    const bookPath = path.join(this.eventsDir, path.basename(book));
    assertNotForbiddenSecretPath(bookPath);
    if (!fs.existsSync(bookPath)) return [];

    const lines = fs
      .readFileSync(bookPath, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0);
    const limit = Math.max(1, Math.min(500, options?.limit ?? 50));
    const records: LedgerEventRecord[] = [];
    for (const line of lines.slice(-limit)) {
      try {
        records.push(JSON.parse(line) as LedgerEventRecord);
      } catch {
        // Skip malformed record
      }
    }
    return records;
  }
}
