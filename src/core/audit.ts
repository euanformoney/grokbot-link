/**
 * Metadata-only redacted JSONL audit logger (`api-audit.jsonl`).
 *
 * Security guarantee: NEVER logs Bearer tokens, webhook secrets, prompt text,
 * query string parameters, or private message contents.
 */

import fs from "node:fs";
import path from "node:path";
import {
  assertNotForbiddenSecretPath,
  ensurePrivateDir,
  writePrivateFileAtomic,
} from "./config.js";

export interface AuditEntry {
  time?: string;
  tokenId?: string | null;
  tokenName?: string | null;
  method: string;
  path: string;
  action?: string;
  targetKind?: string | null;
  targetId?: string | null;
  targetName?: string | null;
  status: number;
  runId?: string | null;
  durationMs?: number;
  errorCode?: string | null;
}

export interface StoredAuditEntry {
  time: string;
  tokenId: string | null;
  tokenName: string | null;
  method: string;
  path: string;
  action: string | null;
  targetKind: string | null;
  targetId: string | null;
  targetName: string | null;
  status: number;
  runId: string | null;
  durationMs: number | null;
  errorCode: string | null;
}

export interface AuditLoggerOptions {
  filePath: string;
  maxEntries?: number;
}

function stripQueryAndSecretsFromPath(rawPath: string): string {
  const withoutQuery = rawPath.split("?")[0] ?? "/";
  // Redact single-use callback tokens embedded in callback paths
  return withoutQuery.replace(
    /(\/v1\/callbacks\/)[^/]+/i,
    "$1[REDACTED]",
  );
}

export class AuditLogger {
  readonly filePath: string;
  private readonly maxEntries: number;
  private approxLineCount: number | null = null;

  constructor(options: AuditLoggerOptions) {
    assertNotForbiddenSecretPath(options.filePath);
    this.filePath = options.filePath;
    this.maxEntries = Math.max(100, options.maxEntries ?? 5_000);
    ensurePrivateDir(path.dirname(this.filePath));
  }

  log(entry: AuditEntry): StoredAuditEntry {
    const record: StoredAuditEntry = {
      time: entry.time ?? new Date().toISOString(),
      tokenId: entry.tokenId ?? null,
      tokenName: entry.tokenName ? entry.tokenName.slice(0, 80) : null,
      method: (entry.method || "UNKNOWN").toUpperCase().slice(0, 16),
      path: stripQueryAndSecretsFromPath(entry.path || "/").slice(0, 256),
      action: entry.action ? entry.action.slice(0, 80) : null,
      targetKind: entry.targetKind ? entry.targetKind.slice(0, 32) : null,
      targetId: entry.targetId ? entry.targetId.slice(0, 128) : null,
      targetName: entry.targetName ? entry.targetName.slice(0, 128) : null,
      status: Number.isFinite(entry.status) ? entry.status : 0,
      runId: entry.runId ? entry.runId.slice(0, 128) : null,
      durationMs:
        typeof entry.durationMs === "number" && Number.isFinite(entry.durationMs)
          ? Math.max(0, Math.round(entry.durationMs))
          : null,
      errorCode: entry.errorCode ? entry.errorCode.slice(0, 80) : null,
    };

    const line = `${JSON.stringify(record)}\n`;
    ensurePrivateDir(path.dirname(this.filePath));
    fs.appendFileSync(this.filePath, line, { mode: 0o600 });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(this.filePath, 0o600);
      } catch {
        // Best-effort permission lock
      }
    }

    if (this.approxLineCount === null) {
      this.approxLineCount = this.countLinesSync();
    } else {
      this.approxLineCount += 1;
    }

    if (this.approxLineCount > this.maxEntries + 250) {
      this.rotateSync();
    }

    return record;
  }

  readRecent(limit = 50): StoredAuditEntry[] {
    if (!fs.existsSync(this.filePath)) return [];
    const text = fs.readFileSync(this.filePath, "utf8");
    const lines = text.split("\n").filter((l) => l.trim().length > 0);
    const slice = lines.slice(-Math.max(1, Math.min(limit, this.maxEntries)));
    const entries: StoredAuditEntry[] = [];
    for (const line of slice) {
      try {
        entries.push(JSON.parse(line) as StoredAuditEntry);
      } catch {
        // Skip corrupted line
      }
    }
    return entries;
  }

  private countLinesSync(): number {
    if (!fs.existsSync(this.filePath)) return 0;
    const content = fs.readFileSync(this.filePath, "utf8");
    let count = 0;
    for (let i = 0; i < content.length; i += 1) {
      if (content.charCodeAt(i) === 10) count += 1;
    }
    return count;
  }

  private rotateSync(): void {
    if (!fs.existsSync(this.filePath)) {
      this.approxLineCount = 0;
      return;
    }
    const lines = fs
      .readFileSync(this.filePath, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0);
    const kept = lines.slice(-this.maxEntries);
    writePrivateFileAtomic(
      this.filePath,
      kept.length > 0 ? `${kept.join("\n")}\n` : "",
    );
    this.approxLineCount = kept.length;
  }
}
