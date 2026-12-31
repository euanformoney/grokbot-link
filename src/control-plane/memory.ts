/**
 * Three-scope Agent Memory Repo (`bot` / `group` / `team`) stored as plain Markdown:
 * - Caps: `bot` 8,000 chars, `group` 12,000 chars, `team` 4,000 chars
 * - `[[topic]].md` <= 16,000 chars, max 40 topics/scope, entry <= 300 chars
 * - Deterministic `mem_<16hex>` IDs
 * - Reversible `journal.jsonl` audit log
 * - Secret filter (`looksSecret`)
 * - 14-day delete-readd guard (token containment >= 0.8 & >= 2 shared tokens)
 * - Session-start frozen snapshot helper for prompt-cache hygiene
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  assertNotForbiddenSecretPath,
  ensurePrivateDir,
  writePrivateFileAtomic,
} from "../core/config.js";
import { badRequest, conflict, notFound } from "../core/errors.js";

export type MemoryScopeKind = "bot" | "group" | "team";

export interface MemoryScopeRef {
  kind: MemoryScopeKind;
  id?: string;
  isPrivate?: boolean;
}

export interface MemoryEntry {
  id: string;
  scope: MemoryScopeKind;
  targetId: string | null;
  topic: string | null;
  text: string;
  pinned: boolean;
  added: string;
  updated?: string;
  source?: string;
}

export interface MemoryJournalRecord {
  time: string;
  action: "add" | "edit" | "delete";
  scope: MemoryScopeKind;
  targetId: string | null;
  topic: string | null;
  entryId: string;
  before: string | null;
  after: string | null;
  actorTokenId: string | null;
}

export interface FrozenMemorySnapshot {
  sessionId: string;
  snapshotPath: string;
  content: string;
  createdAt: string;
  reused: boolean;
}

export const MEMORY_LIMITS = {
  mainCharsByScope: {
    bot: 8_000,
    group: 12_000,
    team: 4_000,
  } as Record<MemoryScopeKind, number>,
  maxEntryChars: 300,
  maxTopicChars: 16_000,
  maxTopicsPerScope: 40,
  readdGuardWindowMs: 14 * 24 * 60 * 60_000,
  readdContainmentThreshold: 0.8,
  readdMinSharedTokens: 2,
};

const SECRET_CHECK_PATTERNS: ReadonlyArray<{ reason: string; pattern: RegExp }> =
  [
    {
      reason: "Contains bearer or project API token prefix",
      pattern:
        /\b(?:gb_live_|dsb_live_|crsr_|whsec_|xai-|sk-(?:proj-|ant-|live-)?)[A-Za-z0-9._-]{10,}/i,
    },
    {
      reason: "Contains GitHub, AWS, or Google API credential pattern",
      pattern:
        /\b(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{20,}\b/,
    },
    {
      reason: "Contains PEM private key block",
      pattern: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----/,
    },
    {
      reason: "Contains inline Authorization header or secret assignment",
      pattern:
        /\b(?:authorization\s*:\s*bearer\s+\S{8,}|(?:api[_-]?key|secret[_-]?key|password|passwd|private[_-]?key|access[_-]?token)\s*[:=]\s*["']?[^\s"']{8,})/i,
    },
    {
      reason: "Contains JWT token",
      pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    },
  ];

export function looksSecret(text: string): { isSecret: boolean; reason?: string } {
  const input = text ?? "";
  for (const rule of SECRET_CHECK_PATTERNS) {
    if (rule.pattern.test(input)) {
      return { isSecret: true, reason: rule.reason };
    }
  }
  return { isSecret: false };
}

function sanitizeSegment(raw: string): string {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9._-]/g, "_");
  if (!cleaned || cleaned === "." || cleaned === "..") {
    throw badRequest("Invalid identifier for memory scope or topic.");
  }
  return cleaned.slice(0, 96);
}

function normalizeTopicName(topic: string | null | undefined): string | null {
  if (!topic || !topic.trim()) return null;
  const cleaned = topic
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!cleaned || cleaned === "memory" || cleaned === "journal") {
    throw badRequest(`Invalid memory topic name '${topic}'.`);
  }
  return cleaned.slice(0, 64);
}

export function computeMemoryEntryId(
  scopeKey: string,
  topic: string | null,
  text: string,
): string {
  const normalizedText = text.trim().replace(/\s+/g, " ");
  const digest = crypto
    .createHash("sha256")
    .update(`${scopeKey}\0${topic ?? ""}\0${normalizedText}`, "utf8")
    .digest("hex")
    .slice(0, 16);
  return `mem_${digest}`;
}

function tokenizeForContainment(text: string): Set<string> {
  const lower = text.toLowerCase().trim();
  const tokens = new Set<string>();
  // Latin/alphanumeric words (>=2 chars) + CJK bigrams/characters
  const matches = lower.match(/[a-z0-9]{2,}|[\u4e00-\u9fff]/g);
  if (matches) {
    for (const m of matches) {
      tokens.add(m);
    }
  }
  return tokens;
}

export function tokenContainmentScore(
  candidateText: string,
  deletedText: string,
): { score: number; overlap: number } {
  const a = tokenizeForContainment(candidateText);
  const b = tokenizeForContainment(deletedText);
  if (a.size === 0 || b.size === 0) {
    return { score: 0, overlap: 0 };
  }
  let overlap = 0;
  for (const tok of a) {
    if (b.has(tok)) overlap += 1;
  }
  const denom = Math.min(a.size, b.size);
  return {
    score: denom > 0 ? overlap / denom : 0,
    overlap,
  };
}

interface ParsedBulletLine {
  text: string;
  added: string;
  updated?: string;
  pinned: boolean;
  source?: string;
  explicitId?: string;
}

const BULLET_META_RE = /^-\s+(.+?)\s+\[([^\]]+)\]\s*$/;
const PLAIN_BULLET_RE = /^-\s+(.+?)\s*$/;

function parseBulletLine(line: string): ParsedBulletLine | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith("- ")) return null;
  // Ignore [[topic]] index links
  if (/^-\s+\[\[[^\]]+\]\]/.test(trimmed)) return null;

  const metaMatch = BULLET_META_RE.exec(trimmed);
  if (metaMatch) {
    const [, rawText, metaStr] = metaMatch;
    const parts = metaStr.split(";").map((p) => p.trim());
    let added = new Date().toISOString().slice(0, 10);
    let updated: string | undefined;
    let pinned = false;
    let source: string | undefined;
    let explicitId: string | undefined;

    for (const part of parts) {
      const idx = part.indexOf(":");
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim().toLowerCase();
      const v = part.slice(idx + 1).trim();
      if (k === "added" && v) added = v;
      else if (k === "updated" && v) updated = v;
      else if (k === "pinned") pinned = v === "true";
      else if (k === "source" && v) source = v;
      else if (k === "id" && v) explicitId = v;
    }

    return {
      text: rawText.trim(),
      added,
      updated,
      pinned,
      source,
      explicitId,
    };
  }

  const plainMatch = PLAIN_BULLET_RE.exec(trimmed);
  if (!plainMatch) return null;
  return {
    text: plainMatch[1].trim(),
    added: new Date().toISOString().slice(0, 10),
    pinned: false,
  };
}

function formatBulletLine(entry: MemoryEntry): string {
  const metaParts: string[] = [`id: ${entry.id}`];
  if (entry.source) metaParts.push(`source: ${entry.source}`);
  metaParts.push(`added: ${entry.added}`);
  if (entry.updated) metaParts.push(`updated: ${entry.updated}`);
  if (entry.pinned) metaParts.push("pinned: true");
  return `- ${entry.text} [${metaParts.join("; ")}]`;
}

function renderMarkdownFile(
  title: string,
  entries: MemoryEntry[],
  topics?: string[],
): string {
  const lines: string[] = [`# ${title}`, ""];
  if (entries.length > 0) {
    for (const entry of entries) {
      lines.push(formatBulletLine(entry));
    }
    lines.push("");
  }
  if (topics && topics.length > 0) {
    lines.push("## Index", "");
    for (const t of [...topics].sort()) {
      lines.push(`- [[${t}]]`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

export class MemoryManager {
  readonly rootDir: string;

  constructor(rootDir: string) {
    assertNotForbiddenSecretPath(rootDir);
    this.rootDir = rootDir;
    ensurePrivateDir(this.rootDir);
  }

  private resolveScope(ref: MemoryScopeRef): {
    scope: MemoryScopeKind;
    targetId: string | null;
    scopeKey: string;
    dir: string;
    mainFile: string;
    journalFile: string;
    maxMainChars: number;
  } {
    if (ref.kind === "team") {
      const dir = path.join(this.rootDir, "team");
      return {
        scope: "team",
        targetId: null,
        scopeKey: "team",
        dir,
        mainFile: path.join(dir, "MEMORY.md"),
        journalFile: path.join(dir, "journal.jsonl"),
        maxMainChars: MEMORY_LIMITS.mainCharsByScope.team,
      };
    }

    if (!ref.id || !ref.id.trim()) {
      throw badRequest(
        `Memory scope '${ref.kind}' requires a non-empty target id.`,
      );
    }
    const safeId = sanitizeSegment(ref.id);
    const folder = ref.kind === "bot" ? "bots" : "groups";
    const dir = path.join(this.rootDir, folder, safeId);
    return {
      scope: ref.kind,
      targetId: ref.id.trim(),
      scopeKey: `${ref.kind}:${ref.id.trim()}`,
      dir,
      mainFile: path.join(dir, "MEMORY.md"),
      journalFile: path.join(dir, "journal.jsonl"),
      maxMainChars: MEMORY_LIMITS.mainCharsByScope[ref.kind],
    };
  }

  private listTopicFiles(dir: string): string[] {
    if (!fs.existsSync(dir)) return [];
    return fs
      .readdirSync(dir)
      .filter(
        (name) =>
          name.endsWith(".md") &&
          name !== "MEMORY.md" &&
          name !== "earlier.md",
      )
      .map((name) => name.slice(0, -3))
      .sort();
  }

  private readFileEntries(
    filePath: string,
    scope: MemoryScopeKind,
    targetId: string | null,
    scopeKey: string,
    topic: string | null,
  ): MemoryEntry[] {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, "utf8");
    const entries: MemoryEntry[] = [];
    for (const line of content.split("\n")) {
      const parsed = parseBulletLine(line);
      if (!parsed) continue;
      const id =
        parsed.explicitId && parsed.explicitId.startsWith("mem_")
          ? parsed.explicitId
          : computeMemoryEntryId(scopeKey, topic, parsed.text);
      entries.push({
        id,
        scope,
        targetId,
        topic,
        text: parsed.text,
        pinned: parsed.pinned,
        added: parsed.added,
        ...(parsed.updated ? { updated: parsed.updated } : {}),
        ...(parsed.source ? { source: parsed.source } : {}),
      });
    }
    return entries;
  }

  private appendJournal(
    journalFile: string,
    record: MemoryJournalRecord,
  ): void {
    ensurePrivateDir(path.dirname(journalFile));
    fs.appendFileSync(journalFile, `${JSON.stringify(record)}\n`, {
      mode: 0o600,
    });
  }

  readJournal(ref: MemoryScopeRef, limit = 200): MemoryJournalRecord[] {
    const resolved = this.resolveScope(ref);
    if (!fs.existsSync(resolved.journalFile)) return [];
    const lines = fs
      .readFileSync(resolved.journalFile, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0);
    const out: MemoryJournalRecord[] = [];
    for (const line of lines.slice(-Math.max(1, limit))) {
      try {
        out.push(JSON.parse(line) as MemoryJournalRecord);
      } catch {
        // Ignore malformed journal entry
      }
    }
    return out;
  }

  private checkReaddGuard(
    journalFile: string,
    candidateText: string,
  ): { blocked: boolean; matchedDeletedText?: string } {
    if (!fs.existsSync(journalFile)) return { blocked: false };
    const cutoffMs = Date.now() - MEMORY_LIMITS.readdGuardWindowMs;
    const lines = fs
      .readFileSync(journalFile, "utf8")
      .split("\n")
      .filter((l) => l.trim().length > 0);

    for (let i = lines.length - 1; i >= 0; i -= 1) {
      let rec: MemoryJournalRecord;
      try {
        rec = JSON.parse(lines[i]) as MemoryJournalRecord;
      } catch {
        continue;
      }
      if (rec.action !== "delete" || !rec.before) continue;
      const ts = Date.parse(rec.time);
      if (!Number.isFinite(ts) || ts < cutoffMs) continue;

      const normCandidate = candidateText.trim().toLowerCase().replace(/\s+/g, " ");
      const normDeleted = rec.before.trim().toLowerCase().replace(/\s+/g, " ");
      if (normCandidate === normDeleted) {
        return { blocked: true, matchedDeletedText: rec.before };
      }

      const { score, overlap } = tokenContainmentScore(
        candidateText,
        rec.before,
      );
      if (
        overlap >= MEMORY_LIMITS.readdMinSharedTokens &&
        score >= MEMORY_LIMITS.readdContainmentThreshold
      ) {
        return { blocked: true, matchedDeletedText: rec.before };
      }
    }

    return { blocked: false };
  }

  readMemory(
    ref: MemoryScopeRef,
    options?: { q?: string },
  ): { entries: MemoryEntry[]; topics: string[]; mainMarkdown: string } {
    const resolved = this.resolveScope(ref);
    const topics = this.listTopicFiles(resolved.dir);
    const mainEntries = this.readFileEntries(
      resolved.mainFile,
      resolved.scope,
      resolved.targetId,
      resolved.scopeKey,
      null,
    );

    const allEntries: MemoryEntry[] = [...mainEntries];
    for (const topic of topics) {
      const topicFile = path.join(resolved.dir, `${topic}.md`);
      allEntries.push(
        ...this.readFileEntries(
          topicFile,
          resolved.scope,
          resolved.targetId,
          resolved.scopeKey,
          topic,
        ),
      );
    }

    const q = options?.q?.trim().toLowerCase();
    const filtered = q
      ? allEntries.filter(
          (e) =>
            e.text.toLowerCase().includes(q) ||
            (e.topic?.toLowerCase().includes(q) ?? false),
        )
      : allEntries;

    const mainMarkdown = fs.existsSync(resolved.mainFile)
      ? fs.readFileSync(resolved.mainFile, "utf8")
      : "";

    return {
      entries: filtered,
      topics,
      mainMarkdown,
    };
  }

  addMemory(
    ref: MemoryScopeRef,
    input: {
      text: string;
      topic?: string | null;
      pinned?: boolean;
      source?: string;
      actorTokenId?: string | null;
      force?: boolean;
    },
  ): { entry: MemoryEntry; entries: MemoryEntry[] } {
    const resolved = this.resolveScope(ref);
    const text = (input.text ?? "").replace(/[\r\n]+/g, " ").trim();
    if (!text) {
      throw badRequest("Memory entry text is required.");
    }
    if (text.length > MEMORY_LIMITS.maxEntryChars) {
      throw badRequest(
        `Memory entry exceeds maximum length of ${MEMORY_LIMITS.maxEntryChars} characters.`,
        "memory/limit-exceeded",
      );
    }

    const secretCheck = looksSecret(text);
    if (secretCheck.isSecret) {
      throw badRequest(
        `Memory entry rejected by secret guard: ${secretCheck.reason}.`,
        "memory/secret-rejected",
      );
    }

    if (!input.force) {
      const readd = this.checkReaddGuard(resolved.journalFile, text);
      if (readd.blocked) {
        throw conflict(
          "Memory entry closely matches a fact deleted within the last 14 days (re-add guard).",
          "memory/readd-blocked",
        );
      }
    }

    const topic = normalizeTopicName(input.topic);
    ensurePrivateDir(resolved.dir);
    const existingTopics = this.listTopicFiles(resolved.dir);

    if (
      topic &&
      !existingTopics.includes(topic) &&
      existingTopics.length >= MEMORY_LIMITS.maxTopicsPerScope
    ) {
      throw badRequest(
        `Maximum topic count (${MEMORY_LIMITS.maxTopicsPerScope}) reached for scope '${resolved.scopeKey}'.`,
        "memory/limit-exceeded",
      );
    }

    const targetFile = topic
      ? path.join(resolved.dir, `${topic}.md`)
      : resolved.mainFile;
    const currentEntries = this.readFileEntries(
      targetFile,
      resolved.scope,
      resolved.targetId,
      resolved.scopeKey,
      topic,
    );

    const id = computeMemoryEntryId(resolved.scopeKey, topic, text);
    const duplicate = currentEntries.find((e) => e.id === id);
    if (duplicate) {
      return { entry: duplicate, entries: currentEntries };
    }

    const entry: MemoryEntry = {
      id,
      scope: resolved.scope,
      targetId: resolved.targetId,
      topic,
      text,
      pinned: Boolean(input.pinned),
      added: new Date().toISOString().slice(0, 10),
      ...(input.source ? { source: input.source.slice(0, 48) } : {}),
    };

    const nextEntries = [...currentEntries, entry];
    const nextTopics =
      topic && !existingTopics.includes(topic)
        ? [...existingTopics, topic].sort()
        : existingTopics;

    const title = topic
      ? `${resolved.scopeKey} — ${topic}`
      : `${resolved.scopeKey} Memory`;
    const rendered = renderMarkdownFile(
      title,
      nextEntries,
      topic ? undefined : nextTopics,
    );
    const maxChars = topic
      ? MEMORY_LIMITS.maxTopicChars
      : resolved.maxMainChars;

    if (rendered.length > maxChars) {
      throw badRequest(
        `Memory file '${topic ? `${topic}.md` : "MEMORY.md"}' would exceed ${maxChars} character budget (${rendered.length} chars).`,
        "memory/limit-exceeded",
      );
    }

    writePrivateFileAtomic(targetFile, rendered);

    // Ensure main MEMORY.md indexes any newly created topic
    if (topic && !existingTopics.includes(topic)) {
      const mainEntries = this.readFileEntries(
        resolved.mainFile,
        resolved.scope,
        resolved.targetId,
        resolved.scopeKey,
        null,
      );
      const renderedMain = renderMarkdownFile(
        `${resolved.scopeKey} Memory`,
        mainEntries,
        nextTopics,
      );
      if (renderedMain.length <= resolved.maxMainChars) {
        writePrivateFileAtomic(resolved.mainFile, renderedMain);
      }
    }

    this.appendJournal(resolved.journalFile, {
      time: new Date().toISOString(),
      action: "add",
      scope: resolved.scope,
      targetId: resolved.targetId,
      topic,
      entryId: entry.id,
      before: null,
      after: entry.text,
      actorTokenId: input.actorTokenId ?? null,
    });

    return { entry, entries: nextEntries };
  }

  editMemory(
    ref: MemoryScopeRef,
    input: {
      entryId: string;
      text: string;
      pinned?: boolean;
      actorTokenId?: string | null;
    },
  ): { entry: MemoryEntry } {
    const resolved = this.resolveScope(ref);
    const text = (input.text ?? "").replace(/[\r\n]+/g, " ").trim();
    if (!text) {
      throw badRequest("Updated memory entry text is required.");
    }
    if (text.length > MEMORY_LIMITS.maxEntryChars) {
      throw badRequest(
        `Memory entry exceeds maximum length of ${MEMORY_LIMITS.maxEntryChars} characters.`,
        "memory/limit-exceeded",
      );
    }
    const secretCheck = looksSecret(text);
    if (secretCheck.isSecret) {
      throw badRequest(
        `Memory entry rejected by secret guard: ${secretCheck.reason}.`,
        "memory/secret-rejected",
      );
    }

    const topics = this.listTopicFiles(resolved.dir);
    const candidateFiles: Array<{ topic: string | null; filePath: string }> = [
      { topic: null, filePath: resolved.mainFile },
      ...topics.map((t) => ({
        topic: t,
        filePath: path.join(resolved.dir, `${t}.md`),
      })),
    ];

    for (const candidate of candidateFiles) {
      const entries = this.readFileEntries(
        candidate.filePath,
        resolved.scope,
        resolved.targetId,
        resolved.scopeKey,
        candidate.topic,
      );
      const idx = entries.findIndex((e) => e.id === input.entryId);
      if (idx === -1) continue;

      const prev = entries[idx];
      const nextId = computeMemoryEntryId(
        resolved.scopeKey,
        candidate.topic,
        text,
      );
      const updatedEntry: MemoryEntry = {
        ...prev,
        id: nextId,
        text,
        pinned: input.pinned !== undefined ? input.pinned : prev.pinned,
        updated: new Date().toISOString().slice(0, 10),
      };

      const nextEntries = [...entries];
      nextEntries[idx] = updatedEntry;

      const title = candidate.topic
        ? `${resolved.scopeKey} — ${candidate.topic}`
        : `${resolved.scopeKey} Memory`;
      const rendered = renderMarkdownFile(
        title,
        nextEntries,
        candidate.topic ? undefined : topics,
      );
      const maxChars = candidate.topic
        ? MEMORY_LIMITS.maxTopicChars
        : resolved.maxMainChars;

      if (rendered.length > maxChars) {
        throw badRequest(
          `Updated memory file would exceed ${maxChars} character budget.`,
          "memory/limit-exceeded",
        );
      }

      writePrivateFileAtomic(candidate.filePath, rendered);
      this.appendJournal(resolved.journalFile, {
        time: new Date().toISOString(),
        action: "edit",
        scope: resolved.scope,
        targetId: resolved.targetId,
        topic: candidate.topic,
        entryId: updatedEntry.id,
        before: prev.text,
        after: updatedEntry.text,
        actorTokenId: input.actorTokenId ?? null,
      });

      return { entry: updatedEntry };
    }

    throw notFound(
      `Memory entry '${input.entryId}' not found in scope '${resolved.scopeKey}'.`,
      "memory/not-found",
    );
  }

  deleteMemory(
    ref: MemoryScopeRef,
    input: { entryId: string; actorTokenId?: string | null },
  ): { deleted: true; id: string } {
    const resolved = this.resolveScope(ref);
    const topics = this.listTopicFiles(resolved.dir);
    const candidateFiles: Array<{ topic: string | null; filePath: string }> = [
      { topic: null, filePath: resolved.mainFile },
      ...topics.map((t) => ({
        topic: t,
        filePath: path.join(resolved.dir, `${t}.md`),
      })),
    ];

    for (const candidate of candidateFiles) {
      const entries = this.readFileEntries(
        candidate.filePath,
        resolved.scope,
        resolved.targetId,
        resolved.scopeKey,
        candidate.topic,
      );
      const idx = entries.findIndex((e) => e.id === input.entryId);
      if (idx === -1) continue;

      const removed = entries[idx];
      const nextEntries = entries.filter((_, i) => i !== idx);
      const title = candidate.topic
        ? `${resolved.scopeKey} — ${candidate.topic}`
        : `${resolved.scopeKey} Memory`;
      const rendered = renderMarkdownFile(
        title,
        nextEntries,
        candidate.topic ? undefined : topics,
      );
      writePrivateFileAtomic(candidate.filePath, rendered);

      this.appendJournal(resolved.journalFile, {
        time: new Date().toISOString(),
        action: "delete",
        scope: resolved.scope,
        targetId: resolved.targetId,
        topic: candidate.topic,
        entryId: removed.id,
        before: removed.text,
        after: null,
        actorTokenId: input.actorTokenId ?? null,
      });

      return { deleted: true, id: removed.id };
    }

    throw notFound(
      `Memory entry '${input.entryId}' not found in scope '${resolved.scopeKey}'.`,
      "memory/not-found",
    );
  }

  /**
   * Session-start frozen snapshot helper for prompt-cache stability:
   * freezes MEMORY.md once per (sessionId, scope) so prompt prefixes remain
   * byte-identical throughout a multi-turn session.
   */
  getOrCreateFrozenSnapshot(
    sessionId: string,
    ref: MemoryScopeRef,
  ): FrozenMemorySnapshot {
    const resolved = this.resolveScope(ref);
    const safeSession = sanitizeSegment(sessionId);
    const safeScope = sanitizeSegment(resolved.scopeKey);
    const snapshotsDir = path.join(this.rootDir, "snapshots");
    ensurePrivateDir(snapshotsDir);

    const snapshotPath = path.join(
      snapshotsDir,
      `${safeSession}__${safeScope}.md`,
    );

    if (fs.existsSync(snapshotPath)) {
      const stat = fs.statSync(snapshotPath);
      return {
        sessionId,
        snapshotPath,
        content: fs.readFileSync(snapshotPath, "utf8"),
        createdAt: stat.birthtime.toISOString(),
        reused: true,
      };
    }

    const content = fs.existsSync(resolved.mainFile)
      ? fs.readFileSync(resolved.mainFile, "utf8")
      : "";
    writePrivateFileAtomic(snapshotPath, content);
    return {
      sessionId,
      snapshotPath,
      content,
      createdAt: new Date().toISOString(),
      reused: false,
    };
  }
}
