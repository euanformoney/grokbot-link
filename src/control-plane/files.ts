/**
 * Attachment upload staging (`POST /v1/uploads`), SSRF-safe base64/binary decoding,
 * magic-byte MIME sniffing, 4,000-entry auth-scoped `file_<16hex>` registry,
 * and RFC 6266 Content-Disposition helper.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { AuthPrincipal } from "../core/auth.js";
import { canAccessBot, canAccessGroup } from "../core/auth.js";
import {
  assertNotForbiddenSecretPath,
  ensurePrivateDir,
  writePrivateFileAtomic,
} from "../core/config.js";
import {
  badRequest,
  forbidden,
  notFound,
  payloadTooLarge,
  tooManyRequests,
} from "../core/errors.js";

export const FILE_LIMITS = {
  maxFileBytes: 32 * 1024 * 1024, // 32 MiB
  maxUploadsPerToken: 20,
  maxUploadBytesPerToken: 128 * 1024 * 1024, // 128 MiB
  uploadTtlMs: 30 * 60_000, // 30 minutes
  globalInflightBodyBytes: 128 * 1024 * 1024, // 128 MiB
  maxFileRefRegistryEntries: 4_000,
  maxInlineImageBytes: 16 * 1024 * 1024, // 16 MiB
  maxInlineTextBytes: 256 * 1024, // 256 KiB
};

const REMOTE_URL_RE = /^(?:https?|ftp|file|gopher|ws|wss):\/\//i;
const DATA_URL_RE = /^data:([^;,]+)?;base64,(.+)$/is;

const OWN_CREDENTIAL_BASENAMES: ReadonlySet<string> = new Set([
  "api-tokens.json",
  "webhooks.json",
  "cli-token.txt",
  "client-auth.json",
]);

function isOwnCredentialFilePath(targetPath: string): boolean {
  const base = path.basename(targetPath.replace(/\\/g, "/")).trim().toLowerCase();
  return OWN_CREDENTIAL_BASENAMES.has(base);
}

function assertNotOwnCredentialFilePath(targetPath: string): void {
  if (isOwnCredentialFilePath(targetPath)) {
    throw forbidden(
      "Access to grokbot-link credential files via file references is strictly forbidden.",
      "api/forbidden-secret-path",
    );
  }
}

export interface StagedUploadRecord {
  uploadId: string;
  tokenId: string;
  name: string;
  mime: string;
  size: number;
  sha256: string;
  localPath: string;
  createdAtMs: number;
  expiresAtMs: number;
  consumed: boolean;
  inFlight: number;
}

export interface FileRefRecord {
  fileRef: string;
  localPath: string;
  name: string;
  mime: string;
  size: number;
  sha256?: string;
  ownerKind: "bot" | "group" | "upload" | "dropbox";
  ownerId: string;
  isPrivate: boolean;
  tokenId?: string | null;
  createdAt: string;
}

export type McpFileReadResult =
  | {
      kind: "image";
      fileRef: string;
      name: string;
      mime: string;
      size: number;
      base64: string;
    }
  | {
      kind: "text";
      fileRef: string;
      name: string;
      mime: string;
      size: number;
      text: string;
    }
  | {
      kind: "download";
      fileRef: string;
      name: string;
      mime: string;
      size: number;
      downloadPath: string;
      note: string;
    };

export function sanitizeFilename(raw: string | undefined, fallback = "upload.bin"): string {
  if (!raw) return fallback;
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    decoded = raw;
  }
  const base = path.basename(decoded.replace(/\\/g, "/"));
  const cleaned = base.replace(/[\x00-\x1f\x7f"<>|:*?]/g, "_").trim();
  return cleaned.length > 0 ? cleaned.slice(0, 180) : fallback;
}

/**
 * RFC 6266 safe `Content-Disposition` header builder with ASCII fallback + UTF-8 filename*.
 */
export function buildContentDisposition(
  filename: string,
  disposition: "attachment" | "inline" = "attachment",
): string {
  const safeName = sanitizeFilename(filename, "download.bin");
  const asciiFallback = safeName
    .replace(/[^\x20-\x7e]/g, "_")
    .replace(/["\\;]/g, "_");
  const utf8Encoded = encodeURIComponent(safeName).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return `${disposition}; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
}

/**
 * Magic-byte MIME sniffer (never blindly trusts caller-declared MIME).
 */
export function sniffMimeType(buf: Buffer, filename?: string): string {
  if (buf.length >= 8) {
    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if (
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a
    ) {
      return "image/png";
    }
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  if (
    buf.length >= 6 &&
    (buf.subarray(0, 6).toString("ascii") === "GIF87a" ||
      buf.subarray(0, 6).toString("ascii") === "GIF89a")
  ) {
    return "image/gif";
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WAVE"
  ) {
    return "audio/wav";
  }
  if (buf.length >= 2 && buf[0] === 0x42 && buf[1] === 0x4d) {
    return "image/bmp";
  }
  if (buf.length >= 5 && buf.subarray(0, 5).toString("ascii") === "%PDF-") {
    return "application/pdf";
  }
  if (
    buf.length >= 4 &&
    buf[0] === 0x50 &&
    buf[1] === 0x4b &&
    (buf[2] === 0x03 || buf[2] === 0x05 || buf[2] === 0x07)
  ) {
    return "application/zip";
  }
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return "application/gzip";
  }
  if (buf.length >= 12 && buf.subarray(4, 8).toString("ascii") === "ftyp") {
    return "video/mp4";
  }
  if (buf.length >= 4 && buf.subarray(0, 4).toString("ascii") === "OggS") {
    return "audio/ogg";
  }
  if (
    buf.length >= 3 &&
    (buf.subarray(0, 3).toString("ascii") === "ID3" ||
      (buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0))
  ) {
    return "audio/mpeg";
  }

  // Heuristic UTF-8 text detection (no NUL bytes in first 4 KiB)
  const sampleLen = Math.min(buf.length, 4096);
  let looksBinary = false;
  for (let i = 0; i < sampleLen; i += 1) {
    const b = buf[i];
    if (b === 0x00) {
      looksBinary = true;
      break;
    }
  }

  if (!looksBinary) {
    const ext = filename ? path.extname(filename).toLowerCase() : "";
    const trimmed = buf.subarray(0, Math.min(buf.length, 512)).toString("utf8").trim();
    if (ext === ".json" || trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        JSON.parse(buf.toString("utf8"));
        return "application/json";
      } catch {
        // Fall through to text/plain or extension match
      }
    }
    if (ext === ".md" || ext === ".markdown") return "text/markdown";
    if (ext === ".xml" || trimmed.startsWith("<?xml")) return "application/xml";
    if (ext === ".svg" || trimmed.startsWith("<svg")) return "image/svg+xml";
    if (ext === ".csv") return "text/csv";
    if (ext === ".html" || ext === ".htm") return "text/html";
    if (ext === ".js" || ext === ".mjs") return "text/javascript";
    if (ext === ".ts") return "text/typescript";
    if (ext === ".yaml" || ext === ".yml") return "text/yaml";
    return "text/plain";
  }

  return "application/octet-stream";
}

export function isInlineImageMime(mime: string): boolean {
  return (
    mime === "image/png" ||
    mime === "image/jpeg" ||
    mime === "image/gif" ||
    mime === "image/webp"
  );
}

export function isInlineTextMime(mime: string): boolean {
  return (
    mime.startsWith("text/") ||
    mime === "application/json" ||
    mime === "application/xml" ||
    mime === "image/svg+xml"
  );
}

/**
 * Decodes inline base64 or `data:<mime>;base64,...` strictly rejecting remote URLs (SSRF guard).
 */
export function decodeInlineBase64Attachment(
  rawData: string,
  maxBytes = FILE_LIMITS.maxFileBytes,
): Buffer {
  const trimmed = (rawData ?? "").trim();
  if (!trimmed) {
    throw badRequest("Attachment base64 data is required.");
  }
  if (REMOTE_URL_RE.test(trimmed)) {
    throw badRequest(
      "Remote URLs are forbidden in attachment payloads (SSRF protection). Upload binary bytes or inline base64 instead.",
      "api/ssrf-blocked",
    );
  }

  let base64Body = trimmed;
  const dataUrlMatch = DATA_URL_RE.exec(trimmed);
  if (dataUrlMatch) {
    base64Body = dataUrlMatch[2];
  } else if (trimmed.startsWith("data:")) {
    throw badRequest("Only base64 data URLs are supported for inline attachments.");
  }

  const compact = base64Body.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(compact) || compact.length % 4 === 1) {
    throw badRequest("Invalid base64 encoding in attachment payload.");
  }

  const padding = compact.endsWith("==") ? 2 : compact.endsWith("=") ? 1 : 0;
  const estimatedBytes = Math.floor((compact.length * 3) / 4) - padding;
  if (estimatedBytes > maxBytes) {
    throw payloadTooLarge(
      `Attachment exceeds maximum size of ${maxBytes} bytes.`,
    );
  }

  const buf = Buffer.from(compact, "base64");
  if (buf.length > maxBytes) {
    throw payloadTooLarge(
      `Attachment exceeds maximum size of ${maxBytes} bytes.`,
    );
  }
  return buf;
}

export class FileControlPlane {
  readonly uploadsDir: string;
  private readonly uploads = new Map<string, StagedUploadRecord>();
  private readonly fileRefs = new Map<string, FileRefRecord>();
  private inflightBodyBytes = 0;

  constructor(uploadsDir: string) {
    assertNotForbiddenSecretPath(uploadsDir);
    this.uploadsDir = uploadsDir;
    ensurePrivateDir(this.uploadsDir);
  }

  /**
   * Sweeps orphaned staged upload files left on disk from prior runs.
   */
  sweepOrphanUploads(): number {
    if (!fs.existsSync(this.uploadsDir)) return 0;
    const knownPaths = new Set(
      [...this.uploads.values()].map((u) => path.resolve(u.localPath)),
    );
    let removed = 0;
    for (const entry of fs.readdirSync(this.uploadsDir)) {
      const fullPath = path.join(this.uploadsDir, entry);
      if (knownPaths.has(path.resolve(fullPath))) continue;
      try {
        const st = fs.statSync(fullPath);
        if (st.isFile()) {
          fs.unlinkSync(fullPath);
          removed += 1;
        }
      } catch {
        // Ignore cleanup errors
      }
    }
    return removed;
  }

  reserveInflightBodyBytes(bytes: number): () => void {
    const safeBytes = Math.max(0, bytes);
    if (this.inflightBodyBytes + safeBytes > FILE_LIMITS.globalInflightBodyBytes) {
      throw tooManyRequests(
        "Global in-flight upload payload budget (128 MiB) exceeded.",
        "api/payload-budget-exceeded",
      );
    }
    this.inflightBodyBytes += safeBytes;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.inflightBodyBytes = Math.max(0, this.inflightBodyBytes - safeBytes);
    };
  }

  private evictExpiredAndReclaim(tokenId: string, neededBytes: number): void {
    const now = Date.now();
    // First remove expired unreferenced uploads globally
    for (const [id, rec] of [...this.uploads.entries()]) {
      if (rec.inFlight === 0 && rec.expiresAtMs <= now) {
        this.deleteUploadRecord(id, rec);
      }
    }

    const tokenUploads = () =>
      [...this.uploads.values()]
        .filter((u) => u.tokenId === tokenId)
        .sort((a, b) => a.createdAtMs - b.createdAtMs);

    // Reclaim oldest consumed uploads if nearing count or byte quota
    for (const rec of tokenUploads()) {
      const current = tokenUploads();
      const totalBytes = current.reduce((acc, item) => acc + item.size, 0);
      if (
        current.length < FILE_LIMITS.maxUploadsPerToken &&
        totalBytes + neededBytes <= FILE_LIMITS.maxUploadBytesPerToken
      ) {
        break;
      }
      if (rec.consumed && rec.inFlight === 0) {
        this.deleteUploadRecord(rec.uploadId, rec);
      }
    }

    const after = tokenUploads();
    const afterBytes = after.reduce((acc, item) => acc + item.size, 0);
    if (after.length >= FILE_LIMITS.maxUploadsPerToken) {
      throw tooManyRequests(
        `Per-token staged upload count limit (${FILE_LIMITS.maxUploadsPerToken}) exceeded.`,
        "api/rate-limited",
      );
    }
    if (afterBytes + neededBytes > FILE_LIMITS.maxUploadBytesPerToken) {
      throw tooManyRequests(
        `Per-token staged upload byte quota (128 MiB) exceeded.`,
        "api/payload-budget-exceeded",
      );
    }
  }

  private deleteUploadRecord(id: string, rec: StagedUploadRecord): void {
    this.uploads.delete(id);
    try {
      if (fs.existsSync(rec.localPath)) {
        fs.unlinkSync(rec.localPath);
      }
    } catch {
      // Ignore unlink failure
    }
  }

  stageUploadBuffer(input: {
    tokenId: string;
    buffer: Buffer;
    filename?: string;
  }): StagedUploadRecord {
    if (input.buffer.length > FILE_LIMITS.maxFileBytes) {
      throw payloadTooLarge(
        `Upload exceeds maximum file size of ${FILE_LIMITS.maxFileBytes} bytes (32 MiB).`,
      );
    }

    this.evictExpiredAndReclaim(input.tokenId, input.buffer.length);

    const uploadId = `upl_${crypto.randomBytes(8).toString("hex")}`;
    const safeName = sanitizeFilename(input.filename, `${uploadId}.bin`);
    const mime = sniffMimeType(input.buffer, safeName);
    const sha256 = crypto
      .createHash("sha256")
      .update(input.buffer)
      .digest("hex");
    const localPath = path.join(this.uploadsDir, `${uploadId}__${safeName}`);

    writePrivateFileAtomic(localPath, input.buffer);
    const now = Date.now();
    const record: StagedUploadRecord = {
      uploadId,
      tokenId: input.tokenId,
      name: safeName,
      mime,
      size: input.buffer.length,
      sha256,
      localPath,
      createdAtMs: now,
      expiresAtMs: now + FILE_LIMITS.uploadTtlMs,
      consumed: false,
      inFlight: 0,
    };
    this.uploads.set(uploadId, record);
    return record;
  }

  stageUploadBase64(input: {
    tokenId: string;
    data: string;
    filename?: string;
  }): StagedUploadRecord {
    const buffer = decodeInlineBase64Attachment(
      input.data,
      FILE_LIMITS.maxFileBytes,
    );
    return this.stageUploadBuffer({
      tokenId: input.tokenId,
      buffer,
      filename: input.filename,
    });
  }

  acquireUpload(uploadId: string, tokenId: string): StagedUploadRecord {
    const rec = this.uploads.get(uploadId);
    if (!rec || rec.tokenId !== tokenId) {
      throw notFound(`Upload '${uploadId}' not found.`, "file/not-found");
    }
    if (rec.expiresAtMs <= Date.now()) {
      if (rec.inFlight === 0) this.deleteUploadRecord(uploadId, rec);
      throw notFound(`Upload '${uploadId}' has expired.`, "file/not-found");
    }
    rec.inFlight += 1;
    rec.consumed = true;
    return rec;
  }

  releaseUpload(uploadId: string): void {
    const rec = this.uploads.get(uploadId);
    if (!rec) return;
    rec.inFlight = Math.max(0, rec.inFlight - 1);
  }

  /**
   * Registers a local file under a bounded 4,000-entry ring `file_<16hex>` handle.
   */
  registerFileRef(input: {
    localPath: string;
    name?: string;
    ownerKind: "bot" | "group" | "upload" | "dropbox";
    ownerId: string;
    isPrivate?: boolean;
    tokenId?: string | null;
  }): FileRefRecord {
    const resolvedPath = path.resolve(input.localPath);
    assertNotForbiddenSecretPath(resolvedPath);
    assertNotOwnCredentialFilePath(resolvedPath);

    let lstat: fs.Stats;
    try {
      lstat = fs.lstatSync(resolvedPath);
    } catch {
      throw notFound("Referenced file does not exist.", "file/not-found");
    }
    if (lstat.isSymbolicLink()) {
      throw forbidden(
        "Symbolic links cannot be registered as file references.",
        "api/forbidden-secret-path",
      );
    }

    const realPath = fs.realpathSync(resolvedPath);
    assertNotForbiddenSecretPath(realPath);
    assertNotOwnCredentialFilePath(realPath);

    const stat = fs.statSync(realPath);
    if (!stat.isFile()) {
      throw badRequest("Referenced path is not a regular file.");
    }

    const fd = fs.openSync(realPath, "r");
    let headBuf: Buffer;
    try {
      const readLen = Math.min(stat.size, 4096);
      headBuf = Buffer.alloc(readLen);
      if (readLen > 0) {
        fs.readSync(fd, headBuf, 0, readLen, 0);
      }
    } finally {
      fs.closeSync(fd);
    }

    const name = sanitizeFilename(input.name ?? path.basename(realPath));
    const mime = sniffMimeType(headBuf, name);
    const fileRef = `file_${crypto
      .createHash("sha256")
      .update(
        `${realPath}\0${stat.mtimeMs}\0${input.ownerKind}\0${input.ownerId}\0${input.tokenId ?? ""}`,
      )
      .digest("hex")
      .slice(0, 16)}`;

    const record: FileRefRecord = {
      fileRef,
      localPath: realPath,
      name,
      mime,
      size: stat.size,
      ownerKind: input.ownerKind,
      ownerId: input.ownerId,
      isPrivate: Boolean(input.isPrivate),
      tokenId: input.tokenId ?? null,
      createdAt: new Date().toISOString(),
    };

    if (this.fileRefs.has(fileRef)) {
      this.fileRefs.delete(fileRef);
    } else if (this.fileRefs.size >= FILE_LIMITS.maxFileRefRegistryEntries) {
      const oldestKey = this.fileRefs.keys().next().value;
      if (oldestKey) this.fileRefs.delete(oldestKey);
    }
    this.fileRefs.set(fileRef, record);
    return record;
  }

  private assertPrincipalCanReadFileRef(
    record: FileRefRecord,
    principal: AuthPrincipal | null,
  ): void {
    if (!principal) return;
    if (record.ownerKind === "upload") {
      if (record.tokenId && record.tokenId !== principal.tokenId) {
        throw notFound(`File '${record.fileRef}' not found.`, "file/not-found");
      }
      return;
    }
    if (record.ownerKind === "dropbox") {
      if (record.tokenId && record.tokenId !== principal.tokenId) {
        throw notFound(`File '${record.fileRef}' not found.`, "file/not-found");
      }
      if (record.isPrivate && !record.tokenId) {
        if (!canAccessBot(principal, { id: record.ownerId, private: true })) {
          throw notFound(`File '${record.fileRef}' not found.`, "file/not-found");
        }
      }
      return;
    }
    if (record.ownerKind === "bot") {
      if (
        !canAccessBot(principal, {
          id: record.ownerId,
          private: record.isPrivate,
        })
      ) {
        // Stealth 404 for unauthorized private bots
        throw record.isPrivate
          ? notFound(`File '${record.fileRef}' not found.`, "file/not-found")
          : forbidden("Token is not authorized to access this bot's files.");
      }
      return;
    }
    if (record.ownerKind === "group") {
      if (!canAccessGroup(principal, record.ownerId)) {
        throw forbidden("Token is not authorized to access this group's files.");
      }
    }
  }

  getFileRefForDownload(
    fileRef: string,
    principal: AuthPrincipal | null,
  ): { record: FileRefRecord; contentDisposition: string } {
    const record = this.fileRefs.get(fileRef);
    if (!record) {
      throw notFound(`File '${fileRef}' not found.`, "file/not-found");
    }
    assertNotForbiddenSecretPath(record.localPath);
    assertNotOwnCredentialFilePath(record.localPath);
    this.assertPrincipalCanReadFileRef(record, principal);
    let lstat: fs.Stats;
    try {
      lstat = fs.lstatSync(record.localPath);
    } catch {
      throw notFound(`File '${fileRef}' is no longer on disk.`, "file/not-found");
    }
    if (lstat.isSymbolicLink() || !lstat.isFile()) {
      throw forbidden(
        "File reference points to a symlink or non-regular file.",
        "api/forbidden-secret-path",
      );
    }
    return {
      record,
      contentDisposition: buildContentDisposition(record.name, "attachment"),
    };
  }

  readFileForMcp(
    fileRef: string,
    principal: AuthPrincipal | null,
  ): McpFileReadResult {
    const { record } = this.getFileRefForDownload(fileRef, principal);
    const stat = fs.statSync(record.localPath);
    const maxRead = Math.max(
      FILE_LIMITS.maxInlineImageBytes,
      FILE_LIMITS.maxInlineTextBytes,
    );

    if (stat.size <= maxRead) {
      const buf = fs.readFileSync(record.localPath);
      // Re-verify authorization after load
      this.assertPrincipalCanReadFileRef(record, principal);
      const sniffedMime = sniffMimeType(buf, record.name);

      if (
        isInlineImageMime(sniffedMime) &&
        buf.length <= FILE_LIMITS.maxInlineImageBytes
      ) {
        return {
          kind: "image",
          fileRef: record.fileRef,
          name: record.name,
          mime: sniffedMime,
          size: buf.length,
          base64: buf.toString("base64"),
        };
      }

      if (
        isInlineTextMime(sniffedMime) &&
        buf.length <= FILE_LIMITS.maxInlineTextBytes
      ) {
        return {
          kind: "text",
          fileRef: record.fileRef,
          name: record.name,
          mime: sniffedMime,
          size: buf.length,
          text: buf.toString("utf8"),
        };
      }
    }

    return {
      kind: "download",
      fileRef: record.fileRef,
      name: record.name,
      mime: record.mime,
      size: stat.size,
      downloadPath: `/v1/files/${record.fileRef}`,
      note: "Binary or large file; download via GET /v1/files/<fileRef> with Authorization: Bearer <token>.",
    };
  }
}
