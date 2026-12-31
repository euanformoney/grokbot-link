/*
 * Copyright 2026 euanformoney
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

// Dynamically constructed so the legacy handle literal never appears anywhere in the repo.
const FORBIDDEN_LEGACY_HANDLE = ["kan", "sea", "veg"].join("");

const SKIP_DIRS = new Set([".git", "node_modules", "dist"]);
const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".mp4",
  ".mov",
  ".webm",
  ".pdf",
  ".zip",
  ".gz",
  ".tgz",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".sqlite",
  ".db",
  ".db-wal",
  ".db-shm",
]);

function walkFiles(
  rootDir: string,
  options?: {
    skipDirs?: ReadonlySet<string>;
    filter?: (fullPath: string, relPath: string) => boolean;
  },
): string[] {
  if (!fs.existsSync(rootDir)) {
    return [];
  }
  const results: string[] = [];
  const skip = options?.skipDirs ?? new Set<string>();

  function visit(currentDir: string): void {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (skip.has(entry.name)) {
          continue;
        }
        visit(fullPath);
      } else if (entry.isFile()) {
        const relPath = path.relative(REPO_ROOT, fullPath).replace(/\\/g, "/");
        if (!options?.filter || options.filter(fullPath, relPath)) {
          results.push(fullPath);
        }
      }
    }
  }

  visit(rootDir);
  return results.sort();
}

function isLikelyBinary(filePath: string, buf: Buffer): boolean {
  const ext = path.extname(filePath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) {
    return true;
  }
  const probeLen = Math.min(buf.length, 4096);
  for (let i = 0; i < probeLen; i += 1) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

/**
 * Strips // and /* *\/ comments from TS/JS source while preserving exact 1-based line numbers
 * and keeping string, template, and regex literals intact.
 */
function stripCommentsPreservingLines(source: string): string {
  const out: string[] = [];
  const n = source.length;
  let i = 0;
  let lastNonWs = "";
  let lastWord = "";

  const REGEX_PREV_KEYWORDS = new Set([
    "return",
    "case",
    "throw",
    "in",
    "of",
    "typeof",
    "void",
    "delete",
    "new",
    "else",
    "do",
    "yield",
    "await",
  ]);

  function canStartRegex(): boolean {
    if (!lastNonWs) return true;
    if ("([{:;,=!?&|+-*%^~<>".includes(lastNonWs)) return true;
    if (REGEX_PREV_KEYWORDS.has(lastWord)) return true;
    return false;
  }

  function updateTokenHint(ch: string): void {
    if (/\s/.test(ch)) {
      return;
    }
    if (/[A-Za-z0-9_$]/.test(ch)) {
      lastWord = /[A-Za-z0-9_$]/.test(lastNonWs) ? lastWord + ch : ch;
    } else {
      lastWord = "";
    }
    lastNonWs = ch;
  }

  const templateBraceDepths: number[] = [];

  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";

    // Resume template literal after closing `}` of `${...}`
    if (
      ch === "}" &&
      templateBraceDepths.length > 0 &&
      templateBraceDepths[templateBraceDepths.length - 1] === 0
    ) {
      templateBraceDepths.pop();
      out.push(ch);
      i += 1;
      while (i < n) {
        const tc = source[i];
        const tn = i + 1 < n ? source[i + 1] : "";
        if (tc === "\\" && i + 1 < n) {
          out.push(tc, tn);
          i += 2;
          continue;
        }
        if (tc === "$" && tn === "{") {
          out.push(tc, tn);
          templateBraceDepths.push(0);
          lastNonWs = "{";
          lastWord = "";
          i += 2;
          break;
        }
        out.push(tc);
        i += 1;
        if (tc === "`") {
          lastNonWs = "`";
          lastWord = "";
          break;
        }
      }
      continue;
    }

    // Track braces when inside a template `${...}` expression
    if (templateBraceDepths.length > 0) {
      if (ch === "{") {
        templateBraceDepths[templateBraceDepths.length - 1] += 1;
      } else if (ch === "}") {
        templateBraceDepths[templateBraceDepths.length - 1] -= 1;
      }
    }

    // Single-line comment
    if (ch === "/" && next === "/") {
      out.push(" ", " ");
      i += 2;
      while (i < n && source[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    // Multi-line comment
    if (ch === "/" && next === "*") {
      out.push(" ", " ");
      i += 2;
      while (i < n) {
        if (source[i] === "*" && i + 1 < n && source[i + 1] === "/") {
          out.push(" ", " ");
          i += 2;
          break;
        }
        out.push(source[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    // String literals
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out.push(ch);
      i += 1;
      while (i < n) {
        const sc = source[i];
        if (sc === "\\" && i + 1 < n) {
          out.push(sc, source[i + 1]);
          i += 2;
          continue;
        }
        out.push(sc);
        i += 1;
        if (sc === quote || sc === "\n") {
          break;
        }
      }
      lastNonWs = quote;
      lastWord = "";
      continue;
    }

    // Template literal
    if (ch === "`") {
      out.push(ch);
      i += 1;
      while (i < n) {
        const tc = source[i];
        const tn = i + 1 < n ? source[i + 1] : "";
        if (tc === "\\" && i + 1 < n) {
          out.push(tc, tn);
          i += 2;
          continue;
        }
        if (tc === "$" && tn === "{") {
          out.push(tc, tn);
          templateBraceDepths.push(0);
          lastNonWs = "{";
          lastWord = "";
          i += 2;
          break;
        }
        out.push(tc);
        i += 1;
        if (tc === "`") {
          lastNonWs = "`";
          lastWord = "";
          break;
        }
      }
      continue;
    }

    // Regex literal
    if (ch === "/" && next !== "/" && next !== "*" && canStartRegex()) {
      out.push(ch);
      i += 1;
      let inCharClass = false;
      while (i < n && source[i] !== "\n") {
        const rc = source[i];
        if (rc === "\\" && i + 1 < n) {
          out.push(rc, source[i + 1]);
          i += 2;
          continue;
        }
        if (rc === "[") {
          inCharClass = true;
        } else if (rc === "]") {
          inCharClass = false;
        } else if (rc === "/" && !inCharClass) {
          out.push(rc);
          i += 1;
          while (i < n && /[a-z]/i.test(source[i])) {
            out.push(source[i]);
            i += 1;
          }
          break;
        }
        out.push(rc);
        i += 1;
      }
      lastNonWs = "/";
      lastWord = "";
      continue;
    }

    out.push(ch);
    updateTokenHint(ch);
    i += 1;
  }

  return out.join("");
}

/**
 * Checks whether a line containing a banned token literal (e.g., `"bring_to_front"`, `"pbcopy"`,
 * `"sand-secrets.json"`) is strictly inside a declarative security blocklist / guardrail /
 * prompt-injection detector rather than an active call or file read.
 */
function isInsideSecurityBlocklistOrGuard(lines: readonly string[], lineIndex: number): boolean {
  const line = lines[lineIndex] ?? "";
  if (
    /\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|readFile|readFileSync|open|openSync|createReadStream)\b/.test(
      line,
    )
  ) {
    return false;
  }

  const windowStart = Math.max(0, lineIndex - 40);
  const precedingWindow = lines.slice(windowStart, lineIndex + 1).join("\n");

  // 1. Inside an open declarative FORBIDDEN_* / BLOCKED_* / DENIED_* Set or Array constant
  const openSetOrArray =
    /\b(?:FORBIDDEN|BLOCKED|DENIED|DISALLOWED|BLACKLISTED)_[A-Z0-9_]+\b[^;]*=\s*(?:new\s+Set\s*\(\s*\[|\[)/;
  if (openSetOrArray.test(precedingWindow)) {
    const lastDeclIdx = Math.max(
      precedingWindow.lastIndexOf("FORBIDDEN_"),
      precedingWindow.lastIndexOf("BLOCKED_"),
      precedingWindow.lastIndexOf("DENIED_"),
      precedingWindow.lastIndexOf("DISALLOWED_"),
      precedingWindow.lastIndexOf("BLACKLISTED_"),
    );
    const tailAfterDecl = precedingWindow.slice(lastDeclIdx);
    const linesBeforeCurrent = tailAfterDecl.slice(0, Math.max(0, tailAfterDecl.lastIndexOf("\n")));
    // Ensure the Set/Array declaration has not closed before the current line
    if (!/;\s*$/.test(linesBeforeCurrent) && !/\]\s*\)?\s*;/.test(linesBeforeCurrent)) {
      return true;
    }
  }

  // 2. Direct negative equality / guard comparison (e.g., `lowerKey === "bring_to_front"`)
  if (/(?:===|!==)\s*["'`][^"'`]*["'`]/.test(line)) {
    return true;
  }

  // 3. Regex literal for prompt-injection / security pattern detection (no I/O or exec)
  if (/^\s*\/.*\/[gimsuyd]*,?\s*$/.test(line)) {
    return true;
  }

  return false;
}

interface ParsedXmlElement {
  tag: string;
  attributes: Record<string, string>;
}

interface XmlValidationResult {
  rootTag: string;
  elements: ParsedXmlElement[];
}

/**
 * Pure zero-dependency XML well-formedness validator (cross-platform on macOS/Linux/Windows).
 * Validates XML declaration, comments, CDATA, entity references, attribute syntax & uniqueness,
 * balanced tag nesting, and single root element.
 */
function validateWellFormedXml(rawXml: string): XmlValidationResult {
  const xml = rawXml.startsWith("\uFEFF") ? rawXml.slice(1) : rawXml;
  const len = xml.length;
  let pos = 0;

  const stack: string[] = [];
  const elements: ParsedXmlElement[] = [];
  let rootTag = "";
  let rootCount = 0;

  const VALID_ENTITY_RE = /^&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/;
  const NAME_RE = /^[A-Za-z_][A-Za-z0-9_.:-]*/;

  function assertEntitiesValid(text: string, context: string): void {
    let idx = text.indexOf("&");
    while (idx !== -1) {
      const slice = text.slice(idx);
      if (!VALID_ENTITY_RE.test(slice)) {
        throw new Error(
          `Invalid or unescaped XML entity near "${slice.slice(0, 24)}" in ${context}`,
        );
      }
      idx = text.indexOf("&", idx + 1);
    }
  }

  function skipWhitespace(): void {
    while (pos < len && /\s/.test(xml[pos])) {
      pos += 1;
    }
  }

  // Optional XML declaration <?xml ... ?>
  skipWhitespace();
  if (xml.startsWith("<?xml", pos)) {
    const endDecl = xml.indexOf("?>", pos + 5);
    if (endDecl === -1) {
      throw new Error("Unterminated XML declaration <?xml ...?>");
    }
    pos = endDecl + 2;
  }

  while (pos < len) {
    if (xml[pos] !== "<") {
      const nextLt = xml.indexOf("<", pos);
      const textChunk = nextLt === -1 ? xml.slice(pos) : xml.slice(pos, nextLt);
      if (textChunk.includes("]]>")) {
        throw new Error('Unexpected "]]>" outside CDATA section');
      }
      if (stack.length === 0 && textChunk.trim().length > 0) {
        throw new Error(`Unexpected text outside root XML element: "${textChunk.trim().slice(0, 40)}"`);
      }
      assertEntitiesValid(textChunk, stack.length > 0 ? `<${stack[stack.length - 1]}>` : "root");
      pos = nextLt === -1 ? len : nextLt;
      continue;
    }

    // Comment <!-- ... -->
    if (xml.startsWith("<!--", pos)) {
      const endComment = xml.indexOf("-->", pos + 4);
      if (endComment === -1) {
        throw new Error("Unterminated XML comment");
      }
      const commentBody = xml.slice(pos + 4, endComment);
      if (commentBody.includes("--") || commentBody.endsWith("-")) {
        throw new Error('Illegal "--" inside XML comment');
      }
      pos = endComment + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (xml.startsWith("<![CDATA[", pos)) {
      if (stack.length === 0) {
        throw new Error("CDATA section outside root element");
      }
      const endCdata = xml.indexOf("]]>", pos + 9);
      if (endCdata === -1) {
        throw new Error("Unterminated CDATA section");
      }
      pos = endCdata + 3;
      continue;
    }

    // Processing instruction <?...?>
    if (xml.startsWith("<?", pos)) {
      const endPi = xml.indexOf("?>", pos + 2);
      if (endPi === -1) {
        throw new Error("Unterminated processing instruction");
      }
      pos = endPi + 2;
      continue;
    }

    // Closing tag </tag>
    if (xml.startsWith("</", pos)) {
      pos += 2;
      const nameMatch = NAME_RE.exec(xml.slice(pos));
      if (!nameMatch) {
        throw new Error(`Invalid XML closing tag near "${xml.slice(pos, pos + 20)}"`);
      }
      const closeTag = nameMatch[0];
      pos += closeTag.length;
      skipWhitespace();
      if (xml[pos] !== ">") {
        throw new Error(`Expected ">" closing tag </${closeTag}>`);
      }
      pos += 1;

      const expected = stack.pop();
      if (expected !== closeTag) {
        throw new Error(
          `Mismatched XML closing tag </${closeTag}> (expected </${expected ?? "EOF"}>)`,
        );
      }
      continue;
    }

    // Opening or self-closing tag <tag attr="val" ...>
    pos += 1;
    const tagMatch = NAME_RE.exec(xml.slice(pos));
    if (!tagMatch) {
      throw new Error(`Invalid XML opening tag near "${xml.slice(pos, pos + 20)}"`);
    }
    const tagName = tagMatch[0];
    pos += tagName.length;

    if (stack.length === 0) {
      rootCount += 1;
      rootTag = tagName;
      if (rootCount > 1) {
        throw new Error(`Multiple root XML elements found (second root: <${tagName}>)`);
      }
    }

    const attributes: Record<string, string> = {};
    let selfClosing = false;
    let tagClosed = false;

    while (pos < len) {
      const beforeWs = pos;
      skipWhitespace();

      if (xml.startsWith("/>", pos)) {
        selfClosing = true;
        tagClosed = true;
        pos += 2;
        break;
      }
      if (xml[pos] === ">") {
        tagClosed = true;
        pos += 1;
        break;
      }

      if (pos === beforeWs && Object.keys(attributes).length > 0) {
        throw new Error(`Missing whitespace between attributes in <${tagName}>`);
      }

      const attrMatch = NAME_RE.exec(xml.slice(pos));
      if (!attrMatch) {
        throw new Error(
          `Malformed attribute in <${tagName}> near "${xml.slice(pos, pos + 30)}"`,
        );
      }
      const attrName = attrMatch[0];
      if (Object.prototype.hasOwnProperty.call(attributes, attrName)) {
        throw new Error(`Duplicate attribute "${attrName}" in <${tagName}>`);
      }
      pos += attrName.length;
      skipWhitespace();

      if (xml[pos] !== "=") {
        throw new Error(`Expected "=" after attribute "${attrName}" in <${tagName}>`);
      }
      pos += 1;
      skipWhitespace();

      const quote = xml[pos];
      if (quote !== '"' && quote !== "'") {
        throw new Error(
          `Attribute "${attrName}" in <${tagName}> must be quoted with ' or "`,
        );
      }
      pos += 1;

      const endQuote = xml.indexOf(quote, pos);
      if (endQuote === -1) {
        throw new Error(`Unterminated attribute "${attrName}" in <${tagName}>`);
      }
      const attrVal = xml.slice(pos, endQuote);
      if (attrVal.includes("<")) {
        throw new Error(`Unescaped "<" inside attribute "${attrName}" in <${tagName}>`);
      }
      assertEntitiesValid(attrVal, `attribute ${attrName} on <${tagName}>`);
      attributes[attrName] = attrVal;
      pos = endQuote + 1;
    }

    if (!tagClosed) {
      throw new Error(`Unterminated XML opening tag <${tagName}>`);
    }

    elements.push({ tag: tagName, attributes });
    if (!selfClosing) {
      stack.push(tagName);
    }
  }

  if (stack.length > 0) {
    throw new Error(`Unclosed XML tags remaining: ${stack.map((t) => `<${t}>`).join(", ")}`);
  }
  if (rootCount !== 1) {
    throw new Error(`Expected exactly 1 root XML element, found ${rootCount}`);
  }

  return { rootTag, elements };
}

describe("Security, Licensing, and OSS Quality Gates", () => {
  // (1) package.json zero runtime deps + Apache-2.0
  it("(1) package.json declares 0 runtime dependencies and Apache-2.0 license", () => {
    const pkgPath = path.join(REPO_ROOT, "package.json");
    assert.equal(fs.existsSync(pkgPath), true, "package.json must exist");

    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as Record<string, unknown>;
    assert.equal(pkg.name, "grokbot-link");
    assert.equal(pkg.type, "module");
    assert.equal(pkg.license, "Apache-2.0", 'package.json "license" must be "Apache-2.0"');

    assert.equal(
      typeof pkg.dependencies === "object" && pkg.dependencies !== null && !Array.isArray(pkg.dependencies),
      true,
      'package.json must define "dependencies": {}',
    );
    assert.deepEqual(
      pkg.dependencies,
      {},
      "package.json must have strictly 0 runtime dependencies",
    );

    if (pkg.optionalDependencies !== undefined) {
      assert.deepEqual(
        pkg.optionalDependencies,
        {},
        "package.json must have 0 optionalDependencies",
      );
    }
    if (pkg.peerDependencies !== undefined) {
      assert.deepEqual(
        pkg.peerDependencies,
        {},
        "package.json must have 0 peerDependencies",
      );
    }

    const engines = pkg.engines as Record<string, string> | undefined;
    assert.ok(engines?.node?.includes("22.13"), "engines.node must require >=22.13.0");

    const repo = pkg.repository as Record<string, string> | undefined;
    assert.ok(
      repo?.url?.includes("euanformoney/grokbot-link"),
      "repository.url must point to euanformoney/grokbot-link",
    );
  });

  // (2) LICENSE is Apache-2.0 and NOTICE exists
  it("(2) LICENSE is full Apache-2.0 text and NOTICE exists", () => {
    const licensePath = path.join(REPO_ROOT, "LICENSE");
    const noticePath = path.join(REPO_ROOT, "NOTICE");

    assert.equal(fs.existsSync(licensePath), true, "LICENSE file must exist");
    assert.equal(fs.existsSync(noticePath), true, "NOTICE file must exist");

    const licenseText = fs.readFileSync(licensePath, "utf8");
    assert.match(licenseText, /Apache License/i, "LICENSE must be Apache License");
    assert.match(
      licenseText,
      /Version 2\.0,\s+January 2004/i,
      "LICENSE must specify Version 2.0, January 2004",
    );
    assert.match(
      licenseText,
      /http:\/\/www\.apache\.org\/licenses\//i,
      "LICENSE must include official Apache-2.0 URL",
    );
    assert.match(
      licenseText,
      /TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION/,
      "LICENSE must contain full Apache-2.0 terms",
    );
    assert.doesNotMatch(
      licenseText.trimStart(),
      /^MIT License/i,
      "LICENSE must not be MIT",
    );

    const noticeText = fs.readFileSync(noticePath, "utf8");
    assert.ok(noticeText.trim().length > 40, "NOTICE must be non-empty");
    assert.match(noticeText, /grokbot-link/i, "NOTICE must reference grokbot-link");
    assert.match(noticeText, /euanformoney/i, "NOTICE must attribute euanformoney");
    assert.match(
      noticeText,
      /Apache License,\s*Version 2\.0/i,
      "NOTICE must reference Apache License, Version 2.0",
    );
  });

  // (3) Zero occurrences of forbidden legacy GitHub handle anywhere in the repo
  it("(3) zero occurrences of legacy forbidden GitHub handle anywhere in the repo", () => {
    const allFiles = walkFiles(REPO_ROOT, { skipDirs: SKIP_DIRS });
    assert.ok(allFiles.length > 0, "Repository must contain files to scan");

    const hits: string[] = [];
    for (const filePath of allFiles) {
      const buf = fs.readFileSync(filePath);
      if (isLikelyBinary(filePath, buf)) {
        continue;
      }
      const text = buf.toString("utf8");
      if (!text.toLowerCase().includes(FORBIDDEN_LEGACY_HANDLE)) {
        continue;
      }
      const rel = path.relative(REPO_ROOT, filePath).replace(/\\/g, "/");
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        if (lines[i].toLowerCase().includes(FORBIDDEN_LEGACY_HANDLE)) {
          hits.push(`${rel}:${i + 1}`);
        }
      }
    }

    assert.deepEqual(
      hits,
      [],
      `Found forbidden legacy GitHub handle in repo files:\n${hits.join("\n")}`,
    );
  });

  // (4) Zero unsafe calls (`open -a`, `bring_to_front`, `delivery_mode.*foreground`, `pbcopy`) in `src/`
  it("(4) zero unsafe focus-stealing or clipboard calls in src/ (and bin/)", () => {
    const codeDirs = [path.join(REPO_ROOT, "src"), path.join(REPO_ROOT, "bin")];
    const sourceFiles = codeDirs.flatMap((dir) =>
      walkFiles(dir, {
        filter: (_full, rel) => /\.(?:ts|mts|cts|js|mjs|cjs)$/.test(rel),
      }),
    );

    assert.ok(sourceFiles.length > 0, "src/ must contain TypeScript source files");

    const violations: string[] = [];

    const DIRECT_OPEN_APP_EXEC_RE =
      /\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(\s*["'`]open["'`]/i;
    const DIRECT_PBCOPY_EXEC_RE =
      /\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(\s*["'`]pbcopy["'`]/i;
    const OPEN_MINUS_A_RE = /\bopen\s+-[ab]\b/i;
    const BRING_TO_FRONT_RE = /\bbring_to_front\b/i;
    const BRING_TO_FRONT_ACTIVE_RE =
      /(?:\bbring_to_front\s*\(|["']?bring_to_front["']?\s*:\s*true\b|\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|runTool|callTool|invokeTool)\s*\([^)]*bring_to_front)/i;
    const DELIVERY_MODE_FOREGROUND_LINE_RE = /delivery_?mode.*foreground/i;
    const DELIVERY_MODE_FOREGROUND_MULTILINE_RE =
      /["']?delivery_?mode["']?\s*[:=]\s*["']foreground["']/i;
    const PBCOPY_RE = /\bpbcopy\b/i;
    const PBCOPY_ACTIVE_RE =
      /\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\([^)]*\bpbcopy\b/i;

    for (const filePath of sourceFiles) {
      const rel = path.relative(REPO_ROOT, filePath).replace(/\\/g, "/");
      const raw = fs.readFileSync(filePath, "utf8");
      const stripped = stripCommentsPreservingLines(raw);
      const lines = stripped.split(/\r?\n/);

      if (DELIVERY_MODE_FOREGROUND_MULTILINE_RE.test(stripped)) {
        violations.push(`${rel}: forbidden delivery_mode="foreground" assignment`);
      }
      if (DIRECT_OPEN_APP_EXEC_RE.test(stripped)) {
        violations.push(`${rel}: forbidden subprocess invocation of "open"`);
      }
      if (DIRECT_PBCOPY_EXEC_RE.test(stripped)) {
        violations.push(`${rel}: forbidden subprocess invocation of "pbcopy"`);
      }

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        const lineNo = i + 1;

        if (DIRECT_OPEN_APP_EXEC_RE.test(line)) {
          violations.push(`${rel}:${lineNo}: forbidden subprocess call to "open"`);
        }

        if (OPEN_MINUS_A_RE.test(line) && !isInsideSecurityBlocklistOrGuard(lines, i)) {
          violations.push(`${rel}:${lineNo}: forbidden "open -a/-b" usage: ${line.trim()}`);
        }

        if (DELIVERY_MODE_FOREGROUND_LINE_RE.test(line)) {
          violations.push(
            `${rel}:${lineNo}: forbidden delivery_mode foreground pattern: ${line.trim()}`,
          );
        }

        if (BRING_TO_FRONT_RE.test(line)) {
          if (
            BRING_TO_FRONT_ACTIVE_RE.test(line) ||
            !isInsideSecurityBlocklistOrGuard(lines, i)
          ) {
            violations.push(
              `${rel}:${lineNo}: unsafe bring_to_front outside declarative blocklist: ${line.trim()}`,
            );
          }
        }

        if (PBCOPY_RE.test(line)) {
          if (PBCOPY_ACTIVE_RE.test(line) || !isInsideSecurityBlocklistOrGuard(lines, i)) {
            violations.push(
              `${rel}:${lineNo}: unsafe pbcopy outside declarative blocklist: ${line.trim()}`,
            );
          }
        }
      }
    }

    assert.deepEqual(
      violations,
      [],
      `Found unsafe focus-stealing or clipboard calls in source:\n${violations.join("\n")}`,
    );
  });

  // (5) Zero reads of `sand-secrets.json` in `src/`
  it("(5) zero reads of sand-secrets.json in src/ (and secret blacklist is enforced)", () => {
    const codeDirs = [path.join(REPO_ROOT, "src"), path.join(REPO_ROOT, "bin")];
    const sourceFiles = codeDirs.flatMap((dir) =>
      walkFiles(dir, {
        filter: (_full, rel) => /\.(?:ts|mts|cts|js|mjs|cjs)$/.test(rel),
      }),
    );

    assert.ok(sourceFiles.length > 0, "src/ must contain TypeScript source files");

    const violations: string[] = [];
    const FS_READ_SECRET_RE =
      /\b(?:readFile|readFileSync|open|openSync|createReadStream|promises\.readFile|promises\.open|stat|statSync|access|accessSync)\s*\([\s\S]{0,180}sand-secrets\.json/i;
    const SAND_SECRETS_RE = /sand-secrets\.json/i;

    for (const filePath of sourceFiles) {
      const rel = path.relative(REPO_ROOT, filePath).replace(/\\/g, "/");
      const raw = fs.readFileSync(filePath, "utf8");
      const stripped = stripCommentsPreservingLines(raw);
      const lines = stripped.split(/\r?\n/);

      if (FS_READ_SECRET_RE.test(stripped)) {
        violations.push(`${rel}: forbidden filesystem read/open referencing sand-secrets.json`);
      }

      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        if (!SAND_SECRETS_RE.test(line)) {
          continue;
        }
        // Only allowed inside declarative security blacklists, guard comparisons, or prompt-injection regexes
        if (!isInsideSecurityBlocklistOrGuard(lines, i)) {
          violations.push(
            `${rel}:${i + 1}: reference to sand-secrets.json outside security blacklist/detector: ${line.trim()}`,
          );
        }
      }
    }

    assert.deepEqual(
      violations,
      [],
      `Found unauthorized sand-secrets.json reads/references:\n${violations.join("\n")}`,
    );

    // Positive guardrail check: config.ts must actively blacklist sand-secrets.json
    const configPath = path.join(REPO_ROOT, "src", "core", "config.ts");
    assert.equal(fs.existsSync(configPath), true, "src/core/config.ts must exist");
    const configSrc = fs.readFileSync(configPath, "utf8");
    assert.match(
      configSrc,
      /FORBIDDEN_SECRET_BASENAMES[\s\S]*sand-secrets\.json/,
      "src/core/config.ts must include sand-secrets.json in FORBIDDEN_SECRET_BASENAMES",
    );
    assert.match(
      configSrc,
      /export\s+function\s+isForbiddenSecretPath/,
      "src/core/config.ts must export isForbiddenSecretPath()",
    );
  });

  // (6) `assets/demo.svg` is valid XML with zero `<script>` tags and zero external `http(s)://` resource loads
  it("(6) assets/demo.svg is well-formed XML with zero <script> tags and zero external http(s):// loads", () => {
    const svgPath = path.join(REPO_ROOT, "assets", "demo.svg");
    assert.equal(fs.existsSync(svgPath), true, "assets/demo.svg must exist");

    const svgText = fs.readFileSync(svgPath, "utf8");
    assert.ok(svgText.trim().length > 1000, "assets/demo.svg must be a substantial SVG file");

    // Validate full XML well-formedness
    const parsed = validateWellFormedXml(svgText);
    assert.equal(parsed.rootTag, "svg", "assets/demo.svg root element must be <svg>");

    const rootEl = parsed.elements[0];
    assert.equal(
      rootEl.attributes.xmlns,
      "http://www.w3.org/2000/svg",
      "root <svg> must declare xmlns=\"http://www.w3.org/2000/svg\"",
    );
    assert.ok(rootEl.attributes.viewBox, "root <svg> must declare a viewBox");

    // Zero <script> tags, zero <foreignObject>, zero inline event handlers, zero javascript: URIs
    assert.doesNotMatch(svgText, /<\s*\/?\s*script\b/i, "assets/demo.svg must contain zero <script> tags");
    assert.doesNotMatch(svgText, /javascript\s*:/i, "assets/demo.svg must contain zero javascript: URIs");
    assert.doesNotMatch(svgText, /@import\b/i, "assets/demo.svg must not use CSS @import");
    assert.doesNotMatch(
      svgText,
      /url\(\s*["']?\s*https?:\/\//i,
      "assets/demo.svg must not load external CSS url(http...)",
    );

    const ALLOWED_XMLNS_URIS: Record<string, string> = {
      xmlns: "http://www.w3.org/2000/svg",
      "xmlns:xlink": "http://www.w3.org/1999/xlink",
    };

    for (const el of parsed.elements) {
      assert.notEqual(
        el.tag.toLowerCase(),
        "script",
        "Parsed SVG must not contain any <script> element",
      );
      assert.notEqual(
        el.tag.toLowerCase(),
        "foreignobject",
        "Parsed SVG must not contain <foreignObject> elements",
      );

      for (const [attrName, attrVal] of Object.entries(el.attributes)) {
        assert.doesNotMatch(
          attrName,
          /^on[a-z]+$/i,
          `SVG element <${el.tag}> must not contain inline event handler "${attrName}"`,
        );

        if (/https?:\/\//i.test(attrVal)) {
          const allowedUri = ALLOWED_XMLNS_URIS[attrName];
          assert.equal(
            attrVal,
            allowedUri,
            `Forbidden external URL in <${el.tag} ${attrName}="${attrVal}">`,
          );
        }
      }
    }

    // Double-check raw text after stripping strictly the W3C xmlns declarations
    const withoutXmlns = svgText
      .replace(/xmlns="http:\/\/www\.w3\.org\/2000\/svg"/g, "")
      .replace(/xmlns:xlink="http:\/\/www\.w3\.org\/1999\/xlink"/g, "");
    assert.doesNotMatch(
      withoutXmlns,
      /https?:\/\//i,
      "assets/demo.svg must contain zero external http(s):// URLs outside W3C xmlns declarations",
    );
  });

  // (7) `server.json`, `plugins/**/*.json`, `examples/*.json` parse validly
  it("(7) server.json, plugins/**/*.json, and examples/*.json parse cleanly", () => {
    const serverJsonPath = path.join(REPO_ROOT, "server.json");
    assert.equal(fs.existsSync(serverJsonPath), true, "server.json must exist");
    const serverManifest = JSON.parse(
      fs.readFileSync(serverJsonPath, "utf8"),
    ) as Record<string, unknown>;
    assert.equal(
      serverManifest.name,
      "io.github.euanformoney/grokbot-link",
      "server.json name must be io.github.euanformoney/grokbot-link",
    );
    assert.ok(Array.isArray(serverManifest.packages) && serverManifest.packages.length > 0);
    assert.match(
      JSON.stringify(serverManifest),
      /Apache-2\.0/,
      "server.json must declare Apache-2.0 license metadata",
    );

    // Discover ALL JSON files under plugins/ (including hidden dirs like .claude-plugin and dotfiles like .mcp.json)
    const pluginJsonFiles = walkFiles(path.join(REPO_ROOT, "plugins"), {
      filter: (fullPath) => fullPath.endsWith(".json"),
    });
    assert.ok(
      pluginJsonFiles.length >= 4,
      `Expected at least 4 plugin JSON files under plugins/, found ${pluginJsonFiles.length}`,
    );

    const requiredPluginJsons = [
      "plugins/claude-code/.claude-plugin/plugin.json",
      "plugins/claude-code/.mcp.json",
      "plugins/codex/plugin.json",
      "plugins/cursor/mcp.json",
    ];
    for (const rel of requiredPluginJsons) {
      assert.equal(
        fs.existsSync(path.join(REPO_ROOT, rel)),
        true,
        `Required plugin manifest missing: ${rel}`,
      );
    }

    for (const filePath of pluginJsonFiles) {
      const rel = path.relative(REPO_ROOT, filePath).replace(/\\/g, "/");
      let parsed: unknown;
      assert.doesNotThrow(() => {
        parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
      }, `Invalid JSON in ${rel}`);
      assert.equal(
        typeof parsed === "object" && parsed !== null && !Array.isArray(parsed),
        true,
        `${rel} must parse to a JSON object`,
      );
      const obj = parsed as Record<string, unknown>;
      if (typeof obj.license === "string") {
        assert.equal(obj.license, "Apache-2.0", `${rel} license must be Apache-2.0`);
      }
    }

    // Discover ALL JSON files under examples/
    const exampleJsonFiles = walkFiles(path.join(REPO_ROOT, "examples"), {
      filter: (fullPath) => fullPath.endsWith(".json"),
    });
    assert.ok(
      exampleJsonFiles.length >= 1,
      "Expected at least 1 example JSON file under examples/",
    );
    assert.equal(
      fs.existsSync(path.join(REPO_ROOT, "examples", "webhooks.example.json")),
      true,
      "examples/webhooks.example.json must exist",
    );

    for (const filePath of exampleJsonFiles) {
      const rel = path.relative(REPO_ROOT, filePath).replace(/\\/g, "/");
      let parsed: unknown;
      assert.doesNotThrow(() => {
        parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
      }, `Invalid JSON in ${rel}`);
      assert.equal(
        typeof parsed === "object" && parsed !== null && !Array.isArray(parsed),
        true,
        `${rel} must parse to a JSON object`,
      );
    }
  });

  // (8) `README.md`, `README.zh-CN.md`, `llms.txt`, `llms-install.md` exist and pass feature-first SEO/GEO structural assertions
  it("(8) README.md, README.zh-CN.md, llms.txt, and llms-install.md pass feature-first SEO/GEO structural assertions", () => {
    const readmePath = path.join(REPO_ROOT, "README.md");
    const readmeZhPath = path.join(REPO_ROOT, "README.zh-CN.md");
    const migrationPath = path.join(REPO_ROOT, "docs", "MIGRATION.md");
    const llmsTxtPath = path.join(REPO_ROOT, "llms.txt");
    const llmsInstallPath = path.join(REPO_ROOT, "llms-install.md");

    assert.equal(fs.existsSync(readmePath), true, "README.md must exist");
    assert.equal(fs.existsSync(readmeZhPath), true, "README.zh-CN.md must exist");
    assert.equal(fs.existsSync(migrationPath), true, "docs/MIGRATION.md must exist");
    assert.equal(fs.existsSync(llmsTxtPath), true, "llms.txt must exist");
    assert.equal(fs.existsSync(llmsInstallPath), true, "llms-install.md must exist");

    const readme = fs.readFileSync(readmePath, "utf8");
    const readmeZh = fs.readFileSync(readmeZhPath, "utf8");
    const migrationDoc = fs.readFileSync(migrationPath, "utf8");
    const llmsTxt = fs.readFileSync(llmsTxtPath, "utf8");
    const llmsInstall = fs.readFileSync(llmsInstallPath, "utf8");

    // --- Shared embedded assets must exist on disk ---
    for (const assetRel of ["assets/demo.svg", "assets/architecture.png"]) {
      assert.equal(
        fs.existsSync(path.join(REPO_ROOT, assetRel)),
        true,
        `Embedded README asset must exist on disk: ${assetRel}`,
      );
    }

    // --- README.md (English) SEO/GEO & feature-first hierarchy checks ---
    assert.match(readme, /^#\s+grokbot-link\b/m, "README.md must have an H1 heading for grokbot-link");
    assert.match(
      readme,
      /\[简体中文\]\((?:\.\/)?README\.zh-CN\.md\)/,
      "README.md must include a bilingual switcher linking to README.zh-CN.md",
    );
    assert.match(
      readme,
      /Model Context Protocol\s*\(MCP\)/i,
      "README.md must include full 'Model Context Protocol (MCP)' entity definition",
    );
    assert.match(readme, /assets\/demo\.svg/, "README.md must embed ./assets/demo.svg");
    assert.match(
      readme,
      /assets\/architecture\.png/,
      "README.md must embed ./assets/architecture.png",
    );

    // Feature-first hierarchy: Highlights -> Features & Capabilities -> Quick Start -> FAQ
    const enHighlightsMatch = /^##\s+Highlights\b[^\n]*/m.exec(readme);
    const enFeaturesMatch = /^##\s+Features\b[^\n]*/m.exec(readme);
    const enQuickStartMatch = /^##\s+[^\n]*Quick Start\b[^\n]*/im.exec(readme);
    const enFaqMatch = /^##\s+FAQ\b[^\n]*/m.exec(readme);

    assert.ok(enHighlightsMatch, "README.md must contain a '## Highlights' section");
    assert.ok(enFeaturesMatch, "README.md must contain a '## Features' section");
    assert.ok(enQuickStartMatch, "README.md must contain a Quick Start section");
    assert.ok(enFaqMatch, "README.md must contain a '## FAQ' section");
    assert.ok(
      enHighlightsMatch.index < enFeaturesMatch.index &&
        enFeaturesMatch.index < enQuickStartMatch.index &&
        enQuickStartMatch.index < enFaqMatch.index,
      "README.md must follow feature-first order: Highlights -> Features -> Quick Start -> FAQ",
    );

    // No bulky competitor comparison table cluttering README.md (comparisons live in docs/MIGRATION.md)
    assert.doesNotMatch(
      readme,
      /\|[^\n]*grokbot-link[^\n]*\|[^\n]*grokbot-bridge[^\n]*\|/i,
      "README.md must not include a bulky competitor comparison table (keep comparisons in docs/MIGRATION.md)",
    );

    // Bearer crsr_ anti-401 guide
    assert.match(
      readme,
      /Bearer\s+crsr_/i,
      "README.md must document 'Bearer crsr_' Routine Webhook authentication",
    );
    assert.match(
      readme,
      /401/,
      "README.md must include anti-401 Routine Webhook troubleshooting guidance",
    );
    assert.match(
      readme,
      /api2\.cursor\.sh\/automations\/webhook/i,
      "README.md must document exact api2.cursor.sh/automations/webhook endpoint",
    );
    assert.match(
      readme,
      /whsec_/,
      "README.md must contrast Bearer crsr_ against whsec_ Enterprise Inference Hooks",
    );

    // FAQ section with multiple natural-language H3 questions
    const enFaqBody = readme.slice(enFaqMatch.index);
    const enFaqQuestions = enFaqBody.match(/^###\s+[^\n]+\?\s*$/gm) ?? [];
    assert.ok(
      enFaqQuestions.length >= 4,
      `README.md FAQ section must include at least 4 '### ...?' questions (found ${enFaqQuestions.length})`,
    );

    // Apache-2.0 license consistency (not MIT)
    assert.match(readme, /Apache-2\.0/, "README.md must declare Apache-2.0 license");
    assert.doesNotMatch(
      readme,
      /License:\s*MIT\b|\bMIT License\b/i,
      "README.md must not claim MIT License",
    );

    // --- README.zh-CN.md (Simplified Chinese) feature-first & parity checks ---
    assert.match(
      readmeZh,
      /^#\s+grokbot-link\b/m,
      "README.zh-CN.md must have an H1 heading for grokbot-link",
    );
    assert.match(
      readmeZh,
      /\[English\]\((?:\.\/)?README\.md\)/,
      "README.zh-CN.md must include a bilingual switcher linking to README.md",
    );
    assert.match(readmeZh, /assets\/demo\.svg/, "README.zh-CN.md must embed ./assets/demo.svg");
    assert.match(
      readmeZh,
      /assets\/architecture\.png/,
      "README.zh-CN.md must embed ./assets/architecture.png",
    );

    const zhHighlightsMatch = /^##\s+核心优势[^\n]*/m.exec(readmeZh);
    const zhFeaturesMatch = /^##\s+核心功能[^\n]*/m.exec(readmeZh);
    const zhQuickStartMatch = /^##\s+[^\n]*快速上手[^\n]*/m.exec(readmeZh);
    const zhFaqMatch = /^##\s+常见问题[^\n]*/m.exec(readmeZh);

    assert.ok(zhHighlightsMatch, "README.zh-CN.md must contain a '## 核心优势' section");
    assert.ok(zhFeaturesMatch, "README.zh-CN.md must contain a '## 核心功能' section");
    assert.ok(zhQuickStartMatch, "README.zh-CN.md must contain a Quick Start ('快速上手') section");
    assert.ok(zhFaqMatch, "README.zh-CN.md must contain a '## 常见问题' FAQ section");
    assert.ok(
      zhHighlightsMatch.index < zhFeaturesMatch.index &&
        zhFeaturesMatch.index < zhQuickStartMatch.index &&
        zhQuickStartMatch.index < zhFaqMatch.index,
      "README.zh-CN.md must follow feature-first order: 核心优势 -> 核心功能 -> 快速上手 -> 常见问题",
    );

    assert.doesNotMatch(
      readmeZh,
      /\|[^\n]*grokbot-link[^\n]*\|[^\n]*grokbot-bridge[^\n]*\|/i,
      "README.zh-CN.md must not include a bulky competitor comparison table (keep comparisons in docs/MIGRATION.md)",
    );

    assert.match(
      readmeZh,
      /Bearer\s+crsr_/i,
      "README.zh-CN.md must document 'Bearer crsr_' Routine Webhook authentication",
    );
    assert.match(
      readmeZh,
      /401/,
      "README.zh-CN.md must include anti-401 Routine Webhook troubleshooting guidance",
    );
    assert.match(
      readmeZh,
      /api2\.cursor\.sh\/automations\/webhook/i,
      "README.zh-CN.md must document exact api2.cursor.sh/automations/webhook endpoint",
    );
    assert.match(
      readmeZh,
      /whsec_/,
      "README.zh-CN.md must contrast Bearer crsr_ against whsec_ Enterprise Inference Hooks",
    );

    const zhFaqBody = readmeZh.slice(zhFaqMatch.index);
    const zhFaqQuestions = zhFaqBody.match(/^###\s+[^\n]+[？?]\s*$/gm) ?? [];
    assert.ok(
      zhFaqQuestions.length >= 4,
      `README.zh-CN.md FAQ section must include at least 4 '### ...？' questions (found ${zhFaqQuestions.length})`,
    );

    assert.match(readmeZh, /Apache-2\.0/, "README.zh-CN.md must declare Apache-2.0 license");
    assert.doesNotMatch(
      readmeZh,
      /License:\s*MIT\b|\bMIT License\b/i,
      "README.zh-CN.md must not claim MIT License",
    );

    // Discovery & doc links in BOTH READMEs must exist on disk (including docs/MIGRATION.md)
    for (const relDoc of [
      "llms.txt",
      "llms-install.md",
      "server.json",
      "docs/ARCHITECTURE.md",
      "docs/API.md",
      "docs/CLI.md",
      "docs/WEBHOOKS.md",
      "docs/SECURITY.md",
      "docs/MIGRATION.md",
    ]) {
      assert.ok(readme.includes(relDoc), `README.md must reference ${relDoc}`);
      assert.ok(readmeZh.includes(relDoc), `README.zh-CN.md must reference ${relDoc}`);
      assert.equal(
        fs.existsSync(path.join(REPO_ROOT, relDoc)),
        true,
        `File linked from READMEs must exist: ${relDoc}`,
      );
    }

    // Verify docs/MIGRATION.md retains the bridge migration comparison matrix
    assert.match(migrationDoc, /grokbot-bridge/i, "docs/MIGRATION.md must cover grokbot-bridge");
    assert.match(migrationDoc, /grok-bot-mcp/i, "docs/MIGRATION.md must cover grok-bot-mcp");
    assert.match(migrationDoc, /call-grokbot/i, "docs/MIGRATION.md must cover call-grokbot");

    // --- llms.txt GEO checks ---
    assert.match(llmsTxt, /^#\s+grokbot-link\b/m, "llms.txt must start with # grokbot-link");
    assert.match(llmsTxt, /^>\s+/m, "llms.txt must contain an llmstxt.org summary blockquote");
    assert.match(llmsTxt, /Apache-2\.0/, "llms.txt must declare Apache-2.0");
    assert.match(llmsTxt, /Bearer\s+crsr_/, "llms.txt must document Bearer crsr_ webhook auth");
    assert.match(llmsTxt, /euanformoney\/grokbot-link/, "llms.txt must reference euanformoney/grokbot-link");
    assert.match(llmsTxt, /llms-install\.md/, "llms.txt must link to llms-install.md");

    // --- llms-install.md agent install checks ---
    assert.match(llmsInstall, /Apache-2\.0/, "llms-install.md must declare Apache-2.0");
    assert.match(llmsInstall, /Bearer\s+crsr_/, "llms-install.md must document Bearer crsr_ webhook auth");
    assert.match(llmsInstall, /401/, "llms-install.md must warn about 401 on wrong webhook auth");
    assert.match(llmsInstall, /grokbot-link\s+doctor/, "llms-install.md must instruct running grokbot-link doctor");
    assert.match(llmsInstall, /Antigravity/i, "llms-install.md must cover Google Antigravity");
    assert.match(llmsInstall, /Claude Code/i, "llms-install.md must cover Claude Code");
    assert.match(llmsInstall, /Codex/i, "llms-install.md must cover OpenAI Codex");
    assert.match(llmsInstall, /Cursor/i, "llms-install.md must cover Cursor");
  });
});
