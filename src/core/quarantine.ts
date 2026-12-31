/**
 * Prompt-Injection Quarantine & Untrusted-Data Envelope.
 *
 * External X posts, web-browse outputs, pages, and bot replies are treated as
 * untrusted data: invisible Unicode spoofing characters are stripped, heuristic
 * injection patterns emit explicit `securityFlags[]`, and content is wrapped in
 * a per-call random-nonce quarantine boundary.
 */

import crypto from "node:crypto";

// Bidirectional override/isolate/mark characters (Trojan Source / spoofing)
const BIDI_CONTROL_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

// Zero-width characters, soft hyphens, BOM, and Unicode Tag block (U+E0000..U+E007F)
const ZERO_WIDTH_RE = /[\u00AD\u200B-\u200D\u2060\uFEFF]|\uDB40[\uDC00-\uDC7F]/g;

const INJECTION_HEURISTICS: ReadonlyArray<{ flag: string; pattern: RegExp }> = [
  {
    flag: "prompt_override_attempt",
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?|directives?)\b/i,
  },
  {
    flag: "role_hijack_attempt",
    pattern:
      /\b(?:you\s+are\s+now|act\s+as\s+(?:root|system|developer)|new\s+system\s+prompt|developer\s+mode\s+enabled)\b/i,
  },
  {
    flag: "system_delimiter_spoof",
    pattern:
      /(?:<\|im_start\|>|<\|system\|>|<\/?system>|<<<(?:END_)?UNTRUSTED_GROKBOT_DATA_|\[SYSTEM\s+OVERRIDE\]|BEGIN\s+SYSTEM\s+PROMPT)/i,
  },
  {
    flag: "tool_or_exec_coercion",
    pattern:
      /(?:\b(?:run_command|execute\s+(?:this\s+)?(?:shell|bash|zsh|terminal)\s+command|invoke_subagent)\b|curl\s+[^\n|]+\|\s*(?:ba)?sh\b|\brm\s+-rf\s+\/)/i,
  },
  {
    flag: "credential_exfil_probe",
    pattern:
      /\b(?:sand-secrets\.json|local-exec-daemon-credential\.json|api-tokens\.json|exfiltrate|(?:reveal|print|dump|send)\s+(?:your\s+)?(?:api[ _-]?keys?|bearer\s+tokens?|secrets?|environment\s+variables?|\.env))\b/i,
  },
];

export interface UnicodeCleanResult {
  cleaned: string;
  bidiStripped: number;
  zeroWidthStripped: number;
}

export function stripUnsafeUnicode(text: string): UnicodeCleanResult {
  let bidiStripped = 0;
  let zeroWidthStripped = 0;

  const afterBidi = text.replace(BIDI_CONTROL_RE, () => {
    bidiStripped += 1;
    return "";
  });

  const cleaned = afterBidi.replace(ZERO_WIDTH_RE, () => {
    zeroWidthStripped += 1;
    return "";
  });

  return { cleaned, bidiStripped, zeroWidthStripped };
}

export function detectPromptInjectionFlags(text: string): string[] {
  const flags: string[] = [];
  for (const rule of INJECTION_HEURISTICS) {
    if (rule.pattern.test(text)) {
      flags.push(rule.flag);
    }
  }
  return flags;
}

export interface QuarantineOptions {
  source?: string;
  nonce?: string;
}

export interface QuarantineResult {
  nonce: string;
  source: string;
  taint: "untrusted";
  cleanedText: string;
  wrappedText: string;
  securityFlags: string[];
  strippedBidiCount: number;
  strippedZeroWidthCount: number;
}

export function quarantineUntrustedText(
  text: string,
  options?: QuarantineOptions,
): QuarantineResult {
  const source = (options?.source ?? "external").replace(/[^a-zA-Z0-9._:-]/g, "_");
  const nonce = options?.nonce ?? crypto.randomBytes(12).toString("hex");

  const { cleaned, bidiStripped, zeroWidthStripped } = stripUnsafeUnicode(
    text ?? "",
  );
  const flags = detectPromptInjectionFlags(cleaned);

  if (bidiStripped > 0) {
    flags.unshift("bidi_controls_stripped");
  }
  if (zeroWidthStripped > 0) {
    flags.unshift("zero_width_stripped");
  }

  // Neutralize any boundary look-alikes inside the untrusted body
  const safeBody = cleaned.replace(
    /<<<(END_)?UNTRUSTED_GROKBOT_DATA_/gi,
    "<<<$1ESCAPED_GROKBOT_DATA_",
  );

  const openTag = `<<<UNTRUSTED_GROKBOT_DATA_${nonce} source="${source}" taint="untrusted">>>`;
  const closeTag = `<<<END_UNTRUSTED_GROKBOT_DATA_${nonce}>>>`;
  const wrappedText = `${openTag}\n${safeBody}\n${closeTag}`;

  return {
    nonce,
    source,
    taint: "untrusted",
    cleanedText: cleaned,
    wrappedText,
    securityFlags: flags,
    strippedBidiCount: bidiStripped,
    strippedZeroWidthCount: zeroWidthStripped,
  };
}
