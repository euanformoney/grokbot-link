/**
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

/**
 * Zero-dependency JSON Schema validator for `outputSchema` contracts,
 * structured JSON extraction from LLM replies, and single-retry repair
 * prompt construction.
 *
 * Supported JSON Schema keywords:
 * - `type` (`string` | `number` | `integer` | `boolean` | `object` | `array` | `null`, or union array)
 * - `required`
 * - `properties`
 * - `additionalProperties` (`boolean` | sub-schema)
 * - `items`
 * - `enum`
 * - `minimum` / `maximum` / `exclusiveMinimum` / `exclusiveMaximum`
 * - `minLength` / `maxLength`
 * - `minItems` / `maxItems`
 */

export const MAX_SCHEMA_REPAIR_RETRIES = 1;

export type JsonSchemaPrimitiveType =
  | "string"
  | "number"
  | "integer"
  | "boolean"
  | "object"
  | "array"
  | "null";

export interface JsonSchema {
  type?: JsonSchemaPrimitiveType | JsonSchemaPrimitiveType[];
  title?: string;
  description?: string;
  required?: string[];
  properties?: Record<string, JsonSchema>;
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema;
  enum?: unknown[];
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  [key: string]: unknown;
}

export interface SchemaValidationError {
  /** Precise JSONPath-style field location (e.g. "$", "$.items[2].score", "$[\"first-name\"]"). */
  path: string;
  /** Schema keyword that failed (e.g. "type", "required", "additionalProperties", "enum", "minimum"). */
  keyword: string;
  /** Human-readable explanation of the validation failure. */
  message: string;
  expected?: unknown;
  actual?: unknown;
}

export interface SchemaValidationOptions {
  /** Maximum number of errors to collect before stopping traversal (default: 50). */
  maxErrors?: number;
  /** Maximum recursion depth to guard against cyclic or deeply nested payloads (default: 32). */
  maxDepth?: number;
}

export interface SchemaValidationResult {
  valid: boolean;
  errors: SchemaValidationError[];
}

export interface JsonExtractionSuccess {
  ok: true;
  value: unknown;
  rawJson: string;
}

export interface JsonExtractionFailure {
  ok: false;
  error: SchemaValidationError;
}

export type JsonExtractionResult = JsonExtractionSuccess | JsonExtractionFailure;

export interface StructuredOutputValidationResult<T = unknown> {
  valid: boolean;
  parsed: boolean;
  value?: T;
  rawJson?: string;
  errors: SchemaValidationError[];
}

export interface RepairPromptOptions {
  schema: JsonSchema;
  rawOutput: string;
  errors: SchemaValidationError[];
  originalPrompt?: string;
  attempt?: number;
  maxRawOutputChars?: number;
}

export interface FlatSchemaCheckResult {
  flat: boolean;
  violations: SchemaValidationError[];
}

const IDENTIFIER_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const FORBIDDEN_FLAT_KEYWORDS = new Set([
  "$ref",
  "$defs",
  "definitions",
  "oneOf",
  "anyOf",
  "allOf",
  "const",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function formatPropertyPath(parentPath: string, key: string): string {
  if (IDENTIFIER_RE.test(key)) {
    return `${parentPath}.${key}`;
  }
  return `${parentPath}[${JSON.stringify(key)}]`;
}

function formatIndexPath(parentPath: string, index: number): string {
  return `${parentPath}[${index}]`;
}

function describeActualType(value: unknown): JsonSchemaPrimitiveType | "nan" | "undefined" {
  if (value === null) return "null";
  if (value === undefined) return "undefined";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "nan";
    return Number.isInteger(value) ? "integer" : "number";
  }
  if (typeof value === "string") return "string";
  if (typeof value === "boolean") return "boolean";
  return "object";
}

function matchesSingleType(value: unknown, expected: JsonSchemaPrimitiveType): boolean {
  switch (expected) {
    case "null":
      return value === null;
    case "boolean":
      return typeof value === "boolean";
    case "string":
      return typeof value === "string";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "array":
      return Array.isArray(value);
    case "object":
      return isPlainObject(value);
    default:
      return false;
  }
}

function matchesSchemaType(
  value: unknown,
  expected: JsonSchemaPrimitiveType | JsonSchemaPrimitiveType[],
): boolean {
  if (Array.isArray(expected)) {
    return expected.some((t) => matchesSingleType(value, t));
  }
  return matchesSingleType(value, expected);
}

function deepEqual(a: unknown, b: unknown, depth = 0): boolean {
  if (depth > 32) return false;
  if (a === b) return true;
  if (typeof a === "number" && typeof b === "number" && Number.isNaN(a) && Number.isNaN(b)) {
    return true;
  }
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqual(a[i], b[i], depth + 1)) return false;
    }
    return true;
  }
  const aObj = a as Record<string, unknown>;
  const bObj = b as Record<string, unknown>;
  const aKeys = Object.keys(aObj);
  const bKeys = Object.keys(bObj);
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    if (!Object.prototype.hasOwnProperty.call(bObj, key)) return false;
    if (!deepEqual(aObj[key], bObj[key], depth + 1)) return false;
  }
  return true;
}

function unicodeCodePointLength(str: string): number {
  let count = 0;
  for (const _cp of str) {
    count += 1;
  }
  return count;
}

function validateNode(
  value: unknown,
  schema: JsonSchema,
  path: string,
  errors: SchemaValidationError[],
  maxErrors: number,
  depth: number,
  maxDepth: number,
): void {
  if (errors.length >= maxErrors) return;
  if (depth > maxDepth) {
    errors.push({
      path,
      keyword: "maxDepth",
      message: `Maximum validation depth (${maxDepth}) exceeded`,
    });
    return;
  }
  if (!isPlainObject(schema)) {
    errors.push({
      path,
      keyword: "schema",
      message: "Invalid schema node: expected a JSON Schema object",
    });
    return;
  }

  // 1. type check
  if (schema.type !== undefined) {
    if (!matchesSchemaType(value, schema.type)) {
      const expectedStr = Array.isArray(schema.type) ? schema.type.join(" | ") : schema.type;
      const actualType = describeActualType(value);
      errors.push({
        path,
        keyword: "type",
        message: `Expected type ${expectedStr}, received ${actualType}`,
        expected: schema.type,
        actual: actualType,
      });
      // Do not cascade irrelevant keyword errors once the fundamental type mismatches.
      return;
    }
  }

  // 2. enum check
  if (Array.isArray(schema.enum)) {
    const matched = schema.enum.some((candidate) => deepEqual(value, candidate));
    if (!matched) {
      errors.push({
        path,
        keyword: "enum",
        message: `Value must be one of ${JSON.stringify(schema.enum)}`,
        expected: schema.enum,
        actual: value,
      });
    }
  }

  // 3. string constraints: minLength / maxLength
  if (typeof value === "string") {
    const len = unicodeCodePointLength(value);
    if (typeof schema.minLength === "number" && len < schema.minLength) {
      errors.push({
        path,
        keyword: "minLength",
        message: `String length ${len} is less than minimum ${schema.minLength}`,
        expected: schema.minLength,
        actual: len,
      });
    }
    if (typeof schema.maxLength === "number" && len > schema.maxLength) {
      errors.push({
        path,
        keyword: "maxLength",
        message: `String length ${len} exceeds maximum ${schema.maxLength}`,
        expected: schema.maxLength,
        actual: len,
      });
    }
  }

  // 4. number constraints: minimum / maximum / exclusiveMinimum / exclusiveMaximum
  if (typeof value === "number" && Number.isFinite(value)) {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      errors.push({
        path,
        keyword: "minimum",
        message: `Value ${value} is less than minimum ${schema.minimum}`,
        expected: schema.minimum,
        actual: value,
      });
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      errors.push({
        path,
        keyword: "maximum",
        message: `Value ${value} exceeds maximum ${schema.maximum}`,
        expected: schema.maximum,
        actual: value,
      });
    }
    if (typeof schema.exclusiveMinimum === "number" && value <= schema.exclusiveMinimum) {
      errors.push({
        path,
        keyword: "exclusiveMinimum",
        message: `Value ${value} must be strictly greater than ${schema.exclusiveMinimum}`,
        expected: schema.exclusiveMinimum,
        actual: value,
      });
    }
    if (typeof schema.exclusiveMaximum === "number" && value >= schema.exclusiveMaximum) {
      errors.push({
        path,
        keyword: "exclusiveMaximum",
        message: `Value ${value} must be strictly less than ${schema.exclusiveMaximum}`,
        expected: schema.exclusiveMaximum,
        actual: value,
      });
    }
  }

  // 5. array constraints: items / minItems / maxItems
  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      errors.push({
        path,
        keyword: "minItems",
        message: `Array length ${value.length} is less than minimum ${schema.minItems}`,
        expected: schema.minItems,
        actual: value.length,
      });
    }
    if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
      errors.push({
        path,
        keyword: "maxItems",
        message: `Array length ${value.length} exceeds maximum ${schema.maxItems}`,
        expected: schema.maxItems,
        actual: value.length,
      });
    }
    if (schema.items && isPlainObject(schema.items)) {
      for (let i = 0; i < value.length; i += 1) {
        if (errors.length >= maxErrors) break;
        validateNode(
          value[i],
          schema.items,
          formatIndexPath(path, i),
          errors,
          maxErrors,
          depth + 1,
          maxDepth,
        );
      }
    }
  }

  // 6. object constraints: required / properties / additionalProperties
  if (isPlainObject(value)) {
    const props = isPlainObject(schema.properties) ? schema.properties : undefined;

    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (errors.length >= maxErrors) break;
        if (!Object.prototype.hasOwnProperty.call(value, reqKey) || value[reqKey] === undefined) {
          errors.push({
            path: formatPropertyPath(path, reqKey),
            keyword: "required",
            message: `Missing required property "${reqKey}"`,
            expected: reqKey,
          });
        }
      }
    }

    const keys = Object.keys(value);
    for (const key of keys) {
      if (errors.length >= maxErrors) break;
      const childPath = formatPropertyPath(path, key);
      const childVal = value[key];

      if (props && Object.prototype.hasOwnProperty.call(props, key)) {
        const propSchema = props[key];
        if (propSchema !== undefined) {
          validateNode(childVal, propSchema, childPath, errors, maxErrors, depth + 1, maxDepth);
        }
      } else if (schema.additionalProperties === false) {
        errors.push({
          path: childPath,
          keyword: "additionalProperties",
          message: `Additional property "${key}" is not allowed`,
          expected: false,
          actual: key,
        });
      } else if (isPlainObject(schema.additionalProperties)) {
        validateNode(
          childVal,
          schema.additionalProperties,
          childPath,
          errors,
          maxErrors,
          depth + 1,
          maxDepth,
        );
      }
    }
  }
}

/**
 * Validate a parsed JavaScript value against a JSON Schema.
 * Returns `{ valid, errors }` with precise JSONPath-style field paths.
 */
export function validateAgainstSchema(
  value: unknown,
  schema: JsonSchema,
  options?: SchemaValidationOptions,
): SchemaValidationResult {
  const maxErrors = Math.max(1, options?.maxErrors ?? 50);
  const maxDepth = Math.max(1, options?.maxDepth ?? 32);
  const errors: SchemaValidationError[] = [];
  validateNode(value, schema, "$", errors, maxErrors, 0, maxDepth);
  return {
    valid: errors.length === 0,
    errors,
  };
}

/** Alias for `validateAgainstSchema`. */
export const validateJsonSchema = validateAgainstSchema;

/**
 * Check whether a schema obeys the strict flat-schema portability rule
 * (zero `$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `const`).
 */
export function isFlatJsonSchema(schema: unknown, maxDepth = 32): FlatSchemaCheckResult {
  const violations: SchemaValidationError[] = [];

  const visit = (node: unknown, path: string, depth: number): void => {
    if (depth > maxDepth || !isPlainObject(node)) return;
    for (const key of Object.keys(node)) {
      if (FORBIDDEN_FLAT_KEYWORDS.has(key)) {
        violations.push({
          path: formatPropertyPath(path, key),
          keyword: key,
          message: `Forbidden non-flat JSON Schema keyword "${key}"`,
        });
      }
    }
    if (isPlainObject(node.properties)) {
      for (const [propName, propSchema] of Object.entries(node.properties)) {
        visit(propSchema, formatPropertyPath(`${path}.properties`, propName), depth + 1);
      }
    }
    if (isPlainObject(node.items)) {
      visit(node.items, `${path}.items`, depth + 1);
    }
    if (isPlainObject(node.additionalProperties)) {
      visit(node.additionalProperties, `${path}.additionalProperties`, depth + 1);
    }
  };

  visit(schema, "$", 0);
  return {
    flat: violations.length === 0,
    violations,
  };
}

/**
 * Extract balanced JSON object or array text from a larger prose reply.
 */
function findBalancedJsonCandidate(text: string): string | null {
  for (let start = 0; start < text.length; start += 1) {
    const ch = text[start];
    if (ch !== "{" && ch !== "[") continue;
    const open = ch;
    const close = ch === "{" ? "}" : "]";
    let depth = 0;
    let inString = false;
    let escaped = false;

    for (let i = start; i < text.length; i += 1) {
      const c = text[i];
      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (c === "\\") {
          escaped = true;
        } else if (c === '"') {
          inString = false;
        }
        continue;
      }
      if (c === '"') {
        inString = true;
      } else if (c === open) {
        depth += 1;
      } else if (c === close) {
        depth -= 1;
        if (depth === 0) {
          const candidate = text.slice(start, i + 1);
          try {
            JSON.parse(candidate);
            return candidate;
          } catch {
            // Try next opening brace/bracket
            break;
          }
        }
      }
    }
  }
  return null;
}

/**
 * Extract and parse JSON from raw model output (handles direct JSON,
 * markdown ```json fences, or prose-wrapped JSON payloads).
 */
export function extractJsonFromText(rawText: string): JsonExtractionResult {
  const trimmed = rawText.trim();
  if (trimmed === "") {
    return {
      ok: false,
      error: {
        path: "$",
        keyword: "json",
        message: "Output is empty; expected a valid JSON value",
      },
    };
  }

  // 1. Direct JSON parse
  try {
    return { ok: true, value: JSON.parse(trimmed), rawJson: trimmed };
  } catch {
    // Fall through to markdown fence / balanced extraction
  }

  // 2. Markdown fenced code block (```json ... ``` or ``` ... ```)
  const fenceRegex = /```(?:json|JSON)?\s*\r?\n?([\s\S]*?)```/g;
  let match: RegExpExecArray | null;
  while ((match = fenceRegex.exec(trimmed)) !== null) {
    const inner = match[1]?.trim() ?? "";
    if (inner === "") continue;
    try {
      return { ok: true, value: JSON.parse(inner), rawJson: inner };
    } catch {
      // Keep scanning other code blocks
    }
  }

  // 3. Balanced outermost JSON object/array embedded in prose
  const balanced = findBalancedJsonCandidate(trimmed);
  if (balanced !== null) {
    return { ok: true, value: JSON.parse(balanced), rawJson: balanced };
  }

  return {
    ok: false,
    error: {
      path: "$",
      keyword: "json",
      message: "Output does not contain valid JSON",
    },
  };
}

/**
 * Validate raw LLM text output (or an already-parsed value) against `outputSchema`.
 */
export function validateStructuredOutput<T = unknown>(
  rawOutput: unknown,
  schema: JsonSchema,
  options?: SchemaValidationOptions,
): StructuredOutputValidationResult<T> {
  if (typeof rawOutput === "string") {
    const extracted = extractJsonFromText(rawOutput);
    if (!extracted.ok) {
      // If the schema specifically expects a plain string, allow validating the raw string directly.
      const expectsString =
        schema.type === "string" ||
        (Array.isArray(schema.type) && schema.type.includes("string"));
      if (expectsString) {
        const directCheck = validateAgainstSchema(rawOutput, schema, options);
        return {
          valid: directCheck.valid,
          parsed: true,
          value: rawOutput as T,
          errors: directCheck.errors,
        };
      }
      return {
        valid: false,
        parsed: false,
        errors: [extracted.error],
      };
    }

    const check = validateAgainstSchema(extracted.value, schema, options);
    return {
      valid: check.valid,
      parsed: true,
      value: extracted.value as T,
      rawJson: extracted.rawJson,
      errors: check.errors,
    };
  }

  const check = validateAgainstSchema(rawOutput, schema, options);
  return {
    valid: check.valid,
    parsed: true,
    value: rawOutput as T,
    errors: check.errors,
  };
}

/**
 * Format validation errors into concise, deterministic bullet lines.
 */
export function formatSchemaErrors(errors: SchemaValidationError[]): string {
  if (errors.length === 0) return "(no schema errors)";
  return errors
    .map((err) => `- ${err.path} [${err.keyword}]: ${err.message}`)
    .join("\n");
}

/**
 * Build a low-cost, single-retry deterministic repair prompt when structured
 * output fails `outputSchema` validation.
 *
 * Callers MUST cap automated repair retries at `MAX_SCHEMA_REPAIR_RETRIES` (1)
 * to avoid burning shared Grok Bot weekly quota on unrecoverable failures.
 */
export function buildRepairPrompt(options: RepairPromptOptions): string {
  const attempt = options.attempt ?? 1;
  const maxRaw = Math.max(200, options.maxRawOutputChars ?? 4000);
  const rawTrimmed = options.rawOutput.trim();
  const excerpt =
    rawTrimmed.length > maxRaw
      ? `${rawTrimmed.slice(0, maxRaw)}\n...[truncated ${rawTrimmed.length - maxRaw} chars]`
      : rawTrimmed;

  const schemaJson = JSON.stringify(options.schema, null, 2);
  const errorLines = formatSchemaErrors(options.errors);

  const sections: string[] = [
    `Your previous response did not match the required JSON Schema (repair attempt ${attempt}/${MAX_SCHEMA_REPAIR_RETRIES}).`,
    "",
    "Validation errors:",
    errorLines,
    "",
    "Required JSON Schema:",
    schemaJson,
    "",
    "Previous invalid output:",
    excerpt || "(empty)",
  ];

  if (options.originalPrompt && options.originalPrompt.trim() !== "") {
    const promptTrimmed = options.originalPrompt.trim();
    const promptExcerpt =
      promptTrimmed.length > 1000
        ? `${promptTrimmed.slice(0, 1000)}...`
        : promptTrimmed;
    sections.push("", "Original task context:", promptExcerpt);
  }

  sections.push(
    "",
    "Instructions:",
    "1. Fix every listed validation error while preserving accurate content.",
    "2. Return ONLY raw valid JSON conforming strictly to the schema above.",
    "3. Do NOT include markdown code fences, prose explanations, or extra keys disallowed by the schema.",
  );

  return sections.join("\n");
}
