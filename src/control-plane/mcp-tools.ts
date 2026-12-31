/**
 * Copyright 2026 euanformoney
 * SPDX-License-Identifier: Apache-2.0
 *
 * Canonical MCP 2025-03-26 flat-schema tool registry and resource catalog
 * for the grokbot-link Unified Local Control Plane.
 *
 * Schema portability invariant:
 * Every registered tool inputSchema is strictly flat JSON Schema — ZERO
 * `$ref`, `$defs`, `oneOf`, `anyOf`, `allOf`, or `const` anywhere in the tree —
 * so Antigravity (Gemini), Claude Code, OpenAI Codex, and Cursor accept every
 * tool without schema rejection.
 */

export const MCP_PROTOCOL_VERSION = "2025-03-26" as const;

export const FORBIDDEN_SCHEMA_KEYWORDS = [
  "$ref",
  "$defs",
  "oneOf",
  "anyOf",
  "allOf",
  "const",
] as const;

export type McpToolScope =
  | "read"
  | "message"
  | "event:ingest"
  | "memory:read"
  | "memory:write"
  | "card:respond"
  | "approval"
  | "team:manage";

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface FlatJsonSchemaProperty {
  type?: "string" | "number" | "integer" | "boolean" | "object" | "array";
  description?: string;
  enum?: readonly string[];
  items?: FlatJsonSchemaProperty;
  properties?: Readonly<Record<string, FlatJsonSchemaProperty>>;
  required?: readonly string[];
  additionalProperties?: boolean;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
}

export interface FlatJsonSchema {
  type: "object";
  properties: Readonly<Record<string, FlatJsonSchemaProperty>>;
  required?: readonly string[];
  additionalProperties: false;
}

export type McpToolName =
  // Category 1: 12 DS-Bot 1:1 parity tools
  | "grokbot_list_bots"
  | "grokbot_list_groups"
  | "grokbot_send_to_bot"
  | "grokbot_send_to_group"
  | "grokbot_get_run"
  | "grokbot_respond_run"
  | "grokbot_cancel_run"
  | "grokbot_read_history"
  | "grokbot_read_file"
  | "grokbot_read_memory"
  | "grokbot_write_memory"
  | "grokbot_emit_event"
  // Category 2: 11 Grok Bot-native tools
  | "grokbot_search_x"
  | "grokbot_usage"
  | "grokbot_list_routines"
  | "grokbot_trigger_webhook"
  | "grokbot_bot_lifecycle"
  | "grokbot_daemon_bridge"
  | "grokbot_permission_inbox"
  | "grokbot_bot2bot_trace"
  | "grokbot_health"
  | "grokbot_capabilities"
  | "grokbot_pages";

export interface McpToolSpec {
  name: McpToolName;
  scope: McpToolScope;
  description: string;
  inputSchema: FlatJsonSchema;
  annotations: McpToolAnnotations;
}

export interface PublicMcpTool {
  name: McpToolName;
  description: string;
  inputSchema: FlatJsonSchema;
  annotations: McpToolAnnotations;
}

export interface McpResourceDescriptor {
  uri: string;
  name: string;
  description?: string;
  mimeType: string;
}

export interface McpResourceTemplateDescriptor {
  uriTemplate: string;
  name: string;
  description: string;
  mimeType: string;
}

/**
 * Reusable attachment item schema (inlined directly into tool schemas — never via $ref).
 */
function makeAttachmentItemsSchema(): FlatJsonSchemaProperty {
  return {
    type: "object",
    properties: {
      uploadId: {
        type: "string",
        description: "Pre-staged uploadId returned by POST /v1/uploads",
      },
      name: {
        type: "string",
        description: "Optional filename when passing inline base64 data",
      },
      data: {
        type: "string",
        description:
          "Base64 string or data:<mime>;base64,... URL (remote http(s):// URLs are rejected for SSRF safety)",
      },
    },
    additionalProperties: false,
  };
}

export const MCP_TOOL_SPECS: readonly McpToolSpec[] = [
  // =========================================================================
  // Category 1 — 12 Canonical DS-Bot 1:1 Parity Tools
  // =========================================================================
  {
    name: "grokbot_list_bots",
    scope: "read",
    description:
      "List authorized Grok Bot team members from zero-touch local persistence (0ms, sleep-proof), including busy state, active runs, unread/waiting flags, and available transports.",
    inputSchema: {
      type: "object",
      properties: {
        includeHidden: {
          type: "boolean",
          description: "Include bots hidden from the Grok Bot sidebar",
        },
        includeArchived: {
          type: "boolean",
          description: "Include removed or archived bots",
        },
        filter: {
          type: "string",
          description: "Optional substring filter matching bot name, role, or description",
        },
        unreadOnly: {
          type: "boolean",
          description: "Return only bots with unread messages",
        },
        awaitingOnly: {
          type: "boolean",
          description: "Return only bots currently awaiting user response",
        },
        limit: {
          type: "number",
          description: "Optional maximum number of bots to return",
          minimum: 1,
          maximum: 500,
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: "List Grok Bots",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_list_groups",
    scope: "read",
    description:
      "List authorized Grok Bot native groups and local Virtual Groups, including members, orchestration mode, goal summary, and busy state.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      title: "List Grok Bot Groups",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_send_to_bot",
    scope: "message",
    description:
      "Dispatch a durable Run (with optional attachments) to an authorized Grok Bot via the multi-transport auto-router. Uses Persist-Before-Dispatch, Quota Guard, Idempotency-Key fingerprinting, and optional waitSeconds (0..300).",
    inputSchema: {
      type: "object",
      properties: {
        bot: {
          type: "string",
          description: "Bot ID or exact name",
        },
        text: {
          type: "string",
          description:
            "Message instructions (optional when attachments are provided)",
        },
        attachments: {
          type: "array",
          description:
            "Optional file/image attachments via uploadId (from POST /v1/uploads) or inline base64 data (32 MiB total limit)",
          items: makeAttachmentItemsSchema(),
        },
        mode: {
          type: "string",
          enum: ["chat"],
          description: "Execution mode (chat, default)",
        },
        waitSeconds: {
          type: "number",
          description:
            "Seconds to wait synchronously for settlement or waiting_human (default 0, max 300)",
          minimum: 0,
          maximum: 300,
        },
        idempotencyKey: {
          type: "string",
          description:
            "Optional scoped idempotency key (max 200 chars) preventing duplicate execution on retry",
          maxLength: 200,
        },
        transport: {
          type: "string",
          enum: [
            "l1-webhook",
            "l2-connector-hub",
            "l4-pipe-cdp",
            "l5-ax-background",
          ],
          description: "Optional explicit transport override",
        },
        outputSchema: {
          type: "object",
          description:
            "Optional flat JSON Schema used to validate structured output from the Bot",
        },
        critical: {
          type: "boolean",
          description:
            "Mark dispatch as critical when requesting quota-guard evaluation",
        },
        attachDropbox: {
          type: "boolean",
          description:
            "Inject Local-Host Artifact Dropbox (.done sentinel) instructions to prevent Early-ACK and 4000-char truncation",
        },
      },
      required: ["bot"],
      additionalProperties: false,
    },
    annotations: {
      title: "Send Message to Grok Bot",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "grokbot_send_to_group",
    scope: "message",
    description:
      "Send a message to an authorized native or Virtual Group and track the collaborative fan-out/serial batch as a single durable Run.",
    inputSchema: {
      type: "object",
      properties: {
        group: {
          type: "string",
          description: "Group ID or exact name",
        },
        text: {
          type: "string",
          description:
            "Message to post to the group (optional when attachments are provided)",
        },
        attachments: {
          type: "array",
          description:
            "Optional file/image attachments via uploadId or inline base64 data (32 MiB total limit)",
          items: makeAttachmentItemsSchema(),
        },
        mentions: {
          type: "array",
          items: { type: "string" },
          description: "Optional member IDs or names to @mention",
        },
        waitSeconds: {
          type: "number",
          description:
            "Seconds to wait synchronously for the group batch to settle (default 0, max 300)",
          minimum: 0,
          maximum: 300,
        },
        idempotencyKey: {
          type: "string",
          description: "Optional scoped idempotency key (max 200 chars)",
          maxLength: 200,
        },
      },
      required: ["group"],
      additionalProperties: false,
    },
    annotations: {
      title: "Send Message to Grok Bot Group",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "grokbot_get_run",
    scope: "read",
    description:
      "Inspect a durable Run's live status, sanitized output, deliverables, quota snapshot, usage, and any pendingAction requiring human input.",
    inputSchema: {
      type: "object",
      properties: {
        runId: {
          type: "string",
          description:
            "Run ID returned by grokbot_send_to_bot, grokbot_send_to_group, or grokbot_trigger_webhook",
        },
        includeToolCalls: {
          type: "boolean",
          description: "Include recorded tool call details when available",
        },
      },
      required: ["runId"],
      additionalProperties: false,
    },
    annotations: {
      title: "Get Run Status",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_respond_run",
    scope: "card:respond",
    description:
      "Respond to a waiting_human Run using its optimistic-lock actionId. Tool approvals require the approval scope; secret/browser_hold/native desktop permission holds honestly return canRespondViaApi: false.",
    inputSchema: {
      type: "object",
      properties: {
        runId: {
          type: "string",
          description: "Run ID currently in waiting_human state",
        },
        actionId: {
          type: "string",
          description:
            "Required pendingAction.actionId to guard against stale replies (409 run/stale-action)",
        },
        choice: {
          type: "string",
          enum: ["allow", "reject"],
          description: "Approval decision (requires approval scope)",
        },
        answer: {
          description:
            "Answer text, string array, or { selected, custom } payload for question actions",
        },
        action: {
          type: "string",
          description: "Action name for interactive view cards",
        },
        values: {
          type: "object",
          description: "Form values for interactive view cards",
        },
      },
      required: ["runId", "actionId"],
      additionalProperties: false,
    },
    annotations: {
      title: "Respond to Waiting Run",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "grokbot_cancel_run",
    scope: "message",
    description:
      "Cancel a queued, waiting, or running Run and persist the stopped state in SQLite so subsequent waiters immediately see stopped instead of timing out.",
    inputSchema: {
      type: "object",
      properties: {
        runId: {
          type: "string",
          description: "Run ID to cancel",
        },
      },
      required: ["runId"],
      additionalProperties: false,
    },
    annotations: {
      title: "Cancel Run",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_read_history",
    scope: "read",
    description:
      "Read untruncated conversation history for an authorized Grok Bot or group from local persistence (0ms, immune to SAND_AWAY_PARK) with auto-registered fileRef handles.",
    inputSchema: {
      type: "object",
      properties: {
        kind: {
          type: "string",
          enum: ["bot", "group"],
          description: "Target kind",
        },
        id: {
          type: "string",
          description: "Bot or group ID or exact name",
        },
        limit: {
          type: "number",
          description: "Maximum items to return (default 40, max 200)",
          minimum: 1,
          maximum: 200,
        },
        cursor: {
          type: "string",
          description: "Optional pagination cursor from a previous read",
        },
        includeToolCalls: {
          type: "boolean",
          description: "Include tool-call and tool-result transcript entries",
        },
      },
      required: ["kind", "id"],
      additionalProperties: false,
    },
    annotations: {
      title: "Read Conversation History",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_read_file",
    scope: "read",
    description:
      "Read an image, text deliverable, or artifact referenced by a fileRef (file_<16hex>) using magic-byte MIME sniffing and per-call authorization verification.",
    inputSchema: {
      type: "object",
      properties: {
        fileRef: {
          type: "string",
          description:
            "Authorized file reference (file_...) returned by grokbot_get_run, grokbot_read_history, or grokbot_daemon_bridge",
        },
      },
      required: ["fileRef"],
      additionalProperties: false,
    },
    annotations: {
      title: "Read Authorized File Reference",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_read_memory",
    scope: "memory:read",
    description:
      "Read or search 3-scope Markdown long-term memory (bot, group, or team) with deterministic mem_<16hex> IDs.",
    inputSchema: {
      type: "object",
      properties: {
        kind: {
          type: "string",
          enum: ["bot", "group", "team"],
          description: "Memory scope kind",
        },
        id: {
          type: "string",
          description: "Bot or group ID/name (omit when kind is team)",
        },
        q: {
          type: "string",
          description:
            "Optional case-insensitive substring query matching text or topic",
        },
      },
      required: ["kind"],
      additionalProperties: false,
    },
    annotations: {
      title: "Read Scoped Memory",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_write_memory",
    scope: "memory:write",
    description:
      "Add, edit, or delete an entry in 3-scope Markdown memory with reversible journal.jsonl audit logging, secret blocking, and 14-day delete-readd containment protection.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["add", "edit", "delete"],
          description: "Operation to perform (default add)",
        },
        kind: {
          type: "string",
          enum: ["bot", "group", "team"],
          description: "Memory scope kind",
        },
        id: {
          type: "string",
          description: "Bot or group ID/name (omit when kind is team)",
        },
        entryId: {
          type: "string",
          description: "Deterministic mem_... entry ID required for edit/delete",
        },
        text: {
          type: "string",
          description: "Memory fact text required for add/edit (max 300 chars)",
          maxLength: 300,
        },
        topic: {
          type: "string",
          description: "Optional topic filename when adding to a topic sheet",
        },
        pinned: {
          type: "boolean",
          description: "Pin this entry in MEMORY.md",
        },
      },
      required: ["kind"],
      additionalProperties: false,
    },
    annotations: {
      title: "Write Scoped Memory",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_emit_event",
    scope: "event:ingest",
    description:
      "Ingest an external untrusted event into the monthly-sharded JSONL event ledger with deduplication, dryRun preview, and mandatory trust: external_untrusted tagging.",
    inputSchema: {
      type: "object",
      properties: {
        source: {
          type: "string",
          description: "Source identifier (e.g. ci, monitor, webhook)",
        },
        type: {
          type: "string",
          description: "Event type name",
        },
        eventId: {
          type: "string",
          description: "Optional unique event ID for idempotent deduplication",
        },
        threadKey: {
          type: "string",
          description: "Optional thread grouping key",
        },
        title: {
          type: "string",
          description: "Short headline",
        },
        summary: {
          type: "string",
          description: "Summary text",
        },
        payload: {
          description:
            "Structured external payload (always treated as untrusted data)",
        },
        target: {
          type: "object",
          properties: {
            kind: {
              type: "string",
              enum: ["bot", "group"],
            },
            id: {
              type: "string",
            },
          },
          additionalProperties: false,
          description: "Optional target bot or group routing hint",
        },
        dryRun: {
          type: "boolean",
          description: "Record in ledger without waking any Bot",
        },
      },
      required: ["source", "type"],
      additionalProperties: false,
    },
    annotations: {
      title: "Emit Untrusted External Event",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },

  // =========================================================================
  // Category 2 — 11 Grok Bot-Native Tools
  // =========================================================================
  {
    name: "grokbot_search_x",
    scope: "read",
    description:
      "Dual-mode X (Twitter) search: fast 2-5s direct xAI Responses API x_search (zero weekly Bot quota burn) or deep Grok Bot research via Routine Webhook, wrapped in a random-nonce Prompt-Injection Quarantine envelope.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Search query for X posts, threads, or topics",
        },
        mode: {
          type: "string",
          enum: ["auto", "fast", "deep"],
          description:
            "Routing mode: auto (prefers fast xAI API if configured), fast (L3 xAI API), or deep (L1 Grok Bot)",
        },
        bot: {
          type: "string",
          description: "Optional target Bot ID/name when using deep mode",
        },
        allowedHandles: {
          type: "array",
          items: { type: "string" },
          description: "Restrict search results to specific X handles",
        },
        excludedHandles: {
          type: "array",
          items: { type: "string" },
          description: "Exclude specific X handles from search results",
        },
        fromDate: {
          type: "string",
          description: "Inclusive start date filter (YYYY-MM-DD or ISO-8601)",
        },
        toDate: {
          type: "string",
          description: "Inclusive end date filter (YYYY-MM-DD or ISO-8601)",
        },
        limit: {
          type: "number",
          description: "Maximum number of posts to return",
          minimum: 1,
          maximum: 100,
        },
        includeQuotes: {
          type: "boolean",
          description: "Include quoted posts when available",
        },
        outputSchema: {
          type: "object",
          description: "Optional flat JSON Schema for deep structured extraction",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
    annotations: {
      title: "Search X (Twitter)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: "grokbot_usage",
    scope: "read",
    description:
      "Read shared Grok Bot weekly plan usage and Quota Guard status in 0ms from local weekly-usage.cache (percentUsed, remainingPercent, nextResetAt, wouldRefuseSend, prepaidBalanceCents).",
    inputSchema: {
      type: "object",
      properties: {
        forceLiveRefresh: {
          type: "boolean",
          description:
            "Request a live refresh if an opt-in L4 transport is active (defaults to 0ms local cache)",
        },
        includeProjection: {
          type: "boolean",
          description: "Include hourly burn-rate and budget projection fields",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: "Check Grok Bot Weekly Usage",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_list_routines",
    scope: "read",
    description:
      "List Grok Bot scheduled/webhook/Gmail/group Routines in 0ms from local automations.last-listed persistence — works even during SAND_AWAY_PARK sleep.",
    inputSchema: {
      type: "object",
      properties: {
        bot: {
          type: "string",
          description: "Optional Bot ID or name filter",
        },
        enabledOnly: {
          type: "boolean",
          description: "Return only enabled Routines",
        },
        triggerType: {
          type: "string",
          enum: ["cron", "webhook", "gmail", "group"],
          description: "Optional trigger type filter",
        },
        includeRuns: {
          type: "boolean",
          description: "Include recent run summaries if cached",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: "List Grok Bot Routines",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_trigger_webhook",
    scope: "message",
    description:
      "Trigger a configured Grok Bot Routine Webhook alias using official Authorization: Bearer crsr_<key> auth (with optional Dropbox .done delivery or HTTPS callback relay), returning a durable Run.",
    inputSchema: {
      type: "object",
      properties: {
        alias: {
          type: "string",
          description: "Configured webhook alias name from webhooks.json",
        },
        payload: {
          type: "object",
          description: "JSON payload object sent to the Routine Webhook",
        },
        text: {
          type: "string",
          description: "Optional prompt/message text convenience field merged into the webhook payload",
        },
        authMode: {
          type: "string",
          enum: ["bearer", "standard-webhooks", "hmac-hex"],
          description:
            "Optional auth mode override (defaults to alias config / official bearer crsr_)",
        },
        idempotencyKey: {
          type: "string",
          description: "Optional scoped idempotency key (max 200 chars)",
          maxLength: 200,
        },
        attachDropbox: {
          type: "boolean",
          description:
            "Inject Local-Host Artifact Dropbox (.done sentinel) instructions to prevent Early-ACK and 4000-char truncation",
        },
        waitSeconds: {
          type: "number",
          description:
            "Seconds to wait synchronously for webhook delivery/completion (default 0, max 300)",
          minimum: 0,
          maximum: 300,
        },
        outputSchema: {
          type: "object",
          description: "Optional flat JSON Schema for validating returned output",
        },
        critical: {
          type: "boolean",
          description: "Mark webhook dispatch as critical for quota-guard evaluation",
        },
      },
      required: ["alias"],
      additionalProperties: false,
    },
    annotations: {
      title: "Trigger Routine Webhook",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: "grokbot_bot_lifecycle",
    scope: "read",
    description:
      "Inspect a Bot or export its botTemplateJsonShareV1 template (read scope), or create/update/delete Bots when opt-in L4/L5 transports and team:manage scope are authorized (delete requires exact confirmName and protects Main Bot).",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["inspect", "export_template", "create", "update", "delete"],
          description: "Lifecycle operation to perform",
        },
        bot: {
          type: "string",
          description: "Target Bot ID or name (required for inspect/export_template/update/delete)",
        },
        name: {
          type: "string",
          description: "Bot display name (for create/update)",
        },
        description: {
          type: "string",
          description: "Bot description (for create/update)",
        },
        shape: {
          type: "string",
          description: "Avatar shape identifier (for create/update)",
        },
        color: {
          type: "string",
          description: "Avatar color identifier (for create/update)",
        },
        systemPrompt: {
          type: "string",
          description: "System prompt text (for create/update)",
        },
        promptFile: {
          type: "string",
          description: "Optional local prompt file path (for create/update)",
        },
        confirmName: {
          type: "string",
          description:
            "Exact Bot name confirmation required for destructive delete operations",
        },
      },
      required: ["action"],
      additionalProperties: false,
    },
    annotations: {
      title: "Bot Lifecycle Inspect & Manage",
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_daemon_bridge",
    scope: "read",
    description:
      "Inspect local-exec-daemon status (PID liveness, inflight count, standing grants) and interact with the configurable Local Artifact Dropbox (stage_input, list_artifacts, read_artifact).",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["status", "stage_input", "read_artifact", "list_artifacts"],
          description: "Bridge action to execute",
        },
        runId: {
          type: "string",
          description: "Run ID whose dropbox directory to inspect or stage into",
        },
        localPaths: {
          type: "array",
          items: { type: "string" },
          description: "Local file paths to stage (for stage_input; requires message scope)",
        },
        artifactName: {
          type: "string",
          description: "Artifact filename to read (for read_artifact)",
        },
      },
      required: ["action"],
      additionalProperties: false,
    },
    annotations: {
      title: "Local Exec Daemon & Dropbox Bridge",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_permission_inbox",
    scope: "read",
    description:
      "Aggregate all pending human-in-the-loop approvals, local/mobile tool permission prompts, and interactive widget cards across authorized Bots in 0ms, with grokbot:// deep links.",
    inputSchema: {
      type: "object",
      properties: {
        bot: {
          type: "string",
          description: "Optional Bot ID or name filter",
        },
        includeResolved: {
          type: "boolean",
          description: "Include previously resolved permission/widget cards",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: "Inspect Permission & HITL Inbox",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_bot2bot_trace",
    scope: "read",
    description:
      "Trace cloud Bot-to-Bot automatic handoffs (fromAgent -> toAgent edges and handoff history) in 0ms from local persistence.",
    inputSchema: {
      type: "object",
      properties: {
        bot: {
          type: "string",
          description: "Optional Bot ID or name filter",
        },
        sinceIso: {
          type: "string",
          description: "Optional ISO-8601 lower bound timestamp",
        },
        limit: {
          type: "number",
          description: "Maximum handoff entries to return (default 50, max 500)",
          minimum: 1,
          maximum: 500,
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: "Trace Bot-to-Bot Handoffs",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_health",
    scope: "read",
    description:
      "Return live control-plane health, persistence availability, local-exec-daemon status, Squirrel update marker, and active Run counts.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      title: "Control Plane Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_capabilities",
    scope: "read",
    description:
      "Inspect the live L0-L5 Multi-Transport Capability Matrix, active preferred read/send/X-search transports, security invariants, and weekly quota status.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      title: "Inspect Transport Capability Matrix",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "grokbot_pages",
    scope: "read",
    description:
      "List pinned Grok Bot Library Pages from L0 persistence or read/export page Markdown when opt-in L4 Pipe-CDP is active.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["list", "read", "export_markdown"],
          description: "Page operation to perform",
        },
        bot: {
          type: "string",
          description: "Optional Bot ID or name filter",
        },
        pageId: {
          type: "string",
          description: "Page ID required for read or export_markdown",
        },
        outFile: {
          type: "string",
          description: "Optional local output file path for export_markdown",
        },
      },
      required: ["action"],
      additionalProperties: false,
    },
    annotations: {
      title: "List or Export Grok Bot Pages",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
] as const;

export const MCP_TOOL_BY_NAME: ReadonlyMap<string, McpToolSpec> = new Map(
  MCP_TOOL_SPECS.map((spec) => [spec.name, spec]),
);

/**
 * Hidden backward-compatibility aliases matching DS-Bot conventions.
 * Never listed in tools/list.
 */
export const LEGACY_TOOL_ALIASES: Readonly<Record<string, McpToolName>> = {
  list_bots: "grokbot_list_bots",
  list_groups: "grokbot_list_groups",
  send_to_bot: "grokbot_send_to_bot",
  send_to_group: "grokbot_send_to_group",
};

export const MCP_RESOURCE_TEMPLATES: readonly McpResourceTemplateDescriptor[] = [
  {
    uriTemplate: "grokbot://team/bots",
    name: "Authorized Bots",
    description: "JSON snapshot of all Grok Bots authorized for the caller token.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "grokbot://team/groups",
    name: "Authorized Groups",
    description:
      "JSON snapshot of all native and virtual Grok Bot groups authorized for the caller token.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "grokbot://bots/{botId}/memory",
    name: "Bot Memory",
    description: "3-scope Markdown memory entries for an authorized Grok Bot.",
    mimeType: "application/json",
  },
  {
    uriTemplate: "grokbot://groups/{groupId}/memory",
    name: "Group Memory",
    description: "3-scope Markdown memory entries for an authorized Grok Bot group.",
    mimeType: "application/json",
  },
] as const;

/**
 * Checks whether a principal's scope predicate authorizes a given tool spec.
 */
export function isToolScopeAuthorized(
  spec: McpToolSpec,
  hasScope: (scope: string) => boolean,
): boolean {
  if (spec.scope === "card:respond") {
    return (
      hasScope("card:respond") ||
      hasScope("message") ||
      hasScope("approval")
    );
  }
  if (spec.scope === "memory:read") {
    return (
      hasScope("memory:read") ||
      hasScope("read") ||
      hasScope("memory:write")
    );
  }
  return hasScope(spec.scope);
}

/**
 * Dynamically filters the tool catalog for the caller's scopes and strips
 * internal scope metadata before returning from MCP `tools/list`.
 */
export function filterToolsForScopes(
  hasScope: (scope: string) => boolean,
): PublicMcpTool[] {
  return MCP_TOOL_SPECS.filter((spec) =>
    isToolScopeAuthorized(spec, hasScope),
  ).map(({ scope: _scope, ...tool }) => tool);
}

/**
 * Recursively verifies a JSON Schema contains ZERO forbidden composition or
 * reference keywords (`$ref`, `$defs`, `oneOf`, `anyOf`, `allOf`, `const`).
 */
export function validateFlatJsonSchema(
  schema: unknown,
  path = "$",
): string[] {
  const violations: string[] = [];
  if (schema === null || typeof schema !== "object") {
    return violations;
  }
  if (Array.isArray(schema)) {
    schema.forEach((item, index) => {
      violations.push(...validateFlatJsonSchema(item, `${path}[${index}]`));
    });
    return violations;
  }
  const record = schema as Record<string, unknown>;
  for (const [key, value] of Object.entries(record)) {
    if (
      (FORBIDDEN_SCHEMA_KEYWORDS as readonly string[]).includes(key)
    ) {
      violations.push(`Forbidden JSON Schema keyword "${key}" at ${path}.${key}`);
    }
    if (value !== null && typeof value === "object") {
      violations.push(...validateFlatJsonSchema(value, `${path}.${key}`));
    }
  }
  return violations;
}

/**
 * Validates every registered tool schema at runtime/test time.
 * Throws if any forbidden keyword is detected.
 */
export function assertAllToolSchemasFlat(): void {
  const allViolations: string[] = [];
  for (const spec of MCP_TOOL_SPECS) {
    if (spec.inputSchema.type !== "object") {
      allViolations.push(`Tool "${spec.name}" root inputSchema.type must be "object"`);
    }
    if (spec.inputSchema.additionalProperties !== false) {
      allViolations.push(
        `Tool "${spec.name}" root inputSchema.additionalProperties must be false`,
      );
    }
    allViolations.push(
      ...validateFlatJsonSchema(spec.inputSchema, `${spec.name}.inputSchema`),
    );
  }
  if (allViolations.length > 0) {
    throw new Error(
      `Flat JSON Schema validation failed:\n${allViolations.join("\n")}`,
    );
  }
}
