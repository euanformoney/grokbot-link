/*
 * Copyright 2026 euanformoney
 * Licensed under the Apache License, Version 2.0
 */

/**
 * Completely synthetic, sanitized Grok Bot local persistence fixture builder.
 *
 * Generates isolated temporary directories containing `.blob` (unpadded RFC 4648
 * base32 filenames), `.kblob` (2-line JSON), and runtime telemetry JSON files
 * without ever touching the host's real `~/.grokbot` or Application Support data.
 */

import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const BASE32_LOWER = "abcdefghijklmnopqrstuvwxyz234567";

/**
 * Encode a UTF-8 string into unpadded lowercase RFC 4648 Base32
 * (matching Grok Bot's `.blob` filename encoding).
 */
export function encodeUnpaddedBase32(input: string): string {
  const bytes = Buffer.from(input, "utf8");
  let bits = 0;
  let value = 0;
  let out = "";

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_LOWER[(value >>> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_LOWER[(value << (5 - bits)) & 0x1f];
  }
  return out;
}

/**
 * Compute a deterministic 52-char lowercase Base32 SHA-256 digest filename
 * for a `.kblob` persistence slice.
 */
export function kblobFilename(logicalKey: string): string {
  const digest = createHash("sha256").update(logicalKey, "utf8").digest();
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of digest) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_LOWER[(value >>> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_LOWER[(value << (5 - bits)) & 0x1f];
  }
  return `${out}.kblob`;
}

/**
 * Write a `.blob` file (unpadded lowercase base32 filename, plain JSON body).
 */
export function writeBlobFile(
  persistenceDir: string,
  logicalKey: string,
  payload: unknown,
): string {
  mkdirSync(persistenceDir, { recursive: true });
  const filePath = join(
    persistenceDir,
    `${encodeUnpaddedBase32(logicalKey)}.blob`,
  );
  writeFileSync(filePath, `${JSON.stringify(payload)}\n`, "utf8");
  return filePath;
}

/**
 * Write a `.kblob` file (hashed filename, 2-line newline-delimited JSON:
 * Line 1 = JSON-encoded logical key string, Line 2 = JSON payload).
 */
export function writeKblobFile(
  persistenceDir: string,
  logicalKey: string,
  payload: unknown,
  options?: { filename?: string; mtimeMs?: number },
): string {
  mkdirSync(persistenceDir, { recursive: true });
  const filePath = join(
    persistenceDir,
    options?.filename ?? kblobFilename(logicalKey),
  );
  const content = `${JSON.stringify(logicalKey)}\n${JSON.stringify(payload)}\n`;
  writeFileSync(filePath, content, "utf8");
  if (options?.mtimeMs !== undefined) {
    const dt = new Date(options.mtimeMs);
    utimesSync(filePath, dt, dt);
  }
  return filePath;
}

export interface SyntheticBotIds {
  main: string;
  scout: string;
  researcher: string;
  privateVault: string;
  hidden: string;
  group: string;
}

export interface SanitizedFixtureOptions {
  /** Base timestamp (ms) for deterministic records; defaults to Date.now(). */
  nowMs?: number;
  /** Simulate SAND_AWAY_PARK / desktop closed / daemon offline. */
  offlineParked?: boolean;
  /** Override weekly usage percentUsed (default 42.5). */
  usagePercentUsed?: number;
  /** Override weekly usage wouldRefuseSend (default false). */
  usageWouldRefuseSend?: boolean;
  /** Override weekly usage expired state (default false). */
  usageExpired?: boolean;
  /** Omit weekly-usage.cache completely. */
  omitUsageCache?: boolean;
  /** Include a stale secondary account slot roster with newer mtime to test slot disambiguation. */
  includeStaleAccountSlot?: boolean;
  /** Override desktop PID (defaults to process.pid when online, 999999 when offlineParked). */
  desktopPid?: number | null;
  /** Override daemon PID (defaults to process.pid when online, null when offlineParked). */
  daemonPid?: number | null;
}

export interface ForbiddenSecretTrapPaths {
  sentinel: string;
  sandSecrets: string;
  cookies: string;
  cookiesJournal: string;
  localStorageLog: string;
  sessionStorageLog: string;
  boxSecretsPushState: string;
  daemonCredential: string;
  daemonConnection: string;
  persistenceToken: string;
  nestedToken: string;
  genericSecrets: string;
  cloudAuth: string;
  allPaths: string[];
}

export interface SanitizedPersistenceFixture {
  rootDir: string;
  appSupportDir: string;
  persistenceDir: string;
  dotDir: string;
  accountSlot: string;
  encodedAccountSlot: string;
  nowMs: number;
  botIds: SyntheticBotIds;
  longReplyText: string;
  files: {
    accountSlotBlob: string;
    hostCapabilitiesBlob: string;
    experimentalGatesBlob: string;
    voiceCallBlob: string;
    rosterKblob: string;
    selectionKblob: string;
    uiRefsKblob: string;
    connectedAppsKblob: string;
    routinesKblob: string;
    weeklyUsageKblob: string | null;
    sendJournalKblob: string;
    transcriptKblobs: Record<string, string>;
    desktopStatusJson: string | null;
    desktopMountJson: string;
    updateMarkerJson: string;
    daemonJson: string | null;
  };
  cleanup(): void;
}

export const SYNTHETIC_BOT_IDS: SyntheticBotIds = {
  main: "bot-main-0001",
  scout: "bot-xscout-0002",
  researcher: "bot-research-0003",
  privateVault: "bot-priv-0004",
  hidden: "bot-hidden-0005",
  group: "grp-alpha-0006",
};

/**
 * Construct a deterministic >10,000-character synthetic assistant report
 * with unique head, midpoint, and tail sentinels to prove zero truncation.
 */
export function buildLongSyntheticReply(): string {
  const sections: string[] = [
    "BEGIN_LONG_REPORT: Synthetic multi-section analysis exceeding legacy 4,000-char caps.",
  ];
  for (let i = 1; i <= 110; i += 1) {
    const tag = i === 55 ? " MID_CHECKPOINT_5000" : "";
    sections.push(
      `[Section ${String(i).padStart(3, "0")}${tag}] Synthetic benchmark note verifying full non-truncated transcript extraction across L0 persistence layers.`,
    );
  }
  sections.push(
    "END_LONG_REPORT_COMPLETE: Tail sentinel verified beyond 10,000 characters.",
  );
  return sections.join("\n");
}

function writeJsonFile(filePath: string, payload: unknown): string {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
  return filePath;
}

/**
 * Create a complete, isolated, 100% synthetic Grok Bot persistence tree
 * inside OS temp storage.
 */
export function createSanitizedPersistenceFixture(
  options: SanitizedFixtureOptions = {},
): SanitizedPersistenceFixture {
  const nowMs = options.nowMs ?? Date.now();
  const offlineParked = Boolean(options.offlineParked);
  const rootDir = mkdtempSync(join(tmpdir(), "grokbot-link-l0-fixture-"));
  const appSupportDir = join(rootDir, "app-support");
  const persistenceDir = join(appSupportDir, "sand-client-persistence");
  const dotDir = join(rootDir, "dot-grokbot");

  mkdirSync(persistenceDir, { recursive: true });
  mkdirSync(dotDir, { recursive: true });

  const accountSlot = "acct_synth_01|usr_synth_0001";
  const encodedAccountSlot = encodeURIComponent(accountSlot);
  const acctPrefix = `sand.client.slice.account.${encodedAccountSlot}`;
  const botIds: SyntheticBotIds = { ...SYNTHETIC_BOT_IDS };
  const longReplyText = buildLongSyntheticReply();

  // 1. Migration marker (ignored by blob scanner)
  writeFileSync(
    join(persistenceDir, ".migrated-from-local-storage"),
    "synthetic-migrated-v1\n",
    "utf8",
  );

  // 2. `.blob` files (unpadded base32 filenames)
  const accountSlotBlob = writeBlobFile(
    persistenceDir,
    "sand.client.slice.client-meta.account-slot",
    { schemaVersion: 1, value: accountSlot },
  );

  const hostCapabilitiesBlob = writeBlobFile(
    persistenceDir,
    "sand.client.slice.connection.last-host-capabilities",
    {
      schemaVersion: 1,
      value: {
        capabilities: [
          "attachmentStoreSizedV1",
          "hostBusyCoversGatewayCommandsV1",
          "orderedReplicasV1",
          "sendAcceptanceV1",
          "voiceSettingsV1",
          "botTemplateJsonShareV1",
          "botTemplateVisibilityV1",
        ],
      },
    },
  );

  const experimentalGatesBlob = writeBlobFile(
    persistenceDir,
    "sand.client.slice.experiments.last-latched-gates",
    {
      schemaVersion: 1,
      value: {
        sand_enable_bot2bot_cloud_agent_ui: true,
        sand_synthetic_experiment: false,
      },
    },
  );

  const voiceCallBlob = writeBlobFile(
    persistenceDir,
    "sand.client.slice.voice-call.vc-synth-01",
    {
      schemaVersion: 1,
      value: {
        agentId: botIds.main,
        callId: "vc-synth-01",
        realtimeConversationId: "rt-synth-01",
      },
    },
  );

  // 3. `.kblob` files (2-line JSON)
  const rosterKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.roster.last-roster`,
    {
      schemaVersion: 2,
      value: {
        persistedAt: nowMs - 2_000,
        rows: [
          {
            id: botIds.main,
            name: "Main Assistant",
            title: "Main Assistant",
            role: "coordinator",
            description: "Primary synthetic general assistant",
            isMainBot: true,
            isGroup: false,
            visibility: "public",
            botType: "assistant",
            harness: "temporal",
            origin: "builtin",
            avatarShape: "orb",
            avatarColor: "#2563eb",
            hasUnread: false,
            unreadCount: 0,
            awaitingUserResponse: false,
            voiceId: "voice-synth-en",
            voiceSpeed: 1.05,
            voiceLanguage: "en-US",
            viewerIsOwner: true,
            createdAt: nowMs - 86_400_000 * 30,
            updatedAt: nowMs - 10_000,
            lastActivityAt: nowMs - 10_000,
            localActivityAt: nowMs - 10_000,
            lastViewedAt: nowMs - 5_000,
            lastEntry: {
              kind: "message",
              text: "Ready for your next task.",
            },
            lastMessageId: "msg-main-2",
            newestEntryId: "msg-main-2",
          },
          {
            id: botIds.scout,
            name: "X-Scout",
            title: "X-Scout",
            role: "analyst",
            description: "Real-time X signal tracker and research scout",
            isGroup: false,
            visibility: "public",
            botType: "custom",
            harness: "temporal",
            origin: "user",
            avatarShape: "diamond",
            avatarColor: "#10b981",
            hasUnread: true,
            unreadCount: 3,
            unreadThreadCount: 1,
            awaitingUserResponse: true,
            viewerIsOwner: true,
            createdAt: nowMs - 86_400_000 * 14,
            updatedAt: nowMs - 3_000,
            lastActivityAt: nowMs - 3_000,
            lastEntry: {
              kind: "send-message",
              text: "Waiting on your confirmation for deep scan.",
            },
            lastMessageId: "seq_13",
            newestEntryId: "seq_13",
          },
          {
            id: botIds.researcher,
            name: "Deep Researcher",
            title: "Deep Researcher",
            role: "researcher",
            description: "Long-form synthesis and peer handoff specialist",
            isGroup: false,
            visibility: "public",
            botType: "custom",
            harness: "temporal",
            origin: "user",
            avatarShape: "hexagon",
            avatarColor: "#8b5cf6",
            hasUnread: false,
            unreadCount: 0,
            awaitingUserResponse: false,
            viewerIsOwner: true,
            createdAt: nowMs - 86_400_000 * 10,
            updatedAt: nowMs - 20_000,
            lastActivityAt: nowMs - 20_000,
            lastEntry: {
              kind: "message",
              text: "Executive digest prepared.",
            },
          },
          {
            id: botIds.privateVault,
            name: "Private Ops",
            title: "Private Ops",
            description: "Private-visibility synthetic operations bot",
            isGroup: false,
            visibility: "private",
            isPrivate: true,
            harness: "temporal",
            hasUnread: true,
            unreadCount: 1,
            awaitingUserResponse: true,
            viewerIsOwner: true,
            createdAt: nowMs - 86_400_000 * 5,
            updatedAt: nowMs - 30_000,
            lastActivityAt: nowMs - 30_000,
            lastEntry: {
              kind: "message",
              text: "Please confirm private ops release window.",
            },
          },
          {
            id: botIds.hidden,
            name: "Archived Draft",
            description: "Hidden sidebar draft bot",
            isGroup: false,
            isHiddenFromSidebar: true,
            visibility: "public",
            createdAt: nowMs - 86_400_000 * 60,
            updatedAt: nowMs - 86_400_000 * 2,
            lastActivityAt: nowMs - 86_400_000 * 2,
          },
          {
            id: botIds.group,
            name: "Alpha Squad",
            description: "Native multi-bot research group",
            isGroup: true,
            memberIds: [botIds.scout, botIds.researcher],
            visibility: "public",
            hasUnread: false,
            unreadCount: 0,
            createdAt: nowMs - 86_400_000 * 7,
            updatedAt: nowMs - 45_000,
            lastActivityAt: nowMs - 45_000,
          },
        ],
      },
    },
    { mtimeMs: nowMs - 5_000 },
  );

  // Optional stale secondary account slot with NEWER mtime to verify activeAccountSlot wins
  if (options.includeStaleAccountSlot !== false) {
    const staleSlot = encodeURIComponent("acct_stale_00|usr_stale_0000");
    writeKblobFile(
      persistenceDir,
      `sand.client.slice.account.${staleSlot}.roster.last-roster`,
      {
        schemaVersion: 2,
        value: {
          persistedAt: nowMs - 1_000,
          rows: [
            {
              id: "bot-stale-9999",
              name: "Stale Account Bot",
              description: "Should not be selected over active account slot",
              lastActivityAt: nowMs - 1_000,
            },
          ],
        },
      },
      { mtimeMs: nowMs - 500 },
    );
  }

  const selectionKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.selection.last-agent`,
    { schemaVersion: 1, value: { agentId: botIds.main } },
  );

  const uiRefsKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.ui-agent-refs`,
    {
      schemaVersion: 1,
      value: {
        pinnedAgentIds: [botIds.main, botIds.scout],
        isDeveloperModeOn: true,
        libraryPins: [
          {
            id: "page-synth-01",
            title: "Weekly X Signal Dashboard",
            botId: botIds.scout,
          },
          {
            id: "page-synth-02",
            title: "Research Memo Index",
            agentId: botIds.researcher,
          },
        ],
      },
    },
  );

  const connectedAppsKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.mcp.connected-app-count`,
    { schemaVersion: 1, value: { connectedApps: 4 } },
  );

  // Transcript for X-Scout: exercises ALL entry kinds, >10k non-truncated reply,
  // widget (pending + resolved), local-tool-permission (pending + resolved),
  // attachments, tool-call/tool-result, event, notice, and fromAgent/toAgent!
  const scoutTranscriptKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.transcript.replicas.${botIds.scout}`,
    {
      schemaVersion: 1,
      value: {
        epochHint: 14,
        acceptedSequenceHint: 13,
        persistedAt: nowMs - 3_000,
        entries: [
          {
            id: "entry-1",
            seq: 1,
            kind: "message",
            role: "user",
            author: "synthetic-operator",
            content: "Analyze recent X discussion on zero-dependency MCP servers.",
            timestampMs: nowMs - 120_000,
          },
          {
            id: "entry-2",
            seq: 2,
            kind: "user-attachment",
            author: "synthetic-operator",
            file_name: "seed-topics.pdf",
            file_path: "/synthetic/uploads/seed-topics.pdf",
            mime_type: "application/pdf",
            byteSize: 2048,
            timestampMs: nowMs - 119_000,
          },
          {
            id: "entry-3",
            seq: 3,
            kind: "send-message",
            timestampMs: nowMs - 115_000,
            message: {
              type: "tool-call",
              callId: "call-x-1",
              name: "x_search",
              input: { query: "zero-dependency MCP control plane" },
            },
          },
          {
            id: "entry-4",
            seq: 4,
            kind: "send-message",
            timestampMs: nowMs - 112_000,
            message: {
              type: "tool-result",
              callId: "call-x-1",
              name: "x_search",
              output: { matchedPosts: 18 },
            },
          },
          {
            id: "entry-5",
            seq: 5,
            kind: "event",
            timestampMs: nowMs - 110_000,
            event: {
              type: "automation-changed",
              automationId: "auto-synth-01",
            },
          },
          {
            id: "entry-6",
            seq: 6,
            kind: "send-message",
            timestampMs: nowMs - 100_000,
            message: {
              type: "text",
              content: longReplyText,
              images: [
                {
                  file_name: "signal-chart.png",
                  file_path: "/synthetic/cache/signal-chart.png",
                  mime_type: "image/png",
                  byteSize: 16384,
                  width: 1280,
                  height: 720,
                },
              ],
            },
          },
          {
            id: "entry-7",
            seq: 7,
            kind: "send-message",
            requestId: "wid-pending-01",
            timestampMs: nowMs - 90_000,
            message: {
              type: "widget",
              widget: {
                prompt: "Run an expanded 7-day thread sweep?",
                options: [
                  { label: "Yes, 7-day sweep" },
                  { label: "No, keep 24h digest" },
                ],
                allowCustom: true,
              },
            },
          },
          {
            id: "entry-8",
            seq: 8,
            kind: "send-message",
            requestId: "wid-resolved-01",
            respondedValue: "Hourly",
            timestampMs: nowMs - 85_000,
            message: {
              type: "widget",
              widget: {
                prompt: "Choose briefing cadence",
                options: ["Hourly", "Daily"],
                allowCustom: false,
              },
            },
          },
          {
            id: "entry-9",
            seq: 9,
            kind: "send-message",
            timestampMs: nowMs - 80_000,
            message: {
              type: "local-tool-permission",
              ask: {
                requestId: "perm-local-pending-01",
                action: "run_host_shell",
                recipientName: "Local Exec Daemon",
                target: "synthetic-workstation",
                machineLabel: "Synthetic Mac Studio",
                machineId: "mach-synth-01",
                status: "pending",
              },
            },
          },
          {
            id: "entry-10",
            seq: 10,
            kind: "send-message",
            timestampMs: nowMs - 75_000,
            message: {
              type: "local-tool-permission",
              ask: {
                requestId: "perm-local-resolved-02",
                action: "mac_read_notes",
                recipientName: "Notes",
                target: "synthetic-workstation",
                status: "approved",
              },
            },
          },
          {
            id: "entry-11",
            seq: 11,
            kind: "send-message",
            timestampMs: nowMs - 70_000,
            message: {
              type: "attachment",
              file_name: "x-signal-report.md",
              file_path: "/synthetic/artifacts/x-signal-report.md",
              mime_type: "text/markdown",
              byteSize: 4096,
            },
          },
          {
            id: "entry-12",
            seq: 12,
            kind: "message",
            role: "assistant",
            content: "Forwarding verified thread cluster to Deep Researcher for synthesis.",
            fromAgent: botIds.scout,
            toAgent: botIds.researcher,
            timestampMs: nowMs - 60_000,
          },
          {
            id: "entry-13",
            seq: 13,
            kind: "notice",
            text: "Synthetic transcript checkpoint recorded.",
            timestampMs: nowMs - 55_000,
          },
        ],
      },
    },
  );

  // Transcript for Deep Researcher: multi-hop bot2bot handoffs + mobile-tool-permission
  const researcherTranscriptKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.transcript.replicas.${botIds.researcher}`,
    {
      schemaVersion: 1,
      value: {
        epochHint: 5,
        persistedAt: nowMs - 20_000,
        entries: [
          {
            id: "res-1",
            seq: 1,
            kind: "message",
            role: "assistant",
            content: "Received cluster from X-Scout; drafting synthesis memo.",
            fromAgent: { id: botIds.scout, name: "X-Scout" },
            toAgent: { id: botIds.researcher, name: "Deep Researcher" },
            timestampMs: nowMs - 50_000,
          },
          {
            id: "res-2",
            seq: 2,
            kind: "message",
            role: "assistant",
            content: "Delivering executive summary back to Main Assistant.",
            fromAgent: botIds.researcher,
            toAgent: botIds.main,
            timestampMs: nowMs - 35_000,
          },
          {
            id: "res-3",
            seq: 3,
            kind: "send-message",
            timestampMs: nowMs - 25_000,
            message: {
              type: "mobile-tool-permission",
              ask: {
                requestId: "perm-mobile-pending-01",
                action: "send_notification",
                recipientName: "Synthetic Phone",
                target: "mobile-synth-01",
                status: "awaiting",
              },
            },
          },
        ],
      },
    },
  );

  // Clean base transcript for Main Assistant (used for fs.watch / watchTranscript tests)
  const mainTranscriptKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.transcript.replicas.${botIds.main}`,
    {
      schemaVersion: 1,
      value: {
        epochHint: 2,
        persistedAt: nowMs - 10_000,
        entries: [
          {
            id: "main-1",
            seq: 1,
            kind: "message",
            role: "user",
            author: "synthetic-operator",
            content: "Ping check.",
            timestampMs: nowMs - 12_000,
          },
          {
            id: "main-2",
            seq: 2,
            kind: "send-message",
            timestampMs: nowMs - 10_000,
            message: {
              type: "text",
              content: "Ready for your next task.",
            },
          },
        ],
      },
    },
  );

  // Routines (`automations.last-listed`)
  const routinesKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.automations.last-listed`,
    {
      schemaVersion: 1,
      value: {
        writerVersion: "1.15.1",
        agents: [
          {
            agentId: botIds.scout,
            automations: [
              {
                id: "auto-synth-01",
                automationId: "auto-synth-01",
                name: "Inbound X Signal Webhook",
                isEnabled: true,
                prompt: "Collect top X signals for the payload topic and write output.json + .done.",
                trigger: {
                  type: "webhook",
                },
                triggerDescription: "Triggered via authenticated Routine Webhook",
                lastRunAt: nowMs - 600_000,
                nextRunAt: null,
                createdAt: nowMs - 86_400_000 * 10,
                provenance: "user",
                viewerCapabilities: {
                  canOpen: true,
                  canToggle: true,
                  canEdit: true,
                  canDelete: true,
                },
                runs: [
                  {
                    id: "run-auto-1",
                    status: "completed",
                    startedAtMs: nowMs - 605_000,
                    finishedAtMs: nowMs - 600_000,
                  },
                ],
              },
              {
                id: "auto-synth-02",
                automationId: "auto-synth-02",
                name: "Morning Market Digest",
                isEnabled: true,
                prompt: "Compile morning developer ecosystem summary.",
                trigger: {
                  type: "cron",
                  schedule: "0 9 * * *",
                },
                triggerDescription: "Every day at 09:00",
                lastRunAt: nowMs - 3_600_000,
                nextRunAt: nowMs + 72_000_000,
                createdAt: nowMs - 86_400_000 * 12,
                provenance: "user",
                viewerCapabilities: {
                  canOpen: true,
                  canToggle: true,
                  canEdit: true,
                  canDelete: false,
                },
              },
            ],
          },
          {
            agentId: botIds.researcher,
            automations: [
              {
                id: "auto-synth-03",
                automationId: "auto-synth-03",
                name: "Newsletter Triage",
                isEnabled: false,
                prompt: "Summarize incoming research digests.",
                trigger: {
                  type: "gmail",
                },
                triggerDescription: "On matching Gmail label",
                lastRunAt: nowMs - 86_400_000 * 3,
                createdAt: nowMs - 86_400_000 * 20,
                provenance: "template",
              },
            ],
          },
        ],
      },
    },
  );

  // Weekly usage cache (`weekly-usage.cache`)
  let weeklyUsageKblob: string | null = null;
  if (!options.omitUsageCache) {
    const percentUsed = options.usagePercentUsed ?? 42.5;
    const expiresAtMs = options.usageExpired
      ? nowMs - 60_000
      : nowMs + 86_400_000;
    weeklyUsageKblob = writeKblobFile(
      persistenceDir,
      `${acctPrefix}.weekly-usage.cache`,
      {
        schemaVersion: 3,
        value: {
          kind: "weekly",
          selectedTeamId: "team-synth-01",
          readAtMs: nowMs - 15_000,
          expiresAtMs,
          reading: {
            readAtMs: nowMs - 15_000,
            usage: {
              percentUsed,
              nextResetMs: nowMs + 48 * 3_600_000,
              wouldRefuseSend: Boolean(options.usageWouldRefuseSend),
              additionalUsageLimitHasRoom: true,
              prepaidBalanceCents: 1500,
              onDemand: false,
              grokPlanLabel: "SuperGrok Synthetic",
              unifiedPlanName: "supergrok_synth",
              hasNonZeroIncludedLimit: true,
              isSandTrial: false,
              isTeamSeat: false,
            },
          },
        },
      },
    );
  }

  // Send journal (`send-journal`)
  const sendJournalKblob = writeKblobFile(
    persistenceDir,
    `${acctPrefix}.send-journal`,
    {
      schemaVersion: 1,
      value: {
        records: [
          {
            nonce: "nonce-active-01",
            accountSlot,
            agentId: botIds.researcher,
            phase: "dispatching",
            createdAtMs: nowMs - 2_000,
            firstSentAtMs: nowMs - 1_500,
            input: {
              agentId: botIds.researcher,
              prompt: "Synthesize active research cluster.",
              attachmentNames: ["cluster.json"],
            },
          },
          {
            nonce: "nonce-stuck-02",
            accountSlot,
            agentId: botIds.scout,
            phase: "dispatching",
            createdAtMs: nowMs - 120_000,
            firstSentAtMs: nowMs - 118_000,
            ackTimeoutStartedAtMs: nowMs - 90_000,
            input: {
              agentId: botIds.scout,
              prompt: "Delayed send waiting on ack.",
            },
          },
          {
            nonce: "nonce-failed-03",
            accountSlot,
            agentId: botIds.main,
            phase: "failed",
            createdAtMs: nowMs - 300_000,
            firstSentAtMs: nowMs - 299_000,
            failedAtMs: nowMs - 290_000,
            input: {
              agentId: botIds.main,
              prompt: "Synthetic failed delivery record.",
            },
          },
        ],
      },
    },
  );

  // 4. Runtime telemetry files in appSupportDir
  const desktopMountJson = writeJsonFile(
    join(appSupportDir, "desktop-mount.json"),
    {
      agentId: botIds.main,
      isMainBot: true,
      shape: "orb",
    },
  );

  const updateMarkerJson = writeJsonFile(
    join(appSupportDir, "sand-update-apply-marker.json"),
    {
      phase: "staged",
      mechanism: "squirrel",
      fromVersion: "1.15.1",
      targetVersion: "1.17.0",
      attempt: 1,
      stagedAtMs: nowMs - 180_000,
    },
  );

  let desktopStatusJson: string | null = null;
  if (!offlineParked || options.desktopPid !== undefined) {
    const desktopPid =
      options.desktopPid !== undefined
        ? options.desktopPid
        : offlineParked
          ? 999_999
          : process.pid;
    desktopStatusJson = writeJsonFile(
      join(appSupportDir, "desktop-status.json"),
      {
        version: 1,
        pid: desktopPid,
        appVersion: "1.15.1",
        startedAtMs: nowMs - 3_600_000,
        signedIn: !offlineParked,
      },
    );
  }

  // 5. Daemon telemetry files in synthetic dotDir (`~/.grokbot`)
  writeJsonFile(join(dotDir, "settings.json"), {
    localToolPermission: "always",
    egressTunnelEnabled: !offlineParked,
    egressTunnelCommittedBoxUrls: [
      "wss://pod-alpha.synth.invalid:8790/",
      "wss://pod-beta.synth.invalid:8790/",
    ],
  });

  writeJsonFile(join(dotDir, "local-tool-standing-grants.v1.json"), {
    version: 1,
    grants: [
      { scope: "mac", action: "read_notes" },
      { scope: "host", action: "shell" },
    ],
  });

  let daemonJson: string | null = null;
  if (!offlineParked || options.daemonPid !== undefined) {
    const daemonPid =
      options.daemonPid !== undefined
        ? options.daemonPid
        : offlineParked
          ? 999_998
          : process.pid;
    daemonJson = writeJsonFile(join(dotDir, "local-exec-daemon.json"), {
      pid: daemonPid,
      startedAt: nowMs - 1_800_000,
      servingAt: nowMs - 500,
      inflightCount: 2,
      generation: 7,
    });
    writeJsonFile(join(dotDir, "local-exec-supervisor.json"), {
      pid: daemonPid,
    });
  }

  return {
    rootDir,
    appSupportDir,
    persistenceDir,
    dotDir,
    accountSlot,
    encodedAccountSlot,
    nowMs,
    botIds,
    longReplyText,
    files: {
      accountSlotBlob,
      hostCapabilitiesBlob,
      experimentalGatesBlob,
      voiceCallBlob,
      rosterKblob,
      selectionKblob,
      uiRefsKblob,
      connectedAppsKblob,
      routinesKblob,
      weeklyUsageKblob,
      sendJournalKblob,
      transcriptKblobs: {
        [botIds.scout]: scoutTranscriptKblob,
        [botIds.researcher]: researcherTranscriptKblob,
        [botIds.main]: mainTranscriptKblob,
      },
      desktopStatusJson,
      desktopMountJson,
      updateMarkerJson,
      daemonJson,
    },
    cleanup() {
      rmSync(rootDir, { recursive: true, force: true });
    },
  };
}

/**
 * Append a new transcript entry to an existing bot's `.kblob` replica file
 * so `fs.watch` and `watchTranscript` receive a real filesystem modification.
 */
export function appendTranscriptEntry(
  fixture: SanitizedPersistenceFixture,
  botId: string,
  entry: Record<string, unknown>,
): string {
  const filePath = fixture.files.transcriptKblobs[botId];
  if (!filePath) {
    throw new Error(`No synthetic transcript .kblob registered for bot "${botId}"`);
  }
  const raw = readFileSync(filePath, "utf8");
  const newlineIdx = raw.indexOf("\n");
  if (newlineIdx === -1) {
    throw new Error(`Malformed synthetic .kblob at "${filePath}"`);
  }
  const keyLine = raw.slice(0, newlineIdx);
  const body = JSON.parse(raw.slice(newlineIdx + 1)) as {
    schemaVersion: number;
    value: {
      entries: Array<Record<string, unknown>>;
      persistedAt?: number;
      [k: string]: unknown;
    };
  };
  body.value.entries.push(entry);
  body.value.persistedAt = Date.now();
  const updated = `${keyLine}\n${JSON.stringify(body)}\n`;
  writeFileSync(filePath, updated, "utf8");
  return filePath;
}

/**
 * Plant synthetic decoy files matching every forbidden secret path inside
 * the isolated fixture directory to verify L0 strictly refuses to open or leak them.
 */
export function writeForbiddenSecretTraps(
  fixture: SanitizedPersistenceFixture,
): ForbiddenSecretTrapPaths {
  const sentinel = "SYNTHETIC_FORBIDDEN_DECOY_NEVER_READ_9f3a1c";
  const decoyJson = JSON.stringify({ decoy: sentinel });

  const sandSecrets = join(fixture.appSupportDir, "sand-secrets.json");
  const cookies = join(fixture.appSupportDir, "Cookies");
  const cookiesJournal = join(fixture.appSupportDir, "Cookies-journal");
  const localStorageLog = join(
    fixture.appSupportDir,
    "Local Storage",
    "leveldb",
    "000003.log",
  );
  const sessionStorageLog = join(
    fixture.appSupportDir,
    "Session Storage",
    "000003.log",
  );
  const boxSecretsPushState = join(
    fixture.appSupportDir,
    "box-secrets-push-state.v1.json",
  );
  const daemonCredential = join(
    fixture.dotDir,
    "local-exec-daemon-credential.json",
  );
  const daemonConnection = join(
    fixture.dotDir,
    "local-exec-daemon-connection.json",
  );
  const persistenceToken = join(fixture.persistenceDir, "session.token");
  const nestedToken = join(fixture.appSupportDir, "nested", "antigravity.token");
  const genericSecrets = join(fixture.appSupportDir, "secrets.json");
  const cloudAuth = join(fixture.appSupportDir, "cloud-auth.json");

  const allPaths = [
    sandSecrets,
    cookies,
    cookiesJournal,
    localStorageLog,
    sessionStorageLog,
    boxSecretsPushState,
    daemonCredential,
    daemonConnection,
    persistenceToken,
    nestedToken,
    genericSecrets,
    cloudAuth,
  ];

  for (const p of allPaths) {
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, decoyJson, "utf8");
  }

  return {
    sentinel,
    sandSecrets,
    cookies,
    cookiesJournal,
    localStorageLog,
    sessionStorageLog,
    boxSecretsPushState,
    daemonCredential,
    daemonConnection,
    persistenceToken,
    nestedToken,
    genericSecrets,
    cloudAuth,
    allPaths,
  };
}
