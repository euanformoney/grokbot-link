/**
 * Shared transport interfaces & domain models for grokbot-link.
 *
 * Kept dependency-free so core, transport adapters (L0-L5), and control-plane
 * layers share one canonical, strict contract with zero circular imports.
 */

export type ActiveTransportKind =
  | "l0-persistence"
  | "l1-webhook"
  | "l3-xai-search";

export type FutureTransportKind =
  | "l2-connector-hub"
  | "l4-pipe-cdp"
  | "l5-ax-background";

export type TransportKind = ActiveTransportKind | FutureTransportKind;

export type WebhookAuthMode = "bearer" | "standard-webhooks" | "hmac-hex";

export type DeliveryMode =
  | "dropbox"
  | "https-callback"
  | "transcript-sync"
  | "direct-api";

export interface WebhookAliasConfig {
  alias: string;
  url: string;
  /** Secret credential: `crsr_...` for default Routine Webhooks (`authMode: "bearer"`). */
  token: string;
  authMode: WebhookAuthMode;
  botId?: string;
  botName?: string;
  automationId?: string;
  /** Optional public HTTPS relay URL (e.g., Cloudflare Tunnel / Tailscale Funnel). */
  callbackBaseUrl?: string;
  attachDropbox?: boolean;
  description?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface BotLastEntryPreview {
  kind?: string;
  text?: string;
  sessionPreview?: string;
}

export interface BotVoiceConfig {
  voiceId?: string;
  voiceSpeed?: number;
  voiceLanguage?: string;
}

export interface BotRecord {
  id: string;
  name: string;
  role?: string;
  description?: string;
  title?: string;
  isMain: boolean;
  isGroup: boolean;
  private: boolean;
  visibility?: string;
  botType?: string;
  harness?: string;
  origin?: string;
  avatarShape?: string;
  avatarColor?: string;
  avatarPhoto?: string | null;
  memberIds?: string[];
  busy: boolean;
  activeRunCount: number;
  awaitingUserResponse: boolean;
  hasUnread: boolean;
  unreadCount: number;
  unreadThreadCount?: number;
  isSelected?: boolean;
  isPinned?: boolean;
  isHiddenFromSidebar?: boolean;
  isRemovedFromSidebar?: boolean;
  lastActivityAt?: string | null;
  localActivityAt?: string | null;
  lastViewedAt?: string | null;
  createdAt?: string | null;
  updatedAt?: string | null;
  lastEntryPreview?: BotLastEntryPreview | null;
  lastMessageId?: string | null;
  newestEntryId?: string | null;
  voice?: BotVoiceConfig | null;
  viewerIsOwner?: boolean;
  capabilities: string[];
  transports: TransportKind[];
  webhookAlias?: string | null;
}

export interface GroupMemberRef {
  id: string;
  name: string;
}

export interface GroupGoalSummary {
  id: string;
  status: string;
  title: string;
}

export interface GroupRecord {
  id: string;
  name: string;
  kind: "native" | "virtual";
  members: GroupMemberRef[];
  adminId?: string | null;
  mode: "fanout" | "serial" | "native";
  workDir?: string | null;
  goal?: GroupGoalSummary | null;
  description?: string;
  busy: boolean;
  createdAt?: string;
  updatedAt?: string;
}

export interface TranscriptAttachment {
  fileName?: string;
  filePath?: string;
  mimeType?: string;
  byteSize?: number;
  width?: number;
  height?: number;
  fileRef?: string;
}

export interface TranscriptWidgetCard {
  requestId?: string;
  question?: string;
  options?: string[];
  allowCustom?: boolean;
  respondedValue?: unknown;
  widgetSkipped?: boolean;
}

export interface TranscriptPermissionCard {
  requestId?: string;
  kind: "local-tool-permission" | "mobile-tool-permission";
  action?: string;
  recipientName?: string;
  target?: string;
  status?: string;
  summary?: string;
}

export interface TranscriptToolCall {
  callId?: string;
  name: string;
  input?: unknown;
  output?: unknown;
}

export interface TranscriptEntry {
  id: string;
  seq?: number;
  kind: "message" | "send-message" | "event" | "user-attachment" | "notice" | string;
  messageType?:
    | "text"
    | "widget"
    | "attachment"
    | "local-tool-permission"
    | "mobile-tool-permission"
    | "tool-call"
    | "tool-result"
    | string;
  role?: "user" | "assistant" | "system" | "tool" | string;
  author?: string;
  text: string;
  truncated?: boolean;
  fullLength?: number;
  timestamp?: string | null;
  timestampMs?: number | null;
  isStreaming?: boolean;
  fromAgent?: string | null;
  toAgent?: string | null;
  replyTo?: string | null;
  batchId?: string | null;
  clientNonce?: string | null;
  attachments?: TranscriptAttachment[];
  widget?: TranscriptWidgetCard | null;
  permission?: TranscriptPermissionCard | null;
  toolCall?: TranscriptToolCall | null;
  rawEventType?: string;
  metadata?: Record<string, unknown>;
}

export interface TranscriptReadOptions {
  limit?: number;
  cursor?: string;
  includeToolCalls?: boolean;
  includeEvents?: boolean;
  /** Optional soft truncation cap; omitted/undefined returns full untruncated text. */
  maxChars?: number;
}

export interface TranscriptReadResult {
  botId: string;
  botName?: string;
  items: TranscriptEntry[];
  cursor: string | null;
  hasMore: boolean;
  running: boolean;
  persistedAt?: string | null;
  epochHint?: number | null;
  source: "local_cache" | "live";
}

export interface RoutineViewerCapabilities {
  canOpen?: boolean;
  canToggle?: boolean;
  canEdit?: boolean;
  canDelete?: boolean;
}

export interface RoutineRunSummary {
  id?: string;
  status?: string;
  startedAt?: string | null;
  finishedAt?: string | null;
}

export interface RoutineRecord {
  id: string;
  automationId: string;
  botId: string;
  botName?: string;
  name: string;
  isEnabled: boolean;
  triggerType: "cron" | "webhook" | "gmail" | "group" | "unknown" | string;
  schedule?: string | null;
  triggerDescription?: string | null;
  promptPreview?: string | null;
  prompt?: string | null;
  lastRunAt?: string | null;
  nextRunAt?: string | null;
  createdAt?: string | null;
  expiresAt?: string | null;
  provenance?: string | null;
  viewerCapabilities?: RoutineViewerCapabilities;
  recentRuns?: RoutineRunSummary[];
}

export type BudgetStatus = "ok" | "warn" | "blocked" | "unknown";

export interface UsageSnapshot {
  source: "cache" | "live" | "unavailable";
  planLabel?: string | null;
  unifiedPlanName?: string | null;
  percentUsed: number | null;
  remainingPercent: number | null;
  nextResetAt?: string | null;
  nextResetMs?: number | null;
  hoursUntilReset: number | null;
  wouldRefuseSend: boolean;
  additionalUsageLimitHasRoom?: boolean | null;
  prepaidBalanceCents?: number | null;
  onDemand?: boolean | null;
  isSandTrial?: boolean | null;
  isTeamSeat?: boolean | null;
  readAt?: string | null;
  readAtMs?: number | null;
  expiresAt?: string | null;
  expiresAtMs?: number | null;
  stale?: boolean;
  burnRatePerHour?: number | null;
  budgetStatus: BudgetStatus;
}

export interface PermissionInboxItem {
  botId: string;
  botName: string;
  kind:
    | "widget"
    | "local-tool-permission"
    | "mobile-tool-permission"
    | "awaiting_response";
  requestId: string;
  seq?: number | null;
  timestamp?: string | null;
  promptOrAction: string;
  options?: string[];
  allowCustom?: boolean;
  targetMachine?: string | null;
  appRecipient?: string | null;
  status: "pending" | "resolved";
  canRespondViaApi: boolean;
  deepLink: string;
}

export interface Bot2BotEdge {
  fromBotId: string;
  fromBotName: string;
  toBotId: string;
  toBotName: string;
  count: number;
  lastAt: string | null;
}

export interface Bot2BotHandoff {
  id: string;
  fromBotId: string;
  fromBotName: string;
  toBotId: string;
  toBotName: string;
  timestamp: string | null;
  preview: string;
  entryId?: string;
}

export interface Bot2BotTraceResult {
  edges: Bot2BotEdge[];
  handoffs: Bot2BotHandoff[];
  bot2botUiEnabled?: boolean;
}

export interface SendJournalRecord {
  nonce: string;
  accountSlot?: string;
  agentId: string;
  promptPreview?: string;
  attachmentNames?: string[];
  phase?: string;
  createdAtMs?: number | null;
  firstSentAtMs?: number | null;
  ackTimeoutStartedAtMs?: number | null;
  firstFlushAtMs?: number | null;
  failedAtMs?: number | null;
  stuck: boolean;
}

export interface DesktopStatus {
  present: boolean;
  version?: number;
  pid?: number | null;
  pidAlive: boolean;
  appVersion?: string | null;
  startedAt?: string | null;
  startedAtMs?: number | null;
  signedIn?: boolean | null;
}

export interface DaemonStatus {
  present: boolean;
  pid?: number | null;
  alive: boolean;
  startedAt?: string | null;
  servingAt?: string | null;
  servingAgeMs?: number | null;
  inflightCount?: number | null;
  generation?: number | null;
  committedSandboxCount?: number | null;
  standingGrants?: string[];
  supervisorPid?: number | null;
}

export interface UpdateMarker {
  present: boolean;
  phase?: string | null;
  mechanism?: string | null;
  fromVersion?: string | null;
  targetVersion?: string | null;
  attempt?: number | null;
  stagedAt?: string | null;
  stagedAtMs?: number | null;
}

export interface LibraryPinRef {
  id: string;
  title?: string;
  botId?: string;
  pinned?: boolean;
}

export interface RuntimeTelemetry {
  desktop: DesktopStatus;
  daemon: DaemonStatus;
  updateMarker: UpdateMarker;
  hostCapabilities: string[];
  connectedAppCount: number | null;
  libraryPins: LibraryPinRef[];
  activeAccountSlot?: string | null;
  selectedAgentId?: string | null;
  activeVoiceCallAgentId?: string | null;
  experimentalGates?: Record<string, boolean>;
}

export interface TransportCapabilityEntry {
  transport: TransportKind;
  available: boolean;
  configured: boolean;
  status: "ready" | "degraded" | "unconfigured" | "unavailable" | "planned";
  reason?: string;
  capabilities: string[];
  zeroFocusSteal: boolean;
  survivesAwayPark: boolean;
  openDebugPorts: number;
}

export interface CapabilityMatrix {
  generatedAt: string;
  transports: Record<TransportKind, TransportCapabilityEntry>;
  activeTransports: TransportKind[];
  preferredReadTransport: TransportKind | null;
  preferredSendTransport: TransportKind | null;
  preferredXSearchTransport: TransportKind | null;
  quota: UsageSnapshot;
  runtime: RuntimeTelemetry;
}

export interface DispatchAttachmentRef {
  uploadId?: string;
  fileRef?: string;
  localPath?: string;
  name: string;
  mime: string;
  size: number;
  sha256?: string;
}

export interface DispatchRequest {
  runId: string;
  botId?: string;
  botName?: string;
  webhookAlias?: string;
  text: string;
  payload?: Record<string, unknown>;
  attachments?: DispatchAttachmentRef[];
  idempotencyKey?: string;
  authMode?: WebhookAuthMode;
  attachDropbox?: boolean;
  callbackUrl?: string;
  callbackToken?: string;
  outputSchema?: Record<string, unknown>;
  preferredTransport?: TransportKind;
  critical?: boolean;
  waitSeconds?: number;
  signal?: AbortSignal;
}

export interface DispatchDeliverable {
  name: string;
  localPath?: string;
  fileRef?: string;
  mime?: string;
  size?: number;
  sha256?: string;
}

export interface DispatchResult {
  ok: boolean;
  runId: string;
  transport: TransportKind;
  deliveryMode?: DeliveryMode;
  deliveryState:
    | "accepted"
    | "completed"
    | "waiting_human"
    | "failed"
    | "stopped";
  httpStatus?: number;
  remoteRunUuid?: string | null;
  dropboxDir?: string | null;
  dropboxOutputPath?: string | null;
  replyText?: string | null;
  truncated?: boolean;
  deliverables?: DispatchDeliverable[];
  validatedOutput?: unknown;
  quarantineNonce?: string;
  securityFlags?: string[];
  error?: {
    code: string;
    message: string;
    retryable?: boolean;
  };
}

export interface XSearchRequest {
  query: string;
  mode?: "auto" | "fast" | "deep";
  bot?: string;
  allowedHandles?: string[];
  excludedHandles?: string[];
  fromDate?: string;
  toDate?: string;
  limit?: number;
  includeQuotes?: boolean;
  outputSchema?: Record<string, unknown>;
  signal?: AbortSignal;
}

export interface XSearchPostMetrics {
  likes?: number;
  reposts?: number;
  replies?: number;
  views?: number;
}

export interface XSearchPost {
  id?: string;
  url?: string;
  authorHandle?: string;
  authorName?: string;
  createdAt?: string;
  text: string;
  metrics?: XSearchPostMetrics;
  mediaUrls?: string[];
  quotedPost?: {
    url?: string;
    authorHandle?: string;
    text?: string;
  } | null;
}

export interface XSearchCitation {
  title?: string;
  url: string;
}

export interface XSearchResult {
  ok: boolean;
  modeUsed: "fast" | "deep";
  transport: TransportKind;
  available?: boolean;
  reason?: string;
  query: string;
  summary?: string;
  posts: XSearchPost[];
  citations: XSearchCitation[];
  costEstimateUsd?: number;
  quarantinedText?: string;
  quarantineNonce?: string;
  securityFlags?: string[];
  rawArtifactRef?: string | null;
  runId?: string;
  error?: {
    code: string;
    message: string;
  };
}

export interface TransportAdapter {
  readonly kind: TransportKind;
  readonly label: string;
  probe(): Promise<TransportCapabilityEntry>;
  dispatch?(req: DispatchRequest): Promise<DispatchResult>;
  searchX?(req: XSearchRequest): Promise<XSearchResult>;
  cancel?(runId: string): Promise<{ ok: boolean; note?: string }>;
  close?(): Promise<void> | void;
}
