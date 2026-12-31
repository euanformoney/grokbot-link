/**
 * Virtual Group Orchestrator (`~/.grokbot-link/groups.json`).
 *
 * Implements simple fan-out and serial multi-bot group orchestration integrated
 * with group Markdown memory and ControlPlaneDb Run lifecycles, plus merging
 * with any native Grok Bot groups (`isGroup === true`).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import type {
  BotRecord,
  GroupMemberRef,
  GroupRecord,
} from "../transports/types.js";
import {
  assertNotForbiddenSecretPath,
  writePrivateFileAtomic,
} from "../core/config.js";
import type {
  RunDeliverable,
  RunOutput,
  RunOutputMessage,
} from "../core/db.js";
import { badRequest, notFound } from "../core/errors.js";
import type { MemoryManager } from "./memory.js";

export type VirtualGroupMode = "fanout" | "serial";

export interface StoredVirtualGroup {
  id: string;
  name: string;
  members: GroupMemberRef[];
  adminId: string | null;
  mode: VirtualGroupMode;
  workDir: string | null;
  description?: string;
  createdAt: string;
  updatedAt: string;
}

interface GroupsFileDoc {
  version: 1;
  groups: StoredVirtualGroup[];
}

export interface CreateVirtualGroupInput {
  id?: string;
  name: string;
  members: GroupMemberRef[];
  mode?: VirtualGroupMode;
  adminId?: string | null;
  workDir?: string | null;
  description?: string;
}

export interface UpdateVirtualGroupInput {
  name?: string;
  members?: GroupMemberRef[];
  mode?: VirtualGroupMode;
  adminId?: string | null;
  workDir?: string | null;
  description?: string;
}

export interface MemberDispatchInput {
  member: GroupMemberRef;
  prompt: string;
  groupId: string;
  groupName: string;
  stepIndex: number;
  totalSteps: number;
  signal?: AbortSignal;
}

export interface MemberDispatchResult {
  ok: boolean;
  botId: string;
  botName: string;
  text: string;
  deliverables?: RunDeliverable[];
  error?: { code: string; message: string };
}

export interface GroupTurnResult {
  ok: boolean;
  output: RunOutput;
  memberResults: MemberDispatchResult[];
  succeededCount: number;
  failedCount: number;
}

export class VirtualGroupOrchestrator {
  readonly groupsFilePath: string;
  private readonly groupQueues = new Map<string, Promise<unknown>>();
  private readonly activeGroupIds = new Set<string>();

  constructor(groupsFilePath: string) {
    assertNotForbiddenSecretPath(groupsFilePath);
    this.groupsFilePath = groupsFilePath;
  }

  private loadRaw(): StoredVirtualGroup[] {
    if (!fs.existsSync(this.groupsFilePath)) return [];
    const parsed = JSON.parse(
      fs.readFileSync(this.groupsFilePath, "utf8"),
    ) as GroupsFileDoc;
    return Array.isArray(parsed?.groups) ? parsed.groups : [];
  }

  private saveRaw(groups: StoredVirtualGroup[]): void {
    const doc: GroupsFileDoc = {
      version: 1,
      groups,
    };
    writePrivateFileAtomic(
      this.groupsFilePath,
      `${JSON.stringify(doc, null, 2)}\n`,
    );
  }

  private toGroupRecord(g: StoredVirtualGroup): GroupRecord {
    return {
      id: g.id,
      name: g.name,
      kind: "virtual",
      members: g.members.map((m) => ({ ...m })),
      adminId: g.adminId,
      mode: g.mode,
      workDir: g.workDir,
      goal: null,
      ...(g.description ? { description: g.description } : {}),
      busy: this.activeGroupIds.has(g.id),
      createdAt: g.createdAt,
      updatedAt: g.updatedAt,
    };
  }

  listVirtualGroups(): GroupRecord[] {
    return this.loadRaw().map((g) => this.toGroupRecord(g));
  }

  /**
   * Combines Grok Bot native groups (`isGroup === true` from L0 roster) with
   * local virtual groups.
   */
  listCombinedGroups(rosterBots: BotRecord[]): GroupRecord[] {
    const botById = new Map(rosterBots.map((b) => [b.id, b]));
    const nativeGroups: GroupRecord[] = rosterBots
      .filter((b) => b.isGroup)
      .map((b) => ({
        id: b.id,
        name: b.name,
        kind: "native" as const,
        members: (b.memberIds ?? []).map((mid) => ({
          id: mid,
          name: botById.get(mid)?.name ?? mid,
        })),
        adminId: null,
        mode: "native" as const,
        workDir: null,
        goal: null,
        ...(b.description ? { description: b.description } : {}),
        busy: b.busy || this.activeGroupIds.has(b.id),
        ...(b.createdAt ? { createdAt: b.createdAt } : {}),
        ...(b.updatedAt ? { updatedAt: b.updatedAt } : {}),
      }));

    return [...nativeGroups, ...this.listVirtualGroups()];
  }

  resolveGroup(
    ref: string,
    rosterBots: BotRecord[] = [],
  ): GroupRecord | null {
    const needle = ref.trim();
    if (!needle) return null;
    const all = this.listCombinedGroups(rosterBots);
    const byId = all.find((g) => g.id === needle);
    if (byId) return byId;
    const exactName = all.find((g) => g.name === needle);
    if (exactName) return exactName;
    const lower = needle.toLowerCase();
    return all.find((g) => g.name.toLowerCase() === lower) ?? null;
  }

  createGroup(input: CreateVirtualGroupInput): GroupRecord {
    const name = (input.name ?? "").trim();
    if (!name || name.length > 80) {
      throw badRequest("Group name must be between 1 and 80 characters.");
    }
    if (!Array.isArray(input.members) || input.members.length === 0) {
      throw badRequest("Group must include at least one member.");
    }

    const existing = this.loadRaw();
    if (
      existing.some((g) => g.name.toLowerCase() === name.toLowerCase())
    ) {
      throw badRequest(`Virtual group named '${name}' already exists.`);
    }

    const dedupedMembers: GroupMemberRef[] = [];
    const seen = new Set<string>();
    for (const m of input.members) {
      const id = (m.id ?? "").trim();
      const memberName = (m.name ?? "").trim() || id;
      if (!id || seen.has(id)) continue;
      seen.add(id);
      dedupedMembers.push({ id, name: memberName });
    }
    if (dedupedMembers.length === 0) {
      throw badRequest("Group must include at least one valid member.");
    }

    const now = new Date().toISOString();
    const record: StoredVirtualGroup = {
      id: input.id?.trim() || `vgrp_${crypto.randomBytes(6).toString("hex")}`,
      name,
      members: dedupedMembers,
      adminId: input.adminId ?? dedupedMembers[0].id,
      mode: input.mode === "serial" ? "serial" : "fanout",
      workDir: input.workDir ?? null,
      ...(input.description ? { description: input.description.trim() } : {}),
      createdAt: now,
      updatedAt: now,
    };

    this.saveRaw([...existing, record]);
    return this.toGroupRecord(record);
  }

  updateGroup(
    groupId: string,
    patch: UpdateVirtualGroupInput,
  ): GroupRecord {
    const groups = this.loadRaw();
    const idx = groups.findIndex((g) => g.id === groupId);
    if (idx === -1) {
      throw notFound(`Virtual group '${groupId}' not found.`, "group/not-found");
    }

    const current = groups[idx];
    const next: StoredVirtualGroup = {
      ...current,
      ...(patch.name !== undefined ? { name: patch.name.trim() } : {}),
      ...(patch.members !== undefined ? { members: patch.members } : {}),
      ...(patch.mode !== undefined
        ? { mode: patch.mode === "serial" ? "serial" : "fanout" }
        : {}),
      ...(patch.adminId !== undefined ? { adminId: patch.adminId } : {}),
      ...(patch.workDir !== undefined ? { workDir: patch.workDir } : {}),
      ...(patch.description !== undefined
        ? { description: patch.description }
        : {}),
      updatedAt: new Date().toISOString(),
    };

    if (!next.name) {
      throw badRequest("Group name cannot be empty.");
    }
    if (next.members.length === 0) {
      throw badRequest("Group must retain at least one member.");
    }

    groups[idx] = next;
    this.saveRaw(groups);
    return this.toGroupRecord(next);
  }

  deleteGroup(groupId: string): boolean {
    const groups = this.loadRaw();
    const next = groups.filter((g) => g.id !== groupId);
    if (next.length === groups.length) return false;
    this.saveRaw(next);
    return true;
  }

  isGroupBusy(groupId: string): boolean {
    return this.activeGroupIds.has(groupId);
  }

  /**
   * Serializes concurrent turns against the same group room to prevent prompt interleaving.
   */
  private enqueueGroupExecution<T>(
    groupId: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    const prev = this.groupQueues.get(groupId) ?? Promise.resolve();
    const next = prev
      .catch(() => undefined)
      .then(async () => {
        this.activeGroupIds.add(groupId);
        try {
          return await fn();
        } finally {
          this.activeGroupIds.delete(groupId);
        }
      });

    this.groupQueues.set(groupId, next);
    next.finally(() => {
      if (this.groupQueues.get(groupId) === next) {
        this.groupQueues.delete(groupId);
      }
    });
    return next;
  }

  /**
   * Executes a virtual group turn in either `fanout` (parallel) or `serial` (chained) mode.
   */
  async executeGroupTurn(input: {
    group: GroupRecord;
    text: string;
    mentions?: string[];
    memoryManager?: MemoryManager;
    dispatchMember: (req: MemberDispatchInput) => Promise<MemberDispatchResult>;
    signal?: AbortSignal;
  }): Promise<GroupTurnResult> {
    return this.enqueueGroupExecution(input.group.id, async () => {
      const targetMembers = selectTargetMembers(
        input.group.members,
        input.mentions,
      );
      if (targetMembers.length === 0) {
        throw badRequest(
          `No matching members found in group '${input.group.name}'.`,
        );
      }

      let memoryHeader = "";
      if (input.memoryManager) {
        const mem = input.memoryManager.readMemory({
          kind: "group",
          id: input.group.id,
        });
        if (mem.entries.length > 0) {
          const bullets = mem.entries
            .slice(0, 12)
            .map((e) => `- ${e.text}`)
            .join("\n");
          memoryHeader = `[Shared Group Memory: ${input.group.name}]\n${bullets}\n\n`;
        }
      }

      const memberResults: MemberDispatchResult[] = [];
      const mode: VirtualGroupMode =
        input.group.mode === "serial" ? "serial" : "fanout";

      if (mode === "fanout") {
        const settled = await Promise.all(
          targetMembers.map(async (member, idx) => {
            const prompt = `${memoryHeader}[Group: ${input.group.name} | Role: ${member.name}]\n${input.text}`;
            try {
              return await input.dispatchMember({
                member,
                prompt,
                groupId: input.group.id,
                groupName: input.group.name,
                stepIndex: idx,
                totalSteps: targetMembers.length,
                signal: input.signal,
              });
            } catch (err) {
              return {
                ok: false,
                botId: member.id,
                botName: member.name,
                text: "",
                error: {
                  code: "transport/unavailable",
                  message: err instanceof Error ? err.message : String(err),
                },
              } satisfies MemberDispatchResult;
            }
          }),
        );
        memberResults.push(...settled);
      } else {
        const priorTranscript: string[] = [];
        for (let idx = 0; idx < targetMembers.length; idx += 1) {
          if (input.signal?.aborted) break;
          const member = targetMembers[idx];
          const priorSection =
            priorTranscript.length > 0
              ? `\n\n[Previous Member Contributions]\n${priorTranscript.join("\n\n")}\n`
              : "";
          const prompt = `${memoryHeader}[Group: ${input.group.name} | Step ${idx + 1}/${targetMembers.length} | Member: ${member.name}]\n${input.text}${priorSection}`;
          let result: MemberDispatchResult;
          try {
            result = await input.dispatchMember({
              member,
              prompt,
              groupId: input.group.id,
              groupName: input.group.name,
              stepIndex: idx,
              totalSteps: targetMembers.length,
              signal: input.signal,
            });
          } catch (err) {
            result = {
              ok: false,
              botId: member.id,
              botName: member.name,
              text: "",
              error: {
                code: "transport/unavailable",
                message: err instanceof Error ? err.message : String(err),
              },
            };
          }
          memberResults.push(result);
          if (result.ok && result.text.trim()) {
            priorTranscript.push(`### ${member.name}\n${result.text.trim()}`);
          }
        }
      }

      const now = Date.now();
      const messages: RunOutputMessage[] = memberResults
        .filter((r) => r.ok && r.text.length > 0)
        .map((r) => ({
          botId: r.botId,
          name: r.botName,
          text: r.text,
          time: now,
        }));

      const deliverables: RunDeliverable[] = [];
      for (const r of memberResults) {
        if (r.deliverables) {
          deliverables.push(...r.deliverables);
        }
      }

      const combinedText = memberResults
        .map((r) =>
          r.ok
            ? `### ${r.botName}\n${r.text}`
            : `### ${r.botName} (failed)\n${r.error?.message ?? "Dispatch failed"}`,
        )
        .join("\n\n");

      const succeededCount = memberResults.filter((r) => r.ok).length;
      const failedCount = memberResults.length - succeededCount;

      return {
        ok: succeededCount > 0,
        output: {
          text: combinedText,
          truncated: false,
          fullFileRef: null,
          messages,
          deliverables,
        },
        memberResults,
        succeededCount,
        failedCount,
      };
    });
  }
}

function selectTargetMembers(
  members: GroupMemberRef[],
  mentions?: string[],
): GroupMemberRef[] {
  if (!mentions || mentions.length === 0) {
    return members;
  }
  const needles = mentions.map((m) => m.replace(/^@/, "").trim().toLowerCase());
  const selected: GroupMemberRef[] = [];
  const seen = new Set<string>();
  for (const needle of needles) {
    const match = members.find(
      (m) =>
        m.id.toLowerCase() === needle || m.name.toLowerCase() === needle,
    );
    if (match && !seen.has(match.id)) {
      seen.add(match.id);
      selected.push(match);
    }
  }
  return selected.length > 0 ? selected : members;
}
