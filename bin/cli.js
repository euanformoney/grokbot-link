#!/usr/bin/env node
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
 * Ultra-thin Node ESM CLI entry point for `grokbot-link` (`gblink`).
 *
 * Zero top-level runtime imports from `dist/` or `node:sqlite`:
 * - Sub-30ms cold start regardless of current working directory.
 * - Keeps `stderr` completely free of Node 22/24 `ExperimentalWarning` noise
 *   when running `grokbot-link mcp` in thin-proxy mode or L0 read commands.
 */

import { existsSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const BIN_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(BIN_DIR, "..");
const DIST_DIR = resolve(REPO_ROOT, "dist");

const MIN_NODE_MAJOR = 22;
const MIN_NODE_MINOR = 13;

/** Commands routed directly to `dist/cli/commands.js` -> `runCommandCli(cmd, args)`. */
const DIRECT_COMMANDS = new Set([
  "bots",
  "routines",
  "usage",
  "inbox",
  "trace",
  "search-x",
  "memory",
  "events",
  "groups",
  "serve",
  "version",
  "help",
]);

/** Supported top-level commands for unknown-command hints. */
const ALL_COMMANDS = [
  "mcp",
  "serve",
  "baton",
  "send",
  "wait",
  "doctor",
  "init",
  "token",
  "webhook",
  "service",
  "bots",
  "routines",
  "usage",
  "inbox",
  "trace",
  "search-x",
  "memory",
  "events",
  "groups",
  "fleet",
  "top",
  "version",
  "help",
];

function checkNodeVersion() {
  const raw = process.versions.node ?? "0.0.0";
  const parts = raw.split(".").map((n) => Number.parseInt(n, 10) || 0);
  const major = parts[0] ?? 0;
  const minor = parts[1] ?? 0;
  if (
    major < MIN_NODE_MAJOR ||
    (major === MIN_NODE_MAJOR && minor < MIN_NODE_MINOR)
  ) {
    process.stderr.write(
      `grokbot-link: Node.js >=${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0 is required (detected v${raw}).\n`,
    );
    return false;
  }
  return true;
}

export function resolveDistModulePath(relPath) {
  return resolve(DIST_DIR, relPath);
}

async function loadCompiledModule(relPath) {
  const fullPath = resolveDistModulePath(relPath);
  if (!existsSync(fullPath)) {
    const err = new Error(
      `Compiled module not found: dist/${relPath}.\n` +
        `Build the TypeScript sources first by running:\n` +
        `  npm run build\n` +
        `from the grokbot-link package directory (${REPO_ROOT}).`,
    );
    err.code = "GROKBOT_LINK_NOT_BUILT";
    throw err;
  }
  return await import(pathToFileURL(fullPath).href);
}

function normalizeCommand(raw) {
  if (!raw) return "help";
  if (raw === "--help" || raw === "-h") return "help";
  if (raw === "--version" || raw === "-v" || raw === "-V") return "version";
  return raw;
}

function formatError(err) {
  if (err && typeof err === "object" && err.code === "GROKBOT_LINK_NOT_BUILT") {
    return `grokbot-link: ${err.message}\n`;
  }
  const msg =
    err instanceof Error ? err.message : typeof err === "string" ? err : String(err);
  return `grokbot-link: ${msg}\n`;
}

export async function main(argv = process.argv) {
  if (!checkNodeVersion()) {
    return 1;
  }

  const rawCommand = argv[2];
  const rest = argv.slice(3);
  const command = normalizeCommand(rawCommand);

  try {
    if (command === "mcp") {
      const mod = await loadCompiledModule("control-plane/mcp-stdio.js");
      if (typeof mod.runMcpStdioCli !== "function") {
        throw new Error(
          "dist/control-plane/mcp-stdio.js does not export runMcpStdioCli(). Rebuild with `npm run build`.",
        );
      }
      return await mod.runMcpStdioCli(rest);
    }

    if (command === "baton") {
      const mod = await loadCompiledModule("cli/baton.js");
      if (typeof mod.runBatonCli !== "function") {
        throw new Error(
          "dist/cli/baton.js does not export runBatonCli(). Rebuild with `npm run build`.",
        );
      }
      return await mod.runBatonCli(rest);
    }

    if (command === "send" || command === "wait") {
      const mod = await loadCompiledModule("cli/baton.js");
      if (typeof mod.runBatonCli !== "function") {
        throw new Error(
          "dist/cli/baton.js does not export runBatonCli(). Rebuild with `npm run build`.",
        );
      }
      return await mod.runBatonCli([command, ...rest]);
    }

    if (command === "doctor") {
      const mod = await loadCompiledModule("cli/doctor.js");
      if (typeof mod.runDoctorCli !== "function") {
        throw new Error(
          "dist/cli/doctor.js does not export runDoctorCli(). Rebuild with `npm run build`.",
        );
      }
      return await mod.runDoctorCli(rest);
    }

    if (
      command === "init" ||
      command === "token" ||
      command === "webhook" ||
      command === "service"
    ) {
      const mod = await loadCompiledModule("cli/init.js");
      const fnMap = {
        init: mod.runInitCli,
        token: mod.runTokenCli,
        webhook: mod.runWebhookCli,
        service: mod.runServiceCli,
      };
      const runner = fnMap[command];
      if (typeof runner !== "function") {
        throw new Error(
          `dist/cli/init.js does not export handler for '${command}'. Rebuild with \`npm run build\`.`,
        );
      }
      return await runner(rest);
    }

    if (command === "fleet") {
      const mod = await loadCompiledModule("cli/fleet.js");
      if (typeof mod.runFleetCli !== "function") {
        throw new Error(
          "dist/cli/fleet.js does not export runFleetCli(). Rebuild with `npm run build`.",
        );
      }
      return await mod.runFleetCli(rest);
    }

    if (command === "top") {
      const mod = await loadCompiledModule("cli/top.js");
      if (typeof mod.runTopCli !== "function") {
        throw new Error(
          "dist/cli/top.js does not export runTopCli(). Rebuild with `npm run build`.",
        );
      }
      return await mod.runTopCli(rest);
    }

    if (DIRECT_COMMANDS.has(command)) {
      const mod = await loadCompiledModule("cli/commands.js");
      if (typeof mod.runCommandCli !== "function") {
        throw new Error(
          "dist/cli/commands.js does not export runCommandCli(). Rebuild with `npm run build`.",
        );
      }
      return await mod.runCommandCli(command, rest);
    }

    process.stderr.write(
      `grokbot-link: unknown command "${rawCommand}".\n` +
        `Available commands: ${ALL_COMMANDS.join(", ")}\n` +
        `Run \`grokbot-link help\` for detailed usage.\n`,
    );
    return 1;
  } catch (err) {
    process.stderr.write(formatError(err));
    return 1;
  }
}

function invokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    return (
      realpathSync(fileURLToPath(import.meta.url)) ===
      realpathSync(process.argv[1])
    );
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
}

function flushStream(stream) {
  return new Promise((resolveDone) => {
    if (!stream || stream.destroyed || !stream.writable) {
      resolveDone();
      return;
    }
    try {
      stream.write("", () => resolveDone());
    } catch {
      resolveDone();
    }
  });
}

if (invokedDirectly()) {
  const ignoreEpipe = (err) => {
    if (err && err.code === "EPIPE") {
      process.exit(0);
    }
  };
  process.stdout.on("error", ignoreEpipe);
  process.stderr.on("error", ignoreEpipe);

  main(process.argv)
    .then(async (code) => {
      const exitCode = Number.isInteger(code) ? code : 0;
      process.exitCode = exitCode;
      await Promise.all([
        flushStream(process.stdout),
        flushStream(process.stderr),
      ]);
      process.exit(exitCode);
    })
    .catch((err) => {
      process.stderr.write(formatError(err));
      process.exit(1);
    });
}
