#!/usr/bin/env node
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { analyzeAction, PLAINGATE_VERSION, shellAction } from "./analyze.js";
import { normalizeClaudeEvent, parseClaudeEvent } from "./adapters/claude/normalize.js";
import { fallbackExplanation } from "./fallback.js";
import { renderExplanation } from "./render/text.js";

const execFileAsync = promisify(execFile);

function valueAfter(args: string[], flag: string): string | undefined {
  const index = args.indexOf(flag);
  return index >= 0 ? args[index + 1] : undefined;
}

async function readInput(reference: string): Promise<string> {
  if (reference === "-") {
    const chunks: Buffer[] = [];
    for await (const chunk of process.stdin) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    return Buffer.concat(chunks).toString("utf8");
  }
  return readFile(reference, "utf8");
}

async function doctor(): Promise<number> {
  const checks: Array<{ name: string; ok: boolean; detail: string }> = [];
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  checks.push({ name: "Node.js", ok: nodeMajor >= 20, detail: process.versions.node });
  try {
    const { stdout } = await execFileAsync("claude", ["--version"], { timeout: 1_500, encoding: "utf8", windowsHide: true });
    const version = stdout.match(/\d+\.\d+\.\d+/)?.[0] ?? stdout.trim();
    const [major = 0, minor = 0, patch = 0] = version.split(".").map(Number);
    const supported = major > 2 || (major === 2 && (minor > 1 || (minor === 1 && patch >= 211)));
    checks.push({ name: "Claude Code", ok: supported, detail: version });
  } catch {
    checks.push({ name: "Claude Code", ok: false, detail: "not found" });
  }
  const moduleDirectory = path.dirname(fileURLToPath(import.meta.url));
  const packagedPluginRoot = path.resolve(moduleDirectory, "..");
  const checkoutPluginRoot = path.resolve(moduleDirectory, "../plugin");
  const pluginRoot = process.env.CLAUDE_PLUGIN_ROOT
    ?? (existsSync(path.join(packagedPluginRoot, ".claude-plugin", "plugin.json"))
      ? packagedPluginRoot
      : checkoutPluginRoot);
  for (const asset of ["tree-sitter.wasm", "tree-sitter-bash.wasm"]) {
    try {
      await readFile(path.join(pluginRoot, "assets", asset));
      checks.push({ name: asset, ok: true, detail: "present" });
    } catch {
      checks.push({ name: asset, ok: false, detail: "missing" });
    }
  }
  for (const check of checks) process.stdout.write(`${check.ok ? "✓" : "✗"} ${check.name}: ${check.detail}\n`);
  process.stdout.write("\nPlainGate is advisory. If its hook fails, Claude Code's native permission flow applies.\n");
  return checks.every((check) => check.ok) ? 0 : 1;
}

function usage(): void {
  process.stdout.write(`PlainGate ${PLAINGATE_VERSION}\n\n`);
  process.stdout.write("Usage:\n");
  process.stdout.write("  plaingate analyze --shell <command> [--cwd <path>] [--powershell] [--json]\n");
  process.stdout.write("  plaingate analyze --claude-event <file|-> [--json]\n");
  process.stdout.write("  plaingate doctor\n");
  process.stdout.write("  plaingate version\n");
}

export async function cliMain(args = process.argv.slice(2)): Promise<number> {
  const command = args[0];
  if (command === "version" || args.includes("--version")) {
    process.stdout.write(`${PLAINGATE_VERSION}\n`);
    return 0;
  }
  if (command === "doctor") return doctor();
  if (command !== "analyze") {
    usage();
    return command ? 1 : 0;
  }
  const shell = valueAfter(args, "--shell");
  const eventReference = valueAfter(args, "--claude-event");
  if (!shell && !eventReference) {
    process.stderr.write("Provide --shell <command> or --claude-event <file|->.\n");
    return 1;
  }
  let action;
  if (shell) {
    action = shellAction(shell, path.resolve(valueAfter(args, "--cwd") ?? process.cwd()), args.includes("--powershell") ? "powershell" : "bash");
  } else {
    try {
      action = normalizeClaudeEvent(parseClaudeEvent(JSON.parse(await readInput(eventReference!))));
    } catch {
      process.stderr.write("The Claude event could not be read or does not match the supported schema.\n");
      return 1;
    }
  }
  try {
    const result = await analyzeAction(action);
    process.stdout.write(args.includes("--json") ? `${JSON.stringify(result, null, 2)}\n` : `${renderExplanation(result.explanation)}\n`);
  } catch {
    const explanation = fallbackExplanation(undefined);
    process.stdout.write(args.includes("--json") ? `${JSON.stringify({ explanation, policy: { behavior: "ask", reason: explanation.headline, matchedPolicy: "v1.analysis-fallback" } }, null, 2)}\n` : `${renderExplanation(explanation)}\n`);
  }
  return 0;
}

process.stdout.on("error", () => {
  // A closed or broken pipe must not crash the CLI or change its exit code.
});

process.exitCode = await cliMain();
