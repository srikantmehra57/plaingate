import { spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";

const hookPath = path.resolve("plugin/dist/plaingate-hook.mjs");
const cliPath = path.resolve("dist/cli.mjs");

function event(toolName: string, toolInput: Record<string, unknown>, cwd = process.cwd()) {
  return { cwd, hook_event_name: "PreToolUse", tool_name: toolName, tool_input: toolInput };
}

function runHook(input: unknown, options: { cwd?: string; closeStdout?: boolean } = {}): Promise<{ stdout: string; stderr: string; code: number | null }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [hookPath], { cwd: options.cwd ?? process.cwd(), stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += String(chunk); });
    child.stderr.on("data", (chunk) => { stderr += String(chunk); });
    child.once("error", reject);
    child.once("close", (code) => resolve({ stdout, stderr, code }));
    if (options.closeStdout) child.stdout.destroy();
    child.stdin.end(typeof input === "string" ? input : JSON.stringify(input));
  });
}

describe("hook process robustness under stress", () => {
  it("emits a valid ask and exits 0 when stdin never reaches EOF", async () => {
    const child = spawn(process.execPath, [hookPath], { cwd: process.cwd(), stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += String(chunk); });
    child.stderr.on("data", (chunk) => { stderr += String(chunk); });
    child.stdin.write(JSON.stringify(event("Bash", { command: "git push --force origin main" })));
    const closed = new Promise<{ code: number | null }>((resolve) => child.once("close", (code) => resolve({ code })));
    // stdin stays open: the hook must fall back within its own deadline.
    const result = await Promise.race([
      closed.then((entry) => ({ timedOut: false, ...entry })),
      new Promise<{ timedOut: true }>((resolve) => setTimeout(() => resolve({ timedOut: true }), 6_000))
    ]);
    child.kill();
    child.stdin.destroy();
    expect(result.timedOut).toBe(false);
    if (!result.timedOut) {
      expect(result.code).toBe(0);
      const output = JSON.parse(stdout);
      expect(output.hookSpecificOutput.permissionDecision).toBe("ask");
      expect(stderr).toBe("");
    }
  }, 12_000);

  it("exits 0 when the stdout reader closes before the hook writes", async () => {
    const run = await runHook("not json at all", { closeStdout: true });
    expect(run.code).toBe(0);
  });

  it("resolves relative Write paths against the event cwd, not the process cwd", async () => {
    const temp = await mkdtemp(path.join(os.tmpdir(), "plaingate-relpath-"));
    try {
      const run = await runHook(event("Write", { file_path: "notes.md", content: "hello" }, temp), { cwd: process.cwd() });
      expect(run.code).toBe(0);
      const output = JSON.parse(run.stdout);
      const reason: string = output.hookSpecificOutput.permissionDecisionReason;
      expect(reason).not.toContain(path.join(process.cwd(), "notes.md"));
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  it("reviews MultiEdit events without failing over to the fallback card", async () => {
    const run = await runHook(event("MultiEdit", {
      file_path: path.resolve("src/example.ts"),
      edits: [{ old_string: "a", new_string: "b" }]
    }));
    expect(run.code).toBe(0);
    const output = JSON.parse(run.stdout);
    const reason: string = output.hookSpecificOutput.permissionDecisionReason;
    expect(reason).toContain("EDITS A PROJECT FILE");
  });

  it("reviews an env-wrapped deletion through the bundled hook", async () => {
    const run = await runHook(event("Bash", { command: "env rm -rf uploads" }));
    expect(run.code).toBe(0);
    const output = JSON.parse(run.stdout);
    expect(output.hookSpecificOutput.permissionDecision).toBe("ask");
  });
});

describe("CLI robustness under stress", () => {
  it("analyzes from a working directory outside the repository", async () => {
    const temp = await mkdtemp(path.join(os.tmpdir(), "plaingate-cwd-"));
    try {
      const run = await new Promise<{ stdout: string; code: number | null }>((resolve, reject) => {
        const child = spawn(process.execPath, [cliPath, "analyze", "--shell", "git status", "--json"], { cwd: temp });
        let stdout = "";
        child.stdout.on("data", (chunk) => { stdout += String(chunk); });
        child.once("error", reject);
        child.once("close", (code) => resolve({ stdout, code }));
      });
      expect(run.code).toBe(0);
      const parsed = JSON.parse(run.stdout);
      expect(parsed.risk.attention).toBe("routine");
      expect(parsed.policy.behavior).toBe("pass");
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });

  it("reports a malformed event file without crashing the process contract", async () => {
    const temp = await mkdtemp(path.join(os.tmpdir(), "plaingate-bad-"));
    try {
      const badFile = path.join(temp, "bad.json");
      await writeFile(badFile, "{not json");
      const run = await new Promise<{ code: number | null; stderr: string }>((resolve, reject) => {
        const child = spawn(process.execPath, [cliPath, "analyze", "--claude-event", badFile], { cwd: temp });
        let stderr = "";
        child.stderr.on("data", (chunk) => { stderr += String(chunk); });
        child.once("error", reject);
        child.once("close", (code) => resolve({ code, stderr }));
      });
      expect(run.code).not.toBe(null);
      expect(run.stderr).not.toContain("at ");
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  });
});
