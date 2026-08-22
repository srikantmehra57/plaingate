import { spawn } from "node:child_process";
import path from "node:path";
import { describe, expect, it } from "vitest";

function runHook(input: unknown): Promise<{ stdout: string; stderr: string; code: number | null }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.resolve("plugin/dist/plaingate-hook.mjs")], {
      cwd: process.cwd(),
      stdio: ["pipe", "pipe", "pipe"]
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => { stdout += String(chunk); });
    child.stderr.on("data", (chunk) => { stderr += String(chunk); });
    child.once("error", reject);
    child.once("close", (code) => resolve({ stdout, stderr, code }));
    child.stdin.end(typeof input === "string" ? input : JSON.stringify(input));
  });
}

function reasonFrom(run: { stdout: string }): string {
  const output = JSON.parse(run.stdout) as {
    hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string };
  };
  expect(output.hookSpecificOutput.permissionDecision).toBe("ask");
  expect(output.hookSpecificOutput.permissionDecisionReason.split("\n").length).toBeLessThanOrEqual(7);
  return output.hookSpecificOutput.permissionDecisionReason;
}

describe("bundled Claude hook", () => {
  it("asks for a meaningful action", async () => {
    const run = await runHook({
      cwd: process.cwd(),
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "git push --force origin main" }
    });
    expect(run.code).toBe(0);
    expect(run.stderr).toBe("");
    const output = JSON.parse(run.stdout) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
    expect(output.hookSpecificOutput.permissionDecision).toBe("ask");
    expect(output.hookSpecificOutput.permissionDecisionReason).toContain("OVERWRITE SHARED HISTORY");
  });

  it("stays silent for routine pass-through", async () => {
    const run = await runHook({
      cwd: process.cwd(),
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "git status" }
    });
    expect(run.code).toBe(0);
    expect(run.stdout).toBe("");
  });

  it("reviews a package test that rebuilds project artifacts", async () => {
    const run = await runHook({
      cwd: process.cwd(),
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_input: { command: "npm test" }
    });
    expect(run.code).toBe(0);
    expect(reasonFrom(run)).toContain("TESTS ALSO CHANGE FILES");
  });

  it("fails internally to an unknown ask", async () => {
    const run = await runHook("not json");
    const output = JSON.parse(run.stdout) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
    expect(output.hookSpecificOutput.permissionDecision).toBe("ask");
    expect(output.hookSpecificOutput.permissionDecisionReason).toContain("ANALYSIS INCOMPLETE");
    expect(output.hookSpecificOutput.permissionDecisionReason).toContain("WHY    Review required");
    expect(output.hookSpecificOutput.permissionDecisionReason).not.toContain("internal analysis error");
    expect(output.hookSpecificOutput.permissionDecisionReason).not.toContain("not json");
  });

  it("reviews a Write without exposing proposed secret content", async () => {
    const run = await runHook({
      cwd: process.cwd(),
      hook_event_name: "PreToolUse",
      tool_name: "Write",
      tool_use_id: "write-1",
      tool_input: { file_path: path.resolve(".env"), content: "API_KEY=super-secret-value" }
    });
    const reason = reasonFrom(run);
    expect(reason).toContain("SENSITIVE CONFIGURATION");
    expect(reason).not.toContain("super-secret-value");
  });

  it("reviews an ordinary Edit", async () => {
    const run = await runHook({
      cwd: process.cwd(),
      hook_event_name: "PreToolUse",
      tool_name: "Edit",
      tool_input: {
        file_path: path.resolve("src/example.ts"),
        old_string: "const enabled = false;",
        new_string: "const enabled = true;",
        replace_all: false
      }
    });
    expect(reasonFrom(run)).toContain("EDITS A PROJECT FILE");
  });

  it("keeps a read-only PowerShell action silent", async () => {
    const run = await runHook({
      cwd: process.cwd(),
      hook_event_name: "PreToolUse",
      tool_name: "PowerShell",
      tool_input: { command: "Get-ChildItem ." }
    });
    expect(run.code).toBe(0);
    expect(run.stdout).toBe("");
  });

  it("reviews a background Bash mutation before launch", async () => {
    const run = await runHook({
      cwd: process.cwd(),
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      session_id: "session-1",
      prompt_id: "prompt-1",
      agent_id: "agent-1",
      agent_type: "Explore",
      tool_use_id: "background-1",
      tool_input: { command: "mkdir background-output", run_in_background: true }
    });
    expect(reasonFrom(run)).toContain("CREATES A FOLDER");
  });
});
