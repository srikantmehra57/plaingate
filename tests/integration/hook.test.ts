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
      tool_input: { command: "npm run test" }
    });
    expect(run.code).toBe(0);
    expect(run.stdout).toBe("");
  });

  it("fails internally to an unknown ask", async () => {
    const run = await runHook("not json");
    const output = JSON.parse(run.stdout) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
    expect(output.hookSpecificOutput.permissionDecision).toBe("ask");
    expect(output.hookSpecificOutput.permissionDecisionReason).toContain("ANALYSIS INCOMPLETE");
    expect(output.hookSpecificOutput.permissionDecisionReason).not.toContain("not json");
  });
});
