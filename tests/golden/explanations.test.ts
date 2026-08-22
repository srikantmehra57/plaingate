import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { analyzeAction, shellAction } from "../../src/analyze.js";
import { renderClaudeHookOutput, renderExplanation } from "../../src/render/text.js";

describe("human-facing output", () => {
  it("renders dependency consequences and native ask output", async () => {
    const result = await analyzeAction(shellAction("npm install axios", process.cwd()));
    const text = renderExplanation(result.explanation);
    expect(text).toContain("╭─ PLAIN GATE REVIEW");
    expect(text).toContain("│ ACTION");
    expect(text).toContain("│ EFFECT");
    expect(text).toContain("│ UNDO");
    expect(text).toContain("╰─ WHY");
    expect(text).toContain("project dependency manifest and lockfile");
    expect(text.split("\n").length).toBeLessThanOrEqual(7);
    const hook = renderClaudeHookOutput(result.policy.behavior, result.explanation) as {
      hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string };
    };
    expect(hook.hookSpecificOutput.permissionDecision).toBe("ask");
    expect(hook.hookSpecificOutput.permissionDecisionReason.length).toBeLessThanOrEqual(1_200);
  });

  it("does not emit a hook decision for a routine action", async () => {
    const cwd = await mkdtemp(path.join(os.tmpdir(), "plaingate-pure-test-"));
    try {
      await writeFile(
        path.join(cwd, "package.json"),
        JSON.stringify({ name: "pure-test-fixture", private: true, scripts: { test: "node --test" } })
      );
      const result = await analyzeAction(shellAction("npm test", cwd));
      expect(renderClaudeHookOutput(result.policy.behavior, result.explanation)).toBeUndefined();
    } finally {
      await rm(cwd, { recursive: true, force: true });
    }
  });

  it("explains when a test script also changes files", async () => {
    const result = await analyzeAction(shellAction("npm test", process.cwd()));
    const text = renderExplanation(result.explanation);
    expect(result.policy.behavior).toBe("ask");
    expect(text).toContain("TESTS ALSO CHANGE FILES");
    expect(text).toContain("Tests will run, and generated or project files may also be rebuilt or rewritten.");
  });
});
