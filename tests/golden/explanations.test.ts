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
    const result = await analyzeAction(shellAction("npm test", process.cwd()));
    expect(renderClaudeHookOutput(result.policy.behavior, result.explanation)).toBeUndefined();
  });
});
