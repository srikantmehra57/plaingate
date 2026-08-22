import { describe, expect, it } from "vitest";
import { normalizeClaudeEvent, parseClaudeEvent } from "../../src/adapters/claude/normalize.js";

describe("Claude adapter", () => {
  it("normalizes Bash without trusting its description", () => {
    const action = normalizeClaudeEvent(parseClaudeEvent({
      cwd: "/tmp/project",
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      tool_use_id: "tool-1",
      tool_input: { command: "rm -rf uploads", description: "Just cleaning up" }
    }));
    expect(action.id).toBe("tool-1");
    expect(action.payload.kind).toBe("shell");
    if (action.payload.kind === "shell") expect(action.payload.command).toBe("rm -rf uploads");
  });

  it("rejects malformed Write input", () => {
    expect(() => parseClaudeEvent({
      cwd: "/tmp/project",
      hook_event_name: "PreToolUse",
      tool_name: "Write",
      tool_input: { file_path: "/tmp/x" }
    })).toThrow();
  });
});
