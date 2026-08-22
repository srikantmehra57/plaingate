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

  it("preserves subagent, prompt, permission, and background metadata", () => {
    const action = normalizeClaudeEvent(parseClaudeEvent({
      cwd: "/tmp/project",
      hook_event_name: "PreToolUse",
      tool_name: "Bash",
      session_id: "session-1",
      prompt_id: "prompt-1",
      permission_mode: "default",
      tool_use_id: "tool-2",
      agent_id: "agent-1",
      agent_type: "Explore",
      tool_input: { command: "mkdir output", run_in_background: true }
    }));
    expect(action.source).toMatchObject({
      sessionId: "session-1",
      promptId: "prompt-1",
      permissionMode: "default",
      toolCallId: "tool-2",
      agentId: "agent-1",
      agentType: "Explore"
    });
    expect(action.payload.kind).toBe("shell");
    if (action.payload.kind === "shell") expect(action.payload.runInBackground).toBe(true);
  });
});
