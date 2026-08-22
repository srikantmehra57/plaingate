import { randomUUID } from "node:crypto";
import { claudePreToolUseSchema, type ClaudePreToolUseEvent } from "../../contracts/schemas.js";
import type { NormalizedActionV1 } from "../../contracts/types.js";

export function parseClaudeEvent(input: unknown): ClaudePreToolUseEvent {
  return claudePreToolUseSchema.parse(input);
}

export function normalizeClaudeEvent(event: ClaudePreToolUseEvent): NormalizedActionV1 {
  const source: NormalizedActionV1["source"] = {
    adapter: "claude-code",
    toolName: event.tool_name
  };
  if (event.session_id) source.sessionId = event.session_id;
  if (event.prompt_id) source.promptId = event.prompt_id;
  if (event.tool_use_id) source.toolCallId = event.tool_use_id;
  if (event.agent_id) source.agentId = event.agent_id;
  if (event.agent_type) source.agentType = event.agent_type;
  if (event.permission_mode) source.permissionMode = event.permission_mode;

  const base = {
    schemaVersion: "1" as const,
    id: event.tool_use_id || randomUUID(),
    observedAt: new Date().toISOString(),
    source,
    cwd: event.cwd
  };

  if (event.tool_name === "Bash" || event.tool_name === "PowerShell") {
    const description = event.tool_input.description;
    return {
      ...base,
      payload: {
        kind: "shell",
        dialect: event.tool_name === "Bash" ? "bash" : "powershell",
        command: event.tool_input.command,
        ...(description ? { description } : {}),
        runInBackground: event.tool_input.run_in_background ?? false
      }
    };
  }
  if (event.tool_name === "Write") {
    return {
      ...base,
      payload: {
        kind: "file-write",
        path: event.tool_input.file_path,
        content: event.tool_input.content
      }
    };
  }
  if (event.tool_name === "MultiEdit") {
    return {
      ...base,
      payload: {
        kind: "file-edit",
        path: event.tool_input.file_path,
        oldText: event.tool_input.edits.map((edit) => edit.old_string).join("\n"),
        newText: event.tool_input.edits.map((edit) => edit.new_string).join("\n"),
        replaceAll: event.tool_input.edits.some((edit) => edit.replace_all === true)
      }
    };
  }
  return {
    ...base,
    payload: {
      kind: "file-edit",
      path: event.tool_input.file_path,
      oldText: event.tool_input.old_string,
      newText: event.tool_input.new_string,
      replaceAll: event.tool_input.replace_all ?? false
    }
  };
}
