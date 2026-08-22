import { z } from "zod";

const common = {
  session_id: z.string().optional(),
  prompt_id: z.string().optional(),
  transcript_path: z.string().optional(),
  cwd: z.string().min(1),
  permission_mode: z.string().optional(),
  hook_event_name: z.literal("PreToolUse"),
  tool_use_id: z.string().optional(),
  agent_id: z.string().optional(),
  agent_type: z.string().optional()
};

const shellInput = z.object({
  command: z.string(),
  description: z.string().optional(),
  timeout: z.number().optional(),
  run_in_background: z.boolean().optional()
});

export const claudePreToolUseSchema = z.discriminatedUnion("tool_name", [
  z.object({ ...common, tool_name: z.literal("Bash"), tool_input: shellInput }),
  z.object({ ...common, tool_name: z.literal("PowerShell"), tool_input: shellInput }),
  z.object({
    ...common,
    tool_name: z.literal("Write"),
    tool_input: z.object({ file_path: z.string().min(1), content: z.string() })
  }),
  z.object({
    ...common,
    tool_name: z.literal("Edit"),
    tool_input: z.object({
      file_path: z.string().min(1),
      old_string: z.string(),
      new_string: z.string(),
      replace_all: z.boolean().optional()
    })
  }),
  z.object({
    ...common,
    tool_name: z.literal("MultiEdit"),
    tool_input: z.object({
      file_path: z.string().min(1),
      edits: z.array(z.object({
        old_string: z.string(),
        new_string: z.string(),
        replace_all: z.boolean().optional()
      })).min(1)
    })
  })
]);

export type ClaudePreToolUseEvent = z.infer<typeof claudePreToolUseSchema>;
