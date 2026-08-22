import type { ExplanationV1 } from "./contracts/types.js";
import { safeErrorCode } from "./privacy/sanitize.js";
import { renderClaudeHookOutput } from "./render/text.js";

export function fallbackExplanation(error: unknown): ExplanationV1 {
  return {
    headline: "⚪ REVIEW NEEDED — ANALYSIS INCOMPLETE",
    what: "PlainGate could not fully analyze this proposed action.",
    changes: [],
    consequence: "The action may still change files, data, or external systems.",
    risk: "This is not being treated as low risk.",
    undo: "Unknown until the original action is reviewed.",
    evidence: [`internal analysis error: ${safeErrorCode(error)}`]
  };
}

export function fallbackHookOutput(error: unknown): Record<string, unknown> {
  return renderClaudeHookOutput("ask", fallbackExplanation(error))!;
}
