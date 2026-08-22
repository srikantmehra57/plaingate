import type { ExplanationV1 } from "./contracts/types.js";
import { renderClaudeHookOutput } from "./render/text.js";

export function fallbackExplanation(_error: unknown): ExplanationV1 {
  return {
    headline: "⚪ REVIEW NEEDED — ANALYSIS INCOMPLETE",
    what: "PlainGate could not fully analyze this proposed action.",
    changes: [],
    consequence: "The action may still change files, data, or external systems.",
    risk: "Review required · Confidence unknown",
    undo: "Unknown until the original action is reviewed.",
    evidence: ["Analysis stopped before a classification"]
  };
}

export function fallbackHookOutput(error: unknown): Record<string, unknown> {
  return renderClaudeHookOutput("ask", fallbackExplanation(error))!;
}
