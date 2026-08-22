import type { ExplanationV1 } from "../contracts/types.js";
import { sanitizeDisplay } from "../privacy/sanitize.js";

const MAX_REASON = 1_200;

export function renderExplanation(explanation: ExplanationV1): string {
  const riskParts = explanation.risk.split(" · ");
  const confidence = riskParts.at(-1) ?? "Confidence unknown";
  const review = riskParts.slice(0, -1).join(" · ");
  const parts = ["╭─ PLAIN GATE REVIEW", `│ ${explanation.headline} · ${confidence}`, `│ ACTION  ${explanation.what}`];
  if (explanation.changes.length > 0) {
    parts.push(`│ TARGET  ${explanation.changes.join(", ")}`);
  }
  const evidence = [...new Set(explanation.evidence.map((item) => item.split(" · ")[0]))]
    .slice(0, 2)
    .join("; ");
  parts.push(`│ EFFECT  ${explanation.consequence}`);
  parts.push(`│ UNDO    ${explanation.undo}`);
  parts.push(`╰─ WHY    ${review}${evidence ? ` · ${evidence}` : ""}`);
  return sanitizeDisplay(parts.join("\n"), MAX_REASON);
}

export function renderClaudeHookOutput(
  behavior: "pass" | "ask" | "deny",
  explanation: ExplanationV1
): Record<string, unknown> | undefined {
  if (behavior === "pass") return undefined;
  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: behavior === "deny" ? "deny" : "ask",
      permissionDecisionReason: renderExplanation(explanation)
    }
  };
}
