import type { PolicyDecisionV1, RiskAssessmentV1 } from "../contracts/types.js";

export function decidePolicy(risk: RiskAssessmentV1): PolicyDecisionV1 {
  if (risk.attention === "routine" && risk.coverage === "recognized") {
    return {
      behavior: "pass",
      reason: "PlainGate found only recognized routine operations; native permissions still apply.",
      matchedPolicy: "v1.routine-pass-through"
    };
  }
  return {
    behavior: "ask",
    reason: risk.coverage === "recognized" ? "The action has meaningful side effects." : "The action is not fully understood.",
    matchedPolicy: risk.coverage === "recognized" ? "v1.meaningful-review" : "v1.unknown-review"
  };
}
