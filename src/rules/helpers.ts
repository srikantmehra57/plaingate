import type {
  AnalysisSignalV1,
  Confidence,
  ImpactScope,
  Reversibility,
  Severity
} from "../contracts/types.js";
import { sanitizeDisplay } from "../privacy/sanitize.js";

export function signal(input: {
  id: string;
  category: AnalysisSignalV1["category"];
  severity: Severity;
  confidence?: Confidence;
  scopes: ImpactScope[];
  evidence: string;
  evidenceKind?: AnalysisSignalV1["evidence"][number]["kind"];
  consequence: string;
  reversibility: Reversibility;
  supersedes?: string[];
}): AnalysisSignalV1 {
  return {
    id: input.id,
    category: input.category,
    severity: input.severity,
    confidence: input.confidence ?? "high",
    scopes: input.scopes,
    evidence: [
      {
        kind: input.evidenceKind ?? "command-fragment",
        display: sanitizeDisplay(input.evidence, 180)
      }
    ],
    consequence: input.consequence,
    reversibility: input.reversibility,
    ...(input.supersedes ? { supersedes: input.supersedes } : {})
  };
}

export function basename(command: string): string {
  return command.replaceAll("\\", "/").split("/").pop()?.toLowerCase() ?? command.toLowerCase();
}
