import path from "node:path";
import type { AnalysisSignalV1, ContextSummaryV1, NormalizedActionV1 } from "../contracts/types.js";
import { isSensitivePath } from "../privacy/sanitize.js";
import { signal } from "./helpers.js";

export function analyzeFileAction(
  action: NormalizedActionV1,
  context: ContextSummaryV1
): AnalysisSignalV1[] {
  if (action.payload.kind !== "file-write" && action.payload.kind !== "file-edit") return [];
  const filePath = action.payload.path;
  const pathContext = context.paths.find((entry) => entry.path === path.normalize(filePath));
  const sensitive = isSensitivePath(filePath) || pathContext?.sensitive;
  const verb = action.payload.kind === "file-write" ? "Creates or overwrites" : "Edits";
  if (sensitive) {
    return [
      signal({
        id: "file.sensitive_change",
        category: "secrets-config",
        severity: "high",
        scopes: ["local-files", "credentials", "runtime-configuration"],
        evidence: filePath,
        evidenceKind: "path",
        consequence: `${verb} sensitive configuration that may affect credentials, deployment, or runtime behavior.`,
        reversibility: pathContext?.tracked ? "easy" : "likely"
      })
    ];
  }
  const size =
    action.payload.kind === "file-write"
      ? action.payload.content.length
      : action.payload.oldText.length + action.payload.newText.length;
  if (size > 1_000_000) {
    return [
      signal({
        id: "file.content_too_large",
        category: "unknown",
        severity: "high",
        confidence: "low",
        scopes: ["local-files"],
        evidence: filePath,
        evidenceKind: "path",
        consequence: "The proposed file content exceeds PlainGate's bounded analysis limit, so its effects are not fully understood.",
        reversibility: "unknown"
      })
    ];
  }
  return [
    signal({
      id: action.payload.kind === "file-write" ? "file.write" : "file.edit",
      category: "filesystem",
      severity: "medium",
      confidence: "high",
      scopes: ["local-files"],
      evidence: filePath,
      evidenceKind: "path",
      consequence:
        action.payload.kind === "file-write"
          ? `${pathContext?.exists ? "Overwrites" : "Creates"} a project file.`
          : `Changes content in a project file${action.payload.replaceAll ? " at every matching location" : ""}.`,
      reversibility: pathContext?.tracked ? "easy" : "likely"
    })
  ];
}
