import type {
  AnalysisSignalV1,
  Confidence,
  ContextSummaryV1,
  Coverage,
  Reversibility,
  ReversibilityAssessmentV1,
  RiskAssessmentV1
} from "../contracts/types.js";

const severityRank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;
const confidenceRank = { low: 0, medium: 1, high: 2 } as const;
const reversibilityRank: Record<Reversibility, number> = {
  easy: 0,
  likely: 1,
  difficult: 2,
  unknown: 3,
  "effectively-irreversible": 4
};

function resolveSignals(signals: AnalysisSignalV1[]): AnalysisSignalV1[] {
  const superseded = new Set(signals.flatMap((item) => item.supersedes ?? []));
  const byId = new Map<string, AnalysisSignalV1>();
  for (const item of signals) {
    if (superseded.has(item.id)) continue;
    const previous = byId.get(item.id);
    if (!previous || severityRank[item.severity] > severityRank[previous.severity]) byId.set(item.id, item);
  }
  return [...byId.values()].sort((a, b) => severityRank[b.severity] - severityRank[a.severity]);
}

export function assess(
  inputSignals: AnalysisSignalV1[],
  requestedCoverage: Coverage,
  context: ContextSummaryV1
): { risk: RiskAssessmentV1; reversibility: ReversibilityAssessmentV1 } {
  const signals = resolveSignals(inputSignals);
  const maxSeverity = signals.reduce((max, item) => Math.max(max, severityRank[item.severity]), 0);
  const attention: RiskAssessmentV1["attention"] =
    maxSeverity >= 4 ? "destructive" : maxSeverity >= 3 ? "sensitive" : maxSeverity >= 2 ? "changes-project" : "routine";
  const unknown = signals.some((item) => item.category === "unknown");
  const coverage: Coverage = unknown
    ? requestedCoverage === "recognized" ? "unknown" : requestedCoverage
    : requestedCoverage;
  const strongest = signals.filter((item) => severityRank[item.severity] === maxSeverity);
  const confidence: Confidence = strongest.reduce<Confidence>(
    (lowest, item) => confidenceRank[item.confidence] < confidenceRank[lowest] ? item.confidence : lowest,
    "high"
  );
  const scopes = [...new Set(signals.flatMap((item) => item.scopes))];
  const level = signals.reduce<Reversibility>(
    (worst, item) => reversibilityRank[item.reversibility] > reversibilityRank[worst] ? item.reversibility : worst,
    "easy"
  );
  const reasonByLevel: Record<Reversibility, string> = {
    easy: "The recognized changes are local and can normally be restored or recreated.",
    likely: "The change can usually be reversed, although generated or untracked state may need to be recreated.",
    difficult: "Recovery may require Git history, a follow-up migration, or changes to an external system.",
    unknown: "PlainGate cannot determine what recovery would require.",
    "effectively-irreversible": "Deleted, overwritten, exposed, or remote data may not be recoverable."
  };
  const recoveryHints: string[] = [];
  if (context.gitRepository && context.paths.some((entry) => entry.tracked)) recoveryHints.push("Tracked files may be restored with Git.");
  if (context.paths.some((entry) => entry.generated)) recoveryHints.push("Generated files can normally be recreated by rebuilding.");
  if (scopes.includes("database")) recoveryHints.push("Database recovery may require a backup or a new migration.");
  if (scopes.includes("external-service")) recoveryHints.push("External changes may require a separate remote rollback.");
  return {
    risk: { attention, coverage, confidence, scopes, signals },
    reversibility: { level, reason: reasonByLevel[level], recoveryHints }
  };
}
