import { randomUUID } from "node:crypto";
import type {
  AnalysisResultV1,
  AnalysisSignalV1,
  NormalizedActionV1,
  ShellAnalysis
} from "./contracts/types.js";
import { assess } from "./assessment/aggregate.js";
import { collectContext } from "./context/collect.js";
import { explain } from "./explain/deterministic.js";
import { decidePolicy } from "./policy/default.js";
import { sanitizeDisplay, sanitizePath } from "./privacy/sanitize.js";
import { analyzeFileAction } from "./rules/files.js";
import { signal } from "./rules/helpers.js";
import { analyzeShell } from "./rules/shell.js";
import { parseBash, parsePowerShell } from "./shell/parser.js";

export const PLAINGATE_VERSION = "0.1.5";
export const INTERNAL_DEADLINE_MS = 1_500;

function withDeadline<T>(promise: Promise<T>, milliseconds: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("AnalysisDeadlineExceeded")), milliseconds);
    timer.unref?.();
    promise.then(
      (value) => { clearTimeout(timer); resolve(value); },
      (error: unknown) => { clearTimeout(timer); reject(error); }
    );
  });
}

function displayAction(action: NormalizedActionV1): string {
  if (action.payload.kind === "shell") return sanitizeDisplay(action.payload.command, 320);
  if (action.payload.kind === "file-write" || action.payload.kind === "file-edit") return sanitizePath(action.payload.path);
  return sanitizeDisplay(action.source.toolName, 120);
}

async function analyzeInternal(action: NormalizedActionV1): Promise<AnalysisResultV1> {
  const started = performance.now();
  let shell: ShellAnalysis | undefined;
  if (action.payload.kind === "shell") {
    shell = action.payload.dialect === "bash"
      ? await parseBash(action.payload.command)
      : parsePowerShell(action.payload.command);
  }
  const collected = await collectContext(action, shell);
  let signals: AnalysisSignalV1[] = [];
  if (shell) signals = analyzeShell(shell, collected.context);
  else signals = analyzeFileAction(action, collected.context);
  if (signals.length === 0) {
    signals.push(signal({
      id: "action.unknown",
      category: "unknown",
      severity: "high",
      confidence: "low",
      scopes: [],
      evidence: action.source.toolName,
      evidenceKind: "syntax",
      consequence: "PlainGate cannot determine the action's effects.",
      reversibility: "unknown"
    }));
  }
  const requestedCoverage = shell?.coverage ?? (action.payload.kind === "unknown-tool" ? "unknown" : "recognized");
  const assessment = assess(signals, requestedCoverage, collected.context);
  const explanation = explain(action, assessment.risk, assessment.reversibility, collected.context);
  const policy = decidePolicy(assessment.risk);
  return {
    schemaVersion: "1",
    action: { id: action.id, kind: action.payload.kind, display: displayAction(action) },
    context: collected.context,
    risk: assessment.risk,
    reversibility: assessment.reversibility,
    explanation,
    policy,
    diagnostics: {
      durationMs: Math.round((performance.now() - started) * 100) / 100,
      warnings: [...new Set([...collected.warnings, ...(shell?.warnings ?? [])])]
    }
  };
}

export function analyzeAction(action: NormalizedActionV1): Promise<AnalysisResultV1> {
  return withDeadline(analyzeInternal(action), INTERNAL_DEADLINE_MS);
}

export function shellAction(command: string, cwd: string, dialect: "bash" | "powershell" = "bash"): NormalizedActionV1 {
  return {
    schemaVersion: "1",
    id: randomUUID(),
    observedAt: new Date().toISOString(),
    source: { adapter: "cli", toolName: dialect === "bash" ? "Bash" : "PowerShell" },
    cwd,
    payload: { kind: "shell", dialect, command, runInBackground: false }
  };
}
