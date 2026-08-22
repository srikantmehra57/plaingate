export type AdapterId = "claude-code" | "cli";
export type Confidence = "low" | "medium" | "high";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Attention = "routine" | "changes-project" | "sensitive" | "destructive";
export type Coverage = "recognized" | "partial" | "unknown";
export type Reversibility =
  | "easy"
  | "likely"
  | "difficult"
  | "effectively-irreversible"
  | "unknown";

export type ImpactScope =
  | "local-files"
  | "dependencies"
  | "version-control"
  | "database"
  | "credentials"
  | "network"
  | "infrastructure"
  | "external-service"
  | "system"
  | "runtime-configuration";

export type NormalizedActionV1 = {
  schemaVersion: "1";
  id: string;
  observedAt: string;
  source: {
    adapter: AdapterId;
    sessionId?: string;
    promptId?: string;
    toolCallId?: string;
    agentId?: string;
    agentType?: string;
    toolName: string;
    permissionMode?: string;
  };
  cwd: string;
  payload:
    | {
        kind: "shell";
        dialect: "bash" | "powershell";
        command: string;
        description?: string;
        runInBackground: boolean;
      }
    | { kind: "file-write"; path: string; content: string }
    | {
        kind: "file-edit";
        path: string;
        oldText: string;
        newText: string;
        replaceAll: boolean;
      }
    | { kind: "unknown-tool"; toolName: string; input: unknown };
};

export type EvidenceV1 = {
  kind: "command-fragment" | "path" | "repository-fact" | "syntax";
  display: string;
};

export type AnalysisSignalV1 = {
  id: string;
  category:
    | "filesystem"
    | "version-control"
    | "dependency"
    | "database"
    | "network"
    | "secrets-config"
    | "permissions"
    | "infrastructure"
    | "execution"
    | "unknown";
  severity: Severity;
  confidence: Confidence;
  scopes: ImpactScope[];
  evidence: EvidenceV1[];
  consequence: string;
  reversibility: Reversibility;
  supersedes?: string[];
};

export type PathContextV1 = {
  path: string;
  exists: boolean;
  isDirectory?: boolean;
  isSymlink?: boolean;
  insideRepository?: boolean;
  tracked?: boolean;
  ignored?: boolean;
  generated?: boolean;
  sensitive: boolean;
};

export type ContextSummaryV1 = {
  repositoryRoot?: string;
  branch?: string;
  gitAvailable: boolean;
  gitRepository: boolean;
  dirty?: boolean;
  packageManager?: "npm" | "pnpm" | "yarn" | "bun" | "python";
  packageScripts?: {
    name: string;
    assessment: "read-only" | "mutating" | "unknown";
    reasons: string[];
  }[];
  paths: PathContextV1[];
};

export type RiskAssessmentV1 = {
  attention: Attention;
  coverage: Coverage;
  confidence: Confidence;
  scopes: ImpactScope[];
  signals: AnalysisSignalV1[];
};

export type ReversibilityAssessmentV1 = {
  level: Reversibility;
  reason: string;
  recoveryHints: string[];
};

export type ExplanationV1 = {
  headline: string;
  what: string;
  changes: string[];
  consequence: string;
  risk: string;
  undo: string;
  evidence: string[];
  technicalDetail?: string;
};

export type PolicyDecisionV1 = {
  behavior: "pass" | "ask" | "deny";
  reason: string;
  matchedPolicy: string;
};

export type AnalysisResultV1 = {
  schemaVersion: "1";
  action: {
    id: string;
    kind: NormalizedActionV1["payload"]["kind"];
    display: string;
  };
  context: ContextSummaryV1;
  risk: RiskAssessmentV1;
  reversibility: ReversibilityAssessmentV1;
  explanation: ExplanationV1;
  policy: PolicyDecisionV1;
  diagnostics: { durationMs: number; warnings: string[] };
};

export type ParsedCommand = {
  name: string;
  args: string[];
  source: string;
  dynamic: boolean;
};

export type ShellAnalysis = {
  commands: ParsedCommand[];
  redirects: string[];
  pipelines: string[][];
  coverage: Coverage;
  warnings: string[];
};
