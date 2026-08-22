import path from "node:path";
import type {
  AnalysisSignalV1,
  ContextSummaryV1,
  ExplanationV1,
  NormalizedActionV1,
  ReversibilityAssessmentV1,
  RiskAssessmentV1
} from "../contracts/types.js";
import { sanitizeDisplay, sanitizePath } from "../privacy/sanitize.js";

type ExplanationCopy = {
  headline: string;
  what: string;
  consequence?: string;
  undo?: string;
};

const COPY: Record<string, ExplanationCopy> = {
  "package.install": {
    headline: "CHANGES YOUR PROJECT",
    what: "Adds or updates third-party dependencies.",
    consequence: "The dependency manifest and lockfile will change, and package files may be downloaded. Application behavior does not change until the dependency is used.",
    undo: "Remove the dependency, then restore or regenerate the manifest and lockfile."
  },
  "package.remove": {
    headline: "CHANGES YOUR PROJECT",
    what: "Removes third-party dependencies from the project.",
    consequence: "The manifest, lockfile, and installed packages will change. Code that still imports the removed dependency may stop working.",
    undo: "Reinstall the dependency or restore the manifest and lockfile with Git."
  },
  "package.test_mutates": {
    headline: "TESTS ALSO CHANGE FILES",
    what: "Runs the test command together with project steps that appear to change files.",
    consequence: "Tests will run, and generated or project files may also be rebuilt or rewritten.",
    undo: "Restore changed tracked files with Git or remove regenerated output."
  },
  "package.test_unknown": {
    headline: "TEST SCRIPT NOT FULLY UNDERSTOOD",
    what: "Runs a project test script whose full behavior is not recognized.",
    consequence: "The tests may inspect files, but other script steps could also make changes.",
    undo: "Unknown until the package script is reviewed."
  },
  "filesystem.mkdir": {
    headline: "CREATES A FOLDER",
    what: "Creates a new folder at the requested path.",
    consequence: "A folder will be added on disk. Existing files are not expected to change.",
    undo: "Delete the folder if you no longer need it."
  },
  "filesystem.touch": {
    headline: "CHANGES A FILE",
    what: "Creates a file if it does not exist, or updates its modified time.",
    consequence: "The file will exist after the command, but no content is intentionally added.",
    undo: "Delete a newly created file, or restore the previous timestamp if it matters."
  },
  "filesystem.mv": {
    headline: "MOVES LOCAL FILES",
    what: "Moves or renames local files.",
    consequence: "The original path will no longer contain the moved item; references to the old path may stop working.",
    undo: "Move the item back to its original path."
  },
  "filesystem.cp": {
    headline: "COPIES LOCAL FILES",
    what: "Copies local files to another location.",
    consequence: "A second copy will be created. An existing destination may be replaced.",
    undo: "Delete the new copy or restore the previous destination."
  },
  "filesystem.new-item": {
    headline: "CREATES A LOCAL ITEM",
    what: "Creates a new local file or folder.",
    consequence: "A new item will appear at the requested path.",
    undo: "Delete the new item if it is no longer needed."
  },
  "filesystem.set-content": {
    headline: "REWRITES A FILE",
    what: "Replaces the contents of a local file.",
    consequence: "The previous file contents will no longer be present at that path.",
    undo: "Restore the previous contents from Git or another copy."
  },
  "filesystem.add-content": {
    headline: "CHANGES A FILE",
    what: "Adds content to the end of a local file.",
    consequence: "The existing content stays in place and new content is appended.",
    undo: "Remove the appended content or restore the file with Git."
  },
  "redirect.file_write": {
    headline: "WRITES TO A FILE",
    what: "Saves command output to a local file.",
    consequence: "The destination file will be created or its existing contents will change.",
    undo: "Delete a newly created file or restore the previous contents."
  },
  "file.write": {
    headline: "WRITES A PROJECT FILE",
    what: "Writes proposed content to one local project file.",
    consequence: "The target file will be created or replaced. Other files are not directly targeted.",
    undo: "Delete a newly created file or restore the previous version with Git."
  },
  "file.edit": {
    headline: "EDITS A PROJECT FILE",
    what: "Changes selected content in one local project file.",
    consequence: "The target file will keep its path, but its contents will change.",
    undo: "Restore the previous content with Git or reverse the edit."
  },
  "filesystem.generated_delete": { headline: "DELETES GENERATED FILES", what: "Deletes generated project files." },
  "filesystem.critical_delete": { headline: "MAY DELETE SYSTEM OR HOME FILES", what: "Targets a filesystem root or home directory for deletion." },
  "filesystem.destructive_delete": { headline: "MAY PERMANENTLY DELETE FILES", what: "Recursively or forcibly deletes local files." },
  "git.force_push": {
    headline: "MAY OVERWRITE SHARED HISTORY",
    what: "Replaces remote Git history with the local branch history.",
    consequence: "Remote commits missing locally may disappear, which can disrupt other collaborators.",
    undo: "Recovery is difficult and requires finding and pushing the previous remote commit."
  },
  "git.push": { headline: "PUBLISHES COMMITS REMOTELY", what: "Pushes local commits to a shared remote repository." },
  "git.hard_reset": { headline: "DISCARDS LOCAL CHANGES", what: "Resets tracked files and the current branch to another Git state." },
  "git.clean": { headline: "DELETES UNTRACKED FILES", what: "Deletes files that Git is not tracking." },
  "database.migration": { headline: "CHANGES DATABASE STRUCTURE", what: "Runs a database schema migration." },
  "database.destructive_sql": { headline: "MAY DELETE DATABASE DATA", what: "Runs a destructive database statement." },
  "network.download_execute": {
    headline: "DOWNLOADS AND RUNS REMOTE CODE",
    what: "Downloads code from the internet and immediately runs it.",
    consequence: "The remote code can run commands and change files using your current user permissions.",
    undo: "Unknown until the downloaded code and everything it does are reviewed."
  },
  "network.secret_upload": { headline: "MAY SEND SENSITIVE DATA", what: "Uploads data from sensitive configuration to an external service." },
  "network.credential_use": {
    headline: "SENDS CREDENTIALS",
    what: "Sends a username and password or a credential file to an external service.",
    consequence: "The credential travels to whatever server the command contacts and may be recorded there.",
    undo: "Nothing local changes; rotate the credential if it was sent to an unintended service."
  },
  "file.sensitive_change": { headline: "CHANGES SENSITIVE CONFIGURATION", what: "Modifies a file that may control credentials, CI, deployment, or runtime behavior." },
  "secrets.read": {
    headline: "READS SENSITIVE FILES",
    what: "Reads files that may contain credentials, keys, or private configuration.",
    consequence: "The file contents, including any secrets, may be printed into this session and its transcript.",
    undo: "Nothing changes on disk; avoid sharing or committing the printed values."
  },
  "secrets.env_read": {
    headline: "READS SECRET VARIABLES",
    what: "Prints environment variables whose names suggest they hold secrets.",
    consequence: "The values may be printed into this session and its transcript.",
    undo: "Nothing changes on disk; rotate any value that was exposed."
  },
  "secrets.env_dump": {
    headline: "PRINTS THE ENVIRONMENT",
    what: "Prints every environment variable in this shell.",
    consequence: "Tokens, keys, and passwords in the environment may be printed into this session and its transcript.",
    undo: "Nothing changes on disk; rotate any value that was exposed."
  },
  "shell.pipe_execute": {
    headline: "EXECUTES PIPED COMMANDS",
    what: "Feeds text from this command line directly into a shell or script interpreter.",
    consequence: "The piped text runs as code with your current permissions; its effects only become clear after it runs.",
    undo: "Unknown until the piped commands are reviewed."
  },
  "shell.written_execute": {
    headline: "RUNS A SCRIPT THIS COMMAND WRITES",
    what: "Executes a file that an earlier step in the same command just created, downloaded, or overwrote.",
    consequence: "The script content may not be what it appears; running it can change files or reach the network.",
    undo: "Unknown until the script content is reviewed."
  },
  "shell.tool_execute": {
    headline: "EXECUTES EMBEDDED COMMANDS",
    what: "Runs shell commands embedded in an awk or sed program from this command line.",
    consequence: "The embedded text runs as shell commands with your current permissions.",
    undo: "Unknown until the embedded commands are reviewed."
  },
  "filesystem.tee": {
    headline: "WRITES PIPED DATA TO A FILE",
    what: "Saves data flowing through the pipe into a local file.",
    consequence: "The destination file will be created or its existing contents will change.",
    undo: "Delete a newly created file or restore the previous contents."
  },
  "terraform.destroy": { headline: "DESTROYS INFRASTRUCTURE", what: "Destroys resources managed by Terraform." },
  "kubectl.delete": { headline: "DELETES CLUSTER RESOURCES", what: "Deletes resources from a Kubernetes cluster." },
  "shell.unknown_command": {
    headline: "COMMAND NOT RECOGNIZED",
    what: "Runs a command that has no PlainGate rule yet.",
    consequence: "Its effects on files, services, or external systems cannot be predicted from the available evidence.",
    undo: "Unknown until the command's behavior is reviewed."
  },
  "shell.partial_parse": {
    headline: "COMMAND NOT FULLY UNDERSTOOD",
    what: "Runs a command containing dynamic or unsupported shell syntax.",
    consequence: "Some operations will only become known while the shell is running.",
    undo: "Unknown until the resolved command is reviewed."
  }
};

const EVIDENCE_LABELS: Record<string, string> = {
  "package.install": "Dependency installation detected",
  "package.remove": "Dependency removal detected",
  "package.test_mutates": "Mutating package-script step detected",
  "package.test_unknown": "Package script not fully recognized",
  "filesystem.mkdir": "Folder creation detected",
  "filesystem.touch": "File update detected",
  "filesystem.mv": "File move detected",
  "filesystem.cp": "File copy detected",
  "filesystem.new-item": "Local item creation detected",
  "filesystem.set-content": "File rewrite detected",
  "filesystem.add-content": "File append detected",
  "redirect.file_write": "File output redirection detected",
  "redirect.sensitive_write": "Sensitive output redirection detected",
  "file.write": "Project file write detected",
  "file.edit": "Project file edit detected",
  "git.force_push": "Force push detected",
  "network.download_execute": "Download-to-shell pipeline detected",
  "network.credential_use": "Credential flag detected",
  "file.sensitive_change": "Sensitive configuration path detected",
  "secrets.read": "Sensitive file read detected",
  "secrets.env_read": "Secret variable read detected",
  "secrets.env_dump": "Environment dump detected",
  "shell.pipe_execute": "Pipe-to-interpreter detected",
  "shell.written_execute": "Written-script execution detected",
  "shell.tool_execute": "Embedded command execution detected",
  "filesystem.tee": "Piped file write detected",
  "shell.unknown_command": "No matching rule for this executable",
  "shell.partial_parse": "Dynamic or unsupported syntax detected"
};

function marker(risk: RiskAssessmentV1): string {
  if (risk.coverage !== "recognized") return "⚪";
  if (risk.attention === "destructive") return "🔴";
  if (risk.attention === "sensitive") return "🟠";
  if (risk.attention === "changes-project") return "🟡";
  return "🟢";
}

function primarySignal(risk: RiskAssessmentV1): AnalysisSignalV1 | undefined {
  const preferred = [
    "network.download_execute", "network.secret_upload", "git.force_push",
    "filesystem.critical_delete", "filesystem.destructive_delete", "database.destructive_sql",
    "terraform.destroy", "kubectl.delete", "shell.pipe_execute", "shell.written_execute",
    "shell.tool_execute", "file.sensitive_change", "secrets.read", "network.credential_use", "database.migration",
    "package.install", "package.remove", "shell.unknown_command", "shell.partial_parse"
  ];
  for (const id of preferred) {
    const found = risk.signals.find((item) => item.id === id);
    if (found) return found;
  }
  return risk.signals[0];
}

function changes(risk: RiskAssessmentV1, context: ContextSummaryV1): string[] {
  const output: string[] = [];
  for (const entry of context.paths.slice(0, 4)) {
    if (context.repositoryRoot) {
      const relative = path.relative(context.repositoryRoot, entry.path);
      if (relative && relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative)) {
        output.push(`./${relative.split(path.sep).join("/")}`);
        continue;
      }
    }
    output.push(entry.path);
  }
  if (risk.scopes.includes("dependencies")) output.push("project dependency manifest and lockfile");
  if (risk.scopes.includes("database")) output.push("database data or structure");
  if (risk.scopes.includes("version-control")) output.push("Git working tree or history");
  if (risk.scopes.includes("infrastructure")) output.push("infrastructure or deployed resources");
  if (risk.scopes.includes("external-service")) output.push("an external or shared system");
  return [...new Set(output)].slice(0, 5);
}

function riskSummary(risk: RiskAssessmentV1): string {
  const confidence = `${risk.confidence[0]?.toUpperCase()}${risk.confidence.slice(1)} confidence`;
  if (risk.coverage !== "recognized") return `Not fully understood · Review required · ${confidence}`;
  const level: Record<RiskAssessmentV1["attention"], string> = {
    routine: "No lasting change expected",
    "changes-project": "Changes local project state",
    sensitive: "Touches sensitive or shared systems",
    destructive: "May cause permanent or difficult-to-recover changes"
  };
  return `${level[risk.attention]} · ${confidence}`;
}

export function explain(
  action: NormalizedActionV1,
  risk: RiskAssessmentV1,
  reversibility: ReversibilityAssessmentV1,
  context: ContextSummaryV1
): ExplanationV1 {
  const primary = primarySignal(risk);
  const copy = primary ? COPY[primary.id] : undefined;
  const unknown = risk.coverage !== "recognized";
  const headline = unknown ? copy?.headline ?? "REVIEW NEEDED — NOT FULLY UNDERSTOOD" : copy?.headline ?? (
    risk.attention === "destructive" ? "POTENTIALLY DESTRUCTIVE" :
    risk.attention === "sensitive" ? "CHANGES A SENSITIVE SYSTEM" :
    risk.attention === "changes-project" ? "CHANGES YOUR PROJECT" : "ROUTINE ACTION"
  );
  const display = action.payload.kind === "shell"
    ? sanitizeDisplay(action.payload.command, 320)
    : action.payload.kind === "file-write" || action.payload.kind === "file-edit"
      ? sanitizePath(action.payload.path)
      : sanitizeDisplay(action.source.toolName);
  return {
    headline: `${marker(risk)} ${headline}`,
    what: copy?.what ?? primary?.consequence ?? "Performs a proposed agent action.",
    changes: changes(risk, context),
    consequence: copy?.consequence ?? primary?.consequence ?? "PlainGate cannot determine the full effect.",
    risk: riskSummary(risk),
    undo: copy?.undo ?? reversibility.reason,
    evidence: risk.signals.slice(0, 4).map((item) => {
      const label = EVIDENCE_LABELS[item.id] ?? "Deterministic rule matched";
      return `${label} · ${item.evidence[0]?.display ?? "details unavailable"}`;
    }),
    technicalDetail: display
  };
}
