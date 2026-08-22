import os from "node:os";
import path from "node:path";
import type {
  AnalysisSignalV1,
  ContextSummaryV1,
  ParsedCommand,
  ShellAnalysis
} from "../contracts/types.js";
import { isSensitivePath } from "../privacy/sanitize.js";
import { basename, signal } from "./helpers.js";

const ROUTINE_COMMANDS = new Set([
  "echo", "printf", "pwd", "ls", "cat", "head", "tail", "less", "more", "grep", "rg",
  "wc", "sort", "uniq", "which", "whereis", "type", "true", "false", "test", "sleep",
  "date", "whoami", "uname", "env", "printenv", "get-childitem", "get-content", "select-string",
  "test-path", "get-location", "du", "df", "stat", "file", "realpath", "dirname", "basename",
  "cut", "tr", "diff", "cmp", "jq", "sed"
]);

function isOutputSink(value: string): boolean {
  const normalized = value.trim().replaceAll("\\", "/").toLowerCase();
  return normalized === "/dev/null" || normalized === "/dev/stdout" || normalized === "/dev/stderr"
    || normalized === "nul" || normalized === "con" || /^\/dev\/fd\/\d+$/.test(normalized)
    || /^&?\d+$/.test(normalized);
}

function unwrap(command: ParsedCommand): ParsedCommand {
  const name = basename(command.name);
  if (!["sudo", "doas", "command", "nohup"].includes(name)) return command;
  const index = command.args.findIndex((argument) => !argument.startsWith("-"));
  if (index < 0) return command;
  return {
    name: command.args[index] ?? command.name,
    args: command.args.slice(index + 1),
    source: command.source,
    dynamic: command.dynamic
  };
}

function option(command: ParsedCommand, ...values: string[]): boolean {
  return command.args.some((argument) => values.includes(argument.toLowerCase()));
}

function shortFlag(command: ParsedCommand, flag: string): boolean {
  return command.args.some((argument) => /^-[^-]/.test(argument) && argument.slice(1).toLowerCase().includes(flag.toLowerCase()));
}

function joined(command: ParsedCommand): string {
  return [command.name, ...command.args].join(" ");
}

function deletionSignals(command: ParsedCommand, context: ContextSummaryV1): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  const powershellRemove = name === "remove-item";
  if (!["rm", "rmdir", "unlink", "truncate", "remove-item"].includes(name)) return undefined;
  const recursive = option(command, "--recursive", "-recurse") || shortFlag(command, "r") || powershellRemove;
  const force = option(command, "--force", "-force") || shortFlag(command, "f");
  const targets = command.args.filter((argument) => !argument.startsWith("-"));
  const home = os.homedir();
  const criticalTarget = targets.some((target) => {
    const normalized = target.replace(/[\\/]+$/, "") || "/";
    return ["/", "~", home, path.parse(home).root].includes(normalized);
  });
  if (criticalTarget) {
    return [signal({
      id: "filesystem.critical_delete",
      category: "filesystem",
      severity: "critical",
      scopes: ["system", "local-files"],
      evidence: command.source,
      consequence: "May delete a filesystem root or home directory and cause broad, permanent data loss.",
      reversibility: "effectively-irreversible"
    })];
  }
  const generated = context.paths.length > 0 && context.paths.every((entry) => entry.generated);
  if (recursive && generated) {
    return [signal({
      id: "filesystem.generated_delete",
      category: "filesystem",
      severity: "medium",
      scopes: ["local-files"],
      evidence: command.source,
      consequence: "Deletes generated files that can normally be recreated by the project build.",
      reversibility: "easy"
    })];
  }
  const untrackedOrOutside = context.paths.some(
    (entry) => entry.tracked === false || entry.insideRepository === false || entry.isSymlink
  );
  if (recursive || force || untrackedOrOutside || name === "truncate") {
    return [signal({
      id: "filesystem.destructive_delete",
      category: "filesystem",
      severity: "critical",
      confidence: context.paths.length > 0 ? "high" : "medium",
      scopes: ["local-files"],
      evidence: command.source,
      consequence: "Deletes or empties files that Git may not be able to restore.",
      reversibility: "effectively-irreversible"
    })];
  }
  return [signal({
    id: "filesystem.delete",
    category: "filesystem",
    severity: "medium",
    scopes: ["local-files"],
    evidence: command.source,
    consequence: "Deletes local files.",
    reversibility: context.paths.every((entry) => entry.tracked) ? "easy" : "unknown"
  })];
}

function gitSignals(command: ParsedCommand, context: ContextSummaryV1): AnalysisSignalV1[] | undefined {
  if (basename(command.name) !== "git") return undefined;
  const operation = command.args[0]?.toLowerCase();
  const evidence = command.source;
  if (["status", "diff", "log", "show", "branch", "rev-parse", "ls-files", "check-ignore", "remote"].includes(operation ?? "")) {
    return [signal({ id: `git.${operation}`, category: "version-control", severity: "info", scopes: ["version-control"], evidence, consequence: "Inspects version-control state without intentionally changing it.", reversibility: "easy" })];
  }
  if (operation === "push") {
    const force = option(command, "--force", "-f", "--force-with-lease");
    const protectedBranch = command.args.some((argument) => ["main", "master"].includes(argument.toLowerCase())) || ["main", "master"].includes(context.branch?.toLowerCase() ?? "");
    if (force) return [signal({
      id: "git.force_push",
      category: "version-control",
      severity: "critical",
      scopes: ["version-control", "external-service"],
      evidence,
      consequence: `May overwrite remote Git history${protectedBranch ? " on a primary branch" : ""} and remove collaborators' commits.`,
      reversibility: "difficult"
    })];
    return [signal({ id: "git.push", category: "version-control", severity: "high", scopes: ["version-control", "external-service", "network"], evidence, consequence: "Publishes local commits to a shared remote repository.", reversibility: "difficult" })];
  }
  if (operation === "reset" && option(command, "--hard")) return [signal({ id: "git.hard_reset", category: "version-control", severity: "critical", scopes: ["version-control", "local-files"], evidence, consequence: "Discards local tracked changes and moves the current branch pointer.", reversibility: context.dirty ? "difficult" : "likely" })];
  if (operation === "clean" && command.args.some((argument) => /f/.test(argument) && argument.startsWith("-"))) return [signal({ id: "git.clean", category: "version-control", severity: "critical", scopes: ["version-control", "local-files"], evidence, consequence: "Deletes untracked files that Git normally cannot restore.", reversibility: "effectively-irreversible" })];
  if (operation === "commit") return [signal({ id: "git.commit", category: "version-control", severity: "medium", scopes: ["version-control"], evidence, consequence: "Creates a new local Git history checkpoint.", reversibility: "easy" })];
  if (operation === "add") return [signal({ id: "git.add", category: "version-control", severity: "medium", scopes: ["version-control"], evidence, consequence: "Stages selected file changes for the next commit.", reversibility: "easy" })];
  if (operation === "fetch") return [signal({ id: "git.fetch", category: "version-control", severity: "medium", scopes: ["version-control", "network"], evidence, consequence: "Downloads remote Git history and updates local remote-tracking references.", reversibility: "easy" })];
  if (operation === "pull") return [signal({ id: "git.pull", category: "version-control", severity: "high", scopes: ["version-control", "network", "local-files"], evidence, consequence: "Downloads remote changes and integrates them into the current working tree.", reversibility: "difficult" })];
  if (operation === "clone") return [signal({ id: "git.clone", category: "version-control", severity: "medium", scopes: ["version-control", "network", "local-files"], evidence, consequence: "Downloads a repository and creates a new local working directory.", reversibility: "easy" })];
  if (["init", "stash", "tag"].includes(operation ?? "")) return [signal({ id: `git.${operation}`, category: "version-control", severity: "medium", scopes: ["version-control", "local-files"], evidence, consequence: "Changes local Git metadata or saved history.", reversibility: "likely" })];
  if (["rebase", "checkout", "switch", "restore", "merge", "cherry-pick"].includes(operation ?? "")) return [signal({ id: `git.${operation}`, category: "version-control", severity: operation === "rebase" ? "high" : "medium", scopes: ["version-control", "local-files"], evidence, consequence: "Changes the working tree or local Git history.", reversibility: operation === "rebase" ? "difficult" : "likely" })];
  return [signal({ id: "git.unknown_operation", category: "unknown", severity: "high", confidence: "low", scopes: ["version-control"], evidence, consequence: "Runs a Git operation PlainGate does not fully recognize.", reversibility: "unknown" })];
}

function packageSignals(command: ParsedCommand, context: ContextSummaryV1): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  const operation = command.args[0]?.toLowerCase();
  if (["npm", "pnpm", "yarn", "bun"].includes(name)) {
    const test = operation === "test" || (operation === "run" && command.args[1]?.toLowerCase() === "test");
    if (test && !option(command, "--fix", "-u", "--update-snapshot")) {
      const script = context.packageScripts?.find((entry) => entry.name === "test");
      if (script?.assessment === "read-only") return [signal({ id: "package.test", category: "dependency", severity: "info", scopes: ["local-files"], evidence: command.source, consequence: "Runs a recognized test script without an expected persistent change.", reversibility: "easy" })];
      if (script?.assessment === "mutating") return [signal({ id: "package.test_mutates", category: "filesystem", severity: "medium", confidence: "medium", scopes: ["local-files"], evidence: script.reasons.join(", "), evidenceKind: "repository-fact", consequence: "Runs tests plus project steps that appear to create or change files.", reversibility: "likely" })];
      return [signal({ id: "package.test_unknown", category: "unknown", severity: "medium", confidence: "low", scopes: ["local-files"], evidence: script?.reasons.join(", ") ?? "package script unavailable", evidenceKind: "repository-fact", consequence: "Runs a project test script whose side effects PlainGate cannot determine.", reversibility: "unknown" })];
    }
    const lintFix = command.args.some((argument) => argument.toLowerCase() === "--fix");
    if (lintFix) return [signal({ id: "package.lint_fix", category: "filesystem", severity: "medium", scopes: ["local-files"], evidence: command.source, consequence: "Runs an automatic fixer that may rewrite project files.", reversibility: "easy" })];
    const inspect = ["--version", "-v", "help", "view", "info", "list", "ls", "outdated", "why"].includes(operation ?? "");
    if (inspect) return [signal({ id: "package.inspect", category: "dependency", severity: "info", scopes: operation === "view" || operation === "info" || operation === "outdated" ? ["dependencies", "network"] : ["dependencies"], evidence: command.source, consequence: "Inspects package or dependency information without intentionally changing the project.", reversibility: "easy" })];
    const install = ["install", "ci", "add", "i", "uninstall", "remove", "rm", "update", "upgrade"].includes(operation ?? "") || (name === "yarn" && operation && !["run", "test"].includes(operation));
    if (install) return [signal({ id: operation === "uninstall" || operation === "remove" || operation === "rm" ? "package.remove" : "package.install", category: "dependency", severity: "medium", scopes: ["dependencies", "local-files", "network"], evidence: command.source, consequence: "Changes third-party dependencies, the project manifest, and usually its lockfile.", reversibility: "likely" })];
    if (["dlx", "exec"].includes(operation ?? "")) return [signal({ id: "package.execute", category: "dependency", severity: "high", confidence: "medium", scopes: ["dependencies", "local-files", "network"], evidence: command.source, consequence: "Downloads or runs package-provided code that may change local files.", reversibility: "unknown" })];
    if (operation === "run" || operation === "build") return [signal({ id: "package.script", category: "filesystem", severity: "medium", confidence: "medium", scopes: ["local-files"], evidence: command.source, consequence: "Runs a project-defined script that may create or change files.", reversibility: "likely" })];
  }
  if (["npx", "bunx"].includes(name)) {
    return [signal({ id: "package.execute", category: "dependency", severity: "high", confidence: "medium", scopes: ["dependencies", "local-files", "network"], evidence: command.source, consequence: "Downloads or runs package-provided code that may change local files.", reversibility: "unknown" })];
  }
  if (["pip", "pip3", "uv", "poetry"].includes(name) && ["install", "add", "remove", "uninstall", "sync"].includes(operation ?? "")) {
    return [signal({ id: "package.python_change", category: "dependency", severity: "medium", scopes: ["dependencies", "network"], evidence: command.source, consequence: "Changes Python dependencies or the active Python environment.", reversibility: "likely" })];
  }
  if (["brew", "apt", "apt-get", "dnf", "yum", "pacman"].includes(name) && ["install", "remove", "upgrade", "update"].includes(operation ?? "")) {
    return [signal({ id: "package.system_change", category: "dependency", severity: "high", scopes: ["system", "dependencies", "network"], evidence: command.source, consequence: "Changes software installed on the computer.", reversibility: "difficult" })];
  }
  return undefined;
}

function databaseSignals(command: ParsedCommand): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  const statement = joined(command);
  if (ROUTINE_COMMANDS.has(name)) return undefined;
  if (/\bdrop\s+(?:database|table|schema)\b/i.test(statement) || /\btruncate\s+(?:table\s+)?\w+/i.test(statement) || (/\bdelete\s+from\b/i.test(statement) && !/\bwhere\b/i.test(statement))) {
    return [signal({ id: "database.destructive_sql", category: "database", severity: "critical", scopes: ["database"], evidence: statement, consequence: "May permanently delete database records or structures.", reversibility: "effectively-irreversible" })];
  }
  if ((name === "prisma" && command.args.includes("migrate")) || /\b(?:drizzle|sequelize|rails)\b.*\bmigrat/i.test(statement)) {
    return [signal({ id: "database.migration", category: "database", severity: "high", scopes: ["database", "local-files"], evidence: command.source, consequence: "Changes database structure and may affect existing application data.", reversibility: "difficult" })];
  }
  if (["psql", "mysql", "sqlite3", "mongosh"].includes(name) && /\b(?:alter|insert|update|delete|create)\b/i.test(statement)) {
    return [signal({ id: "database.write", category: "database", severity: "high", confidence: "medium", scopes: ["database"], evidence: statement, consequence: "May change database data or structure.", reversibility: "difficult" })];
  }
  return undefined;
}

function networkSignals(command: ParsedCommand, context: ContextSummaryV1): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  if (["ssh", "scp", "sftp"].includes(name) || (name === "rsync" && command.args.some((argument) => argument.includes(":")))) {
    return [signal({ id: "network.remote_operation", category: "network", severity: "high", scopes: ["network", "external-service"], evidence: command.source, consequence: "Connects to another machine and may change or transfer remote data.", reversibility: "difficult" })];
  }
  if (["curl", "wget", "invoke-webrequest", "invoke-restmethod"].includes(name)) {
    const upload = command.args.some((argument) => ["-d", "--data", "--data-binary", "-t", "--upload-file", "-method", "post", "put", "patch"].includes(argument.toLowerCase()) || argument.startsWith("@"));
    if (upload) {
      const sensitive = context.paths.some((entry) => entry.sensitive) || command.args.some((argument) => isSensitivePath(argument.replace(/^@/, "")));
      return [signal({ id: sensitive ? "network.secret_upload" : "network.upload", category: "network", severity: sensitive ? "critical" : "high", scopes: ["network", "external-service", ...(sensitive ? ["credentials" as const] : [])], evidence: command.source, consequence: sensitive ? "May send sensitive configuration or credentials to an external service." : "Sends data to an external service.", reversibility: sensitive ? "effectively-irreversible" : "difficult" })];
    }
    return [signal({ id: "network.download", category: "network", severity: "info", scopes: ["network"], evidence: command.source, consequence: "Downloads or reads data from the internet without directly executing it.", reversibility: "easy" })];
  }
  return undefined;
}

function infrastructureSignals(command: ParsedCommand): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  const operation = command.args[0]?.toLowerCase();
  if (name === "terraform") {
    if (operation === "plan" || operation === "show" || operation === "validate") return [signal({ id: "terraform.inspect", category: "infrastructure", severity: "info", scopes: ["infrastructure"], evidence: command.source, consequence: "Inspects proposed infrastructure changes without applying them.", reversibility: "easy" })];
    if (operation === "destroy") return [signal({ id: "terraform.destroy", category: "infrastructure", severity: "critical", scopes: ["infrastructure", "external-service"], evidence: command.source, consequence: "Destroys managed infrastructure and may cause data loss or an outage.", reversibility: "effectively-irreversible" })];
    if (["apply", "import", "state"].includes(operation ?? "")) return [signal({ id: "terraform.change", category: "infrastructure", severity: "high", scopes: ["infrastructure", "external-service"], evidence: command.source, consequence: "Changes managed infrastructure or its recorded state.", reversibility: "difficult" })];
  }
  if (name === "kubectl") {
    if (["get", "describe", "logs", "explain", "version", "config"].includes(operation ?? "")) return [signal({ id: "kubectl.inspect", category: "infrastructure", severity: "info", scopes: ["infrastructure"], evidence: command.source, consequence: "Inspects Kubernetes state without an expected persistent change.", reversibility: "easy" })];
    if (operation === "delete") return [signal({ id: "kubectl.delete", category: "infrastructure", severity: command.args.some((argument) => /prod|namespace/i.test(argument)) ? "critical" : "high", scopes: ["infrastructure", "external-service"], evidence: command.source, consequence: "Deletes Kubernetes resources and may interrupt running services.", reversibility: "difficult" })];
    if (["apply", "create", "patch", "set", "scale", "rollout"].includes(operation ?? "")) return [signal({ id: "kubectl.change", category: "infrastructure", severity: "high", scopes: ["infrastructure", "external-service"], evidence: command.source, consequence: "Changes resources in a Kubernetes cluster.", reversibility: "difficult" })];
  }
  if (["aws", "gcloud", "az", "vercel", "firebase", "supabase"].includes(name)) return [signal({ id: "cloud.command", category: "infrastructure", severity: "high", confidence: "medium", scopes: ["infrastructure", "external-service", "network"], evidence: command.source, consequence: "May change a cloud account, deployment, or external service.", reversibility: "unknown" })];
  return undefined;
}

function filesystemMutationSignals(command: ParsedCommand): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  if (name === "find" && option(command, "-delete")) return [signal({ id: "filesystem.find_delete", category: "filesystem", severity: "critical", scopes: ["local-files"], evidence: command.source, consequence: "Recursively deletes every path matched by find.", reversibility: "effectively-irreversible" })];
  if (name === "find") {
    const executes = command.args.some((argument) => ["-exec", "-execdir", "-ok", "-okdir"].includes(argument.toLowerCase()));
    return [signal({ id: executes ? "filesystem.find_execute" : "filesystem.find", category: executes ? "unknown" : "filesystem", severity: executes ? "high" : "info", confidence: executes ? "low" : "high", scopes: executes ? ["local-files"] : [], evidence: command.source, consequence: executes ? "Runs another command for matched paths; PlainGate cannot fully determine its effects." : "Searches for matching paths without intentionally changing them.", reversibility: executes ? "unknown" : "easy" })];
  }
  if (["chmod", "chown"].includes(name)) {
    const broad = option(command, "--recursive") || shortFlag(command, "r") || command.args.some((argument) => argument === "777");
    return [signal({ id: `permissions.${name}`, category: "permissions", severity: broad ? "critical" : "high", scopes: ["system", "local-files"], evidence: command.source, consequence: "Changes who can access or modify files.", reversibility: broad ? "difficult" : "likely" })];
  }
  if (["mv", "cp", "mkdir", "touch", "sed", "move-item", "copy-item", "new-item", "set-content", "add-content"].includes(name)) {
    const mutation = name !== "sed" || command.args.some((argument) => /^-i(?:.*)?$/i.test(argument) || /^--in-place(?:=.*)?$/i.test(argument));
    const consequenceByCommand: Record<string, string> = {
      mkdir: "Creates a new local folder.",
      touch: "Creates a file or updates its modified time.",
      mv: "Moves or renames local files.",
      cp: "Copies local files.",
      sed: "Rewrites matching content in local files.",
      "move-item": "Moves or renames local files.",
      "copy-item": "Copies local files.",
      "new-item": "Creates a new local file or folder.",
      "set-content": "Replaces the contents of a local file.",
      "add-content": "Appends content to a local file."
    };
    if (mutation) return [signal({ id: `filesystem.${name}`, category: "filesystem", severity: "medium", scopes: ["local-files"], evidence: command.source, consequence: consequenceByCommand[name] ?? "Changes local files.", reversibility: "likely" })];
  }
  return undefined;
}

export function analyzeShell(
  parsedShell: ShellAnalysis,
  context: ContextSummaryV1
): AnalysisSignalV1[] {
  const signals: AnalysisSignalV1[] = [];
  const recognizedSources = new Set<string>();
  for (const original of parsedShell.commands) {
    const command = unwrap(original);
    const detectors = [
      deletionSignals(command, context),
      gitSignals(command, context),
      packageSignals(command, context),
      databaseSignals(command),
      networkSignals(command, context),
      infrastructureSignals(command),
      filesystemMutationSignals(command)
    ];
    const found = detectors.find((candidate) => candidate && candidate.length > 0);
    if (found) {
      signals.push(...found);
      recognizedSources.add(original.source);
      continue;
    }
    if (ROUTINE_COMMANDS.has(basename(command.name))) {
      signals.push(signal({ id: `routine.${basename(command.name)}`, category: "filesystem", severity: "info", scopes: [], evidence: command.source, consequence: "Runs a recognized inspection or output command without an expected persistent change.", reversibility: "easy" }));
      recognizedSources.add(original.source);
    }
  }

  for (const redirect of parsedShell.redirects) {
    if (isOutputSink(redirect)) continue;
    const sensitive = isSensitivePath(redirect);
    signals.push(signal({ id: sensitive ? "redirect.sensitive_write" : "redirect.file_write", category: sensitive ? "secrets-config" : "filesystem", severity: sensitive ? "high" : "medium", scopes: ["local-files", ...(sensitive ? ["credentials" as const, "runtime-configuration" as const] : [])], evidence: redirect, evidenceKind: "path", consequence: sensitive ? "Writes to sensitive configuration that may contain credentials or change runtime behavior." : "Writes command output into a local file.", reversibility: "likely" }));
  }

  for (const pipeline of parsedShell.pipelines) {
    const lower = pipeline.map((item) => basename(item));
    const downloads = lower.some((item) => ["curl", "wget", "invoke-webrequest"].includes(item));
    const executes = lower.some((item) => ["sh", "bash", "zsh", "powershell", "pwsh", "python", "node"].includes(item));
    if (downloads && executes) signals.push(signal({ id: "network.download_execute", category: "network", severity: "critical", scopes: ["network", "system", "local-files"], evidence: pipeline.join(" | "), consequence: "Downloads remote code and immediately executes it with the current user's permissions.", reversibility: "unknown", supersedes: ["network.download"] }));
  }

  const unknownCommands = parsedShell.commands.filter(
    (command) => !recognizedSources.has(command.source) && !["sh", "bash", "zsh", "sudo", "doas", "command", "nohup"].includes(basename(command.name))
  );
  if (unknownCommands.length > 0) {
    signals.push(signal({ id: "shell.unknown_command", category: "unknown", severity: "high", confidence: "low", scopes: [], evidence: unknownCommands.map((command) => command.source).join("; "), consequence: "Runs an executable or operation PlainGate does not fully recognize.", reversibility: "unknown" }));
  }
  if (parsedShell.coverage !== "recognized") {
    signals.push(signal({ id: "shell.partial_parse", category: "unknown", severity: "high", confidence: "low", scopes: [], evidence: parsedShell.warnings.join(", ") || "unresolved shell syntax", evidenceKind: "syntax", consequence: "Contains syntax or dynamic values whose effects cannot be determined before execution.", reversibility: "unknown" }));
  }
  return signals;
}
