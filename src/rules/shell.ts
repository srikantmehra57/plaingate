import os from "node:os";
import path from "node:path";
import type {
  AnalysisSignalV1,
  ContextSummaryV1,
  ParsedCommand,
  ShellAnalysis
} from "../contracts/types.js";
import { isCredentialStorePath, isSensitivePath, looksLikeSecretVariable } from "../privacy/sanitize.js";
import { basename, signal } from "./helpers.js";

const ROUTINE_COMMANDS = new Set([
  "echo", "printf", "pwd", "ls", "cat", "head", "tail", "less", "more", "grep", "rg",
  "wc", "sort", "uniq", "which", "whereis", "type", "true", "false", "test", "sleep",
  "date", "whoami", "uname", "printenv", "get-childitem", "get-content", "select-string",
  "test-path", "get-location", "du", "df", "stat", "file", "realpath", "dirname", "basename",
  "cut", "tr", "diff", "cmp", "jq", "sed", "awk", "man"
]);

const READ_COMMANDS = new Set(["cat", "head", "tail", "less", "more", "zcat", "bat", "get-content"]);
const INTERPRETERS = new Set([
  "sh", "bash", "zsh", "dash", "ksh", "pwsh", "powershell",
  "python", "python3", "node", "deno", "bun", "ruby", "perl", "osascript"
]);
const DOWNLOAD_TOOLS = new Set(["curl", "wget", "invoke-webrequest", "invoke-restmethod"]);
const META_FLAGS = new Set(["--version", "-v", "-V", "--help", "version", "help"]);
const DOCKER_INSPECT_OPS = new Set(["ps", "images", "logs", "version", "info", "inspect", "top", "stats", "config", "context", "port", "events"]);

type WrapperRule = {
  valueFlags?: string[];
  skipAssignments?: boolean;
  skipDuration?: boolean;
  strictFlags?: boolean;
};

// Wrappers that only prefix a real command. Unwrapping is conservative: any
// wrapper we cannot decode confidently is left in place, which fails safe to
// an unknown-command review instead of hiding the inner command.
const WRAPPERS: Record<string, WrapperRule> = {
  sudo: { valueFlags: ["-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from"] },
  doas: {},
  nohup: {},
  setsid: {},
  time: {},
  nice: { valueFlags: ["-n", "--adjustment"] },
  watch: { valueFlags: ["-n", "--interval", "-g", "--chgexit"] },
  stdbuf: {},
  env: { skipAssignments: true, valueFlags: ["-u", "--unset"], strictFlags: true },
  command: {},
  timeout: { valueFlags: ["-k", "--kill-after", "-s", "--signal"], skipDuration: true }
};

export type Unwrapped = { command: ParsedCommand; elevated: boolean; probe: boolean };

export function unwrap(original: ParsedCommand): Unwrapped {
  let command = original;
  let elevated = false;
  if (command.dynamic) return { command, elevated, probe: false };
  for (let depth = 0; depth < 8; depth += 1) {
    const name = basename(command.name);
    const rule = WRAPPERS[name];
    if (!rule) return { command, elevated, probe: false };
    if (name === "sudo" || name === "doas") elevated = true;
    if (name === "command" && command.args.some((argument) => /^-[a-zA-Z]*[vV]/.test(argument))) {
      return { command, elevated, probe: true };
    }
    const args = command.args;
    let index = 0;
    if (rule.skipAssignments) {
      while (index < args.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(args[index] ?? "")) index += 1;
    }
    while (index < args.length) {
      const arg = args[index] ?? "";
      if (rule.valueFlags?.includes(arg)) {
        index += 2;
        continue;
      }
      if (arg.startsWith("-") && arg.length > 1) {
        if (rule.strictFlags && !["-i", "--ignore-environment"].includes(arg) && !arg.includes("=")) {
          return { command, elevated, probe: false };
        }
        index += 1;
        continue;
      }
      break;
    }
    if (rule.skipDuration && index < args.length && /^\d+(\.\d+)?[smhd]?$/.test(args[index] ?? "")) index += 1;
    if (index >= args.length || (args[index] ?? "").startsWith("-")) {
      return { command, elevated, probe: false };
    }
    command = {
      name: args[index] ?? command.name,
      args: args.slice(index + 1),
      source: command.source,
      dynamic: command.dynamic
    };
  }
  return { command, elevated, probe: false };
}

function isOutputSink(value: string): boolean {
  const normalized = value.trim().replaceAll("\\", "/").toLowerCase();
  return normalized === "/dev/null" || normalized === "/dev/stdout" || normalized === "/dev/stderr"
    || normalized === "nul" || normalized === "con" || /^\/dev\/fd\/\d+$/.test(normalized)
    || /^&?\d+$/.test(normalized);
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

function fileBase(value: string): string {
  const cleaned = value.trim().replace(/^["']|["']$/g, "");
  return path.posix.basename(cleaned.replaceAll("\\", "/")).toLowerCase();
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
  if (["status", "diff", "log", "show", "branch", "rev-parse", "ls-files", "check-ignore", "remote", "--version"].includes(operation ?? "")) {
    return [signal({ id: `git.${operation?.replace(/^-+/, "") || "status"}`, category: "version-control", severity: "info", scopes: ["version-control"], evidence, consequence: "Inspects version-control state without intentionally changing it.", reversibility: "easy" })];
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
    const credential = command.args.some((argument) => {
      const lower = argument.toLowerCase();
      return argument === "-K"
        || ["-u", "--user", "--username", "--netrc-file", "--config"].includes(lower)
        || /^--user=/.test(argument)
        || /^--config=/.test(lower)
        || /^-[a-z]*u[A-Za-z0-9._-]*:/.test(argument);
    });
    if (credential) {
      return [signal({ id: "network.credential_use", category: "network", severity: "high", scopes: ["network", "external-service", "credentials"], evidence: command.source, consequence: "Sends a username and password or a credential file to an external service.", reversibility: "easy" })];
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
  if (name === "tee") {
    const targets = command.args.filter((argument) => !argument.startsWith("-"));
    const sensitive = targets.some((target) => isSensitivePath(target));
    return [signal({
      id: "filesystem.tee",
      category: sensitive ? "secrets-config" : "filesystem",
      severity: sensitive ? "high" : "medium",
      scopes: ["local-files", ...(sensitive ? (["credentials" as const, "runtime-configuration" as const]) : [])],
      evidence: command.source,
      consequence: sensitive
        ? "Writes piped data into sensitive configuration that may control credentials or system behavior."
        : "Writes piped data into a local file, creating or replacing it.",
      reversibility: "likely"
    })];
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

function sensitiveReadSignals(command: ParsedCommand, elevated: boolean): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  if (!READ_COMMANDS.has(name)) return undefined;
  const targets = command.args.filter((argument) => !argument.startsWith("-"));
  const sensitiveTarget = targets.find((target) => isSensitivePath(target));
  if (!sensitiveTarget) return undefined;
  const strong = isCredentialStorePath(sensitiveTarget) || targets.some((target) => isCredentialStorePath(target)) || elevated;
  return [signal({
    id: "secrets.read",
    category: "secrets-config",
    severity: strong ? "high" : "medium",
    confidence: "medium",
    scopes: ["credentials"],
    evidence: command.source,
    consequence: `Reads ${elevated ? "with elevated privileges " : ""}a file that may contain credentials or private configuration, exposing its contents in this session.`,
    reversibility: "easy"
  })];
}

function envReadSignals(command: ParsedCommand): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  if (name === "env") {
    const bare = command.args.every((argument) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(argument));
    if (bare) return [signal({ id: "secrets.env_dump", category: "secrets-config", severity: "medium", confidence: "medium", scopes: ["credentials"], evidence: command.source, consequence: "Prints the full environment, which commonly includes tokens, keys, and passwords.", reversibility: "easy" })];
    return undefined;
  }
  if (name === "printenv" && command.args.some((argument) => looksLikeSecretVariable(argument))) {
    return [signal({ id: "secrets.env_read", category: "secrets-config", severity: "medium", confidence: "medium", scopes: ["credentials"], evidence: command.source, consequence: "Prints environment variables whose names suggest they hold secrets.", reversibility: "easy" })];
  }
  return undefined;
}

function writtenFileBases(parsedShell: ShellAnalysis): Set<string> {
  const written = new Set<string>();
  for (const redirect of parsedShell.redirects) {
    if (!isOutputSink(redirect)) written.add(fileBase(redirect));
  }
  for (const original of parsedShell.commands) {
    const command = unwrap(original);
    const name = basename(command.command.name);
    if (name === "tee") {
      for (const argument of command.command.args.filter((item) => !item.startsWith("-"))) {
        written.add(fileBase(argument));
      }
      continue;
    }
    if (!["curl", "wget"].includes(name)) continue;
    let outputValue: string | undefined;
    for (let index = 0; index < command.command.args.length; index += 1) {
      const arg = command.command.args[index] ?? "";
      if (["-o", "--output", "--output-document"].includes(arg.toLowerCase())) {
        outputValue = command.command.args[index + 1];
        break;
      }
      const attachedLong = arg.match(/^--output(?:-document)?=(.+)$/i);
      if (attachedLong) {
        outputValue = attachedLong[1];
        break;
      }
      const attached = arg.match(/^-[a-zA-Z]*[oO](.+)$/);
      if (attached) {
        outputValue = attached[1];
        break;
      }
      if (/^-[a-zA-Z]*[oO]$/i.test(arg)) {
        outputValue = command.command.args[index + 1];
        break;
      }
    }
    if (outputValue && outputValue !== "-") {
      written.add(fileBase(outputValue));
    } else if (outputValue === undefined && name === "wget") {
      // wget without an output flag saves the URL's basename to disk.
      const url = command.command.args.find((argument) => !argument.startsWith("-") && /^[a-z][a-z0-9+.-]*:\/\//i.test(argument));
      if (url) written.add(fileBase(url));
    }
  }
  written.delete("");
  return written;
}

function bareInterpreterArgs(args: string[]): boolean {
  return args.every((argument) => argument === "-" || argument === "-s" || argument === "-l" || argument.startsWith("-"));
}

export function relevantPackageScriptNames(parsedShell: ShellAnalysis): string[] {
  const names: string[] = [];
  for (const original of parsedShell.commands) {
    const { command } = unwrap(original);
    const executable = basename(command.name);
    if (!["npm", "pnpm", "yarn", "bun"].includes(executable)) continue;
    const operation = command.args[0]?.toLowerCase();
    if (operation === "test") names.push("test");
    else if (operation === "run" && command.args[1]) names.push(command.args[1].toLowerCase());
  }
  return [...new Set(names)];
}

export function analyzeShell(
  parsedShell: ShellAnalysis,
  context: ContextSummaryV1
): AnalysisSignalV1[] {
  const signals: AnalysisSignalV1[] = [];
  const recognizedSources = new Set<string>();
  for (const original of parsedShell.commands) {
    const { command, elevated, probe } = unwrap(original);
    const detectors = [
      deletionSignals(command, context),
      gitSignals(command, context),
      packageSignals(command, context),
      databaseSignals(command),
      networkSignals(command, context),
      infrastructureSignals(command),
      filesystemMutationSignals(command),
      sensitiveReadSignals(command, elevated),
      envReadSignals(command)
    ];
    const found = detectors.find((candidate) => candidate && candidate.length > 0);
    if (found) {
      signals.push(...found);
      recognizedSources.add(original.source);
      continue;
    }
    const name = basename(command.name);
    if (probe) {
      signals.push(signal({ id: "routine.command_probe", category: "filesystem", severity: "info", scopes: [], evidence: command.source, consequence: "Looks up a command's location or properties without running it.", reversibility: "easy" }));
      recognizedSources.add(original.source);
      continue;
    }
    if (command.args.length > 0 && command.args.every((argument) => META_FLAGS.has(argument.toLowerCase()))) {
      signals.push(signal({ id: "routine.version_check", category: "filesystem", severity: "info", scopes: [], evidence: command.source, consequence: "Checks a tool's version or help text.", reversibility: "easy" }));
      recognizedSources.add(original.source);
      continue;
    }
    if (name === "docker") {
      const operation = command.args[0]?.toLowerCase();
      const subcommand = command.args[1]?.toLowerCase();
      if (DOCKER_INSPECT_OPS.has(operation ?? "") || (operation === "compose" && DOCKER_INSPECT_OPS.has(subcommand ?? ""))) {
        signals.push(signal({ id: "routine.docker_inspect", category: "filesystem", severity: "info", scopes: [], evidence: command.source, consequence: "Inspects container state without an expected persistent change.", reversibility: "easy" }));
        recognizedSources.add(original.source);
        continue;
      }
    }
    if ((name === "awk" && command.args.some((argument) => /(?:^|[^A-Za-z])system\s*\(/.test(argument)))
      || (name === "sed" && command.args.some((argument) => /^s.*\/[a-z]*e[a-z]*$/.test(argument.replace(/['"]/g, ""))))) {
      signals.push(signal({
        id: "shell.tool_execute",
        category: "execution",
        severity: "critical",
        confidence: "medium",
        scopes: ["system", "local-files"],
        evidence: command.source,
        consequence: "Runs shell commands embedded in an awk or sed program from this command line.",
        reversibility: "unknown"
      }));
      recognizedSources.add(original.source);
      continue;
    }
    if (ROUTINE_COMMANDS.has(name)) {
      signals.push(signal({ id: `routine.${name}`, category: "filesystem", severity: "info", scopes: [], evidence: command.source, consequence: "Runs a recognized inspection or output command without an expected persistent change.", reversibility: "easy" }));
      recognizedSources.add(original.source);
    }
  }

  for (const redirect of parsedShell.redirects) {
    if (isOutputSink(redirect)) continue;
    const sensitive = isSensitivePath(redirect);
    signals.push(signal({ id: sensitive ? "redirect.sensitive_write" : "redirect.file_write", category: sensitive ? "secrets-config" : "filesystem", severity: sensitive ? "high" : "medium", scopes: ["local-files", ...(sensitive ? ["credentials" as const, "runtime-configuration" as const] : [])], evidence: redirect, evidenceKind: "path", consequence: sensitive ? "Writes to sensitive configuration that may contain credentials or change runtime behavior." : "Writes command output into a local file.", reversibility: "likely" }));
  }

  const written = writtenFileBases(parsedShell);
  const commandsByName = new Map<string, ParsedCommand[]>();
  for (const command of parsedShell.commands) {
    const name = basename(command.name);
    commandsByName.set(name, [...(commandsByName.get(name) ?? []), command]);
  }

  // A pipeline member such as `sudo sh` hides its interpreter behind a wrapper;
  // consider both the written name and what it unwraps to.
  const effectiveNames = (name: string): Set<string> => {
    const names = new Set([name]);
    for (const candidate of commandsByName.get(name) ?? []) {
      names.add(basename(unwrap(candidate).command.name));
    }
    return names;
  };
  const someMember = (pipeline: string[], set: Set<string>): boolean =>
    pipeline.some((item) => [...effectiveNames(basename(item))].some((name) => set.has(name)));

  for (const pipeline of parsedShell.pipelines) {
    const lower = pipeline.map((item) => basename(item));
    const downloads = someMember(pipeline, DOWNLOAD_TOOLS);
    const executes = someMember(pipeline, INTERPRETERS);
    if (downloads && executes) {
      signals.push(signal({ id: "network.download_execute", category: "network", severity: "critical", scopes: ["network", "system", "local-files"], evidence: pipeline.join(" | "), consequence: "Downloads remote code and immediately executes it with the current user's permissions.", reversibility: "unknown", supersedes: ["network.download"] }));
      continue;
    }
    const last = lower.at(-1);
    const lastIsBareInterpreter = last !== undefined && [...effectiveNames(last)].some((name) => INTERPRETERS.has(name))
      && (commandsByName.get(last) ?? []).every((candidate) => {
        const unwrapped = unwrap(candidate);
        return INTERPRETERS.has(basename(unwrapped.command.name)) && bareInterpreterArgs(unwrapped.command.args);
      });
    if (lower.length > 1 && lastIsBareInterpreter) {
      signals.push(signal({
        id: "shell.pipe_execute",
        category: "execution",
        severity: "critical",
        confidence: "medium",
        scopes: ["system", "local-files"],
        evidence: pipeline.join(" | "),
        consequence: "Feeds text from this command line directly into a shell or script interpreter that runs it as code.",
        reversibility: "unknown",
        supersedes: lower.filter((item) => ROUTINE_COMMANDS.has(item)).map((item) => `routine.${item}`)
      }));
    }
  }

  if (written.size > 0) {
    parsedShell.commands.forEach((command, index) => {
      const unwrapped = unwrap(command);
      if (!INTERPRETERS.has(basename(unwrapped.command.name))) return;
      const operand = unwrapped.command.args.find((argument) => !argument.startsWith("-"));
      if (!operand || !written.has(fileBase(operand))) return;
      const writerBefore = parsedShell.commands.slice(0, index).some((candidate) => {
        const name = basename(unwrap(candidate).command.name);
        return ["curl", "wget"].includes(name) || name === "tee";
      }) || parsedShell.redirects.some((redirect) => fileBase(redirect) === fileBase(operand));
      if (!writerBefore) return;
      signals.push(signal({
        id: "shell.written_execute",
        category: "execution",
        severity: "high",
        confidence: "medium",
        scopes: ["system", "local-files"],
        evidence: command.source,
        consequence: "Runs a script file that an earlier step in the same command just created, downloaded, or overwrote.",
        reversibility: "unknown"
      }));
    });
  }

  const unknownCommands = parsedShell.commands.filter(
    (command) => !recognizedSources.has(command.source)
      && !["sh", "bash", "zsh"].includes(basename(command.name))
  );
  if (unknownCommands.length > 0) {
    signals.push(signal({ id: "shell.unknown_command", category: "unknown", severity: "high", confidence: "low", scopes: [], evidence: unknownCommands.map((command) => command.source).join("; "), consequence: "Runs an executable or operation PlainGate does not fully recognize.", reversibility: "unknown" }));
  }
  if (parsedShell.coverage !== "recognized") {
    signals.push(signal({ id: "shell.partial_parse", category: "unknown", severity: "high", confidence: "low", scopes: [], evidence: parsedShell.warnings.join(", ") || "unresolved shell syntax", evidenceKind: "syntax", consequence: "Contains syntax or dynamic values whose effects cannot be determined before execution.", reversibility: "unknown" }));
  }
  return signals;
}
