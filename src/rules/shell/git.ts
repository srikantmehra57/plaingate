import type { AnalysisSignalV1, ContextSummaryV1, ParsedCommand } from "../../contracts/types.js";
import { basename, signal } from "../helpers.js";
import { option } from "./utils.js";

export function gitSignals(command: ParsedCommand, context: ContextSummaryV1): AnalysisSignalV1[] | undefined {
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
