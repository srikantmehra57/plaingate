import type { AnalysisSignalV1, ContextSummaryV1, ParsedCommand } from "../../contracts/types.js";
import { basename, signal } from "../helpers.js";
import { option } from "./utils.js";

export function packageSignals(command: ParsedCommand, context: ContextSummaryV1): AnalysisSignalV1[] | undefined {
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
