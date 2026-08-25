import os from "node:os";
import path from "node:path";
import type { AnalysisSignalV1, ContextSummaryV1, ParsedCommand } from "../../contracts/types.js";
import { basename, signal } from "../helpers.js";
import { option, shortFlag } from "./utils.js";

export function deletionSignals(command: ParsedCommand, context: ContextSummaryV1): AnalysisSignalV1[] | undefined {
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
