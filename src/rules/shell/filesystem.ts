import type { AnalysisSignalV1, ParsedCommand } from "../../contracts/types.js";
import { isSensitivePath } from "../../privacy/sanitize.js";
import { basename, signal } from "../helpers.js";
import { option, shortFlag } from "./utils.js";

export function filesystemMutationSignals(command: ParsedCommand): AnalysisSignalV1[] | undefined {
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
