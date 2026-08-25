import type { AnalysisSignalV1, ParsedCommand } from "../../contracts/types.js";
import { isCredentialStorePath, isSensitivePath, looksLikeSecretVariable } from "../../privacy/sanitize.js";
import { basename, signal } from "../helpers.js";
import { DUMP_COMMANDS, READ_COMMANDS } from "./constants.js";
import { option, shortFlag } from "./utils.js";

export function sensitiveReadSignals(command: ParsedCommand, elevated: boolean): AnalysisSignalV1[] | undefined {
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

export function envReadSignals(command: ParsedCommand): AnalysisSignalV1[] | undefined {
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

/** Indirect secret dumps: strings/xxd/base64/od on sensitive paths, or recursive grep for secret-like names. */
export function secretDumpSignals(command: ParsedCommand, elevated: boolean): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  if (DUMP_COMMANDS.has(name)) {
    const targets = command.args.filter((argument) => !argument.startsWith("-") && argument !== "--");
    const sensitiveTarget = targets.find((target) => isSensitivePath(target));
    if (!sensitiveTarget) return undefined;
    const strong = isCredentialStorePath(sensitiveTarget) || elevated;
    return [signal({
      id: "secrets.dump",
      category: "secrets-config",
      severity: strong ? "high" : "medium",
      confidence: "medium",
      scopes: ["credentials"],
      evidence: command.source,
      consequence: `Dumps or decodes ${elevated ? "with elevated privileges " : ""}a file that may contain credentials, exposing its contents in this session.`,
      reversibility: "easy"
    })];
  }
  if (name === "grep" || name === "rg") {
    const recursive = option(command, "-r", "-R", "--recursive") || shortFlag(command, "r") || name === "rg";
    if (!recursive) return undefined;
    const pattern = command.args.find((argument) => !argument.startsWith("-"));
    if (!pattern || !looksLikeSecretVariable(pattern)) return undefined;
    return [signal({
      id: "secrets.grep_dump",
      category: "secrets-config",
      severity: "medium",
      confidence: "medium",
      scopes: ["credentials"],
      evidence: command.source,
      consequence: "Recursively searches the tree for secret-named values, which may print credentials into this session.",
      reversibility: "easy"
    })];
  }
  return undefined;
}
