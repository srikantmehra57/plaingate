import type {
  AnalysisSignalV1,
  ContextSummaryV1,
  ParsedCommand,
  ShellAnalysis
} from "../../contracts/types.js";
import { isSensitivePath } from "../../privacy/sanitize.js";
import { basename, signal } from "../helpers.js";
import {
  DOCKER_INSPECT_OPS,
  DOWNLOAD_TOOLS,
  INTERPRETERS,
  META_FLAGS,
  ROUTINE_COMMANDS
} from "./constants.js";
import { databaseSignals } from "./database.js";
import { deletionSignals } from "./deletion.js";
import { filesystemMutationSignals } from "./filesystem.js";
import { gitSignals } from "./git.js";
import { infrastructureSignals } from "./infrastructure.js";
import { networkSignals } from "./network.js";
import { packageSignals } from "./packages.js";
import { envReadSignals, secretDumpSignals, sensitiveReadSignals } from "./secrets.js";
import { unwrap } from "./unwrap.js";
import { fileBase, isOutputSink } from "./utils.js";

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
      envReadSignals(command),
      secretDumpSignals(command, elevated)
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
