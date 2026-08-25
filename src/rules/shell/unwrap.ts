import type { ParsedCommand } from "../../contracts/types.js";
import { basename } from "../helpers.js";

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
