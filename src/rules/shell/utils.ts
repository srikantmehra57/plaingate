import path from "node:path";
import type { ParsedCommand } from "../../contracts/types.js";

export function isOutputSink(value: string): boolean {
  const normalized = value.trim().replaceAll("\\", "/").toLowerCase();
  return normalized === "/dev/null" || normalized === "/dev/stdout" || normalized === "/dev/stderr"
    || normalized === "nul" || normalized === "con" || /^\/dev\/fd\/\d+$/.test(normalized)
    || /^&?\d+$/.test(normalized);
}

export function option(command: ParsedCommand, ...values: string[]): boolean {
  return command.args.some((argument) => values.includes(argument.toLowerCase()));
}

export function shortFlag(command: ParsedCommand, flag: string): boolean {
  return command.args.some((argument) => /^-[^-]/.test(argument) && argument.slice(1).toLowerCase().includes(flag.toLowerCase()));
}

export function joined(command: ParsedCommand): string {
  return [command.name, ...command.args].join(" ");
}

export function fileBase(value: string): string {
  const cleaned = value.trim().replace(/^["']|["']$/g, "");
  return path.posix.basename(cleaned.replaceAll("\\", "/")).toLowerCase();
}
