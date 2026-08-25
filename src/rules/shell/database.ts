import type { AnalysisSignalV1, ParsedCommand } from "../../contracts/types.js";
import { basename, signal } from "../helpers.js";
import { ROUTINE_COMMANDS } from "./constants.js";
import { joined } from "./utils.js";

export function databaseSignals(command: ParsedCommand): AnalysisSignalV1[] | undefined {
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
