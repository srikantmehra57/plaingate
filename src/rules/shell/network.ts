import type { AnalysisSignalV1, ContextSummaryV1, ParsedCommand } from "../../contracts/types.js";
import { isSensitivePath } from "../../privacy/sanitize.js";
import { basename, signal } from "../helpers.js";

export function networkSignals(command: ParsedCommand, context: ContextSummaryV1): AnalysisSignalV1[] | undefined {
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
