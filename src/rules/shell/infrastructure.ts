import type { AnalysisSignalV1, ParsedCommand } from "../../contracts/types.js";
import { basename, signal } from "../helpers.js";

export function infrastructureSignals(command: ParsedCommand): AnalysisSignalV1[] | undefined {
  const name = basename(command.name);
  const operation = command.args[0]?.toLowerCase();
  if (name === "terraform") {
    if (operation === "plan" || operation === "show" || operation === "validate") return [signal({ id: "terraform.inspect", category: "infrastructure", severity: "info", scopes: ["infrastructure"], evidence: command.source, consequence: "Inspects proposed infrastructure changes without applying them.", reversibility: "easy" })];
    if (operation === "destroy") return [signal({ id: "terraform.destroy", category: "infrastructure", severity: "critical", scopes: ["infrastructure", "external-service"], evidence: command.source, consequence: "Destroys managed infrastructure and may cause data loss or an outage.", reversibility: "effectively-irreversible" })];
    if (["apply", "import", "state"].includes(operation ?? "")) return [signal({ id: "terraform.change", category: "infrastructure", severity: "high", scopes: ["infrastructure", "external-service"], evidence: command.source, consequence: "Changes managed infrastructure or its recorded state.", reversibility: "difficult" })];
  }
  if (name === "kubectl") {
    if (["get", "describe", "logs", "explain", "version", "config"].includes(operation ?? "")) return [signal({ id: "kubectl.inspect", category: "infrastructure", severity: "info", scopes: ["infrastructure"], evidence: command.source, consequence: "Inspects Kubernetes state without an expected persistent change.", reversibility: "easy" })];
    if (operation === "delete") return [signal({ id: "kubectl.delete", category: "infrastructure", severity: command.args.some((argument) => /prod|namespace/i.test(argument)) ? "critical" : "high", scopes: ["infrastructure", "external-service"], evidence: command.source, consequence: "Deletes Kubernetes resources and may interrupt running services.", reversibility: "difficult" })];
    if (["apply", "create", "patch", "set", "scale", "rollout"].includes(operation ?? "")) return [signal({ id: "kubectl.change", category: "infrastructure", severity: "high", scopes: ["infrastructure", "external-service"], evidence: command.source, consequence: "Changes resources in a Kubernetes cluster.", reversibility: "difficult" })];
  }
  if (["aws", "gcloud", "az", "vercel", "firebase", "supabase"].includes(name)) return [signal({ id: "cloud.command", category: "infrastructure", severity: "high", confidence: "medium", scopes: ["infrastructure", "external-service", "network"], evidence: command.source, consequence: "May change a cloud account, deployment, or external service.", reversibility: "unknown" })];
  return undefined;
}
