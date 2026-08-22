import path from "node:path";

const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u009b]/g;
const ANSI = /\u001b(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007]*(?:\u0007|\u001b\\))/g;
const SECRET_PATTERNS: RegExp[] = [
  /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\bgh[opusr]_[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAuthorization\s*:\s*(?:Bearer\s+)?[^\s'";]+/gi,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi,
  /(?:--?|\/)(?:password|passwd|token|api[_-]?key|secret)\s+(?:'[^']*'|"[^"]*"|[^\s]+)/gi,
  /\b(?:password|passwd|token|api[_-]?key|secret)\s*[=:]\s*[^\s&;]+/gi,
  /\bhttps?:\/\/[^\s/:@]+:[^\s/@]+@/gi,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g
];

export function sanitizeDisplay(value: string, maxLength = 240): string {
  let output = value.replace(ANSI, "").replace(CONTROL, "").replace(/\r\n?/g, "\n");
  for (const pattern of SECRET_PATTERNS) output = output.replace(pattern, "[REDACTED]");
  if (output.length > maxLength) output = `${output.slice(0, maxLength - 1)}…`;
  return output;
}

export function sanitizePath(value: string): string {
  return sanitizeDisplay(path.normalize(value), 320);
}

export function isSensitivePath(filePath: string): boolean {
  const normalized = filePath.replaceAll("\\", "/").toLowerCase();
  const anchored = normalized.startsWith("/") ? normalized : `/${normalized}`;
  const base = path.posix.basename(normalized);
  return (
    base === ".env" ||
    base.startsWith(".env.") ||
    /(?:credential|secret|token|private[_-]?key|id_rsa|id_ed25519)/.test(base) ||
    anchored.includes("/.ssh/") ||
    anchored.includes("/.aws/") ||
    anchored.includes("/.github/workflows/") ||
    anchored.includes("/.gitlab-ci") ||
    /(?:vercel|netlify|firebase|supabase|terraform|kubernetes|k8s)/.test(base)
  );
}

export function safeErrorCode(error: unknown): string {
  if (error instanceof Error) return sanitizeDisplay(error.name || "Error", 60);
  return "UnknownError";
}
