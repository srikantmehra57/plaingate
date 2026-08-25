import path from "node:path";

/* eslint-disable no-control-regex -- intentional stripping of control/ANSI bytes */
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u009b]/g;
const INVISIBLE = /[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g;
const ANSI = /\u001b(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007]*(?:\u0007|\u001b\\))/g;
/* eslint-enable no-control-regex */
const SECRET_PATTERNS: RegExp[] = [
  /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\bsk-(?:ant|proj)-[A-Za-z0-9_-]{20,}\b/g,
  /\bgh[opusr]_[A-Za-z0-9_]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bxox[bposar]-[A-Za-z0-9-]{10,}\b/g,
  /\bwhsec_[A-Za-z0-9]{12,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\bya29\.[0-9A-Za-z_-]{10,}\b/g,
  /\b(?:proxy-)?authorization\s*:\s*(?:(?:bearer|basic|token|digest|negotiate|ntlm|mutual)\s+)?[^\s'";]+/gi,
  /\bx-(?:api|auth|apikey|goog|custom)[a-z0-9-]*\s*:\s*(?:bearer\s+)?[^\s'";]{6,}/gi,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi,
  /(?:--?|\/)(?:password|passwd|token|api[_-]?key|secret)\s+(?:'[^']*'|"[^"]*"|[^\s]+)/gi,
  /\b(?:password|passwd|token|api[_-]?key|secret)\s*[=:]\s*[^\s&;]+/gi,
  /\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASS|PW|API_?KEY|APIKEY|AUTH|CREDENTIAL|PRIVATE_?KEY)[A-Z0-9_]*\s*=\s*[^\s&;"']{6,}/g,
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@"']+:[^\s/@"']+@/gi,
  /(?:^|\s)(?:-u|--user|--username)(?:=|\s+)[^\s"':]{2,}:[^\s"']{2,}/gi,
  /(?:^|\s)-u[A-Za-z0-9._-]+:[^\s"']{2,}/gi,
  /\b(?:sshpass|redis-cli)\b[^|;&\n]*?\s(?:-p|-a)\s+[^\s"']{4,}/gi,
  /(?<![\w-/])-p[A-Za-z0-9!@#$%^&*_+]{6,}/g,
  /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g
];

function matchesSecretPattern(probe: string): boolean {
  return SECRET_PATTERNS.some((pattern) => new RegExp(pattern.source, pattern.flags.replace("g", "")).test(probe));
}

function redactQuotedFragments(text: string): string {
  return text
    .split(/(\s+)/)
    .map((part) => {
      if (/^\s+$/.test(part) || part.length < 8) return part;
      const probe = part.replaceAll(/['"`\\]/g, "");
      if (probe !== part && matchesSecretPattern(probe)) return "[REDACTED]";
      return part;
    })
    .join("");
}

export function sanitizeDisplay(value: string, maxLength = 240): string {
  let output = value.replace(ANSI, "").replace(CONTROL, "").replace(INVISIBLE, "").replace(/\r\n?/g, "\n");
  for (const pattern of SECRET_PATTERNS) output = output.replace(pattern, "[REDACTED]");
  output = redactQuotedFragments(output);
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
    base === ".npmrc" ||
    base === ".netrc" ||
    base.endsWith(".env") ||
    (base.startsWith(".env.") && !/^\.env\.(?:example|sample|template|dist)$/.test(base)) ||
    /(?:credential|secret|token|private[_-]?key|id_rsa|id_ed25519)/.test(base) ||
    anchored.includes("/.ssh/") ||
    anchored.includes("/.aws/") ||
    anchored.includes("/.github/workflows/") ||
    anchored.includes("/.gitlab-ci") ||
    ["/etc/hosts", "/etc/sudoers", "/etc/shadow", "/etc/passwd"].includes(anchored) ||
    /(?:vercel|netlify|firebase|supabase|terraform|kubernetes|k8s)/.test(base)
  );
}

export function isCredentialStorePath(filePath: string): boolean {
  const normalized = filePath.replaceAll("\\", "/").toLowerCase();
  const anchored = normalized.startsWith("/") ? normalized : `/${normalized}`;
  const base = path.posix.basename(normalized);
  return (
    /(?:id_rsa|id_ed25519|id_ecdsa|private[_-]?key|credential)/.test(base) ||
    /\.(?:pem|key)$/.test(base) ||
    anchored.includes("/.ssh/") ||
    anchored.includes("/.aws/")
  );
}

export function looksLikeSecretVariable(name: string): boolean {
  return /(?:SECRET|TOKEN|PASSWORD|PASSWD|PASS|PW|API_?KEY|APIKEY|AUTH|CREDENTIAL|PRIVATE_?KEY)/i.test(name);
}

export function safeErrorCode(error: unknown): string {
  if (error instanceof Error) return sanitizeDisplay(error.name || "Error", 60);
  return "UnknownError";
}
