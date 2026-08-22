import { execFile } from "node:child_process";
import { lstat, readFile, realpath } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import type {
  ContextSummaryV1,
  NormalizedActionV1,
  PathContextV1,
  ShellAnalysis
} from "../contracts/types.js";
import { isSensitivePath, sanitizePath } from "../privacy/sanitize.js";
import { relevantPackageScriptNames, unwrap } from "../rules/shell.js";

const execFileAsync = promisify(execFile);
const GIT_TIMEOUT_MS = 1_000;
const MAX_BUFFER = 64 * 1024;
const MAX_PATHS = 12;

function isOutputSink(value: string): boolean {
  const normalized = value.trim().replaceAll("\\", "/").toLowerCase();
  return normalized === "/dev/null" || normalized === "/dev/stdout" || normalized === "/dev/stderr"
    || normalized === "nul" || normalized === "con" || /^\/dev\/fd\/\d+$/.test(normalized)
    || /^&?\d+$/.test(normalized);
}

async function git(cwd: string, args: string[]): Promise<string | undefined> {
  try {
    const { stdout } = await execFileAsync("git", ["-C", cwd, ...args], {
      timeout: GIT_TIMEOUT_MS,
      maxBuffer: MAX_BUFFER,
      encoding: "utf8",
      windowsHide: true
    });
    return stdout.trim();
  } catch {
    return undefined;
  }
}

async function gitTopLevel(cwd: string): Promise<{ gitAvailable: boolean; root?: string | undefined }> {
  try {
    const { stdout } = await execFileAsync("git", ["-C", cwd, "rev-parse", "--show-toplevel"], {
      timeout: GIT_TIMEOUT_MS,
      maxBuffer: MAX_BUFFER,
      encoding: "utf8",
      windowsHide: true
    });
    return { gitAvailable: true, root: stdout.trim() || undefined };
  } catch (error) {
    const code = (error as { code?: string } | undefined)?.code;
    return { gitAvailable: code !== "ENOENT" && code !== "ENOTDIR", root: undefined };
  }
}

function expandTarget(cwd: string, value: string): string | undefined {
  let candidate = value.trim();
  if (!candidate || candidate === "--" || candidate.startsWith("-") || /^[a-z]+:\/\//i.test(candidate)) {
    return undefined;
  }
  if (candidate.startsWith("@") && candidate.length > 1) candidate = candidate.slice(1);
  if (candidate === "~") candidate = os.homedir();
  else if (candidate.startsWith("~/")) candidate = path.join(os.homedir(), candidate.slice(2));
  if (/[*?\[\]{}$`]/.test(candidate)) return undefined;
  return path.resolve(cwd, candidate);
}

function candidatePaths(action: NormalizedActionV1, shell?: ShellAnalysis): string[] {
  if (action.payload.kind === "file-write" || action.payload.kind === "file-edit") {
    return [expandTarget(action.cwd, action.payload.path) ?? action.payload.path];
  }
  if (action.payload.kind !== "shell" || !shell) return [];
  const values = shell.redirects.filter((redirect) => !isOutputSink(redirect));
  for (const original of shell.commands) {
    const command = unwrap(original).command;
    const name = path.basename(command.name).toLowerCase();
    if (["rm", "rmdir", "unlink", "truncate", "remove-item", "set-content", "add-content", "mkdir", "touch", "new-item"].includes(name)) {
      values.push(...command.args.filter((argument) => !argument.startsWith("-")));
    } else if (["mv", "cp", "move-item", "copy-item"].includes(name)) {
      values.push(...command.args.filter((argument) => !argument.startsWith("-")));
    } else if (["chmod", "chown"].includes(name)) {
      values.push(...command.args.slice(1).filter((argument) => !argument.startsWith("-")));
    } else if (["curl", "wget", "invoke-webrequest", "invoke-restmethod"].includes(name)) {
      values.push(...command.args.filter((argument) => argument.startsWith("@")));
    } else if (name === "tee") {
      values.push(...command.args.filter((argument) => !argument.startsWith("-")));
    }
  }
  return values
    .map((value) => expandTarget(action.cwd, value))
    .filter((value): value is string => Boolean(value))
    .slice(0, MAX_PATHS);
}

async function packageFacts(root: string): Promise<{
  packageManager?: ContextSummaryV1["packageManager"];
  scripts: Record<string, string>;
  scriptsText: string;
}> {
  const lockfiles: Array<[string, NonNullable<ContextSummaryV1["packageManager"]>]> = [
    ["pnpm-lock.yaml", "pnpm"],
    ["yarn.lock", "yarn"],
    ["bun.lock", "bun"],
    ["bun.lockb", "bun"],
    ["package-lock.json", "npm"],
    ["uv.lock", "python"],
    ["requirements.txt", "python"]
  ];
  let packageManager: ContextSummaryV1["packageManager"];
  for (const [file, manager] of lockfiles) {
    try {
      await lstat(path.join(root, file));
      packageManager = manager;
      break;
    } catch {
      // Try the next lockfile.
    }
  }
  let scripts: Record<string, string> = {};
  try {
    const raw = await readFile(path.join(root, "package.json"), { encoding: "utf8" });
    if (raw.length <= 64 * 1024) {
      const parsed = JSON.parse(raw) as { scripts?: Record<string, string> };
      scripts = parsed.scripts ?? {};
    }
  } catch {
    scripts = {};
  }
  return {
    ...(packageManager ? { packageManager } : {}),
    scripts,
    scriptsText: Object.values(scripts).join("\n").slice(0, 16 * 1024)
  };
}

function relevantScriptNames(shell: ShellAnalysis | undefined): string[] {
  if (!shell) return [];
  return relevantPackageScriptNames(shell);
}

function assessPackageScript(name: string, scripts: Record<string, string>): NonNullable<ContextSummaryV1["packageScripts"]>[number] {
  const lifecycle = [`pre${name}`, name, `post${name}`];
  const bodies = lifecycle.map((entry) => scripts[entry]).filter((body): body is string => typeof body === "string");
  if (!scripts[name]) return { name, assessment: "unknown", reasons: ["script-not-found"] };
  const text = bodies.join("\n").toLowerCase();
  const reasons: string[] = [];
  if (/(?:^|[;&|]\s*|\s)(?:rm|mv|cp|mkdir|touch|rimraf|del)\b/m.test(text)) reasons.push("file-mutation-command");
  if (/(?:--fix|--write|--update-snapshot|\s-u(?:\s|$))/i.test(text)) reasons.push("mutation-flag");
  if (/\b(?:build|generate|codegen|migrate|seed|deploy)(?:[-_:a-z0-9]*)\b/i.test(text)) reasons.push("mutating-project-step");
  if (/(?:^|\s)(?:>{1,2})(?!\s*(?:&?\d+|\/dev\/(?:null|stdout|stderr))\b)/m.test(text)) reasons.push("file-output-redirection");
  if (reasons.length > 0) return { name, assessment: "mutating", reasons: [...new Set(reasons)] };
  const segments = bodies
    .flatMap((body) => body.toLowerCase().split(/\s*(?:&&|\|\||;|\n)\s*/))
    .map((segment) => segment.trim())
    .filter(Boolean);
  const recognizedRunner = segments.length > 0 && segments.every((segment) => {
    if (/\||`|\$\(|(?:^|[^\d])&(?!\d)/.test(segment)) return false;
    return /^(?:[a-z_][a-z0-9_]*=[^\s]+\s+)*(?:(?:cross-env|env)\s+(?:[a-z_][a-z0-9_]*=[^\s]+\s+)*)?(?:node\s+--test|vitest|jest|mocha|ava|tap|pytest|cargo\s+test|go\s+test|dotnet\s+test|phpunit|rspec)(?:\s|$)/.test(segment);
  });
  return recognizedRunner
    ? { name, assessment: "read-only", reasons: ["recognized-test-runner"] }
    : { name, assessment: "unknown", reasons: ["unrecognized-script-body"] };
}

async function canonicalize(target: string): Promise<string> {
  try {
    return await realpath(target);
  } catch {
    try {
      return path.join(await realpath(path.dirname(target)), path.basename(target));
    } catch {
      return path.resolve(target);
    }
  }
}

async function gitPathFacts(root: string, relativePaths: string[]): Promise<Map<string, { tracked?: boolean; ignored?: boolean }>> {
  const facts = new Map<string, { tracked?: boolean; ignored?: boolean }>();
  if (relativePaths.length === 0) return facts;
  const unique = [...new Set(relativePaths)];
  const [trackedOutput, ignoredOutput] = await Promise.all([
    git(root, ["ls-files", "--", ...unique]),
    git(root, ["check-ignore", "--", ...unique])
  ]);
  const trackedSet = new Set((trackedOutput ?? "").split("\n").map((line) => line.trim()).filter(Boolean));
  const ignoredSet = new Set((ignoredOutput ?? "").split("\n").map((line) => line.trim()).filter(Boolean));
  for (const relative of unique) {
    facts.set(relative, {
      ...(trackedOutput === undefined ? {} : { tracked: trackedSet.has(relative) }),
      ...(ignoredOutput === undefined ? {} : { ignored: ignoredSet.has(relative) })
    });
  }
  return facts;
}

async function inspectPaths(
  targets: string[],
  repositoryRoot: string | undefined,
  scriptsText: string
): Promise<PathContextV1[]> {
  const canonicalTargets = await Promise.all(targets.map((target) => canonicalize(target)));
  const inRepo = (canonical: string) =>
    repositoryRoot ? canonical === repositoryRoot || canonical.startsWith(`${repositoryRoot}${path.sep}`) : false;
  const relativeKeys = canonicalTargets
    .filter((canonical) => inRepo(canonical))
    .map((canonical) => path.relative(repositoryRoot!, canonical) || ".");
  const gitFacts = repositoryRoot ? await gitPathFacts(repositoryRoot, relativeKeys) : new Map<string, { tracked?: boolean; ignored?: boolean }>();

  return Promise.all(canonicalTargets.map(async (canonical) => {
    const normalized = sanitizePath(canonical);
    let exists = false;
    let isDirectory: boolean | undefined;
    let isSymlink: boolean | undefined;
    try {
      const stats = await lstat(canonical);
      exists = true;
      isDirectory = stats.isDirectory();
      isSymlink = stats.isSymbolicLink();
    } catch {
      // A proposed target may not exist yet.
    }
    const insideRepository = repositoryRoot ? inRepo(canonical) : undefined;
    let tracked: boolean | undefined;
    let ignored: boolean | undefined;
    if (repositoryRoot && insideRepository) {
      const facts = gitFacts.get(path.relative(repositoryRoot, canonical) || ".");
      tracked = facts?.tracked;
      ignored = facts?.ignored;
    }
    const base = path.basename(canonical).toLowerCase();
    const generatedName = ["dist", "build", "out", ".next", "coverage", "target"].includes(base);
    const generated = Boolean(ignored && generatedName && (scriptsText.includes(base) || ["dist", "build", ".next"].includes(base)));
    return {
      path: normalized,
      exists,
      ...(isDirectory === undefined ? {} : { isDirectory }),
      ...(isSymlink === undefined ? {} : { isSymlink }),
      ...(insideRepository === undefined ? {} : { insideRepository }),
      ...(tracked === undefined ? {} : { tracked }),
      ...(ignored === undefined ? {} : { ignored }),
      generated,
      sensitive: isSensitivePath(canonical)
    };
  }));
}

export async function collectContext(
  action: NormalizedActionV1,
  shell?: ShellAnalysis
): Promise<{ context: ContextSummaryV1; warnings: string[] }> {
  const warnings: string[] = [];
  const topLevel = await gitTopLevel(action.cwd);
  const gitAvailable = topLevel.gitAvailable;
  const repositoryRoot = topLevel.root ? path.resolve(topLevel.root) : undefined;
  let branch: string | undefined;
  let dirty: boolean | undefined;
  if (repositoryRoot) {
    const combined = await git(repositoryRoot, ["status", "--porcelain=v2", "--branch", "-uno"]);
    if (combined !== undefined) {
      branch = combined.match(/^# branch\.head (?!\(detached\))\S+$/m)?.[1];
      dirty = combined.split("\n").some((line) => line.length > 0 && !line.startsWith("#"));
    }
  }
  if (!gitAvailable) warnings.push("git-unavailable");
  else if (!repositoryRoot) warnings.push("not-a-git-repository");

  const packageRoot = repositoryRoot ?? action.cwd;
  const packageInfo = await packageFacts(packageRoot);
  const targets = [...new Set(candidatePaths(action, shell))];
  const paths = await inspectPaths(targets, repositoryRoot, packageInfo.scriptsText);

  const context: ContextSummaryV1 = {
    gitAvailable,
    gitRepository: Boolean(repositoryRoot),
    paths
  };
  if (repositoryRoot) context.repositoryRoot = sanitizePath(repositoryRoot);
  if (branch) context.branch = branch;
  if (dirty !== undefined) context.dirty = dirty;
  if (packageInfo.packageManager) context.packageManager = packageInfo.packageManager;
  const packageScripts = relevantScriptNames(shell).map((name) => assessPackageScript(name, packageInfo.scripts));
  if (packageScripts.length > 0) context.packageScripts = packageScripts;
  return { context, warnings };
}
