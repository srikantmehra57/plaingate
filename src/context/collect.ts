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

const execFileAsync = promisify(execFile);
const GIT_TIMEOUT_MS = 350;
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
  if (action.payload.kind === "file-write" || action.payload.kind === "file-edit") return [action.payload.path];
  if (action.payload.kind !== "shell" || !shell) return [];
  const values = shell.redirects.filter((redirect) => !isOutputSink(redirect));
  for (const command of shell.commands) {
    const name = path.basename(command.name).toLowerCase();
    if (["rm", "rmdir", "unlink", "truncate", "remove-item", "set-content", "add-content", "mkdir", "touch", "new-item"].includes(name)) {
      values.push(...command.args.filter((argument) => !argument.startsWith("-")));
    } else if (["mv", "cp", "move-item", "copy-item"].includes(name)) {
      values.push(...command.args.filter((argument) => !argument.startsWith("-")));
    } else if (["chmod", "chown"].includes(name)) {
      values.push(...command.args.slice(1).filter((argument) => !argument.startsWith("-")));
    } else if (["curl", "wget", "invoke-webrequest", "invoke-restmethod"].includes(name)) {
      values.push(...command.args.filter((argument) => argument.startsWith("@")));
    }
  }
  return values
    .map((value) => expandTarget(action.cwd, value))
    .filter((value): value is string => Boolean(value))
    .slice(0, MAX_PATHS);
}

async function packageFacts(root: string): Promise<{
  packageManager?: ContextSummaryV1["packageManager"];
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
  for (const [file, manager] of lockfiles) {
    try {
      await lstat(path.join(root, file));
      let scriptsText = "";
      if (["npm", "pnpm", "yarn", "bun"].includes(manager)) {
        try {
          const raw = await readFile(path.join(root, "package.json"), { encoding: "utf8" });
          if (raw.length <= 64 * 1024) {
            const parsed = JSON.parse(raw) as { scripts?: Record<string, string> };
            scriptsText = Object.values(parsed.scripts ?? {}).join("\n").slice(0, 16 * 1024);
          }
        } catch {
          scriptsText = "";
        }
      }
      return { packageManager: manager, scriptsText };
    } catch {
      // Try the next lockfile.
    }
  }
  return { scriptsText: "" };
}

async function inspectPath(
  target: string,
  repositoryRoot: string | undefined,
  scriptsText: string
): Promise<PathContextV1> {
  let canonical = target;
  try {
    canonical = await realpath(target);
  } catch {
    try {
      canonical = path.join(await realpath(path.dirname(target)), path.basename(target));
    } catch {
      canonical = path.resolve(target);
    }
  }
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
  const insideRepository = repositoryRoot
    ? canonical === repositoryRoot || canonical.startsWith(`${repositoryRoot}${path.sep}`)
    : undefined;
  let tracked: boolean | undefined;
  let ignored: boolean | undefined;
  if (repositoryRoot && insideRepository) {
    const relative = path.relative(repositoryRoot, canonical) || ".";
    tracked = (await git(repositoryRoot, ["ls-files", "--error-unmatch", "--", relative])) !== undefined;
    ignored = (await git(repositoryRoot, ["check-ignore", "-q", "--", relative])) !== undefined;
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
}

export async function collectContext(
  action: NormalizedActionV1,
  shell?: ShellAnalysis
): Promise<{ context: ContextSummaryV1; warnings: string[] }> {
  const warnings: string[] = [];
  const rootOutput = await git(action.cwd, ["rev-parse", "--show-toplevel"]);
  const repositoryRoot = rootOutput ? path.resolve(rootOutput) : undefined;
  const gitAvailable = (await git(action.cwd, ["--version"])) !== undefined;
  const [branch, status] = repositoryRoot
    ? await Promise.all([
        git(repositoryRoot, ["branch", "--show-current"]),
        git(repositoryRoot, ["status", "--porcelain=v2", "-uno"])
      ])
    : [undefined, undefined];
  if (!gitAvailable) warnings.push("git-unavailable");
  else if (!repositoryRoot) warnings.push("not-a-git-repository");

  const packageRoot = repositoryRoot ?? action.cwd;
  const packageInfo = await packageFacts(packageRoot);
  const targets = [...new Set(candidatePaths(action, shell))];
  const paths = await Promise.all(
    targets.map((target) => inspectPath(target, repositoryRoot, packageInfo.scriptsText))
  );

  const context: ContextSummaryV1 = {
    gitAvailable,
    gitRepository: Boolean(repositoryRoot),
    paths
  };
  if (repositoryRoot) context.repositoryRoot = sanitizePath(repositoryRoot);
  if (branch) context.branch = branch;
  if (status !== undefined) context.dirty = status.length > 0;
  if (packageInfo.packageManager) context.packageManager = packageInfo.packageManager;
  return { context, warnings };
}
