import { execFile } from "node:child_process";
import { access, readFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const root = process.cwd();
const required = [
  "plugin/.claude-plugin/plugin.json",
  "plugin/hooks/hooks.json",
  "plugin/dist/plaingate-hook.mjs",
  "plugin/assets/tree-sitter.wasm",
  "plugin/assets/tree-sitter-bash.wasm"
];

for (const file of required) await access(path.join(root, file));
const packageManifest = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));
const pluginManifest = JSON.parse(await readFile(path.join(root, "plugin/.claude-plugin/plugin.json"), "utf8"));
JSON.parse(await readFile(path.join(root, "plugin/hooks/hooks.json"), "utf8"));
if (packageManifest.version !== pluginManifest.version) {
  throw new Error(`VersionMismatch:${packageManifest.version}:${pluginManifest.version}`);
}

const { stdout: bundledVersion } = await execFileAsync(process.execPath, [path.join(root, "dist/cli.mjs"), "version"], {
  cwd: root,
  timeout: 5_000,
  encoding: "utf8",
  windowsHide: true
});
if (bundledVersion.trim() !== packageManifest.version) {
  throw new Error(`BundleVersionMismatch:${bundledVersion.trim()}:${packageManifest.version}`);
}

try {
  const { stdout, stderr } = await execFileAsync("claude", ["plugin", "validate", "./plugin", "--strict"], {
    cwd: root,
    timeout: 15_000,
    encoding: "utf8",
    windowsHide: true
  });
  process.stdout.write(stdout);
  process.stderr.write(stderr);
  const marketplace = await execFileAsync("claude", ["plugin", "validate", ".claude-plugin/marketplace.json", "--strict"], {
    cwd: root,
    timeout: 15_000,
    encoding: "utf8",
    windowsHide: true
  });
  process.stdout.write(marketplace.stdout);
  process.stderr.write(marketplace.stderr);
} catch (error) {
  if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") {
    process.stdout.write("Claude Code not found; skipped official plugin validation.\n");
  } else {
    throw error;
  }
}

process.stdout.write("PlainGate plugin artifact verified.\n");
