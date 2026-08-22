import { execFile } from "node:child_process";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import { analyzeAction, shellAction } from "../../src/analyze.js";

const execFileAsync = promisify(execFile);
const directories: string[] = [];

async function fixtureRepo(): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), "plaingate-test-"));
  directories.push(root);
  await execFileAsync("git", ["init", "-q", root]);
  await mkdir(path.join(root, "dist"));
  await mkdir(path.join(root, "uploads"));
  await writeFile(path.join(root, ".gitignore"), "dist/\n");
  await writeFile(path.join(root, "package.json"), JSON.stringify({ scripts: { build: "vite build --outDir dist" } }));
  await writeFile(path.join(root, "package-lock.json"), "{}\n");
  await writeFile(path.join(root, "tracked.txt"), "tracked\n");
  await writeFile(path.join(root, "uploads", "photo.jpg"), "data\n");
  await execFileAsync("git", ["-C", root, "add", ".gitignore", "package.json", "package-lock.json", "tracked.txt"]);
  return root;
}

afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe("Git-aware context", () => {
  it("recognizes ignored generated output", async () => {
    const root = await fixtureRepo();
    const result = await analyzeAction(shellAction("rm -rf dist", root));
    expect(result.risk.signals.map((item) => item.id)).toContain("filesystem.generated_delete");
    expect(result.context.paths[0]?.generated).toBe(true);
  });

  it("treats untracked user-like data as destructive", async () => {
    const root = await fixtureRepo();
    const result = await analyzeAction(shellAction("rm -rf uploads", root));
    expect(result.risk.attention).toBe("destructive");
    expect(result.context.paths[0]?.tracked).toBe(false);
  });
});
