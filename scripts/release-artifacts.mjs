import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const root = process.cwd();
const pluginRoot = path.join(root, "plugin");
const releaseRoot = path.join(root, "release");

async function filesBelow(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const absolute = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await filesBelow(absolute));
    else if (entry.isFile()) files.push(absolute);
  }
  return files;
}

await mkdir(releaseRoot, { recursive: true });
const pluginFiles = (await filesBelow(pluginRoot)).sort();
const checksums = [];
for (const file of pluginFiles) {
  const digest = createHash("sha256").update(await readFile(file)).digest("hex");
  checksums.push(`${digest}  ${path.relative(root, file).split(path.sep).join("/")}`);
}
await writeFile(path.join(releaseRoot, "SHA256SUMS"), `${checksums.join("\n")}\n`);

const { stdout: sbom } = await execFileAsync("npm", ["sbom", "--sbom-format", "cyclonedx"], {
  cwd: root,
  encoding: "utf8",
  maxBuffer: 5 * 1024 * 1024,
  timeout: 30_000,
  windowsHide: true
});
JSON.parse(sbom);
await writeFile(path.join(releaseRoot, "sbom.cdx.json"), sbom);

process.stdout.write(`Wrote ${checksums.length} checksums and a CycloneDX SBOM to release/.\n`);
