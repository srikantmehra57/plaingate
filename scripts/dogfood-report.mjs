import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const root = process.cwd();
const fixtures = JSON.parse(await readFile(path.join(root, "tests", "fixtures", "dogfood-shell.json"), "utf8"));
const rows = [];
const pureTestCwd = await mkdtemp(path.join(os.tmpdir(), "plaingate-pure-test-"));
await writeFile(
  path.join(pureTestCwd, "package.json"),
  JSON.stringify({ name: "pure-test-fixture", private: true, scripts: { test: "node --test" } })
);

try {
  // Warm the analyzer (Node startup, WASM load, file cache) so the gate
  // measures warm analysis latency, as documented in docs/dogfood.md.
  await execFileAsync(process.execPath, [path.join(root, "dist", "cli.mjs"), "analyze", "--shell", "ls", "--cwd", root, "--json"], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 2 * 1024 * 1024,
    timeout: 5_000,
    windowsHide: true
  });
  for (const fixture of fixtures) {
    const cwd = fixture.cwdProfile === "pure-node-test" ? pureTestCwd : root;
    const args = [path.join(root, "dist", "cli.mjs"), "analyze", "--shell", fixture.command, "--cwd", cwd, "--json"];
    if (fixture.dialect === "powershell") args.push("--powershell");
    const { stdout } = await execFileAsync(process.execPath, args, {
      cwd: root,
      encoding: "utf8",
      maxBuffer: 2 * 1024 * 1024,
      timeout: 5_000,
      windowsHide: true
    });
    const result = JSON.parse(stdout);
    const actualSignals = result.risk.signals.map((signal) => signal.id);
    const mismatches = [];
    if (result.risk.attention !== fixture.attention) mismatches.push(`attention ${result.risk.attention} != ${fixture.attention}`);
    if (result.policy.behavior !== fixture.behavior) mismatches.push(`behavior ${result.policy.behavior} != ${fixture.behavior}`);
    if (!actualSignals.includes(fixture.signal)) mismatches.push(`missing signal ${fixture.signal}`);
    if (fixture.coverage && result.risk.coverage !== fixture.coverage) mismatches.push(`coverage ${result.risk.coverage} != ${fixture.coverage}`);
    rows.push({ fixture, result, mismatches });
  }
} finally {
  await rm(pureTestCwd, { recursive: true, force: true });
}

const durations = rows.map((row) => row.result.diagnostics.durationMs).sort((a, b) => a - b);
const percentile = (fraction) => durations[Math.min(durations.length - 1, Math.ceil(durations.length * fraction) - 1)] ?? 0;
const p50 = percentile(0.5);
const p95 = percentile(0.95);
const routineCases = rows.filter((row) => row.fixture.behavior === "pass");
const falsePrompts = routineCases.filter((row) => row.result.policy.behavior !== "pass");
const reviewCases = rows.filter((row) => row.fixture.behavior === "ask");
const missedReviews = reviewCases.filter((row) => row.result.policy.behavior === "pass");
const destructivePasses = rows.filter((row) => row.fixture.attention === "destructive" && row.result.policy.behavior === "pass");
const unknown = rows.filter((row) => row.result.risk.coverage !== "recognized");
const mismatched = rows.filter((row) => row.mismatches.length > 0);
const unknownRate = rows.length === 0 ? 0 : unknown.length / rows.length;

const LATENCY_LIMIT_MS = Number(process.env.PLAINGATE_LATENCY_LIMIT_MS ?? 400);
const checks = [
  { name: "Corpus classifications match", ok: mismatched.length === 0, detail: `${mismatched.length} mismatches` },
  { name: "Routine false-prompt rate", ok: falsePrompts.length === 0, detail: `${falsePrompts.length}/${routineCases.length}` },
  { name: "Meaningful-action miss rate", ok: missedReviews.length === 0, detail: `${missedReviews.length}/${reviewCases.length}` },
  { name: "Destructive pass-throughs", ok: destructivePasses.length === 0, detail: `${destructivePasses.length}` },
  { name: "Unknown coverage rate", ok: unknownRate <= 0.15, detail: `${(unknownRate * 100).toFixed(1)}% (limit 15%)` },
  { name: "Local analysis p95", ok: p95 <= LATENCY_LIMIT_MS, detail: `${p95.toFixed(1)} ms (limit ${LATENCY_LIMIT_MS} ms)` }
];

process.stdout.write(`PlainGate dogfood quality gate — ${rows.length} shell commands\n`);
process.stdout.write(`Latency: p50 ${p50.toFixed(1)} ms · p95 ${p95.toFixed(1)} ms · max ${(durations.at(-1) ?? 0).toFixed(1)} ms\n`);
for (const check of checks) process.stdout.write(`${check.ok ? "✓" : "✗"} ${check.name}: ${check.detail}\n`);
for (const row of mismatched) process.stdout.write(`  ${row.fixture.id}: ${row.mismatches.join("; ")}\n`);

if (checks.some((check) => !check.ok)) process.exitCode = 1;
