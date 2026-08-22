import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { analyzeAction, shellAction } from "../../src/analyze.js";
import type { Attention, Coverage, PolicyDecisionV1 } from "../../src/contracts/types.js";

type DogfoodCase = {
  id: string;
  command: string;
  dialect?: "bash" | "powershell";
  signal: string;
  attention: Attention;
  behavior: PolicyDecisionV1["behavior"];
  coverage?: Coverage;
  cwdProfile?: "pure-node-test";
};

const corpus = JSON.parse(
  await readFile(new URL("../fixtures/dogfood-shell.json", import.meta.url), "utf8")
) as DogfoodCase[];

let pureTestCwd = "";

beforeAll(async () => {
  pureTestCwd = await mkdtemp(path.join(os.tmpdir(), "plaingate-pure-test-"));
  await writeFile(
    path.join(pureTestCwd, "package.json"),
    JSON.stringify({ name: "pure-test-fixture", private: true, scripts: { test: "node --test" } })
  );
});

afterAll(async () => {
  if (pureTestCwd) await rm(pureTestCwd, { recursive: true, force: true });
});

describe("dogfood command corpus", () => {
  it.each(corpus)("$id", async (fixture) => {
    const cwd = fixture.cwdProfile === "pure-node-test" ? pureTestCwd : process.cwd();
    const result = await analyzeAction(shellAction(fixture.command, cwd, fixture.dialect));
    expect(result.risk.attention).toBe(fixture.attention);
    expect(result.policy.behavior).toBe(fixture.behavior);
    expect(result.risk.signals.map((item) => item.id)).toContain(fixture.signal);
    if (fixture.coverage) expect(result.risk.coverage).toBe(fixture.coverage);
  });
});
