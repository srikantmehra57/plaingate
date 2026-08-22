import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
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
};

const corpus = JSON.parse(
  await readFile(new URL("../fixtures/dogfood-shell.json", import.meta.url), "utf8")
) as DogfoodCase[];

describe("dogfood command corpus", () => {
  it.each(corpus)("$id", async (fixture) => {
    const result = await analyzeAction(shellAction(fixture.command, process.cwd(), fixture.dialect));
    expect(result.risk.attention).toBe(fixture.attention);
    expect(result.policy.behavior).toBe(fixture.behavior);
    expect(result.risk.signals.map((item) => item.id)).toContain(fixture.signal);
    if (fixture.coverage) expect(result.risk.coverage).toBe(fixture.coverage);
  });
});
