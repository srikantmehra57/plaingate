import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { normalizeClaudeEvent, parseClaudeEvent } from "../../src/adapters/claude/normalize.js";
import { analyzeAction } from "../../src/analyze.js";
import type { Attention, PolicyDecisionV1 } from "../../src/contracts/types.js";
import { renderExplanation } from "../../src/render/text.js";

type EventFixture = {
  id: string;
  source: string;
  event: Record<string, unknown>;
  signal: string;
  attention: Attention;
  behavior: PolicyDecisionV1["behavior"];
  headline: string;
};

const fixtures = JSON.parse(
  await readFile(new URL("../fixtures/dogfood-claude-events.json", import.meta.url), "utf8")
) as EventFixture[];

function resolveCwd(value: unknown): unknown {
  if (typeof value === "string") return value.replaceAll("$CWD", process.cwd());
  if (Array.isArray(value)) return value.map(resolveCwd);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, resolveCwd(item)]));
  }
  return value;
}

describe("controlled Claude event dogfood corpus", () => {
  it.each(fixtures)("$id", async (fixture) => {
    const action = normalizeClaudeEvent(parseClaudeEvent(resolveCwd(fixture.event)));
    const result = await analyzeAction(action);
    const rendered = renderExplanation(result.explanation);
    expect(result.risk.attention).toBe(fixture.attention);
    expect(result.policy.behavior).toBe(fixture.behavior);
    expect(result.risk.signals.map((item) => item.id)).toContain(fixture.signal);
    expect(rendered).toContain(fixture.headline);
    expect(rendered).not.toContain("Deterministic rule matched");
    expect(rendered.split("\n").length).toBeLessThanOrEqual(7);
  });
});
