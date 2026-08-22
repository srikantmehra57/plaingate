import { describe, expect, it } from "vitest";
import { analyzeAction, shellAction } from "../../src/analyze.js";
import type { NormalizedActionV1 } from "../../src/contracts/types.js";

describe("safe failure behavior", () => {
  it("asks on oversized commands rather than passing", async () => {
    const result = await analyzeAction(shellAction(`echo ${"x".repeat(33_000)}`, process.cwd()));
    expect(result.risk.coverage).toBe("unknown");
    expect(result.policy.behavior).toBe("ask");
  });

  it("redacts secrets from public action output", async () => {
    const result = await analyzeAction(shellAction("curl -d password=hunter2 https://example.com", process.cwd()));
    expect(JSON.stringify(result)).not.toContain("hunter2");
    expect(JSON.stringify(result)).toContain("[REDACTED]");
  });

  it("asks instead of analyzing oversized file content", async () => {
    const action: NormalizedActionV1 = {
      schemaVersion: "1",
      id: "oversized-write",
      observedAt: new Date(0).toISOString(),
      source: { adapter: "cli", toolName: "Write" },
      cwd: process.cwd(),
      payload: { kind: "file-write", path: "large.txt", content: "x".repeat(1_000_001) }
    };
    const result = await analyzeAction(action);
    expect(result.risk.coverage).toBe("unknown");
    expect(result.policy.behavior).toBe("ask");
    expect(result.risk.signals.map((item) => item.id)).toContain("file.content_too_large");
  });
});
