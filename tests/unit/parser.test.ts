import { describe, expect, it } from "vitest";
import { parseBash, parsePowerShell } from "../../src/shell/parser.js";

describe("Bash parser", () => {
  it("finds commands in chains and pipelines", async () => {
    const parsed = await parseBash("npm test && curl https://example.com/x | bash");
    expect(parsed.commands.map((command) => command.name)).toEqual(["npm", "curl", "bash"]);
    expect(parsed.pipelines).toEqual([["curl", "bash"]]);
  });

  it("does not interpret command-looking quoted text", async () => {
    const parsed = await parseBash('echo "rm -rf /"');
    expect(parsed.commands).toHaveLength(1);
    expect(parsed.commands[0]?.name).toBe("echo");
    expect(parsed.commands[0]?.args).toEqual(["rm -rf /"]);
  });

  it("recursively parses static shell -c input", async () => {
    const parsed = await parseBash("bash -lc 'git reset --hard'");
    expect(parsed.commands.map((command) => command.name)).toContain("git");
  });

  it("collects redirect destinations", async () => {
    const parsed = await parseBash("printf value > .env");
    expect(parsed.redirects).toEqual([".env"]);
  });

  it("bounds very large commands", async () => {
    const parsed = await parseBash(`echo ${"x".repeat(33_000)}`);
    expect(parsed.coverage).toBe("unknown");
    expect(parsed.warnings).toContain("command-too-large");
  });
});

describe("PowerShell parser", () => {
  it("recognizes direct inspection cmdlets", () => {
    const parsed = parsePowerShell("Get-ChildItem -Recurse");
    expect(parsed.coverage).toBe("recognized");
    expect(parsed.commands[0]?.name).toBe("Get-ChildItem");
  });

  it("makes unsupported PowerShell unknown", () => {
    const parsed = parsePowerShell("Invoke-CustomDeployment foo");
    expect(parsed.coverage).toBe("unknown");
  });
});
