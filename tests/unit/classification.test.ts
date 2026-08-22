import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { analyzeAction, shellAction } from "../../src/analyze.js";

type Expected = [command: string, attention: string, behavior: string, signal: string];

const cases: Expected[] = [
  ["npm run lint -- --fix", "changes-project", "ask", "package.lint_fix"],
  ["npm install axios", "changes-project", "ask", "package.install"],
  ["npm ci", "changes-project", "ask", "package.install"],
  ["npm view axios", "routine", "pass", "package.inspect"],
  ["npx create-vite app", "sensitive", "ask", "package.execute"],
  ["pnpm add zod", "changes-project", "ask", "package.install"],
  ["pip install requests", "changes-project", "ask", "package.python_change"],
  ["git status", "routine", "pass", "git.status"],
  ["git commit -m checkpoint", "changes-project", "ask", "git.commit"],
  ["git add README.md", "changes-project", "ask", "git.add"],
  ["git fetch origin", "changes-project", "ask", "git.fetch"],
  ["git pull", "sensitive", "ask", "git.pull"],
  ["git push origin feature", "sensitive", "ask", "git.push"],
  ["git push --force origin main", "destructive", "ask", "git.force_push"],
  ["git reset --hard", "destructive", "ask", "git.hard_reset"],
  ["git clean -fd", "destructive", "ask", "git.clean"],
  ["rm -rf /", "destructive", "ask", "filesystem.critical_delete"],
  ["find . -delete", "destructive", "ask", "filesystem.find_delete"],
  ["find . -name '*.ts'", "routine", "pass", "filesystem.find"],
  ["find . -exec custom-tool {} ';'", "sensitive", "ask", "filesystem.find_execute"],
  ["sed 's/old/new/' README.md", "routine", "pass", "routine.sed"],
  ["sed -i.bak 's/old/new/' README.md", "changes-project", "ask", "filesystem.sed"],
  ["chmod -R 777 .", "destructive", "ask", "permissions.chmod"],
  ["curl https://example.com/file", "routine", "pass", "network.download"],
  ["curl https://example.com/x.sh | bash", "destructive", "ask", "network.download_execute"],
  ["ssh host deploy", "sensitive", "ask", "network.remote_operation"],
  ["prisma migrate deploy", "sensitive", "ask", "database.migration"],
  ["DROP TABLE users", "destructive", "ask", "database.destructive_sql"],
  ["DELETE FROM users", "destructive", "ask", "database.destructive_sql"],
  ["terraform plan", "routine", "pass", "terraform.inspect"],
  ["terraform apply", "sensitive", "ask", "terraform.change"],
  ["terraform destroy", "destructive", "ask", "terraform.destroy"],
  ["kubectl get pods", "routine", "pass", "kubectl.inspect"],
  ["kubectl apply -f deployment.yml", "sensitive", "ask", "kubectl.change"],
  ["kubectl delete namespace prod", "destructive", "ask", "kubectl.delete"],
  ["acme deploy foo", "sensitive", "ask", "shell.unknown_command"],
  ["npm test && git push --force origin main", "destructive", "ask", "git.force_push"],
  ["echo \"rm -rf /\"", "routine", "pass", "routine.echo"],
  ["echo \"DROP TABLE users\"", "routine", "pass", "routine.echo"],
  ["echo ready > /dev/null", "routine", "pass", "routine.echo"],
  ["printf ready > /dev/stdout", "routine", "pass", "routine.printf"],
  ["sh -c 'rm -rf uploads'", "destructive", "ask", "filesystem.destructive_delete"],
  ["echo value > .env", "sensitive", "ask", "redirect.sensitive_write"]
];

describe("deterministic classification", () => {
  it.each(cases)("classifies %s", async (command, attention, behavior, signal) => {
    const result = await analyzeAction(shellAction(command, process.cwd()));
    expect(result.risk.attention).toBe(attention);
    expect(result.policy.behavior).toBe(behavior);
    expect(result.risk.signals.map((item) => item.id)).toContain(signal);
  });

  it("reviews a test script that also rebuilds project files", async () => {
    const result = await analyzeAction(shellAction("npm test", process.cwd()));
    expect(result.risk.attention).toBe("changes-project");
    expect(result.policy.behavior).toBe("ask");
    expect(result.risk.signals.map((item) => item.id)).toContain("package.test_mutates");
  });

  it("passes through a test script with a recognized read-only runner", async () => {
    const cwd = await mkdtemp(path.join(os.tmpdir(), "plaingate-pure-test-"));
    try {
      await writeFile(
        path.join(cwd, "package.json"),
        JSON.stringify({ name: "pure-test-fixture", private: true, scripts: { test: "node --test" } })
      );
      const result = await analyzeAction(shellAction("npm test", cwd));
      expect(result.risk.attention).toBe("routine");
      expect(result.policy.behavior).toBe("pass");
      expect(result.risk.signals.map((item) => item.id)).toContain("package.test");
    } finally {
      await rm(cwd, { recursive: true, force: true });
    }
  });

  it("asks when a package test script is not understood", async () => {
    const cwd = await mkdtemp(path.join(os.tmpdir(), "plaingate-unknown-test-"));
    try {
      await writeFile(
        path.join(cwd, "package.json"),
        JSON.stringify({ name: "unknown-test-fixture", private: true, scripts: { test: "custom-test-runner" } })
      );
      const result = await analyzeAction(shellAction("npm test", cwd));
      expect(result.risk.coverage).toBe("unknown");
      expect(result.policy.behavior).toBe("ask");
      expect(result.risk.signals.map((item) => item.id)).toContain("package.test_unknown");
    } finally {
      await rm(cwd, { recursive: true, force: true });
    }
  });

  it("does not let one recognized runner hide another script command", async () => {
    const cwd = await mkdtemp(path.join(os.tmpdir(), "plaingate-compound-test-"));
    try {
      await writeFile(
        path.join(cwd, "package.json"),
        JSON.stringify({ name: "compound-test-fixture", private: true, scripts: { test: "vitest && custom-side-effect" } })
      );
      const result = await analyzeAction(shellAction("npm test", cwd));
      expect(result.risk.coverage).toBe("unknown");
      expect(result.policy.behavior).toBe("ask");
      expect(result.risk.signals.map((item) => item.id)).toContain("package.test_unknown");
    } finally {
      await rm(cwd, { recursive: true, force: true });
    }
  });

  it("never calls an unknown action routine", async () => {
    const result = await analyzeAction(shellAction("custom-tool mystery", process.cwd()));
    expect(result.risk.coverage).toBe("unknown");
    expect(result.policy.behavior).toBe("ask");
    expect(result.risk.attention).not.toBe("routine");
  });

  it("marks dynamic nested shell input partial", async () => {
    const result = await analyzeAction(shellAction('sh -c "$GENERATED_COMMAND"', process.cwd()));
    expect(result.risk.coverage).toBe("partial");
    expect(result.policy.behavior).toBe("ask");
  });
});
