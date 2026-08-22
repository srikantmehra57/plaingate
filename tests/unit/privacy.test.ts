import { describe, expect, it } from "vitest";
import { isSensitivePath, sanitizeDisplay } from "../../src/privacy/sanitize.js";

describe("privacy safeguards", () => {
  it("redacts common credentials", () => {
    const value = sanitizeDisplay("password=hunter2 Authorization: Bearer abcdefghijklmnop --token plain-token https://user:pass@example.com");
    expect(value).not.toContain("hunter2");
    expect(value).not.toContain("abcdefghijklmnop");
    expect(value).not.toContain("plain-token");
    expect(value).not.toContain("user:pass");
    expect(value).toContain("[REDACTED]");
  });

  it("strips terminal controls", () => {
    expect(sanitizeDisplay("safe\u001b[31mred\u0000")).toBe("safered");
  });

  it.each([".env", ".env.production", "/home/me/.ssh/id_rsa", ".github/workflows/deploy.yml"])(
    "recognizes sensitive path %s",
    (file) => expect(isSensitivePath(file)).toBe(true)
  );
});
