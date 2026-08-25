# Limitations

PlainGate is an advisory comprehension layer, not a sandbox or safety guarantee.

1. Command, HTTP, and MCP hook failures or timeouts produce no PlainGate decision
   and continue through Claude Code's normal permission flow.
2. The native permission reason is plain text. PlainGate cannot add buttons,
   panels, or change Claude's approval layout.
3. `PreToolUse` sees tool calls, not commands run outside Claude or files inserted
   into a prompt through non-tool mechanisms.
4. A single approved shell command may launch many processes and side effects.
5. Aliases, functions, sourced scripts, generated commands, globs, and dynamic
   expansions may remain partial or unknown.
6. Wrapper-prefix unwrapping (`env`, `sudo`, `timeout`, …) covers the common
   forms and fails safe to review, but novel flag forms can still hide the
   inner command's meaning while remaining flagged as unknown.
7. Pipe- and sequence-execute detection covers bare interpreters and filename
   linkage. Indirection that PlainGate cannot trace — for example
   `wget -qO- URL; sh FILE`, `eval`/`source` of existing files, or interpreters
   outside the supported list — may pass without an execute-specific signal.
8. Sensitive-read and dump detection covers common credential paths,
   secret-named variables, and indirect dump tools (`strings`, `base64`,
   `xxd`/`hexdump`/`od`, and recursive `grep`/`rg` for secret-like patterns).
   Encoded, compressed, or tool-specific dump forms can still slip through.
9. PowerShell V1 recognizes only direct high-value commands and cmdlets.
10. Background/headless sessions may not have a user available for review.
11. `dontAsk`, bypass modes, managed policy, workspace trust, or disabled hooks
    can change or prevent the expected interaction.
12. Repository context is evidence, not proof. A directory named `dist` is not
    assumed generated without supporting context.
13. PlainGate does not inspect package reputation, vulnerabilities, remote script
    contents, database backups, or cloud account state.
14. Analysis spawns short-lived processes per tool call. Dozens of hook
    invocations running simultaneously against one repository can contend for
    CPU; the internal 1.5 s deadline fails each such analysis safe to review
    rather than blocking the host.

Always keep Claude Code's native permissions and sandboxing configured for the
environment's actual risk.
