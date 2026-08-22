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
6. PowerShell V1 recognizes only direct high-value commands and cmdlets.
7. Background/headless sessions may not have a user available for review.
8. `dontAsk`, bypass modes, managed policy, workspace trust, or disabled hooks
   can change or prevent the expected interaction.
9. Repository context is evidence, not proof. A directory named `dist` is not
   assumed generated without supporting context.
10. PlainGate does not inspect package reputation, vulnerabilities, remote script
    contents, database backups, or cloud account state.

Always keep Claude Code's native permissions and sandboxing configured for the
environment's actual risk.
