# Rule development

A rule consumes a parsed operation plus bounded context and returns one or more
`AnalysisSignalV1` objects.

Each signal must provide:

- Stable namespaced ID.
- Category, severity, and confidence.
- Affected scopes.
- Redacted evidence.
- A concrete consequence.
- Reversibility.
- Optional IDs it supersedes.

## Requirements

- Match parsed command names and arguments, not raw substrings alone.
- Prefer category modules under `src/rules/shell/` for new shell detectors.
- Add a negative test for quoted or non-executed command-looking text.
- Prefer Unknown to guessing when syntax or target scope is dynamic.
- Require positive context before downgrading generic deletion risk.
- Never use Claude's optional description as risk evidence.
- Never execute tool input or build a shell command from it.
- Keep user copy calm, specific, and consequence-first.

Run `npm run verify` before submitting a rule.
