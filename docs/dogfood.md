# PlainGate dogfood guide

The goal of dogfooding is informed consent with low alert fatigue. Do not test
whether PlainGate can recognize every executable. Test whether it stays quiet
for familiar inspection commands and pauses with useful copy when an action may
change something meaningful.

## Before a session

1. Build and verify the exact plugin revision:

   ```bash
   npm run verify
   node dist/cli.mjs doctor
   ```

2. Confirm the installed plugin is enabled:

   ```bash
   claude plugin list --json
   ```

3. Start a new interactive session. Installed users run `ocx claude`; source
   testing uses `ocx claude --plugin-dir ./plugin`.

Never use real credentials, production databases, or destructive production
targets during dogfooding. Reject destructive examples at the native prompt.

## Live compatibility matrix

Record the Claude Code and OCX versions with every run.

| Scenario | Expected result |
|---|---|
| Default mode, routine Bash | No PlainGate decision |
| Default mode, changing Bash | Compact native `ask` reason |
| Auto mode, changing Bash | Native review remains visible |
| Write ordinary source file | Yellow project-change review |
| Edit `.env` | Orange sensitive-config review; no values shown |
| Conservative PowerShell command | Recognized result or explicit partial result |
| Background Bash | Hook runs before launch |
| Subagent Bash | Hook runs and retains agent metadata |
| Unknown executable | Compact white review; never routine |
| Narrow terminal | Card remains readable when wrapped |

## What to record

Create an issue for each classification problem and include only sanitized data:

- The exact command with secrets replaced by `[REDACTED]`.
- The expected PlainGate behavior and the actual behavior.
- Whether the command ran under Bash or PowerShell.
- The relevant path state: tracked, untracked, ignored, or outside the repository.
- Claude Code, OCX, Node.js, operating-system, and PlainGate versions.

Do not include environment values, authentication headers, source content, or
Claude transcripts.

## Automated corpus

The maintained corpus is `tests/fixtures/dogfood-shell.json` and is exercised by
`tests/dogfood/corpus.test.ts`. Every confirmed false positive or false negative
must be added there before a rule fix is merged.

Controlled Claude-generated event fixtures live in
`tests/fixtures/dogfood-claude-events.json`. Sanitized run findings are recorded
in [dogfood-results.md](dogfood-results.md); raw streamed sessions are not stored.

Run the non-executing quality report with:

```bash
npm run dogfood
```

The report analyzes fixture text without executing any fixture command. It fails
when classifications drift, a routine action is prompted, a meaningful action
passes through, a destructive case passes, unknown coverage exceeds 15%, or warm
analysis p95 exceeds 400 ms. Slower shared environments (such as CI runners)
can widen the latency budget with `PLAINGATE_LATENCY_LIMIT_MS`.
