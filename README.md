# PlainGate

> Understand before you approve.

PlainGate is a local comprehension layer for Claude Code actions. It inspects
the actual Bash, PowerShell, Write, or Edit request, combines deterministic
rules with bounded repository context, and explains the likely consequences in
Claude Code's native permission prompt.

PlainGate helps you understand agent actions. If PlainGate fails, Claude Code's
normal permission system applies. PlainGate does not guarantee that an action
is safe.

## What V1 does

- Parses Bash command structure without executing it, including commands hidden
  behind wrapper prefixes such as `env`, `sudo`, `nice`, or `timeout`.
- Conservatively recognizes direct PowerShell commands.
- Detects filesystem deletion, Git history changes, package changes, database
  operations, network execution, sensitive configuration, permissions, and
  common infrastructure commands.
- Flags piped and two-step code execution (`curl … | bash`,
  `curl -o x.sh … && bash x.sh`, `printf … > run.sh && sh run.sh`) and reads of
  credential material (`cat .env`, `sudo cat /etc/shadow`).
- Uses Git and path context to distinguish generated files from untracked data.
- Keeps analysis local and deterministic. There is no model call or telemetry.
- Forces native review for project-changing, sensitive, destructive, partial,
  or unknown actions. Routine recognized actions preserve Claude's native flow.

## Requirements

- Node.js 20 or newer
- Claude Code 2.1.211 or newer for supported Auto-mode `ask` behavior

## Develop and test

```bash
npm install
npm run verify
```

For release preparation, `npm run artifacts` rebuilds the self-contained plugin
and writes plugin SHA-256 checksums plus a CycloneDX SBOM under `release/`.

Before a prerelease, follow the [dogfood guide](docs/dogfood.md). Its maintained
command corpus turns every confirmed classification issue into a regression test.

```bash
npm run dogfood
```

This analyzes the fixture corpus without executing any fixture command and
enforces classification, alert-fatigue, coverage, and latency thresholds.

Test the plugin from this checkout:

```bash
claude --plugin-dir ./plugin
```

Then ask Claude to propose commands such as `npm install axios` or
`git push --force origin main`. PlainGate's explanation appears in the native
permission prompt with a `[Plugin]` source label.

## Install from this local marketplace

Inside Claude Code:

```text
/plugin marketplace add /absolute/path/to/Gate2
/plugin install plaingate@plaingate
```

For a public release, replace the local path with the GitHub `owner/repository`
that contains `.claude-plugin/marketplace.json`.

## CLI

```bash
node dist/cli.mjs analyze --shell 'npm install axios'
node dist/cli.mjs analyze --shell 'git push --force origin main' --json
node dist/cli.mjs analyze --shell 'Remove-Item -Recurse uploads' --powershell
node dist/cli.mjs analyze --claude-event ./event.json --json
node dist/cli.mjs doctor
node dist/cli.mjs version
```

The CLI never executes the command passed to `--shell`.

## Policy

| Result | PlainGate behavior |
|---|---|
| Recognized routine | No PlainGate decision; Claude's native policy applies |
| Changes project | Native `ask` prompt with explanation |
| Sensitive | Native `ask` prompt with stronger explanation |
| Destructive | Native `ask` prompt with red explanation |
| Partial or unknown | Native `ask`; never silently called low risk |

V1 intentionally does not hard-block actions. See [risk-model.md](docs/risk-model.md).

## Privacy

Raw proposed Write/Edit content is held only in memory. PlainGate does not read
Claude transcripts, send network requests, call an LLM, or persist analyses.
Logs contain no raw action content by default. See [privacy.md](docs/privacy.md).

## Important limitations

- Claude command, HTTP, and MCP hooks are fail-open to Claude's normal
  permission flow when the hook cannot start, fails, or times out.
- PlainGate cannot replace Claude's approval buttons or add custom UI.
- Dynamic shell expansions, aliases, arbitrary executables, and complex
  PowerShell may be only partially understood.
- Background and non-interactive sessions may not have a user available to
  answer an `ask` decision.
- Hooks can be disabled or restricted by settings or managed policy.

Read the full [limitations](docs/limitations.md) and
[architecture](docs/architecture.md) before relying on PlainGate in a sensitive
environment.

## Contributing

Every false positive or false negative should become a regression fixture.
See [CONTRIBUTING.md](CONTRIBUTING.md) and
[rule-development.md](docs/rule-development.md).
