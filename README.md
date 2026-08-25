# PlainGate

> Understand before you approve.

[![CI](https://github.com/srikantmehra57/plaingate/actions/workflows/ci.yml/badge.svg)](https://github.com/srikantmehra57/plaingate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Node](https://img.shields.io/badge/node-%E2%89%A520-green)

PlainGate is a Claude Code plugin that explains what a proposed action will
actually do — inside Claude Code's own permission prompt, before you approve
it. When Claude proposes a Bash, PowerShell, Write, or Edit action, PlainGate
statically inspects the request, adds bounded Git and path context from your
repository, and renders a plain-language review card. Nothing is executed,
nothing leaves your machine, and there is no model call or telemetry.

It looks like this when Claude proposes `git push --force origin main`:

```text
╭─ PLAIN GATE REVIEW
│ 🔴 MAY OVERWRITE SHARED HISTORY · High confidence
│ ACTION  Replaces remote Git history with the local branch history.
│ TARGET  Git working tree or history, an external or shared system
│ EFFECT  Remote commits missing locally may disappear, which can disrupt other collaborators.
│ UNDO    Recovery is difficult and requires finding and pushing the previous remote commit.
╰─ WHY    May cause permanent or difficult-to-recover changes · High confidence · Force push detected
```

Routine, recognized inspection commands (`ls`, `git status`, `rg`, reading
files) stay completely silent so your normal flow is unchanged.

PlainGate is an advisory comprehension layer, not a sandbox. If PlainGate
fails or cannot start, Claude Code's normal permission system applies, and
PlainGate never guarantees that an action is safe.

## Install

Requirements: Node.js 20 or newer, Claude Code 2.1.211 or newer.

Inside Claude Code:

```text
/plugin marketplace add srikantmehra57/plaingate
/plugin install plaingate@plaingate
```

Then restart Claude Code (or run `/plugin`) and confirm PlainGate is enabled:

```text
/plugin list
```

Try it: ask Claude to run `npm install axios` or `git push --force`. The
review card appears in the native permission prompt with a `[Plugin]` source
label. Uninstall with `/plugin uninstall plaingate@plaingate`.

## What PlainGate detects

- **Filesystem** — deletion (including generated vs. untracked vs.
  unrecoverable), moves, copies, rewrites, permission changes.
- **Version control** — force pushes, hard resets, history rewrites,
  commits, pulls; quiet pass-through for read-only Git.
- **Dependencies** — installs and removals across npm/pnpm/yarn/bun, pip,
  poetry, and system package managers, including what a project's `test`
  script itself does.
- **Databases and infrastructure** — destructive SQL, migrations, Terraform,
  Kubernetes, and cloud CLI operations.
- **Code execution** — `curl … | bash`, two-step download-then-execute
  (`curl -o x.sh … && bash x.sh`), redirect-then-execute, pipe-to-shell,
  and embedded `awk`/`sed` execution.
- **Credentials** — reads of `.env`, `.ssh/`, `.aws/`, `.npmrc`, elevated
  secret reads, environment dumps, and credential hand-off flags such as
  `curl -u user:pass`.
- **Wrapper prefixes** — destructive commands hidden behind `env`, `sudo`,
  `nice`, `timeout`, `watch`, and similar wrappers are still detected.
- **PowerShell** — conservative recognition of direct high-value cmdlets.

Anything partial or unknown is always escalated to review — never silently
called low risk.

## Policy

| Result | PlainGate behavior |
|---|---|
| Recognized routine | No PlainGate decision; Claude's native policy applies |
| Changes project | Native `ask` prompt with explanation |
| Sensitive | Native `ask` prompt with stronger explanation |
| Destructive | Native `ask` prompt with red explanation |
| Partial or unknown | Native `ask`; never silently called low risk |

PlainGate intentionally does not hard-block actions. See the
[risk model](docs/risk-model.md).

## CLI

PlainGate also ships a standalone analyzer. From a clone of this repository:

```bash
npm install && npm run build
node dist/cli.mjs analyze --shell 'npm install axios'
node dist/cli.mjs analyze --shell 'git push --force origin main' --json
node dist/cli.mjs analyze --shell 'Remove-Item -Recurse uploads' --powershell
node dist/cli.mjs doctor
```

The CLI never executes the command passed to `--shell`.

## Privacy

Analysis is local and deterministic. Raw Write/Edit content is held only in
memory. PlainGate does not read Claude transcripts, send network requests,
call an LLM, or persist analyses, and secret-shaped values are redacted from
all output. Details in [docs/privacy.md](docs/privacy.md).

## Limitations

- Hooks are fail-open: if PlainGate cannot start, fails, or times out,
  Claude Code's normal permission flow applies.
- PlainGate cannot replace Claude's approval buttons or add custom UI.
- Dynamic shell expansions, aliases, arbitrary executables, and complex
  PowerShell may be only partially understood — those cases escalate to
  review.
- Background and non-interactive sessions may not have a user available to
  answer an `ask` decision.

Read the full [limitations](docs/limitations.md) and
[architecture](docs/architecture.md) before relying on PlainGate in a
sensitive environment.

## Development

```bash
npm install
npm run verify      # types, lint, coverage, tests, dogfood gates, plugin validation
npm run dogfood     # non-executing classification corpus report
npm run artifacts   # self-contained plugin + SHA-256 checksums + SBOM
claude --plugin-dir ./plugin   # try the local build in Claude Code
```

Every confirmed false positive or false negative becomes a regression
fixture. See [CONTRIBUTING.md](CONTRIBUTING.md),
[docs/dogfood.md](docs/dogfood.md), and
[docs/rule-development.md](docs/rule-development.md).

## License

[MIT](LICENSE)
