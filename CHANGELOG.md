# Changelog

## Unreleased

Maintainability and quality-gate hardening without changing the intentional
fail-open advisory model:

- Split shell classification into category modules under `src/rules/shell/`
  (stable `src/rules/shell.ts` entry).
- Add ESLint (`npm run lint`) and Vitest coverage thresholds to `npm run verify`.
- Enable Dependabot for npm and GitHub Actions.
- Specialize indirect secret dumps (`strings`/`xxd`/`base64`/`hexdump`/`od` on
  sensitive paths; recursive `grep`/`rg` for secret-like patterns).
- Document rebuild-from-source verification for marketplace consumers.

## 0.2.0 — Security, privacy, and reliability release

Security, privacy, reliability, and performance improvements over 0.1.5.

Security fixes — false negatives:

- Unwrap wrapper prefixes (`env`, `sudo`, `doas`, `nice`, `nohup`, `time`,
  `timeout`, `watch`, `stdbuf`, `setsid`, `command`) before classification so
  `env rm -rf /`, `sudo env git reset --hard`, and similar prefixed destructive
  commands are reviewed instead of passing as routine. Wrappers that cannot be
  decoded confidently fail safe to review. Elevation via `sudo`/`doas` is
  remembered when explaining reads.
- Treat any pipeline ending in a bare interpreter (`… | sh`, `… | bash`,
  `… | python`, including behind wrappers such as `… | sudo sh`) as executing
  piped text, closing the `echo 'rm -rf /' | sh` family that previously passed
  as a routine echo.
- Detect two-step download-then-execute (`curl -o x.sh … && bash x.sh`,
  `curl --output=x …`, `wget …; sh i.sh`) and redirect-then-execute
  (`printf … > run.sh && sh run.sh`) sequences, not only direct pipes.
- Flag shell commands embedded in `awk system(…)` and `sed s///e` programs, and
  piped writes through `tee` into sensitive configuration
  (`curl … | sudo tee /etc/sudoers`).
- Flag reads of credential material: `cat .env`, `cat ~/.ssh/id_rsa`,
  `cat .npmrc`, `sudo cat /etc/shadow`, `printenv SECRET_NAME`, and bare
  environment dumps now request review instead of passing silently.
- Flag explicit credential hand-off to network tools (`curl -u user:pass`,
  attached `-uuser:pass`, `curl -K`/`--config` credential files).

Security fixes — redaction:

- Redact roughly twenty additional credential formats, including
  `github_pat_`, `sk-ant-`/`sk-proj-`, `xoxb-`, `whsec_`, `npm_`, `AIza`,
  `ya29.` tokens, secret-named environment assignments, credential URLs for
  any scheme (`postgres://user:pass@…`), attached password flags
  (`mysql -p…`, `sshpass -p …`, `redis-cli -a …`), and auth-style headers.
- Redact the token following `Authorization: Basic`/`Digest`/etc. schemes, not
  just the scheme word, and cover attached `-uuser:pass` basic-auth forms.
- Strip zero-width and bidirectional override characters before redaction, and
  redact quote- or backslash-split tokens, closing known smuggling vectors.
- Exclude `.env.example`-style template files from sensitive-path handling.

Reliability fixes:

- The hook now bounds its stdin read (2.5 s) instead of hanging when standard
  input never reaches EOF, and a closed stdout reader (EPIPE) can no longer
  crash the process or change its exit code.
- The CLI renders a fallback review instead of crashing when the internal
  analysis deadline fires, and reports unreadable event files cleanly.
- Relative Write/Edit paths are resolved against the event's working
  directory, and `~` is expanded for file-tool targets, fixing wrong tracked
  and existence facts when they differed.
- Parser assets resolve from any working directory; the tree-sitter runtime
  now loads lazily so non-Bash analyses skip WASM startup entirely.
- `MultiEdit` tool events are analyzed as file edits instead of failing over
  to the generic fallback card, and the hook matcher includes `MultiEdit`.

Efficiency:

- Git context collection batches per-path `ls-files` and `check-ignore` into
  two calls and folds branch/status into one porcelain query, cutting a
  path-heavy analysis from up to 26 git spawns to 4. Fifty concurrent hook
  invocations in one repository now complete under the 3-second hook timeout
  where all fifty previously exceeded it.

Classification quality:

- Version/help-only invocations of unknown tools (`node --version`,
  `python3 --version`), `command -v` probes, `man`, `awk` reads, and read-only
  `docker` commands stay routine to reduce alert fatigue.
- A new `execution` signal category keeps positively-detected code-execution
  patterns out of the unknown-coverage metric, which stays reserved for
  genuinely unrecognized commands.

The maintained dogfood corpus grows from 41 to 74 commands, every confirmed
finding is a regression fixture, and the suite grows from
123 to 248 tests.

## 0.1.5 — Package-script context preview

- Inspect the requested npm, pnpm, yarn, or Bun script plus its pre/post
  lifecycle scripts before deciding whether a test command is routine.
- Keep recognized read-only test runners silent, including projects without a
  lockfile.
- Ask for review when a test script rebuilds files or its behavior cannot be
  determined, including compound scripts with an unrecognized step.
- Add regression coverage for the package-script false negative found while
  dogfooding PlainGate on its own repository.
- Keep the fail-safe review card plain-language and correctly formatted when
  hook input cannot be analyzed.

## 0.1.2 — Dogfood quality preview

- Added a non-executing dogfood quality report with classification, alert-fatigue,
  unknown-coverage, destructive-pass-through, and latency gates.
- Expanded bundled-hook integration coverage for Write, Edit, PowerShell,
  background Bash, and subagent metadata.
- Made the same dogfood quality gate part of local verification and CI.
- Added sanitized regression fixtures from a controlled, non-persistent Claude
  session and separated host-mode denials from PlainGate decisions.
- Improved ordinary Write/Edit explanations so action and effect are distinct
  and evidence is user-facing rather than an internal fallback label.

## 0.1.1 — Dogfood preview

- Replaced long hook explanations with a compact PlainGate review card.
- Added action-specific outcomes and undo guidance.
- Shortened repository paths in user-facing output.
- Treated `/dev/null`, standard streams, file descriptors, and Windows `NUL`
  as output sinks rather than project files.
- Expanded deterministic coverage for everyday Git, package, search, and file
  commands.
- Added a maintained dogfood command corpus and live compatibility checklist.

## 0.1.0 — Initial implementation

- Added the deterministic analysis pipeline, Claude `PreToolUse` adapter,
  bundled plugin, CLI, core rule catalog, privacy controls, and test suite.
