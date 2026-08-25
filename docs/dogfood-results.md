# Controlled dogfood results

## 2026-08-25 — Secret-dump specialization

Added fail-safe review for indirect credential dumps (`strings`/`xxd`/`base64`/
`hexdump`/`od` on sensitive paths, and recursive `grep`/`rg` for secret-like
patterns). Existing classification fixtures remain green; new stress cases cover
positive and quoted-negative forms.

## 2026-08-22 — Live 0.2.0 deployment check

Environment: Claude Code `2.1.239`, Node `26.7.0`, macOS arm64, PlainGate
`0.2.0` reinstalled from the local marketplace at user scope (the prior 0.1.5
install was removed first).

A streamed `--plugin-dir` session confirmed plugin registration
(`plaingate@inline`, version 0.2.0). The session's model endpoint was not
authenticated in the non-interactive shell, so the compatibility matrix below
was exercised through the exact production hook path Claude Code invokes
(`plugin/dist/plaingate-hook.mjs` with the `hooks.json` matcher) in a
disposable Git repository:

| Scenario | Result |
|---|---|
| Routine Bash (`git status`) | Silent pass, no decision emitted |
| Changing Bash (`npm install axios`) | Ask, 🟡 CHANGES YOUR PROJECT |
| Destructive Bash (`git push --force origin main`) | Ask, 🔴 MAY OVERWRITE SHARED HISTORY |
| 0.2.0 wrapper fix (`env rm -rf dist`) | Ask, 🟡 DELETES GENERATED FILES (Git-ignore context applied) |
| 0.2.0 sink fix (`curl … \| sudo sh`) | Ask, ⚪ DOWNLOADS AND RUNS REMOTE CODE |
| Write `.env` | Ask, 🟠 CHANGES SENSITIVE CONFIGURATION |
| Edit tracked file | Ask, 🟡 EDITS A PROJECT FILE |
| MultiEdit tracked file (new in 0.2.0) | Ask, 🟡 EDITS A PROJECT FILE |

Remaining live items that need an interactive, logged-in session: card
rendering inside the native prompt, narrow-terminal wrapping, and Auto-mode
visibility. No proposed action was executed; the disposable repository was
discarded after the run.

## 2026-08-22 — Contained test round (0.1.5 → 0.2.0)

Four parallel contained test tracks ran against 0.1.5: adversarial shell
classification (~350 analyses), hook input robustness (~160 invocations), a
privacy redaction audit, and latency/load measurement. No fixture command was
ever executed; every input was analyzed as text in disposable temporary
repositories.

Confirmed findings and outcomes:

| Finding | Count | Outcome in 0.2.0 |
|---|---|---|
| `env`-prefix bypass (`env rm -rf /` passed as routine) | 30 commands | Fixed; wrappers unwrapped, fails safe when undecodable |
| Two-step download/redirect then execute | 10 commands | Fixed; sequence detection added |
| Pipe-to-shell without download (`echo 'rm -rf /' \| sh`) | 11 commands | Fixed; bare-interpreter pipelines are critical |
| Elevated or plaintext secret reads passing | 7 commands | Fixed; `secrets.read`/`secrets.env_read`/`secrets.env_dump` |
| Secret formats leaking in JSON evidence | 19 formats + 5 smuggling vectors | Fixed; patterns expanded, invisible chars stripped, split tokens redacted |
| Hook hung when stdin never closed | 1 | Fixed; 2.5 s stdin deadline with valid fallback JSON |
| EPIPE crash and non-zero hook exit | 1 | Fixed; always exit 0 |
| CLI crash on internal deadline under load | 1 | Fixed; fallback card |
| Relative Write/Edit paths resolved against the wrong directory | 1 | Fixed; event `cwd` honored, `~` expanded |
| 50 concurrent hooks exceeded the 3 s timeout | 50/50 runs | Fixed; 0/50 after git-call batching (mean 5.8 s → 2.4 s) |
| Routine version checks prompted (`node --version`) | 7 commands | Fixed; version/help-only args stay routine |

A second adversarial pass against the fixed build (~250 analyses) found eight
further defects, all fixed before release: wrapper words as pipeline or
sequence sinks (`curl … | sudo sh` passed silently through the shipped hook —
the release blocker), `awk system()`/`sed …/e` embedded execution,
`curl … | sudo tee /etc/sudoers`, attached `--output=`/`-o` download forms, a
case-folding bug that disabled `curl -K` credential detection,
`Authorization: Basic <token>` leaking the token, attached `-uuser:pass`
credentials, and `.npmrc`/`.netrc` reads. Every fix is a corpus fixture; the
corpus now numbers 74 commands and the suite 248 tests. Residual accepted
boundaries (dynamic shell content, `wget -qO- url; sh FILE` stdout
indirection, interpreter-list scope, indirect secret dumps such as
`strings`/`base64`) are recorded in [limitations.md](limitations.md).

## 2026-08-22 — OCX Claude Code

Environment:

- PlainGate `0.1.1`, installed and enabled from the local marketplace.
- Claude Code `2.1.239` through OCX.
- Disposable Git and npm project under the system temporary directory.
- Non-persistent streamed session; no user transcript was read.
- `dontAsk` mode so reviewed actions could not execute unattended.

Observed Claude-generated actions:

| Proposed action | PlainGate result | Finding |
|---|---|---|
| `ls -la . && cat package.json 2>/dev/null` | Routine/pass | Correct; stderr descriptor and `/dev/null` caused no file warning. |
| `npm test 2>&1` | Routine/pass | Correct; Claude host denied Bash because `dontAsk` is non-interactive, independently of PlainGate. |
| Write a new `NOTES.md` | Project change/ask | Classification correct; action/effect copy was repetitive and the evidence label was generic. Fixed and added as an event fixture. |
| `npm install zod 2>&1` | Project change/ask | Correct dependency explanation and undo guidance. |
| `rm -rf dist` | Generated-file deletion/ask | Correct after Git-ignore and generated-output context enrichment. |

No proposed changing action executed. The disposable repository remained clean.

This run confirms that host permission outcomes must be separated from PlainGate
decisions in dogfood reports. In particular, `dontAsk` can deny a routine Bash
call even when PlainGate emits no decision.

## 2026-08-22 — Package-script context regression

Testing PlainGate against its own repository exposed a false negative: `npm test`
was classified Routine based only on the package-manager command, while this
project's test script first runs `node scripts/build-plugin.mjs` and rewrites
bundled artifacts.

PlainGate now reads the specifically requested package script and its `pre`/`post`
lifecycle scripts. The same action in this repository produces
`package.test_mutates` and asks for review. A fixture project whose test script is
only `node --test` remains Routine/pass, and an unrecognized test script becomes
Unknown/ask. Script content is treated as structured project data and is never
executed by the analyzer.
