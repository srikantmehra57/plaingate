# Controlled dogfood results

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
