# Changelog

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
