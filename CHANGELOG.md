# Changelog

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
