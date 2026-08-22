# Privacy and security

PlainGate V1 is local and deterministic.

- No cloud service, model provider, telemetry endpoint, or vulnerability API is
  contacted during analysis.
- Claude transcripts and README prose are not read.
- Write/Edit content stays in process memory and is discarded after analysis.
- Context collection is bounded to detected paths, Git metadata, lockfiles, and
  a size-limited `package.json` scripts object.
- Environment variable values are not collected.
- Evidence is redacted, control characters are stripped, and display strings are
  length-limited.
- Analysis results are not persisted.

The analyzer invokes `git` only with a fixed executable and argument arrays. It
never uses `eval`, `shell: true`, or the proposed action as a subprocess command.

## Remaining risk

Pattern redaction cannot recognize every proprietary secret format. Files can
change between inspection and execution. A malicious plugin update would run
with hook-process privileges. Users must trust the source and release channel.
