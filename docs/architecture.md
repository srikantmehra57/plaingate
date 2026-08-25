# Architecture

PlainGate is a single local TypeScript process with platform-independent core
contracts and one Claude Code adapter.

```text
Claude PreToolUse JSON
       │
       ▼
validate → normalize → parse action
                          │
                   collect bounded context
                          │
                          ▼
                 deterministic signals
                          │
                          ▼
           risk + confidence + reversibility
                          │
                          ▼
          deterministic explanation + policy
                          │
                          ▼
                Claude native hook JSON
```

## Boundaries

- `src/adapters/claude` owns Claude event shapes only.
- `src/shell` parses Bash via Tree-sitter WASM and performs conservative
  PowerShell tokenization. It never launches proposed commands.
- `src/context` invokes only fixed Git commands using argument arrays and strict
  time/output limits.
- `src/rules` emits typed evidence. Rules do not render UI or decide policy.
  Shell classification lives under `src/rules/shell/` (category modules) with
  `src/rules/shell.ts` as the stable public entry.
- `src/assessment` aggregates independent severity, coverage, confidence,
  scope, and reversibility.
- `src/explain` and `src/render` turn the result into plain language and the
  Claude-specific output envelope.
- `src/policy` maps recognized Routine to pass-through and everything meaningful
  or uncertain to `ask`.

The installed `plugin/` directory is self-contained because Claude copies
marketplace plugins into a cache. Runtime code must not access repository sibling
directories.

## Performance and failure

The analyzer has a 1.5-second internal deadline and the hook has a 3-second host
timeout. Caught internal failures become an Unknown `ask`. A process that cannot
start or is canceled cannot return that fallback; Claude then applies its native
permission flow.
