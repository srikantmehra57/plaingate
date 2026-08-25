# Contributing to PlainGate

PlainGate is an informed-consent tool. A confident but incorrect low-risk result
is worse than an honest Unknown result.

Before submitting a change:

1. Keep risk logic deterministic and independent from Claude's description.
2. Never execute proposed action text during analysis.
3. Add positive and negative regression fixtures for every rule.
4. Do not place raw commands, source content, or secret values in logs.
5. Run `npm run verify` (types, lint, coverage thresholds, tests, dogfood, plugin).

Release candidates should also run `npm run artifacts` and publish the generated
checksums and CycloneDX SBOM alongside the plugin artifact.

Marketplace consumers can rebuild the plugin from this repository with
`npm ci && npm run build` and compare `plugin/dist/*` plus
`release/SHA256SUMS` against the published artifact.

Rule changes should include a plain-language consequence, evidence, confidence,
scope, and reversibility. See `docs/rule-development.md`.
