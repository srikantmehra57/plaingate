# Contributing to PlainGate

PlainGate is an informed-consent tool. A confident but incorrect low-risk result
is worse than an honest Unknown result.

Before submitting a change:

1. Keep risk logic deterministic and independent from Claude's description.
2. Never execute proposed action text during analysis.
3. Add positive and negative regression fixtures for every rule.
4. Do not place raw commands, source content, or secret values in logs.
5. Run `npm run verify`.

Release candidates should also run `npm run artifacts` and publish the generated
checksums and CycloneDX SBOM alongside the plugin artifact.

Rule changes should include a plain-language consequence, evidence, confidence,
scope, and reversibility. See `docs/rule-development.md`.
