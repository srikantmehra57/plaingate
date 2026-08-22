# Risk model

PlainGate reports several dimensions instead of one opaque score.

## Attention

- **Routine:** no persistent change is expected from the recognized operation.
- **Changes project:** local project state changes and recovery is normally
  straightforward.
- **Sensitive:** authentication, secrets, database structure, remote Git,
  permissions, deployment, or external systems are involved.
- **Destructive:** plausible permanent deletion, overwrite, exposure, outage,
  or difficult recovery.

## Coverage and confidence

Coverage is `recognized`, `partial`, or `unknown`. Unknown is not an ordinal risk
level and never becomes Routine. Confidence is independently `low`, `medium`, or
`high`.

## Reversibility

Reversibility is `easy`, `likely`, `difficult`, `effectively-irreversible`, or
`unknown`. Git tracking may improve file recovery but does not make remote Git,
database, infrastructure, or secret exposure automatically reversible.

## Precedence

The highest non-superseded deterministic signal controls attention. A specific
contextual rule may supersede a generic one only with positive evidence. For
example, recursive deletion of `dist` becomes a generated-file change only when
Git-ignore and build-output evidence support that conclusion. An unknown signal
can increase uncertainty but cannot downgrade a known destructive signal.

V1 never hard-blocks. Meaningful and uncertain actions return `ask` so the user
retains the final decision through Claude's native interface.
