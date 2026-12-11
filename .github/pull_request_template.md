## Change and invariants

<!-- Describe the behavior and the result a broken implementation would produce. -->

## Verification

<!-- Follow the [variant checklist](../docs/VERIFICATION.md#review-by-variant). For each applicable row, link the test or model, describe the negative case, and record the command and outcome. Explain exclusions. -->

| Coverage | Variants and evidence |
| --- | --- |
| TLA+ exploration and mutation | |
| Tamarin and ProVerif | |
| Implementation, property and recovery tests | |
| Lean exports and WASI checker | |
| Implementation and proof mutations, named failing assertions and survivors | |
| Browser, native and cross-host comparisons | |

- [ ] Ran `pnpm verify:changes` against the PR base and addressed each requirement.
- [ ] Ran `pnpm verify:all` or linked equivalent CI runs for this revision.
- [ ] Listed skipped, blocked or inconclusive checks and any changed verifier identities.
