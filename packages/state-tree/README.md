# `@chronolog/state-tree`

[One state tree for every domain](../../docs/STATE_TREE.md): binary Merkle state trees backed by `rust/core/tree` compiled to WebAssembly (`tree.wasm` and lightweight `tree-check.wasm`). Powers Chronolog authority trees, seat and right proofs, cross-log `shown` verification, `@chronolog/zk-seat`, and `@chronolog/home-identity`.

`Tree` instances are immutable and share unchanged subtrees inside the WASM module's memory; callers release handles with `tree.release()`. External consumers access `shown` verification through `@chronolog/peer-session/shown` (and `@chronolog/peer-session/state-tree.wasm` / `/tree-check.wasm` for pre-compiled Workers deployments).

## Entrypoints and exports

### Root (`@chronolog/state-tree`)

- **Tree lifecycle & proofs:** `TREE_FORMAT` (`'chronolog/state-tree/v1'`), `Tree` (`Tree.of`, `Tree.open`, `root`, `get`, `with`, `withKeys`, `covered`, `next`, `record`, `prove`, `holds`, `proveWhole`, `keysAt`, `writtenWith`, `keysFor`, `release`), `check`, `checkWhole`, `changes`, `valuesIn`, `pathLimits`, `TreeKeyError`, `WitnessError`.
- **WASM lifecycle:** `preloadStateTree()`, `installStateTree(module)`, `treeNodes()`.
- **Private state keys:** `keyOf(stateKey)`, `editKeysHash(keys)`, `StateKeys`, `EditKeys`, `PlaceKey`.
- **Seats & named rights:** `seatRecords`, `showSeat`, `showRight`, `Seated`.
- **Incremental state parts & scopes:** `stateParts` (`StateParts`, `PartsTree`, `PartPlace`, `PartLink`, `NewPart`, `WholeAnswer`), `scopeOf`, `useOf` (`Scope`, `Use`).

### Subpaths

| Subpath | Purpose and key exports |
| --- | --- |
| `/check` | Lightweight verification-only module (`tree-check.wasm`): `preloadTreeCheck`, `installTreeCheck`, `check`, `checkAll`, `seated`, `WitnessError` |
| `/rights` | Named authority right verification: `checkRight`, `ShownRight`, `HeldRight` |
| `/path-check` | Signed path verification across signer steps and root votes: `checkPath`, `PathQuestion`, `PathEvidence`, `PathAnswer` |
| `/signers` | Signer-chain walking and root-vote checking: `opened`, `yesOf`, `removedBy`, `walkSteps`, `rootsList`, `checkRoot`, `ShownEntry`, `ShownStep`, `LogSigners`, `RootAnswer`, `PathError` |
| `/shown` | Cross-log shown-row and source-rule checking ([docs/SHOWN.md](../../docs/SHOWN.md)): `checkShown`, `takeShown`, `readRows`, `readWord`, `takeWord`, `heldRoot`, `fitsRule`, `wordValues`, `shownValues`, `listValues`, `goesOnFrom`, `firstRecord`, `sourceValue`, `readSourceRule`, `pathsOf`, `inHistory`, `HISTORY`, `MAX_HELD_ROOTS`, `MAX_AHEAD_MS`, `MAX_HELD_STEPS`, `ShownError`, `ShownKeyMissing` |
| `/tree.wasm`, `/tree-check.wasm` | Prebuilt WebAssembly modules for `installStateTree` and `installTreeCheck` |

## Further reading

- [One state tree for every domain](../../docs/STATE_TREE.md)
- [Going by another log](../../docs/SHOWN.md)
- [Proofs by design](../../docs/PROOFS_BY_DESIGN.md)
