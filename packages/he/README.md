# `@chronolog/he`

Computing on encrypted data ([docs/HOMOMORPHIC.md](../../docs/HOMOMORPHIC.md)): entries that nobody reads before their window is closed, ungrindable epoch randomness beacons backed by labelled key reveals, contributions that are added up without being seen, and the duties of those who hold the keys. The arithmetic is the crate `rust/he` as WebAssembly (`he.wasm`, no imports). Randomness comes from the device.

**No cryptographer has reviewed this package yet (`HE_CRYPTO_REVIEW_STATUS.reviewed === false`), and who serves as a keyholder (R1 in `docs/HOMOMORPHIC.md §18`) is set by governance rather than hard-coded.** Do not put real value on this package before independent cryptographic review completes and the governance keyholder roster is in place.

```ts
import { loadHe } from '@chronolog/he'

const he = await loadHe()                                     // on Workers: loadHe(module), from '@chronolog/he/he.wasm'
const { secretKey, publicKey } = he.keygen({ set: 'B12' })
const query = he.encrypt(publicKey, Int32Array.of(3, -4))
const { values } = he.decrypt(secretKey, he.mulPlain(query, Int32Array.of(2)))    // 6, -8, 0, …
```

Lightweight zero-WASM subpaths avoid bundling the 963 KB `he.wasm` payload when only reading state or verifying beacons:

```ts
import { beacon, beaconWindow } from '@chronolog/he/beacon'
import { finalState } from '@chronolog/he/state'
```

| What | Where |
| --- | --- |
| A person's own key, sealing to a window or label, opening, contributions | `He` |
| Ungrindable epoch randomness beacons (§6.8): read from finalized state, build named requests or epoch windows, settle `HeReveal` shares, verify `ShownPart` label rows | `beacon`, `beaconRequest`, `beaconWindow`, `beaconLabel`, `deriveBeacon`, `beaconFromSeeds`, `beaconFromLabelRow`, `settleBeaconReveals`, `HeBeaconError`, `HE_CRYPTO_REVIEW_STATUS` (`@chronolog/he` and `@chronolog/he/beacon`) |
| Matching and scoring under one's own key (§10.4): query, one flooded number for each item, opening | `he.matchQuery`, `matchAnswer`, `matchOpen`, `matchBounds`; `src/matching.ts` shows the order of calls |
| The same between two devices of a log (§10.5): offers, sealed asks, answers counted in the log before they go out | `MatchAnswerer`, `MatchAsker`, `MatchLog`, `matchConfig`, `MATCH_TOPIC`; the program `@chronolog/he/match.wasm` (`rust/he/match-program`) |
| Any circuit of `secret-compiler keyed` on one's own encrypted numbers, slowly ([docs/HOMOMORPHIC_LOGIC.md](../../docs/HOMOMORPHIC_LOGIC.md)) | `Logic`, over `@chronolog/he/logic.wasm` |
| What a keyholder posts, one function for each record | `he.keyholder(epoch, seat)`: `Keyholder` |
| When it posts it | `Duties`: `take` every entry that the program of the `he` domain took, then `await due(situation)` |
| What that program answers about its state | `HeState`, `finalState`, `StateMovedError` (`@chronolog/he` and `@chronolog/he/state`) |
| Every record of §11.1 and every row of §12.3, read and written strictly | `encode(HeCheck, …)`, `decode(HeCheck, bytes)`, `readEntry`, `writeEntry`, `ROWS` |
| Names, commitments, digests | `keyId`, `labelId`, `jobRef`, `contributionContext`, … |
| Pinned WASM module and build manifest | `@chronolog/he/he.wasm`, `@chronolog/he/he.manifest.json`, `HE_WASM_SHA256` |

## What a caller has to keep to

- **Seeds lie in the device's own key store** (`SecretStore`), never in a page's. Write it down before you post anything that `due` gave.
- **Everything that a `Situation` says of the `he` domain is at one closed cut.** Reveals and shares rest on it and cannot be taken back. On a log: `finalState`, then `take` what `finalCommands` has, then `due`. If more gets final meanwhile, `due` or `beacon` throws `StateMovedError`: begin again.
- **Beacons wait if more than `f` keyholders are away.** `beacon` refuses (`HeBeaconError`) before the window or epoch closes or before all `S = C(n, f)` subset reveals settle; never fall back to grindable batch hashes.
- `sealed` names a window with the `windowMs` that was in force at the entry's author time, and not with the one of now.
- `asks` has only rows that are final, from domains whose readers are those of the `he` domain.
- An answer to one's own key that a server could have made up is checked before it is decrypted (§8.9).
- `contribution` gives `run.stdin`, which has the plaintext. Only the prover on the same device gets it.

## Building

`node tools/build-he-wasm.ts` writes `wasm/he.wasm`, its manifest and `src/he-wasm.ts`; `--check` says whether they are those of the sources. `node tools/build-he-logic.ts` does the same for `wasm/logic.wasm`.
