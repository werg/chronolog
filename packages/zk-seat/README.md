# `@chronolog/zk-seat`

Zero-knowledge Plonky3 BLAKE3 STARK prover and verifier for Chronolog seats and keyless ZK pseudonyms. Matches `@chronolog/crypto` (`memberChanging`, `memberLasting`, `memberCommitment`, `memberTag`) and `@chronolog/state-tree` (`seats` list layout) byte-for-byte.

**Neither the circuit nor its hiding has had an outside review.** The circuit is our own (`rust/zk-seat/src/circuit.rs`): whoever takes such a proof trusts it and our code. `rust/zk-seat/tests/refuses.rs` has the false statements that were tried against it.

Runs in Node.js, browsers, and edge workers (such as Cloudflare Workers) over one zero-filesystem WASI module (`assets/zk-seat.wasm`). External consumers import it via `@chronolog/peer-session/zk-seat` (and `@chronolog/peer-session/zk-seat.wasm` when pre-compiling the module).

## Exports

### Runtime & WASM loading

- `loadZkSeat(source?)` — loads and caches `ZkSeatRuntime` (`statementBytes`, `proveRaw`, `checkRaw`, `memoryBytes`) from the bundled `zk-seat.wasm` or a caller-supplied `WebAssembly.Module` / `Uint8Array` / `ArrayBuffer`.
- `installZkSeatWasm(module)` — injects a pre-compiled `WebAssembly.Module` for runtimes that cannot compile WebAssembly dynamically (e.g., Cloudflare Workers).
- Subpath export `@chronolog/zk-seat/wasm` (`./assets/zk-seat.wasm`).

### Proving and verifying

- `proveSeat(input, runtime?)` — generates a `ZkSeatProofBundle` proving seat membership, AND-required cohort eligibility, forbidden-cohort exclusion, validity minute window (enforced whenever any required cohort is timed), and unlinkable pseudonym `mark` for either `'changing'` or `'lasting'` mode.
- `verifySeatProof(statementInput, proof, runtime?)` — verifies a Plonky3 BLAKE3 STARK proof against a checker-constructed `SeatStatementInput`.
- `encodeSeatStatement(input)` — encodes the canonical 179-byte (`STATEMENT_BYTES`) public statement (`cohortsMask` must be non-zero and disjoint from the required `forbiddenCohortsMask` — pass `0n` explicitly when no cohorts are forbidden; `NOT_ASKED = 0xffff_ffff` for omitted optional minute bounds).

### Witness, scope, purpose and UUIDv8 helpers

- `extractSeatsListWitness(witness, seat)` — extracts a bare `SeatsListWitness` (`root`, `depth`, `count`, `beside`, `record64`, `namedHalf`) from a public `@chronolog/state-tree` `tree.prove(['seats', seat])` witness, lifting single-seat lists to `depth = 1`.
- `seatsMerkleSummary(tree)` — extracts `{ root, depth, count }` directly from an authority `Tree`.
- `facetScopeHash(rollLogId, place, facetSlot)` — canonical 32-byte scope hash for a ZK facet/pseudonym slot in a given place.
- `facetPurposeHash(fields)` — canonical 32-byte purpose hash (`FacetPurposeFields`: `'bind_device' | 'revoke_device' | 'sign_in' | 'allowance'`) bound into the Fiat-Shamir transcript.
- `govPurposeHash(fields)` — canonical 32-byte keyed BLAKE3 (`chronolog/gov-purpose/v1`) purpose hash (`GovPurposeFields`: `action` in `'vote_seal' | 'vote_cast' | 'vote_delegate' | 'endorse' | 'jury_join' | 'jury_vote' | 'veto_challenge'`, `govLogId`, `roundId`, 32-byte `Uint8Array` `payloadHash`, optional non-negative integer `ballotSeq`), domain-separated from `facetPurposeHash`.
- `markToUuid(mark)` — derives a deterministic RFC 9562 UUIDv8 from a 32-byte pseudonym mark.
- `MINUTE`, `NO_END` — time-unit and unbounded-expiry constants re-exported from `@chronolog/authority/seats`.

## Further reading

- [Proofs by design](../../docs/PROOFS_BY_DESIGN.md)
- [`@chronolog/home-identity`](../home-identity/README.md)
- [`@chronolog/state-tree`](../state-tree/README.md)
