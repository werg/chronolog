# card-says and the unnamed identity challenges: status and outside review

`card-says` (`rust/private/card-says`, `@chronolog/peer-session/card-says`, `tools/build-card-says.ts`) proves one predicate about a person card to the people of one case. It is built (`no_std`, zero-allocation WASI binary, a constant 456-byte witness and 19-block SHA-256 budget, refusal-first Rust and TypeScript tests) and **not reviewed**: it stays off until the outside review below is done.

## Outside review checklist: `rust/zk-seat`, `card-says` (S3), and `wasm-native` hiding runs

Under DECISIONS.md D2, unnamed challenges/jury votes/testimony (`Z2`–`Z4` over `rust/zk-seat`) and hiding evidence-leaf proofs (`S3` over `rust/private/card-says` and `proofs/wasm-native`) stay disabled until an outside reviewer signs off on the items below. Neither construction proves that a person is human or that data written down at admission was truthful; `rust/zk-seat` proves membership and unlinkable marks against a committed tree root, and `card-says` proves only that a leaf committed under a card's `evidence` root satisfies one of three predicates for one case.

### 1. `rust/zk-seat` and `packages/zk-seat` (Plonky3 BLAKE3 STARK, `rev 0d803737`)

- **Soundness margin across all six shapes (`rust/zk-seat/src/lib.rs`, `src/plan.rs`, `src/main.rs`):** verify `PARAMS = { log_blowup: 4, queries: 46, work: 16 }`, `batch_proof_of_work_bits = 16`, `commit_proof_of_work_bits = 8`, `max_log_arity = 3`, `OpeningShape::hiding(4)` over `BabyBear` (`BinomialExtensionField<Val, 4>`) achieve >= 100 bits of proven security (`ProvenSecurity::compute_from_proof`) for all six shipped shapes (`Seat`, `Lasting`, `Message`, `Total`, `MapMessage`, `Balance`) up to their maximum depths (`32, 48, 52, 55`), not only the original four listed in `src/main.rs`.
- **Zero-knowledge / hiding (`src/lib.rs`, `HidingFriPcs`, `MerkleTreeHidingMmcs`, `Params::steps`):** confirm eprint 2024/1037 covers this exact Plonky3 hiding configuration with periodic columns and two-row transitions (`main_next_row_columns`), that `steps = plan.len().max((2 * (4 * 2 + queries)).div_ceil(8)).next_power_of_two()` reserves enough blinding rows at every shape and depth, and that `os_rng()` in `wasm32-wasip1` (`packages/zk-seat/src/index.ts::random_get`) always draws from `crypto.getRandomValues` without silent zero fallback.
- **Transcript binding and proof deserialization (`src/lib.rs::config`, `verify_with`, `src/ffi.rs`):**
  - Check domain separation (`"chronolog/shown/v1 {shape:?} "`), `public.purpose`, and `public.context[28..32]` for `Seat`/`Lasting` (where `TAG` overwrites bytes `28..32` with `seat_u32_le`: confirm callers always pass a 32-byte hash as `scope` so differing `scope`s cannot collide on `0..28`, while transcript binding prevents malleability on `28..32`).
  - Confirm `verify_with` enforces `public.fits(shape)`, `rest.is_empty()`, and exact `proof.degree_bits == (8 * params.steps(shape)).ilog2() + 1`.
  - Audit `postcard::take_from_bytes::<Proof<Config>>` on untrusted bytes for non-canonical `BabyBear` encodings (`>= p`), adversarial length prefixes / OOM traps in `wasm32-wasip1`, and panics.
- **AIR constraint soundness (`rust/zk-seat/src/circuit.rs`, `src/plan.rs`):**
  - *Keyed BLAKE3 compression:* 7 rounds, `IV`, `PERM`, `FLAGS = 27` (`CHUNK_START | CHUNK_END | ROOT | KEYED_HASH`), `add2`/`add3` carry soundness in `BabyBear` ($p = 2^{31} - 2^{27} + 1$), full 16-word bit-range checks via the two 8-cycles through `M[0..2]`/`MB[0..64]`, and row-7 final XOR.
  - *Step wiring and secret binding:* `HELD`, `OTHER`, `SaveOther`, `Left`, `Right`, `Turn`, `Root`, `Mark`, `HeadPlace`, `Zero`, `Context`, `ContextSeat`. In `Shape::Lasting`, confirm knowledge of both `s_lasting` and current `s_changing` is enforced so a revoked device with stale `s_changing` cannot prove under a new root.
  - *Seat index reconstruction:* `SEAT_LO`/`SEAT_HI` start at 0, accumulate `DIR * 2^bit` across `RECORD` (bit 0) and `d - 1` `LIST_INNER` turns with boolean `DIR`, and `max_depth = 32` prevents 16-bit limb overflow.
  - *Cohort AND, timed expiry, and forbidden cohorts:* verify HEAD's AND semantics (`FIT == sum(required_cohorts)` and `FIT * INVERSE == 1`, noting Design T §5.4 assumed 0.23.0's OR semantics), unconditional rejection of `FORBIDDEN` bits in both untimed and timed words, constancy of `ENDING_ACTIVE` across rows with `ENDING_ACTIVE[i] == MB[i] * TIMED` on `Seat3`/`Seat6` (blocking `TIMED = 0` expiry bypass), and no `BabyBear` wraparound (`<= 64 << p`).
  - *Inequalities and arithmetic (`Check` step):* prove no wraparound mod $p$ for `note >= at` (gated by `TIMED` on seats), strict `before > since` (`before == since + 1 + word(4)`, including `since = u32::MAX`), `member >= member_since`, `Total` carries in `[-4, 3]` and `least > 0` ordering, `MapMessage` monotonic `MAP_SKIP` / `ROW_COUNT` in `1..=15` / `HeadPlace` / separation of `head_salt` vs `Held = row_salt` (preventing nullifier forgery), and `Balance` 17-byte CBOR `[0x50, bal_u96_le, 0, 0, 0, 0]` 9-bit borrows `[0, 511]`.
  - *Unconstrained cells:* verify `circuit::free` and `tests/refuses.rs::mutations` leave no sound-breaking or witness-leaking free cell in any of the six shapes.
- **Host/JS boundary and build hygiene (`src/seat.rs`, `packages/zk-seat/src/index.ts`, `tools/build-zk-seat.ts`):**
  - Confirm `zk-seat.wasm` builds without `trial` (`src/thin.rs` and `src/purse.rs` are excluded and require a separate review before shipping any payment circuit), exports only the 5 ABI functions, and is pinned by `ZK_SHOWN_WASM_SHA256`.
  - Confirm verifiers (`verifySeatProof`, `facetScopeHash`, `facetPurposeHash`, `govPurposeHash`, and any caller of `Z2`–`Z4`) compute `scope`, `purpose`, `cohortsMask`, and `forbiddenCohortsMask` themselves from trusted context and never accept prover-supplied values.
  - Confirm `packages/state-tree/src/seats-witness.ts` and `rust/zk-seat/tests/format.rs` match `rust/core/tree` byte-for-byte.

### 2. `rust/private/card-says` (S3) and `packages/peer-session/src/card-says.ts`

- **Evidence Merkle tree and domain separation (`rust/private/card-says/src/lib.rs`, `packages/peer-session/src/card-says.ts`):** verify distinct null-terminated tags (`person-card-evidence-empty/v1`, `person-card-evidence-leaf/v1`, `person-card-evidence-node/v1`, `card-says-name/v1`, `card-says-place/v1`), fixed `EVIDENCE_DEPTH = 4` (16 slots), `leaf_index < 16`, length-prefixed injective leaf encoding `(field_name, salt, value)`, refusal of all-zero 32-byte salts, and refusal of non-zero padding or reserved bytes in the fixed 456-byte stdin witness.
- **Pure-Rust `no_std` SHA-256 (`rust/private/card-says/src/sha256.rs`):** verify FIPS 180-4 constants, message schedule, block-boundary padding (55/56/63/64 bytes), and that `finalize_padded` / `pad_blocks` dummy compressions are not eliminated by LLVM under `opt-level = "s"` + LTO in the compiled `card-says.wasm`.
- **Predicate soundness and field-name pinning (`rust/private/card-says/src/lib.rs`):**
  - Field-name lock per predicate (`born_before` -> `birth_date`, `country_in` -> `doc_country`, `name_eq` -> `legal_name`) prevents substituting `met_when` for `birth_date` or `birthplace` for `doc_country`.
  - Strict Gregorian calendar parsing (`0001-01-01`..`9999-12-31`, century leap years like `1900-02-29` refused, `2000-02-29` accepted) and strict `<` check (`birth_date == before` refused).
  - Strict ISO 3166-1 alpha-2 `[A-Z]{2}`, non-empty (`1..=256`), strictly ascending deduplicated country list, scanned completely without early exit.
  - Exact UTF-8 `name_hash` (`SHA-256("chronolog/card-says-name/v1\0" || value)`), 1..256 bytes, no NUL; check that T6 (`person-card.ts`) applies the same UTF-8 normalization rule to both card `legal_name` and the `legal_name` evidence leaf.
  - Byte-for-byte canonical JSON parser and emitter (`parse_statement`, `format_answer`): zero trailing bytes, zero duplicate keys, zero whitespace or escape-sequence ambiguity, zero heap allocation, `overflow-checks = true`, and zero `unsafe` outside the 5 WASI syscalls in `src/main.rs`.
- **Proof-size invariance and confidentiality:**
  - Constant 456-byte stdin witness, constant 19 SHA-256 compressions (`6` leaf + `8` Merkle + `5` predicate), fixed 64-hex `nameHash` in `args`/`stdout`, `input` and `fuel` closed in `CARD_SAYS_OPENS`, and `readCardSays` refusing any proof with `input` open.
  - Verify compiled `card-says.wasm` imports only `wasi_snapshot_preview1.{args_sizes_get,args_get,fd_read,fd_write,proc_exit}` (no `chronolog_proc`, no `system.wasm`) and that all three predicates across 1-byte to 256-byte values and slots `0..15` land in one identical `wasm-native` hiding size class with identical proof byte length.
  - *Privacy note on `name_eq`:* `nameHash` is unsalted because inspectors and jurors already hold the card's legal name in domain `people`; S3 proof bundles for `name_eq` must stay sealed to the case's inspectors and jurors so non-members cannot dictionary-test candidate names against `nameHash`.
- **Checker binding (`packages/peer-session/src/card-says.ts`):** verify `verifyCardSaysProof` refuses `engine !== 'program'`, refuses `modules` / `batchRef`, checks every bundled blob against its CAS SHA-256 ref, pins `programRef` to `CARD_SAYS_REF`, binds `place = cardSaysPlace(caseId)`, `rules = PROCESS_RULES`, `args = cardSaysArgs(statement)`, `outcome = exit(0)`, exact canonical `stdout`, and delegates receipt verification to `verifyWasiProcessProof` (`wasm-native-checker-metered.wasm`).

### 3. Underlying `proofs/wasm-native` hiding runs (used by S3 and private state)

Full security argument and open items live in [WASM_NATIVE_SECURITY.md](WASM_NATIVE_SECURITY.md). An outside reviewer signing off on S3 must specifically audit:

- **Hiding wrapper and commitment:** Iron Spartan wrapper and m4/ring-switching/BaseFold pad of upstream Binius64 (`bd4114b`, no published proof known to us), plus our 16-lane commitment (`proofs/wasm-native/src/wide.rs`), 128-bit per-leaf Merkle salt, lane combination (`opening.rs`), and size-class rounding (`sizes.rs`).
- **Soundness bounds and transcript:** 241 queries, `8n/|F|` code-term constant against BCIKS20 / Diamond–Gruen / DP24, `2N/|F|` bus-term bound, and BLAKE3 single-compression transcript with custom flags 16–18 (`drawn.rs`).
- **Lowering, chips, closing module, and wasm32 checker:** `proofs/wasm-native/lower/`, `src/{machine,bus,arith,stated}.rs`, `seal/seal` + `seal/sha2`, and 32-bit integer arithmetic at limits in `proofs/wasm-native/checker/` (`wasm-native-checker-metered.wasm`).

### 4. Commands to reproduce every check from a clean checkout

```sh
# zk-seat: Rust unit/format/forgery tests, security-bit check, and WASM pin/TS tests
cd rust/zk-seat && cargo test --profile forge --features trial
cd rust/zk-seat && cargo run --release --features trial -- sec lasting 20
node tools/build-zk-seat.ts --check
pnpm vitest run packages/zk-seat/src/index.test.ts

# card-says (S3): Rust clippy/tests, reproducible WASM build/pin, and TS + real wasm-native proof tests
node tools/protocol-cargo.ts clippy --locked --manifest-path rust/private/card-says/Cargo.toml --all-targets -- -D warnings
node tools/protocol-cargo.ts test --locked --manifest-path rust/private/card-says/Cargo.toml --release
node tools/build-card-says.ts && node tools/build-card-says.ts --check
pnpm vitest run packages/peer-session/src/card-says.test.ts packages/peer-session/src/entry-loads.test.ts

# wasm-native prover, checker refusals, and multi-engine check (1-3 GB RAM)
cd proofs/wasm-native && cargo test --release
cd proofs/wasm-native/checker && cargo test --release
node tools/test-wasm-native-checker-memory.ts && node tools/test-process-proofs.ts
```

