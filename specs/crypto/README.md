# Symbolic cryptographic verification

Run the full suite with the pinned native checkers.

```sh
pnpm verify:crypto --require-tools
```

The command requires every tool by default. A missing executable, timeout,
nonzero exit, failed Tamarin wellformedness check, falsified lemma, inconclusive
query or missing proof result fails the run. Both checkers can exit successfully
after a refutation, so the runner checks their actual results. Tamarin runs
with `--quit-on-warning`. Every declared lemma must have one verified result
with the matching name and quantifier. For ProVerif the runner matches each
final `RESULT` to its query or equivalence, even in a file with several queries.
Partial, duplicate or unrelated results fail the run.

`pnpm verify:crypto --allow-missing-tools` is an explicit partial diagnostic. It
prints `INCOMPLETE` if any tool is missing and is unsuitable for a verification
gate. The [native CI job](../../.github/workflows/crypto-verification.yml) always
requires every tool and retains the complete checker output. The runner's unit
tests exercise zero-exit counterexamples, inconclusive and missing results,
warnings on stdout and stderr, checker failure and absent tools.

## Pinned tool installation

The Linux x86-64 installer requires `curl`, `tar`, `unzip`, `make` and a C
compiler. Run the installer to check the SHA-256 digest of every official
archive before extracting or building it.

```sh
crypto_tools="$(cd .. && pwd)/chronolog-crypto-tools"
bash tools/install-crypto-provers.sh "$crypto_tools"
export PATH="$crypto_tools:$crypto_tools/maude:$crypto_tools/proverif2.05:$PATH"
pnpm verify:crypto --require-tools
```

| Component | Pinned version | Official source |
| --- | --- | --- |
| Tamarin | 1.12.0, Linux Ubuntu binary | [Tamarin release](https://github.com/tamarin-prover/tamarin-prover/releases/tag/1.12.0) |
| Maude | 3.5.1, Linux x86-64 binary | [Maude release](https://github.com/maude-lang/Maude/releases/tag/Maude3.5.1) |
| ProVerif | 2.05, source built with its `-nointeract byte` target | [ProVerif distribution](https://bblanche.gitlabpages.inria.fr/proverif/) |
| OCaml used to build ProVerif | 4.14.2, bytecode compiler and C runtime | [OCaml release](https://ocaml.org/releases/4.14.2) |

The exact archive URLs and digests are maintained in
[`install-crypto-provers.sh`](../../tools/install-crypto-provers.sh). There are no
vendored checker binaries. Other platforms may install the same tool versions
using their upstream instructions, then place `tamarin-prover`, `maude` and
`proverif` on `PATH`.

## Coverage

When changing a model, update the per-file obligation counts in
[`verify-crypto.mjs`](../../tools/verify-crypto.mjs), the native output fixtures in
[`verify-crypto.test.ts`](../../tools/verify-crypto.test.ts) and this table.
The runner checks the inventory against every `.spthy` and `.pv` file under
this directory, even in diagnostic mode. Use one obligation per ProVerif
`query` declaration, or a `choice` process for observational equivalence.
Extend the parser and its tests before introducing additional syntax.

The pinned native tools verified `branch_scope_isolation.spthy`, `anonymous_envelopes.pv`,
`mlkem_secrecy.pv` and `opaque_partition_settlement.pv` on 2026-12-11, with the expected
refutations of both negative controls. `group_lockbox.spthy` (four lemmas) and `link_key.pv`,
each with its own negative control, await their first native run. The CI log records the results
for each revision.

| Model | Verified obligations | Scope |
| --- | --- | --- |
| `group_lockbox.spthy` | Four: epoch-key secrecy, only the committed key opens, sole ML-KEM-768 suite, and a recipient decryption witness | Page-log lockboxes (`chronolog/lockbox/v4`): suite, log, group, epoch, recipient and key commitment bound into the box; any number of devices, epochs and re-seals; a compromised member may build boxes. Keyrings are ordinary recipients (who receives a lockbox is an authority rule). The pseudonym seed is not modelled |
| `branch_scope_isolation.spthy` | Two: parent-content secrecy and child-epoch decryption witness | Distinct parent-member and child-only key roles; compromising child-only members does not reveal parent content while parent members remain uncompromised |
| `anonymous_envelopes.pv` | Observational equivalence | One padded envelope, two possible authors and an honest-but-curious observer without the epoch key; the content the envelope declares in clear is the same in both worlds (it is what the observer learns) |
| `mlkem_secrecy.pv` | Epoch-key secrecy under a pure ideal KEM | The recipient secret remains uncompromised |
| `link_key.pv` | Link-data secrecy, offerer-to-answerer agreement on transcript and key, answerer key confirmation | Peer link keys (`log-link.ts`): an ML-KEM-768 exchange inside the ML-DSA-signed offer and answer, the key bound to the log, both device keys, both nonces, both SDPs and the KEM messages; any number of attempts, with the honest peer and with attacker devices, over an attacker-owned relay. Its negative control confirms without opening the first record. Added 2026-12-14; awaits its first native run |
| `opaque_partition_settlement.pv` | Payload secrecy, exact settlement correspondence and message origin | A blind validator signs a digest of group and ciphertext. Every accepted pair must match a settlement, even before the recipient attempts decryption. The epoch key stays private. |

The branch model's decryption witness requires a trace where the child recipient alone loses its
key after the grant; the lockbox model's one opens a lockbox with no device compromised. The
secrecy proofs require prior compromise of an actual holder of the relevant key to explain its
disclosure.

## Negative controls

Every native run also checks three temporary copies. One grants the parent epoch
to a child-only member. Tamarin must refute
`child_grant_never_leaks_parent_content`. One drops the lockbox suite check
(`LOCKBOX_SUITE_UNSUPPORTED`). Tamarin must refute
`lockbox_sole_post_quantum_suite` while the other lockbox lemmas still hold. The
other omits the settlement digest comparison. ProVerif must refute the `DigestAccepted` correspondence while the
payload secrecy and origin queries remain true. A process error, inconclusive
answer or unrelated refutation fails the control.

## Model fidelity and limits

The models keep distinct role keys and separate parent and child key facts. A model counterexample
alone is not evidence of an exploitable TypeScript implementation defect.

The encryption and signature constructors are ideal primitives. The lockbox
and branch models interpret asymmetric encryption as the sole ML-KEM-768
suite. The signature models assume ideal ML-DSA authentication and domain
separation. `mlkem_secrecy.pv` models a single pure recipient KEM, with no
classical component. It does not prove ML-KEM or ML-DSA computationally secure.

The models do not establish arbitrary epoch induction, padding against traffic analysis, bounded resource use, constant-time
execution, external transport security or refinement of the TypeScript/C/WASM
implementation. Standard vectors, native differential checks, adversarial
properties, TLA+ state checks, Lean certificates and cross-runtime integration
tests provide separate evidence; see [Verification](../../docs/VERIFICATION.md)
and [Post-quantum cryptography](../../docs/POST_QUANTUM_CRYPTOGRAPHY.md).
