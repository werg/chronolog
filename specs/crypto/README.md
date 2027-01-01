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
requires every tool and retains the complete checker output.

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
[`verify-crypto.ts`](../../tools/verify-crypto.ts) and this table.
The runner checks the inventory against every `.spthy` and `.pv` file under
this directory, even in diagnostic mode. Use one obligation per ProVerif
`query` or `weaksecret` declaration, or a `choice` process for observational equivalence.
Extend the parser before introducing additional syntax.

The pinned native tools verified `mlkem_secrecy.pv` and `opaque_partition_settlement.pv` on
2026-12-11, the latter with its negative control. `group_lockbox.spthy` (four lemmas, changed to
the v5 format on 2027-01-01), `hidden_authors.pv`, `sealed_run.pv` (both written 2027-01-01) and
`link_key.pv` await their first native run. The CI log records the results for each revision.

| Model | Verified obligations | Scope |
| --- | --- | --- |
| `group_lockbox.spthy` | Four: epoch-key secrecy, only the committed key opens, sole ML-KEM-768 suite, and a recipient decryption witness | Page-log lockboxes (`chronolog/lockbox/v5`): an epoch is named by the commitment to its key, and suite, log, group, epoch and recipient are bound into the box; any number of devices, epochs and re-seals; a compromised member may build boxes. Keyrings are ordinary recipients (who receives a lockbox is an authority rule). The pseudonym seed is not modelled here |
| `hidden_authors.pv` | Observational equivalence | One write of a hidden-sender epoch, two members with their lockboxes and pseudonym seeds, and an observer who has no epoch key: which of the two wrote stays hidden. Sizes, timing, the submitting connection and the linking of one pseudonym's entries are not modelled |
| `mlkem_secrecy.pv` | Epoch-key secrecy under a pure ideal KEM | The recipient secret remains uncompromised |
| `link_key.pv` | Link-data secrecy, offerer-to-answerer agreement on transcript and key, answerer key confirmation | Peer link keys (`log-link.ts`): an ML-KEM-768 exchange inside the ML-DSA-signed offer and answer, the key bound to the log, both device keys, both nonces, both SDPs and the KEM messages; any number of attempts, with the honest peer and with attacker devices, over an attacker-owned relay. Its negative control confirms without opening the first record |
| `opaque_partition_settlement.pv` | Payload secrecy, exact settlement correspondence and message origin | A blind validator signs a digest of group and ciphertext. Every accepted pair must match a settlement, even before the recipient attempts decryption. The epoch key stays private. |

The lockbox model's decryption witness opens a lockbox with no device compromised. Its secrecy
proof requires prior compromise of an actual holder of the key to explain its disclosure.
| `sealed_run.pv` | Secrecy of input and output, the input as a weak secret, executor-to-checker agreement on key and on work, a box for its own request alone | Sealed run requests (`packages/derivations/src/runs.ts`, [§3](../../docs/PRIVATE_COMPUTE_PHASE1.md#3-formats)): any number of requests to an honest executor, with a dispute before an honest checker, beside lying askers, executors, checkers and service. AES-GCM isn't bound to its key here: the attacker can make one ciphertext that opens to two texts. Units of fuel, sizes and times are not modelled, and a guess can be tried against units that depend on the input. What the request id in an output or an opening adds is not shown, since the key is drawn for one request |

## Negative controls

Every native run also checks temporary copies with one check removed. One drops the lockbox suite
check (`LOCKBOX_SUITE_UNSUPPORTED`). Tamarin must refute `lockbox_sole_post_quantum_suite` while
the other lockbox lemmas still hold. One omits the settlement digest comparison. ProVerif must
refute the `DigestAccepted` correspondence while the payload secrecy and origin queries remain
true. One lets the link answerer confirm without opening the first record. ProVerif must refute
`AnswererConfirms ==> OffererAccepts`. Four are of `sealed_run.pv`: without the salt the input is
no longer safe from guessing and the request no longer fixes the key; without the comparison with
the commitment executor and checker can hold two keys and two works; without the draft id in the box
it opens under another request; with an opening for anybody, secrecy fails. A process error, inconclusive answer or unrelated
refutation fails the control.

## Model fidelity and limits

A model counterexample
alone is not evidence of an exploitable TypeScript implementation defect.

The encryption and signature constructors are ideal primitives. The lockbox
model interprets asymmetric encryption as the sole ML-KEM-768
suite. The signature models assume ideal ML-DSA authentication and domain
separation. `mlkem_secrecy.pv` models a single pure recipient KEM, with no
classical component. It does not prove ML-KEM or ML-DSA computationally secure.

The models do not establish arbitrary epoch induction, padding against traffic analysis, bounded resource use, constant-time
execution, external transport security or refinement of the TypeScript/C/WASM
implementation. Standard vectors, native differential checks, adversarial
properties, TLA+ state checks, Lean certificates and cross-runtime integration
tests provide separate evidence; see [Verification](../../docs/VERIFICATION.md)
and [Post-quantum cryptography](../../docs/POST_QUANTUM_CRYPTOGRAPHY.md).
