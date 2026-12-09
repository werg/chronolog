# Symbolic cryptographic verification

Run all six models with the native checkers:

```sh
pnpm verify:crypto --require-tools
```

The command requires every tool by default. A missing executable, timeout,
nonzero exit, failed Tamarin wellformedness check, falsified lemma, inconclusive
query or missing proof result fails the run. Both checkers can exit successfully
after finding an attack, so the runner checks their actual results. Tamarin runs
with `--quit-on-warning`. ProVerif's search warnings are not verdicts: the final
`RESULT` must prove the query or equivalence true.

`pnpm verify:crypto --allow-missing-tools` is an explicit partial diagnostic. It
prints `INCOMPLETE` if any tool is missing and is unsuitable for a verification
gate. The [native CI job](../../.github/workflows/crypto-verification.yml) always
requires every tool and retains the complete checker output. The runner's unit
tests exercise zero-exit counterexamples, inconclusive and missing results,
warnings on stdout and stderr, checker failure and absent tools.

## Pinned tool installation

The Linux x86-64 installer requires `curl`, `tar`, `unzip`, `make` and a C
compiler. It downloads official archives and verifies their SHA-256 digests
before extracting or building them:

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

## Executed results

On 2026-12-03, the pinned native tools verified all **nine Tamarin lemmas** and
all **three ProVerif obligations**. All Tamarin wellformedness checks passed.

| Model | Verified obligations | Scope |
| --- | --- | --- |
| `key_chain_and_groups.spthy` | Five: removal secrecy, from-join secrecy, mandatory ML-KEM-768, two decryption witnesses | Initial epoch, linked removal rotation and unlinked newcomer admission; registered devices and rule instances are unbounded, but epoch labels are abstract fixed cases |
| `treekem_epochs.spthy` | Two: epoch secrecy and a recipient decryption witness | One abstract updater/sibling path-secret distribution, using ideal ML-KEM-768 boxes |
| `branch_scope_isolation.spthy` | Two: parent-content secrecy and child-epoch decryption witness | Distinct parent-member and child-only key roles; compromising child-only members does not reveal parent content while parent members remain uncompromised |
| `anonymous_envelopes.pv` | Observational equivalence | One padded envelope, two possible authors and an honest-but-curious observer without the epoch key; the content the envelope declares in clear is the same in both worlds (it is what the observer learns) |
| `key_exposure.pv` | Authenticated exposure-event correspondence | Acceptance implies an issued notice with the same scope/recipient or compromise of that epoch key |
| `mlkem_secrecy.pv` | Epoch-key secrecy under a pure ideal KEM | The recipient secret remains uncompromised |
| `group_recipient.pv` | Group-box recipient binding & secrecy | Private group row-level boxes stay secret from non-recipients |
| `opaque_partition_settlement.pv` | Blind-host opaque group-partition settlement secrecy & binding | Blind validators settle `{ kind: 'group', group }` using envelope field-7 group headers and opaque digests without learning plaintext payloads or topic names, while binding accepted digests to the exact scope |

Selected native output:

```text
removed_device_can_decrypt_old_epoch (exists-trace): verified (8 steps)
newcomer_can_decrypt_join_epoch (exists-trace): verified (9 steps)
post_revocation_forward_secrecy (all-traces): verified (8 steps)
from_join_backward_secrecy (all-traces): verified (10 steps)
sole_post_quantum_suite (all-traces): verified (2 steps)
treekem_epoch_secrecy (all-traces): verified (9 steps)
recipient_can_decrypt_tree_epoch (exists-trace): verified (8 steps)
child_member_can_decrypt_child_epoch (exists-trace): verified (9 steps)
child_grant_never_leaks_parent_content (all-traces): verified (6 steps)
RESULT Observational equivalence is true.
RESULT event(Accepted(log_1,group_1,epoch_1,recipient_2)) ==> event(Issued(log_1,group_1,epoch_1,recipient_2)) || event(Compromised(epoch_1)) is true.
RESULT not attacker(epochkey[]) is true.
[verify:crypto] COMPLETE: 6 proof files verified; 0 skipped; 0 failed.
```

The four existential decryption witnesses prevent an unusable protocol from
passing secrecy checks merely because no successful grant or decryption can
occur. In particular, a removed member can decrypt its old epoch and a newcomer
can decrypt its own join epoch; the secrecy claims concern the other epochs.

Native negative controls were also executed against temporary mutated copies:

| Deliberate mutation | Observed result |
| --- | --- |
| Also disclose the recipient secret in `mlkem_secrecy.pv` | ProVerif: `RESULT not attacker(epochkey[]) is false.` |
| Add a box for the removed member to `RotateRemove` | Tamarin refutes `post_revocation_forward_secrecy` with an eight-step trace |
| Seal the parent epoch key to the child-only member in `BranchChildGrant` | Tamarin refutes `child_grant_never_leaks_parent_content` with a seven-step trace |

Those mutation runs are evidence from the recorded review, separate from the
six positive models executed by the normal gate. The runner tests ensure that
the corresponding failed verdicts cannot be reported as successful proofs.

## Model fidelity and limits

Earlier model revisions allowed device-role aliases or selected encryption and
compromise keys from a generic pool. They also associated a join with a group
name without binding it to the actual predecessor key. Native checking exposed
false secrecy claims under those abstractions. The current models preserve
distinct role keys, retain the actual administrator during rotation, bind the
from-join claim to its predecessor and use separate parent/child key facts.
These are corrections to the symbolic model; a model counterexample alone is
not evidence of an exploitable TypeScript implementation defect.

The encryption and signature constructors are ideal primitives. The key-group,
TreeKEM and branch models interpret asymmetric encryption as the sole ML-KEM-768
suite. The signature models assume ideal ML-DSA authentication and domain
separation. `mlkem_secrecy.pv` models a single pure recipient KEM, with no
classical component. It does not prove ML-KEM or ML-DSA computationally secure.
The recorded earlier native output below predates the pure-KEM cutover; the
current gate must be rerun before claiming qualification of this revision.

The exposure model permits a legitimate epoch-key holder to issue a notice. It
does not prove that a box was delivered, that a recipient decrypted it, that a
receipt cannot be deleted, or that rotation will eventually happen. The
implementation must derive the mailbox verifier and epoch commitment from the
same key and check that relationship before using an epoch.

The models do not establish full TreeKEM topology correctness, arbitrary epoch
induction, padding against traffic analysis, bounded resource use, constant-time
execution, external transport security or refinement of the TypeScript/C/WASM
implementation. Standard vectors, native differential checks, adversarial
properties, TLA+ state checks, Lean certificates and cross-runtime integration
tests provide separate evidence; see [Verification](../../docs/VERIFICATION.md)
and [Post-quantum cryptography](../../docs/POST_QUANTUM_CRYPTOGRAPHY.md).
