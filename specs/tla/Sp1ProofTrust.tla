---- MODULE Sp1ProofTrust ----
\* Bounded safety model for SP1 WASI process proof trust, mid-log VK authority revocation
\* and entry withdrawal, proof-carrying Mode B compilation (`wasi-sp1-compiler`), and
\* multi-quantum continuation chain continuity (`wasi-sp1-aggregator` / `CHCH`).
\*
\* A Mode B verifying key `v` is authorized iff EITHER:
\*   1. Some currently non-revoked decider `s \in deciders` holds a non-withdrawn on-log
\*      VK attestation `<<s, v>> \in att \ withdrawn`, OR
\*   2. A verified compile proof attests `v \in compiled` AND a verified ELF-to-VK binding
\*      binds `v \in bound` (independent of `deciders`).
\*
\* Revoking a decider or withdrawing an attestation entry invalidates live adoption and any
\* stale cold-replica check unless another active decider attestation or `compiled /\ bound`
\* backs the VK. Quantum chain extensions must preserve strictly consecutive step indices,
\* unbroken `(ramRoot, ckptRoot)` continuity, and trusted step VKs; tampered extensions are
\* refused.
EXTENDS Naturals, FiniteSets

CONSTANTS Signers, Vks

VARIABLES deciders, att, withdrawn, compiled, bound, adopted, coldAccepted,
          chainLen, ramRoot, ckptRoot, stepTrusted

vars == <<deciders, att, withdrawn, compiled, bound, adopted, coldAccepted,
          chainLen, ramRoot, ckptRoot, stepTrusted>>

HasActiveAttestationAt(v, decs, wd) ==
  \E s \in decs : <<s, v>> \in att /\ <<s, v>> \notin wd

HasActiveAttestation(v) ==
  HasActiveAttestationAt(v, deciders, withdrawn)

CompileBound(v) ==
  v \in compiled /\ v \in bound

AuthorizedAt(v, decs, wd) ==
  HasActiveAttestationAt(v, decs, wd) \/ CompileBound(v)

Authorized(v) ==
  AuthorizedAt(v, deciders, withdrawn)

Init ==
  /\ deciders = Signers
  /\ att = {}
  /\ withdrawn = {}
  /\ compiled = {}
  /\ bound = {}
  /\ adopted = {}
  /\ coldAccepted = {}
  /\ chainLen = 0
  /\ ramRoot = 0
  /\ ckptRoot = 0
  /\ stepTrusted = TRUE

\* A current decider signs and publishes an on-log ML-DSA-65 VK attestation.
\* Bounded to at most 2 distinct `(signer, vk)` attestations to keep model checking compact
\* while still exercising 1-of-2, 2-of-2, and multi-VK combinations.
AttestVk(s, v) ==
  /\ s \in deciders
  /\ v \in Vks
  /\ <<s, v>> \notin att
  /\ Cardinality(att) < 2
  /\ att' = att \cup {<<s, v>>}
  /\ UNCHANGED <<deciders, withdrawn, compiled, bound, adopted, coldAccepted,
                 chainLen, ramRoot, ckptRoot, stepTrusted>>

\* Log authority withdraws a previously published VK attestation entry.
\* Live adoption re-evaluates against the updated authority state and prior cold checks clear.
WithdrawAttestation(s, v) ==
  /\ <<s, v>> \in att
  /\ <<s, v>> \notin withdrawn
  /\ withdrawn' = withdrawn \cup {<<s, v>>}
  /\ adopted' = {u \in adopted : AuthorizedAt(u, deciders, withdrawn')}
  /\ coldAccepted' = {}
  /\ UNCHANGED <<deciders, att, compiled, bound, chainLen, ramRoot, ckptRoot, stepTrusted>>

\* Log authority revokes `s`'s `decide` capability mid-log.
\* Live adoption re-evaluates against the updated decider set and prior cold checks clear.
RevokeDecider(s) ==
  /\ s \in deciders
  /\ deciders' = deciders \ {s}
  /\ adopted' = {u \in adopted : AuthorizedAt(u, deciders', withdrawn)}
  /\ coldAccepted' = {}
  /\ UNCHANGED <<att, withdrawn, compiled, bound, chainLen, ramRoot, ckptRoot, stepTrusted>>

\* Publish a verified proof-carrying Mode B compile proof (`wasi-sp1-compiler`) for `v`.
PublishCompileProof(v) ==
  /\ v \in Vks
  /\ v \notin compiled
  /\ Cardinality(compiled) < 1
  /\ compiled' = compiled \cup {v}
  /\ UNCHANGED <<deciders, att, withdrawn, bound, adopted, coldAccepted,
                 chainLen, ramRoot, ckptRoot, stepTrusted>>

\* Register a trusted ELF-to-VK binding (`stampedElfSha256 -> vkHash`) for `v`.
\* May occur independently of `PublishCompileProof` (including for a mismatched VK) so the
\* model exhaustively verifies that neither `compiled` nor `bound` alone authorizes Mode B.
BindElfToVk(v) ==
  /\ v \in Vks
  /\ v \notin bound
  /\ Cardinality(bound) < 1
  /\ bound' = bound \cup {v}
  /\ UNCHANGED <<deciders, att, withdrawn, compiled, adopted, coldAccepted,
                 chainLen, ramRoot, ckptRoot, stepTrusted>>

\* Adopt Mode B verifying key `v` iff authorized by an active decider or `compiled /\ bound`.
AdoptModeB(v) ==
  /\ v \in Vks
  /\ v \notin adopted
  /\ Authorized(v)
  /\ adopted' = adopted \cup {v}
  /\ UNCHANGED <<deciders, att, withdrawn, compiled, bound, coldAccepted,
                 chainLen, ramRoot, ckptRoot, stepTrusted>>

\* Extend the recursive quantum continuation chain by one valid consecutive step whose
\* step VK is trusted and whose `(prevRam, prevCkpt)` links unbroken to `(ramRoot, ckptRoot)`.
ExtendChainValid(v) ==
  /\ chainLen < 3
  /\ v \in Vks
  /\ Authorized(v)
  /\ chainLen' = chainLen + 1
  /\ ramRoot' = ramRoot + 1
  /\ ckptRoot' = ckptRoot + 1
  /\ stepTrusted' = (stepTrusted /\ Authorized(v))
  /\ UNCHANGED <<deciders, att, withdrawn, compiled, bound, adopted, coldAccepted>>

\* Adversarial attempt to extend the chain with a non-consecutive step index, broken
\* `(ramRoot, ckptRoot)` link, or untrusted step VK: must be rejected with no chain mutation.
ExtendChainTampered(v, fault) ==
  /\ chainLen < 3
  /\ v \in Vks
  /\ fault \in {"bad_step", "bad_ram", "bad_ckpt", "untrusted_vk"}
  /\ (fault = "untrusted_vk" => ~Authorized(v))
  /\ UNCHANGED vars

\* A cold replica joins and evaluates every VK against the current authority state.
ColdReplicaCheck ==
  /\ coldAccepted' = {v \in Vks : Authorized(v)}
  /\ UNCHANGED <<deciders, att, withdrawn, compiled, bound, adopted,
                 chainLen, ramRoot, ckptRoot, stepTrusted>>

Next ==
  \/ \E s \in Signers, v \in Vks : AttestVk(s, v) \/ WithdrawAttestation(s, v)
  \/ \E s \in Signers : RevokeDecider(s)
  \/ \E v \in Vks : PublishCompileProof(v) \/ BindElfToVk(v) \/ AdoptModeB(v) \/ ExtendChainValid(v)
  \/ \E v \in Vks, fault \in {"bad_step", "bad_ram", "bad_ckpt", "untrusted_vk"} :
       ExtendChainTampered(v, fault)
  \/ ColdReplicaCheck

TypeOK ==
  /\ deciders \subseteq Signers
  /\ att \subseteq (Signers \X Vks)
  /\ withdrawn \subseteq att
  /\ compiled \subseteq Vks
  /\ bound \subseteq Vks
  /\ adopted \subseteq Vks
  /\ coldAccepted \subseteq Vks
  /\ chainLen \in 0..3
  /\ ramRoot \in 0..3
  /\ ckptRoot \in 0..3
  /\ stepTrusted \in BOOLEAN

\* Safety 1: every adopted Mode B VK is backed by a non-revoked, non-withdrawn decider
\* attestation OR by `compiled /\ bound`.
NoUnauthorizedAdoption ==
  \A v \in adopted : Authorized(v)

\* Safety 2: any cold replica evaluating at the current authority state rejects every VK
\* whose only attestations are from revoked deciders or withdrawn entries (unless `compiled /\ bound`).
RevocationTakesEffect ==
  \A v \in Vks : (~HasActiveAttestation(v) /\ ~CompileBound(v)) => v \notin coldAccepted

\* Safety 3: every accepted chain has strictly consecutive steps with unbroken
\* `(ramRoot, ckptRoot)` continuity and all step VKs trusted.
ChainContinuitySoundness ==
  /\ chainLen \in 0..3
  /\ ramRoot = chainLen
  /\ ckptRoot = chainLen
  /\ stepTrusted = TRUE
====
