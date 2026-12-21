# Sovereign domains: per-domain ordering, finality, privacy and authority, declared in the log

Status: design approved, 2026-12-14. Branch `feat/ledger-cr1-cr8`, on Chronolog main `a20f857a`
plus the CR-1 deletion. Nothing here is implemented yet.

## Why

Under v2 a log defined its own admission and consensus rules as pinned programs. Main's page logs
(v3) gained a much better core: `LogSession`, `DomainFoldEngine`, authored order and anchor
finality without a notary. But they hard-wired four things the log used to choose for itself:

| Concern | Main today | Where |
| --- | --- | --- |
| Order | Every domain folds in authored order `(authorTime, factId)` | `compareAuthored`, `DomainFoldEngine` |
| Finality | Fixed TypeScript (`decideDomain`) evaluating one of the static genesis policies `none`, notary, owners/admins, committee | `log-anchors.ts`, `DomainLogGenesis.settlement`, `DomainSpec.settlement` |
| Admission | Fixed Datalog engine with two presets (`attestedAdmission`, `openAdmission`) chosen in the genesis | `datalog/presets.ts`, `datalog-authority.ts` |
| Proofs | One hard-coded verifier (`SEQUENCE_VERIFIER_CAS_REF`) | `sequence-proof-artifact.ts`, `log-observations.ts` |
| Privacy | Per-domain content label (public or key group), but metadata hiding (`trustAxes.metadata`) and data-path hardening are log-wide and frozen in the genesis | `DomainSpec.label`, `TrustAxesConfig` |

This design restores self-sovereignty on the v3 architecture without reviving v2. The log states,
in its own authority domain, how each domain is ordered, what makes it final, who may write, which
interpreters and proof verifiers it trusts, and what each domain exposes. On-log governance can
rotate each of these at a cut. Native code may only *speed up* a pinned program it is proven
equivalent to (a jet). It never adds a second semantics.

## Principles

1. **One mechanism per concern.** Each concern has one declaration (an authority relation), one
   evaluation path (a pinned program, possibly jetted) and one answer (`factStatus`, `whenFinal`,
   `queryFinal` and `AcceptancePolicy` all read the same decision).
2. **Declared in the log, rotatable at a cut.** The genesis only seeds the first values. Changes are
   authority facts, and they take effect for evidence about times after the authority domain's
   final cut that includes them (see [Rotation](#7-governance-rotation)).
3. **Evidence producers are untrusted.** Malachite committees, sequencers, anchor signers, provers
   and the log service produce bytes. The log verifies them deterministically. Nobody is believed
   because of who they are; only signatures and checks the log's own programs perform count.
4. **No waits, no per-write cost.** Writes apply locally at once. Verifiers run per evidence item or
   cut evaluation, never per write. Programs load lazily and only for the domains that bind them.
5. **The runtime keeps the invariants no program may break:**
   - the final cut never moves back;
   - a refused fact stays refused;
   - an accepted fact stays accepted;
   - each verifier call is fuel-bounded, memory-bounded and evidence-size-capped;
   - a verifier decides only about facts the replica holds.

## 1. The domain declaration

Today a domain is a `DomainSpec` frozen in the genesis: `{ domain, label, isDefaultDomain, topics,
settlement? }`. It becomes the *initial value* of a domain record that lives in the authority
domain:

```ts
interface DomainRecord {
  readonly domain: string
  readonly topics: readonly string[]
  readonly lane: OrderingLane                // §2
  readonly finality: VerifierBinding         // §3
  readonly privacy: DomainPrivacy            // §6
  readonly uses: readonly string[]           // §4: the registry names the domain uses (default: every standard name)
}
```

New authority relations, each needing `govern` (docs/AUTHORITY_MODEL.md §2.3) and each sealable
(like `bind`) so a log can freeze a choice for good:

| Relation | Sets | Seal action |
| --- | --- | --- |
| `domain_lane` | `{ domain, lane }` | `lane` |
| `domain_finality` | `{ domain, verifier: VerifierBinding }` | `finality` |
| `domain_privacy` | `{ domain, privacy: DomainPrivacy }` | `privacy` |
| `domain_uses` | `{ domain, uses: registry names }` (§4) | `uses` |
| `registry_entry` | `{ registry: 'interpreter' \| 'proof' \| 'finality' \| 'rules' \| 'hook', name, ref, profile, body? }` | `registry:<name>` |
| `authority_rules` | `{ rules: cas ref, source?, hooks? }` (§5) | `authority_rules` |

The genesis keeps only what must exist before the first authority fact:
- the creator;
- the initial domain records;
- the initial authority rule set (§5, a CAS ref);
- the authority domain's own finality verifier binding.

`DomainLogGenesis.settlement`, `admissionPreset` and `trustAxes` are removed. Their values become
initial domain records and the initial rule set. This is a breaking change, and it is intended.

## 2. Ordering lanes

A domain declares one lane.

### `authored-order` (today)

The domain folds in `(authorTime, factId)`. Finality is a final cut `F` in author time: every fact
with `t <= F` is decided (accepted or refused as `late`), and the fold of that prefix never changes.
Above `F` the fold is provisional and eventually consistent. This is today's behaviour, bounded by
anchor windows. Nothing changes for existing apps except that the policy is now a verifier binding.

### `settled-sequence`

Order is decided by evidence: a sequencer's signed batch, or a BFT certificate (Malachite
`SettlementQC`) that orders a batch of fact ids at a height. The settled prefix is the concatenation
of certified batches, heights `1..H`. Its order is the certificate's order, not author time.

- **No rewinds below `H`.** The engine keeps a base fold at `H`, which is also what a checkpoint
  records (`throughHeight`). A new certificate only extends it. The runtime refuses a certificate
  that would reorder or drop anything at or below `H`, whatever the verifier says (invariant 5).
- **Local writes apply at once.** A device folds its own and other held but unsequenced facts as a
  speculative tail on top of the base, in authored order. When a batch settles, the tail is
  re-folded on the new base. If the settled order differs from what the device showed, the change
  comes back as an ordinary revision (`onChange`, `LogRevision`). The app shows it; nothing waits.
  This is the same "provisional above the cut" model as `authored-order`. Only the base advances by
  height instead of by time.
- **Author time still matters.** It bounds what a sequencer may include: a fact authored more than
  the declared window before the batch time is refused (`late`), as today. That keeps a sequencer
  from inserting a grossly backdated fact. The verifier program decides this, given the batch time
  and the facts' shown times (§6 covers hidden times).
- **Refusal.** A fact a certified batch excludes is not thereby refused. It stays pending until the
  window rule above refuses it, or a later batch includes it.
- **Batch atomicity is per fact, as today.** A batch is an order, not a transaction. Reducers see
  facts one at a time in the settled order. A multi-resource transaction (the ledger's spec 03
  transaction model) is *one fact* with several parts: its atomicity comes from the fact, which
  every lane already folds all-or-nothing, not from sequencer batches. Batch-atomic folding (spec 00
  `VerifiedSettlementBatch`) is deferred.

The engine change is contained. `DomainFoldEngine` already folds a given ordered list of facts into
a base. The lane only decides *which list*: authored order above the time cut, or certified order up
to `H` and then the authored-order tail. `compareAuthored` stays the tail order on both lanes.

## 3. Finality verifiers

### Interface

A finality verifier is a pinned CAS program: wasm, metered and deterministic, run in the same
sandbox profile as reducers (no floats, no host imports beyond the read-only CAS getter, fuel and
memory limits). It has one entry point with an incremental state, so that work is per evidence item:

```
verifyFinality(verifierState, evidence, proposal) -> { verifierState', decision }
```

- `verifierState`: the verifier's own accumulated state for the domain, as a CAS-rooted value; for
  example, an anchor book (signer chains), a QC chain, an open challenge set. The runtime stores it
  per domain and caches it. It is part of what a checkpoint records.
- `evidence`: one item, capped in bytes, typed by the verifier itself. Examples: an anchor statement,
  a Malachite `SettlementQC` (binary CBOR), a sequencer batch signature, a fraud proof, an external
  Merkle inclusion against a committed root, a zk validity receipt. The registry (§4) supplies proof
  verifiers that a finality verifier may call.
- `proposal`: what the runtime asks it to decide, drawn from held facts only:
  - `authored-order`: the held facts' `(id, shownTime | null)` above the current cut, and the
    signer or committee context the authority domain fixes at those times (today's segments);
  - `settled-sequence`: the candidate batch (its fact ids) at height `H + 1`.
- `decision`:
  - `authored-order`: `{ finalThroughMs, accepted: ids, refused: ids }`;
  - `settled-sequence`: `{ height, order: ids, refused: ids }`.

The runtime applies a decision only if it keeps every invariant in Principle 5:
- the cut is monotone;
- no decided fact changes;
- decisions name only held facts;
- the call stayed within fuel and evidence caps.

A violating decision is dropped and reported (`FINALITY_VERIFIER_VIOLATION`). It never reaches state.
A verifier that runs out of fuel decides nothing for that item. The domain simply does not advance
on that evidence.

### Standard verifiers

The built-in policies become standard verifier programs behind the same interface, compiled from one
Rust crate (`rust/finality-verifiers`) with the pinned toolchain and recorded in a manifest of
source and artifact hashes (`--check`/`--update`), like `nanoda-lean4.wasm`:

| Program | Replaces | Evidence |
| --- | --- | --- |
| `chronolog/finality/none` | `'none'` | none (nothing is ever final) |
| `chronolog/finality/anchor-quorum` | notary, owners/admins, committee, weighted committee (`decideDomain`) | anchor statements; signer sets and their weights come from the authority context |
| `chronolog/finality/bft-qc` | Malachite committees | `SettlementQC` (2f + 1 weighted precommits over the batch hash) |
| `chronolog/finality/crash-quorum` | Raft committees (one organization's servers) | node-signed commits: each node signs `(height, batch digest)` it commits; a batch is accepted with a majority of the named nodes |
| `chronolog/finality/sequencer` | a single sequencer | signed batches |
| `chronolog/finality/optimistic` | none | batches plus a challenge window; fraud proofs via a proof verifier |

`DEFAULT_SETTLEMENT` becomes `anchor-quorum` with owners and admins, a majority, and the same
windows. `notaryPolicy` and `committeePolicy` stay as *constructors* of verifier bindings, so the
app-facing API keeps its shape.

### `bft-qc` or `crash-quorum`

Both order batches for the `settled-sequence` lane from a small named committee, and both producers
run from the same reactor wasm (`protocols/`, Malachite and raft-rs), loaded lazily only on member
devices. No extra bundle is added.

| | `bft-qc` (Malachite) | `crash-quorum` (Raft) |
| --- | --- | --- |
| Nodes for `f` faults | `3f + 1` | `2f + 1` |
| Rounds to commit | propose, prevote, precommit | one fewer: append, then commit on a majority ack |
| Safety holds if | at most `f` nodes are Byzantine | no node lies; nodes may only crash |
| Misbehaviour | two conflicting precommits from one node prove equivocation | two conflicting signed commits `(H, digest)` from one node prove misbehaviour, recorded as evidence like anchor equivocations |

`crash-quorum` suits a domain run by a few servers of one organization, where a Byzantine fault is
out of scope but crash tolerance and a cheaper round matter. `bft-qc` suits mutually distrusting
operators. Raft's read path (ReadIndex) is not used, because reads come from the log. Each node
signs the batches it commits, so a Raft commit becomes verifiable evidence; v2's unsigned commits
were not.

### Jets

Every fast path goes through the kernel `JetRegistry` (`packages/kernel/src/contracts.ts`,
`chronolog-jet-manifest/v1`). There is no second mechanism. A jet is registered under
`(programHash, profileId)` of the standard verifier program it accelerates:
- `decideDomain` is the `anchor-quorum` verifier's jet, with a `host-js` abi;
- weighted and `bft-qc` signature-batch jets register the same way, if they are needed.

The runtime asks the registry by the binding's program hash. An unregistered or quarantined
program always runs in the sandbox. Equivalence is shown three ways:
- a differential property test over random statement books, held-fact sets, segments and late
  injections (pinned program against jet, decision for decision);
- a mutation the differential must kill;
- in production, the registry's deterministic audit sampling (`auditSampleRate`), which runs the
  pinned program beside the jet and quarantines a jet on divergence (`jetDiagnostics`).

The authority fold runs the incremental Datalog engine with no jet. A measured Rust jet lost to it
on every incremental case (docs/PERFORMANCE.md) and is deleted.

### Malachite and Raft

Malachite and Raft both stay. Raft runs exactly like the Malachite driver below, for domains bound to `crash-quorum`, each node signing its commits.

Malachite stays as agreed. The `LogSession` committee driver runs the step machine, the durable
journal and the WASI transport, lazily imported only for domains whose binding is `bft-qc` *and*
whose local device is a committee member. It produces `SettlementQC`s as ordinary evidence and
publishes them like anchor statements. Every replica, members included, accepts them only through
the `bft-qc` verifier.

### One finality answer

`factStatus`, `whenFinal`, `queryFinal`, `op.finalized()`, `LogEvent.final`, read evidence
(`view.evidenceForDomain()`, `view.isSettled()`) and `AcceptancePolicy` all read the runtime's
per-domain decision record (cut, decided ids, verifier binding and state root). The evidence
framework's "finality" source is a claim *about that record*. It is not re-derived.

## 4. Registries declared in the log

Two registries live in the authority domain as `registry_entry` facts: `name -> { ref, profile }`.
- **Interpreter registry.** Program runtimes a binding may name: QuickJS (the default), `crl-interpreter.wasm`
  (from `crates/crl-interpreter`) and any later one. A topic's `bind` or `rebind` names an
  interpreter by registry name (default `quickjs`), which its domain must list. The fold resolves
  the name at the fact's position and pins the binding to that ref (`BindRegister.interpreter`,
  `interpreterRef`), so a later rotation of the entry moves no binding. The ref is part of the
  program hash (`bindingProgramHash`, `chronolog/bind/v2`): changing only the interpreter is a
  program change, which takes a `rebind` and moves the revision. The identical-`bind` and no-op
  `rebind` checks compare the hash under the resolved ref. A bind of a bound topic is refused as
  existing (`AUTHORITY_BIND_EXISTS`), and a stale rebind as stale (`AUTHORITY_REBIND_STALE`), before
  the interpreter name is checked. This client runs only the QuickJS build it embeds
  (`QUICKJS_INTERPRETER_REF`, the ref of `DEFAULT_RUNTIME_MANIFEST.js`, profile
  `reducer-sandbox/v1`). A binding pinned to any other ref has its writes and reads refused as
  `vm:module_rejected`, on every replica of this build. This replaces the deleted v2
  `interpretation-program.ts` and `interpretation-host.ts`.
- **Proof-verifier registry.** Pinned proof verifiers by profile. The pinned sequence verifier
  (`SEQUENCE_VERIFIER_CAS_REF`) is the first entry, and the Lean/nanoda checker is another.
  Observations, page-proof certificates, finality verifiers (zk validity, fraud proofs) and the
  evidence framework call a verifier only through the registry.

The registries are keyed by name, and each entry keeps its kind (`interpreter`, `proof`,
`finality`, `rules`, `hook`) for the log's whole life. The genesis seeds every log's registry with
the standard entries (`STANDARD_REGISTRY` in `program-registry.ts`), at the genesis position and in
the committed registers like any other entry:
- `anchor-quorum` (finality);
- `risc0-sequence` (proof, `SEQUENCE_VERIFIER_CAS_REF`);
- `lean-kernel` (proof, the nanoda checker's `NANODA_VERIFIER_REF`);
- `quickjs` (interpreter, `QUICKJS_INTERPRETER_REF`).

There is no implicit fallback: `registryAt(registers, name, position)` answers only what the
registry holds at that position. A `registry_entry` fact rotates an entry for the facts authored
after it.

Every domain lists the names it uses (`uses`, seeded by the genesis and rotated by
`domain_uses`), so a replica loads only those programs. `createLog` defaults the list to every
standard name, ascending (`STANDARD_USES`), and the authority domain uses that list. A new entry is
unlisted until a `domain_uses` fact lists it. The fold refuses three kinds of name:
- a name the registry lacks, or one of another kind (`REGISTRY_NAME_UNKNOWN`);
- a name the domain does not list (`REGISTRY_NAME_UNLISTED`);
- a `uses` list that drops the domain's finality verifier (`REGISTRY_NAME_UNLISTED`).

A genesis binding must name a standard `finality` entry, because the log's own entries come after
its genesis.

A finality binding names its verifier by registry name. The name resolves where the binding's
segment starts, so a later rotation of the entry never changes an existing segment's program. A
domain moves to the rotated build only by binding again. Evidence produced under the old entry
therefore keeps verifying with the old ref, which stays named in the record of the cut it decided
(§7).

The session takes a program's body from one of three places:
- inline in its registry entry;
- this device's CAS;
- the host's content fetch. A peer CAS fetch of program bodies is still to come.

The runtime checks the bytes against the ref before it compiles them. A body that cannot be had,
or does not hash to its ref, is reported as `FINALITY_PROGRAM_UNAVAILABLE`, and that segment
decides nothing. No write waits on it.

Seals only accumulate. `registry:<name>` on `authority` freezes an entry, `uses` on a domain its
list, and `finality` on a domain its binding.

## 5. Programmable authority

The authority domain keeps its Datalog engine and analyzer, but the rule set becomes data:
- `authority_rules` binds a CAS-pinned rule set; a set other than the standard one carries its
  source inline;
- every page starts under the one standard rule set (`STANDARD_AUTHORITY_RULES`,
  docs/AUTHORITY_MODEL.md §2.6); open, signed-in and invitation-only pages differ in their genesis
  grants, not their rules;
- a log can bind its own rule set, which must pass the same analyzer the standard set passes
  (syntax, safety, stratified negation, bounded recursion, the ingress profile, the runtime input
  arities and the required outputs `subject_cap/4` and `group_closure/3`). A rule set the analyzer
  refuses, or under which no one would govern the page, is refused as a fact. Seals, dominance and
  the creator's ownership are the runtime's to keep, whatever the set derives.

Optional pinned hooks, each a WebAssembly body carried inline in the `authority_rules` fact,
compiled under the pinned float-free profile and metered by instruction count:
- `authorize(registers, fact) -> allow | deny`: runs after the rules allow, never instead of them;
- `post(registersBefore, registersAfter, fact) -> ok | refuse`: post-conditions on authority state.

Running out of instructions, trapping or answering anything but 1 refuses the fact
(`AUTHORITY_HOOK_REFUSED`) on every replica alike.

Hooks can only narrow what the rules allow. The fold of the authority domain itself stays in
TypeScript Datalog on the incremental engine (§3 explains why it has no jet).

The rule set's own rotation is governed by the rules in force at the rotating fact's position. A
log can seal `authority_rules` to freeze its constitution.

## 6. Privacy per domain

`DomainPrivacy` collects what is log-wide or scattered today into one record per domain:

```ts
interface DomainPrivacy {
  readonly content: 'public' | { readonly group: string }  // today's DomainSpec.label
  readonly authorTime: 'shown' | 'sealed'                   // today's log-wide trustAxes.metadata
  readonly author: 'shown' | 'pseudonym'                    // today's hidden-sender pseudonyms, log-wide
  readonly hostView: 'store-and-relay' | 'opaque'           // today's trustAxes.dataPath
  readonly disclosure: { readonly exports: 'none' | 'consented' | 'public' }  // page observations
}
```

Main today:
- `DomainSpec.label` already makes content per domain: `'public'` or a key-group label with
  ML-KEM-768 lockboxes.
- `trustAxes.metadata = 'hardened'` hides author times (negentropy items carry time 0; envelopes
  seal the inner time) and enables pseudonymous senders. It is log-wide, frozen in the genesis, and
  can only be hardened further locally.
- `dataPath` is log-wide as well.
- Exports and consent live in the page outbox program.

The design moves each of these into `DomainPrivacy`, one field per concern. It removes `trustAxes`
from the genesis and keeps no second switch.

### What each party sees

| | Host / relays | Anchor signers, sequencer, committee | Readers (key holders) |
| --- | --- | --- | --- |
| Public, time shown | fact, author, time | same | same |
| Group, time shown | envelope, author or pseudonym, time | envelope id, time | inner fact |
| Group, time sealed | envelope, pseudonym, no time | envelope id only (lists `null`) | inner fact and time |

### Ordering and finality with hidden times

- **`authored-order`, time sealed.** Blind signers list envelope ids with `null` times, as today.
  Readers decrypt and decide with the real time: a listing counts for the fact's window when the
  statement's `atMs <= t + slack`. Readers who hold the key all reach the same decision; blind
  replicas cannot decide private facts and do not need to. The backdating window still binds, since
  the author signs the time inside the envelope and readers check it. The cost is that a blind
  signer cannot refuse a backdated fact by itself; its listing time is the bound.
- **`settled-sequence`, time sealed.** The sequencer orders opaque envelopes. The window rule is
  evaluated by readers against the batch time. A batch that includes a fact whose sealed time is
  outside the window does not reorder anything: the fact is refused at its position by every
  reader. Non-readers see an opaque refusal-free order, which is correct for what they can know.
- **Pseudonymous authors.** Anchors, rate limits and admission checks that need the principal run
  over the pseudonym's registered epoch commitment, as today's hidden-sender scheme does.

### Changing privacy

A privacy change applies to facts authored after the governance cut. It never applies retroactively:
- **public → group:** future facts are sealed. Past facts stay public; they were already
  disclosed.
- **group → public:** future facts are public. Past facts stay sealed unless someone discloses them
  explicitly with an export or observation under the domain's disclosure rule. No automatic
  re-publication happens.
- **group A → group B, or member removal:** a new epoch (today's rotation and rewrap). Old epochs
  stay readable to their holders, and the next epoch excludes removed members.
- **time shown → sealed:** future facts only. The time of already-shown facts is public history.
- **sealed → shown:** future facts only.

The authority fact carrying the change is itself public (the authority domain is public), so the
existence of a privacy change is never hidden.

## 7. Governance rotation

Every declaration in §§1–6 can rotate. The rule generalizes today's signer segments, where an
application domain's signer sets come from the authority domain's final cut:
- A rotation fact at author time `r` in the authority domain takes effect for the domain from
  `from = r + 1` (for `authored-order`), or from the next height after the batch that settles the
  rotation's authority cut (for `settled-sequence`).
- A segment is known only once the authority domain is final through it (`signersKnownThrough`
  today). A domain's cut never passes the authority domain's final cut (`ceiling` today). So no
  replica can apply a rotation another replica has not decided yet.
- Evidence about times in a segment is judged by that segment's verifier. A statement covering facts
  on both sides of `from` is split by fact time; each side is judged by its own verifier and state.
- The per-domain decision record lists, for each segment, the verifier ref and its state root. That
  record is what checkpoints, finality certificates and offline verifiers carry.
- The authority domain's own finality is self-determined, as today (`selfDetermined`): a rotation of
  its verifier applies only after every earlier authority fact is final.

## 8. Offline and checkpoint verifiers

- **Finality certificate (CBOR, offline).** It carries:
  - the genesis;
  - the authority facts that fix each segment's binding;
  - the verifier programs' CAS bytes, or refs into a bundled CAS;
  - the evidence items, and the decided cut.
  An offline verifier (Carol) replays the same pinned wasm, with no TypeScript and no trust in the
  producer. It checks that the segments come from authority facts it verifies itself and that the
  recomputed decision matches. This is the "Carol" path from the ledger specs, and it uses exactly
  the runtime's programs.

  The format is `chronolog-finality-certificate/v2`, in kernel canonical CBOR with every program,
  fact and evidence item a CAS ref in the packet closure:
  - `genesis`, `domain`, and `cut` (`{ lane: 'authored-order', finalThroughMs }` or
    `{ lane: 'settled-sequence', height }`);
  - `segments: [{ from, binding, authority: [factRef] }]`, where `binding` is the canonical
    `VerifierBinding` the authority facts fix (read `ref` and `profile`). An `anchor-quorum`
    binding states its policy resolved: roles, keys (`{ key, weight }` past weight 1), quorum,
    `equivocators` (0 when none is declared) and timing, so two policies that differ only in the
    equivocating weight they tolerate (and so in their refusal quorum) bind differently;
  - `authority`: `null` for the authority domain itself, otherwise a nested certificate for the
    authority domain. Every segment's authority facts must be in its accepted set, none in its
    refused set, and this certificate's cut is at most the nested cut (the runtime's ceiling);
  - `held`: a prolly map of the facts the decision ranges over (`{ shownTime | null, aliases? }`, or
    `{ batchHeight, aliases? }`). The decided sets name canonical ids. A covered alias counts as
    held for its fact, as in the runtime, and an id that is both a key and an alias fails;
  - `evidence: [ref]`, in the order fed to `verifyFinality`. Before each item the verifier gets the
    proposal (every held fact not yet decided) and, separately, all held facts. Decisions cover only
    the proposal, and a decision once made is kept. Cut blocking uses all held facts, decided ones
    included. The runtime uses the same rule;
  - `start` (`null`, or a checkpoint/v3 decision record) and `end: { verifierStateRoot }`, so
    certificates chain;
  - `decided: { accepted, refused, count }`, each a hash-keyed prolly set of fact ids, so one id's
    inclusion or absence is provable on its own.
  - `quota`: `null`, or, for a public domain of a log that takes guest writes (now or ever, as
    the session decides it), `{ facts: [factRef], excluded, window, peers }`. The limits count a
    guest across every public domain, and a decision is final only where every domain's is, so:
    - `facts` are every held fact itself, at the time the held map shows;
    - `peers: [{ domain, held, evidence: [ref], facts: [factRef] }]` are every other public domain
      of the genesis, sorted by name, each with its held map, evidence in feed order and held facts,
      decided under its own genesis binding (one with no verifier carries no evidence);
    - `window` is the shared cut of the trial: the least cut the public domains with a verifier
      reach deciding with nothing excluded;
    - `excluded` is SHA-256 of `u32le n ‖ the sorted 32-byte ids` of this domain's facts past a
      limit at or before `window`.

    The verifier decides every public domain with nothing excluded, counts the limits again over
    the guest facts none refused (log-guest-quota.ts), and recomputes `window` and `excluded`;
    any other value refuses (`quota-window`, `quota-mismatch`), and so does a missing or extra
    peer (`quota-peers`). Excluded facts leave every proposal, their aliases are
    `decidedElsewhere` (their listings block nothing), and they are refused. Each domain is
    decided again with the exclusions; the cut is at most the least of those cuts and `window`,
    and a counted guest fact past it is in neither decided set, even if its own verifier accepted
    it. This is the session's committed side (log-session.ts `#decidePublic`,
    specs/tla/GuestQuotaCuts.tla `CommittedInCut`): a refusal past the shared cut is provisional,
    since an earlier fact can still reach a lagging domain, and no certificate commits to it.
    v1 counted every held fact and committed provisional refusals; it is not accepted.

  Facts authored before the genesis (`t < createdAtMs`) are refused as `before_genesis`, as on
  every replica.

  Carol replays the authority facts, checks each binding, runs the pinned verifiers from `start`, and
  requires a cut at least `cut` with the same accepted and refused sets. One codec and
  `verifyFinalityCertificate(cert, cas)` live in `packages/peer-session/src/finality-certificate.ts`.
  Replay observations (docs/VERIFIABLE_SHARING.md, Tier R) carry this certificate to say "complete
  through cut".
- **Checkpoints (`chronolog-checkpoint/v3`).** In addition to the state, the header records:
  - the decision record at the checkpoint: the cut or height, plus segment refs and verifier state
    roots;
  - for `settled-sequence`, the settled order commitment through `H`.
  A reader starting from a checkpoint resumes the verifier from the recorded state. The default
  trust rule is unchanged: owners or admins claim checkpoints, and `checkpoints.trust = 'none'`
  replays. The Codex worker's partial header (`inputCommitment`, frontier hashes) fits here and
  is kept.

## 9. Performance and UX budget

| Path | Cost added | Guard |
| --- | --- | --- |
| Local write | none | the verifier is never called per write |
| Receiving a fact | none beyond today (signature, fold) | finality is re-evaluated on evidence, debounced |
| Evidence item | one verifier call, fuel-capped; jet when qualified | counter: `finality.verifierCalls`, `finality.fuel`, `finality.jetHits` |
| Cut evaluation | one `decide` over held undecided facts | at most once per evidence batch per domain; counter `finality.evaluations` |
| Program load | once per program per process, lazily, only for bound domains | counter `programs.loads`; test: a domain with no binding loads nothing |
| Bundle | standard verifier wasm and Malachite are lazy chunks | bundle-size check in `pnpm package:all` |

Counter tests assert exact numbers for a reference workload, as main's perf tests do. For example,
1,000 writes and 20 statements should give 0 verifier calls on write, 20 on evidence, and at most 20
evaluations. The numbers are reported in the PR.

No normal path waits for finality. `whenFinal`, `queryFinal`, `factStatus` and `op.finalized()`
stay opt-in.

## 10. TLA+ changes

- `AnchorFinality.tla` becomes `VerifierFinality.tla`. An abstract verifier is any function from
  (state, evidence) to a decision. The model checks that the runtime's guard preserves cut
  monotonicity, that refused stays refused, and that rotations apply only behind the authority cut,
  for an adversarial verifier that may propose anything. The anchor-quorum verifier is one instance,
  which keeps today's safety properties as a refinement check.
- New `SettledSequence.tla`:
  - no rewind below `H`;
  - a local speculative tail converges to the settled order once batches arrive;
  - a device's own writes are applied immediately and are never lost, only reordered.
- New `PrivacyRotation.tla`: a fact's exposure is fixed by the privacy segment at its author time,
  a later change never widens it, and an epoch rotation excludes removed members from later epochs.
- `PageLogCheckpoint.tla` gains the decision record (verifier state root) in the checkpoint.

## 11. Reconciling the stopped Codex work

| Work | Fit | Action |
| --- | --- | --- |
| u64 weighted anchors (`log-anchors.ts`) | the weighting logic fits; the TypeScript policy shape does not | landed in `anchor-quorum` itself (one verifier, not a second): a policy key may be `{ key, weight }`, and every quorum counts weight ([FINALITY.md](FINALITY.md#weighted-signers)) |
| `DomainReadEvidence`, `evidenceForDomain`, removal of `revision.basis` | fits; the owner's API mandate | kept; read evidence reads the per-domain decision record (§3) |
| `chronolog-checkpoint/v3` header fields | fits | kept; the decision record added (§8) |
| forbidFloats, proof-cert/v2, nanoda and `crl.rs` | independent | reviewed and committed separately; nanoda rebuilt with `build-lean-checker.mjs` |
| protocols/ deletion | conflicts with keeping Malachite and Raft | protocols/ restored in full |

## 12. Order of implementation

1. Restore protocols/ (Malachite and Raft). Rebuild nanoda. Review and commit the CR-6 work.
2. Domain records and authority relations (§1), seeded from the genesis. Delete
   `settlement`, `admissionPreset` and `trustAxes` from the genesis.
3. Verifier runtime: the sandbox profile, the decision record, the invariant guard and counters.
   `anchor-quorum` as a pinned program with `decideDomain` as its jet, plus the differential.
4. Registries (§4), with the sequence verifier and the nanoda checker as entries.
5. Checkpoint/v3 with the decision record, and the CBOR finality certificate with its offline
   verifier.
6. The `settled-sequence` lane, with the `sequencer`, `crash-quorum` and `bft-qc` verifiers and the
   Raft and Malachite drivers.
7. The evidence framework (`AcceptancePolicy`) on the decision record. Port the five zk/observation
   pieces (LEDGER_PORT.md).
8. Programmable authority (§5).
9. Per-domain privacy (§6).

Each step adds regression and refusal tests, mutations for every new guard, and TLA+ updates.

**Staffing.** Steps 1–7 share the verifier runtime and the engine, and need one implementer. Steps
8 and 9 (programmable authority and per-domain privacy) touch `datalog-authority.ts`,
the presets/analyzer, key groups and authoring. They depend only on step 2. They are a good
fit for a second implementer working in parallel once step 2 lands.

## Decisions (2026-12-14)

The coordinator's defaults, pending the owner's review:

1. Batch-atomic folding on `settled-sequence` is deferred. Atomicity comes from the fact (see §2).
2. A domain may switch lanes by governance at a cut. The switch follows the rotation rule in §7: it
   takes effect behind the authority domain's final cut, and the settled base continues from the
   authored-order final fold.
3. Hooks (§5) read authority registers only in v1, which keeps them deterministic, cheap and
   analyzable. Widening them is possible later.
