# Partition consensus and independent owners

Settlement is scoped to one authenticated log or a disjoint partition inside that log: `'public'`,
`'log'`, `{ kind: 'group', group }` (on private logs), or `{ kind: 'topics', topics }` (on public
logs). This is the contract used by `ApplicationSession.admission`, optional consensus drivers,
`session.settledReadView({ partition })`, and `createSessionEffects(session, { partition })`. [Input
settlement](FINALITY.md#input-settlement-in-applicationsession) describes the certificate and execution rules.

One log can keep ordinary collaborative topics (`notes`, `chat`) open and eventually consistent
while settling specific topic partitions (`ledger`, `escrow`) or encrypted key groups under one or
more disjoint committees—configured at genesis or introduced post-genesis via
`$admission.activateConsensus`.

Independent logs are independent owners. `ApplicationSpace` shares their physical storage and
device while retaining separate sessions, authority, execution queues and private CAS grants.
[Owner spaces](OWNER_SPACES.md) gives the hosting and scoped-interpretation boundary.

## What the partitions mean

| Partition | Covered input identities | Isolation & computation claim |
| --- | --- | --- |
| `public` | Public original operation IDs | Public history closes under consensus; private history remains local. |
| `log` | Public originals and opaque encrypted envelope digests | Whole-log input cut is shared with blind validators; private computed reads require originals and keys. |
| `{ kind: 'group', group }` | Public `$*` control ops + opaque encrypted envelope digests whose envelope field-7 `group` matches `group` | Private-log partition scope. Blind hosts route purely by the envelope group header without learning topic names or plaintext. Existing key-group isolation guarantees that encrypted ops in `group` read/write only `$*` and `group`'s topics. |
| `{ kind: 'topics', topics }` | Public `$*` control ops + public ops touching `topics` | Public-log partition scope (forbidden on private logs because topic names are encrypted). `TopicKernel` enforces that an op writing any topic in `S.topics` cannot also write topics outside `S.topics` (`settlement:cross_partition_write`) and can read only `$*` plus `S.topics`. |

Multiple disjoint scopes may be active in the same log simultaneously (`consensus: [scopeA, scopeB]`
at genesis, or sequential `$admission.activateConsensus` calls). Overlapping scopes are rejected
deterministically (`consensus_partition_overlap`), and duplicate scopes are rejected (`consensus_already_active`).

## Partition isolation and prefix stability

Because `TopicKernel` enforces read/write isolation for every settled topic or group partition,
mutations inside a settled partition `S` depend only on public `$*` control state and `S`'s own
settled topics—never on unsettled open topics in the same log. Combined with
`executionEnvironment: 'on-log'` and a prefix-stable interpreter (`chronological`,
`mode: 'order-key'` with `primary: 'authorTimestampMs'`, or `mode: 'append-only'`),
`session.settledReadView({ partition: S })` produces a qualified `stability: 'prefix'` capture for `S`,
and `createSessionEffects(session, { topic, scope: S })` unlocks sealed external effects strictly
for `S` (requiring the effect release topic itself to belong to `S`).

## Providers remain separate from application execution

A provider selects input membership for its scope and produces evidence. A sovereign pinned verifier
validates that evidence; the ordinary kernel executes the originals. Optional Raft/BFT step drivers
(`attachConsensusDriver(session, { ..., scope })`) read committee and engine configuration from the
active on-log contract for that scope. Passive peers need no driver.

A custom notary, external finalized chain or another consensus protocol can supply the same
settlement statements with its own pinned verifier. Such a provider must define its trust,
availability, clock and finality assumptions. A signature threshold alone does not define safe
validator vote changes; an untrusted block header alone does not establish external finality.

The [actual Rust engine integration](../protocols/README.md) and
[verification scope](VERIFICATION.md#production-consensus-cores-and-stateright) distinguish core
protocol execution, bounded state exploration, application replay witnesses and selected proofs.
