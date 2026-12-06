# Consensus scopes and independent owners

The implemented settlement boundary is one authenticated log, with either `public` or whole-`log`
coverage. This is the contract used by `ApplicationSession.admission`, optional consensus drivers,
settled read captures and effect release. [Input settlement](FINALITY_DESIGN.md) describes the
current certificate and execution rules.

Independent logs are independent owners. `ApplicationSpace` shares their physical storage and
device while retaining separate sessions, authority, execution queues and private CAS grants.
Applications can keep one owner open and eventually consistent while another uses a committee.
An optional common authority can atomically settle several owners through the same admission
path. [Owner spaces](OWNER_SPACES.md) gives the API and recovery boundary.

## What the current scopes mean

| Scope | Covered input identities | Computation claim |
| --- | --- | --- |
| `public` | Public original operation IDs | Public history may close. Private history remains local. |
| `log` | Public originals and opaque encrypted envelope digests | The input cut is shared with blind validators; a private computed read requires its authenticated originals and keys. |
| Application space transaction | One statement per participating log, signed as a joint intent | All participant evidence is published under one shared authority and storage fence; `readSettled` captures a coherent multi-owner cut. |

Privacy groups control visibility. They are not independent authorities, and their names do not
implicitly create a transaction protocol. Scoped private interpretation preserves the common
public subsequence and isolates each group's facts and CAS inputs, but does not silently turn a
partial group projection into a whole-log agreement certificate.

## Topic-level consensus domains are a further extension

A committee that closes inventory while comments in the same log remain open needs more than a
`domain` string in a signature. The kernel must enforce the domain of every mutable dependency:
code bindings, authorization, negative/range reads, assumptions, seals, mounts, history inclusion,
author heads, request identity and execution registers. An inventory write that reads an open
price cannot claim a stable result when a late price update could still change it.

A sound extension must bind topic routing at genesis, give every ingress path an unambiguous
owner, and enforce reads/writes before effects. Same-domain dependencies can share a closed
prefix; cross-domain reads require an independently verified as-of dependency frontier. Cycles
must close together or use an explicit coordination protocol. Atomic updates cannot partially
cross domains. Merely adding the domain to request keys would change existing uniqueness semantics.

The current immutable `executionEnvironment: 'on-log'` provides a qualified whole-log prefix for
chronological execution. It deliberately rejects external dependency evaluation. It is not a
proof of arbitrary per-topic isolation or an implementation of external dependency vectors.

## Providers remain separate from application execution

A provider selects input membership and produces evidence. A sovereign pinned verifier validates
that evidence; the ordinary kernel executes the originals. Optional Raft/BFT step drivers read
committee and engine configuration from the active on-log contract. Passive peers need no driver.

A custom notary, external finalized chain or another consensus protocol can supply the same
settlement statements with its own pinned verifier. Such a provider must define its trust,
availability, clock and finality assumptions. A signature threshold alone does not define safe
validator vote changes; an untrusted block header alone does not establish external finality.

The [actual Rust engine integration](../protocols/README.md) and
[verification scope](VERIFICATION.md#production-consensus-cores-and-stateright) distinguish core
protocol execution, bounded state exploration, application replay witnesses and selected proofs.
