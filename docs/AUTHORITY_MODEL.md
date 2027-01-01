# One authority model

Status: implemented. It is the one permissions model for Chronolog, Tendriller (server and pages), Chronolog OS and the ledger.
It builds on [SOVEREIGN_DOMAINS.md](SOVEREIGN_DOMAINS.md): the log's genesis names the program that answers about rights (§5), and
rotation takes effect behind the authority domain's final cut.

Summary:

- **Principals**: device keys, accounts, pseudonyms and named groups, plus three built-in sets
  (`@anyone`, `@signed-in`, attested organization groups).
- **Capabilities**: eleven runtime capabilities the kernel enforces, plus program capabilities that
  programs declare (`os.login`, `escrow.arbiter`).
- **Roles**: named capability sets, declared as data. The standard roles ship as data too. One
  role is stronger than another when its set contains the other's. No rank table.
- **Grants**: a subject gets a role on a target, optionally until a time.
- **One module**: a WebAssembly module that the genesis names answers every question about rights and judges every change of
  them. `can(principal, capability, target, at)` is a lookup in rows made from the log's authority registers.
- **Changes**: judged by their effect. Nobody gives or takes what they don't have themselves (§2.6).
- **Handles**: each principal has a handle, a signed fact unique per page. It becomes the Linux
  user name, with a stable uid in log order. Roles and groups become Linux groups.

## 1. Who asks, and what

| Consumer | Asks |
|---|---|
| Chronolog's authority fold (`datalog-authority.ts`) and the service | whether what an entry makes of people's rights is its author's to do (`judgeChange`), and `can` for what else a statement changes |
| Programs | `ctx.can`, `ctx.need` and SQL `chronolog_can()`, at the topic that runs or the place they name ([how](RIGHTS_IN_PROGRAMS.md)) |
| Apps | `can`, `rights` and `needOf` of a session, a view or a client of either |
| Tendriller server and pages | the same answers, from the server's replica of the page's authority; host gates may only refuse (§7) |
| Chronolog OS | `os.*` capabilities on the machine's topic; handle, uid and groups for Unix accounts (§6) |
| Ledger | the capabilities of a batch's signers at the pinned authority cut (§8) |

## 2. The model

### 2.1 Principals

| Principal | Id | Comes from |
|---|---|---|
| Device key | `pid:<principalId>`: 32 bytes, SHA-256(`chronolog/principal/v2` ‖ CBOR of [scheme, key]). The ledger and programs use the same id. | `join`, `admit`, invite redemption, `recover` |
| Account | `acct:<accountId>` | A join attestation from a trusted issuer binds a device to it (`acts_as`). An agent account is an account whose issuer marks it `agent`. |
| Pseudonym | `pn:<id>` | A key group's pseudonym list (`group_pseudonyms`). It acts only inside that key group's domains (§6.4). |
| A key with a limit | `pid:<principalId>` | `admit` with `worksFor`, or a sign-in with a limit. It works for a person and is none of their devices (§2.13). |
| Job | `acct:<job>` | `responsible`. An account of its own with one key, which works for a person (§2.13). |
| Group | `grp:<name>` | `group` and `group_member` facts. Members are principals or other groups. Nesting is at most 4 deep and acyclic; the fold refuses a member that would break either. |
| Keyrings of a scope | `keyring:<scope>` | Every key `admit` names as a keyring kept for `<scope>` (`keyringScope`: `recovery`, `central`, `invite:<id>`), not revoked. A keyring acts for no account, so it is never `@signed-in`. Admitting one needs dominance over `keyring:<scope>` (it holds what the scope holds); a scope with no keyring left governs nothing. |
| Built-in sets | `@anyone` (any key), `@signed-in` (any attested account), `org:<kind>:<id>` (organization groups the issuer attested at join: `github-org:acme`, a Google Workspace domain) | Given by the runtime. Not editable. |

A device acts for its account. Grants to the account reach every device of that account that is
not revoked. Agent is a kind of principal, not a capability: `ctx.principal(p).kind === 'agent'`.

### 2.2 Targets

A target is `page`, `keys:<group>` (a key group), `branch:<b>` or `topic:<t>`. A domain is the topic it begins at: a role on the domain `ledger` is one on `topic:ledger`, and one on the root's is on `topic:/`.
Every target but the page has one parent. A topic's is the name above it: above `games/duel/board`
stand `games/duel/*`, `games/duel`, `games/*` and `games`, then the root `/`, then the page
([TOPIC_TREE.md](TOPIC_TREE.md)). Above a topic that begins a domain stands the page at once: what one may do in a domain passes nothing on to another. The parent of a key
group or branch is `page`. A grant on a target applies to its descendants. A machine is its
topic (`topic:vm/<name>`). A ledger contract is its topic. No other target kinds are needed. A
program that needs finer scoping (a document, a method) checks that itself after `ctx.can`.

Inheritance can be cut once per target: `target_policy(T, {inherit: false})`. In a public domain
the cut applies only to non-read capabilities (`write`, `admit`, `bind`, program capabilities, and
so on). Below the cut, grants on ancestors of `T` give those capabilities on `T` only to principals
holding `govern` on `page`. This covers "private machine, only people added here" (`os.login`).
Lifting a cut gives all of them what it kept back, so it takes `govern` and each of those capabilities on `T`,
for as long as they were given; program capabilities are excepted, since whoever governs can give those.
The same holds for whatever else reaches past a cut: a grant to a group that governs, a role that has `govern` beside others, or somebody put into such a group
takes who has those capabilities behind the cut, and not only above it; such a grant takes `admit` there too.

A read restriction without encryption would be a lie, because anyone holding the domain's data
can read it. So "only people added here can read" needs a private domain (`DomainPrivacy.content`
`{group}`), where the key group enforces it. A cut on a key group (`keys:<g>`) or on a
target in a private domain therefore limits `read` too: below it, only grants on `T` or below, and
governing the page, give `read`, so only those principals are sealed the group's keys. A key group only writers hold, say, is written so: cut `keys:<g>` and grant
`read` there. The fold refuses a grant whose role gives only `read` on a cut topic or domain
that is public, with `AUTHORITY_READ_NOT_PRIVATE`, and the UI says why: "Make this private to limit
who can read it". A role that gives more than `read` (`writer`, or one with `os.login`) is what a
cut is for, so it is accepted; in a public domain its `read` is inherited anyway. A restricted
branch (`branch_policy` `restricted`) therefore lives in a private domain.

**Branch read policy stays host-evaluated.** Branch read rules are `branch_policy` authority facts
(`read.mode`, `read.keys`, `read.accounts`, `read.links`, `read.groups`). The host enforces them at
delivery with `evaluateBranchRead` and `resolveBranchForPrincipal`, over a `BranchAdmission` built
from the log's registers (`branchAdmissionFromMembers`; Tendriller's `branch-delivery.ts`). These
four, and `read.groups`, are supported API: Tendriller depends on them. Inside a reducer on a page log, `branchAdmissionOf(ctx)` knows who may
`bind` and who holds a word, through `ctx.can`. It evaluates no account or group rule, because `ctx` has no key → account
or org-group lookup. A reducer-side lookup would be a metered `ctx` API through the authority view,
and nothing needs one today.

### 2.3 Capabilities

There are eleven runtime capabilities, and the kernel enforces each one. Each corresponds to a distinct
decision that a page gives to different people. Merging any of them would force a page to over-grant.

| Capability | On | Allows |
|---|---|---|
| `read` | domain, key group, branch | key delivery (lockboxes), lockbox fetch, branch reads, `display_name`/`handle` for oneself, `wrap_key` |
| `write` | domain, topic | authoring facts there |
| `introduce` | page, domain, topic | giving a new topic a reducer of its own, and changing or sealing that one later ([TOPIC_TREE.md](TOPIC_TREE.md)) |
| `admit` | any target | admitting keys, grants, invites, join approval/decline, group membership, `member_wrap_key`, tightening admission. Always together with dominance (§2.5). |
| `courier` | key group | `group_epoch`, `group_pseudonyms`, delivering lockboxes |
| `bind` | page, domain, topic | `bind`, `release`, `unrelease`, and which other logs' rows a domain's programs get (`source` with a `domain`) |
| `govern` | page | role definitions, the capability catalog, quorum, what topics set (`settings`), registry entries, admission widening, sources, guardians, retention, `route`, `target_policy` |
| `seal` | any target | freezing a sealable thing (§2.7) |
| `anchor` | domain | voting: finality, and the roots of checkpoints. A verifier's signer or committee context is `holders('anchor', topic:<domain>, cut)`. |
| `decide` | domain | deciding derivations |
| `moderate` | page, domain | `ban`, `withdraw`, `hide` |

**`decide` judges a claim under the latest authority, on purpose.** A replica takes an execution
claim only while its signer holds `decide` on the domain under the latest authority it holds. The
claim's author time is used only for credential and grant expiry. So once a signer loses `decide`,
replicas stop taking its past claims as well (`claimAllowed` in `log-session-derivations.ts`). Do not change it to
"held `decide` at author time": that would make a bad attester's claims impossible to withdraw.
The rule cannot change an outcome. A claim only lets a replica skip running the derivation, and an
executing replica computes the same output without it. The cost is liveness: after a revocation, a
claims-only replica answers `DERIVATION_AWAITING_ATTESTATION` until a current decider attests
again. Ingress agrees with this rule. It keeps a member's command whatever its claims, and it
refuses a claim only from a key that has not joined and may not sign it.

**`introduce` creates, `bind` replaces.** Whoever may write may by default give a new topic a reducer
of its own. That is an ordinary command in the topic's domain and no word of the authority's
([TOPIC_TREE.md](TOPIC_TREE.md)). `bind`, `rebind` and `seal` here are for holders of `bind` and
`seal`. A log keeps reducers to its administrators by taking `introduce` out of its `writer` role.

**Program capabilities** are dotted names `<ns>.<name>`, declared by a `capability` fact:

```
{ relation: 'capability', name: 'os.login', label: 'Log in', description: '…', defaultRoles: ['writer'] }
```

Declaring one needs `govern`, and installing a template declares its own. `defaultRoles` adds the
name to those role definitions as ordinary role data, which can be edited later. A name that is
neither runtime nor declared is the program error `capability:unknown`, never a silent no.
`ctx.can` and SQL `chronolog_can()` answer declared names as they do the others, at the place that is
asked about. `do:<command>` is the word for one command: whoever has `write` has it, and it can't be
granted by itself. A program can declare the word that a command needs besides `write` (`needs`), and the
log asks for it before the program runs. Whoever governs can give a program capability without holding it, since nobody has a
new one yet.
Runtime names have no dot, so the two kinds cannot collide. The standard namespaces are `os.*`
(Chronolog OS), `tendriller.*` (host features, §7), `escrow.*` and `ledger.*` (contracts).

### 2.4 Roles

```
{ relation: 'role', name: 'writer', label: 'Can edit', caps: ['read', 'write', 'decide', 'os.login'] }
```

A role is a set of capabilities. There is no inheritance and no rank: role A dominates role B
when `caps(A) ⊇ caps(B)`. The UI orders roles by that relation. Defining or changing a role needs
`govern`. A role definition can be sealed. Removing a role that grants still name is refused, so
revoke the grants first.

**The standard role set** (`chronolog-standard-roles/v1`) is CAS data that genesis references,
so every page starts with the same five roles:

| Role | Label | Caps |
|---|---|---|
| `owner` | Owner | all eleven runtime caps |
| `admin` | Administrator | `read`, `write`, `introduce`, `decide`, `courier`, `admit`, `bind`, `anchor` |
| `courier` | Key courier | `read`, `courier` |
| `writer` | Can edit | `read`, `write`, `introduce`, `decide` |
| `reader` | Can read | `read` |

`anchor` goes to owners and administrators. `moderate` and `seal` are owner-only: a page that wants
administrators to moderate (they may ban, by `admit`) adds `moderate` to `admin`, which is one data edit. `courier` does not
write: an agent that couriers keys and also writes gets `courier` and `writer`.

### 2.5 Grants

```
{ relation: 'grant', subject: 'acct:alice', role: 'writer', target: 'page', untilMs?: <authority ms> }
{ relation: 'revoke_grant', subject, role, target }
```

There is one grant per (subject, role, target). Granting again replaces `untilMs`.

**Dominance.** To grant, change or revoke role `R` on target `T`, the author must hold `admit` on
`T` and every capability in `R` on `T`. To what works for them (§2.13) somebody grants what they have, without `admit`. Revoking a device or banning a principal is a whole-subject
action: the author must hold every capability the subject holds anywhere. For an account that is
what the account holds and what each of its devices holds, since a role mostly sits on the device
(devices already removed don't count). Lifting a ban is the same action, judged as if the ban were lifted (a banned principal acts as nothing). Adding a member to
group `G` means holding every capability `G` holds.
Invites (`invite` with role, target, `maxUses`, expiry) and join approval follow the same rule
when they are created. An invitation that is over already is refused when it is made.

**Nobody passes on a right for longer than they have it.** Whoever has a role until Friday gives it until Friday at the latest, by a grant, by raising the end of one that
is there, or by putting somebody into a group: there each right of the group is needed as long as the member has it, so until the group's own end where that comes first. An invitation, an approval with a role,
a capability added to a role, a key bound to an account that didn't sign in as it, a keyring and a recovery keyring's `read` give without an end, so they take a right that has none. Somebody whose
rights end can grant with an end first, and then approve who has the role already. A right that comes from another log with `age` ends too, and is only renewed. Taking away, confirming a sign-in, and what somebody
lends to what works for them (§2.13: it ends with what they have) take no more than holding it now.

**An account the page names has the role named there, and nothing beside it from `@signed-in`.** A grant to `acct:<id>` on the page
names it. From then on what `@signed-in` is granted *on the page* no longer counts for that account. It goes by the grant, not by the clock:
whoever was let in until Friday is no mere visitor from Saturday on. Three things follow:

- What `@signed-in` is granted on a topic, a branch or a domain is for every account, named or not. A group, an organization or another log (`from:…`) names nobody.
- Naming an account that so far had more through `@signed-in` takes that away, so the granter has to hold it, as with a revocation.
- Revoking an account's last role on the page makes it one like any other that signs in, so whoever does it holds what `@signed-in` is granted there, for as long.
  To keep somebody out, ban the account in the same fact.

**An accepted invitation is the account's.** The fact that uses it up (`[join, redeem]`) gives its role to the account, not to the device. Every
further device of that person comes in with a plain `join`, and nobody else has to be online for it.

- The host's attestation can name the invitation (`inviteId`, signed with the rest). Such a `join` counts only in one fact with that redemption,
  so nobody comes in as a mere visitor with an attestation that was given for an invitation.
- An account uses an invitation once, on however many devices. Afterwards it gives nothing again: a role taken away stays away.
- It gives and never takes. Whoever is in already and has all that its role has uses nothing up and isn't named by it.
- Somebody without an account has the role as a key. Once that device signs in, the role goes to the account.
- Where the page approves who comes in, the request keeps the account, the invitation and its role, and the approval gives it to the account. The
  default role is only for an account that the page doesn't name.

What follows:

- Only somebody with `govern` appoints or removes an owner. An administrator (`admit`, `bind`) may appoint another administrator. A page that wants
  only owners to do that seals `grants:page` for `admin`, or gates `admin` grants by quorum.
- Approving a device creates a grant, so it takes what the grant gives.
- Recovery returns the account's grants (§2.8).
- Widening admission (approval mode → attested, `approval_scope` every → unnamed) needs `govern`. Tightening needs `admit`.

**Expiry** is judged by authority time: the sequenced clock of the fact being judged for the
fold, and the authority position's time for programs. It is never a wall clock. Expiry is
compared at lookup (§10).
An expiry still narrows `read` like a revocation: the first authority fact whose time passes a
grant's or membership's `until` marks every key group that reader held as needing a new epoch, the
same on every replica. A quiet log needs no such fact. Each group records when its current epoch
started (`startedMs`). Content authored at `t` under that epoch is `EPOCH_EXPIRED` once a device
that could read the keys at the start has lost read through an `until` before `t`
(`epochReaderExpired`). The service refuses such an entry when it can see the author time.
Peers refuse it after they open it. Before it seals, a writer starts the next epoch, and any writer
may (`group_epoch`'s healing rule). A queued write is wrapped again under the new key, so nothing
stalls and the expired reader receives nothing written after its `until`.
An epoch is named by its key (`epochKeyCommitment`), and the place of its entry in the log's order, by
date and then by id, says which one is the newest. So two devices may start one at once: both start,
both keys can be read by whoever got them, and what is written goes under the later one.
An epoch's entry says which departures its author knew of (`left`): a hash over the entries that made
somebody leave the group and who that was, each upon the one before. If the log holds others before
it, or not all of these, the group stays marked: the device that started it may have given the key to
somebody whose removal it hadn't heard of. The next writer starts a further epoch. One key too many
does no harm, one too few would.
Keys go out before an admission is final, and the log may still refuse it. So the entry also names
those readers whose admission was open (`pending`), and the group is marked where one of them turns
out not to be let in ([FINALITY.md](FINALITY.md)).
Nobody starts a circle under the name of one that ended: they would come back to its keys.
Peers check the epoch too, as the service does, but at the entry's author time. They refuse an
entry under an epoch that a rotation closed before it was written. History written before
the rotation still passes from peer to peer. The writer seals its unsent write again under the newest
key it has before it sends it (`sealForNow`), and when the service refuses it for its epoch: the
entry keeps its id and is another copy (ENTRY_FORMAT.md §5).

### 2.6 Answering, and judging a change

The module reads rows:

- for each set, person and key: what they were given (words at places, each with its end), the sets they are in, and what they are (removed, banned,
  joined, a keyring, working for somebody);
- for each place: its rules. A cut, a quorum and a seal are rules.

`authority-rights.ts` makes the rows from the log's authority registers. A device that acts for an account has what the account has. Somebody has what their own
row gives and what every set they are in gives, however deep, each until the earlier of the two ends. The page does not count what it grants `@signed-in`
for an account it names (§2.5). `can(P, C, T, at)` asks for the end: `P` is not removed or banned, a row gives `C` at `T` or above, every rule on the way
to `T` that is about `C` is met, and `at` is not past the end. A check reads the rows of the person and of their sets and the rules on the way, so it
takes no longer for more members.

**A change of rights is judged once, at the end of the entry, by its effect**, whatever statements made it. The module compares who has something afterwards
that they hadn't, or hasn't any more, by the rows before and after, both at the entry's own time. The author is judged by the rows from before, so nothing
the entry does helps its author along. What it holds to:

- Nobody gives what they don't have, there and for as long, and nobody takes what they don't have. Touching what somebody has there takes `admit`.
- A rule changes only by somebody who meets it.
- Who counts where several must agree changes only by their vote.
- Nobody but the founder takes what the founder has.
- Somebody governs the page for good, and enough remain where several must agree (`AUTHORITY_UNGOVERNABLE`, `AUTHORITY_QUORUM_LOCKOUT`).

A person may always give up what is their own: a device, a key that works for them, their keyring. What a key or a person shows for themselves (a sign-in,
an invitation, a seat in another log) counts as far as it goes. A right that a rule holds back from its author until others agree is none that they can give.

A statement that changes nobody's rights may be said again by somebody who has joined, not by a stranger. What guardians, signers and issuers decide
goes by rules of their own (§2.8, §2.11).

### 2.7 Seals

Seals freeze, among others:

- `role:<name>` freezes a definition.
- `grants:<target>` means no grant on that target changes. Use it for a contract's fixed arbiter,
  or a sealed sovereign domain.
- `govern` on `page` freezes the whole authority (a "sealed set").

The others are `bind`, `release`, `registry:<name>`, and for what a domain sets `settings.order`, `settings.readers`,
`settings.limits` and `settings.allows`. A seal of these keeps what holds in the domain, also where it came from a topic above, which can go on changing ([sovereign domains](SOVEREIGN_DOMAINS.md) §1). Sealing needs `seal` on the target plus
dominance over what it freezes.

Seals only accumulate: nothing lifts one. A sealed binding never changes. A rebind is refused even
when it would be a no-op, because the seal check comes first. A sealed registry entry never
rotates. A binding has a revision: 0 when bound, and up by one on every accepted change. A
rebind's `from` must name the current program hash and revision. A stale or replayed rebind is
then refused, even after an A → B → A round trip has made its program hash current again. The
program hash includes the ref the binding's interpreter name resolves to, so a rebind that changes
only the interpreter also moves the revision. Where the binding follows a release line of another log, whoever may
`write` there puts in what that line has out, shown with a proof ([SHOWN](SHOWN.md) §3); every other change takes `bind`. A binding that names several topics has one revision, and
a seal on any of its names holds for all of it ([sovereign domains](SOVEREIGN_DOMAINS.md) §4). `SealRatchet.tla` models these rules over bind, rebind,
registry entries and seals. The seal-ratchet theorems in `ChronologCore.lean` §3 prove them over
any fact sequence.

### 2.8 Admission, invites, quorum and recovery as data

None of these names roles in a way of its own. They are grants:

| What | Is |
|---|---|
| a page where whoever signs in may write | `grant(@signed-in, writer, page)` |
| a page open to all | `grant(@anyone\|@signed-in, <role>, page)`. A visitor's first write lands at once and joins the page: replicas and the service judge it a member's write under the role (no guest budget) because a grant on the page itself gives it `write`, and the visitor's session sends its `join` beside that write (never ahead of it) so it is listed and sealed keys. No approval step and no wait. |
| an account's or an organization's role | `grant(acct:A\|org:G, R, page)`; the creator account holds `owner` |
| the role an approval gives | the admission setting `default_role`, when the approver names none and the page doesn't name the account yet |
| a key group only some read | `target_policy(keys:<g>, inherit:false)` plus `read` grants on `keys:<g>` (§2.2) |
| branch read lists | evaluated by the host at delivery (§2.2). `read` grants on `branch:<b>` in a private domain also hide the content. `hidden` is a display flag |
| guest writes | `grant(@signed-in\|@anyone, <role>, topic:<t>)`. A key that has not joined and holds `write` only on topics is a guest: its write lands at once as a guest's (`tx.guest`, its credential's account) and joins nothing. How much guests may write is a setting of each domain (`limits.guests`: per key, account and all together), counted by the fold ([FINALITY.md](FINALITY.md#guest-limits)). Whether a visitor's write is a member's or a guest's is read from the grants (page or topics), never from whether the key joined before; either way its execution claims need `decide`. |
| who decides derivations | the `decide` capability |
| a quorum | `quorum({gated: [caps], need, approvers: <subject>})`. An assertion whose required capability is in `gated` becomes a proposal. `gated` may also name `@anyone`, `@signed-in`, organizations and `@invite` (below). Giving or taking back a role, or an invitation to one, requires `admit` and every capability of the role. `approvers` is a group, a list of accounts, or `holders:<cap>`. Each account counts once ([How a proposal is decided](#how-a-proposal-is-decided)). The default is `gated: ['govern']`, `approvers: 'holders:govern'`. |
| recovery | a recovered device joins its account and has the account's grants. A key-only principal's grants move to the recovered key with `recover` |
| a keyring | A keyring (`enrollKeyring(keyring, { scope, role? })`: keys derived from a passkey's secret or a recovery code, held for a later device) is a backup holder, not an account's device: `admit` names its scope (`recovery`, `invite:<id>`) instead of an account, as a label through which it holds nothing (`keyrings({ scope, accountId })` lists them; `revokeKeyring` takes one back). It is `reader` unless told otherwise; another role (an owner keyring) the enroller must be able to grant, through the quorum where the page has one. A key never is both a keyring and an account's device (`AUTHORITY_KEYRING_ACCOUNT`: no account binding, no sign-in), and keeps its scope until removed (`AUTHORITY_KEYRING_SCOPE`). Grants and group memberships name a scope's keyrings as `keyring:<scope>`. `keyring:` names no account: an `admit` under a `keyring:<scope>` account is refused (`AUTHORITY_KEYRING_ACCOUNT`), and `enrollKeyring` with an account label throws `KEYRING_SCOPE_REQUIRED`. |

The admission settings `mode` (`attested`/`approval`) and `approvalScope` remain: they decide how
keys bind to accounts. A key whose join waits for approval has the standing of a guest: it writes,
uploads and decides only what a grant on a topic or domain gives `@signed-in` or `@anyone`, never what
its account holds or what a grant on the page gives everyone. Where every account waits
(`approvalScope: 'every'`), an attestation proves nothing by itself: an admitter who binds the key to
an account holds what the account holds, and the key becomes a quorum's approver only by a proposal.
A device that is in already and signs in as another account waits like a new one.

**Whose a keyring is.** The log records who enrolled each keyring (`KeyringOwner`): the account the page
approved for the enrolling device, the device, and when. A device that only signed in enrolls none (§2.15).

**Whether the keyring agreed.** The keyring signs the entry that enrolls it, together with the device (`enrollKeyring`), or publishes its own wrap key.
Then `KeyringOwner.agreed` is true. Without it an entry only shows that somebody named this key here, which anybody who knows the key could do: whoever holds
the keyring asks for `agreed` before believing that a page is theirs.

**One in the place of another.** `enrollKeyring(keyring, { scope, role, insteadOf })` enrolls one keyring and takes back another in the same entry, with everybody that one let in and
new keys for the page's groups. So there is no moment with both or with neither. The new one is given like any other: where a quorum gates what its
role holds, it takes the quorum, also one's own with the role of the old one, unless the page lets people renew their keyrings alone (below). Taking the old one back takes nobody else.
`keep: true` leaves in whom the old one let in, as `revokeKeyring` does. A keyring may name itself in `insteadOf`: the keys of the page's groups that it holds go to the new one with
the entry, those from before too, and the new one is not among those the old one let in. The scope says what a keyring is for: what stands before its colon is the kind. One that isn't confirmed yet
has its own scope (`home:unconfirmed`), and the confirmed one takes its place under `home`. Neither signs for the lists that other pages follow.

**A person renews their own keyring.** A quorum may say so: `setQuorum({ ..., renewOwnKeyrings: true })`, left out by default. It is part of the rule, so saying it, and no longer saying it, takes the
quorum. Then one entry that takes a keyring back and enrolls another takes no voice but the person's own, where all of this holds (the rights law judges it, whoever writes the client):

- the new keyring is new on the page, and its owner is the old one's person;
- the person says so: a confirmed device of theirs writes the entry, or the old keyring does;
- it is no more than the old one: no word, place, app, group or scope that the old one hadn't, nothing for longer, everything that held the old one back (`hostHeld`, unconfirmed),
  and what goes with another keyring of theirs goes on doing so;
- one for one: each keyring that goes makes room for one that comes.

Anything else in the entry is judged as ever. A greater role, somebody else's keyring, a keyring beside the others, and an unconfirmed device take the quorum as before. The person counts
once before and after, so nothing is gained by renewing often, and a renewal that would leave fewer who decide than the quorum asks for is refused (`AUTHORITY_QUORUM_LOCKOUT`). A quorum
with `noticeMs` cannot say this: there, changes of the rules wait for everybody. What the setting costs: whoever holds a person's confirmed device, or their keyring, puts a keyring of their own
in its place without anybody else agreeing: it stays when that device is removed, and holds that person's one voice until it is taken back, as any keyring of theirs is.

**A number to compare.** Two devices that hear of each other only through a service can't tell whether it changed what they said. `@chronolog/peer-session/short-number` gives both the same
four digits, and a person compares them. It takes three messages: the asking device sends a commitment to its words and a random value (`NumberAsker.commitment`), the other answers with its own
(`NumberAnswerer.answer`), and only then the asker opens (`NumberAsker.open`, `NumberAnswerer.check`). Whoever is in between has one guess in 10,000. `NumberAttempts` keeps it at one: a number that
didn't match, or two exchanges in a row that broke off, end it, and only a link or a picture code goes from there. Store its `history`, or opening the page anew gives another guess.
The three messages may take days: the asker stores what `NumberAsker.kept` gives, before it sends its opening, and an answerer that gets a secret of its device answers the same request with the
same value each time. Recovery by helpers does it so, with the messages on the log ([ARCHITECTURE.md](ARCHITECTURE.md)).

- In a quorum, a keyring counts as its person, never as a second one. It votes for one thing: letting in a
  device that signed in as that person, with no role but the one the request would get anyway. It needs
  `admit` on the page, and its person has to be an approver. So somebody who lost every device comes back
  (`approveJoinWith`), alone where they are the only approver, and otherwise with the others' endorsement.
- Its person takes it back (`revoke_keyring`, `revokeKeyring`) from a device the page approved, at once also
  while a quorum gates what it holds: it counts as them, so that is giving up their own, and so may the keyring
  itself. So does a holder of `govern` (not alone for one that holds what a quorum gates), and a keyring takes back one it let in. One that may let nobody in (no `admit`, the
  host's keyring for example) goes like any key: whoever may admit and holds what it holds removes it. Everybody that came in through it goes
  with it, also through a keyring it let in, except those the fact names: the ones the revoking device knew of. An approval it signed earlier and that arrives later lets nobody in.
- It stays when the device that enrolled it is removed, and after it was used. It goes when its person is banned.
- Nobody who may not take it back takes its `admit` away by another fact: not by revoking a grant or giving it a
  nearer end, nor through a group or by banning its key.
- When it is gone, the log keeps whose it was, who removed it and when (`removedKeyrings`), until it is enrolled again.

**One's own devices.** A device removes another of its account with no further capability and no proposal,
if the page approved the account for it. Where a removed person can sign in again with a new device, that is
all. Where they cannot, because every account waits for approval or the page has no sign-in service, a device
that comes in through a keyring stands above those that were in before (`returned.atMs`): they can neither remove nor ban it, nor bind it to another account, unless another
approver agrees (`AUTHORITY_DEVICE_RETURNED`). The keyring itself can. What the device lets in, and the
keyrings it makes, stand where it stands. A keyring that lets in another keyring gives it only its own
standing: the log cannot tell a return from Home letting in the host's keyring, so only a device counts as one.

On such pages it holds for every keyring, Home's too, since a lost laptop and one on the desk look the same to
the log: a phone Home let in is removed in Home, not on the laptop. What counts is the page's setting when the
device came in: whoever was in before the page began to approve every device gains nothing by it, and whoever
came back keeps their standing if it stops. If the laptop is stolen and takes Home's keyring off
the page, the phone stays, removes the laptop and enrolls Home again. But the old device can take the keyring
back without naming the phone, which then goes too. So whoever comes back removes the lost device first.
If the keyring went before it let the new device in, it no longer helps: then another recovery code does, or another owner.

**The device that made the page** is one of its person's devices. Where a sign-in lets devices in, any admitting
device of the account the genesis names removes it; elsewhere a device the page approved for that account does. Its keyrings do not,
Home's neither: the one a service has governs nothing, and could take away the last device that says no to a lying service. Other
owners do not, and nobody else admits the key again. The account
keeps its owner grant and is never banned. While the key is in, only it changes that grant; once it is out, the
account's devices that hold `govern` do. A removed key neither opens nor drops a restore of the page.

**Who gives a service back a log it lost:** any device that governs the page. As long as no device of anybody else who governs was ever let
in, the one that made the page does too, for an owner who never opened it is not there to do it. What an owner's device holds beyond that
copy it adds later.

**A gated capability takes the quorum wherever it is held.** Also on a single topic, and also where it comes through a group somebody is put into, through a
cut that is lifted, or goes with a person who is removed. Otherwise one holder alone could give by a detour what a grant leaves to the quorum.

**What a quorum gates besides capabilities.** `gated` may also name people nobody lists: `@anyone`,
`@signed-in`, one organization (`org:<kind>:<id>`), every one of them (`org:*`), and `@invite`, whoever
takes an invitation. A fact that would give them more than they hold is then refused
(`AUTHORITY_QUORUM_REQUIRED`) unless it is an approved proposal's. What counts is what they hold on
each target before and after the fact, whatever it does: grant something, put a group into another, add a
capability to a role, let inheritance through, move a topic to another domain, make a right last longer,
or let people in without approval. So of two changes that open a page only together, each harmless
alone, the later one needs the quorum. For `@invite` it is a new invitation, one for more people or a
longer time, and whatever gives an open one's role more. Taking something away never needs the quorum.

- Whoever signs in with an organization is signed in: what `@signed-in` gets, the organization gets.
- While a page has a quorum, only a proposal changes or lifts it, whatever it gates. The proposal is
  judged as its proposer's, so that person holds `govern`, or the quorum gates it or has a notice.
- A proposal that only lets people in (`approve_join`) needs one among the approvers who agreed who may do
  all of it, at the moment it takes effect. That need not be the proposer. If several may, the one with the lowest id
  is recorded as who let them in, so that every device records the same.

**When only the quorum lets a device in**, `approvalByProposal()` says so, to the waiting device about itself
and to approvers about any device:

| Code | When | With |
|---|---|---|
| `APPROVAL_BY_PROPOSAL` | A device waits, and its account is an approver where every account waits, or holds or would get a capability the quorum gates | `accountId`, `proposalId` (null: nobody proposed it yet), `endorsements`, `threshold`, `missing` |
| `AUTHORITY_QUORUM_REQUIRED` | An approver lets it in directly: `propose(error.assertions)` makes it a proposal | `assertions` |
| `AUTHORITY_QUORUM_LOCKOUT` | A quorum is set that its approvers cannot reach. A person counts once, with all their devices and keyrings | |
| `AUTHORITY_DEVICE_RETURNED` | An older device acts against one that came in through a keyring | The reason names the keyring's scope; `LogMember.returned` the keyring |

### 2.9 Changes that wait

A domain can name a waiting time, `noticeMs`. Then nobody changes its rules from one moment to the next, not even everybody together: a
change that has been decided waits that long, and everybody sees it. That makes the domain a ledger's: people keep something in it, and
can leave before the rules change.

**Every act of the authority does one of two things in such a domain: it waits, or it reaches no outcome.** There is no third kind. An
entry can be final before the authority is closed up to its date ([finality](FINALITY.md)), so an act that holds at once and arrives late
with an earlier date would otherwise turn a payment round that somebody already relies on. Hence:

- **`domainRules` is everything of the authority that can reach an outcome** (`packages/peer-session/src/authority-changes.ts`): the
  programs, the order, finality, what the domain may use, and who decides about these. An act that changes it waits.
- **An entry for a batch program is judged by neither the log's `write` nor its guest limits.** The program decides who may do what, by a
  list of its own. A service may slow down what it lets in, and that is all. So nobody can freeze somebody's money through the page: not
  by removing a device, not by a ban, not by taking a grant away.
- **An entry counts whatever epoch it is sealed under.** Whoever joins later is sent the keys of every epoch, not only of the current
  one. A device that still lacks one of them waits for it, like for any content it lacks, and never comes to another verdict.
- **A page's own program in such a domain** still asks for `write` and for roles. Its entries are therefore final only behind the
  authority's cut, never earlier.
- **Who decides about the rules is itself a rule, and waits.** Otherwise two thirds could first make themselves one and then do as they
  like. *A stolen key is the exception that needs none:* its own person removes it at once, and so does the governors' quorum. Its
  account keeps its place, and the number of voices needed is counted from all governors, so nobody gains by removing others.
- **A step of the signers holds at once** too, for the same reason. How many it takes and how long, only whoever decides changes.

The table says what becomes of each relation, and of `settings` by its parts: `rulesMs` goes with `settings.order`, `authorTime` with `settings.readers`. It is the one in the code, where a relation without a row does not compile, and the test
goes through every row with an act of each kind.

| Relation | | Why |
|---|---|---|
| `bind` | waits | the program of a topic, and its config |
| `rebind` | waits | the program of a topic, and its config |
| `registry_entry` | waits if | the domain uses the name; otherwise no program of the domain names it |
| `settings.allows` | waits | which interpreters and ways of finality the domain may use |
| `settings.order` | waits | who makes the domain final, and by how old rules |
| `signers_ask` | at once | it only asks: it takes another key, or days, to make a step of it |
| `signers_say` | at once | a stolen key has to go quickly; how many it takes and how long, only whoever decides about the rules changes |
| `settings.readers` | waits | who can read the domain |
| `approval` | waits if | it guards a topic of the domain, or did; otherwise it guards nothing of the domain |
| `issuers` | waits | who says which person a device belongs to |
| `history_retention` | waits | how long anybody can check the past |
| `seal` | waits if | it freezes a rule; otherwise it freezes a page |
| `quorum` | waits | how many decide, and who |
| `guardians` | waits | who can give a lost device back its rights |
| `role` | waits if | somebody who may change the rules holds it, or would by it; otherwise it gives no say over the rules |
| `capability` | at once | a page's program may ask for it, and a ledger's reads no roles |
| `grant` | waits if | the role may change the rules, or the page names by it somebody who may change them as anybody signed in; otherwise it gives no say over the rules and takes none |
| `revoke_grant` | waits if | the role may change the rules, or the page names somebody no longer who may then change them as anybody signed in; otherwise it takes no say over the rules and gives none |
| `group_member` | waits if | the group may change the rules; otherwise the group has no say over the rules |
| `target_policy` | waits if | it cuts off a say over the rules, or lets it through; otherwise it cuts off no say over the rules |
| `source` | waits if | the domain's programs get rows of it, or whom the other log names in an audience may change the rules; otherwise no program of the domain reads it, and the page gives no audience of that log a say |
| `seated` | at once | carries out what the page gave the other log's audience, which waited if it had to |
| `invite` | waits if | whoever takes it may change the rules, or could before as anybody signed in; otherwise it gives no say over the rules and takes none |
| `approve_join` | waits if | the role it gives may change the rules, or the page names by it somebody who may change them as anybody signed in; otherwise it gives no say, and a device signs in a ledger by the ledger's own list |
| `ban` | waits if | one alone bans somebody with a say over the rules; the governors' quorum does it at once; otherwise it does not count for a ledger's entries |
| `revoke_device` | waits if | one alone removes another governor's device; its own person or the governors' quorum does it at once; otherwise a ledger's entries go by the ledger's own list of devices |
| `remove_person` | waits if | the person has a say over the rules, or would have one as anybody signed in; otherwise a ledger's entries go by the ledger's own list of devices |
| `revoke_keyring` | waits if | one alone takes back a keyring of another governor, or one that is nobody's and has a say itself; its own person or the governors' quorum does it at once; otherwise nobody loses a way back to a say over the rules |
| `recover` | at once | carries out the guardians, whom the log named, give back what the lost device held |
| `stands` | at once | carries out the way the finality names: whoever may validate says that they would |
| `present` | at once | carries out the way the finality names: whoever was there and is drawn votes |
| `redeem` | at once | carries out the invitation, which waited if it had to |
| `propose` | at once | carries out nothing by itself: what it proposes has rows of its own |
| `voice` | at once | carries out nothing by itself: what was proposed has rows of its own |
| `carry_out` | at once | carries out what was decided, once its notice is over |
| `outcome` | at once | carries out nothing by itself: it says what came of a vote, and the change waits from then on |
| `withdraw_proposal` | at once | the rules stay as they are |
| `admit` | at once | it gives no say: that takes a grant, and a device speaks for an account only once its person let it in |
| `responsible` | at once | a job has no say over the rules, whoever answers for it |
| `accept` | at once | a job has no say over the rules, whoever answers for it |
| `join` | at once | it gives what the account holds already |
| `open_join` | at once | it gives what everybody holds already |
| `revoke_invite` | at once | somebody does not come to a say; nobody loses one |
| `decline_join` | at once | the rules stay as they are |
| `admission_mode` | at once | how one comes to a page, not what one may do there |
| `approval_scope` | at once | how one comes to a page, not what one may do there |
| `default_role` | at once | it gives nobody anything: the approval that uses it has its own row |
| `settings.limits` | waits if | it changes the fuel of a fact of the domain; otherwise a ledger's entries are not counted against what guests may write |
| `hosts` | at once | where the log lies, not what it says |
| `recovery_request` | at once | it only asks |
| `recovery_number` | at once | it only lets two people compare |
| `recovery_share` | at once | it only hands on a share |
| `cancel_recovery` | at once | the rules stay as they are |
| `seat_secret` | at once | it changes how somebody shows a right, not who holds one |
| `new_seat` | at once | the person counts as somebody new, and may do what they could before |
| `refresh` | at once | it writes anew what holds already |
| `audience` | at once | it is a question others may ask, and gives nobody an answer |
| `withdraw` | refused | nobody takes an entry out of a ledger, not even its author |
| `hide` | at once | the content goes and the outcome stays |
| `release` | at once | the page, not the program |
| `unrelease` | at once | the page, not the program |
| `route` | at once | which page somebody sees |
| `branch_policy` | at once | which page somebody sees |
| `display_name` | at once | a name decides nothing |
| `wrap_key` | at once | it decides who can open an entry, not what it does |
| `member_wrap_key` | at once | it decides who can open an entry, not what it does |
| `group_epoch` | at once | an entry counts whatever epoch it is sealed under |
| `group_pseudonyms` | at once | it decides how authors are shown |
| `circle` | at once | it decides who can open a cell, and gives no say |
| `law_policy` | waits | who may vouch for or convict a program under a law |
| `law_commit` | at once | a checker commits to its own run and lets nothing in by itself |
| `law_show` | at once | it records a shown program under a law; binding or beginning a topic decides when it runs |
| `law_convict` | at once | it permanently convicts a false claim so a convicted program stops at once |

#### Laws and letting-in

A `Law` (`{ checker, asks: [before, after], shell: null | Id, of: "answer" | "whole" }`) is the single descriptor for what code is held to, for apps and contracts alike. Its canonical id is `lawId(law)` and each `{ program, law }` row in `AuthorityRegisters.shown` is keyed by `shownId(program, law)`.

- **`law_policy`** (govern): sets enrolled proof checkers (sorted ML-DSA-65 public keys) and liar bound `L` (`L + 1 <= checkers.length`).
- **`law_commit`** (enrolled checker): phase-1 anti-copying commitment `H("chronolog/law-commit/v1", law, program, proof, checker, marks)`.
- **`law_show`**: records `{ program, law }` in `shown` in one of three ways:
  - `by: "proof"`: carries `from` (proof CAS hash) and the exact `lawSpec` (`lawId(lawSpec) === law`). `lawSpec.checker` is the CAS hash of a canonical `LawChecker` (`{ format: "chronolog/law-checker/1", binding: "self" | "output" | "program", steps: [{ descriptor, args }] }`) pinning every WASI checker descriptor, its exact fixed `args` (never supplied by the submitter), and how `from` is bound to `program` (`"self"`: `program === from`; `"output"`: step 0 stdout equals `program`; `"program"`: `program` is what a topic is bound to, and the checker gets all that decides what it does: `/pkg/program/bound` holds what the hash is of, beside `module`, `hash` and each imported file under `files/<hash>`, and `/pkg/law/{before,after,id}` the law). With `"program"` the statement names the content of `bound` as well. Every device, and the service of a public log, runs the check itself and refuses with `AUTHORITY_LAW_PROOF_INVALID` whatever doesn't pass. What a device lacks is no verdict: it waits for that content, as for the code of a topic.
  - `by: "claims"`: carries `L + 1` strictly sorted enrolled checkers' ML-DSA-65 signed reveals matching their prior `law_commit` commitments and identical run `marks`.
  - `by: "lemma"`: derives `(program, law)` from shown `(program, from)` and shown lemma `(lemmaProgramId(from, law), law)`.
- **`law_convict`**: `L + 1` enrolled checkers co-sign a refutation permanently convicting `{ program, law }`; conviction of a source law or lemma transitively invalidates any `by: "lemma"` record resting on it unless shown directly.
- **Enforcement**: `bind` and `rebind` accept `laws?: Id[]` (kept across rebinds) and refuse any program not shown under all declared laws (`AUTHORITY_LAW_NOT_SHOWN`), and so does a release that the topic follows. A law is shown of `bindingProgramHash`, so with another import or config it is another program. **It holds as long as the topic runs:** each command is judged by what is shown at its place, and once the program is convicted it is refused (`PROGRAM_NOT_SHOWN:<topic>`). What the topic holds stays readable, and a rebind to a program that keeps all its laws goes on from there. Reducers read `ctx.lawShown(program, law)` (used by `@chronolog/ui`'s `RELEASE_REDUCER`).

#### How a proposal is decided

A log's `quorum` says who decides and by what rule. Most pages need one line, and nothing more loads for it:

```ts
await app.setQuorum({ gated: ['govern'], need: 2, approvers: ['acct:ann', 'acct:ben', 'acct:cem'] })
```

**The rule** is one, wherever the voices stand (`packages/authority/src/deciding.ts`):

- **`need`:** how many say yes. A number, or more than a part: `[2, 3]`. That part is of all who could vote when the proposal was made, or with
  `of: 'voices'` of those who said yes or no.
- **`least`:** so many, or this part of all, have to say something, if only `abstain`.
- **`voteMs`:** how long voices come in, at most 21 days. It is decided then and not before. Without it a proposal has passed once enough say yes.
- **`kinds`:** other rules for some kinds of change, by the relation, and for what a topic sets by the part: `{ 'settings.order': { need: [3, 4] }, bind: { need: 2 } }`. A proposal has to meet the rule of each kind in it, so a statement that names two parts of the settings has to meet both.

A person has one voice, however many devices they have. Only those have one who were here when the proposal was made: a part is taken of them.
The last word of each counts. `{ for: voter }` gives one's voice to somebody else for this proposal (`app.voterOf(account)` is their name). A
rule sees voters by a name made of a hash. It says nothing about the person, and no rule may ask.

**`noticeMs`: whoever goes by the rules sees a change before it holds.** A change of the log's rules that has passed waits that long. Then any member carries it out
(`carryOut`). Up to that moment, also after the notice, another proposal can withdraw it. If something it changes is different by then, it is judged anew against what is
in force: of two that contradict each other the first one carried out holds. With a notice, nothing but a decision changes the rules, whatever `gated` names, and the decision
has the `bind` and `govern` that this takes. So a member who holds neither can propose it.

**`votes`: the voices stand in a domain of their own.** At most 64 people decide in the authority itself, since every device loads that at the start. For more, begin a domain with the genesis
(`settings: { decision: { readers: 'public' } }`) and bind the program that counts there, to `decision/*` and `decision/*/*`. A voice is a command to `decision/<vote>/<part>`. The rule is then the program's setting:

```ts
const modules = await seedStandardModules(app.cas)
await app.bindTopic({ module: modules['chronolog/votes'], ...votesBinding({ need: [1, 2], of: 'voices', least: [1, 10], voteMs: 7 * DAY }) })
await app.setQuorum({ gated: ['govern'], approvers: '@signed-in', votes: 'decision', noticeMs: 14 * DAY, fallback: ['acct:ann', 'acct:ben', 'acct:cem'] })
```

`propose`, `endorse`, `voice` and `carryOut` are the same for both. Here `carryOut` first has the voices counted, then shows the authority the outcome. An outcome counts only under a root
that the votes' domain has made final by its own finality, and the authority keeps which root that was. If another final root shows the opposite during the notice, neither holds, and the program
in force decides again. Such a quorum needs a notice.

**A program of one's own** takes the place of `chronolog/votes` in that domain, for any way to decide. It is bound to `decision/*`, and its config lists the commands that make a vote's topic
(`instanceCommands`). The host tells it in `tx.ballot` which proposal this is about, of what kinds, since when, how many may vote, and by what name the author votes (`voter`, null for whoever has no voice).
It writes `outcome` into the state of `decision/<vote>`, once: `passed` or `refused`. It is a program like any other: rebound, or following a release line, under the same checks and laws. In the authority itself only the
standard rule counts, which is a part of the protocol.

**A way to decide is replaced by the one in force,** with its notice, and never by the word of the new one. That goes for the quorum, its program and the program's settings, the rule for the
signers' steps (`signers`), and who confirms accounts. So a log can begin with named governors, go on to the votes of all its members, and from there to a rule that they
write themselves, on one genesis (`log-governance.test.ts`).

**It can't lock itself out by accident.** A quorum is refused (`AUTHORITY_QUORUM_LOCKOUT`) if fewer people than it needs could decide, if its domain has no program or one that can't make the topics, or if those people may
not write there. The same goes for any change that would leave too few. What remains is that nobody comes, or that the program is wrong. For that there is `fallback`:

- *Who holds it:* the accounts the log lists there, and only the program in force changes the list.
- *What it can do:* more than two thirds of them can put themselves in the place of the approvers, with the standard rule, and nothing else (`propose(…, { fallback: true })`).
- *How long it takes:* the notice and 30 days more, and until somebody carries it out the program in force can withdraw it.

**Letting people in.** Where the approvers are `@signed-in` or `holders:<cap>`, letting somebody in by hand gives them a voice, so it takes a decision. Signing in does not. Where they are a group or a list of names, neither does. Making an account an approver by a grant or a group takes one in any case, also before they have a
device here, and once their time has ended also to bring them back.
An invitation to a role that gives a voice takes it when it is made, and not when it is redeemed.

#### Who confirms accounts

`trustedIssuers` in the genesis is only the beginning. `setIssuers(keys)` names them all anew, and is a rule like the others: with a quorum it takes a decision, and it waits for the notice.

- One that is taken off confirms nobody from then on, and requests that wait on its word go. Whom it confirmed before stays.
- The decision can say otherwise: `setIssuers(keys, { outFromMs })` puts out the devices that rest on that issuer's word alone, of people who came since that time (to the minute). Whoever is real among them signs in
  again with another issuer. Somebody a member vouched for stays, and so does whoever another log let in.
- **A stolen issuer key lets in people who don't exist, so taking one off is quick:** `changeSigners([{ distrust: [principalOf(key)] }])`, a step of the log's signers. With two of the
  owner's keys it holds at once, with one alone after the signers' waiting time. It never adds anybody.

*Open:* who validates can be named by a role (an `order` with `roles`). A grant of that role then waits, as the table has it.
Whether a member who takes a seat by a rule in force needs no waiting is for the consensus to say.

### 2.10 Rights that others can check

Another log, a page or a Space often asks one thing only: may this device do that here? It holds a signed root of the log and wants a short
proof, not the roster. For that the authority's state has two more shapes beside its registers. The fold writes them, and works out what stands in them with its own `can`:
there is one rule for what somebody may do, not two.

- **`seats`** is a list with one record of 64 bytes for each person: an account, or a key that acts for none. A keyring has no seat of its own.
- **`audience/<name>`** is one row for each question: who holds all of these capabilities on this target?

Between the two stand **cohorts**, numbered groups of people who come to their rights in the same way: a group, one role granted directly on one target, or what a list gives.
Cohort 0 is everybody signed in, 1 the agents, 2 a key without an account. A seat says which cohorts its person is in, a row which cohorts are enough. So a grant to a group of 100,000
writes the rows it touches and no seat.

| An act | Writes |
|---|---|
| A right granted to a group or taken from it, a role changed, a target cut off | the audience rows it touches |
| Somebody joins or leaves a group, a device comes or goes | that person's seat |
| An audience declared, by whoever holds `govern` | its row |

Each role asks for itself on the page, by its own name. A page declares up to 64 audiences more (`declareAudience`), with up to 8 capabilities each. A cohort stands in a row only if it
gives *all* of them. Somebody who holds one through a group and another through a grant is not in it.

**A seat's record is two digests:** one of 64 bytes that only a proof without a name opens, and the root of a small tree of salted slots, one for each device and each cohort.
The slot of a device that is in the log on a sign-in's word alone holds `SHA-256("chronolog/seat/on-a-sign-in/v1" ‖ its id)` in place of the id, so whoever is shown it knows that too. To show
a right by name takes two slots, the seat's place in the list and the audience's row (`session.showRight`, `checkNamedRight`), under 1.5 KB. It tells the device, the number of the seat and the
one cohort asked about. A person has room for 1,024 devices and cohorts together (`AUTHORITY_SEAT_FULL`). The bytes are in [STATE_TREE](STATE_TREE.md) §8.1, with vectors for TypeScript and Rust.

**Ends** stand in seats and rows as whole minutes, rounded down, and whoever reads them compares. Nothing is written when one passes. `refresh` writes the seats of up to 256 people anew, where
some of their cohorts have ended. Any member may. Nobody needs that but to show a seat elsewhere, so with the first one the log knows that others go by it (`askedMs`), and its
signers sign each change of rights from then on ([Going by another log](SHOWN.md) §1).

**`lost`** in a row is the time in ms of the last act by which anybody lost that right. Whoever let somebody in under an earlier root lets them stay without looking again as long as
`lost` lies before the authority's **closed** cut that the earlier root names (`passStands`). At the same millisecond, or with a root that names no closed cut, they look again. It is
never the time of an open root: a removal dated before it may still arrive.

**`left`** beside it says whose seats those were: up to 32 numbers with their times, and since when the list is whole. So another log that let people in by this row
([Going by another log](SHOWN.md) §1) looks at these again and at nobody else. When a whole cohort loses the right, or more than 32 do, the list starts anew, and everybody is looked at.
Whoever is shown `left` learns those numbers and times, and no key, account or reason. Showing one's own right by name leaves it out.

**Removing.** `removeDevice` takes one device and leaves the person the rest, also where the page knows them only by their seat in another log. `removePerson` takes all their devices and keyrings, what they were granted, and their groups. Neither a sign-in,
nor a list, nor an invitation from before brings that person back; a new grant to the account does, or a new invitation. The seat keeps its number, and whoever returns gets it again.

#### The two secrets of a seat

A person can also show a right without saying who they are, and vote once without a name. For that their devices share two secrets in each log, made by the first one unasked:

- **The changing one** is made anew when a device of the person is removed, which knows the old one. Until then the seat stands *vacant*: nobody can prove anything with it.
- **The lasting one** never changes, so what somebody did once and for good stays done.

`seat_secret` gives the log a digest of each, and the log makes the commitment that stands in the seat. The lasting digest comes with a seat's first secret and is refused ever after
(`AUTHORITY_SEAT_SECRET`), whoever asks. In a join the two count only where the seat has none: a second device must not give a second vote. `secretSince` says since when a secret counts. A question takes only secrets from before
it was asked, and at the same minute the answer is no (`secretCounts`).

Each secret travels in a lockbox of its own, `seat:<its digest>`, which the service takes only between keys of one person:

| | Goes to | So |
|---|---|---|
| Changing | the person's devices and the keyrings they keep | a new device has it with nobody else online |
| Lasting | devices only; to a keyring only if the person picks it (`seatSecrets.keepLastingWith`) | nobody who can open a keyring finds what the person did without a name |

- *No device or keyring left that holds the changing one:* the person asks for a new one (`seatSecrets.renew`). Rights by name work all the while.
- *Lost the lasting one too:* nothing more can be done for good from this seat. Whoever may let the person in can give them a **new seat** (`newSeat`), and never they themselves: to everybody who counts
  seats that is one person more. The old seat stands empty under its number, and `lost` moves for every right it led to.

### 2.11 Who signs for the log

Signatures of a log's devices make its roots, close its authority and, in somebody's Home, keep the list of their logs. Who may give them stands in lists, `roots`, `closings` and `list`, and
`closings:<domain>` where a domain names its own. **Only a step changes them,** never a grant: a new device reads and writes at once and signs nothing until a step lets it in. All steps of a
log form one chain, whatever they change, so two of them are never in force side by side unnoticed.

The first lists come from the genesis. `closings` is whom the finality names. **`roots` is the creator's key alone unless `signers.roots` names others (`{ keys, quorum }`, one weight each), also where a service closes:** a new device believes only the genesis at first, and
a service that signs roots could show it anything. `createLog` never puts one there by itself. The list counts for every domain, also for one with an order: whoever orders says which batches count, and `roots` what the state is
after them. A key that orders is on no list, so a validator has a second key there. A list that nobody is on is refused.

**One signature is enough for `roots` and `list`, also when more devices are on them.** How many are needed is a setting of the list that a step changes (`quorum`: `'any'`, `'majority'` or a number). In a log of a group it is as many as a step takes. `signers.list`
names the first keys of `list` in the same way, and with `keys: []` the log never exports anything.

After that three keys of the owner count: **the passkey, the recovery code, and more than half of the standing devices.**

- **Two make a step at once. One alone waits** until those whom the log names (`signers.by`) have counted the days (`waitMs`, 7 days by default). At least half of them have to say so: one named, that one;
  two, either; three, two. With three, one that lies alone or is gone decides nothing. Each counts by its own clock, from when it saw a key behind the change, and gives
  its word once after each list. Where nobody counts, one key alone waits for ever.
- **A device and any of the three keys stop what waits.** Not a device alone: a thief who has unlocked one could stop an owner with only the paper code left, for ever.
- **A key hands on its own place with one yes** of another of these devices or proofs, and at once: whoever asks is the key itself, and the change only puts a new key where it stood, with just what it had (`handsOn`). It gains nothing by that.
  So a service that lost its votes goes on under a new key, without days that it would have to count itself. With any other change beside it, the rule is as for every change. In a group a device takes a step of the group.
- **Whoever removes a key removes what it handed its place on to** (`handed`), however often it went on from there: a stolen key could else outlive its removal. A key that handed on its place stands nowhere again.
- **Helpers** with enough weight together are the recovery code, not a key beside it.
- A keyring that is one of the owner's proofs is replaced by a step only. A passkey among them also [approves](APPROVALS.md), if it is let in as a keyring and the log asks for approvals. The service's key is no part of "more than half".

Every yes and every no is a fact of its own (`signers_ask`, `signers_say`), and names the step in force. The one that was missing makes the next.

- **One ask waits under each key,** and a second one is refused (`SIGNERS_WAITS`). An ask with a device *and* a key behind it ends the others, since these two could stop them anyway. In two acts somebody with a copy of the
  passkey would get in between.
- **Nobody takes a yes back** with the same key, for the same reason.
- **A step ends all that waits.** Whoever still wants it asks again, and the days begin again.

**What devices do by themselves.** A person has several devices, and nobody should have to think of the lists.

- **A device that governs the log and signs nothing asks to be let in,** once it is confirmed (§2.15), with its own key alone (`{ admit }` of itself). That is no key's yes, so it holds nothing up and never happens by itself. Whoever lets such a device in with `admitMember` or `approveJoin`,
  and is one of the owner's devices, asks along or says yes to it.
- **No device says yes unasked** to what another device asked for. To a restored service that hands on its place, the first device that governs the log does.
- A passkey's key is not in the page: `proofs` and `with` take the approval window in its place (`openApproval`, [approvals](APPROVALS.md)), which shows the change and signs it.
- `letSign(device, { proofs })` is for the dialog that adds a device: with passkey and code it signs at once, with one of them after the days. Nobody has to come back for it.
- `removeDevice(device, { proofs })` and `removePerson` remove and make the step in one act. The service refuses what the removed device sends from then on. Everybody else does once the step holds, and `refusedFromMs` says when: now, a day to come, or
  `null` if these keys are not enough. A device that signs nothing yet and removes another takes its place in the same step. `stands` says whether the logs that go by this one hear of it now ([SHOWN.md](SHOWN.md) §1).
- `whoSigns()`, `signersWaiting()`, `changeSigners(changes, { with, insteadOf })` and `answerSigners(ask, { no, with })` are for everything else.
  A tab whose session runs in a Worker has them too. There the session's device signs, and `approved` adds a passkey in its window ([approvals](APPROVALS.md)). `device: false` leaves the device out.

**Who orders a domain** is changed by a step too (`orders`), and by nothing else: the change has the domain's whole new finality in canonical bytes. One step can name several domains. A key that ordered here and was
replaced never comes back, and a device of the log never orders. Refused is also a domain whose orderer stays the same, and one whose finality is sealed. Every step, whatever it changes, begins a new segment of the finality
in each domain that has an order, and its orderer goes on under it ([sovereign domains](SOVEREIGN_DOMAINS.md) §2).

**Where a domain goes on whose voters are too few** is said by a step as well (`goesOn`). Every time is decided by those who had the vote then, also the time up to the removal of one of them. If one of two is gone for good, or
the only device is lost, nobody closes that time any more. So the step names for each such domain a time T and the last votes there are of those before (`{ goesOn: { app: [T, [vote ids]] } }`):

- **Up to T these votes decide, each with its voter's votes before it, and nothing else does,** as an agreed closing would. A vote of theirs that turns up later, or that somebody with a stolen key signs, changes nothing.
  If a device lacks one of them, or they don't reach T, nothing after them is final there.
- **After T those have the vote who have it after the step.** They list what they hold from then on, so what one of those before wrote or listed at the last isn't lost by that.
- **What a device called final after T by other votes goes back.** It says so (`givenUp(domain)`, `onGivenUp`), and its own writes among it are written again. That happens where the one who is gone went on voting out of everybody's sight.
- **A domain that isn't named closes the time up to the step by its own voters,** as after every removal. So a step names one only if too few of them are left, and no votes only if nothing was ever closed.
- T is before the step and never before where the domain went on from earlier. Refused are also domains with an order, which goes on from its last batch, those settled by topics or by members who are present, and those whose orderer the same step names.
- **Where somebody orders the authority itself, the step that replaces them names their last batch that counts** (`{ goesOn: { authority: [its time, [its digest]] } }` beside `orders`; time 0 and the chain's genesis head if there is none). It is judged by the registers right after that batch,
  and needs nobody to place it. What came after that batch falls away, and the next orderer takes it in again ([ONE_TREE.md](ONE_TREE.md#who-orders-the-rules)). Without `goesOn` it is an ordinary change, which the present orderer places as the last thing they do.
- In every other domain it counts once the step itself is final. In the authority it counts at once, and whoever votes after it decides about the step too: those before it could have closed its time without it.

`changeSigners`, `removeDevice` and `removePerson` name all this by themselves: the time that is final (of ordered rules the last batch) on this device, after they asked the service for the votes it has. Where one key alone asks, and the step comes days later, they do so
only if the log has waited for one of those who go for longer than `intervalMs`. If that one comes back in these days, stop the change and ask anew. `goOnWithout({ with })` is for a log that waits for somebody
who is off the page already.

**A log of a group.** `signers.need` says whose a log is. `null` is one owner, as above. With a number the log belongs to a group, and `need` of its `devices` make a step at once.

- `need` is more than two thirds of them, in the genesis and after each step: 1 of 1, 2 of 2, 3 of 3, 3 of 4, 5 of 7. One who is gone or silent holds nobody up, and three of four replace them.
- There are no proofs, no helpers and nobody who counts days. A no is no more than silence, until too few are left for a yes.
- Each person is there with one device. When a member changes their device, that takes a step of the group: it removes the old one and lets the new one in. Accounts come after the genesis, so
  there each key counts by itself.
- **List two or three people more than a step needs,** such as 5 of 7. With 2 of 2 or 3 of 3 nobody may lose their device: then no step can be made any more, not even the one that replaces it.
- Two proposals can be open at once, and a member may say yes to both. The first with enough yeses, in the order of the log, is the step.
- **It says who governs, not who orders.** The same step can name who orders, and these may be other people.
- `quorum({ gated, approvers: 'signers' })` has the same devices approve proposals, and as many as a step takes. So there is one list of who governs, and only a step changes it.
- An owner becomes a group, and a group one owner, by an ordinary step (`{ need }`), by the rule of the list before it.

**Going back.** Of two steps after the same list the one with more keys behind it counts, passkey and code before any other two, for as long as `waitMs` of the list before (`goesOver`). So a thief with the phone and the passkey
has the page for a while and not for good. Between two with as many keys the first one stays, so in a group nothing goes back. What stands against each other are the keys of the former list, with its helpers.

- `former` names the steps without both proofs that can still be gone back over. There are at most four; a further one is refused (`SIGNERS_FULL`) and never pushes out an older.
- **As long as one stands there no wait gets shorter,** whoever asks. A thief's first step names proofs of their own, and with these they would have "both" for the second. Otherwise a shorter wait takes both proofs, or an ask that waited.
- **Whoever asks for the stronger step names the step before the weaker one,** and so do those who say yes. It goes by the devices, proofs and helpers of then. Until it has more keys behind it than the weaker step, that one stays in force.
- **Then all is as if the weaker step had never been:** the lists, whose votes end, and who orders each domain. Steps that came after it go with it. Votes and batches that stand on one of them count no more.
  Everything else stays: a member who was let in meanwhile is still one, and has to be removed.
- `signersBefore/<number>` keeps what a step changed, for as long as the log can go back over it. After a step that a sign-in alone made that is until somebody confirms the device (§2.15). After going back an ask from before is not taken up again.
- A reader who walks the chain from the genesis ends with the same step, by the same rule, if it is shown both (`walkSteps`). It is shown them in the order in which they were made.

A step's hash covers the log, its number, the step before, the changes and each list by its own hash. So a reader follows one list with the hashes of the others. Each is the SHA-256 of canonical CBOR. A chain of seven with all their bytes
is in `packages/authority/vectors/signers-v1.json`, for readers in other languages. `packages/authority/src/signers.ts` is the whole rule and knows neither clock nor
log. A ledger keeps the lists of its people by the same one.

### 2.12 Circles

**Which one to take.** If a whole domain is only for certain roles or groups, make it private and cut off its inheritance; whoever governs the page can still read it. If a few members want to
share single cells that nobody else can read, not even whoever governs the page, they start a circle.

A circle is a key group like a private domain's: epochs, boxes and what makes a new key due are the same. Only who is in it is said differently. It is listed, by its own keepers, and on
`keys:circle:…` nothing counts but that list and `read` on the page. No role, grant, group or quorum leads into one, and nothing can be granted, cut off or sealed there.

`circle` says who is in it from now on, in three lists: `keepers`, `members`, `gone`. The first entry with a new id starts the circle. The id holds the starter's own, so nobody starts one under another's name.

- **A keeper** adds and removes anybody. **A member** removes itself, and adds or removes other devices of its own person.
- **Members are keys, not people.** Whoever governs the page can bind a key of their own to somebody's account, so an account must not be enough. A person's new device is in the circle once a
  device that is in it, or a keeper, says so; signing in or being let in to the page does not do it. A recovery code can be a member too. Then a new device opens the cells with nobody else online.
- **Whoever stops reading the page is out of every circle,** in the same step, and does not come back into one by coming back to the page.
- **Every change of people makes a new key due.** Whoever makes the change makes the key with it. If somebody left by themselves or was removed from the page, any member who stays makes it, whichever
  device is there first. Until then nobody's device seals anything more (`CIRCLE_KEY_DUE`).
- **Without a keeper a circle only gets smaller.** `circlesLeftWithoutKeeper` names the circles this would happen to, for a page to ask first and offer to name another keeper. Afterwards the
  members start a new circle.

**For a page:**

| | |
|---|---|
| `startCircle({ keepers, members })` | this device keeps it; name a person's every device |
| `changeCircle(id, { keepers, members, gone })` | with a new key |
| `circles()` | who is in which |
| `sealFor(id, value, place)`, `openSealed(cell, place)` | a cell for its members, and what is in one. `place` is where it stands, the row and the column, say: put somewhere else it does not open |
| `shareCircleHistory(id, member)` | who comes in reads what is sealed from then on; this hands them the earlier keys |

A program sees a cell and not what is in it. It can ask whether the writer is in the circle, `ctx.inCircle(id)`, and in SQL `chronolog_in_circle(id)`, so a row's rule can say who may write such a cell:
`chronolog_in_circle(json_extract(NEW.salary, '$.circle'))`.

**What others see.** Others on the page can see that a circle exists and who is in it, not what it's called or what's in it. Keep its name in a cell sealed for the circle. The service that keeps the page
sees that too, and how long each cell is. Whoever was in a circle keeps what they have read. A member that has not heard yet that somebody left can still seal under the key they have. A copy of the page
has the cells and not the circles.

### 2.13 What works for a person

An agent, a script or an app on another page often needs a key that does something for somebody. Such a key must not be a device of theirs: a
device has all they have, counts as them and lets others in. There are two ways, and one rule for both.

**The rule: whatever works for a person never has more than that person.** It holds the lesser of what it was granted itself and what they hold
now, until whichever ends first. The module works that out in one place, so programs, key groups, audiences and other logs
all see the same. If the person loses a right, whatever works for them loses it in the same step.

- **Some rights are never lent:** `admit`, `courier`, `bind`, `govern`, `seal` and `anchor`. Whoever says who is in, what the rules are or what is final does it themselves.
- **It has only what it was given by name:** a grant to it, to a group it is in, or to `@anyone`. Nothing for being signed in, for an organization or for standing on a list.
- **A key group opens all of its domains.** So it has that key if it may read every one of them, and if the person has the key. A grant that would let it read some
  of them and not the others is refused, with the names of the others.
- **Where the person has to decide, it decides nothing:** it is no approver, no guardian, no signer of the log, and a page that only such keys govern is governed by nobody.

**A key with a limit** (`admit { key, worksFor, page? }`, with its grants in the same entry; `app.admitLimited`)

- Its person's own device lets it in, without `admit`. Where every device is approved, that takes somebody with `admit`. Whoever has `admit` and
  holds all that the person does can let one in for them.
- **Nothing is added later.** Its grants come with it. Taking one away is possible. For more, let in a new key.
- **It never becomes a device,** of this person or of anybody, by a sign-in, an invitation, an approval, a recovery or a grant, and not after it was removed
  either. For that the key has to be new to the log. `worksFor` stays for good.
- It has no seat: that would be the person's second vote. So it can't show a right to another log.
- It writes under its own id. `members()` shows whom it works for, which page it is for, and which device let it in.
- Its person removes it like a device, and so may whoever removes people. It goes when its person is removed. At most 64 work for one person at a time.

**The same by a sign-in.** The host's attestation can carry the limit (`issueJoinAttestation({ limit: { grants, page } })`, signed with the rest). Then a page that takes the host's word
lets the key in with every other device off, and it has that limit and nothing more. A page that approves each device keeps the limit with the request, and `approveJoin` lets
the key in with it.

**A job** lasts longer than the person who answers for it. It is an account with a seat of its own, and what it is granted is granted to `acct:<job>`. It has one key at a time. Two entries make and change it:

| | |
|---|---|
| `responsible { job, person }` (`app.setResponsible`) | needs `admit`. Without `person` nobody answers for it |
| `accept { job, key, signature }` (`app.acceptJob`) | by that person's device. The new key signs along, over the job, the person, itself and the log (`offerForJob`), so nobody can give a job a key that somebody else holds |

- **It works once both have been said,** in either order. If the person accepted before, their key takes over at once. If not, the job rests until they do.
- **The old key ends with the change of person,** not with the new one's yes. A new key from the same person replaces the one before.
- Where each device is approved, a new key waits until somebody with `admit` says `responsible` again.
- When its person is removed, a job rests and keeps its seat, its grants and what it wrote. Then somebody else can answer for it.
- `removePerson(job)` ends it for good: by whoever may remove people, or the person who answers for it, and not with the job's own key.
- A person answers for a job, never another job. A log has at most 128 jobs. Each stands in the row of every audience that it belongs to.

**Keys of a private domain** come from a courier, as for everybody. What works for a person also gets them from that person's own devices, so nobody else has to be online.

**Two hints in `admit`.** `hostHeld: false` says that the service never had this keyring's secret. Left out, it has. Such a keyring can stand on the list
of a Home, but it can't be one of the owner's proofs (§2.11), and it governs nothing and confirms nobody (§2.15). `hostKey` is a second key of the device, by which a service knows it that is not to know the page's people.

### 2.14 Rights that end by the clock

A grant or a membership may have an end (`untilMs`), and so has everything that somebody has by another log with `age`. Nobody writes anything for it to end. But the date of an
entry is its author's word, so on a page where nothing happens somebody whose right has ended could still write and date it before the end.

**So the end closes the domain.** Those who vote on it close it past the end, and from then on nothing dated before it gets in ([FINALITY](FINALITY.md)). `endsIn` works out the ends of each domain
from the registers: only those at which somebody can do something for the last time.

- **Ends wait for each other.** One vote closes past all that have passed, at the latest an hour after the first of them (`END_WAIT_MS`). **For so long can somebody still date back.** Where every device
  is approved (`approvalScope: 'every'`) the vote comes at once. A vote for anything else that happens before does it too.
- **No vote** for an end that was moved before it came, for whoever may go on by another right, and for a sign-in that runs out: whoever signs in again may do the same. A thousand guests a day cost
  nothing, and a thousand people a day with an end of their own at most 24 votes.
- **A guest whose sign-in has run out** can date back until somebody votes on the domain next. They could as well sign in again, so nothing is gained by it. If their account is put out (`ban`, `removePerson`),
  that is an entry, and it closes like any other. If the account was closed only where they signed in, the log knows nothing of it: whoever is not to write any more has to be put out here.
- **What was written in time and arrives after that,** or was written while the right was over, waits on its author's device (`pending: { reason: 'right-ended' }`). It goes in by itself, with a new date, once they
  may write again. Being out counts more than the date. Where somebody took the right away, the author is told that it is refused.

### 2.15 A device that only signed in

A service says of a key that it signed in as somebody. It can say that of any key. So a device that came by a sign-in **reads and writes** as its person, and no more. It lets nobody in, removes nobody, gives and
changes nothing, seals no keys to others and signs nothing (`CONFIRMED_CAPABILITIES`): `AUTHORITY_UNCONFIRMED`. Rights that an app defines itself stay with the sign-in, and a program that wants more looks at `tx.confirmed`.

**One of these confirms it,** once and for good. `status.confirm` names those there are, and `app.confirmDevice()` does it:

- another confirmed device of the same person, their passkey or their recovery code (a keyring with `hostHeld: false`, or one of the owner's proofs);
- somebody who may let people in, for whoever has no more rights than they have themselves;
- a step of the signers that lets the device in (§2.11).

**Most people never meet this.** It takes nothing for whoever begins a log, for whoever comes by an invitation to more than reading and writing and had no such rights before, and for the first device of whoever a log was made for, as long
as nobody ever governed it. Where a device is named by its key, the log says itself whose it is.

**A keyring whose secret a service has** is no more than a sign-in. It lets devices in and hands on keys. It governs nothing and removes nobody, and whom it lets in is as unconfirmed as before.

**Four digits.** `compareDevice(device)` gives the number that the new device shows (`deviceNumbers()`), if both are there. With the same on both, the key is that of the device in front of the person, and not one that a service
made up. After `deviceDiffers`, or two exchanges that broke off, there are no more numbers until a device was confirmed in another way.

**Whoever has no other key left** can wait: `confirmDevice(id, { lost })` asks for the days (`waitMs`, 7 by default). Only an owner who set up neither passkey, code nor helpers can do that, and only in a log whose keys some
service has, since nobody else could hand them on.

- **Every older key stops it,** with one no: that person's devices, and those of others who may let people in. They all see it in `signersWaiting()`, with the day.
- **Somebody else counts the days** if there is anybody: a device of theirs that may let people in, by its own clock, from when it first heard of it. A sync does it. Else the service that vouched for the sign-in would count them alone.
- **Nothing has happened before the day.** What `lost` names has all its rights until then. After it these devices are out like any that was removed: they get no new keys, and what they write doesn't count.
- **Each of them still has one act: to take the page back** (`takeBack()`). With it they are in again, with all they had, and the device that came by the sign-in is out, with all that came by it: whom it let in, what these gave, their
  invitations, and what they sealed. Every older key can do that, however late.
- **It ends when an older key confirms the new device.** Keys that the new device made itself don't count, and neither does anybody with fewer rights than that person.
- **Until then nothing takes anything from an older key:** no right, no account, no place among the signers, and not by a second takeover (`AUTHORITY_OLDER_KEY`). There can be four at a time.

`takenOver()` lists such devices for everybody it is about. A page should say it plainly, such as: "On 3 January a new device took this page over by a sign-in alone. Your old phone can still take this back. Confirm with your recovery code or
another device to end that." So a service that lies never keeps the owner out for good, and whoever finds the phone can't quietly read on. They can do one thing, and everybody sees it.

**The yes that ends it is a late one:** `signers_say` with `{ yes: true }` to the ask that made the step. The step stays the same, with the same hash, and has a key from before behind it from then on. That matters to whoever only reads the steps, such
as other logs and programs, and sees none of the people here:

- They go by no step that nothing but a sign-in stands behind (`standsAlone`), and by none after it: `walkSteps` refuses it, unless it is asked for the claim itself. Until the yes, the page counts for them as it was before.
- They take the yes of whoever was on a list before the step and after it. Where the person had no such key left, and somebody else confirms them, other logs still don't know that somebody, and let the person in by a yes of their own.
- Where the page was taken back, they are shown both steps (`StepRecord.over`), since one act was enough for the second one only because of the first. If a key that is on no list took it back, the next of the owner's devices says yes to that by itself.
- A new device of this log takes the step as it is, since the log's own rule let it in, and sees it in `takenOver()`.

## 3. Mapping every authority relation

A statement's own case checks its form, its proofs, and rights to change things other than rights. Whether a change of rights is its author's to make is
judged once, at the end of the entry, by its effect (§2.6).

**Judged by their effect alone:** `grant`, `revoke_grant`, `group_member`, `target_policy`, `revoke_keyring`, `admission_mode`, `ban`, `responsible`,
`invite`, `redeem`, `join`, `remove_person` of an account.

**The statement also asks** (with the effect judged too, where it changes rights):

| Relation | Capability (target) |
|---|---|
| `admit`, `approve_join`, `decline_join`, `member_wrap_key`, `new_seat`, `remove_person` by a seat | `admit` (page); none for one's own device that signed in, or for what works for oneself. `new_seat` also takes all the person has |
| `revoke_device` of a key already out | `admit` (page) |
| `revoke_invite` of an invitation that is over | `admit` (page) |
| `accept` | `read` (page), as a person's device |
| `role`, `capability`, `default_role`, `quorum`, `issuers`, `hosts`, `source`, `guardians`, `approval`, `history_retention`, `route`, `audience`, `settings`, `registry_entry`, widening `approval_scope` | `govern` (page). In a log of one owner `approval` takes a device of theirs; once it is set, an approval ([approvals](APPROVALS.md)) |
| narrowing `approval_scope` | `admit` (page) |
| `settings` with a topic alone, right below a name whose `*` has settings | `introduce` (that topic): it begins a domain ([topics as a tree](TOPIC_TREE.md#domains-that-begin-later)) |
| `source` with a `domain` | `bind` (that domain) |
| `seal` | `seal` (T), and every capability of what it freezes |
| `bind`, `rebind` | `bind` (topic) |
| `release`, `unrelease`, `branch_policy` | `bind` (branch) |
| `wrap_key`, `display_name` (own) | `read` (page) |
| `group_epoch`, `group_pseudonyms` | `courier` (keys:g), or `write` for a stale group or one whose current epoch a reader's expiry passed (`group_epoch` only: the healing rule). For a circle's key: being in it |
| `circle` | being one of its keepers, or a member for itself and its own person's devices; to start one, `read` (page) (§2.12) |
| `withdraw`, `hide` | `moderate` (page) |
| `recovery_*`, `recover`, `signers_*`, `propose`, `voice`, `carry_out`, `outcome`, `withdraw_proposal` | their own proof (guardians' shares, the signers' lists, the quorum) |

**One encoding per state.** Each relation is written in one form, `[relation, { field: value }]`
(ENTRY_FORMAT.md §12), and any other is refused (`AUTHORITY_MALFORMED`): an `admit` with two of
account, scope and `worksFor`, an unknown field, a value written another way. The committed registers (`toRecord`, the
`authority-index/v8` rows) hold every register whether it is empty or not. An unset scalar
(`defaultRole`, `quorum`, `guardians`, `historyRetention`, `approvalScope`) takes its
row with its unset value. So a state has exactly one root, whatever the history that reached it,
and no field is kept out of the root just so that older roots stay the same.

## 4. What a log starts with

A genesis names the program of rights (`rights`) and the role set (`roles`), both by the hash of their content, and carries its first grants: the creator's
account is `owner`, a signed-in page grants `@signed-in` a role, an open page `@anyone`, and templates add program capabilities and roles of their own
(Team: `member`, `billing`; §7). A genesis that names another program of rights is refused (`RIGHTS_UNKNOWN`). A log binding a program of rights of its own
is to come, as an ordinary registry entry `rights`.

## 5. One module

`rust/core/rights`, built to `packages/authority/wasm/rights.wasm`, is the only place that says what somebody may do. `@chronolog/authority/rights` gives it
people, words and places as it has them, and keeps its answers. It runs in browsers, Workers (Tendriller's server), Node and the kernel's worker. It reads rows
and nothing else: each call begins with the memory that the module was compiled with, so only the rows and the question make an answer.

`packages/peer-session/src/authority-rights.ts` makes the rows from the registers and asks:

| Function | Answers |
|---|---|
| `can(state, p, cap, target, at)` | whether they may |
| `holdsWithin(state, p, cap, at, domain)` | whether they may on the domain or on anything in it |
| `rightUntil(…, target)`, `withinUntil(…, domain)` | until when; `NOT_HELD` if they may not at all. `can` and `holdsWithin` say yes exactly until then |
| `capsOf(state, p, target, at)` | everything they may do there |
| `subjectsOf(state, p, at)` | whom they act as, and every set they are in |
| `holdersOf(state, cap, target, at)` | who holds a capability: people, keys that act for nobody, sets that nobody lists |
| `cohortsOf`, `cohortUntil` | what seats and audiences are made from ([§2.10](#210-rights-that-others-can-check)) |
| `judgeChange(genesis, before, after, by)` | whether an entry's change of rights is its author's to make (§2.6) |

To keep committees bounded, `anchor` goes only to keys, accounts and named groups. A grant of it to `@anyone`, `@signed-in` or an org group is refused with `AUTHORITY_ANCHOR_UNBOUNDED`.

`LogAuthorityView.whoMay` is the one way to ask about a cut: `can`, `words`, `holders` and `inCircle`, each at a target. The fold, `ctx.can`, `chronolog_can()`, a session's `can` and
a command's `needs` all go by it. A program's question is about the topic that runs, unless it names another place ([how](RIGHTS_IN_PROGRAMS.md)). What the log refuses for want of a right
it calls `AUTHORITY_ASK:<word>@<place>`, and `lacks` has the parts.

## 6. Identity, handles and Unix accounts

### 6.1 Handles are signed self-facts

```
{ relation: 'handle', handle: 'alice' }                       // authored by the principal
{ relation: 'handle', subject: 'acct:bob', handle: 'bob2' }   // moderation rename, `moderate` + D
```

**Chosen: a fact the principal signs itself.** Not host-attested. The reasons:

- **Peer-to-peer.** Every replica verifies the device signature, and no host DB is an authority
  over page identity.
- **Privacy.** The page handle is chosen per page. A pseudonym signs its own handle (§6.4), so the
  account never appears.
- **Pseudonymous pages need it.** The host cannot rename anyone, and it never learns which handle
  a pseudonym took.

A verified provider identity is a separate, opt-in claim, never the handle. For example,
"github:alice" can be carried in the join attestation and shown as a badge.

**Grammar.** `^[a-z][a-z0-9_-]{0,31}$`, the portable POSIX user name. So the Linux name is the
handle itself, with no second sanitizing step on replicas. Sanitizing happens only on the client
when it derives a suggestion (below).

**Reserved.** These cannot be claimed:

- `SYSTEM_NAMES` (`accounts.mjs`);
- the `anon-` prefix, which belongs to generated names;
- role and group names (§6.3);
- retired handles.

**Uniqueness.** Within the page, handles, role names and group names share one namespace. A
claim for a taken or reserved name is not refused, because a refused write would be a lost
write. The fold assigns the first free `name`, `name2`, `name3`, … (truncated to 32 characters)
in authority-log order, and the claimant's app sees its assigned handle as a revision. Every
replica folds the same order, so every replica assigns the same handle.

**Renames** are new `handle` facts. The old handle is retired for everyone else and kept for its
former holder, who may take it back. So an attacker can never pick up `alice` after Alice renames
and collect her mentions, `ls -l` output or mail.

**No handle yet.** Until a principal claims one, its effective handle is generated:
`anon-<adj>-<noun>` from `sha256('chronolog-anon-name/v1:' + principalId)`. This is
`friendlyAnonName`. Collisions are de-duplicated in uid order. Nothing
needs to be authored before a first command.

**`display_name` stays separate.** It is free text (1–64 characters, not unique) and is what
people see. The handle is the `@handle` beside it, and the Linux name.

### 6.2 Tendriller handle and page handle

The Tendriller account name lives in the server DB (`accounts.display_name`, the GitHub login as
a fallback). It is a suggestion only, and it never reaches replicas. On a normal page, the join
flow pre-fills the page handle from that name, sanitized: lowercased, other characters replaced
with `-`, leading non-letters dropped, at most 32 characters. The person confirms or edits it.
This is the same choice `PageNameChoice` offers for display names: the account's, a page-only
one, or none. On a pseudonymous page nothing is pre-filled from the account (§6.4). The commons
template's run passes no name and needs none, because the generated handle applies. Chronolog
OS's first-command `name` suggestion (`resolveAccountForRun` / `freeName`) is deleted.

### 6.3 Unix mapping

| Linux | From |
|---|---|
| user name | the effective handle |
| uid | `1001 + ordinal` of the principal's first appearance in the authority log (join, admit, grant subject or handle). It is page-wide, so every machine and drive on the page agrees, and the `accountsFrom` workaround goes. It never changes: a rename keeps the uid. |
| primary group | a user-private group, gid = uid, named after the handle |
| supplementary groups | each role the principal holds on the machine's target, and each named group containing it, at the run's authority position |
| role and group gids | `2000 + ordinal` of the `role`/`group` definition in the authority log. The standard roles are defined at genesis in a fixed order, so `owner`=2000 … `reader`=2004 on every page. |
| group name | the role or group name. It shares the handle namespace, so names never collide with user-private groups. |
| GECOS | empty. The `chronolog=<account>` field is deleted, because it leaked the account id to every machine user. |
| home | stored by uid on the drive. The guest sees `/home/<handle>`, mapped through the user table, and every retired handle of the same principal as a symlink to it (§6.5). |

**Machine capabilities** are declared by the vm template:

| Capability | Allows | Replaces |
|---|---|---|
| `os.login` | run commands as one's own user | the `owners` list and `mayWrite` |
| `os.admin` | boot, image, promote, end others' sessions | `isAdmin`, which also wrongly allowed everything when `ctx.can` was missing |
| `os.claim` | create one's account explicitly | `accounts: 'claimed'` |
| `os.sudo` | request a root vote | |
| `os.sudo.approve` | vote on a root request | the sudo quorum's voter set |

The defaults are `os.login` in `writer`, and `os.admin`, `os.sudo` and `os.sudo.approve` in
`admin`. "Private machine, only people added here" is `target_policy(topic:vm/m, inherit:false)`
plus grants on that topic. The one-shot root execution (`sudoGrantCode`) stays program data: it
binds an exact argv and cwd, which is not a standing capability.

**Determinism.** `ctx.unix(principal)` returns `{user, uid, gid, groups[]}` at the authority
position. The reducer passes it in the run's derive inputs, and `execd` calls `setgroups(groups)`.
The 9P server's nscd answers `GETPW*`, `GETGR*` and `GETINITGR` as recorded reads, as it does
for users today. A new grant therefore invalidates only commands that looked up the affected
group. Drives store uid and gid per inode, and real modes apply: `chmod` is honoured, and
`chown` works to one's own groups. Path-derived ownership (`driveOwner`) and the forced `0777`
are deleted. An `execd` request without an account is refused instead of running as root.

### 6.4 Privacy of names

- **Who sees handles.** Handles, grants, groups and role definitions are authority-domain facts.
  Exactly the readers of the authority domain see them, under that domain's `DomainPrivacy`. The
  host sees them only on a public authority domain.
- **A pseudonym's handle** is claimed by a fact in its key group's domain, signed by the
  pseudonym. It never appears in the authority domain, so authority readers cannot link it.
  Within that domain it gets a uid from a separate range (`100000 + ordinal` in the domain's
  log), so authority-ordered uids never shift. Its Linux groups are only the groups derived from
  that domain (its key group). Account-level roles are never listed for it, because a distinctive
  set of groups would link it. Its default handle is generated from the pseudonym id, never
  pre-filled from the account. A machine bound to a domain lists the authority principals plus
  that domain's pseudonyms. Collisions are resolved deterministically: authority handles win,
  and a pseudonym gets the suffix.
- **Group member lists** (`getgrnam` member fields) list only principals holding `os.login` on
  that machine, never the page roster.
- **Programs** get booleans from `ctx.can` and only their own `capsOf`. They cannot enumerate the
  roster.

Pseudonyms are stable across key epochs by default. One pseudonym keeps its handle, uid and
files, which links its epochs inside the domain but never to the account. Rotating per epoch is
an explicit opt-in, set per domain or chosen by the member. A rotated pseudonym is a new
principal with a new generated handle and uid. Files owned by the old uid stay owned by it.

### 6.5 Renames on a machine

A rename is a `handle` fact at authority position `p`. On a machine it behaves like `usermod -l`
on real Unix. It never re-runs anything.

**Lookups by position.** Every command runs at an authority position. `ctx.unix` and the
nscd answers (`GETPW*`, `GETGR*`, `GETINITGR`) are recorded reads at that position.

- Commands authored after `p` see the new name in `id`, `whoami`, `ls -l` and `getent`.
- Commands before `p` keep their recorded lookups. They replay identically, warm or cold, on
  every replica, and their claims stay valid.

The fold refuses nothing because of a rename, and invalidates nothing before `p`.

**Home directory.** Homes are stored by uid on the drive (`/.homes/<uid>`), and `/home` is a
synthetic directory the 9P server answers from the user table at the command's position. A
rename therefore moves no data. There is no copy or CAS move, and no drive write is tied to
the authority fold. From `p` on:

- `/home/<new>` is the home directory.
- `/home/<old>` is a symlink to `/home/<new>`, so scripts and configs that name the old path keep
  working.

Every retired handle of the principal points straight at the current home, not along a chain,
so no lookup ever nears the kernel's symlink-depth limit. The links live as long as the page.
That is safe because retired handles are never reassigned on the page (§6.1). If the principal
takes an old handle back, that name becomes the directory again, and the name it leaves becomes
a link. Entries in `/home` cannot be created or removed from the guest (`EACCES`, root
included). The directories' contents are ordinary files, owned by uid. Chronolog OS's
`/mnt/home/<name>` follows the same rule.

**Environment.** `execd` sets `$USER`, `$LOGNAME` and `$HOME` from `ctx.unix` at each command's
position, and `~` resolves through the same passwd answer. A machine session that started
before `p` keeps its environment until its next command or login, as an open shell does after
`usermod` on real Unix. Inside that shell, `$USER` and `$HOME` still name the old handle, and
`$HOME` still resolves through the symlink. Its next command gets the new environment. `execd`
no longer rewrites `/etc/passwd` inside the guest (today it writes the user line, which a
session checkpoint keeps). Passwd and group answers come only from nscd, so a checkpointed
session never holds a stale table.

**Ownership.** Files are owned by uid and gid, so `ls -l` shows the new name from `p` on with no
file touched. A renamed role or named group works the same way: its gid is stable, and a
retired group name is never reassigned.

**Other per-name state.** The image has none. Busybox gets an explicit applet list without
`crond`/`crontab`, there is no MTA, and `/var/mail`, `/var/spool` and `/var/run` are plain VFS
data with no per-user meaning (`packages/wasm-os/README.md`). Shell history and dotfiles live in
the home, so they move with it. If an image later adds per-name paths (a cron spool, a mail
spool), they are served the same way: a synthetic directory keyed by uid, with retired names as
links.

**Pseudonyms.** A pseudonym's rename is a fact in its own domain. Its links appear only on
machines bound to that domain, and its uid stays in the pseudonym range (§6.4).

**Tests (OS phase).**

- A rename at `p`. A command after `p` sees the new name in `id`, `whoami` and `ls -l`, sees the
  new `$HOME`, and `cd ~` reaches the same files.
- The old path still works through the symlink.
- A command before `p` replays identically, warm and cold, with the same recorded reads and the
  same claim.
- A session started before `p` keeps the old `$USER` until its next command.
- A third principal claiming the retired name gets the de-duplicated `name2`, never the retired
  name.
- Renaming back to an old handle swaps directory and link.
- A role rename keeps its gid.
- A pseudonym's rename stays inside its domain and uid range.

**Defects the tests must catch.**

- The user table read at the tip instead of the command's position. The test "a command before
  `p` replays identically" catches it.
- The rename applied at `p − 1`.
- A retired handle released for reuse. The third-principal test catches it.
- Links chained to the previous name instead of the current home. The test after two renames
  catches it.

## 7. Tendriller

**Rule:** every decision about what a principal may do on a page comes from `can` over the page's
authority. Host gates are about the host's own service: plan entitlements (the owner's plan),
rate limits and traffic budgets, `service_state`, IP blocks, suspension, content-risk gating,
operator credentials (`ADMIN_API_CREDENTIALS_JSON`, `ADMIN_IDENTITIES`, the broadcast token) and
OAuth custody. These run before the index and may only refuse, like a narrowing hook. They are
not principals on the page and do not move into the log.

| Host structure | Becomes |
|---|---|
| link and session role `owner/guest/display` (`links`, `page_sessions.role`, `access.ts` actions `page.owner`/`page.write`) | The session carries only the principal. The role comes from the index. Links become on-log invites with a role. A display or kiosk link is a `reader` invite for a fresh key plus a client presentation flag. |
| `guest_accounts` approvals | on-log `approve_join`/`decline_join` (already exist) |
| `canManagePage` (owner, team owner/admin, log admin) | `can(p, 'admit', page)` |
| owner-only routes: central access, Home seal, app definition, asset upload, email invites, lifetime, display links, MCP connect, outbound grants | `govern` (central access, Home seal, lifetime), `bind` (app definition, assets), `admit` (invites, links), `tendriller.mcp`, `tendriller.connect` |
| `tendrils.owner_account` | Split. Authority is `govern` holders on the log. The host column becomes `payer_account`: whose plan and bill apply. It is a host gate, not a permission. |
| agent scopes `host:read`, `host:manage`, `participants:connect`, `control:write`, `publication:write`, `notifications:send`; presets participant/operator; `agentLogAccounts`; the DO mirror and revision | Agent accounts are principals with grants of template roles `agent-participant` / `agent-operator`, carrying `tendriller.host.read`, `tendriller.host.manage`, `tendriller.participants`, `tendriller.notify` plus `write`/`bind` as needed. Revocation applies at the authority position, so the mirror, the revision dance and the 5–60 s pinned-grant lag go. |
| `mcp_connections.capabilities` `{read, write, queries[], commands[]}`, `hostedLogAccounts` | The connection's key gets `reader`/`writer` grants on topics. The query and command allowlists stay as a narrowing host gate on that connection. |
| `team_members`, `team_invites` with owner/admin/member/billing, `requireTeamRole`, `ROSTER_PAGE_ROLE` | The team log becomes the source of truth, with the standard roles plus `member` (= `writer` label "Member") and `billing` (`tendriller.billing` only). Pages import it through `delegate` with a role map. D1 `team_members`/`team_invites` become a cache and index of the log only. Nothing decides from them that the log would not, and losing them loses nothing. |
| `open_readers`/`open_writers`, `member_account_ids`, `onlog_group_rules` mirrors | Index lookups (`@anyone`/`@signed-in` grants, `subjects`). The mirrors go. `page_group_rules` stays as a derived fan-out index. |
| `identity_groups` (TTL) | Stays host data: the source of attested `org:` groups in join attestations. |
| `effectiveRole`, `defaultJoinRoleOf` imports | `can`, the admission setting. `evaluateBranchRead` stays (§2.2) |

Paranoid pages, where the authority domain is sealed from the host, get host gates only. They
already switch off hosted MCP and central access.

## 8. Ledger

- **Snapshot.** The `ledger` topic's program declares its capabilities (`escrow.arbiter`). For
  each batch, the runtime computes `caps = {(signer, c) | signer ∈ batch signers, c ∈ declared,
  can(signer, c, topic:ledger, authorityCut)}`, sorted by bytes. A batch whose snapshot would
  exceed `MAX_CAPS_SNAPSHOT` (256) is refused before execution. `ctxHasCap` is unchanged in TS,
  Rust and Lean, so there is no formal churn, and the list's byte order stays deterministic.
  Principals are already 32-byte `principalId`s.
- **Proofs.** A right that somebody outside the log has to check is shown from its seats and audiences (§2.10).
- **Stays native.** Object capabilities (Mint, Burn, Spend, Release; bearer, budgeted, scoped by
  object/agreement/recipient, expiring by domain height) do not fit grants and stay in the
  ledger. The model supplies principal revocation only.
- **Report to the ledger agent.** `ReleaseCap`'s one-call `scope:arbiter` upgrade
  (`kernel.ts:300-330`) is missing from the Lean model (`EscrowV1.lean:168`). That is a parity
  gap.
- **Offline anchor policies** stay key lists (`ledger-session.ts:153`). `anchor` holders resolve
  to keys at the pinned cut when a policy is exported.

## 9. UI naming and display

The common cases stay one click:

- **Invite**: Can read / Can edit / Administrator.
- **Member row**: one role dropdown.
- **Machine**: "Share this machine" picks people or groups, with a toggle "Only people added here"
  (`inherit:false`).
- **Team**: Owner / Admin / Member / Billing.

Every picker lists the page's roles by `label`. The standard roles come first, ordered by
dominance, then custom roles. A choice the user cannot grant is shown disabled, with what it takes
("needs Administrator"). The member list shows display name, `@handle`, kind
(person, agent, guest) and roles. Expiring grants show their end date. A capability checklist per
role sits behind "Advanced" (runtime capabilities in plain words, program ones grouped by namespace
with their declared labels). Groups appear as members with a count. Org groups appear as "Everyone in acme (GitHub)".

## 10. Performance

- **A check** reads the rows of the person and of their sets, and the rules on the way to the target: it goes by their groups, not by the number of members.
- **No time in the rows' meaning.** A question asks until when, and `until` is compared then. So an answer holds at every time, and a `Rights` keeps it.
- **The rows** are made from the registers of a snapshot when it is first asked about, which goes by the number of members.
- **The cost of a judgement** is counted in the module's reads (`rightsWork`), which are the same on every machine.
- **What an authority checkpoint is trusted for.** A device takes one at once (`installCheckpoints`, the
  `authority` domain's registers at its cut) when enough of the log's signers signed its root. Who
  they are it learns from the genesis on, step by step, never from the checkpoint. Later it checks the
  registers by the entries, as it does with every state it took on signatures
  ([what a device checks itself](FINALITY.md#what-a-device-checks-itself)). Until then it goes by the
  signers' word, and only for the time from the cut on: a domain it holds from before the cut waits
  for the history ([votes from a checkpoint](FINALITY.md#votes-from-a-checkpoint)).

## 11. Privacy: who reads the rights

The rights of a log are its authority domain: its genesis, members, accounts, roles, grants, groups, invitations,
helpers and names, and the signers' votes on all of that.

### 11.1 The rule

- **Anybody reads the rights of a log that has a public domain.** Whoever may read a page must be able to check who may
  write on it.
- **Where no domain is public, only readers of the log read them.** The service gives nobody else a page of them, not the
  genesis, nor a name or key in the text of a refusal.
- **One public domain opens the rights of all the others.** A log with a private domain and a public one shows anybody
  who is on it, in which groups, and under what names. If who takes part is private, the public part belongs in a log of
  its own.

`isOpen(genesis, domain)` decides this in every place: at the service for each call, and between devices. It goes by the
domains as the genesis has them, so a log that starts closed stays closed. The votes on a domain are as open as it is.

The service itself always reads the rights, since it checks writes against them. Rows that a private log
shows somebody (`show`) come with those parts of its genesis that say who signs for it.

### 11.2 First join, then read

Somebody who isn't on a closed log can only knock. `LogEntrance({ host, logId, identity })` (`@chronolog/peer-session/entrance`) does that, without a session:

| Call | What comes back |
|---|---|
| `join(how, seat)` | the genesis and the sealed keys if the device is in now, or `genesis: null` while somebody has to let it in |
| `standing()` | what the service says to this key about itself (below) |
| `approveJoinWith(keyring)` | lets a waiting device in with the person's recovery code |
| `requestRecovery`, `recoveryNumbers`, `completeRecovery`, `cancelRecovery` | the way in by helpers, for the device that asks |
| `recoveryNumber(deviceHex, attempts)` | for a helper: the four digits that the person on the other device reads out |
| `approveRecovery(deviceHex, by)` | a helper's answer, once the digits were compared; a helper need not be on the log |

`LogApplicationSession.open({ genesis, lockboxes })` then opens the log with what `join` brought.

`standing` answers a request signed by the key that it is about: whether that key reads, waits, was removed or banned;
its account, grants and the epochs of its own groups; where it waits, what lets it in; and where it helps or asks for
help, that recovery. Nothing of it names anybody else, except to a helper the device that asks. A device that was removed
also gets the entries up to its removal. With them its session ends in good order: a write that didn't make it is
refused, and its person hears that.

Everybody else gets the same words whatever they send (`UNAUTHORIZED: not on this log`), so that a refusal doesn't tell
who is on the log.

A device that isn't on the log yet dates its facts within the clock skew that the log allows
(`FACT_STALE` with the service's time otherwise). Only a member's late write is a thing to keep.

### 11.3 Between devices

A device passes the rights on only to one that reads the log, and only while it reads the log itself
(`LogSession.showsRightsTo`). Links between devices of a closed log are for its readers.

### 11.4 Signed requests

Every request that needs a right is signed by the device (`signHostRequest`) and names what it does, the log, its time,
and whom it is made out to (`to`): the web origin the service was reached at, or in process the short name of the
service's key. A service takes only what is made out to it (`REQUEST_ELSEWHERE`), so nobody who gets a request can use it
at another. A host that serves over a network says where it is reached: `openLogServiceHost({ origins: ['https://…'] })`.

A request to read serves one log for `REQUEST_FRESHNESS_MS` (five minutes). A session signs one,
keeps it in memory only and uses it until shortly before it ends. What changes something is taken once. Each read is
checked against the rights as they are at that moment, so a device that is removed reads nothing more, whatever it signed.

The service goes by its own clock. A refusal for the time (`REQUEST_STALE:<now>`) tells it, and the device signs anew
by it, once.

### 11.5 What else is said, and to whom

- **Org groups** are part of the rights. A page that doesn't want to show who belongs to an organisation grants by
  account.
- **Pseudonyms** get capabilities from key-group membership, never from grants. The rights never list whose they are (§6.4).

## 12. Invariants and TLA+

**Invariants restated over capabilities:**

| Invariant | Statement |
|---|---|
| NoEscalation | every live grant's role caps ⊆ the granter's caps on the target at grant time |
| RevokedHoldsNothing | |
| ExpiryRespected | no `can` past `until` |
| SealedImmutable | |
| NeverBricked | some live principal holds `govern`, or `govern` is sealed |
| GroupsBounded | acyclic, depth ≤ 4 |
| InheritanceCut | below a cut, only grants at or below the target and `govern` holders count, for non-read capabilities. No read-only grant on a cut target in a public domain. |
| QuorumGated | no gated capability is exercised without a threshold of distinct accounts |
| Agreement | equal cuts give equal answers on every replica |

Names and Unix: HandleUnique, UidStable (a rename never changes a uid), RetiredNotReassigned,
RenamePositional (a lookup at position q answers the handle in force at q),
PseudonymUnlinked (a pseudonym's groups ⊆ its domain's groups, and its handle never sits in the
authority domain).

**Specs.** `specs/tla/AuthorityModel.tla` models dominance, cuts, expiry, revocation and grant seals.
`specs/tla/QuorumGovernance.tla` models quorums.

## 13. Open points, decided

1. `inherit:false` stays, for non-read capabilities only in a public domain. A read restriction
   needs a private domain or key group, where the cut limits `read` too; a `read` grant on a cut
   target in a public domain is refused (`AUTHORITY_READ_NOT_PRIVATE`, §2.2).
2. `seal` stays separate from `govern`. It is irreversible, and "admins govern, only owners seal"
   is a real policy.
3. Pseudonyms are stable across key epochs by default. Rotation is an explicit opt-in (§6.4).
4. Tendriller teams: the log is the source of truth, and D1 is a cache or index only (§7).
