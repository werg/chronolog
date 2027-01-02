# One authority model

Status: implemented. It is the one permissions model for Chronolog, Tendriller (server and pages), Chronolog OS and the ledger.
It builds on [SOVEREIGN_DOMAINS.md](SOVEREIGN_DOMAINS.md): the log's genesis names the program that answers about rights (§5), and
rotation takes effect behind the authority domain's final cut.

Summary:

- **Principals**: device keys, accounts, pseudonyms and named groups, plus `@anyone` and `@owner`. Whoever signs in, belongs to an
  organization, comes by a link or is in another log is in the groups that say so.
- **Words**: fifteen that the kernel knows and enforces, plus words that programs declare (`os.login`, `escrow.arbiter`).
- **Roles**: a name at a place for a list of words, declared as data. The standard roles ship as data too. No rank table.
- **Powers**: one gives or lends words (or a role) at a place, optionally until a time. What somebody has follows from given powers,
  through at most 8 loans.
- **Agents**: users of their own, with a person who answers for them.
- **One module**: a WebAssembly module that the genesis names answers every question about rights and judges every change of
  them. `can(principal, word, target, at)` is a lookup in rows made from the log's authority registers.
- **Changes**: judged by their effect. Nobody gives or takes what they don't have themselves (§2.6).
- **Rules**: how something has to be done at a place: who has to agree, how long it waits, or that nobody may (§2.7). A place with a rule about
  `govern` governs itself. The design, and what of it isn't built yet, is in [POWERS.md](POWERS.md).
- **Handles** (designed, not built, §6): each principal has a handle, a signed fact unique per page. It becomes the Linux
  user name, with a stable uid in log order. Roles and groups become Linux groups.

## 1. Who asks, and what

| Consumer | Asks |
|---|---|
| Chronolog's authority fold (`authority-fold.ts`) and the service | whether what an entry makes of people's rights is its author's to do (`judgeChange`), and `can` for what else a statement changes |
| Programs | `ctx.can`, `ctx.need` and SQL `chronolog_can()`, at the topic that runs or the place they name ([how](RIGHTS_IN_PROGRAMS.md)) |
| Apps | `can`, `rights` and `needOf` of a session, a view or a client of either |
| Tendriller server and pages | the same answers, from the server's replica of the page's authority; host gates may only refuse (§7) |
| Chronolog OS | `os.*` words at the machine's place; handle, uid and groups for Unix accounts (§6, not built) |
| Ledger | the words of a batch's signers at the pinned authority cut (§8) |

## 2. The model

### 2.1 Principals

| Principal | Id | Comes from |
|---|---|---|
| Device key | `pid:<principalId>`: 32 bytes, SHA-256(`chronolog/principal/v2` ‖ CBOR of [scheme, key]). The ledger and programs use the same id. | `join`, `admit`, invite redemption, `recover` |
| Account | `acct:<accountId>` | A join attestation from an issuer that has `vouch` binds a device to it, or an `admit` that names it. |
| Pseudonym | `pn:<id>` | A key group's pseudonym list (`group_pseudonyms`). It acts only inside that key group's domains (§6.4). |
| Agent | `acct:agent:<name>`, `acct:mcp:<name>` | `agent`, or a sign-in. An account of its own with one key, and a person who answers for it (§2.13). |
| A device by a loan | `pid:<principalId>` | `admit` as `{ device: true }`. It goes as far as the loan (§2.13). |
| Group | `grp:<name>` (`grp:<name>@<place>` below `/`) | Whoever was put into it by name (`group_member`), and whoever its row (`group`) says, never its name: whoever signs in (`{ signIn: true }`, or with `org` whom the issuer attested to be in `github-org:acme`, a Google Workspace domain, or any), whoever shows a seat in an audience of another log (`{ log, audience }`, [SHOWN](SHOWN.md) §1), or whoever has a link, which only a host can tell (`{ link }`; `*`: whoever takes an invitation). Members by name are keys, accounts or other groups. Nesting is at most 4 deep and acyclic; the fold refuses a member that would break either ([powers](POWERS.md#25-groups)). |
| Members, signers | `grp:members`, `grp:signers` | Every log has them, and nobody fills them: whoever was let in at the place of the row or above, and who signs for the log (only rules name them). |
| Others | `@anyone` (any key), `@owner` (whoever introduced the topic, or has it from them) | Given by the runtime. Not editable. |

A device acts for its account. Powers that name the account reach every device of that account that is
not revoked. Agent is a kind of principal, not a word: a program reads `tx.agent`, and who answers for it from `tx.answers`.

### 2.2 Targets

A target is `page`, `keys:<group>` (a key group), `branch:<b>` or `topic:<t>`. A domain is the topic it begins at: a power at the domain `ledger` is one at `ledger`, and one at the root's is at `/`.
Every target but the page has one parent. A topic's is the name above it: above `games/duel/board`
stand `games/duel/*`, `games/duel`, `games/*` and `games`, then the page, which is the root `/`
([TOPIC_TREE.md](TOPIC_TREE.md)). Domains make no difference: what one may do at `games` holds in a domain that begins at `games/duel` too. The parent of a key
group or branch is `page`. A power at a place holds there and at all below it. A machine is its
topic (`topic:vm/<name>`). A ledger contract is its topic. No other target kinds are needed. A
program that needs finer scoping (a document, a method) checks that itself after `ctx.can`.

Powers and rules name the same things as **places**: `/`, a topic, `games/*`, `keys <group>`, `branch <name>`. A place has at most one `*`, at its end: a power or a rule at `totals/*/*` is refused.
A binding can have such a name, and is judged at its first `*` (`totals/*`). Which places stand above which say `rust/core/places` and `packages/authority/src/place.ts`, tested with the same cases.

**Names stand at places too.** Groups, roles, sources and audiences are `<name>` at `/` and `<name>@<place>` elsewhere
(`grp:staff@games`). In a statement a short name means the nearest one at or above the row that uses it, and rows have it in full.

**A place apart from what is above it** has a rule that asks where a right was given:

```ts
await app.rule({ at: 'vm/mine', may: ['*'], ways: ['here', 'above'] })   // onlyHere('vm/mine')
```

Then whoever was given something above has it there only if they have `govern` above, and everybody else needs a power at that place or below. This covers "private machine, only
people added here" (`os.login`). With some words in place of `*` only those are kept apart. Ending the rule gives all of them what it kept back, so it takes `govern` and each of those
words there, for as long as they were given; words of programs are excepted, since whoever governs can give those. The same holds for whatever else reaches past it, such as a
power above for a role that has `govern` beside others, or somebody put into a group that has one.

**A private domain begins with that rule.** `app.begin(topic, { readers: { group } })`, and `setReducer` with such settings, write it in the same entry. Whoever writes
`settings` alone decides by themselves whether to add it: without it, whoever may read above is sealed the domain's keys too.

A read restriction without encryption would be a lie, because anyone holding the domain's data
can read it. So "only people added here can read" needs a private domain (`DomainPrivacy.content`
`{group}`), where the key group enforces it. A key group only some read has the rule at `keys <group>`, and powers of `read` at
`keys <group>`. The fold refuses a power that gives only `read` in a public domain at a place where a rule keeps `read` apart,
with `AUTHORITY_READ_NOT_PRIVATE`, and the UI says why: "Make this private to limit
who can read it". For a public topic leave `read` out of the rule, or give more than `read` (`role:writer`, or `os.login`). A branch
for some readers therefore lives in a private domain.

**Who reads a branch** is whoever has `read` at the place `branch <name>`, and who writes it whoever may `bind` there or where the program
runs. A branch for some of the page's readers has a rule `{ may: ['read'], ways: ['here'] }` at its place and powers for those.
`mayReadBranch`, `resolveBranch` and `mayWriteBranch` of `@chronolog/protocol` decide it, for the `publications` and `source`
programs and for a blind host that answers without running them; both ask the log (`BranchReads`). Inside a program
`branchReadsOf(ctx)` can ask about keys alone, so it says no to whoever reads by a link or without having joined, where a host says
yes.

### 2.3 Words

A **word** is what somebody may do. The kernel knows fifteen (`LOG_WORDS`) and enforces each. Each corresponds to a distinct
decision that a page gives to different people. Merging any of them would force a page to over-grant.

| Word | On | Allows |
|---|---|---|
| `read` | domain, key group, branch | key delivery (lockboxes), lockbox fetch, branch reads, `display_name` for oneself, `wrap_key` |
| `write` | domain, topic | authoring entries there |
| `introduce` | page, domain, topic | giving a new topic a reducer of its own, and changing or sealing that one later ([TOPIC_TREE.md](TOPIC_TREE.md)) |
| `admit` | any place | letting keys in, giving and lending powers (with their words), invitations, answering who asks to come in, group membership, `member_wrap_key`, an `enter` rule that only tightens |
| `device` | any place | that a key is one's person's device. Everybody has it for themselves, and can lend it (§2.13) |
| `courier` | key group | `group_epoch`, `group_pseudonyms`, delivering lockboxes |
| `bind` | page, domain, topic, branch | `bind`, `release`, `unrelease`, writing a branch, and which other logs' rows a domain's programs get (`source` with a `domain`) |
| `govern` | any place | rules (§2.7), what topics set (`settings`), roles, audiences, sources, registry entries, retention and law policies, each at its own place. On the page also hosts, guardians, `route`, and how the signers' steps are made |
| `seal` | any place | writing a rule without ways there: nobody may (§2.7). `govern` does it too |
| `anchor` | domain | voting: finality, and the roots of checkpoints. A verifier's signer or committee context is `holders('anchor', topic:<domain>, cut)` |
| `decide` | domain | deciding derivations |
| `moderate` | page, domain | `ban`, `withdraw`, `hide` |
| `vouch` | `/` | saying whose account a key is: a join attestation counts if its issuer has it ([below](#who-confirms-accounts)) |
| `enter` | `/` | coming in by oneself. Rules hold it back (§2.8) |
| `host` | `/` | reserved for the hosts of a log, which a `hosts` statement names |

`vouch`, `enter` and `host` are said at `/` alone, and `*` is none of them.

**`decide` judges a claim under the latest authority, on purpose.** A replica takes an execution
claim only while its signer holds `decide` on the domain under the latest authority it holds. The
claim's author time is used only for credential and power expiry. So once a signer loses `decide`,
replicas stop taking its past claims as well (`claimAllowed` in `log-session-derivations.ts`). Do not change it to
"held `decide` at author time": that would make a bad attester's claims impossible to withdraw.
The rule cannot change an outcome. A claim only lets a replica skip running the derivation, and an
executing replica computes the same output without it. The cost is liveness: after a revocation, a
claims-only replica answers `DERIVATION_AWAITING_ATTESTATION` until a current decider attests
again. Ingress agrees with this rule. It keeps a member's command whatever its claims, and it
refuses a claim only from a key that has not joined and may not sign it.

**`introduce` creates, `bind` replaces.** Whoever may write may by default give a new topic a reducer
of its own. That is an ordinary command in the topic's domain and no word of the authority's
([TOPIC_TREE.md](TOPIC_TREE.md)). `bind` and `rebind` here are for who has `bind`. A log keeps reducers to its administrators by taking `introduce` out of its `writer` role.

**Words of programs** are dotted names `<ns>.<name>`, which a program declares in `describe().words`, each with a `label` and,
where it says how far it may be lent, `lend: 'never' | 'once'` (§2.13):

```js
describe() { return { words: { 'os.login': { label: 'Log in' }, 'os.sudo': { label: 'Run as root', lend: 'once' } } } }
```

A `bind` or `rebind` carries them, since the rules run no program, and the log refuses every command of a topic whose program says
otherwise (`COMMAND_WORDS_NOT_AS_BOUND:<topic>`). Whoever governs can give such a word without holding it, since nobody has a
new one yet. A name that is neither of the log nor declared is the program error `capability:unknown`, never a silent no.
`ctx.can` and SQL `chronolog_can()` answer declared names as they do the others, at the place that is
asked about. `do:<command>` is the word for one command: whoever has `write` has it, and it can't be
given by itself. A program can declare the word that a command needs besides `write` (`needs`), and the
log asks for it before the program runs. Names of the log have no dot, so the two kinds cannot collide. The standard namespaces are `os.*`
(Chronolog OS), `tendriller.*` (host features, §7), `escrow.*` and `ledger.*` (contracts).

### 2.4 Roles

A role is a name for a list of words, at a place:

```
{ relation: 'words', at: '/', name: 'writer', may: ['decide', 'introduce', 'read', 'write'] }
```

A power names it as `role:<name>` (`role:<name>@<place>` for one below `/`) and gives what it stands for now, so a change of the
role changes what every such power gives. Only given powers name roles; what is lent names words. There is no inheritance, no
rank and no label, and a role names no other. `app.defineWords(name, may, { at })` says one (`may: null` takes it away, which is
refused while powers or invitations name it), and `app.words()` lists them. Writing takes `govern` at its place, and what it adds
has to be the author's to give in every row that names it. A rule about `words:<name>` at `/` holds one definition back, also for good.

**The standard roles** (`chronolog-standard-words/v1`) are CAS data that the genesis names, so every log starts with the same five:

| Role | Words |
|---|---|
| `owner` | `*` |
| `admin` | `read`, `write`, `introduce`, `decide`, `courier`, `admit`, `bind`, `anchor`, `moderate` |
| `courier` | `read`, `courier` |
| `writer` | `read`, `write`, `introduce`, `decide` |
| `reader` | `read` |

`*` is every word but `enter`, `vouch`, `host` and a program's words that say `lend: 'never'`. So `govern` and `seal` are the
owner's alone. Whoever is let in on purpose is an `admin` unless less is said ([coming in](POWERS.md#33-coming-in)). `courier` does not write: an agent that couriers keys and also writes gets `courier` and `writer`.

### 2.5 Powers

A **power** lets somebody do something:

```
{ relation: 'power', who, may, at, until?, except?, lends?, laws?, only?, endsWithPerson?, from?, tied?, instead? }
{ relation: 'end', id }   |   { relation: 'end', madeBy, since }
```

| Field | |
|---|---|
| `who` | a person, a key, a group, or a set (§2.1) |
| `may` | 1 to 64 words or `role:<name>`, or `*`; `except` takes words out of `*` |
| `at` | a place (§2.2); there and below |
| `until` | through this time of the log; left out: without end |
| `lends` | how many loans may follow, 0 to 8. 0 also keeps from giving and from making devices |
| `laws` | laws that whatever is bound or begun by it must keep |
| `only` | 1 to 8 conditions (below): first narrowings `{ of, any }`, by kind and then by values, then counts of uses `{ n, per?, each? }`, by `per` and then `each` |
| `from`, `tied` | lent, and not given (§2.13) |
| `endsWithPerson` | for an agent (§2.13) |
| `instead` | the power in whose place it stands |

Without `from` a power is **given**: it lives by itself, and whoever gave it may leave. It has an id, and each power that is
given or lent is another one, even if it says the same. `app.give` and `app.lend` return `{ id, warnings }`, `app.powers({ who, at, by })`
lists them, and `app.end(id)` ends one.

**What somebody has** follows from given powers alone: a line of a given power and up to 8 loans, each of which lives while the one
above it lives and its lender has what it lends. Two people who lend each other everything have nothing by it.

**Who writes a power.** Nobody gives what they don't have: to give takes `admit` at the place and each word there, for at least as
long as it is given. A program's words, and what acts are called, are for whoever governs there to give; `vouch` is for whoever has
it or governs the page. A gift has to carry the `laws` under which its author has the
word (`AUTHORITY_LAWS_DROPPED`), and its conditions (`AUTHORITY_ONLY_DROPPED`), and what goes no further can't be given (`lends: 0`, a word lent `once`: `AUTHORITY_LENT`; a tied loan: `AUTHORITY_TIED`). To lend: §2.13.

**Powers with conditions.** A narrowing `{ of: 'path', any: ['docs'] }` in `only` says what is meant: `of` is a kind (small letters, digits, `-`), and `any` has 1 to 64
values of up to 256 characters, and all of it is 4096 bytes at most. The log compares narrowings and doesn't know what they mean. A count `{ n: 30, per: 60000, each: 'person' }`
says how often: `n` uses, in all or in each `per` (1 second to 366 days, in ms), together or for each `key` or `person`. *Nothing counts uses yet, so such a power gives nothing* ([design](POWERS.md#7-counting-uses)).
The same holds of both:

- All conditions of a line hold together, those of its loans too. Each line is another way to have the word: somebody may do what any one of theirs lets them.
- A line counts only for whoever reads every kind that it has (and takes the uses): a program for a command or a query that declares `reads`
  ([how](RIGHTS_IN_PROGRAMS.md#a-right-for-some-things-only)), or an application that asks `app.only(word, { at, who, reads })`. `app.can` and `app.rights` read none.
- **The log reads none.** By such a power nobody writes, gives, lends, lets in, votes, opens a key group or says anything else, and no rule is met by it. So `write` is given in full
  beside a narrowed word of a program.
- What is given by such a line, by an invitation or an answer too, has each condition of it exactly as it is. Each power counts its own uses, so that can't be with a count: what has one is only lent. The log can't tell that fewer values are less, so more narrowings are added beside: the same kind may
  stand there twice. A loan has those of its line by itself, and adds its own.
- It makes no cohort that another log is shown (§2.10), and whoever must hold all that somebody has (to ban, say) is asked for it with its conditions.

**Ending.** `end { id }` ends a power, a rule or an invitation, and with a power all that was lent from it. It is for whom the power
names (itself, alone: a group names nobody), whoever has one above it on its line, whoever governs its place, and
whoever could give it now. `instead: <id>` puts a power in another's place: the loans of the old one go on under it, and it takes
both the right to end the one and to make the other (`AUTHORITY_LOOP` if it would hang on what it replaces).
`end { madeBy, since }` ends what a power or a key made since a time, and what was made by that, wherever the author governs:
powers, rules, invitations, devices, agents, memberships and admissions record the whole line by which they were made. Sealed and
fixed rules stay. Programs and settings stay too, and the answer lists them (`left`), to be put back.

**The founder's first power** is `{ who: <creator>, may: ['*'], at: '/' }`, the first of the genesis. Only the founder ends it or puts
another in its place (`AUTHORITY_FOUNDER`): no rule and no agreement takes it.

**Removing and banning.** Revoking a device or banning a person is a whole-subject action: the author must hold everything the
subject holds anywhere. For an account that is what the account holds and what each of its devices holds, since a role mostly sits
on the device (devices already removed don't count). Lifting a ban is the same action, judged as if the ban were lifted (a banned
principal acts as nothing). Adding a member to group `G` means holding everything `G` holds.

Invitations (`invite { key, people, until, gives }`, `app.createInvite({ gives, people, until, accountId })`) and answers to who
asks to come in (`answer_join { key, yes, gives }`) follow the same rule when they are written: `gives` is a list of powers whose
`who` is `@guest`. An invitation that is over already is refused when it is made.

**Nobody passes on a right for longer than they have it.** Whoever has something until Friday gives it until Friday at the latest,
by a power, by raising the end of one that is there (`instead`), or by putting somebody into a group: there each right of the group
is needed as long as the member has it, so until the group's own end where that comes first. A power without `until`, a word added
to a role, a key bound to an account that didn't sign in as it, a keyring and a recovery keyring's `read` give without an end, so
they take a right that has none. Somebody whose rights end can give with an end first. A right that comes from another log with
`age` ends too, and is only renewed. Taking away, confirming a sign-in and lending (which ends with what the lender has) take no
more than holding it now.

**What everybody has by default** is a power for a group: for `grp:accounts`, whoever signs in, or for `grp:members`, whoever was let in
at the row's place or above. It counts for everybody in the group, also for who was given something by name. So who is to have less than
the others isn't in that group, and a page that gives its newcomers nothing has no such power. To keep somebody out, ban the account.

**An accepted invitation is the account's.** The entry that uses it up (`[join, redeem]`) gives what it gives to the account, not to
the device. Every further device of that person comes in with a plain `join`, and nobody else has to be online for it.

- The host's attestation can name the invitation (`inviteId`, signed with the rest). Such a `join` counts only in one entry with that redemption,
  so nobody comes in as a mere visitor with an attestation that was given for an invitation.
- An account uses an invitation once, on however many devices. Afterwards it gives nothing again: a power that was ended stays ended.
- It gives and never takes. Whoever is in already and has all that it gives uses nothing up.
- Somebody without an account has the powers as a key. Once that device signs in, they go to the account.
- Where the page approves who comes in, the request keeps the account and the invitation, and the answer gives it to the account.

What follows:

- Only somebody who has every word of `owner` appoints another owner. An administrator (`admit`, `bind`) may appoint another administrator. A page that wants
  only owners to do that has a rule about `admit`.
- Approving a device with `gives` writes powers, so it takes what they give.
- Recovery returns the account's powers (§2.8).
- Having fewer wait who come in by themselves (an `enter` rule ended or loosened, §2.8) needs `govern`. Having more wait needs `admit`.

**Expiry** is judged by authority time: the sequenced clock of the entry being judged for the
fold, and the authority position's time for programs. It is never a wall clock. Expiry is
compared at lookup (§10).
An expiry still narrows `read` like a removal: the first authority entry whose time passes a
power's or membership's `until` marks every key group that reader held as needing a new epoch, the
same on every replica. A quiet log needs no such entry. Each group records when its current epoch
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

- for each set, person and key: the powers that name them, the sets they are in, where they were let in, and what they are (removed, banned,
  joined, a keyring, an agent, a device by a loan);
- for each place: its rules (§2.7), and who counts in them.

`authority-rights.ts` makes the rows from the log's authority registers. A device that acts for an account has what the account has. Somebody has what the powers
that name them give and those that name a set they are in, however deep, each until the earlier of the two ends, and what follows from those by loans (§2.13).
`can(P, C, T, at)` asks for the end: `P` is not removed or banned, a line of powers gives `C` at `T` or above, every rule that is asked
about `C` there is met, and `at` is not past the end. A check reads the rows of the person and of their sets and the rules on the way, so it
takes no longer for more members.

**Why, and what would change it.** `app.why(word, { at, who })` answers with the lines of powers by which somebody has a word and when they end, or with what is missing, and
`app.why(error)` does so for anything that the log refused. `fixes` are calls that can be made as they stand, each with whoever can make it (`by`) and the rules that ask others then (`asks`):

```ts
const { can, missing, fixes, text } = await app.why('bind', { at: 'crm', who: 'acct:agent:helper' })
// missing: { kind: 'word' }, text: 'helper has no `bind` at crm. ann can lend it.'
// fixes: [{ do: 'lend', with: { to: 'acct:agent:helper', may: ['bind'], at: 'crm' }, by: ['acct:ann'], asks: [] }]
if (fixes[0]?.do === 'lend') await app.lend(fixes[0].with)      // on a device of Ann
```

`missing` is the first thing in the way, in this order: they are out (`out`), only a sign-in says whose device it is (`unconfirmed`), the agent has no key or nobody who answers (`rests`), a rule
without ways (`sealed`), a rule that asks for more (`rule`), conditions that whoever asks doesn't read (`narrowed`), a word that isn't lent (`notLent`), an end that has passed (`over`), or no
power (`word`). A refusal about something else is `refused`, with what to do about its code in `text`. Giving, lending, ending a rule, lifting a ban and naming who answers for an agent are tried
beforehand by the fold itself (`triedAs`) as up to eight people who could, and left out where it would refuse them. Confirming a device and giving an agent a key take a signature that nobody has yet, so these aren't.
`app.whoCan(word, { at })` lists everybody who can, sets like `@anyone` as one, and last those who can if others agree. Both only read, and load with their first use.

**A change of rights is judged once, at the end of the entry, by its effect**, whatever statements made it. The module compares who has something afterwards
that they hadn't, or hasn't any more, by the rows before and after, both at the entry's own time. The author is judged by the rows from before, so nothing
the entry does helps its author along. What it holds to:

- Nobody gives what they don't have, there and for as long, and nobody takes what they don't have. Touching what somebody has there takes `admit`.
- A rule changes only by somebody who governs at its place and meets it, or by the decision that it asks for. A decision is a right of its own: it gives the words of the rule that was met,
  at its place and below, and adds nothing to what its author may do anyway.
- Who counts where several must agree changes only by their own decision.
- Nobody but the founder takes what the founder has.
- Somebody governs the page for good, and enough remain to decide about `govern` at `/` (`AUTHORITY_UNGOVERNABLE`, `AUTHORITY_TOO_FEW_DECIDE`).

A person may always give up what is their own: a device, an agent of theirs, their keyring. What a key or a person shows for themselves (a sign-in,
an invitation, a seat in another log) counts as far as it goes. A right that a rule holds back from its author until others agree is none that they can give (`AUTHORITY_RULE_ASKS`).

A statement that changes nobody's rights may be said again by somebody who has joined, not by a stranger. What guardians, signers and issuers decide
goes by rules of their own (§2.8, §2.11).

### 2.7 Rules

A rule says how something has to be done at a place and below it. There is no other way to have a quorum, an approval, a notice or a seal.

```ts
{ at: '/', may: ['govern', 'bind'], ways: [agree({ of: 'grp:board', need: 2, waitMs: 7 * DAY })] }
```

- **`at`:** the place (§2.2).
- **`may`:** what it holds back. Words (`write`, `bind`, `os.login`), `*` for every word, `enter` for coming in by oneself (§2.8), and the names of acts: `settings.order`, `settings.readers`,
  `settings.limits`, `settings.allows`, `registry`, `words`, `groups`, `audiences`, `rebind` (another program where one runs), `release`, `withdraw`, `route`, `retention`, `laws`, `sources`, `guardians`, `agents`, `hosts`, `signers`, `renew`. `registry:<name>` and `words:<name>`
  are about one name. An act is held back by a rule about it, or about the word it takes. `*` covers no act and not `enter`.
- **`to`:** whom it is about: a person, a group, whatever fills it, or `@anyone`. Then it holds back *giving* them these words, and not having
  them. With `admit` in `may` it is about anything they would get.
- **`ways`:** up to eight, and one must be met.

| Way | Met by |
|---|---|
| `here` | a right that was given at the rule's place or below |
| `above` | one with `govern` that was given strictly above it, or what a place above has decided. Not at `/` |
| `{ agree }` | enough people who agree (§2.9) |
| `named` | whoever comes in was given `read` by name. Only for `enter` |
| none at all | nobody: it is sealed |

`app.rule(rule)` writes one, or proposes it where the rules in force ask others. `app.endRule(id)` ends it, `instead: id` puts one in its place, and `app.rules(at)` lists those on the way to a place. At most 16 stand at one place. A genesis can have some (`rules`), so
there is no moment without them.

**Which rules are asked.** All those on the way from `/` to the place of the act, up to the nearest place that governs itself. A right given above that place meets those from there up to `/` too. A sealed one is always asked. All that are asked
have to pass, judged by the rows before the entry, so a stricter rule can always be put beside another and none gets around it. What fails is refused with `AUTHORITY_RULE_ASKS`, which names the rules.
A program for a name that stands for many topics (`account/*`) also asks the rules at each of these that it runs, and at the places between: a seal at `account/7` holds back another program for `account/*`.

**A place that governs itself** has a rule about `govern` (or `*`) that isn't only about giving. From then on its own people decide there, and the rules above hold for those alone whose rights are from above.

- Begin it with the rule in the same entry, so that its founder never has everything alone: `app.begin('games/7', { rules: [{ may: ['govern'], ways: ['above', agree(E)] }] })`.
- **Whoever governs above can still do all there,** by the rules above. A wait of the place binds its own people and not them. `app.whoDecides('govern', at)` says who decides, and the shortest wait on the way down from `/`: show people that before they rely on a place.
- It can decide who orders its own domains (§2.11). Whoever is to count there is let in there (`admit` at the place), if they aren't in already.
- Whoever must not depend on a log's root makes a log of their own.

**Who writes a rule.** Whoever has `govern` at its place and meets the rules there.

- One below `/` that has ways but not `above` would shut out those above, so only who governs strictly above writes it (`AUTHORITY_RULE_ABOVE`).
- Whoever writes an `agree` has the words it holds back there for good, or the decision of the rule in force: a decision gives these words.
- Ending or replacing a rule has to meet that rule too, and gives everybody what it held back. So it takes having that.

**Seals.** A rule without ways lets nobody do what it names. Whoever has `seal` there writes it too. `fixed: true` keeps any other rule as it is: nobody at its place or below ends or replaces it. Both are lifted only by who governs strictly above, and
at `/` by nobody, ever. `app.rule` returns `warnings` that say so, and where a rule anywhere asks for more people than are there. What one seals:

- `words:<name>` at `/` freezes a role's definition.
- `admit` freezes who has what there: no power there changes. Use it for a contract's fixed arbiter, or a sealed sovereign domain.
- `govern` and `admit` at `/` freeze the whole authority.
- `signers`, `govern` or `*` at `/` keeps how the signers' steps are made (§2.11), and not who they are.
- `settings.order`, `settings.readers`, `settings.limits` and `settings.allows` keep what holds in the domain, also where it came from a topic above, which can go on changing ([sovereign domains](SOVEREIGN_DOMAINS.md) §1).
- `rebind`, `release`, `registry:<name>`. A topic's binding is sealed by a rule at any place on its way, so one at `/` about `rebind` seals all. A rule about the word `bind` stops that and every other use of `bind` there, also by a program that asks for it.

**Renewing one's own keyring** is the one act that no other rule holds back. A person may do it without asking, also where a group decides or changes wait, unless a rule at `/` is about `renew` (§2.8).

While a seal stands, the binding doesn't change. A rebind is refused even
when it would be a no-op, because the seal check comes first. Nor does a sealed registry
entry. A binding has a revision: 0 when bound, and up by one on every accepted change. A
rebind's `from` must name the current program hash and revision. A stale or replayed rebind is
then refused, even after an A → B → A round trip has made its program hash current again. The
program hash includes the ref the binding's interpreter name resolves to, so a rebind that changes
only the interpreter also moves the revision. Where the binding follows a release line of another log, whoever may
`write` there puts in what that line has out, shown with a proof ([SHOWN](SHOWN.md) §3); every other change takes `bind`. A binding that names several topics has one revision, and
a seal on any of its names holds for all of it ([sovereign domains](SOVEREIGN_DOMAINS.md) §4). `SealRatchet.tla` models these rules over bind, rebind,
registry entries and seals that nobody lifts, as at `/`, and `PowersProposals.tla` where a seal holds and who lifts it. The seal-ratchet theorems in `ChronologCore.lean` §3 prove them over
any fact sequence.

### 2.8 Admission, invites and recovery as data

None of these names roles in a way of its own. They are powers and rules:

| What | Is |
|---|---|
| a page where whoever signs in may write | `give({ who: 'grp:accounts', may: ['role:writer'], at: '/' })`, as `createLog` has it unless told otherwise |
| a page open to all | a power for `@anyone` or `grp:accounts` at `/`. A visitor's first write lands at once and joins the page: replicas and the service judge it a member's write under what was given (no guest budget) because a power at `/` gives it `write`, and the visitor's session sends its `join` beside that write (never ahead of it) so it is listed and sealed keys. No approval step and no wait. |
| an account's or an organization's role | a power for `acct:A` at `/`, or for a group that `{ signIn: true, org: 'G' }` fills; the creator has the founder's `*` |
| what a newcomer has by default | a power for `grp:accounts` or `grp:members` (§2.5). An answer to who asks to come in can give more (`gives`) |
| a key group only some read | `onlyHere('keys <g>')` plus powers of `read` at `keys <g>` (§2.2) |
| branch read lists | a rule at `branch <b>` and powers of `read` there (§2.2). In a private domain that also hides the content |
| guest writes | a power for `grp:accounts` or `@anyone` at a topic. A key that has not joined and holds `write` only at topics is a guest: its write lands at once as a guest's (`tx.guest`, its credential's account) and joins nothing. How much guests may write is a setting of each domain (`limits.guests`: per key, account and all together), counted by the fold ([FINALITY.md](FINALITY.md#guest-limits)). Whether a visitor's write is a member's or a guest's is read from the powers (at `/` or topics), never from whether the key joined before; either way its execution claims need `decide`. |
| who decides derivations | the word `decide` |
| several must agree | a rule with `agree` about these words (§2.9). Giving or taking back a role, or an invitation to one, takes `admit` and every word it stands for, and meets the rules about each |
| who waits before they come in | a rule about `enter` at `/` (below) |
| recovery | a recovered device joins its account and has what the account has. A key-only person's powers and loans move to the recovered key with `recover` |
| a keyring | A keyring (`enrollKeyring(keyring, { scope, may? })`: keys derived from a passkey's secret or a recovery code, held for a later device) is a backup holder, not an account's device: `admit` names its scope (`recovery`, `invite:<id>`) instead of an account, as a label through which it holds nothing (`keyrings({ scope, accountId })` lists them; `revokeKeyring` takes one back). It has `role:reader` unless told otherwise; more (an owner keyring) the enroller must be able to give, by the decision of others where a rule asks for it. A key never is both a keyring and an account's device (`AUTHORITY_KEYRING_ACCOUNT`: no account binding, no sign-in), and keeps its scope until removed (`AUTHORITY_KEYRING_SCOPE`). A power names a keyring by its key (`pid:<id>`), and several are put into a group. `keyring:` names no account: an `admit` under a `keyring:<scope>` account is refused (`AUTHORITY_KEYRING_ACCOUNT`), and `enrollKeyring` with an account label throws `KEYRING_SCOPE_REQUIRED`. |

**Coming in by oneself.** Whoever signs in, or opens an open page, is in at once, unless a rule at `/` about `enter` says otherwise:

| `app.approveNewcomers(…)` | Ways of the rule | Who waits for somebody with `admit` |
|---|---|---|
| `null` | no rule | nobody |
| `'unnamed'` | `named`, or `here`: whoever was given `admit` at `/` lets them in | whoever wasn't given `read` by name |
| `'every'` | `here` alone | every one, also a new device of somebody who is in |

A key that comes in with no sign-in has what `@anyone` has, and no more: where what members have (`grp:members`, §2.5) is more than that, its `join` puts it on the log and
lets it in at no place, so opening a page to anyone for reading lets nobody write. Where `@anyone` has as much, it is in at `/` like everybody.

`app.approvesNewcomers` says which holds. More waiting takes `admit`, less takes `govern`. The `agree` can be any other (§2.9): two people, or a group.
A key whose join waits has the standing of a guest: it writes,
uploads and decides only what a power at a topic or domain gives `@anyone` or a group that its sign-in fills, never what
its account holds or what a power at `/` gives everyone. Where every one waits, an attestation proves nothing by itself: an admitter who binds the key to
an account holds what the account holds, and the key gets a voice where its account has one only by a decision.
A device that is in already and signs in as another account waits like a new one.

**Whose a keyring is.** The log records who enrolled each keyring (`KeyringOwner`): the account the page
approved for the enrolling device, the device, and when. A device that only signed in enrolls none (§2.15).

**Whether the keyring agreed.** The keyring signs the entry that enrolls it, together with the device (`enrollKeyring`), or publishes its own wrap key.
Then `KeyringOwner.agreed` is true. Without it an entry only shows that somebody named this key here, which anybody who knows the key could do: whoever holds
the keyring asks for `agreed` before believing that a page is theirs.

**One in the place of another.** `enrollKeyring(keyring, { scope, may, insteadOf })` enrolls one keyring and takes back another in the same entry, with everybody that one let in and
new keys for the page's groups. So there is no moment with both or with neither. The new one is given like any other, and where a rule asks others about what it
is given, they have to agree. One's own, like for like, asks nobody (below). Taking the old one back takes nobody else.
`keep: true` leaves in whom the old one let in, as `revokeKeyring` does. A keyring may name itself in `insteadOf`: the keys of the page's groups that it holds go to the new one with
the entry, those from before too, and the new one is not among those the old one let in. The scope says what a keyring is for: what stands before its colon is the kind. One that isn't confirmed yet
has its own scope (`home:unconfirmed`), and the confirmed one takes its place under `home`. Neither signs for the lists that other pages follow.

**A person renews their own keyring and asks nobody,** also where a group decides or changes wait. That is how every log begins. One entry that takes a keyring back and enrolls another
needs only the person's own word, where all of this holds (the rights law judges it, whoever writes the client):

- the new keyring is new on the page, and its owner is the old one's person;
- the person says so: a confirmed device of theirs writes the entry, or the old keyring does;
- it is no more than the old one: no word, place, app, group or scope that the old one hadn't, nothing for longer, everything that held the old one back (`hostHeld`, unconfirmed),
  and what goes with another keyring of theirs goes on doing so;
- one for one: each keyring that goes makes room for one that comes.

Anything else in the entry is judged as ever. A greater role, somebody else's keyring, a keyring beside the others, and an unconfirmed device take what the rules ask for. The person counts
once before and after, so nothing is gained by renewing often, and a renewal that would leave too few who decide about `govern` at `/` is refused (`AUTHORITY_TOO_FEW_DECIDE`).

**What it costs, and how to lock it.** Whoever holds a person's confirmed device, or their keyring, puts a keyring of their own
in its place without anybody else agreeing: it stays when that device is removed, and holds that person's one voice until it is taken back, as any keyring of theirs is. A log that doesn't want that writes a rule at `/`:
`app.rule({ at: '/', may: ['renew'], ways: [agree(E)] })`. Then a renewal is judged like any other change.

**A number to compare.** Two devices that hear of each other only through a service can't tell whether it changed what they said. `@chronolog/peer-session/short-number` gives both the same
four digits, and a person compares them. It takes three messages: the asking device sends a commitment to its words and a random value (`NumberAsker.commitment`), the other answers with its own
(`NumberAnswerer.answer`), and only then the asker opens (`NumberAsker.open`, `NumberAnswerer.check`). Whoever is in between has one guess in 10,000. `NumberAttempts` keeps it at one: a number that
didn't match, or two exchanges in a row that broke off, end it, and only a link or a picture code goes from there. Store its `history`, or opening the page anew gives another guess.
The three messages may take days: the asker stores what `NumberAsker.kept` gives, before it sends its opening, and an answerer that gets a secret of its device answers the same request with the
same value each time. Recovery by helpers does it so, with the messages on the log ([ARCHITECTURE.md](ARCHITECTURE.md)).

- Where a rule counts people, a keyring counts as its person, never as a second one. It votes for one thing: letting in a
  device that signed in as that person, with nothing but what the request would get anyway. It needs
  `admit` on the page, and its person has to count there. A passkey kept in one says more. A recovery code does only where the `agree` asks for it (`keys` has `code`) or names that key, and a keyring whose secret the host has too does neither. So somebody who lost every device comes back
  (`approveJoinWith`), alone where they are the only one who counts, and otherwise with the others' voices.
- Its person takes it back (`revoke_keyring`, `revokeKeyring`) from a device the page approved, at once also
  while a rule asks others about what it holds: it counts as them, so that is giving up their own, and so may the keyring
  itself. So does a holder of `govern` (not alone for one that holds what a rule asks others about), and a keyring takes back one it let in. One that may let nobody in (no `admit`, the
  host's keyring for example) goes like any key: whoever may admit and holds what it holds removes it. Everybody that came in through it goes
  with it, also through a keyring it let in, except those the fact names: the ones the revoking device knew of. An approval it signed earlier and that arrives later lets nobody in.
- It stays when the device that enrolled it is removed, and after it was used. It goes when its person is banned.
- Nobody who may not take it back takes its `admit` away by another fact: not by ending a power or giving it a
  nearer end, nor through a group or by banning its key.
- When it is gone, the log keeps whose it was, who removed it and when (`removedKeyrings`), until it is enrolled again.

**One's own devices.** A device removes another of its account with no further word and no proposal,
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
keeps the founder's power (§2.5) and is never banned or removed. A removed key neither opens nor drops a restore of the page.

**Who gives a service back a log it lost:** any device that governs the page. As long as no device of anybody else who governs was ever let
in, the one that made the page does too, for an owner who never opened it is not there to do it. What an owner's device holds beyond that
copy it adds later.

**A rule holds wherever its words are held below its place.** Also on a single topic, and also where the right comes through a group somebody is put into, through a
rule that is ended, or goes with a person who is removed. Otherwise one holder alone could give by a detour what a power leaves to several.

**What a rule with `to` holds back** is opening the page to people nobody lists. A fact that would give them more than they hold is then refused unless its ways are met. What counts is what they hold on
each target before and after the fact, whatever it does: give something, put a group into another, add a
word to a role, end a rule, make a right last longer,
or let people in without approval. So of two changes that open a page only together, each harmless
alone, the later one is asked about. For a group that `{ link: '*' }` fills it is a new invitation, one for more people or a
longer time, and whatever makes a role that an open one gives stand for more. Taking something away is never asked about.
Whoever signs in with an organization is signed in: what a group of whoever signs in gets, the organization gets.

**When only a decision lets a device in**, `approvalByProposal()` says so, to the waiting device about itself
and to those who decide about any device. A proposal is carried out in the name of its proposer or of one who said yes, whoever of them may ([How a proposal is decided](#how-a-proposal-is-decided)).

| Code | When | With |
|---|---|---|
| `APPROVAL_BY_PROPOSAL` | A device waits, and its person would have a voice where every one waits, or a rule at `/` about `enter` or `admit` asks several | `accountId`, `proposalId` (null: nobody proposed it yet), `endorsements` (the yeses that count now), `threshold` and `missing` (null where the voices stand elsewhere) |
| `AUTHORITY_RULE_ASKS` | Somebody does alone what a rule asks others about. `app.decided(how => …)` proposes it in place of that | `rules` (their ids), `assertions`, and `together` where signatures of one entry would do |
| `AUTHORITY_TOO_FEW_DECIDE` | Too few would be left to decide about `govern` at `/`: who count by a rule there and have a key that it takes. A person counts once, with all their devices and keyrings | |
| `AUTHORITY_DEVICE_RETURNED` | An older device acts against one that came in through a keyring | The reason names the keyring's scope; `LogMember.returned` the keyring |

### 2.9 Several agree, and changes that wait

Most pages need one rule, and nothing more loads for it:

```ts
for (const who of ['acct:ann', 'acct:ben', 'acct:cem']) await app.addGroupMember('grp:board', who)
await app.rule({ at: '/', may: ['govern'], ways: [agree({ of: 'grp:board', need: 2 })] })
```

**Whoever could do it, with the agreement that an `agree` asks for, makes one way of a rule** (§2.7). It says:

| | |
|---|---|
| `of` | who counts, by one name: a group, whatever fills it, `grp:signers` (the devices that sign for the log), or one person or key |
| `need` | how many say yes: a number, or more than a part, `{ part: [2, 3], of: 'all' }`. That part is of all who could vote when the ballot was opened, or with `of: 'voices'` of those who said yes or no. `'signers'` is as many as a step of the signers takes, with `of: 'grp:signers'` alone |
| `least` | so many, or this part of all, have to say something, if only `abstain` |
| `voteMs` | how long voices come in, at most 21 days. It is decided then and not before. Without it a ballot has passed once enough say yes. A part of the voices, and `least`, need it |
| `waitMs` | how long a change waits once it is decided, at most 90 days |
| `stop` | who may stop it while it waits, by one name as in `of` |
| `together` | it is met by signatures in one entry, with no vote and no wait. `from`: the page that may ask for them ([approvals](APPROVALS.md)) |
| `keys` | which kinds of keys count: `device`, `passkey`, `code` |
| `each: 'agent'` | agents count by the head |
| `notAuthor` | whoever proposed it, and their agents, don't count |
| `acts` | for which acts this way is there |
| `votes` | the topic below which the voices stand, where they don't stand in the authority |
| `fallback` | who stands by if the others can't decide any more. Only in a rule about `govern` at `/` |

**The rule of counting** is one, wherever the voices stand (`packages/authority/src/deciding.ts`). It is a part of the protocol.

**Who counts.** A person has one voice, however many devices and agents they have.

- An agent that a rule names, itself or by a group, counts by itself. It gives its person's voice if they lent it that: `govern` there, or every word that
  the rule holds back. A device that a loan made is nobody's voice.
- A key that is named itself, or as a signer, is that key, and no other key of its person speaks for it.
- **Nobody makes voters but the voters.** Giving somebody a voice, by a power, a group or by letting them in, takes that rule's own decision, also before they have a device here, and to bring them back. Signing in with a service that the log trusts takes none.
  An invitation that gives a voice takes it when it is made, and not when it is redeemed.

#### How a proposal is decided

`app.decided(how => app.rebindTopic({ …, ...how }))` does a change, or proposes it where the rules ask for that. `app.propose(statements)` proposes at once. **Anybody who is let in may propose,** also what they couldn't do themselves, if somebody could who has a voice in it. It is done in the name of its proposer, or else of the one with the lowest id of those who said yes and may ([POWERS.md](POWERS.md) §5).

- **A ballot for each rule.** A proposal opens one ballot for each rule that it has to meet and its proposer doesn't, eight at most. `voice(id, says)` is given once and counts in every ballot where the person does.
- **Who can vote is fixed when the ballot opens.** Newcomers have no voice in it. Whoever is gone when it is carried counts no more, and the number needed stays. The last word of each counts, until it is carried out.
- `{ for: voter }` gives one's voice to somebody else for this proposal. `app.voterOf(at, person)` is their name: a hash, another one at each place, that says nothing about the person. No rule may ask.
- **A rule that comes in meanwhile** and holds back what is still open gets a ballot of its own. Voices that were given count there too.
- **Ending or replacing a rule** clears the proposals that have a ballot for it, or that were to end or replace it, and no others.
- **It is judged against what is in force.** If something it changes is different by then, it is judged anew, and waits anew. Of two that contradict each other the first one carried out holds.
- It lapses after 7 days, or when it says, 30 days at most. Once it may be carried out there are 30 days to do so.
- **Room.** 64 proposals are open at one place, 8 of each person. Those of people who count in none of the ballots share 16, 2 each. All below a place together have 1,024, or `limits.proposals` of its settings.
- It is withdrawn by its proposer, until it has passed. Afterwards voices that are changed take it back, or `stop`.

**Nothing to agree on** is refused (`AUTHORITY_NOTHING_ASKED`): whoever can do it alone does it.

**`waitMs`: people see a change before it holds.** A change that has passed waits as long as the longest of its ballots says. Then any member carries it out (`carryOut`). If voices fall away and others make up for them, the wait begins again.
`stop` ends it for those whom the rule names, but for whoever it removes or takes a voice from. What was stopped and is decided again can't be stopped by the same people for 150 days.

**`votes`: the voices stand in a domain of their own.** At most 64 people decide in the authority itself, since every device loads that at the start. For more, name a topic and bind the program that counts below it.
It has settings of its own, or is one name right below `/`:

```ts
const modules = await seedStandardModules(app.cas)
await app.bindTopic({ module: modules['chronolog/votes'], ...votesBinding('council', { need: [1, 2], of: 'voices', least: [1, 10], voteMs: 7 * DAY }) })
await app.rule({ at: '/', may: ['govern', 'bind'], ways: [agree({
  of: 'grp:accounts', need: { part: [1, 2], of: 'voices' }, least: [1, 10], voteMs: 7 * DAY, waitMs: 14 * DAY,
  votes: 'council', fallback: 'grp:board',
})] })
```

`propose`, `voice` and `carryOut` are the same for both. A voice is then a command to `council/<vote>/<part>`, and `<vote>` names the proposal and the rule. `carryOut` first has the voices counted, then shows the authority the outcome. An outcome counts only under a root
that the votes' domain has made final by its own finality, and the authority keeps which root that was. If another final root shows the opposite during the wait, neither holds. So `votes` needs a `waitMs`. Each place has a topic of its own for this, and agents can't count by the head there.

**A program of one's own** takes the place of `chronolog/votes` there, for any way to decide. It is bound to `council/*`, and its config lists the commands that make a vote's topic
(`instanceCommands`). The host tells it in `tx.ballot` which proposal this is about, of what kinds, at which place, since when, how many may vote, and by what name the author votes (`voter`, null for whoever has no voice).
It writes `outcome` into the state of `council/<vote>`, once: `passed` or `refused`. It is a program like any other: rebound, or following a release line, under the same checks and laws. With `chronolog/votes`, the rule in its config has to be the one of the `agree`.

**A way to decide is replaced by the one in force,** with its wait, and never by the word of the new one. That goes for the rule, its program and the program's settings, the rule for the
signers' steps, and who confirms accounts. So a log can begin with named governors, go on to the votes of all its members, and from there to a rule that they
write themselves, on one genesis (`log-governance.test.ts`).

**What a place relies on is changed with its agreement.** That is the topic where its votes are counted, a topic of this log that it takes a source from, and one whose releases it follows. Another program or setting there also asks the rule
about `govern` of whoever relies on it, and so does whatever takes from its voters that they can write there. Everything else there asks nobody more. Otherwise whoever has the topic of the root's votes could forbid the root to vote.

**It can't lock itself out by accident, and nobody can block those above.** A change that leaves too few who decide about `govern` at `/` is refused (`AUTHORITY_TOO_FEW_DECIDE`), unless the same entry asks for fewer or names others. So is a rule there that nobody could meet: one for passkeys where nobody has any, or one whose only way is for other acts than rules. The same goes for a
domain of its votes without a program, or one where these people may not write. At any other place a removal is done all the same: those above can name new ones. What remains at `/` is that nobody comes, or that the program is wrong. For that there is `fallback`, which a rule about `govern` at `/` with `votes` must have:

- *Who holds it:* the people the rule lists there, and only the way in force changes the list.
- *What it can do:* more than two thirds of them can put themselves in the place of `of`, and nothing else (`propose([], { fallback: true })`).
- *How long it takes:* the wait of the rule and 30 days more.

#### Changes that wait

With `waitMs` nobody changes the rules from one moment to the next, not even everybody together. People keep something in a ledger, and can leave before its rules change. **A change waits if a rule about its word waits:** `bind` for the programs, `govern` for settings,
registry entries, retention and the rules themselves, `admit` for who has what. Giving somebody one of these words asks the same rules, so nobody gets around them by a power. A ledger names them all: `may: ['admit', 'bind', 'govern', 'seal']`.

`app.whoDecides(word, at)` answers, for people to see before they rely on a place: each rule with its ways, who counts now and how many it takes, and `shortestWaitMs`, the least time in which anybody, from `/` down, can change who governs there or what runs there. 0 is at once, and null is never.

- **What is final rests on nobody's wait.** A domain with an order is judged by the rules at the authority cut that its batch names, which was final when the batch was made. A change that arrives late with an earlier date holds from a later batch, and turns no payment that
  somebody relies on. A domain in its authors' order is final behind the authority's cut ([finality](FINALITY.md)). The wait is a promise to people.
- **An entry for a batch program is judged by neither the log's `write` nor its guest limits.** The program decides who may do what, by a
  list of its own. A service may slow down what it lets in, and that is all. So nobody can freeze somebody's money through the page: not
  by removing a device, not by a ban, not by ending a power.
- **An entry counts whatever epoch it is sealed under.** Whoever joins later is sent the keys of every epoch, not only of the current
  one. A device that still lacks one of them waits for it, like for any content it lacks, and never comes to another verdict.
- **A stolen key goes at once,** whatever waits: its own person removes it. Its account keeps its voice, and the number of voices needed stays.
- **A step of the signers holds at once** too, for the same reason. How many it takes and how long is changed by `signers_rule`, and only by whoever a rule about `govern` or `signers` at `/` asks, where there is one (§2.11).
- **Whoever governs above a place** isn't bound by its waits (§2.7).

#### Laws and letting-in

A `Law` (`{ checker, asks: [before, after], shell: null | Id, of: "answer" | "whole" }`) is the single descriptor for what code is held to, for apps and contracts alike. Its canonical id is `lawId(law)` and each `{ program, law }` row in `AuthorityRegisters.shown` is keyed by `shownId(program, law)`.

- **`law_policy`** (`govern` at the place `at`): says who checks proofs (`checkers`: a group, or one person or key) and liar bound `L` for what is asked there and below. The nearest one counts. Each person among the checkers is one of them, whichever of their keys says it. The next three name a place `at`, too, and go by the checkers of that place. What is shown at `/` holds for all, what is shown at another place holds there and below.
- **`law_commit`** (enrolled checker): phase-1 anti-copying commitment `H("chronolog/law-commit/v1", law, program, proof, checker, marks)`. It counts for claims at the same `at` and no other.
- **`law_show`**: records `{ program, law }` in `shown` at `at` in one of three ways:
  - `by: "proof"` (`bind` or `govern` at `at`): carries `from` (proof CAS hash) and the exact `lawSpec` (`lawId(lawSpec) === law`). `lawSpec.checker` is the CAS hash of a canonical `LawChecker` (`{ format: "chronolog/law-checker/1", binding: "self" | "output" | "program", steps: [{ descriptor, args }] }`) pinning every WASI checker descriptor, its exact fixed `args` (never supplied by the submitter), and how `from` is bound to `program` (`"self"`: `program === from`; `"output"`: step 0 stdout equals `program`; `"program"`: `program` is what a topic is bound to, and the checker gets all that decides what it does: `/pkg/program/bound` holds what the hash is of, beside `module`, `hash` and each imported file under `files/<hash>`, and `/pkg/law/{before,after,id}` the law). With `"program"` the statement names the content of `bound` as well. Every device, and the service of a public log, runs the check itself and refuses with `AUTHORITY_LAW_PROOF_INVALID` whatever doesn't pass. What a device lacks is no verdict: it waits for that content, as for the code of a topic.
  - `by: "claims"`: carries ML-DSA-65 signed reveals of at least `L + 1` different people among the checkers, each with the whole key that signed it, strictly ascending by these keys, matching their prior `law_commit` commitments and identical run `marks`.
  - `by: "lemma"`: derives `(program, law)` from shown `(program, from)` and shown lemma `(lemmaProgramId(from, law), law)`, both as they stand at `at`.
- **`law_convict`**: at least `L + 1` different people among the checkers, by their whole keys (`refuters`), co-sign a refutation permanently convicting `{ program, law }`; it stops what was shown by that proof at `at` and below, and nothing above or beside it. What was shown above a place can't be convicted there. Conviction of a source law or lemma transitively invalidates any `by: "lemma"` record resting on it unless shown directly.
- **Enforcement**: `bind` and `rebind` accept `laws?: Id[]` (kept across rebinds) and refuse any program not shown under all declared laws (`AUTHORITY_LAW_NOT_SHOWN`), and so does a release that the topic follows. A law is shown of `bindingProgramHash`, so with another import or config it is another program. **It holds as long as the topic runs:** each command is judged by what is shown, and once the program is convicted it is refused (`PROGRAM_NOT_SHOWN:<topic>`). Binding and running both go by what is shown or convicted at the place of the topic. What the topic holds stays readable, and a rebind to a program that keeps all its laws goes on from there. Reducers read `ctx.lawShown(program, law)` (used by `@chronolog/ui`'s `RELEASE_REDUCER`), which goes by the place of the topic. What a batch program asks, and the laws of programs below it, go by the place of the topic that the command is for.

#### Who confirms accounts

A join attestation counts if its issuer has `vouch`. The genesis gives it to the `trustedIssuers` that the log is made with, and that
is only the beginning: it is given and ended like any power.

```ts
await app.give({ who: 'pid:<issuer>', may: ['vouch'], at: '/' })   // vouch, or `govern` at `/`, and what a rule asks
await app.end(powerId)
```

- An issuer whose power ended confirms nobody from then on, and a request that waits on its word can't be approved. Whom it confirmed
  before stays.
- `app.end({ madeBy: powerId, since })` puts out whom it let in since then. Whoever is real among them signs in again with another
  issuer. Somebody whom a member vouched for stays, and so does whoever another log let in.
- **A stolen issuer key lets in people who don't exist, so taking one off is quick:** `changeSigners([{ distrust: [principalOf(key)] }])`, a step of the log's signers, which ends its
  powers of `vouch`. With two of the owner's keys it holds at once, with one alone after the signers' waiting time. It never adds anybody.

Whether a member who takes a seat as a validator by a rule in force needs no waiting is for the consensus to say.

### 2.10 Rights that others can check

Another log, a page or a Space often asks one thing only: may this device do that here? It holds a signed root of the log and wants a short
proof, not the roster. For that the authority's state has two more shapes beside its registers. The fold writes them, and works out what stands in them with its own `can`:
there is one rule for what somebody may do, not two.

- **`seats`** is a list with one record of 64 bytes for each person: an account, or a key that acts for none. A keyring has no seat of its own.
- **`audience/<name>`** is one row for each question: who was given all of these words there?

Between the two stand **cohorts**, numbered groups of people who come to their rights in the same way: a group, a sign-in, what a list gives, or everybody who was given the
same (the same words at the same place, with the same `except` and `laws`). Agents have cohorts of their own, and loans and powers with conditions make none: what was lent shows nothing to another log.
Cohorts 0 to 2 are everybody signed in, the agents, and whoever was let in at `/` (`grp:members`). A seat says which cohorts its person is in, a row which cohorts are enough. So a power for a group of
100,000 writes the rows it touches and no seat.

| An act | Writes |
|---|---|
| A power for a group given or ended, a role changed, a rule that keeps a place apart | the audience rows it touches |
| Somebody joins or leaves a group, a device comes or goes | that person's seat |
| An audience declared, by whoever holds `govern` | its row |

Each role asks for itself at its place, by its own name: who was given all that it stands for. A page declares up to 64 audiences more (`declareAudience(name, may, { at })`),
with 1 to 8 words each. A cohort stands in a row only if it gives *all* of them. Somebody who holds one through a group and another by a power of their own is not in it.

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

**Removing.** `removeDevice` takes one device and leaves the person the rest, also where the page knows them only by their seat in another log. `removePerson` takes all their devices and keyrings, the powers that name them, and their groups. Neither a sign-in,
nor a list, nor an invitation from before brings that person back; a new power for the account does, or a new invitation. With `at` below `/` it takes them out of that place only: what names
them there and below, their admissions and groups there. No key is refused for that. The seat keeps its number, and whoever returns gets it again.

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
`closings:<domain>` where a domain names its own. **Only a step changes them,** never a power: a new device reads and writes at once and signs nothing until a step lets it in. All steps of a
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

- **A device that governs the log and signs nothing asks to be let in,** once it is confirmed (§2.15), with its own key alone (`{ admit }` of itself). That is no key's yes, so it holds nothing up and never happens by itself. Whoever lets such a device in with `admit` or `answerJoin`,
  and is one of the owner's devices, asks along or says yes to it.
- **No device says yes unasked** to what another device asked for. To a restored service that hands on its place, the first device that governs the log does.
- A passkey's key is not in the page: `proofs` and `with` take the approval window in its place (`openApproval`, [approvals](APPROVALS.md)), which shows the change and signs it.
- `letSign(device, { proofs })` is for the dialog that adds a device: with passkey and code it signs at once, with one of them after the days. Nobody has to come back for it.
- `removeDevice(device, { proofs })` and `removePerson` remove and make the step in one act. The service refuses what the removed device sends from then on. Everybody else does once the step holds, and `refusedFromMs` says when: now, a day to come, or
  `null` if these keys are not enough. A device that signs nothing yet and removes another takes its place in the same step. `stands` says whether the logs that go by this one hear of it now ([SHOWN.md](SHOWN.md) §1).
- `whoSigns()`, `signersWaiting()`, `changeSigners(changes, { with, insteadOf })` and `answerSigners(ask, { no, with })` are for everything else.
  A tab whose session runs in a Worker has them too. There the session's device signs, and `approved` adds a passkey in its window ([approvals](APPROVALS.md)). `device: false` leaves the device out.

**Who orders a domain** is changed by a step too (`orders`): the change has the domain's whole new finality in canonical bytes. One step can name several domains. A key that ordered here and was
replaced never comes back, and a device of the log never orders. Refused is also a domain whose orderer stays the same, and one whose `settings.order` is sealed. Every step, whatever it changes, begins a new segment of the finality
in each domain that has an order, and its orderer goes on under it ([sovereign domains](SOVEREIGN_DOMAINS.md) §2).

**A place that governs itself can change it too,** for domains at it or below and no others: `settings { order }`, by what it has decided (the act `settings.order`). That is an entry of the authority and no link of the signers' chain, so one entry can change who votes at the place
and who orders there. The new segment names that entry in place of a step. People outside follow the chain and can't check a place's vote: they are shown the domain's row under the authority's root.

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
- A rule with `agree({ of: 'grp:signers', need: 'signers' })` has the same devices approve proposals, and as many as a step takes. So there is one list of who governs, and only a step changes it.
- Where the rules at `/` about `govern` or `signers` ask others than the signers, those decide first how steps are made (`signers_rule`: `need`, `by`, `waitMs`), and a step that changes any of it has to match that. Under a rule without ways nobody decides it any more, and such a step is refused (`AUTHORITY_SEALED`) but for one to what was decided before. Who the signers are changes by their steps all the same.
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

**Which one to take.** If a whole domain is only for certain roles or groups, make it private and apart from what is above (`onlyHere`, §2.2); whoever governs the page can still read it. If a few members want to
share single cells that nobody else can read, not even whoever governs the page, they start a circle.

A circle is a key group like a private domain's: epochs, boxes and what makes a new key due are the same. Only who is in it is said differently. It is listed, by its own keepers, and on
`keys:circle:…` nothing counts but that list and `read` on the page. No role, power, group or decision leads into one, nothing can be given there, and no rule is about it.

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

### 2.13 Agents and loans

An agent, a script or an app on another page often needs a key that does something for somebody. Such a key must not be a device of
theirs: a device has all they have, counts as them and lets others in. It is an **agent**, a user of its own, and what it does for
a person it does by a **loan**.

**A loan** is a power with `from`: the id of a power of the lender's, or `'me'`, whatever the lender has there, now and later, as
far as `may` names it.

```ts
await app.lend({ to: 'acct:agent:helper', may: ['write'], at: 'games/7', until: friday })   // from: 'me'
await app.delegate('acct:agent:helper', { at: 'crm' })                                    // lends `*`: all that one has there
```

- **It lives** while what it is lent from lives and its lender has it. A line is a given power and at most 8 loans. It has the least
  of its links in words, place, end and `lends`, all of their laws and conditions, and is tied if any link is. Whether a loan lives goes by powers
  alone, never by a rule; the rules are asked at each use, about the place where the line's first power was given.
- **Lending** takes each word, the right to pass it on (`lends`), and `admit`, except to an agent that one answers for. The lender is
  the author's person, or the key itself where it isn't one of a person's confirmed devices. It goes to somebody or to a group.
- **A loan is a loan.** Being lent something lets nobody in, gives no voice where several must agree,
  and makes no cohort that another log is shown (§2.10).
- **A program says how far its words may be lent.** `never`: only a power that was given and names the word has it, and no agent nor
  a device that a loan made. `once`: what is lent of it is lent no further.
- **What is done by a loan stays.** An agent that was lent `admit`, `bind` or `govern` lets people in, gives them what it has, installs and changes rules as
  its person would, and that stays when the loan ends. All of it records the line, so `end { madeBy }` takes it back (§2.5).
- **`tied: true` leaves nothing behind.** Whoever is let in by it is in as long as it holds, and what it begins belongs to whoever is
  at the head of its line. It makes no device, and names nobody who decides: no rule, no guardians, no order, no member of a group that
  counts somewhere (`AUTHORITY_TIED`). What is lent on from it is tied too, and so is what somebody has only by being in by it
  (`grp:members`): they may lend that, and give nobody anything by it.

**An agent** is an account whose id begins `agent:` or `mcp:`, with one key and a person who answers for it.

| Statement | |
|---|---|
| `agent { id, person, at, page? }` (`app.agent`) | who answers, where it is let in, and which page it is for |
| `rekey { id, key }` (`app.rekey`) | its key. The new key signs along, over the log, the agent, the person and itself, so nobody can give it a key that somebody else holds |

- **Making one's own** where one is in takes no right; otherwise `admit`. **Handing one on** is an offer: naming another person asks
  them for 14 days, and their `rekey` accepts. Then loans to it from others end, and so do its `endsWithPerson` powers.
- **The key** changes by itself or by who answers. If the old key didn't sign, the loans that earlier keys made, and the devices
  they made, end. A key that the agent had before never comes back. `rekey` with no key, or `agent` with `person: null`, lets it rest.
- **What it has** is what was lent to it, and what anybody who may gave it, by name or through what it is in: a group, `@anyone`,
  and `grp:members` where it is let in. Nothing reaches it for being signed in. What was given counts only while it has a key
  and whoever answers for it is in at that place (`@anyone` always does).
- It has a seat of its own (§2.10), and counts by the head only where a rule says so (§2.9). It is never a person's device.
- One person answers for at most 64 agents and devices by a loan. `app.agents()` lists them, and `members()` shows for whom each
  acts (`worksFor`).

**A sign-in can make an agent.** The host's attestation can carry what its person lends it
(`issueJoinAttestation(logId, { …, agent: { page?, lends } })`, signed with the rest). A sign-in alone says that this is the person's
will, so the loans have none of the words that a device lacks by that (`CONFIRMED_CAPABILITIES`, §2.15), whatever the person has.
A page that approves each device keeps it with the request, and `answerJoin` lets it in.

**A device by a loan.** `admit { key, at, as: { device: true } }` by whoever was lent `device` makes the key a device of the
lender's person, which goes as far as that loan and no further (`*` lent from it). Otherwise whoever steals an agent's key would be
the whole person by it. It is no device for votes, guardians or seats, and takes a loan that isn't tied and may go on.

**Keys of a private domain** come from a courier, as for everybody. What was lent to somebody also gets them from that person's own
devices, so nobody else has to be online.

**Two hints in `admit`.** `as: { keyring, hostHeld: false }` says that the service never had this keyring's secret. Left out, it has.
Such a keyring can stand on the list of a Home, but it can't be one of the owner's proofs (§2.11), and it governs nothing and
confirms nobody (§2.15). `hostKey` is a second key of the device, by which a service knows it that is not to know the page's people.

### 2.14 Rights that end by the clock

A power or a membership may have an end (`until`), and so has everything that somebody has by another log with `age`. Nobody writes anything for it to end. But the date of an
entry is its author's word, so on a page where nothing happens somebody whose right has ended could still write and date it before the end.

**So the end closes the domain.** Those who vote on it close it past the end, and from then on nothing dated before it gets in ([FINALITY](FINALITY.md)). `endsIn` works out the ends of each domain
from the registers: only those at which somebody can do something for the last time.

- **Ends wait for each other.** One vote closes past all that have passed, at the latest an hour after the first of them (`END_WAIT_MS`). **For so long can somebody still date back.** Where every device
  is approved (`approveNewcomers('every')`) the vote comes at once. A vote for anything else that happens before does it too.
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
judged once, at the end of the entry, by its effect (§2.6). Which word a statement takes is one table, `TAKES` in `authority-acts.ts`, and
four files judge: powers and rules (`judge-powers.ts`), identity (`judge-identity.ts`), places (`judge-places.ts`), keys and signers (`judge-keys.ts`).

**Judged by their effect alone:** `power`, `end`, `rule`, `invite`, `redeem`, `join`, `admit`, `agent`, `revoke_device`, `revoke_keyring`,
`group_member`, `ban`, `remove_person`, `new_seat`.

**The statement also asks** (with the effect judged too, where it changes rights):

| Relation | Word (place), and the act that a rule can name |
|---|---|
| `answer_join` | `admit` (page) |
| `revoke_device` of a key already out | `admit` (page) |
| `words` | `govern` (`at`), `words` and `words:<name>` |
| `audience` | `govern` (`at`), `audiences` |
| `hosts`, `guardians`, `route`, `signers_rule` | `govern` (page), by the act of the same name (`signers`) |
| `source` | `govern` (`at`), `sources`. With a `domain`: `bind` (that domain), `sources` |
| `settings` | `govern` (the domain's topic), `settings.<part>` for each part that it names |
| `history_retention`, `registry_entry`, `law_policy` | `govern` (the place `at`), `retention`; `registry` or `registry:<name>`; `laws` |
| `settings` with a topic alone, right below a name whose `*` has settings | `introduce` (that topic): it begins a domain ([topics as a tree](TOPIC_TREE.md#domains-that-begin-later)) |
| `bind`, `rebind` | `bind` (every place whose rules are asked). A `rebind` that puts in what the followed line has out: `write` (topic) |
| `release`, `unrelease` | `bind` (branch), `release` |
| `wrap_key`, `display_name` (own) | `read` (page) |
| `member_wrap_key` | being who let the key in |
| `group_epoch`, `group_pseudonyms` | `courier` (keys:g), or `write` for a stale group or one whose current epoch a reader's expiry passed (`group_epoch` only: the healing rule). For a circle's key: being in it |
| `circle` | being one of its keepers, or a member for itself and its own person's devices; to start one, `read` (page) (§2.12) |
| `withdraw`, `hide` | `moderate` (the topic the domain begins at), `withdraw` |
| `rekey` | the agent's key, or who answers for it or was asked to |
| `recovery_*`, `recover`, `signers_say` | their own proof (guardians' shares, the signers' lists) |
| `signers_ask` | the signers' lists. Where a rule at `/` about `govern` or `signers` asks others, a change of how steps are made has to match the decided `signers_rule`; under a seal there is none (`AUTHORITY_SEALED`) |
| `propose`, `carry_out` | being let in |
| `voice` | counting in one of its ballots, or `stop` |
| `withdraw_proposal` | having made it |

**One encoding per state.** Each relation is written in one form, `[relation, { field: value }]`
(ENTRY_FORMAT.md §12), and any other is refused (`AUTHORITY_MALFORMED`): an unknown field, a value written another way. The
committed registers (`toRecord`, the rows of `authority-index.ts`) hold every register whether it is empty or not. An unset scalar
(`guardians`, `signersRule`, `hosts`) takes its row with its unset value. So a state has exactly one root, whatever the history that
reached it, and no field is kept out of the root just so that older roots stay the same.

## 4. What a log starts with

A genesis names the program of rights (`rights`) and the standard roles (`words`), both by the hash of their content, and carries its
first groups (`groups`) and powers (`powers`). The first is the founder's (§2.5). Then come a power of `vouch` for each trusted issuer (`trustedIssuers` of
`createLog`), and what the log gives from the start: by default `role:writer` for `grp:accounts`, the group of whoever signs in (§2.5), and nothing where the root has readers of its own, on an open page a power for `@anyone`, on a page
by invitation nothing (`powers: []`). Templates add words, roles and powers of their own. Rules are said in the log's first entry
(`initialAuthority` of `createLog`). A genesis that names another program of rights is refused (`RIGHTS_UNKNOWN`). A log binding a program
of rights of its own is to come, as an ordinary registry entry `rights`.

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
| `capsOf(state, p, target, at)` | every word they have there |
| `subjectsOf(state, p, at)` | whom they act as, and every set they are in |
| `holdersOf(state, cap, target, at)` | who has a word: people, keys that act for nobody, sets that nobody lists |
| `viaOf(state, p, cap, target, at, reads)` | by which lines of powers, in the order in which they are used: those that count uses last, and only for whoever reads `COUNTED` |
| `cohortsOf`, `cohortUntil` | what seats and audiences are made from ([§2.10](#210-rights-that-others-can-check)) |
| `judgeChange(genesis, before, after, by)` | whether an entry's change of rights is its author's to make (§2.6) |

To keep committees bounded, `anchor` goes only to keys, accounts, `@owner`, and groups that somebody here or in another log fills. A power of it for `@anyone`, `grp:members`, or a group that a sign-in or a link fills, also by a group in it, is refused with `AUTHORITY_ANCHOR_UNBOUNDED`. So is letting a sign-in or a link fill a group that has it already.

`LogAuthorityView.named` answers for anybody that a power can name, and `app.can`, `app.rights`, `app.only` and a view's `can` ask it. For programs, `LogAuthorityView.whoMay` is the one way to ask about a cut: `can`, `words`, `holders` and `inCircle`, each at a target. The fold, `ctx.can`, `chronolog_can()`, a session's `can` and
a command's `needs` all go by it. A program's question is about the topic that runs, unless it names another place ([how](RIGHTS_IN_PROGRAMS.md)). What the log refuses for want of a right
it calls `AUTHORITY_ASK:<word>@<place>`, and `lacks` has the parts.

## 6. Identity, handles and Unix accounts

*Designed, not built:* there is no `handle` statement, no `ctx.unix` and no `os.*` word yet.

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
| uid | `1001 + ordinal` of the principal's first appearance in the authority log (join, admit, a power naming them, or handle). It is page-wide, so every machine and drive on the page agrees, and the `accountsFrom` workaround goes. It never changes: a rename keeps the uid. |
| primary group | a user-private group, gid = uid, named after the handle |
| supplementary groups | each role the principal is given at the machine's place, and each named group containing it, at the run's authority position |
| role and group gids | `2000 + ordinal` of the role (`words`) or group's first appearance in the authority log. The standard roles are defined at genesis in a fixed order, so `owner`=2000 … `reader`=2004 on every page. |
| group name | the role or group name. It shares the handle namespace, so names never collide with user-private groups. |
| GECOS | empty. The `chronolog=<account>` field is deleted, because it leaked the account id to every machine user. |
| home | stored by uid on the drive. The guest sees `/home/<handle>`, mapped through the user table, and every retired handle of the same principal as a symlink to it (§6.5). |

**Words of a machine** are declared by the vm template:

| Word | Allows | Replaces |
|---|---|---|
| `os.login` | run commands as one's own user | the `owners` list and `mayWrite` |
| `os.admin` | boot, image, promote, end others' sessions | `isAdmin`, which also wrongly allowed everything when `ctx.can` was missing |
| `os.claim` | create one's account explicitly | `accounts: 'claimed'` |
| `os.sudo` | request a root vote | |
| `os.sudo.approve` | vote on a root request | the voters of the machine's own `sudo` vote |

The defaults are `os.login` in `writer`, and `os.admin`, `os.sudo` and `os.sudo.approve` in
`admin`. "Private machine, only people added here" is the rule `onlyHere('vm/m')` (§2.2)
plus powers at that topic. The one-shot root execution (`sudoGrantCode`) stays program data: it
binds an exact argv and cwd, which is not a standing right.

**Determinism.** `ctx.unix(principal)` returns `{user, uid, gid, groups[]}` at the authority
position. The reducer passes it in the run's derive inputs, and `execd` calls `setgroups(groups)`.
The 9P server's nscd answers `GETPW*`, `GETGR*` and `GETINITGR` as recorded reads, as it does
for users today. A new power therefore invalidates only commands that looked up the affected
group. Drives store uid and gid per inode, and real modes apply: `chmod` is honoured, and
`chown` works to one's own groups. Path-derived ownership (`driveOwner`) and the forced `0777`
are deleted. An `execd` request without an account is refused instead of running as root.

### 6.4 Privacy of names

- **Who sees handles.** Handles, powers, groups and role definitions are authority-domain facts.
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
| link and session role `owner/guest/display` (`links`, `page_sessions.role`, `access.ts` actions `page.owner`/`page.write`) | The session carries only the principal. The role comes from the index. Links become on-log invitations that give something (`gives`). A display or kiosk link invites a fresh key to `read`, plus a client presentation flag. |
| `guest_accounts` approvals | on-log `answer_join` |
| `canManagePage` (owner, team owner/admin, log admin) | `can(p, 'admit', page)` |
| owner-only routes: central access, Home seal, app definition, asset upload, email invites, lifetime, display links, MCP connect, outbound grants | `govern` (central access, Home seal, lifetime), `bind` (app definition, assets), `admit` (invites, links), `tendriller.mcp`, `tendriller.connect` |
| `tendrils.owner_account` | Split. Authority is `govern` holders on the log. The host column becomes `payer_account`: whose plan and bill apply. It is a host gate, not a permission. |
| agent scopes `host:read`, `host:manage`, `participants:connect`, `control:write`, `publication:write`, `notifications:send`; presets participant/operator; `agentLogAccounts`; the DO mirror and revision | Agent accounts are agents (§2.13) with powers of template roles `agent-participant` / `agent-operator`, carrying `tendriller.host.read`, `tendriller.host.manage`, `tendriller.participants`, `tendriller.notify` plus `write`/`bind` as needed. Revocation applies at the authority position, so the mirror, the revision dance and the 5–60 s pinned-grant lag go. |
| `mcp_connections.capabilities` `{read, write, queries[], commands[]}`, `hostedLogAccounts` | The connection's key gets powers of `role:reader`/`role:writer` at topics. The query and command allowlists stay as a narrowing host gate on that connection. |
| `team_members`, `team_invites` with owner/admin/member/billing, `requireTeamRole`, `ROSTER_PAGE_ROLE` | The team log becomes the source of truth, with the standard roles plus `member` (what `writer` stands for) and `billing` (`tendriller.billing` only). Pages name it as a source and give its audiences powers (by groups filled by `{ log: 'team', audience }`, [SHOWN](SHOWN.md) §1). D1 `team_members`/`team_invites` become a cache and index of the log only. Nothing decides from them that the log would not, and losing them loses nothing. |
| `open_readers`/`open_writers`, `member_account_ids`, `onlog_group_rules` mirrors | Index lookups (powers for `@anyone` and the groups that sign-ins fill, `subjects`). The mirrors go. `page_group_rules` stays as a derived fan-out index. |
| `identity_groups` (TTL) | Stays host data: the source of attested organizations in join attestations. |
| `effectiveRole`, `defaultJoinRoleOf` imports | `can`, `approvesNewcomers`. Branch reads go by `mayReadBranch` with the log's rights (§2.2) |

Paranoid pages, where the authority domain is sealed from the host, get host gates only. They
already switch off hosted MCP and central access.

## 8. Ledger

- **Snapshot.** The `ledger` topic's program declares its words (`escrow.arbiter`). For
  each batch, the runtime computes `caps = {(signer, c) | signer ∈ batch signers, c ∈ declared,
  can(signer, c, topic:ledger, authorityCut)}`, sorted by bytes. A batch whose snapshot would
  exceed `MAX_CAPS_SNAPSHOT` (256) is refused before execution. `ctxHasCap` is unchanged in TS,
  Rust and Lean, so there is no formal churn, and the list's byte order stays deterministic.
  Principals are already 32-byte `principalId`s.
- **Proofs.** A right that somebody outside the log has to check is shown from its seats and audiences (§2.10).
- **Stays native.** Object capabilities (Mint, Burn, Spend, Release; bearer, budgeted, scoped by
  object/agreement/recipient, expiring by domain height) do not fit powers and stay in the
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
  (`onlyHere`, §2.2).
- **Team**: Owner / Admin / Member / Billing.

Every picker lists the page's roles. The UI names the standard ones itself (as above); a log's own show by name. A choice the user
cannot give is shown disabled, with what it takes ("needs Administrator"). The member list shows display name, `@handle`, kind
(person, agent, guest) and roles. Powers that end show their end date. A checklist of words per
role sits behind "Advanced" (words of the log in plain language, words of programs grouped by namespace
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

The rights of a log are its authority domain: its genesis, members, accounts, roles, powers, groups, invitations,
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
its account, powers and the epochs of its own groups; where it waits, what lets it in; and where it helps or asks for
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

- **Org groups** are part of the rights. A page that doesn't want to show who belongs to an organisation gives to
  accounts.
- **Pseudonyms** get what they may do from key-group membership, never from powers. The rights never list whose they are (§6.4).

## 12. Invariants and TLA+

**Invariants restated over words:**

| Invariant | Statement |
|---|---|
| NoEscalation | nobody has by a power what whoever wrote it didn't have when they wrote it |
| RevokedHoldsNothing | |
| ExpiryRespected | no `can` past `until` |
| SealedImmutable | nothing changes what a rule without ways names, until who governs strictly above lifts it; at `/` never |
| NeverBricked | some live principal holds `govern`, or `govern` is sealed at `/` |
| GroupsBounded | acyclic, depth ≤ 4 |
| KeptApart | where a rule has `here` and `above`, only what was given there or below and `govern` from above count for its words. No power of `read` alone in a public domain where the rule is about `read`. |
| DecidedWhereItCounts | every rule that is asked is met, each by its own voters, and a decision gives nothing outside its rule's place and words |
| Agreement | equal cuts give equal answers on every replica |

Names and Unix: HandleUnique, UidStable (a rename never changes a uid), RetiredNotReassigned,
RenamePositional (a lookup at position q answers the handle in force at q),
PseudonymUnlinked (a pseudonym's groups ⊆ its domain's groups, and its handle never sits in the
authority domain).

**Specs.** `specs/tla/AuthorityModel.tla` models who may give what, expiry, revocation, and two rules at a topic: one that keeps it apart and one that seals its powers. `PowersModel.tla` models lines of powers: that none rests on nothing, what a tied loan leaves and what `end { madeBy }` reaches. `PowersRules.tla` models rules at `/` and at a place that governs itself,
`PowersProposals.tla` proposals with their ballots, in whose name they are carried out, seals, and the renewal of one's own key, and `PowersFinality.tla` what a late change can reach ([POWERS.md](POWERS.md) §13.1).

## 13. Open points, decided

1. A place can be kept apart from above. A read restriction
   needs a private domain or key group; a power of `read` alone where a rule keeps `read` apart
   in a public domain is refused (`AUTHORITY_READ_NOT_PRIVATE`, §2.2).
2. `seal` stays a word of its own, so that somebody can freeze things without governing. Whoever governs can seal too. At `/` it is irreversible, below it whoever governs above lifts it.
3. Pseudonyms are stable across key epochs by default. Rotation is an explicit opt-in (§6.4).
4. Tendriller teams: the log is the source of truth, and D1 is a cache or index only (§7).
