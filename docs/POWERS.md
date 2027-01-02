# Powers: one primitive for who may do what

Status: **design, 2027-01-01. Built: powers with ids, given and lent, ending and replacing them, agents, and coming in by place (§2 to §2.2, §2.4, §3.3, §6.1 but for questions); rules by place and subtrees that govern themselves (§2.3, §3 but for §3.1); words (§4 but for the one list); and enough of them (§5, where rules use it). Written and lent, but used by nothing yet: conditions that count uses (§7). Not built: who by state (§6), `mount` (§3.1), `locks`, reach and presets (§8, §11), the proofs of §12.1 but those of `grants`, and downstream (§12). §13 says what comes when.** What is built stands in [AUTHORITY_MODEL.md](AUTHORITY_MODEL.md) §2 to §4, and where this text differs, that one holds. Asked for by the owner: self-governing subtrees, and one permission primitive that everything downstream rests on. Nothing is public, so there is no compatibility; every ability that goes says here where it went.

## 1. What was wrong

| Gap | In the code |
|---|---|
| One government for a log | **Closed:** rules, settings, registries, retention, laws, roles, groups, sources, audiences and who lets in stand at places. `guardians`, banning, `vouch` and `host` are at `/` alone |
| Programs can't ask about a place | **Closed** ([RIGHTS_IN_PROGRAMS.md](RIGHTS_IN_PROGRAMS.md)) |
| A limit isn't part of a right | Half closed: it is a condition in `only` (§7), and no command counts by it yet |
| Nobody can be named by state | groups are filled by hand, by sign-ins, by links and by other logs' audiences |
| "Enough agree" is written many times | In the log once now (`agree`). Downstream still, §5 |
| Identity, rights and configuration are one switch of 70 relations | `authority-relations.ts` |

## 1.1 Able first, lockable second

The owner, 2027-01-01: "we want a capable system first and second the documented, accessible ability to lock down anything sensitive appropriately for the use-case". Those who build on this are mostly agents, and they judge and configure it well if they can see what there is.

- **The plain call does the whole job.** Giving, lending, delegating and `sudo` need no further flag to be of use. A default never refuses something because it might be unwise.
- **Every lock is one field or one rule,** works the same everywhere, and is in the table below, in the types and in `app.locks(at)`, which says what is locked at a place, by which row, and what else could be. That call isn't built: until then `app.rules(at)` lists the rules on the way, `app.whoDecides(word, at)` says whom they ask, and `app.rule` returns what can't be taken back (`warnings`).
- **What is refused by nature is few things,** and each says why: nobody passes on what they don't have; the root governs; what can't be counted or judged alike on all devices isn't offered.

| To lock | Write |
|---|---|
| what a loan leaves behind | `tied: true` (§2.1) |
| how far, how long, for what | `at`, `until`, `except`, `only` (how often isn't counted yet, §7) |
| passing on | `lends: 0` |
| renewing one's own recovery keys | `rule { at: '/', may: ['renew'], ways: [agree(E)] }` (§6.1) |
| ask me first | `rule { may, ways: [agree({ of: 'acct:me', need: 1 })] }`, for anybody or `to` somebody |
| several must agree, or wait, or may stop it | `agree(E)`, `waitMs`, `stop` |
| for good | a rule without ways, or `fixed` |
| what programs may do | `laws` |
| what a process can name | its table (§12) |
| apart from the log's root | a log of its own (§3.1) |

## 2. Two rows

Everything about rights is one of two rows of the authority. A **power** lets somebody do something. A **rule** says how it must be done at a place. There is no third way to have a right, and no word that goes around them.

```ts
power  { who, may, at, until?, except?, lends?, laws?, only?, endsWithPerson?, from?, tied?, instead? }   // id: hash(entry, index in the entry), and of a row that is proposed: hash(proposal, index)
rule   { at, may, to?, ways, fixed?, instead? }                                            // the same
end    { id } | { madeBy: id of a power or a key, since }
words  { at, name, may }                                                                    // a role: a name for a list of words
group  { at, group, filled }                                                                // who says who is in a group (§2.5)
invite { key, people, until, gives, account? }
```

- **`at`**: `/`, a topic, all that begins right below one (`games/*`), or a key group or branch of a topic, which stand below it. A place has at most one `*`, at its end, so all that stands above one place is on one line. The name of a binding with more (`totals/*/*`) is no place: it is judged at its first `*` (`totals/*`). What stands at a place holds for all below, domains that begin there included. A domain that wants nothing from above begins with a rule (`here`). The plain call for a private one writes that rule, and whoever writes rows by hand is told by `app.locks` where it is missing.
- **`may`**: words, in a given power also roles (`role:<name>`), or `*`. **`except`** takes words out of `*`.
- **`laws`**: hashes of laws that whatever is bound or begun by this power must keep.
- **`only`**: conditions, which are looked at where the power is used. Each is a **narrowing** `{ of: 'path', any: ['docs'] }`, where `of` is a kind and `any` the values of which one has to be meant, such as commands, paths or hosts, or a **count** `{ n: 30, per: 60_000, each: 'person' }` of uses (§7). What holds of a line with conditions holds of both:
  - All of a line's hold together, those of its loans too, and each line is another way to have the word.
  - It counts only for whoever reads each kind that it has, or takes the uses. So nobody gets more because something didn't look.
  - The log's own judging reads none: by such a line nobody is let in, gives, votes, opens a key group or says anything else. It can be lent.
  - What is given by it has the same conditions. The log only compares them and can't tell which are less. Each power counts for itself, so a count is never the same in a gift: whoever has a word only so many times lends it.
- **`lends`**: how many links may follow. Left out: any, up to the 8 of a line.
- Names (groups, words, sources, audiences) stand at a place. A name means the nearest one at or above the row that uses it, fixed when that row is written. Changing one takes the right to give whatever that adds, in every row that uses it.

**What somebody has is the least set that follows from given powers:** each right rests on a finite line that ends in a given one and names no power twice. Two people who lend each other everything have nothing by it.

*Built of this:* all, but no command counts by a count yet. A row also says by what it was made (`made`: the key, the time and the powers), and a loan who lent it (`lender`).

### 2.1 Given or lent

| | Given (no `from`) | Lent (`from: <power>` or `'me'`) |
|---|---|---|
| Needs | `admit` there, and each word there for at least as long as it is given | each word; `admit` too, but for an agent that one answers for |
| Lives | by itself. The giver may leave | while the power above it lives **and whoever lent it still has that** |
| For | members, offices, a subtree's own government | agents, API keys, a helper for a week |

- Whoever governs a place has, to give, all words that programs declare there.
- **What is given carries the locks of what it is given from:** its `laws` and `only` go along, and `lends: 0` keeps from giving and from making devices as it does from lending. Else each lock would be off after one gift.
- **Who has something by a loan gives it as their own,** with `admit`, for at most as long as the loan lasts, and with its laws and narrowings. So an agent that is lent everything lets people in and invites, and that stays. `lends: 0` and `tied: true` are the locks, and a word that its program lets be lent `once` isn't given by that loan. What counts uses is only lent: to share a count out, whoever has the word without one gives each a part.
- A line has the least of its links in words, place, end and `lends`, and all of their laws and `only`. `here` and `above` (§2.3) look at where its **first** power was given, and every link must pass the rules. Whether a loan *lives* goes by its line alone and never by a rule, or a loan could make the rule that ends it. This is checked when it is lent, so nobody is shown more than they get, and again at each use, which is what safety rests on. 8 links is a bound on cost.
- **`from: 'me'`** lends whatever the lender has there, now and later, as far as `may` names it: `'*'` is all of it, `except` takes out. Which agents have a power along with somebody can be read, and `lends: 0` keeps it from them.
- Every end that follows from a line, a seat or a shown row counts for closing like one that is written.

**What is done by a loan is done.** An agent with `admit`, `bind` or `govern` lets people in, installs, begins subtrees and changes rules as its person would, and that stays when the loan ends. All of it records by which power it was made, so `end { madeBy }` takes it back in one act (§2.2).

**`tied: true`** is the lock for loans that must leave nothing behind: whoever is let in by it is in as long as it holds, what it begins belongs to the person at the head of its line, and naming who decides (voters, governors, guardians, the ways of a rule) comes back as a question. Programs it binds stay, and are listed when it ends.

What is lent on from a tied loan is tied too. So is what somebody has only because such a loan let them in (`grp:members`): they use it and lend it, they let others in for as long as they are in themselves, and they give nobody anything by it.

That a key is some person's device is a word of its own, `device`, which each has for themselves and can lend like any other. **A device made by a loan counts as that person as far as the loan goes** (place, words, end) and no further, or whoever steals an agent's key would be the whole person by it. It is let in by `admit { as: { device: true } }` and is no device for votes, guardians or seats. A tied loan makes no device: it lends on instead.

### 2.2 Ending and replacing

`end` ends a power or a rule for good, and with a power all that was lent from it. It lists nothing of what hangs below, and never fails because of what its author hadn't seen. Access comes back only by a new power with a new id, so no old loan revives.

`instead: <id>` puts a power in another's place: the loans and the counts of the old one go on under it. It moves an end, changes a limit, hands a loan to another line, and gives more after a question. It takes the right to end the one and to make the other, and may not hang on what stands below the one it replaces.

A power may be ended by whom it names itself, a key or a person (always, alone; a group names nobody, or one newcomer would end it for all), whoever has one above it in its line, whoever governs its place, and whoever could give it now. Powers, rules, invitations, devices, memberships and admissions record the **whole line** by which they were made, a `'me'` loan with its lender and a device with what made it: `end { madeBy, since }` ends what a stolen key made, and what was made by that, at the places that the author governs (`madeBy` names a power or a key). Fixed and sealed rules stay. What can't end by itself (a program, a setting) is listed, to be put back.

Two of equal standing who remove each other: the earlier counts, as now, and the signers are asked to close at once. A rule that counts people or an order that neither can date is better, and presets for groups have one. Nobody but the founder takes what the founder has, until the founder gives that up.

### 2.3 Rules

A rule holds back the words or acts it names, at its place and below. Its `ways` are alternatives, one of which must be met. With `to`, it holds back *giving* them to those: `to: '@anyone'`.

| Way | Met by |
|---|---|
| `here` | a power given at this place or below |
| `above` | a power with the word **and** `govern`, given at a place **strictly above** this one |
| `agree(E)` | enough of a group agree, §5 |
| `named` | whoever comes in was given `read` by name. Only for `enter` |
| none | nobody: sealed |

- **One power meets a way.** The word and the `govern` of `above` come from one power: with `write` by one and `govern` by another, both from above, nobody has met it. So giving either of them makes nobody more than the giver sees.
- **Which rules are asked:** those from the place up to the nearest one that governs itself (§3), by the rows before the entry. For a power given above that, those from there up to `/` too. A rule without ways is always asked below its place. All that are asked must pass. The rights module alone says which they are (`Side::asks` in `rust/core/rights/src/may.rs`): for an act, for `app.whoDecides`, and for a seal, which is a rule among them without ways.
- **An act on a name that stands for many topics also asks the rules at each of them.** Another program for `account/*` is one for `account/7` too, so a seal there holds it back, and so does one at a place between the two. A topic that has a program of its own isn't meant.
- **Two things about rules are read from the registers and not asked of the module,** since they aren't whether somebody may. A rule without ways that names a part of the settings (`settings.order`) keeps that part of a domain as it is, also where a topic above or a step of the signers would change it. One about `govern` or `*` doesn't, or a place could seal what stands above it. And whether whoever comes in waits (`enter`, at `/` alone) is also for services and checkpoints to know.
- A rule below `/` that has ways but not `above` can be written only by who governs above.
- `may` takes words and the names of acts: `settings.order`, `registry`, `words`, `rebind` (another program where one runs), `release`, `withdraw` (taking back or hiding what was written). So whatever has a seal today still can have one. Giving somebody a word asks the rules about the word, and none that is only about an act done by it.
- What a place has decided by `agree` is done with the words that rule holds back, there and below, and nowhere else. So whoever makes such a rule must have those words, or the decision of the rule in force.
- A rule without ways is written by whoever has `seal` or `govern` at its place, and is `fixed` by that. So a place can seal itself, somebody strictly above can lift it, and at `/` nobody can.
- **Coming in by oneself** is the word `enter`, held back at `/`. A rule about it that only makes more people wait takes `admit`, any other `govern`.
- `*` is every word, and neither an act nor `enter`.
- **`fixed`**: nobody at the place or below changes or ends it; those above can. All rules there have to pass, so a stricter one may be added and none gets around it. A fixed rule about `govern`, with its voters and its wait, is a **constitution**. Laws aren't enough for that: they speak of what programs answer, and a quorum could hand itself to one person.

### 2.4 The keys of agents

An agent is an account with one key (§6.1). The account is what programs see, what owns rows and what powers name, so another key changes none of that.

- **`rekey { id, key }`** puts another key under the agent's account `id`. The new key signs the statement itself. It is signed by the old key, which needs nobody, or by who answers for the agent. If the old key didn't sign, the loans that all earlier keys made, and the devices that they made, end for good. A key that the agent had before never comes back.
- **`rekey { id, key: null }`** lets the agent rest: it keeps its account and its rows, and nothing acts for it until a key is set again.
- **Handing it on** is an offer: naming another person in `agent { id, person }` asks them for 14 days, and their `rekey` accepts. Then loans to the agent from others end, and so do its `endsWithPerson` powers.
- **`endsWithPerson: true`** ends a power when who answers for the agent changes or is removed, instead of letting it rest until somebody else answers.

### 2.5 Groups

Whatever takes more than one person takes the name of a **group**: `grp:<name>`. A power gives to it, a rule counts it (`of`), lets it stop (`stop`), puts it in the place of others (`fallback`) or guards it (`to`), and a law policy has its checkers by it. Nothing takes a list of people, and no name says where the people come from.

```ts
group { at, group: 'grp:team', filled }

filled = 'by hand'                                       // by nothing but `group_member`: so is every group without this row
       | { signIn: true }                                // whoever a sign-in service of the log vouches for
       | { signIn: true, org: 'github-org:acme' | '*' }  // whom it says to be in that organization, or in any
       | { log: 'home', audience: 'writers' }            // whoever is in that audience of another log, by the name of its `source` here
       | { link: '<id>' | '*' }                          // whoever a host says to have that link; `*`: whoever took an invitation, until that is taken back
```

- **Who fills a group stands in its row and never in its name.** So that can change, and no power and no rule that names the group is touched: a team by hand today is the audience of another log tomorrow.
- **A group stands at a place,** as all names do (§2): `grp:team` at `games/7` is not the one at `/`, and its full name is `grp:team@games/7`. The short one means the nearest at or above the row that uses it. The row keeps the full name, in a rule as in a power. One that isn't there yet begins at that row's place, and for a key group or a branch at the nearest place above, since no name stands at these. A device that is put into a group stands for its person, with all of their devices: a rule that means one key names it.
- **Saying who fills it takes `admit` at its place** and the right to give all that the group has and all that the groups have that it is in, as putting a person into it does. It is the act `groups`, which a rule can hold back.
- **In a group is whoever was put into it by name, and whoever the one proof in its row brings.** Each can be said before or after the other. `filled: 'by hand'` ends the proof, and whoever was put in by name stays. Groups nest, 4 deep: for people of several proofs, put a group of each into another.
- A change needs care where people decide: by a tied loan nobody changes who fills a group that a rule counts.
- **What the kind of a group rules out is refused when it is said,** whether the power came first or the filling, and through groups in groups too. `anchor` can't go to a group that a sign-in or a link fills, since finality is counted over people whom somebody chose. A loan goes to any group, as a gift does.
- `end { madeBy }` takes back who fills a group like all else that was made by a power or a key: then only those are in it who were put in by name. A takeover that is undone puts back what filled it before.

**People can be named in the call itself.** `app.rule`, `app.begin`, `app.give`, `app.lend`, `app.delegate` and `setLawPolicy` take a list of people, or what fills a group, wherever a name can stand. The same entry makes the group and names it, so the log still holds one name.

```ts
const { groups: [board] } = await app.rule({ at: 'games', may: ['bind'], ways: [agree({ of: ['acct:ann', 'acct:bob'], need: 2 })] })
await app.give({ who: { signIn: true, org: 'github-org:acme' }, may: ['role:writer'], at: '/' })

app.rules('games')                                                 // … agree: { of: 'grp:deciders-1f0c…@games', … }
app.groupMembers().filter(({ group }) => group === board)          // who is in it
await app.decided(() => app.addGroupMember(board, 'acct:cem'))     // asks the others, as the rule says
```

- The name follows from who is in it, so the same call again makes no second group. Once somebody changed who is in one, it is no longer the group of these people, and the same list gets another.
- The answer has the name: `groups` of `rule`, `who` of `give` and `lend`. An agent finds it later by `app.rules()`, `app.powers()`, `app.groups()` and `app.groupMembers()`, and changes it by `addGroupMember`, `removeGroupMember` and `fillGroup`, like any other.
- **A rule that counts a group is asked when somebody changes who is in it.** One of two deciders can't add a third, or take the other out, alone: the plain call is refused (`AUTHORITY_RULE_ASKS`), and `decided` asks.
- Making the group takes `admit` at its place, besides what the rule takes. Where the rule is only proposed, its group is too.
- A device's key in a list stands for its person, and the answer warns of it. Alone, a key means just that key.
- `ruleStatements` gives the same statements without a log, for `initialAuthority`.

**Two groups are there in every log, and nobody fills them.** `grp:members` is whoever was let in at the place of the row that names it, or above. `grp:signers` is who signs for the log, each by their key, and only a rule names it. A genesis says with which groups a log begins (`groups`), each with what fills it or with the people in it. `createLog` always begins one, `grp:accounts`, which is filled by `{ signIn: true }` unless `groups` says otherwise. It is a group like any other.

*Not built:* a group that a program fills (§6).

## 3. A subtree that governs itself

A place governs itself if it has a rule about `govern`. The rule is in the entry that begins it, so there is no moment in which its founder still has everything. That entry still goes by the rules above, or a helper could leave a quorum by writing a rule of their own. The place has its own voters, notice, approvals, roles, limits and settings, and may begin subtrees that govern themselves in turn.

**The root of a log controls the log** (the owner, 2027-01-01). Self-government is defined inside that order:

- Whoever governs above may do there all that its own governors may, by *their* rule. A subtree's notice binds its own governors. If it bound those above, a tenant could hold the page up with a notice of ten years.
- It holds against everybody else: neighbours, and whoever has other words above.
- A rule without ways binds everything below it, whoever wrote it, or somebody could begin a subtree to get out of a seal. So does a fixed rule at its own place. Those of the root are the log's constitution, and it may also promise to leave a subtree alone.
- What governs a place, from the root down, is shown to whoever joins it, **with the shortest wait on the way up.**
- **What is final** rests on nobody's wait. A domain with an order is judged by the authority cut that its batch names, which was final when the batch was made: a change from above that comes late holds from a later batch and changes no payment. A domain in its authors' order is final behind the authority's cut. The wait of a rule is a promise to people.
- **Who orders it** is changed by the decision of the place, which names only domains at or below it and no list of the log. One entry may change a place's voters and who orders there. It is an entry of the authority and no link of the signers' chain, which has to be checked by people outside who can't check a place's vote. They are shown the domain's row under the authority's root. The log's signers can change it too.

### 3.1 True independence is another log

Whoever must not depend on a log's root has a log of their own, and the two talk as any two logs do: by rows shown under a final root, `from:` audiences and messages. That gives it its own closing, signers, governing history and export, which no place inside a log can have: whoever closes a shared authority can stall every ledger in it.

`mount {at, log}` gives such a log a name in the tree, by the hash of its genesis. It takes `govern` there and a free name: whoever may write may introduce, and no rule sees what a command introduces, so else any writer could close a neighbour's name. Names below resolve there, and hosting, sync and backup may go along. It is a name and no power: no row of this log speaks of anything below it, and a name that was a mount is never another thing later.

### 3.2 What must not happen

Each has a test that fails without its guard, and a state in the models (§13).

1. **Up through a child.** What a place decided counts for the rule that was met, at its place and below, and nowhere above. Each rule has a ballot of its own, and carrying a proposal out says which rules are met by it (`Counting::Met`).
2. **Up through what the root relies on:** the topic where its votes are counted, a source it lets people in by, a release it follows. What stands above relies on is worked out from the rows. Whatever changes the program there, its settings, or whether those who count can write there, by whichever row, takes the rule of whoever relies on it too. Other grants there ask nobody. Otherwise a subtree that holds the topic of the root's votes could forbid the root to vote.
3. **Its own judge.** Whether a program keeps a law is judged by the checkers of the place that asked for the law, and a name in a list is looked up where the list was written. A place may add checkers and names for what it asks itself.
4. **Lockout as a veto.** If somebody's removal leaves a subtree too few voters, it is done all the same: those above can name new ones. Only the rule about `govern` at `/` refuses a change that leaves fewer than it needs, unless the same entry lowers the number or names others. It looks at whether anybody could ever meet the rule: voters need a key of a kind that `keys` takes, a way whose `acts` leave out rules is none for this, `least` and agents by the head count as the vote itself counts them, and with `notAuthor` enough must be left without one of those who could propose. Where too few are there at another place, writing the rule only says so (`app.rule` returns `warnings`).
5. **Noise.** Proposals and their clearing are for each place, within a share that the place above gives. Ending or replacing a rule clears the proposals that have a ballot for it or were to replace it, and nothing else does: no newcomer, and no other rule.
6. **A veto for ever.** Whoever a change removes can't stop it, and what was stopped and is decided again can't be stopped by the same people for 150 days after.
7. **Beginning.** Whoever introduces a topic owns it by a power: `{ who: '@owner', may, at: 'games/*' }` says what children begin with.
8. **Counting people in two places.** The name under which somebody votes is hashed with the place.

### 3.3 Coming in

| Who comes | Has, if nothing else is said | To change it |
|---|---|---|
| by a sign-in, where anybody reads `/` | `role:writer`, by `grp:accounts` | `powers` of `createLog` |
| by a sign-in, where `/` has readers of its own | nothing, so they aren't in | `powers` of `createLog`, e.g. `{ who: 'grp:accounts', may: ['role:reader'], at: '/' }` |
| on purpose: `app.admit`, `app.createInvite`, `app.answerJoin` | `role:admin`, or as much of it as whoever lets them in has | `gives`, and `gives: []` for nothing |
| by a seat in another log | what that seat gives here | the powers of the group that the log's audience fills |
| another device of somebody who is here | what that person has | |
| an agent that somebody makes for themselves | all that its person has there, by a loan | `lends`, and `lends: []` for nothing |

`role:admin` is all but `govern`, `seal`, `device`, `vouch`, `enter` and `host`, and has `moderate`. A sign-in says who somebody is, and nobody gets `admin` by that alone.

`admit` at a place lets a **key** into the log, with powers at that place and below. Each place keeps whom it let in, and a given power that names somebody lets them in at its place (a loan lets nobody in). So no other place's decision takes it from them. `grp:members` is whoever was let in at or above the place of the row, so a newcomer of a tenant gets nothing of the page's. `remove_person` at a place ends what lets them in there and below: they are out of the log when no place has them. Only `/` bars a key. Groups, roles, sources and audiences stand at places too, and signers named by words are asked at the topic that began the domain.

**Who a key is, is the log's business.** That it belongs to an account is believed only when a sign-in service of the log or a device of that person here says so, so `admit` below `/` names no account. Until then it is a key with a name somebody gave it. `vouch` and `host` are at `/` alone. Otherwise a tenant could let in its own key as Alice.

Everybody let in reads the authority, and with it the names in other subtrees. Whoever finds that too much has a log of their own.

## 4. Words

One list for powers, programs, SQL, sessions and screens:

`read write introduce admit device courier bind govern seal anchor decide moderate vouch enter host`, a command as `do:<command>`, and a word a program declares as `<ns>.<name>`.

- Commands that could be reached by several names (`command`, `input.command`, `input.action`) need what any of these names needs.
- A command takes `write`, or `do:` for it alone, always. What a program declares for it (`commands: { retire: { needs: 'bind' } }`) is asked **besides**, by the kernel, before the program runs. Screens and agents read the same declaration.
- **Whoever governs gives a word of a program without having it,** and passes what the rules there say of that word, as with any other. A rule that takes the agreement of others about such a word asks them
  when somebody is given it: at its place, below it, and from further up, where it would reach there too. It takes the word from nobody: whoever has it goes on using it, also from further up, and so does
  whoever is made to govern there. Using it asks nobody: that happens within a command, which the log takes as it is, and nobody can propose one. `app.rule` tells so in `warnings`.
- **Any word can be given to anybody,** `@anyone` and whoever signs in too: a page that everybody may rebuild is a use. Only `anchor` takes people whom somebody chose (§2.5), since finality is counted over them. What a device lacks that only signed in is a fixed list (`CONFIRMED_CAPABILITIES`). *Not built:* one list that the log sets (step 5).
- Gone: `administrator`, `publisher`, `writer`, `member`, `reader`, `admin`, `deliver_keys`, `scope:<x>`, `requiredScope`, `requiredCapability`. `administrator` meant `bind` or `govern`, so each of its uses is decided one by one. The rest is renaming.

- **A program says how far a word of its own may be lent:** `lend: 'never'` or `'once'` in `describe().words`. `never`: only given, and only to a person's own key or account; not to one marked as an agent, not carried by a device that a loan made, and not part of `'*'`. It is judged at each use, so a program that is rebound can tighten it. `once`: what is lent of it is lent no further. The binding carries the words, and the log refuses every command of a topic whose program says otherwise (`COMMAND_WORDS_NOT_AS_BOUND:<topic>`).

### 4.1 Asking

```ts
ctx.can(word, { at?, who? })        // at: the topic that runs; who: the author (a query has none)
ctx.need(word, { at?, who? })       // the same, and refuses, saying what is missing
ctx.via(word, { at?, who? })        // by which power: { power, head } or null
ctx.only(word, { at?, who? })       // what each line by which they have it is narrowed to, of the kinds that the command reads
chronolog_can(word, who, at)        // SQL, and chronolog_via_head(word, who, at)
app.can(word, { at, who })
app.why(word, { at, who })          // by which powers; or what is missing, and the calls that would change it (also of an error: app.why(error))
app.whoCan(word, { at })            // everybody who can, by which powers and until when
```

`confirmed`, `agent` and circles are facts about somebody and no words: `tx.confirmed`, `tx.agent`, `ctx.inCircle(id, who?)`. A program that stands for more than its own topic asks with a place: a drive that asks about the machine names the machine.

A refusal says which word is missing and where: `AUTHORITY_ASK:<word>@<place>`, with `lacks: { word, at, who?, by? }`, so that it can become a question. Only the host makes it, from `write`, a declared need or `ctx.need`, so it is always true that the word is missing. It isn't always true that it is *needed*: a program can ask for anything. So the question names the program that asks (`by`).

A program learns who is at the head of a lent power's line from `ctx.via` (`head`), and who answers for an agent that signs from `tx.answers`. A line has at most 8 loans after the power that was given.

### 4.2 Naming the power

An entry may name the powers it goes by (the note `by`); then no others count. Without it all that the author has count. Whatever acts for somebody else names it, so that it can't use rights of its own by accident.

## 5. Enough of them

```ts
E = { of: who, need: number | { part, of } | 'signers', least?, each?, acts?, keys?, notAuthor?, together?, from?, voteMs?, waitMs?, stop?, votes?, fallback? }
```

`of`, `stop` and `fallback` are each one name: a person, a key, or a group (§2.5). `need` as a number is *at least*; as a part it is *strictly more than*, of all or of those who voted. It may be any number of them, `f + 1` included, and nobody assumes a majority. `together`: met by the signatures in one entry. `voteMs`: decided when the vote closes, which a part of the voices and `least` need. `waitMs`: how long after; if voices fall away and others make up for them, it begins again. `stop`: who may stop it meanwhile. `acts`, `keys`: for which acts, and which kinds of keys (a passkey). `votes`: the topic where voices stand, if not here; more than 64 voters need one. It goes with a `waitMs`, and agents can't count by the head there. `'signers'`: as many as a step of the log's signers takes. `from`: the page that may ask, with `together`, so that no other site opens the window.

- A proposal has one **ballot** for each rule that it needs: a fixed rule beside a place's own, or what the root relies on, asks two groups of people. A voice is given once and counts in each.
- Nobody is added to a ballot after it opens. If a rule comes in that holds back what is still open, the proposal gets a ballot for it, in which voices already given count if they are theirs. Two proposals about the same thing are decided each by its own voices. Whoever is gone when it is carried counts no more, and the number needed stays.
- **Where a rule counts people, each counts once,** together with their agents, and an agent gives its person's voice if they lent it that: `govern` there, or every word that the rule holds back. A device that a loan made is nobody's voice. An agent that a rule names, itself or by a group, counts by itself. `each: 'agent'` counts all by the head. `notAuthor` leaves out the author and their agents.
- **Who counts, and for whom a key speaks, the rights module alone answers** (`rust/core/rights/src/voters.rs`): for the ballots, for who may let somebody in among them, and for the lockout at `/`. A key that a rule names (`pid:`, `grp:signers`) is that key and no other of its person's. A keyring speaks for its person only to let a device of theirs back in, but for a passkey, and for a code where `keys` has `code` or the rule names it. An agent's account that a host runs is an agent like any other.
- **Who counts is a group and never who has a word:** the people who decide are those whom somebody put there, and a power that is given later makes nobody a voter. Where anybody who was given the word is enough, the way is `here` (§2.3), and nobody is asked.
- **A voice is a power of the rule that counts it.** Letting somebody in among those who count takes that rule's own decision, unless a sign-in service vouches for them. Otherwise one person with `admit` lets in a hundred keys and decides.
- A voice can be handed on. If too few are left at `/`, `fallback` puts new voters in their place, after the rule's wait and 30 days more, and does nothing else. A rule about `govern` there with `votes` has to have one.
- **It is done in the name of somebody who said so:** its proposer if they may do all of it, else of those who said yes and count the one with the lowest id who may. So a yes also lends one's own rights to what is proposed, and nobody else's are used. A proposal opens only if its proposer may do it once the rules agree, or somebody may who has a voice in it. To let somebody in is the same act whoever does it, so there those who said yes come before the proposer. What is about whoever says it (a keyring that is let in, guardians, accepting an agent) is done by the proposer or not at all.
- If enough agree but none of them may do it, a further yes is refused, and so is carrying it out, until one who may says yes. Taking a yes back is never refused, and then the wait begins again.
- **Whatever shows a count shows what counts now** (`standOf`), as the decision itself does: no voice of somebody who is gone, and those that were handed on.
- Whoever proposed a change withdraws it until it has passed. From then on only changed voices, `stop` or the end of its rule undo it, and no second proposal does.

| Uses `E` | Stays apart, and why |
|---|---|
| quorum, votes domain, fallback | signers' steps and lists: outsiders check them without the members |
| approval, admission by approval | finality and order: byzantine arithmetic, not a choice |
| branch approvals, `workflow` | Shamir shares of a recovery: the number must equal the count, which does use `E` |
| builders, output signers, law checkers, release maintainers, guardians | |
| `sudo` and installs in Chronolog OS, `account` and `agent` in the ledger | |

No app brings machinery of its own for agreeing. Members may be numbered and in a fixed order, and what held when a period began can be read after a change.

## 6. Who

| Form | Who |
|---|---|
| `acct:<id>`, `pid:<key>`, `pn:<pseudonym>` | somebody: a person or an agent, a key, a pseudonym |
| `grp:<name>`, `grp:<name>@<place>` | a group, whatever fills it (§2.5) |
| `grp:members` | whoever was let in at the place of the row or above |
| `grp:signers` | who signs for the log. Only in rules |
| `@anyone` | any key, signed in or not |
| `@owner` | whoever introduced the topic, or has it from them. In powers, and in no rule |

There is no other way to name anybody. Who signs in, comes from an organization, by a link or an invitation, or is in an audience of another log is in the groups that say so, and by no name of its own. *Not built:* `agentOf:<person>`, and a group that the state of a topic fills.

A key that a rule names, itself or as a signer (`grp:signers`), is that key: no other key of its person speaks for it. A person's keyring is for coming back: by itself it lets their own new device in. A passkey kept in one says more; a recovery code only where the `agree` asks for it (`keys` has `code`, or names that key). A keyring whose secret the host has does neither.

**By state** (not built): a group whose row names a topic, whose program writes rows `sets/<set>/<who>`, each with an end. "Holds this asset" and "reputation of at least n" are rows it writes when that becomes true. No program runs to answer.

- In the same domain the row is read from the state as the commands before it in the entry left it, and is a recorded read. It serves for `write`, `do:` and declared words.
- Elsewhere, and for votes, the row is shown under a final root, older than the entry that shows it, and holds until the root's time plus `age`. So a set can't rest on what it causes. Anybody may show a newer row without the person.
- **Votes by holding** are counted at the newest final cut before the proposal, which the proposer doesn't choose, and can't be the only rule about `govern` at `/`. This is an option: a ledger of people stays with one a person.
- **Whoever writes such a power gives it to whoever the program will name, and answers for that.** Commands of the program ask nothing more. The power names the program it trusts, and rests when another one runs, until its giver says so again. So nobody can block a neighbour's upgrade by naming their topic.

Sealed topics are read only by those who are listed: a key must be wrapped for somebody.

### 6.1 Agents are users of their own

The owner, 2027-01-01: an agent is its own user, with robust delegated rights, and nothing overly proscriptive.

- **It is somebody:** its own key, name, account (`agent:` or `mcp:`) and place in lists, marked as an agent, with a person who answers for it (`agent { id, person }`). What it writes is signed by it. One person answers for 64 agents and devices by a loan at most.
- **A sign-in can make one.** The agent's sign-in says what its person lends it (`AgentSignIn`), with none of the words that a device lacks that only signed in.
- **It has powers in two ways.** Lent by its person, which end or shrink with theirs. And given to it by anybody who may, as to any user. Whoever gives is told who answers for it, since that person has its key in reach.
- **Every word can be lent,** `bind`, `admit`, `govern` and `sudo` too, and more can be added at any time.
- **One call, useful at once:** `app.delegate(agent, { at })` lends by `'me'` all that its person has there, lending on included. It leaves out nothing. Every lock of §1.1 can be added to it.
- **Too little is a question and no dead end** (not built but for the refusal). A refusal names the power that is missing. `session.ask(word, { at, for })` shows it to somebody who has it without the asker on their line: a person, or an agent above for what is in its own line. Their yes signs the exact power, once, for a while or for good, and the act goes on by itself.
- **Questions can be answered beforehand** (not built). `app.answers(rule)` says which questions get a yes by themselves, and an agent that was lent the word may answer for its person. So nobody has to sit there.
- `give` and `lend` return `warnings`: where an older loan of one's own already gives as much, so that the new one changes nothing (and `instead` would), and where no program declares a word yet.
- Signing for the log and recovering an account go by the signers' chain (§9), which may list an agent's key as any other.
- **People renew their own recovery keys,** also where a group decides, and ask nobody (the owner, 2027-01-01). A log that wants it otherwise writes `rule { at: '/', may: ['renew'], ways: [agree(E)] }`.
- If its person leaves a place, loans there end, and what was given to it there rests until somebody else answers for it. That takes `admit`, the right to give all that it has, and a new key. What it wrote stays.

## 7. Counting uses

*Being built (step 5): such powers are written, lent and looked up, and the rights module takes a use from all counts of a line or from none, by functions of `grants` that are proved. Nothing keeps the counts yet, so these powers give nothing so far.*

`{ n, per?, each?: 'key' | 'person' }` in `only` (§2): so many uses in so long, or in all, for each or together. A use needs room in every one on its line. `n` counts uses and no amounts: how much money may go is for the account that holds it.

- With `per` a use counts what was **tried**, as for guests, or a program that always refuses would cost nothing. Without, what was **done**: it is taken before what it guards, and given back if the command doesn't count.
- **`ctx.need` uses one, and `ctx.can` never does.** In a command, `can` about its author leaves out every line that counts uses, so a program that only asks gets no yes that nobody counts.
- Periods are fixed windows, so up to twice `n` can lie close together around a boundary.
- **A use counts on every power of the line that counts, all or nothing.** Lending the same ten to ten people makes no more than ten. The count belongs to the power's id and moves only by `instead`. Of somebody's lines one that counts nothing is used first.
- **One history.** Domains have no common order, so no exact count over several exists. Uses are counted in the history of the power's place, and the power gives nothing in a domain that begins below. Across domains or shards, give each a part.
- Each look at a count is a recorded read. A count whose power is gone goes when another count begins.
- People are counted and not keys, unless it says `key`. A person's agents count with them. Keys are free to make, so for `@anyone` only a count of all together bounds strangers.
- A count high up puts all uses below it in one line. Give parts where many write side by side.
- Entries for a batch program aren't counted (§9).

Guests' limits are one power with three counts, and their own counting goes. The bound on size and those on new keys stay settings.

## 8. What can they reach?

*Built:* question 1 (`app.why`, `app.whoCan`, [AUTHORITY_MODEL.md](AUTHORITY_MODEL.md) §2.6). The others come with step 8.

The module answers, from the rows and without a solver:

1. Who can do this here, and by which line?
2. **What can these people reach with nobody else?** The least fixed point over their powers and what those let them take: groups whose filling they can change, rows they write, programs they change, guardians and sources they name, agents they answer for.
3. What does this change give and take, in those terms?
4. Who still governs each place?
5. What has no effect?

A program in a `who` counts as "anybody", and a law as "maybe no barrier", unless it is proved. To prove in Lean, over the Rust that runs: no sequence of acts by a set of people leaves the closure of question 2.

## 9. Kept apart

Money: nothing leaves an account but by its own word, and **entries of a batch program are never judged by powers of the log**, or governors could freeze a payment and its finality would wait for the authority. Who signs for the log: no power makes a step of the signers, and a stolen key has to go at once. How many a step takes, who counts the days and how long one key waits is asked of the rules at `/` about `signers` and `govern`, though, and under one without ways it stays as it is. Reading, which encryption enforces and which can't be undone. Identity: devices, keyrings, recovery, seats, presence.

## 10. Every relation

*Built:* all of this but what who by state and `mount` need. `signers_rule` is how the decision at `/` says how the signers' steps are made (a step that changes that asks the rules there about `signers` and `govern`, and under one without ways it stays as it is).

| Statement | What it is |
|---|---|
| `power` | gives or lends. A default is a power for `grp:accounts`, and a trusted issuer one of `vouch` |
| `words` | a role, at a place |
| `group` | who says who is in a group (§2.5) |
| `rule`, `end` | `end { id }` of a power, rule or invitation, or `{ madeBy, since }` |
| `invite`, `redeem`, `answer_join`, `join` | an invitation counts people and says what whoever redeems it gets (`gives`), as given by whoever invited, judged when they did. A `join` without an attestation comes in by itself |
| `admit`, `agent`, `rekey`, `revoke_device`, `revoke_keyring`, `group_member`, `ban`, `remove_person`, `guardians`, `recovery_request`, `recovery_number`, `recovery_share`, `cancel_recovery`, `recover`, `display_name`, `withdraw`, `hide`, `stands`, `present`, `seat_secret`, `new_seat`, `refresh` | identity |
| `audience` | what a set shows to other logs. Its row says `may`, `at` and who is in it, and gives nothing. Only what was given goes in, and loans don't |
| `propose`, `voice`, `carry_out`, `withdraw_proposal` | a proposal has one deciding place, the lowest above all it changes |
| `bind`, `rebind`, `release`, `unrelease`, `route`, `settings`, `history_retention`, `registry_entry`, `law_policy`, `law_commit`, `law_show`, `law_convict`, `hosts` | each at *its* place. `hosts` says where a log is kept, and stays a statement |
| `group_epoch`, `group_pseudonyms`, `circle`, `wrap_key`, `member_wrap_key`, `source`, `seated`, `signers_ask`, `signers_say`, `signers_rule` | keys, signers and sources |
| `mount` | not built |

A program declares its own words (`describe().words`, carried by `bind`), so no statement declares one.

The statements are judged by four files, one each for powers and rules (`judge-powers.ts`), identity (`judge-identity.ts`), places (`judge-places.ts`) and keys and signers (`judge-keys.ts`). None asks `governs()` by hand.

## 11. Presets

`notebook` · `team` · `publicPage` · `tenant` (a subtree with its own rule) · `agentWorkspace` · `memberLedger` · `rollup`. Each expands to plain rows that can be read and edited. A private page is two powers and no rule, and whoever makes one meets nothing of the rest.

## 12. Downstream

*Not built.*

**Ledger.** `voters.ts`, the half of `notice.ts` that reads rules, and the wrappers around proposals become calls at a place. A ledger may be a subtree of a log whose governors its people accept as its root. One that others rely on is a log of its own, as is an L2 beside its home: if the L2's people can influence home's order, its watch protects nothing.

- One crate `rust/core/grants` (translatable by Aeneas) has votes, limits, lines, waits and rules. The rights module, `account`, `agent` and `runway` all call it, and none has a second version. *Built:* the functions of lines and of rules, called by the rights module, with tests and with laws proved over that Rust ([`proof/`](../rust/core/grants/proof/GrantsProof.lean), `pnpm verify:grants`). Votes aren't in it.
- **`agent` loses its own table of roles and its own amendments.** Its roles become powers and rules, its amendments the general waiting act (§5), and graduating replaces one bundle by another in one act. Reserves, payees and its life cycle stay: they are about money and state.
- Members' rules may exchange the program that speaks for an account's money, after their notice (the owner, 2027-01-01). Whoever pays in sees that, and a law can forbid it.
- The share for each person stays as Spec 28 §5 has it: counted up a line, every entry would wait for the one before.

**Chronolog OS: capabilities inside a job, powers outside.** Each effect needs both: the process can *name* the thing, and whoever signs the step has the *power*. A process has no key, and a shared terminal writes as whoever typed, so a handle never carries a right.

- One table for each process, in `rust/file-view`: files today, then topics, hosts, secrets and signal targets. It only narrows, and `fork`, `exec` and `posix_spawn` keep it. One-shot runs get it too. An ordinary shell has none, or starts would no longer be shared.
- Ideas from Plan 9 (a namespace is what one has), WASI (preopens) and Capsicum (rights on a handle only shrink).
- POSIX users and modes stay as they are. uid 0 isn't a bundle of powers. There is no setuid.
- A machine is the place `os/<name>`, with its drive, processes, database and votes below it, self-governing and in one domain with its page, since one command writes several of them at once.
- An ended power takes effect at the next step and never inside one.
- An agent is a user of the machine: its own uid and home, in its person's group, so that both can work on the same files. 
- **`os.sudo` is a word like any other,** held at a machine and lent to agents as a matter of course (the owner, 2027-01-01): for good, for a while, so many times, or for named commands (`only`). Whoever has it runs the command as root at once, without a vote. 
- **There is no vote on `os.sudo` as a thing of its own.** The OS has one today: its own ballots, quorum, kinds of voters, deadlines and states (`os-services-topic.ts`), beside Chronolog's. All of that goes. What a machine wants is an ordinary rule at its place, `rule { at: os/<name>, may: ['os.sudo'], ways }`, with any `E` of §5: nobody asked, one of the admins, two people, two thirds after a day, a set from state, agents among them or not. Whoever may `govern` there changes it. Without a rule, having the word is enough and nothing is voted on.
- A request by somebody without the word is the ordinary question of §6.1 or a proposal, whichever the rule asks for, and is shown, answered, stopped and carried out like any other. A proposal holds statements of the authority, so what is agreed on is a short power for that exact command and directory (`only`, by its digest); "once" comes with limits.
- The same holds for installs for everybody, releases and moderation: the OS, as every app, brings no machinery of its own for agreeing.
- Each `sudo` is a run of one command, so the signer of each is known. A program that somebody with the word runs can call `sudo` as on any Linux, so a setup script just works. To keep a program from it, leave `sudo` out of its table of names.
- **Setting up one's tools needs no root.** Everybody who may run programs, agents included, has a profile of their own: `pkg add`, `nix profile install` and a project's environment change what *they* find under a name, also a name that others or the image use, from a one-shot run or from inside a running shell. Root is for what everybody gets.
- Powers of processes lie in the process tree's own rows, not in the authority, where each would make all later entries run again.

**Tendriller.** Host tables may refuse and never let: links, guests, owners, agents, connections and teams become powers. Pages move to the new programs in the same release.

**Namlu.** The owner decided on 2026-12-26 that Chronolog drives identity and delegation there. Signing in does; rights don't yet: delegations, roles in a Space and an agent's scope are rows of Postgres and claims in tokens. They become powers on the person's and the Space's log. Postgres keeps a copy that a follower writes, for its row policies to read, and never decides by itself. `delegations` goes as a source, with its own rules of narrowing. Its limits for a day, declared and never enforced, become limits of §7. What it has and Chronolog lacks comes over: whether an agent is supervised, in the background, trusted or not, and how deep it was spawned.

### 12.1 Proofs move with the design

The owner, 2027-01-01: migrate proofs, and don't limit the architecture by them. So no row, path, table or crate keeps its shape because something is proved about it. What is owed instead: **no theorem is lost without one at least as strong in its place,** in the same commit. The laws of `grants` (rules, lines, limits) are proved over its Rust. The rights module around it has no proofs yet: what holds of it is tested, and the model `PowersModel` says what lines and powers must keep.

| Proved today | Afterwards |
|---|---|
| Theorems about the `agent`'s fixed table (`silence_is_no_consent`, `a_sovereign_one_changes_by_amendment`, …) | the same said of the general evaluator, for every bundle that a decidable check `sound` accepts; the agent's presets pass it by computation. So they hold for changed bundles too, which a fixed table could never say |
| `never_more_than_the_total`, `never_more_in_a_period` for one right | for a counter, over any order of uses (`grants`: done). That every counter of a line is named at a use is the fold's, and tested |
| `runway`'s own counters | reproved over `grants` |
| Nothing about the rights module | its judge is rewritten so that Aeneas can translate it, and `NoEscalation` and the closure of §8 are proved over the Rust that runs |
| Seat and audience proofs, sealed bound-code, zk statements and vectors | made again for the new rows |

If Charon can't follow a crate's dependency, the tool or the build is changed and not the design.

## 13. Order of work

Models before code. Each step lands whole and deletes what it replaces.

1. `ctx.can` at a place, one vocabulary, declared needs of commands. **Built** ([RIGHTS_IN_PROGRAMS.md](RIGHTS_IN_PROGRAMS.md)).
2. and 3., in one landing, since no second quorum may exist without its guards: rules by place with proposals, notice, reliance and seals, and `govern` at a place. The rights module isn't told that "enough agreed" but which rules were met, by their ids, and answers with those that weren't. Models: `PowersRules`, `PowersProposals`. **Built** ([AUTHORITY_MODEL.md](AUTHORITY_MODEL.md) §2.7 to §2.9).
4. Powers with ids, given and lent; names, `admit`, `anchor` and who came in, by place; `end` for powers; the four judges. Crate `grants`, with its proofs. Model: `PowersModel`. Nothing downstream moves before this one. **Built** ([AUTHORITY_MODEL.md](AUTHORITY_MODEL.md) §2 to §4).
5. Counting uses, guests' included. The functions, rows and questions are built, and what keeps the counts isn't (§7).
6. Who by state: asked, then shown.
7. `mount`.
8. `why` and `whoCan` (**built**), `locks`, reach, presets, and a guide for those who build on this, agents first: each use as a few lines that work, and beside it how to lock it; the Lean theorem of §8; AUTHORITY_MODEL in one piece again.
9. Ledger, Chronolog OS, Tendriller, Namlu.

### 13.1 Models

In `specs/tla`, each with the head that says what its guards are and what it leaves out:

- `PowersModel`, over `/`, `g`, `g/x`, `h`, with people, an agent, a tenant's newcomer and a group: `NoEscalation` (also of a thief with a stolen key), `EveryRightHasARoot`, `LoanLeavesNothing` for tied loans, `MadeByReachesAll` for the others, `LineIsLeast`, `ChildStaysBelow`, `RootReaches`, `TenantsPeopleStayThere`. Of groups: `FillTouchesNothingElse`. Of a program's word under a rule by agreement: `AppWordIsAgreed`, `WordFromAboveIsKept`.
- `PowersProposals`, in four stories. Two proposals at one place: `DecidedByItsOwnVoices`, `NoBallotOfAnEndedRule`, `NothingElseIsCleared`, `RulesOfNowAreMet`, `ReplacesWhatStands`. A seal at `/` or between it and a place that governs itself, also against a program for `g/*` and a step of the signers: `SealHolds`.
  In whose name something is carried out: `SomebodyCanDoIt`, `AgreedIsDone`, `DoneByWhoAgreed`, `NoneAfterItLapsed`. Somebody renews a key of theirs: `KeysAreWhoseTheySay`, `RenewalGainsNothing`.
- `PowersRules`, with rules at `/` and `g`: `DecidedWhereItCounts`, `OnlyVotersMakeVoters`, `OneBodyOneVoice`, `FixedRuleHolds`, `NoticeKept`, `RootIsNeverHeldUp`, `NoStopForEver`, `ReliedOnNeedsBoth`. `RootIsNeverHeldUp` says also that `/` keeps enough people who have a key that its rule takes, whoever leaves and whatever number it asks for.
- `AuthorityModel`, over `/` and one topic, with powers, groups and ends, a rule with `here` and `above` and one without ways. `SealRatchet`: what a seal keeps of bindings and registry entries, and that no stale rebind applies.
- `PowersFinality`: what it would take to let a domain in its authors' order be final ahead of the authority. No code does that.
- `PowersLimits`: a count is a function of the set of entries, in whatever order they came.

Each guard of this text that the review of 2027-01-01 asked for has a mutant without it that must fail: among them `above` at its own place, rules always asked up to `/`, the greatest set instead of the least, `here` by a loan's own place, a link whose lender left, an admission that outlives its loan, a tenant that says whose a key is, giving without `admit`, an asker who says yes, a voice of somebody removed, a choice by count that isn't recorded. So does each of these: a word and a `govern` from two powers that meet `above` together, people without the right key counted as enough, a seal passed by `g/*` or by the signers, a proposal that nobody could carry out, and one carried out in the name of somebody who didn't agree.

## 14. Borrowed, and not

No component is used as it is: Biscuit, Keyhive and p2panda need classical signatures, UCAN calls others off spec, macaroons can be checked only by whoever has the secret, and Cedar has no lending, limits or counting. Ideas: Keyhive's Keyline (one row ends a subtree, nothing is un-ended), seL4 (the tree of derived rights), MetaMask's DelegationManager (a use counts on every link), cgroups (caps against shares), Hats and hierarchical namespaces (who above may do what), Kubernetes RBAC (naming is giving), SPKI (k of n as a subject), OpenGov (stopping is easier than deciding), ERA (closing for removals), Cedar and Zanzibar (explaining and comparing).

## 15. Open

To be measured: a line of 8 over the largest roster; asking per question instead of by table. To be tried: whether Charon follows a dependency.
