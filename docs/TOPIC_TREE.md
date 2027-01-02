# Topics as a tree

A topic's name is its place in a tree: `games/duel/board` is below `games/duel`, which is below `games`. Rights go down the tree. State and lookups don't: every topic
is found by its full name. A program above a topic runs with its changes only where it says so ([What stands above has a say](#what-stands-above-has-a-say)).

## What goes down

A right on a name holds for everything below it. Above `games/duel/board` stand, in this order, `games/duel/*`, `games/duel`, `games/*`, `games` and the page. `games/*` is
everything below `games` without `games` itself. Where a domain begins makes no difference.

A rule can keep a name apart from what was given above it, and then does so for all below ([authority model](AUTHORITY_MODEL.md#22-targets)). A rule about `govern` lets a name govern itself, with all below it ([rules](AUTHORITY_MODEL.md#27-rules)).

## Which domain a name is in

A log has `settings`, by the topic's name, from its genesis on or from [later](#domains-that-begin-later). One with an `order` or `readers` begins a domain, which goes by that name and holds all that is below it, down to the next one that begins one:

```ts
await createLog(host, {
  creator,
  settings: {
    '/': { order: notaryPolicy(notary) },          // the root, which is always there
    team: { readers: { group } },                  // sealed for a group, and ordered as the root is
    'team/ledger': { order: sequencerPolicy(key), limits: { fuel: 5_000_000 } },
  },
  initialGroups,
})
```

`team/notes` is in `team`, `team/ledger/account/7f` in `team/ledger`, and `todo` in `/`. This follows from the name alone (`domainOf(name)`), whether anything is bound there or not, so no call says a domain: `query(topic, …)`, `write(topic, …)`,
`bindTopic({ topic, … })`. What is about a domain takes any name in it (`finality('team/notes')`), and without one it is about the root. A write whose topics are in two domains is refused (`CROSS_DOMAIN_WRITE`).

| Setting | Says |
| --- | --- |
| `order` | Who orders and signs what is below, and when it is final ([FINALITY.md](FINALITY.md)) |
| `readers` | `'public'`, or the group that it is sealed for |
| `authorTime` | `'sealed'`: the time of an entry shows only inside |
| `limits` | `fuel`: the most one command may use. `guests`: what guests may write. `proposals`: how many can be open at all places below together |
| `allows` | The interpreters and verifiers that may be used, by their names in the registry |

What a topic leaves out is that of the nearest name above it with settings. `authority` is no topic: its one setting, `order`, is that of the log's rules. No topic is called `authority` or `votes`, or stands below them.

### Domains that begin later

```ts
await session.setReducer({ topic: 'team/ledger', settings: { order: sequencerPolicy(key) }, module, state, then })
```

This says the settings to the log's rules, and then introduces the topic in the new domain, with its first commands (`then`). It waits for nobody: this device sends what is at or below the name to the new domain at once. If the log
refuses the settings, those writes come back (`UNKNOWN_DOMAIN`) and count nowhere. `app.begin(name, { …settings, rules })` begins a domain without a topic, and its rules with it. Where `readers` is a group,
both also write the rule that the domain is private to its own people: whoever was given something above has it there only if they govern above (`onlyHere`). The relation `settings` alone writes no rule.

- **Who may.** Whoever holds `govern` at the name or above it. Or the log has settings for `game/*` (one `*`, at the end): then whoever may introduce `game/7` begins it with `settings: {}`, and it takes what `game/*` says. Each such game is a domain of the log
  once it was begun, and is listed (`session.domains`).
- **Where nothing is yet.** A name with a topic at or below it begins no domain, since its history would be in two (`DOMAIN_NAME_TAKEN`). The rules refuse what they know of: bindings and other domains. The device that says the settings refuses what
  it sees in the branch, with the names, and sends nothing.
- **When somebody makes such a topic at the same time,** the position of the settings decides. After it the domain above refuses each command at or below the name with `TOPIC_IN_DOMAIN:<topic>:<domain>`, which names the domain that the topic is in
  now. What came before counts as it did.
- **A topic that was left behind** that way stays in the domain it was made in, with all that was written to it before. `query`, `queryFinal`, views and checkpoints go on giving it by its name, until the new domain has a topic of the same name. From then on
  the name means the new one, and the old is read as of an earlier time (`readViewAt`) or shown from its own domain (`show('/', …)`). `domainOf(name)` says where the name is written, `readDomainOf(name)` where it is read.
- **It never ends, and it can't take in what is above it.** Who orders it, who reads it and its limits change like those of any domain.
- **An entry of a domain that a device hasn't heard of** is kept, and the device asks for the rules.

## A reducer of one's own

Each topic has one reducer. Whoever holds `introduce` and `write` (writers do, unless the log takes it out of their role) gives a new topic a reducer of its own:

```ts
await session.setReducer({ topic: 'games/duel', module, state: { round: 0 } })
```

This is an ordinary command, `setReducer`, in the topic's own domain. The fold carries it out and no program sees it. It adds nothing to the log's authority, nobody is asked, and
topics are introduced side by side: two introductions meet only where they name the same topic. Then the domain's order picks one on every device, and the other is refused
(`TOPIC_EXISTS`). The introduction and the first commands to the new topic may stand in one write, which is taken whole or not at all.

What stands beside an introduced topic (`OwnTopic`, under `own` in the domain's state tree):

| Field | Says |
| --- | --- |
| `programHash`, `program` | The reducer, as a `bind` names one |
| `owner` | The person who may change it: whoever introduced it, or whom they handed it to |
| `with` | The key it was introduced with, where that key doesn't speak for all of its person (an agent's, a device that only signed in). It may change this topic and none of their others |
| `revision` | How often the reducer was replaced |
| `sealed` | Nobody replaces it any more, the owner of the log included |
| `below` | Who may introduce topics right below: `owner` (the default) or `writers` |

- **Changing.** The owner, or whoever holds `bind`, sends `setReducer` again. It names the reducer that it replaces, so of two changes at once the second is refused (`REDUCER_STALE`).
- **Below.** The nearest introduced topic above a name decides who may introduce there. Whoever does owns what they introduced.
- **What nobody introduces.** A name that the log bound by its authority or gave settings in the genesis (one that a member began is theirs to introduce, and whoever holds `bind` may introduce any that only has settings) (`REDUCER_IS_THE_LOGS`), one that is in another domain than the write (`TOPIC_IN_DOMAIN`), and names by which a binding knows whose commands it takes
  (`takesFrom`, `takesOutboxFrom`), a bound family (`account/*`) or the log's votes. A family leaves its names free with `config.introduce: true`.
- **`takesFrom` of an introduced reducer** names topics that are there or below it (`REDUCER_TAKES_UNKNOWN`). Whoever holds `bind` may name any. A topic that takes commands from a family takes those of an introduced one in it only for that one's owner.
- **Nobody introduces a topic above others that are there** (`REDUCER_ABOVE_OTHERS`), nor above a bound family, since it would have a say in all below it. Whoever holds `bind` may.
- **`bind`** still belongs to the log's administrators. It may take over an introduced topic, whose state stays. The first binding of a family takes over those of its names that were introduced with the same program.

A log that keeps reducers to its administrators redefines the `writer` role without `introduce`. What writers introduced before stays, and is no longer theirs to change.

## What stands above has a say

A topic whose program is bound or introduced with `config.phases` is asked about every write to the topics below it. `phases` names one or both:

| Command | When | Its input | What it writes |
| --- | --- | --- | --- |
| `admit` | Before anything of the entry runs, from the top down | `{ below: [{ index, topic, command, input }] }` | Stays, whatever comes of the entry |
| `settle` | When all has run, from the bottom up | The same, each with its `result`, and `sent`: what topics below sent on | Counts together with the work, or not at all |

```ts
reduce(state, tx) {
  if (tx.intent === 'admit') return state.closed ? { ok: true, keep: true, result: { refuse: 'closed' } } : { ok: true, keep: true, result: { given: { limit: state.limit } } }
  // ... its own commands
}
```

- **Its `result` answers.** `refuse` with a reason stops the entry: `NOT_ADMITTED:<topic>: <reason>`, and then nothing of it runs, or `NOT_SETTLED:<topic>: <reason>`, and then none of the work counts. A program that rejects (`ok: false`) says no as well.
  `given` is what the programs below are told, as `tx.above: [{ topic, given }]`, the highest first.
- **A layer at a time.** All topics of one depth are asked, and after a no the next layer isn't.
- **Only the fold asks.** An entry that carries `admit` or `settle` itself is refused, and so is a topic that sends one (`PHASE_ONLY_BY_FOLD:<topic>`).
- **Nothing gets around it.** What one topic sends another (`applies`) is refused where somebody above the receiver wasn't asked about this entry (`APPLY_NOT_ADMITTED`).
- **It sends nothing itself** while it is asked (`PHASE_SENDS`).
- **It costs.** Each question is a run, paid from the entry's fuel. A program that answers with `keep: true` leaves what is below it side by side. One that writes its state puts all of it in one line.
- **It ends where an order ends.** Topics above in another domain aren't asked. A batch program asks those below it by itself ([BATCH_PROGRAMS.md](BATCH_PROGRAMS.md#programs-below-a-program)), with the same two names and the same meaning.

## Where this goes

Nothing below is built yet, but for guards, which are `config.phases` above.

**What of [ONE_TREE.md](ONE_TREE.md) isn't there yet.** The outbox has an address of its own.
What stays true: one write is atomic, and one program reads another's state, only within one order.

**The root's reducer gives the rules.** It is the first program of a log and says which rights, reducers and settings hold below. It gives them as data. The fold looks them up at the place that
an entry names, as it does with the authority's registers today, and runs the root only when a rule changes. A root that was called for each command would put every write of the log
in one line behind it.

**Layers.** What a topic sets for everything below it is a layer that each write to a topic below goes through, from the root down. There are two kinds.

- **Settings**, which the kernel carries out: rights, order and finality, readers, limits, allowed interpreters. They are data. All layers above a topic are put together into one plan when one of them changes, so depth costs
  nothing per write.
- **Guards**, which are programs: moderation, a schema, an audit, approvals of one's own. Each one costs a call. One without a state of its own leaves everything below it side by side. One that writes its state on every write puts
  everything below it in one line, and has to say that it does.

An operating system on a log uses the same layers for a branch of processes. Settings: its mounts, the paths, topics and hosts that it may use (each level may only tighten them), a share of fuel and storage for each child
(a share keeps children side by side, one exact counter for all would not), and an overlay for what it writes, kept or dropped as a whole. Guards: approval of risky actions, a policy on requests that leave the device,
an audit. A guard stands where a process writes, sends or starts something, never at each system call.

Encryption is a setting: "what is below is sealed for these readers". Who they are and which key is in force is state of the topic that says so, and its reducer decides about it. Sealing and opening is the
kernel's, on the devices of readers; no reducer sees a key, and a service sees sealed bytes. Three rules follow:

- What others need to carry and order a write stands outside the seal: where the sealed branch begins, the place in the order, the author's proof. Names below it stay inside.
- A sealed branch has a fold of its own, even where it shares an order with others. Who can't read it can't tell what came of a write in it, so nothing outside may depend on that, unless the write shows a proof.
- Words go from a wider audience to a narrower one by themselves, and the other way only when somebody sends them.

**A ledger and processes, together.** A ledger's topics and those of an operating system already are topics of one kind of log. The first of these four is there, and the others come in this order:

1. **One write with both** ([PARALLEL_FOLDS.md](PARALLEL_FOLDS.md#batch-programs)). A ledger's command may stand beside others: all of them count, or none. Which topics its part uses follows from its bytes. Where the ledger refuses
   and takes its fee, the fee stays and the rest of the write is dropped. Where another part refuses, the ledger isn't asked. The program decides about its part, the log about the others.
2. **One statement about a run.** "This run, by this program, gave this" is said today by the log's own fold, by a run's record with checkers, by a proof's journal, and by code that turns one into another. It becomes one statement under the run's id. The
   kernel checks it, by running it again, by the signatures of checkers or by a proof, and hands it to programs as it does rows of another domain ([SHOWN.md](SHOWN.md)), with what stands behind it. A contract says what it asks for.
3. **A process that is a contract.** A ledger asks a contract a question and carries out its answer. The one asked may be a topic with its own reducer, which answers in the same form. The ledger checks the answer as
   it does any other, so that nothing is made or lost still rests on the ledger alone. This needs calls between topics of more than one step (below), and that such a topic is named in what the signed bytes say is used.
4. **A process tree with an account.** What it computes and stores is paid from there. What others are paid is added, and additions don't wait for each other.

All or nothing holds within one order only. An operating system and a ledger with orders of their own stay two steps, joined by a request that is carried out once: then those who settle the ledger don't have to follow each command of a shell. Only trees that
handle money belong into the ledger's order.

**Side by side.** Topics of one order run at once where they touch different states ([PARALLEL_FOLDS.md](PARALLEL_FOLDS.md)). Topics with orders of their own share nothing but the root's rules.

**A reducer for each process.** Each process has its own state, rights and program. The processes of a pipeline are a group: they run together and what came of them is written down once, since one more
topic in a write costs about 1 ms (measured 2026-12-27, under load: 13.6 ms with none, 29.5 ms with 16), too much for each turn of a pipe. Processes that only read and write blocking pipes give the same
result whatever order they run in, so they may use several cores. Those that poll, share memory or write the same files keep one schedule. A topic that is called in a write can't call another
today (`APPLY_NOT_FINAL`); this needs a bounded depth instead.
