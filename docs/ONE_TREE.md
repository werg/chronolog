# One tree

A plan, written 2026-12-27. Nothing here is built yet unless it says so. [TOPIC_TREE.md](TOPIC_TREE.md) says what is there today.

**There is one kind of thing, a topic.** It has a name, which is its place in the tree, a reducer, a state, settings for what is below it, and topics below it. A log is the topic at the root. Domains, the authority and the page's
settings are no things of their own any more.

## What a topic can set for what is below it

| Setting | Says | Today |
| --- | --- | --- |
| `order` | What is below has a history of its own: who orders and signs it, and when it is final | a domain's `finality` |
| `readers` | What is below is sealed for a group. It has a history of its own too, since who can't read it can't fold it | `privacy.content` |
| `limits` | Fuel for a command, what guests may send | `factFuel`, `domain_guest_limits` |
| `allows` | Which interpreters and verifiers may be used | `uses` |
| `guards` | Programs that each command below passes before its own reducer sees it | none |

Rights go down the tree already. A setting that is missing is that of the nearest topic above. `limits`, `allows` and `guards` can only become tighter on the way down.

**A line** is the history of all topics below one that sets `order` or `readers`, down to the next one that does. One write is atomic, and a program reads another topic's state, within one line only. Lines share nothing but the rules,
so they are folded, signed, sent and stored apart, each as a domain is now. A line is named by the topic that sets it: `ledger` is the line of all that is below `ledger`, and the line below the root has the empty name.

**The rules** are the root's own state: rights, reducers, settings, who signs. They have a line of their own, `/`, and all other lines go by it. The root's reducer is part of Chronolog. It is run when a rule changes and never for another command.
A log may put a guard before it, so that a program of its own decides which changes of the rules it takes. A program can refuse everything, so whoever has the last word there today (the quorum in force, and its `fallback`) takes that guard
away without asking it.

## Names

- **Everything is found by its full name.** `ledger/account/7f…` is in the line `ledger` because the nearest name above it that sets an order is `ledger`. That is one lookup, in the rules alone. There are three today, which don't agree on names that nobody bound.
- **A name is in one line,** so nobody can introduce the same one twice. Today two domains can each have it (found by reading, not tested).
- **In stored bytes a topic's name is written from its line on** (`account/7f…`), next to the name of the line. So a program doesn't know or care where in the tree it stands, a ledger's topics keep their names, and nothing gets longer.
- **The layout of an entry's head stays:** `[2, log, line, by, at]`. Ids, marks, votes, sequences and the keys of states are made as before, with the line where the domain was.

## Lines that begin later

Domains are fixed when a log is made. A line can begin at any time: whoever may introduce topics below a name, and holds `order` there, introduces a topic with these settings. The rules record it, since every device and every signer has to
know of it before it counts something there. It begins empty and stays where it is. Who orders it and who reads it can change. Whether it has an order of its own can't: what counted once there would otherwise count again elsewhere.
Whoever wants topics elsewhere begins new ones with the state of the old.

## Seeing and sending

Two lines of one log and two logs are the same case: topics whose orders are not the same. So there is one address, `[log, name]`, where the log is left out for one's own, and two things to do with it:

- **See:** a row of another line with the proof that it stands there and whose word that is ([SHOWN.md](SHOWN.md)). Within one log a query may also just read, as today.
- **Send:** a message that is delivered later and once ([CROSS_DOMAIN.md](CROSS_DOMAIN.md)).

## Guards

`guards: [{ module, config }]`. A guard is a program with `guard(command, ctx)`. It is told the topic, the command, its input, its author and what the author may do, and says yes, or no with a reason. It changes nothing, so commands below one guard still
run side by side. It may read topics of its line, and then a command waits for what the guard read, like for its own reads. It runs on the command's fuel. A guard that has to count (so many a day in all) keeps its count in a topic that the guarded
command must write to, which puts these commands in one row, and that shows in the setting.

All guards above a topic are put together once, when a rule changes. A topic without any costs one lookup.

An operating system uses this for a branch of processes: approval of risky actions, a policy on requests that leave the device, moderation. A ledger uses it for who may take part.

## Asking another topic

A program may ask another topic of its line while it runs, and gets the answer that this topic's reducer gives for that state, without a change of it. The one asked may ask too, four deep at most. What it reads is noted as if the first
one had read it, and it runs on its fuel. A ledger asks a contract this way, so **a contract can be any topic with a reducer that answers in the contract's form,** a process included, and the ledger checks the answer as it does any other. `applies` stays one
step deep: it writes.

**A tree of processes with an account** is then a guard and a topic: what a run uses is paid with the same write ([a batch program's command beside others](PARALLEL_FOLDS.md#batch-programs), built).

## What goes

- In a genesis: `domains`, `isDefaultDomain`, `domainRefs`, `authorityFinality`, `signals`, and `privacy.author`, `hostView` and `disclosure`, which nothing reads today.
- In the authority: `domain_finality`, `domain_privacy`, `domain_uses`, `domain_guest_limits` and the target `domain:<name>`. One relation is left, `settings { topic, … }`, and
  what needs more voices or has to wait names a setting where it named a relation (`settings.order`), so a change of `order` can still need more than a tighter `limits`.
- In every call: the `domain`. A call names a topic. What is about a line (`finality`, `finalState`, checkpoints) takes any name in it.
- The two extra ways to find a topic's domain, `CROSS_DOMAIN_*` as a set of its own, and the outbox's own form of address.
- `AUTHORITY_DOMAIN` as a special case wherever the root is just another line. What stays special: the rules are folded by Chronolog itself, and everything else goes by them.
- In Chronolog OS `resolveTopicDomain` and each `domain` parameter; in Tendriller the domains it makes of topics and of key groups; in the ledger `domainId`, which becomes the line's name.

## What it must not cost

- Each line keeps the engine, the memos, the kept outcomes, checkpoints and the warm start that a domain has. No command asks the root anything.
- A command in a log without guards does no more work than now. Measured before and after on the same machine: `bench` for folds, a payment, an OS command, and a cold start from a checkpoint.
- Lines are as independent as domains are: what is stuck in one holds up no other.

## Steps

Each lands on main by itself, with its tests, documents and models, and leaves nothing of the old beside it.

1. **Names and lines.** Settings in the genesis, one lookup, the line in the head, calls without a domain. Everything in Chronolog moves at once.
2. **Rules.** The relation `settings`, lines that begin later, and the root's line in place of the authority's special cases.
3. **Seeing and sending** by one address.
4. **Guards,** those before the rules included.
5. **Asking another topic,** then the ledger's contracts as topics and process trees with an account.
6. **Chronolog OS, Tendriller and the ledger** follow after steps 1 and 2 with one pin, and take up guards and asking after 4 and 5.

TLA: the models of one domain stay as models of one line. New is one of a line that begins while others write, and what a device does that hears of its entries before it hears of the line.
