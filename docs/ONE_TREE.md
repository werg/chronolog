# One tree

A plan, written 2026-12-27. Step 1 is built, and step 2 but for the order of the rules. [TOPIC_TREE.md](TOPIC_TREE.md) says what is there today.

**There is one kind of thing, a topic.** It has a name, which is its place in the tree, a reducer, a state, settings for what is below it, and topics below it. A log is the topic at the root. Domains, the authority and the page's
settings are no things of their own any more.

## What a topic can set for what is below it

| Setting | Says | |
| --- | --- | --- |
| `order` | What is below has a history of its own: who orders and signs it, and when it is final | built |
| `readers` | What is below is sealed for a group. It has a history of its own too, since who can't read it can't fold it | built |
| `limits` | Fuel for a command, what guests may send | built |
| `allows` | Which interpreters and verifiers may be used | built |
| `rulesMs` | How old the rules can be that a branch with an order goes by | built |
| `guards` | Programs that each command below passes before its own reducer sees it | not yet |

Rights go down the tree already. A setting that is missing is that of the nearest topic above. `limits`, `allows` and `guards` can only become tighter on the way down.

**A domain** is the history of a topic that sets `order` or `readers`, and of all topics below it, down to the next one that does. Nobody declares it: it's what the tree comes to, and it goes by the name of that topic. The root's is `/`.
One write is atomic, and a program reads another topic's state, within one domain only. Domains share nothing but the rules, so they are folded, signed, sent and stored apart, as now.

**The rules** are the root's own state: rights, reducers, settings, who signs. They have an order of their own, under the name `authority`, of [any kind](#who-orders-the-rules), and all domains go by them. The root's reducer is part of Chronolog. It is run when a rule changes and never
for another command. A log may put a guard before it, so that a program of its own decides which changes of the rules it takes. A program can refuse everything, so whoever has the last word there today (the rule about `govern` at `/`, and its `fallback`)
takes that guard away without asking it.

## Names

- **A topic has one name, from the root on,** in calls, in programs and in what is stored. Nothing is ever converted.
- **Everything is found by its name.** `ledger/account/7f…` is in the domain `ledger` because that is the nearest name above it that sets an order. That is one lookup, in the rules alone (`domainOf`).
- **A name is in one domain,** so nobody can introduce the same one twice.
- **A topic can have an order of its own:** a game with its own sequencer is the topic `game/7`, which sets `order`, and with a setting on `game/*` each game has one.
- **A batch program stands anywhere.** It names topics from its command's bytes alone, so its binding says below which name it stands (`below: 'ledger'`), and its host puts that before the names. The ledger's kernel and its proofs stay as they are.
- **Stored bytes stay:** `[2, log, domain, by, at]` in an entry's head, `votes/<domain>`, marks, sequences, the keys of states. `authority` and `votes` are names that no topic can have.

## Who orders the rules

Built. The rules have a notary or a committee, whose votes say up to when nothing more comes in, or any kind of order that a branch can have: one who orders, several that tolerate failures, or several that tolerate liars.
`settings.authority.order` takes the same values as any other. Whether voters close the rules or somebody orders them is chosen with the log. Who that is can change at any time.

**A change counts from its position.** That is its own date, but never before the end of the batch below it, and never before a change ahead of it in the chain. So:

- Positions go up along the chain, and every device finds the same ones. What asks for the rules "as of" a time goes on asking that way, whoever orders them.
- A batch dated T says that no change will ever count from T or earlier. That is what the voters say with a closing.
- Who is let in needn't wait for the batch. What they write right away counts, since the change counts from its own date. A change that comes too late for that counts a little later, and with voters it is refused and has to be made again.
  One older than the window of the order is refused here too.
- A removal counts from the end of the batch below it at the latest.
- Who judges the next batch stands in the batches below it, so a device takes them one by one.

**Whoever orders the rules can't keep their own replacement out.** The log's signers replace them by a step, which its keys prove and no batch has to hold. It names the batch it goes on from (`goesOn`, [authority model](AUTHORITY_MODEL.md#211-who-signs-for-the-log)) and is judged by the rules as that batch left them.
What the former orderer adds after that doesn't count. A device that had called it final takes it back at once and says so, in the rules and in the branches that went by it, as where a committee has lost too many voters. The changes themselves
are not lost: the new orderer's first batch begins with the step and takes them in again. A signer who said yes to such a step takes no more batches of the one it replaces.

**The clock.** Where a right ends or a wait is over, whoever orders makes a batch without a change in it, and also when a branch asks for one. Nothing is made where nobody waits.

[OrderedRules.tla](../specs/tla/OrderedRules.tla) is the model: what a branch called final never changes, whatever the orderer places later, and only such a step takes back what was final. `ordered-rules.ts` is the code, which a page loads only for such a log.

### When a branch waits for the rules

- **A branch with an order of its own hardly waits,** today already. Each of its batches names the position up to which it goes by the rules. It waits only if a change is on its way that would make one of the waiting entries come out otherwise, and not for long.
  If the rules stop altogether, it goes on for as long as `rulesMs` says (the window of its order where nothing is said, ten minutes), and then stops, so that nobody orders by rights from long ago. A branch that has to
  outlive its root sets it high, and then a removal may reach it that much later.
- **A branch in its authors' order waits for each closing of the rules.** An entry there is judged by the rules at its date, so somebody has to say that no other change of that date will come. Its own voters can't say it for the rules. If each named
  the rules they know, two majorities could name different ones, and devices would differ in what is final. To agree on one is what an order does. So who wants a branch of this kind to stand alone gives it one who orders, which takes one signature
  like a notary does.
- **Introducing a topic or changing its reducer waits for nothing.** It stands in the branch itself, not in the rules.

## Domains that begin later

Built. A domain can begin at any time ([TOPIC_TREE.md](TOPIC_TREE.md#domains-that-begin-later)). The rules record it, since every device and every signer has to know of it before it counts something there. It begins empty and stays where it is.
Who orders it and who reads it can change. Whether it has an order of its own can't: what counted once there would otherwise count again elsewhere. Whoever wants topics elsewhere begins new ones with the state of the old.

The rules don't see a topic that a command made in a branch, so they can't refuse a name because of one. Beginning a domain waits for nobody all the same. **The position of the setting decides:** from there on the domain above takes nothing at or below that name.
What it took before counts as it did, on every device, in whatever order things arrive. A topic that was made there just before stays where it is. It can be read, but no longer written to, and whoever wants to go on with it makes a new one in the new domain.

[DomainBegins.tla](../specs/tla/DomainBegins.tla) is the model: no entry counts in two domains, devices with the same entries agree, and only a race leaves a topic behind.

## Seeing and sending

Two domains of one log and two logs are the same case: topics whose orders are not the same. So there is one address, `[log, name]`, where the log is left out for one's own, and two things to do with it:

- **See:** a row of another domain with the proof that it stands there and whose word that is ([SHOWN.md](SHOWN.md)). Within one log a query may also just read, as today.
- **Send:** a message that is delivered later and once ([CROSS_DOMAIN.md](CROSS_DOMAIN.md)).

## Guards

`guards: [{ module, config }]`. A guard is a program with `guard(command, ctx)`. It is told the topic, the command, its input, its author and what the author may do, and says yes, or no with a reason. It changes nothing, so commands below one guard still
run side by side. It may read topics of its domain, and then a command waits for what the guard read, like for its own reads. It runs on the command's fuel. A guard that has to count (so many a day in all) keeps its count in a topic that the guarded
command must write to, which puts these commands in one row, and that shows in the setting.

It also sees what is shown with the command, and of each row the log and the domain that it is from. So a guard can say from which domains of its own log a proof is taken here, and refuse the others.

All guards above a topic are put together once, when a rule changes. A topic without any costs one lookup.

An operating system uses this for a branch of processes: approval of risky actions, a policy on requests that leave the device, moderation. A ledger uses it for who may take part.

## Asking another topic

A program may ask another topic of its domain while it runs, and gets the answer that this topic's reducer gives for that state, without a change of it. The one asked may ask too, four deep at most. What it reads is noted as if the first
one had read it, and it runs on its fuel. A ledger asks a contract this way, so **a contract can be any topic with a reducer that answers in the contract's form,** a process included, and the ledger checks the answer as it does any other. `applies` stays one
step deep: it writes.

**A tree of processes with an account** is then a guard and a topic: what a run uses is paid with the same write ([a batch program's command beside others](PARALLEL_FOLDS.md#batch-programs), built).

## What goes

- `CROSS_DOMAIN_*` as a set of its own, and the outbox's own form of address.
- `AUTHORITY_DOMAIN` as a special case wherever the rules are just another domain. What stays special: Chronolog folds them itself, and everything else goes by them.
- In Chronolog OS `resolveTopicDomain` and each `domain` parameter; in Tendriller the domains it makes of topics and of key groups; in the ledger the domain it declares. Its `domainId` is the name of the topic it stands at.

## What it must not cost

- Each domain keeps the engine, the memos, the kept outcomes, checkpoints and the warm start that it has. No command asks the root anything.
- A command in a log without guards does no more work than now. Measured before and after on the same machine: `bench` for folds, a payment, an OS command, and a cold start from a checkpoint.
- Domains are as independent as before: what is stuck in one holds up no other.

## Steps

Each lands on main by itself, with its tests, documents and models, and leaves nothing of the old beside it.

1. **Names.** Built. Settings by topic in the genesis, one lookup, calls without a domain, and batch programs below a name.
2. **Rules.** Built. The relation `settings`, `rulesMs`, domains that begin later, and any order for the rules.
3. **Seeing and sending** by one address.
4. **Guards,** those before the rules included. One has to be able to limit from which domains of the same log a proof is taken, since nothing else says that.
5. **Asking another topic,** then the ledger's contracts as topics and process trees with an account.
6. **Chronolog OS, Tendriller and the ledger** follow after steps 1 and 2 with one pin, and take up guards and asking after 4 and 5.

TLA: the models of one domain stay as they are. New are OrderedRules and DomainBegins, a domain that begins while others write, with devices that hear of its entries before they hear of the setting. Both hold.
