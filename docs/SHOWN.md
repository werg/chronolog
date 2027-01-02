# Going by another log

A log can go by what stands in another one. There are three uses, and one way for all of them:

| | For example | The log says once | |
|---|---|---|---|
| **People** | Whoever may write in a team's log may write on its pages | whose people count, and what they may do here | §1 |
| **A row** | A shop takes an order as paid when the payment stands in a ledger | whose rows its programs may be shown | §2 |
| **A release** | A page's program is brought up to date when a new version is out | which line a program follows | §3 |

An entry of the one log **shows** rows of the other: the rows, one short proof that they stand in that log's state, and the signatures of that log's own signers under the state.
It is checked before any program runs. Everybody who has the entry comes to the same answer, with nothing but the entry, so nobody has to reach or trust the other log's service.

In all three the reading log first gives the other one a name, with `setSource(name, …)`. That is a **source** (§4). Whoever may
`govern` does it, or, for one domain's programs, whoever may `bind` there. Where a rule about `bind` or `sources` asks several people, they decide about this as well ([rules](AUTHORITY_MODEL.md) §2.7). `setSource(name, null)` undoes it.

The examples below are whole programs but for their first lines, and are run by the tests: [`people-from-home`](../examples/people-from-home.ts),
[`row-from-another-log`](../examples/row-from-another-log.ts), [`release-line`](../examples/release-line.ts). What they share is in [`logs.ts`](../examples/logs.ts): one service, a new
log, a device that opens it, and `soon`, which asks until there is an answer. §4 to §7 have the exact form, for whoever builds a reader of their own.

Code: `packages/kernel/src/shown.ts` (the form), `packages/state-tree/src/shown.ts` (the check), `packages/peer-session/src/show-rows.ts` (making one), `rust/core/shown` (the check in Rust).

> **Sibling domains, outbox, and ZK `shown`:** For showing rows between domains of the **same** log (`of: ['self', domain]`, zero `source/<name>` serialization, `write(..., { refs })` with `fields: '*'`), declarative state-tree `exports` (`record64` / `balance16`), asynchronous `outbox` + `takesOutboxFrom`, cross-domain `query()` / `sqlJoin()`, and Plonky3 BLAKE3 STARK `proof: ['zk', ...]` (`proveBalanceRef`, `proveOutboxRef`), see [docs/CROSS_DOMAIN.md](CROSS_DOMAIN.md).

## 1. People from another log

People can be in a page because of what they are somewhere else: in their Home, or in their team's log.

```js
// A team's log, its Home, where Ann may write
const home = await openLog(await newLog(olga), olga)
await home.admit({ key: ann.id, gives: [{ may: ['role:writer'] }] })

// A page. Whoever may write in the Home may write here
const pageGenesis = await newLog(olga), page = await openLog(pageGenesis, olga)
await page.setSource('home', { logId: home.logId })
await page.fillGroup('grp:team', { log: 'home', audience: 'writer' })
await page.give({ who: 'grp:team', may: ['role:writer'], at: '/' })

// Ann comes in by herself: her Home is open on her device, and the page is told nothing about her
const annsHome = await openLog(home.genesis, ann), entrance = new LogEntrance({ host: service, logId: page.logId, identity: ann })
await soon(() => annsHome.session.seatFor('home', ['writer']), 'the Home signs who is in it')
await entrance.join({ seatOf: annsHome.session, source: 'home', audiences: ['writer'] }, annsHome.session.seatSecrets)
const annsPage = await openLog(pageGenesis, ann)
assert.equal(annsPage.can('write'), true)
console.log('Ann came in by her Home')

// The Home lets her go. Nobody does anything in the page
await home.removeDevice(ann.id)
await soon(() => !page.isMember(ann.id), 'Ann is out of the page')
console.log('and is out with it')
```

While somebody has both logs open, let the page hear from the other one: `const stop = page.hearFrom(home)`. In the example one service holds both logs and does it by itself.

### How it works

The row of a group can say that an audience of another log fills it: `{ log: '<source>', audience }` ([groups](POWERS.md#25-groups)). It is named like any other, and people can be put into it by name besides. **Whoever has a seat in that audience shows it and is in,** with nobody
else there: their join holds `seated` and the rows of their seat and of the cohort that leads to the audience ([AUTHORITY_MODEL](AUTHORITY_MODEL.md) §2.10). The page keeps
the seat's record and until when it leads there. It learns the seat's number, that one cohort and the device, and never the list of people.

**What the other log takes away ends here** as soon as anybody shows the page a newer root. The audience's row says when somebody last lost the right (`lost`) and whose seats
those were (`left`). An entry that shows `lost` has to show those seats too, or it is refused, so whoever brings the news leaves nobody out. Three bring it:

- the service, where it holds both logs, unasked and with nobody online (`LogService.tell`);
- a device that has both open (`app.hearFrom(home)`), which waits up to 2 s and says only what nobody has said;
- whoever comes in next: with a root from after the loss.

For that the other log's state has to be signed. Its signers do so from the first time that somebody asks for a seat to show it elsewhere (`refresh`, which a session writes
by itself): after each change of people's rights, with one vote for all that happens within a second or so, and once a day without one. A log that nobody goes by signs
nothing for this.

**Nobody who signs for the other log need be there.** Often a removal is made on a phone that signs nothing. That device then says **early,** with one vote of its own, what the
state of its log's authority is now, and the pages act on it at once. Its vote stands in the place of the signers' votes (§6), and it can only take:

- It puts people out and shortens their time. It lets nobody in and gives nobody longer.
- The page checks by the newest root of enough signers that it knows what this device may do there. Somebody who may let people in there puts out anybody, except whoever signs for that log. Anybody else puts
  out devices of their own person alone. So no administrator puts out the owner, whatever they sign.
- **One of the owner's proofs** (a passkey, a recovery code) puts out anybody whom it names, also a device that signs. From then on nothing that this device signs counts on the
  page, until the other log makes a step with two of the owner's keys. A step of one key that waited its days doesn't do it. So whoever lost their phone locks it out everywhere with a new one and the passkey,
  at once and with nobody else there: `removeDevice(phone, { proofs: [passkey] })`. Where the passkey is in the approval window it is `removeDevice(phone, { approved })`: the window is asked once, for the
  word and for the step that takes the phone off the lists ([approvals](APPROVALS.md)).
- **Such a word names whom it puts out,** and which device takes the place of the one that signs (`out`, [ENTRY_FORMAT.md](ENTRY_FORMAT.md) section 11). Whoever gives it sees those names and can't look through a
  whole state. So somebody goes only if all their devices on this page are named, a device is barred only if it is named, and only the named one takes its place, whatever the state says. Whoever else
  isn't on the log by that state goes with the next root of enough signers, or by the word of a device that lets people in there. Somebody whom a
  stolen phone let in here by a root that its log never had stays until they are named, or somebody takes them off this page.
- **The new device takes the place of the one it locked out.** By the same word it comes in here, once and for this one alone: with the audiences that the other had on this page, for no longer than that one
  had them. It isn't among the signers by that, and a page that approves every device (`approvedFirst('every')`) approves it first. `members()` names the device it replaced (`replaces`), so nobody takes it for somebody new. The other log's next root looks at it like at everybody else.
- **Whoever has nothing left but their sign-in** asks. In their own Home the days do it: after them a new device has the Home, and those that its person said are lost are out ([AUTHORITY_MODEL.md](AUTHORITY_MODEL.md) §2.15).
  A page doesn't go by that step, since a service that lies about a sign-in could make one up. So the new device asks there to be let in, with `join({ seatOf, … })`, and `standing()` says that it `waits`. `joinRequests()` names the
  devices it says are lost (`signIn.lost`), and one `answerJoin` lets it in with what they had there and puts them out. Whoever approves needs every right that they had, or as many people as the page wants for it. What
  the new device says of others in its Home counts here once somebody who governs the page takes its step up: `setSource(name, { logId, from: request.signIn.step })`.
- The next root of enough signers that is newer goes over all of it again. Whom an early word put out wrongly comes in by their own device then.
- Until then nobody comes in by a root from before the loss, except in that one place. Whoever joined the other log after its last signed root comes in, or removes somebody here, only after the next one.

The service passes on only an early word that says what it finds in the log itself. `removeDevice` and `removePerson` answer how far it went: `stands` is `{ in: 'everywhere', waitsFor: [] }`, or `{ in: 'here', waitsFor }`:
only the log itself has it, until one of those devices is open or a proof says it (`waitsFor` is empty where only a proof can). An app should show that and not just "removed". `removalStands(device)` asks again.

**Whoever has the passkey can do this to the owner too.** So the device that was put out has to say so, plainly and at once: `wasRemoved()` gives who did it (`byHex`, `name`), when (`atMs`), whether it was a
device of the same person (`own`), how many of the owner's keys stood behind it (`keys`: more of them take it back), and whether this one still stands among the signers (`signs`). It works also where the device is let in nowhere any more. While `signs` is true its key and the recovery
code are two of the owner's keys. A new device on the same phone then puts the other out with them and signs from there on, with nobody to wait for:

```ts
const was = old.wasRemoved()
if (was !== null && was.signs) await anew.removeDevice(was.byHex, { proofs: [oldDeviceKey, recoveryCode] })
```

After that replace the passkey (`changeSigners([{ proofs }], { with: [anewKey, recoveryCode] })`), or whoever has it does the same again.

**How long can somebody go on here whom the other log removed?** Where the service has both logs, or one device has both open: some seconds. Otherwise until the next time
that one of these three brings a newer root, and **nothing says when that is.** Mostly it is soon, since everybody else who is in by that log has both. A page that can't
rely on it sets `age` in the source's rule: whoever is in by the other log is then out so long after the last root that showed them in it. It is off by default; a page
that approves every device (`approvedFirst('every')`) gets it with 14 days (`setSource`, `approveNewcomers`). While both logs are in use nobody notices, for once half the
time is gone whoever brings the news shows everybody again. Whoever was away for longer comes back with nobody else there: their own device has both logs, shows the page the
newer root and then sends what they wrote meanwhile.

- **Give the other log at least three signers who don't go away together.** If all of them are away for longer than `age`, everybody who is in by that log is out until one is back.
- **The page's owner is in by their own right** and never only by a seat, so that somebody can always change the rule.
- Take days, not hours: the other log signs at least once a day while one of its signers is there.

**Whether news still comes** shows in `app.sources()`: `heardMs` is the time of the newest root the page has seen of each log, to stand in its list of people. A root is shown at
least once a week, also if nothing changed. (`stronger: 'stop'` is about something else: a log
whose signers were replaced against their will.)

| | |
|---|---|
| The other log moves on while somebody joins | Nobody is refused for it. Only a root from before somebody's loss of *that* audience counts no more |
| Somebody loses a device there | That device is out here, and their others stay |
| `removePerson` here, by their seat | They stay out, whatever the other log says, until somebody who may let people in shows their seat |
| `removeDevice` here | That device alone |
| Somebody waits for approval, and loses the right there meanwhile | Their request goes, with the same news. Whoever it isn't about waits on and need not ask again |
| The page approves who comes in | Adding a source is the owner's act and names everybody in the audiences that are given something: **they get in without asking,** with each of their devices. Where the page approves every device (`approvedFirst('every')`), each waits. Whoever waits is in by their seat once approved |
| A device that is in the other log on a sign-in's word alone | It is so here too, by what its seat says, and counts like one that a sign-in let in here: where the page approves, its person waits once. As soon as somebody confirms it there, whoever has both logs says so here |
| The source goes, or is another log from now on | Everybody who came by it is out |
| It splits, or ends by a stronger step (`stop`) | The same, by the entry that shows it |

## 2. A row of another log

```js
// A log that keeps payments, each under a key of its own
const payments = await openLog(await newLog(bank), bank)
await bind(payments, 'payments', `export default {
  reduce(state, tx) { return { ok: true, state: { ...state, [tx.payload.id]: tx.payload } } },
}`)
await payments.write('payments', 'pay', { id: 'p-7f3a', order: 41, amount: 20 })

// A shop. Its owner says once whose word counts, and calls that log "bank"
const orders = await openLog(await newLog(shop), shop)
await bind(orders, 'orders', `export default {
  reduce(state, tx) {
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b), { rows } = (tx.shown || []).find(s => s.of === 'bank') || { rows: [] }
    // Whoever wrote this chose the rows. So look which ones they are, and that the payment is taken here: then it counts once
    const paid = rows.find(({ path, taken }) => path.length === 3 && path[1] === 'payments' && same(taken, ['topic', 'orders']))
    if (!paid) return { ok: false, code: 'no_payment' }
    const says = name => rows.find(({ path }) => same(path, [...paid.path, name]))?.value
    return { ok: true, state: { ...state, [says('order')]: { paid: says('amount') } } }
  },
  query(state) { return state },
}`)
await orders.setSource('bank', { logId: payments.logId, domain: '/', topics: ['payments'] }, { for: '/' })

// Anybody who may read the payment shows it: these rows, one short proof, and the signatures under it
const payment = ['topic', 'payments', 'p-7f3a']
const rows = [{ path: payment, taker: ['topic', 'orders'] }, { path: [...payment, 'order'], taker: null }, { path: [...payment, 'amount'], taker: null }]
const shown = await soon(() => payments.show('/', rows, { as: 'bank' }), 'the payment is final and signed')
const paid = async () => (await (await orders.submit({ updates: [{ topic: 'orders', command: 'paid', input: null }], shown })).materialized())
assert.equal((await paid()).outcome, 'accepted')
assert.deepEqual(await orders.query('orders', null), { 41: { paid: 20 } })
console.log('Order 41 is paid')

// The same payment again
assert.equal((await paid()).rejectionCode, 'shown:taken')
console.log('and no other with the same payment')
```

- `for: '/'` names the domain of the shop whose programs are shown the rows. The log's authority says it, like which programs run there, and the domain keeps the record of what it
  has seen. Without `for` a source is for people and releases.
- A payment is a map, and a map is shown as how many members it has. So the two members that the shop needs are rows of their own. All three share one proof.
- `taker` says that the row is taken here: by the state of the topic `orders`, once and for all. A row that is only read, like a price, has `taker: null`.
- **The program looks at `of` and `path`,** since whoever wrote the entry chose them.
- Without `as` the log introduces itself: `of` is then `[log, domain]`, and no `setSource` is needed. The program decides whether it goes by a log that it knows the id of.
- The write is refused, with a code in `rejectionCode`, before the program runs if anything about the row is wrong (§7).

### What the program gets

A command finds what its entry shows in `ctx.shown`, one for each part, and a program that takes JSON finds it in `tx.shown`, with bytes as lowercase hex:

```
{ of, root, by: { throughMs, authorityMs, step, weight } or null, rows: [{ path, found, value, taken }] }
```

`throughMs` says up to when the other state has everything. `found` is `false` where nothing stands. A map, a list or a long text gives its count: show the
rows in it. Batch programs receive the same checked parts in `shown` on each fact of `run`/`judge`, with hashes as 32-byte strings and times as integers.

### Making and checking one

`show` takes the newest state that enough of the log's signers signed. A device that signs states signs the one it has, once, however often it is shown.
Any other member that may read the domain shows the last one published. Null: nothing signed can be shown yet, or a
row that is to be taken isn't in a signed state yet, since a write counts for others once it is final. Ask again after the next sync.
`session.showRows(checkpoint, hints, rows)` does the same for a checkpoint of one's own choice.

Bytes that came another way are checked with `checkShown(bytes, record, at)`, where the bytes are CBOR `[part, keys]` and `at` is the date they are judged for. Rust has
the same in `rust/core/shown`.

### A row that is taken once

A deposit or a message may count once. The bringer names a `taker`: the path in the reading domain where the state of whoever takes it lies, for example
`["topic", "payments"]`. The domain then keeps a mark ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §3) and refuses every later entry that takes the same row for the
same taker, with `shown:taken`.

- The program sees `taken` beside the row. **One that must not count a row twice asks for it,** and that `taken` is where its own state lies.
- The mark goes by the row's place and not by what stands there. So whoever offers rows to be taken keeps each in a map, under a key that nobody can guess,
  and writes it once.
- If the row has a member `ends`, in ms, an entry with a later date can't take it, and the mark goes with the day the end falls on. The proof covers that member too, or that
  there is none (`pathsOf`). In a private domain the second shows the places of the row's other members, so write `ends: null` there.

### What came of an entry

A receipt: this payment went through, that one was refused and why. A log's signed state says so of every entry that was ever folded, also where the program itself keeps
nothing of it ([STATE_TREE](STATE_TREE.md) §1). A row with an `entry` is about that one, and its `path` begins there:

```
const receipt = await bank.show('/', [
  { entry: operation.id, path: ['id'], taker: null },
  { entry: operation.id, path: ['parts', 0, 'answer', 'amount'], taker: null },
])
```

| `path` | |
|---|---|
| `['id']` | The entry's id, 32 bytes. Show it, or the reader knows only that this came of some entry |
| `['parts', n]` | What came of its command `n`, counted from 0: `answer`, `refused` or `unfinished` |
| `['parts', n, 'answer']` | It was accepted, and this is what the program answered (`result`), or `null` |
| `['parts', n, 'refused']` | It was refused, with this code |
| `['parts', n, 'at']` | The topic whose program refused it, if that is [one below](BATCH_PROGRAMS.md#programs-below-a-program) the one it was written to. Else nothing stands here |
| `['parts', n, 'unfinished']` | `true`: it goes on in another entry |
| `[]` | The entry's place in the history. This is the row to take, if the receipt is to count once |

- **It is a row like any other:** under the same root, with the same signatures and in the same part of an entry, and checked by the same call. The reader finds it under
  `['history', 'list', <place>, …]`. The place never changes.
- **A source's rule names it:** `setSource('bank', { …, outcomes: true })`.
- **It shows that entry alone.** In a private domain whoever gets a receipt learns nothing about any other entry but how many there were up to that state.
- Any device can make one that has the entries from there up to the signed state. The first takes as long as folding them again, a later one only the entries since.
  A device that began from a signed state can do it once its own reading has passed that place ([FINALITY](FINALITY.md)). Until then `show` gives null.

## 3. A program from a release line

```ts
// Where the program is released
const releases = await openLog(await createReleaseChannelLog(service, { creator: maker }), maker)
const channel = await ReleaseChannelClient.bind(releases)
const release = async (version: string, code: string) => {
  await channel.stage(stream, [{ key: 'pkg/notes', version, commitSha: '1'.repeat(40), pkgRef: await publish(releases, code), stateSchemaVersion: '1' }])
  await soon(() => channel.sign(), 'the release is final and signed')
}
await release('1.0.0', notes(''))

// A page that follows it, from the release that is out now
const page = await openLog(await newLog(owner), owner), first = (await channel.streamEntries(stream))[0]![1]
await page.setSource('desk', { logId: releases.logId, domain: '/', topics: ['releases'] })
await bind(page, 'notes', notes(''), {
  follows: { source: 'desk', path: ['topic', 'releases', 'streams', stream, 'pkg/notes'], seq: first.seq, stateSchemaVersion: first.stateSchemaVersion ?? null },
})
await page.admit({ key: ann.id, gives: [{ may: ['role:writer'] }] })

// Ann writes here and administers nothing. Her app opens the release log beside the page
const annsPage = await openLog(page.genesis, ann)
annsPage.hearFrom(await openLog(releases.genesis, ann))
await release('1.1.0', notes('!'))
await soon(() => (annsPage.followedReleases()[0]?.line.seq ?? 0) > first.seq, 'the new release runs')
await annsPage.write('notes', 'add', { id: 'a', text: 'hello' })
assert.deepEqual(await annsPage.query('notes', null), { a: 'hello!' })
console.log('1.1.0 runs, and nobody had to do anything')
// What people should hear of, each once: a release that could not take over the state, was taken back, or waits for an administrator
assert.deepEqual(await annsPage.releaseNotices(), [])
```

The line is the topic `releases` of a log made with `createReleaseChannelLog` ([SOVEREIGN_UPDATES](SOVEREIGN_UPDATES.md)).

### How it works

A topic's program can follow a release line: a row in the state of another log that says which release is out (`chronolog/release-channel`,
[SOVEREIGN_UPDATES](SOVEREIGN_UPDATES.md)). An administrator says so when binding it, and says at which release it stands. From then on **anybody who may write to the topic
puts in what is out,** with no administrator there. `followedReleases()` says how it stands with each binding:
`{ topics: ['notes'], line: { seq: 13, … }, withdrawn: null, refused: null, waits: null }`.

The entry is a `rebind` with `release`, and it shows four fields of the row: `seq`, `code`, `revoked` and `reason`. `code` is the hash of all that a binding takes from a
release, which the entry itself brings. Every device compares the two (`AUTHORITY_RELEASE` if they differ), so whoever brings a release can choose nothing about it.

**Nothing but the program changes:** its module, export and imports. The topics, the config, the powers, the interpreter and the builtins stay. A release says which builtins and
which interpreter it needs. If the binding lacks one, the release waits for an administrator, and `followedReleases()` says for what.

- **Never back.** The binding remembers `seq`, and a release with the same or a lower number is refused.
- **A release that was taken back** is not put in. Where it runs already it runs on, and `followedReleases()` gives the line's reason (`withdrawn`) until the next one is there.
- **An administrator's own version ends it.** A rebind to another module follows no line unless it names one. A rebind with the same module keeps the line.
- A sealed binding takes no release either, and the source's rule says whose word counts, as for any source.
- What isn't bound with `follows` stays as it is until an administrator changes it.

A release can be shown once its entry is final and a device that signs states for its log has signed what the log says then. A device that stays open does so by itself when the log
has been quiet for a while. A tool that releases and ends calls `ReleaseChannelClient.sign()` until it is true.

### Converting the state

A release says in which form its program has the state (`stateSchemaVersion`), which others it takes as they are (`compatibleSchemaVersions`), and which program converts
others (`migrationProgram`). Every device runs that program at the place of the change in the order of the log, over the state before it, and gets the same. It reads the topic's
state and config and nothing else, and what it gives is the new state of that topic.

**All or nothing.** If it fails, runs out of fuel or gives something that can't be a state, for one topic of the binding, then the former program runs on for all of them with
the state as it was, and `followedReleases()` says why (`refused`). It is tried once, at its place, and not again at each opening. The next release is tried on the state that
is really there. `releaseNotices()` gives what people should hear of, each once for a device: a release that couldn't take over the state, one that was taken back, and one that
waits for an administrator.

- An entry dated before the change comes before it, also if it arrives later: the former program takes it, and the state is converted with it.
- An entry dated after it goes to the new program, whatever its author had in mind. A program that can tell what was written for the former one refuses it, and the write's
  author sees that like any other refusal.
- Opening a page takes no longer for it: a checkpoint has the converted state.

## 4. A source and its record

The log's authority says once by whom a domain goes, and from then on entries name that source. `setSource` writes `["say/0", "source", { at, name, domain, rule }]`. An entry of the domain itself says nothing
of the kind and is refused (`ENTRY_SAYS`): or whoever may bind would do alone what may take several. The `rule`, with its `name`:

| | |
|---|---|
| `name` | 1 to 64 letters, digits, `.`, `_` and `-` |
| `of` | `[log, domain]` |
| `at` | Where the paths that count begin |
| `need` | `null`: as many as the other log's own list asks for. Or `[n, d]`: also more than n/d of all it counts |
| `who` | `null`. Or ids: more than n/d of *these* have to be among those who signed, one of them where `need` is `null` |
| `sample` | `null` |
| `old` | How much older than the newest root seen an answer may be, in ms, or `null` |
| `age` | How old the newest root may be against the entry's date, in ms, or `null` |
| `stronger` | `"follow"` or `"stop"`: what happens when the other log goes over to a stronger step |
| `from` | `null`: the genesis. Or the step to go on from; nothing takes the place of that one here |

It never asks for less than the other log's own list does. `rule: null` takes the source back. The record is the topic `source/<name>` of the domain, there from the first root shown on, and it stays when the source is taken back. No program changes it, and it stands in
the state with a proof like any other topic:

| | |
|---|---|
| `rule` | As it was said. By another rule the record begins anew. By the same it goes on, also after the source was taken back |
| `steps` | The last 16 steps seen, with the keys behind each, its time, and how long a stronger one can take its place |
| `roots` | The newest roots, with their times, step and weight: those at most `old` before the newest, never more than 16. `weight` means that at least so much is shown to have signed |
| `ended` | `null`, or why the source counts for nothing: until a rule names in `from` the step to go on from, or until the next step if it was for two roots of one time. `setSource` fills `from` in by itself |

- **A root that comes with its word counts whenever it is within `old` of the newest,** whether the record still holds it or not. Being held only saves
  sending the word again.
- **An entry with `word: null` stands or falls with the entry that brought the root.** If that one is withdrawn, so that the record no longer holds the root,
  this one is refused. Send the word along unless the entry that brought it is final.
- **A stronger step** is one that takes the place of a step seen here, by the other log's own rule: with more keys behind it, and within the days that rule
  gives. With `follow` the roots under the step that fell go. With `stop` the source ends. An entry is judged by the record at its place in this
  domain's order. So what was taken under the weaker step before stays, with both settings, and nothing after it counts under that step.
- **Nobody can tell from a word that it leaves out a stronger step.** Whoever knows of one shows it (an entry that brings only a root is enough). Until then
  `age` stops old words: those who went over to the stronger step sign nothing new under the weaker one. Against thieves who go on signing under it only
  `need` or `who` helps: ask for more signers, or for some, than a thief is likely to have.
- **Two roots by enough signers for the same times under the same step** end the source: its signers lie, or lost their keys. The log's next step begins it again, without the roots from before: it says who signs from then on.
- **A new root counts only under the last step that the reader knows.** Whoever was taken off the list goes on signing and dating as they like, and nothing comes of it. Roots that were held go too, if they are of the time
  of the next step or later.
- **No root is of a time to come:** more than a minute after the entry's date it is refused.
- **Only an entry that brings nothing else ends a source.** One that also has commands is refused with `shown:ended` and changes nothing, or a program would act
  on a source that ends with that very entry.
- **An entry that brings only a root** needs the right to write `source/<name>`.
- Entries that only read a record don't wait for each other. Those that bring a root to it stand in one order.

## 5. The part of an entry

`["shown/<n>", of, root, word, rows, proof]`

| | |
|---|---|
| `of` | The name of a source of this domain; or `[log, domain]` for a log that introduces itself; or `null`: nobody's word |
| `root` | 32 bytes, the root of the other domain's state ([STATE_TREE.md](STATE_TREE.md)) |
| `word` | Whose word that is (§6), or `null` if the source's record holds this root |
| `rows` | `[[path, taker or null], …]`. A path begins at the top of the other domain. `taker`: see §2. Without rows the entry only brings a newer root |
| `proof` | One witness for all the paths, also that nothing stands there. With a path under `['history', 'list']` it is a CBOR list: the witness for all others and for `['history', 'list']`; one for the numbers that follow, under the root that stands there; and one for each item that a path goes into, in their order, under the item's root |

- **At most** 16 parts, 64 rows in each, and 384 KiB together. An entry with more is refused before anybody checks a signature.
- **If one part is wrong the whole entry is refused** with a code (§7), and changes nothing.
- **Only a root with a cut counts.** An early root ([FINALITY.md](FINALITY.md)) may be shown to people as not closed yet. No log acts on one. (An early *word*, §1, is something else: it has a cut, and one key says it.)
- **The signers' whole keys travel beside the entry,** each once, as for whoever signed the entry itself. In a private domain they are sealed in it
  ([ENTRY_FORMAT.md](ENTRY_FORMAT.md) §5). So a device never has to judge an entry without them.

**With `of: null`** the root is nobody's word. A program that holds a root of its own compares it, for example a closed vault with the last root of the log it
belonged to.

## 6. The word

`[start, steps, votes]`

| | |
|---|---|
| `start` | `["genesis", now, lists, part]`, with the genesis part `start` shown against the log's id; or `["step", now, lists, number, before, changes]`, a step the reader has seen, by what its hash is made of |
| `now` | Who changes who signs, whole or as its hash |
| `lists` | `[[purpose, list or its hash], …]`, all of them |
| `steps` | The steps since, each with the entries that made it |
| `votes` | `["votes", entry, …]`: the votes for the root, each with nothing but the step it stands under and the root. Or `["early", entry, opens]`: one key's vote (§1), with its part `out` if it has one |

- **The reader takes no list from what it is shown.** All the hashes in `start` have to make the hash of a step it has seen, or the genesis' own.
- **A list's hash** is SHA-256 over CBOR `["chronolog/signer-list/v1", { rules, settings, need, least, liars, total, count, root }]`. `root` is that of a tree
  over the signers in the order of their ids. So a word shows only those who signed. Where steps are walked it shows the lists whole, since the rule by
  which one follows from another looks at everybody ([who signs](AUTHORITY_MODEL.md#211-who-signs-for-the-log)).
- **Steps follow one another.** Each is checked by the log's own rule.
- **The list that counts** is `roots:<domain>` where the log has one, else `roots`.
- **An early word** is of an authority alone, by the rights of the same time, and only another authority takes it. All others refuse it with `shown:kind`. `now` stands there whole, so the reader knows the proofs and the devices of the
  last step. `opens` is `[[device, seat, cohort, until, slots], …]`: the seats of its author and of each of those devices, under the source's newest root. A second part of the entry shows that root's rows: these
  seats, the audience by which the author lets people in (`may`, `at`, `cohorts`), and `registers`/`m/revoked/<device>` for a device that has none any more. A proof's word needs no such part. It shows under its own root which of
  the devices were removed, by the same row. The record gets no root by an early word.
- **A kind that a version doesn't know** (the first word of `start` or `votes`) is refused with `shown:kind`.

A device checks the signatures of a word once and remembers it, whoever brings it.

## 7. Refusals

| Code | |
|---|---|
| `shown:form` | The bytes are no such part, it names a row twice, or there is a proof of no row |
| `shown:kind` | This version doesn't know that kind of word |
| `shown:word` | The word doesn't hold: a signature, a list, a step, too few by the other log's own list, or another root |
| `shown:few` | Enough for the other log, and not for this domain's rule |
| `shown:step` | It leads to no step that could follow those seen here |
| `shown:root` | The record doesn't hold this root |
| `shown:early` | The root is of a time more than a minute after the entry's date |
| `shown:old` | Too old by the rule, or a row that could only be taken earlier |
| `shown:ended` | The source counts for nothing until a rule names the step to go on from (§4), or its log's next step is shown |
| `shown:source` | The domain has no such source |
| `shown:path` | The source doesn't count for that path, or nothing stands where something is to be taken |
| `shown:proof` | The proof doesn't lead from the root to these rows |
| `shown:taken` | The row was taken before |

## 8. Which program a log runs

A log can show anybody which program is bound to one of its topics. They need the log's id and nothing else: no account there, no service that they trust.

```js
import { checkBinding, decodeShownBinding, encodeShownBinding } from '@chronolog/peer-session/shown'

// Somebody in the log. Null while its signers have not signed the last change yet
const proof = encodeShownBinding(await app.showBinding('ledger'))          // some KB

// Anybody else. Throws `BindingRefused` with a `code`
const bound = checkBinding(decodeShownBinding(proof), { log, topic: 'ledger', module, unchangedSinceMs, sealed: true })
bound.program      // module, exportName, imports, builtins, config, interpreterRef
```

It is rows of the log's authority (§5, §6): the binding's topic, `programHash`, domain, `revision` and `sinceMs`, and the rules on the way to it. The bytes that `programHash` is of
come beside them, so the check covers the imports, the configuration and the interpreter too and not the module alone. The initial state is not in it.

| Asked for | Means |
|---|---|
| `module`, `programHash` | this program and no other |
| `unchangedSinceMs` | it ran nothing else since then. A binding that was changed and changed back is a newer one (`revision`, `sinceMs`) |
| `throughMs` | the signers signed it for a time not before this one |
| `sealed` | a rule without ways holds back `rebind`, `bind` or `*` there ([POWERS](POWERS.md) §2.3), so nobody changes it while that rule stands |

Whether it is sealed follows from all rules on the way from `/` to the topic, and none can be kept quiet. For each place there is `m/ruleAt/<place>`: how many rules stand there and their
ids, or that nothing does. The places are `/`, `*` (all topics), each topic above it and what begins below that (`money`, `money/*`), and the topic itself. A name with more than one `*`
is asked about at its first (`totals/*` for `totals/*/*`), since no rule stands at any other. Of each rule that is named, `m/rules/<id>` shows how many `ways` it has. Of one without any it shows also that it has no `to`, since with one it only holds back
giving the word, and its words up to `bind`. Rows that are missing, in another order or too many are refused (`BINDING_FORMAT`). `bound-code` ([HIDDEN_CODE](HIDDEN_CODE.md)) reads the same rows.

- **What it doesn't say:** that the state in the log is what this program makes of the entries. The signers' word stands for that, as for every row, or a run that is done again
  ([PROVEN_LOGS.md](PROVEN_LOGS.md)). And what the program does: for that somebody has to look at its module.
- A topic that a command made (`account/ann`) is bound by its template: ask for `account/*`. A rule at a single one of these topics holds
  back another program for all of them, too, and isn't shown: then `sealed` is false although nobody can change it now.
- **A seal at `/` is for good. One below it can be lifted** by whoever governs strictly above its place, right after `throughMs` too. `sealed` doesn't say which it is: that stands in the rows.
- A binding that isn't sealed can be changed right after `throughMs`.
- All of it has to fit into the 64 rows that a log shows when it introduces itself. That is enough for about 25 rules on the way to a topic.

