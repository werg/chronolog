# Who may do what, in programs and apps

A program asks the log for somebody's rights, and an app asks the same question before it shows a button. Both get the answer that the log itself goes by. This page says how. The rules behind the answers are
in [One authority model](AUTHORITY_MODEL.md).

| You want | Write |
|---|---|
| to know whether the author may do something here | `ctx.can('bind')` in a program, `chronolog_can('bind')` in SQL |
| to know it about another place | `ctx.can('bind', { at: 'crm' })`, `chronolog_can('bind', NULL, 'crm')` |
| to know it about somebody else | `ctx.can('write', { who: id })`, `chronolog_can('write', id)` |
| a command only for who holds a word | `commands: { retire: { needs: 'bind', run } }` |
| the same in the middle of a command | `ctx.need('bind')` |
| to let somebody do it for some things only | `reads: ['path']`, and `isMeant(ctx.only('wiki.edit'), { path })` |
| to know who is in a circle | `ctx.inCircle(id)`, `chronolog_in_circle(id)` |
| a button that works when it is pressed | `app.can('write', { at: 'crm' })`, `await app.needOf('crm', 'retire')` |
| to say why something was refused | `lacks` of the outcome, and `app.why(said)` for who can change that |
| a right of your own | declare `crm.sales` in the program, and give it |

## What works without doing anything

- **Whoever may write may send every command.** A program that says nothing about rights is open to all of them. The log refuses everybody else before the program runs.
- **A right on the page counts in every topic,** and one on a topic in all topics below its name. So an owner and an admin can do their work in a topic that is made tomorrow.
- **Nobody has to be told of a right.** `ctx.can` answers about any place and any person, and what it says changes with the log: a power counts for every entry after it, and one that ended no longer does.
- **An agent is a user of its own.** It holds the words that it was given and lent, like anybody ([agents](AUTHORITY_MODEL.md#213-agents-and-loans)).

## The words

| Word | Whoever has it may |
|---|---|
| `read`, `write` | read; send commands |
| `introduce`, `bind` | give a new topic a program; put another program where one is |
| `admit`, `moderate` | let people in and give or lend them what one has; remove and hide |
| `govern`, `seal` | change roles and rules; freeze one for good |
| `decide`, `anchor`, `courier` | say what a run came to; vote on order and states; carry messages |
| `<ns>.<name>`, such as `crm.sales` | what a program makes of it. The log has to declare it |
| `do:<command>` | send that one command. Whoever has `write` has it |

**Ask for the word, never for a role.** A role is a name for a list of words, and each log can change its list: `writer` is what somebody is given, and `write` what they have by it. A word that the log doesn't
know is an error (`capability:unknown`), and no silent no, so a slip of the pen shows at the first try.

`do:<command>` can't be given by itself yet.

**A word of your own** is declared by the program that asks for it, in `describe().words`. Binding the program declares it in the log. Whoever governs there can give it, by itself or in a role:

```js
describe() { return { words: { 'crm.sales': { label: 'Sales' } } } }   // with defineReducer: `words` beside `commands`
```

```ts
await app.defineWords('seller', ['crm.sales', 'read', 'write'])
await app.give({ who: ann.id, may: ['role:seller'], at: 'crm' })
```

`lend: 'never'` keeps a word to those who were given it by its name: no agent has it and `*` doesn't stand for it. `lend: 'once'` lets it be lent, and what is lent of it goes no further.

## Which power did it, and who answers

- **`ctx.via(word, { at, who })`** says by which power somebody has a word: `{ power, head }`, or null where they haven't got it. `power` is the id of the first one that applies, and `head` the principal
  id of who was given the power that its line begins with, or null where that is a set or a group. A program that counts per power, such as a budget, counts by it. `chronolog_via_head(word, who, at)`
  gives the head in SQL, where the arguments after the word may be left out.
- **`tx.answers`** is the principal id of who answers for the author's agent.

## A right for some things only

A power can be narrowed: `only: [{ of: 'path', any: ['docs'] }]`. The log doesn't know what a path is, so **only who reads a kind counts such a power**. A command that doesn't look refuses, as if they had nothing.

```js
import { defineReducer, isMeant } from 'chronolog/reducer'

edit: {
  needs: 'wiki.edit', reads: ['path'],
  run(state, { path, text }, tx, ctx) {
    if (!isMeant(ctx.only('wiki.edit'), { path })) ctx.reject('not_yours')
    return { state: { ...state, [path]: text } }
  },
}
```

```ts
await app.give({ who: ann.id, may: ['wiki.edit'], at: 'wiki', only: [{ of: 'path', any: ['docs', 'help'] }] })
```

- **`reads`** of a command or a query names the kinds, for its `needs` and for `ctx.only`. **`needs` says yes before the program has looked:** whoever declares a kind compares what it does with `ctx.only`.
  A command that it sends elsewhere is judged with what both it and that topic's `applyFrom` read. A query of another topic counts nothing narrowed.
- **`ctx.can`, `ctx.need` and `ctx.via` count nothing that is narrowed,** whatever the command reads, nor do `chronolog_can` and `chronolog_via_head`: they ask for the word in full.
- **`ctx.only(word, { at, who })`** gives the narrowings of each line by which they have the word: `[[{ of: 'path', any: ['docs', 'help'] }]]`. An empty line, `[[]]`, is the word in full, and `[]` is no right.
- **`isMeant(lines, what)`** is yes where one line takes all that is meant. Name a value for each kind that the command reads.
- An entry goes by one command. Where its names differ (`command` of the entry, and `command` or `action` in the input), only the kinds that all of them read count.
- Commands that other topics send run as `applyFrom`. Their `needs` are met by what is narrowed only if the command and `applyFrom` both read the kind: declare it for both if `applyFrom` looks.
- The word is one of the program's own. `write` itself is the log's question, so give that in full beside it.

An application that is no program asks the session: `app.only('db.read', { at, who, reads: ['table'] })`, with `isMeant` of `@chronolog/authority`. In SQL there is no such question.

## Places

`at` is a topic by its name, `/` for the whole page, or `topic:`, `branch:`, `keys:` with a name.

- **In a program it is the topic that runs,** unless it says another. One program bound to ten topics asks about the one it runs for, and somebody who is an admin of `crm` alone can `bind` there and nowhere else.
- **In an app it is the whole page,** unless it says another.
- A program that another one queries asks at its own topic.

## In a program

```js
import { defineReducer } from 'chronolog/reducer'

export default defineReducer({
  initialState: { items: {}, retired: {} },
  commands: {
    // Everybody who may write here
    add: { run: (state, { id, text }, tx) => ({ state: { ...state, items: { ...state.items, [id]: { text, by: tx.author } } } }) },
    // Only who may also bind here. The log asks, before the program runs
    retire: { needs: 'bind', run: (state, { id }) => ({ state: { ...state, retired: { ...state.retired, [id]: true } } }) },
    // One's own, or anybody's for who may moderate
    edit: {
      run(state, { id, text }, tx, ctx) {
        const item = state.items[id]
        if (item === undefined) ctx.reject('no_such_item')
        if (item.by !== tx.author) ctx.need('moderate')
        return { state: { ...state, items: { ...state.items, [id]: { ...item, text } } } }
      },
    },
  },
  queries: {
    item: { run: (state, { id }) => state.items[id] ?? null },
  },
})
```

- **`ctx.can(word, { at, who })`** says yes or no. `who` is a principal id, as in `tx.author`, and the author unless you say another.
- **`ctx.need(word, { at, who })`** does nothing where the answer is yes, and refuses the command otherwise. Prefer it to an own code: the refusal says which word is missing and where.
- **`needs`** is the better place where it is known from the command's name alone. Apps and agents can read it beforehand, and no fuel is spent on a command that fails it. It is one word, asked at the
  command's own topic, in addition to `write`. It also holds for commands that other topics send on.
- **In a query nobody is the author.** Say `who`, or `can` is no and `need` is an error (`capability:nobody`).
- **`tx.agent === true`**: the author's account is an agent's. **`tx.confirmed === true`**: more than a sign-in says that the device is its person's ([a device that only signed in](AUTHORITY_MODEL.md#215-a-device-that-only-signed-in)). Both are absent
  otherwise. They say who somebody is, and aren't words.
- **`tx.guest`** is there if somebody writes without being a member, because the log lets `@anyone` or a group of whoever signs in write. They hold what the log gave to everybody.
- **`ctx.inCircle(id, who)`** is for [circles](AUTHORITY_MODEL.md#212-circles).

A program without `defineReducer` says what its commands need in `describe()`:

```js
export default {
  reduce(state, tx, ctx) { /* … */ },
  describe() { return { commands: [{ name: 'retire', needs: 'bind' }] } },
}
```

`describe()` is asked without a state, topics or rights, so what it says is the same everywhere. It has `ctx.config`, which is part of the binding (`describe(state, ctx)`, also of a component of `componentProgram`), so a need can be a word that the config names. It has little time: seconds at most, with what the module does when it is loaded. The program is refused before it is bound with `setReducer` if it names something that is no word. A word that the log
hasn't declared refuses the command (`COMMAND_NEED_UNKNOWN:crm.sales`) until it is. Batch programs, phases and queries have no `needs`.

### In SQL

```sql
SELECT chronolog_can('bind');                        -- the author, here
SELECT chronolog_can('bind', NULL, 'crm');           -- the author, at crm
SELECT chronolog_can('write', owner_id) FROM items;  -- somebody else, here
SELECT chronolog_in_circle(circle) FROM notes;       -- whether the author is in it
```

They stand in policies of tables too:

```js
applyRls(db, { items: { insert: 'NEW.by_actor = actor()', update: "OLD.by_actor = actor() OR chronolog_can('moderate')" } })
```

## In an app

```ts
app.can('write', { at: 'crm' })              // this device, in crm
app.can('bind')                              // this device, on the whole page
app.can('write', { at: 'crm', who: ann.id }) // somebody else: a key or its id, `acct:ann`, an agent, a group
app.rights({ at: 'crm' })                    // all its words there
app.isMember(ann.id)
app.members()                                // everybody, with `capabilities` on the page and `agent`
await app.needOf('crm', 'retire')            // 'bind', or null
```

So a button is of use if both are there:

```ts
const need = await app.needOf('crm', 'retire')
const usable = app.can('write', { at: 'crm' }) && (need === null || app.can(need, { at: 'crm' }))
```

A view (`readView()`) has the same calls, pinned to what it shows. A client in another window or worker knows its own rights everywhere and everybody's on the page. For somebody else at another place `can` throws
`RIGHTS_NOT_HERE`, and `await client.rights({ who, at })` has the answer. Tools for agents (`createScopedApplicationTools`) say with each command what it needs, and offer it also to one who lacks it.

### When something is refused

```ts
const op = await app.write('crm', 'retire', { id: 'a1' })
const said = await op.materialized()
if (said.outcome === 'rejected' && said.lacks) {
  const { word, at, who } = said.lacks      // { word: 'bind', at: 'topic:crm' }
  show(`Missing: "${word}" at ${at}${who ? ` for ${who}` : ''}`, askFor(word, at))
}
```

`said.rejectionCode` is `AUTHORITY_ASK:bind@topic:crm`. Only the log makes this code, never a program, so an app can rely on it. What to do with it:

| | |
|---|---|
| anybody | `const { text, fixes } = await app.why(said)`: the same in a sentence, and the calls that would change it, each with who can make it ([AUTHORITY_MODEL.md](AUTHORITY_MODEL.md) §2.6) |
| a person | say what is missing, and whom to ask: `by` of the first of `fixes` |
| an agent | ask its person to lend the word at that place, and no more than that: `app.lend({ to: agent, may: [lacks.word], at: lacks.at })`. `give` and `lend` take `at` as `lacks` names it (`topic:crm`, `branch:main`) or as a place (`crm`, `/`); a statement written by hand has the place |
| a screen | `app.can(word, { at })` turns true once it was given. Send the command again then |

`lacks.by` is the topic whose program asked (`ctx.need`). Without it the log did: for `write`, or for what the command `needs`. `lacks.who` is there only if the right of somebody else was missing. The same `lacks` is on
late refusals (`revisions`), on errors of reads that a program refused, in `inspect` and in `simulate`, so you can find out before you sign anything.

## Restricting it

Nothing here is needed for a program to work. Each is one line.

| To | Write |
|---|---|
| keep a command to some | `needs: '<word>'` |
| decide by what the command is about | `ctx.need(word)` after looking at it |
| ask for the right at another place, such as the folder that an item goes to | `ctx.need('write', { at: input.to })` |
| keep guests out | `if (tx.guest !== undefined) ctx.reject('guests')` |
| keep agents out, or let only them in | `tx.agent` |
| ask for more than a sign-in | `if (tx.confirmed !== true) ctx.reject('confirm_first')` |
| keep what was given on the page out of a topic | `await app.rule({ at: 'salaries', may: ['*'], ways: ['here', 'above'] })` |
| let only those who may bind give new topics a program | take `introduce` out of the `writer` role (`app.defineWords`) |
| let several decide | a [rule](AUTHORITY_MODEL.md#27-rules) with `agree` |
| freeze it for good | a [rule](AUTHORITY_MODEL.md#27-rules) without ways |

**Below a rule with `here`** only what was given at its place or below it counts, and with `above` what was given higher up with `govern`. In a public domain everybody goes on reading.
`ctx.can('bind', { at: '/' })` is then another question than `ctx.can('bind')`, and a program should mostly ask the second.

### Standard programs

They work with no settings, and whoever may `bind` at the topic stands above their rules, unless a `policy.word` takes the place of `bind` (below). Where a setting takes a word, it is a word of the log, one that it declares, a circle by its id, `agent` or `confirmed`.

| Setting | Of | Says |
|---|---|---|
| `policy: { at }` | the same | where that is asked, if the topic is a part of something larger: `{ at: 'vm/one' }` |
| `policy: { word }` | `accounts`, `sql`, `workflow`, `builders`, `publications`, `release-channel`, `source`, `vfs`, `proc-tree`, `registry` | the word that these ask for **in place of** `bind` ([below](#a-word-in-place-of-bind)) |
| `guests: true` | `builders`, `release-channel`, `workflow`, `private-state`, effects, branches of `source` and `publications` | guests count for what the setting beside it allows. Without it they don't, even if the log lets everybody write |
| `roles: ['crm.sales', 'agent']` | a transition of a `workflow` | who makes it. Without it: whoever writes |
| `write: { mode: 'restricted', keys, words }` | a branch of `publications` | who writes it. Without a policy, or with `mode: 'bind'`: whoever may `bind` |
| `protectedBranches: { main: 'crm.release' }` | `source` | who writes that branch, asked at `branch:main` |
| `allowPublicPush: true` | `source` | opens release refs, the mirror setting, protected branches and those with `mode: 'bind'` to whoever writes. Only a `restricted` branch keeps its rule |
| `permissions: { signal: 'members' }` | a process | `owner`, `writers`, `members`, `binders`, `anyone` or `{ principals }` ([who may use a process](WASI_PROCESSES.md#who-may-use-a-process)) |
| `adds: 'bind'` | `private-state` | who puts in notes without a proof |
| `moderator: 'crm.moderate'` | quotas | who is above them, besides `bind`. Default: `moderate` |

### A word in place of `bind`

```js
config: { policy: { word: 'crm.admin' } }
```

With it, `bind` alone no longer opens what the program keeps to those who run it, and the word does. It is one word for all of it, asked where the topic is (`policy.at` counts for `vfs`, `proc-tree` and
`registry` alone). It is a word that a command can need: one of the log or one that it declares, no `do:`, circle, `agent` or `confirmed` (`vfs`, `proc-tree` and `registry` ask for it in no command's `needs`, so there it may be one of those too). Where the config says something else, the program refuses every
command. `describe()` names the word, so `needOf` and tools show it. Who may put another program on the topic stays `bind`.

| Program | What asks for the word |
|---|---|
| `accounts` | being above all accounts, `allowNegative`, `grantAllowance`, `reclaimAllowance` |
| `sql` | `migrate`, `setRls`, `setPolicies`, `setConfig`, `exec` with `mode: 'admin'`, resolving another's conflict |
| `workflow` | `configure`, choosing the state that an item is created in, `approve` and `reject` of the built-in definition. A definition keeps the words that it names |
| `builders` | `configure`, `addBuilder`, `removeBuilder`, `fault`, `pardon`, and being a verifier without being listed |
| `publications` | `configureBranch`, `deleteBranch`, `setDefaultBranch`, `setRoute`, `deleteRoute` |
| `release-channel` | `configure` (besides maintainers), `stage`, `approve`, `publishAdvisory`, `yank` |
| `source` | `setDefaultBranch`, `setMirror`, `refs/releases/`, forcing the default branch, being above `protectedBranches` |
| `vfs`, `proc-tree`, `registry` | being above the drive's paths, a process's permissions, and who published a package |

A branch's own write policy stays as it is: `mode: 'bind'`, the default of a shared branch, still means `bind`. To give its writing to the word, list it: `write: { mode: 'restricted', words: ['crm.admin'] }`.
What `release-channel` sends to `source` runs with the author's rights there, so give both topics the same word.

## Errors

| Code | What it means |
|---|---|
| `AUTHORITY_ASK:<word>@<place>` | the right is missing. `lacks` has the parts |
| `capability:unknown` | no word of this log: a role's name, a slip, or not declared yet |
| `capability:place`, `capability:asking` | `at` is no place; the second argument isn't `{ at, who }` |
| `capability:circle` | `inCircle` was asked about something that is no circle's id |
| `capability:nobody` | `need` in a query without `who` |
| `COMMAND_READS_INVALID` | `reads` isn't a list of kinds (small letters, digits, `-`) |
| `COMMAND_NEEDS_INVALID`, `COMMAND_NEED_UNKNOWN:<word>` | the program declares a need that is no word, or one that the log doesn't know |
| `program:reserved_code` | a program rejected with a code that begins with `AUTHORITY_ASK`: use `ctx.need` |
