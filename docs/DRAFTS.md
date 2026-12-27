# Drafts

A **draft** is a write that is still open: what somebody types, drags or draws, before it is finished. The others see at once what it will come to. When it ends, it is one entry of the log.

```ts
const draft = app.draft({ updates: [{ topic: 'notes', command: 'edit', input: { text: 'h' } }] })
await draft.amend({ updates: [{ topic: 'notes', command: 'edit', input: { text: 'hello' } }] })   // instead of what it said before
const op = await draft.end()   // one entry, as from `app.submit`

app.drafts.onChange(async () => {
  show(await app.drafts.query('notes'), await app.drafts.list())               // the state with everybody's drafts in it
})
```

A program needs nothing for this. It runs for a draft as it runs for the entry.

| | |
| --- | --- |
| `draft.amend({ updates })` | Says this instead. `false`: it had ended, so open another. `expects` and `content` are as for `submit`. |
| `draft.end()` | Signs it now, where something is finished: Enter, a click elsewhere. Gives the operation. |
| `draft.drop()` | Takes it back. Nothing is written. |
| `draft.ended` | The operation that it became, whoever ended it, or `null` if it was dropped. |
| `app.drafts.list()` | Everybody's open drafts, the oldest first, and whether each is `accepted`, or the `code` it is refused for. |
| `app.drafts.query(topic, input)`, `.topic(name)` | As `app.query` and `app.topic`, of the state as it will be once they are written. A refused one isn't in it. |

A page whose session lives in a worker has the same `draft` and `drafts` (`connectLogApplication`).

## When it goes out and when it ends

Chronolog decides both. The first version goes out at once. Later ones go out at most every 40 ms, and only the newest. If nobody else is there, nothing is sent. Whoever comes later is shown what is open.

A draft ends by itself 1.5 s after its last change, and at the latest 5 s after its first. So a burst of keystrokes is one entry, and a long text is one every few seconds. An application calls `end()` only to be earlier.

Half of some things means nothing, such as a shape that is being dragged. `app.draft({ updates, untilEnd: true })` is written by `end()` and by nothing else, however long it is open. If its tab or session goes before, it is dropped.

`submit` stays what it is: a write that is finished goes out as an entry at once. A draft is for what goes on changing. Anything with an effect elsewhere, such as a run that takes long, isn't one.

## What it is

An entry before its signature: its author, commands, request and author's clock. It travels as a [signal](../packages/peer-session/README.md) that its author signed, sealed for those who read its domain. So nobody can show a draft in another's name, and nobody else reads a private one. One for a private domain that wasn't sealed for its readers is dropped.

Each device runs it with its author's rights on the state that it has, after the entries and in the order of the authors' clocks. The entry has the same request and the same clock, so what ran for the draft isn't run again for the entry if nothing it read has changed. `config.clockBehindMs` of a topic says how old the clock of a write may be, as for `simulate`.

A draft binds nobody. No vote, claim, checkpoint or state root rests on one, and `query` doesn't show it.

- **Its author goes away.** Others stop showing it after 8 s without a word. The author's device keeps its newest version, and its next session writes it, under the same request. If it was written already, that is the same operation and not a second one. A session that is closed writes what is open.
- **It is larger than a signal may be** (60 kB): the others don't see it early, and get the entry.
