# Live topics

A topic can run live: its own reducer goes on tick by tick, on inputs that the devices send each other over direct links, and shows the result at once. Nobody signs, publishes, stores or
waits for anything on a tick. It suits what changes many times a second and is worth little afterwards: a game, a simulation, a shared pointer.

```ts
const live = await openLiveTopic<Picture>(app, { topic: 'game', neutral: 0, hz: 35, segment: 525, every: 7, worker: new Worker(url) })
const out = await live.step(readInput())   // as often as the page draws; null when nothing was due
if (out !== null) paint(out.picture)
await live.seal()                          // put what there is so far in the log now
```

There is one program and one state. The reducer takes part with a single command (`live-topic.ts` says what it has to do), and that command does the same live and in the log.

## How it goes

- **Inputs travel, states don't.** Each device runs every tick itself. An input that hasn't come yet is taken to be the last one of that seat. If it turns out otherwise, the device goes back to
  a save and runs the ticks since again. It goes back only for an input that differs, and shows nothing of the ticks it repeats.
- **One seat keeps the record** of what each tick ran with. It closes a tick when all seats have spoken or `window` ticks later, and then a missing input is `neutral`. If the keeper falls
  silent, the next seat takes over. Lateness is decided by the record and by no clock, so every device leaves out the same inputs.
- **The log gets a segment at a time**, as one ordinary signed command with the inputs and the digest of the state they lead to. Its reducer runs them again and refuses the command if it comes to
  another digest. A stretch in which nobody did anything waits for the next command.
- **A late device** starts from the topic's state in the log and gets the record since then from the keeper.
  For that the keeper has to go on calling `step`: a page that stops while nothing happens may do so only when nobody else has the topic open.
- **A new input** goes out with the step whose tick takes it, whenever the last frame went; the bound is 18 frames in a second on average, with up to three at once. A tab that ends
  right after it has told the others. An input shows `delay` ticks later: a page that stops while nothing happens goes on until then.
- **Closing right after an input** loses nothing that is sealed: `seal` runs the ticks that this input counts for before they are due. Whoever watches is shown what the log says, even if
  nobody plays any more.
- **A page that is loaded again** goes on where it was. A device that plays keeps the record that the log doesn't have yet beside the log, up to four times a second and only when somebody did something. The run it
  opens next goes on from there, if the log is still where these inputs began. It leaves the record to whoever took it over meanwhile, and keeps it again itself only when nobody does.
- **Nothing runs idle.** No tick is due, no input came: then nothing is computed, saved or sent. Time slept through alone is skipped.

With a `worker` the program and its saves are in another thread, and a step is one message there and one back. The content it reads comes from the page's store, and what is not there from the log's host and peers.

A reducer that declares its commands (`defineReducer`) is driven with `named: true`.

## A process that runs live

What runs between two commands need not be the reducer itself, as long as it comes to the same (`LiveProgram` in `live-topic-program.ts`). A resident process of a `chronolog/proc-tree` topic
is the case this is for. `openLiveProcess` (from `@chronolog/peer-session/kernel`) takes it from its last checkpoint and gives it the steps the reducer would, in the same engine and with the same
metering, but writes nothing down:

```ts
const process = await openLiveProcess({ cas, descriptor, partition, context: {}, inputs })   // what an ordinary step is given
const out = await process.step([{ kind: 'stdin', data: line }])                              // `waitReason: 'quantum'`: call it again with nothing
const save = process.save()                                                                 // only the pages that changed
process.restore(save)
const checkpoint = await process.checkpoint()                                               // what ordinary steps would have come to
```

It refuses what only an ordinary step may do: a process with children or threads, effects outside, and its own end. After a refused or failed step it stands where it stood before. Chronolog OS runs its
games this way (`live-process.ts` there).

## What it doesn't give

- **Nobody signed the inputs.** The log checks that the ticks lead to that state. It doesn't know who pressed what: the keeper signs for all seats, and one that lies can put an input in the log that
  a seat never gave. That seat's device notices and stops following this keeper, but the command stands. Where it matters who did what, use ordinary commands.
- **Before the seal only the devices that play have it.** If none of them opens the topic again, the ticks since the last seal are gone, and so is what was done in the last quarter of a second before all of them ended.
- **Rights are the log's.** Only who holds a seat in the state and may write to the topic is heard, and only over a direct link.
