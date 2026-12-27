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
- **Nothing runs idle.** No tick is due, no input came: then nothing is computed, saved or sent. Time slept through alone is skipped.

With a `worker` the program and its saves are in another thread, and a step is one message there and one back.

## What it doesn't give

- **Nobody signed the inputs.** The log checks that the ticks lead to that state. It doesn't know who pressed what: the keeper signs for all seats, and one that lies can put an input in the log that
  a seat never gave. That seat's device notices and stops following this keeper, but the command stands. Where it matters who did what, use ordinary commands.
- **Nothing before the seal is kept.** If all devices close before it, the ticks since the last one are gone.
- **Rights are the log's.** Only who holds a seat in the state and may write to the topic is heard, and only over a direct link.
