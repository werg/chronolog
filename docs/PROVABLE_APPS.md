# Apps with proofs

How to write one is in the [README of `@chronolog/ui`](../packages/ui/README.md). This page says what the parts are for, what holds an app to what, and what is trusted.

## 1. The words are the owner's

That the right words stood *somewhere* on the screen says little: a misleading app can ask "Remove 'Old draft'?" beside another card, and delete that one. So the words on whatever sends don't come from the app.

1. **The log's owner writes one function, `means`**: a sentence for each command in each state, or none if it can't be sent then. The owner proves once that the same words always have the same effect (`SameEffect`).
2. **An app puts the command itself in its view.** The page fills the place that sends from `means`, and lets nothing else in it: no pictures, no text out of a style, no other words.
3. **A Guard beside the key checks each act** and lets out at most one command for each press, and only if all of the sentence was read where somebody acted.
4. **A command has in it what somebody saw** (`remove (key) (title)`), and `apply` refuses it if that is no longer so. The Guard sees the state up to the click. What changes afterwards, only the rules can catch.

So a command means what stood there with every app, also with one that proves nothing. What authors prove is what no look at a single press can show: that a way out is always there, that nothing goes out by
itself, that links and pictures give nothing away.

**Why not.** The owner may also write `why`: the reason a command can't be sent, such as "You have 50.00". It is shown, as plain text, only beside a place whose command `means` refuses, so it never lets anything be sent (`World.refusal_refused`). It comes from the same proved program as the sentences, not from the app or its library, and no decision reads it.

**In somebody's language.** The owner may have words in several (`langs`). Which one somebody reads is part of what the Guard knows (`Known.me`, a `Reader`), beside the state. So `SameEffect` is proved for each language, a release's proof holds in all of them, and a spec pins them all with the rules. The page says what its person reads, from the browser or as they picked it, and the Guard picks among the owner's. Neither the app nor its library adds words by that: the page's code could at most ask for another of the owner's languages, and then everything is drawn and stamped anew, and what was read before sends nothing. The Guard says beside each sentence which language it is in, for screen readers. That a translation means the same as the original is not proved: what is proved is that no two effects share the same words in it. An app's own labels are its own in any language, and carry nothing out.

**What became of it.** The Guard writes each command down before it lets it out, with the sentence that was read, the time and the order, and the page shows all of them below the app, with what became of each. So nobody has to take the app's word for it.

- *What is kept, and where.* The words, the time by this device's clock, the command and the answer, on this device alone, by log and by key. It stays when the page is loaded anew. If the browser lets nothing be kept, the page says so, and it lasts until the page is closed.
- *What isn't kept.* Where the entry stands. The log's session is asked for that each time, and it alone says "final". A log without finality never does, and then the page says that it never will. What can't be followed in a log is called answered, and not final.
- *What an app can't do.* It runs in a Worker without an origin, and none of the messages between it and the Guard has anything to do with this. So it can add nothing, leave nothing out and change no order. The tab can read it and has no call that writes. Two pages at once get different places in the order, which doesn't go by the clock.
- *What an app can do.* Draw a text of its own that says "Final", as it can draw any text. Only what stands below the app, outside of its part of the page, is the page's.
- *What it isn't.* A proof for others. A receipt has the id of the entry and of the log, and whoever has the log can look it up. What was sent from another device, or by code that has the key and doesn't go through the Guard, isn't in it.

| Part | Has | Held to it by |
|---|---|---|
| The owner (`Rules` or `Signed`, with `means`) | the state, the commands, their words, and laws over whole histories if wanted | the owner's own proof of `SameEffect` |
| The Guard's Worker, beside the key | `means`, one command for each press, signing and writing, and what was sent | its size; how its answers are put together is a module proved in Rattle (`guard.wasm`) |
| The app's Worker, apart from both and without an origin | the app: model, view, what comes next. It is ended if it hangs | two kernels, against the owner's laws |
| The tab (`web/screen.ts`, `web/seen.ts`) | drawing the libraries' elements, and looking at what was before somebody's eyes | tests in three browsers |

## 2. What the page looks at when somebody acts

- **A hand did it.** Only events that the browser itself says are real count. That the page was touched lately (`userActivation`) is never enough for a command.
- **One press, one command.** A pointer or a key that goes down is a press. So is a click without either, as from a screen reader, and a text that comes without a key, as from dictation.
- **It could be seen.** Each piece of the sentence is looked at in five points: inside the window, not cut off, not covered (also not by what lets clicks through), dark enough on light enough, and at least 10 pixels high.
- **It stood still.** A place whose words or position changed less than 200 ms ago sends nothing. Changes elsewhere don't matter, and neither do dragging and typing.
- **Sheets lie on top of everything** (the browser's top layer), and are the Guard's own.
- **If a library fails, the page goes on without it.** Plain HTML with the same Guard takes its place (`web/fallback.tsx`), so that a broken library never locks anybody in.

## 3. Laws over histories

A `HistoryLaw` speaks of all that an app sends, links to and shows pictures of, from its start on. `Ui/Axioms.lean` has some to put together:

| Law | What it says |
|---|---|
| `exitLiveness`, `unconditionalExit` | From every screen that can be reached, the way out can be pressed |
| `noHiddenTerms` | What costs or binds somebody says so in its sentence |
| `antiDarkPatternParity` | A screen that offers the risky thing offers the way back too |
| `boundedLinksAndMedia`, `twoRunNonInterference` | Two runs that differ only in something secret ask for the same links and pictures |
| `noDisputedOutbound` | Nothing goes out while the log is in dispute |
| `conjoin` | Several laws at once |

**Apps made of apps keep what was proved of them.** `App.together` puts an app over a ledger, one over a topic and the owner's acts on one page. `App.many` makes of an app over one ledger the same over any number (`Signed.many`),
which needn't be known when it is written: each command stands under the name of the one that it is for, and is signed for that one alone. What goes out for a part is just what that app would send by itself
(`App.Part.run`), so every theorem about what it sends holds there without being proved anew.

No axioms count but Lean's three (`propext`, `Classical.choice`, `Quot.sound`).

## 4. Letting an app in

A **spec** is what somebody asks of an app: a theorem by its name and statement, and pins of all that its words rest on, among them the rules, `means`, the library and the Guard's functions. A **release** is the export of the app
with its proof. What a log takes is decided by two checks, each a derivation that every device can repeat, and both have to say yes:

1. `lean-program.wasm` compares every pin and the statement, and nanoda checks the proofs.
2. `lean-second.wasm` has con-ron check the same proofs. The two kernels share no code.

What comes out is the program as the kernel read it. Whatever is missing, differs or isn't proved is an error, and then no code comes out.

- **A new version waits** until an administrator lets it in. The sheet has its number to compare with whoever made it, and says if the words of a command change.
- **Another app for the same log** can be offered by whoever may write, and needs nobody's leave. The device of whoever picks it checks it against the log's spec and against that person's own laws, and runs it with the same Guard.
  Other devices do nothing for it. Several specs need no merging: each has to pass over the same bytes.
- **Code that isn't written in Lean** can ask for a command too (`app.propose`). Then the Guard's sheet says what it is, and nothing goes out without it.

## 5. What is trusted

| For what a command means | And for laws over histories |
|---|---|
| the browser and the device, ML-DSA and SHA-256 | that not both kernels take the same wrong proof |
| the Guard's Worker, and `translate.ts`, which runs `means` in JavaScript | `translate.ts`, which runs the app |
| the page's own code (`screen.ts`, `seen.ts`, `sent.ts`) and the libraries' builds, also for what it shows of what was sent | `lean-program.wasm`, for what is asked |
| that whoever brought the page brought this code | |

**What no page can promise:** what another person's device signs without a page. For their entries the topic's rules hold, not an app's laws. And `SameEffect` says that the same words do the same, not that they are good words. That is for people
to read: `means` is short, and it is the owner's.

## 6. Checks

`tools/build-ui-lean.ts --check` builds the library and its apps, proves all of it, has both kernels take the releases, and compares every file with `packages/ui/fixtures`, which the suites run on. CI does so when something of it changes. The
[package's test](../tools/lib/ui-package.ts) starts from the packed files in an empty folder: it checks a release, builds a page, and builds and proves an app that somebody could have written.
