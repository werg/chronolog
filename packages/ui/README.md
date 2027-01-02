# `@chronolog/ui`

Apps over a log, written and proved in Lean, with the elements of Material UI and Radix UI. The owner of a log says once, in words, what each command means. A Guard beside the device's key lets a command
through only if just these words stood where somebody acted. That holds for every app, proved or not. What an author proves is what their app does over time. What all this trusts, and what
it doesn't promise, is in [PROVABLE_APPS.md](https://github.com/werg/chronolog/blob/main/docs/PROVABLE_APPS.md).

Every sentence and every byte to sign is worked out twice, with the shortcuts of `src/translate.ts` and without them, and nothing goes out where the two differ. Below each app a page shows what is proved of what runs there and what is left to trust (`src/proofs.ts`). That is worked out from the parts that run: a theorem is named only if this very release was shown to keep the law that the page asks for now, and a world tells of its own programs in `World.proofs`.

## An app of your own

It needs Node 24.5 and Lean by [elan](https://github.com/leanprover/elan).

```sh
npm install @chronolog/ui @chronolog/peer-session
mkdir app && cd app && cp ../node_modules/@chronolog/ui/lean/lean-toolchain .
```

`app/lakefile.toml`:

```toml
name = "app"
defaultTargets = ["Mine"]

[[require]]
name = "ui"
path = "../node_modules/@chronolog/ui/lean"

[[lean_lib]]
name = "Mine"
```

`app/Mine.lean` can begin as a copy of `lean/Stars.lean` of this package, the smallest app, with `Mine` for `Stars`. Then, in `app`:

```sh
npx chronolog-ui try Mine             # two people's screens side by side, proved or not. Open the address that it says
npx chronolog-ui spec Mine            # what a log asks of each release: the owner makes it, whenever the rules, the promise or the libraries change
npx chronolog-ui release Mine         # the app with its proof, held to that spec
npx chronolog-ui all Mine Other       # both of these, for several apps
npx chronolog-ui page Mine <folder>   # a page for Tendriller: the rules, the spec and the release, and no code
```

The files are in `out/`. The first of these commands builds the Lean library, which takes a minute or two.

## A module

A module `Board` has these names:

| Name | What it is | Whose it is |
|---|---|---|
| `Board.rules` | `Rules`: the state, the commands, what they do (`apply`), what they mean (`means`) and, if wanted, why one can't be sent (`why`), and in which languages (`langs`). Or `Signed`: `means`, and which bytes a command is, for a program of another kind. Or `Together`: one of each, and `Acts`, what an owner does to the log itself | the log's owner's |
| `Board.same_effect` | The proof of `rules.SameEffect`: the same words always do the same. `spec` doesn't go on without it | the log's owner's |
| `Board.promise` | A law over everything that an app sends, links to and shows pictures of, from its start on (`HistoryLaw`) | the log's owner's |
| `Board.app` | The model, the view, and what comes of each event | the author's, new in each release |
| `Board.keeps` | The proof of `app.KeepsHistory promise` | the author's, new in each release |

An app over a topic gets its owner's acts (people and roles, invitations, new versions) under it so, as `Tasks.lean` does with `Board`:

```lean
def rules : Together := Owner.beside Board.rules
theorem same_effect : rules.SameEffect := Owner.beside_same_effect Board.same_effect
def app : App rules := Owner.under Board.app
def promise : HistoryLaw rules := quiet rules
theorem keeps : app.KeepsHistory promise := (Owner.under_silent Board.silent).keeps
```

Only an administrator sees them. `Owner.under_did` says that nothing of that part writes to the topic. For `Together`, `App.together` makes one app of three, and what is proved of each holds for the whole
(`App.together_did`, `App.together_ledger`, `App.Quiet.together`).

An app over a `Signed` is also one over any number of them, such as all ledgers that somebody has. The page names them, and `several` (`@chronolog/ui/device`) says where each is:

```lean
def rules : Signed := Pay.rules.many
theorem same_effect : rules.SameEffect := Signed.many_same_effect plain Pay.same_effect
def app : App rules := Pay.app.many
theorem keeps : app.KeepsHistory (quiet rules) := (App.Quiet.many Pay.silent).keeps
```

`plain` says that all commands stand on a button or on a sheet, since the name of the one that a command is for has to be read with it. By `App.many_part`, what is proved of all that `Pay` sends holds for each of them.

State and commands are plain data: structures, inductive types, lists, options, numbers, texts and bytes, without functions or proofs in them.

`means` gives a `Sentence`, or nothing if the command can't be sent now. Its `kind` says where it may stand:

| Kind | Where | What has to be read there |
|---|---|---|
| `action` | A button, or what is dragged and where to | The title |
| `input` | A control that sends what is set | Its label and what it is set to |
| `form` | A form | The title, each field with what is in it, and the button |
| `sheet` | The Guard's own sheet, over the page | All of it. An app asks for it from any button (`sendSheet`), and the Guard puts it up by itself for what the owner wants there |

Where `means` has nothing, `why` may say the reason, such as "You have 50.00":

```lean
  why s me c := if s.balance me.who < c.amount then some ("You have " ++ shown (s.balance me.who)) else none
```

The Guard works it out as it does a sentence, and the page puts it beside the button that can't be pressed, as plain text that is also the button's description for screen readers. Without `why` nothing is said.
A reason lets nobody send: it is shown only for a command that `means` refuses (`World.refusal_refused`, which holds for all rules). That the log refuses such a command too is for the owner to prove, as `Board.why_refused` does.
It is for what is pressed (`send`, `sendForm`, `sendSheet`). What somebody sets, types or drags there is no command for beforehand.

### In several languages

`me` is a `Reader`: who reads it (`me.who`) and in which language (`me.lang`). An owner who has words in several says which ones, the first for whoever reads none of them, and picks the words by `me.lang`:

```lean
def words (lang : String) : Words := if lang = "de" then german else english
def rules : Rules where
  means s me := means (words me.lang) s me.who
  why s me := why (words me.lang) s me.who
  langs := ["en", "de"]
  …
```

`SameEffect` asks of each language by itself that the same words do the same, so one proof holds for all of them. `Board.lean` proves it for any words, and needs of a language only that no two lanes are called the same.
Without `langs` all is in English, and an owner whose words are in another language alone names that one. Use the tags that browsers use, such as `de` or `pt-BR`.

- **Who picks.** The page sends what the browser says that somebody reads, or what they picked below the app (there is a field if there are several). The Guard takes the best that the owner has (`langFor`). An app is only told, in `k.me.lang`.
- **What is read is what is sent.** The language is part of what the Guard knew as it drew. Once it is another one, a press on what stood there before sends nothing (`changed`), on the Guard's own sheet too.
- **Screen readers.** The Guard marks each sentence and reason with its language (`World.lang`). A sentence can't say of itself which one it is in, so that can't be wrong but by `langs`.
- **Apps.** An app has its own labels by `k.me.lang`, and it should take what its fields and places are called from the owner's words, as `Board.app` does: a form is sent only if its fields are called what the sentence calls them.
- **`Together`.** Each part has its own languages. One that lacks somebody's says what it says in its own first one, and is marked so: under a German board the owner's acts are in English. The page's own few texts (Cancel, the folds below, what became of something) are in English too.

### What became of it

Below the app stands what became of the last thing that somebody sent, and in a fold all that they sent from this device, the newest first: each in the words that the Guard had on it as it let it out (title, fields, button, language), with its time and the id of its entry in the log.
Each can be copied or saved as a receipt. An app has nothing to do for it, and no say in it. It is there for every command of every app, also where the app itself can't be loaded.

| Word | What it says |
|---|---|
| Pending | It is on its way, or this device doesn't know yet what comes of it |
| Provisional | The program took it. Until it is final that can still change |
| Taken, not final | The same in a log that names nobody who makes anything final. It never will be |
| Final | Taken, and the log's own finality says that it stays so |
| Refused | The program or the log didn't take it, and why, in the log's own words. If `why` has just these in one of the owner's languages, they stand there in the reader's. "Refused, not final" can still change |
| Not sent | It came to no entry in the log, and why |
| Answered | It went where this page can't follow it, such as what an owner does to the page itself. It is never called final |
| Unknown | The page was closed before there was an answer, and here is no entry of it, or the log went on before it was decided |

What becomes of an entry isn't kept: the log's session says it each time (`operations.subscribe`, which goes by `factStatus`). A `World` of your own gives `follow` for that. If it writes each command under the `id` that `send` is given, as the `operationId`,
`followEntry(app, topic, id, tell)` is all of it. Without `follow` a page says "Answered", and nothing of it is ever called final.

`provedApp(source, world, { kept })` says where it is kept. Without that it is in the browser's own database (`keptHere`), by log and key; `keptInProfile(id)` has it with the rest of a profile, and `wipeBrowserProfile(id)` deletes it. Other devices of the same person have their own.

A name in a sentence says who gave it (`NameSource`), since anybody can call themselves "Ada". A command also has in it what somebody saw (`remove (key) (title)`), and `apply` refuses it if that is no longer so.

## Views

JSX, as in React, with the properties that the libraries have. `{.each xs key f}`, `{.when b x}` and `match` stand where JavaScript has `map`, `&&` and `? :`.

```lean
<Button variant="contained" send={Command.mk m.chosen} after={.cleared}>{words m.chosen}</Button>
```

`onClick`, `onChange` and the like make an event for the app's own `next`. `send`, `sendForm` and `sendSheet` hand a command to the Guard, and the words on such a button are the owner's, whatever the app
writes there. `<Img cas={hash} alt="…"/>` shows public content of the log; no other address is ever asked for a picture. `Gallery.lean` has nearly every element.

What there is stands in `Ui/elements.json` and `Ui/radix.json`, made of the types of the installed libraries. The libraries themselves are trusted. What they may be given isn't: no `dangerouslySetInnerHTML`, no
functions, no addresses.

Lean's `String.toNat?`, `String.contains` and a few others can't be computed on a device. The command `take` says so.

## On a log

```ts
import { bindReleases, release } from '@chronolog/ui/release'
import { bindRules } from '@chronolog/ui/bind'
import { checkers } from '@chronolog/ui/lean'
import { makeApp } from '@chronolog/ui/app'

await bindRules(app, 'board', makeApp(program, 'Board').reducer)   // once, for an app with `Rules`
await bindReleases(app, 'releases', await checkers(), spec)        // once
await release(app, 'releases', id, file)                           // each version, by whoever may `bind`
```

Two kernels that share no code have to take the proofs, on the log as on this computer: nanoda in `lean-program.wasm` and con-ron in `lean-second.wasm`.

An app needn't be the log's own. Whoever may write offers another one over the same rules (`offer`), and a page lists it. `chosen` has the device of whoever picks it check it, and runs it with the same Guard. It
holds the app to as many specs as the device has: the log's, and one for each law that its user asks for beside it. Such a law is a theorem of the app's module: `chronolog-ui spec Mine always_can_stop` makes its
spec, and `chronolog-ui release Mine always_can_stop` a release that has both proofs.

## Over something else than a topic

An app whose commands are signed bytes for another program (`Signed`), such as a ledger's, needs to be told what it is tried over. Such a project has a script of its own that calls the same commands:

```ts
import { main } from '@chronolog/ui/cli'

await main({ over: async module => ({ … }), page: module => ({ … }), beside: async () => ({ … }) })
```

`over` is what `try` runs such an app over, `page` what a page's configuration says of it, and `beside` what Tendriller is to have beside this package (`chronolog-ui tendriller <folder>`).

## In the source tree

`pnpm tsx tools/build-ui-lean.ts --check` builds the library and the apps in `lean`, proves all of it and compares it with `fixtures`; `--update` writes them anew. The tests in browsers are in `test`:
`pnpm tsx packages/ui/test/board.ts chromium`, or `firefox` or `webkit`. `a11y.ts` goes through all of it with axe-core, by keyboard, as a screen reader presses, and on narrow screens.
