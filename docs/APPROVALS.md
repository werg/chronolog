# Approvals

Some changes should not rest on a page's word: a merge into the code everybody runs, a release, another program for a ledger. A log can say that these take an **approval**. The owner gives it with a passkey, in a window that belongs to nobody's page.
The entry itself carries the approval, signed by the passkey's key. Every device checks it like any other signature. No service says that somebody agreed.

## What a log asks for

Ordinary rules of the log's authority ([authority model](AUTHORITY_MODEL.md#27-rules)), which `app.askFirst(places, ask)` writes:

```js
await app.askFirst(['branch main', 'source'], {   // what is guarded
  origin: 'https://home.example',                 // the page that may ask
})
```

| Guarded | What then takes an approval |
|---|---|
| a topic, `source` | another program for the topic (or for the template it is made from, `account/*`), another release line for it, another log behind a name its domain goes by ([other logs](SHOWN.md)), withdrawing an entry of its domain, and what its program says takes one |
| a branch, `branch main` | publishing on it or taking its release back, and who gets which branch |
| any | the rules themselves |

- `source` asks for an approval for every change of the default branch, and `publications` for publishing on it. A program of your own reads `tx.approved`: true or false where a rule about `bind`, `rebind` or `write` on the way to its topic asks for an approval, absent where none does. It is true only if all of these rules are met. A rule about `write` is the program's to enforce: the log takes the entry, and the program refuses it where `tx.approved` is false.
- **Setting it** takes `govern`, and there has to be a passkey of the owner that signs here. `askFirst` lets that key in, so it can do what it approves. Changing it, or ending it (`askFirst(places, null)`), takes an approval.
- **What it writes:** at each place a rule about `bind`, `release`, `sources` and `withdraw`, which is met `together`, by one of the owner's passkeys, `from` that page. Each passkey is a way of its own. Beside them stand rules at `/` about `route` or `sources`. For anything else, write such a rule yourself:
  `app.rule({ at: 'ledger', may: ['govern'], ways: [agree({ of: 'pid:<the passkey>', need: 1, keys: ['passkey'], together: true, from: origin })] })`, with one such way for each passkey.
  Without `above` among the ways it binds whoever governs the page too.
- **Upgrades still arrive.** What the release line of a topic brings (`follows`, [releases](SHOWN.md)) needs no approval. Following another line does, and so does putting another log behind its name (`setSource`).
- **In a log that a group has**, `by` names whose approval counts, a key of each. As many of the group's `signers` as a step takes can agree in its place, by a proposal and without a window. So they can put
  another approver in the place of one who is gone.

- **`need: 2`** is for whoever doesn't want to rely on the window alone: see [two keys](#two-keys).
- **A lost passkey** is replaced in the window, with the recovery code or another passkey ([a second way in](#a-second-way-in)). `askFirst` with the same lets the new one in.

## What counts as an approval

An entry whose part `approved` names its commands and statements and the page that asked ([format](ENTRY_FORMAT.md)), and whose author is an approver: a passkey among the owner's proofs, or a key in `by`. The page has to be the one that the rule names (`from`). A key that only a sign-in service let in doesn't count until somebody confirmed it.
The window writes that origin as the browser told it, so a page can't pass for another.

It counts for what it names, once. A merge names the commit that is there, the one that comes, and the entry that put the first one there. So an approval from before main went away and came back is refused (`source:review_changed`). A release names the
release it replaces (`AUTHORITY_RELEASE_STALE`).

## Two keys

With `need: 2` an approval takes two of the owner's keys. Beside the first rule stands one for each passkey, which that passkey alone doesn't meet: it takes a device that signs for the log, or another passkey. All of them have to be met. The passkey approves in the window, and a second key signs along the same entry (`with`, [format](ENTRY_FORMAT.md)):

- **A device that signs for the log.** The page's session does it by itself, so nobody clicks more than before. Only a step lets such a device in ([authority model](AUTHORITY_MODEL.md)): one that merely signed in, or that an administrator let in, doesn't count.
- **Or a second passkey, in a window at another host.** `alsoApproved(first, other.second(publicKey))` puts them together. The second window shows what the first one signed, from its bytes, and signs just that.

```js
const first = openApproval({ url: 'https://approve.example/', object })
// In a click of its own, since a browser opens one window for each
const other = openApproval({ url: 'https://approve.elsewhere.example/', object })
await app.publishRelease({ ...release, approved: alsoApproved(first, other.second(secondKey)) })
```

**Why no window gets both.** A passkey works only at the address where it was made, so a second one made at another host never answers in the first window. A device's key never goes into any window. Each of the two signs the entry's id, which stands
for all it says. So a window that shows one thing and signs another gets a signature that the second key never confirms, and nothing comes into the log.

- **Make the second passkey at the other host,** and not in the first window. The log can't see where one was made: whoever makes both in one window has one lock with two keys in it.
- **A device protects as far as its program does.** If one host serves the page and the window, it could change both. Then take the second passkey elsewhere, or a device whose program comes from another place, such as a command-line program.
- If you lose one of the two, a step replaces it. The rule itself changes only with both.
- A group counts by people instead, with a rule of its own (`agree`, [authority model](AUTHORITY_MODEL.md#29-several-agree-and-changes-that-wait)).

## Asking

```js
import { openApproval } from '@chronolog/peer-session/approval'

button.onclick = async () => {
  // In the click itself: a browser opens a window only there
  const approved = openApproval({ url: 'https://approve.example/', object: what => app.approvalObject(what) })
  await app.publishRelease({ ...release, approved })
}
```

`confirmDevice`, `letSign` and `removeDevice` take the window as `with` or in `proofs`. `submit`, `publishRelease`, `unpublishRelease`, `setRoute`, `bindTopic`, `rebindTopic`, `setSource`, `voice` and `stop` take `approved`, and `askFirst`, `rule` and `endRule` in their options. It works from a page whose session runs in a Worker too.

- `removeDevice(device, { approved })` locks a lost device out ([shown rows](SHOWN.md) §1). It asks for two entries under one yes: a vote that names the device, and the device that comes in for it, and what the passkey says
  of who signs for the log. The window shows both as one thing, "Lock out this device, everywhere, now?", with the devices' numbers
  and, as the page's word, what the log calls them (`object` gets `{ name }`). What the vote doesn't name counts nowhere by it.
- `object` hands over bytes the window wants to look at. `app.approvalObject` has what the log has. Git objects and published files are the page's to find.
- `writes: 2` asks for two writes in one window with one yes, such as a merge and the release made from it.
  A single call that makes several entries counts as one write: it marks each but the last with `more` in its `ApprovalAsk`.
- `request(kind, of)` asks for what a host added (`kinds`).
- `key(creator)` gives the key (`{ id, publicKey }`) that approves in the log that this device begins or that one began, once somebody used their passkey for it. Name it when you make the log (`signers: { proofs: { [id]: 'passkey' } }`).
  In a log without a passkey `changeSigners` adds it, which takes the days that one key alone takes: else whoever has a device could add their own.
- It rejects with an `ApprovalError`: `blocked` (no window opened), `declined` (they said no, or closed it), `unknown` (the window can't show what this does), `failed`.
- The session checks each signature before the entry goes anywhere. A window that signed something else than it was asked gets `APPROVAL_INVALID`, and nothing is written.
- For tests, `testApprovalWindow({ origin, object, readers })` (`@chronolog/peer-session/testing`) is the window without a browser: it says yes to what it can show, and keeps what that was in `shown`.
  `approvedBy(identity, origin)` agrees to everything as that key.
- Such a write is signed for the log as it is. If it comes too late to stand, it isn't written again by itself. Ask again.

## The window

```js
import { serveApprovals } from '@chronolog/peer-session/approval-window'

serveApprovals({ root: document.querySelector('main'), passkey: { rpId: location.hostname, name: 'Home' } })
```

Give it an **origin of its own**, with nothing else on it that others can change, and these headers: `Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; frame-ancestors 'none'`. Pages that ask must keep their opener:
`Cross-Origin-Opener-Policy` is absent or `same-origin-allow-popups` there, and absent on the window.

- **What stands there comes from what it signs.** A merge names two commits. The window gets their directories and files from the page and checks each against its hash, then compares them itself. All changed files are listed and each opens, however many there are.
- **What others wrote stands as theirs**, with characters shown that would hide something: the commit's message, its author's name.
- **A device to confirm** ([authority](AUTHORITY_MODEL.md) §2.15) is shown with the four digits that it shows itself, if it is there. The window works them out with that device. The page only passes the messages on (`app.approvalObject`), and
  has one guess in 10,000. On the new device itself there is nothing to compare, and the window says so.
- **What it can't show, it doesn't sign.** An unknown field, a second command beside the first or a missing directory: there is no button.
- Its key comes out of the passkey for one yes, signs that, and is wiped. It is another key for the logs of each device that began one. No page gets it.
- The button works after a moment in front, so a double click on the page agrees to nothing.

A host adds other requests as `kinds`, and what its own programs do as `readers`, a function for each kind of write. It gets the entry and returns what to show, null for a write that isn't its own, or throws `NotShown`.
What the page says stands in a log is only its word. `checkedRows(shown, log, domain)` takes what `app.show(domain, rows)` gave the page and returns the rows, if the signers of that log vouch for them ([rows of a log](SHOWN.md)).

## A second way in

Whoever loses their only passkey loses what it opens. So the window makes a second passkey, or a recovery code to write down, and puts their keys into whatever says who somebody is: an account of a
ledger, and the log's own step of who signs. One visit does all of it, with one yes. It works for every kind that has `ways`.

```js
// What they came for, then the offer. `parts`: all that one yes is for
const { first, parts } = await openApproval({ url }).request('ways', {
  act: 'add',
  first: { kind: 'transaction', of: payment },
  parts: [{ kind: 'account', creator: ledgerCreator, of: account }, { kind: 'entry', creator, of: { log, step, proofs, helpers, waitMs } }],
})
```

| `act` | Who says it | What comes of it |
|---|---|---|
| `add` | a passkey that is there | a second passkey, a recovery code, or both |
| `recover` | the code, typed into the window | a new passkey after the wait. With a passkey that they still have as well, at once. In a log all other passkeys count no more |
| `stop` | any passkey that is there | the recovery that waits is over |

- **It prompts and never blocks.** `first` is approved before the offer, and its answer comes back whatever they choose then, also if they close the window. `parts` is null for "Not now". Without `first`, a no rejects as `declined`.
  `first` can't be a kind that signs in several steps, such as `entry`. If the passkey says that no copy of it is kept elsewhere (`synced`), the window asks more strongly.
- **A new key has worked before anything relies on it.** The second passkey is used once after it was made, and can't be where the first one is. The code is typed in again from the paper. Both sign what lets them in.
- **A recovery code** has 32 characters in eight groups, without any two that look alike: 128 bits by chance, and 18 that catch a mistake in writing. It is shown once and kept nowhere, and becomes keys just as a passkey does.
- **While a recovery waits,** the window says from which date the new passkey counts, and that any of the passkeys can stop it.

**For the log itself** the kind is `entry`, and `of` is what `whoSigns()` says: `{ log, step, proofs, helpers, waitMs }`, or `{ log, ask }` for `stop` (`signersWaiting()`). The answer is `{ entries, ask }`, finished and signed. Hand them in as they are, then let this device
say its word. Two of the owner's three keys make the step at once:

```js
await service.submitEntries(log, { domain: 'authority', items: entries })
await app.sync()
await app.answerSigners(ask)   // after `add`. After `stop` with { no: true }, which takes a device as well
```

**A host's own kind** has `ways` beside `show`. It gets `{ act, held, made, of, origin, object, now }`, where `held` and `made` name the keys by `passkey` and `code`, each `{ id, publicKey }`. It returns `{ shown, others, waitMs, yes }`. It writes the change itself, with the keys that it
was given. `yes({ held, made })` gets their signing seeds and returns what the page gets. **Everybody else who counts afterwards has to be in `others`,** by id: the window shows each, and can't know of one that a kind leaves out.

**What a page can't do:**

- **Get the code, or a key.** It hears nothing until the end, and then only what the kinds signed.
- **Name a key of its own.** The window takes no new key from a page. One that the page says was there before stands on the screen, with a warning if this window has never seen it. An ordinary approval that changes the log's `proofs`, or says yes to one that does, is refused, whoever asks.
- **Begin a recovery.** That takes the code, and the passkey it brings is made in front of the person. A page that is asked to hand in a recovery can still keep it back, so look at the log afterwards.

**To lock it further:**

- No paper: don't make a code. Then nobody gets in without a passkey.
- A longer wait, or nobody who counts the days (`by: []`). In a log one key alone then waits for ever, and a recovery takes two keys.
- Another person in place of the paper: `helpers` of the log or the account. A new code takes the place of the log's helpers.

## What this doesn't protect from

- **Whoever serves the window can serve a false one.** It could show one thing and sign another. If you don't want to rely on one host, ask for [two keys](#two-keys). Several people
  can also agree, by a rule with `agree` about `bind` and `govern`: one proposes it, and the others say `voice(id, 'yes', { approved })`. There a passkey and a device of one account count as one.
- **Files in Git are named by SHA-1.** Somebody who can write into a repository and make two files with one hash could show the harmless one. Nobody has done that to a chosen file, but pairs made on purpose exist.
- **Whoever finds the code can ask for a passkey of theirs.** They have to wait, and you have to notice. An app should show a recovery that waits wherever its person is. After you stopped one, add a new code.
- **The window knows keys by their numbers only.** When it shows a device's key, compare it with the one that device shows.
- **A device of the owner can do all that the rule doesn't name.** Guard what matters by name.
