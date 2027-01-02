# The signed entry (0.4.0)

The hashes, ids, seals and bytes below are in `packages/kernel/src/entry.ts` (votes in `vote.ts`, what a program's domain reads of an entry in
`log-entry.ts`), with vectors in `packages/kernel/vectors/entry-v2.json`. `entry-seals-v2.json` beside it has what a proof of one step is shown of an entry:
some parts with their way to the root, head, seal and key, right ones and wrong ones. It replaces
the signed forms a log held before: the fact, the batch proof, the envelope with its outer signature, the anchor statement and the checkpoint
claim. There is one entry, one way to sign it and one id.

## 1. An entry

```
entry = [ head, seed, parts, seal ]
head  = [ 2, log, domain, by, at ]
parts = [ [ name, value … ] … ]
seal  = [ signatures ]                                 or [ signatures, count, index, path ] for one of several signed together
```

Everything is canonical kernel CBOR. Hashes, ids and salts are 32 bytes, never hex text.

| In the head | |
|---|---|
| `2` | The format. It fixes the names of the parts (below) |
| `log`, `domain` | Where it belongs. The label (public, or which group) follows from the domain's record, so the entry has none |
| `by` | The author's id (section 4) |
| `at` | The author's date in ms, always set. `null` only outside, where the author is hidden (section 5) |

**The head has nothing else,** so nothing else shows with every part that is shown. All the rest is a part.

In particular it doesn't say how often the log has changed who decides or orders (its steps): an entry stays good after each of them, and at most gets a new place.

| Part | Holds | Where |
|---|---|---|
| `request` | The request's id, 1 to 128 characters, and its end if it may count only once (section 3). **In every entry an author signs.** Whoever signs a request again keeps it | everywhere |
| `do/0`, `do/1` … | topic, command, input, and a fuel limit if there is one | domains with programs |
| `say/0` … | relation and its values, as CBOR and no longer as hex text | the authority; elsewhere only `source` (section 12) |
| `shown/0` … | rows of another log's state, whose word that is, and their proof ([Going by another log](SHOWN.md)). At most 16, and 384 KiB together | domains with programs |
| `note/0` … | what isn't asked but shown with it: a claim, how much computing its author expects (`runs`), a sign-in, a guest's name, a picture, the powers it goes `by` (§12) | everywhere |
| `expects` | topic and last write, for each topic whose state the author relies on | domains with programs |
| `content` | ids of the content its programs may read | everywhere |
| `approved` | the leaf (section 2) of each `do/n` and `say/n`, and of a vote's `root` and `out`, in their order: the author was shown these and agreed to them. Then, as text, the origin of the page that asked, if one did | domains whose program asks for it |
| `with` | ids of those who sign along, ascending | section 3 |
| `signers` | ids of those beside the author whose signatures stand in a command for its program to check, ascending, each once, at most 512 | domains with a batch program, section 4 |
| `entry` | a whole entry: taken over from another log of the family, or the one inside a hidden author's | |
| `family` | the family's root log: the entry may be taken over into its other logs | public domains |
| `after` | the id of the same author's entry before it, sections 3 and 6 | everywhere, required in chained domains |
| `clock` | what the author's clock said when the programs ran for them, where that was before the entry's date. Programs read it as `tx.clockMs`, and no rule goes by it. Earlier than the date, and by no more than the bindings of the topics it writes allow (`config.clockBehindMs`, else `CLOCK_BEHIND`). A topic whose binding says nothing of it is given the date | with commands |
| `under`, `list/0` …, `also`, `closed`, `root`, `out`, `seen`, `came`, `signs`, `place/0` …, `agree/0` … | section 11 | votes |

**Approval.** A program can say that its commands count only where their author was asked, as a ledger does for whatever spends: a batch program in its `about`, and for any other topic the binding's `config: { approves: true }`. That holds for what another topic's program sends there too (`applies`). An entry without
`approved` is refused there with `ENTRY_NEEDS_APPROVAL:<topic>`, at its place, before the program runs and without a fee. The part comes from the app that holds the author's key, after
it asked them. A page in that app can't get it signed. Where the page itself holds the key, as a web page does whose own Worker signs, `approved` is only the page's word: it says something only where the key is held by an app, or by a window of another origin, which asks before it signs. The window takes the asking page's origin from the browser and writes it into the part, and a log can take approvals from one origin only ([approvals](APPROVALS.md)). It names the commands by their leaves, so it is of no use to other commands or to another entry, and
whoever is shown it learns nothing of a command they aren't shown. An entry taken over from another log was approved there at most, never here.

Numbered parts stand in their order, from 0 without a gap. `content` is the first part where there is one.

**An entry with an unknown name, or with a name twice, or with its parts out of order, is none,** on every device alike and for good. A new name
therefore needs a new format number.
A device that meets a number it doesn't know doesn't judge the entry: it stops the domain before it and says that it needs an update. Otherwise two
versions would come to different states.

**What "none" means:** no outcome, no change, no item in `history`, and it holds up nothing. If a batch names it, its place is empty.

**A wrong value doesn't make an entry none.** What stands in a part is judged by whoever reads it, not by the format: a command with a wrong value is
refused and has an outcome, a vote with one says nothing and keeps its place in the chain (section 11).

## 2. Hashes

A tree of salted parts. A seat in the ledger's state is built the same way, with uses of its own, and so is a log's genesis (below). `K(use)` is keyed
BLAKE3 with the key `BLAKE3("chronolog/entry/v2/<use>")`.

```
salt_i = K(salt)   over  seed ‖ i (u32, little-endian) ‖ zeros                 64 bytes
leaf_i = K(part)   over  salt_i ‖ BLAKE3(CBOR([name, value …]))
empty  = K(empty)  over  salt_i ‖ zeros                                         up to a power of two, at least 4
root   = leaves and empty ones sorted by digest, pairs under K(inner)
id     = K(id)     over  BLAKE3(CBOR(head)) ‖ root
```

- **One part can be shown alone:** head, the part, its salt, its place among the sorted leaves, the 2 or more digests beside
  its way up, and the seal. The place's bits, lowest first, say on which side it stands. Whoever checks says which name they expect. The
  name is in the leaf, so no part passes for another.
- **The others stay hidden.** Each has its own salt, the order says nothing, and of the number only the next power of two shows.
- `seed` is random, and is only sent to those who get all parts.
- A way has at most 10 digests, checked before anything is hashed, and what is shown must be canonical CBOR.
- **A shown part proves that the author signed it, not that it counted.** The rest of the entry could make it none, for example a second part with the
  same name. That it counted, the domain's `history` proves, which has one item for each entry.

**A log's genesis is such a tree without head and seal.** The log's id is `K(genesis)` over the root of its parts, so one of them can be shown without the
others, for example who signs for the log. Its bytes are `CBOR([seed, parts])`, wherever it is stored or sent. Built (`packages/kernel/src/genesis.ts`), with vectors in
`packages/kernel/vectors/genesis-v1.json`.

| Part | Holds |
|---|---|
| `creator` | The id of the key that made the log |
| `account` | The account it signed in as |
| `created` | The date in ms |
| `rights`, `words` | The hashes of the program of rights and of the standard roles it starts with |
| `interpreter` | The hash of the interpreter of its JavaScript reducers ([Domains](SOVEREIGN_DOMAINS.md) §4) |
| `builtins` | The builtin modules it starts with, by name |
| `groups` | The groups it starts with, each with what fills it or the people in it ([groups](POWERS.md#25-groups)) |
| `powers` | The powers it starts with, the founder's first ([powers](AUTHORITY_MODEL.md#25-powers)) |
| `signers` | Whose keys change who signs, and who counts the days |
| `start` | The hash of the lists of signers that follow from the genesis, so that whoever is shown one of them elsewhere needs this part alone ([Going by another log](SHOWN.md)) |
| `skew` | How old such a word may be, in ms |
| `rate` | How much one person may write |
| `origin` | What it is a copy of, and of which moment |
| `settings` | How many topics follow |
| `topic/<name>` … | What the log sets for a topic ([Domains](SOVEREIGN_DOMAINS.md) §1), by name in ascending order. `topic//` is the root's and `topic/authority` that of the rules: both are always there |

- **All of them are always there, in this order,** each with one value: `null` where the log has none. A genesis with a part missing, twice, in another
  place or with another name is none.
- A key or a hash is bytes, never text: whatever a session writes as 32 bytes or more in lowercase hex. A table whose rows are about keys or people
  (`proofs` and the helpers' `weights` in `signers`) is a list of pairs, ascending by the text a session has for them.
- At most 1,000 topics, so the way stays within 10 digests.

BLAKE3 for whatever a proof opens, SHA-256 for people's ids and for content. The page's thread uses
a small implementation of our own.

## 3. One id, one signature

**An author signs** `chronolog/entries/v2 ‖ count (u32) ‖ root over what is signed together`. For each entry that is its id, and in a private domain
`K(sent)` over its id ‖ `BLAKE3(CBOR([group, epoch, nonce, BLAKE3(ciphertext)]))` (section 5). For a single entry `count` is 1, the root is the digest
itself, and there is no path. So there is one check and no second form for batches. Up to 1,024 entries can be signed together, in the tree
of RFC 6962 (the larger left half is a power of two) with pairs under `K(together)`. All of them have the same author.

**The id covers neither the signature nor the sealing.** So one entry keeps one id if it is signed again with the same content and `seed`, or sealed
again after a change of the group's key.

**The id says what counts, the copy says which bytes.** In a public domain both are the same. In a private one a copy's digest is the `K(sent)` above:
it fixes every byte of the ciphertext.

| Names the **id** | Names the **copy** |
|---|---|
| Withdrawing and hiding | A batch |
| Programs, `expects`, `after`, `place/n` | The lists in votes, and whatever closes a window |
| Outcomes, `history`, every root | Comparing between devices, and the store |

- **Why the id leaves out the sealing:** withdrawing finds every copy, also one that nobody has seen yet. Head and root are in clear, so the service can
  compute the id. The tables that tie several ids together, and `entriesToForget`, go.
- **Why lists name the copy:** otherwise an author could sign a broken and a good sealing of one id, and devices would disagree for good about what
  was listed. As it is, everybody knows which one is meant, and whoever has another fetches the named one.
- **A broken copy** (its contents don't give the root) is none, and its place is empty for all alike.
- **A wrong signature never makes a copy broken, only missing.** Whoever listed it may hold a right one, since no list covers a signature. The copy is
  dropped and asked for elsewhere, and nobody has to remember it. The service refuses one that is sent in alone.
- **A good one listed later** counts there, in its own place.
- **Of two good ones** the first in the order counts. The second is the same id again and changes nothing, nor does it get an outcome of its own.
- The service never replaces a copy: two sealings are two items to it. A store may hold several side by side, `history` has only the one that counts.
- **No copy counts whose epoch is older than the group's newest at its place:** at the entry's date in the order of the dates, at the batch's
  `authorityMs` in an agreed order. An orderer leaves such a copy out, and members refuse a batch that names one. The epoch is in clear, so all judge
  alike. The author seals the entry again.
- Two honest devices can hold different seals for one entry. **So no root, and no digest of a saved fold, covers a seal or a sealing, and no program
  sees one:** neither signature nor group, epoch, nonce or copy digest.

**Why devices still agree,** although an author can sign a broken and a good sealing of one id:

| Case | What happens |
|---|---|
| Order by the authors' dates, nothing listed yet | Both copies have the same date and id, so the same place. If one is good, the entry counts there, whichever good one a device has. What a device doesn't have, it is missing like any entry, and gets it by comparing copies. What closes the window lists copies |
| Agreed order | A batch names one copy. If it is broken, its place is empty for all. A good one that is listed later counts there. If its signature is wrong here, the batch waits for it like for one that was never sent, so nothing after it has counted before |
| Start from a checkpoint | In the order of the dates none can come in after the window. In an agreed order the ids that counted are remembered as long as section 7 says, and **the checkpoint carries them** |
| Somebody lacks the key of the named epoch | An epoch older than the newest at its place is refused, see above. For a newer one the device waits for the key. Whoever starts before a change without its key takes a checkpoint after it |
| The service shows each member another copy | If both are good, the state is the same. If one is broken, that is the same as holding an entry back, and shows with the first list |
| Hidden author | The same by the inner id, which all members see |

**An entry's author stands for it by their own signature, or by that under a later entry of theirs which names it by `after`, directly or through others**
(`stoodFor`). The id in `after` covers everything in the earlier one, so the earlier one can go out with `null` for its seal beside the later one.

**Only votes travel that way.** They are many, nearly all of their bytes are the signature (3.3 KB, which doesn't compress), and nobody needs most of them
alone: a new device checks one signature for each voter and not one for each vote. Any other entry keeps its own, since it is also shown alone (to another
log, in a link, to whoever takes it over). An answer leaves out a vote's signature where a later vote in the same answer names it and both are in clear
(`votesTogether`). A vote with a `root` keeps its own, since a checkpoint shows it alone. Whoever needs the signature of one vote, to prove a lie to
somebody who has nothing else, asks the service for that vote by name (`entriesNamed`) and gets it whole.

- **A vote on the authority can stand for votes on other domains** (`signs`), sealed ones too, whose `after` only their readers see. A device that votes on several domains at once
  so makes one signature, and everybody checks one. Such a vote comes from the service without one of its own, and with it at a start the vote on the authority that names it. A
  vote with a `root` is always signed itself.
- **One without either isn't none, it is not there yet.** It counts as soon as such a later one arrives, or a right signature of its own. So the rule is
  the same for everybody, whatever came first.
- **The later entry only has to be signed.** It may be refused, late or withdrawn itself, or what counts would depend on its outcome.
- Both have the same log, domain and author. Somebody else's entry never stands for one.
- Validators list only what they could check in one of the two ways.
- **Those who sign along** are checked for each entry, so one with the part `with` always keeps its seal.
- **A hidden author:** the inner `after` counts. The entry outside has none, or it would tie the pseudonyms together.
- **Contents taken back** end the chain: nobody can go on behind an entry whose contents were taken back, so the one before it needs its own signature.
- **A sealed vote doesn't show whom it names,** so the service can't tell what it stands for and leaves nothing out. Voters that lack the group's key
  vote in clear (section 11), the service among them, and on most pages it is the one that votes.
- **A device keeps a vote as it came.** One that came without its signature gets it as soon as somebody sends the vote whole. Whoever passes such votes on
  sends the newest first, or in one lot with the one that stands for them.

**Several signers.** `with` names those who sign along. Each of them signs `chronolog/entry-with/v2 ‖ id`, in a private domain too: only the author
covers the sealing, so a new sealing needs nobody else again. `signatures` has the author's first and then theirs in the order of `with`. If one is
missing or wrong, the entry is not there yet. The names are in a part, so nobody can leave one out.

**A request is named by its id, and by its end if it has one.** `["request", id]` is the normal case, with a random id. `["request", id, ends]` is for a
thing that may happen only once, however often somebody asks for it (`fee-2026-12`): `ends` is a time in ms, or `null` for good. The same id with another
end is another request. So wherever something goes by the request (the page's list of what is waiting), the end goes in as well. Programs
get both with every command.

**The id of a named request** is `K(request)` over `BLAKE3(CBOR([log, person, name, ends])) ‖ zeros`, in hex. `person` is the one the mark names (below).
Every device of theirs makes the same one from the name, with no key and nothing to agree on first.

- **Two people get different ids for the same name,** and so do two pseudonyms of one person. Otherwise two that pay the same bill would show that they
  belong together.
- **So a request never says that something may happen only once among several people.** Two members who both pay a shared bill, or both close a poll, make
  two requests, and both count. Whoever wants the first one only keeps that in the program's own state: the bill has a row that says it is paid.
- **Known limit:** whoever can read a request's id can test a guess at its name. In a private domain that is every member, also for entries they can't read
  themselves: those withdrawn with their request shown, those from before their first checkpoint, and marks that stand for good. The service can't, since
  it sees neither ids nor marks there. So keep nothing secret in a name.

**Without an end** nothing is remembered. A device signs such a request anew, with a new date, only once the first entry is out for good, so on its own it
never makes two that count. A person can still do it, for instance on a second device or after a loss of storage. Then both are entries, each with its own
place and outcome, and each is withdrawn by itself.

**With an end the domain counts it once.** Of all entries by the same person with the same request, the first in the domain's order that the program accepts
counts. All others are refused with `operation:counted` and the id of that one, before the program runs. A program needs no check of its own.

- **The person** is the account that the key belongs to at the entry's date, or the key itself where it has none.
- **Refused by its date:** an end earlier than the entry's date (`operation:over`), or more than 32 days after it (`operation:too_far`).
- **Signed anew,** a late entry keeps id and end. If the new date is past the end, it is refused with `operation:over`, and the person is told so.
- **In an application** it is `submit({ …, once: { name, ends } })`: the device works out the id from the name. A write that the device may sign again
  while the first entry isn't out for good (`onLateRefusal: 'rebase'`) has an end by itself, 32 days after its date.
- **The mark** is that of a row which can be taken once: `K(once)` over `BLAKE3(CBOR([taker, [log, domain], map])) ‖ place`. `map` is the path of the map
  that the row stands in, `place` where the state tree keeps the row's own key (`STATE_TREE.md` §1). For a request `taker` is the person, log and domain
  are its own, `map` is `["request", ends]` and the key is the request's id. For a row of another log ([Going by another log](SHOWN.md)) `taker` is where
  the state of whoever takes it lies. What stands in the row isn't in the mark, since a private state is written anew under each new key of its group.
- **It stands at `["once", day, "<log>/<domain>", mark]`** under the domain's root, or two devices could judge the next entry differently. `day` is the end in
  whole days since 1970, or `ever` without an end, and the value is the id of the entry that counts. A day goes with all its marks, once nothing dated on it
  or before can come in any more. A device that opened the state asks for a single mark when an entry needs it, however many there are.
- **In a domain that settles its topics singly** the mark is one more topic which the entry writes, called `once/<log>/<domain>/<mark>`: it has a place there,
  and an entry with the same mark comes after it. Otherwise nobody could say which of two entries on different topics was first.

**Withdrawn.** If the entry that counted is withdrawn, its mark has to stay, or a second try that everybody saw refused would come to life. But a new
device never gets the withdrawn contents. So a withdrawal has two forms:

- **With the request shown:** the entry's head and its part `request`, with salt, place and way as any shown part, and the note `credential` where a guest
  signed in with it, since that says who the person is. In the statement: `requests: [[entry, [head, [[part, salt, place, way], …]]]]`, by entry, with the pair as
  bytes. Where the entry's domain is private it is sealed for the entry's group, also if the domain of the authority is public: otherwise anybody could test
  guesses at the name. That says that it counted. *An entry withdrawn like this stands at its own place and writes nothing but its mark, and only if no earlier
  entry has set it.* So a device with the contents and one without come to the same state, also when an older entry with the same request arrives later.
  Whoever withdraws an entry that counted once shows it, by itself, if their device holds the entry.
- **By the id alone:** the entry is out and its request is free. That is right for everything without an end, for refused entries, and for those that nobody
  can open any more.
- **Sealed** it is `[group, epoch, nonce, ciphertext]` as for an entry, bound to `"chronolog/withdrawn-request/v1" ‖ id`. Whoever reads the domain and lacks that
  key waits for it, as for an entry.
- **A shown part that doesn't lead to the entry's id, or has no end, makes the withdrawal invalid.** So nobody can block a request that isn't the entry's own.
  Of a sealed one only the members can tell. For them it counts as the entry withdrawn by its id alone, for all of them alike.
- The first withdrawal of an entry counts, with what it shows.
- **Of a private entry it names the sealings** that whoever withdraws it knows: `sealings: [[entry, [digest of a sealing, …]], …]`, 1 to 16 each. Votes list copies, and a device that
  never gets the entry can't tell from its id whose a listed copy is (`K(sent)` over both, §3). It would wait for that copy, and nothing in the domain would become final for it.
- An entry that this log took over from another is withdrawn by its id alone: its request is the other log's.
- Whoever leaves out the request of an entry that counted lets in another try, which the person could make under a new id as well. Whoever shows
  that of a refused one blocks further tries, which they could withdraw as well. So a lie gains them nothing, and a new device couldn't check it.
- The id of a request is what remains to be read after withdrawing. Members can test guesses at its name, as above.

**What programs know a command by** (`tx.opId`, and what random numbers are made from) isn't the request's id, since an author writes that as they
like: somebody could write another member's, or their own a second time for something else. It is

```
base = K(command)  over  BLAKE3(CBOR([log, domain, by, id, ends?])) ‖ BLAKE3(CBOR([[topic, command, input], …]))
id   = K(command)  over  base ‖ BLAKE3(CBOR([place …]))
```

- The first hash is over the request with its author, its log and its domain; `ends` is there where the request has one. The second is over all commands
  of the entry, without the fuel their author gives, so a write that ran out may come again with more.
- `place` is the command's place in the entry (`do/n`). What that command sends on to other topics (docs/PARALLEL_FOLDS.md) has a second number, which
  counts from the number of the entry's commands on.
- **Signed again it stays the same,** with another date, seed or expectation. An entry that a log takes over has the ids of the log it was written in.
- **Every replica computes it,** and nothing is kept for it.
- **The same entry written twice has the same ids.** That a thing was made by this very write is what the entry's id says (`tx.factId`).

The intent id goes. A note inside an entry means that entry and needs no id for it. Everything else goes by the entry's id.

**What an entry sets off** (an effect, such as a payout) has the id `K(effect)` over the entry's id ‖ `BLAKE3(CBOR([command, slot]))`: `command` is the
command's place in the entry (`do/n`), `slot` the name its program gives it.

- An effect goes out only once its entry is final and accepted. A write is signed anew only once the first entry is out for good. So one write gives one effect.
- **What must not happen twice needs a request with an end.** A person can ask twice without one, and then both entries count and each has its effect.
- **An application that calls out by itself,** before the entry is final, uses the request's id with its `ends` against doubles, not the id of an effect.
- **Known limit:** an effect's id is made from its entry's id, so nobody can test guesses without knowing the entry. Whoever knows it, like the service,
  can only try names of slots. Keep nothing secret in those.
- An entry can't contain the id of its own effect, since its id covers all its parts. It names the command and the slot instead.

## 4. The author's id and key

`by = SHA-256("chronolog/principal/v2" ‖ CBOR([scheme, key]))`, with the scheme's name, today `ml-dsa-65`. So one id can never stand for two kinds of
signature.

Every signature is ML-DSA-65 (FIPS 204) over the message itself, with the context `chronolog/ML-DSA-65/v1`.

**Whatever is signed names its signer by this id:** entries, votes and the roots in them, live signals, the authority's statements, and the genesis with
its settlement policies. Whole keys stand inside only where nobody could be asked for theirs: a join attestation's issuer and the key that an agent
takes (`rekey`), which need not be on the log yet, the
members of an ordering policy (every reader needs all of them to check a batch, whose certificate names them by their place there, and whoever orders
need not be a device of the log; ids would save nothing), and an invitation, whose key signs
once and belongs to nobody.

**Keys travel beside, each once.** Whoever sends something signed adds a list of whole keys, `[scheme, key]`: those the other side lacks as far as the
sender knows. The receiver hashes each one, so a wrong one is as good as none, and keeps it once for the log.

- *A device to the service:* a key goes along with the first thing it signed. If the service lacks one after all, for example since it was put back from an
  older copy, it answers `KEY_NEEDED`, and the device sends that entry again with its keys. It says so only to who may know that the entry's author is on
  the log. To anybody else it answers what it answers a stranger.
- *The service to a device:* an answer brings the keys whose first entry lies after the asker's cursor. Whoever read on from there has the others.
- *Over a link:* the first message that needs a key brings it, and later ones don't.
- *Shown to somebody outside:* a path, a certificate or an export has one list `keys` with exactly the signers in it.

**Signatures that only a program checks** can stand in a command, such as those of several owners under one payment. Whoever takes the entry can't see
them, and yet the program needs the keys. So the entry names their owners in `signers`, and their keys count like those of `with`: they travel beside it,
and it waits where one is missing. The program says from the command alone whose signatures it will check (`bound`). If the entry doesn't name one of
them, it is refused before the program runs, on every device alike and without a fee: `ENTRY_NEEDS_KEY:<topic>`. One too many does no harm. The session
fills the part in, so an app has nothing to do but have the keys.

**Whoever lacks a key asks for it by id,** with `keys(logId, ids)` at the service and the same question over every link, whatever was signed. Until it comes
the entry or vote waits like one whose content is missing. Nothing is refused for that, and nobody votes for what they can't check. Who a key belongs to
is asked of the service only where that tells it nothing: on a log with hidden authors a device asks for all members' keys at once.

**An entry by somebody the authority doesn't know** isn't held without its key. It is dropped and not remembered as seen, so the next comparison offers it
again.

**Who keeps the keys:** whoever keeps something signed by a key, or a checkpoint that names its id, keeps the key as long, removed devices included.

## 5. Private domains

One signature instead of two.

```
sent = [ head, root, content or null, [ group, epoch, nonce, ciphertext ], seal ]
content = [ part, salt, place, way ]                            as any shown part
```

- **The ciphertext** holds `[seed, parts, keys]` without `content`, the only open part. It is always the first one, so everybody counts the others alike.
  `keys` are the whole keys of everybody who signed inside: who signed `with` the author, whom it names in `signers`, who wrote an entry that it takes over or hides, and whose word it
  shows of other logs. They are exactly those, ascending by their bytes, and mostly none. The service can't see whose they are, so it could never ask for
  one that is missing, and voters who can't read the entry would order one that all others wait for in vain. Hence a copy with a key too many or too few
  is none. The keys are no part of the entry and don't change its id. It is
  encrypted with the group key (`epoch.ts`), with the entry's id as the associated data, so it opens for no other entry.
- **The author's signature covers the id, the group, the epoch and the hash of the ciphertext.** So the service can check everything it acts on, and
  learns nothing about the other parts, not even whether a guess is right.
- **Somebody outside can connect nothing by the keys.** Whose they are and how many stands under the seal; only the length of the ciphertext shows, and a
  hidden author's entry always has at least the one of its author, 1,952 bytes, whether the log knows it or not.
- **Sealed again** under a newer epoch it is another copy of the same entry, with a new signature by the author. Those who sign along aren't needed.
- The group stands there, since a domain's record can change and each group has epochs of its own. The group `default` is 32 zero bytes.
- **An epoch is named by its key,** by the SHA-256 of `chronolog/epoch-key-commitment/v2:` ‖ key (32 bytes): whoever opens a key can check it against the name.
  Which epoch is the newest says the order of the entries that start them, by date and then by id, as for everything else in the log. So two devices can
  start one at the same moment without a clash, and both keys count.
- **An epoch says whose leaving it knew of** (`left` in `group_epoch`). Every group has such a hash. As long as nobody has left it, it is empty text and is
  left out. Each entry by which somebody loses the right to read the group makes it `SHA-256(cbor([left, id, who]))`: the hash before it, the entry's id,
  and the key ids of those who left with it, sorted. All of it is text, hashes and ids as hex. The key only counts as fresh if the epoch names the hash as
  it stands just before its own entry. Otherwise somebody who had left may have the key, and the group waits for another epoch.
- **And it says who got the key with their admission still open** (`pending` in `group_epoch`): the ids of their keys, sorted, left out where there is nobody.
  If the log refuses one of these admissions, that one may not read the group where the epoch stands in the order, and the group waits for another epoch too.
- **Somebody outside** can be shown a part without the group's key, since the id covers the parts in clear. They get 32 bytes more, the digest of the
  sealing.
- **A hidden author:** the entry outside is signed by the pseudonym, has `at: null`, and its only sealed part is `entry`, the real one. The log goes by
  the outer id (windows, withdrawals), programs by the inner one. The inner one has a full seal of its own, so it can be shown to others without the
  outer one. Sealed again it gets a new pseudonym and so a new outer id. The rule for copies is the same, by the inner id. **Only here a withdrawal
  names several ids:** the inner one, by which members drop every copy, also one that turns up later, and the outer ones the device knows, for the
  service, which can't see that they belong together.

**If what is inside doesn't give the root in clear,** the author has signed something wrong, and the service can't notice. Every member finds the same
once they have the key, and this copy is none. A member who doesn't have the key yet waits for it.

## 6. Chained domains

A setting in the domain's record. There each entry has `after`: the id of the entry before it from the same author, `null` for the first. An entry without
it is none there.

**Elsewhere `after` only helps with checking** (section 3). It may name the same author's last entry in the same domain, and is left out when there is
none. It says nothing about order, and a gap, a fork or a missing predecessor means nothing: no entry ever waits for it. The rest of this section is about
chained domains.

- **An author dates each at least 1 ms later than the one before,** but nobody checks that before taking an entry in: whoever lacks the one before
  couldn't, and then it would depend on the order in which the two arrive.
- **So an entry whose predecessor is missing, shared with another, or not dated earlier is an entry all the same.** It is held, listed, passed on and
  withdrawn like any other, at once. What a gap, a fork or a wrong date means is up to the program: nothing for most.
- **For votes:** what a vote lists and closes counts only once the chain up to it is there without a gap; an answer to a question counts at once (section 11).
  Otherwise a liar could take its word back through a second vote and split the honest ones in the last step. A fork or a wrong date is the proof of a lie, and
  only costs its author the vote for what comes later. A gap only holds up the clock. So votes of forked chains are kept and passed on too, and whoever
  passes on a late listing sends the votes it rests on along.
- **A clock that was wrong:** if a device has dated an entry far ahead, its next one names in `after` the last entry *before* the wrong one. The date
  still rises along each chain, so no exception is needed. A validator needs a new key in that case, or waits until the date has come.
- Entries of such a domain are **never signed anew** by the device on its own, and one tab writes for a key.
- **A vote's date is its clock,** there is no part for it. Elsewhere a device may date an entry a little ahead of its clock, to keep its own in order. A
  validator never does: it waits.

**In the order of the authors' dates no entry counts before its own date.** It waits until then, and holds up nothing that doesn't name it.

## 7. Payments

A payment is an ordinary entry, and its author is the payer. Who else signs something for the ledger, such as the owner of a second account, does it
inside a command, and the program checks that.

- **The salt.** Every payment has a `salt` of 16 random bytes under its signature, so nobody can test guesses for payer, payee and amount with an id
  that is shown to them. The kit makes it, and no caller can set it.
- **A payment's mark goes by its `commandId` alone,** so for one payer one name stands for exactly one bill. Two payers can both pay it, unless the payee's
  program keeps whether it is paid. A device that is refused looks at the payment beside the mark
  before it says "paid": it may be another one under the same name.
- **A refused payment stops nobody.** The next one of the same payer counts without it.
- **How long an id is remembered.** In the order of the authors' dates: until its window is closed, since all copies have one date. In an agreed order:
  until the entry's last minute, or without one for a fixed time that the log sets when it is made. After that a refused entry can come in again and
  have a second outcome. It is never carried out twice: the mark of its `commandId`
  stays until no try with it can be valid any more.

## 8. Topics: no list in the entry

The program's function gives the topics from the signed bytes, and what an author has to name themselves is in the payload. A field in the entry would
be a second list that can contradict the first.

- **Batch programs** (the ledger) name everything beforehand. Using a topic that isn't named refuses the entry: `topic:not_named`.
- **Page programs** read what they want. The fold notes it while they run.
- **Both end in one record for each run:** topics with read, write or add. What has to run again after a late entry follows from this record alone.
- **Adds to one topic are applied in the order of the log,** never reordered or combined, and after a late entry again from the last settled state.
  For a balance the order makes no difference, for a list that grows at its end it does. An add to a topic without a state may create nothing.
- **Rights** are checked once for the name under which the topics are bound, such as `account/*`. The binding can say that the program decides.
- **A binding may take a name with `*`,** only at the end. The exact name wins, then the longest beginning. A topic without a state is empty, so nothing
  has to be created, and a first use holds up nothing.

## 9. What it costs

Bytes for each entry, stored or sent. Before: the old forms, measured with 6b74d1a0. Now: the form above, filled with made-up values and encoded. The key, 1,952
bytes, comes on top once for each author and reader (§4).

| | Before, 1 part | Now | Before, 10 parts | Now |
|---|---:|---:|---:|---:|
| Public, no input | 5,495 | 3,485 | 5,900 | 3,638 |
| Public, 80 characters in each part | 5,582 | 3,572 | 6,770 | 4,508 |
| The same, one of 10 signed together | 5,726 | 3,711 | 6,914 | 4,647 |
| Private | 11,237 | 3,687 | 12,425 | 4,624 |
| Private, author hidden | 11,236 | 7,122 | 12,424 | 8,058 |
| A role for a device | 9,414 | 3,538 | | |

3,309 of these bytes are the signature, and each further signer adds as many. A private entry takes one signature to make and one to check instead of
two. Hashing the parts takes about 15 short hashes for an entry with one part.

## 10. What goes

| Goes | Instead |
|---|---|
| `chronolog/fact/v1`, `chronolog/fact-batch/v1` and the proof hidden in the `signature` field | one seal |
| `EncryptedFactEnvelope` with `authorSignature`, `mailboxKey`, `mailboxTag` | the same entry with its parts sealed |
| `OuterNoticeHeader`, its signature and its hash of the fact | nothing, notices are dropped |
| Tables that tie a private fact's ids together, `entriesToForget` | one id over all copies (but for hidden authors) |
| `chronolog/intent/v1`, `intentId`, `nonce` | `request`, always there |
| `label` in the entry | the domain's record |
| Targets `log`, `lineage`, `family` | `log`. An entry for the whole family says so in a part, `family`; nothing writes `lineage` today |
| The part `upgrade` | the register `rebind` |
| Keys as hex text in the authority, CBOR as hex text in tuples | ids and plain values |
| `instanceCommands` and topics made by their first use, one level deep | bindings with `*` |
| `AnchorStatement`, checkpoint claims | votes |

## 11. Votes

A vote is an entry in the reserved domain `votes/<domain>`, which is chained. Its record follows from the decided domain's, with the same readers and the
same group. The vote before it is in `after`, and its clock is its date (section 6). A vote is only ever about its own domain, besides that one on the authority can lend others its signature (`signs`). It is signed alone and not
together with others, so that a shown one stays small.

| Part | Says |
|---|---|
| `under` = number, hash | The log's last step, as the voter knows it. `under` = `null` before the first one. Every vote has it |
| `list/n` = copy, date | The voter lists this copy of an entry. In the order of dates, then of copies. The date is `null` where the entry shows none (a hidden author), and those come first. No copy stands there twice |
| `also` = [vote, …] | The voter lists what those votes list, by their ids, ascending, each once and at least one |
| `closed` = T | The voter has listed everything dated up to and including T that it ever will |
| `root` = F, A, R, P | The domain's root R at the cut F, under the authority as of A. P is the hash of what the signer made of that state for who waits for it (a picture of the page, as it is stored), or `null`. With F = `null` an early one, see below; it has no P |
| `out` = [device, …], place | Only beside a `root` with a cut, in the word of one of the owner's proofs ([SHOWN.md](SHOWN.md) §1): the devices it puts out, by their ids, ascending, each once, 1 to 1,024; and the device that takes the place of the one among them that signs, or `null` |
| `seen` = [vote, …] | The last votes of others that the voter had: by their ids, ascending, each once, 1 to 16 |
| `came` = `from`, group, after, through, digest | What came in among the topics of the voter's group, see below. `from` is the start of the segment of voters, and the groups of a segment count from 0 |
| `signs` = [copy, …] | Other votes of this voter that this one's signature stands for too, by their copies: ascending, each once, 1 to 256. Only in a vote on the authority, whose votes everybody reads |
| `place/n` = topic, `after`, `from`, entry | What comes next in one topic's history |
| `agree/n` = topic, `after`, `from`, try, step, answer | A step of an agreement on what the first votes left open. For a proposal three more values: `backed`, votes, and what it is about |

**A vote with a wrong value in one of these parts says nothing at all, but keeps its place in the chain.** The same goes for one without `under`, and one
with none of them.
Otherwise everything after it would wait for good. (`packages/kernel/src/vote.ts`)

**One signature stands for a voter's whole chain,** as for all entries (section 3): a vote counts if it is signed, or if a later signed one of the same
voter names it by `after`, or one on the authority by `signs`. Two votes after the same one prove a lie once each branch has a signed vote. Somebody else's vote never stands for one, also not
by `also`. Whoever passes on votes without their signatures sends the signed one along (section 3).

**`under`, the step a vote is given under.** A step changes who decides in the log or orders it. Steps count from 1, and each names the one before it.
This part goes for the whole vote:

- **A question belongs to its step.** After another one the voter gives a new first word on the same place. It has to: an entry whose author was removed by
  that step can't come there any more, and the voters would stay bound to it.
- **So two words contradict each other only under the same step,** by its number and its hash: places, steps of an agreement, and two roots for one F and A.
  Two steps can come after the same one, and an honest voter that goes over from one to the other would otherwise look like a liar.
- **The voter's chain goes on over all steps.** Two votes after the same one prove a lie under any of them.
- **The number says nothing about which vote is newer.** Whoever goes over to a stronger step can come from the fourth to another third one. So a chain can go
  from 4 to 3, and that is no lie.
- `list/n`, `also` and `closed` mean the same under every step.
- **`null` has to stand there before the first step.** Somebody who is shown only one part of a vote can't tell that another one is missing.
- **What the log's next step is, where several parties decide, is answered by whom the last step names, whatever the time.** The topic is `steps` in the domain of the authority,
  where programs have no topics, `from` is 0 and `after` the step's hash. No other question has 0 there. The answer is the hash of the new step. Before the first one `under` is `null`
  and `after` is zeros.
- **On that nobody gives a first word,** and a `place/n` is malformed. A party votes only for what its person has agreed to, and people can agree later. If two parties had named one step
  and two another, they would all stay bound to it. So a proposal names no votes there, `[]`, and does so nowhere else.

**`list/n`:** the date has to stand there, since a listing already counts when the entry itself is still missing. As a part of its own it can be shown
alone.

**`also`:** what the votes named there state in their own `list/n` counts as if it stood in this vote. What they in turn take over by `also` doesn't. So
a long list travels once and not once for each validator.

- **As long as a named vote is missing, what this one lists and closes waits, and so does what its voter lists and closes later:** it accepts nothing,
  refuses nothing and closes nothing. Otherwise a liar could name a vote it holds back, and what looked like a refusal would later turn out to be a listing.
- An honest validator names only votes it holds, and only when it could list everything in them itself at that moment. Wherever a vote goes, the ones it
  names go along, each once, checkpoints and certificates included.
- **It names none dated up to a time that it closes,** with this vote or one before, and lists those entries singly. Votes dated up to a checkpoint's cut
  aren't kept but for a few, and whoever starts there would have to ask for the named one. With this rule a vote that names an old one lies behind the checkpoint itself.
- It also names only votes sealed under the same epoch as its own, and otherwise lists the entries singly. Somebody who joined in between might be able
  to open the one and never the other.
- A vote that comes along because another one names it is taken in whoever signed it, also from somebody who no longer has a vote. Then it counts only
  as a list.
- **A vote may list at most 4,096 entries,** its own `list/n` and those of all named votes added up, doubles included. Over that it takes nothing over,
  accepts nothing, refuses nothing and closes nothing. Its `place/n` and `agree/n` still count, and it keeps its place in the chain. Otherwise a
  small vote could name many large ones, and everybody would have to go through all of them. This can only be checked once the named votes are there, so
  it is a rule for counting and not for the format.

**`closed`** is what one validator promises. What is dated up to T and isn't in its votes up to this one, it refuses. It isn't the cut F beside a root: F
is what enough validators have reached together.

- A vote without `closed` closes nothing, so a validator can list and show its clock before it closes.
- **A vote speaks of nothing dated later than itself.** T is never later than its own date, and a listing counts for nothing if the entry's date is later than
  the vote's, not even by 1 ms. The same holds where the listing hides the date, once somebody who can open the entry sees it. An honest voter waits until
  its clock is there, and then lists the entry. So no vote dated up to a cut says anything about what comes after it.
- Along one validator's chain it never goes back: a smaller T changes nothing.
- **Whether a listing comes before or after a `closed` is decided by the chain, never by which arrived first.** A listing after a `closed` that covers its
  date never makes the entry accepted, and on a second branch of a chain neither.
- **A voter that lied says nothing from the lie on:** of two votes that prove it, from the date of the earlier one. What it said before still counts.

**Starting at a cut F.** A device that has the state at F needs only the votes dated after it. Of those before it needs, of each voter, the last one, the two that
prove a lie, and those that later ones name in `also`. It takes nobody's word for that: every vote is signed, and the first one after F names the one before it. If
somebody gives an older one as the last, a vote is missing, and the device asks for it. If somebody keeps a lie back, the device knows as much as anybody else who
hasn't seen it. It then decides everything after F as a device does that holds all votes. Where a later vote lists a copy with a hidden date that it doesn't
have, it asks for that copy: once open, it may show that it's dated up to F and settled.

**A root with a cut can be shown without the listings.** The head, `under` and `root` with their ways to the entry's root, and the seal are enough to count it.
In a private domain the digest over the sealing goes along, since the signature is over the copy.

- **Both ways have to lead to the same root.** Without `under`, or with that of another vote, it counts for nothing.
- **It counts even if another part makes the vote say nothing.** Only its signer can bring that about, and it did sign this root.
- **Who counts for it** follows from the list `roots` of the step named in `under`, and before the first step from the genesis.
- **In a domain ordered in batches F is the date of a batch.** The root is over the state after every batch dated up to F, and A is that batch's `authorityMs`.
  Dates of batches rise strictly, so there is only one such state.

**An early root** (F = `null`) lets a validator show at once what it has just listed, such as that somebody was removed. It can't close that time yet, or it would
refuse everything still on its way.

- **What it is over:** the state at the validator's last root with a cut, F₀, and on top of it every entry dated after F₀ that its chain up to this vote
  lists, by `also` too. That never changes, whatever comes later, so any device with these entries can work it out again. In a new
  domain F₀ is its start: the empty state, and all that the chain lists. So without a root with a cut before it, it counts only from somebody who has been a
  validator since the domain began.
- **It closes nothing and is only this validator's word.** An entry in it can still turn out to be refused, and one that it lacks can be accepted.
- **A is a cut of the authority,** as for every root. Only in the authority's own domain it is `null` too: there the list says what the authority is. In
  another domain a vote can't name entries of the authority, since it is only about its own, so there an early root with A = `null` counts for nothing.
- **An early root counts at the date of its vote, and one with a cut at F.** Whoever follows a voter's roots goes by the latest, and of two for the same time by
  the one later in the chain. So a root with a cut that comes later in the chain can still be the older one: its F may lie before the entries the early one is
  about, and somebody just removed would be back in it.
- **Two roots for one F and A under one step prove a lie.** Two early ones don't, and neither does an early one beside one with a cut. One wrong for its own list is only
  found by working it out.

**What waits for the votes before it, and what doesn't.** `list/n`, `also`, `closed` and an early root count only once the voter's chain up to them is there
without a gap: with a gap nobody can tell "didn't list it" from "I lack the vote that did". `place/n`, `agree/n` and a root with a cut say by themselves all
there is to say, so **they count at once** in a vote that is signed itself, whatever is missing before it. So one lost vote doesn't hold up other questions,
and several questions can share one vote and its signature. A vote without a signature of its own waits for the later signed one, as always.

**A question** is the step, topic, `after` and `from`: what comes after `after` there? `after` stands for the whole history before, `K(place)` over `after_before ‖
entry_before`, zeros at the start, with the closing's digest in place of the entry where closings are asked about. Two votes with the same `after` agree on
everything before it, which the last entry's id alone wouldn't say. `from` is the time in ms since when the set of voters counts, that is the start of its
segment. Votes are only compared within one segment, and only those who are voters in it answer.

- **With `null` for the topic** it's about the domain's own history. Where a domain isn't settled by topic, that goes on by closings. A closing is about everything dated after a time S and up to a
  time T. It says which copies are in, and all others are out. It never goes beyond its segment, S is no earlier than the T of the closing before it, and
  `after` is zeros at the start of each segment.
- **S is where the domain was final already** for whoever proposed it, by votes alone or by the closing before. Whoever votes for it is final up to there too.
  So a device that starts from a checkpoint can check every later closing without the entries before its cut.
- **A closing's digest** is `K(closing)` over `BLAKE3(CBOR([S, T, count])) ‖ root`. The root is over the copies that are in, ascending, in the tree for entries
  signed together (section 3), and zeros if there are none. So one entry can be shown to be in without the others.
- **Where voters name what comes next in each topic,** the domain's own history goes on by settlements instead, one chain for each segment, with zeros before the first. A settlement says what comes next wherever its votes
  differ. Its digest is `K(settled)` over `BLAKE3(CBOR(votes)) ‖ BLAKE3(CBOR([number, [[topic, after, answer], …]]))`: the votes it goes by, how many settlements came before it in this segment, and
  the places on which no more than half of these votes agree, ascending by topic. What more than half of them name there comes next without being listed, so the votes named say it.
- **Each topic closes by a calendar** in such a domain, and `after` of a topic that is closed through T is `historyAfter(zeros, BLAKE3(CBOR(["closed", T])))`, whatever came before. So
  who starts at a closing knows it for every topic, also for those it has never heard of.
- **Two different signed answers of one voter to one question prove a lie,** wherever they stand in its chain, just as two votes after the same one do. In an
  agreement that means the same question, try and step of the agreement.

**`place/n`, the voter's first and only word on what comes next in a topic:** `entry`, or with zeros instead of it the closing that comes next there by the calendar. In the order of topic, `after` and `from`, and never the same three twice.
`closed` = T says the same of every topic at once in which the voter has named nothing: no entry comes there up to T. A word given earlier stays, and one given later for the same place counts for nothing.

- **`entry`, and so `after`, go by the id and not by the copy,** unlike the other lists. A validator has opened the entry before it votes here, since the
  topics come from what is inside, and all good copies have the same inside. By copies the votes would split when the group's key changes. Of a hidden
  author it is the inner id. A validator votes only for an entry of which it holds a copy it could open, and passes that copy on. Whoever sees an id
  become final without holding such a copy waits for one.
- **Each place is a part of its own,** so it has its own salt: who is shown one learns nothing of the others. The name stands in clear, since a vote in a
  private domain is sealed for the same group. A key of an epoch would give one topic two names while votes are still coming in.
- Only writes have a place, an add has none, and an entry that writes several topics has one in each. Whether two votes contradict each other is up to
  the program.
- **Which entries count:** exactly those that stand in `history`, for each topic they write. So also those that the program or a guest's limit refused: a refusal has to become
  final too, and an entry that writes two topics would otherwise have to be settled in one before it could get its place in the other. Not those refused
  as late, or withdrawn. An entry that writes a topic twice has one place there.
- **Which topics an entry writes,** in a domain that settles its topics singly: those that can be read from the entry alone, since a validator votes on a
  place before the program has run. They are the ones it names, or the one its command goes to. If the program then changes another one, the entry is refused,
  and keeps its places in those it did name. In every other domain the topics its program changed count as well: the order there comes from the domain.

**`agree/n`:** what the first votes leave open the same voters settle with Malachite, a closing or many topics at once (`docs/CONSENSUS_ENGINES.md`). Its messages are these
parts and nothing of their own kind. The topic is `null`, or `steps` in the authority, where several parties settle the log's next step. In the order of topic (`null` first), `after`, `from`, try and step, and never the same five twice.

- **try** counts from 0. **step** is `propose`, `prevote` or `precommit`, and they stand in this order. **answer** is the digest of a closing or of a settlement, or a step's hash. In
  the last two steps it can also be `null`: none in this try. It never says that nothing comes there.
- **A proposal** also has `backed`, the earlier try whose prevotes back the answer, or `null`; the first votes it rests on, by their ids, ascending, each once
  and at least one (none where `from` is 0, see `under`); and what it is about: `[S, T]` for a closing, S no later than T, `[number, [[topic, after, answer], …]]` for a settlement, whose digest the answer has to be, and `null` for a step.
- **Everybody judges a proposal by the votes it names,** never by what other votes they hold. Whoever lacks one of these fetches it. If more than half of
  them name one entry, all come to the same answer. Otherwise each also goes by its own clock, on which of the entries are dated too far ahead, so one try can
  end without an answer. A later one brings it, and never two. Which votes it has to name and which answer they allow is a rule for counting. A voter who sent two different first votes still counts once,
  with the one that is named: whoever proposes may know only that one, and one liar could otherwise stop every proposal.
- **For a closing** a named vote speaks for its voter's chain up to it, and the closing follows from the named votes, S and T. So a list never travels, and
  whoever comes later checks one against the digest.
- **For a settlement** every place listed has to follow from the words that the named votes' chains hold up to them. It may leave out places that could be settled: the next one has them.
- **What was agreed** is shown by the precommits of one try. Whoever reads them needs neither the engine nor the other steps.

**`seen`** says only "I had these votes". It lists nothing, unlike `also`, and changes nothing about a listing or a place. A named vote stands for every
earlier one of that voter by `after`. Only voters who voted since the author's vote before are named, and if there are none the part is left out. A vote may
have it alone. It's for domains where voters can be removed while some are away: there a result is final only once enough voters had the votes for it. Domains
with more than 16 voters leave it out, since that rule can't be set there.

**`came`** says: of everything dated after `after` and up to `through`, these entries are in, and all others are out. The digest is the `closingDigest` of that span over their ids,
ascending. An entry is among them if it is in the history of every topic of this group that it writes. One that writes in topics of several groups is in once each of them has it.

- **It means "this is final here", not "this has arrived here".** A voter gives it only once all topics of its group are closed for it through that time. Honest voters then never give two
  different ones. Whoever isn't in the group and hears the same one from more of its weight than may lie has the word of at least one honest voter, and that is enough only with this meaning.
- **`after`** is the last closing before `through` in which something came in, or the time right before `from`. So nothing did in between. A device that started in the middle
  of a segment doesn't know that closing at first, and says nothing until it does.
- **It counts by itself,** as a root with a cut does, whatever is missing before its vote. Without the vote's own signature it counts as any vote does (section 3).
- **Two different ones** of one voter for the same `from`, group and `through` prove that it lied, and neither counts.
- `through` is no later than the vote's own date, not before `from`, and later than `after`. A vote has at most one of them.

**Who may write votes** is up to the domain's record and not to the format. A `place/n`, a step or a listing counts only by who is a voter in that segment.

**What stays.** `after` is only an id. So once a closing is agreed or a checkpoint is made, all votes from before it can go, those with steps of an agreement
too, except the ones that show it. The state keeps each voter's last vote by its id, and a new device goes on from there. Whoever holds the proof of a lie
enters it in the authority first.

## 12. What the authority says

`say/n` is `[relation, { field: value, … }]`. One table writes and reads all of them (`authority-relations.ts`), and
`packages/peer-session/vectors/statements-v1.json` has one of each and more.

- **People** are the 32 bytes of their key's id. In a field that also takes accounts, groups and other subjects (`who`, `people`), a key is these bytes and
  everybody else is text: `acct:<id>`, `grp:<name>`, `@anyone`. Whom a rule names is always text, a key too (`pid:<id>`).
- **The id of a rule** is the SHA-256 of `chronolog/row/v1\0`, the id of its entry and its number among the statements there (u32, big-endian). For one that was proposed the proposal's id stands for the entry's, and for one of the genesis the log's.
- **Ids, hashes, keys and signatures are bytes.** All others are plain values, and a time is a number of milliseconds.
- **A field that has nothing to say is left out,** never `null`. Where leaving it out takes something away (a role's `may`, a page's `guardians`), the table
  says so with *none*.
- **There is one way to write each statement.** Sets are ascending and have nothing twice. A field that is unknown, missing or of another kind makes the
  whole entry invalid, and so does a nested value in any other form than the one it is written in.

`?` marks what may be left out.

| relation | fields |
|---|---|
| `power` | `who`, `may`, `at`, `until?`, `except?`, `lends?`, `laws?`, `only?` [{ `of`, `any` }], `endsWithPerson?`, `from?` (a power's id or `"me"`), `tied?`, `instead?` ([powers](AUTHORITY_MODEL.md#25-powers)) |
| `words` | `at`, `name`, `may?` (*none*: the role goes) |
| `rule` | `at` (a place: `/`, a topic, `games/*`, `keys <group>`, `branch <name>`), `may` (words and acts), `to?`, `ways`, `fixed?` (`true`), `instead?` (the id of a rule). A way is `"above"`, `"here"`, `"named"` or { `agree`: { `of`, `need`, … } }, and each of `of`, `stop` and `fallback` is one name ([rules](AUTHORITY_MODEL.md#27-rules)). No `ways`: nobody may |
| `end` | `id` (of a power, a rule or an invitation), or `madeBy` and `since` |
| `admit` | `key`, `at`, `hostKey?` (whole), `as?`: { `account` }, { `keyring` (its scope), `hostHeld?` (`false`) } or { `device`: `true` } |
| `agent` | `id`, `person?` (*none*: nobody answers for it), `at`, `page?` |
| `rekey` | `id`, `key?` { `key` (whole), `signature` } (*none*: it rests) |
| `revoke_device`, `cancel_recovery`, `recover` | `key` |
| `revoke_keyring` | `key`, `keeps` (entry ids) |
| `group` | `at`, `group`, `filled`: `"by hand"`, { `signIn`: `true`, `org?` }, { `log`, `audience` } or { `link` } ([groups](POWERS.md#25-groups)) |
| `group_member` | `at`, `group`, `who`, `until?` or `remove?` |
| `join` | `attestation?`: { `account`, `issuer` (whole), `from`, `until`, `signature`, `groups?`, `invite?`, `agent?` { `page?`, `lends` } } |
| `answer_join` | `key`, `yes`, `gives?` (powers for `@guest`) |
| `invite` | `key` (whole), `people`, `until`, `gives` (powers for `@guest`), `account?` (a hash) |
| `redeem` | `invite`, `signature` |
| `ban` | `who`, `banned` |
| `remove_person` | `at`, `who`: { `account` } or { `seat`: [source, number] }, somebody who came in by their seat in another log |
| `audience` | `at`, `name`, `may?` (*none*: it goes) |
| `signers_rule` | `rule?` { `need`, `by`, `waitMs` } (*none*: none is decided) |
| `history_retention` | `at`, `retention?` (*none*: what stands above counts) |
| `law_policy` | `at`, `policy?` { `liars`, `checkers` (one name) } (*none*: what stands above counts) |
| `law_commit` | `at`, `program`, `law`, `commitment` |
| `law_show` | `at`, `program`, `law`, `by` (`"proof"`, `"claims"`, `"lemma"`), `from?`, `output?`, `marks?`, `claims?` [{ `checker` (whole), `signature` }], ascending by key, `lawSpec?`, `bound?` |
| `law_convict` | `at`, `program`, `law`, `proof`, `reason`, `refuters` (whole keys, ascending), `signatures` |
| `guardians` | `guardians?` (*none*: unset) |
| `hosts` | `hosts?`: 1 to 8 of [address, `"all"`, key] or [address, `"content"`], one of them with `"all"` (*none*: only the host it was opened at) |
| `signers_ask` | `changes`, `step` { `number`, `hash` } |
| `signers_say` | `ask`, `word`, `step` |
| `refresh` | `people`. The first one also says that other logs go by this one |
| `stands` | `from`, `number` (32 bytes) |
| `present` | `from`, `there` (a bit for each device asked, by the order of their ids, the lowest bit first), `numbers` (32 bytes each) |
| `seat_secret` | `changing`, `lasting?` |
| `new_seat` | `who` |
| `withdraw`, `hide` | `domain`, `entries`; `withdraw` may have `sealings` and `requests` (§3), `hide` has `height` |
| `group_epoch` | `group`, `epoch` (a hash), `pseudonyms`, `left?` (a hash), `pending?` (key ids), `number?` (at least 2) |
| `group_pseudonyms` | `group`, `epoch` (a hash), `pseudonyms` |
| `circle` | `circle`, `keepers`, `members`, `gone`: at least one key in all, and none twice |
| `bind` | `topics`, `module`, `export`, `imports`, `builtins`, `interpreter`, `config?`, `state?`, `follows?` { `source`, `path`, `seq`, `form` }, `laws?`, `words?` { word: { `label?`, `lend?` } } |
| `rebind` | as `bind`, with `from` { `program`, `revision` }. `release` { `seq`, `withdrawn`, `builtins`, `interpreter`, `form`, `takes`, `converter` } puts in what the binding's release line has out ([SHOWN](SHOWN.md) §3) |
| `source` in the authority | `at`, `name`, `domain?`, `rule?` (*none*: it goes). The rule is all the fields of the next row but `name` ([Going by another log](SHOWN.md) §1) |
| `source` in a domain | `name`, `of`, `at`, `need`, `who`, `sample`, `old`, `age`, `stronger`, `from`: all of them, or `name` alone: it goes ([Going by another log](SHOWN.md) §4) |
| `seated` | `source`, `audience`, `people` [{ `device`, `seat`, `cohort`, `until`, `slots` }]. The rows stand in the entry's `shown` parts |
| `wrap_key`, `member_wrap_key` | `wrapKey`; the second also `key` |
| `release` | `branch`, `tree`, `entry`, `files`, `replaces?` |
| `unrelease` | `branch` |
| `route` | `who`, `branch?` (*none*: it goes) |
| `propose` | `nonce`, `until`, `statements`, `at?` (a place: whose rules decide, if several could), `fallback?` (`true`) |
| `voice` | `proposal`, `says`: `"yes"`, `"no"`, `"abstain"`, `"stop"` or { `for`: a voter's name } |
| `carry_out` | `proposal`. Where voices stand in a domain of their own, the entry shows the row `outcome` of that vote's topic |
| `withdraw_proposal` | `proposal` |
| `recovery_request` | `wrapKey`, `commitments` (16), `label?`, `attestation?` |
| `recovery_number` | `device`, `guardian`, `value` |
| `recovery_share` | `key`, `share` |
| `display_name` | `name?` (*none*: unset) |
| `settings` | `topic`, and at least one of `order`, `readers`, `authorTime`, `limits` { `fuel?`, `guests?`, `proposals?` }, `allows`, `rulesMs`. `rulesMs` and each of the `limits` can be null: what stands above counts again |
| `registry_entry` | `at`, `registry`, `name`, `ref`, `profile`, `body?` |

Within `changes` and the settings, ids are hex text, since maps are keyed by them.

The one note that an entry of the authority can have is `by` { `powers` }: the powers that it goes by, and no others of its author's then count
([POWERS](POWERS.md) §4.2).
