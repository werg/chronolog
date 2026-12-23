# Attacks on proven logs, and what reviews found

## Attacks and answers

| Attack | Answer | What remains |
|---|---|---|
| Signers sign a false state | Ask for `valid` too | With `valid: 'none'` the reader believes them. The value says so |
| Signers show two histories | Two headers with one height are proof. Anyone puts both into the reader's log; the kernel stops that source until an admin acts | What was believed before |
| An old, true answer is shown again | Not older than the held point; `maxAgeMs`; `once` | A reader who was away sees age, not that news is missing |
| A header dated far ahead, to shut out the true ones after it | Refused beyond 60 s after the reader's clock; final and early held apart | A minute |
| One receipt, two evidences, used twice | `used` names the path, not the bytes of the evidence | |
| Old signers' keys are stolen and used to write a new past | Start from the held point, not from genesis | A newcomer with only genesis. Links should carry a recent point |
| k members collude, or an admin admits devices of their own | Name the keys, or count people and not devices | k people who lie together |
| Nobody watched, so a false claim stood | A source with `stood` names who watches; the guard warns when a claim got no "checked" from any of them | A lazy watcher |
| A break in a proof system | It is a registry entry: an admin switches it off, or it is sealed off in advance by date. Agreement is still needed, so the attacker must own the signers too | Points already believed are listed as resting on it |
| The same for a large sum | `all: [proof, stood]`, or two unrelated systems | Slower |
| The source upgrades its rules or programs to something bad | `rules` and `programs` are pinned. A new one is refused until the reader adds it | The source stops until someone acts. Give notice first, as vaults do |
| A path that shows neighbours | Salted entries | Tree height shows size; headers show times and counts |
| Hiding which log it was | The header's signatures would have to be inside a hiding proof: 76 s for one today | Not offered |
| **Removed signers write a second history** from the point a reader last held, with signers of their own, dated today. `maxAgeMs` sees nothing | `maxGapMs` (§4.4). A change of signers is pushed to known readers at once. When the true header for that height arrives, the two are proof | A reader who was away for less than that and hears only from them |
| A removed device goes on signing early headers | Early signers are a role, looked up in the last final state | Until the removal is final and seen, at most `maxAgeMs` |
| A removed member shows an old root | `maxAgeMs`; early headers; the reader never goes back to an older one | A removal nobody told the reader about, for that age |
| A flood of heavy evidence | Metered by the author's quota; limits on steps and bytes; the cheap checks come first | |
| A reads B, B reads A, and each vouches for the other | A proof about B shows that B kept its own policy, not that B's sources were right | A reader takes on the policies of what it reads |
| The source withholds the tree nodes for a path | Signers only sign states they hold; members keep nodes; vaults have requests and a way out | Outsiders can be refused |
| Trust is withdrawn while answers are in use | Removing a source ends new answers and everything followed live (roles) at once. Values already used stay | Undo is the app's own business |
| The owner recovers the log below what a shop relied on, on purpose | `used` stays, so nothing counts twice. Sources for money stop, and wait until a point is out of a recovery's reach. The value says that an owner can do this | The loss itself. A shop that cannot accept it asks for a log without recovery, or with a quorum it trusts |
| The old host goes on signing after a recovery | Refused above that height once the act is known; the act is pushed to readers, and the next header names it | A reader who hears only from the old host, for `maxAgeMs` |
| A quorum that was itself replaced signs a recovery | Readers hold the number of the last one; `maxGapMs` | A newcomer with only genesis |

## What reviews found

About [PROVEN_LOGS.md](PROVEN_LOGS.md), [STATE_TREE.md](STATE_TREE.md) and [LOGS_AND_POSTGRES.md](LOGS_AND_POSTGRES.md). All
reviews so far were done by reading. "Test" says what must fail without the fix, and where it lives; the stages are those of
PROVEN_LOGS.md §9.

| # | Found by | What was wrong | Now | Test |
|---|---|---|---|---|
| 1 | Ecosystem review | A path was a string made from what a fact's author chose. `p1/note` reached inside a payment that the author controlled, and `once` saw another path | Paths are lists of keys, in every interface | Stage 1, library: a key with a separator is one step; a step that is a list or an object is refused |
| 2 | Lead, then ecosystem review | An early point moved the held point, so the true final one was refused as older; and a claim could start from a state that never became final | Two held points a source. Nothing starts from the early one | Stage 3, checker |
| 3 | Ecosystem review | Signers removed since the reader's held point can sign a second history, dated today | `maxGapMs`, removals pushed to readers, and a remaining risk in the table above | Stage 3, checker |
| 4 | Ecosystem review | A source named an early *key*, and so never learned that the device was removed | It names a role, looked up in the last final authority state | Stage 3, checker |
| 5 | Ecosystem review | A right was said to be one path. Rights climb from topic to page, and cuts stop them: a reader climbing by hand got a wrong yes | The kernel's own `can` runs over rows shown by paths. A row nobody showed is an error. The page role has a map of its own | Stage 1, library: `can` over paths agrees with `can` over registers, for random grants, cuts and removals |
| 6 | Ecosystem review | The normal private page has one signer, its host, which cannot read. No agreed root named its state | The main case: the host signs the ids, an owner's or admin's device the root | Stage 2 |
| 7 | Ecosystem review | A host cannot see the links between encrypted pages, so it would delete live ones or keep all; an object a page costs many requests | A list of pages in the clear with each checkpoint; bundles | Stage 1, with checkpoints. Requests are part of the measurements |
| 8 | Ecosystem review | Keyring logs have finality `'none'`, so they never have a final point | They name their keyring as signer when they are made | Stage 3 |
| 9 | Ecosystem review | `since` and single lookups of exported views are in use, and `verified-poll` is more than one file | Both kinds of question are in §4.5; the template is one port | Stage 3 |
| 10 | Lead | One key could date a header far ahead and shut out the true ones | 60 s after the reader's clock at most | Stage 2 |
| 11 | Lead | An early header could give a right | It only takes away, unless the asker chose `early` | Stage 2 |
| 12 | Lead | Nothing said when a right starts, or how a delegated one runs out without a write | [LOGS_AND_POSTGRES.md §2](LOGS_AND_POSTGRES.md#2-permissions-as-paths) | Stage 2 |
| 13 | Lead | The secret behind unnamed answers could have been guessable, and a lost one a second vote | Random, kept in the keyring; a new one counts only from later roots | Stage 6 |
| 14 | Proof study | One node key served two uses: a 64-byte record could pass for a digest and a count | One key for each use | Stage 1, library: every node shown as another kind is refused |
| 15 | This design, on the proof study's layout | A cap of 64 levels: two keys of one's own that share 64 bits take about 2^32 hashes, and a refused entry leaves a domain without a root | No cap below 256 | Stage 1, library: entries sharing long starts |
| 16 | Ecosystem review, then dropped | `history` that began at a conversion gave two devices two roots | No conversion at all: the owner decided that nothing old is supported. `history` starts at genesis | |
| 17 | Lead, with the header's designers | Each domain had its own chain, so an answer about a right needed two headers that match | One chain and one set of signers a log. One header is enough | Stage 2 |
| 18 | Lead | A held point could lie above the height at which an owner's recovery begins, and "never goes back" then refused the true history for good | Points are ordered by recovery number, then height; the source says `follow` or `stop` | Stage 2, checker |
| 19 | Found while writing the reader | An entry on the wrong side of a map makes asking for its key say "nothing", while the whole map shows it | Every leaf shown must stand where its key belongs | Stage 1, library: `an entry on the wrong side` |
| 20 | Lead, from the work on vaults | A dishonest committee could crowd the places around somebody's keys until the proof of their exit passes a fixed limit, and then refuse it | The size of a proof is bounded by the request alone, with numbers. My reader refused more than 1,000 levels in all, which was such a limit: now 256 a map and 64 containers | Stage 1, library: `nobody_makes_a_proof_longer_than_its_request_allows` |
| 21 | Found while answering 20 | The document let a ledger refuse entries that lie too deep. With a limit of 32 levels about 2^32 hashes shut out a chosen key | Taken out. Fixed depths are for lists by number only, maps go to 256 | `STATE_TREE.md` §1 |
| 22 | Lead | Large values, whole maps and used-up numbers could also stop an exit | Limits on fields when they are written, no listing in a checkable domain, a deposit for each number and none used twice. The ledger has the first two; deposits and numbers are not built | `STATE_TREE.md` §1; tests for the last are to be written in chronolog-ledger |
| 23 | Found while measuring templates | Most Tendriller topics keep a database, so a path ends at its hash and could not show a message or a note | Exports from a query. The tree is worth less for checkpoints of such pages than the design said | Stage 1 in checkpoints |
| 24 | Found while measuring templates | Pages held the hashes of keys, from which no state can be made again | Pages hold the keys | Stage 1 in checkpoints |
