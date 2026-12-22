# What reviews found in the design of proven logs

About [PROVEN_LOGS.md](PROVEN_LOGS.md), [STATE_TREE.md](STATE_TREE.md) and [LOGS_AND_POSTGRES.md](LOGS_AND_POSTGRES.md). All
reviews so far were done by reading. "Test" says what must fail without the fix, and where it lives; the stages are those of
PROVEN_LOGS.md §9.

| # | Found by | What was wrong | Now | Test |
|---|---|---|---|---|
| 1 | Ecosystem review | A path was a string made from what a fact's author chose. `p1/note` reached inside a payment that the author controlled, and `once` saw another path | Paths are lists of keys, in every interface | Stage 1, library: a key with a separator is one step; a step that is a list or an object is refused |
| 2 | Lead, then ecosystem review | An early point moved the held point, so the true final one was refused as older; and a claim could start from a state that never became final | Two held points a source. Nothing starts from the early one | Stage 3, checker |
| 3 | Ecosystem review | Signers removed since the reader's held point can sign a second history, dated today | `maxGapMs`, removals pushed to readers, and a remaining risk in §8 | Stage 3, checker |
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
