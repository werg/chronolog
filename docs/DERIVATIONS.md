# Derivations, claims, challenges and sanctions

Chronolog has one model for every derived value: reducer packages built from source, page publications built from a source commit, and what a program's `derive` call answers. Each is a **derivation** (a pinned function applied to pinned inputs). A signer vouches for its result with a **claim**. Anyone who re-derives it can **challenge** the claim, and a dishonest signer is **sanctioned**. Signatures authenticate provenance, not computation. A claimed output is usable as verified state only after independent recomputation or a qualified proof of the pinned computation.

This document describes computationally verified derivations on page logs. Page-log reader bootstrap (`LogSession` / `LogApplicationSession`) has an explicit trust policy: readers start from acceptable owner/admin-claimed checkpoints by default and fetch/fold only the needed tail. Full genesis replay is opt-in through `checkpoints: { trust: 'none' }` (Paranoid pages), or the fallback when no acceptable checkpoint exists. Accepting that authorized trusted seed does not assert independently verified ancestry, and the computation-verification rules below do not override the page-log policy. See [page-log checkpoints](CRDT_CONTRACT.md#page-log-checkpoints-readers-start-from-them).

## The model in brief

1. **Derivation.** A `chronolog-drv/v2` node names a pinned `fn`, pinned inputs (private ones salted), params and limits. `profile` says how to re-run it: `quickjs-inline`, `wasi-cas-v1` (including the pinned esbuild-wasm packer), `wasi-proc-v3` (Chronolog-native Wasm OS & resumable process trees over demand-paged `/mnt`, immutable CAS `/pkg`, and `chronolog_proc` imports), or `external` (not re-runnable, so `verifiable: false`).
2. **Claim.** A member says `{ kind, drvRef, outputRef, runtime }` with an ordinary command.
3. **Use.** Every client independently verifies the computation. A client that verifies recomputes (`evaluateClaims` with `{ mode: 'replay' }`); a signer or quorum cannot substitute for that result.
4. **Challenge.** Anyone who re-derives a different output can dispute the claim in `$builders` (`chronolog/builders:attestedBuilders`). At least two independent verifiers, excluding both parties, settle it.
5. **Sanction.** Whoever the verdict shows wrong is distrusted or loses roles. Sanctions are reversible state.
6. **Reopen.** No verdict is final. New verifiers, versions, evidence or proofs reopen it, and a reversal swaps the sanctions. A known-bug `fault` declaration pardons everyone a verdict sanctioned and forces re-derivation of everything that used the buggy function.

## Contents

- [Derivation nodes](#derivation-nodes)
- [Process derivations and views](#process-derivations-and-views)
- [Salted private inputs](#salted-private-inputs)
- [Claims](#claims)
- [Where derivations appear](#where-derivations-appear)
- [Verification policy](#verification-policy)
- [Challenges](#challenges)
- [Sanctions](#sanctions)
- [Reopening verdicts and known bugs](#reopening-verdicts-and-known-bugs)
- [Non-reproducible derivations](#non-reproducible-derivations)
- [Design notes and trade-offs](#design-notes-and-trade-offs)

## Derivation nodes

A `chronolog-drv/v2` node is canonical CBOR in the CAS:

| Field | Meaning |
|---|---|
| `fn` | The pinned function (`cas:sha256-…`): a builder package, a WASI module, or an identifier of an external tool. |
| `profile` | How `fn` runs: `quickjs-inline`, `wasi-cas-v1`, `wasi-proc-v3`, or `external` (not runnable by Chronolog). |
| `inputs` | `[{ name, ref }]` for public inputs, `[{ name, salted, sealed, group, epoch }]` for private ones, sorted by unique `name`. |
| `params` | Canonical JSON parameters. |
| `limits` | `maxMemoryBytes`, `maxFuel`. |
| `verifiable` | `false` for an `external` build, `true` otherwise. |

`evaluateDerivation()` runs a node deterministically (CAS to CAS) and memoizes `drvHash -> outputHash` only for complete recomputations. `derivationInputRefs(node)` and `derivationInput(node, name)` read public inputs.

The `wasi-proc-v3` profile (`putWasiProcV3Descriptor`, format `chronolog-wasi-process-descriptor/v4`) is the primary Chronolog-native Wasm process and process-tree runtime:
- Mounts `chronolog/vfs` demand-paged at `/mnt` with fine-grained path/directory read-set digests (`validateWasiProcV3Reads`), immutable CAS `/pkg/<name>` tool packages (`chronolog-pkg/v1`, `runtime: 'wasi-proc-v3'`, including lazy CAS `tool.libRoot` trees), and ephemeral `/tmp`.
- Exposes direct `chronolog_proc` host imports (`log_query`, `sql_query`, `sql_exec`, `source_query`, `source_push`, `cas_get`, `cas_put`, `sha256`, `sha1`, `deflate_raw`, `inflate_raw`, `spawn`, `await_input`, `poll_event`) and supports resumable continuations with 4 KiB Merkle pages inside `chronolog/proc-tree` (`chronolog-proc-spec/v1`).
- Supports global context-free cross-log memoization when `reads.pure === true`, and execution claims that follow their write in an entry of their own.

A reducer that needs to know what a run read asks for it:
`derive({ fn, inputs, context, reads: true })` answers `{ output, reads }` instead of the output
alone. `reads` (`DeriveReadSet`) is `{ entries, pure }`. `entries` names each drive path the run
looked up, with what is there by content: `{ kind, contentRef, size }` (`contentRef` is the file's
page or blob root, null for a directory; a symlink adds `target`), or `null` for a path that was not
there. The entry never carries an inode, version or modification time, so writing the same bytes
again later gives the same entry. The replica builds it from the answer's stored read set and the
request's drive, so an executing replica and one that took a claim report the same read set. The
flag is not part of the derivation's key, and the answer is charged by its bytes like any other.
A descriptor whose read set names no drive paths (a host descriptor, a pinned process) reports `null`, and so
does a run that read more than a read set holds, whose read set names the drive as a whole.
A refused run (`{ rejected }`) reports no entries and `pure: false`, unless its output was too large.
The content the entries name is readable by the reducer, as the drive it came from is.

`chronolog_proc.user_lookup(namePtr, nameLen, uid, outPtr, outCap) -> i32` looks up
`{ user, uid }` in `context.accounts` (a map or array). A nonempty name takes priority over
`uid`; otherwise a nonnegative `uid` selects a user, and a negative one enumerates users sorted by
UID and then name. The result is `{ ok: true, value }` with `null` for a miss. As with `log_query`,
the return value is the JSON byte length, and `last_out_len` / `read_last_out` can retrieve a
response larger than the provided buffer. Read digests are recorded per lookup, including misses.
Only enumeration (`user:*`) freezes the whole list; adding unrelated users leaves a name/UID claim
valid. Put accounts in `context`, not `inputs.env`, to keep them out of the computation key.

The ordinary command path also exposes `chronolog_proc.topic_write(topicPtr, topicLen, reqPtr, reqLen) -> i32`.
It stages a JSON `{ command, arguments }` in `output.writes[topic]`, returning `0`, `-2` for a malformed
request, `-3` for a topic not named by `inputs.writes`, or `-4` when a run with
`processes: 'posix-processes-v1'` holds no more (`docs/WASI_PROCESSES.md`). Staging neither folds the command nor grants
standing to write: the reducer sends it on in `applies`, and the target authorizes it as the author's own ([derived applies](PARALLEL_FOLDS.md#derived-applies)).

On page logs, a guest's write (`write` on topics granted to `@anyone` or `@signed-in`) admits
commands, not capabilities. Standard data commands accept the kernel-supplied `tx.guest`;
`ctx.can` answers for a guest by what the log gave to everybody, so a program that wants members only
looks at `tx.guest`, and the standard ones that govern keys, disputes and releases refuse guests unless
their config says `guests: true`. The `decide` capability controls which claims count;
explicit guest accounts need a verified sign-in, and bans take precedence. A cached claim needs a
still-eligible quorum when a later invocation uses it, without a policy-only rewind of settled results.

`const trial = await app.simulate(asked)` and then `app.submit({ ...asked, operationId: trial.operationId })` runs nothing a second
time, as long as what it read hasn't changed. Any number of simulations may wait at once. One doesn't publish a fact
or reserve the ID. The write takes over its id and its clock ([a run that takes long](WASI_PROCESSES.md#a-run-that-takes-long)). The command's id (`tx.opId`) is the same in both; `tx.factId` is not a stable derivation input. A different
invocation or changed reads still require normal execution/validation.

### VFS, process snapshots and scratchpads

Use `assertReads` on a `chronolog/vfs` topic to publish a result only if the paths it
depended on still match. Submit the assertion and dependent updates together in one
atomic operation in the same domain. For example, to guard the source of a copy,
capture `stat` when reading the source and include this update before the destination write.

```js
const assertion = {
  topic: 'source',
  command: 'assertReads',
  input: {
    command: 'assertReads',
    arguments: { basedOnReads: { '/in': { opId: stat.opId, version: stat.version }, '/absent': null } }
  }
}
```

The command requires writer admission and leaves VFS state unchanged. A mismatch
rejects the whole operation with `vfs:stale_read` and the path. Unrelated paths can
change freely. Check for `supportsAssertReads: true` in the response to
`{ query: 'describe', arguments: {} }`. Older bindings may reject that query and
will reject the new command. Extra fields in a write don't enforce this check.

`basedOnReads` must be a nonempty map of canonical absolute paths. Each value may
be `null` for absence, a positive integer version, a nonempty string matching the
page root or operation ID, or a nonempty object containing any combination of
`version`, `pageRoot` and `opId`. Every supplied field must match. Malformed read
sets fail with `vfs:invalid_read_set`. Include the operation ID if deletion and
recreation could reuse a version. A directory token alone cannot establish that
a listing is unchanged. Use a broader state precondition for dependencies on listings.

A `chronolog/vfs` binding may set `config.policy`:

| Field | Effect |
| --- | --- |
| `accountsTopic` / `homePrefix` | Under the home prefix, whoever isn't above the policy can write only in their registered user's directory. `ctx.topic(accountsTopic).accounts` maps principal IDs to `{ user, uid }`. The principal is the verified `tx.account`, or `tx.author`; IDs outside `[A-Za-z0-9_.-]{1,128}` are represented as `sha256-` plus their lowercase SHA-256. Creating the home prefix itself with `mkdir` is allowed. |
| `at`, `word` | Who stands above the policy: whoever may `bind`, here or at the place `at`, and who holds `word` there, if it names one. |
| `adminPaths` | Absolute prefixes reserved for them. |
| `lockedPaths` | `{ prefix, topic, flag }[]`: a truthy flag on the named topic locks the prefix for everybody else. |
| `maxFileBytes` | Limits resulting file bytes (UTF-8, decoded base64, sparse growth or inspectable CAS blob length). `writeFile` accepts `casRef` for a raw blob or blob DAG. |

`writeFile { path, pageRoot }` copies a file by reference: the file takes the pages another file
(or an earlier version, as a restore from a past moment does) holds, with the size and page size
those pages record, and no byte crosses again. It must come alone (no `text`, `base64`, `bytes`,
`ref`, `casRef` or `replace: false`), else `vfs:invalid_ref`; a different `pageSize` is
`vfs:page_size_mismatch`, and `maxFileBytes` applies to the copy.

These are write ACLs, not read confidentiality. Direct commands and those another topic sends use the same
policy and normalized absolute paths; `.` and `..` are not path segments. Moves and deletes cannot
cross protected subtrees. Size checks also apply to those above the policy. Bind account and lock-flag
topics in the VFS domain, and govern changes to them separately from file writes.

`chronolog/proc-tree` retains at most 64 step records per process. `fork` can select an existing
checkpoint by `fromStep`, `fromCheckpointRoot`, or both. The child shares the selected checkpoint
and RAM roots without copying their content or refunding spent fuel. `spawn` accepts `initialCheckpointRoot`,
`initialRamRoot`, and `initialFrame`; use `runFirstQuantum: false` to stage a promotion without
running the Wasm yet. `capabilities.vfsAllow` is a narrowing allowlist of `/mnt` path prefixes;
malformed paths are rejected even without an allowlist.

`app.branch({ topic, follow: false, scratchpad: true })` gives a local writable branch to a reader
without conferring any parent-log capabilities. It runs the actual programs and executes local
derivations in a copy-on-write in-memory CAS. Cold reads consult the parent CAS and remote service;
fetches and outputs stay in the overlay. It cannot be shared or published and closing it discards
its local content. Scratchpads do not follow the parent by default.

**Reading a past moment.** `app.readViewAt({ factId })` (or `{ atMs }`) is a `LogReadView` of the
application just after that write in this device's fold order (or after every write at or before
that time), with `at: { factId, authorTimeMs, final, pending, withheld }` and `cost: { reused,
folded }`. Each domain goes on from the furthest engine this device kept at or before the moment
(a copy of the live fold kept every 64 facts, the live or settled fold, a copy an earlier read of
the past kept, else the latest checkpoint at or before the moment, or the genesis) and folds the facts after it with the answers this
device recorded (executed or proved) and the claims it trusts. A session that executes trusts its
own claims there, so its answers outlive a reopen. Nothing runs (an engine it reuses from the live fold gets programs that never run first): a step neither answers stays
pending (`at.pending` names it, and its domain shows the state before its fact), and content is
fetched as the fold asks for it, as in any fold. The view commits to the authority and bindings as
of the moment and to no local view, so its state root and query answers are those of a replica that
folded exactly up to the moment, also after a reopen and on a cold replica. It refuses with
`TIME_TRAVEL_UNKNOWN_FACT`, `TIME_TRAVEL_BEFORE_HISTORY` (before the log, or before a domain's
checkpoint, whose history this device does not hold, other than at a checkpoint's own cut) and `TIME_TRAVEL_NO_ACCESS` (a write in a
private domain this device could not read then or cannot now; `access` says which). Other private
domains it cannot read are left out and listed in `at.withheld`. The owner port serves it
(`RemoteLogApplication.readViewAt`). `app.keepPastCheckpoints(checkpoints)` keeps published
checkpoints (checked as a checkpoint to start from is, and outdated by a later withdrawal) as
starting points, the newest eight per domain, across reopen (also over the owner port; a domain
that starts again from a newer checkpoint after the service dropped history it had not read keeps
the base it leaves the same way): a read at or after one starts there
rather than at the genesis, and a device that started from a newer checkpoint reads the state at an
older one's exact cut (`{ atMs: checkpoint.throughMs }`); moments between them stay before its
history. It is a read: it adds no transition to the fold, so the
bounded fold models are unchanged.

`app.branch({ topic, shared, follow: false, at: { factId } })` starts a branch from that moment,
folded the same way and then run with the log's own programs and latest bindings. A shared one
names the moment as its fork base (the final prefix through a time every fact of which is at or
before it, then the tail through it), which every participant folds. A branch from the past does
not follow the log (`follow: true` is `BRANCH_AT_FOLLOW_UNSUPPORTED`), a rebase returns it to that
moment, and a moment with a pending step is `BRANCH_AT_PENDING`.

In the ordinary `executeWasiProcV3` command path, `fd_read` and `fd_pread` copy only the requested ranges from committed drive files and immutable package blobs into guest buffers. A package directory can be inspected without fetching its `libRoot` index. A file stat reads its blob root to determine logical size. The first write to a committed drive file still materializes a writable copy. Repeated append writes grow that copy geometrically. The per-invocation program cache reuses compiled modules on CAS and query retries while each execution gets fresh guest memory.

Compilers that track header identity by inode can set `inputs.packageInodes` to `"path-v1"`. For descendants of `/pkg`, both directory entries and file stat use 2^48 plus the first 48 bits of SHA-256 over the normalized absolute UTF-8 path. Two headers with identical bytes at different paths therefore have independent identities. Older requests retain their original inode values. This option is part of the derivation key.

The virtual `/dev` directory offers `stdin`, `stdout`, `stderr`, `null`, `zero` and `full`. Stream aliases refer to this invocation's descriptors. Writes to `full` report `ENOSPC`. `fd_allocate` can extend a writable file up to the descriptor's memory ceiling. The separate resumable quantum adapter retains its own descriptor model.

External execution adapters register by profile and function: `runners[profile][fn]`, with an optional `'*'` fallback inside that profile. `createWasiCasRunner()` uses this interface. `quickjs-inline` and `wasi-proc-v3` are built in, and nothing registered under their names stands in for them. The direct evaluator needs a `sandbox` only for `quickjs-inline`. A page log takes no runners: what one device lacked would stop it. A registered runner implements the profile's pinned computation; registering a host callback does not prove its correctness.

## Process derivations and views

A Wasm program run with explicit arguments, environment, standard input, time and random seed is a derivation as well. A reducer runs one through `chronolog:derive`, and its result becomes part of the write that asked for it. `putWasiProcV3Derivation()` stores the same run as a node, which `evaluateDerivation()` and `verifyDerivationOutput()` run without a log and which has the output the log records. See [Deterministic WASI processes](WASI_PROCESSES.md).

A run can end without an output: the program crashed, its fuel was out, or its input was none. A log records that as `{ rejected }`. Outside a log `evaluateDerivation()` throws `DerivationRefusedError` with the reason, so a refusal is never taken for a result, and `verifyDerivationOutput()` answers a claimed refusal that holds with `rejected` in place of `outputRef`.

A bounded computation over a captured input cut can be a derived view. Its artifacts and intermediate cache values need no new fact merely because a worker computed them. `readView()` captures coherent inputs; `createLiveView()` and `createProjection()` can derive revision-tagged presentation values. These host callbacks do not execute in consensus, establish finality or authorize state changes. A supervisor must drive computations that must progress without view subscribers or new input facts.

An application records facts for decisions that select authoritative inputs, schedules, state adoption or external effects. To adopt a newly claimed output as an independently verified process result, it verifies the derivation and checks the captured read set and current ownership/state fences. Effects use the existing settled effect-release and durable-delivery APIs. An attestation authenticates who claimed an output; independent execution establishes the output relative to the named inputs. A deterministic step may consume an explicitly authorized application checkpoint as its starting CAS input without claiming independent proof of the seed's earlier history. This does not change the default page-log checkpoint policy.

## Salted private inputs

A node in the public partition (served by mirrors, readable by the blind host) must never confirm a guess about private content: the plain hash of a private tree is computable by anyone who guesses its bytes. So a private input is stored salted:

- `salt = HKDF-SHA256(epochKey, info = "chronolog/drv-salt/v1:<group>:<epoch>")`
- `salted = sha256(salt ‖ hash)`
- `sealed = AES-256-GCM(HKDF(epochKey, "chronolog/drv-seal/v1:<group>:<epoch>"), nonce = salted[0..12], hash)`

The node records the key group and epoch. A member opens the input with that epoch key (`openSaltedDerivationInput`, or `evaluateDerivation({ saltKeys })`) and the opening is checked against `salted`. A member holds the keys of the epochs it was given lockboxes for, so old nodes stay openable to it. The host and the public see only `salted`, which is not a CAS link. The seal is deterministic (synthetic IV), so every member who salts the same input builds the same node bytes and the same `drvRef`.

Salting is the default: `putDerivationNode(cas, node, 'public')` rejects an unsalted input that the store holds only in the private partition (`DRV_PRIVATE_INPUT_UNSALTED`). Build input lists with `derivationInputs([{ name, ref, private: { group, epoch, epochKey } }, …])`. Public inputs stay unsalted. A node stored in the encrypted partition is sealed as a whole and does not salt its inputs.

## Claims

A claim is a member's word that a derivation has an output. It is an ordinary command, and whoever wrote the command says it: there is no signature besides the log's own, and nothing to relay for somebody else.

```ts
{ action: 'claim', kind: 'build' | 'publication', drvRef, outputRef, runtime }   // on $builders. A third kind, 'execution', is below
```

| Kind | Derivation | Output |
|---|---|---|
| `build` | A reducer or library package built from source | `chronolog-pkg/v1` |
| `publication` | A page release built from the source commit's tree | `chronolog-tree/v1` |

`$builders.claims[id]` keeps it with its author (`signer`). The id is a hash of the author and the four fields, so the same words of two people are two claims, and saying it twice changes nothing. `app.query('$builders', { kind: 'claim', id })` finds one.

An author can't take a claim back, so it can be challenged for as long as it stands. 256 claims of one author are kept. A further one takes the place of their oldest if that is over 30 days old, and is refused as `claim_limit` otherwise. A claim is never dated before one that was there already, so dating it back doesn't get rid of it sooner.

In a registry (`chronolog/registry`), `attest { kind: 'build' | 'audit', outputRef, … }` says the same of a package, and `audit` gives a verdict on it (`approved` / `revoked`).

Mirrors serve content by its hash and no claims: a claim counts by who may write in the log that has it. No claim, and no number of them, shows that an output is correct. That takes running the derivation, or a proof.

## Where derivations appear

- **Bindings and packages:** a `bind` fact names a module ref (a package's outputRef). The package itself carries no provenance; a `chronolog/registry` release names its `derivation`, and builder claims bind that derivation to the package.
- **Publications:** a `chronolog/publications` release built from source carries `treeRoot` (the outputRef), and `derivation`. Where the log has `$builders`, it also names a `publication` claim that stands there (`claim`), by the publisher or one of the builders. Without `$builders` the publisher's own command is the word. The input is the source commit tree, salted when the source is private.
- **Checkpoints:** an owner or admin device signs a checkpoint of a domain's fold state at its final cut (`session.publishCheckpoint(domain)`); readers start from acceptable checkpoints as the [page-log checkpoint rule](CRDT_CONTRACT.md#page-log-checkpoints-readers-start-from-them) describes.
- **Claims in entries:** `@chronolog/derivations` carries claims and challenges as notes in a page log's entries (`claimNote`, `challengeNote`). They stand in an entry of their own and name the write whose run they are about.
  - **A write goes out before its programs run**: to its peers and to the service, as soon as it is signed and stored. The others can run it meanwhile, and nobody else's write makes it run again.
    Whoever is there and can compute runs it at once, waits for nobody, and needs no claim.
  - **Who waits for a claim.** A device that trusts the author, sees them online (presence) and is spared something: it would have to fetch the program first, or it measured itself as slow
    and expects a second or more, by what the program last took. It leaves the step unexecuted for about as long as the run would take it, at least two seconds and at most two minutes, and says so
    to all who are there by a live signal (`chronolog:claims`, never in the log). When nothing came by then it runs the step itself, as it does at once for everything else, and for a topic that its user acts on.
  - **Who claims, and when.** Every device by the same rule, for its own writes and for those of others that it ran. No option changes it, and an operation costs one signed entry while those who are there compute it.
    - *Somebody waits* (`chronolog:claims`): at once, and then what came together: 0.15 seconds later, and where claims keep following one another after twice as long each time, up to 1.5 seconds. The author goes first. Three seconds later, if the claims that were asked for aren't there, comes the next of those who are online, by their ids. Who has said that it runs nothing, or may not `decide`, is passed over.
    - *Somebody else is online and nobody waits*: nobody claims. They run it themselves.
    - *The last one there* claims what nobody claimed yet, for all who come later: in one entry, once nothing ran for 15 seconds and it has been alone that long, at the latest five minutes after the first, and when it closes. At most the newest 256 runs, and none that lay in the log before the device opened it (more than five minutes).
    - Without presence a device can't know whether another claims the same, so it claims its own writes only, after the quiet, and nothing when it closes: a script that writes something and ends makes one entry. A guest claims only its own in any case. A device that shall compute for others needs presence.
    All of this is advice: whoever says something wrong costs the others an entry or a wait that has an end, and what a claim counts for doesn't depend on it.
  - **What a run reads, whoever folds the topic can get.** The service takes no entry before it holds the content that the entry declares, a run reads private content of its own domain's readers only, and whoever joins later is sent the keys of
    every epoch. So no run needs a claim for what it read. What a run *made* goes out with no entry: a write that names it, from a device that hasn't heard of the run yet, stays in the outbox until that device has caught up and made it too. If it is nowhere even then, the write is refused.
  - **What is claimed.** What costs the others less to be brought than to run: what is new in it may
    hold 64 KB, and 64 bytes more for each unit of fuel the runs computed for (10,000 instructions of WebAssembly). What they read and wrote doesn't count as work. Sending it brings along what runs before it left and nobody claimed, so what those were worth counts too. One rule for public and private domains.
    Whoever takes claims only (`policy: { mode: 'claims-only' }`) says so when it asks, and then gets it at any size. Where nothing is claimed the others run it.
    The build of a program goes along with the claims of a public domain's runs, up to 4 MiB, and never costs an entry. Making a larger one again takes seconds, less than most devices need to send it.
  - **When its content is sent.** The claim only names things. If all of it is small (64 KB) it goes with the claim in one request. Otherwise it goes after the claim has landed, and nobody waits:
    whoever finds a claim without its content looks for it once and then runs the step. So it's no harm if the author leaves before it was sent.
  - **In a private domain** a run comes to the same as in a public one: it names the files and lists it writes by their own hashes, and nothing in its record depends on the group's key.
    The claim also says where the sealed copies lie (`context.sealed`), for the readers of the domain alone, since the claim is sealed too.

## Runs that somebody else makes

A member can have a named other one run something: a server of their own, or a friend's. The input can be sealed to that executor. All of it is commands on `$builders`; the forms of request, box, output and opening are in `@chronolog/derivations/runs`. What is decided here stands in `packages/derivations/src/execution-rules.ts`, which the program is bundled from and the models run.

| Command | Who | Input | Refused with |
|---|---|---|---|
| `serve` | a member, for themselves | `{ key, maxFuel }`: their ML-KEM-768 key in base64, and the most fuel for a run. `{ key: null }` ends it | `invalid_executor`, `executor_limit` (256) |
| `request` | a member | `{ request, deadlineMs }` | `invalid_request` (also if it is given more than 30 days), `executor_unknown`, `executor_distrusted`, `fuel_over`, `deadline_passed`, `request_exists`, `request_limit` (64 open for each asker, 1,024 without a claim in all) |
| `claim`, `kind: 'execution'` | the executor whom the request names | `{ kind, drvRef, outputRef, mode, output, runtime }` | `invalid_claim`, `request_not_found`, `not_the_executor`, `request_refused`, `claimed_already`, `other_mode`, `late`, `units_over`, `claim_limit` |
| `refuse` | the executor, before a claim and the deadline | `{ request, code }`: `unreadable`, `other_run`, `incomplete`, `too_much`, `terms` or `busy` | `request_not_found`, `not_the_executor`, `request_refused`, `claimed_already`, `late`, `invalid_refusal` |
| `missing` | the asker, once, while the claim's time runs | `{ request }` | `request_not_found`, `not_a_party`, `not_claimed`, `asked_already`, `late` |
| `show` | the executor, after `missing` and in time | `{ request, output }` | `request_not_found`, `not_the_executor`, `not_asked`, `late`, `invalid_output` |
| `open` | asker or executor of a sealed request | `{ request, opening }` | `request_not_found`, `not_a_party`, `invalid_opening` |

Guests need `guests: true` in the config for each of them. Who is distrusted can't serve, ask or claim (`signer_distrusted`).

- **What is claimed** is 40 bytes in hex: a hash of the result, and the units of fuel. `drvRef` is the request's id, `output` the content itself, sealed if the request is. Nobody may claim 40 bytes `ff`: that is what checkers say of an output that can't be had or opened.
- **Deadlines hold.** The program asks `ctx.before(deadlineMs)`, so the voters close the domain past it, and a claim can't be dated back afterwards ([finality](FINALITY.md)).
- **A request ends one way:** claimed, refused or late. Once it was refused or is late, the same may be asked again.
- **Accepted** is a claim after `executionWindowMs` (24 hours unless the config says otherwise, from a minute to 30 days) without an open challenge. It can be challenged for as long as it stands, also after that.
- **An output that nobody gets.** An executor can claim the right bytes and keep the content back. The asker then says `missing`, and the executor has one more window to `show` it. Silence loses: the claim is `withheld`, and never accepted. Nobody is distrusted for that alone, since no one else can tell who is right. If what is shown doesn't open, or somebody else can't get it, they challenge with `ff`, and the verifiers judge. Once it was shown, the time to challenge starts anew.
- **Room:** 256 execution claims are kept for each executor, apart from their other claims. One whose time is over and which isn't in dispute makes room for a new one, and its request goes with it. Of the requests without a claim the oldest ended one makes room.
- **Nothing is asked again by itself.** If a run fails or is late, the asker asks anew, or asks somebody else.

`query { kind: 'executors' }` names who serves. `{ kind: 'request', id, atMs }` gives one request with its claim (`said`) and its `state`, `{ kind: 'requests', state, atMs }` all in a state: `open`, `late`, `refused`, `claimed`, `disputed`, `refuted`, `withheld`, `doubted` (the executor is distrusted), `accepted`. `atMs` is the time up to which the domain is final, `session.finality().finalThroughMs`, and never the clock: nothing writes that a time is over. Without it `late`, `withheld` and `accepted` aren't told.

## Verification policy

`evaluateClaims(derivation, entries, policy, replayFn?, sanctionedSigners?)` decides whether a derived output is usable and says on what basis:

- `{ mode: 'replay' }` recomputes the derivation (`replayFn`) and accepts only its own result (`basis: 'executed'`). Claims are provenance or mismatch evidence; signers whose claims contradict the replay are reported as sanctions (`invalid_claim_output`).
- `{ mode: 'm-of-n', threshold, trustedSigners }` and `{ mode: 'spot-check', ... }` accept an output that `threshold` trusted signers, named by their ids, claim (`basis: 'claimed'`): an explicit trust choice, not independent verification.

The evaluator drops every claim of a signer that claimed two outputs for one derivation (`equivocators`), refuses ambiguous quorum ties (`ambiguous: true`) instead of choosing by encounter order, and separates claims about an earlier derivation hash (`staleClaims`, never treated as fraud) from conflicting ones. `evaluateDerivation()` and `verifyDerivationOutput()` in `@chronolog/materializer` recompute a derivation with durable `drvHash -> outputHash` memoization. External, non-reproducible build claims remain provenance and cannot produce a verified computation result.

## Challenges

Where `$builders` is bound with `config: { policy: { word } }`, that word takes the place of `bind` in all that this page says about `$builders` ([who may](RIGHTS_IN_PROGRAMS.md#a-word-in-place-of-bind)).

A challenge is a command on `$builders`:

```ts
{ action: 'challenge', claim: id, recomputedOutput }
```

The command's author is the challenger, and `claim` is the id of a claim that stands in `$builders`. The reducer never re-derives anything itself. One challenge exists per claim, and each challenger may hold at most `maxOpenChallenges` (default 8) open.

**What resolves a challenge is an explicit governance policy, not independent computational proof.** That two people got different outputs shows that they disagree, not who is wrong, so a challenge alone decides nothing. Eligible verifiers re-derive outside consensus, and each says what they got:

```ts
{ action: 'vote', challenge: id, outputRef, runtime }
```

Builders, auditors, `verifiers` and whoever may `bind` there are eligible. Guests aren't, unless the config says `guests: true`. The claim's author, the challenger and any distrusted key are not. One verifier has one vote in a round. The first output that enough of them agree on resolves the challenge, and the verdict says that it rests on their word (`basis: 'claimed'`):

- `claim-refuted`: the challenger was right, and the claim's signer is sanctioned;
- `claim-upheld`: the challenge was false, and the challenger is sanctioned;
- `both-refuted`: they found a third output, and both parties are sanctioned.

How many are enough says `verdict` in `configure`, a rule as the log's own decisions have them ([powers](POWERS.md)): `{ need: 2 }` unless said otherwise, a number up to 64, or more than a part of the named verifiers, `{ need: [2, 3] }`. `kinds` has other rules for claims of a kind: `{ need: 2, kinds: { execution: { need: 3 } } }`. Each of them has to take two voices or more, and whatever the rule says, one voice never settles anything. No `voteMs`: nothing here counts by itself.

A verifier who voted for a different output is sanctioned as well. Every replica folds the same ops in canonical order, so all peers agree once they hold the refutation and its evidence.

**Evidence for re-derivation.** A verifier needs the derivation's inputs. For builds and publications these are CAS trees from peers or mirrors (`GET /cas/sha256-<hash>?subgraph=1`). For a state or checkpoint claim they are the domain's signed facts up to its cut, from peers or the service. A claim about the state does not replace them.

## Sanctions

The sanction policy lives in `$builders`: `sanctions.onRefuted` and `sanctions.onFalseChallenge`, each `'distrust'` (default) or `'revoke-role'`.

- A sanctioned key is recorded in `$builders.distrusted` and emitted as `$builders.sanctioned`. Its future claims are ignored on the page: by `chronolog/publications` (as publisher or claim signer), by challenges and votes, and by clients that pass the distrusted keys to `evaluateClaims` (`sanctionedSigners`).
- Signer sanctions affect whether its claims count under the relevant governance policy. They do not create a weaker computation-verification mode: every ordinary session snapshot candidate requires independent original-fact replay, regardless of the sealer's status.
- `revoke-role` also removes the key from `builders`, `auditors` and `verifiers`.
- A refuted host notary (`kind: 'checkpoint'`) is distrusted like any signer. `session.derivations.sanctions()` lists it with its kind so owner UIs can surface it.
- Whoever may `bind` there can lift a sanction with `{ action: 'pardon', signer }`.
- Sanctions are reversible state, never deletions. Each `distrusted[pk]` entry lists the verdicts (`by`) that sanction the key and the roles it lost. Lifting the last one restores the key and its roles. `sanctionLog` keeps the history (sanction, lift, pardon). A cleared key's claims count again from that log position.

## Reopening verdicts and known bugs

A bug in a reducer, the replay engine, the bundler or a verifier can make honest parties disagree, so no verdict is final.

- **Reopen:** `{ action: 'reopen', challenge, outputRef?, runtime?, evidence? }` reopens a settled or faulted verdict. It must bring something new: the vote of a verifier who has not voted on it before, a verifier `runtime` (version) not used before, or an `evidence` ref not cited before. An identical re-challenge is rejected (`reopen_not_new`). The new round needs enough voices of its own. When it settles, the previous round's sanctions are lifted, and everyone now shown wrong is sanctioned: the claim's signer, the challenger, or a voter of any round. At most 8 rounds per challenge.
- **Fault, not fraud:** whoever may `bind` there declares `{ action: 'fault', fn, challenges, notes? }`, naming the buggy function's hash. Every sanction those verdicts applied is lifted, no one is sanctioned instead, and the verdicts become `faulted`. `$builders.faults[fn]` flags every derivation using `fn`. Clients re-derive those whatever their policy, under the fixed version. A faulted verdict can be reopened once a fixed verifier exists.
- Every peer folds the same ops in canonical order, so all of them agree on each round, lift and fault.

## Non-reproducible derivations

`packReducers` builds are verifiable. The `fn` is a pinned `esbuild-wasm` (its exact version and the SHA-256 of its WebAssembly binary and JS glue, `ESBUILD_BUILDER_REF`). The inputs are `src` (a tree of every file the bundler reads: workspace files relative to the pack root, npm files by their path under `node_modules/`), `lock` (`chronolog-pack-lock/v1`: the entry and every import's resolved file, or `null` for an external) and `dep:<name>` (Chronolog dependencies). The params are every bundler option. The build runs over a virtual file system that serves only those inputs, so output never depends on the host's path, environment or clock. Verifiers register `createPinnedBuildRunner()` for `ESBUILD_BUILDER_REF` and re-derive the package byte for byte. Only a tool Chronolog genuinely cannot pin or re-run is `profile: 'external'`, `verifiable: false`. `evaluateDerivation` refuses it (`DerivationNotVerifiableError`), so verifiers accept it only on an authorized claim. Policy can require verifiable publication builds: `$builders.requireVerifiable = { publications: true }`. In consensus, the reducer reads the node from public CAS, decodes it fully and validates its shape exactly as `assertValidDerivationNode` does (`std/programs/shared/drv-node.mjs`), then requires `verifiable: true`.

## Design notes and trade-offs

- **What has a deadline.** A requested run and the time in which a claim of it can't be accepted yet: voters close the domain past them. A challenge has none. It simply stays open until enough verifiers agree, what it is about isn't accepted meanwhile, and every verdict can be reopened.
- **No single party flips state.** It takes at least two verifiers and neither party, and the vote of somebody who may `bind` counts as one vote. Until enough agree, a challenge sanctions nobody. A client with a quorum-trust policy keeps its fast path: a lone false challenger cannot degrade it.
- **Local before global.** Each client acts on its own recomputation at once (it uses its own output and distrusts the signer locally). The on-log sanction comes later and applies to everyone.
- **Rejected alternatives.** Administrator-only confirmation lets one key flip a verdict. In-consensus re-derivation for small derivations would split the fuel and dependency model into two cases. A timeout that settles an unanswered challenge would let whoever keeps the verifiers quiet win.
- **Future work: proofs for disputes.** Claims are settled by verifiers' votes plus reopen, and cautious clients re-derive locally. Two options would let one bounded step settle a dispute:
  - **Per-module derivation chains:** one drv per bundled module or chunk, so a dispute re-runs one module in consensus.
  - **WASM execution checkpoints:** a Merkle root over linear memory and machine state every K instructions, with one-step re-execution. This is general but a large job.
- **Governance stays trusted.** Administrators choose who may verify. A compromised administrator quorum can appoint colluding verifiers. That risk is the same as for any change to the log's authority.

## Sharing pinned public builds

Use `createPureBuildCache` from `@chronolog/peer-session/mirror` for a package or tree whose output root is already known independently, for example from a lock file or a previous local build. The pinned output is what is trusted, so nobody has to vouch for it again.

```js
const cache = createPureBuildCache({ mirror })
const pin = { pure: true, drvRef, outputRef }
await cache.publish(buildCas, pin)
// A different log with the same public derivation can restore the pinned output.
if (!await cache.restore(consumerCas, pin)) await rebuildLocally()
```

Only the public output closure is published. The cache rejects salted inputs and private or missing output nodes before upload. Restore takes the pinned output and no other, verifies all reachable node hashes and requires a complete closure within 16,384 nodes and 64 MiB. A failed transfer is a cache miss. These are artifact transfers. Deterministic folds retain their execution policy, and no remote answer is inserted into the verified execution memo.
