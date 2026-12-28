# Lifecycle of a write on a page log

This guide follows one write on a page log (`LogApplicationSession`) from authoring to a final outcome. The formal rules are in the [CRDT contract](CRDT_CONTRACT.md) and [sovereign domains](SOVEREIGN_DOMAINS.md).

## 1. Authoring

`app.write(topic, command, input)` and `app.submit({ updates, operationId?, expects? })` sign one entry with the device's ML-DSA-65 key and store it before any network I/O. All updates of one submission belong to one domain and apply atomically.

- With an `operationId` the write happens once on this device however often it is submitted: a double click, a reload or a lost reply returns the write already made. The id is signed in as the request's id, so programs see it as `tx.operationId`, and a retry signed on another device of the same author is the same request to them.
- A write on a private domain is encrypted under the domain's current group epoch key.
- `app.simulate(submission)` folds a submission into a fork of the device's local state and returns each part's outcome and the states of the topics that you name (`states`), without storing or sending anything. `app.submit({ ...submission, operationId: trial.operationId })` makes it.
- `app.submit({ ...submission, mayOnlyRead: true })` answers without sending if the programs end in a moment and changed nothing (`stored: false`, with the outcomes). Otherwise it is a write like any other.

## 2. The returned operation

`submit` returns a `LogOperation`:

- `materialized()` resolves with the outcome as this device folded it. Apps act on it at once; nothing waits for finality. It rejects with `FOLD_INTERRUPTED` only where this device stands
  still before the write at a step that failed here several times: `status.interruptedFolds` says at what, the write stays, and `operations.retry(operationId)` goes on.
- `finalized()` resolves once the outcome is final under the domain's finality policy, or `rejected` with `late` or the service's code if the write was refused.
- `inspect()` reports where the write stands.

A provisional outcome can change when an earlier-authored write arrives later. A final one never changes.

## 3. Ordering and folding

Each domain's sequencer settles its facts into an order, and the domain fold runs each bound topic's pinned program over them. Facts carry no causal links, so the same facts and bindings give the same state whatever order they were discovered in. `app.history({ cursor, topics, final })` lists the log's commands in authored order with each part's outcome and whether it is final.

## 4. Reactive views and side effects

Late earlier writes can revise topic states, SQL rows and events, so:

- derive UI state from coherent reads with `createLiveView(app, derive)` and keep drafts separate (`createViewStore`), rather than accumulating arrival events;
- for durable external side effects (webhooks, notifications), use `createSessionEffects(app)`, which releases an effect only once its release record is in the final prefix;
- for writes that depend on reads, pass `expects` to `submit`: each `{ topic, entry }` names the topic's last accepted write the author saw (`null` for an untouched topic), and the write applies only if that still holds when it folds. A write may expect something only of topics of its own domain.

## 5. Checkpoints

An owner or admin device publishes a checkpoint of each domain as facts settle: after `checkpoints.publishEvery` of them, or after any number once nothing more settles for `checkpoints.quietMs` (15 s). So a small page has one too. A new device starts from an acceptable checkpoint and folds only the facts after it; replay from the genesis is opt-in (`checkpoints: { trust: 'none' }`). See [page-log checkpoints](CRDT_CONTRACT.md#page-log-checkpoints-readers-start-from-them).
