# HTTP waits in the process tree

A resident Asyncify guest asks for an external observation without performing network I/O during replay. The account that owns the process releases the request: its own device asks the person, performs the request and submits an ordinary signed delivery that records both the decision and the response. Replay consumes that recorded observation. No other device, including an administrator's, can complete the wait.

## Guest ABI

Compile the guest with `compileWasmContinuation(..., { allowWasi: true, maxMemoryBytes })`. Import `chronolog_proc.await_http(ptr: i32, len: i32) -> i32` with a UTF-8 JSON `chronolog-http/v2` request. A request is at most 8,192 bytes. Include an HTTPS URL, method, and a unique ID. Only a symbolic secret binding may be included. Any data in this request becomes part of process state.

```json
{"format":"chronolog-http/v2","id":"weather","url":"https://example.org/weather","method":"GET"}
```

A `GET` may name up to 63 more addresses of the same site in `also`, each once. The owner approves the site, the device fetches all of them at the same time, and one delivery answers them, so a program that needs a hundred files pays for two steps and not for a hundred. The answers stand in the order the request names the addresses, whatever order they arrived in. `accept` (1 to 128 characters) is the one request header a program sets.

```json
{"format":"chronolog-http/v2","id":"files","url":"https://example.org/a","also":["https://example.org/b","https://example.org/c"],"method":"GET"}
```

Loop at a metered poll, as for `await_input`. A return of zero asks the VM to suspend at the next poll. A negative return indicates malformed input. A positive return gives the length of the UTF-8 receipt, available via `chronolog_proc.read_last_out`.

```c
int bytes;
while ((bytes = await_http(request, length)) == 0) {}
if (bytes > 0 && bytes <= capacity) read_last_out(receipt, bytes);
```

A program that cannot import `chronolog_proc` (CPython's `pip`, a shell) makes the same wait through [`/dev/chronolog`](WASI_PROCESSES.md#host-calls-through-devchronolog): write `{"call":"http","request":{"id":"weather","url":"https://example.org/weather","method":"GET"}}` and a newline, then read until end of file, retrying a read that answers `AGAIN`. It reads a JSON line with the status, headers, SHA-256 and length, then the response bytes, whether the receipt inlined them or stored them as a blob.

## Gateway

Query the settled process topic with `{ query: 'list', arguments: {} }`. A process with `status: 'waiting'` and `waitReason: 'http:' + proc.httpRequest.id` has an outstanding request. The owner's device releases only its own account's processes (`proc.owner`). Keep network release separate from the fold, and remember a dispatched request on the device so a reload does not send a write twice. A fork can share a suspended checkpoint and request while its PID, incarnation and step are distinct.

```js
const { incarnation, checkpointRoot, stepId } = proc.pendingContinuation
const fence = { incarnation, expectedCheckpointRoot: checkpointRoot, consumedStepId: stepId }
const input = { command: 'deliver', arguments: {
  pid: proc.pid, kind: 'http', requestId: proc.httpRequest.id,
  data: receipt, step: true, fence,
} }
```

Only a device of the process owner's account can resume this wait. The owner is the account (or, with no account, the device key) that spawned or forked the process, recorded as `owner`. Administrators have no special standing for HTTP deliveries, so a page never needs a device that runs requests for other members. Any other deliverer is refused with `proc:http_owner_required`. The `deliver` permission rule still governs `stdin` and `message` deliveries.

The delivery carries a `chronolog-http-response/v2` receipt. The ML-DSA-65 signature of the delivering fact covers it, so a browser tab whose device key stays in its Worker can record one. The reducer checks:

- `signer` names the delivering device (the fact's author) and `logId`, `id` and `requestDigest` (SHA-256 of `chronolog/http/request/v2:` plus the canonical request) match the pending request.
- `origin` is the lower-cased `https://host[:port]` prefix of the request URL, the origin the person approved.
- `approval` is `once`, `origin` (remembered for that origin) or `denied`.
- A refusal has `approval: 'denied'`, `error: 'denied'` (the person said no) or `'invalid'` (the device would not show the request, for example a URL whose parsed origin differs from the displayed one), and no `via` or response fields.
- An approved request names `via: 'direct'` (the device's own fetch) or `'tendriller-relay'` (a host relay used only when the origin refuses cross-origin requests). It has either a response (`status`, `sha256`, optional string `headers`, and inline `base64` or a CAS `bodyRef` with its `content` reference) or one fetch `error`: `blocked`, `network`, `timeout`, `redirect`, `too_large`, `rate_limited`, `uncertain` or `undeliverable` (the response came, and the log refused for good the step that takes it in, as when the program crashes on it).
- A response to a request with `also` has `parts` in place of `via`, `status` and `headers`: one for each address in order, either `via`, `status`, `length` and optional `headers`, or an `error` with its `via`. Its body (`sha256`, and `base64` or `bodyRef` with `content`) is those of the parts one after the other, at most 16 MiB. A part `{"error":"deferred"}` had no room left in it: the program asks for that address again.
- No other fields appear, and the receipt is at most 16 KiB.

A denial or failed fetch therefore ends the wait with a signed error the guest can read, instead of leaving it pending. The guest receives the receipt bytes through `read_last_out`. The device remains responsible for protecting credentials, verifying external responses and publishing content in the correct privacy partition.

## Timers and inspection

The tree includes `inboxLen` so an alarm handler can check for queued work without fetching message bodies. A process waiting for a specific HTTP receipt still needs that receipt even if its ordinary inbox has messages.

For private arrival-ordered domains, stage an effect through ordinary topic commands. Store large bodies with `content.put(bytes, { visibility: 'private', group, deduplicate: true })` and retain the complete encrypted reference alongside `bodyRef`. A cold group member can then recover the bytes. The derivation runtime still refuses private domains because execution claims currently refer to public output and read-set nodes.

Use `{ query: 'tree', arguments: {} }` for deadline, open FD numbers, fuel, hierarchy and continuation metadata. Cumulative fuel is a decimal string, since long-lived processes can exceed JavaScript's safe integer range. For a timer, send `{ command: 'step', arguments: { pid, deadlineMs, fence } }` with the exact observed `nextDeadlineMs`. Fact author time must reach that deadline. A successful input timeout enqueues a `timer` event before the step so the guest can leave its wait loop. An early timer, a stale continuation or a bare step while waiting for input is refused.

## Process capabilities

Set a ceiling on the topic binding with `config.capabilities`. A spawn or fork may include a narrower `arguments.capabilities`. Each omitted field inherits its ceiling. An empty list grants no access of that kind.

```json
{
  "vfsAllow": ["/mnt/home/bot/"],
  "topicWrites": ["vfs", "db/bot", "source/bot"],
  "fuelBudget": 50000
}
```

- `vfsAllow` matches whole path segments after resolving dot segments. It covers the checkpointable host's file opens and deletes. A narrowed child loses access to excluded open files and pending changes on resume. Forking still inherits guest memory, so start a fresh process when RAM must remain confidential.
- `topicWrites` limits which VFS may consume staged writes. Explicit database or source topics also enable the `sql_exec` and `source_push` imports for those exact destinations. The destination must name the process topic in `config.takesFrom`, and still authorizes each write as its author's. The fold hands them over in the same fact, to the drive and every topic a step wrote to ([writes to topics](WASI_PROCESSES.md#drive-files-in-wasi-proc-v3)): files of a process whose `topicWrites` lack the drive refuse the step (`proc:topic_denied`). Without explicit grants these imports return -3.
- `fuelBudget` enforces a lifetime ceiling regardless of the requested renewal policy. Forks retain consumed fuel. A fresh spawn gets its own per-PID allocation. Per-process limits complement the log's aggregate fuel policy.

Use a binding ceiling when writers are untrusted. Per-spawn restrictions alone cannot prevent an authorized writer from requesting an independent root process.
