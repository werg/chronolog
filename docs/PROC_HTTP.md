# HTTP in the process tree

A program reaches the world outside through the device of the person it runs for. A run by itself reaches nobody: it is the same for everybody who repeats it. A job says in its record what it asks and for whom, that person's device asks them, fetches, and
delivers what comes as ordinary commands, which every replica then has. A [one-shot run](#in-a-one-shot-run) says it to whoever makes it, and is made again with the answer.

- [`/dev/http`](#exchanges-through-devhttp) is a descriptor for one exchange, whose answer the program reads as it comes. Many can be out at once.
- [`await_http`](#one-request-at-a-time) waits for one request and gets the whole answer in one receipt. `/dev/http` replaces it.

## Exchanges through /dev/http

`/dev/http`, opened for reading and writing, is one exchange, for any program that can open a file.

```sh
exec 3<>/dev/http
printf '%s\n' '{"method":"GET","url":"https://example.org/weather","headers":[["accept","text/plain"]]}' >&3
cat <&3
```

1. **Write the request**: a line of JSON with `method`, `url`, `headers` (pairs of a name and a value; may be left out) and `length` (0 if left out), then `length` bytes of body. The writes may be cut anywhere. With the last byte the request is out, and
   the descriptor takes no more: `PIPE` (64), or a short count for a write that goes past it.
2. **Read the answer**: a line of canonical JSON, then the body as it comes, then the end of the file.
   - `{"headers":[["content-type","text/plain"]],"status":200,"url":"https://example.org/weather"}`
   - `{"detail":…,"error":…}` where there is none, and the end of the file after it. `detail` is for people and may be missing.
   - An answer that breaks off after its first line: what came can be read, then every read is `CONNRESET` (15).

| `error` | |
| --- | --- |
| `denied` | the person said no |
| `blocked` | the site doesn't answer pages, or the device doesn't go there |
| `network`, `timeout` | nothing came |
| `too_large` | more than is taken: here a body of over 64 MiB, or the bodies of all open exchanges over the memory of a process |
| `offline` | nobody is there who could ask, as in a one-shot run whose inputs have no `answers` |
| `uncertain` | it may have been sent, and nobody knows how it ended |
| `invalid` | the request is none |

It is a stream socket for all else: `fstat` says so (`stat` of the path: a character device), it blocks or answers `AGAIN` (`NONBLOCK`), works with `poll` (a write never waits), `dup`, `fork`, spawn actions and `SCM_RIGHTS`, and
`sock_recv` and `sock_send`. `sock_shutdown` for writing ends a request that is not whole, which is `invalid`. When the last descriptor is closed the exchange is over: it leaves the record, and the device stops.

- **Where.** In long-running jobs, and in [one-shot runs](#in-a-one-shot-run) with `posix-processes-v1`. In others the path is `NOENT`. A run that opens it or finds it in `/dev` can't be proved (`WASI_PROCESS_NOT_PROVABLE`). An open that isn't for both
  reading and writing is `ACCES`.
- **Limits.** The first line 64 KiB, a URL 8,192 characters, 256 headers; 256 exchanges open in a job, then `MFILE`.
- **What is refused** (`invalid`, with a `detail` that says what): another scheme than `http` and `https` (whether `http` goes out is up to the device), a user in the URL, characters outside ASCII there, `CONNECT`, `TRACE` and `TRACK`, a body with `GET` or `HEAD`, fields that the line doesn't have, line breaks
  in a header. What the program still writes is dropped, so that it comes to read why.
- **What is left out quietly**, since clients send it always and a browser says it itself: `host`, `connection`, `content-length`, `transfer-encoding`, `accept-encoding`, `expect`, `keep-alive`, `te`, `trailer`, `upgrade`, `proxy-*`, `sec-*`, and `cookie` unless it holds
  a placeholder of the vault (`chronolog-secret-` and 32 hex digits). A fragment is cut off.
- **A fork of the process** (`fork` of the process tree) has the descriptors, but the answers go to the original: the fork reads `uncertain`, or `CONNRESET` after a first line.

### What the device sees

The record of the process lists what is out, first by number: up to 64 exchanges or 16 KiB (one at least). The others follow as these are over.

```json
"exchanges": [{ "id": 3, "digest": "9f…", "method": "POST", "url": "https://example.org/v1/messages",
  "headers": [["content-type", "application/json"]], "body": { "refs": ["cas:sha256-…", "cas:sha256-…"], "bytes": 5242880 },
  "n": 2, "got": 4096, "taken": 1024 }]
```

- `id` counts up from 1 in the life of a process. `body` is `null` without one. Else its bytes are those of the blobs `refs`, one after the other: 4 MiB each and the rest in the last, in the process topic's partition. (A page reads and stores no blob of over 16 MiB, and a body has up to 64.)
- `headers` with more than 2 KiB of JSON are one blob, `{ "ref", "size" }`: the same array, never over 64 KiB, since the first line isn't.
- `account` is whose process asks, where that is not the job's owner: in a shared terminal, whoever typed the line ([whose writes a step sends](WASI_PROCESSES.md#whose-writes-a-step-sends)). It stays that of the process when the last byte of the request was written. Their
  device asks them, fetches and delivers. No other can, so nobody lends their rights, keys or address to what another typed.
- `device` is the one that account last typed on, where that is not the one that started the job. Of several devices that show the terminal this one does it, so that a request goes out once. The reducer takes an answer from any device of the account, as it does from the owner's: another one may go on where this one is gone.
- `digest` is the SHA-256 (hex) of `chronolog/http/request/v3:` and the canonical JSON of `{ method, url, headers, body }`, with the headers themselves and `body` as `{ sha256, size }`, of all its bytes, or `null`.
- `n` parts of the answer have come, with `got` bytes of the body, of which the program has read `taken`.

The field is missing when nothing is out. `waitReason` is `input` for a job that waits for nothing but answers.

### Delivering

```js
{ command: 'deliver', arguments: { pid, kind: 'http', incarnation: proc.incarnation, step: true, answers: [
  { id: 3, digest, n: 0, approval: 'origin', via: 'direct', signer: deviceId,
    parts: [{ head: { status: 200, headers: [['content-type', 'text/plain']], url } }, { data: 'aGVsbG8=', size: 5 }] },
  { id: 4, digest: other, n: 7, parts: [{ data: { bodyRef: 'cas:sha256-…', content }, size: 800000 }, { end: true }] },
] } }
```

- The parts of an answer are numbered from 0, and `n` is the number of the first one here. They are one `head`, any number of `data`, and `end`; or an `error` (from the table, with a `detail` of up to 1,024 characters) in place of the head or anywhere after it.
- `data` is base64, or a blob of up to 16 MiB with the `content` that `content.put` gave. The process keeps the reference and copies nothing, neither into its record nor into a checkpoint. `size` is that of the bytes.
- The answer that begins (`n: 0`) says `approval` (`once`, `origin` or `denied`), `signer` (the delivering device) and `via` (`direct` or `tendriller-relay`), which may be missing with an `error`. A refusal is `denied` with one part, the error `denied` or `invalid`, and no `via`. A later one has none of the three.
- One delivery has at most 32 KiB of answers.

There is no fence. A delivery reaches a job that computes or waits for something else, and wakes who reads or polls the exchange. It may come late, twice, or before another: a part that has come is passed over, and a delivery for an exchange that is over, for a process
that has ended or for another `incarnation` is accepted and changes nothing. Refused are:

| code | |
| --- | --- |
| `proc:http_owner_required` | the device isn't one of the account that asks: `account` of the exchange, or else the owner of the process |
| `proc:http_gap` | parts before `n` haven't come |
| `proc:http_window` | 1 MiB of the answer is unread (`got - taken`): wait until the program has read |
| `proc:invalid_receipt` | another `digest`, or not of this form |
| `proc:inbox_full` | the process has too much waiting: step it |

The bounded model [ProcExchange](../specs/tla/ProcExchange.tla) checks that the program reads each part once and in order whatever is delivered, that no more than the window waits, and that a job that waits can always be given the next part. Tests: `wasi-proc-v3-exchange.test.ts`
and `proc-tree-http.test.ts`.

### In a one-shot run

A one-shot run cannot wait. With `answers` in its inputs it ends at the first request that has none, and its output is `{ "asks": … }` with what the record of a job says of an exchange (`digest`, `method`, `url`, `headers`, `body`), and nothing else: it wrote nothing. Whoever
made the run does what it asks, and makes it again with the answer added.

```js
inputs.answers = [{ digest, method: 'GET', url, parts: [{ head: { status: 200, headers: [], url } }, { data: 'aGVsbG8=', size: 5 }, { end: true }] }]
```

The answers are whole, their `parts` are those of a delivery with bodies by reference as `{ bodyRef }`, up to 64 MiB in all, and `answers: []` begins. The requests of a run get them one after the other. Up to the first that has none the run is the one that asked, so each is for the request it was given to:
one with another `digest` at the same `method` and `url` takes it too, since a program may say what time it is, and one for something else refuses the run (`wasi:asked_otherwise`), as when the drive has changed what the program does. So nothing is asked twice.

## One request at a time

A resident guest asks for an external observation without performing network I/O during replay. The account that owns the process releases the request: its own device asks the person, performs the request and submits an ordinary signed delivery that records both the decision and the response. Replay consumes that recorded observation. No other device, including an administrator's, can complete the wait.

### Guest ABI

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

### Gateway

Query the settled process topic with `{ query: 'list', arguments: {} }`. A process with `status: 'waiting'` and `waitReason: 'http:' + proc.httpRequest.id` has an outstanding request. The owner's device releases only its own account's processes (`proc.owner`). Keep network release separate from the fold, and remember a dispatched request on the device so a reload does not send a write twice. A fork can share a suspended checkpoint and request while its PID, incarnation and step are distinct.

```js
const { incarnation, checkpointRoot, stepId } = proc.pendingContinuation
// The checkpoint's bare hash: a `cas:` reference in a command would send the process's memory along with it
const fence = { incarnation, checkpoint: checkpointRoot.slice('cas:sha256-'.length), consumedStepId: stepId }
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
