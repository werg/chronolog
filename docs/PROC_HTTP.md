# HTTP waits in the process tree

A resident Asyncify guest asks for an external observation without performing network I/O during replay. An administrator gateway watches settled process records, releases requests under host policy and submits an ordinary signed delivery. Replay consumes that recorded observation.

## Guest ABI

Compile the guest with `compileWasmContinuationPrototype(..., { allowWasi: true, maxMemoryBytes })`. Import `chronolog_proc.await_http(ptr: i32, len: i32) -> i32` with a UTF-8 JSON `chronolog-http/v2` request. A request is at most 8,192 bytes. Include an HTTPS URL, method, and a unique ID. Only a symbolic secret binding may be included. Any data in this request becomes part of process state.

```json
{"format":"chronolog-http/v2","id":"weather","url":"https://example.org/weather","method":"GET"}
```

Loop at a metered poll, as for `await_input`. A return of zero asks the VM to suspend at the next poll. A negative return indicates malformed input. A positive return gives the length of the UTF-8 receipt, available via `chronolog_proc.read_last_out`.

```c
int bytes;
while ((bytes = await_http(request, length)) == 0) {}
if (bytes > 0 && bytes <= capacity) read_last_out(receipt, bytes);
```

## Gateway

Query the settled process topic with `{ query: 'list', arguments: {} }`. A process with `status: 'waiting'` and `waitReason: 'http:' + proc.httpRequest.id` has an outstanding request. Keep network release separate from the fold. Resolve an existing effect before dispatching, verify a matching request digest, and deduplicate external effects before fulfilling multiple continuations. A fork can share a suspended checkpoint and request while its PID, incarnation and step are distinct.

```js
const { incarnation, checkpointRoot, stepId } = proc.pendingContinuation
const fence = { incarnation, expectedCheckpointRoot: checkpointRoot, consumedStepId: stepId }
const input = { command: 'deliver', arguments: {
  pid: proc.pid, kind: 'http', requestId: proc.httpRequest.id,
  data: receipt, step: true, fence,
} }
```

Only an administrator with a matching ML-DSA-65 signed `chronolog-http-response/v1` receipt can resume this wait. The reducer checks the signer against the submitting principal, the log, request ID, effect payload digest, receipt size (16 KiB), body reference shape and signature over `chronolog/http/witness/v1:` followed by canonical JSON without the signature. An inline receipt contains base64 bytes. A large response contains a CAS content reference. The gateway remains responsible for host policy, verifying external responses, protecting credentials and publishing content in the correct privacy partition.

## Timers and inspection

Use `{ query: 'tree', arguments: {} }` for deadline, open FD numbers, fuel, hierarchy and continuation metadata. Cumulative fuel is a decimal string, since long-lived processes can exceed JavaScript's safe integer range. For a timer, send `{ command: 'step', arguments: { pid, deadlineMs, fence } }` with the exact observed `nextDeadlineMs`. Fact author time must reach that deadline. A successful input timeout enqueues a `timer` event before the step so the guest can leave its wait loop. An early timer, a stale continuation or a bare step while waiting for input is refused.
