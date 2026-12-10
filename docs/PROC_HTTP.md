# HTTP waits in the process tree

A resident Asyncify guest can ask for an external observation without performing I/O during replay. The host watches settled process records. It releases requests under local egress policy and commits an ordinary delivery through the log. Replay consumes only that committed input.

## Proposed wire contract

Import `chronolog_proc.await_http(ptr: i32, len: i32) -> i32` with a UTF-8 JSON `chronolog-http/v2` request containing a unique `id`. Yielding records the decoded request on the process as `httpRequest`, with `status: 'waiting'` and `waitReason: 'http:' + id`. Reading the guest inbox after resumption returns the JSON receipt.

A gateway with delivery and compute rights sends the following command against the exact process it observed. Copy all three fence values from its pending continuation.

```js
const { incarnation, checkpointRoot, stepId } = proc.pendingContinuation
const payload = {
  action: 'deliver', pid: proc.pid, kind: 'http', requestId: proc.httpRequest.id,
  data: receipt, step: true,
  fence: { incarnation, expectedCheckpointRoot: checkpointRoot, consumedStepId: stepId }
}
```

A fork may share the same suspended checkpoint. Its PID, incarnation and step are distinct. Deduplicate external effects at the gateway before fulfilling multiple continuations. A valid fence identifies the wait. Verification of the external observation remains a separate responsibility of the authorized gateway.
