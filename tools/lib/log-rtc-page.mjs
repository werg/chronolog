import { serveWorkerWebRtcConnections } from '@chronolog/peer-session/webrtc'

const worker = new globalThis.Worker('/authored-rtc-worker.js', { type: 'module' })
const rtc = serveWorkerWebRtcConnections(worker)
const pending = new Set()
// A Worker that dies must fail the calls waiting on it now, with its own error, not after the call timeout
let failure
const fail = error => {
  failure ??= error
  for (const reject of pending) reject(failure)
  pending.clear()
}
worker.addEventListener('error', event => {
  event.preventDefault()
  const where = event.filename ? ` at ${event.filename}:${event.lineno}:${event.colno}` : ''
  fail(new Error(`Worker failed: ${event.message || 'the module did not load or evaluate'}${where}`))
})
worker.addEventListener('messageerror', () => fail(new Error('Worker sent a message that could not be deserialized')))
worker.addEventListener('message', ({ data }) => {
  if (data?.workerFailure !== undefined) fail(new Error('Worker failed: ' + data.workerFailure))
})
globalThis.authoredRtcTest = async (action, input) => {
  const { port1, port2 } = new globalThis.MessageChannel()
  let reject, timer
  try {
    if (failure !== undefined) throw failure
    return await new Promise((resolve, rejectCall) => {
      reject = rejectCall
      pending.add(reject)
      timer = globalThis.setTimeout(() => rejectCall(new Error('Worker timed out during ' + action)), 60_000)
      port1.onmessage = ({ data }) => {
        if (data.error) rejectCall(new Error(data.error))
        else resolve(data.value)
      }
      port1.onmessageerror = () => rejectCall(new Error('Worker answer to ' + action + ' could not be deserialized'))
      worker.postMessage({ action, input, port: port2 }, [port2])
    })
  } finally {
    globalThis.clearTimeout(timer)
    pending.delete(reject)
    port1.close()
    if (action === 'close') {
      await rtc.close()
      worker.terminate()
    }
  }
}
