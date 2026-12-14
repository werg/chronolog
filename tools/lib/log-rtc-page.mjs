import { serveWorkerWebRtcConnections } from '@chronolog/peer-session/webrtc'

const worker = new globalThis.Worker('/authored-rtc-worker.js', { type: 'module' })
const rtc = serveWorkerWebRtcConnections(worker)
globalThis.authoredRtcTest = async (action, input) => {
  const { port1, port2 } = new globalThis.MessageChannel()
  try {
    return await new Promise((resolve, reject) => {
      const timer = globalThis.setTimeout(() => reject(new Error('Worker timed out during ' + action)), 60_000)
      port1.onmessage = ({ data }) => {
        globalThis.clearTimeout(timer)
        if (data.error) reject(new Error(data.error))
        else resolve(data.value)
      }
      worker.postMessage({ action, input, port: port2 }, [port2])
    })
  } finally {
    port1.close()
    if (action === 'close') {
      await rtc.close()
      worker.terminate()
    }
  }
}
