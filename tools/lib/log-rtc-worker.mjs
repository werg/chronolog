import { hexToBytes } from '@chronolog/peer-session'
import {
  connectLogService, createLogIdentity, IndexedDbBytesStore, LogApplicationSession,
} from '../../packages/peer-session/src/log-service.ts'
import { QuickJsSandbox } from '../../packages/materializer/src/quickjs-sandbox.ts'

// Listen before the first await: a module Worker dispatches messages from its first await on, and one
// that arrives before a listener exists is dropped, leaving the page's call to time out
const requests = []
let handleRequest
globalThis.addEventListener('message', ({ data }) => {
  if (!data?.port || !data.action) return
  if (handleRequest === undefined) requests.push(data)
  else handleRequest(data)
})
// A failure while starting reaches the page at once: a rejected top-level await may raise no error event
let identity, wasmModule
try {
  identity = createLogIdentity()
  wasmModule = await globalThis.WebAssembly.compileStreaming(globalThis.fetch('/quickjs.wasm'))
} catch (error) {
  globalThis.postMessage({ workerFailure: String(error?.stack ?? error) })
  throw error
}
const signals = []
let app, store, genesis, disconnected = false
const host = connectLogService(globalThis.location.origin + '/log', {
  signals: class extends globalThis.WebSocket {
    constructor(url, protocols) {
      if (disconnected) throw new Error('OFFLINE')
      super(url, protocols)
    }
  },
  fetch(url, init) {
    if (disconnected) throw new Error('OFFLINE')
    return globalThis.fetch(url, init)
  },
})

async function close() {
  await app?.close()
  await store?.close()
  app = undefined
  store = undefined
}
async function open(mesh) {
  await close()
  store = await IndexedDbBytesStore.open(genesis.logId)
  app = await LogApplicationSession.open({
    identity, genesis, host, store, syncIntervalMs: 0, sandbox: new QuickJsSandbox({ wasmModule }),
    ...(mesh ? { peers: { ice: { iceServers: [] }, endpoint: /** @type {any} */ (globalThis) } } : {}),
  })
  if (!mesh) app.setOnline(false)
}
async function listen(session) {
  for await (const signal of session.signals.subscribe({ topics: ['typing'], signal: session.signal })) {
    if (signal.via === 'peer') signals.push(signal.authorId)
  }
}
async function state() {
  const view = await app.readView()
  try {
    const { events } = await view.readEvents({ topics: ['messages'] })
    return {
      root: view.stateRoot, messages: await view.query('messages', null),
      facts: events.map(event => event.opId).sort(), signals,
    }
  } finally { view.release() }
}

async function handle(action, input) {
  switch (action) {
    case 'identity': return identity.id
    case 'open':
      genesis = input.genesis
      await open(true)
      app.session.setGroupKey(input.group, 1, hexToBytes(input.key))
      await app.sync()
      return app.isWriter()
    case 'connect':
      if (!app.peers.enabled) await open(true)
      void listen(app)
      return (await app.peers.connect(input, { signal: globalThis.AbortSignal.timeout(45000) })).peer
    case 'reopen':
      await open(false)
      return state()
    case 'offline':
      disconnected = true
      app.setOnline(false)
      return
    case 'write': {
      const op = await app.write('messages', 'say', input.text, { operationId: input.id })
      return { id: op.id, outcome: (await op.materialized()).outcome }
    }
    case 'state': return state()
    case 'signal':
      await app.signals.send('typing', 'browser live', { to: input })
      return
    case 'close': return close()
    default: throw new Error('Unknown RTC test action')
  }
}
handleRequest = data => void handle(data.action, data.input).then(
  value => data.port.postMessage({ value }),
  error => data.port.postMessage({ error: String(error) }),
)
for (const data of requests.splice(0)) handleRequest(data)
