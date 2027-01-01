import { hexToBytes, type DomainLogGenesis } from '@chronolog/peer-session'
import {
  connectLogService,
  createLogIdentity,
  IndexedDbBytesStore,
  LogApplicationSession,
} from '../../packages/peer-session/src/log-service.ts'
import { provideQuickJsWasm } from '../../packages/materializer/src/quickjs-source.ts'

type PeerEndpoint = NonNullable<NonNullable<Parameters<typeof LogApplicationSession.open>[0]['peers']>['endpoint']>

interface WorkerRequestMessage {
  readonly action?: string
  readonly input?: unknown
  readonly port?: MessagePort
}

interface WorkerGlobal {
  addEventListener(type: 'message', listener: (event: MessageEvent<WorkerRequestMessage>) => void): void
  postMessage(message: unknown): void
}

const workerScope = globalThis as unknown as WorkerGlobal

// Listen before the first await: a module Worker dispatches messages from its first await on, and one
// that arrives before a listener exists is dropped, leaving the page's call to time out
const requests: Required<Pick<WorkerRequestMessage, 'action' | 'port'>>[] = []
let handleRequest: ((data: { readonly action: string; readonly input?: unknown; readonly port: MessagePort }) => void) | undefined = undefined
workerScope.addEventListener('message', ({ data }) => {
  if (!data?.port || !data.action) return
  const msg = { action: data.action, input: data.input, port: data.port }
  if (handleRequest === undefined) requests.push(msg)
  else handleRequest(msg)
})
// A failure while starting reaches the page at once: a rejected top-level await may raise no error event
let identity: ReturnType<typeof createLogIdentity>
let wasmModule: WebAssembly.Module
try {
  identity = createLogIdentity()
  wasmModule = await globalThis.WebAssembly.compileStreaming(globalThis.fetch('/quickjs.wasm'))
  provideQuickJsWasm(async () => wasmModule)
} catch (error) {
  const detail = error instanceof Error ? (error.stack ?? error.message) : String(error)
  workerScope.postMessage({ workerFailure: detail })
  throw error
}
const signals: string[] = []
let app: LogApplicationSession | undefined
let store: IndexedDbBytesStore | undefined
let genesis: DomainLogGenesis | undefined
let disconnected = false
const host = connectLogService(globalThis.location.origin + '/log', {
  signals: class extends globalThis.WebSocket {
    constructor(url: string | URL, protocols?: string | string[]) {
      if (disconnected) throw new Error('OFFLINE')
      super(url, protocols)
    }
  },
  fetch(url, init) {
    if (disconnected) throw new Error('OFFLINE')
    return globalThis.fetch(url, init)
  },
})

async function close(): Promise<void> {
  await app?.close()
  await store?.close()
  app = undefined
  store = undefined
}

async function open(mesh: boolean): Promise<void> {
  await close()
  if (!genesis) throw new Error('Genesis not set')
  store = await IndexedDbBytesStore.open(genesis.logId)
  app = await LogApplicationSession.open({
    identity,
    genesis,
    host,
    store,
    syncIntervalMs: 0,
    ...(mesh ? { peers: { ice: { iceServers: [] }, endpoint: globalThis as unknown as PeerEndpoint } } : {}),
  })
  if (!mesh) app.setOnline(false)
}

async function listen(session: LogApplicationSession): Promise<void> {
  for await (const signal of session.signals.subscribe({ topics: ['typing'], signal: session.signal })) {
    if (signal.via === 'peer') signals.push(signal.authorId)
  }
}

async function state() {
  if (!app) throw new Error('Session not open')
  const view = await app.readView()
  try {
    const { events } = await view.readEvents({ topics: ['messages'] })
    return {
      root: view.stateRoot,
      messages: await view.query('messages', null),
      facts: events.map(event => event.opId).sort(),
      signals,
    }
  } finally {
    view.release()
  }
}

async function handle(action: string, input: unknown): Promise<unknown> {
  switch (action) {
    case 'identity':
      return identity.id
    case 'open': {
      const openInput = input as { readonly genesis: DomainLogGenesis; readonly group: string; readonly key: string }
      genesis = openInput.genesis
      await open(true)
      app!.session.setGroupKey(openInput.group, hexToBytes(openInput.key))
      await app!.sync()
      return app!.can('write')
    }
    case 'connect': {
      if (!app?.peers.enabled) await open(true)
      void listen(app!)
      return (await app!.peers.connect(input as string, { signal: globalThis.AbortSignal.timeout(45000) })).peer
    }
    case 'reopen':
      await open(false)
      return state()
    case 'offline':
      disconnected = true
      app?.setOnline(false)
      return
    case 'write': {
      const writeInput = input as { readonly text: string; readonly id: string }
      const op = await app!.write('messages', 'say', writeInput.text, { operationId: writeInput.id })
      return { id: op.id, outcome: (await op.materialized()).outcome }
    }
    case 'state':
      return state()
    case 'signal':
      await app!.signals.send('typing', 'browser live', { to: input as string })
      return
    case 'close':
      return close()
    default:
      throw new Error('Unknown RTC test action')
  }
}

handleRequest = data => {
  void handle(data.action, data.input).then(
    value => data.port.postMessage({ value }),
    (error: unknown) => data.port.postMessage({ error: String(error) }),
  )
}
for (const data of requests.splice(0)) handleRequest(data)
