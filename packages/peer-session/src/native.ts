import { readFile } from 'node:fs/promises'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { createCommitteeEngine, type CommitteeKind } from './sequence-member.js'
export { createNodeProcessWorkers, createNodeReducerHostAt, createNodeWasiRunLane, type NodeReducerHostOptions } from './reducer-host-node.js'
export { nodeReducerEndpoint, type NodeReducerWorker } from './reducer-endpoints.js'
export { LogApplicationSession, LogSession, LogService, createLog, createLogIdentity } from './runtime.js'
export { ContentAddressedStore } from '@chronolog/records'
export { NativeBytesStore } from '@chronolog/records/native'
export {
  ensurePrivateDirectory,
  openExclusiveSqliteFence,
  startNativeIpcServer,
  connectNativeIpc,
  type ExclusiveSqliteFence,
  type NativeIpcConnection,
} from './native-supervisor.js'

const ENGINES = new Map<CommitteeKind, Promise<ProtocolEngineFactory>>()

/** The engine a committee of `kind` runs, read from this package once per process: `joinCommittee(session, { engine: loadCommitteeEngine, ... })`. */
export function loadCommitteeEngine(kind: CommitteeKind): Promise<ProtocolEngineFactory> {
  let engine = ENGINES.get(kind)
  if (engine === undefined) {
    // Beside this entry in the published package; in the repository where it is built
    const read = readFile(new URL('./wasm/engine.wasm', import.meta.url)).catch(() => readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)))
    ENGINES.set(kind, engine = read.then(bytes => createCommitteeEngine(kind, bytes)))
    engine.catch(() => ENGINES.delete(kind))
  }
  return engine
}

export { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
