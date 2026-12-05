import { randomUUID } from 'node:crypto'
import { mkdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import type { SigningIdentity } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { NativeBytesStore, type NativeBytesStoreOptions } from '@chronolog/records/native'

import { openApplicationDevice, type ApplicationDevice, type DeviceWrapKey } from './device.js'
import { registerExitCleanup } from './exit-cleanup.js'
import { createNodeReducerHostAt, type NodeReducerHostOptions } from './reducer-host-node.js'
import type { WorkerReducerHost } from '@chronolog/materializer/reducer-host'
export { createNodeReducerHostAt, nodeReducerEndpoint, type NodeReducerHostOptions, type NodeReducerWorker } from './reducer-host-node.js'
export { createApplicationSession } from './index.js'
export type { CreateApplicationSessionOptions } from './runtime.js'
export { NativeBytesStore } from '@chronolog/records/native'
export {
  ensurePrivateDirectory,
  openExclusiveSqliteFence,
  startNativeIpcServer,
  connectNativeIpc,
  type ExclusiveSqliteFence,
  type NativeIpcConnection,
} from './native-supervisor.js'

export interface DisposableNativeDevice extends ApplicationDevice {
  readonly ephemeral: true
  readonly resumable: false
  readonly storageMode: 'disposable-events' | 'disposable-sql'
  /** Managed temp directory allocated for disposable SQL, or null for in-memory events. */
  readonly temporaryDirectory: string | null
  /** Path for a disposable SQL database file inside temporaryDirectory, or null for events. */
  readonly databasePath: string | null
}

/**
 * The SQLite file is the exclusive history owner; a second owner receives a busy error.
 * Without `managedSigner` the file holds its own device-local ML-DSA-65 key. With
 * `managedSigner` (the agent path) the file records only that identity's public key,
 * so one agent signer can own many application devices in one process; every
 * resume must supply the same signer.
 */
export async function openNativeDevice(options: {
  readonly path: string
  readonly create?: true
  readonly managedSigner?: SigningIdentity
  readonly managedWrapKey?: DeviceWrapKey
  readonly quotaBytes?: number
  readonly maxValueBytes?: number
}): Promise<ApplicationDevice> {
  const limits: NativeBytesStoreOptions = {
    ...(options.quotaBytes === undefined ? {} : { quotaBytes: options.quotaBytes }),
    ...(options.maxValueBytes === undefined ? {} : { maxValueBytes: options.maxValueBytes }),
  }
  const store = await NativeBytesStore.open(options.path, limits)
  try {
    return await openApplicationDevice({ store,
      ...(options.create === undefined ? {} : { create: options.create }),
      ...(options.managedSigner === undefined ? {} : { managedSigner: options.managedSigner }),
      ...(options.managedWrapKey === undefined ? {} : { managedWrapKey: options.managedWrapKey }),
      close: () => store.close() })
  }
  catch (error) { await store.close(); throw error }
}

/**
 * Explicit disposable native device replacing ad-hoc `:memory:` SQL workarounds.
 * - Events mode uses in-memory MemoryBytesStore.
 * - SQL mode allocates a managed temp directory under os.tmpdir() and cleans it up on close/exit.
 */
export async function openDisposableNativeDevice(options: {
  readonly sql?: boolean
  readonly managedSigner?: SigningIdentity
  readonly managedWrapKey?: DeviceWrapKey
  readonly quotaBytes?: number
  readonly maxValueBytes?: number
} = {}): Promise<DisposableNativeDevice> {
  const signer = {
    ...(options.managedSigner === undefined ? {} : { managedSigner: options.managedSigner }),
    ...(options.managedWrapKey === undefined ? {} : { managedWrapKey: options.managedWrapKey }),
  }
  if (options.sql !== true) {
    const store = new MemoryBytesStore(options)
    const device = await openApplicationDevice({ store, create: true, ...signer })
    return Object.freeze({
      ...device,
      ephemeral: true as const,
      resumable: false as const,
      storageMode: 'disposable-events' as const,
      temporaryDirectory: null,
      databasePath: null,
    })
  }
  const temporaryDirectory = join(tmpdir(), `chronolog-disposable-${randomUUID()}`)
  mkdirSync(temporaryDirectory, { recursive: true, mode: 0o700 })
  const storePath = join(temporaryDirectory, 'device.sqlite')
  const databasePath = join(temporaryDirectory, 'app.sqlite')
  const limits: NativeBytesStoreOptions = {
    ...(options.quotaBytes === undefined ? {} : { quotaBytes: options.quotaBytes }),
    ...(options.maxValueBytes === undefined ? {} : { maxValueBytes: options.maxValueBytes }),
  }
  let store: NativeBytesStore
  try { store = await NativeBytesStore.open(storePath, limits) }
  catch (error) { rmSync(temporaryDirectory, { recursive: true, force: true }); throw error }
  let cleaned = false
  const cleanupDir = (): void => {
    if (cleaned) return
    cleaned = true
    try { void store.close().catch(() => undefined) } catch { /* ignore on exit */ }
    try { rmSync(temporaryDirectory, { recursive: true, force: true }) } catch { /* best-effort temp cleanup */ }
  }
  const unregister = registerExitCleanup(cleanupDir)
  try {
    const device = await openApplicationDevice({
      store,
      create: true,
      ...signer,
      async close() {
        await store.close()
        unregister()
        cleanupDir()
      },
    })
    return Object.freeze({
      ...device,
      ephemeral: true as const,
      resumable: false as const,
      storageMode: 'disposable-sql' as const,
      temporaryDirectory,
      databasePath,
    })
  } catch (error) {
    unregister()
    try { await store.close() } catch { /* Preserve the construction error. */ }
    cleanupDir()
    throw error
  }
}

/**
 * Reducer calls on `worker_threads` running this package's `reducer-worker` module
 * (docs/KERNEL_WORKER.md): pass it as `reducerHost` so a long reducer call never stalls the
 * session's event loop. One host may serve many sessions; `close()` it when they are closed.
 */
export function createNodeReducerHost(options: Omit<NodeReducerHostOptions, 'workerUrl'> = {}): WorkerReducerHost {
  if (!import.meta.url.endsWith('.ts')) return createNodeReducerHostAt({ ...options, workerUrl: new URL('./reducer-worker.mjs', import.meta.url) })
  // From source (tests): the worker registers the TypeScript loader before loading the entry.
  const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href
  const entry = new URL('./reducer-worker.ts', import.meta.url).href
  return createNodeReducerHostAt({
    ...options,
    eval: true,
    workerUrl: `import(${JSON.stringify(tsx)}).then(m => m.register()).then(() => import(${JSON.stringify(entry)}))`,
  })
}

export { NativeRaftReplica, nativeRaftProtocol, type OpenNativeRaftOptions, type NativeRaftStatus, type NativeRaftAttestation, type NativeRaftDeferred } from '@chronolog/materializer/native-raft'

export { NativeBftReplica, nativeBftProtocol, type OpenNativeBftOptions, type NativeBftStatus, type NativeBftAttestation, type NativeBftTimer, type NativeBftDeferred, type NativeBftCheckpoint } from '@chronolog/materializer/native-bft'

// These execution capabilities and verifiers share one bundle owner. Cross-package callers
// transfer original certificates/proposal bytes; serialized or foreign verified tokens confer no authority.
export { ContentAddressedStore } from '@chronolog/records'
export {
  PreparedInterpretation, prepareInterpretationProposal, preparePublishedInterpretationProposal, restorePreparedInterpretation,
  ProtocolInterpretationHost, RevisionFrontierStore,
  type InterpretationKernelOptions, type InterpretationProposal, type InterpretationStorageBudget,
  type PreparedInterpretationAdoptionOptions, type PreparedInterpretationCheckpointOptions,
  type ProtocolInterpretationHostOptions, type RevisionFrontierReader, type AcceptedRevisionFrontier,
} from '@chronolog/materializer'
export { verifyDecisionCertificate, verifyReplayedRevision, isVerifiedRevision,
  type DecisionCertificate, type DecisionConfiguration, type ProtocolCheckpoint, type VerifiedRevision,
} from '@chronolog/protocol'
