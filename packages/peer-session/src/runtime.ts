import type { CasMirrorClient } from './cas-mirror.js'
import type { LogGenesis } from '@chronolog/protocol'
import type { KernelTraceEvent, QuickJsSandboxOptions, WasiDerivationRunner } from '@chronolog/materializer'
import type { CostSchedule, FeePolicyHook } from '@chronolog/kernel'
import { claimApplicationDevice, type ApplicationDevice } from './device.js'
import type { ApplicationDefinition } from './definition.js'
import { ApplicationSession, type SessionCasNode } from './session.js'
import type { SnapshotTraceEvent } from './snapshot.js'
import type { KeyGroupTraceEvent } from './key-groups.js'

export { serveReducerWorkerScope } from './reducer-worker-serve.js'

export interface CreateApplicationSessionOptions<D extends ApplicationDefinition = ApplicationDefinition> extends QuickJsSandboxOptions {
  readonly device: ApplicationDevice
  readonly genesis?: LogGenesis | Uint8Array
  readonly logId?: string
  /** Optional host-level application scope ID (defaults to `logId`). */
  readonly applicationId?: string
  readonly casNodes?: readonly SessionCasNode[]
  readonly epochKeys?: ReadonlyMap<number, Uint8Array>
  /** Fresh branch bootstrap keys by group (epoch zero). */
  readonly groupEpochKeys?: Readonly<Record<string, Uint8Array>>
  readonly definition?: D
  /** Flow-rule visible labels (`new Set(['public'])` for a zero-key host). */
  readonly visibleLabels?: ReadonlySet<string>
  readonly blindHostMode?: boolean
  /** Optional sovereign on-log CostSchedule parameterizing the native FuelMeter jet. */
  readonly costSchedule?: CostSchedule
  /** Optional sovereign pre/post FeePolicyHook for smart-contract / prepaid gas charging. */
  readonly feePolicy?: FeePolicyHook
  readonly sqliteWasmModule?: WebAssembly.Module
  readonly sqliteWasmLoader?: () => Promise<WebAssembly.Module>
  readonly sqliteWasmBytes?: Uint8Array
  readonly materializedSnapshot?: Uint8Array
  /** Return with provisional presentation while original application history replays. Default false. */
  readonly backgroundReplay?: boolean
  /** Optional zero-overhead trace observer for snapshot-trust transitions (used by TLA+ trace validation). */
  readonly onSnapshotTrace?: (event: SnapshotTraceEvent) => void
  /** Optional zero-overhead trace observer for key-group epoch/rewrap transitions (used by TLA+ trace validation). */
  readonly onKeyGroupTrace?: (event: KeyGroupTraceEvent) => void
  /** Optional zero-overhead trace observer for kernel operation transitions (used by TLA+ trace validation). */
  readonly onKernelTrace?: (event: KernelTraceEvent) => void
  readonly maxOperations?: number
  /**
   * Suffix folding of the main kernel (default `{ high: 1024, keep: 256 }`): once the replayable
   * suffix exceeds `high` ops, all but about `keep` fold into the frontier and their outcomes and
   * events move to a paged CAS archive. Reducer replay is bounded by the suffix; warm opens still
   * load historical coverage and archived outcome metadata, without decoding old signed bodies. A late op that
   * sorts before folded history rewinds to the nearest fold checkpoint before it (one every
   * `checkpoint` folded ops, default 1024, stored in CAS) and replays from there; before the first
   * checkpoint it replays every held op. Private logs: the envelopes of folded settled ops move
   * into immutable journal fact packs of `pack` ops (default 256) when storage supports atomic
   * index publication, so a warm open lists and reads none of them. Other stores retain raw facts.
   * Local only; never changes state or digests.
   */
  readonly fold?: { readonly high: number; readonly keep: number; readonly checkpoint?: number; readonly pack?: number }
  /**
   * Automatic local CAS garbage collection (default on): once the CAS has written `afterBytes`
   * (default 32 MiB, or the live node count x 4 KiB when larger) since the last collection, the
   * session runs `collectGarbage()` right after persisting its local cache, so superseded state
   * pages (every op writes new SQLite pages) do not pile up in the store between explicit
   * collections. `false` leaves collection to the caller.
   */
  readonly autoGc?: false | { readonly afterBytes?: number }
  /** Optional read-only untrusted HTTP CAS mirror URLs (GET <mirror>/cas/sha256-<hex>). */
  readonly casMirrors?: readonly (string | CasMirrorClient)[]
  /** Optional WASI runners for independent evaluation of `wasi-cas-v1` computations. */
  readonly verificationWasiRunners?: Readonly<Record<string, WasiDerivationRunner>>
  /** Override this client's SemVer used for advisory `$admission.minClientVersion` checks (defaults to `CHRONOLOG_VERSION`). */
  readonly clientVersion?: string
}

/** Opens a local-first ApplicationSession on the claimed device. */
export async function createApplicationSession<const D extends ApplicationDefinition = ApplicationDefinition>(
  options: CreateApplicationSessionOptions<D>,
): Promise<ApplicationSession<D>> {
  const release = claimApplicationDevice(options.device)
  try {
    const storage = await options.device.openStorage()
    return await ApplicationSession.open({
      ...options,
      store: storage.store,
      async release() {
        release()
        await options.device.close()
      },
    })
  } catch (error) {
    release()
    await options.device.close()
    throw error
  }
}
