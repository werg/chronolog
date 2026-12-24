import { CasMissingNodeError, type ContentAddressedStore } from '@chronolog/records'
import { HostFaultError, MissingDependencyError, isHostAllocationFailure } from './sandbox-errors.js'
import { isHostStackOverflow } from './sandbox-errors.js'

/**
 * Errors a CAS call raises because of the program's own input (a malformed hash, an oversized
 * chunk): the same input fails the same way on every replica, so they stay the program's.
 */
const PROGRAM_CAS_ERROR = /^CAS_(?:HASH_INVALID|CHUNK_TOO_LARGE)\b/u

/**
 * The host fault an error raised inside the sandbox's host bridge stands for, or null when it is the
 * program's (an error the bridge meant for it) or another interrupt (`MissingDependencyError`, the
 * stack and fuel signals). A `HostFaultError` raised at its source counts, and so does a failed
 * host allocation wherever it surfaces.
 */
export function hostFaultOf(err: unknown): HostFaultError | null {
  if (err instanceof HostFaultError) return err
  if (isHostAllocationFailure(err)) return new HostFaultError((err as Error).message, { cause: err })
  return null
}

/** Where a guarded store reports a fault, so a program that catches the error cannot hide it. */
export interface HostFaultSink {
  fault(err: HostFaultError): void
}

function storageFault(err: unknown, sink: HostFaultSink | null): unknown {
  if (err instanceof MissingDependencyError || err instanceof CasMissingNodeError || isHostStackOverflow(err)) return err
  if (err instanceof Error && !(err instanceof HostFaultError) && PROGRAM_CAS_ERROR.test(err.message)) return err
  const fault = err instanceof HostFaultError ? err : new HostFaultError(`storage: ${err instanceof Error ? err.message : String(err)}`, { cause: err })
  sink?.fault(fault)
  return fault
}

const GUARDED_BASE = Symbol('chronolog.guardedCasBase')

/**
 * A view of `base` whose every failure is a host fault (`HostFaultError`, reported to `sink()`),
 * except a node it does not hold (`CasMissingNodeError`, which demand paging fetches) and the
 * program's own malformed input (`PROGRAM_CAS_ERROR`). The sandbox hands this view, never the store
 * itself, to every builtin that reads or writes content (`chronolog:cas`, pages, prolly, SQLite,
 * WASM, module loading), so a storage error never reaches the program as an error it could catch.
 * One view per store and sink (`guardedCasOf`), so caches keyed by store identity stay warm.
 */
function createGuard(base: ContentAddressedStore, sink: () => HostFaultSink | null): ContentAddressedStore {
  // Keyed by the method the store holds now, not the first one seen: a guard outlives callers
  // (a per-thread runner keeps it), so a method replaced on the store later is the one it calls
  const wrapped = new WeakMap<object, unknown>()
  return new Proxy(base, {
    get(target, prop) {
      if (prop === GUARDED_BASE) return target
      const value: unknown = Reflect.get(target, prop, target)
      if (typeof value !== 'function') return value
      let fn = wrapped.get(value)
      if (fn === undefined) {
        const method = value as (...args: unknown[]) => unknown
        fn = (...args: unknown[]): unknown => {
          let out: unknown
          try {
            out = method.apply(target, args)
          } catch (err) {
            throw storageFault(err, sink())
          }
          return out instanceof Promise ? out.catch((err: unknown) => { throw storageFault(err, null) }) : out
        }
        wrapped.set(value, fn)
      }
      return fn
    },
  })
}

const guards = new WeakMap<object, WeakMap<ContentAddressedStore, ContentAddressedStore>>()

/** The guarded view of `cas` for one sandbox (`owner`), reporting to the sink it names at the time. */
export function guardedCasOf(owner: object, cas: ContentAddressedStore, sink: () => HostFaultSink | null): ContentAddressedStore {
  const base = (cas as unknown as { readonly [GUARDED_BASE]?: ContentAddressedStore })[GUARDED_BASE] ?? cas
  let byStore = guards.get(owner)
  if (byStore === undefined) guards.set(owner, (byStore = new WeakMap()))
  let guard = byStore.get(base)
  if (guard === undefined) byStore.set(base, (guard = createGuard(base, sink)))
  return guard
}
