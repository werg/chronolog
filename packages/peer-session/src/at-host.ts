import type { LogServiceApi } from './log-service-runtime.js'
import type { HostLacks } from './log-copies.js'
import type { SignedHostRequest } from './authority-fold.js'
import type { BootResponse } from './log-session-types.js'
import type { ChainEnd } from './sequence-runtime.js'

const LEFT = 'HOST_LEFT: this device goes no further with this host'

/** Who chooses among the hosts of a log (`HostChoice`). */
export interface HostWatch {
  /** How long a call may wait before the others are asked. */
  readonly patienceMs: number
  /** A call has waited that long. `stalled`: it stayed silent past repeated checks even if `info()` still answers. `address`: the host whose call waited. */
  silent(stalled?: boolean, address?: string): void
  /** Whether another listed host that has not refused `factId` exists (`publishOutbox`). */
  hasOtherForWrite?(factId: string): boolean
  /** The active host refused a write (`publishOutbox`). */
  writeRefused?(domain: string, factId: string, code: string, reason?: string): void
  /** The active host accepted a write (`publishOutbox`): catches an earlier host that falsely refused it. */
  writeAccepted?(domain: string, factId: string): void
  /** Every known host refused `factId`: forget its per-host refusal tracking. */
  writeFinalizedRefused?(factId: string): void
  /** A host-level failure occurred while submitting writes, fetching content, or verifying an acknowledged write. */
  hostProblem?(kind: 'submit' | 'content' | 'dropped', domain: string, detail: unknown): void
}

/**
 * What this device knows of one host that keeps the log: where it stood reading there, what that host has, and its clock. Nothing
 * of it holds for another host, so a session that goes to the next one begins with a new one of these.
 */
export class AtHost {
  /** Null for a session that has no host at all. */
  readonly api: LogServiceApi | null

  constructor(
    api: LogServiceApi | null,
    /** Whether this device read the log at another host, and hasn't compared what it has with this one yet (`LogSession.useHost`). */
    public unmet = false,
    /** What watches the calls, where the log has another host to go to. */
    watch: () => HostWatch | null = () => null,
  ) {
    this.api = api === null ? null : this.#leavable(api, watch)
  }

  #left = false
  /** What waits for an answer: how it ends without one, and how it begins to be watched. */
  readonly #calls = new Map<(why: Error) => void, () => void>()

  /** Go no further with this host: whatever still waits for it ends now. */
  leave(): void {
    this.#left = true
    const calls = [...this.#calls.keys()]
    this.#calls.clear()
    for (const end of calls) end(new Error(LEFT))
  }

  /** The log has another host to go to from now on: what waits already is watched too. */
  watched(): void { for (const watch of [...this.#calls.values()]) watch() }

  /** `api`, whose calls end as this device leaves. One that waits long is told to whoever watches. */
  #leavable(api: LogServiceApi, watch: () => HostWatch | null): LogServiceApi {
    const address = api.url ?? api.address
    return new Proxy(api, {
      get: (target, prop) => {
        const value = Reflect.get(target, prop, target) as unknown
        if (typeof value !== 'function' || prop === 'at') return value
        return (...args: unknown[]): unknown => {
          // What was on its way to it as this device left asks it nothing more
          if (this.#left) return Promise.reject(new Error(LEFT))
          const answer = (value as (...a: unknown[]) => unknown).apply(target, args)
          if (!(answer instanceof Promise)) return answer
          return new Promise((resolve, reject) => {
            let timer: ReturnType<typeof setTimeout> | undefined
            let ticks = 0
            let done = false
            const finish = (): void => {
              if (done) return
              done = true
              this.#calls.delete(stop)
              clearTimeout(timer)
            }
            const stop = (err: Error): void => { finish(); reject(err) }
            const begin = (): void => {
              const watching = watch()
              // A stream of signals stays open, and says nothing for hours; `info` has its own patience bound
              if (this.#left || done || watching === null || timer !== undefined || prop === 'watchSignals' || prop === 'info') return
              const again = (ms: number) => {
                timer = setTimeout(() => {
                  if (this.#left || done) return
                  ticks += 1
                  again(2 * ms)
                  watching.silent(ticks >= 3, address)
                }, ms)
                ;(timer as { unref?: () => void }).unref?.()
              }
              again(watching.patienceMs)
            }
            this.#calls.set(stop, begin)
            begin()
            void answer.then((v: unknown) => { finish(); resolve(v) }, (err: unknown) => { finish(); reject(err) })
          })
        }
      },
    })
  }

  /** Per domain, this host's own page cursor (it only pages: nothing rests on it). */
  readonly cursors = new Map<string, string>()
  /** The domains of which this device had all when it last asked, and heard of nothing since that it hasn't (`LogSession.mayLack`). */
  readonly atEnd = new Set<string>()
  /** Something may have come to any domain since: it is asked which (`LogService.newsSince`). */
  unsure = true
  /** Per domain, its cursor over the votes. */
  readonly voteCursors = new Map<string, string>()
  /**
   * Content it has: what this session put there (`publishContent`), what it said it holds whole (`holdsContent`), and the nodes it
   * served. Later publications send only what lies outside it. That it served a node says nothing of what the node links: it may
   * still be filling that graph. What this device lacks itself it doesn't send and doesn't ask about (a demand-faulted machine tree
   * fetches a few branches and publishes its next state without its untouched siblings). Where any of this is wrong, the host names
   * the missing nodes when it refuses (`CONTENT_UNAVAILABLE`, `putContent` or `submitEntries`): the set is cleared and they are
   * sent (`NamedContent`).
   */
  readonly holds = new Set<string>()
  /** Whose keys it has, as far as this device knows: what they signed goes to it without. */
  readonly keys = new Set<string>()
  /** What this device handed to it and didn't get back yet, by the domain it goes with, then by copy: a pull leaves out its bytes. */
  readonly handedIn = new Map<string, Map<string, Uint8Array>>()
  /** Copies this host just acknowledged on `submitEntries` and has not yet echoed back on a pull (`WRITE_DROPPED` check). */
  readonly awaitingEcho = new Map<string, Set<string>>()
  /** A host-level error encountered during `publishOutbox` or pull verification that requires failover rather than `served()`. */
  submitError: unknown = null
  /** Domains whose certificates it was asked for. */
  readonly certificates = new Set<string>()
  /** Where each domain's certificates end there, as it last said (`CertificatePage.tip`). */
  readonly tips = new Map<string, ChainEnd | null>()
  /** Domains whose history it dropped past what this device has read: they start again from a checkpoint. */
  readonly prunedBehind = new Set<string>()

  /** They compared, and what was missing here is here. */
  met = false
  /** What it lacks of what is here, as they compared (`meetHost`), until it is given. */
  owed: HostLacks | null = null

  /** How far its clock is ahead of this device's: requests are signed in its time. */
  skewMs = 0
  /** The signed read request in use: only here, never in the store or in a message. */
  reading: SignedHostRequest<null> | null = null
  lastBoot: BootResponse | null = null
  /** Domains that a new device can't open there for want of a state to start from (`BootResponse.startless`), and that nobody here has given it since. */
  startless: ReadonlySet<string> = new Set()
  /** It gives content that belongs to no log to whoever asks without naming one. */
  get givesContent(): boolean { return this.lastBoot?.givesContent === true }
  /** Whether its votes were read by a pull. */
  pulledVotes = false
  /** Whether it answered this session's last requests: only then does a new write count as given to it at once. */
  answers = true
  /** It got the log back from a copy and signs nothing in it: the name of its store (`StoredLogMeta.store`). */
  restored: string | null = null
}
