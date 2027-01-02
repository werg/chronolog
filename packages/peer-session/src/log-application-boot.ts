import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { DueWork } from './due-work.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { LogHostDesk } from './log-application-hosts.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogRights } from './log-application-rights.js'
import type { LogBuiltinHints } from './log-builtin-hints.js'
import { isHostCheckpointFault } from './log-hosts.js'
import { isOpen } from './log-session-genesis.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { BootResponse, DomainLogGenesis, LogSession } from './log-session.js'
import { rootNamed } from './signed-root.js'

/** What `LogBoot` works with. */
export interface LogBootParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly options: Pick<OpenLogApplicationOptions, 'bootAuthenticated' | 'onPictures' | 'preloadedBoot'>
  readonly due: DueWork
  readonly hints: LogBuiltinHints | null
  readonly hosts: Pick<LogHostDesk, 'hasOther_' | 'noteCheckpointServed_' | 'noteFault_'>
  readonly rights: Pick<LogRights, 'isMember'>
  readonly starts: Pick<LogCheckpointStarts, 'install_' | 'readBundle_' | 'startFromBoot_' | 'startFromPeers_' | 'takes_' | 'trust_'>
}

/** The first request to the service, and again whenever a domain has to start anew. */
export class LogBoot {
  readonly #parts: LogBootParts
  readonly #session: LogSession

  constructor(parts: LogBootParts) {
    this.#parts = parts
    this.#session = parts.session
    this.#pendingJoinBoot = parts.options.preloadedBoot
  }

  /** Boot from the host once, for a device that is not a member yet. */
  async once_(): Promise<void> {
    if (!this.#needsBoot) return
    await this.run_()
    this.#needsBoot = false
  }

  #lastBootAtMs = 0

  #pendingJoinBoot: BootResponse | undefined

  #keepBoxlessOnce = false

  /**
   * Boot from the host, starting each empty domain it can read from the answer's checkpoint
   * (every boot of the application does: a joining device's first one included).
   */
  run_(): ReturnType<LogSession['bootFromHost']> {
    const authenticated = this.#parts.options.bootAuthenticated !== false || this.#parts.rights.isMember() || !isOpen(this.#parts.genesis)
    const preloadedBoot = this.#pendingJoinBoot
    this.#pendingJoinBoot = undefined
    return this.#session.bootFromHost({
      authenticated,
      ...(preloadedBoot !== undefined ? { preloadedBoot } : {}),
      ...(this.#parts.starts.trust_ === 'none'
        ? { checkpoints: false, beforeCatchUp: async response => { this.#parts.hints?.bootAnswer(response) } }
        : {
            pictures: this.#parts.options.onPictures !== undefined,
            beforeAuthorityCatchUp: async response => {
              const cp = response.bestCheckpoints[AUTHORITY_DOMAIN]
              if (!cp?.bundle || this.#session.checkpointBaseOf(AUTHORITY_DOMAIN) !== undefined) return
              const hostAddr = this.#session.host?.url ?? this.#session.host?.address ?? '', named = rootNamed(cp.votes)
              const failHost = (reason: string): void => {
                this.#parts.hosts.noteFault_({
                  address: hostAddr, kind: 'wrong-root', domain: AUTHORITY_DOMAIN, reason,
                  ...(named === null ? {} : { stateRoot: named.stateRoot, throughMs: named.cut.throughMs }),
                  atMs: this.#session.nowMs(),
                })
                if (this.#parts.hosts.hasOther_()) throw new Error(reason)
              }
              let bundle: Uint8Array | null
              try {
                bundle = await this.#parts.starts.readBundle_(cp, false)
              } catch (err) {
                const msg = errorMessage(err)
                if (isHostCheckpointFault(msg)) failHost(msg)
                return
              }
              if (bundle === null) { failHost('CHECKPOINT_BUNDLE_UNAVAILABLE'); return }
              const res = await this.#parts.starts.install_([{ checkpoint: cp, bundle }]).catch((err: unknown) => {
                const msg = errorMessage(err)
                if (isHostCheckpointFault(msg)) failHost(msg)
                return null
              })
              if (res === null) return
              if (res.installed.includes(AUTHORITY_DOMAIN)) {
                if (named !== null) this.#parts.hosts.noteCheckpointServed_(AUTHORITY_DOMAIN, named.cut.throughMs, named.cut.authorityMs, named.stateRoot, hostAddr)
                return
              }
              const bad = res.refused.find(r => isHostCheckpointFault(r.reason))
              if (bad !== undefined) failHost(bad.reason)
            },
            beforeCatchUp: response => { this.#parts.hints?.bootAnswer(response); return this.#parts.starts.startFromBoot_(response) },
          }),
    })
      .then(answer => {
        // The service answered: its checkpoints were tried, the held domains read on from it
        this.#serviceAnswered = true
        this.#lastBootAtMs = Date.now()
        this.#parts.due.drop('service')
        return answer
      }, (error: unknown) => {
        // The service did not answer: linked peers may offer the checkpoints
        this.#bootFailed = true
        this.#parts.starts.startFromPeers_()
        throw error
      })
  }

  /** A boot failed since open (the service did not answer it). */
  #bootFailed = false
  get failed_() { return this.#bootFailed }

  /** A boot answered since open. */
  #serviceAnswered = false
  get answered_() { return this.#serviceAnswered }

  #needsBoot = true
  get needed_() { return this.#needsBoot }

  /**
   * True when the recent boot answer already holds checkpoint offers / first-page deltas for every
   * newly readable held domain (e.g. right after `unlockWith(keyring)`), avoiding a redundant full
   * `/boot` round trip and re-download of all authority entries and reducer modules.
   */
  reusable_(): BootResponse | null {
    const last = this.#session.lastBootResponse
    if (last === null || this.#lastBootAtMs === 0 || Date.now() - this.#lastBootAtMs > 60_000) return null
    const due = this.#session.peerDomains().map(spec => spec.domain)
      .filter(domain => this.#session.heldForCheckpoint(domain) && this.#parts.starts.takes_(domain))
    if (due.length === 0) return null
    for (const domain of due) {
      if (!Object.hasOwn(last.bestCheckpoints, domain)) return null
    }
    return last
  }

  /** Ask the service anew where the domains start. */
  again_(): void { this.#needsBoot = true }
  done_(): void { this.#needsBoot = false }
  /** An answer that came with a join: the next boot needs no request. */
  take_(answer: BootResponse): void { this.#pendingJoinBoot = answer }
  /** The next sync keeps what it has no box for. */
  keepBoxless_(): void { this.#keepBoxlessOnce = true }
  /** Whether this sync does (`keepBoxless`). */
  takeBoxless_(): boolean {
    const keep = this.#keepBoxlessOnce
    this.#keepBoxlessOnce = false
    return keep
  }
}
