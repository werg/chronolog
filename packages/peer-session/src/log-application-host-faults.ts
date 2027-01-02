/**
 * Host fault tracking, checkpoint failure handling, echo-drop verification, and peer-checkpoint
 * fallback: loaded only once a host misbehaves, withholds, stalls, or fails to answer.
 */
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { LogCheckpointStartsParts } from './log-application-checkpoint-starts.js'
import type { LogHostDeskParts } from './log-application-hosts.js'
import type { HostFault, HostFaultKind, LogHost } from './log-hosts.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { SessionHost } from './log-session-host.js'
import type { BootCheckpoint, BootResponse } from './log-session.js'
import { errorMessage } from './log-session-wire-limits.js'
import { rootNamed } from './signed-root.js'
import type { WrongRoot } from './signed-root.js'

/** How long a peer checkpoint attempt waits for the links to carry the authority in first. */
const PEER_CHECKPOINT_SETTLE_MS = 5_000

/** Whether a checkpoint refusal or bundle read error indicates an objective fault of the serving host. */
export const isHostCheckpointFault = (reason: string): boolean =>
  /^(?:CHECKPOINT_(?:VOTES_INVALID|STATE_INVALID|CUT_INVALID|NOT_THIS_LOG|BUNDLE_UNAVAILABLE)|PATH_|CAS_NODE_HASH_MISMATCH|CONTENT_FETCH_RESPONSE_INVALID|CONTENT_MISSING:)/u.test(reason)

/** Classify an error thrown while talking to a host into a verified `HostFaultKind`, or null for ordinary network/transient failures. */
export function hostFaultKindOf(err: unknown): HostFaultKind | null {
  const msg = errorMessage(err)
  if (/^(?:CHECKPOINT_(?:VOTES_INVALID|STATE_INVALID|CUT_INVALID|NOT_THIS_LOG|BUNDLE_UNAVAILABLE)|PATH_)/u.test(msg)) return 'wrong-root'
  if (/^(?:SESSION_GENESIS_MISMATCH|LOG_ENTRY_INVALID|LOG_PULL_INVALID|LOG_PAGE_STALLED|SUBMIT_ACK_MISMATCH|AUTHORITY_ENTRY_WITHOUT_BODY|CAS_NODE_HASH_MISMATCH|CONTENT_FETCH_RESPONSE_INVALID|CONTENT_FETCH_NO_PROGRESS|COMPARE_UNFINISHED)\b/u.test(msg)) return 'invalid-response'
  if (/^(?:LOG_SERVICE_TIMEOUT|HOST_STALLED)\b/u.test(msg)) return 'stalled'
  return null
}

/** Build a `HostFault` for a problem detected on an unwatched (single-host) session, or null for transient errors. */
export function classifyHostProblem(
  address: string,
  kind: 'submit' | 'content' | 'dropped',
  domain: string,
  detail: unknown,
  atMs: number,
): HostFault | null {
  if (kind === 'dropped') {
    const copy = typeof detail === 'string' ? detail : errorMessage(detail)
    return { address, kind: 'withholding', reason: `WRITE_DROPPED:${copy}`, atMs, ...(domain === '' ? {} : { domain }) }
  }
  const faultKind = hostFaultKindOf(detail)
  if (faultKind === null) return null
  return { address, kind: faultKind, reason: errorMessage(detail), atMs, ...(domain === '' ? {} : { domain }) }
}

/** Remembered signed root for a checkpoint cut `(domain, throughMs, authorityMs)`. */
export interface SeenRoot {
  readonly stateRoot: string
  readonly address: string
}

/** Tracks verified host faults, checkpoint provenance, root equivocation, and wrong-root attribution. */
export class HostFaultBook {
  readonly #list: HostFault[] = []
  readonly #keys = new Set<string>()
  readonly #addresses = new Set<string>()
  readonly #servedCheckpoints = new Map<string, string>()
  readonly seenRoots_ = new Map<string, SeenRoot>()
  readonly #parts: Pick<LogHostDeskParts, 'life' | 'session' | 'status'>
  readonly #listeners: ReadonlySet<(fault: HostFault) => void>
  readonly #onDistrust: (address: string) => void

  constructor(
    parts: Pick<LogHostDeskParts, 'life' | 'session' | 'status'>,
    listeners: ReadonlySet<(fault: HostFault) => void>,
    onDistrust: (address: string) => void,
  ) {
    this.#parts = parts
    this.#listeners = listeners
    this.#onDistrust = onDistrust
  }

  get list_(): readonly HostFault[] { return this.#list }

  has_(address: string): boolean { return this.#addresses.has(address) }

  markDistrusted_(mark: (address: string) => void): void {
    for (const addr of this.#addresses) mark(addr)
  }

  record_(fault: HostFault): void {
    const key = `${fault.address}\0${fault.kind}\0${fault.domain ?? ''}\0${fault.reason}`
    if (this.#keys.has(key)) return
    this.#keys.add(key)
    this.#addresses.add(fault.address)
    this.#list.push(fault)
    this.#onDistrust(fault.address)
    for (const listener of [...this.#listeners]) {
      try { listener(fault) } catch { /* a listener's failure is its own */ }
    }
    if (!this.#parts.life.closed) this.#parts.status.emit_()
  }

  noteCheckpointInstalled_(domain: string, cp: BootCheckpoint, address: string): void {
    const named = address === '' ? null : rootNamed(cp.votes)
    if (named === null) return
    const { cut: { throughMs, authorityMs }, stateRoot } = named
    this.#servedCheckpoints.set(`${domain}\0${throughMs}\0${stateRoot}`, address)
    const cutKey = `${domain}\0${throughMs}\0${authorityMs}`, prior = this.seenRoots_.get(cutKey)
    if (prior !== undefined && prior.stateRoot !== stateRoot) {
      const atMs = this.#parts.session.nowMs()
      this.record_({ address, kind: 'wrong-root', domain, reason: 'CHECKPOINT_ROOT_EQUIVOCATION', stateRoot, throughMs, atMs })
      if (prior.address !== address) {
        this.record_({ address: prior.address, kind: 'wrong-root', domain, reason: 'CHECKPOINT_ROOT_EQUIVOCATION', stateRoot: prior.stateRoot, throughMs, atMs })
      }
    } else {
      this.seenRoots_.set(cutKey, { stateRoot, address })
    }
  }

  noteCheckpointFault_(domain: string, cp: BootCheckpoint | undefined, reason: string, address: string): void {
    const named = cp === undefined ? null : rootNamed(cp.votes)
    this.record_({
      address, kind: 'wrong-root', domain, reason,
      ...(named === null ? {} : { stateRoot: named.stateRoot, throughMs: named.cut.throughMs }),
      atMs: this.#parts.session.nowMs(),
    })
  }

  onWrongRoot_(
    wrong: WrongRoot,
    hosts: readonly LogHost[] | null,
    activeHost: () => string | null,
    leaveActive: (address: string) => Promise<void>,
  ): void {
    const targets = new Set<string>()
    const servedBy = this.#servedCheckpoints.get(`${wrong.domain}\0${wrong.throughMs}\0${wrong.stateRoot}`)
    if (servedBy !== undefined) targets.add(servedBy)
    for (const h of hosts ?? []) {
      if (h.keeps === 'all' && wrong.signedBy.includes(h.key)) targets.add(h.address)
    }
    for (const address of targets) {
      this.record_({ address, kind: 'wrong-root', domain: wrong.domain, reason: 'WRONG_ROOT', stateRoot: wrong.stateRoot, throughMs: wrong.throughMs, atMs: this.#parts.session.nowMs() })
      if (address === activeHost()) void leaveActive(address).catch(() => undefined)
    }
  }
  /** Handle an error or refusal while reading/installing the authority checkpoint on boot; throws to trigger failover when another host is available. */
  authorityCheckpointFailed_(
    cp: BootCheckpoint,
    address: string,
    err: unknown,
    refused: readonly { readonly reason: string }[] | undefined,
    hasOther: boolean,
  ): void {
    const reason = err !== undefined
      ? (typeof err === 'string' ? err : errorMessage(err))
      : refused?.find(r => isHostCheckpointFault(r.reason))?.reason
    if (reason === undefined || !isHostCheckpointFault(reason)) return
    this.noteCheckpointFault_(AUTHORITY_DOMAIN, cp, reason, address)
    if (hasOther) throw new Error(reason)
  }
}

/** Verify copies the active host acknowledged on `submitEntries` that were missing from `pullAfter` to end. */
export async function verifyDroppedEcho(
  host: Pick<SessionHost, 'at_' | 'noteProblem_'>,
  domain: string,
  missing: readonly string[],
  fetchNamed: () => Promise<{ readonly entries: readonly { readonly copy: string }[] }>,
): Promise<void> {
  const echo = host.at_.awaitingEcho.get(domain)
  if (echo === undefined) return
  const checked = await fetchNamed()
  const found = new Set(checked.entries.map(e => e.copy))
  for (const copy of missing) {
    echo.delete(copy)
    if (!found.has(copy)) await host.noteProblem_('dropped', domain, copy)
  }
  if (echo.size === 0) host.at_.awaitingEcho.delete(domain)
}

export interface CheckpointFailure {
  readonly domain: string
  readonly cp: BootCheckpoint | undefined
  readonly reason: string
}

export interface PeerCheckpointOwner {
  readonly notes_: Map<string, string>
  readonly serviceWaitOver_: boolean
  serviceOut_(): boolean
  heldReadable_(): string[]
  readable_(domain: string): boolean
  takes_(domain: string): boolean
  readBundle_(checkpoint: BootCheckpoint, localOnly: boolean): Promise<Uint8Array | null>
  install_(
    candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[],
    over?: { readonly rebase: ReadonlySet<string>; readonly response?: BootResponse },
  ): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }>
  released_(domain: string): void
}

/** Peer-checkpoint fallback and host checkpoint failover: loaded only when the service fails, stalls, withholds, or forges a checkpoint. */
export class PeerCheckpointFallback {
  readonly #parts: LogCheckpointStartsParts
  readonly #starts: PeerCheckpointOwner
  readonly #peerOffers = new Map<string, BootCheckpoint[]>()
  readonly #askedPeers = new Map<string, WeakSet<object>>()
  readonly #fallbackDomains = new Set<string>()
  #waitsForAuthority = false

  constructor(parts: LogCheckpointStartsParts, starts: PeerCheckpointOwner) {
    this.#parts = parts
    this.#starts = starts
  }

  get hasFallback_(): boolean { return this.#fallbackDomains.size > 0 }
  get waitsForAuthority_(): boolean { return this.#waitsForAuthority }

  clearDomain_(domain: string): void {
    this.#peerOffers.delete(domain)
    this.#askedPeers.delete(domain)
    this.#fallbackDomains.delete(domain)
  }

  async run_(onlyDomains?: ReadonlySet<string>, force = false): Promise<ReadonlySet<string>> {
    const installedDomains = new Set<string>()
    const { session } = this.#parts
    const sources = session.checkpointPeers()
    // No link: nothing can arrive, so the domains stay held until a link or the service comes
    if (sources.length === 0) return installedDomains
    // The authority first: a checkpoint is checked against the authority's final prefix at its cut
    let settleTimer: ReturnType<typeof setTimeout> | undefined
    await Promise.race([
      Promise.all(sources.map(source => source.settled().catch(() => undefined))),
      new Promise<void>(resolve => { settleTimer = setTimeout(resolve, PEER_CHECKPOINT_SETTLE_MS) }),
    ])
    clearTimeout(settleTimer)
    this.#waitsForAuthority = false
    // What it only votes on, it needs no state for
    const released = onlyDomains !== undefined
      ? []
      : session.peerDomains().map(spec => spec.domain).filter(d => session.heldForCheckpoint(d) && !this.#starts.readable_(d) && this.#starts.takes_(d))
    const targets = onlyDomains !== undefined
      ? [...onlyDomains].filter(d => this.#starts.readable_(d))
      : this.#starts.heldReadable_().filter(d => force || this.#starts.serviceOut_() || this.#fallbackDomains.has(d))
    await Promise.all(targets.map(async domain => {
      let asked = this.#askedPeers.get(domain)
      if (asked === undefined) this.#askedPeers.set(domain, asked = new WeakSet())
      const freshSources = sources.filter(s => !asked.has(s))
      for (const s of freshSources) asked.add(s)
      let offers = this.#peerOffers.get(domain) ?? []
      if (freshSources.length > 0) {
        const answers = await Promise.all(freshSources.map(source => source.fetchCheckpoint(domain, { signal: this.#parts.life.signal }).catch(() => null)))
        // Key by root AND bundle roots so a lying peer offering a genuine root with a forged bundle cannot shadow an honest peer
        const offerKey = (cp: BootCheckpoint): string | null => {
          const root = rootNamed(cp.votes)
          return root === null ? null : `${root.cut.throughMs}:${root.cut.authorityMs}:${root.stateRoot}:${(cp.bundle?.roots ?? []).join(',')}`
        }
        const byOffer = new Map<string, BootCheckpoint>()
        for (const existing of offers) { const k = offerKey(existing); if (k !== null) byOffer.set(k, existing) }
        for (const cp of answers) {
          if (cp === null) continue
          const k = offerKey(cp)
          if (k !== null && !byOffer.has(k)) byOffer.set(k, cp)
        }
        offers = [...byOffer.values()].sort((a, b) => b.throughMs - a.throughMs)
        if (offers.length > 0) this.#peerOffers.set(domain, offers)
      }
      const rebasing = onlyDomains !== undefined && !session.heldForCheckpoint(domain)
      let installed = false
      let waits = false
      for (const checkpoint of offers) {
        if (this.#parts.life.closed || (!rebasing && (!session.heldForCheckpoint(domain) || session.checkpointBaseOf(domain) !== undefined))) break
        // The bundle from this device's own store: its nodes came with the offer, checked against their hashes
        const bundle = await this.#starts.readBundle_(checkpoint, true)
        if (bundle === null) { this.#starts.notes_.set(domain, 'CHECKPOINT_BUNDLE_UNAVAILABLE'); continue }
        const res = await this.#starts.install_([{ checkpoint, bundle }], rebasing ? { rebase: new Set([domain]) } : undefined)
        if (res.installed.includes(domain)) { installed = true; installedDomains.add(domain); break }
        if (res.refused.some(r => r.reason === 'CHECKPOINT_AUTHORITY_AHEAD')) waits = true
      }
      if (installed) {
        // When the service was out, boot once it returns so pulls start after the peer checkpoint rather than genesis
        if (this.#starts.serviceOut_()) this.#parts.boot.again_()
        this.clearDomain_(domain)
        if (session.heldForCheckpoint(domain)) released.push(domain)
      } else if (waits) {
        // The authority has not reached the cut yet: held, tried again as it moves
        this.#waitsForAuthority = true
      } else if (force || this.#starts.serviceWaitOver_ || session.host === null) {
        // Nothing to start from here, and the service did not answer in time: read the domain from the peers
        this.#peerOffers.delete(domain)
        this.#fallbackDomains.delete(domain)
        if (session.heldForCheckpoint(domain)) released.push(domain)
      }
    }))
    for (const domain of released) {
      session.holdForCheckpoint(domain, false)
      this.#starts.released_(domain)
    }
    if (released.length > 0 || installedDomains.size > 0) this.#parts.status.emit_()
    return installedDomains
  }

  /**
   * Handle checkpoint read/install failures or withheld checkpoints after `#startFromCheckpointsNow`:
   * records objective host faults, fails over to another host when available (deferring held domains
   * so the next host is asked for its checkpoints first), or falls back to linked peers' checkpoints.
   */
  async afterBootCheckpoints_(
    response: BootResponse,
    bootHost: LogServiceApi | null,
    failures: readonly CheckpointFailure[],
    withheld: boolean,
    release?: Set<string>,
    peerInstalled?: Set<string>,
  ): Promise<ReadonlySet<string>> {
    const { session, hosts } = this.#parts
    const hostAddr = bootHost?.url ?? bootHost?.address ?? ''
    const badHost = new Map<string, string>()
    const faultFailures = failures.filter(f => isHostCheckpointFault(f.reason))
    if (faultFailures.length > 0) {
      const book = await hosts.faultBook_()
      for (const f of faultFailures) {
        book.noteCheckpointFault_(f.domain, f.cp, f.reason, hostAddr)
        badHost.set(f.domain, f.reason)
      }
    }
    const markPeerInstalled = (domains: ReadonlySet<string>): void => {
      for (const d of domains) {
        const base = session.checkpointBaseOf(d)
        if (release !== undefined && base !== undefined && response.bestCheckpoints[d]?.throughMs === base.throughMs) {
          release.add(d)
        } else {
          peerInstalled?.add(d)
        }
      }
    }
    if (badHost.size > 0) {
      await hosts.choose_()
      if (hosts.hasOther_()) {
        const firstReason = badHost.values().next().value!
        if (await hosts.wentOn_(bootHost, new Error(firstReason))) {
          return new Set(session.peerDomains().map(s => s.domain))
        }
      } else if (session.checkpointPeers().length > 0) {
        const badSet = new Set(badHost.keys())
        for (const d of badSet) this.#fallbackDomains.add(d)
        markPeerInstalled(await this.run_(badSet, true))
      }
    } else if (withheld && session.checkpointPeers().length > 0) {
      const withheldDomains = this.#starts.heldReadable_().filter(d => response.bestCheckpoints[d] === null && response.firstPages[d]?.more === true)
      if (withheldDomains.length > 0) {
        const withheldSet = new Set(withheldDomains)
        for (const d of withheldSet) this.#fallbackDomains.add(d)
        markPeerInstalled(await this.run_(withheldSet, true))
      }
    }
    return new Set()
  }
}
