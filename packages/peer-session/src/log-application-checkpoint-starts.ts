import { isPrivateContentReference, type BlobReference } from './content-bytes.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import type { DueWork } from './due-work.js'
import type { LogBoot } from './log-application-boot.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogContentStore } from './log-application-content.js'
import type { LogLife } from './log-application-life.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogPeers } from './log-application-peers.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { LogVoting } from './log-application-voting.js'
import type { BootCheckpoint, BootResponse, DomainLogGenesis, LogSession } from './log-session.js'
import { signedPicture } from './published-picture.js'
import { rootNamed } from './signed-root.js'
import { perfCount, perfTimeAsync } from '@chronolog/canonical'

/** How long an empty domain waits for the service's checkpoint before it reads from its linked peers (`checkpoints.serviceWaitMs`). */
export const DEFAULT_CHECKPOINT_SERVICE_WAIT_MS = 10_000

/** How long a peer checkpoint attempt waits for the links to carry the authority in first. */
const PEER_CHECKPOINT_SETTLE_MS = 5_000

function concatParts(parts: readonly Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0]!
  const out = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.byteLength
  }
  return out
}

/** What `LogCheckpointStarts` works with. */
export interface LogCheckpointStartsParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly options: Pick<OpenLogApplicationOptions, 'checkpoints' | 'onPictures'>
  readonly life: LogLife
  readonly clock: () => number
  readonly due: DueWork
  readonly boot: Pick<LogBoot, 'again_' | 'answered_' | 'failed_'>
  readonly content: Pick<LogContentStore, 'api_' | 'store_'>
  readonly peers: Pick<LogPeers, 'reconcileDomain_'>
  readonly publishing: Pick<LogCheckpointPublishing, 'noteCheckpoint_' | 'scheduleDue_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly sync: Pick<LogSync, 'cycle_' | 'failed_' | 'hostGone_' | 'noteRetryAfter_' | 'poll_' | 'wantsMore_'>
  readonly voting: Pick<LogVoting, 'scheduleDue_'>
}

/** How a device starts its domains from checkpoints: those of the service's boot answer, or of linked peers while the service does not answer (docs/FINALITY.md, "Checkpoints from peers"). */
export class LogCheckpointStarts {
  readonly #parts: LogCheckpointStartsParts
  readonly #session: LogSession

  constructor(parts: LogCheckpointStartsParts) {
    this.#parts = parts
    this.#session = parts.session
    this.#checkpointTrust = parts.options.checkpoints?.trust ?? 'admins'
    this.#checkpointServiceWaitMs = Math.max(0, parts.options.checkpoints?.serviceWaitMs ?? DEFAULT_CHECKPOINT_SERVICE_WAIT_MS)
  }

  readonly #checkpointTrust: 'admins' | 'none'
  get trust_(): 'admins' | 'none' { return this.#checkpointTrust }

  readonly #checkpointServiceWaitMs: number

  /** Why the last checkpoint install or publish did not happen, by domain (diagnostics). */
  readonly notes_ = new Map<string, string>()

  /** The service did not answer within `checkpoints.serviceWaitMs` of open. */
  #serviceWaitOver = false

  #peerRun: Promise<void> | null = null

  #peerAgain = false

  /** Checkpoints peers offered, by domain, kept for a retry once the authority reaches their cuts (their nodes are in the CAS). */
  readonly #peerOffers = new Map<string, BootCheckpoint[]>()

  /** A peer's checkpoint waits for the authority's final prefix to reach its cut: try again when the authority moves. */
  #peerWaitsForAuthority = false

  /**
   * Start each empty domain from a linked peer's checkpoint while the service does not answer, and
   * release the held domains once the wait for the service is over: called when a link attaches,
   * when a boot fails, when the wait ends, when a link brings a key, and when the authority moves
   * under a waiting checkpoint.
   */
  watchPeerCheckpoints_(): void {
    if (this.#checkpointTrust === 'none' || !this.#session.peerDomains().some(spec => this.#session.heldForCheckpoint(spec.domain))) return
    this.#parts.due.in('service', this.#checkpointServiceWaitMs, () => {
      if (this.#parts.boot.answered_) return
      this.#serviceWaitOver = true
      this.startFromPeers_()
    })
    const offs = [
      this.#session.onPeerSource(() => this.startFromPeers_()),
      // A key a link brought makes a held private domain readable
      this.#session.onPeerKeys(() => this.startFromPeers_()),
      this.#session.onPeerFacts(event => { if (event.domain === AUTHORITY_DOMAIN && this.#peerWaitsForAuthority) this.startFromPeers_() }),
      this.#session.onEvidence(domains => { if (domains.includes(AUTHORITY_DOMAIN) && this.#peerWaitsForAuthority) this.startFromPeers_() }),
    ]
    this.#parts.life.signal.addEventListener('abort', () => { for (const off of offs) off() }, { once: true })
  }

  /** Held domains this device reads now that hold nothing yet. */
  #heldReadable(): string[] {
    return this.#session.peerDomains().map(spec => spec.domain).filter(d =>
      this.#session.heldForCheckpoint(d) && this.readable_(d) && this.#session.checkpointBaseOf(d) === undefined)
  }

  /** Whether the service is not answering: no host, offline, a failed boot, or no answer within the wait. */
  #serviceOut(): boolean {
    return this.#session.host === null || !this.#session.online || this.#parts.boot.failed_ || this.#serviceWaitOver
  }

  startFromPeers_(): void {
    if (this.#parts.life.closed || this.#checkpointTrust === 'none' || !this.#serviceOut() || this.#heldReadable().length === 0) return
    if (this.#peerRun !== null) { this.#peerAgain = true; return }
    this.#peerRun = this.#startFromPeersNow().catch(() => undefined).finally(() => {
      this.#peerRun = null
      if (this.#peerAgain) { this.#peerAgain = false; this.startFromPeers_() }
    })
  }

  async #startFromPeersNow(): Promise<void> {
    const sources = this.#session.checkpointPeers()
    // No link: nothing can arrive, so the domains stay held until a link or the service comes
    if (sources.length === 0) return
    // The authority first: a checkpoint is checked against the authority's final prefix at its cut
    let settleTimer: ReturnType<typeof setTimeout> | undefined
    await Promise.race([
      Promise.all(sources.map(source => source.settled().catch(() => undefined))),
      new Promise<void>(resolve => { settleTimer = setTimeout(resolve, PEER_CHECKPOINT_SETTLE_MS) }),
    ])
    clearTimeout(settleTimer)
    this.#peerWaitsForAuthority = false
    // What it only votes on, it needs no state for
    const released = this.#session.peerDomains().map(spec => spec.domain).filter(d => this.#session.heldForCheckpoint(d) && !this.readable_(d) && this.takes_(d))
    await Promise.all(this.#heldReadable().map(async domain => {
      let offers = this.#peerOffers.get(domain)
      if (offers === undefined) {
        const answers = await Promise.all(sources.map(source => source.fetchCheckpoint(domain, { signal: this.#parts.life.signal }).catch(() => null)))
        // Newest first; one checkpoint offered by several peers is tried once
        const byRoot = new Map<string, BootCheckpoint>()
        for (const cp of answers) {
          const root = cp === null ? null : rootNamed(cp.votes), key = root === null ? '' : `${root.cut.throughMs}:${root.cut.authorityMs}:${root.stateRoot}`
          if (root !== null && !byRoot.has(key)) byRoot.set(key, cp!)
        }
        offers = [...byRoot.values()].sort((a, b) => b.throughMs - a.throughMs)
        if (offers.length > 0) this.#peerOffers.set(domain, offers)
      }
      let installed = false
      let waits = false
      for (const checkpoint of offers) {
        if (this.#parts.life.closed || !this.#session.heldForCheckpoint(domain) || this.#session.checkpointBaseOf(domain) !== undefined) break
        // The bundle from this device's own store: its nodes came with the offer, checked against their hashes
        const bundle = await this.readBundle_(checkpoint, true)
        if (bundle === null) { this.notes_.set(domain, 'CHECKPOINT_BUNDLE_UNAVAILABLE'); continue }
        const res = await this.install_([{ checkpoint, bundle }])
        if (res.installed.includes(domain)) { installed = true; break }
        if (res.refused.some(r => r.reason === 'CHECKPOINT_AUTHORITY_AHEAD')) waits = true
      }
      if (installed) {
        // The service is asked by a boot where to go on from there: a pull would read the domain from its first entry
        this.#parts.boot.again_()
        this.#peerOffers.delete(domain)
        released.push(domain)
      } else if (waits) {
        // The authority has not reached the cut yet: held, tried again as it moves
        this.#peerWaitsForAuthority = true
      } else if (this.#serviceWaitOver || this.#session.host === null) {
        // Nothing to start from here, and the service did not answer in time: read the domain from the peers
        this.#peerOffers.delete(domain)
        released.push(domain)
      }
    }))
    for (const domain of released) {
      this.#session.holdForCheckpoint(domain, false)
      this.#parts.peers.reconcileDomain_(domain)
    }
    if (released.length > 0) this.#parts.status.emit_()
  }

  /**
   * A checkpoint's bundle: its hints in order, read as content of the log (a private domain's
   * opened with the group's key), while what goes along and isn't here yet is fetched in one go.
   * `localOnly`: from this device's store alone (a peer's offer, whose nodes came with it); else
   * fetched from the service where missing. Null when one of the hints is missing.
   */
  async readBundle_(checkpoint: BootCheckpoint, localOnly: boolean): Promise<Uint8Array | null> {
    if (checkpoint.bundle === undefined) return null
    const partConcurrency = 6
    const parts: Uint8Array[] = []
    const { refs } = checkpoint.bundle
    this.#readingCheckpoints += 1
    const along = localOnly ? null : this.#session.fetchCheckpointParts(checkpoint.bundle)
    try {
      for (let i = 0; i < refs.length; i += partConcurrency) {
        // Drain the wave before leaving checkpoint read scope, even on failure. Inspect in the order
        // they are named so the bundle and the first diagnostic are independent of network timing.
        const wave = await Promise.allSettled(refs.slice(i, i + partConcurrency).map(ref => localOnly
          ? this.#parts.content.store_().then(store => store.get(ref as BlobReference, { localOnly: true })).catch(() => null)
          : this.#parts.content.api_.get(ref as BlobReference)))
        for (const part of wave) {
          if (part.status === 'rejected') throw part.reason
          if (part.value === null) return null
          parts.push(part.value)
        }
      }
    } finally {
      this.#readingCheckpoints -= 1
    }
    await along
    return concatParts(parts)
  }

  /** Install checkpoint candidates (`LogSession.installCheckpoints`) and note what came of each domain. */
  async install_(candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[], over?: { readonly rebase: ReadonlySet<string>; readonly response: BootResponse }) {
    const res = await this.#session.installCheckpoints(candidates, over)
    for (const r of res.refused) {
      // Another round had installed this one, or a later one, meanwhile: the domain starts from it
      const has = this.#session.checkpointBaseOf(r.domain)?.throughMs
      if (r.reason === 'CHECKPOINT_DOMAIN_NOT_EMPTY' && has !== undefined && candidates.some(({ checkpoint }) => checkpoint.domain === r.domain && checkpoint.throughMs <= has)) { this.notes_.delete(r.domain); continue }
      this.notes_.set(r.domain, r.reason)
      perfCount(`session.checkpoint.refused:${r.reason.split(':')[0]}`)
    }
    perfCount('session.checkpoint.installed', res.installed.length)
    for (const d of res.installed) {
      this.notes_.delete(d)
      const base = this.#session.checkpointBaseOf(d)
      if (base !== undefined) this.#parts.publishing.noteCheckpoint_(d, { throughMs: base.throughMs, covers: base.entryCount, settled: base.entryCount, withdrawn: base.withdrawn, atMs: this.#parts.clock() })
    }
    return res
  }

  /** Whether this device reads `domain` now: a public domain, or one whose group key it holds. */
  readable_(domain: string): boolean {
    const spec = this.#session.peerDomain(domain)
    return spec !== undefined && (domainLabel(spec) === 'public' || this.#session.getGroupKey(domainLabel(spec)) !== null)
  }

  /** Whether it takes its entries: to read them, or to vote on them as they are sealed. */
  takes_(domain: string): boolean { return this.readable_(domain) || this.#session.votesOnDomain(domain) }

  /**
   * Hold every empty domain for its checkpoint (`LogSession.holdForCheckpoint`): a device that
   * holds nothing of a domain starts it from the newest trusted checkpoint, never from what a peer
   * or a pull hands it first. Released once a boot tried the checkpoint with the domain readable.
   */
  holdEmptyDomains_(): void {
    if (this.#checkpointTrust === 'none') return
    const hold = (domain: string): void => {
      if (!this.#session.holdsFacts(domain) && this.#session.checkpointBaseOf(domain) === undefined) { this.#session.holdForCheckpoint(domain, true); perfCount('session.checkpoint.held') }
    }
    for (const { domain } of this.#session.peerDomains()) hold(domain)
    // One that the log began later shows with the rules, while the others still wait for theirs
    this.#parts.life.signal.addEventListener('abort', this.#session.onDomain(domain => {
      if (!this.#session.domains.some(d => this.#session.heldForCheckpoint(d.domain))) return
      hold(domain)
      this.startFromPeers_()
    }), { once: true })
  }

  /** A domain held for its checkpoint that this device reads now (its key arrived): boot again to try it. */
  due_(): boolean {
    // One reading now: what it leaves held is tried once it ends
    if (this.#checkpointRun !== null) return false
    for (const spec of this.#session.peerDomains()) {
      // (What a held domain holds is what this device wrote meanwhile, after any checkpoint's cut)
      if (!this.#session.heldForCheckpoint(spec.domain)) continue
      if (this.takes_(spec.domain)) { perfCount('session.checkpoint.due'); return true }
    }
    return false
  }

  /** How many checkpoints are being read. */
  #readingCheckpoints = 0

  /** By domain, the newest signed state this device has gone to past a step it couldn't finish. */
  readonly #wentOnFrom = new Map<string, number>()

  /**
   * The domains where this device stands at a step it can't finish and a signed state covers that step: others finished it,
   * and this device goes on from their state, as one that is new to the log would.
   */
  async finishedElsewhere_(): Promise<readonly string[]> {
    if (this.#checkpointTrust === 'none' || this.#session.host === null) return []
    const found: string[] = []
    for (const [domain, stop] of this.#session.interruptedFolds) {
      const at = stop.reason === 'host-fault' && stop.factId !== undefined ? this.#session.knownFact(domain, stop.factId)?.head.at : undefined
      if (at === undefined || at === null || !this.readable_(domain)) continue
      // A service that doesn't answer now is asked again by the next sync
      const latest = await this.#session.host.getLatestCheckpoint(this.#parts.genesis.logId, domain, this.#session.reader(domain)).catch(() => null)
      if (latest?.bundle === undefined || latest.throughMs < at || latest.throughMs <= (this.#wentOnFrom.get(domain) ?? Number.NEGATIVE_INFINITY)) continue
      this.#wentOnFrom.set(domain, latest.throughMs)
      found.push(domain)
    }
    return found
  }

  /**
   * Why domains here lack history nobody gives this device any more: the service dropped it, and no
   * checkpoint took its place. What they show is not what the log holds, so it is an error, never
   * just an empty or an older state. Null when none does.
   */
  historyLost_(): string | null {
    const lost = this.#session.prunedBehind().filter(d => this.readable_(d) && !this.#session.settlesOwnWrites(d))
    if (lost.length === 0) return null
    const why = this.#checkpointTrust === 'none' ? 'this session takes no checkpoints (`checkpoints.trust`)' : lost.flatMap(d => this.notes_.get(d) ?? []).join(', ') || 'none is offered'
    return `HISTORY_PRUNED: the service dropped history of ${lost.join(', ')} that this device never read, and no checkpoint replaces it here: ${why}`
  }

  /** The background read and install of a boot answer's checkpoints (`startFromBoot`), while one runs. */
  #checkpointRun: Promise<void> | null = null
  get installing_(): Promise<void> | null { return this.#checkpointRun }

  /**
   * Start each held domain from a boot's checkpoint without holding up the boot, nor the sync that
   * booted: the log is current (and the device can write) once the authority and the domains it
   * holds are, while the checkpoint's bundle is read and installed in the background. The domains
   * stay held until then, so their data still arrives checkpoint-first: what the answer carried
   * past the checkpoint, and the pull after it, follow the install (`LogSession.catchUpFromBoot`).
   * A boot that reads no bundle starts and releases its domains at once.
   */
  async startFromBoot_(response: BootResponse): Promise<void | { readonly installing: Promise<void> }> {
    if (this.#checkpointTrust === 'none') return
    void this.#showPictures(response)
    const reads = Object.entries(response.bestCheckpoints).some(([domain, cp]) => cp !== null && cp.bundle !== undefined &&
      this.#session.heldForCheckpoint(domain) && this.#session.checkpointBaseOf(domain) === undefined)
    // What it shows stays until all of the newer state is here, and then goes over to it at once
    const ahead = new Set(this.#session.signedAhead(response).filter(domain => this.readable_(domain)))
    if (ahead.size > 0) await this.#startFromCheckpointsNow(response, ahead)
    if (!reads) return this.startFrom_(response)
    // One read at a time: a held domain it leaves readable is due again once it ends
    if (this.#checkpointRun !== null) return { installing: this.#checkpointRun }
    const held = this.#session.peerDomains().map(spec => spec.domain).filter(domain => this.#session.heldForCheckpoint(domain))
    let caughtUpCleanly = true
    const run = (async () => {
      const release = new Set<string>()
      try {
        await this.startFrom_(response, undefined, release)
      } catch (err) {
        caughtUpCleanly = false
        if (this.#parts.life.closed) return
        this.#parts.sync.failed_(err)
      }
      await Promise.all(held.map(async domain => {
        if (this.#parts.life.closed) return
        if (!release.has(domain)) { caughtUpCleanly = false; return }
        try { await this.#session.catchUpFromBoot(response, domain) } catch (err) {
          caughtUpCleanly = false
          if (!this.#parts.life.closed) this.#parts.sync.failed_(err)
        }
        if (!this.#parts.life.closed) this.#released(domain)
      }))
    })()
    this.#checkpointRun = run.finally(() => {
      this.#checkpointRun = null
      if (this.#parts.life.closed) return
      this.#parts.status.emit_()
      if (this.#parts.sync.hostGone_) return
      // Only trigger a follow-up sync cycle when a checkpoint install failed, another held domain
      // became readable, local writes are queued, or a notice arrived while installing; otherwise
      // `catchUpFromBoot` already brought every newly released domain up to date.
      if (!caughtUpCleanly || this.due_() || this.#session.pendingCount > 0 || this.#parts.sync.wantsMore_) {
        void this.#parts.sync.cycle_()
      } else {
        this.#parts.voting.scheduleDue_()
        this.#parts.publishing.scheduleDue_()
        this.#parts.sync.poll_()
      }
    })
    return { installing: this.#checkpointRun }
  }

  /**
   * Hand the page the pictures beside the checkpoints it starts from: those that the log's signers named, by the steps and votes in the same answer.
   * Nothing waits for them, and without them it draws from the state.
   */
  async #showPictures({ bestCheckpoints }: BootResponse): Promise<void> {
    const onPictures = this.#parts.options.onPictures, steps = bestCheckpoints[AUTHORITY_DOMAIN]?.steps
    if (onPictures === undefined) return
    const pictures = await Promise.all(Object.entries(bestCheckpoints).map(async ([domain, checkpoint]) => {
      if (checkpoint?.picture === undefined || checkpoint.domain !== domain || !this.#session.heldForCheckpoint(domain) || !this.readable_(domain)) return null
      this.#readingCheckpoints += 1
      try {
        return await signedPicture(await this.#session.signedRoot(checkpoint, steps), this.#parts.genesis.logId, domain, checkpoint.picture, ref => this.#parts.content.api_.get(ref))
      } catch { return null } finally { this.#readingCheckpoints -= 1 }
    }))
    const found = pictures.filter(picture => picture !== null)
    if (found.length > 0 && !this.#parts.life.closed) onPictures({ by: 'page', pictures: found })
  }

  /**
   * Start each empty domain from the boot answer's checkpoint: fetch its bundle (its parts, in
   * order) and hand it to the session, which checks it against the sequencer's certificates and the
   * claimer's role. A refused or missing checkpoint leaves the domain to replay from the genesis.
   * `release`: takes the domains whose hold can end now, and leaves that to the caller (`LogSession.catchUpFromBoot`).
   */
  async startFrom_(response: BootResponse, rebase?: ReadonlySet<string>, release?: Set<string>): Promise<void> {
    if (this.#checkpointTrust === 'none') return
    this.#readingCheckpoints += 1
    let sealed: ReadonlyMap<string, BootCheckpoint> = new Map()
    try {
      sealed = await this.#startFromCheckpointsNow(response, rebase)
    } finally {
      this.#readingCheckpoints -= 1
      // Tried with the domain readable (installed, refused or none offered): the domain reads on
      // from here, and from the linked peers too. One this device cannot read yet stays held until its key arrives,
      // unless it votes on it: then it starts from no state, and takes the sealed entries.
      for (const spec of this.#session.peerDomains()) {
        if (!this.takes_(spec.domain) || !this.#session.heldForCheckpoint(spec.domain)) continue
        // Its key came only after the bundle had been read without it: held for the next round, which opens it
        const unread = sealed.get(spec.domain)
        if (unread !== undefined && this.#opens(unread)) continue
        // Released with no checkpoint under it: the domain replays from its genesis
        if (this.#session.checkpointBaseOf(spec.domain) === undefined) perfCount('session.checkpoint.replayFromGenesis')
        if (release !== undefined) { release.add(spec.domain); continue }
        this.#session.holdForCheckpoint(spec.domain, false)
        this.#released(spec.domain)
      }
    }
  }

  /** `domain` is held for no checkpoint any more: the linked peers bring what it lacks, too. */
  #released(domain: string): void {
    this.#peerOffers.delete(domain)
    this.#parts.peers.reconcileDomain_(domain)
  }

  /**
   * Keep published checkpoints as starting points for reads of the past (`readViewAt`): fetch each
   * bundle and hand it to the session, which checks it as it checks a checkpoint to start from. A
   * read at or after one starts from it rather than from the genesis, and a read at its exact cut
   * (`{ atMs: checkpoint.throughMs }`) is served even before this device's own checkpoint.
   * Returns the domains kept and the ones refused, with why.
   */
  async keepPastCheckpoints(checkpoints: readonly BootCheckpoint[]): Promise<{ readonly kept: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
    const candidates: { checkpoint: BootCheckpoint; bundle: Uint8Array }[] = []
    const refused: { domain: string; reason: string }[] = []
    for (const checkpoint of checkpoints) {
      if (checkpoint.bundle === undefined) { refused.push({ domain: checkpoint.domain, reason: 'CHECKPOINT_BUNDLE_UNAVAILABLE' }); continue }
      try {
        const bundle = await this.readBundle_(checkpoint, false)
        if (bundle === null) throw new Error('CHECKPOINT_BUNDLE_UNAVAILABLE')
        candidates.push({ checkpoint, bundle })
      } catch (err) {
        refused.push({ domain: checkpoint.domain, reason: err instanceof Error ? err.message : String(err) })
      }
    }
    const res = await this.#session.addPastCheckpoints(candidates)
    return { kept: res.kept, refused: [...refused, ...res.refused] }
  }

  /** Whether this device holds what opens `checkpoint`'s bundle: the key of each sealed part's epoch. */
  #opens(checkpoint: BootCheckpoint): boolean {
    return (checkpoint.bundle?.refs ?? []).every(ref => !isPrivateContentReference(ref) || ref.group === undefined || this.#session.getGroupKey(ref.group, ref.epoch)?.epoch === ref.epoch)
  }

  /** Returns the checkpoints it could not read and had no key for when it began to. */
  async #startFromCheckpointsNow(response: BootResponse, rebase?: ReadonlySet<string>): Promise<ReadonlyMap<string, BootCheckpoint>> {
    const sealed = new Map<string, BootCheckpoint>()
    const results = await Promise.all(Object.entries(response.bestCheckpoints).map(async ([domain, cp]) => {
      if (cp === null || cp.bundle === undefined) return
      // A held domain starts from it though it holds what this device wrote while it waited
      if (rebase !== undefined ? !rebase.has(domain) : ((this.#session.holdsFacts(domain) && !this.#session.heldForCheckpoint(domain)) || this.#session.checkpointBaseOf(domain) !== undefined)) return
      if (rebase !== undefined && cp.throughMs <= (this.#session.checkpointBaseOf(domain)?.throughMs ?? -1)) return
      const opened = this.#opens(cp)
      try {
        const bundle = await perfTimeAsync('session.checkpoint.read', () => this.readBundle_(cp, false))
        if (bundle === null) throw new Error('CHECKPOINT_BUNDLE_UNAVAILABLE')
        perfCount('session.checkpoint.read.bytes', bundle.byteLength)
        return { checkpoint: cp, bundle }
      } catch (err) {
        // Why a checkpoint went unread, for diagnostics (its domain replays once released)
        perfCount(`session.checkpoint.unreadable:${err instanceof Error ? err.message.split(':')[0] : 'error'}`)
        this.#parts.sync.noteRetryAfter_(err)
        if (!opened) sealed.set(domain, cp)
        return { domain, error: err instanceof Error ? err.message : String(err) }
      }
    }))
    const candidates: { checkpoint: BootCheckpoint; bundle: Uint8Array }[] = []
    for (const result of results) {
      if (result === undefined) continue
      if (result.error !== undefined) { this.notes_.set(result.domain, result.error); continue }
      // Read, so it can take the base's place: first what this device wrote behind its cut. Until
      // that is settled the base stays, and the next sync tries the same checkpoint again
      const { domain, throughMs } = result.checkpoint
      if (rebase === undefined || domain === AUTHORITY_DOMAIN || await this.#session.settleOwnWrites(domain, throughMs)) candidates.push(result)
    }
    if (candidates.length > 0) await perfTimeAsync('session.checkpoint.install', () => this.install_(candidates, rebase === undefined ? undefined : { rebase, response }))
    return sealed
  }

  /** Whether a checkpoint is being read: private content opens then by the key alone. */
  get reading_(): boolean { return this.#readingCheckpoints > 0 }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogCheckpointStartsCalls = Pick<LogCheckpointStarts, 'keepPastCheckpoints'>
