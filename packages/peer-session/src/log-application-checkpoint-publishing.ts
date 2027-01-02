import type { BlobReference } from './content-bytes.js'
import { factsNamedIn } from './authority-registers.js'
import { domainLabel } from './domain-records.js'
import type { DueWork } from './due-work.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import { rootOf, type LogContentStore } from './log-application-content.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogPageSettings } from './log-application-page-settings.js'
import type { LogRights } from './log-application-rights.js'
import type { LogSync } from './log-application-sync.js'
import type { LogCheckpoint } from './log-session-types.js'
import { checkpointPartsOf, encodeCheckpointBundle, type BootCheckpoint, type DomainLogGenesis, type LogPrincipalIdentity, type LogSession } from './log-session.js'
import type { PictureGap, PictureQuestion } from './picture.js'
import { PICTURE_MEDIA_TYPE, encodePicture } from './published-picture.js'
import { ROOT_TOPIC, perfCount, throwHostFault, AUTHORITY_DOMAIN } from '@chronolog/canonical'

/** Facts settled past a domain's last checkpoint before an owner or admin device publishes another. */
export const DEFAULT_CHECKPOINT_EVERY = 256

/**
 * A tail of this many times `publishEvery` settled facts is published without waiting for
 * `minIntervalMs`: the interval bounds what checkpoints cost, never how much a reader folds.
 */
export const CHECKPOINT_TAIL_BOUND = 8

/** A tail is also published, however few entries it has, once their runs computed this much, about a second for a device that starts before them, and the last one is a minute old. */
export const CHECKPOINT_TAIL_FUEL = 25_000

const CHECKPOINT_RUNS_MS = 60_000

/**
 * Votes past a domain's last checkpoint before another is published, facts or none: a
 * reader checks each of them, and a quiet domain is sealed for as long as others are written to. The
 * authority's checkpoint is small and nearly every log's authority is quiet, so it is renewed sooner.
 */
export const CHECKPOINT_VOTES = 64, AUTHORITY_CHECKPOINT_VOTES = 8

/** What a device knows of the last checkpoint of a domain. */
interface LastCheckpoint {
  /** Its cut. */
  readonly throughMs: number
  /** How many settled entries it covers. */
  readonly covers: number
  /** Up to how many settled entries none is owed: what it covers, or all that had settled when somebody else had published one or a try failed. */
  readonly settled: number
  /** How many withdrawn facts it leaves out. */
  readonly withdrawn: number
  /** The height it stands at in an ordered domain. */
  readonly height: number
  /** When this device published it or went on from it. */
  readonly atMs: number
  /** The cut when this device last tried to publish one, whatever came of it. */
  readonly triedMs: number
}

/** Why a checkpoint is owed: `facts`, what their `runs` computed, or `votes` past the last; `atOnce`: `minIntervalMs` does not hold it back. */
interface CheckpointOwed { readonly by: 'facts' | 'runs' | 'votes'; readonly atOnce: boolean }

/**
 * How long a domain settles nothing new before what it settled since its last checkpoint is published, however little
 * (`checkpoints.quietMs`): a new device reads one small checkpoint in place of the entries with their signatures.
 */
export const DEFAULT_CHECKPOINT_QUIET_MS = 15_000

/** So long after the last one it waits for that at least: a page that is written to now and then gives no checkpoint for each write, and until then a new device reads the few entries after it. */
export const CHECKPOINT_RENEW_MS = 5 * 60_000

/** Administrators' devices take turns at that, one more quiet time apart, up to this many. */
const CHECKPOINT_TURNS = 4

/** How long each further signer waits for the ones before it to sign what changed in people's rights. */
const RIGHTS_TURN_MS = 1000, MAX_RIGHTS_TURNS = 5

/** A checkpoint bundle is put as content in parts of at most this size (under the blob limit). */
const CHECKPOINT_PART_BYTES = 8 * 1024 * 1024

/** What `LogCheckpointPublishing` works with. */
export interface LogCheckpointPublishingParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly options: Pick<OpenLogApplicationOptions, 'checkpoints' | 'firstQueries'>
  readonly clock: () => number
  readonly due: DueWork
  readonly intervalMs: number
  readonly content: Pick<LogContentStore, 'store_'>
  readonly rights: Pick<LogRights, 'members'>
  readonly settings: Pick<LogPageSettings, 'allReplay_'>
  readonly starts: Pick<LogCheckpointStarts, 'notes_'>
  readonly sync: Pick<LogSync, 'cycle_' | 'kick_' | 'noteRetryAfter_'>
}

/** The checkpoints this device publishes, if it is one of those who sign states: when one is owed, whose turn it is, and the signed state of people's rights. */
export class LogCheckpointPublishing {
  readonly #parts: LogCheckpointPublishingParts
  readonly #session: LogSession

  constructor(parts: LogCheckpointPublishingParts) {
    this.#parts = parts
    this.#session = parts.session
    const checkpoints = parts.options.checkpoints
    this.#checkpointEvery = Math.max(0, Math.floor(checkpoints?.publishEvery ?? DEFAULT_CHECKPOINT_EVERY))
    this.#checkpointMinIntervalMs = checkpoints?.minIntervalMs ?? 0
    this.#checkpointQuietMs = Math.max(0, checkpoints?.quietMs ?? DEFAULT_CHECKPOINT_QUIET_MS)
    this.#firstQueries = parts.options.firstQueries ?? []
    parts.session.keepsBundles((domain, bytes) => this.#keepBundle(domain, bytes))
    parts.session.makesPictures(async (domain, throughMs) => {
      const picture = domain === AUTHORITY_DOMAIN || this.#firstQueries.length === 0 ? null : (await parts.session.exportCheckpoint(domain, { throughMs, firstQueries: this.#firstQueries }))?.picture ?? null
      return picture === null ? undefined : this.#putCheckpointPart(domain, encodePicture(picture), PICTURE_MEDIA_TYPE)
    })
  }

  readonly #checkpointEvery: number
  get every_(): number { return this.#checkpointEvery }

  readonly #checkpointMinIntervalMs: number

  readonly #checkpointQuietMs: number

  #firstQueries: readonly PictureQuestion[]

  /** By domain, what this device learned of its last checkpoint since it opened (`#lastCheckpoint`). */
  readonly #checkpoints = new Map<string, Partial<LastCheckpoint>>()

  /** How many entries of the log have settled, and since when it has been that many (`#quietIn`). */
  #settledSince = { count: -1, atMs: 0 }

  /** Whether somebody new is about to read the log: what settled is published without waiting for quiet. */
  #newReader = false

  /** Why this device's last checkpoint of a domain went out without a picture, by domain. */
  readonly pictureGaps = new Map<string, readonly PictureGap[]>()

  /**
   * How many of `domain`'s settled facts the newest checkpoint this device published or started
   * from covers (0: none), so a caller can tell how far behind the log's final facts it is.
   */
  checkpointedCount(name = ROOT_TOPIC): number {
    const domain = this.#session.domainOf(name)
    return this.#lastCheckpoint(domain).covers
  }

  /** The newest checkpoint of `domain` that this device published, started from or heard of. */
  #lastCheckpoint(domain: string): LastCheckpoint {
    const base = this.#session.checkpointBaseOf(domain), covers = base?.entryCount ?? 0
    return {
      throughMs: base?.throughMs ?? Number.NEGATIVE_INFINITY, covers, settled: covers, withdrawn: base?.withdrawn ?? 0, height: 0,
      atMs: Number.NEGATIVE_INFINITY, triedMs: Number.NEGATIVE_INFINITY, ...this.#checkpoints.get(domain),
    }
  }

  noteCheckpoint_(domain: string, learned: Partial<LastCheckpoint>): void {
    this.#checkpoints.set(domain, { ...this.#checkpoints.get(domain), ...learned })
  }

  /**
   * A checkpoint this owner or admin device owes but `minIntervalMs` held back, or that waits for the domain to
   * be quiet, falls due with time alone, and a device that syncs on the service's notices hears of no such
   * thing: after a burst of writes it would publish nothing until the next one, and every new device would
   * fold the burst. One timer syncs when the earliest such domain's falls due.
   */
  scheduleDue_(): void {
    let delay = Number.POSITIVE_INFINITY
    if (this.#parts.intervalMs > 0 && this.#checkpointEvery > 0 && this.#session.online && this.signsStates_() && !this.#parts.settings.allReplay_()) {
      const nowMs = this.#parts.clock()
      for (const domain of [AUTHORITY_DOMAIN, ...this.#session.domains.map(d => d.domain)]) {
        const owed = this.#checkpointOwed(domain), spaced = this.#lastCheckpoint(domain).atMs + this.#checkpointSpacing(owed) - nowMs
        const wait = owed !== null ? spaced : Math.max(spaced, this.#quietIn(domain) ?? Number.POSITIVE_INFINITY)
        if (wait > 0) delay = Math.min(delay, wait + 50)
      }
    }
    if (Number.isFinite(delay)) this.#parts.due.in('checkpoint', delay, () => { this.#parts.sync.kick_(0) })
  }

  /**
   * What the page asks right after it opened (`OpenLogApplicationOptions.firstQueries`), said once it is known: a live
   * view that draws from pictures says it (`createLiveView({ pictures })`). Checkpoints published from here on go by it.
   */
  setFirstQueries(questions: readonly PictureQuestion[]): void {
    this.#firstQueries = questions
  }

  /**
   * Publish a checkpoint of each domain (or of that of `name`) at its verified chain tip: its root in this device's next vote, and, once enough of
   * those who sign for the log gave the same one, the state as content on the log (encrypted under the domain's group on a private
   * domain) and with linked devices. Needs a device that signs roots for the log. Returns the checkpoints enough of them signed by now.
   */
  async publishCheckpoint(name?: string): Promise<readonly BootCheckpoint[]> {
    const out: BootCheckpoint[] = []
    const domains = name !== undefined ? [this.#session.domainOf(name)] : [...this.#session.domains.map(d => d.domain), AUTHORITY_DOMAIN]
    for (const d of domains) {
      const isAuthority = d === AUTHORITY_DOMAIN
      // The authority's last, and no later than the domains' own allow (`#authorityCut`)
      const bundle = await this.#session.exportCheckpoint(d, isAuthority ? { throughMs: this.#authorityCut().throughMs } : { firstQueries: this.#firstQueries })
      if (bundle === null) continue
      if (bundle.gaps.length > 0) this.pictureGaps.set(d, bundle.gaps)
      else this.pictureGaps.delete(d)
      const picture = bundle.picture === null ? undefined : await this.#putCheckpointPart(d, encodePicture(bundle.picture), PICTURE_MEDIA_TYPE)
      const published = await this.#session.publishCheckpoint(bundle, { ...await this.#keepBundle(d, encodeCheckpointBundle(bundle)), ...(isAuthority ? {} : checkpointPartsOf(bundle)) }, picture)
      const { throughMs, withdrawn, height } = bundle.base
      this.noteCheckpoint_(d, { throughMs, covers: bundle.count, settled: bundle.count, withdrawn, ...(height === undefined ? {} : { height }), atMs: this.#parts.clock() })
      // Null: it waits for the votes of other signers
      if (published !== null) out.push(published)
    }
    return out
  }

  /** Keep the hints of `domain`'s checkpoint here: where they are. */
  async #keepBundle(domain: string, bytes: Uint8Array): Promise<NonNullable<LogCheckpoint['bundle']>> {
    const refs: BlobReference[] = []
    for (let at = 0; at < bytes.byteLength || at === 0; at += CHECKPOINT_PART_BYTES) refs.push(await this.#putCheckpointPart(domain, bytes.subarray(at, at + CHECKPOINT_PART_BYTES), 'application/vnd.chronolog.checkpoint+cbor'))
    return { roots: refs.map(rootOf), refs }
  }

  /** Keep a part of `domain`'s checkpoint here. Convergent under the group's key: devices that make the same checkpoint make the same content. */
  async #putCheckpointPart(domain: string, part: Uint8Array, mediaType: string): Promise<BlobReference> {
    const spec = this.#session.domains.find(d => d.domain === domain), group = spec === undefined ? 'public' : domainLabel(spec)
    return (await this.#parts.content.store_()).put(part, { mediaType, ...(group === 'public' ? { visibility: 'public' } : { visibility: 'private', group, deduplicate: true }) })
  }

  /** The newest checkpoint of `domain` a reader can start from, by its cut, as far as this device knows (-Infinity: none). */
  #checkpointCut(domain: string): number {
    const offered = this.#session.lastBootResponse?.bestCheckpoints[domain]
    return Math.max(this.#lastCheckpoint(domain).throughMs, offered?.bundle !== undefined ? offered.throughMs : Number.NEGATIVE_INFINITY)
  }

  /**
   * Why a checkpoint of `domain` is owed, or null: `facts` when `publishEvery` settled past the last
   * one, `runs` when those of fewer computed enough, `votes` when only enough votes did.
   */
  #checkpointOwed(domain: string): CheckpointOwed | null {
    const tip = this.#session.finality(domain)
    if (tip.finalThroughMs === null || tip.sequence?.height === 0) return null
    if (this.#session.owesStart(domain)) return { by: 'facts', atOnce: false }
    const last = this.#lastCheckpoint(domain)
    // After a withdrawal at once: readers that started from a checkpoint wait for one without it
    if (this.#withdrawn(domain) > last.withdrawn) {
      return this.#session.checkpointStale(domain) ? null : { by: 'facts', atOnce: true }
    }
    // And after content was hidden: a new reader goes on from one past it
    if (this.#session.hiddenPast(domain, last.height, this.#checkpointCut(domain))) return { by: 'facts', atOnce: true }
    const tail = this.#settledPast(domain)
    if (tail < this.#checkpointEvery && this.#session.tailFuel(domain, tail) >= CHECKPOINT_TAIL_FUEL) return { by: 'runs', atOnce: false }
    if (tail >= this.#checkpointEvery) return { by: 'facts', atOnce: tail >= CHECKPOINT_TAIL_BOUND * this.#checkpointEvery }
    if (this.#quietIn(domain) === 0) return { by: 'facts', atOnce: this.#newReader }
    const limit = domain === AUTHORITY_DOMAIN ? AUTHORITY_CHECKPOINT_VOTES : CHECKPOINT_VOTES
    const cut = domain === AUTHORITY_DOMAIN ? this.#authorityCut().throughMs : tip.finalThroughMs
    const from = Math.max(this.#checkpointCut(domain), last.triedMs)
    return this.#session.votesBehindCut(domain, from, cut, limit) >= limit ? { by: 'votes', atOnce: false } : null
  }

  /** How many entries of `domain` settled past its last checkpoint, as far as this device knows. */
  #settledPast(domain: string): number {
    return this.#session.finality(domain).finalCount - this.#lastCheckpoint(domain).settled
  }

  /** How long until what settled past `domain`'s last checkpoint is published, for nothing more settles in the log (`quietMs`); null when nothing did. */
  #quietIn(domain: string): number | null {
    if (this.#settledPast(domain) <= 0) return null
    if (domain === AUTHORITY_DOMAIN) {
      // Held back by a domain that has nothing to publish itself: another try gives the same one
      const cut = this.#authorityCut()
      if (cut.domain === null && cut.throughMs <= this.#checkpointCut(domain)) return null
    }
    const now = this.#parts.clock(), count = [AUTHORITY_DOMAIN, ...this.#session.domains.map(d => d.domain)].reduce((sum, d) => sum + this.#session.finality(d).finalCount, 0)
    if (this.#settledSince.count !== count) this.#settledSince = { count, atMs: now }
    if (this.#newReader) return 0
    // The others only when those before them did not
    const turn = Math.min(Math.max(this.#stateSigners().indexOf(this.#parts.identity.id), 0), CHECKPOINT_TURNS - 1)
    return Math.max(0, Math.max(this.#settledSince.atMs + this.#checkpointQuietMs, this.#checkpointCut(domain) + CHECKPOINT_RENEW_MS) + this.#checkpointQuietMs * turn - now)
  }

  /** Whether the key `id` is one of those who sign the states that others start from (the log's list `roots`). */
  signsStates_(id: string = this.#parts.identity.id): boolean {
    const signer = this.#session.authority?.latest().registers.signerLists.get('roots')?.signers[id]
    return signer !== undefined && this.#parts.clock() < signer.until * 60_000
  }

  /** The devices that may, in the order of their turns. A keyring is no device: nobody can wait for it. */
  #stateSigners(): readonly string[] {
    return this.#parts.rights.members().filter(m => m.keyringScope === undefined && this.signsStates_(m.principalHex)).map(m => m.principalHex).sort()
  }

  /** Somebody new will read the log: they start from what is published by then. */
  expectReader_(): void {
    if (this.#checkpointEvery === 0 || !this.signsStates_()) return
    this.#newReader = true
    if (this.#parts.intervalMs > 0) this.#parts.sync.kick_(0)
  }

  /** Whether another administrator's device published what settled in `domain` already. */
  async #publishedElsewhere(domain: string): Promise<boolean> {
    if (this.#stateSigners().length < 2) return false
    const latest = await this.#session.host!.getLatestCheckpoint(this.#parts.genesis.logId, domain, this.#session.reader(domain))
    const from = domain === AUTHORITY_DOMAIN ? this.#authorityCut().throughMs : this.#session.finality(domain).finalThroughMs!
    if (latest?.bundle === undefined || latest.throughMs <= this.#checkpointCut(domain)) return false
    const first = domain === AUTHORITY_DOMAIN ? null : this.#session.firstFactAfter(domain, latest.throughMs)
    if (domain === AUTHORITY_DOMAIN ? latest.throughMs < from : first !== null && first <= from) return false
    this.noteCheckpoint_(domain, { throughMs: latest.throughMs, settled: this.#session.finality(domain).finalCount })
    return true
  }

  /** How many entries of `domain` were withdrawn for good: a root leaves out what is final, so none is owed before. */
  #withdrawn(domain: string): number {
    const { authority } = this.#session, { finalThroughMs } = this.#session.finality(AUTHORITY_DOMAIN)
    return authority === null || finalThroughMs === null || finalThroughMs < authority.startsAtMs ? 0 : factsNamedIn(authority.registersAt(finalThroughMs).withdrawn, domain).size
  }

  /**
   * The latest cut the authority's checkpoint may have: before the first write of any domain that the
   * domain's own checkpoint does not cover (`domain`, null: the authority's final cut). The
   * checkpoint says how the authority stands at its cut, not before it, so a reader that starts from
   * a later one reads the authority's history before it can judge that write.
   */
  #authorityCut(): { readonly throughMs: number; readonly domain: string | null } {
    let throughMs = this.#session.finality(AUTHORITY_DOMAIN).finalThroughMs ?? Number.NEGATIVE_INFINITY, held: string | null = null
    for (const { domain } of this.#session.domains) {
      const first = this.#session.firstFactAfter(domain, this.#checkpointCut(domain)), { finalThroughMs, sequence } = this.#session.finality(domain)
      const published = this.#checkpointCut(domain)
      // An ordered domain without a batch holds nothing back. Where nothing came after the domain's checkpoint, the authority's goes no further than it: a
      // new device judges the first by the second, and would read the authority's history for a later one
      const limit = first !== null ? first - 1 : sequence?.height === 0 || finalThroughMs === null ? Number.POSITIVE_INFINITY : published === Number.NEGATIVE_INFINITY ? finalThroughMs : published
      if (limit < throughMs) { throughMs = limit; held = first !== null || published !== Number.NEGATIVE_INFINITY ? domain : held }
    }
    return { throughMs, domain: held }
  }

  /** Whatever goes by this log's rights hears of a change as soon as it is final: enough of its signers sign that state (`LogSession.signRights`), and the others only if those don't. */
  async signRights_(): Promise<void> {
    // What it took from somebody it says early. The word of one who signs counts so by itself, where it takes more
    if (!this.signsStates_()) {
      await this.#session.signEarly().catch((error: unknown) => { throwHostFault(error); perfCount('session.rights.not-signed') })
      return
    }
    const { need } = this.#session.authority!.latest().registers.signerLists.get('roots')!, turn = Math.max(0, this.#stateSigners().indexOf(this.#parts.identity.id) + 1 - need)
    const left = await this.#session.signRights(Math.min(turn, MAX_RIGHTS_TURNS) * RIGHTS_TURN_MS).catch((error: unknown) => { throwHostFault(error); perfCount('session.rights.not-signed'); return null })
    if (left !== null) this.#parts.due.in('rights', left + 1, () => { void this.#parts.sync.cycle_() })
  }

  /** Publish the checkpoints owed (`#checkpointOwed`; owner and admin devices). */
  async publishDue_(): Promise<void> {
    // A Paranoid log's readers replay: nothing to publish for them
    if (this.#checkpointEvery === 0 || !this.signsStates_() || this.#parts.settings.allReplay_()) return
    let renewed = false
    for (const { domain } of this.#session.domains) if (this.dueNow_(domain) !== null) {
      const before = this.#checkpointCut(domain)
      await this.tryPublish_(domain)
      renewed ||= this.#checkpointCut(domain) > before
    }
    // The authority's too: a cold reader then starts it from its registers instead of reading it all.
    // Last, since the domains' own say how far it may reach; and with each of theirs, or a new device
    // would first ask how the authority stood at their cut
    const owed = this.dueNow_(AUTHORITY_DOMAIN)
    if (owed === null && !renewed) { this.#newReader = false; return }
    // Enough authority facts to be worth a checkpoint of each domain that holds it back
    for (const _ of owed?.by === 'facts' ? this.#session.domains : []) {
      const { domain } = this.#authorityCut()
      if (domain === null || this.#lastCheckpoint(domain).triedMs >= (this.#session.finality(domain).finalThroughMs ?? Number.NEGATIVE_INFINITY)) break
      await this.tryPublish_(domain)
    }
    if (this.#authorityCut().throughMs > this.#checkpointCut(AUTHORITY_DOMAIN)) await this.tryPublish_(AUTHORITY_DOMAIN)
    this.#newReader = false
  }

  dueNow_(domain: string): CheckpointOwed | null {
    const owed = this.#checkpointOwed(domain)
    return owed !== null && !owed.atOnce && this.#parts.clock() - this.#lastCheckpoint(domain).atMs < this.#checkpointSpacing(owed) ? null : owed
  }

  #checkpointSpacing(owed: CheckpointOwed | null): number {
    return owed?.by === 'runs' ? Math.max(this.#checkpointMinIntervalMs, CHECKPOINT_RUNS_MS) : this.#checkpointMinIntervalMs
  }

  async tryPublish_(domain: string): Promise<void> {
    const tip = this.#session.finality(domain)
    if (tip.finalThroughMs === null) return
    this.noteCheckpoint_(domain, { triedMs: domain === AUTHORITY_DOMAIN ? this.#authorityCut().throughMs : tip.finalThroughMs })
    try {
      if (this.#withdrawn(domain) <= this.#lastCheckpoint(domain).withdrawn && await this.#publishedElsewhere(domain)) return
      // Nothing to publish yet: asked again after as long a quiet
      if ((await this.publishCheckpoint(domain)).length === 0) this.#settledSince = { ...this.#settledSince, atMs: this.#parts.clock() }
      this.#parts.starts.notes_.delete(domain)
    } catch (err) {
      // A checkpoint is an optimization for readers: a failed one never fails the sync
      this.#parts.sync.noteRetryAfter_(err)
      this.#parts.starts.notes_.set(domain, err instanceof Error ? err.message : String(err))
      this.noteCheckpoint_(domain, { settled: tip.finalCount })
    }
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogCheckpointPublishingCalls = Pick<LogCheckpointPublishing, 'pictureGaps' | 'checkpointedCount' | 'setFirstQueries' | 'publishCheckpoint'>
