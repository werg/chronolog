import { bytesToHex, hexToBytes, perfCount } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import { checkRoot, type RootAnswer } from '@chronolog/state-tree/signers'
import { type BlobReference, contentRootOf } from './content-bytes.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { votesDomain } from './entry-log.js'
import { laterCode } from './later-code.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionChecking } from './log-session-checking.js'
import { checkpointBaseRecord, type LogBase, type LogCheckpointBundle } from './log-session-checkpoint-format.js'
import type * as LogSessionCheckpoints from './log-session-checkpoints.js'
import type { LogSessionCheckpointsAccess } from './log-session-checkpoints.js'
import type { SessionCommands } from './log-session-commands.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFinalReads } from './log-session-final-reads.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGivenUp } from './log-session-given-up.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPast } from './log-session-past.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionRoots } from './log-session-roots.js'
import type { SessionStatus } from './log-session-status.js'
import type { SessionSteps } from './log-session-steps.js'
import type { LogCheckpointBase } from './log-session-store.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { BootCheckpoint, BootResponse, CheckpointParts, LogCheckpoint } from './log-session-types.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { PictureQuestion } from './picture.js'
import { rootNamed, rootsList, type ShownStep, showRoot } from './signed-root.js'

/** Published checkpoints a domain keeps as starting points for reads of the past (the newest). */
const PAST_CHECKPOINTS = 8

export type KeepBundle = (domain: string, bytes: Uint8Array) => Promise<NonNullable<LogCheckpoint['bundle']>>

/** Checkpoint export and installation: loaded with the first checkpoint operation. */
const checkpoints = laterCode<typeof LogSessionCheckpoints>(() => import('./log-session-checkpoints.js'))

/** What `SessionBases` uses of the session. */
export interface SessionBasesParts extends Pick<SessionBase, 'authorityRoots' | 'entries' | 'genesis' | 'keyOf' | 'keys' | 'logId' | 'meter' | 'modulePrograms' | 'states' | 'store' | 'votes'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'online' | 'request_' | 'withHostClock_'>
  readonly steps: Pick<SessionSteps, 'verifyForRelease_'>
  readonly content: Pick<SessionContent, 'fetchContent' | 'hasPeerNodes_'>
  readonly publishing: Pick<SessionPublishing, 'publishContent' | 'publishState'>
  readonly programs: Pick<SessionPrograms, 'caughtUp_'>
  readonly final: Pick<SessionFinalReads, 'askFirst_'>
  readonly commands: Pick<SessionCommands, 'logRows_'>
  readonly laws: Pick<SessionLaws, 'readyFor_'>
  readonly authority: Pick<SessionAuthority, 'authorityPull_' | 'coverAuthority_' | 'view_'>
  readonly roots: Pick<SessionRoots, 'rowsWithExports_' | 'signers_' | 'takeSigners_' | 'voteRoot'>
  readonly checking: Pick<SessionChecking, 'setAsideFor_'>
  readonly lanes: Pick<SessionBatchLanes, 'onSequenceLane' | 'startAuthority_' | 'startLane_'>
  readonly givenUp: Pick<SessionGivenUp, 'baseSince_' | 'leftBases_'>
  readonly decisions: Pick<SessionDecisions, 'decide_' | 'startVotes_'>
  readonly status: Pick<SessionStatus, 'finality'>
  readonly own: Pick<SessionOwnWrites, 'hasOwnUndecided' | 'keepRefusals_'>
  readonly work: Pick<SessionFoldWork, 'interruptedFolds'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine_' | 'settledEngines_' | 'settledHistory_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_'>
  readonly saving: Pick<SessionFoldSaving, 'foldSnapshots_'>
  readonly earlier: Pick<SessionOwnBases, 'cutBy_' | 'ownBases_' | 'publishedBase_' | 'startedOwn_' | 'votesBefore_'>
  readonly refolding: Pick<SessionRefolding, 'whileRunning_'>
  readonly past: Pick<SessionPast, 'pastCheckpoints_' | 'pastReads_'>
  readonly peers: Pick<SessionPeerAccess, 'notePeerCheckpoint'>
  readonly sync: Pick<SessionSyncing, 'takeBootDelta_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'whileOpen_'>
}

/** The checkpoints that domains start from, those of the past, and those this device makes. */
export class SessionBases {
  readonly #parts: SessionBasesParts

  constructor(parts: SessionBasesParts) {
    this.#parts = parts
  }

  /**
   * Whether `domain` began at a checkpoint and waits for content. Its state may be the only one that names it: once the log has a newer checkpoint,
   * nobody keeps what the older one alone named, so this device begins again at the newer one if there is one.
   */
  lacksContent(domain: string): boolean { return this.checkpointBases_.has(domain) && this.#parts.work.interruptedFolds.get(domain)?.reason === 'missing-content' }

  /** Whether the checkpoint `domain` started from stands for the batch at `height` (0: for all that settled before the domain had an order). */
  baseCovers_(domain: string, height: number): boolean {
    return (this.checkpointBases_.get(domain)?.height ?? 0) >= Math.max(height, 1)
  }

  /** Domains whose checkpoint base was made before the log's latest withdrawal. */
  readonly stale_ = new Set<string>()

  /** Whether `domain` started from a checkpoint that still holds entries the log withdrew since. */
  checkpointStale(domain: string): boolean {
    return this.stale_.has(domain)
  }

  /** Domains whose state a checkpoint is bringing, until it is here or was refused (`arrived`). */
  readonly arriving_ = new Map<string, { readonly done: Promise<void>; readonly end: () => void }>()

  /** A checkpoint is bringing `domains`: each until it is here (`catchUpFromBoot`), and all until the answer is called. */
  bringing_(domains: readonly string[]): () => void {
    const ends = domains.map(domain => {
      let resolve!: () => void
      const done = new Promise<void>(ok => { resolve = ok })
      const coming = { done, end: () => { if (this.arriving_.get(domain) === coming) this.arriving_.delete(domain); resolve() } }
      this.arriving_.set(domain, coming)
      return coming.end
    })
    return () => { for (const end of ends) end() }
  }

  /**
   * Ends when no checkpoint is on its way for `domains` any more. A device that is new to a domain holds nothing of it until then, or only what it wrote itself:
   * whoever asks what a topic says waits for this, for an answer from that would be wrong. Sending and `captureSnapshot` don't wait.
   */
  async arrived(domains: Iterable<string>, signal?: AbortSignal): Promise<void> {
    for (const domain of domains) for (let coming = this.arriving_.get(domain); coming !== undefined; coming = this.arriving_.get(domain)) {
      signal?.throwIfAborted()
      let stop: (() => void) | undefined
      try {
        await Promise.race([coming.done, ...signal === undefined ? [] : [new Promise<void>(end => { stop = end; signal.addEventListener('abort', stop, { once: true }) })]])
      } finally { if (stop !== undefined) signal!.removeEventListener('abort', stop) }
      signal?.throwIfAborted()
      this.#parts.life.assertOpen_()
    }
  }

  // ── Checkpoints: a domain's settled state as data, so a reader starts from it, not from genesis ──

  /** The published checkpoint a domain started from, if it did. */
  checkpointBaseOf(domain: string) {
    const base = this.#parts.earlier.publishedBase_(domain)
    if (base) return { throughMs: base.throughMs, entryCount: base.authority?.entryCount ?? base.log.count, withdrawn: base.withdrawn }
  }

  /** The time of the state this session starts `domain` from, a published one or its own (-1: from the genesis). It holds what is dated later (`holdEarlier`). */
  startsAfter(domain: string): number { return this.checkpointBases_.get(domain)?.throughMs ?? -1 }

  /**
   * How many of `domain`'s votes a checkpoint at `cut` would spare a reader who starts at
   * `afterMs`, counted up to `limit`.
   */
  votesBehindCut(domain: string, afterMs: number, cut: number, limit: number): number {
    return this.#parts.votes.held_(domain)?.countBetween(afterMs, cut, limit) ?? 0
  }

  /**
   * Export the final fold and referenced content at the domain's final cut (the authority's at
   * `throughMs`, when that is earlier). Null for a domain while the authority's history it is judged
   * by is not held (`DomainFinality.lacking`).
   */
  exportCheckpoint(name: string, { throughMs, firstQueries }: { readonly throughMs?: number; readonly firstQueries?: readonly PictureQuestion[] } = {}): Promise<LogCheckpointBundle | null> {
    const domain = this.#parts.domains.domainOf(name)
    return this.#parts.life.whileOpen_(async () => (await checkpoints()).exportCheckpoint(this.#checkpointsAccess, domain, throughMs, firstQueries))
  }

  /** The root that enough of the log's signers signed for `checkpoint`, by the votes and the log's `steps` that came with it. Throws where they aren't enough. */
  signedRoot(checkpoint: BootCheckpoint, steps?: readonly ShownStep[]): Promise<RootAnswer> {
    return this.#parts.life.whileOpen_(async () => (await checkpoints()).signedRoot(this.#checkpointsAccess, checkpoint, steps))
  }

  /** Start domains from published checkpoints: from the roots that enough of the log's signers signed, checked before anything else happens. Refused domains replay instead. */
  installCheckpoints(
    candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[],
    options?: {
      /**
       * Domains to start again from the checkpoint though they hold history: ones the service's kept history moved past
       * (`prunedBehind`), whose history here goes, and ones that lack much under it (`signedAhead`), whose history stays in the store.
       */
      readonly rebase?: ReadonlySet<string>
      /** The answer that offered them: what came after them is shown together with them. */
      readonly response?: BootResponse
    },
  ): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
    for (const c of candidates) this.#parts.meter.add('checkpointBytes', c.bundle.byteLength)
    return this.#parts.life.whileOpen_(async () => {
      const { rebase, response } = options ?? {}, bring = response === undefined ? undefined : (domain: string) => this.#parts.sync.takeBootDelta_(domain, response, response.bestCheckpoints[domain] ?? null)
      const result = await (await checkpoints()).installCheckpoints(this.#checkpointsAccess, candidates, { ...(rebase === undefined ? {} : { rebase }), ...(bring === undefined ? {} : { bring }) })
      // What this device starts from, it offers its peers (they check it as it did)
      for (const domain of result.installed) {
        const installed = candidates.find(c => c.checkpoint.domain === domain)
        if (installed !== undefined) this.#parts.peers.notePeerCheckpoint(installed.checkpoint)
      }
      return result
    })
  }

  /**
   * Keep published checkpoints (each checked as `installCheckpoints` checks
   * them) as starting points for reads of the past, whatever history their domains hold: a read at
   * or after one starts from it rather than from the genesis, and a read at its exact cut (`atMs`)
   * is served even before this device's own checkpoint base. A domain keeps the newest
   * `PAST_CHECKPOINTS`, across reopen.
   */
  addPastCheckpoints(candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[]): Promise<{ readonly kept: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
    return checkpoints().then(m => m.addPastCheckpoints(this.#checkpointsAccess, candidates))
  }

  /** The published checkpoints kept as starting points for reads of the past, by cut. */
  pastCheckpointsOf(domain: string): readonly LogCheckpointBase[] {
    return this.#parts.past.pastCheckpoints_.get(domain) ?? []
  }

  keepPastCheckpoint_(base: LogCheckpointBase): void {
    const list = (this.#parts.past.pastCheckpoints_.get(base.domain) ?? []).filter(c => c.throughMs !== base.throughMs)
    list.push(base)
    list.sort((a, b) => a.throughMs - b.throughMs)
    for (const dropped of list.splice(0, Math.max(0, list.length - PAST_CHECKPOINTS))) this.#parts.store?.dropPastCheckpoint(dropped.domain, dropped.throughMs)
    this.#parts.past.pastCheckpoints_.set(base.domain, list)
    if (!list.includes(base)) return
    this.#parts.store?.putPastCheckpoint(base.domain, base.throughMs, checkpointBaseRecord(base))
  }

  readonly checkpointBases_ = new Map<string, LogBase>()

  /** Fetch what goes along with a checkpoint of the service and isn't here, all in one go: the service named it. What can't be had now is loaded when it is needed. */
  async fetchCheckpointParts({ first = [], programs = [] }: CheckpointParts): Promise<void> {
    const hashes = [...first, ...programs]
    if (hashes.length > 0) await this.#parts.content.fetchContent(hashes, undefined, { links: false, isPublic: true }).catch(() => { perfCount('session.checkpoint.parts-missing') })
  }

  /**
   * This device's word for the state of `base` (`exportCheckpoint`), in its next vote: the checkpoint as others start from it, once enough of the log's
   * signers gave theirs. `bundle`: where its hints are. `picture`: the one made of this very state, which the vote names too. Null where this key signs no roots.
   */
  async signCheckpoint({ domain, throughMs, cut, stateRoot, before }: LogCheckpointBase, bundle?: LogCheckpoint['bundle'], picture?: BlobReference): Promise<LogCheckpoint | null> {
    const vote = await this.#parts.roots.voteRoot(domain, { through: cut.throughMs, authority: cut.authorityMs, root: hexToBytes(stateRoot), ...(picture === undefined ? {} : { picture: hexToBytes(contentRootOf(picture)) }) })
    if (vote === null) return null
    const [opened] = await this.#parts.entries.opened(votesDomain(domain), new Set([vote.id]))
    return { domain, throughMs, before, votes: [showRoot(opened!)], ...(bundle !== undefined ? { bundle } : {}), ...(picture !== undefined ? { picture } : {}) }
  }

  /**
   * `signCheckpoint`, and offer it to others once this device holds enough signers' votes for its root (`finishCheckpoints`): with the
   * votes that came by the service or over links. Null until then.
   */
  async publishCheckpoint({ base }: Pick<LogCheckpointBundle, 'base'>, bundle?: LogCheckpoint['bundle'], picture?: BlobReference): Promise<LogCheckpoint | null> {
    const said = await this.signCheckpoint(base, bundle, picture)
    if (said === null) return null
    this.madeCheckpoints_.set(base.domain, { said, state: base.state?.hash ?? null, whole: false })
    return (await this.finishCheckpoints(true)).find(c => c.domain === base.domain && c.throughMs === base.throughMs) ?? null
  }

  /** By domain, the last checkpoint this device made that isn't with the service yet: for lack of others' votes (`whole`), or of a connection. */
  readonly madeCheckpoints_ = new Map<string, { readonly said: LogCheckpoint; readonly state: string | null; readonly whole: boolean }>()

  /**
   * Offer the checkpoints this device made and that enough signers now stand for: to linked devices at once, and to the service with all they
   * name. Nobody else counts the votes. One the service doesn't get stays for the next sync; `strict` throws what kept it from it.
   */
  async finishCheckpoints(strict = false): Promise<readonly LogCheckpoint[]> {
    const out: LogCheckpoint[] = []
    for (const [domain, made] of [...this.madeCheckpoints_]) {
      let { said } = made
      if (!made.whole) {
        const whole = await this.#withVotes(said)
        if (whole === null) continue
        said = whole
        this.madeCheckpoints_.set(domain, { ...made, said, whole: true })
        this.#parts.peers.notePeerCheckpoint(said)
      }
      out.push(said)
      if (this.#parts.host.host === null || !this.#parts.host.online) continue
      try {
        await this.#uploadCheckpoint(said, made.state)
        if (this.madeCheckpoints_.get(domain)?.said === said) this.madeCheckpoints_.delete(domain)
      } catch (error) {
        throwHostFault(error)
        // What the service refuses it refuses again, and what another tab threw away stays away: the next one is made anew
        if (/^(?:CHECKPOINT_|CONTENT_MISSING:)/u.test(errorMessage(error))) this.madeCheckpoints_.delete(domain)
        if (strict && !this.#parts.content.hasPeerNodes_()) throw error
      }
    }
    return out
  }

  /** Votes came, however they came: one of them may be the last that `domain`'s checkpoint waits for. */
  votesForCheckpoint_(domain: string): void {
    if (this.madeCheckpoints_.get(domain)?.whole !== false) return
    void this.#parts.refolding.whileRunning_(async () => { await this.finishCheckpoints() }).catch((error: unknown) => { throwHostFault(error); perfCount('session.checkpoint.not-finished') })
  }

  /** `said` with the votes of enough signers for its root, as far as this device holds them; null: too few. */
  async #withVotes(said: LogCheckpoint): Promise<LogCheckpoint | null> {
    const { domain, votes: own, picture, ...rest } = said, signers = this.#parts.roots.signers_(), list = signers.lists.get(rootsList(signers.lists, domain)), named = rootNamed(own)
    if (list === undefined || named === null) return null
    const agreed = this.#parts.votes.held_(domain)?.latestRoot({
      under: signers.signers.step, enough: list.need, signers: new Map(Object.entries(list.signers).map(([by, { weight, until }]) => [by, { weight, untilMs: until * 60_000 }])),
      only: { through: named.cut.throughMs, authority: named.cut.authorityMs, root: named.stateRoot },
    }) ?? null
    if (agreed === null) return null
    const votes = (await this.#parts.entries.opened(votesDomain(domain), new Set(agreed.votes))).map(showRoot)
    try {
      // The picture that enough of them name too
      const seen = checkRoot(signers, domain, votes, this.#parts.keyOf).picture
      return { domain, ...rest, votes, ...(picture !== undefined && seen !== null && contentRootOf(picture) === bytesToHex(seen) ? { picture } : {}) }
    } catch (error) { throwHostFault(error); return null }
  }

  /** Before anybody can start from it, all it names is there: a program can make content that no input declared. */
  async #uploadCheckpoint(checkpoint: LogCheckpoint, state: string | null): Promise<void> {
    const { bundle, picture, domain } = checkpoint
    if (state !== null) await this.#parts.publishing.publishState(domain, state)
    const roots = [...(picture === undefined ? [] : [contentRootOf(picture)]), ...bundle?.roots ?? []]
    if (roots.length > 0) await this.#parts.publishing.publishContent(roots)
    await this.#parts.host.withHostClock_(() => this.#parts.host.host!.publishCheckpoint(this.#parts.logId, this.#parts.host.request_('publish_checkpoint', this.#parts.logId, { ...checkpoint, state })))
    this.#parts.host.at_.startless = new Set([...this.#parts.host.at_.startless].filter(d => d !== domain))
  }

  /** The host in use has `domain` only from a signed state on, and nobody who comes now could start: the next state is owed at once. False while one made here waits for others' votes. */
  owesStart(domain: string): boolean { return this.#parts.host.at_.startless.has(domain) && !this.madeCheckpoints_.has(domain) }

  keepBundle_: KeepBundle | null = null
  /** `keep` puts the hints of a checkpoint where the readers of its domain find them. */
  keepsBundles(keep: KeepBundle): void { this.keepBundle_ = keep }

  /** Makes this device's own picture of a domain at a cut, for a root it is about to stand for (`SessionRoots.#standFor`). */
  pictureAt_: ((domain: string, throughMs: number) => Promise<BlobReference | undefined>) | null = null
  /** `make` gives the content of the picture of `domain` as of `throughMs`, where this device can tell. */
  makesPictures(make: (domain: string, throughMs: number) => Promise<BlobReference | undefined>): void { this.pictureAt_ = make }

  readonly awaited_ = new Set<string>()

  /**
   * Hold `domain` for its checkpoint: while held, the domain takes no entries from peers (a link
   * would otherwise hand an empty device the whole history before it read the boot answer's
   * checkpoint, and a domain holding entries no longer starts from one). The caller releases it once
   * it tried the checkpoint with the domain readable. Not the authority domain.
   */
  holdForCheckpoint(domain: string, held: boolean): void {
    if (domain === AUTHORITY_DOMAIN || !this.#parts.domains.specs_.has(domain)) return
    if (held) this.awaited_.add(domain)
    else this.awaited_.delete(domain)
  }

  /** Whether `domain` is held for its checkpoint (`holdForCheckpoint`). */
  heldForCheckpoint(domain: string): boolean {
    return this.awaited_.has(domain)
  }

  #checkpointsAccessView?: LogSessionCheckpointsAccess

  get #checkpointsAccess(): LogSessionCheckpointsAccess {
    if (this.#checkpointsAccessView !== undefined) return this.#checkpointsAccessView
    const parts = this.#parts
    return this.#checkpointsAccessView = {
      genesis: parts.genesis,
      readyFor: (entries, registers) => parts.laws.readyFor_(entries, registers),
      get prunedBehind() { return parts.host.at_.prunedBehind }, lacksContent: domain => this.lacksContent(domain), checkpointBases: this.checkpointBases_, get serviceCursors() { return parts.host.at_.cursors }, entries: parts.entries, keyOf: parts.keyOf, keys: parts.keys,
      finality: domain => parts.status.finality(domain),
      decide: domain => parts.decisions.decide_(domain),
      logRows: (domain, count) => parts.commands.logRows_(domain, count),
      askFirst: (domain, ref, at, queries) => parts.final.askFirst_(domain, ref, at, queries),
      rowsWithExports: (domain, engine, positionMs) => parts.roots.rowsWithExports_(domain, engine, positionMs),
      caughtUp: (...args) => parts.programs.caughtUp_(...args),
      hasOwnUndecided: (domain, throughMs) => parts.own.hasOwnUndecided(domain, throughMs),
      keepRefusals: (domain, throughMs) => parts.own.keepRefusals_(domain, throughMs),
      startVotes: (domain, throughMs) => parts.decisions.startVotes_(domain, throughMs),
      startLane: (domain, base) => parts.lanes.startLane_(domain, base),
      baseSince: domain => parts.givenUp.baseSince_(domain),
      leftBehind: (domain, head) => parts.givenUp.leftBases_.has(`${domain}\0${head}`),
      onSequenceLane: domain => parts.lanes.onSequenceLane(domain),
      publishedBase: domain => parts.earlier.publishedBase_(domain),
      setAside: (domain, throughMs) => parts.checking.setAsideFor_(domain, throughMs),
      leaveOwnBase: domain => {
        const published = parts.earlier.publishedBase_(domain)
        if (published === undefined) this.checkpointBases_.delete(domain)
        else this.checkpointBases_.set(domain, published)
        parts.earlier.startedOwn_.delete(domain)
        parts.earlier.ownBases_.delete(domain)
        parts.saving.foldSnapshots_.delete(domain)
        parts.store?.dropFoldSnapshot(domain)
      },
      keepPastCheckpoint: base => this.keepPastCheckpoint_(base),
      forgetFolds: domain => { parts.live.dropFolds_(domain); parts.past.pastReads_?.forget(domain) },
      states: parts.states,
      authorityRoots: parts.authorityRoots,
      signers: () => parts.roots.signers_(),
      takeSigners: signers => { parts.roots.takeSigners_(signers) },
      votesBefore: (domain, throughMs) => parts.earlier.votesBefore_(domain, throughMs),
      cutBy: (domain, ms) => parts.earlier.cutBy_(domain, ms),
      coverAuthority: fromMs => parts.authority.coverAuthority_([], fromMs),
      authorityPulled: () => parts.authority.authorityPull_,
      settledHistory: parts.folding.settledHistory_,
      domainSpecs: parts.domains.specs_,
      get authorityView() { return parts.authority.view_ },
      set authorityView(value) { parts.authority.view_ = value },
      startAuthority: base => { parts.lanes.startAuthority_(base) },
      rebuildDomainEngine: (...args) => parts.folding.rebuildDomainEngine_(...args),
      withDomainLock: (...args) => parts.folding.withDomainLock_(...args),
      verifyForRelease: (...args) => parts.steps.verifyForRelease_(...args),
      settledEngines: parts.folding.settledEngines_,
      staleCheckpoints: this.stale_,
      logId: parts.logId,
      modulePrograms: parts.modulePrograms,
      get host() { return parts.host.host },
      store: parts.store,
    }
  }
}

/** What `LogSession` hands on to `SessionBases`. */
export type SessionBasesCalls = Pick<SessionBases, 'lacksContent' | 'checkpointStale' | 'arrived' | 'checkpointBaseOf' | 'startsAfter' | 'votesBehindCut' | 'exportCheckpoint' | 'signedRoot' | 'installCheckpoints' | 'addPastCheckpoints' | 'pastCheckpointsOf' | 'fetchCheckpointParts' | 'signCheckpoint' | 'publishCheckpoint' | 'finishCheckpoints' | 'owesStart' | 'keepsBundles' | 'makesPictures' | 'holdForCheckpoint' | 'heldForCheckpoint'>
