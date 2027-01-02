import type { PrincipalId } from '@chronolog/canonical'
import { epochKeyCommitment, type HostFaultError, hostFaultIn, throwHostFault } from '@chronolog/crypto'
import { isSeatGroup } from './authority-seats.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { groupAdmits } from './authority-asked.js'
import { sealsAt } from './authority-registers.js'
import { signHostRequest } from './authority-fold.js'
import { domainLabel } from './domain-records.js'
import { idOfKey, MAX_KEYS_ASKED, type WholeKey } from './log-keys.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionChanges } from './log-session-changes.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { SessionHost } from './log-session-host.js'
import { createPseudonym, type GroupLockbox, type LogPrincipalIdentity, openGroupLockbox, sealGroupLockbox } from './log-session-identity.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionRefolding } from './log-session-refolding.js'
import { errorMessage, lockboxChunks, LOG_BATCH_BYTES, MAX_LOCKBOX_PRESENCE } from './log-session-wire-limits.js'
import { SeatSecrets } from './seat-secrets.js'

/** Lockboxes from links kept while their epoch is not on this device's authority yet. */
const MAX_HELD_PEER_LOCKBOXES = 256

/** How long an answer over a link is waited for before a key is asked for again. */
const KEYS_WAIT_MS = 5_000

/** What `SessionKeyring` uses of the session. */
export interface SessionKeyringParts extends Pick<SessionBase, 'genesis' | 'identity' | 'keys' | 'logId' | 'now' | 'seatSecrets' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'hostNow_' | 'nowMs' | 'online' | 'reader' | 'request_' | 'withHostClock_'>
  readonly changes: Pick<SessionChanges, 'submitAuthority'>
  readonly outbox: Pick<SessionOutbox, 'sealWaiting_'>
  readonly authority: Pick<SessionAuthority, 'pullAuthority_' | 'view_'>
  readonly judging: Pick<SessionJudging, 'lookAgain_'>
  readonly lanes: Pick<SessionBatchLanes, 'appStates_' | 'askAppState_'>
  readonly work: Pick<SessionFoldWork, 'interrupted_'>
  readonly refolding: Pick<SessionRefolding, 'refold_' | 'whileRunning_'>
  readonly domains: Pick<SessionDomains, 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'whileOpen_'>
}

/** The keys of groups, the lockboxes they come in, and the public keys behind ids. */
export class SessionKeyring {
  readonly #parts: SessionKeyringParts

  constructor(parts: SessionKeyringParts) {
    this.#parts = parts
  }

  readonly groupKeys_ = new Map<string, Map<string, Uint8Array>>()

  readonly pseudonymSeeds_ = new Map<string, Uint8Array>()

  /** Fetch and open this device's lockbox for the current epoch it lacks of each key group it may read; returns how many opened. */
  async fetchGroupKeys(): Promise<number> {
    const at = this.#parts.authority.view_?.latest()
    if (at === undefined || !this.#parts.host.host) return 0
    let opened = 0
    const rules = authorityGenesisOf(this.#parts.genesis)
    for (const [group, g] of at.registers.groups) {
      if (this.getGroupKey(group, g.currentEpoch)?.epoch === g.currentEpoch || !groupAdmits(rules, at.registers, group, this.#parts.identity.publicKeyHex, Math.max(this.#parts.host.nowMs(), at.timeMs + 1))) continue
      if ((await this.obtainGroupKey_(group, g.currentEpoch)) !== null) opened += 1
    }
    return opened
  }

  /**
   * Take the group keys sealed to another principal whose private keys this device holds (a
   * passkey keyring): open each of that principal's lockboxes, keep only keys the log names for
   * their epoch, and store copies sealed to this device. Of its own (the default): every key it
   * has a box for. Returns how many epoch keys it gained.
   */
  async adoptGroupKeys(from: LogPrincipalIdentity = this.#parts.identity): Promise<number> {
    const at = this.#parts.authority.view_?.latest()
    if (at === undefined || !this.#parts.host.host) return 0
    let gained = 0
    const mine: GroupLockbox[] = []
    // Every lockbox of `from` in one request, rather than one per group epoch
    const held = new Map((await this.listLockboxes(from.id, from)).map(lb => [`${lb.group}@${lb.epoch}`, lb]))
    for (const lb of held.values()) if (isSeatGroup(lb.group)) await this.#parts.seatSecrets.open(lb, from).catch(() => undefined)
    for (const [group, g] of at.registers.groups) {
      for (const epoch of g.epochs.keys()) {
        if (this.getGroupKey(group, epoch) !== null) continue
        const lb = held.get(`${group}@${epoch}`)
        if (lb === undefined || lb.recipientHex !== from.id) continue
        let epochKey: Uint8Array
        try {
          epochKey = (await openGroupLockbox({ logId: this.#parts.logId, lockbox: lb, identity: from })).epochKey
        } catch {
          continue
        }
        this.setGroupKey(group, epochKey)
        gained += 1
        if (from.publicKeyHex === this.#parts.identity.publicKeyHex) continue
        mine.push(await sealGroupLockbox({
          logId: this.#parts.logId, group, epochKey,
          recipientHex: this.#parts.identity.publicKeyHex, recipientWrapPublicKey: this.#parts.identity.wrapPublicKey,
        }))
      }
    }
    // Copies for this device, so it reopens them from the host like any member (best effort: the keys are held).
    // Persist in background so callers can immediately decrypt and render without waiting a serial storeLockboxes RTT;
    // `close()` drains pending background stores cleanly.
    if (mine.length > 0) this.#storeLockboxesInBackground(mine)
    return gained
  }

  readonly pendingLockboxStores_ = new Set<Promise<void>>()

  #storeLockboxesInBackground(boxes: readonly GroupLockbox[]): void {
    const p = this.storeLockboxes(boxes).then(() => undefined, () => undefined)
    this.pendingLockboxStores_.add(p)
    void p.finally(() => { this.pendingLockboxStores_.delete(p) })
  }

  /** Store lockboxes of started epochs on the host (members sealing keys for other members). */
  async storeLockboxes(lockboxes: readonly GroupLockbox[]): Promise<void> {
    this.#parts.life.assertOpen_()
    if (!this.#parts.host.host) throw new Error('SESSION_NO_HOST')
    // In requests of at most LOG_BATCH_BYTES: a rotation at 1,000 members seals megabytes of them
    for (const chunk of lockboxChunks(lockboxes, LOG_BATCH_BYTES)) await this.storeLockboxChunk_(chunk)
  }

  async storeLockboxChunk_(lockboxes: readonly GroupLockbox[]): Promise<void> {
    const res = await this.#parts.host.withHostClock_(() => this.#parts.host.host!.storeLockboxes(this.#parts.logId, this.#parts.host.request_('store_lockboxes', this.#parts.logId, { lockboxes })))
    if (!res.ok) throw new Error(`LOCKBOXES_REJECTED:${res.reason}`)
  }

  /**
   * The key of `group`'s epoch `epoch`: the one held, else this device's lockbox from the host,
   * opened and checked against the log. `null` when there is none this device can open (a missing
   * or stale lockbox is not an error: a member that holds the key seals a new one).
   */
  async obtainGroupKey_(group: string, epoch: string): Promise<Uint8Array | null> {
    const held = this.getGroupKey(group, epoch)
    if (held !== null) return held.key
    if (!this.#parts.host.host) return null
    const lb = await this.#ownLockbox(group, epoch)
    if (lb === null) return null
    // A rotation notice or a stale-epoch write can arrive before this replica has pulled
    // the entry that starts the epoch.
    if (!this.#parts.authority.view_?.latest().registers.groups.get(group)?.epochs.has(epoch)) {
      await this.#parts.authority.pullAuthority_()
    }
    try {
      return await this.openLockbox_(lb, group, epoch)
    } catch (err) {
      this.#lockboxFailures.set(`${group}@${epoch}`, errorMessage(err))
      return null
    }
  }

  /** Lockboxes this device found but could not open, by `group@epoch`, with why. */
  get lockboxFailures(): ReadonlyMap<string, string> {
    return this.#lockboxFailures
  }

  readonly #lockboxFailures = new Map<string, string>()

  /**
   * Open a lockbox for `group`'s epoch `epoch` and keep what it holds only if the log has that epoch: the key
   * must be the one it is named by (`openGroupLockbox`), and a pseudonym must be on the epoch's list.
   */
  async openLockbox_(lb: GroupLockbox, group: string, epoch: string): Promise<Uint8Array> {
    if (lb.group !== group || lb.epoch !== epoch) throw new Error(`LOCKBOX_MISMATCH:${group}@${epoch}`)
    if (isSeatGroup(group)) return this.#parts.seatSecrets.open(lb)
    const { epochKey, pseudonymSeed } = await openGroupLockbox({ logId: this.#parts.logId, lockbox: lb, identity: this.#parts.identity })
    const g = this.#parts.authority.view_?.latest().registers.groups.get(group)
    if (g?.epochs.has(epoch) !== true) throw new Error(`GROUP_EPOCH_NOT_ON_LOG:${group}@${epoch}`)
    if (pseudonymSeed !== undefined && g.pseudonyms.get(epoch)?.has(createPseudonym(pseudonymSeed).hash) !== true) throw new Error(`GROUP_PSEUDONYM_NOT_ON_LOG:${group}@${epoch}`)
    this.setGroupKey(group, epochKey, pseudonymSeed)
    return epochKey
  }

  /** Hold a key of `group`, whose epoch is named by it, with this member's pseudonym seed if it has one. */
  setGroupKey(group: string, key: Uint8Array, pseudonymSeed?: Uint8Array): void {
    const epoch = epochKeyCommitment(key)
    if (pseudonymSeed !== undefined) this.pseudonymSeeds_.set(`${group}@${epoch}`, Uint8Array.from(pseudonymSeed))
    let byEpoch = this.groupKeys_.get(group)
    if (!byEpoch) {
      byEpoch = new Map()
      this.groupKeys_.set(group, byEpoch)
    }
    if (!byEpoch.has(epoch)) this.keyHeldSince_.set(`${group}@${epoch}`, this.#parts.now())
    byEpoch.set(epoch, Uint8Array.from(key))
    this.#parts.store?.putGroupKey(group, epoch, key, this.pseudonymSeeds_.get(`${group}@${epoch}`))
    for (const domain of this.#parts.lanes.appStates_.keys()) this.#parts.lanes.askAppState_(domain)
    void this.#parts.judging.lookAgain_().catch(() => undefined)
    // A fold that stopped at a state sealed under it goes on
    const stopped = [...this.#parts.work.interrupted_].flatMap(([domain, { reason }]) => (reason === 'key-missing' && domainLabel(this.#parts.domains.specs_.get(domain)) === group ? [domain] : []))
    if (stopped.length > 0) void this.#parts.life.whileOpen_(() => this.#parts.refolding.whileRunning_(() => this.#parts.refolding.refold_(stopped))).catch(() => undefined)
    this.#parts.outbox.sealWaiting_(group)
  }

  /** The key of a group's epoch, if this device has it; without `epoch` the newest one it has, by the order of the log. */
  getGroupKey(group: string, epoch?: string): { readonly epoch: string; readonly key: Uint8Array } | null {
    const byEpoch = this.groupKeys_.get(group)
    if (!byEpoch || byEpoch.size === 0) return null
    const held = (epoch: string | undefined) => { const key = epoch === undefined ? undefined : byEpoch.get(epoch); return key === undefined ? null : { epoch: epoch!, key } }
    if (epoch !== undefined) return held(epoch)
    const g = this.#parts.authority.view_?.latest().registers.groups.get(group)
    return g === undefined ? held([...byEpoch.keys()].at(-1)) : held(g.currentEpoch) ?? held([...g.epochs.keys()].findLast(e => byEpoch.has(e)))
  }

  /**
   * `recipientHex`'s lockbox for a group epoch, asked as `signer` (this device by default): the
   * request is signed, so logs that hide metadata answer it for the recipient or a key courier. A person's
   * secret is named by its group alone, without an epoch.
   */
  fetchLockbox(group: string, epoch: string | null, recipientHex: string, signer: LogPrincipalIdentity = this.#parts.identity): Promise<GroupLockbox | null> {
    if (!this.#parts.host.host) return Promise.resolve(null)
    return this.#parts.host.withHostClock_(() => this.#parts.host.host!.fetchLockbox(this.#parts.logId, signHostRequest({
      action: 'fetch_lockbox', to: this.#parts.host.host!.address, logId: this.#parts.logId, body: { group, epoch, recipientHex }, issuedAtMs: this.#parts.host.hostNow_(), signer,
    })))
  }

  /**
   * The exact set of `group@epoch` lockboxes the service returned on the latest `boot` (`null` when
   * unknown / invalidated by `boxesCame()` or a fresh non-boot sync). Any lockbox absent from this set
   * is known not to exist on the service yet — including groups whose authority entries folded after boot.
   */
  #knownBoxes: Set<string> | null = null

  /** What the host listed may be old by now: a lockbox is asked for again. */
  forgetBoxes_(): void { this.#knownBoxes = null }

  /** `boxes` are all the service has for this device. Until a sync without that answer, or word of new ones, nobody asks for the others. */
  boxesListed_(boxes: readonly GroupLockbox[]): void {
    this.#knownBoxes = new Set(boxes.map(({ group, epoch }) => `${group}@${isSeatGroup(group) ? '' : epoch}`))
  }

  /** The service has new boxes: ask it again. */
  boxesCame(): void {
    this.#knownBoxes = null
    this.#parts.seatSecrets.boxesCame()
  }

  #ownLockbox(group: string, epoch: string | null): Promise<GroupLockbox | null> {
    if (this.#knownBoxes !== null && !this.#knownBoxes.has(`${group}@${epoch ?? ''}`)) return Promise.resolve(null)
    return this.fetchLockbox(group, epoch, this.#parts.identity.id)
  }

  /** Every lockbox sealed to `recipientHex`, asked as `signer` (this device by default). */
  listLockboxes(recipientHex: string, signer: LogPrincipalIdentity = this.#parts.identity): Promise<readonly GroupLockbox[]> {
    if (!this.#parts.host.host) return Promise.resolve([])
    return this.#parts.host.withHostClock_(() => this.#parts.host.host!.listLockboxes(this.#parts.logId, signHostRequest({
      action: 'list_lockboxes', to: this.#parts.host.host!.address, logId: this.#parts.logId, body: { recipientHex }, issuedAtMs: this.#parts.host.hostNow_(), signer,
    })))
  }

  /**
   * Of `wanted` (group epochs and their recipients), the `group@epoch:recipientHex`
   * that already hold a lockbox, asked in as few requests as `MAX_LOCKBOX_PRESENCE` allows.
   */
  async lockboxPresence(wanted: readonly { readonly group: string; readonly epoch: string; readonly recipientHex: PrincipalId }[]): Promise<Set<string>> {
    const held = new Set<string>()
    if (!this.#parts.host.host) return held
    for (let i = 0; i < wanted.length; i += MAX_LOCKBOX_PRESENCE) {
      const epochs = new Map<string, { readonly group: string; readonly epoch: string; readonly recipients: PrincipalId[] }>()
      for (const w of wanted.slice(i, i + MAX_LOCKBOX_PRESENCE)) {
        const id = `${w.group}@${w.epoch}`
        let e = epochs.get(id)
        if (e === undefined) epochs.set(id, (e = { group: w.group, epoch: w.epoch, recipients: [] }))
        e.recipients.push(w.recipientHex)
      }
      const asked = [...epochs.values()]
      const present = await this.#parts.host.withHostClock_(() => this.#parts.host.host!.lockboxPresence(this.#parts.logId, signHostRequest({
        action: 'lockbox_presence', to: this.#parts.host.host!.address, logId: this.#parts.logId, body: { epochs: asked }, issuedAtMs: this.#parts.host.hostNow_(), signer: this.#parts.identity,
      })))
      // Only of those asked about, whatever the answer names
      for (const [j, e] of asked.entries()) for (const id of e.recipients) if (present[j]?.includes(id) === true) held.add(`${e.group}@${e.epoch}:${id}`)
    }
    return held
  }

  /** Who else may have a key: each open link. An answer comes back through `takeKeys`. */
  readonly #keyHolders = new Set<(ids: readonly PrincipalId[]) => void>()
  readonly keysWanted_ = new Set<PrincipalId>()
  readonly keysAskedThere_ = new Set<PrincipalId>()
  readonly #keysCame = new Set<() => void>()

  /** `ask` is asked for keys that are missing here, until the returned function is called. */
  askForKeys(ask: (ids: readonly PrincipalId[]) => void): () => void {
    this.#keyHolders.add(ask)
    return () => { this.#keyHolders.delete(ask) }
  }

  /** Call `listener` whenever keys came that were asked for. */
  onKeys(listener: () => void): () => void {
    this.#keysCame.add(listener)
    return () => { this.#keysCame.delete(listener) }
  }

  /** Get the keys of `ids`, from the service and over the links at once: whoever has one is enough. `heard`: something just came by the service, so it is asked whatever else of it fails. */
  async wantKeys(ids: readonly string[], heard = false): Promise<void> {
    const wanted = this.#parts.keys.lacks(ids).filter(id => !this.keysWanted_.has(id))
    // Who asks for one member's key has just read something by them. The other readers may know that, but not the service of a log
    // that hides its authors: there it is asked for all members' keys, whatever this device came across (`SessionJudging.#askForMissingKeys`)
    const members = this.hidesAuthors_() ? this.#parts.authority.view_!.latest().registers.devices : null
    this.#expectKeys(this.keysWanted_, wanted)
    for (let from = 0; from < wanted.length; from += MAX_KEYS_ASKED) for (const ask of this.#keyHolders) ask(wanted.slice(from, from + MAX_KEYS_ASKED))
    await this.askServiceForKeys_(wanted.filter(id => members?.has(id) !== true), heard)
  }

  /** Whether an epoch of this log has hidden authors. */
  hidesAuthors_(): boolean {
    return [...this.#parts.authority.view_?.latest().registers.groups.values() ?? []].some(({ pseudonyms }) => pseudonyms.size > 0)
  }

  /** For a while an answer with these is taken, and nobody is asked for them twice. */
  #expectKeys(where: Set<PrincipalId>, ids: readonly PrincipalId[]): void {
    for (const id of ids) where.add(id)
    if (ids.length > 0) (setTimeout(() => { for (const id of ids) where.delete(id) }, KEYS_WAIT_MS) as { unref?: () => void }).unref?.()
  }

  async askServiceForKeys_(ids: readonly PrincipalId[], heard = false): Promise<void> {
    if (!this.#parts.host.host || !(this.#parts.host.online || heard)) return
    this.#expectKeys(this.keysWanted_, ids)
    try {
      for (let from = 0; from < ids.length; from += MAX_KEYS_ASKED) {
        const answer = await this.#parts.host.withHostClock_(() => this.#parts.host.host!.keys(this.#parts.logId, ids.slice(from, from + MAX_KEYS_ASKED), this.#parts.host.reader(AUTHORITY_DOMAIN)))
        for (const key of answer) { const id = idOfKey(key); if (id !== null) this.#parts.host.at_.keys.add(id) }
        await this.#takeKeys(answer)
      }
      for (const id of ids) this.keysAskedThere_.add(id)
    } catch { /* A link may still bring them, and the next that needs one asks again */ }
  }

  /** Keys somebody sent: those that were asked for are kept. */
  takeKeys(answer: readonly WholeKey[]): void { void this.#takeKeys(answer).catch(() => undefined) }

  async #takeKeys(answer: readonly WholeKey[]): Promise<void> {
    // What nobody here is named by nor signed anything that is kept, such as a guest who only sends live signals, isn't stored
    const registers = this.#parts.authority.view_?.latest().registers
    if (this.#parts.keys.takeAnswer(this.keysWanted_, answer, id => registers?.devices.has(id) === true || registers?.revoked.has(id) === true).length === 0) return
    for (const listener of [...this.#keysCame]) listener()
    await this.#parts.judging.lookAgain_()
  }

  /** Since when this session holds a group key (`group@epoch`). */
  readonly keyHeldSince_ = new Map<string, number>()

  /** Lockboxes a link brought for epochs this device's authority does not commit yet, by `group@epoch`. */
  readonly #heldPeerLockboxes = new Map<string, GroupLockbox>()
  readonly #peerKeyListeners = new Set<(keys: readonly { readonly group: string; readonly epoch: string }[]) => void>()

  /** Call `listener` when this device opens group keys a linked member sealed to it (`ingestPeerLockboxes`). */
  onPeerKeys(listener: (keys: readonly { readonly group: string; readonly epoch: string }[]) => void): () => void {
    this.#peerKeyListeners.add(listener)
    return () => this.#peerKeyListeners.delete(listener)
  }

  /**
   * Take lockboxes a linked member sealed to this device (the entry lane's `lockboxes`): each opens
   * with this device's keys and must hold the key the log commits for its epoch, as one fetched
   * from the service must (`openLockbox`). No service request: a member who may key a group hands
   * the key over the link, and the service keeps its copy only for members it reaches offline.
   * `rejected` counts lockboxes for another recipient and keys the log does not commit (a forgery);
   * one this device cannot open (sealed to a wrap key it no longer uses) is noted in
   * `lockboxFailures`, and one for an epoch not on its authority yet waits for that entry. A fault of
   * this device while it opens one is thrown after the others were taken: the member sends it again.
   */
  async ingestPeerLockboxes(lockboxes: readonly GroupLockbox[]): Promise<{ readonly opened: number; readonly rejected: number }> {
    let rejected = 0, fault: HostFaultError | null = null
    const opened: { group: string; epoch: string }[] = []
    for (const lb of lockboxes) {
      if (lb.recipientHex !== this.#parts.identity.id || typeof lb.group !== 'string' || typeof lb.epoch !== 'string') { rejected += 1; continue }
      try {
        const result = await this.#openPeerLockbox(lb)
        if (result === 'opened') opened.push({ group: lb.group, epoch: lb.epoch })
        else if (result === 'forged') rejected += 1
      } catch (err) {
        fault ??= hostFaultIn(err)
        if (fault === null) throw err
      }
    }
    this.#emitPeerKeys(opened)
    if (fault !== null) throw fault
    return { opened: opened.length, rejected }
  }

  /** Whether the log says what a box must hold. */
  #logNames(lb: GroupLockbox): boolean {
    return isSeatGroup(lb.group) ? this.#parts.seatSecrets.names(lb.group) : this.#parts.authority.view_?.latest().registers.groups.get(lb.group)?.epochs.has(lb.epoch) === true
  }

  async #openPeerLockbox(lb: GroupLockbox): Promise<'opened' | 'held' | 'waiting' | 'unopened' | 'forged'> {
    if (this.getGroupKey(lb.group, lb.epoch)?.epoch === lb.epoch) return 'held'
    if (!this.#logNames(lb)) {
      // Bounded: one per group epoch, and only while the log has not committed it
      if (this.#heldPeerLockboxes.size < MAX_HELD_PEER_LOCKBOXES) this.#heldPeerLockboxes.set(`${lb.group}@${lb.epoch}`, lb)
      return 'waiting'
    }
    try {
      await this.openLockbox_(lb, lb.group, lb.epoch)
      return 'opened'
    } catch (err) {
      // It opened, but to a key (or pseudonym) the log does not commit: whoever sealed it forged it
      if (/^(?:LOCKBOX_COMMITMENT_MISMATCH$|GROUP_PSEUDONYM_NOT_ON_LOG:)/u.test(errorMessage(err))) return 'forged'
      throwHostFault(err)
      this.#lockboxFailures.set(`${lb.group}@${lb.epoch}`, errorMessage(err))
      return 'unopened'
    }
  }

  async openHeldPeerLockboxes_(): Promise<number> {
    if (this.#heldPeerLockboxes.size === 0) return 0
    const opened: { group: string; epoch: string }[] = []
    for (const [id, lb] of [...this.#heldPeerLockboxes]) {
      if (!this.#logNames(lb)) continue
      try {
        if (await this.#openPeerLockbox(lb) === 'opened') opened.push({ group: lb.group, epoch: lb.epoch })
      } catch { continue } // This device could not open it: it stays held for the next time
      this.#heldPeerLockboxes.delete(id)
    }
    this.#emitPeerKeys(opened)
    return opened.length
  }

  #emitPeerKeys(keys: readonly { readonly group: string; readonly epoch: string }[]): void {
    if (keys.length === 0) return
    for (const l of this.#peerKeyListeners) {
      try { l(keys) } catch { /* A listener's failure is its own */ }
    }
  }

  /** Whether the log takes a write of `atMs` under this epoch of a group: the one that was the newest then, or a later one. */
  sealsAt_(label: string, epoch: string, atMs: number): boolean {
    const view = this.#parts.authority.view_
    return view === null || sealsAt(view.latest().registers.groups.get(label), view.registersAt(atMs).groups.get(label), epoch)
  }

  makeSeatSecrets_(): SeatSecrets {
    return new SeatSecrets({
      logId: this.#parts.logId, identity: this.#parts.identity, store: this.#parts.store,
      registers: () => this.#parts.authority.view_?.latest().registers,
      submit: async digests => (await this.#parts.changes.submitAuthority([{ relation: 'seat_secret', ...digests }])).ok,
      fetch: group => this.#ownLockbox(group, null),
      keep: async boxes => {
        if (!this.#parts.host.host) return false
        await this.storeLockboxes(boxes)
        return true
      },
    })
  }
}

/** What `LogSession` hands on to `SessionKeyring`. */
export type SessionKeyringCalls = Pick<SessionKeyring, 'fetchGroupKeys' | 'adoptGroupKeys' | 'storeLockboxes' | 'lockboxFailures' | 'setGroupKey' | 'getGroupKey' | 'fetchLockbox' | 'boxesCame' | 'listLockboxes' | 'lockboxPresence' | 'askForKeys' | 'onKeys' | 'wantKeys' | 'takeKeys' | 'onPeerKeys' | 'ingestPeerLockboxes'>
