/**
 * A host that a log lists (`hosts`) keeps the same copy as the others: whoever holds its key reads what one host has and gives it to the
 * other, in both directions, by the calls that every device uses. It goes to the others itself, so it needs no address where
 * they can reach it. What it carries is signed by who wrote it, or named by its hash: neither host takes the other's word.
 */
import { domainsOf } from './domain-records.js'
import { bytesToHex, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { NOTHING_HELD } from '@chronolog/kernel/negentropy'
import { decodeCasNode, plainCasTransferBody } from '@chronolog/records'
import { backoffMs } from './backoff.js'
import { AUTHORITY_DOMAIN, signHostRequest, type HostRequestAction, type SignedHostRequest } from './datalog-authority.js'
import { signersOf, votedOn, votesDomain } from './entry-log.js'
import { LogKeys, MAX_KEYS_ASKED } from './log-keys.js'
import type { LogHost } from './log-hosts.js'
import { contentOf } from './log-programs.js'
import { compareCopies, endCopy, sendCopy, type CopyRequest } from './log-copies.js'
import type { LogService, LogServiceApi } from './log-service-runtime.js'
import { publicNames, type PublicName } from './public-name.js'
import { contentRootOf } from './content-bytes.js'
import type { GroupLockbox } from './log-session-identity.js'
import type { DomainLogGenesis, StoredLogEntry } from './log-session-types.js'
import { errorMessage, LOG_CHANGED_SIGNAL, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_SERVICE_HOLDS_CONTENT_HASHES, PULL_HAVE_MAX, PULL_PAGE_ENTRIES } from './log-session-wire-limits.js'

/** Both hosts are read again after this long, whatever was heard. */
export const COPY_SWEEP_MS = 600_000
/** Two hosts that can both reach the other don't both carry: the earlier one of the list leaves it to the later while it hears from it. */
const TURN_MS = 60_000, HEARD_MS = 2.5 * COPY_SWEEP_MS
/** A read request serves this long. */
const READER_MS = 120_000
const RETRY = { baseMs: 1_000, maxMs: 300_000 } as const
/** Live signals already passed on, so that none goes back. */
const PASSED_MAX = 4_096
const BOXES_AT_ONCE = 128

/** How one other host's copy stands to this one's (`HostCopies.of`). */
export interface CopyState {
  readonly address: string
  /** When both last had the same, by this host's clock; null: not yet. */
  readonly equalAtMs: number | null
  /** Content that the log names and that isn't here, or isn't there. It comes from the other, if that has it: until then the copy is not whole. */
  readonly lacksHere: readonly string[]
  readonly lacksThere: readonly string[]
  /** Why it doesn't get there at the moment. */
  readonly error: string | null
}

/** One of the two hosts, as the carrier uses it. */
interface Side {
  readonly api: LogServiceApi
  /** How far its clock is ahead. */
  aheadMs: number
  reader: SignedHostRequest<null> | null
  /** By domain, and by the domain of its votes: how far it was read. */
  readonly cursors: Map<string, string>
  boxes: string
  /** Copies it has from the other, so that they don't go back. */
  readonly given: Set<string>
  /** By domain, the newest checkpoint seen there. */
  readonly checkpoints: Map<string, number>
  /** Content it lacks. */
  lacks: Set<string>
  supplied: boolean
  changed: boolean
}

const side = (api: LogServiceApi): Side => ({ api, aheadMs: 0, reader: null, cursors: new Map(), boxes: '', given: new Set(), checkpoints: new Map(), lacks: new Set(), supplied: false, changed: true })

/** What a host's service has to do with the others: whom it follows, and where it keeps how far it came. */
export type CopyingService = Pick<LogService, 'identity' | 'hostsOf' | 'copiedLogs' | 'hostsListener' | 'heardFrom' | 'lacksOf' | 'noteBoxesRead' | 'boxesRead'>

export interface HostCopiesOptions {
  readonly service: CopyingService
  /** This host, in process. */
  readonly here: LogServiceApi
  /** Another host, by the address that the log lists. */
  readonly reach: (address: string) => LogServiceApi
  readonly now: () => number
}

/** The copies that this host keeps equal: for each log that lists it, one carrier for every other host with all of the log. */
export class HostCopies {
  readonly #o: HostCopiesOptions
  readonly #logs = new Map<string, Map<PrincipalId, Carrier>>()
  #closed = false

  constructor(options: HostCopiesOptions) {
    this.#o = options
    options.service.hostsListener = logId => { void this.#follow(logId) }
    void options.service.copiedLogs().then(logs => { for (const logId of logs) void this.#follow(logId) }).catch(() => undefined)
  }

  /** How the other copies of a log stand. */
  of(logId: string): readonly CopyState[] { return [...this.#logs.get(logId)?.values() ?? []].map(c => c.state) }

  /** Start with the hosts that the log lists now, and stop with those it doesn't any more. */
  async #follow(logId: string): Promise<void> {
    const { service } = this.#o, held = await service.hostsOf(logId).catch(() => null)
    if (this.#closed) return
    const all = (held?.hosts ?? []).filter(h => h.keeps === 'all'), own = all.findIndex(h => h.key === service.identity.id), carriers = this.#logs.get(logId) ?? new Map<PrincipalId, Carrier>()
    const others = own < 0 ? [] : all.filter((_, i) => i !== own)
    for (const [key, carrier] of carriers) if (!others.some(h => h.key === key && h.address === carrier.address)) { carrier.close(); carriers.delete(key) }
    for (const host of others) if (!carriers.has(host.key)) carriers.set(host.key, new Carrier(this.#o, logId, held!.genesis, host, all.indexOf(host) < own))
    if (carriers.size > 0) this.#logs.set(logId, carriers); else this.#logs.delete(logId)
  }

  /** Look at every copy now, without waiting for its turn. */
  look(): void { for (const carriers of this.#logs.values()) for (const carrier of carriers.values()) carrier.look() }

  close(): void {
    this.#closed = true
    this.#o.service.hostsListener = null
    for (const carriers of this.#logs.values()) for (const carrier of carriers.values()) carrier.close()
    this.#logs.clear()
  }
}

type AllHost = Extract<LogHost, { keeps: 'all' }>

/** Keeps the copies of one log at two hosts equal. */
class Carrier {
  readonly address: string
  readonly #o: HostCopiesOptions
  readonly #logId: string
  readonly #genesis: DomainLogGenesis
  readonly #host: AllHost
  /** The other one stands earlier in the list. */
  readonly #later: boolean
  readonly #here: Side
  readonly #there: Side
  readonly #keys = new LogKeys()
  readonly #passed = new Set<string>()
  readonly #ending = new AbortController()
  #equalAtMs: number | null = null
  #error: string | null = null
  #wake: (() => void) | null = null

  constructor(options: HostCopiesOptions, logId: string, genesis: DomainLogGenesis, host: AllHost, later: boolean) {
    this.#o = options
    this.#logId = logId
    this.#genesis = genesis
    this.#host = host
    this.address = host.address
    this.#later = later
    this.#here = side(options.here)
    this.#there = side(options.reach(host.address))
    void this.#run()
  }

  get state(): CopyState { return { address: this.address, equalAtMs: this.#equalAtMs, lacksHere: [...this.#here.lacks], lacksThere: [...this.#there.lacks], error: this.#error } }

  look(): void { this.#wake?.() }
  close(): void { this.#ending.abort(); this.#wake?.() }
  get #closed(): boolean { return this.#ending.signal.aborted }

  /** Until something changes, or `ms` have passed. */
  async #wait(ms: number): Promise<void> {
    if (this.#closed) return
    await new Promise<void>(resolve => {
      const timer = setTimeout(resolve, ms)
      ;(timer as { unref?: () => void }).unref?.()
      this.#wake = () => { clearTimeout(timer); resolve() }
    })
    this.#wake = null
  }

  /** Whether the other host carries, so that this one needn't. */
  get #carried(): boolean {
    const heard = this.#later ? null : this.#o.service.heardFrom(this.#logId, this.#host.key)
    return heard !== null && this.#o.now() - heard < HEARD_MS
  }

  async #run(): Promise<void> {
    let failures = 0
    if (!this.#later) await this.#wait(TURN_MS)
    while (!this.#closed) {
      if (this.#carried) { this.#error = null; await this.#wait(HEARD_MS / 2); continue }
      const streams = new AbortController(), end = (): void => { streams.abort() }
      this.#ending.signal.addEventListener('abort', end, { once: true })
      try {
        await this.#meet()
        const listening = [this.#listen(this.#here, this.#there, streams.signal), this.#listen(this.#there, this.#here, streams.signal)]
        // A stream that ended: nobody hears what changes there any more
        let ended = false
        void Promise.allSettled(listening.map(stream => stream.finally(() => { if (streams.signal.aborted) return; ended = true; this.#wake?.() })))
        for (;;) {
          await this.#carryBoth()
          this.#equalAtMs = this.#o.now()
          this.#error = null
          failures = 0
          if (!this.#here.changed && !this.#there.changed && !ended) await this.#wait(COPY_SWEEP_MS)
          if (this.#closed || ended || this.#carried) break
          if (!this.#here.changed && !this.#there.changed) await this.#compare()
        }
      } catch (err) { this.#error = errorMessage(err) } finally {
        streams.abort()
        this.#ending.signal.removeEventListener('abort', end)
      }
      if (!this.#closed) await this.#wait(backoffMs(failures++, RETRY))
    }
  }

  // --- Calls ---

  #sign<T>(at: Side, action: HostRequestAction, body: T): SignedHostRequest<T> {
    return signHostRequest({ to: at.api.address, action, logId: this.#logId, body, issuedAtMs: this.#o.now() + at.aheadMs, signer: this.#o.service.identity })
  }

  #reader(at: Side): { readonly reader: SignedHostRequest<null> } {
    if (at.reader === null || this.#o.now() + at.aheadMs - at.reader.issuedAtMs > READER_MS) at.reader = this.#sign(at, 'read', null)
    return { reader: at.reader }
  }

  /** The log's domains but that of its rules, as this host knows them (`#heedDomains`). */
  #domains: readonly string[] = []
  /** Whether there are more than before. */
  async #heedDomains(): Promise<boolean> {
    const had = this.#domains.length
    this.#domains = (await this.#o.service.hostsOf(this.#logId))?.domains ?? domainsOf(this.#genesis).records.map(d => d.domain)
    return this.#domains.length > had
  }

  /** At the start and after every break. A host that is new is given all of it first. */
  async #meet(): Promise<void> {
    const here = this.#here, there = this.#there, asked = this.#o.now()
    there.aheadMs = (await there.api.info()).nowMs - Math.round((asked + this.#o.now()) / 2)
    there.reader = here.reader = null
    ;[here.boxes, there.boxes] = await this.#o.service.boxesRead(this.#logId, this.#host.key)
    if ((await this.#o.service.hostsOf(this.#logId))?.open === false) await this.#fill(there, here)
    await this.#compare()
  }

  /** Compare what both have: one request where that is the same. Each is given what it lacks. */
  async #compare(): Promise<void> {
    const here = this.#here, there = this.#there
    await this.#heedDomains()
    const domains = [AUTHORITY_DOMAIN, ...this.#domains].flatMap(d => [d, votesDomain(d)])
    type Messages = Parameters<LogServiceApi['compareCopies']>[1]
    const ask = (at: Side) => (messages: Messages) => at.api.compareCopies(this.#logId, messages, this.#reader(at))
    // It has lost the log, or was never told of it. One that deleted the log says so when it is given (LOG_DELETED)
    const askThere = async (messages: Messages) => {
      try { return await ask(there)(messages) } catch (err) { if (!errorMessage(err).startsWith('LOG_NOT_FOUND')) throw err }
      await this.#fill(here, there)
      return ask(there)(messages)
    }
    // What this host says of itself: its answer to somebody who has nothing
    const own = await ask(here)(Object.fromEntries(domains.map(d => [d, NOTHING_HELD])))
    const { lacked, missing, next, lacks, since } = await compareCopies(ask(here), askThere, Object.fromEntries(domains.map(d => [d, own.domains[d]!.nextMessage ?? NOTHING_HELD])))
    // The authority first, both ways: it says what may be read and what was withdrawn
    for (const domain of domains) {
      await this.#named(there, here, domain, [...missing.get(domain)!])
      await this.#named(here, there, domain, [...lacked.get(domain)!])
      here.cursors.set(domain, own.next)
      there.cursors.set(domain, next)
    }
    // The other's rules named more of them
    if (await this.#heedDomains()) return this.#compare()
    // Each has the entries now that the other had: so the one whose copy went less far back goes as far as the other
    for (const domain of this.#domains) {
      const from = own.since?.[domain] ?? -1, to = since[domain] ?? -1
      if (from !== to) await this.#goesBack(from < to ? there : here, domain, Math.min(from, to))
    }
    this.#supply(here, there, lacks)
    this.#supply(there, here, own.lacks)
    here.changed = there.changed = true
  }

  /** Give `to`, which has none of the log or only a part, all that `from` has. */
  async #fill(from: Side, to: Side): Promise<void> {
    // Also what `from` once had from it goes back
    for (const at of [from, to]) { at.cursors.clear(); at.checkpoints.clear(); at.given.clear(); at.boxes = '' }
    await this.#carry(from, to, true)
    await endCopy(to.api, this.#logId, body => this.#sign(to, 'give_copy', body))
    // A certificate isn't signed for the host it goes to, so it is taken only where the log is found
    for (const domain of [AUTHORITY_DOMAIN, ...this.#domains]) await this.#carryCertificates(from, to, domain)
  }

  /** `to` has all of `domain` that is dated later than `since`. */
  #goesBack(to: Side, domain: string, since: number): Promise<void> {
    return sendCopy(to.api, this.#logId, domain, { since }, this.#keys.get, body => this.#sign(to, 'give_copy', body))
  }

  /** Give `to` these entries of `from`. */
  async #named(from: Side, to: Side, domain: string, names: readonly string[]): Promise<void> {
    for (let rest = names; rest.length > 0;) {
      const asked = rest.slice(0, PULL_PAGE_ENTRIES), { entries, keys } = await from.api.entriesNamed(this.#logId, domain, asked, this.#reader(from))
      for (const [, key] of keys) this.#keys.pass(key)
      const on = votedOn(domain)
      await this.#give(from, to, on ?? domain, on === null ? entries : [], on === null ? [] : entries)
      const had = new Set(entries.map(e => e.copy)), left = rest.filter(name => !had.has(name))
      rest = left.length < rest.length ? left : rest.slice(asked.length)
    }
  }

  async #carryBoth(): Promise<void> {
    for (const [from, to] of [[this.#there, this.#here], [this.#here, this.#there]] as const) {
      if (!from.changed) continue
      from.changed = false
      try { await this.#carry(from, to) } catch (err) { from.changed = true; throw err }
    }
    this.#supply(this.#there, this.#here, await this.#o.service.lacksOf(this.#logId))
    await this.#o.service.noteBoxesRead(this.#logId, this.#host.key, [this.#here.boxes, this.#there.boxes])
  }

  /** All that came to `from` since it was last read goes to `to`. */
  async #carry(from: Side, to: Side, fills = false): Promise<void> {
    // What the rules here name now goes there first, and what comes from there names more
    if (to !== this.#here) await this.#heedDomains()
    await this.#carryDomain(from, to, AUTHORITY_DOMAIN, fills)
    if (to === this.#here) await this.#heedDomains()
    const voted: string[] = [AUTHORITY_DOMAIN]
    for (const domain of this.#domains) if (await this.#carryDomain(from, to, domain, fills)) voted.push(domain)
    if (!fills) for (const domain of voted) await this.#carryCertificates(from, to, domain)
    for (const domain of voted) await this.#carryCheckpoint(from, to, domain, fills)
  }

  /** Whether votes on it came. `fills`: `to` didn't have the log. It begins there by all of its authority at once: a part of that may not say yet who gives it. */
  async #carryDomain(from: Side, to: Side, domain: string, fills: boolean): Promise<boolean> {
    const votes = votesDomain(domain), keepsBoxes = domain === AUTHORITY_DOMAIN, begins = fills && keepsBoxes
    const all: { entries: StoredLogEntry[]; votes: StoredLogEntry[]; lockboxes: GroupLockbox[] } = { entries: [], votes: [], lockboxes: [] }
    let voted = false, since: number | undefined
    for (;;) {
      const page = await from.api.pullAfter(this.#logId, domain, from.cursors.get(domain) ?? '', {
        ...this.#reader(from), votesAfter: from.cursors.get(votes) ?? '', ...(keepsBoxes ? { boxesAfter: from.boxes } : {}), have: [...from.given].slice(-PULL_HAVE_MAX),
      })
      for (const [, key] of page.keys) this.#keys.pass(key)
      since ??= page.since
      const fresh = (rows: readonly StoredLogEntry[]) => rows.filter(row => !from.given.has(row.copy))
      all.entries.push(...fresh(page.entries)); all.votes.push(...fresh(page.votes)); all.lockboxes.push(...page.lockboxes ?? [])
      if (!begins || !page.more) {
        const { entries, votes: said, lockboxes } = all
        voted ||= said.length > 0
        await this.#give(from, to, domain, entries.splice(0), said.splice(0), begins)
        for (let some; (some = lockboxes.splice(0, BOXES_AT_ONCE)).length > 0;) {
          const stored = await to.api.storeLockboxes(this.#logId, this.#sign(to, 'store_lockboxes', { lockboxes: some }))
          if (!stored.ok) throw new Error(stored.reason)
        }
      }
      from.cursors.set(domain, page.next)
      from.cursors.set(votes, page.nextVotes)
      if (keepsBoxes) from.boxes = page.nextBoxes!
      if (page.more) continue
      if (fills && since !== undefined) await this.#goesBack(to, domain, since)
      return voted
    }
  }

  /** Give `to` entries and votes with the keys of who signed them, and before them the content they name. */
  async #give(from: Side, to: Side, domain: string, entries: readonly StoredLogEntry[], votes: readonly StoredLogEntry[], begins = false): Promise<void> {
    const rows = [...entries, ...votes], signed = rows.flatMap(row => row.entry ?? [])
    if (!begins && rows.length === 0) return
    const lacks = this.#keys.lacks(signersOf(signed))
    for (let i = 0; i < lacks.length; i += MAX_KEYS_ASKED) {
      const asked = lacks.slice(i, i + MAX_KEYS_ASKED)
      this.#keys.takeAnswer(asked, await from.api.keys(this.#logId, asked, this.#reader(from)), () => false)
    }
    // A log that begins takes content once its authority is there
    if (!begins) await this.#carryContent(from, to, entries.flatMap(row => (row.entry === undefined ? [] : contentOf(row))))
    const sign: CopyRequest = body => this.#sign(to, 'give_copy', body)
    await sendCopy(to.api, this.#logId, domain, {
      ...(begins ? { genesis: this.#genesis } : {}), ...(begins || entries.length > 0 ? { entries } : {}), votes: votes.flatMap(row => row.entry ?? []),
    }, this.#keys.get, sign)
    if (begins) await this.#carryContent(from, to, entries.flatMap(row => (row.entry === undefined ? [] : contentOf(row))))
    for (const { copy } of rows) {
      to.given.add(copy)
      if (to.given.size > PULL_HAVE_MAX) to.given.delete(to.given.values().next().value!)
    }
  }

  /** Everything under `roots` that `to` doesn't have, from the top down. A part that it has whole is not looked at. Gives the roots that `from` has not all of. */
  async #carryContent(from: Side, to: Side, roots: readonly string[]): Promise<readonly string[]> {
    if (roots.length === 0) return []
    const wanted = [...new Set(roots)], met = new Set(wanted), absent = new Set<string>()
    // Entries name it in the clear, or what they name does
    let level = publicNames(wanted)
    while (level.length > 0) {
      const { held } = await to.api.holdsContent(this.#logId, level.slice(0, LOG_SERVICE_HOLDS_CONTENT_HASHES)), has = new Set(held)
      let ask = level.slice(0, LOG_SERVICE_HOLDS_CONTENT_HASHES).filter(hash => !has.has(hash))
      const next = level.slice(LOG_SERVICE_HOLDS_CONTENT_HASHES)
      while (ask.length > 0) {
        const answer = await from.api.getContent(this.#logId, ask, { encodings: ['deflate-raw'] }), came = new Set(answer.nodes.map(n => n.hash))
        for (const hash of answer.absent) absent.add(hash)
        if (answer.nodes.length > 0) await to.api.putContent(this.#sign(to, 'put_content', { nodes: answer.nodes, roots: [] }))
        const inflate = { inflated: 0, max: LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES }
        for (const { hash, encoded } of answer.nodes) {
          for (const link of decodeCasNode(plainCasTransferBody(hash, encoded, LOG_SERVICE_CONTENT_BATCH_BYTES * 2, inflate)).links) if (!met.has(link)) { met.add(link); next.push(link as PublicName) }
        }
        const left = ask.filter(hash => !came.has(hash) && !absent.has(hash))
        if (left.length === ask.length) throw new Error('CONTENT_FETCH_NO_PROGRESS')
        ask = left
      }
      level = next
    }
    const left: string[] = []
    for (const root of wanted) {
      try { await to.api.putContent(this.#sign(to, 'put_content', { nodes: [], roots: [root] })) } catch (err) {
        // `from` hasn't got all of it either: the entry goes there all the same, and that host says what it lacks
        if (absent.size === 0 || !errorMessage(err).startsWith('CONTENT_UNAVAILABLE')) throw err
        left.push(root)
      }
    }
    return left
  }

  /** Give `to` content that it says it lacks, such as a program's image, which can be large: beside the entries, which don't wait for it. What `from` lacks too is asked for again as they are next compared. */
  #supply(from: Side, to: Side, lacks: readonly string[]): void {
    to.lacks = new Set(lacks)
    if (to.supplied || lacks.length === 0) return
    to.supplied = true
    const tried = new Set<string>()
    void (async () => {
      for (let hash; !this.#closed && (hash = [...to.lacks].find(h => !tried.has(h))) !== undefined;) {
        tried.add(hash)
        if ((await this.#carryContent(from, to, [hash])).length === 0) to.lacks.delete(hash)
      }
    })().catch(err => { this.#error = errorMessage(err) }).finally(() => { to.supplied = false })
  }

  /** Certificates of batches, from where the chain at `to` ends. */
  async #carryCertificates(from: Side, to: Side, domain: string): Promise<void> {
    if ((await this.#o.service.hostsOf(this.#logId))?.settlesInBatches.includes(domain) !== true) return
    const read = (at: Side, height: number) => at.api.certificatesAfter(this.#logId, domain, height, this.#reader(at))
    let height = (await read(to, Number.MAX_SAFE_INTEGER)).tip?.height ?? 0
    for (;;) {
      const page = await read(from, height), all = [...page.certificates, ...page.evidence]
      if (all.length === 0) return
      const { lacks } = await to.api.putCertificates(this.#logId, domain, page.certificates)
      if (page.evidence.length > 0) await to.api.putCertificates(this.#logId, domain, page.evidence)
      // Its chain branched off further down
      if (lacks !== null && lacks <= height) { height = Math.max(0, lacks - 1); continue }
      if (!page.more) return
      height = page.certificates.at(-1)!.height
    }
  }

  async #carryCheckpoint(from: Side, to: Side, domain: string, fills: boolean): Promise<void> {
    const made = await from.api.getLatestCheckpoint(this.#logId, domain, this.#reader(from))
    if (made === null || made.throughMs <= (from.checkpoints.get(domain) ?? -1)) return
    // A log that is being filled is found by nobody who only reads
    const there = fills ? null : await to.api.getLatestCheckpoint(this.#logId, domain, this.#reader(to))
    if (there === null || there.throughMs < made.throughMs) {
      await this.#carryContent(from, to, [...made.state === null ? [] : [made.state], ...made.bundle?.roots ?? [], ...made.picture === undefined ? [] : [contentRootOf(made.picture)]])
      await to.api.publishCheckpoint(this.#logId, this.#sign(to, 'publish_checkpoint', made))
    }
    from.checkpoints.set(domain, made.throughMs)
    to.checkpoints.set(domain, Math.max(made.throughMs, there?.throughMs ?? 0))
  }

  // --- Live ---

  /** Hear what happens at `from`: that something changed there, and the signals of its devices, which those at `to` hear too. */
  async #listen(from: Side, to: Side, ending: AbortSignal): Promise<void> {
    if (from.api.watchSignals === undefined) return new Promise(resolve => { ending.addEventListener('abort', () => { resolve() }, { once: true }) })
    await from.api.watchSignals(this.#sign(from, 'signal_poll', {}), ({ signals }) => {
      for (const { topic, payload, to: one } of signals) {
        if (topic === LOG_CHANGED_SIGNAL) { from.changed = true; this.#wake?.(); continue }
        const frame = (payload as { readonly f?: unknown } | null)?.f
        if (!(frame instanceof Uint8Array) || to.api.relaySignalFrame === undefined) continue
        const name = bytesToHex(sha256Sync(frame))
        if (this.#passed.has(name)) continue
        this.#passed.add(name)
        if (this.#passed.size > PASSED_MAX) this.#passed.delete(this.#passed.values().next().value!)
        // One that is lost is said again by its device, or was of no use a moment later
        void to.api.relaySignalFrame(this.#logId, frame, one).catch(() => undefined)
      }
    }, ending)
  }
}
