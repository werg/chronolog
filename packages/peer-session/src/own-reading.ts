import { perfCount, nameInKey } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type DomainFoldEngine, type DomainRows } from '@chronolog/kernel'
import { BYTES_STORE_BATCH_LIMIT, deleteBytesMany, readBytesMany, writeBytesMany, type BytesStore, type BytesStoreEntry } from '@chronolog/records'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { checkpointBaseRecord, type CheckpointBaseRecord, type LogBase, unsigned } from './log-session-checkpoint-format.js'
import { gapPrefix, loadAfter, type LoadAfter, type LogSessionStore, pad, placeOf } from './log-session-store.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'
import type { FoldItem, OwnBase } from './log-session-fold-snapshot.js'
import type { SettledCommandRecord } from './log-session-types.js'
import type { WrongRoot } from './signed-root.js'

/**
 * A device may show a state that others signed, ahead of what it read and checked itself. Its own reading goes on whenever there is time
 * (`LogSession.checkBases`), in a session of its own, and has its place in the store beside the rest: under `gap/<log>/`. So it goes on from there
 * after the app was closed. Loads when it is needed: most openings have nothing to check.
 */

/** The requests after which a session of the own reading lets go of what it holds in memory: the next one goes on. */
const PAGES = 4
/** So long until it looks again whether anything else goes on. */
const QUIET_LOOK_MS = 250
/** With less room than this left on the device, it keeps no history for others. */
const HISTORY_ROOM_BYTES = 256 * 1024 * 1024

/** Up to when a session of the own reading is wanted in each domain, and how many requests it still makes. */
export interface Piece { readonly until: ReadonlyMap<string, number>; pages: number }
interface Base { readonly record: OwnBase; readonly base: LogBase }
interface Unchecked { readonly domain: string; readonly base: LogBase }
interface StateAsOf { readonly engine: DomainFoldEngine; readonly count: number; readonly positionMs: number }

/** What the own reading takes of a session, of the one that shows the state as of the one that reads. */
export interface OwnReadingAccess {
  logId(): string
  host(): LogServiceApi | null
  peerDomains(): readonly { readonly domain: string }[]
  /** Take no entries of `domain` from peers. */
  holdForCheckpoint(domain: string): void
  readonly setGroupKey: LogSession['setGroupKey']
  flush(): Promise<void>
  close(): Promise<void>
  readonly setAside: Map<string, number>
  readonly basesSeen: WeakSet<object>
  unchecked(): readonly Unchecked[]
  own(): {
    readonly bytes: BytesStore | null
    readonly store: LogSessionStore | null
    readonly checkpointBases: Map<string, LogBase>
    readonly startedOwn: Map<string, { readonly own: Base; readonly published: LogBase | undefined }>
    readonly ownBases: Map<string, Base>
    readonly groupKeys: ReadonlyMap<string, ReadonlyMap<string, Uint8Array>>
    readonly settledHistory: ReadonlyMap<string, readonly SettledCommandRecord[]>
    readonly holding: ReadonlyMap<string, unknown>
    readonly closing: boolean
  }
  /** The session that reads, over `store`. */
  open(host: LogServiceApi, store: BytesStore | undefined, piece: Piece): OwnReadingAccess
  closed(): void
  start(): Promise<void>
  /** A domain, or without one the authority. */
  pull(domain?: string): Promise<void>
  /** Whether it has to wait, or why it can't go on for now. */
  waits(): boolean | string
  storageFree(): Promise<number | undefined>
  locked<T>(domain: string, run: () => Promise<T>): Promise<T>
  ownBaseHolds(domain: string): Promise<boolean>
  stateAsOf(domain: string, throughMs: number, authorityMs: number): Promise<StateAsOf | 'later' | null>
  /** The rows of a state with what its topics export, as they are under a signed root. */
  rowsWithExports(domain: string, engine: DomainFoldEngine, positionMs: number): Promise<DomainRows>
  makeOwnBase(domain: string, facts: readonly FoldItem[], count: number, engine: DomainFoldEngine, throughMs: number, before: OwnBase | undefined, rows: DomainRows): Base | null
  noteWrongRoot(wrong: WrongRoot): void
  /** A signed state that reads of the past start from. */
  keepPast(base: LogBase): void
  /** Folds the domain again from `base`. */
  refold(domain: string, base: LogBase): Promise<void>
  saveFold(domain: string): Promise<void>
}

const roomShort = async (s: OwnReadingAccess): Promise<boolean> => (await s.storageFree().catch(() => undefined) ?? Number.POSITIVE_INFINITY) < HISTORY_ROOM_BYTES

/** `LogSession.makeRoom`. */
export async function makeRoom(s: OwnReadingAccess): Promise<void> { if (await roomShort(s)) await leaveHistory(s) }

/** Give up the entries before the device's own bases. The state stays, and with it all that is shown, and what this device wrote and nobody has yet. */
async function leaveHistory(s: OwnReadingAccess): Promise<void> {
  const { store, startedOwn, ownBases, holding } = s.own()
  for (const domain of [...startedOwn.keys()]) await s.locked(domain, async () => {
    const base = startedOwn.get(domain)?.own.base
    if (base === undefined || holding.has(domain) || !await s.ownBaseHolds(domain)) return
    store?.putCheckpointBase(domain, checkpointBaseRecord(base))
    startedOwn.delete(domain)
    ownBases.delete(domain)
    // Its fold stood on what lies under that
    await s.saveFold(domain)
    store?.forgetThrough(domain, loadAfter(base))
    perfCount('session.history.left')
  })
}

/** Read a piece of what the states stand for that aren't checked yet, and say of each whose entries are all read whether it is right. Whether there is more to read. */
export async function readOn(main: OwnReadingAccess): Promise<boolean> {
  const states = main.unchecked().filter(({ domain }) => domain !== AUTHORITY_DOMAIN), { bytes, store, groupKeys, checkpointBases } = main.own()
  if (states.length === 0 || main.own().closing) return false
  const short = roomShort(main), piece: Piece = { until: new Map(states.map(({ domain, base }) => [domain, base.throughMs])), pages: PAGES }
  const alone = main.open(whenQuiet(main, main.host()!), bytes === null ? undefined : ownReading(bytes, main.logId()), piece), drop = (domain: string) => { main.setAside.delete(domain); return store?.inTurn((at, logId) => dropOwnReading(at, logId, domain)) }
  try {
    await store?.flush()
    await alone.start()
    if (await short) { piece.pages = 1; await leaveHistory(alone) }
    for (const { domain } of main.peerDomains()) if (domain !== AUTHORITY_DOMAIN && !piece.until.has(domain)) alone.holdForCheckpoint(domain)
    for (const [group, epochs] of groupKeys) for (const key of epochs.values()) alone.setGroupKey(group, key)
    await alone.pull()
    for (const { domain, base } of states) {
      await alone.pull(domain)
      if (main.own().closing) return false
      if (store !== null && piece.pages <= 0) return true
      const read = await ownBaseAt(alone, domain, base)
      if (main.own().closing || checkpointBases.get(domain) !== base) continue
      main.basesSeen.add(base)
      // What decides it is not all here yet: it goes on when the app is opened again
      if (read === 'later') continue
      if (read === null) { await drop(domain); continue }
      await alone.flush()
      await main.locked(domain, () => standOn(main, domain, base, read))
    }
    return false
  } finally {
    main.closed()
    await alone.close()
  }
}

/** `host`, asked only while nobody waits for the session. Where the device is to save data it isn't asked at all. */
function whenQuiet(main: OwnReadingAccess, host: LogServiceApi): LogServiceApi {
  const quiet = async (): Promise<void> => {
    for (let waits = main.waits(); waits !== false; waits = main.waits()) {
      if (typeof waits === 'string') throw new Error(`OWN_READING_STOPPED: ${waits}`)
      await new Promise(resolve => { setTimeout(resolve, QUIET_LOOK_MS) })
    }
  }
  return new Proxy(host, { get: (target, name) => {
    const value = Reflect.get(target, name, target) as unknown
    return typeof value !== 'function' ? value : async (...args: unknown[]) => { await quiet(); return (value as (...args: unknown[]) => unknown).apply(target, args) }
  } })
}

/** The state that the entries `alone` read give for `domain` at the cut of `at`, as a base of its own, and what that starts from. */
async function ownBaseAt(alone: OwnReadingAccess, domain: string, at: LogBase): Promise<{ readonly own: Base; readonly published: LogBase | undefined } | 'later' | null> {
  const { throughMs, authorityMs } = at.cut, state = await alone.stateAsOf(domain, throughMs, authorityMs)
  if (state === 'later' || state === null) return state
  // Whoever signed the root signed the exports too, and they can take a while: nothing is read of the session before they are here
  const exported = await alone.rowsWithExports(domain, state.engine, state.positionMs)
  const { settledHistory, startedOwn, ownBases, checkpointBases } = alone.own(), started = startedOwn.get(domain), made = ownBases.get(domain) ?? started?.own
  const rows = (settledHistory.get(domain) ?? []).map(({ factId, entry }) => ({ id: factId, t: entry.head.at! })), before = made === undefined || made === started?.own ? 0 : rows.findLastIndex(r => r.id === made.record.last) + 1
  const own = alone.makeOwnBase(domain, rows.slice(before, state.count), state.count, state.engine, throughMs, made?.record, exported)
  return own === null ? null : { own, published: started === undefined ? checkpointBases.get(domain) : started.published }
}

/**
 * `domain` stands on this device's own reading from now on: `base` was signed by others, and `own` is what the entries give for the same cut.
 * Where both are the same nothing changes for whoever looks.
 */
async function standOn(main: OwnReadingAccess, domain: string, base: LogBase, { own, published }: { readonly own: Base; readonly published: LogBase | undefined }): Promise<void> {
  const { store, checkpointBases, startedOwn, ownBases } = main.own()
  if (checkpointBases.get(domain) !== base) return
  const same = own.base.stateRoot === base.stateRoot, stands = same ? unsigned(base) : own.base
  if (same) main.keepPast(stands)
  else main.noteWrongRoot({ domain, stateRoot: base.stateRoot, ...base.cut, signedBy: base.signedBy! })
  checkpointBases.set(domain, stands)
  startedOwn.set(domain, { own: { record: { ...own.record, ...checkpointBaseRecord(stands) }, base: stands }, published })
  ownBases.delete(domain)
  main.setAside.delete(domain)
  if (!same) await main.refold(domain, stands)
  // Its fold names what it stands on before that is all there is
  await main.saveFold(domain)
  await store?.inTurn((at, logId) => takeOwnReading(at, logId, domain, published === undefined ? null : checkpointBaseRecord(published)))
  perfCount('session.own-reading.taken')
}

// ── In the store ──

const recordsOf = (logId: string, domain: string, kinds: readonly string[]): string[] => kinds.map(kind => `ls/${logId}/${kind}/${nameInKey(domain)}`)
const logOf = (logId: string, domain: string): string => `le/${logId}/${nameInKey(domain)}/`

/** What a session knows whatever domain it reads: keys, programs, the log's genesis. */
const SHARED = new Set(['g', 'k', 'id', 'ss', 'b', 'dc', 'ct'])
/** Where it stands in a domain. */
const PLACE = new Set(['cb', 'fs', 'sc', 've'])

/**
 * `store` as the session sees it that goes on with the own reading. It has the keys and the authority of the device, but can't change them, and
 * nothing of its writes on their way. The parts of states are the same for both: this one adds to them and removes none.
 */
function ownReading(store: BytesStore, logId: string): BytesStore {
  const at = gapPrefix(logId), records = `ls/${logId}/`, authority = `le/${logId}/${AUTHORITY_DOMAIN}/`, parts = `state-parts/${logId}/`
  const home = (key: string): 'device' | 'own' | 'none' => {
    if (key.startsWith(authority) || key.startsWith(parts)) return 'device'
    if (!key.startsWith(records)) return 'own'
    const [kind, domain] = key.slice(records.length).split('/')
    return SHARED.has(kind!) || (domain === AUTHORITY_DOMAIN && PLACE.has(kind!)) ? 'device' : PLACE.has(kind!) ? 'own' : 'none'
  }
  /** Of the authority's changes, without those that nobody has yet, and whose they are. */
  const seen = (key: string, value: Uint8Array | null): Uint8Array | null => {
    if (value === null || !key.startsWith(authority)) return value
    const row = decodeKernelCbor(value)
    if (typeof row !== 'object' || row === null || !('mine' in row || 'unsent' in row)) return value
    const { mine: _, unsent, ...given } = row as Record<string, unknown>
    return unsent === true ? null : encodeKernelCbor(given)
  }
  const place = (key: string): string => home(key) === 'own' ? at + key : key
  const writable = (key: string): boolean => home(key) === 'own' || key.startsWith(parts)
  const getMany = async (keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> =>
    (await readBytesMany(store, keys.map(place))).map((value, i) => home(keys[i]!) === 'none' ? null : seen(keys[i]!, value))
  async function* under(prefix: string, { after, before }: { readonly after?: string; readonly before?: string } = {}): AsyncIterable<BytesStoreEntry> {
    for (const from of [at, '']) {
      const bounds = { ...after === undefined ? {} : { after: from + after }, ...before === undefined ? {} : { before: from + before } }
      for await (const { key: placed, value } of store.iteratePrefix!(from + prefix, bounds)) {
        const key = placed.slice(from.length), read = place(key) === placed && home(key) !== 'none' ? seen(key, value) : null
        if (read !== null) yield { key, value: read }
      }
    }
  }
  return {
    get: async key => (await getMany([key]))[0]!,
    put: async (key, bytes, options) => { if (writable(key)) await store.put(place(key), bytes, options) },
    delete: async key => { if (home(key) === 'own') await deleteBytesMany(store, [place(key)]) },
    getMany,
    putMany: async (entries, options) => { await writeBytesMany(store, entries.flatMap(({ key, value }) => writable(key) ? [{ key: place(key), value }] : []), options) },
    deleteMany: keys => deleteBytesMany(store, keys.filter(key => home(key) === 'own').map(place)),
    iteratePrefix: under,
  }
}

/** `LogSessionStore.setAside`. */
export async function setAside(store: BytesStore, logId: string, domain: string, from: LoadAfter | undefined, throughMs: number, count: number): Promise<void> {
  const at = gapPrefix(logId), records = recordsOf(logId, domain, ['cb', 'fs', 'sc']), [mark, voids] = recordsOf(logId, domain, ['gp', 've']) as [string, string]
  if (await store.get(mark) !== null) return
  const prefix = logOf(logId, domain), needed = new Set((from?.before ?? []).map(([t, copy]) => `${prefix}t${pad(t)}/v/${copy}`)), rows: BytesStoreEntry[] = []
  for (const [i, value] of (await readBytesMany(store, records)).entries()) if (value !== null) rows.push({ key: at + records[i]!, value })
  for await (const { key, value } of store.iteratePrefix!(`${voids}/`)) rows.push({ key: at + key, value })
  for (const [kind, last] of [['t', from?.throughMs ?? -1], ['h', from?.height ?? -1]] as const) for await (const { key, value } of store.iteratePrefix!(prefix + kind)) {
    // Of this device's own writes it is what others gave as well: those from before the state are settled, and any later one isn't needed for it
    const t = placeOf(key, prefix), of = key.slice(prefix.length + 17)
    if ((needed.has(key) || t > last) && (of.startsWith('v/') || (t <= throughMs && !of.startsWith('origin/')))) rows.push({ key: at + key, value })
  }
  // In as many batches as the store takes, the mark last: until it stands, the next try copies them all again
  for (let i = 0; i < rows.length; i += BYTES_STORE_BATCH_LIMIT) await writeBytesMany(store, rows.slice(i, i + BYTES_STORE_BATCH_LIMIT))
  await store.put(mark, encodeKernelCbor(count))
}

/** The own reading of `domain` has reached what this device shows: it is the log's history here from now on, and `published` what that starts from (null: the log's start). */
async function takeOwnReading(store: BytesStore, logId: string, domain: string, published: CheckpointBaseRecord | null): Promise<void> {
  const at = gapPrefix(logId), [base] = recordsOf(logId, domain, ['cb']) as [string]
  let rows: BytesStoreEntry[] = []
  const move = async (): Promise<void> => {
    const here = await readBytesMany(store, rows.map(({ key }) => key.slice(at.length)))
    await writeBytesMany(store, rows.flatMap(({ key, value }, i) => here[i] === null ? [{ key: key.slice(at.length), value }] : []))
    rows = []
  }
  for await (const row of store.iteratePrefix!(at + logOf(logId, domain))) if (rows.push(row) === BYTES_STORE_BATCH_LIMIT) await move()
  await move()
  if (published === null) await deleteBytesMany(store, [base])
  else await store.put(base, encodeKernelCbor(published))
  await dropOwnReading(store, logId, domain)
}

async function dropOwnReading(store: BytesStore, logId: string, domain: string): Promise<void> {
  const at = gapPrefix(logId), [mark, voids] = recordsOf(logId, domain, ['gp', 've']) as [string, string], gone = [mark, ...recordsOf(logId, domain, ['cb', 'fs', 'sc']).map(key => at + key)]
  for (const prefix of [logOf(logId, domain), `${voids}/`]) for await (const { key } of store.iteratePrefix!(at + prefix)) gone.push(key)
  await deleteBytesMany(store, gone)
}
