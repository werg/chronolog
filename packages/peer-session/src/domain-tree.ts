/**
 * A domain's state as one state tree (docs/STATE_TREE.md), in parts that a store keeps one by one. Its root is what signers sign.
 *
 * | At the top | What stands there |
 * |---|---|
 * | `topic`, `write` | by topic: its state, the id of its last accepted write |
 * | `tree` | by topic of a batch program: its state, a tree of its own that hangs here by its root. No topic stands here and under `topic` too |
 * | `program` | by topic, and by the name with a `*` that topics are made by: the hash of the program bound to it |
 * | `own` | by topic that somebody introduced: its reducer and whose it is (`OwnTopic`) |
 * | `results` | by topic: the results it keeps, by their numbers |
 * | `last` | by author (principal id): id and time of the last accepted write |
 * | `history` | what came of every entry: `list`, the root of a list of its own, and `edge`, what its next item needs (domain-history.ts). Not there before the first |
 * | `imported` | ids of the family facts folded as imports |
 * | `guests` | what guests have spent of their limits (`spendGuest`): `all`, `key:<id>` and `account:<name>` |
 * | `once` | what counts once (kernel/src/once-marks.ts): by the day its end falls on, or `ever`, then by the log and domain it stands in, and by its mark the id of the entry that counts |
 * | `log` | what the log goes by to judge the next entry beside all that (log-rows.ts): `count`, `settled` by id, how many were `withdrawn`, and `chain` where the domain ever had an orderer. Not there in a state that is still going on: it is nobody's to sign |
 *
 * A device opens it from the root alone. It loads the rows for judging the next fact, and of the topics only their names: a state is loaded when somebody
 * asks for it (`TopicPage`). After that a new root costs what changed. The parts of a batch program's topic are never looked into here: only its module knows
 * what they say, and what content they name (topic-nodes.ts).
 */
import { bytesToHex, concatBytes, equalBytes, hexToBytes, fitsTemplate, isTemplate, sha256Sync, templateOf, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, epochKeyCommitment, hkdfSha256, throwHostFault } from '@chronolog/crypto'
import { decodeStateNode, encodeStateNode, type StatePart } from '@chronolog/materializer/state-node'
import { contentMaps, contentResourceHashes, mayNameContent, sealedContentIds, type CasNode } from '@chronolog/records'
import { ALLOWANCE_BYTES, EntryHistory, markPath, noRows, OnceMarks, residentValue, SharedMap, SharedSet, TopicPage, TopicState, TopicTree, type DomainAuthorHead, type DomainRows, type OutboxRow, type OwnTopic, type TopicResults, type TreeState, type WriteResult } from '@chronolog/kernel'
import { type HistoryEnd, historyAfter, historyLength, outcomeRoot } from './domain-history.js'
import type { ChainRow, LogRows } from './log-rows.js'
import { changes, check, type Edit, type NewPart, type NotShown, type PartLink, type PartsTree, type Path, type PlaceKey, stateParts, type StateParts, valuesIn } from '@chronolog/state-tree'
import { ContentPlaces } from './log-sealed-content.js'
import type { StateNode, TopicNodes } from './topic-nodes.js'

export type { StateNode } from './topic-nodes.js'

const damaged = (what: string): Error => new Error(`DOMAIN_STATE_INVALID: ${what}`)

/** So many maps of content that opened states name are looked into: one for each topic with tables, and those of a few states before. */
const MAPS = 64

/** Where the content nodes of a state come from, in the order asked. */
export interface ReadNodes {
  /** From anywhere. It throws when one is not to be had. */
  all(hashes: readonly string[]): Promise<readonly CasNode[]>
  /** Those that are on this device, null for the others. */
  here(hashes: readonly string[]): Promise<readonly (CasNode | null)[]>
  /** The one with this hash is damaged here: it goes, and `all` looks elsewhere for it. */
  bad(hash: string): void
}
const madeHere = (): Promise<never> => Promise.reject(damaged('a part of a state that was made here is missing'))
const NO_NODES: ReadNodes = { all: madeHere, here: madeHere, bad: () => undefined }
/** A state that is kept somewhere: its root, and where its top part lies. Only the root is ever signed or compared. */
export interface StateRef extends StatePart {
  readonly root: string
  /** Of its key, in a private domain (`StateKey`). */
  readonly epoch?: number
}
/** The keys of a private domain's state, all from its group's key of one epoch: for the places in the tree, and to seal its parts. */
export interface StateKey extends PlaceKey { readonly epoch: number; readonly seal: Uint8Array; /** What the log calls the epoch, whatever number it has among the others. */ readonly name: string }

export function stateKeyOf(epochKey: Uint8Array, epoch: number, logId: string, domain: string): StateKey {
  const all = hkdfSha256(epochKey, utf8(logId), utf8(`chronolog/state ${domain}`), 96)
  return { epoch, name: epochKeyCommitment(epochKey), secret: all.slice(0, 32), inside: all.slice(32, 64), seal: all.slice(64) }
}
const NONCE = new Uint8Array(12)
/** A key for each part and the places of the content it leads to: they say all that is sealed, so none ever seals two things. */
const partKey = (key: StateKey, digest: Uint8Array, places: readonly string[]): Uint8Array => hkdfSha256(key.seal, digest, concatBytes(utf8('part'), ...places.map(hexToBytes)), 32)

const EMPTY = { topic: {}, tree: {}, program: {}, own: {}, write: {}, results: {}, last: {}, imported: {}, guests: {}, once: {} }
const NOTHING = noRows()

/** Path in `DomainTree` to a batch topic's own state tree (`['tree', ...segments, '']`).
 *  Because no topic segment may be empty, `['tree', ...prefix.split('/')]` is a single Merkle node
 *  whose digest commits to `prefix` and every topic below it, and nothing outside that branch (C2). */
export const treeTopicPath = (topic: string): Path => ['tree', ...topic.split('/'), '']
/** Minimal nested `{}` skeleton under `tree` so `Tree.keysAt(treeTopicPath(topic))` finds every ancestor segment. */
export const treeTopicSkeleton = (topic: string): Record<string, unknown> => ({
  tree: topic.split('/').reduceRight<Record<string, unknown>>((acc, seg) => ({ [seg]: acc }), {}),
})
/** Path in `DomainTree` to the branch root of `prefix` and everything below it (`''` for all batch topics). */
export const treeBranchPath = (prefix: string): Path => prefix === '' ? ['tree'] : ['tree', ...prefix.split('/')]
/** Path relative to the root of `['tree']` (or relative to `prefix`) for a batch topic and optional inner steps. */
export const topicPathInTree = (topic: string, ...sub: Path): Path => topic === '' ? ['', ...sub] : [...topic.split('/'), '', ...sub]

/** Every non-empty `/`-prefix of every batch topic currently present in `states`. */
function batchPrefixes(states: TopicState): Set<string> {
  const out = new Set<string>()
  for (const topic of states.keys()) {
    const raw = states.raw(topic)
    if (!(raw instanceof TopicTree) || raw.state === null) continue
    const parts = topic.split('/')
    for (let i = 1; i <= parts.length; i++) out.add(parts.slice(0, i).join('/'))
  }
  return out
}

const resultRow = (r: WriteResult): unknown => [hexToBytes(r.factId), r.operationId, hexToBytes(r.authorHex), r.timeMs, r.result]
const resultRows = ({ first, kept }: TopicResults): Map<number, unknown> => new Map(kept.map((r, i) => [first + i, resultRow(r)]))

/** Build nested `{}` maps under `prefix` for all new descendant prefixes in `created`. */
function nestedEmptyMaps(prefix: string, created: ReadonlySet<string>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  const lead = `${prefix}/`
  for (const p of created) {
    if (!p.startsWith(lead)) continue
    const segs = p.slice(lead.length).split('/')
    let cur = out
    for (const seg of segs) cur = (cur[seg] ??= {}) as Record<string, unknown>
  }
  return out
}

/** The edits for plain topics and batch topics, in a private state or a public one. Batch topics live under `['tree', ...segments, '']` so every prefix has one branch root (C2). */
function allTopicEdits(before: TopicState, after: TopicState, isPrivate: boolean, creates: Edit[], out: Edit[]): void {
  const changed = [...after.changedSince(before)]
  if (changed.length === 0) return
  let anyTreeChange = false
  for (const topic of changed) {
    const was = before.has(topic) ? before.raw(topic) : undefined, now = after.has(topic) ? after.raw(topic) : undefined
    const wasTree = was instanceof TopicTree ? was : null, nowTree = now instanceof TopicTree ? now : null, wasPlain = before.has(topic) && wasTree === null
    const wasLoaded = wasPlain && (!(was instanceof TopicPage) || was.resident)
    const atPlain: Path = ['topic', topic]
    if (after.has(topic) && nowTree === null) {
      const value = residentValue(now) ?? null
      if (wasLoaded) for (const edit of changes(residentValue(was) ?? null, value, atPlain)) out.push(edit)
      else out.push({ path: atPlain, value })
    } else if (wasPlain) out.push({ path: atPlain, gone: true })
    if (wasTree !== null || nowTree !== null) anyTreeChange = true
  }
  if (!anyTreeChange) return
  const beforePre = batchPrefixes(before), afterPre = batchPrefixes(after)
  // Create each maximal new branch subtree once (non-overlapping paths) before writing `known` leaves
  const newPrefixes = new Set([...afterPre].filter(p => !beforePre.has(p)))
  for (const p of newPrefixes) {
    const slash = p.lastIndexOf('/')
    const parent = slash < 0 ? '' : p.slice(0, slash)
    if (parent === '' || !newPrefixes.has(parent)) {
      creates.push({ path: treeBranchPath(p), value: nestedEmptyMaps(p, newPrefixes) })
    }
  }
  // Update or remove each changed batch topic leaf; prune empty ancestor branches canonically
  const pruned = new Set<string>()
  for (const topic of changed) {
    const was = before.has(topic) ? before.raw(topic) : undefined, now = after.has(topic) ? after.raw(topic) : undefined
    const from = was instanceof TopicTree ? was.state?.root : undefined, to = now instanceof TopicTree ? now.state?.root : undefined
    if (to !== undefined) {
      if (from === undefined || !equalBytes(from, to)) out.push({ path: treeTopicPath(topic), known: to, private: isPrivate })
    } else if (from !== undefined) {
      if (afterPre.has(topic)) out.push({ path: treeTopicPath(topic), gone: true })
      else {
        const parts = topic.split('/')
        let topGone = topic
        for (let i = parts.length - 1; i >= 1; i--) {
          const ancestor = parts.slice(0, i).join('/')
          if (afterPre.has(ancestor)) break
          topGone = ancestor
        }
        if (!pruned.has(topGone)) { pruned.add(topGone); out.push({ path: treeBranchPath(topGone), gone: true }) }
      }
    }
  }
}

/** `log` as a value. */
const logValue = ({ count, settled, withdrawn, chain }: LogRows): unknown => ({
  count, settled: new Map([...settled].map(([id, t]) => [hexToBytes(id), t])), withdrawn,
  ...(chain === null ? {} : { chain: { ...chain, head: hexToBytes(chain.head), binding: hexToBytes(chain.binding) } }),
})

function readLog(value: unknown): LogRows {
  const { count, settled, withdrawn, chain, ...more } = value as Record<string, unknown>, isTime = (t: unknown): t is number => Number.isSafeInteger(t), isCount = (n: unknown): n is number => isTime(n) && n >= 0
  if (!isCount(count) || !isCount(withdrawn) || Object.keys(more).length > 0) throw damaged('what the log goes by')
  const readChain = (): ChainRow => {
    const { height, head, atMs, authorityMs, floorMs, stateKey, binding, throughMs, ...rest } = chain as Record<string, unknown>
    if (!isCount(height) || height === 0 || !isTime(atMs) || !isTime(authorityMs) || !isTime(floorMs) || !isCount(stateKey) || !(throughMs === null || isTime(throughMs)) || Object.keys(rest).length > 0) throw damaged('where the chain stands')
    return { height, head: hexOf(head), atMs, authorityMs, floorMs, stateKey, binding: hexOf(binding), throughMs }
  }
  return {
    count, withdrawn, chain: chain === undefined ? null : readChain(),
    settled: new Map(entriesOf(settled).map(([id, t]): [string, number] => { if (!isTime(t)) throw damaged('a settled entry'); return [hexOf(id), t] })),
  }
}

function readOwn(value: unknown): OwnTopic {
  const { programHash, program, owner, with: key, revision, sealed, below, ...more } = value as Record<string, unknown>
  if (typeof programHash !== 'string' || typeof owner !== 'string' || !(key === null || typeof key === 'string') || !Number.isSafeInteger(revision) || typeof sealed !== 'boolean' ||
    (below !== 'owner' && below !== 'writers') || Object.keys(more).length > 0) throw damaged('whose a topic is')
  return { programHash, program, owner, with: key, revision: revision as number, sealed, below }
}

function readHistory(value: unknown): EntryHistory {
  if (value === null) return EntryHistory.none()
  const { list, edge } = value as { readonly list?: unknown; readonly edge?: unknown }
  if (!(list instanceof Uint8Array) || !(edge instanceof Uint8Array)) throw damaged('the history')
  const end: HistoryEnd = { list, edge }
  return EntryHistory.from(historyLength(end), end)
}

/** The edits that lead from the tree of `before` to that of `after`: work for what is another object in the two, where one began as a copy of the other. */
function edits(before: DomainRows, after: DomainRows, logBefore: LogRows | null, logAfter: LogRows | null, isPrivate: boolean, beforeHasExport = false): { readonly creates: Edit[]; readonly base: Edit[]; readonly records: Edit[] } {
  const creates: Edit[] = []
  const out: Edit[] = []
  const records: Edit[] = []
  if (logBefore !== logAfter) {
    if (logAfter === null) out.push({ path: ['log'], gone: true })
    else if (logBefore === null) out.push({ path: ['log'], value: logValue(logAfter) })
    else out.push(...changes(logValue(logBefore), logValue(logAfter), ['log']))
  }
  if (!after.history.same(before.history)) {
    out.push(after.history.count === 0 ? { path: ['history'], gone: true }
      : { path: ['history'], value: after.history.end<HistoryEnd>((from, entries) => historyAfter(from, entries.map(outcomeRoot))) })
  }
  allTopicEdits(before.states, after.states, isPrivate, creates, out)
  for (const [at, was, now] of [['program', before.programs, after.programs], ['write', before.writes, after.writes]] as const) for (const key of now.changedSince(was)) {
    const id = now.get(key)
    out.push(id === undefined ? { path: [at, key], gone: true } : { path: [at, key], value: hexToBytes(id) })
  }
  for (const topic of after.own.changedSince(before.own)) {
    const own = after.own.get(topic)
    out.push(own === undefined ? { path: ['own', topic], gone: true } : { path: ['own', topic], value: own })
  }
  for (const topic of after.results.changedSince(before.results)) {
    const now = after.results.get(topic), was = before.results.get(topic)
    if (now === undefined) { out.push({ path: ['results', topic], gone: true }); continue }
    const rows = resultRows(residentValue(now))
    if (was === undefined || (was instanceof TopicPage && !was.resident)) { out.push({ path: ['results', topic], value: rows }); continue }
    const { first, kept } = residentValue(was), held = new Map(kept.map((r, i) => [first + i, r]))
    residentValue(now).kept.forEach((r, i) => {
      const n = residentValue(now).first + i
      if (held.get(n) !== r) for (const edit of changes(held.has(n) ? resultRow(held.get(n)!) : undefined, rows.get(n), ['results', topic, n])) out.push(edit)
      held.delete(n)
    })
    for (const n of held.keys()) out.push({ path: ['results', topic, n], gone: true })
  }
  // Most domains have no deadlines, and then no such member either
  const topics = [...after.deadlines.changedSince(before.deadlines)]
  if (topics.length > 0 && before.deadlines.size === 0) out.push({ path: ['deadlines'], value: new Map(topics.map(topic => [topic, new Map(after.deadlines.get(topic)!.map(t => [t, true]))])) })
  else for (const topic of topics) {
    const was = new Set(before.deadlines.get(topic)), now = new Set(after.deadlines.get(topic)), path = ['deadlines', topic]
    if (was.size === 0 || now.size === 0) { out.push(now.size === 0 ? { path, gone: true } : { path, value: new Map([...now].map(t => [t, true])) }); continue }
    for (const t of now) if (!was.has(t)) out.push({ path: [...path, t], value: true })
    for (const t of was) if (!now.has(t)) out.push({ path: [...path, t], gone: true })
  }
  for (const author of after.authors.changedSince(before.authors)) {
    const head = after.authors.get(author), path = ['last', hexToBytes(author)]
    out.push(head === undefined ? { path, gone: true } : { path, value: [hexToBytes(head.opId), head.authorTimestampMs] })
  }
  for (const id of after.imported.changedSince(before.imported)) out.push(after.imported.has(id) ? { path: ['imported', hexToBytes(id)], value: true } : { path: ['imported', hexToBytes(id)], gone: true })
  for (const who of after.guests.changedSince(before.guests)) {
    const row = after.guests.get(who)
    out.push(row === undefined ? { path: ['guests', who], gone: true } : { path: ['guests', who], value: row })
  }
  for (const { path, ...change } of after.once.changesSince(before.once)) out.push('value' in change ? { path: ['once', ...path], value: change.value } : { path: ['once', ...path], gone: true })
  // State-tree exports (`export/<topic>/<name>`): absent when empty so logs without exports keep identical roots.
  if (after.exports.size === 0) {
    if (before.exports.size > 0 || beforeHasExport) out.push({ path: ['export'], gone: true })
  } else {
    const changedTopics = beforeHasExport && before.exports.size === 0
      ? [...after.exports.keys()]
      : [...after.exports.changedSince(before.exports)]
    if (before.exports.size === 0 && !beforeHasExport) {
      const full: Record<string, Record<string, unknown>> = {}
      for (const [topic, topicExports] of after.exports) {
        const obj: Record<string, unknown> = {}
        for (const [name, data] of topicExports) {
          if (data.layout === 'value') {
            obj[name] = data.value
          } else if (data.kind === 'list') {
            obj[name] = []
            data.records.forEach((rec, i) => { records.push({ path: ['export', topic, name, i], record: rec }) })
          } else {
            obj[name] = {}
            for (const [k, rec] of data.records) records.push({ path: ['export', topic, name, k], record: rec })
          }
        }
        full[topic] = obj
      }
      out.push({ path: ['export'], value: full })
    } else {
      for (const topic of changedTopics) {
        const topicExports = after.exports.get(topic)
        if (topicExports === undefined || topicExports.size === 0) {
          out.push({ path: ['export', topic], gone: true })
          continue
        }
        const obj: Record<string, unknown> = {}
        for (const [name, data] of topicExports) {
          if (data.layout === 'value') {
            obj[name] = data.value
          } else if (data.kind === 'list') {
            obj[name] = []
            data.records.forEach((rec, i) => { records.push({ path: ['export', topic, name, i], record: rec }) })
          } else {
            obj[name] = {}
            for (const [k, rec] of data.records) records.push({ path: ['export', topic, name, k], record: rec })
          }
        }
        out.push({ path: ['export', topic], value: obj })
      }
    }
  }
  // Cross-domain / cross-log outbox (`out/<receiver>/<id>`): absent when empty so existing logs keep identical roots.
  if (after.out.size === 0) {
    if (before.out.size > 0) out.push({ path: ['out'], gone: true })
  } else if (before.out.size === 0) {
    const full: Record<string, Record<string, unknown>> = {}
    for (const [receiver, rows] of after.out) {
      const byId: Record<string, unknown> = {}
      for (const [id, row] of rows) {
        byId[id] = { entry: row.entry, source: row.source, author: row.author, payload: row.payload, ends: row.ends }
        records.push({ path: ['out', receiver, id, 'head'], record: row.head })
      }
      full[receiver] = byId
    }
    out.push({ path: ['out'], value: full })
  } else {
    for (const receiver of after.out.changedSince(before.out)) {
      const now = after.out.get(receiver), was = before.out.get(receiver)
      if (now === undefined || now.size === 0) { out.push({ path: ['out', receiver], gone: true }); continue }
      if (was === undefined || was.size === 0) {
        const byId: Record<string, unknown> = {}
        for (const [id, row] of now) {
          byId[id] = { entry: row.entry, source: row.source, author: row.author, payload: row.payload, ends: row.ends }
          records.push({ path: ['out', receiver, id, 'head'], record: row.head })
        }
        out.push({ path: ['out', receiver], value: byId })
      } else {
        for (const [id, row] of now) {
          if (was.get(id) === row) continue
          out.push({ path: ['out', receiver, id], value: { entry: row.entry, source: row.source, author: row.author, payload: row.payload, ends: row.ends } })
          records.push({ path: ['out', receiver, id, 'head'], record: row.head })
        }
        for (const id of was.keys()) if (!now.has(id)) out.push({ path: ['out', receiver, id], gone: true })
      }
    }
  }
  return { creates, base: out, records }
}

/** A map as the tree gives it: with text keys only it is an object, and so is an empty one. */
const entriesOf = (value: unknown): [unknown, unknown][] => value instanceof Map ? [...value as Map<unknown, unknown>] : Object.entries(value as object)

const hexOf = (value: unknown): string => {
  if (!(value instanceof Uint8Array) || value.length !== 32) throw damaged('an id has 32 bytes')
  return bytesToHex(value)
}

function readResults(topic: string, value: unknown): TopicResults {
  const rows = entriesOf(value).map(([n, row]) => {
    if (!Number.isSafeInteger(n) || !Array.isArray(row) || row.length !== 5) throw damaged(`the results of ${topic}`)
    const [factId, operationId, author, timeMs, result] = row as unknown[]
    if (typeof operationId !== 'string' || typeof timeMs !== 'number' || !(author instanceof Uint8Array)) throw damaged(`the results of ${topic}`)
    return { n: n as number, result: { factId: hexOf(factId), operationId, authorHex: bytesToHex(author), timeMs, result } }
  }).sort((a, b) => a.n - b.n)
  const first = rows[0]?.n ?? 0
  if (rows.some((r, i) => r.n !== first + i)) throw damaged(`the results of ${topic}`)
  return { first, kept: rows.map(r => r.result) }
}

interface Point { readonly rows: DomainRows; readonly log: LogRows | null; readonly tree: PartsTree; readonly hasExport?: boolean }

/**
 * How many topics the two have as different objects, counted no further than `most`: a look at none of the values. From `a` nothing leads to `b` where `b` has one
 * that isn't loaded and `a` has another.
 */
function apart(a: DomainRows, b: DomainRows, most: number): number {
  if (!b.once.follows(a.once)) return Infinity
  const lacks = (was: unknown, now: unknown): boolean => was !== now && now instanceof TopicPage && !now.resident
  let n = 0
  for (const topic of b.states.changedSince(a.states)) {
    if (n === most) return Infinity
    if (lacks(a.states.raw(topic), b.states.raw(topic))) return Infinity
    n++
  }
  for (const topic of b.results.changedSince(a.results)) if (lacks(a.results.get(topic), b.results.get(topic))) return Infinity
  return n
}

/**
 * A private state names content of which it isn't known where the readers find it: sealed for them, or open for anyone. Whoever knows says so (`tell`), and
 * then the same state is saved again.
 */
export class ContentPlaceMissing extends Error {
  constructor(readonly hashes: readonly string[]) {
    super(`STATE_CONTENT_PLACE_MISSING: ${hashes.length}`)
    this.name = 'ContentPlaceMissing'
  }
}

/** Parts that the tree handed out, as far as they are content nodes by now. */
interface Batch { readonly root: string; readonly parts: readonly NewPart[]; readonly made: StatePart[]; /** Keeps the states of batch programs that the parts name. */ readonly rows: DomainRows }

const sameNames = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((name, i) => name === b[i])

/** The template among `programs` that binds `topic`: how many parts of the name it keeps the domain says. */
function boundBy(topic: string, programs: Pick<ReadonlyMap<string, string>, 'has'>): string {
  for (let at = topic.lastIndexOf('/'); at > 0; at = topic.lastIndexOf('/', at - 1)) {
    const template = templateOf(topic, topic.slice(0, at))
    if (template !== undefined && programs.has(template)) return template
  }
  return topic
}

/** What a domain's trees share: where content lies, and the nodes of batch programs' topics, which are loaded with the first of those (`ready`). */
export interface TopicStore { readonly places: ContentPlaces; readonly nodes: TopicNodes | null; ready(): Promise<unknown> }

export class DomainTree {
  readonly #key: StateKey | undefined
  readonly #parts: StateParts
  readonly #nodes: ReadNodes
  readonly #topics: TopicStore
  /** The states it has a tree of, the one asked for last at the end: the final state and the one shown go on side by side. */
  #points: Point[]
  /**
   * The marks of what was opened last. Besides the last two, the newest point stays that leads back to them: the others may have dropped a day whose marks were
   * never loaded, and a late entry can bring back a state from before that day went.
   */
  #opened: OnceMarks | null = null
  /** What `topicRoots` said last. */
  #topicRoots: { readonly of: DomainRows; readonly roots: SharedMap<string> } = { of: NOTHING, roots: new SharedMap() }
  /** Parts under way, by digest: two readers wait for the same ones. */
  readonly #loading = new Map<string, Promise<void>>()
  #wanted: Uint8Array[] = []
  #request: Promise<void> | null = null
  /** Where parts lie, by digest: the top ones, and by the parts that name them the others. */
  readonly #tops = new Map<string, StatePart>()
  readonly #links = new Map<string, { readonly hash: string; readonly links: readonly StatePart[] }>()
  /** Where the content lies that a private state names: under its own hash if anyone may have it, otherwise sealed for the readers. */
  get places(): ContentPlaces { return this.#topics.places }
  get #topicNodes(): TopicNodes { if (this.#topics.nodes === null) throw new Error('TOPIC_NODES_NOT_LOADED'); return this.#topics.nodes }
  /** Handed out by the tree and not by `save` yet: first whole batches of parts, then what became of them. */
  #batches: Batch[] = []
  #ready: StateNode[] = []
  /** Trees that somebody reads from right now, and those of them to be given back after that. */
  readonly #read = new Map<number, number>()
  readonly #over = new Set<PartsTree>()
  /** Values just read for pages that take them now (`loadHere`). */
  readonly #given = new Map<unknown, unknown>()

  /**
   * The tree of a domain that begins. `nodes` gives the parts of the states it opens (`open`), `topics` has those of batch programs. `proofs`: only for `proveTopics`,
   * in a private domain with the keys of all epochs until now, since a program's topics are not written anew with each.
   */
  constructor(key?: StateKey, nodes: ReadNodes = NO_NODES, topics: TopicStore = { places: new ContentPlaces(), nodes: null, ready: () => Promise.resolve() }, proofs: false | readonly StateKey[] = false) {
    this.#key = key
    this.#nodes = nodes
    this.#topics = topics
    this.#parts = stateParts(key === undefined ? undefined : { all: new Map([...proofs === false ? [] : proofs, key].map(k => [k.epoch, k])), write: key.epoch }, proofs !== false)
    this.#points = [{ rows: NOTHING, log: null, tree: this.#parts.of(EMPTY) }]
  }

  /** A state that is kept somewhere, as `rows` to start a fold from (`DomainFoldEngine.start`). */
  async open(ref: StateRef): Promise<{ readonly rows: DomainRows; readonly log: LogRows | null }> {
    const held = this.#points.find(p => bytesToHex(p.tree.root) === ref.root)
    if (held !== undefined) return held
    this.#tops.set(ref.root, ref)
    const tree = this.#parts.open(hexToBytes(ref.root))
    return this.#reading(tree, async () => {
      const [names, trees, programs, writes, results, last, imported, guests, once, log, history, deadlines, exportKeys, outReceivers, own] = await Promise.all([
        this.#at(tree, ['topic'], 'keys'), this.#collectTreeTopics(tree, []), this.#at(tree, ['program']), this.#at(tree, ['write']), this.#at(tree, ['results'], 'keys'), this.#at(tree, ['last']), this.#at(tree, ['imported']), this.#at(tree, ['guests']), this.#marksOf(tree),
        this.#at(tree, ['log'], 'whole', null), this.#at(tree, ['history'], 'whole', null), this.#at(tree, ['deadlines'], 'whole', null), this.#at(tree, ['export'], 'keys', null), this.#at(tree, ['out'], 'keys', null), this.#at(tree, ['own']),
      ])
      if (trees.length > 0) await this.#topics.ready()
      const states = new TopicState()
      for (const topic of names as string[]) states.set(topic, this.#page(tree, ['topic', topic], rows => rows.states.raw(topic), value => value))
      for (const topic of trees) {
        // One name has one state
        if (states.has(topic)) throw damaged(`${topic} stands under two members`)
        states.set(topic, new TopicTree(this.#treeAt(tree, topic)))
      }
      const ids = (value: unknown) => new SharedMap(entriesOf(value).map(([topic, id]) => [topic as string, hexOf(id)]))
      const rows: DomainRows = {
        topics: new SharedSet(names as string[]), states, unmerged: new SharedSet(), programs: ids(programs), own: new SharedMap(entriesOf(own).map(([topic, value]) => [topic as string, readOwn(value)])), writes: ids(writes),
        results: new SharedMap((results as string[]).map(topic => [topic, this.#page(tree, ['results', topic], rows => rows.results.get(topic), value => readResults(topic, value))])),
        authors: new SharedMap(entriesOf(last).map(([author, head]): [string, DomainAuthorHead] => {
          const [id, time] = Array.isArray(head) ? head as unknown[] : []
          if (typeof time !== 'number') throw damaged('the last write of an author')
          return [hexOf(author), { opId: hexOf(id), authorTimestampMs: time }]
        })),
        imported: new SharedSet(entriesOf(imported).map(([id]) => hexOf(id))), once, history: readHistory(history),
        guests: new SharedMap(entriesOf(guests).map(([who, row]): [string, Uint8Array] => {
          if (typeof who !== 'string' || !(row instanceof Uint8Array) || (row.length !== ALLOWANCE_BYTES && row.length !== 2 * ALLOWANCE_BYTES)) throw damaged('what a guest has spent')
          return [who, row]
        })),
        deadlines: new SharedMap(deadlines === null ? [] : entriesOf(deadlines).map(([topic, times]): [string, readonly number[]] => {
          const all = entriesOf(times).map(([t]) => t)
          if (typeof topic !== 'string' || !all.every((t): t is number => Number.isSafeInteger(t))) throw damaged('the deadlines of a topic')
          return [topic, all.sort((a, b) => a - b)]
        })),
        exports: new SharedMap(),
        out: await this.#readOutbox(tree, outReceivers as string[] | null),
      }
      this.#opened = once
      return this.#keep({ rows, log: log === null ? null : readLog(log), tree, hasExport: exportKeys !== null })
    })
  }

  /** Hydrate open `out/<receiver>/<id>` rows when reopening a state tree that carries an outbox. */
  async #readOutbox(tree: PartsTree, receivers: readonly string[] | null): Promise<SharedMap<ReadonlyMap<string, OutboxRow>>> {
    const map = new SharedMap<ReadonlyMap<string, OutboxRow>>()
    if (receivers === null || receivers.length === 0) return map
    for (const receiver of receivers) {
      const ids = await this.#at(tree, ['out', receiver], 'keys', null) as string[] | null
      if (ids === null || ids.length === 0) continue
      const byId = new Map<string, OutboxRow>()
      for (const id of ids) {
        const [entry, source, author, payload, ends] = await Promise.all([
          this.#at(tree, ['out', receiver, id, 'entry']),
          this.#at(tree, ['out', receiver, id, 'source']),
          this.#at(tree, ['out', receiver, id, 'author']),
          this.#at(tree, ['out', receiver, id, 'payload']),
          this.#at(tree, ['out', receiver, id, 'ends']),
        ])
        let headProof: Uint8Array
        for (;;) {
          const ans = this.#parts.proof(tree, 0, ['out', receiver, id, 'head'])
          if (ans === null) throw damaged(`missing outbox head at ${receiver}/${id}`)
          if ('found' in ans) { await this.#fetch([ans.digest]); continue }
          headProof = ans
          break
        }
        const checked = check(tree.root, ['out', receiver, id, 'head'], headProof)
        if (checked.found !== 'record') throw damaged(`invalid outbox head at ${receiver}/${id}`)
        byId.set(id, {
          id,
          receiver,
          head: checked.bytes,
          entry: entry as OutboxRow['entry'],
          source: source as string,
          author: author as string,
          payload,
          ends: ends as number | null,
        })
      }
      if (byId.size > 0) map.set(receiver, byId)
    }
    return map
  }

  /** What the log goes by at the state `ref`, without the rest of it. */
  async log(ref: StateRef): Promise<LogRows> {
    this.#tops.set(ref.root, ref)
    const tree = this.#parts.open(hexToBytes(ref.root))
    return this.#reading(tree, async () => readLog(await this.#at(tree, ['log']))).finally(() => { this.#drop(tree) })
  }

  /** Recursively collects all batch topic names under `['tree', ...prefix]` (each topic's state stands under `''`). */
  async #collectTreeTopics(tree: PartsTree, prefix: readonly string[]): Promise<string[]> {
    const keys = await this.#at(tree, ['tree', ...prefix], 'keys') as string[]
    const out: string[] = []
    if (prefix.length > 0 && keys.includes('')) out.push(prefix.join('/'))
    const subs = keys.filter(k => k !== '')
    if (subs.length > 0) {
      const nested = await Promise.all(subs.map(seg => this.#collectTreeTopics(tree, [...prefix, seg])))
      for (const list of nested) out.push(...list)
    }
    return out
  }

  /**
   * What the state `ref` has at `path`, whose first step is a topic of a batch program: a witness that leads to `root`, the root over all those topics (what stands
   * at `tree`). It loads the parts on the way there and no others, also in the program's own tree. `witness` is null without a `path`.
   */
  async proveTopics(ref: StateRef, path: Path | null, options?: { readonly neighbours?: boolean }): Promise<{ readonly root: Uint8Array; readonly witness: Uint8Array | null; readonly path?: Path }> {
    return this.#proving(ref, async (tree, until) => {
      const root = await until(() => this.#parts.digest(tree, ['tree']))
      if (root === null) throw damaged('it has no topics of batch programs')
      if (path === null) return { root, witness: null }
      const topicName = path.length === 0 ? null : String(path[0])
      const fullPath = topicName === null ? ['tree'] : [...treeTopicPath(topicName), ...path.slice(1)]
      const relPath = topicName === null ? [] : topicPathInTree(topicName, ...path.slice(1))
      const topic = topicName === null ? null : await until(() => this.#parts.digest(tree, treeTopicPath(topicName)))
      const witness = await until(() => this.#parts.proof(tree, 1, fullPath, options), topic === null ? undefined : digest => this.#loadTopic(topicName!, digest))
      return { root, witness, path: relPath }
    })
  }

  /**
   * Branch hash and Merkle proof for `prefix` and everything below it (C2).
   * - With `path === null`: returns the branch's root (`branchRoot`, or null if absent) and a witness proving it inside `domainRoot` (`tree.root`).
   * - With `path = [relTopic, ...sub]` (where `relTopic === ''` is `prefix` itself): returns a witness proving `[...relSegs, '', ...sub]` directly against `branchRoot`.
   */
  async proveBranch(ref: StateRef, prefix: string, path: Path | null, options?: { readonly neighbours?: boolean }): Promise<{ readonly domainRoot: Uint8Array; readonly branchRoot: Uint8Array | null; readonly path: Path; readonly witness: Uint8Array }> {
    return this.#proving(ref, async (tree, until) => {
      const bPath = treeBranchPath(prefix)
      const branchRoot = await until(() => this.#parts.digest(tree, bPath))
      if (path === null) {
        const witness = await until(() => this.#parts.proof(tree, 0, bPath, options))
        if (witness === null) throw damaged(`no proof for branch ${prefix}`)
        return { domainRoot: tree.root, branchRoot, path: bPath, witness }
      }
      if (branchRoot === null) throw damaged(`branch ${prefix} is empty`)
      const relTopic = String(path[0] ?? '')
      const fullTopic = prefix === '' ? relTopic : relTopic === '' ? prefix : `${prefix}/${relTopic}`
      const relPath = topicPathInTree(relTopic, ...path.slice(1))
      const fullPath: Path = [...bPath, ...relPath]
      const topic = await until(() => this.#parts.digest(tree, treeTopicPath(fullTopic)))
      const witness = await until(() => this.#parts.proof(tree, bPath.length, fullPath, options), topic === null ? undefined : digest => this.#loadTopic(fullTopic, digest))
      if (witness === null) throw damaged(`no proof for ${fullTopic} under ${prefix}`)
      return { domainRoot: tree.root, branchRoot, path: relPath, witness }
    })
  }

  /** One witness for what the state `ref` has at each of these paths, which begin at its top: it leads to its root. It loads what it needs, as `proveTopics` does. */
  async prove(ref: StateRef, paths: readonly Path[], options?: { readonly neighbours?: boolean }): Promise<Uint8Array> {
    return this.#proving(ref, async (tree, until) => {
      for (const path of paths) {
        // In the tree of a batch program its own nodes lie below the empty-string marker `''`
        const emptyAt = path[0] === 'tree' ? path.indexOf('', 1) : -1
        const topicName = emptyAt > 1 ? path.slice(1, emptyAt).map(String).join('/') : null
        const topic = topicName === null || path.length <= emptyAt + 1 ? null : await until(() => this.#parts.digest(tree, path.slice(0, emptyAt + 1)))
        await until(() => this.#parts.proof(tree, 0, path, options), topic === null ? undefined : digest => this.#loadTopic(topicName!, digest))
      }
      return until(() => this.#parts.proofOf(tree, paths, options))
    })
  }

  #proving<T>(ref: StateRef, run: (tree: PartsTree, until: <A extends object | null>(look: () => A | NotShown, load?: (digest: Uint8Array) => Promise<void>) => Promise<A>) => Promise<T>): Promise<T> {
    this.#tops.set(ref.root, ref)
    const tree = this.#parts.open(hexToBytes(ref.root))
    return this.#reading(tree, () => run(tree, async (look, load = digest => this.#fetch([digest])) => {
      for (;;) {
        const answer = look()
        if (answer === null || !('found' in answer)) return answer
        await load(answer.digest)
      }
    })).finally(() => { this.#drop(tree) })
  }

  /**
   * Loads a part of a batch program's topic. What it says is only for the program: nobody looks here for content that it names. A fold looks for
   * wrong nodes, not this.
   */
  async #loadTopic(topic: string, digest: Uint8Array): Promise<void> {
    await this.#topics.ready()
    const { hash } = this.#placeOf(digest), [node] = await this.#topicNodes.read([hash], places => this.#nodes.all(places)), part = decodeStateNode(node!)
    if (part === null) throw damaged('not a part of a state')
    try { this.#parts.load(digest, part.bytes) } catch (error) {
      throwHostFault(error)
      throw damaged(`a wrong node of ${topic}`)
    }
    this.#links.set(bytesToHex(digest), { hash, links: part.links })
  }

  /** The state of a batch program's topic in `tree`, whose names are loaded. */
  #treeAt(tree: PartsTree, topic: string): TreeState {
    const root = this.#parts.digest(tree, treeTopicPath(topic))
    if (root === null || 'found' in root) throw damaged(`the tree of ${topic}`)
    return this.#topicNodes.at(root, this.#placeOf(root))
  }

  /** A value of the state `tree`, loaded when somebody asks for it: from the newest state that still holds it, since the parts of older ones may be gone. */
  #page<T>(tree: PartsTree, path: readonly [string, string], held: (rows: DomainRows) => unknown, read: (value: unknown) => T): TopicPage<T> {
    const root = tree.root
    const page: TopicPage<T> = new TopicPage(path[1], async () => {
      if (this.#given.has(page)) return read(this.#given.get(page))
      const from = this.#points.findLast(p => held(p.rows) === page)?.tree
      if (from !== undefined) return this.#reading(from, async () => read(await this.#at(from, path)))
      const opened = this.#parts.open(root)
      return this.#reading(opened, async () => read(await this.#at(opened, path))).finally(() => { this.#drop(opened) })
    })
    return page
  }

  /** The marks of the state `tree`, by the names of the maps they stand in: how many there are makes no difference. */
  async #marksOf(tree: PartsTree): Promise<OnceMarks> {
    const days = await this.#at(tree, ['once'], 'keys') as (number | string)[], root = tree.root
    const maps = (await Promise.all(days.map(async day => (await this.#at(tree, ['once', day], 'keys') as string[]).map(place => `${day}/${place}`)))).flat()
    /** In the newest state that began with these marks and dropped none of them, since the parts of older ones may be gone. */
    const reading = async <T>(look: (tree: PartsTree, isOwn: (name: string) => boolean) => Promise<T>): Promise<T> => {
      const from = this.#points.findLast(p => p.rows.once.sameStart(once) && p.rows.once.hasAll)
      if (from !== undefined) return this.#reading(from.tree, () => look(from.tree, name => from.rows.once.isOwn(name)))
      const opened = this.#parts.open(root)
      return this.#reading(opened, () => look(opened, () => false)).finally(() => { this.#drop(opened) })
    }
    const once: OnceMarks = OnceMarks.of({
      maps,
      find: name => reading(async (tree, isOwn) => {
        const entry = isOwn(name) ? null : await this.#at(tree, ['once', ...markPath(name)], 'whole', null)
        return entry === null ? null : hexOf(entry)
      }),
      all: () => reading(async (tree, isOwn) => (await Promise.all(maps.map(async map => {
        const { 0: day, 1: place } = markPath(`${map}/`), marks = entriesOf(await this.#at(tree, ['once', day, place]))
        return marks.map(([mark, entry]) => [`${map}/${hexOf(mark)}`, hexOf(entry)] as const).filter(([name]) => !isOwn(name))
      }))).flat()),
    })
    return once
  }

  /** Loads what `rows` still lacks and is on this device: it asks nobody else. */
  async loadHere(rows: DomainRows): Promise<void> {
    const tree = this.#point(rows).tree
    await this.#reading(tree, async () => {
      let left = [...rows.states.keys()].flatMap(topic => ([['topic', rows.states.raw(topic)], ['results', rows.results.get(topic)]] as const).flatMap(([at, page]) => page instanceof TopicPage && !page.resident ? [{ page, path: [at, topic] }] : []))
      while (left.length > 0) {
        const wanted = new Map<string, { digest: Uint8Array; hash: string }>(), more: { of: typeof left[number]; names: string[] }[] = [], ready: TopicPage[] = []
        for (const of of left) {
          const answer = this.#parts.whole(tree, of.path)
          if (answer.found === 'value') { this.#given.set(of.page, answer.value); ready.push(of.page) }
          else if (answer.found !== false) more.push({ of, names: answer.digests.map(digest => { const name = bytesToHex(digest); wanted.set(name, { digest, hash: this.#placeOf(digest).hash }); return name }) })
        }
        try { await Promise.all(ready.map(page => page.hydrate())) } finally { for (const page of ready) this.#given.delete(page) }
        const asked = [...wanted], nodes = await this.#nodes.here(asked.map(([, { hash }]) => hash)), lacking = new Set<string>()
        asked.forEach(([name, { digest, hash }], i) => { const node = nodes[i] ?? null
          try { if (node !== null) this.#take(digest, hash, node) } catch (error) { throwHostFault(error); this.#nodes.bad(hash); lacking.add(name) }
          if (node === null) lacking.add(name)
        })
        left = more.filter(({ names }) => !names.some(name => lacking.has(name))).map(({ of }) => of)
      }
    })
  }

  async #reading<T>(tree: PartsTree, run: () => Promise<T>): Promise<T> {
    this.#read.set(tree.id, (this.#read.get(tree.id) ?? 0) + 1)
    try { return await run() } finally {
      const left = this.#read.get(tree.id)! - 1
      if (left > 0) this.#read.set(tree.id, left)
      else {
        this.#read.delete(tree.id)
        if (this.#over.delete(tree)) this.#parts.release(tree)
      }
    }
  }
  #drop(tree: PartsTree): void {
    if (this.#read.has(tree.id)) this.#over.add(tree)
    else this.#parts.release(tree)
  }

  /** What stands at `path`, with the parts loaded that it lacks. `none`: the answer where nothing does, if that is no fault. */
  async #at(tree: PartsTree, path: Path, look: 'whole' | 'keys' = 'whole', none?: null): Promise<unknown> {
    for (;;) {
      const answer = this.#parts[look](tree, path)
      if (answer.found === false && none !== undefined) return none
      if (answer.found === false) throw damaged(`nothing stands at ${path.join('/')}`)
      if (answer.found === 'value') return answer.value
      await this.#fetch(answer.digests)
    }
  }

  async #fetch(digests: readonly Uint8Array[]): Promise<void> {
    for (const digest of digests) {
      const name = bytesToHex(digest)
      if (this.#loading.has(name)) continue
      // What is asked for side by side goes in one request
      this.#request ??= Promise.resolve().then(() => this.#send())
      this.#wanted.push(digest)
      const one = this.#request.finally(() => { this.#loading.delete(name) })
      one.catch(() => undefined)
      this.#loading.set(name, one)
    }
    await Promise.all(digests.map(async d => { await this.#loading.get(bytesToHex(d)) }))
  }

  async #send(): Promise<void> {
    const digests = this.#wanted.splice(0)
    this.#request = null
    const places = digests.map(d => this.#placeOf(d).hash), nodes = await this.#nodes.all(places)
    const bad: number[] = []
    digests.forEach((digest, i) => { try { this.#take(digest, places[i]!, nodes[i]!) } catch (error) { throwHostFault(error); bad.push(i) } })
    if (bad.length === 0) return
    for (const i of bad) this.#nodes.bad(places[i]!)
    const again = await this.#nodes.all(bad.map(i => places[i]!))
    bad.forEach((i, n) => { this.#take(digests[i]!, places[i]!, again[n]!) })
  }

  #placeOf(digest: Uint8Array): StatePart {
    const named = this.#parts.placeOf(digest)
    const part = named === null ? this.#tops.get(bytesToHex(digest)) : this.#links.get(bytesToHex(named.node))?.links[named.at]
    if (part === undefined) throw damaged('a part that nobody named')
    return part
  }

  #take(digest: Uint8Array, hash: string, node: CasNode): void {
    const part = decodeStateNode(node)
    if (part === null) throw damaged('not a part of a state')
    let bytes = part.bytes
    try { if (this.#key !== undefined) bytes = aes256GcmOpenSync(partKey(this.#key, digest, part.content), NONCE, new Uint8Array(), bytes) } catch (error) { throwHostFault(error); throw damaged('a part under another key') }
    bytes = this.#readNames(bytes, part.content)
    this.#parts.load(digest, bytes)
    this.#links.set(bytesToHex(digest), { hash, links: part.links })
  }

  /** The content that the values of a part name: a store keeps it as long as the part. */
  #namesIn(bytes: Uint8Array): readonly string[] { return mayNameContent(bytes) ? contentResourceHashes(valuesIn(bytes, this.#key !== undefined)) : [] }

  /** The part's own bytes, once it is sure that it leads to the content its values name and to nothing else: others keep whatever it leads to. */
  #readNames(bytes: Uint8Array, places: readonly string[]): Uint8Array {
    const count = this.#key === undefined ? 0 : bytes[0]! + 256 * bytes[1]!, own = this.#key === undefined ? bytes : bytes.subarray(2 + count), names = this.#namesIn(own)
    if (this.#key === undefined ? !sameNames(names, places) : names.length !== count) throw damaged('a part that leads to other content than it names')
    if (this.#key === undefined) return own
    // Before a private part's bytes stands how many names there are, and for each, in order, which of the places is its own. Two may have the same one
    const at = names.map((_, i) => places[bytes[2 + i]!] ?? '')
    if (!sameNames([...new Set(at)].sort(), places)) throw damaged('a part that leads to other content than it names')
    const values = valuesIn(own, true), sealed = new Set(sealedContentIds(values))
    if (names.some((name, i) => sealed.has(name) && at[i] !== name)) throw damaged('sealed content lies under its own name')
    this.places.tell(names.map((name, i) => [name, at[i]!]))
    for (const map of contentMaps(values)) { this.places.maps.delete(map); this.places.maps.add(map) }
    while (this.places.maps.size > MAPS) this.places.maps.delete(this.places.maps.values().next().value!)
    return own
  }

  get key(): StateKey | undefined { return this.#key }

  #keep(point: Point): Point {
    this.#points.push(point)
    const opened = this.#opened, stays = opened === null ? undefined : this.#points.findLast(p => opened.follows(p.rows.once))
    for (const old of this.#points.splice(0, this.#points.length - 2)) if (old === stays) this.#points.unshift(old); else this.#drop(old.tree)
    return point
  }

  /** Whether all of `rows` is in memory. */
  static whole(rows: DomainRows): boolean {
    const there = (held: unknown): boolean => !(held instanceof TopicPage) || held.resident
    return rows.once.whole && [...rows.states.keys()].every(topic => there(rows.states.raw(topic)) && there(rows.results.get(topic)))
  }

  /** The point for `rows` and `log`, made from the nearest one there is. Without `log` it is one that says of it what that one does: for whoever asks about the rows alone. */
  #point(rows: DomainRows, log?: LogRows | null): Point {
    let point = this.#points.at(-1)!, near = apart(point.rows, rows, Infinity)
    for (const other of this.#points.slice(0, -1).reverse()) {
      const n = apart(other.rows, rows, near)
      if (n < near) [point, near] = [other, n]
    }
    log = log === undefined ? point.log : log
    const { creates, base, records } = edits(point.rows, rows, point.log, log, this.#key !== undefined, point.hasExport === true)
    if (creates.length === 0 && base.length === 0 && records.length === 0) {
      this.#points = this.#points.filter(p => p !== point)
      return this.#keep({ rows, log, tree: point.tree, hasExport: rows.exports.size > 0 || (point.hasExport === true && rows.exports.size === 0) })
    }
    let tree = point.tree
    for (const step of [creates, base, records]) {
      if (step.length === 0) continue
      const next = this.#parts.with(tree, step)
      if (tree !== point.tree) this.#parts.release(tree)
      if ('found' in next) throw damaged('a part of a state that changed was not loaded')
      tree = next
    }
    // Used last, so it goes last
    this.#points = [...this.#points.filter(p => p !== point), point]
    return this.#keep({ rows, log, tree, hasExport: rows.exports.size > 0 })
  }

  /** The root of `rows`, with what the log goes by there if somebody is to sign it. */
  root(rows: DomainRows, log: LogRows | null = null): Uint8Array { return this.#point(rows, log).tree.root }

  /** The branch root covering `prefix` and every batch topic below it (null if empty), without touching anything outside that branch (C2). */
  branchRoot(rows: DomainRows, prefix: string, log: LogRows | null = null): Uint8Array | null {
    const digest = this.#parts.digest(this.#point(rows, log).tree, treeBranchPath(prefix))
    if (digest !== null && 'found' in digest) throw damaged('a part on the way was not loaded')
    return digest
  }

  /** By topic, one digest over all that a query of it can read of it: state, results, program and last write. Work for what changed since it was asked last. */
  topicRoots(rows: DomainRows): SharedMap<string> {
    const { of, roots: last } = this.#topicRoots, roots = last.copy(), { tree } = this.#point(rows)
    const programs = [...rows.programs.changedSince(of.programs)], names = programs.filter(isTemplate)
    const under = names.length === 0 ? [] : [...rows.states.keys()].filter(topic => !rows.programs.has(topic) && names.some(name => fitsTemplate(topic, name)))
    for (const topic of new Set([...rows.states.changedSince(of.states), ...rows.results.changedSince(of.results), ...programs, ...under, ...rows.own.changedSince(of.own), ...rows.writes.changedSince(of.writes)])) {
      if (!rows.states.has(topic)) { roots.delete(topic); continue }
      // A batch program is bound to the name with the `*`, and its topics have no row of their own
      const own = rows.states.raw(topic) instanceof TopicTree, bound = own && !rows.programs.has(topic) ? boundBy(topic, rows.programs) : topic
      const digests = (own ? [treeTopicPath(topic), ['waiting', topic], ['program', bound], ['write', topic]] : [['topic', topic], ['results', topic], ['program', topic], ['own', topic], ['write', topic]]).map(path => {
        const digest = this.#parts.digest(tree, path)
        if (digest !== null && 'found' in digest) throw damaged('a part on the way was not loaded')
        return digest ?? new Uint8Array(32)
      })
      roots.set(topic, bytesToHex(sha256Sync(concatBytes(...digests))))
    }
    this.#topicRoots = { of: rows, roots }
    return roots.copy()
  }

  /**
   * `rows` as content: where the state lies, and its parts that were not handed out before, those that others name first. The caller keeps them.
   * Throws `ContentPlaceMissing` for a private state.
   */
  save(rows: DomainRows, log: LogRows | null = null): { readonly ref: StateRef; readonly nodes: readonly StateNode[] } {
    const { tree } = this.#point(rows, log), parts = this.#parts.write(tree), root = bytesToHex(tree.root)
    if ('found' in parts) throw damaged('a part of a state that changed was not loaded')
    if (parts.length > 0) this.#batches.push({ root, parts, made: [], rows })
    this.encodeOwed()
    const top = this.#tops.get(root)
    if (top === undefined) throw damaged('the top part was never written')
    const nodes = this.#ready
    this.#ready = []
    return { ref: { root, hash: top.hash, level: top.level, near: top.near, ...(this.#key === undefined ? {} : { epoch: this.#key.epoch }) }, nodes }
  }

  /** Whether parts were handed out by the tree that `save` still owes. */
  get owes(): boolean { return this.#batches.length > 0 || this.#ready.length > 0 }

  /** Makes content nodes of all that `save` owes. Throws `ContentPlaceMissing` for a private state. */
  encodeOwed(): void { for (; this.#batches.length > 0; this.#batches.shift()) this.#encode(this.#batches[0]!) }

  /** Makes content nodes of the parts, as far as is known where their content lies. */
  #encode({ root, parts, made }: Batch): void {
    const lacking = new Set<string>()
    for (const { digest, bytes, links, near } of parts.slice(made.length)) {
      const names = this.#namesIn(bytes), sealed = new Set(this.#key === undefined || names.length === 0 ? [] : sealedContentIds(valuesIn(bytes, true)))
      const lies = names.flatMap(name => {
        const at = this.#key === undefined || sealed.has(name) ? name : this.places.sure(name)
        if (at === undefined) lacking.add(name)
        return at ?? []
      })
      for (const link of links) if ('own' in link) for (const name of this.#topicNodes.lacking(link.digest)) lacking.add(name)
      const content = [...new Set(lies)].sort()
      // Those after it may lack some too, and one answer brings all
      if (lacking.size > 0) continue
      const own = this.#key === undefined ? bytes : concatBytes(Uint8Array.of(names.length & 255, names.length >> 8), Uint8Array.from(lies, at => content.indexOf(at)), bytes)
      const at = links.map((link: PartLink): StatePart => {
        const part = 'made' in link ? made[link.made] : 'node' in link ? this.#links.get(bytesToHex(link.node))?.links[link.at] : this.#saved(link.digest)
        if (part === undefined) throw damaged('a part that nobody named')
        return part
      })
      const node = encodeStateNode({ bytes: this.#key === undefined ? own : aes256GcmSealSync(partKey(this.#key, digest, content), NONCE, new Uint8Array(), own), links: at, content }), { hash } = node.prepared
      // The tree counts no value that lies apart in a topic; whoever loads parts below this one does
      made.push({ hash, level: at.reduce((most, part) => Math.max(most, part.level + 1), 0), near })
      this.#ready.push({ hash, bytes: node.bytes, links: node.links })
      this.#links.set(bytesToHex(digest), { hash, links: at })
    }
    if (lacking.size > 0) throw new ContentPlaceMissing([...lacking])
    this.#tops.set(root, made.at(-1)!)
  }

  /** Where the state of a batch program's topic lies. What of it nobody has yet goes out before the part that names it. */
  #saved(root: Uint8Array): StatePart {
    const { part, nodes } = this.#topicNodes.save(root)
    this.#ready.push(...nodes)
    return part
  }

  /**
   * From here on the caller keeps the parts of the saved states whose top parts are among `tops`, and of others maybe none: those are handed out again when a
   * state needs them. The answer is for when it knows which parts stayed, and forgets where the others were, but not one that was handed out again since.
   */
  onlyKept(tops: readonly string[]): (kept: ReadonlySet<string>) => void {
    const named = new Set(tops)
    this.#parts.keep([...this.#tops].filter(([, top]) => named.has(top.hash)).map(([root]) => hexToBytes(root)))
    const before = [this.#tops, this.#links].map(places => [places, [...places]] as const)
    return kept => {
      for (const [places, had] of before) for (const [digest, part] of had) if (!kept.has(part.hash) && places.get(digest) === part) places.delete(digest)
    }
  }

  close(): void {
    for (const point of this.#points.splice(0)) this.#parts.release(point.tree)
    this.#parts.close()
  }
}

/**
 * The root of a fold's state, made from all of it, so every value has to be there. For comparing two; a session's own tree follows its fold. A private domain's
 * is one that nobody signs: it is under no key of the domain.
 */
export function stateRootOf(fold: { readonly label: string; rows(): DomainRows }): string {
  const tree = new DomainTree(fold.label === 'public' ? undefined : stateKeyOf(new Uint8Array(32), 0, '', ''))
  try { return bytesToHex(tree.root(fold.rows())) } finally { tree.close() }
}
