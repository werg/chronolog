/**
 * A log of a few devices with the program `groups` as it is built, in which groups are drawn by the seeds of the log's own members. Those are of `member-draw.ts`, they stand in the registers of an authority whose root a signer signed, and each
 * entry shows them as docs/SHOWN.md says. The 20 who validate are made up: only their places in the registers are changed, as `present` entries would.
 */
import { readFileSync } from 'node:fs'
import { bytesToHex, type CborValue, concatBytes, decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import type { createInProcessSandbox } from '@chronolog/materializer'
import { authorityRoot, batchConfig, buildLogGenesis, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { expect } from 'vitest'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'
import { AuthorityRegisters } from '../../peer-session/src/authority-registers.js'
import { saidBy } from '../../peer-session/src/checkpoint-state-fixture.js'
import { give } from '../../peer-session/src/entries.fixture.js'
import type { LogCheckpointBase } from '../../peer-session/src/log-session-checkpoint-format.js'
import { afterPresence, afterStanding, askedAt, ownNumber, presenceOf, type PresentVoters, type Validators } from '../../peer-session/src/member-draw.js'
import { VOTING_PERIODS } from '../../peer-session/src/periods.js'
import { preloadStateTree } from '../../state-tree/src/index.js'

const PROGRAM = new Uint8Array(readFileSync(new URL('../../derivations/wasm/groups.wasm', import.meta.url)))
export const HOUR = VOTING_PERIODS.periodMs
const START = 500_000 * HOUR, MARGIN = 10 * 60_000
/** Those who stand can be there for this hour first. */
export const FIRST = START + 5 * HOUR
const LIMITS = { maxBytes: 1 << 20, maxDepth: 16, maxArrayItems: 10_000, maxMapItems: 1_000, maxTextBytes: 1 << 16, maxBlobBytes: 1 << 20 }
const encode = encodeCanonicalCbor, decode = (bytes: Uint8Array) => decodeCanonicalCbor(bytes, LIMITS)
export const big = (n: number): bigint => BigInt(n)

const before = (number: Uint8Array): Uint8Array => sha256Sync(concatBytes(utf8('chronolog/groups/chain\0'), number))
/** The number of the person with this number in the log, for so many hours after the one before `FIRST`. */
export const numberOf = (person: number, hours: number): Uint8Array => { let at: Uint8Array = new Uint8Array(32).fill(person); for (let n = hours; n < 20; n++) at = before(at); return at }

/** What those who validate have drawn for each hour, up to `last`. */
function drawnUntil(logId: string, last: number): ReadonlyMap<number, Validators> {
  const people = Array.from({ length: 20 }, (_, i) => ({ key: bytesToHex(sha256Sync(utf8(`validator ${i}`))) as Parameters<typeof afterStanding>[1], secret: new Uint8Array(32).fill(i + 1) }))
  const now: PresentVoters = { from: 0, seed: '0'.repeat(64), groups: [[people[0]!.key]], liars: 0 }, number = (secret: Uint8Array, from: number) => ownNumber(secret, logId, START, from, HOUR)
  const worked = (after: Validators | string): Validators => { if (typeof after === 'string') throw new Error(after); return after }
  let at: Validators = { standing: new Map(), draw: null, voters: [] }
  people.forEach(({ key, secret }, i) => { at = worked(afterStanding(at, key, `person ${i}`, { from: START, number: number(secret, START) }, START, HOUR)) })
  const all = new Map<number, Validators>()
  for (let from = START; from < last; from += HOUR) {
    const numbers = new Map(people.map(({ key, secret }) => [key as string, number(secret, from)]))
    at = worked(afterPresence(at, now, presenceOf(askedAt(at, now, from, HOUR), numbers, HOUR), () => true, { oneLiarIn: 4, groups: 1, periodMs: HOUR }))
    all.set(from + HOUR, at)
  }
  return all
}

/** Ann made the log, and everybody else in it is one of `seats`. */
export async function openDrawnLog<Who extends string>(seats: readonly Who[], sandbox: ReturnType<typeof createInProcessSandbox>) {
  type Anybody = Who | 'ann'
  const PEOPLE: readonly Anybody[] = ['ann', ...seats]
  await preloadStateTree()
  const store = new ContentAddressedStore({ store: new MemoryBytesStore() }), people = new Map(PEOPLE.map(who => [who, createLogIdentity()])), of = (who: Anybody) => people.get(who)!
  let t = START
  const { genesis, entries } = buildLogGenesis({
    creator: of('ann'), creatorAccountId: 'ann', createdAtMs: t, finality: 'none', settings: { '/': { limits: { fuel: 10_000_000 } } },
    initialAuthority: seats.flatMap(who => [...admitAs(of(who).publicKeyHex, 'writer', who)]),
  })
  const sessions = new Map<Anybody, LogSession>()
  for (const who of PEOPLE) {
    const s = await LogSession.open({ logId: genesis.logId, genesis, identity: of(who), modules: { cas: store, sandbox }, now: () => t, store: new MemoryBytesStore() })
    await give(s, 'authority', entries)
    sessions.set(who, s)
  }
  const ann = sessions.get('ann')!, others = seats.map(who => sessions.get(who)!)
  t += 1
  const config = batchConfig(encode([big(HOUR), big(HOUR), [], [2n, false, 5n, new Uint8Array(16).fill(0xff)], big(MARGIN)]))
  expect(await ann.bindTopic({ topic: 'groups', module: `cas:sha256-${await store.put(PROGRAM, [], 'public')}`, interpreter: 'batch', config, initialState: await putGenesis(store, encode(new Map())) })).toMatchObject({ ok: true })
  for (const s of others) await reconcilePeerSessions(ann, s)
  const drawn = drawnUntil(genesis.logId, FIRST)

  type Shown = Awaited<ReturnType<LogSession['showRows']>>
  const log = {
    drawn,
    id: (who: Anybody): Uint8Array => new Uint8Array(hexToBytes(of(who).id)),
    /** What the log calls a file. */
    put: async (bytes: Uint8Array): Promise<string> => (await putBlobDag(store, bytes, 'public')).hash,
    async file(ref: CborValue): Promise<Uint8Array> {
      const bytes = await readBlobDag(store, parseCasRef(ref as string), 'public')
      if (bytes === null) throw new Error('the log lacks a file')
      return bytes
    },
    /** Rows of the authority as it is now, with what was drawn for the hour from `from` on. `by`: whoever says so. */
    async shows(paths: readonly (readonly string[])[], from: number | null = null, by: Anybody = 'ann'): Promise<Shown> {
      const now = ann.authority!.latest().registers, registers = from === null ? now : AuthorityRegisters.fromRecord({ ...now.toRecord(), validators: drawn.get(from)! })
      const base = { logId: genesis.logId, domain: 'authority', throughMs: t, before: [], cut: { throughMs: t, authorityMs: t }, stateRoot: authorityRoot(registers) } as unknown as LogCheckpointBase
      return ann.showRows(await saidBy(of(by), base), { registers }, paths.map(path => ({ path: ['registers', ...path], taker: null })), { self: true })
    },
    draw: (from: number, by?: Anybody): Promise<Shown> => log.shows(['from', 'seed', 'made'].map(part => ['v/validators', 'draw', part]), from, by),
    account: (who: Anybody): Promise<Shown> => log.shows([[`m/accounts/${of(who).id}`]]),
    /** What becomes of an entry, which all devices say alike. `at`: not before then. */
    async post(who: Anybody, entry: CborValue, { at = 0, content = [], shown }: { readonly at?: number; readonly content?: readonly string[]; readonly shown?: () => Promise<Shown> } = {}): Promise<string> {
      t = Math.max(t + 1, at)
      const s = sessions.get(who)!, { factId } = await s.authorCommand({ topic: 'groups', command: 'entry', input: encode(entry), content, ...(shown === undefined ? {} : { shown: await shown() }) })
      if (s !== ann) await reconcilePeerSessions(ann, s)
      for (const other of others) if (other !== s) await reconcilePeerSessions(ann, other)
      const said = [...sessions.values()].map(s => { const { outcome, reason } = s.provisionalCommands('/').find(c => c.factId === factId)!.parts[0]!; return reason ?? outcome ?? 'undecided' })
      expect(new Set(said).size).toBe(1)
      return said[0]!
    },
    async read(who: Anybody, table: string, ...keys: readonly Uint8Array[]): Promise<CborValue> {
      const bytes = await sessions.get(who)!.query('groups', { name: 'groups/read/1', ask: encode([table, ...keys]) }) as Uint8Array
      return bytes.length === 0 ? null : decode(bytes)
    },
  }
  return log
}
