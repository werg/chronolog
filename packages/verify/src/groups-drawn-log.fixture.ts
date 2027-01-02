/**
 * A log of a few devices with the program `groups` as it is built, in which groups are drawn by the seeds of the log's own members. Those are of `member-draw.ts`, they stand in the registers of an authority whose root a signer signed, and each
 * entry shows them as docs/SHOWN.md says. The 20 who validate are made up: only their places in the registers are changed, as `present` entries would.
 *
 * With `hidden` nobody in the log has a session: whoever writes has a key that the log never heard of, and a real proof of one of its people (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.7).
 */
import { readFileSync } from 'node:fs'
import { encodeUnnamed, NO_END } from '@chronolog/authority/seats'
import { bytesToHex, type CborValue, concatBytes, decodeCanonicalCbor, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import type { createInProcessSandbox } from '@chronolog/materializer'
import { authorityRoot, batchConfig, buildLogGenesis, createLogIdentity, type LogPrincipalIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { expect } from 'vitest'
import type { SeatClaim } from '../../derivations/src/split/index.js'
import { admitAs, secretOf } from '../../peer-session/src/authority-page.fixture.js'
import { AuthorityRegisters } from '../../peer-session/src/authority-registers.js'
import { AuthorityTree } from '../../peer-session/src/authority-tree.js'
import { saidBy } from '../../peer-session/src/checkpoint-state-fixture.js'
import { give } from '../../peer-session/src/entries.fixture.js'
import type { LogCheckpointBase } from '../../peer-session/src/log-session-checkpoint-format.js'
import { afterPresence, afterStanding, askedAt, ownNumber, presenceOf, type PresentVoters, type Validators } from '../../peer-session/src/member-draw.js'
import { VOTING_PERIODS } from '../../peer-session/src/periods.js'
import { preloadStateTree } from '../../state-tree/src/index.js'
import { encodeSeatStatement, extractSeatsListWitness, proveSeat } from '../../zk-seat/src/index.js'

const PROGRAM = new Uint8Array(readFileSync(new URL('../../derivations/wasm/groups.wasm', import.meta.url)))
export const HOUR = VOTING_PERIODS.periodMs
export const START = 500_000 * HOUR
const MARGIN = 10 * 60_000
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

/** Ann made the log. `seats` have a session in it, and `members` are in it beside her: with `hidden` they are people who wrote nothing but their secrets, two weeks before. */
export async function openDrawnLog<Who extends string, Member extends string = Who>(seats: readonly Who[], sandbox: ReturnType<typeof createInProcessSandbox>, { hidden, offers = [] }: { readonly hidden?: { readonly members: readonly Member[] }; readonly offers?: readonly (readonly [colluders: number, dropouts: number, redos: number])[] } = {}) {
  type Anybody = Who | 'ann'
  const PEOPLE: readonly Anybody[] = ['ann', ...seats]
  await preloadStateTree()
  const store = new ContentAddressedStore({ store: new MemoryBytesStore() }), people = new Map(PEOPLE.map(who => [who, createLogIdentity()])), of = (who: Anybody) => people.get(who)!
  const members = new Map<string, LogPrincipalIdentity>(hidden === undefined ? seats.map(who => [who, of(who)]) : hidden.members.map(who => [who, createLogIdentity()]))
  let t = hidden === undefined ? START : START - 14 * 24 * HOUR
  const { genesis, entries } = buildLogGenesis({
    creator: of('ann'), creatorAccountId: 'ann', createdAtMs: t, finality: 'none', settings: { '/': { limits: { fuel: 10_000_000 } } },
    initialAuthority: [...members].flatMap(([who, key]) => admitAs(key.publicKeyHex, 'writer', who)),
  })
  const sessions = new Map<Anybody, LogSession>()
  for (const who of PEOPLE) {
    const s = await LogSession.open({ logId: genesis.logId, genesis, identity: of(who), modules: { cas: store, sandbox }, now: () => t, store: new MemoryBytesStore() })
    await give(s, 'authority', entries)
    sessions.set(who, s)
  }
  const ann = sessions.get('ann')!, others = seats.map(who => sessions.get(who)!)
  const secrets = new Map<string, { readonly changing: number; readonly lasting: Uint8Array }>()
  /** Somebody's secrets for this log, of which it hears the digests. */
  async function keepsSecrets(who: string, key: LogPrincipalIdentity): Promise<void> {
    const changing = secrets.size + 1, lasting = new Uint8Array(32).fill(100 + changing)
    secrets.set(who, { changing, lasting })
    t += 1
    expect(await ann.submitAuthorityAs(key, [secretOf(changing, lasting)])).toMatchObject({ ok: true })
  }
  if (hidden !== undefined) for (const [who, key] of members) await keepsSecrets(who, key)
  t = Math.max(t, START) + 1
  const config = batchConfig(encode([big(HOUR), big(HOUR), [], [2n, false, 5n, new Uint8Array(16).fill(0xff)], big(MARGIN), hidden !== undefined, offers.map(offer => offer.map(big))]))
  expect(await ann.bindTopic({ topic: 'groups', module: `cas:sha256-${await store.put(PROGRAM, [], 'public')}`, interpreter: 'batch', config, initialState: await putGenesis(store, encode(new Map())) })).toMatchObject({ ok: true })
  for (const s of others) await reconcilePeerSessions(ann, s)
  const drawn = drawnUntil(genesis.logId, FIRST)

  type Shown = Awaited<ReturnType<LogSession['showRows']>>
  /** What enough of the log's signers say of these registers now. */
  const said = (registers: AuthorityRegisters, by: Anybody) => saidBy(of(by), { logId: genesis.logId, domain: 'authority', throughMs: t, before: [], cut: { throughMs: t, authorityMs: t }, stateRoot: authorityRoot(registers) } as unknown as LogCheckpointBase)
  const log = {
    drawn,
    /** Where the program runs, as a proof names it. */
    place: { log: new Uint8Array(hexToBytes(genesis.logId)), domain: '/' },
    now: (): number => t,
    /** All that says who somebody is: their device, their account and its hash, and what stands in their seat. */
    tellsOf(who: Member): readonly Uint8Array[] {
      const key = members.get(who)!
      return [hexToBytes(key.id), key.publicKey, utf8(`acct:${who}`), sha256Sync(utf8(`acct:${who}`)), sha256Sync(utf8(who)), ann.authority!.latest().registers.seats.get(`acct:${who}`)!.who]
    },
    /** All entries of the domain as they stand in the log. */
    entries: (): readonly Uint8Array[] => ann.heldEntries('/')!.map(e => e.entry),
    /** Somebody new, with an account and their secrets. */
    async comes(who: string): Promise<void> {
      const key = createLogIdentity()
      t += 1
      expect(await ann.submitAuthority(admitAs(key.publicKeyHex, 'writer', who))).toMatchObject({ ok: true })
      members.set(who, key)
      await keepsSecrets(who, key)
    },
    /** The proof that `who` makes of `claim`, and the newest state of the log that it is about. */
    async proves(who: string, claim: SeatClaim): Promise<Shown> {
      const { registers } = ann.authority!.latest(), seat = registers.seats.get(`acct:${who}`)!, { changing, lasting } = secrets.get(who)!
      let [cohorts, ending, end] = [0n, 0n, 0]
      for (const [number, until] of seat.cohorts) {
        // A cohort with a number of less than 64 has that bit, and there are no others here
        if (until === NO_END) cohorts |= 1n << BigInt(number)
        else { ending |= 1n << BigInt(number); end = end === 0 ? until : Math.min(end, until) }
      }
      const authority = AuthorityTree.of(registers), listWitness = extractSeatsListWitness(authority.tree.prove(['seats', seat.seat]), seat.seat)
      authority.release()
      const proof = await proveSeat({ ...claim, seat: seat.seat, unnamed: encodeUnnamed({ who: seat.who, cohorts, ending, end, secretSince: seat.secretSince, memberSince: seat.since }), listWitness, changingSecret: new Uint8Array(32).fill(changing), lastingSecret: lasting })
      const path = ['seats'], { rows: [open], keys } = await ann.showRows(await said(registers, 'ann'), { registers }, [{ path, taker: null }], { self: true })
      return { rows: [{ ...open!, proof: ['zk', 'zk-shown', encodeSeatStatement(proof), proof.proof, path, open!.proof as Uint8Array, null] }], keys }
    },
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
      return ann.showRows(await said(registers, by), { registers }, paths.map(path => ({ path: ['registers', ...path], taker: null })), { self: true })
    },
    draw: (from: number, by?: Anybody): Promise<Shown> => log.shows(['from', 'seed', 'made'].map(part => ['v/validators', 'draw', part]), from, by),
    account: (who: Anybody): Promise<Shown> => log.shows([[`m/accounts/${of(who).id}`]]),
    /** What becomes of an entry, which all devices say alike. `at`: not before then. */
    async post(who: Anybody, entry: CborValue, { at = 0, content = [], shown }: { readonly at?: number; readonly content?: readonly string[]; readonly shown?: () => Promise<Shown> } = {}): Promise<string> {
      t = Math.max(t + 1, at)
      const s = sessions.get(who)!, { factId } = await s.authorCommand({ topic: 'groups', command: 'entry', input: encode(entry), content, ...(shown === undefined ? {} : { shown: await shown() }) })
      if (s !== ann) await reconcilePeerSessions(ann, s)
      for (const other of others) if (other !== s) await reconcilePeerSessions(ann, other)
      const came = [...sessions.values()].flatMap(s => s.provisionalCommands('/').filter(c => c.factId === factId).map(({ parts: [part] }) => part!.reason ?? part!.outcome ?? 'undecided'))
      expect(new Set(came).size).toBe(1)
      // What a key that the log doesn't know writes in vain goes to nobody
      if (hidden === undefined || who === 'ann' || came[0] === 'accepted') expect(came).toHaveLength(sessions.size)
      return came[0]!
    },
    /** As a device reads it. */
    config: (who: Anybody): Promise<Uint8Array> => sessions.get(who)!.query('groups', { name: 'groups/config/1', ask: encode(null) }) as Promise<Uint8Array>,
    async read(who: Anybody, table: string, ...keys: readonly Uint8Array[]): Promise<CborValue> {
      const bytes = await sessions.get(who)!.query('groups', { name: 'groups/read/1', ask: encode([table, ...keys]) }) as Uint8Array
      return bytes.length === 0 ? null : decode(bytes)
    },
  }
  return log
}
