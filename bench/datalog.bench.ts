/**
 * What the rules cost: the log's rights, and tables that a topic derives (docs/DERIVED_TABLES.md). Ends within a minute.
 *
 *   npx tsx bench/datalog.bench.ts [rights|tables]
 */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { checkTables, DerivedTables, IncrementalDatalogViews, STANDARD_AUTHORITY_RULES, vInt, vString, type DatalogTuple } from '@chronolog/datalog'
import { TopicState } from '@chronolog/kernel'
// First: the package's own entry can't be the first module of a run, since domain-records and authority-relations import each other
import '../packages/peer-session/src/datalog-authority.js'
import {
  admitAs, AuthorityRegisters, applyAuthorityEntry, authorityRoot, createAuthorityEntry, createLogIdentity, evaluationOf, genesisSigners, PAGE, replayAuthority, SIGNED_IN,
  QUICKJS_INTERPRETER_REF, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES_REF, type AuthorityAssertion, type AuthorityGenesis,
} from '@chronolog/peer-session'

const hash = (text: string): string => bytesToHex(sha256Sync(utf8(text)))
const row = (...columns: (string | number)[]): DatalogTuple => columns.map(c => typeof c === 'string' ? vString(c) : vInt(c))
const median = (ms: readonly number[]): number => [...ms].sort((a, b) => a - b)[ms.length >> 1]!
const timed = (run: () => void): number => { const from = performance.now(); run(); return performance.now() - from }
const say = (what: string, figures: Record<string, unknown>): void => console.log(JSON.stringify({ what, ...figures }, (_, v: unknown) => typeof v === 'number' ? Math.round(v * 1000) / 1000 : v))

/** A log whose people get in, and whose groups and roles change: the whole fold, signatures included, and the root it comes to. */
function rightsOfALog(): void {
  // The same entries in every run, so the root says whether a change of the engine changed what it comes to
  let drawn = 0
  Object.defineProperty(globalThis.crypto, 'getRandomValues', { value: <T extends ArrayBufferView>(into: T): T => {
    const bytes = new Uint8Array(into.buffer, into.byteOffset, into.byteLength)
    for (let at = 0; at < bytes.length; at += 32) bytes.set(sha256Sync(utf8(`drawn ${drawn++}`)).subarray(0, bytes.length - at), at)
    return into
  } })
  const owner = createLogIdentity({ signingSeed: sha256Sync(utf8('bench owner')), wrapSeed: new Uint8Array(64).fill(7) }), logId = hash('bench rights')
  const genesis: AuthorityGenesis = {
    logId, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'acct:owner', authorityRules: STANDARD_AUTHORITY_RULES_REF, roles: STANDARD_ROLES_REF, interpreter: QUICKJS_INTERPRETER_REF,
    grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }], trustedIssuers: [], maxAttestationSkewMs: 300_000,
  }
  const device = (i: number): string => Array.from({ length: 61 }, (_, k) => hash(`device ${i} ${k}`)).join('')
  const roles = ['admin', 'writer', 'reader'], history: { entry: ReturnType<typeof createAuthorityEntry>['said']; timeMs: number }[] = []
  const refused: Record<string, number> = {}
  let regs = AuthorityRegisters.initial(genesis)
  for (let i = 0; i < 600; i++) {
    const group = `grp:g${i % 40}`, role = roles[i % 3]!, target = `topic:t${i % 60}`
    const assertions: AuthorityAssertion[] = i % 4 === 0 ? admitAs(device(i), role)
      : i % 4 === 1 ? [{ relation: 'grant', subject: group, role, target }]
      : i % 4 === 2 ? [{ relation: 'group_member', group: `grp:g${i % 40}`, member: `grp:g${(i % 40) + 40}` }]
      : [{ relation: 'revoke_grant', subject: `grp:g${(i - 2) % 40}`, role: roles[(i - 2) % 3]!, target: `topic:t${(i - 2) % 60}` }]
    const entry = createAuthorityEntry({ logId, author: owner, authorTimeMs: 1_000 + i, assertions }).said
    const res = applyAuthorityEntry(genesis, regs, evaluationOf(genesis, regs), entry, 1_000 + i)
    if (res.ok) regs = res.registers
    else refused[res.code] = (refused[res.code] ?? 0) + 1
    history.push({ entry, timeMs: 1_000 + i })
  }
  let replayed = replayAuthority(genesis, history)
  const ms = Array.from({ length: 7 }, () => timed(() => { replayed = replayAuthority(genesis, history) }))
  const derived = hash(JSON.stringify(['subject_cap', 'group_closure'].map(r => replayed.evaluation.query(r).map(t => t.map(v => String((v as { value: unknown }).value))))))
  say('rights: a fold of 600 entries', { medianMs: median(ms), leastMs: Math.min(...ms), refused, root: authorityRoot(replayed.registers), derived, asFolded: authorityRoot(regs) === authorityRoot(replayed.registers) })
}

/** The standard rules alone, over many groups: one right more and less, and one group put below another. */
function rightsRules(): void {
  const caps = ['read', 'write', 'introduce', 'admit', 'bind', 'govern'], groups = 2_000
  const facts = {
    grant: Array.from({ length: 10_000 }, (_, i) => row(`grp:${i % groups}`, `role${i % 5}`, `topic:t${i}`, 9_007_199_254_740_991)),
    role_cap: Array.from({ length: 5 }, (_, r) => caps.slice(0, r + 2).map(c => row(`role${r}`, c))).flat(),
    group_member: Array.from({ length: groups - 1 }, (_, i) => row(`grp:${i >> 1}`, `grp:${i + 1}`, 9_007_199_254_740_991)),
  }
  const engine = new IncrementalDatalogViews(STANDARD_AUTHORITY_RULES, {})
  const first = timed(() => { engine.syncBaseFactsSync(facts, {}) })
  const change = (relation: string, tuple: DatalogTuple): number => median(Array.from({ length: 101 }, (_, i) => timed(() => {
    engine.applyDeltaSync(i % 2 === 0 ? { inserts: { [relation]: [tuple] } } : { retractions: { [relation]: [tuple] } }, {})
  })))
  say('rights: the rules alone, 10,000 grants to 2,000 nested groups', {
    firstMs: first, grantMs: change('grant', row('grp:7', 'role4', 'topic:new', 5)), nestMs: change('group_member', row('grp:1000', 'grp:new', 5)),
    lookupMs: median(Array.from({ length: 1001 }, (_, i) => timed(() => { engine.liveLookup('subject_cap', 4, [0, 1, 2], row(`grp:${i}`, 'read', `topic:t${i}`)) }))),
  })
}

/** Processes, each a topic of its own with its parent, and all that are below each: ten to a parent, or in chains of `chain` below the first. */
function tablesOfProcesses(count: number, chain?: number): void {
  const parentOf = (i: number): number | null => i === 0 ? null : chain === undefined ? Math.floor((i - 1) / 10) : i % chain === 0 ? 0 : i - 1
  const checked = { ...checkTables('/', {
    rules: `
      relation proc(pid, parent, owner) base;
      relation below(pid, top) derived;
      relation owned(owner, pid) derived;
      below(P, Q) :- proc(P, Q, _), Q != null.
      below(P, R) :- below(Q, R), proc(P, Q, _).
      owned(O, P) :- proc(P, _, O).`,
    from: { proc: { topic: 'procs/*', columns: ['$topic', 'parent', 'owner'] } },
  }), maxRows: 1_000_000 } // ten times what a topic may declare
  const pid = (i: number): string => `procs/${i}`
  const topic = (i: number, parent = parentOf(i)): unknown => ({ parent: parent === null ? null : pid(parent), owner: `acct:${i % 100}`, status: 'running' })
  const states = new TopicState()
  for (let i = 0; i < count; i++) states.set(pid(i), topic(i))
  globalThis.gc?.()
  const heap = process.memoryUsage().heapUsed, tables = new DerivedTables(checked, new TopicState())
  let rows = 0
  const firstMs = timed(() => { rows = tables.moveTo(states) })
  globalThis.gc?.()
  const heapMB = (process.memoryUsage().heapUsed - heap) / 2 ** 20
  /** One process under another parent, and back, again and again: what the way costs, and the rows that change. */
  const moved = (i: number, parent: number): { readonly ms: number; readonly rows: number } => {
    const there = states.snapshot()
    there.set(pid(i), topic(i, parent))
    let changed = 0
    const ms = median(Array.from({ length: 41 }, (_, k) => timed(() => { changed = tables.moveTo(k % 2 === 0 ? there : states) })))
    tables.moveTo(states)
    return { ms, rows: changed }
  }
  const other = states.snapshot()
  other.set(pid(count - 1), { ...topic(count - 1) as object, status: 'exited' })
  const inner = chain === undefined ? 11 : 1 + Math.floor(chain / 2), read = tables.read('below', { top: pid(inner) })
  const lookups = (run: (i: number) => void): number => timed(() => { for (let i = 0; i < 1_000; i++) run(i) }) / 1_000
  say(`tables: ${count} processes, ${chain === undefined ? 'ten to a parent' : `chains of ${chain}`}`, {
    rows, firstMs, heapMB, newLeafMs: median(Array.from({ length: 41 }, (_, k) => { const more = states.snapshot(); if (k % 2 === 0) more.set('procs/new', topic(1, 1)); return timed(() => { tables.moveTo(more) }) })),
    leafMoved: moved(count - 1, 1), innerMoved: moved(inner, 2), fieldNoRuleReadsMs: median(Array.from({ length: 41 }, (_, k) => timed(() => { tables.moveTo(k % 2 === 0 ? other : states) }))),
    descendants: read.rows.length, lookupMs: lookups(i => { tables.objects(tables.read('below', { pid: pid(i) })) }), descendantsMs: lookups(() => { tables.objects(tables.read('below', { top: pid(inner) })) }),
    stillSameMs: lookups(() => { tables.same(read) }),
  })
}

const which = process.argv[2]
if (which !== 'tables') { rightsOfALog(); rightsRules() }
if (which !== 'rights') for (const [count, chain] of [[10_000], [10_000, 50], [100_000], [100_000, 15]] as const) tablesOfProcesses(count, chain)
