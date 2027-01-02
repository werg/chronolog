/**
 * Layer 3: the page log's words and request identity.
 *
 * 1. One answer for each word. Every member's role (the standard roles: owner, admin, courier, writer,
 *    reader, and a stranger) gives the same answer to every word along each path: the reference table
 *    below, the view's `can` and `words` (what `LogApplicationSession.can` reads), a program's `ctx.can`
 *    and SQL `chronolog_can()`. What is no word of the log (the name of a role, `agent`, `guardian`,
 *    anything else) is a program error on both program paths, never a silent no.
 * 2. Idempotent retries. For random pushes to `chronolog/source` under a small pool of command
 *    ids, each signed anew (new time and nonce, so a new write): once a command id's push was
 *    accepted, every later write with that id is accepted and leaves the repository unchanged, its
 *    request record keeps the first outcome. `tx.operationId` is the same for every write of one command id, `tx.opId` only for
 *    the same push under the same id, and `ctx.effectId` is the one its entry gives, computed here from the entry's id.
 */
import { createInProcessSandbox } from '@chronolog/materializer'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { effectId } from '@chronolog/kernel'
import { seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '@chronolog/records'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from '@chronolog/peer-session'
import type { LogPrincipalIdentity } from '@chronolog/peer-session'
import { createSqliteCasDriver } from 'chronolog-db'

/** Written out here and not taken from the code: what each standard role may do (docs/AUTHORITY_MODEL.md §2.4). */
type Role = 'owner' | 'admin' | 'courier' | 'writer' | 'reader'
const WORDS = ['read', 'write', 'introduce', 'admit', 'courier', 'bind', 'govern', 'seal', 'anchor', 'decide', 'moderate'] as const
const HOLDS: Readonly<Record<Role | 'stranger', readonly string[]>> = {
  owner: WORDS,
  admin: ['read', 'write', 'introduce', 'admit', 'courier', 'bind', 'anchor', 'decide', 'moderate'],
  // It carries keys and reads, and doesn't write
  courier: ['read', 'courier'],
  writer: ['read', 'write', 'introduce', 'decide'],
  reader: ['read'],
  stranger: [],
}
const DECLARED = 'escrow.arbiter'
/** One command's word goes with `write`. */
const COMMANDS = ['do:note', 'do:applyFrom'] as const
const NO_WORDS = ['escrow.arbitre', 'owner', 'admin', 'writer', 'agent', 'confirmed', 'deliver', 'guardian', 'moderate!', 'writ', 'do:', 'do:1', '']

const PROBE = `
import { openDb } from 'chronolog:sqlite';
const unknown = e => /capability:unknown/.test(String(e && e.message || e)) ? 'unknown' : 'error:' + String(e && e.message || e);
export default {
  reduce(state, tx, ctx) {
    const s = Array.isArray(state) ? state : [];
    return { ok: true, state: [...s, { operationId: tx.operationId, opId: tx.opId, factId: tx.factId, effect: ctx.effectId('slot') }] };
  },
  query(state, input, ctx) {
    if (input.kind === 'log') return state;
    let can, sql;
    try { can = ctx.can(input.word, { who: input.who }); } catch (e) { can = unknown(e); }
    const db = openDb(null);
    try { sql = db.query('SELECT chronolog_can(?, ?)', [input.word, input.who]).rows[0][0] === 1; } catch (e) { sql = unknown(e); } finally { db.close(); }
    return { can, sql };
  },
};`

async function pageLog(roles: readonly Role[]) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner })
  const members: [Role, LogPrincipalIdentity][] = [['owner', owner]]
  for (const role of roles) {
    const who = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: who.id, role })
    members.push([role, who])
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = new LogSession({ logId: genesis.logId, identity: owner, host, genesis,
    modules: { cas, sandbox: createInProcessSandbox({ sqliteDriver: await createSqliteCasDriver() }) } })
  await session.bootFromHost()
  const imports = await seedStandardModules(cas)
  expect((await session.bindTopic({ topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports })).ok).toBe(true)
  const probe = `cas:sha256-${await cas.put(utf8(PROBE), [], 'public')}`
  expect((await session.bindTopic({ topic: 'probe', module: probe, initialState: [] })).ok).toBe(true)
  await session.syncWithHost()
  return { session, members, imports, genesis }
}

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64')
const hex64 = (n: number): string => n.toString(16).padStart(64, '0')
/** A linear chain of Git commits with push items naming fake trees. */
const CHAIN = (() => {
  const out: { sha: string; item: Record<string, unknown> }[] = []
  for (let i = 0; i < 4; i++) {
    const who = { name: 'Dev', email: 'dev@example.com', timestampSec: 1_700_000_000 + i, tzOffset: '+0000' }
    const raw = encodeGitCommitPayload({ treeSha: sha1Hex(utf8(`tree:${i}`)), parents: i === 0 ? [] : [out[i - 1]!.sha], author: who, committer: who, message: `c${i}\n` })
    const sha = sha1Hex(new Uint8Array([...utf8(`commit ${raw.byteLength}\0`), ...raw]))
    out.push({ sha, item: { sha, raw: b64(raw), files: 1, bytes: 10, treeRef: `cas:sha256-${hex64(i + 1)}` } })
  }
  return out
})()

describe('page-log request identity and words (Layer 3)', () => {
  it('every role answers every word alike on the reference table, the view, ctx.can and chronolog_can', async () => {
    const { session, members } = await pageLog(['admin', 'courier', 'writer', 'reader'])
    const people: [Role | 'stranger', string][] = [...members.map(([role, who]) => [role, who.id] as [Role, string]), ['stranger', createLogIdentity().id]]
    // One that a role of the log has is asked and answered like the standard words. The owner has all there are
    expect(await session.submitAuthority([{ relation: 'words', at: '/', name: 'courier', may: [...HOLDS.courier, DECLARED].sort() }])).toMatchObject({ ok: true })
    const holds = (role: Role | 'stranger') => role === 'owner' || role === 'courier' ? [...HOLDS[role], DECLARED] : HOLDS[role]
    const { can, words } = session.authority!.whoMay(Number.MAX_SAFE_INTEGER)
    await fc.assert(fc.asyncProperty(
      fc.constantFrom(...people),
      fc.oneof(fc.constantFrom(...WORDS, ...COMMANDS, DECLARED, ...NO_WORDS), fc.string({ maxLength: 12 }).filter(word => !(WORDS as readonly string[]).includes(word) && !word.startsWith('do:'))),
      async ([role, who], word) => {
        const isCommand = (COMMANDS as readonly string[]).includes(word), known = isCommand || word === DECLARED || (WORDS as readonly string[]).includes(word)
        const expected = known ? holds(role).includes(isCommand ? 'write' : word) : 'unknown'
        expect(await session.query('probe', { word, who }), `${role} ${word}`).toEqual({ can: expected, sql: expected })
        expect(can(who, word, 'topic:probe'), `${role} ${word}`).toBe(known ? expected : null)
        // (`device` is everybody's for what is theirs)
        expect([...words(who, 'topic:probe')].filter(w => w !== 'device').sort(), role).toEqual([...holds(role)].sort())
      },
    ), { numRuns: 60 })
  }, 300_000)

  it('a retried request changes nothing once accepted, and keeps its operation id; every entry names its own effect', async () => {
    const step = fc.record({
      cmd: fc.constantFrom('r0', 'r1', 'r2'),
      target: fc.integer({ min: 0, max: CHAIN.length - 1 }),
      expected: fc.option(fc.integer({ min: 0, max: CHAIN.length - 1 }), { nil: null }),
      force: fc.boolean(),
    })
    await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 2, maxLength: 7 }), async steps => {
      const { session, members } = await pageLog([])
      const author = members[0]![1].id
      const engine = session.getEngine()
      const recorded = new Map<string, unknown>()
      const written: string[] = []
      // Explicit, increasing author times after the log and its members exist
      let at = Date.now()
      for (const s of steps) {
        const before = engine.getTopicState('source')
        const res = await session.authorCommand({
          topic: 'source', command: 'push', request: { id: s.cmd }, authorTimeMs: at += 10,
          input: { action: 'push', ref: 'refs/heads/main', newSha: CHAIN[s.target]!.sha, expectedOldSha: s.expected === null ? null : CHAIN[s.expected]!.sha,
            ...(s.force ? { force: true } : {}), commits: CHAIN.slice(0, s.target + 1).map(c => c.item) },
          more: [{ topic: 'probe', command: 'note', input: null }],
        })
        const outcome = res.provisionalOutcome!
        if (outcome.status === 'accepted') written.push(JSON.stringify(s))
        if (recorded.has(s.cmd)) {
          expect(outcome.status, s.cmd).toBe('accepted')
          expect(engine.getTopicState('source')).toEqual(before)
          expect(await session.query('source', { kind: 'request', author, operationId: s.cmd })).toEqual(recorded.get(s.cmd))
        } else if (outcome.status === 'accepted') {
          recorded.set(s.cmd, await session.query('source', { kind: 'request', author, operationId: s.cmd }))
          expect(recorded.get(s.cmd)).toMatchObject({ sha: CHAIN[s.target]!.sha })
        }
      }
      const notes = await session.query('probe', { kind: 'log' }) as { operationId: string; opId: string; factId: string; effect: string }[]
      // The note is the second command of its entry
      for (const n of notes) expect(n.effect).toBe(bytesToHex(effectId(hexToBytes(n.factId), 1, 'slot')))
      expect(new Set(notes.map(n => n.effect)).size).toBe(notes.length)
      // What a program makes ids of goes by what was asked for too
      expect(notes).toHaveLength(written.length)
      for (const [i, n] of notes.entries()) for (const [j, m] of notes.entries()) expect(n.opId === m.opId).toBe(written[i] === written[j])
    }), { numRuns: 8 })
  }, 600_000)
})

