/**
 * Layer 3: the page log's capability grammar and request identity.
 *
 * 1. Capability parity. Every member's role (the standard roles: owner, admin, courier, writer,
 *    reader, and a stranger) answers every capability name the same way along each reference path: the
 *    reference table below (roles to the grammar's words), the session's grants
 *    (`LogAuthorityView.grants`, what `LogApplicationSession.can` reads), a program's `ctx.can`
 *    and SQL `chronolog_can()`. Names outside the grammar (authority actions, `guardian`,
 *    `scope:*`, anything else) are a program error on both program paths, never a silent no.
 * 2. Idempotent retries. For random pushes to `chronolog/source` under a small pool of command
 *    ids, each signed anew (new time and nonce, so a new write): once a command id's push was
 *    accepted, every later write with that id is accepted and leaves the repository unchanged, its
 *    request record keeps the first outcome, and `ctx.effectId` and `tx.operationId` are the same
 *    for every write of one command id and differ between command ids. `tx.opId` is the same only for
 *    the same push under the same id.
 */
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '@chronolog/records'
import { signQuorumRotationCert, verifyQuorumRotationCert, signMLDSA65Sync, LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from '@chronolog/peer-session'
import type { LogPrincipalIdentity } from '@chronolog/peer-session'
import { createSqliteCasDriver } from 'chronolog-db'

const WORDS = ['administrator', 'publisher', 'writer', 'reader', 'member', 'agent'] as const
/** The reference meaning of the grammar on the page log, by role. */
type Role = 'owner' | 'admin' | 'courier' | 'writer' | 'reader'
/** A courier carries keys and reads: it does not write (docs/AUTHORITY_MODEL.md §2.4). */
const HOLDS: Readonly<Record<Role | 'stranger', readonly string[]>> = {
  owner: ['administrator', 'publisher', 'writer', 'reader', 'member'],
  admin: ['administrator', 'publisher', 'writer', 'reader', 'member'],
  courier: ['reader', 'member'],
  writer: ['writer', 'reader', 'member'],
  reader: ['reader', 'member'],
  stranger: [],
}
const DECLARED = 'escrow.arbiter'
const NOT_IN_GRAMMAR = ['escrow.arbitre', 'admin', 'bind', 'admit', 'deliver_keys', 'write', 'read', 'guardian', 'scope:moderate', 'adminstrator', '']

const PROBE = `
import { openDb } from 'chronolog:sqlite';
const unknown = e => /capability:unknown/.test(String(e && e.message || e)) ? 'unknown' : 'error:' + String(e && e.message || e);
export default {
  reduce(state, tx, ctx) {
    const s = Array.isArray(state) ? state : [];
    return { ok: true, state: [...s, { operationId: tx.operationId, opId: tx.opId, effect: ctx.effectId('slot') }] };
  },
  query(state, input, ctx) {
    if (input.kind === 'log') return state;
    let can, sql;
    try { can = ctx.can(input.capability, input.who); } catch (e) { can = unknown(e); }
    const db = openDb(null);
    try { sql = db.query('SELECT chronolog_can(?, ?)', [input.capability, input.who]).rows[0][0] === 1; } catch (e) { sql = unknown(e); } finally { db.close(); }
    return { can, sql };
  },
};`

async function pageLog(roles: readonly Role[]) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['source', 'probe', 'releases'] }] })
  const members: [Role, LogPrincipalIdentity][] = [['owner', owner]]
  for (const role of roles) {
    const who = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: who.id, role })
    members.push([role, who])
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
    modules: { cas, sandbox: new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() }) } })
  await session.bootFromHost()
  const imports = await seedStandardModules(cas)
  expect((await session.bindTopic({ domain: 'app', topic: 'source', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports })).ok).toBe(true)
  const probe = `cas:sha256-${await cas.put(utf8(PROBE), [], 'public')}`
  expect((await session.bindTopic({ domain: 'app', topic: 'probe', module: probe, initialState: [] })).ok).toBe(true)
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

describe('page-log request identity and capabilities (Layer 3)', () => {
  it('every role answers every capability name alike on the reference table, the grants, ctx.can and chronolog_can', async () => {
    const { session, members } = await pageLog(['admin', 'courier', 'writer', 'reader'])
    const people: [Role | 'stranger', string][] = [...members.map(([role, who]) => [role, who.id] as [Role, string]), ['stranger', createLogIdentity().id]]
    // One the log declares is asked and answered like the standard words
    expect(await session.submitAuthority([{ relation: 'capability', name: DECLARED, label: 'Settle disputes', defaultRoles: ['owner', 'courier'] }])).toMatchObject({ ok: true })
    const holds = (role: Role | 'stranger') => role === 'owner' || role === 'courier' ? [...HOLDS[role], DECLARED] : HOLDS[role]
    const grants = session.authority!.grants(Number.MAX_SAFE_INTEGER)
    await fc.assert(fc.asyncProperty(
      fc.constantFrom(...people),
      fc.oneof(fc.constantFrom(...WORDS, DECLARED, ...NOT_IN_GRAMMAR), fc.string({ maxLength: 12 })),
      async ([role, who], capability) => {
        const inGrammar = capability === DECLARED || (WORDS as readonly string[]).includes(capability)
        const expected = inGrammar ? holds(role).includes(capability) : 'unknown'
        const got = await session.query('app', 'probe', { capability, who })
        expect(got, `${role} ${capability}`).toEqual({ can: expected, sql: expected })
        if (inGrammar) expect((grants[who] ?? []).includes(capability), `${role} ${capability}`).toBe(expected)
      },
    ), { numRuns: 60 })
  }, 300_000)

  it('a retried request changes nothing once accepted, and keeps its operation id and effect ids', async () => {
    const step = fc.record({
      cmd: fc.constantFrom('r0', 'r1', 'r2'),
      target: fc.integer({ min: 0, max: CHAIN.length - 1 }),
      expected: fc.option(fc.integer({ min: 0, max: CHAIN.length - 1 }), { nil: null }),
      force: fc.boolean(),
    })
    await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 2, maxLength: 7 }), async steps => {
      const { session, members } = await pageLog([])
      const author = members[0]![1].id
      const engine = session.getEngine('app')
      const recorded = new Map<string, unknown>()
      const written: string[] = []
      // Explicit, increasing author times after the log and its members exist
      let at = Date.now()
      for (const s of steps) {
        const before = engine.getTopicState('source')
        const res = await session.authorCommand({
          domain: 'app', topic: 'source', command: 'push', request: { id: s.cmd }, authorTimeMs: at += 10,
          input: { action: 'push', ref: 'refs/heads/main', newSha: CHAIN[s.target]!.sha, expectedOldSha: s.expected === null ? null : CHAIN[s.expected]!.sha,
            ...(s.force ? { force: true } : {}), commits: CHAIN.slice(0, s.target + 1).map(c => c.item) },
          more: [{ topic: 'probe', command: 'note', input: null }],
        })
        const outcome = res.provisionalOutcome!
        if (outcome.status === 'accepted') written.push(JSON.stringify(s))
        if (recorded.has(s.cmd)) {
          expect(outcome.status, s.cmd).toBe('accepted')
          expect(engine.getTopicState('source')).toEqual(before)
          expect(await session.query('app', 'source', { kind: 'request', author, operationId: s.cmd })).toEqual(recorded.get(s.cmd))
        } else if (outcome.status === 'accepted') {
          recorded.set(s.cmd, await session.query('app', 'source', { kind: 'request', author, operationId: s.cmd }))
          expect(recorded.get(s.cmd)).toMatchObject({ sha: CHAIN[s.target]!.sha })
        }
      }
      const notes = await session.query('app', 'probe', { kind: 'log' }) as { operationId: string; opId: string; effect: string }[]
      const effectOf = new Map<string, string>()
      for (const n of notes) {
        expect(effectOf.get(n.operationId) ?? n.effect).toBe(n.effect)
        effectOf.set(n.operationId, n.effect)
      }
      expect(new Set(effectOf.values()).size).toBe(effectOf.size)
      // What a program makes ids of goes by what was asked for too
      expect(notes).toHaveLength(written.length)
      for (const [i, n] of notes.entries()) for (const [j, m] of notes.entries()) expect(n.opId === m.opId).toBe(written[i] === written[j])
    }), { numRuns: 8 })
  }, 600_000)
})

it('a protected main stays at its reviewed target across direct and stale writes', async () => {
  const { session, members } = await pageLog([])
  const author = members[0]![1].id
  const server = createLogIdentity()
  let at = Date.now()
  const write = async (input: Record<string, unknown> & { action: string }) =>
    (await session.authorCommand({ domain: 'app', topic: 'source', command: input.action, input, authorTimeMs: at += 10 })).provisionalOutcome!.status
  const from = 'refs/heads/proposal'
  const ref = 'refs/heads/main'
  const read = () => session.query('app', 'source', { kind: 'mergeReview', topic: 'source', author, from }) as Promise<{ message: string; head: string }>
  const offline = createLogIdentity()
  expect(await write({ action: 'protectMain', mode: 'server', server: server.publicKeyHex, recovery: offline.publicKeyHex })).toBe('accepted')
  const rotate = { action: 'recoverMain', server: server.publicKeyHex, recovery: createLogIdentity().publicKeyHex }
  const request = await session.query('app', 'source', { ...rotate, kind: 'recoveryReview', topic: 'source', owner: author }) as { message: string }
  const signRotation = (seed: Uint8Array) => Buffer.from(signMLDSA65Sync(seed, utf8(request.message))).toString('hex')
  expect(await write({ ...rotate, signature: signRotation(server.signingSeed) })).toBe('rejected')
  expect(await write({ ...rotate, signature: signRotation(offline.signingSeed) })).toBe('accepted')
  expect(await session.query('app', 'source', { kind: 'mainApproval' })).toMatchObject({ mode: 'server', owner: author, recovery: rotate.recovery })
  expect(await write({ action: 'push', ref: from, newSha: CHAIN[0]!.sha, commits: CHAIN.map(c => c.item) })).toBe('accepted')
  const old = await read()
  expect(await write({ action: 'push', ref: from, newSha: CHAIN[1]!.sha })).toBe('accepted')
  const current = await read()
  expect(current.message).not.toBe(old.message)
  const issued = at
  for (const { message, head } of [old, current]) {
    const signature = Buffer.from(signMLDSA65Sync(server.signingSeed, utf8(message + ':' + issued))).toString('hex')
    expect(await write({ action: 'push', ref, force: true, newSha: head })).toBe('rejected')
    expect(await write({ action: 'mergeMain', ref, from, issued, message, signature })).toBe(head === CHAIN[1]!.sha ? 'accepted' : 'rejected')
  }
  expect(await session.query('app', 'source', { kind: 'resolve', ref })).toMatchObject({ sha: CHAIN[1]!.sha })
})

it('checks release rotation against the exported view verifier', async () => {
  const { session, members, imports, genesis } = await pageLog(['admin', 'admin', 'admin'])
  const ids = members.map(m => m[1])
  const keys = ids.map(who => who.id)
  expect((await session.bindTopic({ domain: 'app', topic: 'releases', module: imports['chronolog/release-channel']!, exportName: 'releaseChannel', imports })).ok).toBe(true)
  let at = Date.now()
  const write = async (command: string, input: Record<string, unknown>) =>
    (await session.authorCommand({ domain: 'app', topic: 'releases', command, input, authorTimeMs: at += 10 })).provisionalOutcome!.status
  const held = { authoritySeq: 0, signers: keys.slice(0, 3).sort(), threshold: 2 }
  expect(await write('configure', { maintainers: held.signers, quorumThreshold: 2 })).toBe('accepted')
  for (const voters of [[ids[0]!, ids[3]!], ids.slice(0, 2)]) {
    const cert = signQuorumRotationCert(voters, { logId: genesis.logId, authoritySeq: 1, nextSigners: keys.slice(1).sort(), nextThreshold: 2, effectiveAtMs: at })
    const check = verifyQuorumRotationCert(genesis.logId, held, cert)
    const input = { ...cert, signatures: cert.signatures.map(s => ({ key: Buffer.from(s.key).toString('hex'), signature: Buffer.from(s.signature).toString('hex') })) }
    expect(await write('rotate', input)).toBe(check.ok ? 'accepted' : 'rejected')
    if (check.ok) expect(await session.query('app', 'releases', { kind: 'config' })).toMatchObject({ config: { maintainers: check.next.signers } })
  }
})
