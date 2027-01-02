import type { Held } from '@chronolog/authority'
import { hexToBytes } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { admitAs, GOVERNORS, member, quorumRule } from './authority-page.fixture.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { generateEpochKey } from './log-session-identity.js'
import { groupEpoch } from './log-session-genesis.js'
import { createLog, createLogIdentity, deriveLogPrincipal, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { ruleStatement, type RuleParams } from './log-session-rules.js'

const GROUP = 'e'.repeat(64)
const [ADA, BEN] = ['acct:ada', 'acct:ben']
const plain = quorumRule(2, { may: ['anchor', 'govern'] })
/** With this nobody renews a keyring of their own alone. */
const lock = quorumRule(2, { may: ['renew'] })

/** Ada and Ben own a page where both have to approve, each with a keyring of their own that governs it. */
async function page(options: { readonly role?: string } = {}) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const [ada, ben] = [createLogIdentity(), createLogIdentity()]
  const groupKey = generateEpochKey()
  const genesis = await createLog(host, {
    settings: { '/': { readers: { group: GROUP } } }, initialGroups: [groupEpoch(GROUP, groupKey)],
    finality: notaryPolicy(host.info().voterId, { quietMs: 60_000, intervalMs: 0 }), creator: ada, creatorAccountId: ADA, powers: [], trustedIssuers: [host.identity.publicKeyHex],
  })
  const sessions: LogApplicationSession[] = []
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    sessions.push(app)
    await app.sync()
    return app
  }
  const code = (n: number) => deriveLogPrincipal(new Uint8Array(32).fill(n), 'tendriller/keyring/v1', { salt: hexToBytes(genesis.logId) })
  const a = await open(ada)
  a.session.setGroupKey(GROUP, groupKey)
  const made = await a.session.submitAuthority([...admitAs(ben.publicKeyHex, null, BEN), { relation: 'power', who: `acct:${BEN}`, may: ['role:owner'], at: '/' }, member(GOVERNORS, `acct:${ADA}`), member(GOVERNORS, `acct:${BEN}`)])
  if (!made.ok) throw new Error(JSON.stringify(made))
  const [adaKey, benKey] = [code(1), code(2)]
  await a.enrollKeyring(adaKey, { scope: 'home', may: [`role:${options.role ?? 'owner'}`], hostHeld: false })
  const b = await open(ben)
  await b.enrollKeyring(benKey, { scope: 'home', may: ['role:owner'], hostHeld: false })
  await a.sync()
  /** Where nobody has to agree yet, Ada writes a rule alone. */
  const set = async (rule: RuleParams) => {
    expect((await a.rule(rule)).proposal).toBe(null)
    await b.sync()
  }
  /** Ben agrees to what Ada proposed. */
  const agreed = async (proposalId: string) => {
    await b.sync()
    expect((await b.voice(proposalId, 'yes')).applied).toBe(true)
    await a.sync()
  }
  const members = async () => {
    await a.sync()
    return a.members().map(m => m.principalHex)
  }
  const close = async () => { for (const s of sessions) await s.close() }
  return { a, b, open, code, adaKey, benKey, set, agreed, members, close }
}

const codeOf = (p: Promise<unknown>): Promise<string> => p.then(() => 'done', (e: { code?: string; message: string }) => e.code ?? e.message)
/** Every key of every group of the page that `app` doesn't hold. */
const lacking = (app: LogApplicationSession): string[] =>
  [...app.session.authority!.latest().registers.groups].flatMap(([group, g]) => [...g.epochs.keys()].filter(epoch => app.session.getGroupKey(group, epoch) === null).map(epoch => `${group}@${epoch}`))

describe('a person puts a keyring of theirs in the place of another', () => {
  it('takes the other approvers where a rule holds back `renew`, and writing and ending that rule takes them too', async () => {
    const p = await page()
    await p.set(plain)
    // One approver alone doesn't write it
    expect(await p.a.session.submitAuthority([ruleStatement(lock)])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    const { id, proposal } = await p.a.rule(lock)
    expect([proposal?.applied, p.a.rules().length]).toEqual([false, 1])
    await p.agreed(proposal!.proposalId)
    expect(p.a.rules().find(rule => rule.id === id)).toMatchObject({ at: '/', may: ['renew'], ways: [{ agree: { need: 2 } }] })
    const next = p.code(3), old = await p.open(p.adaKey)
    for (const app of [p.a, old]) expect(await codeOf(app.enrollKeyring(next, { scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id, hostHeld: false }))).toBe('AUTHORITY_RULE_ASKS')
    expect(await p.members()).toContain(p.adaKey.id)
    expect(await p.members()).not.toContain(next.id)
    // Nor ends it
    expect(await p.a.session.submitAuthority([{ relation: 'end', id }])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    const ended = await p.a.endRule(id)
    expect([ended?.applied, p.a.rules().length]).toEqual([false, 2])
    await p.agreed(ended!.proposalId)
    expect(p.a.rules().map(rule => rule.may)).toEqual([['anchor', 'govern']])
    await p.a.enrollKeyring(next, { scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id, hostHeld: false })
    expect(await p.members()).toContain(next.id)
    await p.close()
  }, 180_000)

  it('the keyring itself does it in one entry, and the new one gets every key', async () => {
    const p = await page()
    await p.set(plain)
    const old = await p.open(p.adaKey), next = p.code(3)
    expect(lacking(old)).toEqual([])
    expect(await old.enrollKeyring(next, { scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id, keep: true, hostHeld: false })).toMatchObject({ created: true, sent: true, accountId: ADA })
    // With what the entry brought: nobody else has been online since
    const fresh = await p.open(next)
    expect(fresh.can('govern')).toBe(true)
    // Both keys of the group: the one from before, and the one that came with the change
    expect(fresh.session.authority!.latest().registers.groups.get(GROUP)!.epochs.size).toBeGreaterThan(1)
    expect(lacking(fresh)).toEqual([])
    expect(await p.members()).toContain(next.id)
    expect(await p.members()).not.toContain(p.adaKey.id)
    // Still one approver of two: Ada's device and the new keyring together are Ada
    const proposed = await p.a.propose([{ relation: 'words', at: '/', name: 'guest', may: ['read'] }])
    expect(proposed.applied).toBe(false)
    await fresh.sync()
    await fresh.voice(proposed.proposalId, 'yes').catch(() => {})
    await p.a.sync()
    expect(p.a.words().has('guest')).toBe(false)
    await p.close()
  }, 180_000)

  it('the keyring stays in its own place where nobody has to agree too', async () => {
    const p = await page()
    const old = await p.open(p.adaKey), next = p.code(3)
    await old.enrollKeyring(next, { scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id, keep: true, hostHeld: false })
    expect(await p.members()).toContain(next.id)
    expect(await p.members()).not.toContain(p.adaKey.id)
    expect(p.a.session.authority!.latest().registers.returned.has(next.id)).toBe(false)
    await p.close()
  }, 180_000)

  it('an entry that would take the new one along with the old one does nothing', async () => {
    const p = await page()
    const old = await p.open(p.adaKey), spare = p.code(4), next = p.code(3), device = createLogIdentity()
    await old.enrollKeyring(spare, { scope: 'recovery', may: ['role:owner'], hostHeld: false })
    const admitted = await (await p.open(spare)).session.submitAuthority([...admitAs(device.publicKeyHex, null, ADA), { relation: 'power', who: `acct:${ADA}`, may: ['role:owner'], at: '/' }])
    expect(admitted).toMatchObject({ ok: true })
    const d = await p.open(device)
    // Without `keep`, what the old one let in goes, and by that the device came: the new one would be let in by what goes
    expect(await codeOf(d.enrollKeyring(next, { scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id, hostHeld: false }))).not.toBe('done')
    expect(await p.members()).toContain(p.adaKey.id)
    expect(await p.members()).not.toContain(next.id)
    await d.enrollKeyring(next, { scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id, keep: true, hostHeld: false })
    expect(await p.members()).toEqual(expect.arrayContaining([next.id, spare.id]))
    expect(await p.members()).not.toContain(p.adaKey.id)
    await p.close()
  }, 180_000)

  it('a device of theirs does it too', async () => {
    const p = await page()
    await p.set(plain)
    const next = p.code(3)
    await p.a.enrollKeyring(next, { scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id, hostHeld: false })
    expect(await p.members()).toContain(next.id)
    expect(await p.members()).not.toContain(p.adaKey.id)
    expect(lacking(await p.open(next))).toEqual([])
    await p.close()
  }, 180_000)

  it('gets nothing more that way: a greater role, another scope, somebody else\'s keyring and a second one take the approvers', async () => {
    const p = await page({ role: 'writer' })
    await p.set(plain)
    const next = p.code(3)
    const refused = async (options: { readonly scope: string; readonly may: readonly Held[]; readonly insteadOf?: string }) => {
      expect(await codeOf(p.a.enrollKeyring(next, { ...options, hostHeld: false })), JSON.stringify(options)).not.toBe('done')
      expect(await p.members()).toContain(p.adaKey.id)
      expect(await p.members()).not.toContain(next.id)
    }
    await refused({ scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id })
    await refused({ scope: 'recovery', may: ['role:owner'], insteadOf: p.adaKey.id })
    await refused({ scope: 'home', may: ['role:owner'], insteadOf: p.benKey.id })
    await refused({ scope: 'home', may: ['role:owner'] })
    // Like for like it goes
    await p.a.enrollKeyring(next, { scope: 'home', may: ['role:writer'], insteadOf: p.adaKey.id, hostHeld: false })
    expect(await p.members()).toContain(next.id)
    await p.close()
  }, 180_000)

  it('is done at once where other changes wait, unless the rule that has them wait is about `renew` too', async () => {
    for (const [may, outcome] of [[['anchor', 'govern'], 'done'], [['anchor', 'govern', 'renew'], 'AUTHORITY_RULE_ASKS']] as const) {
      const p = await page(), next = p.code(3)
      await p.set(quorumRule(2, { may, waitMs: 60_000 }))
      expect(await codeOf(p.a.enrollKeyring(next, { scope: 'home', may: ['role:owner'], insteadOf: p.adaKey.id, hostHeld: false }))).toBe(outcome)
      expect((await p.members()).includes(next.id)).toBe(outcome === 'done')
      await p.close()
    }
  }, 180_000)
})
