/** The device that made a page is one of its person's devices: they remove it like the others. */
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { signHostRequest } from './authority-fold.js'
import { grant } from './authority-page.fixture.js'
import { founderPower } from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'
import { createLog, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

const [ADA, BEN] = ['acct:ada', 'acct:ben']
const codeOf = (p: Promise<unknown>): Promise<string> => p.then(() => 'done', (e: { code?: string; message: string }) => e.code ?? e.message)

/** Ada's page, made on `laptop`; their phone and Ben's device (an owner too) signed in, and the laptop said that they are theirs. */
async function page(options: { readonly creatorAccount?: boolean; readonly every?: boolean; readonly quietMs?: number } = {}) {
  const service = createLogIdentity()
  const host = new LogService({ identity: service, store: new MemoryBytesStore() })
  const laptop = createLogIdentity()
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: options.quietMs ?? 60_000, intervalMs: 0 }), creator: laptop, ...(options.creatorAccount === false ? {} : { creatorAccountId: ADA }), powers: [],
    trustedIssuers: [service.publicKeyHex],
  })
  const open = async (identity: LogPrincipalIdentity, on: LogService = host) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: on, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    return app
  }
  const a = await open(laptop)
  const does = async (app: LogApplicationSession, ...assertions: AuthorityAssertion[]) => {
    const r = await app.session.submitAuthority(assertions)
    return r.ok ? 'done' : r.code
  }
  // Her account has all rights from the start, where the log names it
  expect(await does(a, ...[...(options.creatorAccount === false ? [ADA] : []), BEN].map(who => grant(`acct:${who}`, 'owner')))).toBe('done')
  const signIn = async (accountId: string, identity = createLogIdentity()) => {
    const app = await open(identity)
    await app.join({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    return app
  }
  const phoneIdentity = createLogIdentity(), phone = await signIn(ADA, phoneIdentity), ben = await signIn(BEN)
  expect(await does(a, { relation: 'admit', key: phoneIdentity.id, at: '/', as: { account: ADA } }, { relation: 'admit', key: ben.id, at: '/', as: { account: BEN } })).toBe('done')
  if (options.every === true) expect(await does(a, ruleStatement(approvedFirst('every')))).toBe('done')
  const module = `cas:sha256-${await a.cas.put(new TextEncoder().encode('export default { reduce(s) { return { ok: true, state: s } } }'), [], 'public')}`
  await a.bindTopic({ topic: 'book', module, initialState: null })
  for (const app of [a, phone, ben]) await app.sync()
  const remove: AuthorityAssertion = { relation: 'revoke_device', principalHex: laptop.id }
  const isIn = async (app: LogApplicationSession) => { await app.sync(); return app.members().some(m => m.principalHex === laptop.id) }
  const close = async (...more: LogApplicationSession[]) => { for (const app of [a, phone, ben, ...more]) await app.close() }
  return { host, service, genesis, laptop, phoneIdentity, a, phone, ben, open, does, signIn, remove, isIn, close }
}

describe('the device that made the page', () => {
  it('goes on the word of another device of its account, of nobody else, and does not come back', async () => {
    const p = await page()
    expect([p.phone.isMember(), p.ben.can('govern')]).toEqual([true, true])
    expect(await p.does(p.ben, p.remove)).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await p.does(p.ben, { relation: 'ban', subject: `pid:${p.laptop.id}`, banned: true })).not.toBe('done')
    await p.phone.removeDevice(p.laptop.publicKeyHex)
    expect([await p.isIn(p.phone), await p.isIn(p.ben), p.phone.can('govern')]).toEqual([false, false, true])
    await p.a.sync()
    // It neither writes, nor lets itself in, nor signs in again; and nobody else brings it back
    expect(p.a.isMember()).toBe(false)
    expect((await p.a.write('book', 'sign', 1).then(w => w.finalized())).outcome).toBe('rejected')
    const admit: AuthorityAssertion = { relation: 'admit', key: p.laptop.id, at: '/' }
    expect(await p.does(p.a, admit)).not.toBe('done')
    expect(await codeOf(p.a.join({ accountId: ADA, attestation: p.host.issueJoinAttestation(p.genesis.logId, { deviceHex: p.laptop.id, accountId: ADA, issuedAtMs: Date.now() }) }))).not.toBe('done')
    for (const app of [p.phone, p.ben]) expect(await p.does(app, admit)).toBe('AUTHORITY_UNAUTHORIZED')
    expect([await p.isIn(p.phone), await p.isIn(p.ben)]).toEqual([false, false])
    await p.close()
  }, 180_000)

  it('goes on the word of none of its account\'s keyrings, whatever they are for, nor of another\'s', async () => {
    const p = await page()
    const [home, code, bens] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect((await p.a.enrollKeyring(home, { scope: 'home', may: ['role:owner'] })).accountId).toBe(ADA)
    expect((await p.a.enrollKeyring(code, { scope: 'recovery', may: ['role:owner'], hostHeld: false })).accountId).toBe(ADA)
    expect((await p.ben.enrollKeyring(bens, { scope: 'home', may: ['role:owner'], hostHeld: false })).accountId).toBe(BEN)
    // The one that a host has governs nothing, and could take the last device away that says no to a lying service
    for (const [k, refused] of [[home, 'AUTHORITY_UNAUTHORIZED'], [code, 'AUTHORITY_UNAUTHORIZED'], [bens, 'AUTHORITY_UNAUTHORIZED']] as const) { const app = await p.open(k); expect(await p.does(app, p.remove)).toBe(refused); await app.close() }
    expect(await p.isIn(p.phone)).toBe(true)
    await p.close()
  }, 180_000)

  it('stays until the device that wants it gone is confirmed', async () => {
    const p = await page(), tablet = await p.signIn(ADA)
    expect(await p.does(tablet, p.remove)).toBe('AUTHORITY_UNCONFIRMED')
    await p.phone.sync()
    expect(await p.does(p.phone, { relation: 'admit', key: tablet.id, at: '/', as: { account: ADA } })).toBe('done')
    await tablet.sync()
    expect(await p.does(tablet, p.remove)).toBe('done')
    await p.close(tablet)
  }, 180_000)

  it('goes in the same way where the page approves every device, and stays where it names no account for its creator', async () => {
    for (const [options, code] of [[{ every: true }, 'done'], [{ creatorAccount: false }, 'AUTHORITY_UNAUTHORIZED']] as const) {
      const p = await page(options)
      expect([options, await p.does(p.ben, p.remove), await p.does(p.phone, p.remove)]).toEqual([options, 'AUTHORITY_UNAUTHORIZED', code])
      await p.close()
    }
  }, 180_000)

  it('gone, leaves what the log began with to its account\'s devices, and never to another owner', async () => {
    const p = await page()
    const first = founderPower(p.genesis), change: AuthorityAssertion = { relation: 'end', id: first }
    for (const [app, refused] of [[p.phone, 'AUTHORITY_UNAUTHORIZED'], [p.ben, 'AUTHORITY_FOUNDER']] as const) expect(await p.does(app, change)).toBe(refused)
    // Not with the removal in one fact either
    expect(await p.does(p.phone, p.remove, change)).toBe('AUTHORITY_UNAUTHORIZED')
    expect(await p.isIn(p.phone)).toBe(true)
    await p.phone.removeDevice(p.laptop.publicKeyHex)
    await p.ben.sync()
    expect(await p.does(p.ben, change)).toBe('AUTHORITY_FOUNDER')
    expect(await p.does(p.ben, { relation: 'power', who: `acct:${ADA}`, may: ['*'], at: '/', until: Date.now() + 60_000, instead: first })).toBe('AUTHORITY_FOUNDER')
    expect(await p.does(p.phone, change)).toBe('done')
    await p.close()
  }, 180_000)

  it('gone, does not give the page to another service', async () => {
    const p = await page()
    const logId = p.genesis.logId
    await p.phone.removeDevice(p.laptop.publicKeyHex)
    const { entries, keys } = await p.host.pullAfter(logId, AUTHORITY_DOMAIN, '')
    const other = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const give = (by: LogPrincipalIdentity) => other.giveCopy(logId, { genesis: p.genesis, domain: AUTHORITY_DOMAIN, entries, keys }, signHostRequest({ to: other.address, action: 'give_copy', logId, body: { domain: AUTHORITY_DOMAIN, end: 'log' }, issuedAtMs: Date.now(), signer: by }))
    await expect(give(p.laptop)).rejects.toThrow(/COPY_UNAUTHORIZED/u)
    await expect(other.genesisOf(logId)).rejects.toThrow(/LOG_NOT_FOUND/u)
    await give(p.phoneIdentity)
    expect((await other.genesisOf(logId)).logId).toBe(logId)
    await p.close()
  }, 180_000)
})
