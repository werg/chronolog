import { USUAL_WAIT_MS, type SignerChange, type SignersWord } from '@chronolog/authority'
import { bytesToHex } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { signerId, type GenesisSigners, type SignersAssertion } from './authority-signers.js'
import { AuthorityTree } from './authority-tree.js'
import { AuthorityRegisters, createAuthorityFact, deviceSubjectOf, replayAuthority, type AuthorityAssertion } from './datalog-authority.js'
import { committeePolicy, notaryPolicy, sharedPolicy } from './log-anchors.js'
import { authorityGenesisOf, genesisRegistersOf } from './log-session-genesis.js'
import type { CreateDomainLogOptions } from './log-session-types.js'
import { createLog, createLogIdentity, LogService, type LogPrincipalIdentity } from './log-session.js'

const DAY = 24 * 60 * 60 * 1000

/** A log on a service whose clock the test turns, with facts straight from whoever signs them. */
async function log(owner: LogPrincipalIdentity, options: Partial<CreateDomainLogOptions> = {}) {
  let now = 1_800_000_000_000
  const store = new MemoryBytesStore(), identity = createLogIdentity()
  const open = () => new LogService({ identity, store, now: () => now })
  let host = open()
  const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', ...options })
  const history: { fact: ReturnType<typeof createAuthorityFact>; timeMs: number }[] = []
  const submit = async (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
    now += 1000
    const fact = createAuthorityFact({ logId: genesis.logId, author, authorTimeMs: now, assertions })
    const res = await host.submitAuthorityFact(genesis.logId, fact)
    if (res.ok) history.push({ fact, timeMs: now })
    return res.ok ? 'ok' : res.code
  }
  const hand = async (fact: ReturnType<typeof createAuthorityFact>) => { const res = await host.submitAuthorityFact(genesis.logId, fact); return res.ok ? 'ok' : res.code }
  const regs = async () => host.authorityRegisters(genesis.logId)
  const step = async () => { const { step: { number, hash } } = (await regs()).signers; return { number, hash } }
  const ask = async (author: LogPrincipalIdentity, ...changes: SignerChange[]) => submit(author, [{ relation: 'signers_ask', changes, step: await step() }])
  const say = async (author: LogPrincipalIdentity, id: string, word: SignersWord = { yes: {} }) => submit(author, [{ relation: 'signers_say', ask: id, word, step: await step() }])
  const waiting = async () => [...(await regs()).signersAsks.keys()]
  return { genesis, identity, anchor: () => host.anchor(genesis.logId), hand, nextAt: () => host.nextAnchorAt(genesis.logId), now: () => now, submit, ask, say, waiting, regs, history, pass: (ms: number) => { now += ms }, reopen: () => { host = open() } }
}
const passkeys = (passkey: LogPrincipalIdentity, code: LogPrincipalIdentity): Partial<GenesisSigners> => ({ proofs: { [signerId(passkey.publicKeyHex)]: 'passkey', [signerId(code.publicKeyHex)]: 'code' } })

describe('who signs for a log', () => {
  it('begins with whom its finality names for closing times, and the creator alone for roots, also where a service closes', async () => {
    const [owner, a, b] = [createLogIdentity(), createLogIdentity(), createLogIdentity()], [o, x, y] = [owner, a, b].map(k => signerId(k.publicKeyHex)) as [string, string, string]
    const lists = async (options: Partial<CreateDomainLogOptions>) => {
      const p = await log(owner, options), regs = genesisRegistersOf(p.genesis)
      expect(Object.keys(regs.signers.devices)).toEqual([o])
      expect(regs.signers.by).toBe(signerId(p.identity.publicKeyHex))
      return Object.fromEntries([...regs.signerLists].map(([purpose, { need, signers }]) => [purpose, [need, Object.fromEntries(Object.entries(signers).map(([k, s]) => [k, s.weight]))]]))
    }
    expect(await lists({})).toEqual({ roots: [1, { [o]: 1 }], closings: [1, { [o]: 1 }] })
    expect(await lists({ finality: sharedPolicy(a.publicKeyHex) })).toEqual({ roots: [1, { [o]: 1 }], closings: [2, { [o]: 2, [x]: 1 }] })
    const committee = committeePolicy([a.publicKeyHex, { key: b.publicKeyHex, weight: 3 }], 'majority')
    expect(await lists({ finality: notaryPolicy(a.publicKeyHex), domains: [{ domain: 'app', topics: ['app'], isDefaultDomain: true }, { domain: 'votes', topics: ['votes'], finality: committee }, { domain: 'draft', topics: ['draft'], finality: 'none' }], signals: 'app' }))
      .toEqual({ roots: [1, { [o]: 1 }], closings: [1, { [x]: 1 }], 'closings:votes': [3, { [x]: 1, [y]: 3 }] })
    // Also where nobody closes anything
    expect(await lists({ finality: 'none' })).toEqual({ roots: [1, { [o]: 1 }] })
    const list = genesisRegistersOf((await log(owner, { signers: { list: [o, x] } })).genesis).signerLists.get('list')!
    expect([list.need, Object.keys(list.signers)]).toEqual([1, [o, x]])
  })

  it('changes by facts of the owner\'s keys, also of proofs that are no member, and by nobody else', async () => {
    const [owner, phone, admin, passkey, code] = Array.from({ length: 5 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) }), id = signerId(phone.publicKeyHex)
    expect(await p.submit(owner, [{ relation: 'admit', principalHex: phone.publicKeyHex, accountId: 'owner' }, { relation: 'admit', principalHex: admin.publicKeyHex }, { relation: 'grant', subject: deviceSubjectOf(admin.publicKeyHex), role: 'admin', target: 'page' }])).toBe('ok')
    const admit: SignerChange = { admit: id, lists: { roots: 1, closings: 1 } }
    // Neither the right to govern nor being let in makes a signer
    expect(await p.ask(admin, admit)).toBe('SIGNERS_UNAUTHORIZED')
    expect(await p.ask(phone, admit)).toBe('SIGNERS_UNAUTHORIZED')
    expect(await p.ask(owner, admit)).toBe('ok')
    const [waits] = await p.waiting()
    expect((await p.regs()).signers.step.number).toBe(0)
    expect(await p.say(passkey, waits!)).toBe('ok')
    const regs = await p.regs()
    expect([regs.signers.step.number, Object.keys(regs.signerLists.get('roots')!.signers).length, await p.waiting()]).toEqual([1, 2, []])
    // A signer that loses its place on the page stays one until a step takes it off
    expect(await p.submit(owner, [{ relation: 'revoke_device', principalHex: phone.publicKeyHex }])).toBe('ok')
    expect(id in (await p.regs()).signerLists.get('roots')!.signers).toBe(true)
    expect(await p.ask(code, { remove: [id] })).toBe('ok')
    expect(await p.say(passkey, (await p.waiting())[0]!, { yes: { [id]: { app: null } } })).toBe('ok')
    expect([...(await p.regs()).signersEnded.keys()].sort()).toEqual([`closings/${id}`, `roots/${id}`])
    // Two steps, and the removed one is no device that could come back by itself
    expect(await p.ask(owner, admit)).toBe('SIGNERS_INVALID')
  })

  it('a stolen device takes neither passkey nor code away, and with both the owner removes it', async () => {
    const [phone, passkey, code, admin] = Array.from({ length: 4 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(phone, { signers: passkeys(passkey, code) })
    for (const [key, keyringScope] of [[passkey, 'passkey'], [code, 'recovery']] as const) expect(await p.submit(phone, [{ relation: 'admit', principalHex: key.publicKeyHex, keyringScope }])).toBe('ok')
    expect(await p.submit(phone, [{ relation: 'admit', principalHex: admin.publicKeyHex }, { relation: 'grant', subject: deviceSubjectOf(admin.publicKeyHex), role: 'owner', target: 'page' }])).toBe('ok')
    for (const thief of [phone, admin]) for (const { publicKeyHex: principalHex } of [passkey, code]) for (const take of [
      { relation: 'revoke_keyring', principalHex, keeps: [] }, { relation: 'revoke_device', principalHex }, { relation: 'ban', subject: principalHex, banned: true },
    ] as const) expect([take.relation, await p.submit(thief, [take])]).toEqual([take.relation, expect.stringMatching(/^(?:SIGNERS_BY_STEP|AUTHORITY_\w+)$/u)])
    expect(await p.submit(phone, [{ relation: 'revoke_keyring', principalHex: code.publicKeyHex, keeps: [] }])).toBe('SIGNERS_BY_STEP')
    expect(await p.submit(admin, [{ relation: 'remove_person', accountId: 'owner' }])).not.toBe('ok')
    const next = createLogIdentity()
    expect(await p.submit(phone, [{ relation: 'admit', principalHex: next.publicKeyHex, accountId: 'owner' }])).toBe('ok')
    expect(await p.ask(passkey, { remove: [signerId(phone.publicKeyHex)] }, { admit: signerId(next.publicKeyHex), lists: { roots: 1, closings: 1 } })).toBe('ok')
    expect(await p.say(code, (await p.waiting())[0]!)).toBe('ok')
    // Once a step has taken a proof off, it goes like any keyring
    expect(await p.ask(passkey, { proofs: { [signerId(passkey.publicKeyHex)]: 'passkey' }, helpers: null })).toBe('ok')
    expect(await p.say(next, (await p.waiting())[0]!)).toBe('ok')
    expect(await p.submit(phone, [{ relation: 'revoke_keyring', principalHex: code.publicKeyHex, keeps: [] }])).toBe('ok')
  })

  it('one key alone waits for the word of the service, by the service\'s own days', async () => {
    const [owner, tablet, passkey, code] = Array.from({ length: 4 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) })
    expect(await p.submit(owner, [{ relation: 'admit', principalHex: tablet.publicKeyHex, accountId: 'owner' }])).toBe('ok')
    expect(await p.ask(passkey, { admit: signerId(tablet.publicKeyHex), lists: {} }, { remove: [signerId(owner.publicKeyHex)] })).toBe('SIGNERS_INVALID')
    expect(await p.ask(passkey, { admit: signerId(tablet.publicKeyHex), lists: { roots: 1, closings: 1 } }, { remove: [signerId(owner.publicKeyHex)] })).toBe('ok')
    const [waits] = await p.waiting(), from = (await p.regs()).signersAsks.get(waits!)!.since!
    expect(await p.say(p.identity, waits!, { from, to: from + USUAL_WAIT_MS })).toBe('SIGNERS_UNAUTHORIZED')
    p.pass(7 * DAY)
    expect(await p.say(passkey, waits!, { from, to: from + USUAL_WAIT_MS })).toBe('SIGNERS_UNAUTHORIZED')
    expect(await p.say(p.identity, waits!, { from: from - DAY, to: from + USUAL_WAIT_MS - DAY })).toBe('SIGNERS_UNAUTHORIZED')
    expect(await p.say(p.identity, waits!, { from, to: from + USUAL_WAIT_MS })).toBe('ok')
    expect(Object.keys((await p.regs()).signers.devices)).toEqual([signerId(tablet.publicKeyHex)])
  })

  it('the service counts by its own clock, and gives its word once after each list', async () => {
    const [owner, tablet, passkey, code] = Array.from({ length: 4 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) }), step = async () => (await p.regs()).signers.step.number
    expect(await p.submit(owner, [{ relation: 'admit', principalHex: tablet.publicKeyHex, accountId: 'owner' }])).toBe('ok')
    expect(await p.ask(owner, { admit: signerId(tablet.publicKeyHex), lists: { roots: 1, closings: 1 } })).toBe('ok')
    await p.anchor()
    // Somebody with the passkey dates theirs back by six days: it does not count from then
    p.pass(6 * DAY)
    const late = createAuthorityFact({ logId: p.genesis.logId, author: passkey, authorTimeMs: p.now() - 5 * DAY, assertions: [{ relation: 'signers_ask', changes: [{ proofs: {}, helpers: null }], step: { number: 0, hash: '0'.repeat(64) } }] })
    const saw = p.now()
    expect(await p.hand(late)).toBe('ok')
    await p.anchor()
    expect(await p.nextAt()).toBeLessThan(saw + 2 * DAY)
    p.pass(1.5 * DAY)
    p.reopen()
    await p.anchor()
    // The owner's was first, and a step ends what waits
    expect([await step(), await p.waiting()]).toEqual([1, []])
    await p.anchor()
    expect(await p.nextAt()).toBeNull()
  })

  it('a yes dated back by days waits all of them from when the service saw it', async () => {
    const [owner, passkey, code] = Array.from({ length: 3 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) }), step = async () => (await p.regs()).signers.step.number
    p.pass(8 * DAY)
    const saw = p.now()
    expect(await p.hand(createAuthorityFact({ logId: p.genesis.logId, author: passkey, authorTimeMs: saw - 7.5 * DAY, assertions: [{ relation: 'signers_ask', changes: [{ by: null, waitMs: 0 }], step: { number: 0, hash: '0'.repeat(64) } }] }))).toBe('ok')
    await p.anchor()
    expect([await step(), await p.nextAt()]).toEqual([0, saw + 7 * DAY])
    p.pass(6.9 * DAY)
    await p.anchor()
    expect(await step()).toBe(0)
    p.pass(0.1 * DAY)
    await p.anchor()
    expect((await p.regs()).signers).toMatchObject({ step: { number: 1, keys: { passkey: true, code: false, half: false } }, waitMs: 0, by: null })
  })

  it('has the same rows and root on the service, on a device that folds the facts, and after reopening', async () => {
    const [owner, passkey, code] = Array.from({ length: 3 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) })
    // A device and the code do not make the wait shorter, both proofs do
    for (const [who, waitMs, does] of [[owner, DAY, 'SIGNERS_INVALID'], [passkey, DAY, 'ok'], [owner, 2 * DAY, 'ok'], [owner, 3 * DAY, 'ok']] as const) {
      expect(await p.ask(who, { by: signerId(p.identity.publicKeyHex), waitMs })).toBe('ok')
      expect([waitMs, await p.say(code, (await p.waiting()).at(-1)!)]).toEqual([waitMs, does])
    }
    expect(await p.ask(passkey, { remove: [signerId(owner.publicKeyHex)] })).toBe('SIGNERS_INVALID')
    expect(await p.ask(passkey, { proofs: {}, helpers: null })).toBe('ok')
    const root = (regs: AuthorityRegisters): string => { const tree = AuthorityTree.of(regs); const hex = bytesToHex(tree.root); tree.release(); return hex }
    const here = await p.regs(), folded = replayAuthority(authorityGenesisOf(p.genesis), p.history).registers
    expect([here.signers.step.number, here.signers.waitMs, here.signers.former.map(f => f.number), here.signersAsks.size]).toEqual([3, 3 * DAY, [2, 3], 1])
    expect(root(folded)).toBe(root(here))
    expect(root(AuthorityRegisters.fromRecord(here.toRecord()))).toBe(root(here))
    p.reopen()
    expect(root(await p.regs())).toBe(root(here))
  })

  it('takes a word on who signs only by itself, and only well formed', async () => {
    const [owner, passkey, code] = Array.from({ length: 3 }, createLogIdentity) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    const p = await log(owner, { signers: passkeys(passkey, code) }), step = { number: 0, hash: '0'.repeat(64) }
    const good: SignersAssertion = { relation: 'signers_ask', changes: [{ by: null, waitMs: DAY }], step }
    expect(await p.submit(owner, [good, { relation: 'display_name', displayName: 'Ada' }])).toBe('AUTHORITY_MALFORMED')
    for (const bad of [
      { ...good, changes: [] }, { ...good, changes: [{ by: null, waitMs: -1 }] }, { ...good, changes: [{ admit: 'x', lists: {} }] }, { ...good, step: { number: -1, hash: step.hash } }, { ...good, step: { number: 0, hash: 'x' } },
      { relation: 'signers_say', ask: 'x', word: { yes: {} }, step }, { relation: 'signers_say', ask: step.hash, word: { yes: true }, step }, { relation: 'signers_say', ask: step.hash, word: { from: 5, to: 1 }, step },
    ] as unknown as SignersAssertion[]) expect([bad, await p.submit(owner, [bad])]).toEqual([bad, 'AUTHORITY_MALFORMED'])
    expect(await p.ask(owner, { orders: { app: bytesToHex(encodeKernelCbor({})) } })).toBe('ok')
    // A genesis that mixes the keys opens no log
    await expect(log(owner, { signers: { proofs: { [signerId(owner.publicKeyHex)]: 'passkey' } } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
    await expect(log(owner, { signers: { waitMs: -1 } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
    await expect(log(owner, { signers: { ...passkeys(passkey, code), by: signerId(code.publicKeyHex) } })).rejects.toThrow('GENESIS_SIGNERS_INVALID')
  })
})
