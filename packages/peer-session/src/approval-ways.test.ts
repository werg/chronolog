/** A second way into a log through the approval window's own kinds, and what a page can't get by asking for it. The screens are tried in browsers (`tools/test-approval-ways.ts`). */
import type { ProofKind, SignerChange } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, bytesToHex, principalIdSync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { codeSecret, newCode } from './approval-code.js'
import { approvalPurpose, entryKind, NotShown, readAuthority } from './approval-page.js'
import type { SignersWayAnswer, SignersWayAsked } from './approval-signers.js'
import { wayShown, type WayAct, type Ways, type WaySigner } from './approval-ways.js'
import { checkedObjects, testApprovalWindow, testPasskey } from './approved-by.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { LogService } from './log-service-runtime.js'
import { createLog, createLogIdentity } from './log-session.js'
import type { PasskeySecret } from './passkey.js'

const ORIGIN = 'https://home.example', ADA = 'acct:ada', DAY = 86_400_000, WEEK = 7 * DAY
const kind = entryKind([readAuthority])
const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

const signer = async (secret: PasskeySecret, creator: string): Promise<WaySigner & { readonly id: string }> => {
  const signingSeed = await secret.derive(approvalPurpose(creator)), publicKey = mldsa65PublicKeyFromSeedSync(signingSeed)
  return { publicKey, signingSeed, id: bytesToHex(principalIdSync(publicKey)) }
}
const keyOf = ({ publicKey }: WaySigner) => ({ id: principalIdSync(publicKey), publicKey })
const each = <A, B>(ways: Ways<A>, of: (key: A) => B) => Object.fromEntries(Object.entries(ways).map(([name, key]) => [name, of(key as A)])) as Ways<B>

/** Ada's log, made on a laptop with one passkey. */
async function log() {
  let now = 1_800_000_000_000
  const clock = () => ++now, service = createLogIdentity(), laptop = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore(), now: clock })
  const passkey = await signer(testPasskey(1), laptop.id), second = await signer(testPasskey(2), laptop.id), third = await signer(testPasskey(3), laptop.id), code = await signer(await codeSecret((await newCode()).join(' ')), laptop.id)
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 60_000, intervalMs: 0 }), creator: laptop, creatorAccountId: ADA, createdAtMs: now, trustedIssuers: [service.publicKeyHex],
    powers: [{ who: `acct:${ADA}`, may: ['role:owner'], at: '/' }], signers: { proofs: { [passkey.id]: 'passkey' } },
  })
  const session = async (identity = createLogIdentity()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now: clock })
    open.push(app)
    await app.sync()
    return app
  }
  const pass = async (ms: number) => { await host.vote(genesis.logId); now += ms; await host.vote(genesis.logId) }
  /** What the page asks with, out of what the log says. */
  const asks = (app: LogApplicationSession): SignersWayAsked => { const { step, proofs, helpers, waitMs } = app.whoSigns(); return { log: genesis.logId, step, proofs, helpers, waitMs } }
  const way = (app: LogApplicationSession, act: WayAct, held: Ways<WaySigner>, made: Ways<WaySigner> = {}, of: unknown = asks(app)) =>
    kind.ways!({ origin: ORIGIN, of, object: checkedObjects(what => app.approvalObject(what)), act, now: clock(), held: each(held, keyOf), made: each(made, keyOf) })
  /** As a page does it: what the window gives goes into the log as it is. */
  const goes = async (app: LogApplicationSession, act: WayAct, held: Ways<WaySigner>, made: Ways<WaySigner> = {}, of?: unknown) => {
    const answer = await (await way(app, act, held, made, of)).yes({ held, made }) as SignersWayAnswer
    const taken = await host.submitEntries(genesis.logId, { domain: AUTHORITY_DOMAIN, items: answer.entries })
    await app.sync()
    return { ...answer, taken: taken.filter(t => t.ok).length, refused: taken.flatMap(t => (t.ok ? [] : [t.code])) }
  }
  return { laptop, passkey, second, third, code, genesis, session, pass, asks, way, goes, now: () => now }
}
const proofsOf = (app: LogApplicationSession) => app.whoSigns().proofs

describe('a second way into a log', () => {
  it('comes in at once with a device of the owner, and by the passkey alone after the days', async () => {
    const p = await log(), app = await p.session(p.laptop), made = { passkey: p.second, code: p.code }
    const { ask, entries, taken } = await p.goes(app, 'add', { passkey: p.passkey }, made)
    expect([taken, entries.length, Object.keys(proofsOf(app))]).toEqual([1, 1, [p.passkey.id]])
    expect(app.signersWaiting()).toMatchObject([{ ask, by: p.passkey.id, keys: { passkey: true, code: false, half: false } }])
    expect((await app.answerSigners(ask)).step?.number).toBe(1)
    const all = { [p.passkey.id]: 'passkey', [p.second.id]: 'passkey', [p.code.id]: 'code' }
    expect(proofsOf(app)).toEqual(all)
    // Another one later, with nobody but the passkey: what is there stays
    const later = await p.session()
    await p.goes(later, 'add', { passkey: p.second }, { passkey: p.third })
    await p.pass(6 * DAY)
    await later.sync()
    expect(proofsOf(later)).toEqual(all)
    await p.pass(DAY + 10_000)
    await later.sync()
    expect(proofsOf(later)).toEqual({ ...all, [p.third.id]: 'passkey' })
  }, 120_000)

  it('the code alone brings a new passkey after the days, and the code stays for the next time', async () => {
    const p = await log(), app = await p.session(p.laptop)
    await app.answerSigners((await p.goes(app, 'add', { passkey: p.passkey }, { code: p.code })).ask)
    await app.close()
    const phone = await p.session(), way = await p.way(phone, 'recover', { code: p.code }, { passkey: p.third })
    expect([way.waitMs, way.others]).toEqual([WEEK, []])
    await p.goes(phone, 'recover', { code: p.code }, { passkey: p.third })
    await p.pass(6 * DAY)
    await phone.sync()
    expect(proofsOf(phone)).toEqual({ [p.passkey.id]: 'passkey', [p.code.id]: 'code' })
    await p.pass(DAY + 10_000)
    await phone.sync()
    expect(proofsOf(phone)).toEqual({ [p.third.id]: 'passkey', [p.code.id]: 'code' })
  }, 120_000)

  it('the code with a passkey that is there brings one at once', async () => {
    const p = await log(), app = await p.session(p.laptop)
    await app.answerSigners((await p.goes(app, 'add', { passkey: p.passkey }, { code: p.code })).ask)
    const phone = await p.session(), held = { code: p.code, passkey: p.passkey }
    expect((await p.way(phone, 'recover', held, { passkey: p.third })).waitMs).toBe(0)
    expect((await p.goes(phone, 'recover', held, { passkey: p.third })).taken).toBe(2)
    expect(proofsOf(phone)).toEqual({ [p.passkey.id]: 'passkey', [p.third.id]: 'passkey', [p.code.id]: 'code' })
  }, 120_000)

  it('any passkey that is there stops a recovery, with a device', async () => {
    const p = await log(), app = await p.session(p.laptop)
    await app.answerSigners((await p.goes(app, 'add', { passkey: p.passkey }, { passkey: p.second, code: p.code })).ask)
    const { ask } = await p.goes(await p.session(), 'recover', { code: p.code }, { passkey: p.third })
    await app.sync()
    const of = { log: p.genesis.logId, ask }, way = await p.way(app, 'stop', { passkey: p.second }, {}, of)
    expect(way.shown).toMatchObject({ title: 'Stop this recovery?', facts: expect.arrayContaining([['Asked for by the key', p.code.id], ['It would let count, as a passkey', p.third.id]]) })
    await p.goes(app, 'stop', { passkey: p.second }, {}, of)
    await app.answerSigners(ask, { no: true })
    expect(app.signersWaiting()).toEqual([])
    await p.pass(WEEK + 10_000)
    await app.sync()
    expect(Object.keys(proofsOf(app)).sort()).toEqual([p.passkey.id, p.second.id, p.code.id].sort())
  }, 120_000)
})

describe('a page that wants a key of its own in', () => {
  it('is refused where it asks for any other approval, by itself or for a yes to what somebody asked', async () => {
    const p = await log(), app = await p.session(p.laptop), own = createLogIdentity(), changes: readonly SignerChange[] = [{ proofs: { [p.passkey.id]: 'passkey', [own.id]: 'passkey' }, helpers: null }]
    const window = testApprovalWindow({ origin: ORIGIN, object: what => app.approvalObject(what), now: p.now }).approver
    await expect(app.changeSigners(changes, { with: [window] })).rejects.toThrow(NotShown)
    // With a stolen device it asks itself, and wants the passkey to say yes
    const { ask } = await app.changeSigners(changes)
    await expect(app.answerSigners(ask, { with: [window] })).rejects.toThrow(NotShown)
    expect(Object.keys(proofsOf(app))).toEqual([p.passkey.id])
    // A no is anybody's
    await app.answerSigners(ask, { no: true, with: [window] })
  }, 120_000)

  it('puts it among those that are there, and the person sees it and is warned; a code of this window that it leaves out, too', async () => {
    const p = await log(), app = await p.session(p.laptop), own = createLogIdentity(), held = { passkey: p.passkey }, made = { passkey: p.second }
    const of = { ...p.asks(app), proofs: { [p.passkey.id]: 'passkey', [own.id]: 'passkey' } satisfies Record<string, ProofKind> }
    const way = await p.way(app, 'add', held, made, of), known = { [p.passkey.id]: 'passkey', [p.code.id]: 'code' } as const
    const shown = wayShown('add', p.now(), known, { held: each(held, keyOf), made: each(made, keyOf), way })
    expect(shown.facts).toContainEqual(['Counts as well, as a passkey', own.id])
    expect(shown.warnings).toContainEqual(expect.stringMatching(new RegExp(`passkey ${own.id} counts already. This window has never seen it`, 'u')))
    expect(shown.warnings).toContainEqual(`Your recovery code ${p.code.id} counts no more after this.`)
    // Helpers can do what the code does, so they stand there as well
    const helped = wayShown('add', p.now(), known, { held: each(held, keyOf), made: each(made, keyOf), way: await p.way(app, 'add', held, made, { ...p.asks(app), helpers: { weights: { [own.id]: 1 }, threshold: 1 } }) })
    expect(helped.facts).toContainEqual(['Counts as well, as a key', own.id])
    // An honest page: nothing to be warned of but the wait
    const plain = wayShown('add', p.now(), { [p.passkey.id]: 'passkey' }, { held: each(held, keyOf), made: each(made, keyOf), way: await p.way(app, 'add', held, made) })
    expect(plain.warnings).toEqual([expect.stringMatching(/^This counts from .* any of your passkeys can stop this\.$/u)])
  }, 120_000)

  it('says something that can\'t be: a passkey or code that doesn\'t count, another log, a wait or step that is none, something else to stop', async () => {
    const p = await log(), app = await p.session(p.laptop), of = p.asks(app)
    for (const [act, held, what] of [
      ['add', { passkey: p.third }, of], ['recover', { code: p.code }, of], ['add', { passkey: p.passkey }, { ...of, waitMs: -1 }], ['add', { passkey: p.passkey }, { ...of, step: null }], ['add', { passkey: p.passkey }, { ...of, proofs: 'all' }],
      ['add', { passkey: p.passkey }, { ...of, log: 'x' }], ['add', { passkey: p.passkey }, null], ['stop', { passkey: p.passkey }, { log: of.log, ask: 'f'.repeat(64) }], ['stop', { passkey: p.passkey }, { log: of.log }],
    ] as const) await expect(p.way(app, act, held, {}, what)).rejects.toThrow(NotShown)
    // Another wait for the days is a change of who signs too, and no recovery
    const { ask } = await app.changeSigners([{ by: app.whoSigns().by, waitMs: DAY }])
    await expect(p.way(app, 'stop', { passkey: p.passkey }, {}, { log: of.log, ask })).rejects.toThrow('This is no recovery')
  }, 120_000)
})
