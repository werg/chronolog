/** Whoever takes somebody's right away takes it everywhere, also where nobody who signs for their log is there (docs/SHOWN.md §1). */
import { PAGE } from '@chronolog/authority'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { decodeKernelCbor, draftParts, entryId, entryRoot, readShown, sealEntries, type EntryPart } from '@chronolog/kernel'
import { readRows } from '@chronolog/state-tree/shown'
import { afterEach, expect, it } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { both, closeAll, grant, says, service, until } from './seats-between-logs.fixture.js'
import { votesDomain } from './entry-log.js'
import type { ApprovalAsk, Approver } from './log-approver.js'
import { LogEntrance } from './log-entrance.js'
import { signedVote } from './votes.fixture.js'
import { approvalPurpose } from './approval-entry.js'
import { testApprovalWindow, testPasskey } from './approved-by.js'

afterEach(closeAll)

const [passkey, code] = [createLogIdentity(), createLogIdentity()]
/** Olga's Home, for which her phone signs, with a second and a third device of hers that don't, on somebody else's page. */
async function olgas(there = service(), here = there, passkeyFor: (creator: string) => LogPrincipalIdentity | Promise<LogPrincipalIdentity> = () => passkey) {
  const phone = createLogIdentity(), proof = await passkeyFor(phone.id), all = await both(there, here, { owner: phone, pageOwner: createLogIdentity(), begins: { creatorAccountId: 'olga', signers: { proofs: { [proof.id]: 'passkey', [code.id]: 'code' } } } })
  const [laptop, tablet, cem] = [createLogIdentity(), createLogIdentity(), createLogIdentity()], { home, page, ann, ben, joins, writes } = all
  for (const who of [laptop, tablet]) await says(home.owner, { relation: 'admit', principalHex: who.id, accountId: 'olga' })
  await says(home.owner, { relation: 'admit', principalHex: cem.id }, grant(`pid:${cem.id}`, 'writer'))
  const own = new Map<LogPrincipalIdentity, LogApplicationSession>()
  for (const who of [ann, ben, cem, phone, laptop, tablet]) own.set(who, (await joins(who)).own)
  const b = await page.device(ben), stands = (...who: LogPrincipalIdentity[]) => who.map(({ id }) => b.session.authority!.can(id, 'write', PAGE, Date.now()))
  expect(await writes(b)).toBe(true)
  expect(stands(ann, ben, phone, laptop, tablet)).toEqual([true, true, true, true, true])
  /** Only this one is open from now on, and those who read the page. */
  const alone = async (who: LogPrincipalIdentity) => { await home.owner.close(); await page.owner.close(); for (const [one, app] of own) if (one !== who) await app.close(); return own.get(who)! }
  const hears = (who: readonly LogPrincipalIdentity[], is: readonly boolean[]) => until(async () => { await b.sync(); return stands(...who) }, is, 10_000)
  return { ...all, own, b, cem, phone, laptop, tablet, alone, stands, hears }
}

/** A new device that signs in at the Home as Olga. */
async function signIn(home: Awaited<ReturnType<typeof olgas>>['home'], who: LogPrincipalIdentity): Promise<LogApplicationSession> {
  const app = await home.device(who)
  await app.join({ accountId: 'olga', attestation: home.host.issueJoinAttestation(home.genesis.logId, { deviceHex: who.publicKeyHex, accountId: 'olga', issuedAtMs: Date.now() }) })
  await app.sync()
  return app
}

it('of three devices only the third is there, which signs nothing: whom it removes is out on another page within seconds', async () => {
  const { page, ann, ben, cem, tablet, alone, hears, writes, b } = await olgas(), t = await alone(tablet), a = await page.device(ann)
  const { stands } = await t.removeDevice(ann.id), from = Date.now()
  expect(stands).toEqual({ in: 'everywhere', waitsFor: [] })
  await hears([ann, ben], [false, true])
  expect(Date.now() - from).toBeLessThan(5_000)
  // The same for a right alone
  await says(t, { relation: 'revoke_grant', subject: `pid:${cem.id}`, role: 'writer', target: PAGE })
  await hears([cem, tablet, ben], [false, true, true])
  expect(await writes(a)).toBe(false)
  const late = await a.write('notes', 'add', { text: 'still here' }).catch(() => null)
  await a.sync().catch(() => undefined)
  await b.sync()
  expect(late === null ? undefined : b.session.knownFact('app', late.id)).toBeUndefined()
}, 60_000)

it('whoever signs takes somebody out by one call, though nothing syncs after it', async () => {
  const { home, ann, cem, laptop, tablet, stands, b } = await olgas()
  for (const { id } of [tablet, laptop, cem, ann]) {
    await home.owner.removeDevice(id)
    await until(async () => { await b.sync(); return b.session.authority!.can(id, 'write', PAGE, Date.now()) }, false, 5_000)
  }
  expect(stands(tablet, laptop, cem, ann)).toEqual([false, false, false, false])
}, 60_000)

it('the same between two services, by a device that has both logs open', async () => {
  const { page, ann, ben, tablet, alone, stands, b } = await olgas(service(), service()), t = await alone(tablet), there = await page.device(tablet)
  await t.removeDevice(ann.id)
  there.hearFrom(t)
  await until(async () => { await t.sync(); await there.sync(); await b.sync(); return stands(ann, ben) }, [false, true])
}, 60_000)

it('a phone that signs is lost, and a new one with nothing but the passkey locks it out everywhere at once', async () => {
  const { home, ann, ben, phone, laptop, tablet, alone, hears, stands } = await olgas(), t = await alone(tablet)
  // By itself this device can't: the phone could say the same of it
  const mine = await t.removeDevice(phone.id)
  expect(mine.stands).toEqual({ in: 'here', waitsFor: [] })
  await new Promise(r => setTimeout(r, 1_500))
  await hears([phone, ben], [true, true])
  const { stands: now } = await t.removeDevice(phone.id, { proofs: [passkey] })
  expect(now).toEqual({ in: 'everywhere', waitsFor: [] })
  await hears([phone, laptop, tablet, ben], [false, true, true, true])
  // Whoever has the phone goes on signing, and says that Ann is gone
  const thief = await home.device(phone).catch(() => null)
  await thief?.session.signRights().catch(() => null)
  await new Promise(r => setTimeout(r, 1_500))
  await hears([ann, phone, tablet], [true, false, true])
  expect(stands(laptop)).toEqual([true])
}, 90_000)

/** A window with this passkey: one yes for all that it is asked together, or a no. */
function windowOf(key: LogPrincipalIdentity, agrees = true) {
  const asked: ApprovalAsk[] = [], from = 'https://namlu.example'
  let sealed = 0, answer!: () => void, refuse!: (why: Error) => void
  const yes = new Promise<void>((resolve, reject) => { answer = resolve; refuse = reject })
  const approver: Approver = { async ask(ask) {
    asked.push(ask)
    if (ask.more !== true) { if (agrees) answer(); else refuse(new Error('declined')) }
    await yes
    return { publicKey: key.publicKey, askedFrom: from, seal: async ({ at, seed }) => {
      sealed++
      const parts = draftParts({ ...ask.draft, approved: { from } }, seed)
      return sealEntries([entryId({ log: hexToBytes(ask.log), domain: ask.domain, by: hexToBytes(key.id), at }, entryRoot(seed, parts))], key.signingSeed)[0]!
    } }
  } }
  return { approver, asked, sealed: () => sealed }
}

it('the passkey in the approval window is asked once for the word and the step, and sees whom that puts out', async () => {
  const { ben, phone, tablet, alone, hears } = await olgas(), t = await alone(tablet)
  const no = windowOf(passkey, false)
  await expect(t.removeDevice(phone.id, { approved: no.approver })).rejects.toThrow('declined')
  // Gone at home, and nothing was signed for anybody else
  expect([no.sealed(), no.asked.length]).toEqual([0, 2])
  await hears([phone], [true])
  const other = windowOf(createLogIdentity())
  await expect(t.removeDevice(phone.id, { approved: other.approver })).rejects.toThrow('APPROVAL_OTHER_PASSKEY')
  expect(other.sealed()).toBe(0)
  const yes = windowOf(passkey), done = t.removeDevice(phone.id, { approved: yes.approver })
  await until(async () => yes.asked.length, 2)
  const [word, step] = yes.asked as [ApprovalAsk, ApprovalAsk], root = bytesToHex(word.draft.vote!.root.root)
  expect([word.domain, word.more, step.domain, step.more, step.draft.says?.length]).toEqual([votesDomain('authority'), true, 'authority', undefined, 1])
  const shown = readShown(decodeKernelCbor((await t.approvalObject({ row: root }))!) as EntryPart)!
  expect([shown.of, shown.word, bytesToHex(shown.root), shown.rows]).toEqual([null, null, root, [{ path: ['registers', `m/revoked/${phone.id}`], taker: null }]])
  expect(readRows(shown, null).given.rows.map(r => r.found !== false)).toEqual([true])
  expect(await t.approvalObject({ row: 'ab'.repeat(32) })).toBe(null)
  const { stands, refusedFromMs } = await done
  expect([stands, yes.sealed()]).toEqual([{ in: 'everywhere', waitsFor: [] }, 2])
  // One key alone: the step waits for its days
  expect(refusedFromMs).toBeGreaterThan(Date.now() + 86_400_000)
  await hears([phone, tablet, ben], [false, true, true])
}, 90_000)

it('the window says itself whom it locks out and who comes in, and nothing else counts by its yes', async () => {
  const { ben, phone, tablet, alone, hears } = await olgas(undefined, undefined, async creator => createLogIdentity({ signingSeed: await testPasskey(1).derive(approvalPurpose(creator)) })), t = await alone(tablet)
  const window = testApprovalWindow({ origin: 'https://namlu.example' })
  expect((await t.removeDevice(phone.id, { approved: window.approver })).stands).toEqual({ in: 'everywhere', waitsFor: [] })
  const facts = window.shown.map(({ yes, writes }) => [yes, writes.map(w => { const is = Object.fromEntries(w.facts); return [w.title, is['Device'], is['Takes its place'], is['No longer signs'], is['New device that signs']] })])
  expect(facts).toEqual([['Lock it out', [['Lock out this device, everywhere, now?', phone.id, tablet.id, phone.id, tablet.id]]]])
  await hears([phone, tablet, ben], [false, true, true])
}, 90_000)

it('a passkey is asked once, also with no service within reach: its word goes out with the removal', async () => {
  const { home, ben, phone, tablet, alone, hears } = await olgas()
  await (await alone(tablet)).close()
  let there = true
  const t = await home.device(tablet, () => there)
  there = false
  expect((await t.removeDevice(phone.id, { proofs: [passkey] })).stands.in).toBe('here')
  await hears([phone, tablet], [true, true])
  there = true
  await until(async () => { await t.sync().catch(() => undefined); return (await t.removalStands(phone.id)).in }, 'everywhere')
  await hears([phone, tablet, ben], [false, true, true])
}, 60_000)

it('whoever stole a phone that signs puts out the new one: with passkey and code the owner has it all back', async () => {
  const { home, ann, ben, phone, laptop, tablet, own, joins, hears } = await olgas(), thief = home.owner, t = own.get(tablet)!
  await thief.removeDevice(laptop.id)
  await until(async () => { await thief.sync(); return (await thief.removalStands(laptop.id)).in }, 'everywhere')
  await hears([laptop, tablet, ben], [false, true, true])
  await t.sync()
  const { stands, refusedFromMs } = await t.removeDevice(phone.id, { proofs: [passkey, code] })
  expect([stands.in, refusedFromMs! <= Date.now() + 1_000]).toEqual(['everywhere', true])
  await hears([phone, tablet], [false, true])
  // The tablet signs from now on. Whatever the phone says of the Home counts nowhere
  await expect(thief.removeDevice(ann.id)).rejects.toThrow()
  await thief.session.signRights().catch(() => null)
  const anew = createLogIdentity()
  await says(t, { relation: 'admit', principalHex: anew.id, accountId: 'olga' })
  await joins(anew, t)
  await hears([phone, anew, tablet, ann, ben], [false, true, true, true, true])
}, 120_000)

it('an administrator puts the owner out neither at home nor elsewhere, and no service passes on what isn\'t so', async () => {
  const { home, ann, ben, phone, laptop, tablet, own, alone, hears } = await olgas()
  await says(home.owner, grant(`pid:${ann.id}`, 'admin'))
  await until(async () => { await home.owner.sync(); await own.get(ann)!.sync(); return (await own.get(ann)!.session.seatFor('home', ['admin'])) !== null }, true)
  const admin = await alone(ann)
  for (const who of [phone, laptop, tablet]) await expect(admin.removeDevice(who.id)).rejects.toThrow()
  expect((await admin.removeDevice(ben.id)).stands.in).toBe('everywhere')
  // Said of a state that never was
  const step = admin.session.authority!.latest().registers.signers.step, at = Date.now()
  const vote = await signedVote(ann, { logId: home.genesis.logId, domain: 'authority', at, root: { through: at, authority: at, root: new Uint8Array(32).fill(7) }, under: step })
  expect(await home.host.submitEntries(home.genesis.logId, { domain: votesDomain('authority'), items: [vote] })).toMatchObject([{ ok: false }])
  await hears([phone, laptop, tablet, ben], [true, true, true, false])
}, 60_000)

it('a thief with the passkey puts a device in the place of the owner\'s phone, and the phone with the code has everything back', async () => {
  const { home, page, ann, ben, b, phone, laptop, tablet, own, hears, stands } = await olgas(), thief = createLogIdentity(), z = await signIn(home, thief)
  const mine = home.owner
  await own.get(laptop)!.close(); await own.get(tablet)!.close()
  expect((await z.removeDevice(phone.id, { proofs: [passkey] })).stands).toEqual({ in: 'everywhere', waitsFor: [] })
  const way = (who: LogPrincipalIdentity, app: LogApplicationSession) => new LogEntrance({ host: page.host, logId: page.genesis.logId, identity: who }).join({ seatOf: app.session, source: 'home', audiences: ['writer'] }, app.session.seatSecrets)
  await way(thief, z)
  await hears([thief, phone, laptop, ann, ben], [true, false, true, true, true])
  // Whoever looks at the page's people sees a device replaced, and nobody new
  expect(b.members().find(m => m.principalHex === thief.id)).toMatchObject({ replaces: phone.id })
  expect(b.members().filter(m => m.replaces !== undefined)).toHaveLength(1)
  // The word is used up
  const second = createLogIdentity(), y = await signIn(home, second)
  await expect(way(second, y)).rejects.toThrow()
  expect(Object.keys(z.whoSigns().devices)).toEqual([phone.id])
  // The phone is told, though it is let in nowhere any more
  await mine.sync()
  expect(mine.wasRemoved()).toMatchObject({ byHex: thief.id, own: true, signs: true })
  // Its key and the code are two of the owner's keys: a new device on the same phone, with nobody to wait for
  const anew = createLogIdentity(), n = await signIn(home, anew)
  const { stands: gone } = await n.removeDevice(thief.id, { proofs: [phone, code] })
  expect(gone.in).toBe('everywhere')
  expect(Object.keys(n.whoSigns().devices)).toEqual([anew.id])
  await until(async () => { await n.sync(); return (await n.session.seatFor('home', ['writer'])) !== null }, true)
  await way(anew, n)
  await hears([thief, anew, laptop, ann, ben], [false, true, true, true, true])
  // And the passkey goes, so that it does this no second time
  const fresh = createLogIdentity()
  expect((await n.changeSigners([{ proofs: { [fresh.id]: 'passkey', [code.id]: 'code' }, helpers: null }], { with: [anew, code] })).step).not.toBe(null)
  const third = createLogIdentity(), x = await signIn(home, third)
  // With nobody there who signs. The passkey that was replaced says nothing
  await n.close()
  expect((await x.removeDevice(anew.id, { proofs: [passkey] })).stands.in).toBe('here')
  await new Promise(r => setTimeout(r, 1_500))
  await b.sync()
  expect(stands(anew)).toEqual([true])
}, 180_000)

it('a phone that signs put out the owner\'s new device: once the passkey speaks, that one is in the phone\'s place', async () => {
  const { page, phone, tablet, own, home, hears } = await olgas(), t = own.get(tablet)!, there = await page.device(tablet)
  // Said by the phone alone, of a state that its Home never had
  const regs = home.owner.session.authority!.latest().registers
  expect(regs.signers.step.number).toBe(0)
  await home.owner.removeDevice(tablet.id)
  await hears([tablet, phone], [false, true])
  const anew = createLogIdentity(), n = await signIn(home, anew)
  await n.removeDevice(phone.id, { proofs: [passkey] })
  await new LogEntrance({ host: page.host, logId: page.genesis.logId, identity: anew }).join({ seatOf: n.session, source: 'home', audiences: ['writer'] }, n.session.seatSecrets)
  await hears([anew, phone, tablet], [true, false, false])
  await t.close(); await there.close()
}, 120_000)
