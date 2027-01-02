/**
 * What a page does now and then about who somebody is: a device is confirmed, or takes a page back (docs/AUTHORITY_MODEL.md §2.15), a keyring is enrolled, somebody is invited or goes, and
 * who signs for the log is changed. Loaded with the first of these, so a page that starts has none of it.
 */
import { accountSubject, askNow, CONFIRMED_CAPABILITIES, fromOf, standsAlone, subjectKind, type SignerChange } from '@chronolog/authority'
import { subjectsOf } from './authority-rights.js'
import { bytesToHex, decodeUtf8, principalOf, utf8, type PrincipalId, type StepName, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { importSigningPrivateKey } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import { admitKeyringAs, confirmersOf } from './authority-asked.js'
import { deviceSubjectOf, isKeyringScope } from './authority-values.js'
import { inviteAccountDigest, type AuthorityRegisters, type JoinRequest } from './authority-registers.js'
import { inviteIdOf } from './authority-credentials.js'
import type { AuthorityAssertion, AuthorityGenesis } from './authority-statements.js'
import type { ConfirmNeeds, TakenOver } from './device-confirm.js'
import type { Comparing } from './device-number.js'
import type { KeyringEnrollment, LogApplicationSession, LogInvitation, RemovalOptions, Removed, SeatOfPerson } from './log-application.js'
import { openGroupLockbox, type LogPrincipalIdentity } from './log-session-identity.js'
import type { AuthorityFactResult } from './log-session-types.js'
import type { LogSession, SubmitAuthorityOptions } from './log-session.js'
import type { NumberAttempts, NumberHistory } from './short-number.js'
import type { Approver } from './log-approver.js'
import { answers, answerWith, askedFor, asksFor, cameOf, changeSigners as askWith, letGo, letIn, signersWaiting, signsHere, stepAtOnce, type OwnersKey, type SignersAnswer } from './signer-steps.js'

/** The authority as a session has it now. */
type Now = ReturnType<NonNullable<LogSession['authority']>['latest']>

/** What these acts take from the app beside what anybody can call. */
export interface DeviceActsDesk {
  readonly app: LogApplicationSession
  readonly genesis: AuthorityGenesis
  readonly store: BytesStore
  /** The number that a person is comparing. */
  readonly comparing: Comparing
  regs(): AuthorityRegisters
  readonly keyTime: (at: Now) => number
  clock(): number
  emitStatus(): void
  authority(assertions: readonly AuthorityAssertion[], options?: Omit<SubmitAuthorityOptions, 'authorTimeMs'>): Promise<{ readonly factId: string; readonly sent: boolean }>
  submitAs(author: OwnersKey, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult>
  refused(code: string, reason: string): Error
  letSignToo(id: PrincipalId): Promise<void>
  /** What stood in the way of a step that comes along with something else is no mistake here. */
  readonly notOnSigners: (error: unknown) => void
  takesBack(keyring: string, keep: boolean): AuthorityAssertion
  goneBy(removal: AuthorityAssertion): ReadonlySet<PrincipalId>
  keyedWithout(keys: ReadonlySet<PrincipalId>): string[]
  startEpochs(groups: readonly string[], change: { readonly removed: ReadonlySet<PrincipalId>; readonly before: readonly AuthorityAssertion[]; readonly along: readonly LogPrincipalIdentity[] }): Promise<{ readonly sent: boolean }>
  /** `added`: whom the same act lets in. */
  remove(removal: AuthorityAssertion, added?: ReadonlySet<PrincipalId>): Promise<void>
  /** The role that somebody who waits gets if nobody names another. */
  requestedRole(request: JoinRequest): string | null
  handOnKeys(): Promise<void>
  deliverKeys(to: PrincipalId): Promise<unknown>
  expectReader(): void
  /** Whether a device governs the log and isn't one of those that sign. */
  shouldSign(id: PrincipalId): boolean
  /** Sign the authority as it stands, for whoever goes by it, where this device does that. */
  signRights(): Promise<void>
  syncSoon(): void
}

/** How many places an invitation names (`LogInvitation.also`), the host in use among them. */
const INVITE_HOSTS = 2

const NO_ONE: ReadonlySet<PrincipalId> = new Set()
const numbersFile = () => import(/*! @chronolog-lazy */ './device-number.js')
const keyringError = (code: string, reason: string): Error => Object.assign(new Error(`${code}: ${reason}`), { code })

/** Null: nobody has to confirm this device, or its person may do no more than it can already. */
export function confirmNeeds({ genesis, app: { id: device }, keyTime }: DeviceActsDesk, now: Now): ConfirmNeeds | null {
  const { registers: regs, state } = now, at = keyTime(now)
  const who = confirmersOf(genesis, regs, state, device, at)
  const has = new Set(subjectsOf(state, deviceSubjectOf(device), at)), more = [...regs.grants.values()].some(g => has.has(g.subject) && (g.untilMs ?? at) >= at && regs.roleDefs.get(g.role)?.caps.some(cap => CONFIRMED_CAPABILITIES.has(cap)) === true)
  if (who === null || !more) return null
  const passkeys = who.keys.filter(key => regs.signers.proofs[key] === 'passkey' || regs.keyringScopes.get(key) === 'passkey').length
  const asked = [...regs.signersAsks.values()].find(a => a.author === device && a.since !== null), dueMs = asked === undefined ? null : askNow({ signers: regs.signers, before: regs.signersBefore }, asked).dueMs
  return {
    by: [
      ...(passkeys > 0 ? ['passkey' as const] : []), ...(who.keys.length > passkeys ? ['code' as const] : []), ...(who.devices.length > 0 ? ['device' as const] : []),
      ...(who.others.length > 0 ? ['administrator' as const] : []), ...(who.alone ? ['days' as const] : []),
    ],
    ...(dueMs !== null ? { waitsUntilMs: dueMs } : {}),
  }
}

const needsNow = (desk: DeviceActsDesk): ConfirmNeeds | null => { const at = desk.app.session.authority?.latest(); return at === undefined || at.registers.settledJoins.get(desk.app.id) !== false ? null : confirmNeeds(desk, at) }

/** Whoever brings one of their keys along to another act has this device confirmed by it first: by one that this device holds if it can, else by one that a window asks for. */
async function confirmedBy(desk: DeviceActsDesk, keys: readonly OwnersKey[]): Promise<void> {
  const at = desk.app.session.authority?.latest(), me = desk.app.id
  if (keys.length === 0 || at === undefined || needsNow(desk) === null) return
  const who = confirmersOf(desk.genesis, at.registers, at.state, me, desk.keyTime(at)), may = new Set<string>([...who?.keys ?? [], ...who?.devices ?? [], ...who?.others ?? []])
  const key = keys.find(k => 'id' in k && may.has(k.id)) ?? keys.find(k => !('id' in k))
  if (key !== undefined) await confirmDevice(desk, me, { with: key })
}
const atHand = ({ proofs = [], approved }: RemovalOptions): readonly OwnersKey[] => approved === undefined ? proofs : [...proofs, approved]

/** `LogApplicationSession.approveJoin`. */
export async function approveJoin(desk: DeviceActsDesk, id: PrincipalId, role: string | undefined): Promise<void> {
  const request = desk.app.session.authority?.latest().registers.joinRequests.get(id)
  if (request === undefined) throw Object.assign(new Error('JOIN_REQUEST_UNKNOWN'), { code: 'JOIN_REQUEST_UNKNOWN' })
  const fixed = role === 'inherit' ? null : (role ?? desk.requestedRole(request)), approve: AuthorityAssertion = { relation: 'approve_join', principalHex: id, ...(fixed !== null ? { role: fixed } : {}) }
  if (request.signIn !== undefined) await desk.remove(approve, new Set([id]))
  else await desk.authority([approve])
  await desk.handOnKeys()
  if (request.signIn !== undefined) await removed(desk, request.signIn.lost, {})
  await desk.letSignToo(id)
}

/** The takeover that this device can take back (`LogApplicationSession.takeBack`). */
export function takeBackOf(over: readonly TakenOver[]): TakenOver & { readonly back: NonNullable<TakenOver['back']> } {
  for (const one of over) if (one.back !== null) return { ...one, back: one.back }
  throw Object.assign(new Error('TAKEOVER_UNKNOWN: nobody took this page over from this device'), { code: 'TAKEOVER_UNKNOWN' })
}

/** `LogApplicationSession.confirmDevice`. */
export async function confirmDevice(desk: DeviceActsDesk, principalHex: string, options: { readonly with?: OwnersKey; readonly lost?: readonly string[] }): Promise<{ readonly confirmed: boolean; readonly waitsUntilMs: number | null }> {
  const { app } = desk
  const regs = desk.regs(), id = principalOf(principalHex)
  if (id === app.id && options.with === undefined) {
    if (needsNow(desk) === null) return { confirmed: true, waitsUntilMs: null }
    const lost = options.lost ?? [], changes = [letIn(regs, id), ...(lost.length > 0 ? [{ remove: lost.map(principalOf).sort() }] : [])], asked = askedFor(regs, changes)
    const { step, dueMs } = asked === null ? await app.changeSigners(changes) : { step: null, dueMs: signersWaiting(regs).find(w => w.ask === asked)!.dueMs }
    return { confirmed: step !== null, waitsUntilMs: step === null ? dueMs : null }
  }
  const accountId = regs.accounts.get(id), confirm: AuthorityAssertion = { relation: 'admit', principalHex: id, ...(accountId !== undefined ? { accountId } : {}) }
  if (accountId === undefined) throw Object.assign(new Error('DEVICE_UNKNOWN: no device of anybody\'s here'), { code: 'DEVICE_UNKNOWN' })
  // A step that nothing but a sign-in made gets the yes that it lacked. It confirms for the other pages too, where its author is on this log's lists
  const step = [...regs.takeovers].find(([, taken]) => taken.device === id)?.[0], made = step === undefined ? undefined : regs.signerSteps.get(step), before = step === undefined ? undefined : regs.signersBefore.get(step)?.signers.step
  const says: AuthorityAssertion = made === undefined || before === undefined ? confirm : { relation: 'signers_say', ask: made.ask, word: { yes: true }, step: { number: before.number, hash: before.hash } }
  if (options.with === undefined) { await desk.authority([says]); await compared(desk, id, true) }
  else {
    const res = await desk.submitAs(options.with, [says])
    if (!res.ok) throw desk.refused(res.code, 'reason' in res ? String(res.reason) : '')
  }
  await desk.letSignToo(id)
  desk.emitStatus()
  return { confirmed: true, waitsUntilMs: null }
}

async function numbers({ app, store }: DeviceActsDesk): Promise<{ readonly attempts: NumberAttempts; readonly kept: () => Promise<void> }> {
  const { deviceNumberTopic, NumberAttempts, NO_NUMBERS } = await numbersFile(), key = `la/${app.logId}/device-numbers`, raw = await store.get(key)
  let kept = Promise.resolve()
  return { attempts: new NumberAttempts(deviceNumberTopic(app.logId), raw === null ? NO_NUMBERS : JSON.parse(decodeUtf8(raw)) as NumberHistory, h => { kept = store.put(key, utf8(JSON.stringify(h))) }), kept: () => kept }
}

/** `LogApplicationSession.compareDevice`. */
export async function compareDevice(desk: DeviceActsDesk, principalHex: string): Promise<string> {
  const { app } = desk
  const device = principalOf(principalHex), { deviceNumber, deviceNumberLink } = await numbersFile(), { attempts, kept } = await numbers(desk)
  const { number, attempt } = await deviceNumber(deviceNumberLink(app.signals, device), device, attempts)
  await kept()
  desk.comparing.now = { device, attempt }
  return number
}

/** What came of a comparison: nothing was compared, the numbers were the same, or they weren't. */
export async function compared(desk: DeviceActsDesk, device: PrincipalId, same: boolean): Promise<void> {
  const { app } = desk
  const comparing = desk.comparing.now?.device === device ? desk.comparing.now : null
  desk.comparing.now = null
  if (comparing === null && (!same || await desk.store.get(`la/${app.logId}/device-numbers`) === null)) return
  const { attempts, kept } = await numbers(desk)
  if (comparing === null) attempts.provenOtherwise()
  else attempts.compared(comparing.attempt, same)
  await kept()
}

/** What this device does for the signers unasked, after a sync. */
export async function tendSigners(desk: DeviceActsDesk): Promise<void> {
  const at = desk.app.session.authority?.latest()
  if (at === undefined) return
  await renewVoter(desk, at)
  await countDays(desk, at)
  await affirmStep(desk, at)
}

/**
 * A service that lost its votes asks for another key in place of its own. The first of the owner's devices that has given it
 * back what it holds says yes unasked: only the old key can ask for that, and it hands on no more than it had.
 */
async function renewVoter({ app, notOnSigners }: DeviceActsDesk, { registers: regs }: Now): Promise<void> {
  if (app.session.owesRestored || !(app.id in regs.signers.devices)) return
  for (const [id, { author, after, changes: [change, ...others], yes }] of regs.signersAsks) {
    if (after !== regs.signers.step.number || others.length > 0 || change === undefined || !('service' in change) || change.service !== author || change.with === null || yes.includes(app.id)) continue
    await app.answerSigners(id).catch(notOnSigners)
  }
}

/** What waits for the days of a sign-in and has `me` among those who count them (`Confirmers.others`): with whom that person's own service can't decide it alone. */
function daysToCount(genesis: AuthorityGenesis, regs: AuthorityRegisters, state: Now['state'], me: PrincipalId, at: number): { readonly ask: string; readonly sinceMs: number }[] {
  return [...regs.signersAsks].flatMap(([ask, { author, after, since, yes, over }]) => {
    if (after !== regs.signers.step.number || since === null || yes.some(key => key !== author) || over.includes(me)) return []
    const who = confirmersOf(genesis, regs, state, author as PrincipalId, at)
    return who?.alone === true && who.others.includes(me) ? [{ ask, sinceMs: since }] : []
  })
}

/**
 * Somebody else's device waits for the days of its sign-in, and this one may let people in: it says when they are over, by its own clock from when it
 * first heard of it. Else that person's service, which vouched for the sign-in, would count them alone.
 */
async function countDays(desk: DeviceActsDesk, at: Now): Promise<void> {
  const { app } = desk
  if (at.registers.signersAsks.size === 0) return
  const { signers } = at.registers, waits = daysToCount(desk.genesis, at.registers, at.state, app.id, desk.keyTime(at))
  if (waits.length === 0) return
  const key = `la/${app.logId}/days`, raw = await desk.store.get(key), had = raw === null ? {} : JSON.parse(decodeUtf8(raw)) as Record<string, number>, now = desk.clock()
  const seen = Object.fromEntries(waits.map(({ ask, sinceMs }) => [ask, had[ask] ?? Math.max(now, sinceMs)]))
  if (waits.some(({ ask }) => !(ask in had))) await desk.store.put(key, utf8(JSON.stringify(seen)))
  const over = waits.find(({ ask }) => seen[ask]! + signers.waitMs <= now)
  if (over === undefined) return
  const { number, hash } = signers.step, from = seen[over.ask]!
  await desk.authority([{ relation: 'signers_say', ask: over.ask, word: { from, to: from + signers.waitMs }, step: { number, hash } }]).catch(desk.notOnSigners)
}

/**
 * Somebody whom none of the lists has took the page back for its owner. Everything is as it was, but whoever only reads the steps doesn't know them. So the
 * first of the owner's devices that stands on the lists again says yes to that step.
 */
async function affirmStep(desk: DeviceActsDesk, { registers: regs }: Now): Promise<void> {
  const { app } = desk
  if (!(app.id in regs.signers.devices)) return
  for (const { number } of regs.signers.former) {
    const before = regs.signersBefore.get(String(number))?.signers, made = regs.signerSteps.get(String(number))
    if (!standsAlone(regs.signers, number) || regs.takeovers.has(String(number)) || before === undefined || made === undefined || !(app.id in before.devices)) continue
    await desk.authority([{ relation: 'signers_say', ask: made.ask, word: { yes: true }, step: { number: before.step.number, hash: before.step.hash } }]).catch(desk.notOnSigners)
  }
}

/** `LogApplicationSession.enrollKeyring`. */
export async function enrollKeyring(desk: DeviceActsDesk, keyring: LogPrincipalIdentity, options: { readonly scope: string; readonly role?: string; readonly insteadOf?: string; readonly keep?: boolean; readonly hostHeld?: false }): Promise<KeyringEnrollment> {
  const { app } = desk
  // A keyring is labelled by its scope, never by an account (`keyring:<scope>` names none)
  if (typeof (options as unknown) === 'string') throw keyringError('KEYRING_SCOPE_REQUIRED', 'enrollKeyring takes { scope, role?, insteadOf? }, not an account label')
  if (!isKeyringScope(options?.scope)) throw keyringError('KEYRING_SCOPE_INVALID', 'name what the keyring is kept for: lowercase letters, digits and . _ : -')
  const principalHex = keyring.id, owner = (): string | null => app.session.authority?.latest().registers.keyringOwners.get(principalHex)?.accountId ?? null
  const mine = bytesToHex(keyring.wrapPublicKey)
  const existing = app.members().find(m => m.principalHex === principalHex)
  const created = existing === undefined
  let repaired = false
  if (existing === undefined) {
    const admitted: AuthorityAssertion[] = [...admitKeyringAs(principalHex, options.role ?? 'reader', options.scope, options.hostHeld), { relation: 'member_wrap_key', principalHex, wrapKeyHex: mine }]
    const removal = options.insteadOf === undefined ? null : desk.takesBack(options.insteadOf, options.keep === true), gone = removal === null ? NO_ONE : desk.goneBy(removal)
    // A keyring that puts another in its own place is out with this entry, and can't hand on keys afterwards: they go with it
    const heir = removal?.relation === 'revoke_keyring' && removal.principalHex === app.id ? { principalHex, wrapKeyHex: mine } : undefined
    const { sent } = removal === null ? await desk.authority(admitted, { along: [keyring] })
      : await desk.startEpochs(desk.keyedWithout(gone), { removed: heir === undefined ? gone : new Set([...gone, app.id]), before: [...admitted, removal], along: [keyring], ...(heir === undefined ? {} : { heir }) })
    // Its keys follow with the first sync that reaches a service
    if (!sent || heir !== undefined) return { created, repaired, sent, accountId: owner() }
  } else if (existing.accountId !== undefined) {
    throw keyringError('KEYRING_ACCOUNT_CONFLICT', `the keyring's key is a member as ${existing.accountId}, not a keyring`)
  } else if (existing.keyringScope !== options.scope) {
    throw keyringError('KEYRING_SCOPE_CONFLICT', existing.keyringScope === undefined
      ? "the keyring's key is a member, not a keyring"
      : `the keyring is kept for ${existing.keyringScope}, not ${options.scope}`)
  } else if (options.insteadOf !== undefined && app.members().some(m => m.principalHex === principalOf(options.insteadOf!))) {
    await desk.remove(desk.takesBack(options.insteadOf, options.keep === true))
  }
  const onLog = app.session.authority?.latest().registers.wrapKeys.get(principalHex)
  if (onLog === undefined) {
    const res = await desk.submitAs(keyring, [{ relation: 'wrap_key', wrapKeyHex: mine }])
    if (!res.ok) throw Object.assign(new Error(`${res.code}: ${'reason' in res ? String(res.reason) : ''}`), { code: res.code })
    repaired = !created
  } else if (onLog !== mine) {
    throw keyringError('KEYRING_WRAP_KEY_CONFLICT', 'the log holds another wrap key for this keyring')
  }
  // For a freshly created keyring the host cannot already hold lockboxes for it: skip the
  // pre-delivery `listLockboxes` round-trip and deliver directly when this device holds keys to seal.
  const needsDelivery = created ? hasDeliverableKeys(desk, keyring) : (await keyringLockboxes(desk, keyring)).missing > 0
  if (needsDelivery) {
    // A delivery the host did not take is the same answer as keys still missing: enroll again
    await desk.deliverKeys(principalHex).catch((error: unknown) => {
      const cause = error instanceof Error ? error.message : String(error)
      throw Object.assign(keyringError('MEMBER_KEYS_NOT_STORED', `the host did not take the keyring's lockboxes (${cause})`), { cause: error })
    })
    if ((await keyringLockboxes(desk, keyring)).missing > 0) {
      throw keyringError('MEMBER_KEYS_NOT_STORED', 'the host does not hold every lockbox of the keyring yet')
    }
    repaired ||= !created
  }
  return { created, repaired, sent: true, accountId: owner() }
}

/** Whether this device holds any epoch key for a group `keyring` is entitled to read. */
function hasDeliverableKeys({ app }: DeviceActsDesk, keyring: LogPrincipalIdentity): boolean {
  const at = app.session.authority?.latest()
  if (at === undefined) throw keyringError('SESSION_NOT_SYNCED', 'the log authority is not loaded')
  for (const [group, g] of at.registers.groups) {
    if (!app.holdsGroup(group, keyring.id)) continue
    for (const epoch of g.epochs.keys()) {
      if (app.session.getGroupKey(group, epoch) !== null) return true
    }
  }
  return false
}

/**
 * The keyring's lockboxes the host lacks, of every epoch this device holds of the groups the
 * keyring is entitled to. A box that is there must open, with the keyring's own keys, to the
 * epoch key this device holds: a slot is write-once, so one that does not is a conflict.
 */
async function keyringLockboxes({ app }: DeviceActsDesk, keyring: LogPrincipalIdentity): Promise<{ readonly missing: number }> {
  const at = app.session.authority?.latest()
  if (at === undefined) throw keyringError('SESSION_NOT_SYNCED', 'the log authority is not loaded')
  const held = new Map((await app.session.listLockboxes(keyring.id, keyring)).map(lb => [`${lb.group}@${lb.epoch}`, lb]))
  let missing = 0
  for (const [group, g] of at.registers.groups) {
    if (!app.holdsGroup(group, keyring.id)) continue
    for (const epoch of g.epochs.keys()) {
      if (app.session.getGroupKey(group, epoch) === null) continue
      const lb = held.get(`${group}@${epoch}`)
      if (lb === undefined) { missing += 1; continue }
      // What opens is the epoch's key: the box names the epoch by it
      if (!await openGroupLockbox({ logId: app.logId, lockbox: lb, identity: keyring }).then(() => true, () => false)) {
        throw keyringError('KEYRING_LOCKBOX_CONFLICT', `the host holds a lockbox of ${group} epoch ${epoch} for this keyring that does not open to the epoch's key`)
      }
    }
  }
  return { missing }
}

/** `LogApplicationSession.createInvite`. */
export async function createInvite(desk: DeviceActsDesk, params: Parameters<LogApplicationSession['createInvite']>[0]): Promise<LogInvitation> {
  const { app } = desk
  if (app.session.host === null) throw new Error('SESSION_NO_HOST')
  const seed = crypto.getRandomValues(new Uint8Array(32))
  const key = await importSigningPrivateKey(seed)
  const publicKeyHex = bytesToHex(key.publicKey())
  key.destroy()
  const maxUses = params.maxUses ?? 1
  // The service judges expiry by its clock: a week by that clock, whatever this device's says
  const expiresAtMs = params.expiresAtMs ?? app.session.nowMs() + 7 * 24 * 60 * 60 * 1000
  const { factId, sent } = await desk.authority([{
    relation: 'invite', publicKeyHex, role: params.role, maxUses, expiresAtMs,
    ...(params.accountId !== undefined ? { accountDigest: inviteAccountDigest(app.logId, params.accountId) } : {}),
  }])
  if (!sent) {
    const taken = await app.session.changeSent(factId, params.signal).catch(async (err: unknown) => { await app.session.takeBackChange(factId); throw err })
    if (!taken) throw desk.refused('INVITE_REFUSED', 'the invitation has no effect: this device may not invite any more')
  }
  desk.expectReader()
  const also = app.session.hosts.filter(address => address !== app.session.host?.url).slice(0, INVITE_HOSTS - 1)
  return { inviteId: inviteIdOf(publicKeyHex), token: bytesToHex(seed), role: params.role, maxUses, expiresAtMs, ...(also.length > 0 ? { also } : {}) }
}

// Who signs for the log (docs/AUTHORITY_MODEL.md §2.11)

interface With { readonly with?: readonly OwnersKey[] }

/** `LogApplicationSession.changeSigners`. */
export async function changeSigners(desk: DeviceActsDesk, changes: readonly SignerChange[], options: With & { readonly insteadOf?: StepName } = {}): Promise<SignersAnswer> {
  const by = options.with ?? [desk.app.identity]
  return askWith(desk, options.insteadOf === undefined ? await withEnds(desk, changes, by) : changes, by, options.insteadOf)
}

async function withEnds(desk: DeviceActsDesk, changes: readonly SignerChange[], by: readonly OwnersKey[]): Promise<readonly SignerChange[]> {
  const regs = desk.regs(), gone = by[0] === undefined ? null : letGo(regs, changes, 'id' in by[0] ? by[0].id : '')
  const rules = changes.some(c => 'orders' in c && Object.hasOwn(c.orders, AUTHORITY_DOMAIN)) && !changes.some(c => 'goesOn' in c)
  return gone === null && !rules ? changes : [...changes, ...await endsWithout(desk, gone ?? NO_ONE, { silent: !stepAtOnce(regs, by), rules })]
}

async function endsWithout({ app }: DeviceActsDesk, gone: ReadonlySet<string>, how?: Parameters<LogSession['endsWithout']>[1]): Promise<readonly SignerChange[]> {
  const goesOn = await app.session.endsWithout(gone, how)
  return Object.keys(goesOn).length === 0 ? [] : [{ goesOn }]
}

/** `LogApplicationSession.goOnWithout`. */
export async function goOnWithout(desk: DeviceActsDesk, options: With = {}): Promise<SignersAnswer | null> {
  const changes = await endsWithout(desk, NO_ONE)
  return changes.length === 0 ? null : changeSigners(desk, changes, options)
}

/** `LogApplicationSession.answerSigners`. */
export const answerSigners = (desk: DeviceActsDesk, ask: string, options: With & { readonly no?: boolean } = {}): Promise<SignersAnswer> => answerWith(desk, ask, options.with ?? [desk.app.identity], options.no)

/** Ask for these changes, or say yes where somebody asked for them already. */
function wanted(desk: DeviceActsDesk, changes: readonly SignerChange[], by: readonly OwnersKey[]): Promise<SignersAnswer> {
  const asked = askedFor(desk.regs(), changes)
  return asked === null ? changeSigners(desk, changes, { with: by }) : answerSigners(desk, asked, { with: by })
}

/** `LogApplicationSession.letSign`. */
export async function letSign(desk: DeviceActsDesk, device: PrincipalId, proofs: readonly OwnersKey[] = []): Promise<SignersAnswer> {
  await confirmedBy(desk, proofs)
  return wanted(desk, [letIn(desk.regs(), device)], withProofs(desk, proofs))
}

/** This device where it is one of the owner's, and what proofs there are. Without either it asks for itself. */
const withProofs = (desk: DeviceActsDesk, proofs: readonly OwnersKey[]): readonly OwnersKey[] =>
  desk.app.id in desk.regs().signers.devices || proofs.length === 0 ? [desk.app.identity, ...proofs] : proofs

// Who goes

/** `LogApplicationSession.removeDevice`. */
export async function removeDevice(desk: DeviceActsDesk, id: PrincipalId, options: RemovalOptions): Promise<Removed> {
  await confirmedBy(desk, atHand(options))
  const regs = desk.regs()
  if (!regs.revoked.has(id)) await desk.remove(regs.keyringScopes.has(id) ? desk.takesBack(id, true) : { relation: 'revoke_device', principalHex: id })
  return removed(desk, [id], options)
}

/** `LogApplicationSession.removePerson`. */
export async function removePerson(desk: DeviceActsDesk, person: string | SeatOfPerson, options: RemovalOptions): Promise<Removed> {
  await confirmedBy(desk, atHand(options))
  const regs = desk.regs()
  const by = typeof person === 'string' ? [accountSubject(person)] : whoHas(regs, person)
  const accounts = new Set(by.flatMap(who => (subjectKind(who) === 'account' ? [who.slice('acct:'.length)] : [])))
  const all = new Set([...regs.accounts].flatMap(([hex, account]) => (accounts.has(account) ? [hex] : [])))
  for (const who of by) if (subjectKind(who) === 'device') all.add(who.slice('pid:'.length) as PrincipalId)
  for (const [hex, owner] of regs.keyringOwners) if (owner.accountId !== undefined && accounts.has(owner.accountId)) all.add(hex)
  // What works for them goes too
  const theirs = new Set([...regs.worksFor].flatMap(([subject, w]) => (w.person !== undefined && accounts.has(w.person) ? [subject] : [])))
  for (const hex of regs.devices) if (theirs.has(deviceSubjectOf(hex)) || theirs.has(accountSubject(regs.accounts.get(hex) ?? ''))) all.add(hex)
  const keys = new Set([...all].filter(hex => !regs.revoked.has(hex)))
  const removal: AuthorityAssertion = { relation: 'remove_person', ...(typeof person === 'string' ? { accountId: person } : { seat: person }) }
  // Whoever leaves starts no epoch any more: the groups are stale until somebody who stays does
  if (keys.has(desk.app.id)) await desk.authority([removal])
  else if (keys.size > 0 || typeof person !== 'string' || !regs.removedPeople.has(person)) await desk.remove(removal)
  return removed(desk, [...all], options)
}

/** Who is here by this seat: accounts, and keys without one. */
const whoHas = (regs: AuthorityRegisters, [source, seat]: SeatOfPerson): readonly string[] =>
  [...new Set([...regs.groupMembers.values()].flatMap(m => (m.seen?.seat === seat && fromOf(m.group)!.source === source ? [m.member] : [])))]

/** What is left once the log has them out: whoever goes by it hears of it, and a step takes them off the lists. */
export async function removed(desk: DeviceActsDesk, ids: readonly PrincipalId[], { proofs = [], approved, passkey }: RemovalOptions): Promise<Removed> {
  // First: the step may have to wait for days, and whoever goes by this log hears of it now
  const held = proofs.filter((p): p is LogPrincipalIdentity => 'id' in p), theirs = desk.regs().signers.proofs, { session } = desk.app, proof = held.find(p => p.id in theirs)
  const [asked, ...others] = [...approved === undefined ? [] : [approved], ...proofs.filter((p): p is Approver => 'ask' in p)]
  if (proof !== undefined) await session.signEarly(proof, ids)
  if (asked !== undefined) return removedBy(desk, asked, ids, held, others, proof === undefined ? passkeyOf(desk, passkey) : null)
  if (proof === undefined) await desk.signRights()
  return { stands: await session.removalStands(ids), ...await signsNoMore(desk, ids, held) }
}

/** The passkey whose word is asked for: the only one there is, or the one that somebody named. */
function passkeyOf(desk: DeviceActsDesk, named?: string): PrincipalId | null {
  const all = Object.entries(desk.regs().signers.proofs).flatMap(([id, kind]) => (kind === 'passkey' && (named === undefined || id === principalOf(named)) ? [id as PrincipalId] : []))
  if (all.length > 1) throw Object.assign(new Error('REMOVAL_WHICH_PASSKEY: several passkeys sign for this log, so say which one'), { code: 'REMOVAL_WHICH_PASSKEY' })
  return all[0] ?? null
}

/** The same with a passkey in the approval window. This device and `held` say theirs first, so that it is asked once, for all that is left. */
async function removedBy(desk: DeviceActsDesk, approver: Approver, ids: readonly PrincipalId[], held: readonly LogPrincipalIdentity[], others: readonly Approver[], voter: PrincipalId | null): Promise<Removed> {
  const { session, id: me, identity } = desk.app, here = me in desk.regs().signers.devices ? [identity, ...held] : held, left = [approver, ...others], all = [...here, ...left]
  const off = withoutThem(desk, ids, held.length + 1), ends = off === null && stepAtOnce(desk.regs(), all) ? await endsWithout(desk, NO_ONE) : [], changes = off ?? (ends.length > 0 ? ends : null)
  let ask = changes === null ? null : askedFor(desk.regs(), changes), answer: SignersAnswer | null = null
  if (changes !== null && here.length > 0) {
    answer = await wanted(desk, changes, here).catch((error: unknown) => { desk.notOnSigners(error); return null })
    ask = answer?.ask ?? null
  }
  const regs = desk.regs(), says = changes === null || (here.length > 0 && ask === null) ? [] : ask === null ? [asksFor(await withEnds(desk, changes, all), regs.signers.step)] : regs.signersAsks.has(ask) ? [answers(regs, ask)] : []
  const { vote, fact } = await session.askForRemoval(approver, ids, says, voter)
  await vote()
  // A word counts under the step it was given under
  const stands = await session.removalStands(ids), res = await fact()
  if (res?.ok === true) { ask ??= res.entry.id; answer = others.length > 0 ? await answerSigners(desk, ask, { with: others }) : cameOf(desk, ask); if (!res.sent) desk.syncSoon() }
  else if (res !== null) throw Object.assign(new Error(res.code), { code: res.code })
  return { stands, refusedFromMs: off === null ? desk.app.session.nowMs() : answer?.dueMs ?? null }
}

/** What takes keys off the lists, with this device in their place where it signs nothing yet; null: nothing is left to do. `keys`: how many proofs are at hand. */
function withoutThem(desk: DeviceActsDesk, ids: readonly PrincipalId[], keys: number): readonly SignerChange[] | null {
  const regs = desk.regs(), { id: me } = desk.app, listed = ids.filter(id => signsHere(regs, id)), own = !ids.includes(me) && desk.shouldSign(me) ? [letIn(regs, me)] : []
  if (listed.length > 0) return [...own, { remove: listed }]
  // With two of the owner's keys at hand this device signs from now on, in place of those that were removed and still stand there
  const gone = Object.keys(regs.signers.devices).filter(id => regs.revoked.has(id as PrincipalId)).sort()
  return keys > 1 && own.length > 0 ? [...own, ...(gone.length > 0 ? [{ remove: gone }] : [])] : null
}

/** The step that takes keys off the lists, and from when on every reader has it. */
async function signsNoMore(desk: DeviceActsDesk, ids: readonly PrincipalId[], proofs: readonly LogPrincipalIdentity[]): Promise<{ readonly refusedFromMs: number | null }> {
  const regs = desk.regs(), changes = withoutThem(desk, ids, proofs.length), by = withProofs(desk, proofs), listed = ids.some(id => signsHere(regs, id))
  if (changes === null) {
    // Who votes by a role is off with it. Only where the log can't go on without them it takes a step, and these keys may be enough for one
    if (stepAtOnce(regs, by)) await goOnWithout(desk, { with: by })
    return { refusedFromMs: desk.app.session.nowMs() }
  }
  if (listed && !(desk.app.id in regs.signers.devices) && proofs.length === 0) return { refusedFromMs: null }
  const answer = await wanted(desk, changes, by).catch((error: unknown) => { desk.notOnSigners(error); return null })
  return { refusedFromMs: listed ? answer?.dueMs ?? null : desk.app.session.nowMs() }
}
