import { afterEach, describe, expect, it } from 'vitest'
import { authorId, bytesToHex, hexToBytes, KEY_SCHEME, NO_STEP, principalOf, utf8 } from '@chronolog/canonical'
import { decodeEntry, voteParts } from '@chronolog/kernel'
import { computeCasHash, encodeCasNode, MemoryBytesStore } from '@chronolog/records'
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { deviceSubjectOf } from './datalog-authority.js'
import { written } from './entries.fixture.js'
import { votesDomain } from './entry-log.js'
import { signVote } from './own-votes.js'
import { connectLogPeer } from './log-rtc.js'
import { signLogSignalFrame } from './log-signal-frame.js'
import {
  createAuthorityEntry, createLog, createLogIdentity, deriveLogPrincipal, generateEpochKey, groupEpoch, LOG_SERVICE_METHODS, LogApplicationSession, LogEntrance,
  LogService, LogSession, publishExportedView, reconcilePeerSessions, recoveryMatchCode, sealGroupLockbox, seatSecretsIn, signHostRequest,
  type AuthorityAssertion, type HostRequestAction, type LogEntered, type LogJoin, type LogPrincipalIdentity, type LogServiceApi, type LogServiceMethod, type SignedHostRequest,
} from './index.js'

const GROUP = 'b2'.repeat(32), DOMAIN = 'payroll'
const LIST = 'export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'

const opened: LogApplicationSession[] = []
afterEach(async () => { await Promise.all(opened.splice(0).map(app => app.close())) })

/** A page nobody but its members reads, with people, a circle and helpers on it, and one note. */
async function page(options: { readonly grants?: readonly { readonly subject: string; readonly role: string; readonly target: string }[]; readonly open?: string; readonly courier?: boolean; readonly ahead?: { ms: number } } = {}) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => Date.now() + (options.ahead?.ms ?? 0) })
  const key = generateEpochKey()
  const [owner, ben, helper] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const genesis = await createLog(service, {
    creator: owner, creatorAccountId: 'acct:ada-lovelace', trustedIssuers: [service.identity.publicKeyHex], grants: options.grants ?? [{ subject: SIGNED_IN, role: 'writer', target: 'page' }],
    domains: [{ domain: DOMAIN, privacy: { content: { group: GROUP } }, isDefaultDomain: true, topics: ['salaries'] },
      ...(options.open !== undefined ? [{ domain: options.open, topics: ['news'] }] : [])],
    initialGroups: [groupEpoch(GROUP, key)],
  })
  const { logId } = genesis
  // A service that holds the keys seals them to whoever it lets in (Tendriller's does)
  const host = options.courier !== true ? service : new Proxy(service, {
    get(target, name) {
      const value = Reflect.get(target, name, target) as unknown
      if (typeof value !== 'function') return value
      if (name !== 'selfAdmit') return (value as (...a: unknown[]) => unknown).bind(target)
      return async (...args: Parameters<LogService['selfAdmit']>) => {
        const answer = await target.selfAdmit(...args)
        if (!answer.ok || answer.genesis === null) return answer
        const who = principalOf(bytesToHex(decodeEntry(args[1].join.entry).head.by)), wrap = (await target.authorityRegisters(logId)).wrapKeys.get(who)!
        return { ...answer, lockboxes: [...answer.lockboxes, await sealGroupLockbox({ logId, group: GROUP, epoch: 1, epochKey: key, recipientHex: who, recipientWrapPublicKey: hexToBytes(wrap) })] }
      }
    },
  })
  const open = async (identity: LogPrincipalIdentity, given: Pick<LogEntered, 'genesis' | 'lockboxes'> = { genesis, lockboxes: [] }, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis: given.genesis!, lockboxes: given.lockboxes, identity, host, store, syncIntervalMs: 0 })
    opened.push(app)
    await app.sync()
    return app
  }
  const a = await open(owner)
  a.session.setGroupKey(GROUP, 1, key)
  const module = `cas:sha256-${await a.cas.put(utf8(LIST), [], 'public')}`
  expect((await a.session.bindTopic({ domain: DOMAIN, topic: 'salaries', module, initialState: [] })).ok).toBe(true)
  await a.setDisplayName('Ada Lovelace')
  await a.admitMember({ principalHex: ben.id, role: 'writer', accountId: 'acct:ben-franklin', wrapKeyHex: bytesToHex(ben.wrapPublicKey) })
  expect((await (await a.write('salaries', 'add', { text: 'before you came' })).materialized()).outcome).toBe('accepted')
  await a.sync()
  const attest = (device: LogPrincipalIdentity, accountId: string, inviteId?: string) =>
    ({ accountId, attestation: service.issueJoinAttestation(logId, { deviceHex: device.id, accountId, issuedAtMs: Date.now(), ...(inviteId !== undefined ? { inviteId } : {}) }) })
  const guardians = () => a.setGuardians({ guardians: [{ publicKeyHex: helper.publicKeyHex, wrapPublicKey: helper.wrapPublicKey, label: 'Grace Hopper' }], threshold: 1, delayMs: 0 })
  return { host, service, genesis, logId, key, owner, ben, helper, a, open, attest, guardians }
}
type Page = Awaited<ReturnType<typeof page>>

/** Everything a value holds, as text: bytes as hex and as letters, a map's keys, and an error with its cause. */
function textOf(value: unknown, seen = new Set<unknown>()): string {
  if (value === null || typeof value !== 'object') return typeof value === 'function' ? '' : String(value)
  if (seen.has(value)) return ''
  seen.add(value)
  if (value instanceof Uint8Array) return `${bytesToHex(value)} ${new TextDecoder('latin1').decode(value)}`
  if (value instanceof Map) return [...value].map(e => textOf(e, seen)).join(' ')
  if (value instanceof Set) return [...value].map(e => textOf(e, seen)).join(' ')
  const own = Object.entries(value).map(([k, v]) => `${k} ${textOf(v, seen)}`).join(' ')
  return value instanceof Error ? `${value.message} ${textOf(value.cause, seen)} ${own}` : own
}

/** Whether `text` is in there, as it is or inside encoded values, which the log keeps as hex. */
const tells = (answer: string, text: string): boolean => answer.includes(text) || answer.includes(bytesToHex(utf8(text)))

/** Every call of a service as `who` makes it, for `domain`, with what it may know: the log's id. */
function callsOf(p: Pick<Page, 'logId' | 'service'>, who: LogPrincipalIdentity, domain: string, about: string): Record<LogServiceMethod, (host: LogServiceApi) => unknown> {
  const { logId } = p, at = Date.now()
  const req = <B>(action: HostRequestAction, body: B) => signHostRequest({ to: p.service.address, action, logId, body, issuedAtMs: at, signer: who })
  const reader = () => ({ reader: req('read', null) })
  const authority = (assertions: readonly AuthorityAssertion[]) => createAuthorityEntry({ logId, author: who, authorTimeMs: at, assertions })
  const note = written(who, { logId, domain, at, commands: [{ topic: 'salaries', command: 'add', input: 1 }] })
  const node = { hash: computeCasHash(utf8('mine')), encoded: encodeCasNode(utf8('mine')), partition: 'public' as const }
  const view = { domain, viewName: 'v', entries: [] }
  return {
    info: host => host.info(),
    // Its own log, under the one name it knows
    openLog: host => host.openLog({ genesis: { v: 2, logId } } as never),
    boot: host => host.boot({ logId, reader: req('read', null) }),
    submitAuthorityEntry: host => host.submitAuthorityEntry(logId, authority([{ relation: 'grant', subject: deviceSubjectOf(who.id), role: 'owner', target: 'page' }])),
    selfAdmit: host => host.selfAdmit(logId, { join: authority([{ relation: 'open_join' }]) }),
    storeLockboxes: host => host.storeLockboxes(logId, req('store_lockboxes', { lockboxes: [] })),
    fetchLockbox: host => host.fetchLockbox(logId, req('fetch_lockbox', { group: GROUP, epoch: 1, recipientHex: about })),
    listLockboxes: host => host.listLockboxes(logId, req('list_lockboxes', { recipientHex: about })),
    lockboxPresence: host => host.lockboxPresence(logId, req('lockbox_presence', { epochs: [{ group: GROUP, epoch: 1, recipients: [] }] })),
    standing: host => host.standing(logId, req('standing', {})),
    submitEntry: host => host.submitEntry(logId, { domain, ...note }),
    getLatestCheckpoint: host => host.getLatestCheckpoint(logId, domain, reader()),
    publishCheckpoint: host => host.publishCheckpoint(logId, req('publish_checkpoint', { domain, throughMs: at, before: [], votes: [], state: null })),
    pullAfter: host => host.pullAfter(logId, domain, '', reader()),
    keys: host => host.keys(logId, [about], reader()),
    certificatesAfter: host => host.certificatesAfter(logId, domain, 0, reader()),
    putCertificates: host => host.putCertificates(logId, domain, [{} as never]),
    takeOffers: host => host.takeOffers(logId, req('take_offers', { domain, listener: who.id })),
    submitEntries: host => host.submitEntries(logId, { domain, items: [note] }),
    submitTogether: host => host.submitTogether(logId, { entries: [{ domain: 'authority', ...authority([{ relation: 'admission_mode', mode: 'attested' }]) }, { domain, ...note }] }),
    reconcileUnsequenced: host => host.reconcileUnsequenced(logId, domain, { v: 1, ranges: [] }, reader()),
    entriesNamed: host => host.entriesNamed(logId, domain, ['a'.repeat(64)], reader()),
    publishExportedView: host => host.publishExportedView(logId, req('publish_export', { ...view, cut: {} as never })),
    draftExportedView: host => host.draftExportedView(logId, req('publish_export', view)),
    proveExportedViewLookup: host => host.proveExportedViewLookup(logId, 'v', utf8('k')),
    proveExportedViewRange: host => host.proveExportedViewRange(logId, 'v', {}),
    readExportedView: host => host.readExportedView(logId, 'v'),
    genesisOf: host => host.genesisOf(logId, { reader: req('read', null) }),
    beginRestore: host => host.beginRestore({ genesis: { v: 2, logId } } as never),
    restoreRecords: host => host.restoreRecords(logId, {} as never, req('restore_log', { step: {} as never })),
    completeRestore: host => host.completeRestore(logId, req('restore_log', { step: {} as never })),
    abortRestore: host => host.abortRestore(logId, req('restore_log', { step: {} as never })),
    deleteLog: host => host.deleteLog(req('delete_log', {})),
    putContent: host => host.putContent(req('put_content', { nodes: [node], roots: [node.hash] })),
    getContent: host => host.getContent(logId, ['a'.repeat(64)]),
    holdsContent: host => host.holdsContent(logId, ['a'.repeat(64)]),
  }
}

const answerOf = async (call: () => unknown): Promise<string> => {
  try { return `answered ${textOf(await call())}` } catch (error) { return `refused ${textOf(error)}` }
}

/** Names and keys the page's rights hold, by which any of them would be found in an answer. */
async function rightsOf(p: Page, but: readonly string[] = []): Promise<Record<string, string>> {
  const regs = await p.service.authorityRegisters(p.logId)
  const keys = [...regs.devices.values()].map(hex => [`key ${hex.slice(0, 8)}`, hex.slice(0, 64)] as const)
  return Object.fromEntries([...keys,
    ['ada', 'ada-lovelace'], ['ben', 'ben-franklin'], ['name', 'Ada Lovelace'], ['helper', 'Grace Hopper'], ['helper key', p.helper.id],
    ...[...regs.groups.keys()].map(group => [`group ${group.slice(0, 16)}`, group] as const), ['topic', 'salaries'], ['seed', p.genesis.seed],
  ].filter(([, text]) => !but.some(own => own.startsWith(text) || text === own)))
}

describe('a page nobody but its members reads tells a stranger nothing of its rights', () => {
  /** A page with a circle, helpers, an invitation, somebody who waits, and somebody who was removed. */
  async function lively() {
    const p = await page()
    await p.guardians()
    const benApp = await p.open(p.ben)
    const circle = await benApp.startCircle({ members: [p.owner.id] })
    await p.a.sync()
    await p.a.createInvite({ role: 'admin', maxUses: 1 })
    const removed = createLogIdentity(), waiting = createLogIdentity(), stranger = createLogIdentity()
    const gone = new LogEntrance({ host: p.host, logId: p.logId, identity: removed })
    expect((await gone.join(p.attest(removed, 'acct:mallory'), seatSecretsIn(new MemoryBytesStore(), p.logId, removed))).genesis?.logId).toBe(p.logId)
    await p.a.sync()
    await p.a.removeDevice(removed.id)
    await p.a.setAdmissionMode('approval')
    const late = createLogIdentity()
    await p.a.admitMember({ principalHex: late.id, role: 'reader', accountId: 'acct:late-comer' })
    const waits = await new LogEntrance({ host: p.host, logId: p.logId, identity: waiting }).join(p.attest(waiting, 'acct:wendy'), seatSecretsIn(new MemoryBytesStore(), p.logId, waiting))
    expect(waits).toMatchObject({ genesis: null, lockboxes: [] })
    return { ...p, circle, removed, waiting, stranger, late }
  }

  it('whatever it calls, signed or not, and whatever it sends', async () => {
    const p = await lively(), secrets = await rightsOf(p)
    expect(Object.values(secrets)).toContain(p.circle)
    expect(Object.keys(secrets).filter(k => k.startsWith('key ')).length).toBeGreaterThanOrEqual(4)
    // The search finds them where they are: a member's boot holds most, and none of this is vacuous
    const told = textOf(await p.host.boot({ logId: p.logId, reader: signHostRequest({ to: p.host.address, action: 'read', logId: p.logId, body: null, issuedAtMs: Date.now(), signer: p.owner }) }))
    expect(['ada', 'ben', 'name', 'helper', 'helper key', 'topic', 'seed'].filter(k => !tells(told, secrets[k]!))).toEqual([])
    for (const [as, who] of [['a stranger', p.stranger], ['one that waits', p.waiting]] as const) {
      const own = await rightsOf(p, [who.id])
      const real = callsOf(p, who, DOMAIN, p.owner.id), other = callsOf(p, who, 'nothing', createLogIdentity().id)
      for (const method of LOG_SERVICE_METHODS) {
        const answer = await answerOf(() => real[method](p.host)), elsewhere = await answerOf(() => other[method](p.host))
        for (const [what, text] of Object.entries(own)) expect(tells(answer, text), `${as}: ${method} tells ${what}`).toBe(false)
        // Nor whether there is a domain, or a member, of that name
        if (!['standing', 'info'].includes(method)) expect(elsewhere.replaceAll('nothing', DOMAIN), `${as}: ${method} of what is not there`).toBe(answer)
      }
      // A vote, on a domain of the page and on another
      const [vote, nowhere] = await Promise.all([DOMAIN, 'nothing'].map(async on => {
        const domain = votesDomain(on), head = { log: hexToBytes(p.logId), domain, by: authorId('ml-dsa-65', who.publicKey), at: Date.now() }
        const { entry } = await signVote(who, head, [['after', null], ...voteParts({ under: NO_STEP, root: null })])
        return answerOf(() => p.host.submitEntry(p.logId, { domain, entry, keys: [[KEY_SCHEME, who.publicKey]] }))
      }))
      expect(nowhere, `${as}: a vote`).toBe(vote)
      // Unsigned
      for (const [name, call] of Object.entries({
        boot: () => p.host.boot({ logId: p.logId }), pull: () => p.host.pullAfter(p.logId, 'authority', ''), domain: () => p.host.pullAfter(p.logId, DOMAIN, ''),
        genesis: () => p.host.genesisOf(p.logId), checkpoint: () => p.host.getLatestCheckpoint(p.logId, 'authority'), keys: () => p.host.keys(p.logId, [p.owner.id]),
        certificates: () => p.host.certificatesAfter(p.logId, 'authority', 0), ids: () => p.host.entriesNamed(p.logId, 'authority', []),
        reconcile: () => p.host.reconcileUnsequenced(p.logId, 'authority', { v: 1, ranges: [] }),
      })) {
        const answer = await answerOf(call)
        expect(answer, name).toMatch(/^refused (?:LOG_PRIVATE|PULL_UNAUTHORIZED)/u)
        for (const [what, text] of Object.entries(secrets)) expect(tells(answer, text), `unsigned ${name} tells ${what}`).toBe(false)
      }
    }
  }, 60_000)

  it('the relay neither', async () => {
    const p = await lively(), secrets = await rightsOf(p)
    let seq = 0
    const frame = (who: LogPrincipalIdentity, as = who.id) => {
      const issuedAtMs = Date.now()
      return signLogSignalFrame(who.signingSeed, { logId: p.logId, author: as, session: 'ef'.repeat(16), seq: ++seq, issuedAtMs, expiresAtMs: issuedAtMs + 30_000, topic: 'presence', to: null, body: { kind: 'clear', text: '"here"' } }).bytes
    }
    for (const who of [p.stranger, p.waiting, p.removed]) {
      const heard: unknown[] = [], stop = new AbortController()
      const watching = answerOf(() => p.service.watchSignals(signHostRequest({ to: p.service.address, action: 'signal_poll', logId: p.logId, body: {}, issuedAtMs: Date.now(), signer: who }), b => heard.push(b), stop.signal))
      const sent = frame(who)
      const known = await answerOf(() => p.service.relaySignalFrame(p.logId, sent, p.owner.id))
      const unknown = await answerOf(() => p.service.relaySignalFrame(p.logId, sent, 'ab'.repeat(32)))
      expect(known).toBe(unknown)
      await p.service.relaySignalFrame(p.logId, frame(p.owner))
      stop.abort()
      const answers = `${await watching} ${known} ${await answerOf(() => p.service.relaySignalFrame(p.logId, frame(who, p.owner.id)))}`
      expect(heard).toEqual([])
      expect(answers).toMatch(/refused .*refused .*refused/u)
      for (const [what, text] of Object.entries(secrets)) expect(tells(answers, text), what).toBe(false)
    }
  }, 60_000)

  it('another device links to none of them, so it hands them nothing either', async () => {
    const p = await lively()
    await p.a.sync()
    let dialled = 0
    for (const who of [p.stranger, p.waiting, p.removed, p.helper]) {
      expect(p.a.canPeerLink(who.id)).toBe(false)
      await expect(connectLogPeer(p.a, { peer: who.id, createPeerConnection: () => { dialled += 1; throw new Error('dialled') } })).rejects.toThrow('LOG_RTC_NOT_A_MEMBER')
    }
    expect(dialled).toBe(0)
    expect([p.ben, p.late].map(who => p.a.canPeerLink(who.id))).toEqual([true, true])
  }, 60_000)

  it('a new device that has only the genesis gets the log from any member, whichever of the two asks first', async () => {
    const p = await page(), member = await p.open(p.ben), known = p.a.members().map(m => m.principalHex)
    // The one with the lower id asks first
    for (const lower of [true, false]) {
      let device = createLogIdentity()
      while (device.id < p.ben.id !== lower) device = createLogIdentity()
      await p.a.admitMember({ principalHex: device.id, role: 'reader', wrapKeyHex: bytesToHex(device.wrapPublicKey) })
      await member.sync()
      const fresh = new LogSession({ logId: p.logId, genesis: p.genesis, identity: device, domains: p.genesis.domains })
      await reconcilePeerSessions(member.session, fresh, { signal: AbortSignal.timeout(10_000) })
      expect([...fresh.authority!.latest().registers.devices], String(lower)).toEqual(expect.arrayContaining(known))
      await fresh.close()
    }
  }, 60_000)

  it('one that was removed has what it had until then, and nothing that came after', async () => {
    const p = await lively(), who = p.removed
    const calls = callsOf(p, who, DOMAIN, p.owner.id)
    for (const method of LOG_SERVICE_METHODS) {
      const answer = await answerOf(() => calls[method](p.host))
      expect([tells(answer, 'late-comer'), tells(answer, 'wendy'), tells(answer, p.late.id), tells(answer, p.waiting.id)], method).toEqual([false, false, false, false])
      if (method !== 'standing') for (const text of ['ada-lovelace', 'ben-franklin', 'Ada Lovelace', p.circle]) expect(tells(answer, text), `${method} tells ${text}`).toBe(false)
    }
    // The entry that removed it, so that it takes nobody's word for it
    const { removal, ...standing } = await p.host.standing(p.logId, signHostRequest({ to: p.host.address, action: 'standing', logId: p.logId, body: {}, issuedAtMs: Date.now(), signer: who }))
    expect(standing).toMatchObject({ removed: true, reads: false })
    expect(textOf(removal.at(-1))).toContain('revoke_device')
  }, 60_000)

  it('of a circle it learns neither that there is one nor who is in it; its members do', async () => {
    const p = await lively()
    const has = async (who: LogPrincipalIdentity) => (await p.open(who)).circles().map(c => [c.id, ...c.keepers, ...c.members])
    const all = [[p.circle, p.ben.id, p.owner.id]]
    // Whoever reads the page reads its rights
    expect([await has(p.ben), await has(p.late)]).toEqual([all, all])
    const seen = await new LogEntrance({ host: p.host, logId: p.logId, identity: p.stranger }).standing()
    expect(seen).toMatchObject({ reads: false, waits: false, removed: false, grants: [], epochs: {}, guards: null, recovery: null })
    expect(tells(textOf(seen), p.circle)).toBe(false)
  }, 60_000)

  it('a page with one public domain has open rights, for its private domains too', async () => {
    const p = await page({ open: 'front' })
    const boot = await p.host.boot({ logId: p.logId })
    expect(boot.genesis.logId).toBe(p.logId)
    expect(tells(textOf(boot), 'ben-franklin')).toBe(true)
    expect(boot.deltaEntries[DOMAIN]).toBeUndefined()
    await expect(p.host.pullAfter(p.logId, DOMAIN, '')).rejects.toThrow('PULL_UNAUTHORIZED')
  }, 60_000)

  it('what a page exports shows its genesis to whoever asks for the view', async () => {
    const p = await page()
    await publishExportedView(p.host, p.logId, p.owner, { domain: DOMAIN, viewName: 'v', keyMode: 'order-keyed', entries: [['k', utf8('shown')]] })
    expect((await p.host.readExportedView(p.logId, 'v')).genesis.logId).toBe(p.logId)
    await expect(p.host.genesisOf(p.logId)).rejects.toThrow('PULL_UNAUTHORIZED')
  }, 60_000)
})

describe('a private page is joined first and read then, with everybody else gone', () => {
  const NOTE = { text: 'before you came' }
  /** Joins knowing only the log's id, opens the page with what that brought, and writes. */
  async function comes(p: Page, how: (device: LogPrincipalIdentity) => LogJoin, keyring?: LogPrincipalIdentity) {
    const device = createLogIdentity(), store = new MemoryBytesStore()
    const entrance = new LogEntrance({ host: p.host, logId: p.logId, identity: device })
    expect(await entrance.standing()).toMatchObject({ reads: false, waits: false })
    await expect(entrance.genesis()).rejects.toThrow('PULL_UNAUTHORIZED')
    const entered = await entrance.join(how(device), seatSecretsIn(store, p.logId, device))
    const app = await p.open(device, entered, store)
    if (keyring !== undefined) expect(await app.unlockWith(keyring)).toBeGreaterThan(0)
    await app.sync()
    return { app, device, store }
  }
  const works = async (app: LogApplicationSession, writes = true) => {
    expect((app.topic('salaries') as readonly unknown[])[0]).toEqual(NOTE)
    expect([app.can('read'), app.can('write'), app.status.standing]).toEqual([true, writes, null])
    if (writes) expect((await (await app.write('salaries', 'add', { text: 'mine' })).materialized()).outcome).toBe('accepted')
  }
  const code = (p: Page, n: number) => deriveLogPrincipal(new Uint8Array(32).fill(n), 'test/keyring', { salt: hexToBytes(p.logId) })

  it('by an account', async () => {
    const p = await page({ courier: true })
    await p.a.close()
    await works((await comes(p, d => p.attest(d, 'acct:new'))).app)
  }, 60_000)

  it('by an invitation, with and without an account', async () => {
    const p = await page({ courier: true, grants: [] })
    const [one, two] = [await p.a.createInvite({ role: 'reader', maxUses: 1 }), await p.a.createInvite({ role: 'writer', maxUses: 1 })]
    await p.a.close()
    await works((await comes(p, () => ({ inviteToken: one.token }))).app, false)
    await works((await comes(p, d => ({ inviteToken: two.token, ...p.attest(d, 'acct:new', two.inviteId) }))).app)
    // And the account's next device by signing in
    await works((await comes(p, d => p.attest(d, 'acct:new'))).app)
  }, 60_000)

  it('by an invitation whose keyring has the keys, as a passkey\'s or a recovery code\'s has', async () => {
    const p = await page()
    const { token } = await p.a.createInvite({ role: 'writer', maxUses: 2 })
    const keyring = code(p, 3)
    await p.a.enrollKeyring(keyring, { scope: 'invite' })
    await p.a.close()
    await works((await comes(p, () => ({ inviteToken: token }), code(p, 3))).app)
  }, 60_000)

  it('by a role anybody has', async () => {
    const p = await page({ courier: true, grants: [{ subject: ANYONE, role: 'writer', target: 'page' }] })
    await p.a.close()
    const device = createLogIdentity(), store = new MemoryBytesStore()
    const entered = await new LogEntrance({ host: p.host, logId: p.logId, identity: device }).join({ open: true }, seatSecretsIn(store, p.logId, device))
    const app = await p.open(device, entered, store)
    await works(app)
  }, 60_000)

  it('by a recovery code where somebody has to approve: it waits, lets itself in, and reads', async () => {
    const p = await page()
    await p.a.enrollKeyring(code(p, 7), { scope: 'recovery', role: 'owner' })
    await p.a.setAdmissionMode('approval')
    await p.a.setApprovalScope('every')
    await p.a.close()
    const device = createLogIdentity(), store = new MemoryBytesStore()
    // As an app that knows the genesis already does it
    const app = await p.open(device, undefined, store)
    expect(app.status.standing).toMatchObject({ reads: false, waits: false })
    await app.join(p.attest(device, 'acct:ada-lovelace'))
    expect(app.status.standing).toMatchObject({ reads: false, waits: true, accountId: 'acct:ada-lovelace' })
    expect([app.isMember(), app.status.syncError]).toEqual([false, null])
    expect(await app.approveJoinWith(code(p, 7))).toEqual({ applied: true })
    expect(await app.unlockWith(code(p, 7))).toBeGreaterThan(0)
    await works(app)
  }, 60_000)

  it('by the page\'s helpers, who are on it as nobody', async () => {
    const p = await page()
    await p.guardians()
    await p.a.close()
    const device = createLogIdentity()
    const app = await p.open(device)
    const { matchCode } = await app.requestRecovery({ label: 'new phone', attestation: p.attest(device, 'acct:ada-lovelace').attestation })
    expect(app.status.standing?.recovery).toMatchObject({ threshold: 1, shares: [] })
    const helper = new LogEntrance({ host: p.host, logId: p.logId, identity: p.helper })
    expect((await helper.standing()).guards?.requests).toMatchObject([{ principalHex: device.id, label: 'new phone', answered: false }])
    expect(recoveryMatchCode(p.logId, device.id)).toBe(matchCode)
    await helper.approveRecovery(device.id)
    expect(await app.completeRecovery()).toMatchObject({ role: 'owner' })
    await works(app)
  }, 60_000)

  it('one that was removed while it was away learns it from the entry that did it, and stays outside', async () => {
    const p = await page({ courier: true })
    const { app, device, store } = await comes(p, d => p.attest(d, 'acct:new'))
    await app.close()
    await p.a.sync()
    await p.a.removeDevice(device.id)
    await (await p.a.write('salaries', 'add', { text: 'not for you' })).materialized()
    await p.a.sync()
    const back = await p.open(device, undefined, store)
    expect([back.isMember(), back.status.standing?.removed, back.status.syncError]).toEqual([false, true, null])
    expect(back.session.authority!.latest().registers.revoked.has(device.id)).toBe(true)
    expect(JSON.stringify(back.topic('salaries') ?? null)).not.toContain('not for you')
  }, 60_000)

  it('one that is removed while it is there stops at the next sync', async () => {
    const p = await page({ courier: true })
    const { app, device } = await comes(p, d => p.attest(d, 'acct:new'))
    await p.a.sync()
    await p.a.removeDevice(device.id)
    await app.sync()
    expect([app.isMember(), app.status.standing?.removed]).toEqual([false, true])
  }, 60_000)
})

describe('a way in asks for nothing the service has just said', () => {
  /** `p.host`, and which calls it answered. */
  const counted = (p: Page) => {
    const calls: string[] = []
    const host = new Proxy(p.host, { get(target, name) {
      const value = Reflect.get(target, name, target) as unknown
      return typeof value !== 'function' ? value : (...args: unknown[]) => { calls.push(String(name)); return (value as (...a: unknown[]) => unknown).apply(target, args) }
    } })
    return { host, calls }
  }

  it('hears with its join how it stands, and only of itself', async () => {
    const p = await page({ grants: [] }), { host, calls } = counted(p), device = createLogIdentity()
    const entered = await new LogEntrance({ host, logId: p.logId, identity: device }).join(p.attest(device, 'acct:new'), seatSecretsIn(new MemoryBytesStore(), p.logId, device))
    expect(entered).toMatchObject({ genesis: null, standing: { reads: false, waits: true, removed: false } })
    const { nowMs: _, removal: __, keys, ...asked } = await p.host.standing(p.logId, signHostRequest({ action: 'standing', to: p.host.address, logId: p.logId, body: {}, issuedAtMs: Date.now(), signer: device }))
    expect([entered.standing, keys]).toEqual([asked, []])
    expect(calls).toEqual(['selfAdmit'])
  })

  it('asks for no box that did not come with the first answer, until there is word of new ones', async () => {
    const p = await page(), { host, calls } = counted(p), device = createLogIdentity(), store = new MemoryBytesStore()
    const entered = await new LogEntrance({ host, logId: p.logId, identity: device }).join(p.attest(device, 'acct:new'), seatSecretsIn(store, p.logId, device))
    const app = await LogApplicationSession.open({ genesis: entered.genesis!, lockboxes: entered.lockboxes, identity: device, host, store, syncIntervalMs: 0 })
    opened.push(app)
    await app.caughtUp()
    // The service has no key for it yet, and said so
    expect([calls.filter(name => name === 'fetchLockbox'), app.status.awaitingKeys]).toEqual([[], true])
    await p.a.sync()
    await app.sync()
    expect([app.status.awaitingKeys, (app.topic('salaries') as readonly unknown[]).length]).toEqual([false, 1])
  })
})

describe('one signed read request serves for the log until it is five minutes old', () => {
  /** `host` as a device reaches it, with the read requests it was shown and how often each call came. */
  function watched(host: LogServiceApi, answer?: (name: string) => unknown) {
    const shown: SignedHostRequest[] = [], calls: string[] = []
    const api = new Proxy(host, { get(target, name) {
      const value = Reflect.get(target, name, target) as unknown
      if (typeof value !== 'function') return value
      return async (...args: unknown[]) => {
        calls.push(String(name))
        for (const a of args) if (a !== null && typeof a === 'object' && 'reader' in a && (a.reader as SignedHostRequest).action === 'read') shown.push(a.reader as SignedHostRequest)
        answer?.(String(name))
        return await (value as (...a: unknown[]) => unknown).apply(target, args)
      }
    } })
    return { api, shown, calls }
  }
  const pull = (p: Page, who: LogPrincipalIdentity) =>
    signHostRequest({ action: 'read', to: p.host.address, logId: p.logId, body: null, issuedAtMs: Date.now(), signer: who })

  it('is signed once, and kept nowhere but in memory', async () => {
    const p = await page(), { api, shown, calls } = watched(p.host), store = new MemoryBytesStore()
    const app = await LogApplicationSession.open({ genesis: p.genesis, identity: p.ben, host: api, store, syncIntervalMs: 0 })
    opened.push(app)
    for (let i = 0; i < 4; i++) await app.sync()
    expect(calls).toContain('boot')
    expect(new Set(shown.map(r => bytesToHex(r.signature))).size).toBe(1)
    expect(shown.length).toBeGreaterThan(4)
    const kept = textOf(await Promise.all((await store.keys('')).map(key => store.get(key))))
    for (const r of shown) expect(kept).not.toContain(bytesToHex(r.signature).slice(0, 64))
  })

  it('ends for a device the moment it is removed', async () => {
    const p = await page(), reader = pull(p, p.ben)
    const read = () => p.host.pullAfter(p.logId, DOMAIN, '', { reader })
    expect((await read()).entries).toHaveLength(1)
    expect((await read()).entries).toHaveLength(1)
    await p.a.removeDevice(p.ben.id)
    await expect(read()).rejects.toThrow('PULL_UNAUTHORIZED:REQUEST_UNAUTHORIZED:read')
  })

  it('is taken by the service it was made for, and by no other that has the log', async () => {
    const store = new MemoryBytesStore(), owner = createLogIdentity(), HERE = 'https://pages.test', THERE = 'https://elsewhere.test'
    const [here, there] = [HERE, THERE].map(origin => new LogService({ identity: createLogIdentity(), store, origins: [origin] })) as [LogService, LogService]
    const { logId } = await createLog(here, { creator: owner, domains: [{ domain: DOMAIN, privacy: { content: { group: GROUP } }, isDefaultDomain: true, topics: ['salaries'] }] })
    const ask = (service: LogService, to: string, change: Partial<SignedHostRequest> = {}) =>
      answerOf(() => service.pullAfter(logId, DOMAIN, '', { reader: { ...signHostRequest({ action: 'read', to, logId, body: null, issuedAtMs: Date.now(), signer: owner }), ...change } as never }))
    expect(await ask(here, HERE)).toMatch(/^answered/u)
    expect(await ask(here, here.address)).toMatch(/^answered/u)
    expect(await ask(there, THERE)).toMatch(/^answered/u)
    for (const to of [HERE, here.address, '', `${THERE}/`]) expect(await ask(there, to)).toContain('refused PULL_UNAUTHORIZED:REQUEST_ELSEWHERE')
    // Nor made out anew by who got it
    expect(await ask(there, HERE, { to: THERE })).toContain('refused PULL_UNAUTHORIZED:REQUEST_SIGNATURE_INVALID')
  })

  it('reads that log, each domain as its signer may, and does nothing else', async () => {
    const p = await page(), other = await page(), reader = pull(p, p.owner)
    for (const domain of ['authority', DOMAIN]) {
      expect((await p.host.pullAfter(p.logId, domain, '', { reader })).entries.length).toBeGreaterThan(0)
      await expect(p.host.pullAfter(p.logId, domain, '', { reader: pull(p, createLogIdentity()) })).rejects.toThrow('PULL_UNAUTHORIZED:REQUEST_UNAUTHORIZED:read')
    }
    await expect(other.host.pullAfter(other.logId, DOMAIN, '', { reader })).rejects.toThrow('PULL_UNAUTHORIZED:REQUEST_MISMATCH')
    const taken = reader as never
    for (const call of [
      () => p.host.standing(p.logId, taken), () => p.host.fetchLockbox(p.logId, taken), () => p.host.listLockboxes(p.logId, taken),
      () => p.host.lockboxPresence(p.logId, taken), () => p.host.storeLockboxes(p.logId, taken), () => p.host.putContent(taken), () => p.host.deleteLog(taken),
      () => p.host.publishExportedView(p.logId, taken), () => p.host.draftExportedView(p.logId, taken), () => p.service.authorizeSignalWatch(taken),
      () => p.host.restoreRecords(p.logId, {} as never, taken), () => p.host.completeRestore(p.logId, taken), () => p.host.abortRestore(p.logId, taken),
    ]) expect(await answerOf(call)).toMatch(/REQUEST_MISMATCH|REQUEST_INVALID|BODY_INVALID|RESTORE_UNAUTHORIZED|RESTORE_NOT_BEGUN/u)
    expect((await p.host.pullAfter(p.logId, DOMAIN, '', { reader })).entries).toHaveLength(1)
  })

  it('goes by the service clock: a device that is wrong is told the time, and signs anew once', async () => {
    const ahead = { ms: 0 }, p = await page({ ahead })
    const { api, calls } = watched(p.host)
    const app = await LogApplicationSession.open({ genesis: p.genesis, identity: p.ben, host: api, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    opened.push(app)
    await app.sync()
    calls.length = 0
    await app.sync()
    const usual = calls.length
    // The service's clock goes on by an hour, or the device's back: what it holds is too old now
    ahead.ms = 60 * 60_000
    calls.length = 0
    await app.sync()
    expect(app.status.syncError).toBeNull()
    expect([calls.length - usual, calls.includes('info')]).toEqual([1, false])
    // A service that never has enough gets two requests, not a loop
    const never = watched(p.host, name => { if (name === 'pullAfter') throw new Error(`PULL_UNAUTHORIZED:REQUEST_STALE:${Date.now()}`) })
    const stuck = await LogApplicationSession.open({ genesis: p.genesis, identity: p.owner, host: never.api, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    opened.push(stuck)
    never.calls.length = 0
    await expect(stuck.session.syncWithHost()).rejects.toThrow('REQUEST_STALE')
    expect(never.calls.filter(name => name === 'pullAfter')).toHaveLength(2)
  })
})
