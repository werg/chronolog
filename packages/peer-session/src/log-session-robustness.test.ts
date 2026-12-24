import { give, written, sealed } from './entries.fixture.js'
import type { KeptEntry } from './entry-log.js'
import { MemoryBytesStore } from '@chronolog/records'
import { decodeAnyEntry, decodeKernelCbor, encodeKernelCbor, type DomainProgram } from '@chronolog/kernel'
import { clearMLDSA65Memo } from '@chronolog/protocol'
import { bytesToHex, perfCounters } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import {
  LOG_BATCH_BYTES,
  LogService,
  LogSession,
  admitPrincipal,
  buildLogGenesis,
  createLog,
  createLogIdentity,
  createPseudonym,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  type LogPrincipalIdentity,
  metadataHiddenAt,
  rotateGroupEpoch,
} from './log-session.js'
import { PAGE } from '@chronolog/authority'
import { deviceSubjectOf, signHostRequest } from './datalog-authority.js'
import { epochKeyCommitment } from '@chronolog/crypto'

const notes: DomainProgram = {
  hash: '6e'.repeat(32),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

/** The same program, but yielding inside every reduce: concurrent rebuilds interleave on it. */
const slowNotes: DomainProgram = {
  hash: '73'.repeat(32),
  reduce: async (state, _command, input) => {
    await new Promise(resolve => setTimeout(resolve, 1))
    return { state: [...(Array.isArray(state) ? state : []), input] }
  },
}

async function teamLog(program: DomainProgram = notes) {
  const serviceStore = new MemoryBytesStore()
  const host = new LogService({ identity: createLogIdentity(), store: serviceStore })
  const owner = createLogIdentity()
  const member = createLogIdentity()
  const group = 'e'.repeat(64)
  const key = generateEpochKey()
  const box = (logId: string, who: LogPrincipalIdentity) =>
    sealGroupLockbox({ logId, group, epochKey: key, recipientHex: who.id, recipientWrapPublicKey: who.wrapPublicKey })
  const genesis = await createLog(host, {
    creator: owner, creatorAccountId: 'acct:owner',
    domains: [{ domain: 'team', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
    initialGroups: [groupEpoch(group, key)],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: member.id, role: 'writer', lockboxes: [await box(genesis.logId, member)] })
  const session = (who: LogPrincipalIdentity, store?: MemoryBytesStore) =>
    new LogSession({
      logId: genesis.logId,
      identity: who,
      host,
      domains: genesis.domains,
      programs: [program],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: program.hash, initialState: [] }],
      ...(store !== undefined ? { store } : {}),
    })
  const openSession = (who: LogPrincipalIdentity, store: MemoryBytesStore) =>
    LogSession.open({
      logId: genesis.logId,
      identity: who,
      host,
      domains: genesis.domains,
      programs: [program],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: program.hash, initialState: [] }],
      store,
    })
  return { host, serviceStore, owner, member, group, key, genesis, session, openSession }
}

const texts = (s: LogSession) => (s.getEngine('team').getTopicState('notes') as Array<{ text: string }>).map(n => n.text)

describe('log session robustness', () => {
  it('skips a settled entry it holds the key for but cannot decrypt, instead of stopping every reader there', async () => {
    const { host, owner, member, group, key, genesis, session } = await teamLog()
    // A member sequences junk: a valid outer signature over a ciphertext that names the group's key and is under another
    const junkFact = written(member, { logId: genesis.logId, domain: 'team', at: Date.now(), commands: [{ topic: 'notes', command: 'add', input: { text: 'junk' } }] })
    const junk = await sealed(junkFact, member, { group, key: generateEpochKey(), named: key })
    const [submitted] = await host.submitEntries(genesis.logId, { domain: 'team', items: [junk] })
    expect(submitted!.ok).toBe(true)

    const writer = session(member)
    await writer.bootFromHost()
    await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after the junk' } })
    await writer.syncWithHost()

    const reader = session(owner)
    reader.setGroupKey(group, key)
    await reader.bootFromHost()
    await reader.syncWithHost()
    expect(texts(reader)).toEqual(['after the junk'])
    expect(reader.invalidEntries().map(e => e.domain)).toEqual(['team'])
    // The next sync goes on from past it, with nothing more to skip
    await reader.syncWithHost()
    expect(reader.invalidEntries()).toHaveLength(1)
  })


  it('seals waiting writes again after a rotation: one the service had already, its answer lost, counts once in both copies', async () => {
    const { host, owner, member, group, key, genesis, session, openSession } = await teamLog()
    const store = new MemoryBytesStore()
    const first = session(member, store)
    await first.bootFromHost()
    // One request with both writes: the service stores the first, the second never arrives, and the answer is lost
    const submit = host.submitEntries.bind(host)
    let lose = true
    host.submitEntries = async (logId, params) => {
      if (lose && params.domain === 'team') {
        lose = false
        await submit(logId, { ...params, items: params.items.slice(0, 1) })
        throw new Error('NETWORK_LOST')
      }
      return submit(logId, params)
    }
    await first.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'stored' } })
    await first.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'dropped' } })
    await first.syncWithHost()
    expect(first.pendingCount).toBe(2)
    await first.flush()
    await first.close()
    // The group rotates while the device is closed: epoch 1 may no longer be written
    const key2 = generateEpochKey()
    const seal = (who: LogPrincipalIdentity) => sealGroupLockbox({ logId: genesis.logId, group, epochKey: key2, recipientHex: who.id, recipientWrapPublicKey: who.wrapPublicKey })
    await rotateGroupEpoch(host, genesis.logId, { rotator: owner, next: groupEpoch(group, key2), newLockboxes: [await seal(member), await seal(owner)] })
    const second = await openSession(member, store)
    await second.bootFromHost()
    await second.syncWithHost()
    expect(second.pendingCount).toBe(0)
    const page = await host.pullAfter(genesis.logId, 'team', '', {
      reader: signHostRequest({ to: host.address, action: 'read', logId: genesis.logId, body: null, issuedAtMs: Date.now(), signer: member }),
    })
    // Both under the second key, and the stored one under the first too, as it was taken: another copy of the same entry
    expect(new Set(page.entries.map(e => e.id)).size).toBe(2)
    expect(page.entries.flatMap(e => { const open = decodeAnyEntry(e.entry!); return 'sealing' in open ? bytesToHex(open.sealing.epoch) : [] }).sort()).toEqual([epochKeyCommitment(key), epochKeyCommitment(key2), epochKeyCommitment(key2)].sort())
    expect(texts(second)).toEqual(['stored', 'dropped'])
    await second.close()
  })

  it('finds a write by its command id however it came: authored here, and a sibling tab\'s through the shared store', async () => {
    const { member, session } = await teamLog()
    const store = new MemoryBytesStore()
    const tab = session(member, store)
    const sibling = session(member, store)
    await tab.bootFromHost()
    await sibling.bootFromHost()
    // Looked up before the write exists: nothing, and nothing kept that hides it later
    expect(await sibling.ownEntryFor('op-sibling-1')).toBeNull()
    const { factId } = await tab.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'tab' }, request: { id: 'op-sibling-1' } })
    expect((await tab.ownEntryFor('op-sibling-1'))?.entry.id).toBe(factId)
    await tab.flush()
    await sibling.syncFromStore()
    expect(await sibling.ownEntryFor('op-sibling-1')).toMatchObject({ domain: 'team', entry: { id: factId } })
    // Nearest other: another command id is not this write
    expect(await sibling.ownEntryFor('op-sibling-2')).toBeNull()
    await Promise.all([tab.close(), sibling.close()])
  })

  it('gets what it cannot read yet from the service once, and reads it when the key comes', async () => {
    const { host, owner, member, group, key, genesis, session } = await teamLog()
    const writer = session(member)
    await writer.bootFromHost()
    for (let i = 0; i < 20; i++) await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: `note ${i} ${'x'.repeat(400)}` } })
    await writer.syncWithHost()
    // A member admitted without a lockbox: it holds no key for the domain yet
    const late = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: late.id, role: 'reader' })
    let pulls = 0
    const counted = new Proxy(host, {
      get(target, prop) {
        const value = Reflect.get(target, prop, target) as unknown
        if ((prop !== 'pullAfter' && prop !== 'boot') || typeof value !== 'function') return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
        return async (...args: unknown[]) => {
          const page = await (value as (...a: unknown[]) => unknown).apply(target, args) as { entries: unknown[]; deltaEntries?: Record<string, unknown[]> }
          if (prop === 'boot') pulls += page.deltaEntries!['team']?.length ?? 0
          else if (args[1] === 'team') pulls += page.entries.length
          return page
        }
      },
    })
    const reader = new LogSession({
      logId: genesis.logId, identity: late, host: counted, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
    })
    await reader.bootFromHost()
    await reader.syncWithHost()
    expect(reader.awaitingKeys.has('team')).toBe(true)
    // It has all of them, though it can read none: no later sync gets one again, nor does the key's coming
    expect(pulls).toBe(20)
    for (let i = 0; i < 5; i++) await reader.syncWithHost()
    expect(texts(reader)).toEqual([])
    // The key comes (a lockbox an administrator delivers): the next sync reads the whole domain
    const admin = session(owner)
    admin.setGroupKey(group, key)
    await admin.bootFromHost()
    await admin.storeLockboxes([await sealGroupLockbox({ logId: genesis.logId, group, epochKey: key, recipientHex: late.id, recipientWrapPublicKey: late.wrapPublicKey })])
    await reader.syncWithHost()
    expect(texts(reader)).toHaveLength(20)
    expect(pulls).toBe(20)
    expect(reader.awaitingKeys.has('team')).toBe(false)
  })

  it('refuses a write too large for one request when it is authored, not on every later sync', async () => {
    const { member, session } = await teamLog()
    const writer = session(member)
    await writer.bootFromHost()
    await expect(
      writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'x'.repeat(LOG_BATCH_BYTES + 1) } }),
    ).rejects.toThrow('ENTRY_TOO_LARGE')
    expect(writer.pendingCount).toBe(0)
    expect(texts(writer)).toEqual([])
    await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'small' } })
    expect((await writer.syncWithHost()).pushedCount).toBe(1)
  })

  it('drops a write the service refused for good from local state and the store, and says why', async () => {
    const { owner, member, session } = await teamLog()
    const store = new MemoryBytesStore()
    const writer = session(member, store)
    await writer.bootFromHost()
    // Demoted to reader while it writes offline. Grants add up, so the writer grant is revoked:
    // admitting the member again as a reader would leave it a writer
    const admin = session(owner)
    await admin.bootFromHost()
    const subject = deviceSubjectOf(member.publicKeyHex)
    expect((await admin.submitAuthority([
      { relation: 'revoke_grant', subject, role: 'writer', target: PAGE },
      { relation: 'grant', subject, role: 'reader', target: PAGE },
    ])).ok).toBe(true)
    const { factId } = await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'ghost' } })
    expect(texts(writer)).toEqual(['ghost'])
    const result = await writer.syncWithHost()
    expect(result.rejected.map(r => r.factId)).toContain(factId)
    expect(writer.refusalOf(factId)?.code).toBeTruthy()
    expect(writer.pendingCount).toBe(0)
    expect(texts(writer)).toEqual([])
    // A reload does not bring it back
    const reloaded = session(member, store)
    await reloaded.bootFromHost()
    expect(texts(reloaded)).toEqual([])
  })

  it('reopens from its own store without checking a signature again, and drops a stored fact not bound to its key', async () => {
    const { member, owner, group, key, genesis, session } = await teamLog()
    const store = new MemoryBytesStore()
    const reader = session(owner, store)
    reader.setGroupKey(group, key)
    await reader.bootFromHost()
    const writer = session(member)
    await writer.bootFromHost()
    for (let i = 0; i < 3; i++) await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: `n${i}` } })
    await writer.syncWithHost()
    await reader.syncWithHost()
    expect(texts(reader)).toEqual(['n0', 'n1', 'n2'])
    await reader.flush()
    // A copy stored under another name than its own, with a byte of its head changed
    const filed = (await store.keys()).find(key => key.startsWith(`le/${genesis.logId}/team/`) && key.includes('/e/'))!
    const row = decodeKernelCbor((await store.get(filed))!) as KeptEntry
    await store.put(`${filed.slice(0, -64)}${'0'.repeat(64)}`, encodeKernelCbor({ ...row, entry: row.entry!.map((b, i) => i === 40 ? b ^ 1 : b) }))
    clearMLDSA65Memo()
    const before = perfCounters()
    const reopened = await LogSession.open({
      logId: genesis.logId, identity: owner, host: reader.host!, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }], store,
    })
    const after = perfCounters()
    expect(texts(reopened)).toEqual(['n0', 'n1', 'n2'])
    // Every record was verified when it was taken: reopening checks none again
    expect((after['mldsa65.verify'] ?? 0) - (before['mldsa65.verify'] ?? 0)).toBe(0)
    expect((after['mldsa65.memo'] ?? 0) - (before['mldsa65.memo'] ?? 0)).toBe(0)
  })

  it('close lets a running write finish and keeps it: a reopen from the store holds the same state', async () => {
    const owner = createLogIdentity()
    const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: Date.now() - 10_000, finality: 'none', domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'] }] })
    const store = new MemoryBytesStore()
    const options = {
      logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, programs: [slowNotes], store,
      initialBindings: [{ domain: 'notes', topic: 'list', programHash: slowNotes.hash, initialState: [] }],
    }
    const add = (s: LogSession, input: number) => s.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input })
    const session = await LogSession.open(options)
    for (const i of [1, 2]) expect((await add(session, i)).provisionalOutcome?.status).toBe('accepted')
    // A write already running when close is called finishes, and the store keeps it
    const running = add(session, 3)
    await session.close()
    expect((await running).provisionalOutcome?.status).toBe('accepted')
    // A cold reopen reads what the closed session left in the store
    const reopened = await LogSession.open(options)
    expect(reopened.getEngine('notes').getTopicState('list')).toEqual([1, 2, 3])
    await reopened.close()
  })

  it('close lets a peer ingest already running finish: the store keeps what it took and its fold, so a reopen folds nothing again', async () => {
    const owner = createLogIdentity()
    const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: Date.now() - 10_000, finality: 'none', domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'] }] })
    let reduces = 0
    const counted: DomainProgram = { hash: '63'.repeat(32), reduce: (state, command, input, read) => { reduces += 1; return slowNotes.reduce(state, command, input, read) } }
    const open = (store: MemoryBytesStore) => LogSession.open({
      logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, programs: [counted], store,
      initialBindings: [{ domain: 'notes', topic: 'list', programHash: counted.hash, initialState: [] }],
    })
    // A peer's device wrote 1..3; this one holds 1 and 2 and takes the peer's facts as close is called
    const peer = await open(new MemoryBytesStore())
    for (const input of [1, 2, 3]) await peer.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input })
    const facts = peer.heldEntries('notes')!
    await peer.close()
    const store = new MemoryBytesStore()
    const session = await open(store)
    expect((await give(session, 'notes', facts.slice(0, 2))).added).toHaveLength(2)
    const ingesting = give(session, 'notes', facts)
    await session.close()
    const result = await ingesting
    expect(result).toMatchObject({ added: [expect.any(String)], rejected: 0 })
    expect(result.accepted).toHaveLength(3)
    await expect(give(session, 'notes', facts)).rejects.toMatchObject({ code: 'SESSION_CLOSED' })
    // Close waited for the ingest's fold and kept it: a reopen restores it, folding nothing again
    reduces = 0
    const reopened = await open(store)
    expect(reopened.getEngine('notes').getTopicState('list')).toEqual([1, 2, 3])
    expect(reduces).toBe(0)
    await reopened.close()
  })

  it('folds no write by a principal the log does not let write, even when the sender is hidden', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const reader = createLogIdentity()
    const group = 'f'.repeat(64)
    const key = generateEpochKey()
    // An epoch whose pseudonym list (wrongly) includes a reader's: the service then sequences its
    // hidden write, and only the fold's own authority check keeps it out
    const ownerPseudonym = createPseudonym()
    const readerPseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:owner',
      domains: [{ domain: 'team', privacy: { content: { group }, authorTime: 'sealed', author: 'pseudonym' }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key, [ownerPseudonym.publicKey, readerPseudonym.publicKey])],
    })
    await admitPrincipal(host, genesis.logId, {
      admitter: owner,
      principalHex: reader.id,
      role: 'reader',
      lockboxes: [await sealGroupLockbox({ logId: genesis.logId, group, epochKey: key, recipientHex: reader.id, recipientWrapPublicKey: reader.wrapPublicKey, pseudonymSeed: readerPseudonym.seed })],
    })
    const session = (who: LogPrincipalIdentity) =>
      new LogSession({
        logId: genesis.logId,
        identity: who,
        host,
        domains: genesis.domains,
        programs: [notes],
        initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
      })
    const sneaky = session(reader)
    await sneaky.bootFromHost()
    await sneaky.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'unseen' } })
    const sent = await sneaky.syncWithHost()
    expect(sent).toMatchObject({ pushedCount: 1, rejected: [] })

    const ownerSession = session(owner)
    ownerSession.setGroupKey(group, key, ownerPseudonym.seed)
    await ownerSession.bootFromHost()
    await ownerSession.syncWithHost()
    expect(texts(ownerSession)).toEqual([])
    const outcomes = ownerSession.getEngine('team').listOutcomes()
    expect(outcomes.map(o => o.reason)).toEqual(['UNAUTHORIZED_WRITE:notes'])
  })

  // A guard, not a deterministic reproduction: whether the two rebuilds interleave depends on timing
  it('applies each settled fact once when a host sync and a store sync run at the same time', async () => {
    const { member, owner, group, key, session } = await teamLog(slowNotes)
    const store = new MemoryBytesStore()
    const reader = session(owner, store)
    reader.setGroupKey(group, key)
    await reader.bootFromHost()
    // A sibling tab over the same store writes while this one is about to sync
    const sibling = session(owner, store)
    sibling.setGroupKey(group, key)
    await sibling.bootFromHost()
    sibling.setOnline(false)
    await sibling.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'sibling' } })
    await sibling.flush()
    // Meanwhile another member's writes settle on the host
    const writer = session(member)
    await writer.bootFromHost()
    for (let i = 0; i < 12; i++) await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: `n${i}` } })
    await writer.syncWithHost()
    await Promise.all([reader.syncWithHost(), reader.syncFromStore()])
    const all = texts(reader)
    expect(all.filter(t => t.startsWith('n'))).toEqual(Array.from({ length: 12 }, (_, i) => `n${i}`))
    expect(all.filter(t => t === 'sibling')).toHaveLength(1)
  })

  it('opens a log whose genesis was built a day before (offline), but not one dated ahead', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const domains = [{ domain: 'team', isDefaultDomain: true, topics: ['notes'] }]
    const day = 24 * 60 * 60 * 1000
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'acct:owner', domains, createdAtMs: Date.now() - day })
    const writer = new LogSession({
      logId: genesis.logId, identity: owner, host, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
    })
    await writer.bootFromHost()
    await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'late' } })
    await writer.syncWithHost()
    expect(texts(writer)).toEqual(['late'])
    await expect(createLog(host, { creator: owner, creatorAccountId: 'acct:owner', domains, createdAtMs: Date.now() + day })).rejects.toThrow('GENESIS_FROM_FUTURE')
  })

  it('works from a device whose clock is off, or jumps: every signed request resyncs once', async () => {
    const { member, genesis, host } = await teamLog()
    const skewed = new LogSession({
      logId: genesis.logId, identity: member, host, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
      now: () => Date.now() + offset,
    })
    let offset = 60 * 60_000
    await skewed.bootFromHost()
    // The device clock jumps after boot (sleep, manual change): requests go stale until resynced
    offset = 0
    await skewed.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'on time' } })
    offset = 3 * 60 * 60_000
    const res = await skewed.syncWithHost()
    expect(res.rejected).toEqual([])
    expect(res.pushedCount).toBe(1)
    // A later write is dated after the device's last one, wherever its clock went
    offset = -2 * 60 * 60_000
    await skewed.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after a jump back' } })
    offset = 0
    expect((await skewed.syncWithHost()).rejected).toEqual([])
    offset = -60 * 60_000
    await expect(skewed.addToRestored()).resolves.toBeUndefined()
    offset = 60 * 60_000
    // A signal stream's signed request is fresh on the host's clock too
    const heard = new AbortController()
    await skewed.watchSignals({}, () => heard.abort(), heard.signal)
    expect(heard.signal.aborted).toBe(true)
  })

  it('in a log that hides metadata, answers lockbox requests only for the recipient or a key courier, and its sessions hide metadata unasked', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const stranger = createLogIdentity()
    const group = 'd'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:owner',
      domains: [{ domain: 'team', privacy: { content: { group }, authorTime: 'sealed', author: 'pseudonym' }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key)],
    })
    await admitPrincipal(host, genesis.logId, {
      admitter: owner, principalHex: member.id, role: 'writer',
      lockboxes: [await sealGroupLockbox({ logId: genesis.logId, group, epochKey: key, recipientHex: member.id, recipientWrapPublicKey: member.wrapPublicKey })],
    })
    // Signed by someone else: no answer about who is in the group
    const session = (who: LogPrincipalIdentity) => new LogSession({
      logId: genesis.logId, identity: who, host, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
    })
    const prober = session(stranger)
    await expect(prober.bootFromHost({ authenticated: false })).rejects.toThrow('LOG_PRIVATE')
    await expect(prober.fetchLockbox(group, epochKeyCommitment(key), member.id)).rejects.toThrow('LOCKBOX_FETCH_UNAUTHORIZED')
    // The recipient reads its own; the owner (a key courier) can check whose keys are delivered
    const own = session(member)
    await own.bootFromHost()
    expect(metadataHiddenAt(own, 'team', Date.now())).toBe(true)
    expect(await own.fetchLockbox(group, epochKeyCommitment(key), member.id)).not.toBeNull()
    const courier = session(owner)
    await courier.bootFromHost()
    expect(await courier.fetchLockbox(group, epochKeyCommitment(key), member.id)).not.toBeNull()
    // The member reads the group's notes with the key from its lockbox
    await own.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'hidden' } })
    await own.syncWithHost()
    expect(texts(own)).toEqual(['hidden'])
  })
})

