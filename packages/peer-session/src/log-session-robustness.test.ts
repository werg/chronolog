import { MemoryBytesStore } from '@chronolog/records'
import { decodeKernelCbor, decodeSignedFact, encodeKernelCbor, encodeSignedFact, signFact, type DomainProgram } from '@chronolog/kernel'
import { clearMLDSA65Memo } from '@chronolog/protocol'
import { perfCounters } from '@chronolog/canonical'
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
  encryptFactForGroup,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  type LogPrincipalIdentity,
  metadataHiddenAt,
  rotateGroupEpoch,
} from './log-session.js'
import { PAGE } from '@chronolog/authority'
import { deviceSubjectOf, signHostRequest } from './datalog-authority.js'

const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}

/** The same program, but yielding inside every reduce: concurrent rebuilds interleave on it. */
const slowNotes: DomainProgram = {
  hash: 's'.repeat(64),
  reduce: async (state, _command, input) => {
    await new Promise(resolve => setTimeout(resolve, 1))
    return { state: [...(Array.isArray(state) ? state : []), input] }
  },
}

async function teamLog(program: DomainProgram = notes) {
  const serviceStore = new MemoryBytesStore()
  const host = new LogService({ identity: createLogIdentity({ accountId: 'svc' }), store: serviceStore })
  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const member = createLogIdentity()
  const group = 'e'.repeat(64)
  const key = generateEpochKey()
  const box = (logId: string, who: LogPrincipalIdentity) =>
    sealGroupLockbox({ logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: who.publicKeyHex, recipientWrapPublicKey: who.wrapPublicKey })
  const genesis = await createLog(host, {
    creator: owner,
    domains: [{ domain: 'team', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
    initialGroups: [groupEpoch(group, key, 1)],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer', lockboxes: [await box(genesis.logId, member)] })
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
    // A member sequences junk: a valid outer signature over a ciphertext under a key the log never named
    const junkFact = signFact(
      {
        v: 1,
        author: member.publicKey,
        authorTime: Date.now(),
        target: { kind: 'log', logId: genesis.logId },
        label: group,
        epoch: 1,
        parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { text: 'junk' } }],
        nonce: new Uint8Array(12),
      },
      member.signingSeed,
    )
    const junk = await encryptFactForGroup({ fact: junkFact, authorSigningSeed: member.signingSeed, groupKey: generateEpochKey(), epoch: 1 })
    const [submitted] = await host.submitEntries(genesis.logId, { domain: 'team', items: [{ encryptedEnvelope: junk }] })
    expect(submitted!.ok).toBe(true)

    const writer = session(member)
    await writer.bootFromHost()
    await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after the junk' } })
    await writer.syncWithHost()

    const reader = session(owner)
    reader.setGroupKey(group, 1, key)
    await reader.bootFromHost()
    await reader.syncWithHost()
    expect(texts(reader)).toEqual(['after the junk'])
    expect(reader.invalidEntries().map(e => e.domain)).toEqual(['team'])
    // The next sync goes on from past it, with nothing more to skip
    await reader.syncWithHost()
    expect(reader.invalidEntries()).toHaveLength(1)
  })

  it('sends a write sealed before a reopen as the same envelope: a service that stored it, its answer lost, holds it once', async () => {
    const { host, member, genesis, session, openSession } = await teamLog()
    const store = new MemoryBytesStore()
    const first = session(member, store)
    await first.bootFromHost()
    // The service stores the write and its answer is lost (the connection dropped)
    const submit = host.submitEntries.bind(host)
    let lose = true
    host.submitEntries = async (logId, params) => {
      const res = await submit(logId, params)
      if (lose && params.domain === 'team') { lose = false; throw new Error('NETWORK_LOST') }
      return res
    }
    await first.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'once' } })
    await first.syncWithHost()
    expect(first.pendingCount).toBe(1)
    await first.flush()
    await first.close()
    // Reopened: the write goes again as the bytes the service holds, which it answers with
    const second = await openSession(member, store)
    await second.bootFromHost()
    await second.syncWithHost()
    expect(second.pendingCount).toBe(0)
    const page = await host.pullAfter(genesis.logId, 'team', '', {
      reader: signHostRequest({ action: 'pull', logId: genesis.logId, body: { domain: 'team' }, issuedAtMs: Date.now(), signer: member }),
    })
    expect(page.entries.filter(e => e.encryptedEnvelope !== undefined)).toHaveLength(1)
    expect(texts(second)).toEqual(['once'])
    await second.close()
  })

  it('sends a write sealed before a rotation as its stored bytes once: held, it settles; not held, it is sealed again under the new epoch; the service holds each once', async () => {
    const { host, owner, member, group, genesis, session, openSession } = await teamLog()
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
    const seal = (who: LogPrincipalIdentity) => sealGroupLockbox({ logId: genesis.logId, group, epoch: 2, epochKey: key2, recipientPublicKeyHex: who.publicKeyHex, recipientWrapPublicKey: who.wrapPublicKey })
    await rotateGroupEpoch(host, genesis.logId, { rotator: owner, next: groupEpoch(group, key2, 2), newLockboxes: [await seal(member), await seal(owner)] })
    const second = await openSession(member, store)
    await second.bootFromHost()
    await second.syncWithHost()
    expect(second.pendingCount).toBe(0)
    const page = await host.pullAfter(genesis.logId, 'team', '', {
      reader: signHostRequest({ action: 'pull', logId: genesis.logId, body: { domain: 'team' }, issuedAtMs: Date.now(), signer: member }),
    })
    // The stored one once, under epoch 1 as it was taken; the dropped one sealed again under epoch 2
    expect(page.entries.filter(e => e.encryptedEnvelope !== undefined).map(e => e.encryptedEnvelope!.epoch).sort()).toEqual([1, 2])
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
    expect(sibling.ownFactOfCommand('op-sibling-1')).toBeNull()
    const { factId } = await tab.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'tab' }, commandId: 'op-sibling-1' })
    expect(tab.ownFactOfCommand('op-sibling-1')?.factId).toBe(factId)
    await tab.flush()
    await sibling.syncFromStore()
    expect(sibling.ownFactOfCommand('op-sibling-1')).toMatchObject({ domain: 'team', factId })
    // Nearest other: another command id is not this write
    expect(sibling.ownFactOfCommand('op-sibling-2')).toBeNull()
    await Promise.all([tab.close(), sibling.close()])
  })

  it('does not pull a domain again while it waits for the key the domain stopped at, and reads it once the key comes', async () => {
    const { host, owner, member, group, key, genesis, session } = await teamLog()
    const writer = session(member)
    await writer.bootFromHost()
    for (let i = 0; i < 20; i++) await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: `note ${i} ${'x'.repeat(400)}` } })
    await writer.syncWithHost()
    // A member admitted without a lockbox: it holds no key for the domain yet
    const late = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: late.publicKeyHex, role: 'reader' })
    const pulls: string[] = []
    const counted = new Proxy(host, {
      get(target, prop) {
        const value = Reflect.get(target, prop, target) as unknown
        if (prop !== 'pullAfter' || typeof value !== 'function') return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
        return (...args: unknown[]) => { pulls.push(String(args[1])); return (value as (...a: unknown[]) => unknown).apply(target, args) }
      },
    })
    const reader = new LogSession({
      logId: genesis.logId, identity: late, host: counted, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
    })
    await reader.bootFromHost()
    await reader.syncWithHost()
    expect(reader.awaitingKeys.has('team')).toBe(true)
    // Each later sync asks the service for the domain's page again only once the key it waits for is held
    pulls.length = 0
    for (let i = 0; i < 5; i++) await reader.syncWithHost()
    expect(pulls.filter(d => d === 'team')).toEqual([])
    expect(texts(reader)).toEqual([])
    // The key comes (a lockbox an administrator delivers): the next sync reads the whole domain
    const admin = session(owner)
    admin.setGroupKey(group, 1, key)
    await admin.bootFromHost()
    await admin.storeLockboxes([await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: late.publicKeyHex, recipientWrapPublicKey: late.wrapPublicKey })])
    await reader.syncWithHost()
    expect(texts(reader)).toHaveLength(20)
    expect(reader.awaitingKeys.has('team')).toBe(false)
  })

  it('refuses a write too large for one request when it is authored, not on every later sync', async () => {
    const { member, session } = await teamLog()
    const writer = session(member)
    await writer.bootFromHost()
    await expect(
      writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'x'.repeat(LOG_BATCH_BYTES + 1) } }),
    ).rejects.toThrow('FACT_TOO_LARGE')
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
    reader.setGroupKey(group, 1, key)
    await reader.bootFromHost()
    const writer = session(member)
    await writer.bootFromHost()
    for (let i = 0; i < 3; i++) await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: `n${i}` } })
    await writer.syncWithHost()
    await reader.syncWithHost()
    expect(texts(reader)).toEqual(['n0', 'n1', 'n2'])
    await reader.flush()
    // A stored fact misfiled under another id (one signature byte changed): its record no longer hashes to its key
    const prefix = `ls/${genesis.logId}/f/team/`
    let filed: string | undefined
    for await (const e of store.iteratePrefix(prefix)) { filed = e.key; break }
    const record = decodeKernelCbor((await store.get(filed!))!) as Uint8Array
    const fact = decodeSignedFact(record)
    const signature = fact.signature.slice(); signature[9]! ^= 1
    await store.put(`${prefix}${'0'.repeat(64)}`, encodeKernelCbor(encodeSignedFact({ ...fact, signature })))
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

  it('close lets a running write finish, then refuses every call with SESSION_CLOSED; a reopen from the store holds the same state', async () => {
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
    const branch = await session.openBranch('notes')
    const changes: (readonly string[])[] = []
    session.onChange(domains => { changes.push(domains) })
    // A write already running when close is called finishes, and the store keeps it
    const running = add(session, 3)
    const closing = session.close()
    expect(session.closed).toBe(true)
    expect(session.close()).toBe(closing)
    await closing
    expect((await running).provisionalOutcome?.status).toBe('accepted')
    const seen = changes.length
    // Every entry point refuses: reads, writes, peers, listeners, branches
    expect(() => session.getEngine('notes')).toThrow('SESSION_CLOSED')
    expect(() => session.heldFacts('notes')).toThrow('SESSION_CLOSED')
    expect(() => session.onChange(() => undefined)).toThrow('SESSION_CLOSED')
    for (const call of [
      () => add(session, 4), () => session.query('notes', 'list', null), () => session.ingestPeerFacts('notes', []),
      () => session.openBranch('notes'), () => session.submitAuthority([]), () => session.flush(), () => session.exportCheckpoint('notes'),
    ]) await expect(call()).rejects.toMatchObject({ message: 'SESSION_CLOSED', code: 'SESSION_CLOSED' })
    // Its branch was closed with it, and its listeners hear nothing more
    expect(() => branch.topicState('list')).toThrow('BRANCH_CLOSED')
    expect(changes).toHaveLength(seen)
    await session.close()
    // A cold reopen reads what the closed session left in the store
    const reopened = await LogSession.open(options)
    expect(reopened.getEngine('notes').getTopicState('list')).toEqual([1, 2, 3])
    await reopened.close()
  })

  it('close lets a peer ingest already running finish: the store keeps what it took and its fold, so a reopen folds nothing again', async () => {
    const owner = createLogIdentity()
    const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: Date.now() - 10_000, finality: 'none', domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'] }] })
    let reduces = 0
    const counted: DomainProgram = { hash: 'c'.repeat(64), reduce: (state, command, input, read) => { reduces += 1; return slowNotes.reduce(state, command, input, read) } }
    const open = (store: MemoryBytesStore) => LogSession.open({
      logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, programs: [counted], store,
      initialBindings: [{ domain: 'notes', topic: 'list', programHash: counted.hash, initialState: [] }],
    })
    // A peer's device wrote 1..3; this one holds 1 and 2 and takes the peer's facts as close is called
    const peer = await open(new MemoryBytesStore())
    for (const input of [1, 2, 3]) await peer.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input })
    const facts = peer.heldFacts('notes')!
    await peer.close()
    const store = new MemoryBytesStore()
    const session = await open(store)
    expect((await session.ingestPeerFacts('notes', facts.slice(0, 2))).added).toHaveLength(2)
    const ingesting = session.ingestPeerFacts('notes', facts)
    await session.close()
    const result = await ingesting
    expect(result).toMatchObject({ added: [expect.any(String)], rejected: 0 })
    expect(result.accepted).toHaveLength(3)
    await expect(session.ingestPeerFacts('notes', facts)).rejects.toMatchObject({ code: 'SESSION_CLOSED' })
    // Close waited for the ingest's fold and kept it: a reopen restores it, folding nothing again
    reduces = 0
    const reopened = await open(store)
    expect(reopened.getEngine('notes').getTopicState('list')).toEqual([1, 2, 3])
    expect(reduces).toBe(0)
    await reopened.close()
  })

  it('close waits for an operation that holds a domain when it is called, a rebuild from the store, before it keeps the fold and closes the store', async () => {
    const owner = createLogIdentity()
    const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: Date.now() - 10_000, finality: 'none', domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'] }] })
    // Folding 3 stops until the test lets it go, while armed
    let armed = false, reduces = 0
    let entered!: () => void, release!: () => void
    const reached = new Promise<void>(resolve => { entered = resolve })
    const gate = new Promise<void>(resolve => { release = resolve })
    const gated: DomainProgram = {
      hash: 'g'.repeat(64),
      reduce: async (state, _command, input) => {
        reduces += 1
        if (armed && input === 3) { entered(); await gate }
        return { state: [...(Array.isArray(state) ? state : []), input] }
      },
    }
    const store = new MemoryBytesStore()
    const open = (s: MemoryBytesStore) => LogSession.open({
      logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, programs: [gated], store: s,
      initialBindings: [{ domain: 'notes', topic: 'list', programHash: gated.hash, initialState: [] }],
    })
    const add = (s: LogSession, input: number) => s.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input })
    const session = await open(store)
    for (const i of [1, 2]) await add(session, i)
    // A sibling over the same store (another tab) writes 3; this session takes it from the store
    const sibling = await open(store)
    await add(sibling, 3)
    armed = true
    const syncing = session.syncFromStore()
    await reached
    // The rebuild holds the domain (it folds 3) when close is called
    let closed = false
    const closing = session.close().then(() => { closed = true })
    await new Promise(resolve => setTimeout(resolve, 10))
    expect(closed).toBe(false)
    release()
    await closing
    expect(await syncing).toEqual(['notes'])
    // It kept the fold the rebuild finished: a reopen restores it, folding nothing again
    reduces = 0
    const reopened = await open(store)
    expect(reopened.getEngine('notes').getTopicState('list')).toEqual([1, 2, 3])
    expect(reduces).toBe(0)
    await reopened.close()
    await sibling.close()
  })

  it('a closed session holds no timer or handle that keeps the process alive', async () => {
    const owner = createLogIdentity()
    const { genesis } = buildLogGenesis({ creator: owner, createdAtMs: Date.now() - 10_000, finality: 'none', domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'] }] })
    const settle = () => new Promise(resolve => setImmediate(resolve))
    // The runner's own report timer (vitest batches task updates 100 ms apart) may still be pending
    // from the test before: let it fire, so the resources compared are this test's alone
    await new Promise(resolve => setTimeout(resolve, 150))
    await settle()
    const before = process.getActiveResourcesInfo().sort()
    const store = new MemoryBytesStore()
    for (let round = 0; round < 2; round++) {
      const session = await LogSession.open({
        logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, programs: [slowNotes], store,
        initialBindings: [{ domain: 'notes', topic: 'list', programHash: slowNotes.hash, initialState: [] }],
      })
      await session.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: round })
      await session.openBranch('notes')
      session.onChange(() => undefined)
      await session.close()
    }
    await settle()
    expect(process.getActiveResourcesInfo().sort()).toEqual(before)
  })

  it('keeps one notice subscription per device across reopens and closes, delivers what queued while it was closed, and ends it only on unsubscribeNotices', async () => {
    const { host, serviceStore, owner, member, group, key, genesis, session } = await teamLog()
    const held = async () => {
      let n = 0
      for await (const _ of serviceStore.iteratePrefix(`log/${genesis.logId}/sub/`)) n++
      return n
    }
    const device = async (store: MemoryBytesStore) => {
      const s = await LogSession.open({
        logId: genesis.logId, identity: owner, host, domains: genesis.domains, programs: [notes],
        initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }], store,
      })
      s.setGroupKey(group, 1, key)
      return s
    }
    const subscribe = (s: LogSession) => s.subscribeNotices({ group, selectors: [], layer1Wakeups: true })
    const phone = new MemoryBytesStore()
    let open = await device(phone)
    await open.bootFromHost()
    const { subscriptionId } = await subscribe(open)
    await open.close()
    // Every reopen of the same store subscribes as the same device: replaced, never added; close keeps it
    for (let i = 0; i < 3; i++) {
      open = await device(phone)
      expect((await subscribe(open)).subscriptionId).toBe(subscriptionId)
      await open.close()
    }
    expect(await held()).toBe(1)

    // Written while the device was closed: the reopened device gets it, once
    const writer = session(member)
    await writer.bootFromHost()
    await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'while away' } })
    await writer.syncWithHost()
    open = await device(phone)
    expect((await open.pollAndVerifyNotices()).layer1ReceiptTimes).toHaveLength(1)

    // Another device of the same principal holds its own
    const laptop = await device(new MemoryBytesStore())
    expect((await subscribe(laptop)).subscriptionId).not.toBe(subscriptionId)
    expect(await held()).toBe(2)

    // Only the subscriber ends it; the reopened device ends its own without subscribing again
    await expect(host.unregisterSubscription(signHostRequest({ action: 'unsubscribe', logId: genesis.logId, body: { subscriptionId }, issuedAtMs: Date.now(), signer: member })))
      .rejects.toThrow('SUBSCRIPTION_NOT_YOURS')
    expect(await held()).toBe(2)
    expect(await open.unsubscribeNotices(group)).toBe(true)
    expect(await open.unsubscribeNotices(group)).toBe(false)
    expect(await held()).toBe(1)
    for (const s of [open, laptop]) await s.close()
  })

  it('folds no write by a principal the log does not let write, even when the sender is hidden', async () => {
    const host = new LogService({ identity: createLogIdentity({ accountId: 'svc' }), store: new MemoryBytesStore() })
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const reader = createLogIdentity()
    const group = 'f'.repeat(64)
    const key = generateEpochKey()
    // An epoch whose pseudonym list (wrongly) includes a reader's: the service then sequences its
    // hidden write, and only the fold's own authority check keeps it out
    const ownerPseudonym = createPseudonym()
    const readerPseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'team', privacy: { content: { group }, authorTime: 'sealed', author: 'pseudonym' }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key, 1, [ownerPseudonym.publicKey, readerPseudonym.publicKey])],
    })
    await admitPrincipal(host, genesis.logId, {
      admitter: owner,
      principalHex: reader.publicKeyHex,
      role: 'reader',
      lockboxes: [await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: reader.publicKeyHex, recipientWrapPublicKey: reader.wrapPublicKey, pseudonymSeed: readerPseudonym.seed })],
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
    await sneaky.syncWithHost()

    const ownerSession = session(owner)
    ownerSession.setGroupKey(group, 1, key, ownerPseudonym.seed)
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
    reader.setGroupKey(group, 1, key)
    await reader.bootFromHost()
    // A sibling tab over the same store writes while this one is about to sync
    const sibling = session(owner, store)
    sibling.setGroupKey(group, 1, key)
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
    const host = new LogService({ identity: createLogIdentity({ accountId: 'svc' }), store: new MemoryBytesStore() })
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const domains = [{ domain: 'team', isDefaultDomain: true, topics: ['notes'] }]
    const day = 24 * 60 * 60 * 1000
    const genesis = await createLog(host, { creator: owner, domains, createdAtMs: Date.now() - day })
    const writer = new LogSession({
      logId: genesis.logId, identity: owner, host, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
    })
    await writer.bootFromHost()
    await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'late' } })
    await writer.syncWithHost()
    expect(texts(writer)).toEqual(['late'])
    await expect(createLog(host, { creator: owner, domains, createdAtMs: Date.now() + day })).rejects.toThrow('GENESIS_FROM_FUTURE')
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
    expect((await skewed.reconcileWithHost('team')).complete).toBe(true)
    offset = 60 * 60_000
    // A signal stream's signed request is fresh on the host's clock too
    const heard = new AbortController()
    await skewed.watchSignals({}, () => heard.abort(), heard.signal)
    expect(heard.signal.aborted).toBe(true)
  })

  it('in a log that hides metadata, answers lockbox requests only for the recipient or a key courier, and its sessions hide metadata unasked', async () => {
    const host = new LogService({ identity: createLogIdentity({ accountId: 'svc' }), store: new MemoryBytesStore() })
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const member = createLogIdentity()
    const stranger = createLogIdentity()
    const group = 'd'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'team', privacy: { content: { group }, authorTime: 'sealed', author: 'pseudonym' }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key, 1)],
    })
    await admitPrincipal(host, genesis.logId, {
      admitter: owner, principalHex: member.publicKeyHex, role: 'writer',
      lockboxes: [await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: member.publicKeyHex, recipientWrapPublicKey: member.wrapPublicKey })],
    })
    // Unsigned, or signed by someone else: no answer about who is in the group
    await expect(host.fetchLockbox(genesis.logId, group, 1, member.publicKeyHex)).rejects.toThrow('LOCKBOX_FETCH_UNAUTHORIZED')
    const session = (who: LogPrincipalIdentity) => new LogSession({
      logId: genesis.logId, identity: who, host, domains: genesis.domains, programs: [notes],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
    })
    const prober = session(stranger)
    await prober.bootFromHost({ authenticated: false })
    await expect(prober.fetchLockbox(group, 1, member.publicKeyHex)).rejects.toThrow('LOCKBOX_FETCH_UNAUTHORIZED')
    // The recipient reads its own; the owner (a key courier) can check whose keys are delivered
    const own = session(member)
    await own.bootFromHost()
    expect(metadataHiddenAt(own, 'team', Date.now())).toBe(true)
    expect(await own.fetchLockbox(group, 1, member.publicKeyHex)).not.toBeNull()
    const courier = session(owner)
    await courier.bootFromHost()
    expect(await courier.fetchLockbox(group, 1, member.publicKeyHex)).not.toBeNull()
    // The member reads the group's notes with the key from its lockbox
    await own.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'hidden' } })
    await own.syncWithHost()
    expect(texts(own)).toEqual(['hidden'])
  })
})

