import { give, given } from '../../peer-session/src/entries.fixture.js'
import { beforeEach, describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { verifyProllyProof } from '@chronolog/prolly'
import { createSqliteCasDriver } from 'chronolog-db'
import {
  createLogIdentity,
  generateEpochKey,
  LogService,
  LogSession,
  groupEpoch,
  sealGroupLockbox,
  signHostRequest,
  signJoinAttestation,
  activateForeignImport,
  admitAs,
  admitPrincipal,
  deviceSubjectOf,
  createAuthorityEntry,
  createLog,
  removeDeviceAndRotateGroup,
  rotateGroupEpoch,
  publishCheckpointClaim,
  publishExportedView,
  notaryPolicy,
  ProgramRejectedError,
  reconcilePeerSessions,
  stateRootOf,
} from '@chronolog/peer-session'
import type { DomainProgram, HostRequestAction, LogPrincipalIdentity } from '@chronolog/peer-session'

const signed = <B>(signer: LogPrincipalIdentity, action: HostRequestAction, logId: string, body: B) =>
  signHostRequest({ action, logId, body, issuedAtMs: clock.ms, signer })
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { computeCasHash, ContentAddressedStore, encodeCasNode, MemoryBytesStore } from '@chronolog/records'
import { decodeAnyEntry, entryId, entryRoot } from '@chronolog/kernel'

/** Manual clock for the service and devices: tests set the time rather than pass it to each call. */
const clock = { ms: 0, now: (): number => clock.ms, set(ms: number): void { clock.ms = ms } }

/** Simple deterministic append-log domain program for E2E tests. */
function createNotesProgram(options?: { readonly requireCanWrite?: boolean }): DomainProgram {
  const requireCanWrite = options?.requireCanWrite === true
  return {
    hash: bytesToHex(sha256Sync(utf8(`test/notes-program/v1:${String(requireCanWrite)}`))),
    reduce(state, command, input, ctx) {
      if (requireCanWrite && !ctx.can('write', 'notes')) {
        throw new ProgramRejectedError('UNAUTHORIZED_FOREIGN_IMPORT')
      }
      const prev = Array.isArray(state) ? (state as Array<Record<string, unknown>>) : []
      if (command === 'add') {
        const rec = (input ?? {}) as Record<string, unknown>
        return {
          state: [...prev, { text: rec['text'], author: ctx.authorHex.slice(0, 12), at: ctx.effectiveTimeMs }],
        }
      }
      throw new ProgramRejectedError(`UNKNOWN_COMMAND:${command}`)
    },
  }
}

describe('End-to-End Log Service & Session Acceptance Suite', () => {
  beforeEach(() => clock.set(0))

  // =========================================================================
  // 1. Public boot (brand-new device self-admission vs. returning principal)
  // =========================================================================
  it('1. A new device self-admits after public boot; a returning principal verifies authority and gets checkpoint and private deltas', async () => {
    const host = new LogService({ now: clock.now })
    const owner = createLogIdentity()
    const newDevice = createLogIdentity()
    const groupId = bytesToHex(sha256Sync(utf8('group:private-notes')))
    const epoch1Key = generateEpochKey()
    const notesProg = createNotesProgram()

    // Zero blindHostMode: host simply holds only `'public'` and obeys the flow rule
    expect(host.heldLabels.size).toBe(1)
    expect(host.heldLabels.has('public')).toBe(true)
    expect(host.canReadLabel('public')).toBe(true)
    expect(host.canReadLabel(groupId)).toBe(false)

    const ownerLb = await sealGroupLockbox({
      logId: '0'.repeat(64), // placeholder replaced after genesis below
      group: groupId,
      epoch: 1,
      epochKey: epoch1Key,
      recipientHex: owner.id,
      recipientWrapPublicKey: owner.wrapPublicKey,
    })
    expect(ownerLb.suite).toBe('hpke-mlkem768-aes256gcm')

    clock.set(1_700_000_000_000)
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:alice',
      trustedIssuers: [host.identity.publicKeyHex],
      domains: [
        { domain: 'public', isDefaultDomain: true, topics: ['feed'] },
        { domain: 'private', privacy: { content: { group: groupId } }, topics: ['notes'] },
      ],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })

    // Seal epoch-1 lockboxes for owner and pre-sealed lockbox for newDevice
    const ownerBox = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 1,
      epochKey: epoch1Key,
      recipientHex: owner.id,
      recipientWrapPublicKey: owner.wrapPublicKey,
    })
    const bobBox = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 1,
      epochKey: epoch1Key,
      recipientHex: newDevice.id,
      recipientWrapPublicKey: newDevice.wrapPublicKey,
    })
    expect((await host.storeLockboxes(genesis.logId, signed(owner, 'store_lockboxes', genesis.logId, { lockboxes: [ownerBox] }))).ok).toBe(true)

    // Owner writes a public entry + checkpoint, then a second public entry (delta) + private entry
    const ownerSession = new LogSession({
      now: clock.now,
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      programs: [notesProg],
      initialBindings: [
        { domain: 'public', topic: 'feed', programHash: notesProg.hash, initialState: [] },
        { domain: 'private', topic: 'notes', programHash: notesProg.hash, initialState: [] },
      ],
    })
    ownerSession.setGroupKey(groupId, 1, epoch1Key)

    await ownerSession.authorCommand({ domain: 'public', topic: 'feed', command: 'add', input: { text: 'pub-1' }, authorTimeMs: 1_700_000_001_000 })
    clock.set(1_700_000_001_000)
    await ownerSession.syncWithHost()
    const pubCpRoot = await host.cas.put(utf8('public-cp-h1'), [], 'public')
    const publicCheckpoint = await publishCheckpointClaim(host, genesis.logId, { domain: 'public', throughMs: clock.ms, stateRoot: pubCpRoot, state: null, signer: owner })

    await ownerSession.authorCommand({ domain: 'public', topic: 'feed', command: 'add', input: { text: 'pub-2-delta' }, authorTimeMs: 1_700_000_002_000 })
    await ownerSession.authorCommand({ domain: 'private', topic: 'notes', command: 'add', input: { text: 'priv-secret' }, authorTimeMs: 1_700_000_002_500 })
    clock.set(1_700_000_002_500)
    await ownerSession.syncWithHost()

    // --- Unauthenticated brand-new device boot ---
    const bobSession = new LogSession({
      now: clock.now,
      logId: genesis.logId,
      identity: newDevice,
      host,
      domains: genesis.domains,
      programs: [notesProg],
      initialBindings: [
        { domain: 'public', topic: 'feed', programHash: notesProg.hash, initialState: [] },
        { domain: 'private', topic: 'notes', programHash: notesProg.hash, initialState: [] },
      ],
    })
    const boot1 = await bobSession.bootFromHost({ authenticated: false })
    expect(boot1.response.authenticated).toBe(false)
    expect(boot1.response.principalHex).toBeNull()
    expect(boot1.response.genesis.logId).toBe(genesis.logId)
    expect(boot1.response.bestCheckpoints['public']?.stateRoot).toBe(pubCpRoot)
    // Only public domain exposed before admission; zero private domain entries or lockboxes leaked!
    expect(boot1.response.deltaEntries['public']).toBeDefined()
    expect(boot1.response.deltaEntries['private']).toBeUndefined()
    expect(boot1.response.lockboxes).toHaveLength(0)

    // --- Self-admission (reject stale attestation first, then succeed with fresh attestation) ---
    clock.set(1_700_000_003_000)
    const stale = await bobSession.selfAdmit({
      accountId: 'acct:bob',
      // Signed long ago: older than the log's attestation skew at the authority clock
      attestation: host.issueJoinAttestation(genesis.logId, {
        deviceHex: newDevice.publicKeyHex,
        accountId: 'acct:bob',
        issuedAtMs: 1_699_000_000_000,
        ttlMs: 1_000_000_000,
      }),
    })
    expect(stale.ok).toBe(false)

    // An attestation signed by a key the log does not trust is refused, whatever it says.
    const rogue = createLogIdentity()
    clock.set(1_700_000_003_000)
    const forged = await bobSession.selfAdmit({
      accountId: 'acct:bob',
      attestation: {
        issuerHex: rogue.publicKeyHex,
        issuedAtMs: 1_700_000_002_900,
        expiresAtMs: 1_700_001_000_000,
        signatureHex: signJoinAttestation(rogue.signingSeed, {
          logId: genesis.logId,
          deviceHex: newDevice.publicKeyHex,
          accountId: 'acct:bob',
          issuedAtMs: 1_700_000_002_900,
          expiresAtMs: 1_700_001_000_000,
        }),
      },
    })
    expect(forged.ok).toBe(false)

    clock.set(1_700_000_003_000)
    const admitted = await bobSession.selfAdmit({
      accountId: 'acct:bob',
      attestation: host.issueJoinAttestation(genesis.logId, {
        deviceHex: newDevice.publicKeyHex,
        accountId: 'acct:bob',
        issuedAtMs: 1_700_000_002_900,
      }),
      lockboxes: [bobBox],
    })
    expect(admitted.ok).toBe(true)
    // The two refused joins used author times 3_000 and 3_001 (one device's facts never share a
    // time), so this join is authored at 3_002: the device can write from then on, not before.
    expect(bobSession.authority!.can(newDevice.id, 'write', genesis.logId, clock.ms + 1)).toBe(false)
    expect(bobSession.authority!.can(newDevice.id, 'write', genesis.logId, clock.ms + 2)).toBe(true)
    expect(admitted.unwrappedLockboxCount).toBe(1)

    // --- Returning authenticated principal: boot exposes private domains, checkpoint & deltas ---
    const bobReturning = new LogSession({
      now: clock.now,
      logId: genesis.logId,
      identity: newDevice,
      host,
      domains: genesis.domains,
      programs: [notesProg],
      initialBindings: [
        { domain: 'public', topic: 'feed', programHash: notesProg.hash, initialState: [] },
        { domain: 'private', topic: 'notes', programHash: notesProg.hash, initialState: [] },
      ],
    })
    clock.set(1_700_000_004_000)
    const bootReturn = await bobReturning.bootFromHost({
      authenticated: true,
      trustedClaimers: new Set([owner.id]),
    })
    expect(bootReturn.response.authenticated).toBe(true)
    expect(bootReturn.response.principalHex).toBe(newDevice.id)
    expect(bobReturning.authority!.can(newDevice.id, 'read', genesis.logId, clock.ms)).toBe(true)
    expect(bootReturn.unwrappedLockboxCount).toBe(1)
    expect(bootReturn.response.deltaEntries['private']).toBeDefined()
    expect(bootReturn.response.bestCheckpoints['public']?.throughMs).toBe(publicCheckpoint.throughMs)
    // Delta after public checkpoint contains only pub-2-delta (O(new facts) after checkpoint)
    expect(bootReturn.response.deltaEntries['public']).toHaveLength(1)
    // Private entry was decrypted automatically from the lockbox unwrapped on boot!
    const privState = bobReturning.getEngine('private').getTopicState('notes') as Array<{ text: string }>
    expect(privState.map(n => n.text)).toEqual(['priv-secret'])
  })

  // =========================================================================
  // 2. Multi-peer convergence over cursor-based catch-up + intrinsic Negentropy
  // =========================================================================
  it('2. Multi-peer convergence over cursor-based catch-up + content-intrinsic Negentropy after network partition', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    const carol = createLogIdentity()
    const notesProg = createNotesProgram()

    const genesis = await createLog(host, {
      creator: alice, creatorAccountId: 'acct:alice',
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.id, role: 'writer' })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: carol.id, role: 'writer' })

    // `sealTimes`: a device holding records that seal author times (before it reads the log's authority)
    const makePeer = (id: ReturnType<typeof createLogIdentity>, sealTimes = false) =>
      new LogSession({
        now: clock.now,
        logId: genesis.logId,
        identity: id,
        host,
        domains: sealTimes ? genesis.domains.map(d => ({ ...d, privacy: { ...d.privacy, authorTime: 'sealed' as const, author: 'pseudonym' as const } })) : genesis.domains,
        programs: [notesProg],
        initialBindings: [{ domain: 'app', topic: 'notes', programHash: notesProg.hash, initialState: [] }],
      })

    const peerA = makePeer(alice)
    const peerB = makePeer(bob)
    const peerC = makePeer(carol)

    // Phase 1: Alice writes initial fact and Bob catches up via pullAfter
    await peerA.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text: 'a-0' }, authorTimeMs: 1000 })
    clock.set(1000)
    await peerA.syncWithHost()
    clock.set(1001)
    const bCatchup = await peerB.syncWithHost()
    expect(bCatchup.pulledCount).toBe(1)

    // Phase 2: Network partition! Bob and Carol go offline from host and author concurrent facts
    peerB.setOnline(false)
    peerC.setOnline(false)

    // Alice keeps writing to host during partition
    await peerA.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text: 'a-1' }, authorTimeMs: 2500 })
    clock.set(2500)
    await peerA.syncWithHost()

    // Bob and Carol author concurrent interleaved offline facts (ordered by their own author times)
    for (let i = 0; i < 6; i++) {
      await peerB.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text: `b-${i}` }, authorTimeMs: 2000 + i * 200 })
      await peerC.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text: `c-${i}` }, authorTimeMs: 2100 + i * 200 })
    }

    // Verify Negentropy items use strictly content-intrinsic (authorTime, factId)
    const bItems = peerB.exportNegentropyItems('app')
    expect(bItems.some(it => it.timestamp === 2000)).toBe(true)

    // Partitioned Bob & Carol reconcile over the peer fabric's fact protocol (zero host contact)
    const p2p = await reconcilePeerSessions(peerB, peerC)
    expect(p2p.a.factsSent).toBeGreaterThanOrEqual(6)
    expect(p2p.a.factsReceived).toBe(6)
    expect(p2p.b.factsReceived).toBe(p2p.a.factsSent)
    expect(stateRootOf(peerB.getEngine('app'))).toBe(stateRootOf(peerC.getEngine('app')))

    // Sealed author times: Negentropy strictly keys by (0, factId)
    const hiddenPeer = makePeer(carol, true)
    await hiddenPeer.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text: 'hidden-t' }, authorTimeMs: 999999 })
    expect(hiddenPeer.exportNegentropyItems('app').every(it => it.timestamp === 0)).toBe(true)

    // Phase 3: Partition heals — all 3 peers sync & reconcile with host and converge bit-identically!
    peerB.setOnline(true)
    peerC.setOnline(true)
    clock.set(5000)
    await peerB.syncWithHost()
    clock.set(5001)
    await peerC.syncWithHost()
    clock.set(5002)
    await peerA.syncWithHost()
    const hostRec = await peerA.reconcileWithHost('app')
    expect(hostRec.hostMissingIds).toHaveLength(0)

    const rootA = stateRootOf(peerA.getEngine('app'))
    const rootB = stateRootOf(peerB.getEngine('app'))
    const rootC = stateRootOf(peerC.getEngine('app'))
    expect(rootA).toBe(rootB)
    expect(rootB).toBe(rootC)

    const finalNotes = peerA.getEngine('app').getTopicState('notes') as Array<{ text: string }>
    expect(finalNotes).toHaveLength(14) // a-0, a-1, 6*b, 6*c
  })

  // =========================================================================
  // 3. Honest offline-writer rewrap retry across member removal + rotation
  // =========================================================================
  it('3. Honest offline-writer rewrap retry across member removal & minWriteEpoch rotation (zero offline edits lost; removed member blocked)', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    const charlie = createLogIdentity()
    const groupId = bytesToHex(sha256Sync(utf8('group:engineering')))
    const epoch1Key = generateEpochKey()
    const epoch2Key = generateEpochKey()
    const notesProg = createNotesProgram()

    const genesis = await createLog(host, {
      creator: alice, creatorAccountId: 'acct:alice',
      domains: [{ domain: 'team', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.id, role: 'writer' })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: charlie.id, role: 'writer' })

    const makePeer = (id: ReturnType<typeof createLogIdentity>) => {
      const s = new LogSession({
        now: clock.now,
        logId: genesis.logId,
        identity: id,
        host,
        domains: genesis.domains,
        programs: [notesProg],
        initialBindings: [{ domain: 'team', topic: 'notes', programHash: notesProg.hash, initialState: [] }],
      })
      s.setGroupKey(groupId, 1, epoch1Key)
      return s
    }

    const aliceSession = makePeer(alice)
    const bobSession = makePeer(bob)
    const charlieSession = makePeer(charlie)

    // Bob goes offline and authors 2 commands at epoch 1 (provisional immediately!)
    bobSession.setOnline(false)
    const offline1 = await bobSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'bob-offline-1' }, authorTimeMs: 10_000 })
    const offline2 = await bobSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'bob-offline-2' }, authorTimeMs: 10_500 })
    expect(offline1.provisionalOutcome?.status).toBe('accepted')
    expect(offline2.provisionalOutcome?.status).toBe('accepted')

    // While Bob is offline, Alice removes Charlie & rotates group to epoch 2 (minWriteEpoch = 2)
    // Lockboxes for epoch 2 go ONLY to Alice and Bob (excluding Charlie!)
    const aliceLb2 = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 2,
      epochKey: epoch2Key,
      recipientHex: alice.id,
      recipientWrapPublicKey: alice.wrapPublicKey,
    })
    const bobLb2 = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 2,
      epochKey: epoch2Key,
      recipientHex: bob.id,
      recipientWrapPublicKey: bob.wrapPublicKey,
    })
    clock.set(11_000)
    const rot = await removeDeviceAndRotateGroup(host, genesis.logId, {
      remover: alice,
      removedPrincipalHex: charlie.publicKeyHex,
      next: groupEpoch(groupId, epoch2Key, 2),
      newLockboxes: [aliceLb2, bobLb2],
    })
    expect(rot.minWriteEpoch).toBe(2)
    aliceSession.setGroupKey(groupId, 2, epoch2Key)

    // Removed member Charlie attempts to write under stale epoch 1 -> rejected with EPOCH_ROTATION_REQUIRED & no lockbox!
    await charlieSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'charlie-stale' }, authorTimeMs: 11_100 })
    clock.set(11_200)
    const charlieSync = await charlieSession.syncWithHost()
    expect(charlieSync.pushedCount).toBe(0)
    expect(charlieSync.rejected[0]?.code).toBe('MEMBER_REMOVED_NO_KEY')

    // Honest offline writer Bob reconnects -> automatic rewrap retry preserves BOTH offline edits!
    bobSession.setOnline(true)
    clock.set(12_000)
    const bobSync = await bobSession.syncWithHost()
    expect(bobSync.rewrappedCount).toBe(2)
    expect(bobSync.pushedCount).toBe(2)
    expect(bobSync.rejected).toHaveLength(0)
    expect(bobSession.getGroupKey(groupId)?.epoch).toBe(2)

    // Alice pulls Bob's rewrapped facts and verifies exact original factIds & content!
    clock.set(12_100)
    await aliceSession.syncWithHost()
    const aliceNotes = aliceSession.getEngine('team').getTopicState('notes') as Array<{ text: string }>
    expect(aliceNotes.map(n => n.text)).toEqual(['bob-offline-1', 'bob-offline-2'])
  })

  it('3b. A reader whose grant expired on a quiet page gets nothing written after it: the service refuses the epoch it held, and the queued write goes out under the next', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity()
    const dana = createLogIdentity()
    const groupId = bytesToHex(sha256Sync(utf8('group:expiring-reader')))
    const epoch1Key = generateEpochKey()
    const epoch2Key = generateEpochKey()
    const notesProg = createNotesProgram()
    const genesis = await createLog(host, {
      creator: alice, creatorAccountId: 'acct:alice',
      domains: [{ domain: 'team', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    // Dana reads through `until`; no authority fact follows it
    const until = 20_000
    clock.set(1_000)
    expect((await host.submitAuthorityEntry(genesis.logId, createAuthorityEntry({
      logId: genesis.logId, author: alice, authorTimeMs: 1_000,
      assertions: [...admitAs(dana.publicKeyHex, null), { relation: 'grant', subject: deviceSubjectOf(dana.publicKeyHex), role: 'reader', target: 'page', untilMs: until }],
    }))).ok).toBe(true)
    const aliceSession = new LogSession({
      now: clock.now,
      logId: genesis.logId,
      identity: alice,
      host,
      domains: genesis.domains,
      programs: [notesProg],
      initialBindings: [{ domain: 'team', topic: 'notes', programHash: notesProg.hash, initialState: [] }],
    })
    aliceSession.setGroupKey(groupId, 1, epoch1Key)
    clock.set(2_000)
    await aliceSession.syncWithHost()

    // Through the expiry epoch 1 takes content (Dana may read it)
    clock.set(until)
    await aliceSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'readable' }, authorTimeMs: until })
    expect((await aliceSession.syncWithHost()).pushedCount).toBe(1)

    // Past it, a client that did not start the next epoch first is refused, and its write stays queued
    clock.set(until + 1_000)
    await aliceSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after' }, authorTimeMs: until + 1_000 })
    const stale = await aliceSession.syncWithHost()
    expect(stale.pushedCount).toBe(0)
    expect(stale.rejected.map(r => r.code)).toContain('EPOCH_EXPIRED')
    expect(aliceSession.pendingCount).toBe(1)

    // The writer starts epoch 2 sealed to the readers it has now (Dana is none), and the same fact goes out under it
    clock.set(until + 2_000)
    const aliceLb2 = await sealGroupLockbox({
      logId: genesis.logId, group: groupId, epoch: 2, epochKey: epoch2Key,
      recipientHex: alice.id, recipientWrapPublicKey: alice.wrapPublicKey,
    })
    await rotateGroupEpoch(host, genesis.logId, { rotator: alice, next: groupEpoch(groupId, epoch2Key, 2), newLockboxes: [aliceLb2], authorTimeMs: until + 2_000 })
    aliceSession.setGroupKey(groupId, 2, epoch2Key)
    const fresh = await aliceSession.syncWithHost()
    expect(fresh.rejected).toEqual([])
    expect(fresh.pushedCount).toBe(1)
    expect(aliceSession.pendingCount).toBe(0)
    const notes = aliceSession.getEngine('team').getTopicState('notes') as Array<{ text: string }>
    expect(notes.map(n => n.text)).toEqual(['readable', 'after'])
  })

  it('3c. Peers refuse a stale writer\'s envelope under an epoch a rotation closed, keep passing on history written before it, and take the write once its writer seals it again', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    const carol = createLogIdentity()
    const groupId = bytesToHex(sha256Sync(utf8('group:peer-min-write')))
    const epoch1Key = generateEpochKey()
    const epoch2Key = generateEpochKey()
    const notesProg = createNotesProgram()
    const genesis = await createLog(host, {
      creator: alice, creatorAccountId: 'acct:alice',
      domains: [{ domain: 'team', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.id, role: 'writer' })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: carol.id, role: 'writer' })
    const makePeer = (id: ReturnType<typeof createLogIdentity>) => {
      const s = new LogSession({
        now: clock.now,
        logId: genesis.logId,
        identity: id,
        host,
        domains: genesis.domains,
        programs: [notesProg],
        initialBindings: [{ domain: 'team', topic: 'notes', programHash: notesProg.hash, initialState: [] }],
      })
      s.setGroupKey(groupId, 1, epoch1Key)
      return s
    }
    const aliceSession = makePeer(alice)
    const bobSession = makePeer(bob)
    clock.set(5_000)
    await aliceSession.syncWithHost()
    await bobSession.syncWithHost()

    // Bob, offline, writes before the rotation and again after it, both under epoch 1
    bobSession.setOnline(false)
    clock.set(10_000)
    const early = await bobSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'before-rotation' }, authorTimeMs: 10_000 })
    clock.set(11_000)
    const aliceLb2 = await sealGroupLockbox({
      logId: genesis.logId, group: groupId, epoch: 2, epochKey: epoch2Key,
      recipientHex: alice.id, recipientWrapPublicKey: alice.wrapPublicKey,
    })
    const bobLb2 = await sealGroupLockbox({
      logId: genesis.logId, group: groupId, epoch: 2, epochKey: epoch2Key,
      recipientHex: bob.id, recipientWrapPublicKey: bob.wrapPublicKey,
    })
    expect((await removeDeviceAndRotateGroup(host, genesis.logId, {
      remover: alice, removedPrincipalHex: carol.publicKeyHex, next: groupEpoch(groupId, epoch2Key, 2), newLockboxes: [aliceLb2, bobLb2],
    })).minWriteEpoch).toBe(2)
    aliceSession.setGroupKey(groupId, 2, epoch2Key)
    clock.set(11_500)
    await aliceSession.syncWithHost()
    const late = await bobSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after-rotation' }, authorTimeMs: 11_500 })

    // Alice, who folded the rotation, refuses the epoch-1 envelope written after it and takes the one written before
    const idOf = (entry: Uint8Array) => { const e = decodeAnyEntry(entry); return bytesToHex(entryId(e.head, 'root' in e ? e.root : entryRoot(e.seed, e.parts))) }
    const epochOf = (entry: Uint8Array) => { const e = decodeAnyEntry(entry); return 'sealing' in e ? e.sealing.epoch : null }
    const copiesOf = async (ids: readonly string[]) => (await given(bobSession, 'team', bobSession.peerItems('team').map(i => i.id))).filter(e => ids.includes(idOf(e.entry)))
    const stale = await copiesOf([early.factId, late.factId])
    expect(stale.map(e => epochOf(e.entry))).toEqual([1, 1])
    const refused = await give(aliceSession, 'team', stale)
    expect(refused.rejected).toBe(1)
    expect(refused.accepted).toEqual(stale.filter(e => idOf(e.entry) === early.factId).map(e => e.copy))

    // Once Bob holds the new key, his unsettled write goes out to peers sealed again under epoch 2
    bobSession.setGroupKey(groupId, 2, epoch2Key)
    const again = async () => (await copiesOf([late.factId])).filter(e => epochOf(e.entry) === 2)
    await expect.poll(async () => (await again()).length).toBe(1)
    const fresh = await again()
    const taken = await give(aliceSession, 'team', fresh)
    expect([taken.rejected, taken.accepted]).toEqual([0, fresh.map(e => e.copy)])
    const notes = aliceSession.getEngine('team').getTopicState('notes') as Array<{ text: string }>
    expect(notes.map(n => n.text)).toEqual(['before-rotation', 'after-rotation'])
  })

  // =========================================================================
  // 5. Cross-log export and import at exact committed cuts
  // =========================================================================
  it('5. Cross-log export and import: a later source revocation is seen from its cut on and rewrites nothing before it', async () => {
    // The service signs the project's anchors: it finalizes the commands once their window closes
    const host = new LogService({ now: clock.now, autoAnchor: false })
    const orgAdmin = createLogIdentity()
    const alice = createLogIdentity()
    const guardedNotesProg = createNotesProgram({ requireCanWrite: true })

    // Source log: TeamHome exporting `members` lookup view
    const teamHomeGenesis = await createLog(host, {
      creator: orgAdmin, creatorAccountId: 'acct:org-admin',
      domains: [{ domain: 'directory', isDefaultDomain: true, topics: ['members'] }],
    })

    // Target log: ProjectLog, whose log names the imported `team` view's exact committed cut at each time
    const projectGenesis = await createLog(host, {
      creator: orgAdmin, creatorAccountId: 'acct:org-admin',
      finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: 100, intervalMs: 0 }),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, projectGenesis.logId, { admitter: orgAdmin, principalHex: alice.id, role: 'writer' })

    const projectSession = new LogSession({
      now: clock.now,
      logId: projectGenesis.logId,
      identity: alice,
      host,
      domains: projectGenesis.domains,
      programs: [guardedNotesProg],
      initialBindings: [{ domain: 'app', topic: 'notes', programHash: guardedNotesProg.hash, initialState: [] }],
    })

    // Whether the view says at `cutTimeMs` that Alice is a member, by the source's proof against the root the cut names
    const included = async (cut: { readonly cutTimeMs: number; readonly root: string }) => {
      const { proof } = await host.proveExportedViewLookup(teamHomeGenesis.logId, 'members', utf8(alice.publicKeyHex), cut.cutTimeMs)
      expect(verifyProllyProof(cut.root, proof, { expectedKey: utf8(alice.publicKeyHex), expectedDomain: 'export:members' }).valid).toBe(true)
      return proof.kind === 'inclusion'
    }

    // Cut #1: TeamHome includes Alice
    clock.set(1000)
    const exportCut1 = await publishExportedView(host, teamHomeGenesis.logId, orgAdmin, {
      domain: 'directory',
      viewName: 'members',
      entries: [
        [alice.publicKeyHex, utf8('role:member')],
        [orgAdmin.publicKeyHex, utf8('role:admin')],
      ] as const,
    })
    // The project's owner declares the import; members then relay newer cuts of it
    await activateForeignImport(host, projectGenesis.logId, {
      activator: orgAdmin,
      alias: 'team',
      sourceLogId: teamHomeGenesis.logId,
      viewName: 'members',
      sourceGenesis: teamHomeGenesis,
      held: null,
      cut: exportCut1.cut,
    })
    await projectSession.syncWithHost()

    // Cut #2: TeamHome takes Alice out (only orgAdmin remains), and Alice's own device passes that on
    clock.set(2000)
    const exportCut2 = await publishExportedView(host, teamHomeGenesis.logId, orgAdmin, {
      domain: 'directory',
      viewName: 'members',
      entries: [[orgAdmin.publicKeyHex, utf8('role:admin')]] as const,
    })
    expect((await projectSession.importExportedView({ sourceHost: host, alias: 'team' })).cutTimeMs).toBe(exportCut2.cutTimeMs)

    // Each time of the log has the cut it named then: the earlier one still includes Alice
    await projectSession.syncWithHost()
    const cutAt = (timeMs: number) => projectSession.authority!.atTime(timeMs).registers.imports.get('team')
    expect(cutAt(999)).toBeUndefined()
    expect(await included(cutAt(1100)!)).toBe(true)
    expect(await included(cutAt(2100)!)).toBe(false)
  })

  // =========================================================================
  // 6. Per-log reference-counted O(1) fork retention (+ local provisional cut)
  // =========================================================================
  it('6. Settled forks from the replayed state (never a checkpoint claim), and clean forks', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity()
    const groupId = bytesToHex(sha256Sync(utf8('group:private-repo')))
    const epoch1Key = generateEpochKey()
    const notesProg = createNotesProgram()

    const parentGenesis = await createLog(host, {
      creator: alice, creatorAccountId: 'acct:alice',
      domains: [{ domain: 'repo', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['commits'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    const parentSession = new LogSession({
      now: clock.now,
      logId: parentGenesis.logId,
      identity: alice,
      host,
      domains: parentGenesis.domains,
      programs: [notesProg],
      initialBindings: [{ domain: 'repo', topic: 'commits', programHash: notesProg.hash, initialState: [] }],
    })
    parentSession.setGroupKey(groupId, 1, epoch1Key)

    // Settled commit #1 + published checkpoint stored in host.cas
    await parentSession.authorCommand({ domain: 'repo', topic: 'commits', command: 'add', input: { text: 'initial-commit' }, authorTimeMs: 1000 })
    clock.set(1000)
    await parentSession.syncWithHost()

    const sharedLeaf = await host.cas.put(utf8('shared-repo-tree-blob'), [], 'public')
    const sharedCpRoot = await host.cas.put(utf8('shared-checkpoint-manifest'), [sharedLeaf], 'public')
    await publishCheckpointClaim(host, parentGenesis.logId, { domain: 'repo', throughMs: clock.ms, stateRoot: sharedCpRoot, state: null, signer: alice })

    // Content of the parent alone
    const bytes = utf8('parent-only-ephemeral-artifact'), parentOnlyBlob = computeCasHash(bytes)
    await host.putContent(signed(alice, 'put_content', parentGenesis.logId, { nodes: [{ hash: parentOnlyBlob, encoded: encodeCasNode(bytes), partition: 'public' as const }], roots: [parentOnlyBlob] }))

    // 6a. Persistent full-history fork from the current view, unsynced offline edits included, inherits epoch keys
    parentSession.setOnline(false)
    await parentSession.authorCommand({ domain: 'repo', topic: 'commits', command: 'add', input: { text: 'unsynced-offline-draft' }, authorTimeMs: 1500 })
    parentSession.setOnline(true)
    const persistentFork = await parentSession.fork({
      lifetime: 'persistent',
      forkMode: 'full-history',
    })
    // It starts from what the parent shows, the offline draft included, and names that base
    expect(persistentFork.descriptor.provisional).toBe(true)
    expect((persistentFork.engine.getTopicState('commits') as Array<{ text: string }>).map(c => c.text)).toEqual(['initial-commit', 'unsynced-offline-draft'])
    const forkBase = persistentFork.childGenesis!.origin!.base!
    expect(forkBase).toMatchObject({ domain: 'repo', tailCount: 2, tailThrough: { authorTimeMs: 1500 } })
    // The fork goes on from the state the parent folds from that base, never from a root a
    // checkpoint claim names: this claim's root is not that state, so the fork does not adopt it
    const refolded = await parentSession.foldForkBase(forkBase)
    expect(refolded.kind).toBe('folded')
    expect(persistentFork.descriptor.stateRoot).toBe(refolded.kind === 'folded' ? stateRootOf(refolded.engine) : null)
    expect(persistentFork.descriptor.stateRoot).not.toBe(sharedCpRoot)
    expect(persistentFork.childLogId).toBeDefined()
    expect(persistentFork.inheritedGroupKeys?.get(groupId)?.get(1)).toEqual(epoch1Key)

    // Deleting the parent takes its content; the child log in the same store goes on
    expect(await host.hasCasNode(parentOnlyBlob)).toBe(true)
    expect(await host.deleteLog(signed(alice, 'delete_log', parentGenesis.logId, {}))).toMatchObject({ deletedNodes: 1, sharedNodes: 0 })
    expect(await host.hasCasNode(parentOnlyBlob)).toBe(false)
    expect((await host.genesisOf(persistentFork.childLogId!)).logId).toBe(persistentFork.childLogId)

    // 6b. Clean-fork disclosure-scoped SQLite-CAS reconstruction via session.fork + @chronolog/derivations!
    const sqliteDriver = await createSqliteCasDriver()
    const cleanHost = new LogService({ now: clock.now })
    const cleanParentGenesis = await createLog(cleanHost, {
      creator: alice, creatorAccountId: 'acct:alice',
      domains: [{ domain: 'repo', isDefaultDomain: true, topics: ['commits'] }],
    })
    const cleanParentSession = new LogSession({
      now: clock.now,
      logId: cleanParentGenesis.logId,
      identity: alice,
      host: cleanHost,
      domains: cleanParentGenesis.domains,
      programs: [notesProg],
      initialBindings: [{ domain: 'repo', topic: 'commits', programHash: notesProg.hash, initialState: [] }],
    })
    const dirtyDb = sqliteDriver.openDb({
      dbRoot: null,
      cas: cleanHost.cas,
      partition: 'public',
      readOnly: false,
      actor: 'alice',
      opId: 'op-dirty',
      opTimeMs: 1n,
      onMissingCas: h => { throw new Error(`missing:${h}`) },
    })
    dirtyDb.exec('CREATE TABLE public_docs (id INTEGER PRIMARY KEY, body TEXT)')
    dirtyDb.exec('CREATE TABLE secret_audit (id INTEGER PRIMARY KEY, secret TEXT)')
    dirtyDb.exec('INSERT INTO public_docs (id, body) VALUES (1, ?), (2, ?)', ['DELETED_SECRET_XYZ', 'kept-row'])
    dirtyDb.exec('INSERT INTO secret_audit (id, secret) VALUES (1, ?)', ['EXCLUDED_TABLE_SECRET'])
    dirtyDb.exec('DELETE FROM public_docs WHERE id = 1')
    const dirtyDbRoot = dirtyDb.commit()

    const cleanFork = await cleanParentSession.fork({
      lifetime: 'persistent',
      forkMode: 'clean-fork',
      cleanForkSql: {
        driver: sqliteDriver,
        cas: cleanHost.cas,
        sourceDbRoot: dirtyDbRoot,
        permittedTables: new Set(['public_docs']),
      },
    })
    expect(cleanFork.cleanForkResult?.tablesReconstructed).toEqual(['public_docs'])
    expect(cleanFork.cleanForkResult?.rowsCopied).toBe(1)
    expect(cleanFork.inheritedGroupKeys).toBeUndefined() // Clean forks NEVER inherit parent epoch keys!
    expect(cleanFork.childLogId).toBeDefined()
  })

  // =========================================================================
  // 7. The standard `chronolog/quotas` token bucket rejects bursts in the fold
  //    alongside the service's tumbling ingress rate window.
  // =========================================================================
  it('7. chronolog/quotas continuous token-bucket burst rejection works alongside the ingress rate windows of the service', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity()

    // Authority ingress: coarse tumbling window (5 facts per 60,000 ms bucket)
    const genesis = await createLog(host, {
      creator: alice, creatorAccountId: 'acct:alice',
      ingressRateLimit: { maxPerWindow: 5 },
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['quotas'] }],
    })

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = new LogSession({
      now: clock.now,
      logId: genesis.logId,
      identity: alice,
      host,
      domains: genesis.domains,
      modules: { cas, sandbox: new QuickJsSandbox() },
    })
    await session.bootFromHost()
    // Application fold: the standard program's continuous token bucket (capacity = 2, refill = 1 token/sec),
    // bound in tumbling bucket 0 so the commands below have bucket 1 to themselves
    const imports = await seedStandardModules(cas)
    expect((await session.bindTopic({ domain: 'app', topic: 'quotas', module: imports['chronolog/quotas']!, exportName: 'tokenBucketQuotas',
      imports, config: { capacity: 2, refillPerSec: 1 }, initialState: { buckets: {}, usage: {} } })).ok).toBe(true)
    await session.syncWithHost()
    const consume = (cost: number, authorTimeMs: number) =>
      session.authorCommand({ domain: 'app', topic: 'quotas', command: 'consume', input: { action: 'consume', cost }, authorTimeMs })

    // Commands fold in authored order, so each burst is dated 1 ms apart: equal author times would
    // break by fact id, not by the order they were written in
    // t = 61,000 ms (bucket 1): Burst 1 & 2 succeed (capacity = 2 consumed down to 0)
    const c1 = await consume(1, 61_000)
    clock.set(61_000)
    const s1 = await session.syncWithHost()
    expect(s1.pushedCount).toBe(1)
    expect(session.getEngine('app').getOutcome(c1.factId, 0)?.status).toBe('accepted')

    const c2 = await consume(1, 61_001)
    clock.set(61_001)
    const s2 = await session.syncWithHost()
    expect(s2.pushedCount).toBe(1)
    expect(session.getEngine('app').getOutcome(c2.factId, 0)?.status).toBe('accepted')

    // Burst 3 passes the service (3 <= 5) but the token bucket rejects it
    const c3 = await consume(1, 61_002)
    clock.set(61_002)
    const s3 = await session.syncWithHost()
    expect(s3.pushedCount).toBe(1) // Ingress accepted it (coarse tumbling limit = 5)
    const o3 = session.getEngine('app').getOutcome(c3.factId, 0)
    expect(o3?.status).toBe('rejected')
    expect(o3?.reason).toContain('quota:rate_limited')

    // t = 62,100 ms (1.1 s later, still inside tumbling bucket 1): continuous refill replenished 1.0 token
    const c4 = await consume(1, 62_100)
    clock.set(62_100)
    const s4 = await session.syncWithHost()
    expect(s4.pushedCount).toBe(1)
    expect(session.getEngine('app').getOutcome(c4.factId, 0)?.status).toBe('accepted')

    // Variable cost = 2 exceeds the 0 remaining tokens: ingress #5 passes, the fold rejects it
    const c5 = await consume(2, 62_101)
    clock.set(62_101)
    const s5 = await session.syncWithHost()
    expect(s5.pushedCount).toBe(1)
    expect(session.getEngine('app').getOutcome(c5.factId, 0)?.status).toBe('rejected')

    // The 6th fact in tumbling bucket 1 is refused at ingress by the service's window
    await consume(1, 62_102)
    clock.set(62_102)
    const s6 = await session.syncWithHost()
    expect(s6.pushedCount).toBe(0)
    expect(s6.rejected).toHaveLength(1)
    expect(s6.rejected[0]?.code).toBe('INGRESS_RATE_LIMITED')

    // t = 121,000 ms (tumbling bucket 2): the window resets and the token bucket is back at capacity = 2
    const c7 = await consume(2, 121_000)
    clock.set(121_000)
    const s7 = await session.syncWithHost()
    // The write the window refused stayed queued and goes out now too (the fold refuses it: the
    // token bucket at its author time is empty)
    expect(s7.pushedCount).toBe(2)
    expect(s7.rejected).toHaveLength(0)
    expect(session.getEngine('app').getOutcome(c7.factId, 0)?.status).toBe('accepted')
  })
})
