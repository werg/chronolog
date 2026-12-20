import { beforeEach, describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { createSqliteCasDriver } from 'chronolog-db'
import {
  createNotificationView,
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
  createAuthorityFact,
  createLog,
  removeMemberAndRotateGroup,
  rotateGroupEpoch,
  publishCheckpointClaim,
  publishExportedView,
  notaryPolicy,
  ProgramRejectedError,
  reconcilePeerSessions,
} from '@chronolog/peer-session'
import type { DomainProgram, HostRequestAction, LogPrincipalIdentity } from '@chronolog/peer-session'

const signed = <B>(signer: LogPrincipalIdentity, action: HostRequestAction, logId: string, body: B) =>
  signHostRequest({ action, logId, body, issuedAtMs: clock.ms, signer })
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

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
    const owner = createLogIdentity({ accountId: 'acct:alice' })
    const newDevice = createLogIdentity({ accountId: 'acct:bob' })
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
      recipientPublicKeyHex: owner.publicKeyHex,
      recipientWrapPublicKey: owner.wrapPublicKey,
    })
    expect(ownerLb.suite).toBe('hpke-mlkem768-aes256gcm')

    clock.set(1_700_000_000_000)
    const genesis = await createLog(host, {
      creator: owner,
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
      recipientPublicKeyHex: owner.publicKeyHex,
      recipientWrapPublicKey: owner.wrapPublicKey,
    })
    const bobBox = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 1,
      epochKey: epoch1Key,
      recipientPublicKeyHex: newDevice.publicKeyHex,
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
    const publicCheckpoint = await publishCheckpointClaim(host, genesis.logId, { domain: 'public', throughMs: clock.ms, stateRoot: pubCpRoot, signer: owner })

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
    expect(bobSession.authority!.can(newDevice.publicKeyHex, 'write', genesis.logId, clock.ms + 1)).toBe(false)
    expect(bobSession.authority!.can(newDevice.publicKeyHex, 'write', genesis.logId, clock.ms + 2)).toBe(true)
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
      trustedClaimers: new Set([owner.publicKeyHex]),
    })
    expect(bootReturn.response.authenticated).toBe(true)
    expect(bootReturn.response.principalHex).toBe(newDevice.publicKeyHex)
    expect(bobReturning.authority!.can(newDevice.publicKeyHex, 'read', genesis.logId, clock.ms)).toBe(true)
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
    const alice = createLogIdentity({ accountId: 'acct:alice' })
    const bob = createLogIdentity({ accountId: 'acct:bob' })
    const carol = createLogIdentity({ accountId: 'acct:carol' })
    const notesProg = createNotesProgram()

    const genesis = await createLog(host, {
      creator: alice,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer' })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: carol.publicKeyHex, role: 'writer' })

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
    expect(peerB.getEngine('app').computeStateRoot()).toBe(peerC.getEngine('app').computeStateRoot())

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

    const rootA = peerA.getEngine('app').computeStateRoot()
    const rootB = peerB.getEngine('app').computeStateRoot()
    const rootC = peerC.getEngine('app').computeStateRoot()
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
    const alice = createLogIdentity({ accountId: 'acct:alice' })
    const bob = createLogIdentity({ accountId: 'acct:bob' })
    const charlie = createLogIdentity({ accountId: 'acct:charlie' })
    const groupId = bytesToHex(sha256Sync(utf8('group:engineering')))
    const epoch1Key = generateEpochKey()
    const epoch2Key = generateEpochKey()
    const notesProg = createNotesProgram()

    const genesis = await createLog(host, {
      creator: alice,
      domains: [{ domain: 'team', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer' })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: charlie.publicKeyHex, role: 'writer' })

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
      recipientPublicKeyHex: alice.publicKeyHex,
      recipientWrapPublicKey: alice.wrapPublicKey,
    })
    const bobLb2 = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 2,
      epochKey: epoch2Key,
      recipientPublicKeyHex: bob.publicKeyHex,
      recipientWrapPublicKey: bob.wrapPublicKey,
    })
    clock.set(11_000)
    const rot = await removeMemberAndRotateGroup(host, genesis.logId, {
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
    const alice = createLogIdentity({ accountId: 'acct:alice' })
    const dana = createLogIdentity({ accountId: 'acct:dana' })
    const groupId = bytesToHex(sha256Sync(utf8('group:expiring-reader')))
    const epoch1Key = generateEpochKey()
    const epoch2Key = generateEpochKey()
    const notesProg = createNotesProgram()
    const genesis = await createLog(host, {
      creator: alice,
      domains: [{ domain: 'team', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    // Dana reads through `until`; no authority fact follows it
    const until = 20_000
    clock.set(1_000)
    expect((await host.submitAuthorityFact(genesis.logId, createAuthorityFact({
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
      recipientPublicKeyHex: alice.publicKeyHex, recipientWrapPublicKey: alice.wrapPublicKey,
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
    const alice = createLogIdentity({ accountId: 'acct:alice' })
    const bob = createLogIdentity({ accountId: 'acct:bob' })
    const carol = createLogIdentity({ accountId: 'acct:carol' })
    const groupId = bytesToHex(sha256Sync(utf8('group:peer-min-write')))
    const epoch1Key = generateEpochKey()
    const epoch2Key = generateEpochKey()
    const notesProg = createNotesProgram()
    const genesis = await createLog(host, {
      creator: alice,
      domains: [{ domain: 'team', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer' })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: carol.publicKeyHex, role: 'writer' })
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
      recipientPublicKeyHex: alice.publicKeyHex, recipientWrapPublicKey: alice.wrapPublicKey,
    })
    const bobLb2 = await sealGroupLockbox({
      logId: genesis.logId, group: groupId, epoch: 2, epochKey: epoch2Key,
      recipientPublicKeyHex: bob.publicKeyHex, recipientWrapPublicKey: bob.wrapPublicKey,
    })
    expect((await removeMemberAndRotateGroup(host, genesis.logId, {
      remover: alice, removedPrincipalHex: carol.publicKeyHex, next: groupEpoch(groupId, epoch2Key, 2), newLockboxes: [aliceLb2, bobLb2],
    })).minWriteEpoch).toBe(2)
    aliceSession.setGroupKey(groupId, 2, epoch2Key)
    clock.set(11_500)
    await aliceSession.syncWithHost()
    const late = await bobSession.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'after-rotation' }, authorTimeMs: 11_500 })

    // Alice, who folded the rotation, refuses the epoch-1 envelope written after it and takes the one written before
    const stale = await bobSession.peerFacts('team', [early.factId, late.factId])
    expect(stale.envelopes.map(e => e.epoch)).toEqual([1, 1])
    const refused = await aliceSession.ingestPeerEnvelopes('team', stale.envelopes)
    expect(refused.rejected).toBe(1)
    expect(refused.accepted).toEqual([early.factId])

    // Once Bob holds the new key, his unsettled write goes out to peers sealed again under epoch 2
    bobSession.setGroupKey(groupId, 2, epoch2Key)
    const fresh = await bobSession.peerFacts('team', [late.factId])
    expect(fresh.envelopes.map(e => e.epoch)).toEqual([2])
    const taken = await aliceSession.ingestPeerEnvelopes('team', fresh.envelopes)
    expect([taken.rejected, taken.accepted]).toEqual([0, [late.factId]])
    const notes = aliceSession.getEngine('team').getTopicState('notes') as Array<{ text: string }>
    expect(notes.map(n => n.text)).toEqual(['before-rotation', 'after-rotation'])
  })

  // =========================================================================
  // 4. Notifications: Layer-2 opaque tags, Layer-1 epoch-rotation fallback,
  //    honest older-view protection, and bad_notice K-confirmation revocation
  // =========================================================================
  it('4. Notifications: Layer-2 opaque tags, Layer-1 epoch-rotation wakeup, older-view protection, and bad_notice K-confirmation revocation', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity({ accountId: 'acct:alice' })
    const reviewPilot = createLogIdentity({ accountId: 'acct:review-pilot' })
    const releaseCaptain = createLogIdentity({ accountId: 'acct:release-captain' })
    const spammer = createLogIdentity({ accountId: 'acct:spammer' })
    const groupId = bytesToHex(sha256Sync(utf8('group:hub-chat')))
    const epoch1Key = generateEpochKey()
    const epoch2Key = generateEpochKey()
    const notesProg = createNotesProgram()

    // Pinned notification view v1 and upgraded v2
    const viewV1 = createNotificationView('mentions-v1', fact => {
      const mentions: string[] = []
      for (const p of fact.parts) {
        if (p.kind === 'command') {
          const rawText = (p.input as Record<string, unknown>)['text']
          const text = typeof rawText === 'string' ? rawText : ''
          for (const m of text.matchAll(/@([a-z0-9_-]+)/gu)) mentions.push(`@${m[1]!}`)
        }
      }
      return mentions
    })
    const viewV2 = createNotificationView('mentions-v2', fact => {
      // v2 adds a synthetic `#all` tag that v1 did NOT emit!
      return [...viewV1.extractSelectors(fact), '#all']
    })

    const genesis = await createLog(host, {
      creator: alice,
      badNoticeThreshold: 2, // K = 2 confirmed bad notices revokes `notify`
      domains: [{ domain: 'chat', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['messages'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: reviewPilot.publicKeyHex, role: 'writer' })
    // Confirming a bad notice is moderation (`moderate`, which only owners hold by default): the
    // captain moderates as well as writes
    const moderator = createAuthorityFact({
      logId: genesis.logId, author: alice, authorTimeMs: clock.now(),
      assertions: [{ relation: 'role', name: 'moderator', label: 'Moderator', caps: ['read', 'write', 'decide', 'moderate'] }],
    })
    expect((await host.submitAuthorityFact(genesis.logId, moderator)).ok).toBe(true)
    // Authored after the role it names: authority facts fold in authored order, and facts of one
    // time in fact-id order, so an admit dated with the role could fold first and name no role
    // (sessions author after the newest authority fact; this clock stands still)
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: releaseCaptain.publicKeyHex, role: 'moderator', authorTimeMs: clock.now() + 1 })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: spammer.publicKeyHex, role: 'writer' })

    const makeChatPeer = (id: ReturnType<typeof createLogIdentity>) => {
      const s = new LogSession({
        now: clock.now,
        logId: genesis.logId,
        identity: id,
        host,
        domains: genesis.domains,
        programs: [notesProg],
        initialBindings: [{ domain: 'chat', topic: 'messages', programHash: notesProg.hash, initialState: [] }],
      })
      s.setGroupKey(groupId, 1, epoch1Key)
      s.registerNotificationView(viewV1, { active: true })
      s.registerNotificationView(viewV2, { active: false })
      return s
    }

    const aliceS = makeChatPeer(alice)
    const pilotS = makeChatPeer(reviewPilot)
    const captainS = makeChatPeer(releaseCaptain)
    const spammerS = makeChatPeer(spammer)

    // Selective @handle subscriptions: pilot subscribes to @review-pilot, captain to @release-captain
    await pilotS.subscribeNotices({ group: groupId, selectors: ['@review-pilot'], layer1Wakeups: false })
    await captainS.subscribeNotices({ group: groupId, selectors: ['@release-captain'], layer1Wakeups: false })

    // Part A: Layer-2 opaque tag matching via signed OuterNoticeHeader wakes ONLY @review-pilot
    await aliceS.authorCommand({ domain: 'chat', topic: 'messages', command: 'add', input: { text: 'hey @review-pilot please check PR' }, authorTimeMs: 1000 })
    clock.set(1000)
    await aliceS.syncWithHost()

    const pilotReport1 = await pilotS.pollAndVerifyNotices({ domain: 'chat' })
    const captainReport1 = await captainS.pollAndVerifyNotices({ domain: 'chat' })
    expect(pilotReport1.acceptedNotices).toHaveLength(1)
    expect(pilotReport1.flaggedBadNotices).toHaveLength(0)
    expect(captainReport1.acceptedNotices).toHaveLength(0) // sibling NOT woken!

    // Part B: Layer-1 epoch-rotation wakeup fallback prevents sleeping-subscriber deadlock
    const aliceLb2 = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 2,
      epochKey: epoch2Key,
      recipientPublicKeyHex: alice.publicKeyHex,
      recipientWrapPublicKey: alice.wrapPublicKey,
    })
    const pilotLb2 = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 2,
      epochKey: epoch2Key,
      recipientPublicKeyHex: reviewPilot.publicKeyHex,
      recipientWrapPublicKey: reviewPilot.wrapPublicKey,
    })
    const captainLb2 = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 2,
      epochKey: epoch2Key,
      recipientPublicKeyHex: releaseCaptain.publicKeyHex,
      recipientWrapPublicKey: releaseCaptain.wrapPublicKey,
    })
    const spammerLb2 = await sealGroupLockbox({
      logId: genesis.logId,
      group: groupId,
      epoch: 2,
      epochKey: epoch2Key,
      recipientPublicKeyHex: spammer.publicKeyHex,
      recipientWrapPublicKey: spammer.wrapPublicKey,
    })
    clock.set(2000)
    const rot = await rotateGroupEpoch(host, genesis.logId, {
      rotator: alice,
      next: groupEpoch(groupId, epoch2Key, 2),
      newLockboxes: [aliceLb2, pilotLb2, captainLb2, spammerLb2],
    })
    expect(rot.layer1WakeupsEmitted).toBe(2) // both pilot & captain got automatic Layer-1 wakeup!

    // Sleeping pilot wakes up on Layer-1 epoch_rotation, syncs epoch 2 key & re-registers new opaque tags!
    const wakeReport = await pilotS.pollAndVerifyNotices({ domain: 'chat' })
    expect(wakeReport.epochRotationsHandled).toBe(1)
    expect(pilotS.getGroupKey(groupId)?.epoch).toBe(2)
    await captainS.pollAndVerifyNotices({ domain: 'chat' })

    // Part C: Honest older-view-version protection!
    // Recipient upgrades active view to v2, while honest offline Alice still authors using pinned v1!
    pilotS.registerNotificationView(viewV2, { active: true })
    aliceS.setGroupKey(groupId, 2, epoch2Key)
    await aliceS.authorCommand({
      domain: 'chat',
      topic: 'messages',
      command: 'add',
      input: { text: 'epoch2 ping @review-pilot' },
      authorTimeMs: 2500,
      authoredView: viewV1, // older pinned viewHash!
    })
    clock.set(2500)
    await aliceS.syncWithHost()

    const olderViewReport = await pilotS.pollAndVerifyNotices({ domain: 'chat' })
    expect(olderViewReport.acceptedNotices).toHaveLength(1)
    expect(olderViewReport.acceptedNotices[0]?.viewHash).toBe(viewV1.viewHash)
    expect(olderViewReport.flaggedBadNotices).toHaveLength(0) // NEVER falsely flagged!

    // Part D: `bad_notice` K-confirmation revocation (K = 2)!
    // Spammer sends 2 facts with forged OuterNoticeHeader tags targeting both pilot and captain
    // even though the decrypted message text mentions nobody!
    spammerS.setGroupKey(groupId, 2, epoch2Key)
    const pilotSub = await pilotS.subscribeNotices({ group: groupId, selectors: ['@review-pilot'], layer1Wakeups: false })
    const captainSub = await captainS.subscribeNotices({ group: groupId, selectors: ['@release-captain'], layer1Wakeups: false })
    const forgedTags = [...pilotSub.opaqueTags, ...captainSub.opaqueTags]

    // Forged bad notice #1
    await spammerS.authorCommand({
      domain: 'chat',
      topic: 'messages',
      command: 'add',
      input: { text: 'innocent text with zero mentions #1' },
      authorTimeMs: 3000,
      authoredView: viewV1,
      overrideNoticeTags: forgedTags,
    })
    clock.set(3000)
    await spammerS.syncWithHost()

    const pilotBad1 = await pilotS.pollAndVerifyNotices({ domain: 'chat' })
    clock.ms++ // Confirmation must follow the report in authored order.
    const captainBad1 = await captainS.pollAndVerifyNotices({ domain: 'chat', confirmExisting: true })
    expect(pilotBad1.flaggedBadNotices).toHaveLength(1)
    expect(captainBad1.flaggedBadNotices).toHaveLength(1)
    // After 1 confirmed bad notice (< K=2), spammer's notify capability is NOT yet revoked
    clock.set(3000)
    expect(await host.canNotify(genesis.logId, groupId, spammer.publicKeyHex)).toBe(true)

    // Forged bad notice #2 -> second independent confirmation reaches K = 2 -> REVOKED!
    await spammerS.authorCommand({
      domain: 'chat',
      topic: 'messages',
      command: 'add',
      input: { text: 'innocent text with zero mentions #2' },
      authorTimeMs: 3100,
      authoredView: viewV1,
      overrideNoticeTags: forgedTags,
    })
    clock.set(3100)
    await spammerS.syncWithHost()

    const pilotBad2 = await pilotS.pollAndVerifyNotices({ domain: 'chat' })
    clock.ms++
    const captainBad2 = await captainS.pollAndVerifyNotices({ domain: 'chat', confirmExisting: true })
    expect(pilotBad2.flaggedBadNotices).toHaveLength(1)
    expect(captainBad2.flaggedBadNotices).toHaveLength(1)
    clock.set(3100)
    expect(await host.canNotify(genesis.logId, groupId, spammer.publicKeyHex)).toBe(false)

    // Spammer's 3rd attempt is silently dropped from Layer-2 delivery by the host!
    await spammerS.authorCommand({
      domain: 'chat',
      topic: 'messages',
      command: 'add',
      input: { text: 'spam #3 after revocation' },
      authorTimeMs: 3200,
      authoredView: viewV1,
      overrideNoticeTags: forgedTags,
    })
    clock.set(3200)
    await spammerS.syncWithHost()
    const afterRevoke = await pilotS.pollAndVerifyNotices({ domain: 'chat' })
    expect(afterRevoke.acceptedNotices).toHaveLength(0)
    expect(afterRevoke.flaggedBadNotices).toHaveLength(0)

    // Hardened Metadata (Paranoid) disables Layer-2 opaque tags completely (Layer-1 wakeups only)
    const paranoidGenesis = await createLog(host, {
      creator: alice,
      domains: [{ domain: 'chat', privacy: { content: { group: groupId }, authorTime: 'sealed', author: 'pseudonym', hostView: 'opaque' }, isDefaultDomain: true, topics: ['messages'] }],
      initialGroups: [groupEpoch(groupId, epoch1Key)],
    })
    await admitPrincipal(host, paranoidGenesis.logId, { admitter: alice, principalHex: reviewPilot.publicKeyHex, role: 'writer' })
    const pSub = await host.registerSubscription(
      signed(reviewPilot, 'subscribe', paranoidGenesis.logId, {
        group: groupId,
        opaqueTags: ['should-be-stripped'],
        layer1Wakeups: true,
      }),
    )
    expect(pSub.opaqueTags).toHaveLength(0)
  })

  // =========================================================================
  // 5. Cross-log export/import push delivery with exact committed dependency cuts
  // =========================================================================
  it('5. Cross-log export/import push delivery: later source revocation denies future commands WITHOUT rewriting earlier settled prefix', async () => {
    // The service signs the project's anchors: it finalizes the commands once their window closes
    const host = new LogService({ now: clock.now, autoAnchor: false })
    const orgAdmin = createLogIdentity({ accountId: 'acct:org-admin' })
    const alice = createLogIdentity({ accountId: 'acct:alice' })
    const guardedNotesProg = createNotesProgram({ requireCanWrite: true })

    // Source log: TeamHome exporting `members` lookup view
    const teamHomeGenesis = await createLog(host, {
      creator: orgAdmin,
      domains: [{ domain: 'directory', isDefaultDomain: true, topics: ['members'] }],
    })

    // Target log: ProjectLog whose write authority depends on imported `team` view at exact committed cut
    const projectGenesis = await createLog(host, {
      creator: orgAdmin,
      finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: 100, intervalMs: 0 }),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, projectGenesis.logId, { admitter: orgAdmin, principalHex: alice.publicKeyHex, role: 'writer' })

    const projectSession = new LogSession({
      now: clock.now,
      logId: projectGenesis.logId,
      identity: alice,
      host,
      domains: projectGenesis.domains,
      programs: [guardedNotesProg],
      initialBindings: [{ domain: 'app', topic: 'notes', programHash: guardedNotesProg.hash, initialState: [] }],
    })

    // Authority predicate checks the foreign import cut at the command author time
    projectSession.setAuthorityChecker((principalHex, _action, _resource, foreignImports) => {
      return projectSession.isForeignKeyIncludedAtCut('team', foreignImports, utf8(principalHex))
    })

    // Subscribe ProjectLog to TeamHome's `members` export via push delivery
    await projectSession.subscribeToForeignExport({
      sourceHost: host,
      sourceLogId: teamHomeGenesis.logId,
      sourceDomain: 'directory',
      viewName: 'members',
      localAlias: 'team',
      trustedClaimers: new Set([orgAdmin.publicKeyHex]),
    })

    // Cut #1: TeamHome includes Alice -> push wakes ProjectLog -> verified inclusion proof activated!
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
      cut: exportCut1.cut,
    })
    const act1 = await projectSession.processForeignExportPush('team', utf8(alice.publicKeyHex))
    expect(act1.sourceCutTimeMs).toBe(exportCut1.cutTimeMs)
    expect(act1.keyIncluded).toBe(true)

    // Alice submits cmd1 at committed dependency cut `team@1` -> ACCEPTED!
    await projectSession.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text: 'draft-spec-v1' }, authorTimeMs: 1100 })
    clock.set(1100)
    await projectSession.syncWithHost()

    const stateAfterCmd1 = projectSession.getEngine('app').getTopicState('notes') as Array<{ text: string }>
    expect(stateAfterCmd1.map(n => n.text)).toEqual(['draft-spec-v1'])

    // Cut #2: TeamHome REVOKES Alice (only orgAdmin remains) -> push wakes ProjectLog -> absence proof activated!
    clock.set(2000)
    const exportCut2 = await publishExportedView(host, teamHomeGenesis.logId, orgAdmin, {
      domain: 'directory',
      viewName: 'members',
      entries: [[orgAdmin.publicKeyHex, utf8('role:admin')]] as const,
    })
    const act2 = await projectSession.processForeignExportPush('team', utf8(alice.publicKeyHex))
    expect(act2.sourceCutTimeMs).toBe(exportCut2.cutTimeMs)
    expect(act2.keyIncluded).toBe(false)

    // Alice submits cmd2 AFTER revocation -> settled against committed dependency `team@2` -> DENIED!
    await projectSession.authorCommand({ domain: 'app', topic: 'notes', command: 'add', input: { text: 'unauthorized-prod-push' }, authorTimeMs: 2100 })
    clock.set(2100)
    await projectSession.syncWithHost()
    // Past both commands' windows the service closes them; the session folds them as final
    clock.set(2300)
    await host.anchor(projectGenesis.logId)
    await projectSession.syncWithHost()
    expect(projectSession.finality('app').finalThroughMs).toBeGreaterThanOrEqual(2100)

    // Replay the ENTIRE settled history strictly against the authority imports at each author time
    const replayAll = await projectSession.replaySettledPrefix('app')
    expect(replayAll.outcomes).toHaveLength(2)
    expect(replayAll.outcomes[0]?.status).toBe('accepted') // cmd1 at team@1 STILL accepted!
    expect(replayAll.outcomes[1]?.status).toBe('rejected') // cmd2 at team@2 DENIED!
    // The fold checks `write` against the committed authority (foreign imports included) before
    // the program runs, so the denial is the kernel's
    expect(replayAll.outcomes[1]?.reason).toBe('UNAUTHORIZED_WRITE:notes')

    // Earlier settled prefix was NEVER rewritten!
    const finalNotes = replayAll.topicStates['notes'] as Array<{ text: string }>
    expect(finalNotes.map(n => n.text)).toEqual(['draft-spec-v1'])
  })

  // =========================================================================
  // 6. Per-log reference-counted O(1) fork retention (+ local provisional cut)
  // =========================================================================
  it('6. Per-log reference-counted retention, settled forks from the replayed state (never a checkpoint claim), and a local provisional fork', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity({ accountId: 'acct:alice' })
    const groupId = bytesToHex(sha256Sync(utf8('group:private-repo')))
    const epoch1Key = generateEpochKey()
    const notesProg = createNotesProgram()

    const parentGenesis = await createLog(host, {
      creator: alice,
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
    await publishCheckpointClaim(host, parentGenesis.logId, { domain: 'repo', throughMs: clock.ms, stateRoot: sharedCpRoot, signer: alice })

    // Also store a parent-only CAS blob that only the parent retains
    const parentOnlyBlob = await host.cas.put(utf8('parent-only-ephemeral-artifact'), [], 'public')
    await host.retainRoot(parentGenesis.logId, parentOnlyBlob)

    expect(await host.getRootRefCount(sharedCpRoot)).toBe(1)
    expect(await host.getRootRefCount(parentOnlyBlob)).toBe(1)

    // 6a. Local provisional fork (`baseCut: 'local'`) captures unsynced offline edits with zero host I/O!
    parentSession.setOnline(false)
    await parentSession.authorCommand({ domain: 'repo', topic: 'commits', command: 'add', input: { text: 'unsynced-offline-draft' }, authorTimeMs: 1500 })
    const localSim = await parentSession.fork({
      scope: 'log',
      lifetime: 'in-memory',
      baseCut: 'local',
      following: 'none',
    })
    expect(localSim.descriptor.provisional).toBe(true)
    const simCommits = localSim.engine.getTopicState('commits') as Array<{ text: string }>
    expect(simCommits.map(c => c.text)).toEqual(['initial-commit', 'unsynced-offline-draft'])

    // 6b. Persistent full-history fork from the current view (`baseCut: 'current'`) inherits epoch keys
    parentSession.setOnline(true)
    const persistentFork = await parentSession.fork({
      scope: 'log',
      lifetime: 'persistent',
      baseCut: 'current',
      following: 'none',
      forkMode: 'full-history',
    })
    // It starts from what the parent shows, the offline draft included, and names that base
    expect(persistentFork.descriptor.provisional).toBe(true)
    expect((persistentFork.engine.getTopicState('commits') as Array<{ text: string }>).map(c => c.text)).toEqual(['initial-commit', 'unsynced-offline-draft'])
    const forkBase = persistentFork.childGenesis!.origin!.base!
    expect(forkBase).toMatchObject({ domain: 'repo', tailCount: 2, tailThrough: { authorTimeMs: 1500 } })
    // The fork goes on from the state the parent folds from that base, never from a root a
    // checkpoint claim names: this claim's root is not that state, so the fork neither adopts nor retains it
    const refolded = await parentSession.foldForkBase(forkBase)
    expect(refolded.kind).toBe('folded')
    expect(persistentFork.descriptor.stateRoot).toBe(refolded.kind === 'folded' ? refolded.engine.computeStateRoot() : null)
    expect(persistentFork.descriptor.stateRoot).not.toBe(sharedCpRoot)
    expect(persistentFork.childLogId).toBeDefined()
    expect(persistentFork.inheritedGroupKeys?.get(groupId)?.get(1)).toEqual(epoch1Key)
    expect(await host.getRootRefCount(sharedCpRoot)).toBe(1)

    // Deleting the parent sweeps what only the parent retained; the child log lives on
    await host.deleteLog(signed(alice, 'delete_log', parentGenesis.logId, {}))
    expect(await host.getRootRefCount(parentOnlyBlob)).toBe(0)
    expect(await host.hasCasNode(parentOnlyBlob)).toBe(false)
    expect(await host.getRootRefCount(sharedCpRoot)).toBe(0)
    expect((await host.genesisOf(persistentFork.childLogId!)).logId).toBe(persistentFork.childLogId)
    await host.deleteLog(signed(alice, 'delete_log', persistentFork.childLogId!, {}))

    // 6c. Clean-fork disclosure-scoped SQLite-CAS reconstruction via session.fork + @chronolog/derivations!
    const sqliteDriver = await createSqliteCasDriver()
    const cleanHost = new LogService({ now: clock.now })
    const cleanParentGenesis = await createLog(cleanHost, {
      creator: alice,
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
      scope: 'log',
      lifetime: 'persistent',
      baseCut: 'current',
      following: 'none',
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
    expect(await cleanHost.getRootRefCount(cleanFork.cleanForkResult!.cleanDbRoot)).toBe(1)
  })

  // =========================================================================
  // 7. The standard `chronolog/quotas` token bucket rejects bursts in the fold
  //    alongside the Datalog tumbling ingress rate window.
  // =========================================================================
  it('7. chronolog/quotas continuous token-bucket burst rejection works alongside Datalog tumbling ingress rate windows', async () => {
    const host = new LogService({ now: clock.now })
    const alice = createLogIdentity({ accountId: 'acct:alice' })

    // Authority ingress: coarse O(1) Datalog tumbling window (5 facts per 60,000 ms bucket)
    const genesis = await createLog(host, {
      creator: alice,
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

    // Burst 3 passes Datalog ingress (3 <= 5) but the token bucket rejects it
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

    // The 6th fact in tumbling bucket 1 is refused at ingress by the Datalog window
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
