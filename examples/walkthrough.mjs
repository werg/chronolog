/**
 * Chronolog Architecture Walkthrough
 *
 * Exercises:
 *   1. 1-RTT boot + Datalog authority + Prolly-tree inclusion proof verification
 *      (with automatic ML-KEM-768 lockbox unwrapping on a private domain)
 *   2. Atomic `upgrade` command (rollback on failed `verify`, atomic commit on valid v2)
 *      + Sovereign 3-layer fuel metering (`CostSchedule`, `SovereignFuelMeter`, `FeePolicyHook`)
 *
 * Run from `/home/werg/chronolog`:
 *   pnpm exec tsx examples/walkthrough.mjs
 */

import assert from 'node:assert/strict'
import console from 'node:console'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  createLogIdentity,
  DEFAULT_COST_SCHEDULE,
  DomainFoldEngine,
  generateEpochKey,
  LogService,
  LogSession,
  groupEpoch,
  sealGroupLockbox,
  signHostRequest,
  signFact,
  verifyProllyProof,
  createLog,
} from '@chronolog/peer-session'

// ---------------------------------------------------------------------------
// 1. 1-RTT Boot, Datalog Authority, and Prolly-Tree Proof Verification
// ---------------------------------------------------------------------------
const host = new LogService()
const alice = createLogIdentity({ accountId: 'acct:alice' })
const bob = createLogIdentity({ accountId: 'acct:bob' })
const privateGroupId = bytesToHex(sha256Sync(utf8('group:demo-private')))
const epoch1Key = generateEpochKey()

const notesProgram = {
  hash: bytesToHex(sha256Sync(utf8('demo/notes/v1'))),
  reduce(state, command, input, ctx) {
    const entries = Array.isArray(state) ? state : []
    if (command === 'add') {
      return {
        state: [...entries, { text: input.text, by: ctx.authorHex.slice(0, 10), at: ctx.effectiveTimeMs }],
      }
    }
    throw new Error(`UNKNOWN_COMMAND:${command}`)
  },
}

const genesis = await createLog(host, {
  creator: alice,
  admissionPreset: 'attestedAdmission',
  trustedIssuers: [host.identity.publicKeyHex],
  domains: [
    { domain: 'public', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'authored' },
    { domain: 'private', label: privateGroupId, isDefaultDomain: true, topics: ['notes'], order: 'authored' },
  ],
  initialGroups: [groupEpoch(privateGroupId, epoch1Key)],
})

// Blind host holds only 'public' (no blindHostMode flag — strictly the flow rule)
assert.equal(host.canReadLabel('public'), true)
assert.equal(host.canReadLabel(privateGroupId), false)

// Seal ML-KEM-768 lockboxes for Alice and Bob
const aliceBox = await sealGroupLockbox({
  logId: genesis.logId,
  group: privateGroupId,
  epoch: 1,
  epochKey: epoch1Key,
  recipientPublicKeyHex: alice.publicKeyHex,
  recipientWrapPublicKey: alice.wrapPublicKey,
})
const bobBox = await sealGroupLockbox({
  logId: genesis.logId,
  group: privateGroupId,
  epoch: 1,
  epochKey: epoch1Key,
  recipientPublicKeyHex: bob.publicKeyHex,
  recipientWrapPublicKey: bob.wrapPublicKey,
})
await host.storeLockboxes(
  genesis.logId,
  signHostRequest({ action: 'store_lockboxes', logId: genesis.logId, body: { lockboxes: [aliceBox] }, issuedAtMs: Date.now(), signer: alice }),
)

// Alice writes one public entry and one encrypted private entry
const aliceSession = new LogSession({
  logId: genesis.logId,
  identity: alice,
  host,
  domains: genesis.domains,
  programs: [notesProgram],
  initialBindings: [
    { domain: 'public', topic: 'feed', programHash: notesProgram.hash, initialState: [] },
    { domain: 'private', topic: 'notes', programHash: notesProgram.hash, initialState: [] },
  ],
})
aliceSession.setGroupKey(privateGroupId, 1, epoch1Key)
aliceSession.authorCommand({ domain: 'public', topic: 'feed', command: 'add', input: { text: 'hello world' }, authorTimeMs: 1_700_000_001_000 })
aliceSession.authorCommand({ domain: 'private', topic: 'notes', command: 'add', input: { text: 'classified-note' }, authorTimeMs: 1_700_000_002_000 })
await aliceSession.syncWithHost()

// Bob self-admits with a fresh host attestation + pre-sealed lockbox
const bobFirstBoot = new LogSession({
  logId: genesis.logId,
  identity: bob,
  host,
  domains: genesis.domains,
  programs: [notesProgram],
  initialBindings: [
    { domain: 'public', topic: 'feed', programHash: notesProgram.hash, initialState: [] },
    { domain: 'private', topic: 'notes', programHash: notesProgram.hash, initialState: [] },
  ],
})
const admitted = await bobFirstBoot.selfAdmit({
  accountId: 'acct:bob',
  // The host's sign-in service attests that this device key acts for acct:bob on this log
  attestation: host.issueJoinAttestation(genesis.logId, {
    deviceHex: bob.publicKeyHex,
    accountId: 'acct:bob',
    issuedAtMs: Date.now(),
  }),
  lockboxes: [bobBox],
})
assert.equal(admitted.ok, true)

// Returning 1-RTT boot: verifies Datalog authority via Prolly-tree inclusion proof & decrypts private notes
const bobReturning = new LogSession({
  logId: genesis.logId,
  identity: bob,
  host,
  domains: genesis.domains,
  programs: [notesProgram],
  initialBindings: [
    { domain: 'public', topic: 'feed', programHash: notesProgram.hash, initialState: [] },
    { domain: 'private', topic: 'notes', programHash: notesProgram.hash, initialState: [] },
  ],
})
const boot = await bobReturning.bootFromHost({
  authenticated: true,
  trustedClaimers: new Set([host.identity.publicKeyHex]),
})
assert.equal(boot.principalProofVerified, true)
const proofCheck = verifyProllyProof(boot.response.authorityRoot, boot.response.principalProof, {
  expectedKey: utf8(`can:${bob.publicKeyHex}:read:${genesis.logId}`),
})
assert.equal(proofCheck.valid, true)
assert.equal(proofCheck.kind, 'inclusion')
const bobPrivateNotes = bobReturning.getEngine('private').getTopicState('notes')
assert.deepEqual(bobPrivateNotes.map(n => n.text), ['classified-note'])

// ---------------------------------------------------------------------------
// 2. Atomic `upgrade` + Sovereign 3-Layer Fuel Metering & FeePolicyHook
// ---------------------------------------------------------------------------
const v1Hash = bytesToHex(sha256Sync(utf8('demo/counter/v1')))
const v2BadHash = bytesToHex(sha256Sync(utf8('demo/counter/v2-bad')))
const v2GoodHash = bytesToHex(sha256Sync(utf8('demo/counter/v2-good')))

const counterV1 = {
  hash: v1Hash,
  reduce(state, command, input, ctx) {
    const cur = state ?? { count: 0, version: 1 }
    if (command === 'inc') {
      ctx.meter.charge('sqlSteps', 15)
      return { state: { ...cur, count: cur.count + input.by } }
    }
    if (command === 'burn_gas') {
      ctx.meter.charge('pageWrites', 50) // 50 * 512 = 25,600 fuel -> exceeds 500 gasLimit
      return { state: { ...cur, count: 999_999 } }
    }
    return { state: cur }
  },
}
const counterV2Bad = {
  hash: v2BadHash,
  reduce: counterV1.reduce,
  migrate: prev => ({ ...prev, version: 2, corrupted: true }),
  verify: (_before, after) => !after.corrupted, // fails postcondition -> full atomic rollback!
}
const counterV2Good = {
  hash: v2GoodHash,
  reduce: counterV1.reduce,
  migrate: prev => ({ count: prev.count * 10, version: 2 }),
  verify: (before, after) => after.version === 2 && after.count === before.count * 10,
}

const gasLedger = []
const engine = new DomainFoldEngine({
  domain: 'app',
  label: 'public',
  isDefaultDomain: true,
  topics: ['counter'],
  costSchedule: DEFAULT_COST_SCHEDULE,
  feePolicy: {
    name: 'demo-sovereign-gas',
    beforeCommand({ budget }) {
      return { ok: true, effectiveBudget: budget, escrowToken: { budget } }
    },
    afterCommand({ state, accepted, totalFuel }) {
      gasLedger.push({ accepted, fuelCharged: totalFuel })
      return { state, feeCharged: totalFuel, refunded: 0 }
    },
  },
})
engine.registerProgram(counterV1)
engine.registerProgram(counterV2Bad)
engine.registerProgram(counterV2Good)
engine.bindInitial('counter', v1Hash, { count: 4, version: 1 })

const allowAllOracle = {
  can: () => true,
  isSealed: () => false,
  fuelBudget: () => ({ mode: 'metered', max: 1_000 }),
}

// 2a. Failed upgrade rolls back both program binding and state
const badUpgrade = signFact(
  {
    v: 1, author: alice.publicKey, authorTime: 100, target: { kind: 'log', logId: genesis.logId }, label: 'public',
    parts: [{ kind: 'upgrade', topic: 'counter', newProgramHash: v2BadHash, migrationInput: null }],
  },
  alice.signingSeed,
)
const badUpgradeRes = engine.applyBatch({ facts: [badUpgrade], authorityPosition: 1, authority: allowAllOracle, statementTimeMs: 100, isSettled: true, height: 1 })
assert.equal(badUpgradeRes.outcomes[0].status, 'rejected')
assert.equal(engine.getBinding('counter'), v1Hash)
assert.deepEqual(engine.getTopicState('counter'), { count: 4, version: 1 })

// 2b. Valid upgrade commits v2 binding + migrated state atomically
const goodUpgrade = signFact(
  {
    v: 1, author: alice.publicKey, authorTime: 200, target: { kind: 'log', logId: genesis.logId }, label: 'public',
    parts: [{ kind: 'upgrade', topic: 'counter', newProgramHash: v2GoodHash, migrationInput: null }],
  },
  alice.signingSeed,
)
const goodUpgradeRes = engine.applyBatch({ facts: [goodUpgrade], authorityPosition: 2, authority: allowAllOracle, statementTimeMs: 200, isSettled: true, height: 2 })
assert.equal(goodUpgradeRes.outcomes[0].status, 'accepted')
assert.equal(engine.getBinding('counter'), v2GoodHash)
assert.deepEqual(engine.getTopicState('counter'), { count: 40, version: 2 })

// 2c. Out-of-gas command rolls back state, preserves deterministic UsageVector, and still charges gas
const oomFact = signFact(
  {
    v: 1, author: alice.publicKey, authorTime: 300, target: { kind: 'log', logId: genesis.logId }, label: 'public',
    parts: [{ kind: 'command', topic: 'counter', command: 'burn_gas', input: {}, gasLimit: 500 }],
  },
  alice.signingSeed,
)
const oomRes = engine.applyBatch({ facts: [oomFact], authorityPosition: 3, authority: allowAllOracle, statementTimeMs: 300, isSettled: true, height: 3 })
assert.equal(oomRes.outcomes[0].status, 'fuel_exhausted')
assert.equal(oomRes.outcomes[0].totalFuel, 500)
assert.deepEqual(engine.getTopicState('counter'), { count: 40, version: 2 })

console.log(
  JSON.stringify(
    {
      boot1Rtt: {
        authorityRoot: boot.response.authorityRoot,
        prollyProofKind: proofCheck.kind,
        privateNotesDecrypted: bobPrivateNotes.map(n => n.text),
      },
      atomicUpgradeAndFuel: {
        bindingAfterUpgrade: engine.getBinding('counter'),
        stateAfterOomRollback: engine.getTopicState('counter'),
        oomStatus: oomRes.outcomes[0].status,
        gasLedger,
      },
    },
    null,
    2,
  ),
)
