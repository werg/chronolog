/**
 * Chronolog Architecture Walkthrough
 *
 * Exercises:
 *   1. 1-RTT boot + Datalog authority, with automatic ML-KEM-768 lockbox unwrapping on a private domain
 *   2. Deterministic fuel metering (`UsageVector`, `CostSchedule`, `SovereignFuelMeter`)
 *
 * Run from `/home/werg/chronolog`:
 *   pnpm exec tsx examples/walkthrough.ts
 */

import assert from 'node:assert/strict'
import console from 'node:console'
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { readEntry, signDrafts, type AuthorityOracle } from '@chronolog/kernel'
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
  createLog,
} from '@chronolog/peer-session'

type FoldProgram = Parameters<DomainFoldEngine['registerProgram']>[0]

// ---------------------------------------------------------------------------
// 1. 1-RTT Boot, Datalog Authority, and Prolly-Tree Proof Verification
// ---------------------------------------------------------------------------
const host = new LogService()
const alice = createLogIdentity()
const bob = createLogIdentity()
const privateGroupId = bytesToHex(sha256Sync(utf8('group:demo-private')))
const epoch1Key = generateEpochKey()

const notesProgram: FoldProgram = {
  hash: bytesToHex(sha256Sync(utf8('demo/notes/v1'))),
  reduce(state, command, input, ctx) {
    const entries: unknown[] = Array.isArray(state) ? state : []
    if (command === 'add') {
      const payload = input as { text: string }
      return {
        state: [...entries, { text: payload.text, by: ctx.authorHex.slice(0, 10), at: ctx.effectiveTimeMs }],
      }
    }
    throw new Error(`UNKNOWN_COMMAND:${command}`)
  },
}

const genesis = await createLog(host, {
  creator: alice,
  creatorAccountId: 'acct:alice',
  trustedIssuers: [host.identity.publicKeyHex],
  domains: [
    { domain: 'public', isDefaultDomain: true, topics: ['feed'] },
    { domain: 'private', privacy: { content: { group: privateGroupId } }, topics: ['notes'] },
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
  epochKey: epoch1Key,
  recipientHex: alice.id,
  recipientWrapPublicKey: alice.wrapPublicKey,
})
const bobBox = await sealGroupLockbox({
  logId: genesis.logId,
  group: privateGroupId,
  epochKey: epoch1Key,
  recipientHex: bob.id,
  recipientWrapPublicKey: bob.wrapPublicKey,
})
await host.storeLockboxes(
  genesis.logId,
  signHostRequest({
    action: 'store_lockboxes',
    to: host.address,
    logId: genesis.logId,
    body: { lockboxes: [aliceBox] },
    issuedAtMs: Date.now(),
    signer: alice,
  }),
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
aliceSession.setGroupKey(privateGroupId, epoch1Key)
await aliceSession.authorCommand({ domain: 'public', topic: 'feed', command: 'add', input: { text: 'hello world' }, authorTimeMs: Date.now() })
await aliceSession.authorCommand({ domain: 'private', topic: 'notes', command: 'add', input: { text: 'classified-note' }, authorTimeMs: Date.now() })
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
await bobFirstBoot.selfAdmit({
  accountId: 'acct:bob',
  // The host's sign-in service attests that this device key acts for acct:bob on this log
  attestation: host.issueJoinAttestation(genesis.logId, {
    deviceHex: bob.publicKeyHex,
    accountId: 'acct:bob',
    issuedAtMs: Date.now(),
  }),
  lockboxes: [bobBox],
})

// Returning 1-RTT boot: catches up Datalog authority & decrypts private notes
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
const boot = await bobReturning.bootFromHost({ authenticated: true })
assert.equal(boot.unwrappedLockboxCount, 1)
const bobPrivateNotes = bobReturning.getEngine('private').getTopicState('notes') as { text: string }[]
assert.deepEqual(bobPrivateNotes.map(n => n.text), ['classified-note'])

// ---------------------------------------------------------------------------
// 2. Deterministic fuel metering
// ---------------------------------------------------------------------------
const counter: FoldProgram = {
  hash: bytesToHex(sha256Sync(utf8('demo/counter/v1'))),
  reduce(state, command, input, ctx) {
    if (command === 'burn_gas') ctx.meter.charge('pageWrites', 50) // 50 * 512 = 25,600 fuel, more than the 500 the entry allows
    const current = state as { count: number }
    const payload = input as { by: number }
    return { state: { count: current.count + payload.by } }
  },
}
const engine = new DomainFoldEngine({
  domain: 'app',
  label: 'public',
  topics: ['counter'],
  costSchedule: DEFAULT_COST_SCHEDULE,
  logId: genesis.logId,
})
engine.registerProgram(counter)
engine.bindInitial('counter', counter.hash, { count: 4 })

const allowAllOracle: AuthorityOracle = {
  can: () => true,
  isSealed: () => false,
  fuelBudget: () => ({ mode: 'metered', max: 1_000 }),
}

// A command that runs out of fuel leaves the state as it was, and is still charged
const [signed] = signDrafts(alice, [{
  log: hexToBytes(genesis.logId),
  domain: 'app',
  at: 100,
  commands: [{ topic: 'counter', command: 'burn_gas', input: { by: 1 }, fuel: 500 }],
}])
assert(signed)
const [burnt] = await engine.fold([{ entry: readEntry(signed), authority: allowAllOracle, authorityPosition: 1 }])
assert(burnt)
assert.equal(burnt.status, 'fuel_exhausted')
assert.equal(burnt.totalFuel, 500)
assert.deepEqual(engine.getTopicState('counter'), { count: 4 })

console.log(
  JSON.stringify(
    {
      boot1Rtt: {
        unwrappedLockboxes: boot.unwrappedLockboxCount,
        privateNotesDecrypted: bobPrivateNotes.map(n => n.text),
      },
      fuel: { state: engine.getTopicState('counter'), status: burnt.status, used: burnt.totalFuel },
    },
    null,
    2,
  ),
)
