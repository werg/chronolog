// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
/* global Buffer, Request, crypto */
// Reads by standing, against the host's service (packages/peer-session) over its HTTP handler: what each method answers (docs/PROOFS_BY_DESIGN.md §3.1).
// npx vitest run --config spikes/shown/vitest.config.mjs   (at the repository's root)
import { computeFactId } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { admitAs, createAuthorityFact } from '../../../packages/peer-session/src/datalog-authority.js'
import {
  admitPrincipal, createBootAuthProof, createLog, createLogIdentity, createPseudonym, generateEpochKey, groupEpoch,
  removeMemberAndRotateGroup, sealGroupLockbox,
} from '../../../packages/peer-session/src/log-session.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost, signHostRequest } from '../../../packages/peer-session/src/log-service.js'

const GROUP = 'd'.repeat(64)

/** A private log with an owner, a member, and somebody who was removed; and the ids of all facts of its authority. */
async function privateLog() {
  const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const handler = createLogServiceHandler(host)
  const client = connectLogService('http://service.test/log', { fetch: async (input, init) => {
    return handler(new Request(input, init))
  } })
  const owner = createLogIdentity(), member = createLogIdentity(), removed = createLogIdentity()
  const box = (logId, who, epoch, epochKey) => sealGroupLockbox({
    logId, group: GROUP, epoch, epochKey, recipientPublicKeyHex: who.publicKeyHex, recipientWrapPublicKey: who.wrapPublicKey, pseudonymSeed: createPseudonym().seed })
  const key = generateEpochKey()
  const pseudonyms = () => [createPseudonym().publicKey, createPseudonym().publicKey, createPseudonym().publicKey]
  const { logId } = await createLog(host, { creator: owner, creatorAccountId: 'acct:owner',
    domains: [{ domain: 'team', isDefaultDomain: true, topics: ['notes'], privacy: { content: { group: GROUP }, authorTime: 'sealed', author: 'pseudonym' } }],
    initialGroups: [groupEpoch(GROUP, key, 1, pseudonyms())] })
  for (const who of [member, removed]) await admitPrincipal(host, logId, { admitter: owner, principalHex: who.publicKeyHex, role: 'writer', lockboxes: [await box(logId, who, 1, key)] })
  const next = generateEpochKey()
  await removeMemberAndRotateGroup(host, logId, { remover: owner, removedPrincipalHex: removed.publicKeyHex, next: groupEpoch(GROUP, next, 2, pseudonyms()), newLockboxes: [await box(logId, member, 2, next)] })
  const reader = signHostRequest({ action: 'pull', logId, body: { domain: 'authority' }, issuedAtMs: Date.now(), signer: owner })
  const facts = (await host.pullAfter(logId, 'authority', '', { reader })).entries
  expect(facts.length).toBeGreaterThanOrEqual(3)
  return { host, client, logId, owner, member, removed, ids: facts.map(e => e.factId), facts }
}

/** Whether an answer has the id of one of these facts in it, as hex, as bytes, or as the whole fact it follows from. */
function names(answer, ids) {
  if (typeof answer === 'string') return ids.has(answer) || [...ids].some(id => answer.includes(id))
  if (answer instanceof Uint8Array) return ids.has(Buffer.from(answer).toString('hex'))
  if (answer instanceof Map) return names([...answer.entries()], ids)
  if (Array.isArray(answer)) return answer.some(x => names(x, ids))
  if (typeof answer !== 'object' || answer === null) return false
  if ('parts' in answer && 'signature' in answer) try { if (ids.has(computeFactId(answer))) return true } catch { /* no fact */ }
  return Object.entries(answer).some(([k, v]) => ids.has(k) || names(v, ids))
}

/** Asks each method as nobody, a stranger and somebody who was removed. An owner gets an answer from each, or the test asks wrongly. */
async function asked() {
  const { host, client, logId, owner, member, removed, ids, facts } = await privateLog()
  const known = new Set(ids), stranger = createLogIdentity()
  const pull = (who) => ({ reader: signHostRequest({ action: 'pull', logId, body: { domain: 'authority' }, issuedAtMs: Date.now(), signer: who }) })
  const asking = {
    boot: who => client.boot({ logId, ...(who ? { authProof: createBootAuthProof(who, logId, crypto.randomUUID(), Date.now()) } : {}) }),
    pullAfter: who => client.pullAfter(logId, 'authority', '', who ? pull(who) : undefined),
    getEntriesByFactIds: who => client.getEntriesByFactIds(logId, 'authority', ids, who ? pull(who) : undefined),
    reconcileUnsequenced: who => client.reconcileUnsequenced(logId, 'authority', { v: 1, ranges: [] }, who ? pull(who) : undefined),
    submitAuthorityFact: who => client.submitAuthorityFact(logId, createAuthorityFact({ logId, author: who ?? stranger, authorTimeMs: Date.now(), assertions: admitAs(createLogIdentity().publicKeyHex, 'reader') })),
    submitHeldFact: () => client.submitAuthorityFact(logId, facts.at(-1).publicFact),
    genesisOf: () => client.genesisOf(logId),
    getGroupEpochInfo: () => client.getGroupEpochInfo(logId, GROUP),
    getLatestCheckpoint: () => client.getLatestCheckpoint(logId, 'authority'),
    canNotify: () => client.canNotify(logId, GROUP, member.publicKeyHex),
    badNoticeStatus: () => client.badNoticeStatus(logId, GROUP, member.publicKeyHex),
  }
  // somebody who followed the group's notices while they belonged goes on asking for them after the removal
  asking.notices = async who => who === null ? null : [
    await client.registerSubscription(signHostRequest({ action: 'subscribe', logId, body: { group: GROUP, opaqueTags: [], layer1Wakeups: true }, issuedAtMs: Date.now(), signer: who })).catch((e) => e.message),
    await client.deliverNotices(signHostRequest({ action: 'deliver_notices', logId, body: {}, issuedAtMs: Date.now(), signer: who })).catch((e) => e.message),
  ]
  asking.signals = async who => who === null ? null : host.service.authorizeSignalWatch(signHostRequest({ action: 'signal_poll', logId, body: {}, issuedAtMs: Date.now(), signer: who }))
  // the test can see them: a reader gets them
  expect(names(await asking.boot(owner), known)).toBe(true)
  // and nothing is refused only because it is asked wrongly: whoever reads here gets an answer to each
  for (const [method, ask] of Object.entries(asking)) await ask(owner).catch((e) => { throw new Error(`${method} to the owner: ${e.message}`) })
  const given = [], refused = []
  for (const [who, as] of [[null, 'nobody'], [stranger, 'a stranger'], [removed, 'the removed one']]) {
    for (const [method, ask] of Object.entries(asking)) {
      const answer = await ask(who).catch((e) => { refused.push(`${method} to ${as}: ${e.message}`); return e.message })
      if (names(answer, known)) given.push(`${method} to ${as}`)
    }
  }
  return { given, refused }
}

describe('reads by standing', () => {
  it('an owner gets an answer to each', async () => {
    expect((await asked()).refused.length).toBeGreaterThan(0)
  })
  // What docs/PROOFS_BY_DESIGN.md §3.1 wants, and is built with it (§9.1, 1a): then `fails` goes
  it.fails('each method answers by standing', async () => {
    expect((await asked()).given).toEqual([])
  })
})
