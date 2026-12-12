import { beforeAll, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { MemoryBytesStore } from '@chronolog/records'
import {
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  signHostRequest,
  verifyLogHistory,
} from '@chronolog/peer-session'
import type { DomainProgram, LogHistoryExport, LogPrincipalIdentity, StoredLogEntry } from '@chronolog/peer-session'

/** Receipt signatures authenticate each presented entry, not the completeness of a time range. */
const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}
const group = 'c'.repeat(64)

let genesis: Awaited<ReturnType<typeof createLog>>
let replica: LogSession
const expected = new Map<string, { id: string; ms: number }[]>()

beforeAll(async () => {
  const clock = { ms: Date.now() }
  const now = () => clock.ms
  const service = new LogService({ identity: createLogIdentity({ accountId: 'svc' }), store: new MemoryBytesStore(), now })
  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const member = createLogIdentity({ accountId: 'acct:member' })
  const key = generateEpochKey()
  genesis = await createLog(service, {
    watermarkLagMs: 0, creator: owner,
    domains: [
      { domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' },
      { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' },
    ],
    initialGroups: [groupEpoch(group, key)],
  })
  const lockbox = await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: member.publicKeyHex, recipientWrapPublicKey: member.wrapPublicKey })
  clock.ms++
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer', lockboxes: [lockbox] })
  const open = (who: LogPrincipalIdentity) => LogSession.open({
    logId: genesis.logId,
    identity: who,
    host: service,
    now,
    domains: genesis.domains,
    programs: [notes],
    initialBindings: [
      { domain: 'feed', topic: 'feed', programHash: notes.hash, initialState: [] },
      { domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] },
    ],
    store: new MemoryBytesStore(),
  })
  const writer = await open(member)
  replica = await open(owner)
  for (const s of [writer, replica]) s.setGroupKey(group, 1, key)
  // Multiple receipts can share a timestamp.
  for (let i = 0; i < 5; i++) {
    for (let j = 0; j <= i % 3; j++) {
      await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { i, j } })
      await replica.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { i, j } })
    }
    await writer.syncWithHost()
    await replica.syncWithHost()
    clock.ms += 1_000
  }
  await replica.syncWithHost()
  for (const domain of ['feed', 'team', 'authority']) {
    const page = await service.pullAfter(genesis.logId, domain, 0, domain !== 'team' ? {} : {
      reader: signHostRequest({ action: 'pull', logId: genesis.logId, body: { domain }, issuedAtMs: now(), signer: owner }),
    })
    expect(page.entries).toHaveLength(domain === 'authority' ? 2 : 9)
    expected.set(domain, page.entries.map(e => ({ id: e.factId, ms: e.receipt.receivedAtMs })))
  }
}, 180_000)

const mutations = ['signature', 'time', 'domain', 'fact-id', 'duplicate', 'author-time', 'body', 'genesis'] as const

function tamper(history: LogHistoryExport, domain: string, index: number, kind: typeof mutations[number]) {
  const entries = history.runs.find(run => run.domain === domain)!.entries as StoredLogEntry[]
  const e = entries[index % entries.length]!
  switch (kind) {
    case 'signature': e.receipt.signature[0]! ^= 1; break
    case 'time': (e.receipt as { receivedAtMs: number }).receivedAtMs++; break
    case 'domain': (e.receipt as { domain: string }).domain = 'other'; break
    case 'fact-id': (e.receipt as { factId: string }).factId = '0'.repeat(64); break
    case 'duplicate': entries.push(e); break
    case 'author-time': (e as { authorTime: number }).authorTime++; break
    case 'body':
      if (e.publicFact) e.publicFact.signature[0]! ^= 1
      else e.encryptedEnvelope!.ciphertext[0]! ^= 1
      break
    case 'genesis': (history.genesis as { createdAtMs: number }).createdAtMs++; break
  }
}

describe('exported log history (Layer 3)', () => {
  it('exports exactly the requested receipt times, rejecting mutations to the presented entries', async () => {
    for (const domain of ['feed', 'team', 'authority']) {
      const rows = expected.get(domain)!
      await fc.assert(fc.asyncProperty(fc.nat(), fc.nat(), fc.nat(), async (a, b, pick) => {
        const x = rows[a % rows.length]!.ms, y = rows[b % rows.length]!.ms
        const fromMs = Math.min(x, y), throughMs = Math.max(x, y)
        const exported = await replica.exportHistory({ domain, fromMs, throughMs })
        const verified = await verifyLogHistory(exported, { logId: genesis.logId })
        expect(verified.entries.map(e => e.entryId).sort()).toEqual(rows.filter(e => fromMs <= e.ms && e.ms <= throughMs).map(e => e.id).sort())
        for (const kind of mutations) {
          const changed = structuredClone(exported)
          tamper(changed, domain, pick, kind)
          await expect(verifyLogHistory(changed, { logId: genesis.logId })).rejects.toMatchObject({ code: kind === 'genesis' ? 'LOG_HISTORY_GENESIS' : 'LOG_HISTORY_ENTRIES' })
        }
      }), { numRuns: 16 })
    }
  }, 600_000)
})
