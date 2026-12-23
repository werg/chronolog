import { said, badlySigned } from '../../peer-session/src/entries.fixture.js'
import { beforeAll, describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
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

/** Author signatures authenticate each presented entry, not the completeness of an author-time range. */
const notes: DomainProgram = {
  hash: 'd'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}
const group = 'c'.repeat(64)

let genesis: Awaited<ReturnType<typeof createLog>>
let replica: LogSession
const expected = new Map<string, { id: string; ms: number }[]>()

beforeAll(async () => {
  const clock = { ms: Date.now() }
  const now = () => clock.ms
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  const owner = createLogIdentity()
  const member = createLogIdentity()
  const key = generateEpochKey()
  genesis = await createLog(service, { creator: owner, creatorAccountId: 'acct:owner',
    domains: [
      { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
      { domain: 'team', privacy: { content: { group } }, topics: ['notes'] },
    ],
    initialGroups: [groupEpoch(group, key)],
  })
  const lockbox = await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientHex: member.id, recipientWrapPublicKey: member.wrapPublicKey })
  clock.ms++
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: member.id, role: 'writer', lockboxes: [lockbox] })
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
  // Each device holds its admission before it writes (it authors after the authority facts it holds)
  for (const s of [writer, replica]) await s.syncWithHost()
  // The two sessions' facts can share an author time; one session's never do.
  for (let i = 0; i < 5; i++) {
    for (let j = 0; j <= i % 3; j++) {
      await writer.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { i, j } })
      await replica.authorCommand({ domain: 'feed', topic: 'feed', command: 'add', input: { i, j } })
    }
    expect((await writer.syncWithHost()).rejected).toEqual([])
    await replica.syncWithHost()
    clock.ms += 1_000
  }
  await replica.syncWithHost()
  for (const domain of ['feed', 'team', 'authority']) {
    const page = await service.pullAfter(genesis.logId, domain, '', domain !== 'team' ? {} : {
      reader: signHostRequest({ to: service.address, action: 'read', logId: genesis.logId, body: null, issuedAtMs: now(), signer: owner }),
    })
    expect(page.entries).toHaveLength(domain === 'authority' ? 2 : 9)
    expected.set(domain, page.entries.map(e => ({ id: e.id, ms: e.at })))
  }
}, 180_000)

const mutations = ['signature', 'label', 'domain', 'entry-id', 'copy', 'duplicate', 'author-time', 'body', 'genesis'] as const

function tamper(history: LogHistoryExport, domain: string, index: number, kind: typeof mutations[number]) {
  const entries = history.runs.find(run => run.domain === domain)!.entries as StoredLogEntry[]
  const e = entries[index % entries.length]!
  switch (kind) {
    case 'signature': (e as { entry: Uint8Array }).entry = badlySigned({ entry: e.entry!, keys: [] }).entry; break
    case 'label': (e as { label: string }).label = e.label === 'public' ? group : 'public'; break
    case 'domain': (e as { domain: string }).domain = 'other'; break
    case 'entry-id': (e as { id: string }).id = '0'.repeat(64); break
    case 'copy': (e as { copy: string }).copy = '0'.repeat(64); break
    case 'duplicate': entries.push(e); break
    case 'author-time': (e as { at: number }).at++; break
    // A byte of the middle: of what it says, or of what is sealed
    case 'body': (e as { entry: Uint8Array }).entry = e.entry!.map((b, i) => i === 150 ? b ^ 1 : b); break
    case 'genesis': (history.genesis as { createdAtMs: number }).createdAtMs++; break
  }
}

describe('exported log history (Layer 3)', () => {
  it('exports exactly the requested author times, rejecting mutations to the presented entries', async () => {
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
