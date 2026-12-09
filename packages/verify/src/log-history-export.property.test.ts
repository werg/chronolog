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
  verifyLogHistory,
} from '@chronolog/peer-session'
import type { DomainProgram, DomainSettlementStatement, LogHistoryExport, LogPrincipalIdentity, StoredLogEntry } from '@chronolog/peer-session'

/**
 * Layer 3: a device exports the history it verified (`LogSession.exportHistory`) and anyone checks
 * it against the log's sequencer without the device (`verifyLogHistory`). Whatever range of a
 * public or sealed domain is exported, it verifies as exactly that range (one linked chain, every
 * entry it settles) when untampered; and whatever one change is made to it (a statement, an entry,
 * a fact, an envelope, the authority chain, the genesis), it no longer does: verification fails,
 * or no longer shows the range as one chain with all its entries.
 */
const notes: DomainProgram = {
  hash: 'n'.repeat(64),
  reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
}
const group = 'c'.repeat(64)

let genesis: Awaited<ReturnType<typeof createLog>>
let replica: LogSession
const tips: Record<string, number> = {}

beforeAll(async () => {
  const clock = { ms: Date.now() }
  const now = () => clock.ms
  const service = new LogService({ identity: createLogIdentity({ accountId: 'svc' }), store: new MemoryBytesStore(), now })
  const owner = createLogIdentity({ accountId: 'acct:owner' })
  const member = createLogIdentity({ accountId: 'acct:member' })
  const key = generateEpochKey()
  genesis = await createLog(service, {
    creator: owner,
    domains: [
      { domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' },
      { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' },
    ],
    initialGroups: [groupEpoch(group, key)],
  })
  const lockbox = await sealGroupLockbox({ logId: genesis.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: member.publicKeyHex, recipientWrapPublicKey: member.wrapPublicKey })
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
  // Batches of one to three writes, so statements settle one entry or several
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
  for (const domain of ['feed', 'team']) {
    const full = await replica.exportHistory({ domain })
    tips[domain] = full.runs.find(r => r.domain === domain)!.statements.at(-1)!.height
  }
}, 180_000)

type Tamper =
  | 'statement-signature' | 'statement-time' | 'statement-delta' | 'statement-to' | 'drop-statement' | 'swap-statements'
  | 'drop-entry' | 'duplicate-entry' | 'entry-author-time' | 'entry-body' | 'authority-entry' | 'authority-statement'
  | 'genesis' | 'takeover'

const TAMPERS: readonly Tamper[] = [
  'statement-signature', 'statement-time', 'statement-delta', 'statement-to', 'drop-statement', 'swap-statements',
  'drop-entry', 'duplicate-entry', 'entry-author-time', 'entry-body', 'authority-entry', 'authority-statement', 'genesis', 'takeover',
]

type Run = { statements: DomainSettlementStatement[]; entries: StoredLogEntry[] }
const pick = <T>(list: readonly T[], at: number): T => list[Math.floor(at * list.length) % list.length]!
const flip = (bytes: Uint8Array, at: number) => { bytes[Math.floor(at * bytes.length) % bytes.length]! ^= 1 }

/** Make one change to `h` (in place). Returns false when the export has nothing to change that way. */
function tamper(h: LogHistoryExport, domain: string, kind: Tamper, at: number): boolean {
  const run = h.runs.find(r => r.domain === domain) as unknown as Run
  const authority = h.runs.find(r => r.domain === 'authority') as unknown as Run | undefined
  const st = pick(run.statements, at)
  switch (kind) {
    case 'statement-signature': flip(st.signatures[0]!.signature, at); return true
    case 'statement-time': (st as { time: number }).time += 1; return true
    case 'statement-delta': (st as { delta: string }).delta = st.delta.replace(/^./u, c => (c === '0' ? '1' : '0')); return true
    case 'statement-to': (st as { to: number }).to += 1; return true
    case 'drop-statement': run.statements.splice(run.statements.indexOf(st), 1); return true
    case 'swap-statements': {
      if (run.statements.length < 2) return false
      const i = Math.floor(at * (run.statements.length - 1))
      ;[run.statements[i], run.statements[i + 1]] = [run.statements[i + 1]!, run.statements[i]!]
      return true
    }
    case 'drop-entry': if (run.entries.length === 0) return false; run.entries.splice(Math.floor(at * run.entries.length), 1); return true
    case 'duplicate-entry': if (run.entries.length === 0) return false; run.entries.push(pick(run.entries, at)); return true
    case 'entry-author-time': if (run.entries.length === 0) return false; (pick(run.entries, at) as { authorTime: number }).authorTime += 1; return true
    case 'entry-body': {
      if (run.entries.length === 0) return false
      const e = pick(run.entries, at)
      if (e.publicFact !== undefined) (e.publicFact.parts[0] as { input: unknown }).input = { forged: at }
      else flip((e.encryptedEnvelope! as { ciphertext: Uint8Array }).ciphertext, at)
      return true
    }
    case 'authority-entry': {
      const e = authority?.entries.length ? pick(authority.entries, at) : undefined
      if (e === undefined) return false
      ;(e.publicFact! as { authorTime: number }).authorTime += 1
      return true
    }
    case 'authority-statement': {
      if (authority === undefined) return false
      flip(pick(authority.statements, at).signatures[0]!.signature, at)
      return true
    }
    case 'genesis': (h.genesis as { createdAtMs: number }).createdAtMs += 1; return true
    case 'takeover': (h as unknown as { takeovers: unknown[] }).takeovers = [{ forged: true }]; return true
  }
}

/** Whether `h` verifies as the range it was exported for: one chain, every entry of the range. */
async function verifiesAsRange(h: LogHistoryExport, domain: string, from: number, to: number, entries: number): Promise<boolean> {
  try {
    const verified = await verifyLogHistory(h, { logId: genesis.logId })
    return JSON.stringify(verified.chains[domain]) === JSON.stringify([{ fromHeight: from, toHeight: to }]) &&
      verified.entries.filter(e => e.domain === domain).length === entries
  } catch {
    return false
  }
}

describe('exported log history (Layer 3)', () => {
  it('an exported range verifies as that range exactly when untampered', async () => {
    const tampered = new Set<Tamper>()
    // Each kind of change (and none) over random ranges and places
    for (const change of [null, ...TAMPERS]) {
      await fc.assert(
        fc.asyncProperty(
          fc.constantFrom('feed', 'team'),
          fc.double({ min: 0, max: 1, maxExcluded: true, noNaN: true }),
          fc.double({ min: 0, max: 1, maxExcluded: true, noNaN: true }),
          fc.double({ min: 0, max: 1, maxExcluded: true, noNaN: true }),
          async (domain, a, b, at) => {
            const tip = tips[domain]!
            const [from, to] = [Math.floor(a * (tip + 1)), Math.floor(b * (tip + 1))].sort((x, y) => x - y) as [number, number]
            const exported = await replica.exportHistory({ domain, fromHeight: from, toHeight: to })
            const entries = exported.runs.find(r => r.domain === domain)!.entries.length
            expect(await verifiesAsRange(exported, domain, from, to, entries)).toBe(true)
            if (change === null) return
            const changed = structuredClone(exported)
            if (!tamper(changed, domain, change, at)) return
            tampered.add(change)
            expect(await verifiesAsRange(changed, domain, from, to, entries)).toBe(false)
          },
        ),
        { numRuns: 16 },
      )
    }
    // Every kind of change was made at least once
    expect([...tampered].sort()).toEqual([...TAMPERS].sort())
  }, 600_000)
})
