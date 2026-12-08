import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { computeStatementHash, encodeKernelCbor } from '@chronolog/kernel'
import type { DomainSettlementStatement } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import {
  LOG_SERVICE_METHODS,
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  rotateGroupEpoch,
  sealGroupLockbox,
  signHostRequest,
} from '@chronolog/peer-session'
import type { DomainLogGenesis, LogPrincipalIdentity, LogServiceApi, StoredLogEntry } from '@chronolog/peer-session'

/**
 * Layer 3: a service that lost a log's store gets it back from a replica. Whatever history a log
 * went through (public and encrypted writes, admissions, key rotations, exported views, authority
 * link heights) and wherever a full replica last synced, restoring the service from that replica
 * reproduces the original service as of that sync: the same statements and entries in every
 * domain (so the same tips), the same authority root, and the same pull answers.
 */
type Op =
  | { readonly kind: 'write'; readonly domain: 'feed' | 'team' }
  | { readonly kind: 'admit' }
  | { readonly kind: 'rotate' }
  | { readonly kind: 'export' }
  | { readonly kind: 'lag' }

const opArb: fc.Arbitrary<Op> = fc.oneof(
  { weight: 4, arbitrary: fc.constantFrom('feed' as const, 'team' as const).map(domain => ({ kind: 'write' as const, domain })) },
  { weight: 1, arbitrary: fc.constant({ kind: 'admit' as const }) },
  { weight: 1, arbitrary: fc.constant({ kind: 'rotate' as const }) },
  { weight: 1, arbitrary: fc.constant({ kind: 'export' as const }) },
  { weight: 1, arbitrary: fc.constant({ kind: 'lag' as const }) },
)

const group = 'd'.repeat(64)
const canon = (v: unknown) => bytesToHex(encodeKernelCbor(v))

function swappable(initial: LogService): { api: LogServiceApi; use(service: LogService): void } {
  let current = initial
  const api = Object.fromEntries(
    LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (current[m] as (...a: unknown[]) => unknown).apply(current, args)]),
  ) as unknown as LogServiceApi
  return { api, use: service => { current = service } }
}

/** What readers get from a service: every domain's statements and entries, and the authority root. */
async function served(service: LogService, genesis: DomainLogGenesis, reader: LogPrincipalIdentity, now: () => number) {
  const domains: Record<string, { statements: string[]; entries: string[]; tip: string; pages: string[] }> = {}
  let authorityRoot = ''
  for (const domain of ['authority', ...genesis.domains.map(d => d.domain)]) {
    const label = domain === 'authority' ? 'public' : genesis.domains.find(d => d.domain === domain)!.label
    const opts = () => (label === 'public' ? undefined : { reader: signHostRequest({ action: 'pull', logId: genesis.logId, body: { domain }, issuedAtMs: now(), signer: reader }) })
    const entries: StoredLogEntry[] = []
    const pages: string[] = []
    let after = 0
    let tipHeight: number
    for (;;) {
      const page = await service.pullAfter(genesis.logId, domain, after, opts())
      tipHeight = page.tipHeight
      authorityRoot = page.authorityRoot
      pages.push(canon({ entries: page.entries, statements: page.statements, nextPosition: page.nextPosition, more: page.more, authorityStatement: page.authorityStatement }))
      for (const e of page.entries) if (e.position > after) entries.push(e)
      if (!page.more) break
      after = page.nextPosition
    }
    const statements: DomainSettlementStatement[] = []
    for (let h = 0; h <= tipHeight; h++) statements.push((await service.getStatement(genesis.logId, domain, h, opts()))!)
    domains[domain] = { statements: statements.map(canon), entries: entries.map(canon), tip: computeStatementHash(statements.at(-1)!), pages }
  }
  return { domains, authorityRoot }
}

describe('restoring a log from a replica (Layer 3)', () => {
  it('a full replica restores the original service as of its last sync', async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(fc.tuple(opArb, fc.boolean()), { minLength: 1, maxLength: 8 }), async steps => {
        const clock = { ms: Date.now() }
        const now = () => clock.ms
        const sequencer = createLogIdentity({ accountId: 'svc' })
        const owner = createLogIdentity({ accountId: 'acct:owner' })
        const member = createLogIdentity({ accountId: 'acct:member' })
        const original = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
        const host = swappable(original)
        const keys = [generateEpochKey()]
        const genesis = await createLog(original, {
          creator: owner,
          domains: [
            { domain: 'feed', label: 'public', isDefaultDomain: true, topics: ['feed'], order: 'arrival' },
            { domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' },
          ],
          initialGroups: [groupEpoch(group, keys[0]!)],
        })
        const logId = genesis.logId
        await admitPrincipal(original, logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer' })
        const open = (who: LogPrincipalIdentity, store?: MemoryBytesStore) =>
          LogSession.open({ logId, identity: who, host: host.api, now, domains: genesis.domains, ...(store !== undefined ? { store } : {}) })
        const writer = await open(member)
        const replicaStore = new MemoryBytesStore()
        const replica = await open(owner, replicaStore)
        for (const s of [writer, replica]) s.setGroupKey(group, 1, keys[0]!)

        let expected: Awaited<ReturnType<typeof served>> | null = null
        // The replica syncs after the steps marked so, and at least once
        const marked = steps.some(([, sync]) => sync) ? steps : steps.map(([op], i) => [op, i === steps.length - 1] as const)
        for (const [op, sync] of marked) {
          if (op.kind === 'write') {
            await writer.authorCommand({ domain: op.domain, topic: op.domain === 'feed' ? 'feed' : 'notes', command: 'add', input: { at: clock.ms } })
            expect((await writer.syncWithHost()).rejected).toEqual([])
          } else if (op.kind === 'admit') {
            await admitPrincipal(original, logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })
          } else if (op.kind === 'rotate') {
            const key = generateEpochKey()
            const epoch = keys.push(key)
            const lockbox = await sealGroupLockbox({ logId, group, epoch, epochKey: key, recipientPublicKeyHex: member.publicKeyHex, recipientWrapPublicKey: member.wrapPublicKey })
            await rotateGroupEpoch(original, logId, { rotator: owner, next: groupEpoch(group, key, epoch), newLockboxes: [lockbox] })
            for (const s of [writer, replica]) s.setGroupKey(group, epoch, key)
          } else if (op.kind === 'export') {
            await original.publishExportedView(
              logId,
              signHostRequest({ action: 'publish_export', logId, body: { domain: 'feed', viewName: 'v', entries: [['k', new Uint8Array([clock.ms % 256])]] }, issuedAtMs: now(), signer: owner }),
            )
          } else {
            clock.ms += 11 * 60_000
          }
          clock.ms += 1_000
          if (sync) {
            expect((await replica.syncWithHost()).rejected).toEqual([])
            expected = await served(original, genesis, owner, now)
          }
        }
        expect(replica.canRestoreHost).toBe(true)

        // The service loses the log; the replica (reopened from its store) gives it back
        const restored = new LogService({ identity: sequencer, store: new MemoryBytesStore(), now })
        host.use(restored)
        const device = await open(owner, replicaStore)
        expect((await device.restoreHost()).restored).toBe(true)
        const got = await served(restored, genesis, owner, now)
        expect(got.authorityRoot).toBe(expected!.authorityRoot)
        for (const [domain, want] of Object.entries(expected!.domains)) {
          const have = got.domains[domain]!
          expect(have.tip).toBe(want.tip)
          expect(have.statements).toEqual(want.statements)
          expect(have.entries).toEqual(want.entries)
          expect(have.pages).toEqual(want.pages)
        }
        // And the replica reads on from the restored service without a conflict
        expect((await device.syncWithHost()).rejected).toEqual([])
        expect(device.divergence.statements).toEqual([])
      }),
      { numRuns: 10 },
    )
  }, 600_000)
})
