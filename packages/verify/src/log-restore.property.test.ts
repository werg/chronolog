import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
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
  publishExportedView,
  signHostRequest,
} from '@chronolog/peer-session'
import type { DomainLogGenesis, LogPrincipalIdentity, LogServiceApi, StoredLogEntry } from '@chronolog/peer-session'

/**
 * Layer 3: a service that lost a log's store gets it back from a replica. Whatever history a log
 * went through, restoring from its last sync reproduces the signed public, encrypted and
 * authority entries and the anchor statements, page by page, whatever the clock reads by then. Pages follow the service's
 * storage order, the order entries reached it, which a restore from a replica does not repeat: the
 * entries are compared in authored order.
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

/** More anchor statements than fit a page: a reader pages them with `anchorsAfter`. */
const statementPages: [Op, boolean][] = [[{ kind: 'lag' }, true], [{ kind: 'export' }, true], [{ kind: 'write', domain: 'feed' }, false], [{ kind: 'write', domain: 'team' }, false], [{ kind: 'lag' }, true], [{ kind: 'write', domain: 'team' }, false], [{ kind: 'export' }, true]]

const group = 'd'.repeat(64)
const canon = (v: unknown) => bytesToHex(encodeKernelCbor(v))

/** Where each service of a run is reached: what the requests are made out to. */
const HERE = 'http://service.test'

function swappable(initial: LogService): { api: LogServiceApi; use(service: LogService): void } {
  let current = initial
  const api = { address: HERE, ...Object.fromEntries(
    LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (current[m] as (...a: unknown[]) => unknown).apply(current, args)]),
  ) } as unknown as LogServiceApi
  return { api, use: service => { current = service } }
}

/** Every signed entry and anchor statement a service serves per domain, read in pages of two, in authored order. */
async function served(service: LogService, genesis: DomainLogGenesis, reader: LogPrincipalIdentity, now: () => number) {
  const pages: Record<string, string[]> = {}
  for (const domain of ['authority', ...genesis.domains.map(d => d.domain)]) {
    const privateDomain = genesis.domains.some(d => d.domain === domain && d.privacy.content !== 'public')
    const entries: StoredLogEntry[] = []
    let cursor = '', anchorsAfter = ''
    const anchors: string[] = []
    for (;;) {
      const page = await service.pullAfter(genesis.logId, domain, cursor, {
        limit: 2, anchorsAfter,
        ...(privateDomain ? { reader: signHostRequest({ to: service.address, action: 'pull', logId: genesis.logId, body: { domain }, issuedAtMs: now(), signer: reader }) } : {}),
      })
      expect(page.entries.length).toBeLessThanOrEqual(2)
      entries.push(...page.entries)
      anchors.push(...page.anchors.map(canon))
      if (!page.more) break
      cursor = page.next
      anchorsAfter = page.nextAnchors
    }
    pages[domain] = [...entries.sort((a, b) => a.authorTime - b.authorTime || (a.factId < b.factId ? -1 : a.factId > b.factId ? 1 : 0)).map(canon), ...anchors.sort()]
  }
  return pages
}

describe('restoring a log from a replica (Layer 3)', () => {
  it('a full replica restores the original service as of its last sync', async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(fc.tuple(opArb, fc.boolean()), { minLength: 1, maxLength: 8 }), async steps => {
        const clock = { ms: Date.now() }
        const now = () => clock.ms
        const serviceKey = createLogIdentity()
        const owner = createLogIdentity()
        const member = createLogIdentity()
        const original = new LogService({ origins: [HERE], identity: serviceKey, store: new MemoryBytesStore(), now })
        const host = swappable(original)
        const keys = [generateEpochKey()]
        const genesis = await createLog(original, {
          creator: owner, creatorAccountId: 'acct:owner',
          domains: [
            { domain: 'feed', isDefaultDomain: true, topics: ['feed'] },
            { domain: 'team', privacy: { content: { group } }, topics: ['notes'] },
          ],
          initialGroups: [groupEpoch(group, keys[0]!)],
        })
        const logId = genesis.logId
        clock.ms++
        await admitPrincipal(original, logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer' })
        const open = (who: LogPrincipalIdentity, store?: MemoryBytesStore) =>
          LogSession.open({ logId, identity: who, host: host.api, now, domains: genesis.domains, ...(store !== undefined ? { store } : {}) })
        const writer = await open(member)
        const replicaStore = new MemoryBytesStore()
        const replica = await open(owner, replicaStore)
        for (const s of [writer, replica]) s.setGroupKey(group, 1, keys[0]!)
        // Each device holds its admission before it writes (it authors after the authority facts it holds)
        for (const s of [writer, replica]) await s.syncWithHost()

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
            await publishExportedView(original, logId, owner, { domain: 'feed', viewName: 'v', entries: [['k', new Uint8Array([clock.ms % 256])]] }, { nowMs: now })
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
        const restored = new LogService({ origins: [HERE], identity: serviceKey, store: new MemoryBytesStore(), now })
        host.use(restored)
        const device = await open(owner, replicaStore)
        expect((await device.restoreHost()).restored).toBe(true)
        const got = await served(restored, genesis, owner, now)
        expect(got).toEqual(expected)
        // And the replica reads on from the restored service without a conflict
        expect((await device.syncWithHost()).rejected).toEqual([])
      }),
      { numRuns: 10, examples: [[statementPages]] },
    )
  }, 600_000)
})
