import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogApplicationSession, LogService, type LogServiceClient } from './log-service.js'

function countingHost(service: LogService): { readonly host: LogServiceClient; readonly counts: Record<string, number> } {
  const counts: Record<string, number> = {}
  const host = new Proxy(service, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver)
      if (typeof value !== 'function' || typeof prop !== 'string') return value
      return (...args: unknown[]) => {
        counts[prop] = (counts[prop] ?? 0) + 1
        return value.apply(target, args)
      }
    },
  }) as unknown as LogServiceClient
  return { host, counts }
}

describe('open fast-path optimizations', () => {
  it('deferInitialSync skips eager background boot/standing RPCs until explicit sync()', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const newcomer = createLogIdentity()
    const group = 'a'.repeat(64)
    const genesis = await createLog(service, {
      creator: owner,
      creatorAccountId: 'acct:owner',
      domains: [{ domain: 'private', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, generateEpochKey())],
    })

    const { host, counts } = countingHost(service)
    const app = await LogApplicationSession.open({
      genesis,
      identity: newcomer,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      deferInitialSync: true,
    })
    try {
      await new Promise(resolve => setTimeout(resolve, 40))
      expect(counts.boot ?? 0).toBe(0)
      expect(counts.standing ?? 0).toBe(0)
      expect(counts.pullAfter ?? 0).toBe(0)

      await app.sync()
      expect((counts.boot ?? 0) + (counts.standing ?? 0)).toBeGreaterThan(0)
    } finally {
      await app.close()
    }
  })

  it('enrollKeyring skips redundant pre-delivery listLockboxes for freshly created keyrings and still delivers keys', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const keyring = createLogIdentity()
    const group = 'b'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(service, {
      creator: owner,
      creatorAccountId: 'acct:owner',
      domains: [{ domain: 'private', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key)],
    })

    const { host, counts } = countingHost(service)
    const app = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    try {
      app.session.setGroupKey(group, key)
      await app.sync()
      counts.listLockboxes = 0
      counts.storeLockboxes = 0
      const enrolled = await app.enrollKeyring(keyring, { scope: 'home.recovery', role: 'admin' })
      expect(enrolled.created).toBe(true)
      expect(enrolled.sent).toBe(true)
      // Fresh keyring skips pre-delivery listLockboxes (1 post-delivery verification call instead of 2)
      expect(counts.storeLockboxes).toBeGreaterThanOrEqual(1)
      expect(counts.listLockboxes).toBe(1)

      // Calling enrollKeyring again on an already-enrolled keyring verifies lockboxes without re-storing
      counts.listLockboxes = 0
      counts.storeLockboxes = 0
      const second = await app.enrollKeyring(keyring, { scope: 'home.recovery', role: 'admin' })
      expect(second.created).toBe(false)
      expect(second.repaired).toBe(false)
      expect(counts.storeLockboxes).toBe(0)
      expect(counts.listLockboxes).toBe(1)

      // Confirm the keyring actually received a valid decryptable lockbox for the private group
      const boxes = await app.session.listLockboxes(keyring.id, keyring)
      expect(boxes.some(b => b.group === group)).toBe(true)
    } finally {
      await app.close()
    }
  })
})
