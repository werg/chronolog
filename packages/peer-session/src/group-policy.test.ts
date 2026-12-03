import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { matchesPolicy, policyHolders, type PolicyMember } from './group-policy.js'
import { createApplicationSession } from './runtime.js'

const OWNER = 'acct-owner'
const pk = (c: string): string => c.repeat(3904)
const att = (accountId: string, subject = 'device') => ({ accountId, subject })

describe('member policy selectors', () => {
  const owners = [OWNER]
  const ownerPhone: PolicyMember = { publicKey: pk('1'), reader: true, writer: true, administrator: true, attested: att(OWNER) }
  const ownerAgent: PolicyMember = { publicKey: pk('2'), reader: true, writer: true, subject: 'agent', attested: att(OWNER, 'agent') }
  const bob: PolicyMember = { publicKey: pk('3'), reader: true, attested: att('acct-bob') }
  const bobAgent: PolicyMember = { publicKey: pk('4'), reader: true, writer: true, subject: 'agent', attested: att('acct-bob', 'agent') }

  it('includes an account\'s agents by default and leaves them out with agents: false', () => {
    expect(matchesPolicy({ members: ['owner'] }, ownerAgent, owners)).toBe(true)
    expect(matchesPolicy({ members: ['owner'], agents: false }, ownerAgent, owners)).toBe(false)
    expect(matchesPolicy({ members: ['owner'], agents: false }, ownerPhone, owners)).toBe(true)
    expect(matchesPolicy({ members: ['account:acct-bob'] }, bobAgent, owners)).toBe(true)
    expect(matchesPolicy({ members: ['role:writer'] }, bobAgent, owners)).toBe(true)
    expect(matchesPolicy({ members: ['role:writer'] }, bob, owners)).toBe(false)
    expect(matchesPolicy({ members: ['role:reader'], agents: false }, bobAgent, owners)).toBe(false)
    // `pk:` always selects, `agents` selects every agent.
    expect(matchesPolicy({ members: [`pk:${pk('2')}`], agents: false }, ownerAgent, owners)).toBe(true)
    expect(matchesPolicy({ members: ['agents'] }, bobAgent, owners)).toBe(true)
    // Members without a wrap key are never holders.
    expect(policyHolders({ members: ['role:reader'] }, [ownerPhone, { ...bob, wrapKey: pk('a') }], owners)).toEqual([pk('3')])
  })
})

describe('key groups by policy', () => {
  it('grants on admission, heals, rotates on policy change, answers visibility and keeps topic names private', async () => {
    const [admin, writer, reader, reader2] = await Promise.all([0, 1, 2, 3].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      privateLog: true,
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const open = (d: typeof admin) => createApplicationSession({ device: d!, genesis: created.genesisBytes, casNodes: created.casNodes, ...(d === admin ? { epochKeys } : {}) })
    const [sA, sW, sR] = await Promise.all([open(admin), open(writer), open(reader)])
    try {
      const initialGroups = sA.groups.list()
      await expect(sA.groups.create({ members: [], memberPolicy: { label: 'x'.repeat(65), members: ['owner'] } }))
        .rejects.toThrow('MEMBER_POLICY_INVALID')
      expect(sA.groups.list()).toEqual(initialGroups)

      // A group for writers (and up), with its topic bound privately.
      const stats = await sA.groups.create({
        members: [],
        topics: { stats: { module: 'chronolog/crdt', export: 'lwwMap' } },
        memberPolicy: { label: 'stats', members: ['role:writer'] },
      })
      expect((await stats.operation.materialized()).outcome).toBe('accepted')
      const G = stats.groupId
      expect(sA.groups.policy(G)).toMatchObject({ label: 'stats', members: ['role:writer'] })
      expect(JSON.stringify([sA.topic('$keys'), sA.topic('$reducers')])).not.toMatch(/stats|role:writer/u)

      // Admission seals the group to a selected newcomer in the same op, and not to a reader.
      await (await sA.admitMember({ publicKey: writer!.identity.publicKey, wrapKey: writer!.wrapKey.publicKey, reader: true, writer: true })).materialized()
      await (await sA.admitMember({ publicKey: reader!.identity.publicKey, wrapKey: reader!.wrapKey.publicKey, reader: true, writer: false })).materialized()
      expect((await (await sA.command('stats:set', { key: 'visits', value: 3 })).materialized()).outcome).toBe('accepted')
      for (const s of [sW, sR]) await s.mergeFacts(await sA.exportFacts())
      expect(sW.groups.hasKey(G)).toBe(true)
      expect((await sW.query('stats')).value).toEqual({ visits: 3 })
      expect(sR.groups.hasKey(G)).toBe(false)
      expect(sR.resolveTopic('stats')).toBe('stats')

      // Visibility: holders see holders and the policy; others learn nothing about the group.
      const seen = sW.groups.visibility('stats')
      expect(seen.canRead).toBe(true)
      expect(seen.members.map(m => m.publicKey).sort()).toEqual([admin!.identity.publicKey, writer!.identity.publicKey].sort())
      expect(seen.policy).toEqual({ label: 'stats', members: ['role:writer'] })
      expect(sR.groups.visibility({ group: G })).toEqual({ group: G, canRead: false, everyone: false, members: [] })
      expect(sR.groups.visibility('notes')).toMatchObject({ everyone: true, canRead: true })
      // A name the viewer cannot resolve answers nothing (it might be a group it does not hold).
      expect(sR.groups.visibility('stats')).toEqual({ group: null, canRead: false, everyone: false, members: [] })
      expect(seen.members.find(m => m.self)).toMatchObject({ self: true, agent: false })

      // A non-admin holder heals a selected member it did not admit (holder grant).
      await (await sA.admitMember({ publicKey: reader2!.identity.publicKey, wrapKey: reader2!.wrapKey.publicKey, reader: true, writer: false })).materialized()
      await (await sA.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: '$admission', input: { action: 'setMember', member: { publicKey: reader2!.identity.publicKey, wrapKey: reader2!.wrapKey.publicKey, reader: true, writer: true, administrator: false, publisher: false } } }] })).materialized()
      await sW.mergeFacts(await sA.exportFacts())
      expect(sW.groups.plan(G)?.grant).toEqual([reader2!.identity.publicKey])
      expect(await sW.groups.reconcile()).toEqual({ granted: 1, rotated: [] })
      await sA.mergeFacts(await sW.exportFacts())
      expect(sA.groups.plan(G)?.grant).toEqual([])

      // Narrowing the policy rotates the dropped holders out (an administrator the policy selects).
      const before = sA.groups.currentEpoch(G)
      await (await sA.groups.setPolicy(G, { label: 'stats', members: ['role:admin'] })).materialized()
      expect(sA.groups.plan(G)?.remove.length).toBe(2)
      expect((await sA.groups.reconcile()).rotated).toEqual([G])
      expect(sA.groups.currentEpoch(G)).toBe(before + 1)
      await sW.mergeFacts(await sA.exportFacts())
      expect(sW.groups.hasKey(G, before + 1)).toBe(false)

      // Two held groups defining the same plain name is an error, never a guess.
      const other = await sA.groups.create({ members: [], topics: { tally: { module: 'chronolog/crdt', export: 'lwwMap' } } })
      expect((await other.operation.materialized()).outcome).toBe('accepted')
      await expect(sA.groups.create({ members: [], topics: { tally: { module: 'chronolog/crdt', export: 'lwwMap' } } })).rejects.toThrow('GROUP_TOPIC_ALREADY_BOUND')

      // A replica that does not hold a group cannot remove a member holding it (no rotation by outsiders).
      await expect(sW.removeMember(admin!.identity.publicKey)).rejects.toThrow('REMOVAL_NEEDS_GROUP_HOLDER')
    } finally {
      await Promise.all([sA.close(), sW.close(), sR.close()])
    }
  })

  it('from-join policy groups rotate unlinked on admission and reconcile so newcomers never decrypt pre-join entries', async () => {
    const [admin, writer1, writer2] = await Promise.all([0, 1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      privateLog: true,
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const open = (d: typeof admin) => createApplicationSession({ device: d!, genesis: created.genesisBytes, casNodes: created.casNodes, ...(d === admin ? { epochKeys } : {}) })
    const [sA, sW1, sW2] = await Promise.all([open(admin), open(writer1), open(writer2)])
    try {
      const journal = await sA.groups.create({
        members: [],
        topics: { journal: { module: 'chronolog/crdt', export: 'lwwMap' } },
        policy: { history: 'from-join' },
        memberPolicy: { label: 'journal', members: ['role:writer'] },
      })
      expect((await journal.operation.materialized()).outcome).toBe('accepted')
      const G = journal.groupId

      // Pre-join entry under epoch 0.
      expect((await (await sA.command('journal:set', { key: 'pre', value: 'before-join-secret' })).materialized()).outcome).toBe('accepted')
      expect((await sA.query('journal')).value).toEqual({ pre: 'before-join-secret' })

      // Path 1: Admin admits writer1 -> rotates G to unlinked epoch 1 and re-anchors metadata.
      await (await sA.admitMember({ publicKey: writer1!.identity.publicKey, wrapKey: writer1!.wrapKey.publicKey, reader: true, writer: true })).materialized()
      expect(sA.groups.currentEpoch(G)).toBe(1)
      expect((await (await sA.command('journal:set', { key: 'post1', value: 'after-w1' })).materialized()).outcome).toBe('accepted')

      await sW1.mergeFacts(await sA.exportFacts())
      expect(sW1.groups.hasKey(G, 0)).toBe(false)
      expect(sW1.groups.hasKey(G, 1)).toBe(true)
      expect((await sW1.query('journal')).value).toEqual({ post1: 'after-w1' })
      expect(sW1.groups.policy(G)).toMatchObject({ label: 'journal', members: ['role:writer'] })

      // Path 2: Non-admin admits writer2 (or writer2 gets promoted later) -> reconcile rotates G to unlinked epoch 2.
      await (await sA.admitMember({ publicKey: writer2!.identity.publicKey, wrapKey: writer2!.wrapKey.publicKey, reader: true, writer: false })).materialized()
      await (await sA.submit({
        visibility: 'public',
        awaitMaterialized: true,
        updates: [{ topic: '$admission', input: { action: 'setMember', member: { publicKey: writer2!.identity.publicKey, wrapKey: writer2!.wrapKey.publicKey, reader: true, writer: true, administrator: false, publisher: false } } }],
      })).materialized()
      const rec = await sA.groups.reconcile({ groups: [G] })
      expect(rec).toEqual({ granted: 1, rotated: [G] })
      expect(sA.groups.currentEpoch(G)).toBe(2)
      expect((await (await sA.command('journal:set', { key: 'post2', value: 'after-w2' })).materialized()).outcome).toBe('accepted')

      await sW2.mergeFacts(await sA.exportFacts())
      expect(sW2.groups.hasKey(G, 0)).toBe(false)
      expect(sW2.groups.hasKey(G, 1)).toBe(false)
      expect(sW2.groups.hasKey(G, 2)).toBe(true)
      expect((await sW2.query('journal')).value).toEqual({ post2: 'after-w2' })
    } finally {
      await Promise.all([sA.close(), sW1.close(), sW2.close()])
    }
  })
})
