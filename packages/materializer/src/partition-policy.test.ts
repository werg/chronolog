import { describe, expect, it } from 'vitest'
import { partitionKey, type ConsensusContract } from '@chronolog/authority/settlement'
import type { JsonValue } from '@chronolog/protocol'
import { PartitionPolicy } from './partition-policy.js'

function makeTopicContract(topics: readonly string[]): ConsensusContract {
  return {
    version: 1,
    partition: { kind: 'topics', topics },
    engineId: 'test-raft',
    config: {},
    verifier: { module: 'chronolog/test', export: 'verify' },
    committee: { members: [] },
  } as unknown as ConsensusContract
}

describe('PartitionPolicy', () => {
  it('enforces private-log control vs key-group isolation and visibility', () => {
    const bindings: Record<string, string> = { vault: 'g1', notes: 'default', secrets: 'g2' }
    const policy = new PartitionPolicy({
      privateLog: true,
      initialAdmission: undefined,
      groupOfTopic: (_topics, topic) => bindings[topic] ?? 'default',
      activeConsensusContracts: () => new Map(),
    })
    const topics: Record<string, JsonValue> = {
      $admission: { ok: true },
      $keys: { epoch: 1 },
      notes: { a: 1 },
      vault: { b: 2 },
      secrets: { c: 3 },
    }

    expect(policy.partitionOf(topics, '$admission')).toBe('public')
    expect(policy.partitionOf(topics, 'vault')).toBe('g1')
    expect(policy.partitionOf(topics, 'other')).toBe('default')

    // Attestation forbidden on private logs
    expect(policy.checkWrite({
      topics, visibility: 'public', group: null, updates: [{ topic: '$admission' }], hasAttestation: true,
    })).toEqual({ ok: false, code: 'attestation_private_log' })

    // Public op touching private topic rejected
    expect(policy.checkWrite({
      topics, visibility: 'public', group: null, updates: [{ topic: 'notes' }],
    })).toEqual({ ok: false, code: 'partition:public_op_private_topic' })

    // Public op touching control topic sees $* only
    const pubOk = policy.checkWrite({
      topics, visibility: 'public', group: null, updates: [{ topic: '$admission' }],
    })
    expect(pubOk.ok).toBe(true)
    if (pubOk.ok) {
      expect(pubOk.visibility.publicOnly).toBe(true)
      expect(pubOk.visibility.visible('$keys')).toBe(true)
      expect(pubOk.visibility.visible('notes')).toBe(false)
      expect(Object.keys(pubOk.visibility.filter(topics))).toEqual(['$admission', '$keys'])
    }

    // Encrypted op touching control topic rejected
    expect(policy.checkWrite({
      topics, visibility: 'encrypted', group: 'g1', updates: [{ topic: '$admission' }],
    })).toEqual({ ok: false, code: 'partition:encrypted_op_control_topic' })

    // Encrypted op touching foreign group rejected
    const mismatch = policy.checkWrite({
      topics, visibility: 'encrypted', group: 'g1', updates: [{ topic: 'secrets' }],
    })
    expect(mismatch.ok).toBe(false)
    if (!mismatch.ok) expect(mismatch.code).toBe('group:mismatch')
    // A valid first update must not hide a second update to another group.
    expect(policy.checkWrite({
      topics, visibility: 'encrypted', group: 'g1', updates: [{ topic: 'vault' }, { topic: 'secrets' }],
    })).toMatchObject({ ok: false, code: 'group:mismatch' })

    // Encrypted op in g1 sees $* + g1 only
    const g1Ok = policy.checkWrite({
      topics, visibility: 'encrypted', group: 'g1', updates: [{ topic: 'vault' }],
    })
    expect(g1Ok.ok).toBe(true)
    if (g1Ok.ok) {
      expect(g1Ok.visibility.publicOnly).toBe(false)
      expect(g1Ok.visibility.visible('$admission')).toBe(true)
      expect(g1Ok.visibility.visible('vault')).toBe(true)
      expect(g1Ok.visibility.visible('notes')).toBe(false)
      expect(g1Ok.visibility.visible('secrets')).toBe(false)
      expect(Object.keys(g1Ok.visibility.filter(topics))).toEqual(['$admission', '$keys', 'vault'])
    }

    // Query views
    const ctrlQuery = policy.resolveQueryView(topics, '$admission')
    expect(ctrlQuery.publicOnly).toBe(true)
    expect(ctrlQuery.casPartition).toBe('public')
    expect(ctrlQuery.contextPartition).toBe('public')
    expect(Object.keys(ctrlQuery.visibleTopics)).toEqual(['$admission', '$keys'])

    const privQuery = policy.resolveQueryView(topics, 'vault')
    expect(privQuery.publicOnly).toBe(false)
    expect(privQuery.casPartition).toBe('private')
    expect(privQuery.queryGroup).toBe('g1')
    expect(privQuery.contextPartition).toBe('g1')
    expect(Object.keys(privQuery.visibleTopics)).toEqual(['$admission', '$keys', 'vault'])
  })

  it('enforces public-log settled topic-scope write and query isolation and updates across $admission transitions', () => {
    const scopeA = makeTopicContract(['ledger', 'escrow'])
    const scopeB = makeTopicContract(['votes'])
    const keyA = partitionKey(scopeA.partition)
    const keyB = partitionKey(scopeB.partition)

    const policy = new PartitionPolicy({
      privateLog: false,
      initialAdmission: { phase: 1 },
      groupOfTopic: () => 'default',
      activeConsensusContracts: topics => {
        const phase = (topics.$admission as { phase?: number } | undefined)?.phase ?? 1
        const map = new Map<string, ConsensusContract>([[keyA, scopeA]])
        if (phase >= 2) map.set(keyB, scopeB)
        return map
      },
    })

    const topicsV1: Record<string, JsonValue> = {
      $admission: { phase: 1 },
      ledger: { bal: 10 },
      escrow: { held: 5 },
      votes: { yes: 1 },
      chat: { msgs: [] },
    }

    expect(policy.partitionOf(topicsV1, '$admission')).toBe('public')
    expect(policy.partitionOf(topicsV1, 'ledger')).toBe(keyA)
    expect(policy.partitionOf(topicsV1, 'chat')).toBe('public')
    expect(policy.partitionOf(topicsV1, 'votes')).toBe('public')

    // Multi-topic write within one settled scope is allowed and scoped
    const sameScope = policy.checkWrite({
      topics: topicsV1,
      visibility: 'public',
      group: null,
      updates: [{ topic: 'ledger' }, { topic: 'escrow' }],
    })
    expect(sameScope.ok).toBe(true)
    if (sameScope.ok) {
      expect(Object.keys(sameScope.visibility.filter(topicsV1))).toEqual(['$admission', 'ledger', 'escrow'])
    }

    // Mixing settled scope with open topic rejected
    const mixedOpen = policy.checkWrite({
      topics: topicsV1,
      visibility: 'public',
      group: null,
      updates: [{ topic: 'ledger' }, { topic: 'chat' }],
    })
    expect(mixedOpen.ok).toBe(false)
    if (!mixedOpen.ok) expect(mixedOpen.code).toBe('settlement:cross_partition_write')

    // Open topic write keeps full visibility
    const openOk = policy.checkWrite({
      topics: topicsV1,
      visibility: 'public',
      group: null,
      updates: [{ topic: 'chat' }],
    })
    expect(openOk.ok).toBe(true)
    if (openOk.ok) expect(openOk.visibility.filter(topicsV1)).toBe(topicsV1)

    // After post-genesis activation of scopeB, cross-scope write ledger+votes is rejected
    const topicsV2: Record<string, JsonValue> = { ...topicsV1, $admission: { phase: 2 } }
    expect(policy.partitionOf(topicsV2, 'votes')).toBe(keyB)
    const crossScope = policy.checkWrite({
      topics: topicsV2,
      visibility: 'public',
      group: null,
      updates: [{ topic: 'ledger' }, { topic: 'votes' }],
    })
    expect(crossScope.ok).toBe(false)
    if (!crossScope.ok) expect(crossScope.code).toBe('settlement:cross_partition_write')

    // Querying a settled topic sees only $* + its scope; querying open topic sees all
    const settledQuery = policy.resolveQueryView(topicsV2, 'votes')
    expect(Object.keys(settledQuery.visibleTopics)).toEqual(['$admission', 'votes'])
    const openQuery = policy.resolveQueryView(topicsV2, 'chat')
    expect(openQuery.visibleTopics).toBe(topicsV2)
  })
})
