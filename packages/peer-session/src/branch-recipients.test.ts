import { describe, expect, it } from 'vitest'
import { planBranchGroupRecipients } from './branch-recipients.js'
import type { KeysTopicState } from './session-model.js'

const CREATOR = '10'.repeat(1952)
const EXISTING = '20'.repeat(1952)
const NEW_READER = '30'.repeat(1952)
const REMOVED = '40'.repeat(1952)
const SCOPE = 'd1'.repeat(32)
const COMMITMENT = 'e1'.repeat(32)
const FLAT_GROUP = 'a1'.repeat(32)
const TREE_GROUP = 'b2'.repeat(32)
const NEW_GROUP = 'c3'.repeat(32)
const box = { suite: 'hpke-mlkem768-aes256gcm' as const, encapsulatedKey: '11'.repeat(1088), ciphertext: '22'.repeat(48) }
const sourceKeys: KeysTopicState = {
  groups: {
    [FLAT_GROUP]: { currentEpoch: 1, epochs: {
      '0': { epoch: 0, scopeLogId: SCOPE, keyCommitment: COMMITMENT, boxes: { [NEW_READER.slice(0, 2)]: { [NEW_READER]: box } } },
      '1': { epoch: 1, scopeLogId: SCOPE, keyCommitment: COMMITMENT, boxes: {
        [EXISTING.slice(0, 2)]: { [EXISTING]: box }, [REMOVED.slice(0, 2)]: { [REMOVED]: box },
      } },
    } },
    [TREE_GROUP]: { currentEpoch: 0, epochs: {
      '0': { epoch: 0, scopeLogId: SCOPE, keyCommitment: COMMITMENT, boxes: {}, activeMembers: [EXISTING, REMOVED] },
    } },
  },
}

describe('branch envelope recipient planning', () => {
  it('retains current flat and tree recipients without granting private groups to every child reader', () => {
    const before = structuredClone(sourceKeys)
    expect(planBranchGroupRecipients({
      groupIds: [FLAT_GROUP, TREE_GROUP, NEW_GROUP, 'default'],
      childReaders: [NEW_READER, EXISTING, CREATOR, CREATOR], creator: CREATOR, sourceKeys,
    })).toEqual({
      default: [CREATOR, EXISTING, NEW_READER],
      [FLAT_GROUP]: [CREATOR, EXISTING],
      [TREE_GROUP]: [CREATOR, EXISTING],
      [NEW_GROUP]: [CREATOR],
    })
    expect(sourceKeys).toEqual(before)
  })

  it('allows a deliberate exact audience rewrite, normalized without silently readding the creator', () => {
    expect(planBranchGroupRecipients({
      groupIds: ['default', FLAT_GROUP, TREE_GROUP], childReaders: [CREATOR, NEW_READER], creator: CREATOR, sourceKeys,
      overrides: { [FLAT_GROUP]: [NEW_READER, NEW_READER], [TREE_GROUP]: [], default: [CREATOR] },
    })).toEqual({ default: [CREATOR], [FLAT_GROUP]: [NEW_READER], [TREE_GROUP]: [] })
  })

  it('does not invent a creator grant when an explicit origin has a different readership', () => {
    expect(planBranchGroupRecipients({
      groupIds: ['default', FLAT_GROUP, NEW_GROUP], childReaders: [NEW_READER], sourceKeys,
    })).toEqual({ default: [NEW_READER], [FLAT_GROUP]: [], [NEW_GROUP]: [] })
    expect(planBranchGroupRecipients({
      groupIds: [FLAT_GROUP], childReaders: [NEW_READER], sourceKeys,
      overrides: { [FLAT_GROUP]: [NEW_READER] },
    })).toEqual({ [FLAT_GROUP]: [NEW_READER] })
  })

  it('fails closed on malformed audiences, unknown groups or recipients outside the child readership', () => {
    const base = { groupIds: ['default', FLAT_GROUP], childReaders: [CREATOR], creator: CREATOR, sourceKeys }
    expect(() => planBranchGroupRecipients({ ...base, overrides: { [FLAT_GROUP]: [NEW_READER] } })).toThrow('BRANCH_GROUP_RECIPIENT_NOT_READER')
    expect(() => planBranchGroupRecipients({ ...base, overrides: { [NEW_GROUP]: [CREATOR] } })).toThrow('BRANCH_GROUP_UNKNOWN')
    expect(() => planBranchGroupRecipients({ ...base, overrides: { [FLAT_GROUP]: ['bad'] } })).toThrow('BRANCH_GROUP_RECIPIENTS_INVALID')
    expect(() => planBranchGroupRecipients({ ...base, childReaders: [] })).toThrow('BRANCH_CREATOR_READER_REQUIRED')
    expect(() => planBranchGroupRecipients({ ...base, childReaders: ['bad', CREATOR] })).toThrow('BRANCH_READERS_INVALID')
    expect(() => planBranchGroupRecipients({ ...base, groupIds: ['all'] })).toThrow('BRANCH_GROUP_INVALID')
  })
})
