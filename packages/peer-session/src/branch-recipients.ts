import { latestEpochHolders } from './key-groups.js'
import { isSigningPublicKeyHex } from '@chronolog/protocol'
import type { KeysTopicState } from './session-model.js'

const HASH = /^[0-9a-f]{64}$/u

function normalizedKeys(value: unknown, code: string, allowDefault = false): string[] {
  if (!Array.isArray(value)) throw new Error(code)
  const keys: string[] = []
  for (const key of value) {
    if (typeof key !== 'string' || (allowDefault ? key !== 'default' && !HASH.test(key) : !isSigningPublicKeyHex(key))) throw new Error(code)
    keys.push(key)
  }
  return [...new Set(keys)].sort()
}

/**
 * Plan recipients for fresh branch envelope keys without widening inherited private groups.
 * The caller supplies source keys before applying its origin rewrite and commits the result in
 * the child's ordinary key state. Explicit overrides intentionally choose a new audience.
 */
export function planBranchGroupRecipients(options: {
  readonly groupIds: readonly string[]
  readonly childReaders: readonly string[]
  readonly creator?: string
  readonly sourceKeys?: KeysTopicState
  readonly overrides?: Readonly<Record<string, readonly string[]>>
}): Readonly<Record<string, readonly string[]>> {
  if (options.creator !== undefined && !isSigningPublicKeyHex(options.creator)) throw new Error('BRANCH_CREATOR_INVALID')
  const readers = normalizedKeys(options.childReaders, 'BRANCH_READERS_INVALID')
  const readerSet = new Set(readers)
  if (options.creator !== undefined && !readerSet.has(options.creator)) throw new Error('BRANCH_CREATOR_READER_REQUIRED')
  const groupIds = normalizedKeys(options.groupIds, 'BRANCH_GROUP_INVALID', true)
  const groups = new Set(groupIds)
  const overrides = options.overrides ?? {}
  if (typeof overrides !== 'object' || overrides === null || Array.isArray(overrides)) throw new Error('BRANCH_GROUP_RECIPIENTS_INVALID')
  for (const group of Object.keys(overrides)) if (!groups.has(group)) throw new Error('BRANCH_GROUP_UNKNOWN')
  const out: Record<string, readonly string[]> = {}
  for (const group of groupIds) {
    if (Object.hasOwn(overrides, group)) {
      const explicit = normalizedKeys(overrides[group], 'BRANCH_GROUP_RECIPIENTS_INVALID')
      if (explicit.some(key => !readerSet.has(key))) throw new Error('BRANCH_GROUP_RECIPIENT_NOT_READER')
      out[group] = explicit
    } else if (group === 'default') {
      out[group] = [...readers]
    } else {
      const held = latestEpochHolders(options.sourceKeys?.groups[group]).filter(key => readerSet.has(key))
      out[group] = [...new Set([...held, ...(options.creator === undefined ? [] : [options.creator])])].sort()
    }
  }
  return out
}
