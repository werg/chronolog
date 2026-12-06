import { describe, expect, it } from 'vitest'
import { hexToBytes } from '@chronolog/canonical'
import { commandRequestKey, operationRequestIdentity, type RequestPartition, type OperationCore } from '@chronolog/protocol'
import { coreExecutionHandle, executionHandle } from './execution-state.js'

const LOG = 'ab'.repeat(32)
const AUTHOR = 'cd'.repeat(1952)

describe('canonical application request keys', () => {
  it('uses the same identity for receipts and effects and separates private groups', () => {
    const cases: readonly (readonly [string, RequestPartition, string, string])[] = [
      [LOG, 'public', AUTHOR, 'basic'], [LOG, 'encrypted/default', AUTHOR, 'basic'],
      [LOG, `encrypted/${'12'.repeat(32)}`, AUTHOR, 'basic'],
      ['ef'.repeat(32), 'public', AUTHOR, 'basic'], [LOG, 'public', '21'.repeat(1952), 'basic'],
      [LOG, 'public', AUTHOR, 'a:b'], [LOG, 'public', AUTHOR, 'a\\b'],
      [LOG, 'public', AUTHOR, 'a"b'], [LOG, 'public', AUTHOR, 'café ☃'],
    ]
    const actual = cases.map(args => executionHandle(...args))
    expect(new Set(actual).size).toBe(cases.length)
    cases.forEach(([logId, scope, author, commandId], i) => {
      expect(actual[i]).toBe(commandRequestKey({ logId, topic: 'application', partition: scope, author, commandId }))
    })
  })

  it('preserves a request across attempts and key epochs without losing its immutable scope', () => {
    const core: OperationCore = {
      version: 1, logId: hexToBytes(LOG), author: hexToBytes(AUTHOR), operationId: 'reconstructed-core',
      authorTimestampMs: 1n, nonce: new Uint8Array(16), visibility: 'encrypted',
      encryptionContext: { group: 'default', epoch: 0 }, updates: [{ topic: 'notes', input: null }],
    }
    const expected = executionHandle(LOG, 'encrypted/default', AUTHOR, core.operationId)
    expect(coreExecutionHandle(core)).toBe(expected)
    expect(coreExecutionHandle(core)).toBe(commandRequestKey(operationRequestIdentity(core)))
    expect(coreExecutionHandle({ ...core, authorTimestampMs: 2n, nonce: new Uint8Array(16).fill(7),
      encryptionContext: { group: 'default', epoch: 1 } })).toBe(expected)
    expect(coreExecutionHandle({ ...core, encryptionContext: { group: 'a'.repeat(64), epoch: 0 } })).not.toBe(expected)
    core.logId[0] = 0
    expect(coreExecutionHandle(core)).not.toBe(expected)
    expect(coreExecutionHandle(core)).toBe(commandRequestKey(operationRequestIdentity(core)))
    const invalid = { ...core }
    delete (invalid as { encryptionContext?: unknown }).encryptionContext
    expect(() => coreExecutionHandle(invalid)).toThrow('request-partition')
  })
})
