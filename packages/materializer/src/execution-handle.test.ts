import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import type { OperationCore } from '@chronolog/protocol'
import { coreExecutionHandle, executionHandle } from './execution-state.js'

const LOG = 'ab'.repeat(32)
const AUTHOR = 'cd'.repeat(1952)
const reference = (logId: string, visibility: 'public' | 'encrypted', author: string, operationId: string): string =>
  createHash('sha256').update(JSON.stringify([logId, visibility, author, operationId]), 'utf8').digest('hex')

describe('execution handle digests', () => {
  it('preserves the exact tuple digest and separates every namespace field and escaped string', () => {
    const cases: readonly (readonly [string, 'public' | 'encrypted', string, string])[] = [
      [LOG, 'public', AUTHOR, 'basic'], [LOG, 'encrypted', AUTHOR, 'basic'],
      [AUTHOR, 'public', AUTHOR, 'basic'], [LOG, 'public', LOG, 'basic'],
      [LOG, 'public', AUTHOR, 'a:b'], [LOG, 'public', AUTHOR, 'a\\b'],
      [LOG, 'public', AUTHOR, 'a"b'], [LOG, 'public', AUTHOR, 'café ☃'],
      ['a', 'public', 'bc', 'd'], ['ab', 'public', 'c', 'd'],
    ]
    const actual = cases.map(args => executionHandle(...args))
    expect(new Set(actual).size).toBe(cases.length)
    cases.forEach((args, i) => expect(actual[i]).toBe(reference(...args)))
  })

  it('computes the same handle for equivalent cores and reflects mutated core fields', () => {
    const id = 'reconstructed-core'
    const core: OperationCore = {
      version: 1, logId: hexToBytes(LOG), author: hexToBytes(AUTHOR), operationId: id,
      authorTimestampMs: 1n, nonce: new Uint8Array(16), visibility: 'public', updates: [{ topic: 'notes', input: null }],
    }
    const expected = executionHandle(LOG, 'public', AUTHOR, id)
    expect(coreExecutionHandle(core)).toBe(expected)
    expect(coreExecutionHandle({ ...core, logId: core.logId.slice(), author: core.author.slice() })).toBe(expected)
    core.logId[0] = 0
    expect(coreExecutionHandle(core)).toBe(reference(bytesToHex(core.logId), 'public', AUTHOR, id))
    expect(coreExecutionHandle(core)).not.toBe(expected)
  })
})
