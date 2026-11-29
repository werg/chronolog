import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import type { OperationCore } from '@chronolog/protocol'
import { coreExecutionHandle, executionEffectKeys, executionHandle } from './execution-state.js'

const LOG = 'ab'.repeat(32)
const AUTHOR = 'cd'.repeat(32)
const reference = (logId: string, visibility: 'public' | 'encrypted', author: string, operationId: string): string =>
  createHash('sha256').update(JSON.stringify([logId, visibility, author, operationId]), 'utf8').digest('hex')
const hashes = (): number => perfCounters().sha256Sync ?? 0

describe('execution handle work reuse', () => {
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

  it('hashes once across authoring, reconstructed cores and effect keys without caching mutable identity', () => {
    const id = 'reconstructed-core'
    const core: OperationCore = {
      version: 1, logId: hexToBytes(LOG), author: hexToBytes(AUTHOR), operationId: id,
      authorTimestampMs: 1n, nonce: new Uint8Array(16), visibility: 'public', updates: [{ topic: 'notes', input: null }],
    }
    resetPerfCounters()
    const expected = executionHandle(LOG, 'public', AUTHOR, id)
    expect(coreExecutionHandle(core)).toBe(expected)
    expect(coreExecutionHandle({ ...core, logId: core.logId.slice(), author: core.author.slice() })).toBe(expected)
    expect(executionEffectKeys(core, 'ef'.repeat(32))).toContain(`handle:${expected}`)
    expect(hashes()).toBe(1)
    core.logId[0] = 0
    expect(coreExecutionHandle(core)).toBe(reference(bytesToHex(core.logId), 'public', AUTHOR, id))
    expect(coreExecutionHandle(core)).not.toBe(expected)
    expect(hashes()).toBe(2)
  })

  it('evicts old entries at the entry bound without changing their digests', () => {
    const first = 'entry-bound:first'
    const digest = executionHandle(LOG, 'public', AUTHOR, first)
    for (let i = 0; i < 4096; i++) {
      executionHandle(LOG, 'public', AUTHOR, `entry-bound:${i}`)
      if (i % 64 === 0) executionHandle(LOG, 'public', AUTHOR, 'entry-bound:hot')
    }
    resetPerfCounters()
    expect(executionHandle(LOG, 'public', AUTHOR, 'entry-bound:hot')).toBe(reference(LOG, 'public', AUTHOR, 'entry-bound:hot'))
    expect(executionHandle(LOG, 'public', AUTHOR, 'entry-bound:4095')).toBe(reference(LOG, 'public', AUTHOR, 'entry-bound:4095'))
    expect(hashes()).toBe(0)
    expect(executionHandle(LOG, 'public', AUTHOR, first)).toBe(digest)
    expect(hashes()).toBe(1)
    expect(executionHandle(LOG, 'public', AUTHOR, first)).toBe(digest)
    expect(hashes()).toBe(1)
  })

  it('bounds retained text separately for long protocol-valid operation IDs', () => {
    const id = (n: number): string => `byte-bound:${n}:`.padEnd(512, 'x')
    const first = executionHandle(LOG, 'public', AUTHOR, id(0))
    // Fewer than the entry limit, but more than 4 MiB of retained tuple/digest metadata.
    for (let i = 1; i < 3000; i++) executionHandle(LOG, 'public', AUTHOR, id(i))
    resetPerfCounters()
    expect(executionHandle(LOG, 'public', AUTHOR, id(2999))).toBe(reference(LOG, 'public', AUTHOR, id(2999)))
    expect(hashes()).toBe(0)
    expect(executionHandle(LOG, 'public', AUTHOR, id(0))).toBe(first)
    expect(hashes()).toBe(1)
  })

  it('hashes oversized adversarial IDs without retaining them or evicting a normal handle', () => {
    const id = 'oversized-guard'
    const digest = executionHandle(LOG, 'encrypted', AUTHOR, id)
    const oversized = '\\"☃'.repeat(40_000)
    const expected = reference(LOG, 'encrypted', AUTHOR, oversized)
    resetPerfCounters()
    expect(executionHandle(LOG, 'encrypted', AUTHOR, oversized)).toBe(expected)
    expect(executionHandle(LOG, 'encrypted', AUTHOR, oversized)).toBe(expected)
    expect(hashes()).toBe(2)
    expect(executionHandle(LOG, 'encrypted', AUTHOR, id)).toBe(digest)
    expect(hashes()).toBe(2)
  })
})
