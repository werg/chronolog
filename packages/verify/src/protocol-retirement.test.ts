import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { runTlaCheck } from './tla.js'

const root = resolve(import.meta.dirname, '../../..')
async function model() {
  return { source: await readFile(resolve(root, 'specs/tla/ProtocolRetirement.tla'), 'utf8'),
    config: await readFile(resolve(root, 'specs/tla/ProtocolRetirement.cfg'), 'utf8') }
}
const bounds = { maxStates: 250_000, maxDepth: 48 }

describe('Layer 1 — protocol signing retirement across interrupted archival', () => {
  it('keeps retired slots closed and original signatures readable across fences and application restore', async () => {
    const result = await runTlaCheck({ ...await model(), ...bounds })
    expect(result.verdict, result.reason ?? undefined).toBe('proved')
    expect(result.distinctStates).toBeGreaterThan(100)
  }, 120_000)
  it('refutes signing an old unsigned intent after the retirement fence has committed', async () => {
    const { source, config } = await model()
    const guarded = 'Sign(p) == /\\ p \\in Positions /\\ captured = fence /\\ journal[p] # 0 /\\ signed[p] = 0 /\\ p > closedThrough'
    expect(source).toContain(guarded)
    const result = await runTlaCheck({ source: source.replace(guarded, guarded.replace(' /\\ p > closedThrough', '')), config, ...bounds })
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe('NoRetiredSigning')
  }, 120_000)
  it('refutes a later acceptance that lowers the persisted retirement boundary', async () => {
    const { source, config } = await model()
    const guarded = 'FenceRetirement(p) == /\\ p \\in certified /\\ captured = fence /\\ p > closedThrough'
    expect(source).toContain(guarded)
    const result = await runTlaCheck({ source: source.replace(guarded, guarded.replace(' /\\ p > closedThrough', '')), config, ...bounds })
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe('ArchivedFence')
  }, 120_000)
  it('refutes archival that discards an active signing slot before its retirement fence', async () => {
    const { source, config } = await model()
    const guarded = 'Archive(p) == /\\ p \\in Positions /\\ captured = fence /\\ p <= closedThrough /\\ journal[p] # 0'
    expect(source).toContain(guarded)
    const result = await runTlaCheck({ source: source.replace(guarded, guarded.replace(' /\\ p <= closedThrough', '')), config, ...bounds })
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe('ArchivedFence')
  }, 120_000)
})
