import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { runTlaCheck } from './tla.js'

const SPECS = [
  'SnapshotTrust',
  'PartitionParity',
  'KeyGroupsAndRewrap',
  'BranchingAndInclusion',
  'BuildersAndSpecSeals',
] as const

describe('Layer 1 — Chronolog TLA+ Protocol Specifications (checked via tla-ts)', () => {
  const root = resolve(import.meta.dirname, '../../..')

  for (const name of SPECS) {
    it(`exhaustively verifies specs/tla/${name}.tla`, async () => {
      const source = await readFile(resolve(root, `specs/tla/${name}.tla`), 'utf8')
      const config = await readFile(resolve(root, `specs/tla/${name}.cfg`), 'utf8')
      const res = await runTlaCheck({ source, config, maxStates: 100_000, maxDepth: 48 })
      expect(res.verdict, `${name} failed: ${res.reason ?? ''} (${res.violationName ?? ''})`).toBe('proved')
      expect(res.distinctStates).toBeGreaterThan(5)
    })
  }
})
