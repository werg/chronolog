import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  ContentAddressedStore,
  decodeVerifyResultNode,
  MemoryBytesStore,
  putDerivationNode,
  putTreeDag,
} from '@chronolog/records'
import { evaluateDerivation, QuickJsSandbox } from '@chronolog/materializer'
import { createTlaTsDerivationRunner, loadPinnedTlaTsDescriptor, runTlaCheck } from './tla.js'

const SPECS = [
  'SnapshotTrust',
  'StrictReplayAncestry',
  'PartitionParity',
  'KeyGroupsAndRewrap',
  'PostQuantumKeyPolicy',
  'BranchingAndInclusion',
  'BuildersAndSpecSeals',
  'UpgradeGovernance',
  'LegacyStoreMigration',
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

  it.each([
    ['classical suite acceptance', 'IF requested = "xwing"', 'IF requested \\in Schemes', 'InvNoClassicalSuite'],
    ['active wrap-key downgrade', 'IF m \\in members /\\ requested # "xwing"', 'IF FALSE', 'InvEveryReaderHasPostQuantumKey'],
    ['silently omitted reader', "holders' = members", "holders' = {}", 'InvNoReaderSilentlyDropped'],
  ])('refutes a deliberately weakened post-quantum policy: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/PostQuantumKeyPolicy.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/PostQuantumKeyPolicy.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it('marks unchecked obligations as inconclusive (never proved) and records livenessCheck in scope', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const desc = await loadPinnedTlaTsDescriptor()
    const tree = await putTreeDag(cas, {
      'M.tla': '---- MODULE M ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == x < 3 /\\ x\' = x + 1\nCheckedInv == x <= 3\nUncheckedInv == x = 999\n====\n',
      'M.cfg': 'INIT Init\nNEXT Next\nINVARIANT CheckedInv\nCHECK_DEADLOCK FALSE\n',
    })
    const drv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: desc.ref,
      inputs: [{ name: 'spec', ref: tree.ref }],
      params: {
        mode: 'check',
        mainModule: 'M.tla',
        configFile: 'M.cfg',
        livenessCheck: 'off',
        obligations: ['CheckedInv', 'UncheckedInv'],
      },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000 },
      verifiable: true,
    })
    const sandbox = new QuickJsSandbox()
    try {
      const evaluated = await evaluateDerivation({
        drvRefOrHash: drv.ref,
        cas,
        sandbox,
        wasiRunners: { [desc.ref]: createTlaTsDerivationRunner() },
      })
      const resultNode = decodeVerifyResultNode((await cas.get(evaluated.outputHash, 'public'))!.bytes)
      expect(resultNode.verdict).toBe('inconclusive')
      expect(resultNode.reason).toBe('unchecked_obligation')
      expect(resultNode.scope.livenessCheck).toBe('off')
      expect(resultNode.obligations).toEqual([
        { name: 'CheckedInv', status: 'proved' },
        { name: 'UncheckedInv', status: 'inconclusive' },
      ])
    } finally {
      sandbox.dispose()
    }
  })
})
