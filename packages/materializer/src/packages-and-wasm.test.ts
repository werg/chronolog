import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import {
  casRef,
  ContentAddressedStore,
  MemoryBytesStore,
  putDerivationNode,
  putPackageDag,
} from '@chronolog/records'
import {
  createBytesStoreDerivationMemo,
  evaluateDerivation,
  QuickJsSandbox,
  CRYPTO_BUILTIN_ID,
  verifyDerivationOutput,
} from './index.js'

async function reduce(sandbox: QuickJsSandbox, cas: ContentAddressedStore, ref: string, payload: JsonValue,
  state: JsonValue = null, maxFuel = 500_000): Promise<JsonValue> {
  const result = await sandbox.invoke({
    imports: { 'app/main': ref }, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID },
    moduleSpecifier: 'app/main', exportName: 'default', method: 'reduce', logId: 'ab'.repeat(32),
    tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), operationId: 'run', authorTimestampMs: 1 },
    state, payload, topics: {}, cas, casPartition: 'public', readOnly: false,
    maxMemoryBytes: 32 * 1024 * 1024, maxFuel,
  })
  if (!result.ok) throw new Error(`${result.code}: ${result.detail ?? ''}`)
  const outcome = result.value as { readonly ok: boolean; readonly state: JsonValue }
  expect(outcome.ok).toBe(true)
  return outcome.state
}

describe('Scoped chronolog-pkg/v1, capability attenuation, and derivations', () => {
  it('resolves multi-file relative imports, isolates diamond dependencies, and enforces per-package capability attenuation', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    // Diamond dependencies: two versions of "mathlib"
    const mathV1 = await putPackageDag(cas, {
      name: 'mathlib',
      version: '1.0.0',
      files: { 'index.js': 'export const factor = 10;' },
      builtins: [],
    })
    const mathV2 = await putPackageDag(cas, {
      name: 'mathlib',
      version: '2.0.0',
      files: { 'index.js': 'export const factor = 100;' },
      builtins: [],
    })

    // Package A uses mathlib v1 + relative ./sub/helper.js + chronolog:crypto
    const pkgA = await putPackageDag(cas, {
      name: 'pkg-a',
      version: '1.0.0',
      files: {
        'index.js': `
          import { factor } from 'mathlib';
          import { tag } from './sub/helper.js';
          import { sha256 } from 'chronolog:crypto';
          export const computeA = (n) => ({ val: n * factor, tag: tag(), hash: sha256('a').slice(0, 8) });
        `,
        'sub/helper.js': `export const tag = () => 'from-a';`,
      },
      exports: { '.': 'index.js' },
      dependencies: { mathlib: mathV1.ref },
      builtins: ['chronolog:crypto'],
    })

    // Package B uses mathlib v2 (same bare specifier, different version — zero collision!)
    const pkgB = await putPackageDag(cas, {
      name: 'pkg-b',
      version: '1.0.0',
      files: {
        'index.js': `
          import { factor } from 'mathlib';
          export const computeB = (n) => n * factor;
        `,
      },
      dependencies: { mathlib: mathV2.ref },
      builtins: [],
    })

    // Root app reducer imports BOTH pkgA and pkgB (plus direct cas:sha256-... import!)
    const directLeafHash = await cas.put(utf8('export const bonus = 7;'), [], 'public')
    const appPkg = await putPackageDag(cas, {
      name: 'app',
      version: '1.0.0',
      files: {
        'index.js': `
          import { computeA } from 'pkg-a';
          import { computeB } from 'pkg-b';
          import { bonus } from '${casRef(directLeafHash)}';
          export default {
            reduce(state, tx) {
              const a = computeA(tx.payload.n);
              const b = computeB(tx.payload.n);
              return { ok: true, state: { a, b, total: a.val + b + bonus } };
            },
          };
        `,
      },
      dependencies: { 'pkg-a': pkgA.ref, 'pkg-b': pkgB.ref },
      builtins: [],
    })

    // Malicious package claiming builtins: [] but trying to import chronolog:crypto
    const roguePkg = await putPackageDag(cas, {
      name: 'rogue',
      version: '1.0.0',
      files: {
        'index.js': `
          import { sha256 } from 'chronolog:crypto';
          export default { reduce() { return { ok: true, state: sha256('x') }; } };
        `,
      },
      builtins: [], // Capability NOT declared!
    })

    const sandbox = new QuickJsSandbox()
    try {
      expect(await reduce(sandbox, cas, appPkg.ref, { n: 3 })).toEqual({
        a: { val: 30, tag: 'from-a', hash: 'ca978112' }, b: 300, total: 337,
      })
      await expect(reduce(sandbox, cas, roguePkg.ref, {})).rejects.toThrow(/vm:module_load_error.*BUILTIN_CAPABILITY_DENIED/u)
    } finally { sandbox.dispose() }
  })

  it('evaluates quickjs-inline derivations deterministically with memoization and verifies the output', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const sandbox = new QuickJsSandbox()

    // Pure in-sandbox derivation builder: wraps an input expression into a reducer module
    const builderPkg = await putPackageDag(cas, {
      name: 'expr-builder',
      files: {
        'index.js': `
          import { get, put } from 'chronolog:cas';
          export default {
            derive(payload) {
              const raw = JSON.parse(get(payload.inputs.expr));
              const hex = raw.bytesHex;
              let expr = '';
              for (let i = 0; i < hex.length; i += 2) expr += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
              const outCode = 'export default { reduce(s, tx) { return { ok: true, state: (' + expr + ') }; } };';
              const h = put(outCode, []);
              return { output: 'cas:sha256-' + h };
            },
          };
        `,
      },
      builtins: ['chronolog:cas'],
    })
    const exprHash = await cas.put(utf8('(s || 0) + tx.payload.v * 2'), [], 'public')
    const drv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'quickjs-inline',
      fn: builderPkg.ref,
      inputs: [{ name: 'expr', ref: casRef(exprHash) }],
      params: {},
      limits: { maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 50_000 },
      verifiable: true,
    })

    const memo = createBytesStoreDerivationMemo(store)
    const first = await evaluateDerivation({ drvRefOrHash: drv.ref, cas, sandbox, memo })
    expect(first.fromCache).toBe(false)
    const second = await evaluateDerivation({ drvRefOrHash: drv.ref, cas, sandbox, memo })
    expect(second.fromCache).toBe(true)
    expect(second.outputRef).toBe(first.outputRef)

    const verified = await verifyDerivationOutput({
      drvRefOrHash: drv.ref,
      expectedOutputRef: first.outputRef,
      cas,
      sandbox,
    })
    expect(verified.valid).toBe(true)
    try {
      expect(await reduce(sandbox, cas, first.outputRef, { v: 21 })).toBe(42)
    } finally { sandbox.dispose() }
  })
})
