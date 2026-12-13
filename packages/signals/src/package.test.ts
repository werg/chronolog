import { build } from 'esbuild'
import { describe, expect, it } from 'vitest'

describe('standalone signal package boundary', () => {
  it('bundles its public browser entry without database, membership or finality implementation', async () => {
    const result = await build({
      stdin: { contents: "export { SignalChannel, generateSignalIdentity } from '@chronolog/signals'", resolveDir: process.cwd() },
      bundle: true, platform: 'browser', format: 'esm', write: false, metafile: true,
    })
    const inputs = Object.keys(result.metafile.inputs)
    expect(inputs).toContain('packages/signals/src/index.ts')
    // Signature checks use the protocol's single ML-DSA-65 implementation (the embedded wasm; no storage or session code).
    expect(inputs.filter(path => path.startsWith('packages/protocol/')).sort()).toEqual([
      'packages/protocol/src/bytes.ts',
      'packages/protocol/src/errors.ts',
      'packages/protocol/src/mldsa65-wasm.ts',
      'packages/protocol/src/mldsa65.ts',
      'packages/protocol/src/primitives.ts',
      'packages/protocol/src/standard-constants.ts',
    ])
    expect(inputs).not.toEqual(expect.arrayContaining([expect.stringMatching(/packages\/(?:materializer|materializer-doltlite|records|peer-generation|peer-session)\//u)]))
    expect(inputs).not.toEqual(expect.arrayContaining([expect.stringMatching(/(?:node:|doltlite|sqlite|\.node$|\.wasm$)/u)]))
    expect(result.outputFiles[0]!.text).toContain('SignalChannel')
  })
})
